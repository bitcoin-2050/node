//! The payments that the last run left in their file, brought back a few at a time between two turns of the node's loop. That loop also takes the blocks
//! and answers the peers: a full mempool brought back at once keeps everybody waiting for ten seconds, the miners too.

use std::io;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::vec::IntoIter;

use bitcoin2050_primitives::Txid;

use super::unheard_file::LastRunMarks;
use super::{MempoolRuntime, accept_context};
use crate::clock::Instant;
use crate::fee_estimation::MempoolLoadOutcome;
use crate::mempool::Mempool;
use crate::mempool::arguments::MempoolFile;
use crate::mempool::chain_view::ChainView;
use crate::mempool::persistence::{
    PersistenceError, StoredMempool, StoredTransaction, read_mempool_file,
};
use crate::mempool::restoring::{MempoolLoad, RestoreRules, add_priority, restore};
use crate::system_files::may_be_there;

/// How long the loop is with them in one turn: a block that comes meanwhile waits no longer.
const RETURN_TIME_PER_TURN: Duration = Duration::from_millis(4);
/// How long the node may be with them before its loop starts, when it answers nobody yet: as many as most nodes have are then back at its first answer.
const TIME_BEFORE_THE_LOOP: Duration = Duration::from_millis(250);
/// How many are judged between two looks at the clock: a millisecond of them.
const JUDGED_AT_ONCE: usize = 10;
/// How long the mempool stays free between two turns: time enough for a thread that waits to wake up, and little beside a turn.
pub(super) const TURN_OF_THE_READERS: Duration = Duration::from_micros(200);
/// How long they stay away while something comes at each turn: peers that never stop talking would keep them away for ever.
const LONGEST_KEPT_AWAY: Duration = Duration::from_millis(40);
/// How soon the loop looks again at the file being read.
const FILE_LOOK_INTERVAL: Duration = Duration::from_millis(5);

/// What came to the loop in its turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopTurn {
    /// Nothing came.
    Quiet,
    /// A block, a peer or a question came, and others may wait behind.
    Busy,
}

/// The payments of the last run, on their way back.
#[derive(Debug)]
pub(super) struct PaymentsBack {
    path: PathBuf,
    /// Where it is said which of them nobody has asked for.
    marks: LastRunMarks,
    /// The thread that reads the file, until it is done.
    reading: Option<JoinHandle<Result<Option<StoredMempool>, PersistenceError>>>,
    transactions: IntoIter<StoredTransaction>,
    fee_deltas: Vec<(Txid, i64)>,
    unbroadcast: Vec<Txid>,
    turn: LoopTurn,
    last_turn_at: Instant,
    load: MempoolLoad,
}

impl PaymentsBack {
    fn from_file(path: &Path, marks: LastRunMarks) -> io::Result<PaymentsBack> {
        let path_read = path.to_path_buf();
        let reader = thread::Builder::new().name("mempool-file".to_owned());
        let reading = reader.spawn(move || read_mempool_file(&path_read))?;
        Ok(PaymentsBack {
            path: path.to_path_buf(),
            marks,
            reading: Some(reading),
            transactions: IntoIter::default(),
            fee_deltas: Vec::new(),
            unbroadcast: Vec::new(),
            turn: LoopTurn::Busy,
            last_turn_at: Instant::now(),
            load: MempoolLoad::default(),
        })
    }

    /// Whether some come back in this turn.
    pub(super) fn is_due(&self) -> bool {
        if let Some(reading) = &self.reading {
            return reading.is_finished();
        }
        match self.turn {
            LoopTurn::Quiet => true,
            LoopTurn::Busy => self.last_turn_at.elapsed() >= LONGEST_KEPT_AWAY,
        }
    }

    #[cfg(test)]
    pub(super) fn load(&self) -> MempoolLoad {
        self.load
    }

    pub(super) fn next_turn_at(&self) -> Instant {
        let is_being_read = self.reading.is_some();
        let pause = if is_being_read {
            FILE_LOOK_INTERVAL
        } else {
            TURN_OF_THE_READERS
        };
        Instant::now() + pause
    }

    /// What one turn has time for; how it ended, once it has.
    pub(super) fn go_on(
        &mut self,
        held: &mut Mempool,
        chain: &dyn ChainView,
    ) -> Option<MempoolLoadOutcome> {
        if let Some(reading) = self.reading.take()
            && let Err(reason) = self.take_what_was_read(reading)
        {
            crate::log_warning!("mempool: {} not loaded: {reason}", self.path.display());
            return Some(MempoolLoadOutcome::NotLoaded);
        }
        let started_at = Instant::now();
        while self.transactions.len() > 0 {
            if started_at.elapsed() >= RETURN_TIME_PER_TURN {
                self.last_turn_at = Instant::now();
                return None;
            }
            let few = self.transactions.by_ref().take(JUDGED_AT_ONCE).collect();
            let judged = restore(held, few, RestoreRules::OWN_FILE, accept_context(chain));
            self.load = self.load.and(judged);
        }
        self.finish(held);
        Some(MempoolLoadOutcome::Loaded)
    }

    fn take_what_was_read(
        &mut self,
        reading: JoinHandle<Result<Option<StoredMempool>, PersistenceError>>,
    ) -> Result<(), String> {
        let read = reading
            .join()
            .map_err(|_panic| "its reader stopped".to_owned())?;
        let stored = read.map_err(|error| error.to_string())?;
        let stored = stored.ok_or_else(|| "it is gone".to_owned())?;
        self.transactions = stored.transactions.into_iter();
        self.fee_deltas = stored.fee_deltas;
        if self.marks == LastRunMarks::InTheMempoolFile {
            self.unbroadcast = stored.unbroadcast;
        }
        Ok(())
    }

    /// What the file says of the payments, once they are all there.
    fn finish(&mut self, held: &mut Mempool) {
        for (txid, fee_delta_sats) in std::mem::take(&mut self.fee_deltas) {
            add_priority(held, txid, fee_delta_sats, RestoreRules::OWN_FILE);
        }
        for txid in std::mem::take(&mut self.unbroadcast) {
            held.add_unbroadcast(txid);
        }
        crate::log_info!(
            "Imported mempool transactions from {}: {} succeeded, {} failed, {} expired, {} already there",
            self.path.display(),
            self.load.accepted,
            self.load.failed,
            self.load.expired,
            self.load.already_there
        );
    }
}

impl MempoolRuntime {
    /// Starts to bring back the payments that the last run left in the file at `path`, unless the operator wants it left alone. Until the last one is back,
    /// the mempool says that it is not loaded, and is not written over them. No file is no error, and one that does not read leaves the mempool empty.
    pub fn begin_payments_back(&mut self, path: &Path, chain: &dyn ChainView) {
        let tip = chain.tip();
        self.read_the_estimator_file(tip.height, &tip.block_hash);
        if self.file() == MempoolFile::Unused {
            self.end_payments_back(MempoolLoadOutcome::NotLoaded);
            return;
        }
        let marks = self.unheard_file.open_beside(path);
        if !may_be_there(path) {
            self.end_payments_back(MempoolLoadOutcome::NotLoaded);
            return;
        }
        match PaymentsBack::from_file(path, marks) {
            Ok(payments_back) => {
                self.shared.await_last_run();
                self.payments_back = Some(payments_back);
            }
            Err(error) => {
                crate::log_warning!("mempool: {} not loaded: {error}", path.display());
                self.end_payments_back(MempoolLoadOutcome::NotLoaded);
            }
        }
    }

    /// Before the loop starts: brings back those that a short time is enough for, and leaves the rest to the turns of the loop.
    pub fn bring_first_payments_back(&mut self, chain: &dyn ChainView) {
        let started_at = Instant::now();
        let shared = self.shared.clone();
        self.note_turn(LoopTurn::Quiet);
        while self.is_bringing_payments_back() && started_at.elapsed() < TIME_BEFORE_THE_LOOP {
            let mut mempool = shared.write();
            let outcome = self.bring_some_back(&mut mempool, chain);
            self.mark_unheard_payments(&mut mempool);
            self.collect_from(&mut mempool);
            drop(mempool);
            if let Some(outcome) = outcome {
                self.end_payments_back(outcome);
            } else {
                thread::sleep(TURN_OF_THE_READERS);
            }
        }
    }

    /// Whether some of the last run are still on their way back.
    #[must_use]
    pub fn is_bringing_payments_back(&self) -> bool {
        self.payments_back.is_some()
    }

    /// Tells the payments that come back what came to the loop in this turn.
    pub fn note_turn(&mut self, turn: LoopTurn) {
        if let Some(payments_back) = &mut self.payments_back {
            payments_back.turn = turn;
        }
    }

    pub(super) fn end_payments_back(&mut self, outcome: MempoolLoadOutcome) {
        self.payments_back = None;
        self.note_load_tried(outcome);
        self.shared.settle_last_run();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{LONGEST_KEPT_AWAY, LastRunMarks, LoopTurn, PaymentsBack};
    use crate::clock::Instant;

    /// Some that were read and are still to be judged, the last turn with them `ago`.
    fn waiting_since(ago: Duration, turn: LoopTurn) -> PaymentsBack {
        PaymentsBack {
            path: std::path::PathBuf::new(),
            marks: LastRunMarks::InTheMempoolFile,
            reading: None,
            transactions: Vec::new().into_iter(),
            fee_deltas: Vec::new(),
            unbroadcast: Vec::new(),
            turn,
            last_turn_at: Instant::now() - ago,
            load: super::MempoolLoad::default(),
        }
    }

    #[test]
    fn passing_some_come_back_in_a_turn_where_nothing_came() {
        assert!(waiting_since(Duration::ZERO, LoopTurn::Quiet).is_due());
    }

    /// Others may wait behind what came: a block, the headers of a peer.
    #[test]
    fn neutral_none_comes_back_in_a_turn_where_something_came() {
        let mut waiting = waiting_since(Duration::ZERO, LoopTurn::Busy);
        waiting.last_turn_at = Instant::now() + Duration::from_mins(1);
        assert!(!waiting.is_due());
    }

    /// Peers that never stop talking do not keep them away for ever.
    #[test]
    fn derived_some_come_back_all_the_same_when_something_always_comes() {
        assert!(waiting_since(LONGEST_KEPT_AWAY, LoopTurn::Busy).is_due());
    }
}
