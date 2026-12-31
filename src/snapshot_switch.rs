//! A snapshot loaded while the node runs, `loadtxoutset`. The command loads it in a folder of its own, on its own thread, while the node goes on. The
//! node then leaves its peers and closes its files, the coins of the snapshot take the place of its own, and it starts again on them in the same program,
//! as it does on a snapshot given at its start. What passes between the command, the follower and the program is here.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_snapshot::SnapshotAnchor;
use bitcoin2050_validation::chain::ChainTip;

use crate::archive::layout::HistoryStorageFormat;
use crate::mempool_runtime::MempoolRuntime;
use crate::sync::{NetworkActivity, Persistence};

mod change;
mod loading;

pub use change::{EndedSession, NotChanged, change_places};
pub use loading::{LoadingRefusal, load_beside, load_beside_until_stop};

/// How often who waits for the coins to be loaded, or for the change, looks whether the node stops.
const LOOK_INTERVAL: Duration = Duration::from_millis(200);

/// Where the node keeps what a snapshot takes the place of.
#[derive(Debug, Clone)]
pub struct SwitchPlace {
    pub persistence: Persistence,
    /// How its blocks are written.
    pub blocks: HistoryStorageFormat,
    /// A snapshot that the operator of a chain for tests vouches for, beside those that the node knows.
    pub trusted: Option<SnapshotAnchor>,
}

/// What the program is asked to start again on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AskedSwitch {
    /// The block after which the coins of the snapshot are those of the chain.
    pub base: ChainTip,
    /// Whether the node was calling others: it goes on as it was.
    pub activity: NetworkActivity,
}

/// Where the node is between two of its sessions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SessionChange {
    /// Nowhere: one runs, and goes on.
    #[default]
    NoChange,
    /// The one that runs is asked to end, or has ended.
    Asked(AskedSwitch),
    /// The files are ready for the next one, which takes no request yet.
    Opening,
}

/// What passes from one to the other.
#[derive(Debug, Default)]
struct Passed {
    /// Told by a program that knows how to start again.
    place: Option<SwitchPlace>,
    is_loading: bool,
    change: SessionChange,
    ended: Option<Result<(), String>>,
    /// The mempool of the session that ends, for the next one.
    mempool: Option<Box<MempoolRuntime>>,
}

/// The way from the command to the program, and back.
#[derive(Debug, Clone, Default)]
pub struct SnapshotSwitch {
    passed: Arc<Mutex<Passed>>,
    changed: Arc<Condvar>,
}

/// One snapshot at a time: the way is free again once this is dropped.
#[derive(Debug)]
pub struct SnapshotLoading<'switch> {
    switch: &'switch SnapshotSwitch,
}

impl Drop for SnapshotLoading<'_> {
    fn drop(&mut self) {
        let mut passed = self.switch.lock();
        passed.is_loading = false;
        passed.ended = None;
        if matches!(passed.change, SessionChange::Asked(_)) {
            passed.change = SessionChange::NoChange;
        }
    }
}

impl SnapshotSwitch {
    /// The program can start again on a snapshot, in the place of what is in `place`.
    pub fn serve(&self, place: SwitchPlace) {
        self.lock().place = Some(place);
    }

    /// The place of the chainstate; `None` in a program that cannot start again.
    #[must_use]
    pub fn place(&self) -> Option<SwitchPlace> {
        self.lock().place.clone()
    }

    /// The caller loads a snapshot; `None` while another does.
    #[must_use]
    pub fn start_loading(&self) -> Option<SnapshotLoading<'_>> {
        let mut passed = self.lock();
        if passed.is_loading {
            return None;
        }
        passed.is_loading = true;
        Some(SnapshotLoading { switch: self })
    }

    /// What the node is asked to leave its chain for.
    #[must_use]
    pub fn asked(&self) -> Option<AskedSwitch> {
        match self.lock().change {
            SessionChange::Asked(asked) => Some(asked),
            SessionChange::NoChange | SessionChange::Opening => None,
        }
    }

    /// Whether the node goes from one session to another: for a moment, nobody takes the requests.
    #[must_use]
    pub fn is_changing_session(&self) -> bool {
        self.lock().change != SessionChange::NoChange
    }

    /// A session takes the requests: the next one, once the files are ready for it.
    pub(crate) fn tell_requests_are_taken(&self) {
        let mut passed = self.lock();
        if passed.change == SessionChange::Opening {
            passed.change = SessionChange::NoChange;
            drop(passed);
            self.changed.notify_all();
        }
    }

    /// Keeps the mempool of the session that ends.
    pub(crate) fn keep_mempool(&self, mempool: MempoolRuntime) {
        self.lock().mempool = Some(Box::new(mempool));
    }

    /// The mempool of the session that ended, as the next one takes it.
    #[must_use]
    pub fn take_mempool(&self) -> Option<MempoolRuntime> {
        let kept = self.lock().mempool.take();
        kept.map(|mempool| mempool.for_another_session())
    }

    /// Tells the command that the change is made, or why it is not. The next session is about to open.
    pub fn tell_end(&self, ended: Result<(), String>) {
        let mut passed = self.lock();
        passed.change = SessionChange::Opening;
        passed.ended = Some(ended);
        drop(passed);
        self.changed.notify_all();
    }

    fn lock(&self) -> MutexGuard<'_, Passed> {
        // Each change is made of whole values.
        self.passed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl SnapshotLoading<'_> {
    /// Writes what the node is to leave for: the caller then tells it to, and waits.
    pub fn ask(&self, asked: AskedSwitch) {
        self.switch.lock().change = SessionChange::Asked(asked);
    }

    /// Waits until the program has made the change, or says why it has not, and until the next session takes the requests: whoever is answered may ask
    /// for something else at once. That session may have days of blocks to catch up with, and is waited for no further. `None` once `is_stopping` says that
    /// the node stops, unless it stops because of the change.
    #[must_use]
    pub fn wait_for_the_end(&self, is_stopping: &dyn Fn() -> bool) -> Option<Result<(), String>> {
        let mut passed = self.switch.lock();
        loop {
            let is_next_open = passed.change == SessionChange::NoChange;
            if is_next_open && let Some(ended) = passed.ended.take() {
                return Some(ended);
            }
            if is_stopping() {
                return passed.ended.take().filter(Result::is_err);
            }
            let waited = self.switch.changed.wait_timeout(passed, LOOK_INTERVAL);
            passed = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

#[cfg(test)]
#[path = "snapshot_switch/session_change_tests.rs"]
mod session_change_tests;
