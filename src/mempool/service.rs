//! How the rest of the node reaches the mempool.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
};
use std::time::Duration;

use bitcoin2050_primitives::{OutPoint, Txid, Wtxid};

use super::accept::{AcceptArguments, AcceptContext, AcceptFailure, Accepted, Rejection};
use super::entry::MempoolEntry;
use super::fee_rate::FeeRate;
use super::package::{PackageResult, PackageTransaction};
use super::persistence::{
    PersistenceError, StoredMempool, StoredTransaction, contents_of, write_mempool_file_as,
};
use super::policy::dust_output_count;
use super::restoring::{MempoolLoad, RestoreRules, add_priority, restore};
use super::room::{READERS_AWAITED_AFTER, ROOM_ASKED_AFTER, ReadingInRoom, Room, TemplateInRoom};
use super::{Mempool, MempoolFault};
use crate::clock::Instant;
use crate::services::requests::{LocalRequest, LocalRequests};

/// The mempool, shared: many readers, the node's loop the only writer.
#[derive(Debug, Clone)]
pub struct SharedMempool {
    inner: Arc<RwLock<Mempool>>,
    /// Closed while a new block is told, before it has left the mempool: whoever reads both the tip and the mempool goes
    /// through here first, whoever makes the template on that very block does not.
    gate: Arc<RwLock<()>>,
    /// The mempool's update counter as it stood after the last change, for who only watches it: read without
    /// waiting for a change under way.
    updates: Arc<AtomicU64>,
    /// How many transactions the change under way will leave, when it was told: a pool asks at each block, and does not
    /// wait for the block to have left the mempool.
    count_to_come: Arc<Mutex<Option<usize>>>,
    /// What those who read leave to the node's loop.
    room: Arc<Room>,
    /// Whether the payments that the last run left are still to come back.
    is_last_run_awaited: Arc<AtomicBool>,
    /// Held by whoever writes the file of the payments: it goes through one name before it takes its own.
    file_turn: Arc<Mutex<()>>,
}

/// The mempool, read to make a template.
#[derive(Debug)]
pub struct TemplateReading<'mempool> {
    held: RwLockReadGuard<'mempool, Mempool>,
    /// After what it holds, in this order: the loop it wakes finds the mempool free.
    _in_room: TemplateInRoom<'mempool>,
}

impl Deref for TemplateReading<'_> {
    type Target = Mempool;

    fn deref(&self) -> &Mempool {
        &self.held
    }
}

/// The mempool, read: it is that of the tip told.
#[derive(Debug)]
pub struct MempoolReading<'mempool> {
    held: RwLockReadGuard<'mempool, Mempool>,
    _gate: RwLockReadGuard<'mempool, ()>,
    /// After what it holds, in this order: the loop it wakes finds the mempool free.
    _in_room: ReadingInRoom<'mempool>,
}

impl Deref for MempoolReading<'_> {
    type Target = Mempool;

    fn deref(&self) -> &Mempool {
        &self.held
    }
}

/// The mempool lent to who chooses the transactions of a template beside the node's loop: it is that of the tip told, and
/// the loop puts off for a moment what would change it ([`SharedMempool::write_unless_read`]).
#[derive(Debug)]
pub struct LentMempool<'mempool> {
    /// Before what it holds, in this order: the loop that is woken finds the gate open.
    gate: Option<RwLockReadGuard<'mempool, ()>>,
    held: TemplateReading<'mempool>,
}

impl LentMempool<'_> {
    /// A block may be told from now on, though it has still to leave this mempool: whoever needed both read the tip.
    pub fn let_the_tip_move(&mut self) {
        self.gate = None;
    }
}

impl Deref for LentMempool<'_> {
    type Target = Mempool;

    fn deref(&self) -> &Mempool {
        &self.held
    }
}

/// The mempool closed to its readers, but for who makes a template ([`SharedMempool::read_for_a_template`]).
#[derive(Debug)]
pub struct ClosedMempool<'mempool> {
    gate: RwLockWriteGuard<'mempool, ()>,
    shared: &'mempool SharedMempool,
}

impl<'mempool> ClosedMempool<'mempool> {
    /// Holds the mempool for a change, once the last template is made.
    #[must_use]
    pub fn change(self) -> MempoolChange<'mempool> {
        let asked_at = Instant::now();
        let held = self.shared.inner.write();
        log_wait("a template to give it back", asked_at.elapsed());
        MempoolChange {
            held: held.unwrap_or_else(PoisonError::into_inner),
            shared: self.shared,
            _gate: self.gate,
        }
    }
}

/// The mempool held for a change; its update counter is told when the change ends.
pub struct MempoolChange<'mempool> {
    held: RwLockWriteGuard<'mempool, Mempool>,
    shared: &'mempool SharedMempool,
    _gate: RwLockWriteGuard<'mempool, ()>,
}

impl Deref for MempoolChange<'_> {
    type Target = Mempool;

    fn deref(&self) -> &Mempool {
        &self.held
    }
}

impl DerefMut for MempoolChange<'_> {
    fn deref_mut(&mut self) -> &mut Mempool {
        &mut self.held
    }
}

impl Drop for MempoolChange<'_> {
    fn drop(&mut self) {
        let updates = self.held.transactions_updated();
        self.shared.updates.store(updates, Ordering::Release);
        *self.shared.lock_count_to_come() = None;
    }
}

impl SharedMempool {
    /// Shares `mempool`.
    #[must_use]
    pub fn new(mempool: Mempool) -> SharedMempool {
        SharedMempool {
            updates: Arc::new(AtomicU64::new(mempool.transactions_updated())),
            count_to_come: Arc::default(),
            inner: Arc::new(RwLock::new(mempool)),
            gate: Arc::default(),
            room: Arc::default(),
            is_last_run_awaited: Arc::default(),
            file_turn: Arc::default(),
        }
    }

    /// The payments that the last run left come back later: until then the mempool says that it is not loaded, and is not
    /// written over them.
    pub(crate) fn await_last_run(&self) {
        self.is_last_run_awaited.store(true, Ordering::Release);
    }

    /// They are back, or will never be.
    pub(crate) fn settle_last_run(&self) {
        self.is_last_run_awaited.store(false, Ordering::Release);
    }

    /// Whether they are still to come back.
    #[must_use]
    pub fn is_last_run_awaited(&self) -> bool {
        self.is_last_run_awaited.load(Ordering::Acquire)
    }

    /// Writes the payments to the file at `path`, after whoever is writing it. The mempool is held while they are listed, not while the disk takes them.
    ///
    /// # Errors
    ///
    /// [`PersistenceError`].
    pub fn write_file(&self, path: &Path) -> Result<(), PersistenceError> {
        let _turn = self
            .file_turn
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (contents, form) = {
            let mempool = self.read();
            (contents_of(&mempool), mempool.options().file_form)
        };
        write_mempool_file_as(form, &contents, path)
    }

    /// The mempool's update counter after its last change.
    #[must_use]
    pub fn transactions_updated(&self) -> u64 {
        self.updates.load(Ordering::Acquire)
    }

    /// Tells what the change under way will end with, the update counter and how many transactions, for who asks
    /// meanwhile.
    pub(crate) fn foretell(&self, updates: u64, transaction_count: usize) {
        self.updates.store(updates, Ordering::Release);
        *self.lock_count_to_come() = Some(transaction_count);
    }

    /// How many transactions it holds, or will hold once the change under way ends, when that was foretold.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        let to_come = *self.lock_count_to_come();
        to_come.unwrap_or_else(|| self.read().len())
    }

    fn lock_count_to_come(&self) -> MutexGuard<'_, Option<usize>> {
        self.count_to_come
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the mempool. A lock poisoned by a writer that panicked still holds a whole mempool:
    /// every change is made before the indexes are touched.
    pub fn read(&self) -> MempoolReading<'_> {
        let gate = self.enter();
        MempoolReading {
            held: self.inner.read().unwrap_or_else(PoisonError::into_inner),
            _gate: gate,
            _in_room: ReadingInRoom(&self.room),
        }
    }

    /// Through the gate, after the loop if it waits at it.
    fn enter(&self) -> RwLockReadGuard<'_, ()> {
        self.room.wait_at_the_entry();
        self.gate.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes the gate once those who went through it are gone; nobody passes the loop meanwhile.
    fn close_the_gate(&self) -> RwLockWriteGuard<'_, ()> {
        let _closed_entry = self.room.close_the_entry();
        self.gate.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the mempool from the node's loop, which alone changes it: it has nobody to wait for, and nobody to wake.
    pub(crate) fn read_in_a_turn(&self) -> RwLockReadGuard<'_, Mempool> {
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the mempool to make the template on a block that has still to leave it: the block may be told meanwhile. At once,
    /// even when the loop asked for room: it started the template itself, and checks the block beside it.
    pub fn read_for_a_template(&self) -> TemplateReading<'_> {
        let in_room = self.room.start_a_template();
        TemplateReading {
            held: self.inner.read().unwrap_or_else(PoisonError::into_inner),
            _in_room: in_room,
        }
    }

    /// Lends the mempool, that of the tip told, to who chooses the transactions of a template.
    #[must_use]
    pub fn lend(&self) -> LentMempool<'_> {
        // Before the gate, which would keep the loop out.
        self.room.let_the_loop_through();
        let in_room = self.room.start_a_template();
        let gate = self.enter();
        LentMempool {
            gate: Some(gate),
            held: TemplateReading {
                held: self.inner.read().unwrap_or_else(PoisonError::into_inner),
                _in_room: in_room,
            },
        }
    }

    /// Closes the mempool to its readers, once those of now are done.
    #[must_use]
    pub fn close(&self) -> ClosedMempool<'_> {
        // The loop may now wait for a template, which must not wait for the loop.
        self.room.withdraw();
        let asked_at = Instant::now();
        let gate = self.close_the_gate();
        log_wait("its readers to leave", asked_at.elapsed());
        ClosedMempool { gate, shared: self }
    }

    /// Changes the mempool: for the node's loop only, where it has nothing else to do but to wait for those who read. Its
    /// turns go through [`SharedMempool::write_unless_read`].
    #[must_use]
    pub fn write(&self) -> MempoolChange<'_> {
        self.ask_for_room();
        let change = self.write_after_the_readers();
        self.room.withdraw();
        change
    }

    /// No template starts from now on, until the loop has changed the mempool or closes it.
    pub(crate) fn ask_for_room(&self) {
        self.room.ask();
    }

    /// Changes the mempool without waiting: `None` while somebody reads it, and the loop is then woken once they are done.
    /// `put_off_for` is how long the change has been put off already: too long, and whoever reads next lets it through, a
    /// template by waiting for it, the others because the loop then waits for them.
    pub(crate) fn write_unless_read(&self, put_off_for: Duration) -> Option<MempoolChange<'_>> {
        // Before looking: whoever ends reading just after must know that somebody waits.
        self.room.note_changes_put_off(true);
        let change = self.try_write().or_else(|| {
            if put_off_for >= ROOM_ASKED_AFTER {
                self.room.ask();
            }
            let may_wait =
                put_off_for >= READERS_AWAITED_AFTER && !self.room.is_a_template_being_made();
            may_wait.then(|| self.write_after_the_readers())
        })?;
        self.room.note_changes_put_off(false);
        self.room.withdraw();
        Some(change)
    }

    /// Room stays asked for meanwhile: no template starts.
    fn write_after_the_readers(&self) -> MempoolChange<'_> {
        let asked_at = Instant::now();
        let gate = self.close_the_gate();
        let held = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        log_wait("everybody to give it back", asked_at.elapsed());
        MempoolChange {
            held,
            shared: self,
            _gate: gate,
        }
    }

    fn try_write(&self) -> Option<MempoolChange<'_>> {
        let gate = unless_held(self.gate.try_write())?;
        let held = unless_held(self.inner.try_write())?;
        Some(MempoolChange {
            held,
            shared: self,
            _gate: gate,
        })
    }
}

/// A wait of the node's loop worth a line: a block found meanwhile waits as long.
const LONG_WAIT: Duration = Duration::from_millis(1);

/// The line of a loop that waited `waited` for the mempool, and `for_whom`; `None` for a wait too short to matter.
fn wait_text(for_whom: &str, waited: Duration) -> Option<String> {
    (waited > LONG_WAIT).then(|| {
        let waited_ms = waited.as_secs_f64() * 1_000.0;
        format!("The mempool was waited for {waited_ms:.1}ms: for {for_whom}")
    })
}

fn log_wait(for_whom: &str, waited: Duration) {
    if let Some(text) = wait_text(for_whom, waited) {
        crate::log_info!("{text}");
    }
}

/// What was asked for without waiting; `None` when somebody else holds it. A lock poisoned by who panicked is taken as any
/// other ([`SharedMempool::read`]).
fn unless_held<Guard>(taken: Result<Guard, TryLockError<Guard>>) -> Option<Guard> {
    match taken {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// How many transactions of a file are judged in one go.
pub const RESTORED_AT_ONCE: usize = 100;

/// What the peers' side reads of the mempool: a transaction by either id, and the spender of an
/// outpoint.
pub trait TransactionLookup: Send + Sync {
    /// The held transaction `txid`.
    fn transaction_by_txid(&self, txid: &Txid) -> Option<Arc<MempoolEntry>>;

    /// The held transaction `wtxid`.
    fn transaction_by_wtxid(&self, wtxid: &Wtxid) -> Option<Arc<MempoolEntry>>;

    /// The held transaction spending `outpoint`, if any.
    fn spender_of(&self, outpoint: &OutPoint) -> Option<Txid>;
}

impl TransactionLookup for SharedMempool {
    fn transaction_by_txid(&self, txid: &Txid) -> Option<Arc<MempoolEntry>> {
        self.read().entry(txid).cloned()
    }

    fn transaction_by_wtxid(&self, wtxid: &Wtxid) -> Option<Arc<MempoolEntry>> {
        self.read().entry_by_wtxid(wtxid).cloned()
    }

    fn spender_of(&self, outpoint: &OutPoint) -> Option<Txid> {
        self.read().spender_of(outpoint)
    }
}

/// What `sendrawtransaction` asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastOutcome {
    /// Accepted, or already held: announced to every peer.
    Accepted {
        txid: Txid,
        /// The wtxid announced: the held one's, when another witness was held.
        wtxid: Wtxid,
    },
    /// An output of it is already a coin: confirmed.
    AlreadyInUtxoSet,
    /// Its fee is above the caller's maximum.
    MaxFeeExceeded,
    /// Refused, with the reason.
    Rejected(Rejection),
}

/// What `testmempoolaccept` asks: one transaction alone, or several as a package.
#[derive(Debug, Clone)]
pub enum TestAcceptOutcome {
    /// One transaction.
    Single(Result<Accepted, Rejection>),
    /// Several.
    Package(PackageResult),
}

/// To whom a transaction the mempool takes is announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Announcement {
    ToEveryPeer,
    ToNobody,
    /// It is not even kept: the caller has it carried without saying where it comes from ([`crate::private_broadcast`]).
    InPrivate,
}

/// A request for the node's loop.
#[derive(Debug)]
pub enum MempoolRequest {
    /// `sendrawtransaction`, and a wallet's payments given again.
    Broadcast {
        transaction: PackageTransaction,
        /// The most it may pay, absolute, `None` for no maximum.
        max_fee_sats: Option<i64>,
        /// To whom it is announced once taken.
        announcement: Announcement,
        /// Where the answer goes.
        reply: Sender<Result<BroadcastOutcome, MempoolFault>>,
    },
    /// `testmempoolaccept`.
    TestAccept {
        /// The transactions, one or a package.
        transactions: Vec<PackageTransaction>,
        /// Where the answer goes.
        reply: Sender<Result<TestAcceptOutcome, MempoolFault>>,
    },
    /// `prioritisetransaction`.
    Prioritise {
        txid: Txid,
        fee_delta_sats: i64,
        /// Whether it was done.
        reply: Sender<Result<(), PriorityRefusal>>,
    },
    /// Some transactions of a file (`importmempool`).
    Restore {
        transactions: Vec<StoredTransaction>,
        rules: RestoreRules,
        reply: Sender<MempoolLoad>,
    },
    /// What a file says of transactions that it does not hold, or of all of them.
    RestoreMarks {
        fee_deltas: Vec<(Txid, i64)>,
        /// Those to announce until a peer asks for them.
        unbroadcast: Vec<Txid>,
        rules: RestoreRules,
        reply: Sender<()>,
    },
    /// `submitpackage`.
    SubmitPackage {
        /// A child with its parents.
        transactions: Vec<PackageTransaction>,
        /// The highest fee rate any of them may pay.
        max_fee_rate: Option<FeeRate>,
        /// Where the answer goes.
        reply: Sender<Result<PackageResult, MempoolFault>>,
    },
}

/// Why the fee of a transaction is not changed by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriorityRefusal {
    /// It has an output too small to be spent.
    HasDust,
    Fault(MempoolFault),
}

/// Why a request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    /// The node's loop is gone.
    NodeStopped,
    /// No answer within the time given.
    TimedOut,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceError::NodeStopped => formatter.write_str("the node has stopped"),
            ServiceError::TimedOut => formatter.write_str("the node did not answer in time"),
        }
    }
}

impl std::error::Error for ServiceError {}

/// What the node's loop must do after a request: announce these transactions to its peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestEffects {
    /// The wtxids to announce.
    pub to_announce: Vec<Wtxid>,
}

/// The sending side of the requests, the shared mempool for reading, and the way to wake the node's
/// loop once a request is sent.
#[derive(Debug, Clone)]
pub struct MempoolClient {
    requests: Sender<MempoolRequest>,
    shared: SharedMempool,
    loop_waker: Option<LocalRequests>,
}

/// A client for `shared`, and the receiving end the node's loop drains.
#[must_use]
pub fn mempool_channel(shared: SharedMempool) -> (MempoolClient, Receiver<MempoolRequest>) {
    let (requests, receiver) = mpsc::channel();
    let client = MempoolClient {
        requests,
        shared,
        loop_waker: None,
    };
    (client, receiver)
}

impl MempoolClient {
    /// Wakes the node's loop through `local_requests` after each request, so that it is served at
    /// once (`LocalRequest::MempoolRequestWaiting`) instead of at the end of the loop's wait for
    /// events, up to 100 ms on an idle node.
    #[must_use]
    pub fn waking(self, local_requests: LocalRequests) -> MempoolClient {
        self.shared.room.wake_through(local_requests.clone());
        MempoolClient {
            loop_waker: Some(local_requests),
            ..self
        }
    }

    /// Whether the node's loop answers requests now: not before it follows the chain.
    #[must_use]
    pub fn is_served(&self) -> bool {
        self.loop_waker
            .as_ref()
            .is_some_and(LocalRequests::is_following)
    }

    /// The same, once the payments that the last run left are back, or will never be. Before, the mempool says nothing of a payment that it does not have.
    #[must_use]
    pub fn is_served_with_the_last_run(&self) -> bool {
        self.is_served() && !self.shared.is_last_run_awaited()
    }

    /// Whether the payments that the last run left are back in the mempool, or will never be. Without a loop, nobody else would bring them back.
    #[must_use]
    pub fn is_loaded(&self) -> bool {
        let has_no_loop = self.loop_waker.is_none();
        self.is_served_with_the_last_run() || (has_no_loop && !self.shared.is_last_run_awaited())
    }

    /// The mempool, for reading.
    #[must_use]
    pub fn shared(&self) -> &SharedMempool {
        &self.shared
    }

    /// `sendrawtransaction`: waits at most `timeout` for the answer.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer.
    pub fn broadcast(
        &self,
        transaction: PackageTransaction,
        max_fee_sats: Option<i64>,
        timeout: Duration,
    ) -> Result<Result<BroadcastOutcome, MempoolFault>, ServiceError> {
        self.submit(
            transaction,
            max_fee_sats,
            Announcement::ToEveryPeer,
            timeout,
        )
    }

    /// `transaction` given to the mempool, and announced as `announcement` says; waits at most
    /// `timeout` for the answer.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer.
    pub fn submit(
        &self,
        transaction: PackageTransaction,
        max_fee_sats: Option<i64>,
        announcement: Announcement,
        timeout: Duration,
    ) -> Result<Result<BroadcastOutcome, MempoolFault>, ServiceError> {
        self.start_submission(transaction, max_fee_sats, announcement)?
            .wait(timeout)
    }

    /// [`MempoolClient::submit`] without waiting: for a caller that may have to leave before the
    /// answer.
    ///
    /// # Errors
    ///
    /// [`ServiceError::NodeStopped`].
    pub fn start_submission(
        &self,
        transaction: PackageTransaction,
        max_fee_sats: Option<i64>,
        announcement: Announcement,
    ) -> Result<PendingSubmission, ServiceError> {
        let (reply, answer) = mpsc::channel();
        let request = MempoolRequest::Broadcast {
            transaction,
            max_fee_sats,
            announcement,
            reply,
        };
        self.requests
            .send(request)
            .map_err(|_closed| ServiceError::NodeStopped)?;
        self.wake_loop();
        Ok(PendingSubmission { answer })
    }

    /// `testmempoolaccept`.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer.
    pub fn test_accept(
        &self,
        transactions: Vec<PackageTransaction>,
        timeout: Duration,
    ) -> Result<Result<TestAcceptOutcome, MempoolFault>, ServiceError> {
        let (reply, answer) = mpsc::channel();
        let request = MempoolRequest::TestAccept {
            transactions,
            reply,
        };
        self.ask(request, &answer, timeout)
    }

    /// `submitpackage`.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer.
    pub fn submit_package(
        &self,
        transactions: Vec<PackageTransaction>,
        max_fee_rate: Option<FeeRate>,
        timeout: Duration,
    ) -> Result<Result<PackageResult, MempoolFault>, ServiceError> {
        let (reply, answer) = mpsc::channel();
        let request = MempoolRequest::SubmitPackage {
            transactions,
            max_fee_rate,
            reply,
        };
        self.ask(request, &answer, timeout)
    }

    /// `prioritisetransaction`.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer.
    pub fn prioritise(
        &self,
        txid: Txid,
        fee_delta_sats: i64,
        timeout: Duration,
    ) -> Result<Result<(), PriorityRefusal>, ServiceError> {
        let (reply, answer) = mpsc::channel();
        let request = MempoolRequest::Prioritise {
            txid,
            fee_delta_sats,
            reply,
        };
        self.ask(request, &answer, timeout)
    }

    /// Takes in what a file holds, a few transactions at a time: the node does the rest of its work in
    /// between.
    ///
    /// # Errors
    ///
    /// [`ServiceError`] when the loop does not answer; what was taken in stays.
    pub fn restore(
        &self,
        stored: StoredMempool,
        rules: RestoreRules,
        timeout: Duration,
    ) -> Result<MempoolLoad, ServiceError> {
        let mut load = MempoolLoad::default();
        let mut transactions = stored.transactions.into_iter().peekable();
        while transactions.peek().is_some() {
            let (reply, answer) = mpsc::channel();
            let request = MempoolRequest::Restore {
                transactions: transactions.by_ref().take(RESTORED_AT_ONCE).collect(),
                rules,
                reply,
            };
            load = load.and(self.ask(request, &answer, timeout)?);
        }
        let (reply, answer) = mpsc::channel();
        let request = MempoolRequest::RestoreMarks {
            fee_deltas: stored.fee_deltas,
            unbroadcast: stored.unbroadcast,
            rules,
            reply,
        };
        self.ask(request, &answer, timeout)?;
        Ok(load)
    }

    /// Wakes the loop, when the client knows the way: the request just sent is already on its
    /// channel when the loop takes the wake.
    fn wake_loop(&self) {
        let Some(local_requests) = &self.loop_waker else {
            return;
        };
        // No follower yet (the initial sync) or any more: the request waits on its channel for the
        // follower's first turn, or its caller times out, as without a waker.
        local_requests
            .send(LocalRequest::MempoolRequestWaiting)
            .ok();
    }

    fn ask<Answer>(
        &self,
        request: MempoolRequest,
        answer: &Receiver<Answer>,
        timeout: Duration,
    ) -> Result<Answer, ServiceError> {
        self.requests
            .send(request)
            .map_err(|_closed| ServiceError::NodeStopped)?;
        self.wake_loop();
        answer.recv_timeout(timeout).map_err(ServiceError::from)
    }
}

impl From<RecvTimeoutError> for ServiceError {
    fn from(error: RecvTimeoutError) -> ServiceError {
        match error {
            RecvTimeoutError::Timeout => ServiceError::TimedOut,
            RecvTimeoutError::Disconnected => ServiceError::NodeStopped,
        }
    }
}

/// A transaction given to the mempool, whose answer has not come yet.
#[derive(Debug)]
pub struct PendingSubmission {
    answer: Receiver<Result<BroadcastOutcome, MempoolFault>>,
}

impl PendingSubmission {
    /// Waits at most `timeout`; it may be called again after [`ServiceError::TimedOut`].
    ///
    /// # Errors
    ///
    /// [`ServiceError`].
    pub fn wait(
        &self,
        timeout: Duration,
    ) -> Result<Result<BroadcastOutcome, MempoolFault>, ServiceError> {
        self.answer
            .recv_timeout(timeout)
            .map_err(ServiceError::from)
    }
}

/// Answers one request against `mempool`; returns what the loop must announce. A caller gone before
/// its answer changes nothing.
pub fn serve_request(
    mempool: &mut Mempool,
    request: MempoolRequest,
    context: AcceptContext<'_>,
) -> RequestEffects {
    let mut effects = RequestEffects::default();
    match request {
        MempoolRequest::Broadcast {
            transaction,
            max_fee_sats,
            announcement,
            reply,
        } => {
            let outcome = broadcast(mempool, transaction, max_fee_sats, announcement, context);
            if announcement == Announcement::ToEveryPeer {
                effects.to_announce.extend(accepted_wtxid(&outcome));
            }
            // The caller may have given up waiting: then nobody needs the answer.
            reply.send(outcome).ok();
        }
        MempoolRequest::TestAccept {
            transactions,
            reply,
        } => {
            reply
                .send(test_accept(mempool, &transactions, context))
                .ok();
        }
        MempoolRequest::Prioritise {
            txid,
            fee_delta_sats,
            reply,
        } => {
            reply.send(prioritise(mempool, txid, fee_delta_sats)).ok();
        }
        MempoolRequest::Restore {
            transactions,
            rules,
            reply,
        } => {
            let outcome = restore(mempool, transactions, rules, context);
            reply.send(outcome).ok();
        }
        MempoolRequest::RestoreMarks {
            fee_deltas,
            unbroadcast,
            rules,
            reply,
        } => {
            restore_marks(mempool, fee_deltas, unbroadcast, rules);
            reply.send(()).ok();
        }
        MempoolRequest::SubmitPackage {
            transactions,
            max_fee_rate,
            reply,
        } => {
            let outcome = mempool.accept_package(&transactions, context, max_fee_rate);
            let accepted = outcome.iter().flat_map(accepted_wtxids);
            effects.to_announce.extend(accepted);
            reply.send(outcome).ok();
        }
    }
    effects
}

/// The payment that `outcome` says is in the mempool from now on.
fn accepted_wtxid(outcome: &Result<BroadcastOutcome, MempoolFault>) -> Option<Wtxid> {
    match outcome {
        Ok(BroadcastOutcome::Accepted { wtxid, .. }) => Some(*wtxid),
        Ok(_) | Err(_) => None,
    }
}

/// The marks of a file: what the miner added to the fees, and the payments no peer has asked for yet.
fn restore_marks(
    mempool: &mut Mempool,
    fee_deltas: Vec<(Txid, i64)>,
    unbroadcast: Vec<Txid>,
    rules: RestoreRules,
) {
    for (txid, fee_delta_sats) in fee_deltas {
        add_priority(mempool, txid, fee_delta_sats, rules);
    }
    for txid in unbroadcast {
        mempool.add_unbroadcast(txid);
    }
}

/// A payment with an output too small to be spent enters without any fee, so that its child pays for
/// both: a fee added by hand would let it in alone.
fn prioritise(
    mempool: &mut Mempool,
    txid: Txid,
    fee_delta_sats: i64,
) -> Result<(), PriorityRefusal> {
    let options = mempool.options();
    let dust_rate = options.dust_relay_fee_rate;
    let is_judged = options.requires_standard();
    let has_dust = mempool
        .entry(&txid)
        .is_some_and(|entry| dust_output_count(&entry.transaction, dust_rate) > 0);
    if is_judged && has_dust {
        return Err(PriorityRefusal::HasDust);
    }
    mempool
        .prioritise(txid, fee_delta_sats)
        .map_err(PriorityRefusal::Fault)
}

/// Keeps `transaction` if the mempool takes it, or only judges it when somebody else carries it.
///
/// One that the peers are told of is told again until one of them asks for it. A wallet gives its payments back to a node that starts without telling
/// anybody: marked too, they alone would be told again, and every peer would learn that they were made here.
fn broadcast(
    mempool: &mut Mempool,
    transaction: PackageTransaction,
    max_fee_sats: Option<i64>,
    announcement: Announcement,
    context: AcceptContext<'_>,
) -> Result<BroadcastOutcome, MempoolFault> {
    let identifiers = transaction.transaction.identifiers();
    let output_count = u32::try_from(transaction.transaction.outputs.len()).unwrap_or(u32::MAX);
    for output_index in 0..output_count {
        let outpoint = OutPoint {
            txid: identifiers.txid,
            output_index,
        };
        if context.chain.coin(&outpoint).is_some() {
            return Ok(BroadcastOutcome::AlreadyInUtxoSet);
        }
    }
    if let Some(held) = mempool.entry(&identifiers.txid) {
        return Ok(BroadcastOutcome::Accepted {
            txid: identifiers.txid,
            wtxid: held.wtxid,
        });
    }
    let maximum_sats = max_fee_sats.filter(|maximum| *maximum > 0);
    let is_only_judged = announcement == Announcement::InPrivate;
    if maximum_sats.is_some() || is_only_judged {
        let arguments = AcceptArguments::test_only(context.now_seconds);
        let tested = mempool.accept_transaction(
            transaction.transaction.clone(),
            transaction.raw_bytes.clone(),
            context,
            &arguments,
        );
        match tested {
            Ok(accepted) if maximum_sats.is_some_and(|maximum| accepted.fee_sats > maximum) => {
                return Ok(BroadcastOutcome::MaxFeeExceeded);
            }
            Ok(accepted) if is_only_judged => {
                return Ok(BroadcastOutcome::Accepted {
                    txid: accepted.txid,
                    wtxid: accepted.wtxid,
                });
            }
            Ok(_) => {}
            Err(failure) => return outcome_of_failure(failure),
        }
    }
    let arguments = AcceptArguments::single(context.now_seconds);
    match mempool.accept_transaction(
        transaction.transaction,
        transaction.raw_bytes,
        context,
        &arguments,
    ) {
        Ok(accepted) => {
            if announcement == Announcement::ToEveryPeer {
                mempool.add_unbroadcast(accepted.txid);
            }
            Ok(BroadcastOutcome::Accepted {
                txid: accepted.txid,
                wtxid: accepted.wtxid,
            })
        }
        Err(failure) => outcome_of_failure(failure),
    }
}

fn outcome_of_failure(failure: AcceptFailure) -> Result<BroadcastOutcome, MempoolFault> {
    match failure {
        AcceptFailure::Rejected(rejection) => Ok(BroadcastOutcome::Rejected(rejection)),
        AcceptFailure::Fault(fault) => Err(fault),
    }
}

/// `testmempoolaccept`: one transaction, several.
fn test_accept(
    mempool: &mut Mempool,
    transactions: &[PackageTransaction],
    context: AcceptContext<'_>,
) -> Result<TestAcceptOutcome, MempoolFault> {
    let [single] = transactions else {
        let package_result = mempool.test_accept_package(transactions, context)?;
        return Ok(TestAcceptOutcome::Package(package_result));
    };
    let arguments = AcceptArguments::test_only(context.now_seconds);
    let outcome = mempool.accept_transaction(
        single.transaction.clone(),
        single.raw_bytes.clone(),
        context,
        &arguments,
    );
    match outcome {
        Ok(accepted) => Ok(TestAcceptOutcome::Single(Ok(accepted))),
        Err(AcceptFailure::Rejected(rejection)) => Ok(TestAcceptOutcome::Single(Err(rejection))),
        Err(AcceptFailure::Fault(fault)) => Err(fault),
    }
}

/// The wtxids a package result accepted.
fn accepted_wtxids(result: &PackageResult) -> Vec<Wtxid> {
    let mut wtxids = Vec::new();
    for (wtxid, transaction_result) in &result.results {
        if matches!(
            transaction_result,
            super::package::PackageTransactionResult::Accepted(_)
        ) {
            wtxids.push(*wtxid);
        }
    }
    wtxids.sort_unstable();
    wtxids
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Receiver};
    use std::thread;
    use std::time::Duration;

    use super::{BroadcastOutcome, MempoolRequest, ServiceError, SharedMempool, mempool_channel};
    use super::{LONG_WAIT, ROOM_ASKED_AFTER, wait_text};
    use crate::mempool::Mempool;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::package::PackageTransaction;
    use crate::peer_pool::PeerEvent;
    use crate::services::requests::{LocalRequest, LocalRequests};
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, bytes_of, confirmed_outpoint, spending,
    };

    /// Long enough for any loaded machine.
    const ANSWER_WAIT: Duration = Duration::from_secs(30);
    /// What a caller waits when nobody answers.
    const SHORT_WAIT: Duration = Duration::from_millis(50);
    /// How many times a reading ends while the loop waits for it: once in a while the loop would be the first by luck.
    const READINGS_ENDED_BESIDE_THE_LOOP: usize = 5;

    fn shared_mempool() -> SharedMempool {
        SharedMempool::new(Mempool::new(MempoolOptions::default()))
    }

    /// What somebody who asks how many transactions there are is told, on a thread of its own.
    fn count_asked_beside(shared: &SharedMempool) -> Receiver<usize> {
        let (answer, answers) = mpsc::channel();
        let shared = shared.clone();
        thread::spawn(move || answer.send(shared.transaction_count()));
        answers
    }

    /// Whether `read` still waits for the mempool after a while, on a thread of its own.
    fn is_kept_waiting(read: impl FnOnce() + Send + 'static) -> bool {
        let (done, is_done) = mpsc::channel();
        thread::spawn(move || {
            read();
            done.send(())
        });
        is_done.recv_timeout(SHORT_WAIT).is_err()
    }

    /// Whether `read` is over in the end, on a thread of its own.
    fn is_let_through(read: impl FnOnce() + Send + 'static) -> bool {
        let (done, is_done) = mpsc::channel();
        thread::spawn(move || {
            read();
            done.send(())
        });
        is_done.recv_timeout(ANSWER_WAIT).is_ok()
    }

    /// A script that waits for the payments of the last run must not take an empty mempool for them.
    #[test]
    fn derived_the_mempool_is_not_loaded_while_the_last_run_is_awaited() {
        let shared = shared_mempool();
        let (client, _requests) = mempool_channel(shared.clone());
        assert!(client.is_loaded());

        shared.await_last_run();
        let is_loaded_meanwhile = client.is_loaded();
        shared.settle_last_run();

        assert!(!is_loaded_meanwhile);
        assert!(client.is_loaded());
    }

    /// Whoever makes a template keeps reading while the mempool is closed, and is waited for before the change alone.
    #[test]
    fn passing_the_mempool_is_closed_beside_who_makes_a_template() {
        let shared = shared_mempool();
        let (closer, reader, changer) = (shared.clone(), shared.clone(), shared.clone());

        let making = shared.read_for_a_template();
        let is_closed_beside = is_let_through(move || drop(closer.close()));
        let waits_to_change = is_kept_waiting(move || drop(changer.write()));
        let waits_to_read = is_kept_waiting(move || drop(reader.read()));
        drop(making);

        assert!(is_closed_beside);
        assert!(waits_to_change);
        // Behind the change that waits: nobody goes in before it.
        assert!(waits_to_read);
        drop(shared.read());
    }

    /// An operator finds in the log why a block was late, and nothing about the waits of every block.
    #[test]
    fn neutral_a_wait_too_short_to_matter_leaves_no_line() {
        assert_eq!(wait_text("somebody", LONG_WAIT), None);
        assert_eq!(
            wait_text("somebody", Duration::from_micros(12_340)).unwrap(),
            "The mempool was waited for 12.3ms: for somebody"
        );
    }

    /// Nobody waits for the mempool: the commands read it side by side, one that comes while another reads included.
    #[test]
    fn passing_commands_read_side_by_side_while_the_loop_does_not_wait() {
        let shared = shared_mempool();
        let reader = shared.clone();

        let first = shared.read();
        let is_reading_beside = is_let_through(move || drop(reader.read()));
        drop(first);

        assert!(is_reading_beside);
    }

    /// A command that starts another reading as soon as one is over, while the loop waits: the mempool is free for an instant between
    /// the two, and the loop, which has to wake up first, must be the one that takes it.
    #[test]
    fn breaking_a_reading_that_follows_another_at_once_does_not_pass_the_loop() {
        let wait_for_a_change = |shared: &SharedMempool| drop(shared.write());
        let wait_to_close = |shared: &SharedMempool| drop(shared.close());
        for wait in [
            wait_for_a_change as fn(&SharedMempool),
            wait_to_close as fn(&SharedMempool),
        ] {
            for _ in 0..READINGS_ENDED_BESIDE_THE_LOOP {
                assert!(is_through_before_the_next_reading(wait));
            }
        }
    }

    /// A template that starts while the loop waits to close the mempool goes after it, as a command does.
    #[test]
    fn breaking_a_template_does_not_pass_the_loop_that_waits() {
        let shared = shared_mempool();
        let borrower = shared.clone();

        let closed_entry = shared.room.close_the_entry();
        let waits_to_borrow = is_kept_waiting(move || drop(borrower.lend()));
        drop(closed_entry);

        assert!(waits_to_borrow);
    }

    /// Whether the loop, that `wait`s for the end of a reading, is through before another that starts at once.
    fn is_through_before_the_next_reading(wait: fn(&SharedMempool)) -> bool {
        let shared = shared_mempool();
        let first = shared.read();
        thread::scope(|scope| {
            scope.spawn(|| wait(&shared));
            while !shared.room.is_entry_closed() {
                thread::yield_now();
            }
            // The loop sleeps by now, as it does for most of a reading.
            thread::sleep(SHORT_WAIT);
            drop(first);
            let second = shared.read();
            let is_through = !shared.room.is_entry_closed();
            drop(second);
            is_through
        })
    }

    /// The loop is told at once that it may not change the mempool, whether a block was told since or not.
    #[test]
    fn breaking_the_loop_is_not_let_in_while_the_mempool_is_lent() {
        let shared = shared_mempool();

        let mut lent = shared.lend();
        assert!(shared.write_unless_read(Duration::ZERO).is_none());
        lent.let_the_tip_move();
        assert!(shared.write_unless_read(Duration::ZERO).is_none());
        drop(lent);

        assert!(shared.write_unless_read(Duration::ZERO).is_some());
    }

    /// The loop asked for room: who borrows lets it through first, holding nothing that it needs.
    #[test]
    fn derived_who_borrows_after_the_loop_asked_for_room_lets_it_through() {
        let shared = shared_mempool();
        let (borrower, lent) = (shared.clone(), shared.lend());
        assert!(shared.write_unless_read(ROOM_ASKED_AFTER).is_none());
        let waits_to_borrow = is_kept_waiting(move || drop(borrower.lend()));
        drop(lent);

        let change = shared.write_unless_read(ROOM_ASKED_AFTER);

        assert!(waits_to_borrow);
        assert!(change.is_some());
    }

    #[test]
    fn breaking_a_closed_mempool_is_read_by_who_makes_a_template_alone() {
        let shared = shared_mempool();
        let (reader, maker) = (shared.clone(), shared.clone());

        let closed = shared.close();
        let waits_to_read = is_kept_waiting(move || drop(reader.read()));
        let is_making = is_let_through(move || drop(maker.read_for_a_template()));
        drop(closed);

        assert!(waits_to_read);
        assert!(is_making);
    }

    #[test]
    fn passing_the_count_a_change_will_end_with_is_told_before_it_ends() {
        let shared = shared_mempool();
        let mut change = shared.write();
        shared.foretell(change.transactions_updated() + 1, 1);

        let told_meanwhile = count_asked_beside(&shared).recv_timeout(ANSWER_WAIT);
        change.hold_for_tests(&package_transaction().transaction);
        drop(change);

        assert_eq!(told_meanwhile, Ok(1));
        assert_eq!(shared.transaction_count(), 1);
    }

    /// Nothing was said of the change: the count is the one it leaves, and never the one before.
    #[test]
    fn neutral_the_count_waits_for_a_change_that_nobody_told_of() {
        let shared = shared_mempool();
        let mut change = shared.write();

        let answers = count_asked_beside(&shared);
        let told_meanwhile = answers.recv_timeout(SHORT_WAIT);
        change.hold_for_tests(&package_transaction().transaction);
        drop(change);

        assert_eq!(told_meanwhile, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(answers.recv_timeout(ANSWER_WAIT), Ok(1));
    }

    /// What was foretold holds for that change alone.
    #[test]
    fn derived_a_count_foretold_is_forgotten_with_its_change() {
        let shared = shared_mempool();
        let change = shared.write();
        shared.foretell(change.transactions_updated(), 7);
        drop(change);

        assert_eq!(shared.transaction_count(), 0);
    }

    fn package_transaction() -> PackageTransaction {
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let raw_bytes = bytes_of(&transaction);
        PackageTransaction {
            transaction,
            raw_bytes,
        }
    }

    /// A loop that waits for one wake on `events`, then answers the request it finds already queued
    /// on `requests`; whether the request was there when the wake came.
    fn answer_after_the_wake(
        events: Receiver<PeerEvent>,
        requests: Receiver<MempoolRequest>,
    ) -> thread::JoinHandle<bool> {
        thread::spawn(move || {
            let Ok(PeerEvent::Local(woken)) = events.recv_timeout(ANSWER_WAIT) else {
                return false;
            };
            if !matches!(*woken, LocalRequest::MempoolRequestWaiting) {
                return false;
            }
            let Ok(MempoolRequest::Broadcast { reply, .. }) = requests.try_recv() else {
                return false;
            };
            reply.send(Ok(BroadcastOutcome::MaxFeeExceeded)).is_ok()
        })
    }

    #[test]
    fn passing_a_request_wakes_the_loop_which_answers_it() {
        let local_requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        local_requests.attach(events_sender);
        let (client, requests) = mempool_channel(shared_mempool());
        let client = client.waking(local_requests);
        let node_loop = answer_after_the_wake(events, requests);

        let outcome = client.broadcast(package_transaction(), None, ANSWER_WAIT);

        assert_eq!(outcome, Ok(Ok(BroadcastOutcome::MaxFeeExceeded)));
        assert!(node_loop.join().unwrap());
    }

    /// No follower to wake (the initial sync): the request stays on its channel and its caller
    /// times out, as without a waker; nothing is lost.
    #[test]
    fn breaking_without_a_follower_the_request_waits_and_times_out() {
        let (client, requests) = mempool_channel(shared_mempool());
        let client = client.waking(LocalRequests::new());

        let outcome = client.broadcast(package_transaction(), None, SHORT_WAIT);

        assert_eq!(outcome, Err(ServiceError::TimedOut));
        assert!(matches!(
            requests.try_recv(),
            Ok(MempoolRequest::Broadcast { .. })
        ));
    }

    /// A client without a waker (the tests' and a runtime without interfaces) sends the request
    /// alone, as before.
    #[test]
    fn neutral_a_client_without_waker_sends_no_wake() {
        let local_requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel::<PeerEvent>();
        local_requests.attach(events_sender);
        let (client, requests) = mempool_channel(shared_mempool());

        let outcome = client.broadcast(package_transaction(), None, SHORT_WAIT);

        assert_eq!(outcome, Err(ServiceError::TimedOut));
        assert!(events.try_recv().is_err());
        assert!(requests.try_recv().is_ok());
    }

    /// The wake goes with the peers' events, the request on its own channel: the loop that takes
    /// the wake finds the request already there, whatever the order of the threads.
    #[test]
    fn inverse_the_request_is_queued_before_its_wake() {
        for _ in 0..50 {
            let local_requests = LocalRequests::new();
            let (events_sender, events) = mpsc::channel();
            local_requests.attach(events_sender);
            let (client, requests) = mempool_channel(shared_mempool());
            let client = client.waking(local_requests);
            let node_loop = answer_after_the_wake(events, requests);

            let outcome = client.broadcast(package_transaction(), None, ANSWER_WAIT);

            assert_eq!(outcome, Ok(Ok(BroadcastOutcome::MaxFeeExceeded)));
            assert!(
                node_loop.join().unwrap(),
                "the wake came before the request"
            );
        }
    }

    /// During the initial sync the wake is refused before it reaches the sync's loop, which answers
    /// only the requests about the peers.
    #[test]
    fn derived_the_initial_sync_never_receives_a_wake() {
        let local_requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel::<PeerEvent>();
        local_requests.attach_during_initial_sync(events_sender);
        let (client, _requests) = mempool_channel(shared_mempool());
        let client = client.waking(local_requests);

        let outcome = client.broadcast(package_transaction(), None, SHORT_WAIT);

        assert_eq!(outcome, Err(ServiceError::TimedOut));
        assert!(events.try_recv().is_err());
        assert!(!LocalRequest::MempoolRequestWaiting.is_answered_during_initial_sync());
    }
}
