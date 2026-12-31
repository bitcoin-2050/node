//! The follower's events delivered to their subscribers on a thread of their own, in order.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use bitcoin2050_primitives::{BlockHash, IdentifiedBlock, Txid};

use super::notifications::{BlockEvent, ChainNotifications, DownloadState};

/// Callbacks pending beyond which the follower waits for them all to be delivered before it
/// connects another block.
pub const MAX_PENDING_CALLBACKS: usize = 10;

/// The name of the thread that delivers the events.
const DELIVERY_THREAD_NAME: &str = "notifications";

/// A block event the queue owns until it is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedBlockEvent {
    /// The block's hash.
    pub block_hash: BlockHash,
    pub height: u32,
    /// The block that was validated, shared: the follower copies and encodes nothing for the subscribers.
    pub block: Arc<IdentifiedBlock>,
}

impl OwnedBlockEvent {
    /// `event`, with a block of its own.
    pub(crate) fn copied_from(event: &BlockEvent<'_>) -> OwnedBlockEvent {
        OwnedBlockEvent {
            block_hash: event.block_hash,
            height: event.height,
            block: Arc::new(event.block.clone()),
        }
    }

    /// The event as its subscribers read it.
    pub(crate) fn as_event(&self) -> BlockEvent<'_> {
        BlockEvent {
            block_hash: self.block_hash,
            height: self.height,
            block: &self.block,
        }
    }
}

/// One callback, as queued.
#[derive(Debug)]
enum Callback {
    BlockConnected(Arc<OwnedBlockEvent>),
    TipUpdated(Arc<OwnedBlockEvent>, DownloadState),
    TipTakenBack(BlockHash, DownloadState),
    BlockDisconnected(Arc<OwnedBlockEvent>),
    TransactionAdded {
        txid: Txid,
        transaction_bytes: Vec<u8>,
        mempool_sequence: u64,
    },
    TransactionRemoved {
        txid: Txid,
        mempool_sequence: u64,
    },
    TransactionThrownOut {
        txid: Txid,
        mempool_sequence: u64,
    },
}

/// How many callbacks were queued and how many delivered, in the same order, and whether the delivery thread still runs.
#[derive(Debug, Default)]
struct DeliveryState {
    queued_count: usize,
    delivered_count: usize,
    has_stopped: bool,
}

/// The state shared by the follower and the delivery thread, and the signal that the pending
/// callbacks were all delivered or that the thread stopped.
#[derive(Debug, Default)]
struct SharedDelivery {
    state: Mutex<DeliveryState>,
    changed: Condvar,
}

impl SharedDelivery {
    fn lock(&self) -> MutexGuard<'_, DeliveryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add_pending(&self) {
        let mut state = self.lock();
        state.queued_count = state.queued_count.saturating_add(1);
    }

    fn remove_pending(&self) {
        let mut state = self.lock();
        state.delivered_count = state.delivered_count.saturating_add(1);
        self.changed.notify_all();
    }

    fn pending_count(&self) -> usize {
        let state = self.lock();
        state.queued_count.saturating_sub(state.delivered_count)
    }

    /// Nothing more will be delivered: nothing is pending any more.
    fn mark_stopped(&self) {
        let mut state = self.lock();
        state.has_stopped = true;
        state.delivered_count = state.queued_count;
        self.changed.notify_all();
    }

    /// Waits until what is queued now is delivered, whatever is queued meanwhile, or until the delivery thread stopped.
    fn wait_until_delivered(&self) {
        let mut state = self.lock();
        let queued_before = state.queued_count;
        while state.delivered_count < queued_before && !state.has_stopped {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The callbacks on their way to the subscribers.
#[derive(Debug, Clone)]
pub struct Deliveries {
    shared: Arc<SharedDelivery>,
}

impl Deliveries {
    /// Waits until everything on its way now has arrived.
    pub fn wait_until_done(&self) {
        self.shared.wait_until_delivered();
    }
}

/// The delivery thread's end of the queue.
struct DeliveryEnd {
    receiver: Option<Receiver<Callback>>,
    shared: Arc<SharedDelivery>,
}

impl Drop for DeliveryEnd {
    fn drop(&mut self) {
        drop(self.receiver.take());
        self.shared.mark_stopped();
    }
}

/// The follower's side of the queue: it enqueues, and waits only past the bound.
#[derive(Debug)]
pub struct EventQueue {
    sender: Option<Sender<Callback>>,
    shared: Arc<SharedDelivery>,
    delivery_thread: Option<JoinHandle<()>>,
}

impl EventQueue {
    /// A queue delivering to `subscribers` on a thread of its own; without subscribers, no thread,
    /// and every event is dropped at once.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(subscribers: Vec<Arc<dyn ChainNotifications>>) -> std::io::Result<EventQueue> {
        let shared = Arc::new(SharedDelivery::default());
        if subscribers.is_empty() {
            return Ok(EventQueue {
                sender: None,
                shared,
                delivery_thread: None,
            });
        }
        let (sender, receiver) = mpsc::channel();
        let delivery_end = DeliveryEnd {
            receiver: Some(receiver),
            shared: Arc::clone(&shared),
        };
        let delivery_thread = std::thread::Builder::new()
            .name(DELIVERY_THREAD_NAME.to_owned())
            .spawn(move || deliver_until_closed(&delivery_end, &subscribers))?;
        Ok(EventQueue {
            sender: Some(sender),
            shared,
            delivery_thread: Some(delivery_thread),
        })
    }

    /// Whether anyone listens: without subscribers, the follower prepares no event.
    #[must_use]
    pub fn has_subscribers(&self) -> bool {
        self.sender.is_some()
    }

    /// `BlockConnected`, for every block connected.
    pub fn block_connected(&self, block: Arc<OwnedBlockEvent>) {
        self.enqueue(Callback::BlockConnected(block));
    }

    /// The tip changed, with the download `state`: told once a step of the activation of the best
    /// chain ends on `block`.
    pub fn tip_updated(&self, block: Arc<OwnedBlockEvent>, state: DownloadState) {
        self.enqueue(Callback::TipUpdated(block, state));
    }

    /// The operator had the chain step back to `tip_hash`, with the download `state`.
    pub fn tip_taken_back(&self, tip_hash: BlockHash, state: DownloadState) {
        self.enqueue(Callback::TipTakenBack(tip_hash, state));
    }

    /// `BlockDisconnected`.
    pub fn block_disconnected(&self, block: OwnedBlockEvent) {
        self.enqueue(Callback::BlockDisconnected(Arc::new(block)));
    }

    /// A transaction entered the mempool, with the mempool's sequence number.
    pub fn transaction_added(&self, txid: Txid, transaction_bytes: Vec<u8>, mempool_sequence: u64) {
        self.enqueue(Callback::TransactionAdded {
            txid,
            transaction_bytes,
            mempool_sequence,
        });
    }

    /// A transaction left the mempool, with the mempool's sequence number.
    pub fn transaction_removed(&self, txid: Txid, mempool_sequence: u64) {
        self.enqueue(Callback::TransactionRemoved {
            txid,
            mempool_sequence,
        });
    }

    /// A transaction left the mempool because of the block told next ([`ChainNotifications::transaction_thrown_out`]).
    pub fn transaction_thrown_out(&self, txid: Txid, mempool_sequence: u64) {
        self.enqueue(Callback::TransactionThrownOut {
            txid,
            mempool_sequence,
        });
    }

    /// The callbacks not yet delivered.
    #[must_use]
    pub fn callbacks_pending(&self) -> usize {
        self.shared.pending_count()
    }

    /// Waits until every callback queued so far is delivered.
    pub fn wait_until_delivered(&self) {
        self.shared.wait_until_delivered();
    }

    /// What a thread that is not the follower's waits on.
    #[must_use]
    pub fn deliveries(&self) -> Deliveries {
        Deliveries {
            shared: Arc::clone(&self.shared),
        }
    }

    /// More than [`MAX_PENDING_CALLBACKS`] pending, the follower waits for them all to be
    /// delivered.
    pub fn limit_pending(&self) {
        if self.callbacks_pending() > MAX_PENDING_CALLBACKS {
            self.wait_until_delivered();
        }
    }

    fn enqueue(&self, callback: Callback) {
        let Some(sender) = self.sender.as_ref() else {
            return;
        };
        self.shared.add_pending();
        if sender.send(callback).is_err() {
            // The delivery thread ended after a subscriber's panic: the event is lost, and said so,
            // rather than waited for.
            self.shared.remove_pending();
            crate::log_error!("notifications: the delivery thread stopped, an event is lost");
        }
    }
}

impl Drop for EventQueue {
    /// Delivers what is pending, then ends the thread, as the shutdown flushes its background
    /// callbacks.
    fn drop(&mut self) {
        drop(self.sender.take());
        let Some(delivery_thread) = self.delivery_thread.take() else {
            return;
        };
        if delivery_thread.join().is_err() {
            crate::log_error!("notifications: a subscriber panicked, events were lost");
        }
    }
}

/// The delivery thread: each callback to every subscriber, in order, until the follower closes the
/// queue.
fn deliver_until_closed(delivery_end: &DeliveryEnd, subscribers: &[Arc<dyn ChainNotifications>]) {
    let Some(receiver) = delivery_end.receiver.as_ref() else {
        return;
    };
    for callback in receiver {
        deliver(subscribers, &callback);
        delivery_end.shared.remove_pending();
    }
}

fn deliver(subscribers: &[Arc<dyn ChainNotifications>], callback: &Callback) {
    for subscriber in subscribers {
        match callback {
            Callback::BlockConnected(block) => subscriber.shared_block_connected(block),
            Callback::TipUpdated(block, state) => {
                subscriber.tip_updated(&block.as_event(), *state);
            }
            Callback::TipTakenBack(tip_hash, state) => {
                subscriber.tip_taken_back(tip_hash, *state);
            }
            Callback::BlockDisconnected(block) => subscriber.shared_block_disconnected(block),
            Callback::TransactionAdded {
                txid,
                transaction_bytes,
                mempool_sequence,
            } => subscriber.transaction_added(*txid, transaction_bytes, *mempool_sequence),
            Callback::TransactionRemoved {
                txid,
                mempool_sequence,
            } => subscriber.transaction_removed(*txid, *mempool_sequence),
            Callback::TransactionThrownOut {
                txid,
                mempool_sequence,
            } => subscriber.transaction_thrown_out(*txid, *mempool_sequence),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256, Txid};

    use super::{EventQueue, MAX_PENDING_CALLBACKS, OwnedBlockEvent};
    use crate::services::notifications::{BlockEvent, ChainNotifications, DownloadState};
    use crate::test_blocks::identified_genesis;

    /// How long a test lets a waiter wait before it says the waiter is held.
    const HELD_FOR: Duration = Duration::from_millis(200);
    /// How long a test lets a released waiter take to return.
    const RELEASED_WITHIN: Duration = Duration::from_secs(10);

    /// Whether a subscriber lets its callbacks through.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Gate {
        Open,
        Closed,
    }

    /// A subscriber that writes down what it is told, and holds each connected block while its gate
    /// is closed, as a wallet busy under its lock would.
    struct RecordingSubscriber {
        told: Mutex<Vec<String>>,
        gate: Mutex<Gate>,
        gate_opened: Condvar,
    }

    impl RecordingSubscriber {
        fn new(gate: Gate) -> Arc<RecordingSubscriber> {
            Arc::new(RecordingSubscriber {
                told: Mutex::new(Vec::new()),
                gate: Mutex::new(gate),
                gate_opened: Condvar::new(),
            })
        }

        fn open(&self) {
            *self.gate.lock().unwrap() = Gate::Open;
            self.gate_opened.notify_all();
        }

        fn told(&self) -> Vec<String> {
            self.told.lock().unwrap().clone()
        }

        fn write_down(&self, line: String) {
            self.told.lock().unwrap().push(line);
        }
    }

    impl ChainNotifications for RecordingSubscriber {
        fn block_connected(&self, block: &BlockEvent<'_>) {
            let mut gate = self.gate.lock().unwrap();
            while *gate == Gate::Closed {
                gate = self.gate_opened.wait(gate).unwrap();
            }
            drop(gate);
            self.write_down(format!("connected {}", block.height));
        }

        fn block_disconnected(&self, block: &BlockEvent<'_>) {
            self.write_down(format!("disconnected {}", block.height));
        }

        fn tip_updated(&self, block: &BlockEvent<'_>, state: DownloadState) {
            self.write_down(format!("tip {} {state:?}", block.height));
        }

        fn transaction_added(&self, _txid: Txid, transaction_bytes: &[u8], mempool_sequence: u64) {
            self.write_down(format!(
                "added {} bytes at {mempool_sequence}",
                transaction_bytes.len()
            ));
        }

        fn transaction_removed(&self, _txid: Txid, mempool_sequence: u64) {
            self.write_down(format!("removed at {mempool_sequence}"));
        }
    }

    /// A subscriber that panics on a connected block.
    struct PanickingSubscriber;

    impl ChainNotifications for PanickingSubscriber {
        fn block_connected(&self, block: &BlockEvent<'_>) {
            panic!("a subscriber's panic at height {}", block.height);
        }

        fn block_disconnected(&self, _block: &BlockEvent<'_>) {}

        fn tip_updated(&self, _block: &BlockEvent<'_>, _state: DownloadState) {}

        fn transaction_added(&self, _txid: Txid, _bytes: &[u8], _mempool_sequence: u64) {}

        fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {}
    }

    /// A subscriber that hears of a transaction once it is permitted to.
    struct PermittedSubscriber {
        permits: Mutex<mpsc::Receiver<()>>,
    }

    impl ChainNotifications for PermittedSubscriber {
        fn block_connected(&self, _block: &BlockEvent<'_>) {}

        fn block_disconnected(&self, _block: &BlockEvent<'_>) {}

        fn tip_updated(&self, _block: &BlockEvent<'_>, _state: DownloadState) {}

        fn transaction_added(&self, _txid: Txid, _bytes: &[u8], _mempool_sequence: u64) {
            self.permits.lock().unwrap().recv().unwrap();
        }

        fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {}
    }

    fn block_at(height: u32) -> OwnedBlockEvent {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
        OwnedBlockEvent {
            block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
            height,
            block: Arc::new(identified_genesis()),
        }
    }

    /// A block connected, then announced as the tip, as a step of one block.
    fn connect_and_announce(queue: &EventQueue, block: OwnedBlockEvent, state: DownloadState) {
        let block = Arc::new(block);
        queue.block_connected(Arc::clone(&block));
        queue.tip_updated(block, state);
    }

    fn txid(seed: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([seed; 32]))
    }

    fn queue_for(subscribers: &[Arc<RecordingSubscriber>]) -> EventQueue {
        let mut listening: Vec<Arc<dyn ChainNotifications>> = Vec::new();
        for subscriber in subscribers {
            listening.push(Arc::clone(subscriber) as Arc<dyn ChainNotifications>);
        }
        EventQueue::start(listening).unwrap()
    }

    /// Calls `limit_pending` on another thread; whether it returned within `patience`.
    fn limit_returns_within(
        queue: &EventQueue,
        patience: Duration,
    ) -> Result<(), RecvTimeoutError> {
        std::thread::scope(|scope| {
            let (returned, has_returned) = mpsc::channel();
            scope.spawn(move || {
                queue.limit_pending();
                returned.send(()).ok();
            });
            has_returned.recv_timeout(patience)
        })
    }

    #[test]
    fn passing_every_event_reaches_every_subscriber_in_order() {
        let first = RecordingSubscriber::new(Gate::Open);
        let second = RecordingSubscriber::new(Gate::Open);
        let queue = queue_for(&[Arc::clone(&first), Arc::clone(&second)]);

        connect_and_announce(&queue, block_at(7), DownloadState::Following);
        queue.transaction_added(txid(1), vec![0_u8; 60], 3);
        queue.transaction_removed(txid(1), 4);
        queue.wait_until_delivered();

        let expected = vec![
            "connected 7".to_owned(),
            "tip 7 Following".to_owned(),
            "added 60 bytes at 3".to_owned(),
            "removed at 4".to_owned(),
        ];
        assert_eq!(first.told(), expected);
        assert_eq!(second.told(), expected);
        assert_eq!(queue.callbacks_pending(), 0);
    }

    /// Past the bound, the follower waits: a subscriber holding its first block keeps
    /// `limit_pending` waiting until it lets go.
    #[test]
    fn breaking_past_the_bound_the_follower_waits_for_a_held_subscriber() {
        let held = RecordingSubscriber::new(Gate::Closed);
        let queue = queue_for(&[Arc::clone(&held)]);
        let blocks_past_the_bound = u32::try_from(MAX_PENDING_CALLBACKS / 2 + 1).unwrap();
        for height in 1..=blocks_past_the_bound {
            connect_and_announce(&queue, block_at(height), DownloadState::Following);
        }

        let while_held = std::thread::scope(|scope| {
            let (returned, has_returned) = mpsc::channel();
            let queue = &queue;
            scope.spawn(move || {
                queue.limit_pending();
                returned.send(()).ok();
            });
            let while_held = has_returned.recv_timeout(HELD_FOR);
            held.open();
            let after_release = has_returned.recv_timeout(RELEASED_WITHIN);
            (while_held, after_release)
        });

        assert_eq!(while_held.0, Err(RecvTimeoutError::Timeout));
        assert_eq!(while_held.1, Ok(()));
        assert_eq!(queue.callbacks_pending(), 0);
    }

    /// Within the bound, a held subscriber holds up nothing: the follower goes on.
    #[test]
    fn neutral_within_the_bound_a_held_subscriber_holds_up_nothing() {
        let held = RecordingSubscriber::new(Gate::Closed);
        let queue = queue_for(&[Arc::clone(&held)]);
        let blocks_within_the_bound = u32::try_from(MAX_PENDING_CALLBACKS / 2).unwrap();
        for height in 1..=blocks_within_the_bound {
            connect_and_announce(&queue, block_at(height), DownloadState::Following);
        }

        let limit = limit_returns_within(&queue, RELEASED_WITHIN);
        let pending_while_held = queue.callbacks_pending();
        held.open();

        assert_eq!(limit, Ok(()));
        assert_eq!(pending_while_held, MAX_PENDING_CALLBACKS);
    }

    #[test]
    fn neutral_without_subscribers_nothing_is_queued() {
        let queue = EventQueue::start(Vec::new()).unwrap();

        connect_and_announce(&queue, block_at(1), DownloadState::Following);
        queue.transaction_removed(txid(2), 1);

        assert!(!queue.has_subscribers());
        assert_eq!(queue.callbacks_pending(), 0);
        assert_eq!(limit_returns_within(&queue, RELEASED_WITHIN), Ok(()));
    }

    /// The other direction: a block connected then disconnected reaches the subscriber in that
    /// order, behind a held block.
    #[test]
    fn inverse_a_block_connected_then_disconnected_arrives_in_that_order() {
        let held = RecordingSubscriber::new(Gate::Closed);
        let queue = queue_for(&[Arc::clone(&held)]);

        connect_and_announce(&queue, block_at(5), DownloadState::InitialDownload);
        queue.block_disconnected(block_at(5));
        held.open();
        queue.wait_until_delivered();

        assert_eq!(
            held.told(),
            vec![
                "connected 5".to_owned(),
                "tip 5 InitialDownload".to_owned(),
                "disconnected 5".to_owned(),
            ]
        );
    }

    /// Dropping the queue, at the follower's end, delivers what is pending first.
    #[test]
    fn derived_dropping_the_queue_delivers_what_is_pending() {
        let subscriber = RecordingSubscriber::new(Gate::Open);
        let queue = queue_for(&[Arc::clone(&subscriber)]);
        let block_count = 50_u32;
        for height in 1..=block_count {
            connect_and_announce(&queue, block_at(height), DownloadState::Following);
        }

        drop(queue);

        let told = subscriber.told();
        assert_eq!(told.len(), usize::try_from(block_count * 2).unwrap());
        assert_eq!(told.last(), Some(&format!("tip {block_count} Following")));
    }

    /// Whoever waits is let go once what came before them has arrived, though more is on its way: a mempool that never rests
    /// keeps nobody waiting.
    #[test]
    fn derived_a_waiter_does_not_wait_for_what_comes_after_it() {
        let (let_through, permits) = mpsc::channel();
        let subscriber = PermittedSubscriber {
            permits: Mutex::new(permits),
        };
        let queue = EventQueue::start(vec![Arc::new(subscriber)]).unwrap();
        queue.transaction_added(txid(1), Vec::new(), 1);
        let deliveries = queue.deliveries();

        let (while_held, once_told, left) = std::thread::scope(|scope| {
            let (returned, has_returned) = mpsc::channel();
            scope.spawn(move || {
                deliveries.wait_until_done();
                returned.send(()).ok();
            });
            let while_held = has_returned.recv_timeout(HELD_FOR);
            queue.transaction_added(txid(2), Vec::new(), 2);
            let_through.send(()).unwrap();
            let once_told = has_returned.recv_timeout(RELEASED_WITHIN);
            let left = queue.callbacks_pending();
            let_through.send(()).unwrap();
            (while_held, once_told, left)
        });

        assert_eq!(while_held, Err(RecvTimeoutError::Timeout));
        assert_eq!(once_told, Ok(()));
        assert_eq!(left, 1);
    }

    /// A subscriber's panic ends the delivery; no waiter waits for it, and a later event is dropped
    /// rather than counted.
    #[test]
    fn derived_a_subscriber_that_panics_leaves_no_waiter_waiting() {
        let queue = EventQueue::start(vec![Arc::new(PanickingSubscriber)]).unwrap();

        connect_and_announce(&queue, block_at(1), DownloadState::Following);
        queue.wait_until_delivered();
        connect_and_announce(&queue, block_at(2), DownloadState::Following);

        assert_eq!(queue.callbacks_pending(), 0);
        assert_eq!(limit_returns_within(&queue, RELEASED_WITHIN), Ok(()));
    }
}
