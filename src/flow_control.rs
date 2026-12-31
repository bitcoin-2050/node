//! Per-peer flow control: what the node holds for one peer, in either direction, is bounded in
//! bytes, and the node stops working for a peer whose buffer is full until the other side drains
//! it.

use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use bitcoin2050_p2p::message::NetworkMessage;

use crate::clock::{Instant, nap_within};
use crate::peer::OutgoingMessage;

/// The send buffer of a peer, in bytes.
pub const MAX_SEND_BUFFER_BYTES: usize = 1_000 * BYTES_PER_KILOBYTE;

/// The receive buffer of a peer, in bytes.
pub const MAX_RECEIVE_BUFFER_BYTES: usize = 5 * 1_000 * BYTES_PER_KILOBYTE;

/// The unit for both options: `<n>*1000 bytes`.
const BYTES_PER_KILOBYTE: usize = 1_000;

/// How much the node holds for one peer, in each direction: `-maxsendbuffer` and `-maxreceivebuffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferBounds {
    pub send_bytes: usize,
    pub receive_bytes: usize,
}

impl Default for BufferBounds {
    fn default() -> BufferBounds {
        BufferBounds {
            send_bytes: MAX_SEND_BUFFER_BYTES,
            receive_bytes: MAX_RECEIVE_BUFFER_BYTES,
        }
    }
}

/// The bytes that `kilobytes`, given to one of these options, stands for: other nodes count them on 32 bits without a sign, and so does this one. A number
/// under zero is then almost no bound at all.
#[must_use]
pub fn buffer_bytes_of(kilobytes: i64) -> usize {
    const VALUES_OF_32_BITS: i64 = 1 << 32;
    let bytes = kilobytes.wrapping_mul(1_000).rem_euclid(VALUES_OF_32_BITS);
    usize::try_from(bytes).unwrap_or(usize::MAX)
}

/// What a wait on a [`ByteGauge`] came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GaugeWait {
    /// The gauge holds at most the bound asked for.
    Room,
    /// The deadline passed with the gauge still above the bound.
    DeadlinePassed,
    /// The draining side has gone: the gauge will not drain any more.
    Closed,
}

/// A count of bytes held between two threads, which the filling thread may wait on.
#[derive(Debug, Default)]
pub struct ByteGauge {
    state: Mutex<GaugeState>,
    changed: Condvar,
    /// The bound whose crossing is dated ([`ByteGauge::above_bound_since`]), if any.
    dated_bound_bytes: Option<usize>,
}

#[derive(Debug, Default, Clone, Copy)]
struct GaugeState {
    held_bytes: usize,
    is_closed: bool,
    /// When the gauge last went from within its dated bound to above it; `None` within it.
    above_bound_since: Option<Instant>,
    /// Since when the other end of the connection is awaited, to take what is written; `None` between two writes.
    peer_awaited_since: Option<Instant>,
}

impl ByteGauge {
    /// An empty gauge, open.
    #[must_use]
    pub fn new() -> ByteGauge {
        ByteGauge::default()
    }

    /// An empty gauge, open, that dates when it passes `bound_bytes`.
    #[must_use]
    pub fn dating(bound_bytes: usize) -> ByteGauge {
        ByteGauge {
            dated_bound_bytes: Some(bound_bytes),
            ..ByteGauge::default()
        }
    }

    /// The bound whose crossing is dated, if any.
    #[must_use]
    pub const fn bound_bytes(&self) -> Option<usize> {
        self.dated_bound_bytes
    }

    /// Counts `size_bytes` more.
    pub fn add(&self, size_bytes: usize) {
        let mut state = self.lock();
        state.held_bytes = state.held_bytes.saturating_add(size_bytes);
        let is_above = self
            .dated_bound_bytes
            .is_some_and(|bound_bytes| state.held_bytes > bound_bytes);
        if is_above && state.above_bound_since.is_none() {
            state.above_bound_since = Some(Instant::now());
        }
    }

    /// Since when the gauge has stood above its dated bound without coming back within it.
    #[must_use]
    pub fn above_bound_since(&self) -> Option<Instant> {
        self.lock().above_bound_since
    }

    /// Counts `size_bytes` less, and wakes the threads waiting for room.
    pub fn remove(&self, size_bytes: usize) {
        let mut state = self.lock();
        state.held_bytes = state.held_bytes.saturating_sub(size_bytes);
        let is_within = self
            .dated_bound_bytes
            .is_none_or(|bound_bytes| state.held_bytes <= bound_bytes);
        if is_within {
            state.above_bound_since = None;
        }
        drop(state);
        self.changed.notify_all();
    }

    /// The bytes counted now.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.lock().held_bytes
    }

    /// Whether the draining side has gone.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().is_closed
    }

    /// Records that the draining side has gone, and wakes the threads waiting for room.
    pub fn close(&self) {
        let mut state = self.lock();
        state.is_closed = true;
        drop(state);
        self.changed.notify_all();
    }

    /// The draining side hands bytes to the connection: the peer is awaited until it takes them.
    pub fn start_write(&self) {
        self.lock().peer_awaited_since = Some(Instant::now());
        self.changed.notify_all();
    }

    /// The peer took them.
    pub fn end_write(&self) {
        self.lock().peer_awaited_since = None;
        self.changed.notify_all();
    }

    /// Whether a write has waited for the peer for `least` or more.
    #[cfg(test)]
    pub(crate) fn awaits_the_peer_since(&self, least: Duration) -> bool {
        let awaited_since = self.lock().peer_awaited_since;
        awaited_since.is_some_and(|since| since.elapsed() >= least)
    }

    /// Waits until all is drained, as long as the peer takes what it is given: no more than `silence` for one write, a write under
    /// way at `asked_at` counted from there, and not past `latest`. The time the node itself takes to make a message is not the
    /// peer's.
    #[must_use]
    pub fn wait_until_taken(
        &self,
        silence: Duration,
        asked_at: Instant,
        latest: Instant,
    ) -> GaugeWait {
        let mut state = self.lock();
        loop {
            if state.is_closed {
                return GaugeWait::Closed;
            }
            if state.held_bytes == 0 {
                return GaugeWait::Room;
            }
            let awaited_since = state.peer_awaited_since.map(|since| since.max(asked_at));
            let deadline = awaited_since.map_or(latest, |since| latest.min(since + silence));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return GaugeWait::DeadlinePassed;
            }
            state = match self.changed.wait_timeout(state, remaining) {
                Ok((woken, _timeout)) => woken,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    /// Waits until the gauge holds at most `bound_bytes`, the draining side has gone, or `deadline`
    /// passed.
    #[must_use]
    pub fn wait_until_at_most(&self, bound_bytes: usize, deadline: Instant) -> GaugeWait {
        let mut state = self.lock();
        loop {
            if state.is_closed {
                return GaugeWait::Closed;
            }
            if state.held_bytes <= bound_bytes {
                return GaugeWait::Room;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return GaugeWait::DeadlinePassed;
            }
            state = match self.changed.wait_timeout(state, nap_within(remaining)) {
                Ok((woken, _timeout)) => woken,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }
    }

    fn lock(&self) -> MutexGuard<'_, GaugeState> {
        // A lock poisoned by a thread that panicked holding it: the count is whole, since every
        // change under it is a single assignment.
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Why a message could not be queued: the peer's writer thread has gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriterGone;

/// The sending end of a peer's writer thread, and the send buffer the messages queued there count
/// in.
#[derive(Debug, Clone)]
pub struct SendQueue {
    sender: Sender<OutgoingMessage>,
    queued: Arc<ByteGauge>,
    bound_bytes: usize,
}

impl SendQueue {
    /// A queue over `sender`, with an empty send buffer of its own, of the usual size.
    #[must_use]
    pub fn new(sender: Sender<OutgoingMessage>) -> SendQueue {
        SendQueue::bounded(sender, MAX_SEND_BUFFER_BYTES)
    }

    /// The same, with a send buffer of `bound_bytes`.
    #[must_use]
    pub fn bounded(sender: Sender<OutgoingMessage>, bound_bytes: usize) -> SendQueue {
        SendQueue {
            sender,
            queued: Arc::new(ByteGauge::dating(bound_bytes)),
            bound_bytes,
        }
    }

    /// Queues `outgoing` for the writer thread; its bytes count in the send buffer until the writer
    /// has written them ([`release_written`]). Behind other messages, nobody waits for it: how long
    /// those take is up to the peer.
    ///
    /// # Errors
    ///
    /// [`WriterGone`] when the writer thread has gone.
    pub fn push(&self, mut outgoing: OutgoingMessage) -> Result<(), WriterGone> {
        if self.queued_bytes() > 0 {
            outgoing.writing = None;
        }
        let size_bytes = queued_size_bytes(&outgoing.message);
        self.queued.add(size_bytes);
        if self.sender.send(outgoing).is_err() {
            self.queued.remove(size_bytes);
            return Err(WriterGone);
        }
        Ok(())
    }

    /// The bytes queued and not yet written.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.queued.held_bytes()
    }

    /// The send buffer holds more than its bound.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.queued_bytes() > self.bound_bytes
    }

    /// Since when the send buffer has been full without a break.
    #[must_use]
    pub fn paused_since(&self) -> Option<Instant> {
        self.queued.above_bound_since()
    }

    /// How many bytes may still be queued before the buffer passes its bound; `None` once it has,
    /// or once the buffer is closed: nothing more is made for a peer left.
    #[must_use]
    pub fn room_bytes(&self) -> Option<usize> {
        if self.queued.is_closed() {
            return None;
        }
        self.bound_bytes.checked_sub(self.queued_bytes())
    }

    /// Whether the peer was left, or its writer thread has gone: nothing queued leaves any more.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.queued.is_closed()
    }

    /// Waits until the send buffer is back within its bound, the writer has gone, or `deadline`
    /// passed.
    #[must_use]
    pub fn wait_for_room_until(&self, deadline: Instant) -> GaugeWait {
        self.queued.wait_until_at_most(self.bound_bytes, deadline)
    }

    /// The send buffer itself, for the writer thread that drains it and for the relay that answers
    /// the peer's requests for transactions.
    #[must_use]
    pub fn gauge(&self) -> Arc<ByteGauge> {
        Arc::clone(&self.queued)
    }
}

/// A peer's two buffers as the coordinator sees them, for the work it does for the peer itself.
#[derive(Debug, Clone, Default)]
pub struct PeerBuffers {
    send: Arc<ByteGauge>,
    receive: Arc<ByteGauge>,
}

impl PeerBuffers {
    /// The buffers `send` and `receive`, shared with the peer's threads.
    #[must_use]
    pub fn new(send: Arc<ByteGauge>, receive: Arc<ByteGauge>) -> PeerBuffers {
        PeerBuffers { send, receive }
    }

    /// Whether the peer's send buffer would be past its bound with `more_bytes` in it.
    #[must_use]
    pub fn is_send_full_with(&self, more_bytes: usize) -> bool {
        let bound_bytes = self.send.bound_bytes().unwrap_or(MAX_SEND_BUFFER_BYTES);
        self.send.held_bytes().saturating_add(more_bytes) > bound_bytes
    }

    /// Counts `size_bytes` more of the peer's requests waiting in the coordinator.
    pub fn hold_received(&self, size_bytes: usize) {
        self.receive.add(size_bytes);
    }

    /// Counts `size_bytes` less of them, once answered.
    pub fn release_received(&self, size_bytes: usize) {
        self.receive.remove(size_bytes);
    }

    /// The bytes the peer's requests and events hold in the receive buffer.
    #[must_use]
    pub fn received_bytes(&self) -> usize {
        self.receive.held_bytes()
    }
}

/// What a message counts in a send buffer: its payload and the record that carries it.
#[must_use]
pub fn queued_size_bytes(message: &NetworkMessage) -> usize {
    queued_size_of_payload(message.payload_size_bytes())
}

/// What a message of `payload_size_bytes` counts in a send buffer: the writer thread counts it from
/// the frame it builds, the sender from the message, to the same value.
#[must_use]
pub fn queued_size_of_payload(payload_size_bytes: usize) -> usize {
    size_of::<OutgoingMessage>().saturating_add(payload_size_bytes)
}

/// Takes a written message's bytes out of the send buffer `queued`.
pub fn release_written(queued: &ByteGauge, payload_size_bytes: usize) {
    queued.remove(queued_size_of_payload(payload_size_bytes));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use bitcoin2050_p2p::command::CommandName;
    use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};

    use super::{
        ByteGauge, GaugeWait, MAX_RECEIVE_BUFFER_BYTES, MAX_SEND_BUFFER_BYTES, PeerBuffers,
        SendQueue, WriterGone, buffer_bytes_of, queued_size_bytes, release_written,
    };
    use crate::clock::Instant;
    use crate::peer::OutgoingMessage;

    /// How long a test waits for a wake that should come at once.
    const WAKE_WAIT: Duration = Duration::from_secs(10);
    /// How long a test waits for a wake that must not come.
    const NO_WAKE_WAIT: Duration = Duration::from_millis(50);

    fn frame_of(payload_size_bytes: usize) -> NetworkMessage {
        NetworkMessage::Unknown(MessageFrame {
            command: CommandName::from_text("block").unwrap(),
            payload: vec![0; payload_size_bytes],
        })
    }

    /// A message queued counts until the writer releases it: the buffer is then empty.
    #[test]
    fn passing_a_written_message_leaves_the_buffer_empty() {
        let (sender, receiver) = mpsc::channel();
        let queue = SendQueue::new(sender);
        let message = frame_of(285);

        queue.push(OutgoingMessage::new(message.clone())).unwrap();
        let counted = queue.queued_bytes();
        let written = receiver.recv().unwrap();
        release_written(&queue.gauge(), written.message.to_frame().payload.len());

        assert_eq!(counted, queued_size_bytes(&message));
        assert_eq!(queue.queued_bytes(), 0);
    }

    /// The moment a gauge passed its bound stays while it is above, whatever comes and goes, and
    /// goes once it is back within it.
    #[test]
    fn inverse_the_moment_a_bound_is_passed_goes_once_back_within_it() {
        let gauge = ByteGauge::dating(100);
        gauge.add(100);
        let at_the_bound = gauge.above_bound_since();
        gauge.add(50);
        let above = gauge.above_bound_since();
        gauge.add(10);
        gauge.remove(20);
        let still_above = gauge.above_bound_since();
        gauge.remove(40);
        let within = gauge.above_bound_since();
        gauge.add(1);
        let above_again = gauge.above_bound_since();

        assert_eq!(at_the_bound, None);
        assert!(above.is_some());
        assert_eq!(still_above, above);
        assert_eq!(within, None);
        assert!(above_again > above);
    }

    /// A gauge that dates no bound never says it passed one.
    #[test]
    fn neutral_a_gauge_without_a_dated_bound_dates_nothing() {
        let gauge = ByteGauge::new();
        gauge.add(usize::MAX);

        assert_eq!(gauge.above_bound_since(), None);
    }

    /// Past the bound the queue is paused and has no room; at the bound it is not.
    #[test]
    fn breaking_a_buffer_past_its_bound_is_paused() {
        let (sender, _receiver) = mpsc::channel();
        let queue = SendQueue::new(sender);
        let at_bound = queue.gauge();

        at_bound.add(MAX_SEND_BUFFER_BYTES);
        let paused_at_bound = queue.is_paused();
        at_bound.add(1);

        assert!(!paused_at_bound);
        assert!(queue.is_paused());
        assert_eq!(queue.room_bytes(), None);
    }

    /// A closed buffer, its peer left, has no room however empty it is.
    #[test]
    fn breaking_a_closed_buffer_has_no_room() {
        let (sender, _receiver) = mpsc::channel();
        let queue = SendQueue::new(sender);
        assert_eq!(queue.room_bytes(), Some(MAX_SEND_BUFFER_BYTES));

        queue.gauge().close();

        assert!(queue.is_closed());
        assert!(!queue.is_paused());
        assert_eq!(queue.room_bytes(), None);
    }

    /// The relay stops answering a peer at the bound of its own buffer, not at the usual one.
    #[test]
    fn inverse_a_smaller_send_buffer_is_full_sooner_for_the_relay_too() {
        let (sender, _receiver) = mpsc::channel();
        let queue = SendQueue::bounded(sender, buffer_bytes_of(3));
        let buffers = PeerBuffers::new(queue.gauge(), Arc::new(ByteGauge::new()));

        queue.gauge().add(1_000);

        assert!(!buffers.is_send_full_with(2_000));
        assert!(buffers.is_send_full_with(2_001));
        assert_eq!(queue.room_bytes(), Some(2_000));
    }

    /// Counted on 32 bits without a sign, a number under zero is the largest there is.
    #[test]
    fn derived_the_size_of_a_buffer_is_counted_as_other_nodes_count_it() {
        assert_eq!(buffer_bytes_of(5_000), MAX_RECEIVE_BUFFER_BYTES);
        assert_eq!(buffer_bytes_of(0), 0);
        assert_eq!(buffer_bytes_of(-1), 4_294_966_296);
        assert_eq!(buffer_bytes_of(4_294_968), 704);
    }

    /// A push to a writer gone fails and leaves nothing counted.
    #[test]
    fn breaking_a_push_after_the_writer_left_counts_nothing() {
        let (sender, receiver) = mpsc::channel();
        let queue = SendQueue::new(sender);
        drop(receiver);

        let pushed = queue.push(OutgoingMessage::new(NetworkMessage::Ping(PingNonce(1))));

        assert_eq!(pushed, Err(WriterGone));
        assert_eq!(queue.queued_bytes(), 0);
    }

    /// A gauge within its bound answers at once, without waiting for the deadline.
    #[test]
    fn neutral_a_gauge_within_its_bound_does_not_wait() {
        let gauge = ByteGauge::new();
        gauge.add(10);
        let far_deadline = Instant::now() + WAKE_WAIT;

        let started = Instant::now();
        let waited = gauge.wait_until_at_most(10, far_deadline);

        assert_eq!(waited, GaugeWait::Room);
        assert!(started.elapsed() < WAKE_WAIT);
    }

    /// A full gauge waits its deadline when nothing drains it.
    #[test]
    fn neutral_a_full_gauge_nobody_drains_waits_its_deadline() {
        let gauge = ByteGauge::new();
        gauge.add(11);

        let waited = gauge.wait_until_at_most(10, Instant::now() + NO_WAKE_WAIT);

        assert_eq!(waited, GaugeWait::DeadlinePassed);
    }

    /// Filling then draining: a waiter is woken by the drain, and by a close as well.
    #[test]
    fn inverse_a_drain_or_a_close_wakes_the_waiter() {
        let gauge = Arc::new(ByteGauge::new());
        gauge.add(MAX_RECEIVE_BUFFER_BYTES + 1);
        let draining = Arc::clone(&gauge);
        let drainer = thread::spawn(move || draining.remove(MAX_RECEIVE_BUFFER_BYTES + 1));

        let after_drain =
            gauge.wait_until_at_most(MAX_RECEIVE_BUFFER_BYTES, Instant::now() + WAKE_WAIT);
        drainer.join().unwrap();
        gauge.add(MAX_RECEIVE_BUFFER_BYTES + 1);
        let closing = Arc::clone(&gauge);
        let closer = thread::spawn(move || closing.close());
        let after_close =
            gauge.wait_until_at_most(MAX_RECEIVE_BUFFER_BYTES, Instant::now() + WAKE_WAIT);
        closer.join().unwrap();

        assert_eq!(after_drain, GaugeWait::Room);
        assert_eq!(after_close, GaugeWait::Closed);
    }

    /// What a test lets a write last before the peer counts as silent.
    const SILENCE: Duration = Duration::from_millis(50);

    /// The node takes longer to make a message than a peer may take to read one: the peer has nothing to answer for.
    #[test]
    fn passing_the_time_the_node_takes_to_make_a_message_is_waited_for() {
        let gauge = Arc::new(ByteGauge::new());
        gauge.add(1);
        let making = Arc::clone(&gauge);
        let writer = thread::spawn(move || {
            thread::sleep(3 * SILENCE);
            making.start_write();
            making.end_write();
            making.remove(1);
        });

        let asked_at = Instant::now();
        let outcome = gauge.wait_until_taken(SILENCE, asked_at, asked_at + WAKE_WAIT);

        writer.join().unwrap();
        assert_eq!(outcome, GaugeWait::Room);
    }

    #[test]
    fn breaking_a_write_the_peer_does_not_take_is_waited_for_no_longer_than_that() {
        let gauge = ByteGauge::new();
        gauge.add(1);
        gauge.start_write();

        let asked_at = Instant::now();
        let outcome = gauge.wait_until_taken(SILENCE, asked_at, asked_at + WAKE_WAIT);

        assert_eq!(outcome, GaugeWait::DeadlinePassed);
        let waited = asked_at.elapsed();
        assert!(waited >= SILENCE && waited < WAKE_WAIT, "{waited:?}");
    }

    /// Each write is taken in time and there is always one more: the wait has an end all the same.
    #[test]
    fn derived_a_peer_that_goes_on_taking_is_left_at_the_latest() {
        let gauge = Arc::new(ByteGauge::new());
        gauge.add(1);
        let (stop, stopped) = mpsc::channel::<()>();
        let endless = Arc::clone(&gauge);
        let writer = thread::spawn(move || {
            while stopped.try_recv() == Err(mpsc::TryRecvError::Empty) {
                endless.start_write();
                endless.end_write();
                thread::sleep(Duration::from_millis(1));
            }
        });

        let asked_at = Instant::now();
        let latest = asked_at + 4 * SILENCE;
        let outcome = gauge.wait_until_taken(SILENCE, asked_at, latest);

        assert_eq!(outcome, GaugeWait::DeadlinePassed);
        assert!(Instant::now() >= latest);
        drop(stop);
        writer.join().unwrap();
    }

    /// The sender counts a message from the message, the writer from the frame it built: both give
    /// the same count, for a frame and for every kind built from a message.
    #[test]
    fn derived_the_sender_and_the_writer_count_a_message_alike() {
        let messages = [
            frame_of(0),
            frame_of(1_000),
            NetworkMessage::Ping(PingNonce(7)),
            NetworkMessage::Verack,
        ];

        for message in messages {
            let from_frame = super::queued_size_of_payload(message.to_frame().payload.len());
            assert_eq!(queued_size_bytes(&message), from_frame, "{message:?}");
        }
    }
    /// How long the messages before it take is up to the peer: the waiter is let go at once. Alone, it keeps its waiter.
    #[test]
    fn derived_only_a_message_that_leaves_first_is_waited_for() {
        let (sender, messages) = mpsc::channel();
        let queue = SendQueue::new(sender);
        let awaited = || {
            let (writing, writing_receiver) = mpsc::channel();
            let message = frame_of(100);
            let outgoing = OutgoingMessage {
                message,
                writing: Some(writing),
            };
            (outgoing, writing_receiver)
        };
        let (first, first_receiver) = awaited();
        let (second, second_receiver) = awaited();

        queue.push(first).unwrap();
        queue.push(second).unwrap();

        assert!(messages.recv().unwrap().writing.is_some());
        assert!(messages.recv().unwrap().writing.is_none());
        drop(first_receiver);
        assert_eq!(
            second_receiver.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        );
    }
}
