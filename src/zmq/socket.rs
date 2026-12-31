//! A ZMTP 3.1 PUB socket ([`super::zmtp`]). Whoever reaches its address may call it, a stranger too: every subscriber is held to the
//! same bounds, wherever it calls from.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_timed_stream::TimedReader;

use crate::accept_failures::{ACCEPT_FAILURE_PAUSE, AcceptFailures, AcceptStep};
use crate::accept_wait::{AcceptStop, AcceptWait, AcceptWake, accept_wait};
use crate::connection_places::{ConnectionPlace, ConnectionPlaces, HeldConnection};
use crate::connection_threads::{ConnectionThread, start_thread};
use crate::socket_writes::write_all_unless_left;

use super::Topic;
use super::listener::Listener;
use super::message_queue::{NotQueued, QueueEntry, QueueExit, message_queue};
use super::zmtp::{FrameReader, Ping, SocketType, Subscription, shake_hands};
use crate::clock::Instant;

/// How long a connecting subscriber has to greet and send `READY`, for the whole of it.
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// What a read says once that time is over.
const HANDSHAKE_TOO_LONG: &str = "the handshake lasted longer than the time that it is given";
/// Connections served at once, handshakes under way included.
pub const MAX_SUBSCRIBERS: usize = 64;
/// The largest frame body a subscriber may send: a subscription's prefix, far under it.
const MAX_FRAME_BODY_BYTES: usize = 64 * 1024;
/// The socket's name in the log of its failed accepts and of the threads it could not start.
const ZMQ_LISTENER_NAME: &str = "zmq socket";
/// Subscriptions kept per subscriber; past it, new ones are ignored.
const MAX_SUBSCRIPTIONS_PER_SUBSCRIBER: usize = 1_024;

/// The longest subscription that a topic of the node can match.
fn longest_useful_prefix_bytes() -> usize {
    Topic::ALL
        .iter()
        .map(|topic| topic.name().len())
        .max()
        .unwrap_or(0)
}

/// Whether a topic of the node matches the subscription `prefix`.
fn is_matched(prefix: &[u8]) -> bool {
    Topic::ALL
        .iter()
        .any(|topic| topic.name().as_bytes().starts_with(prefix))
}

/// A message, framed once, shared by every subscriber's queue.
type FramedMessage = Arc<Vec<u8>>;

/// One connected subscriber.
struct Subscriber {
    subscriptions: Arc<Mutex<Vec<Vec<u8>>>>,
    queue: QueueEntry<FramedMessage>,
    is_alive: Arc<AtomicBool>,
}

impl Subscriber {
    fn wants(&self, topic: &[u8]) -> bool {
        let subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        subscriptions.iter().any(|prefix| topic.starts_with(prefix))
    }
}

struct Shared {
    subscribers: Mutex<Vec<Subscriber>>,
    high_water_mark: usize,
    is_stopping: AtomicBool,
    /// The places of the connections served by a thread of their own, handshakes under way included.
    places: Arc<ConnectionPlaces<SubscriberInPlace>>,
    /// The failed accepts, counted and logged ([`crate::accept_failures`]).
    accept_failures: AcceptFailures,
    /// The threads serving a connection right now, and the most there were at once: the limit on the places bounds them, and a
    /// connection closed for a newcomer must give its thread back before the newcomer's starts, or they would pass the bound.
    serving_threads: AtomicUsize,
    peak_serving_threads: AtomicUsize,
}

/// Counts a thread that serves one connection, for as long as it runs.
struct ServingThread<'shared> {
    shared: &'shared Shared,
}

impl<'shared> ServingThread<'shared> {
    fn new(shared: &'shared Shared) -> ServingThread<'shared> {
        let now = shared
            .serving_threads
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        shared.peak_serving_threads.fetch_max(now, Ordering::AcqRel);
        ServingThread { shared }
    }
}

impl Drop for ServingThread<'_> {
    fn drop(&mut self) {
        self.shared.serving_threads.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Shared {
    /// The subscribers, those whose connection ended taken out.
    fn forget_the_gone(&self) -> MutexGuard<'_, Vec<Subscriber>> {
        let mut subscribers = self
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        subscribers.retain(|subscriber| subscriber.is_alive.load(Ordering::Acquire));
        subscribers
    }

    /// Queues `frame` behind the messages of the subscriber that `is_alive` belongs to.
    fn send_to(&self, is_alive: &Arc<AtomicBool>, frame: FramedMessage) {
        let subscribers = self
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let asking = subscribers
            .iter()
            .find(|subscriber| Arc::ptr_eq(&subscriber.is_alive, is_alive));
        if let Some(subscriber) = asking {
            let _is_dropped = subscriber.queue.try_send(frame).is_err();
        }
    }
}

/// A subscriber in its place among the [`MAX_SUBSCRIBERS`], from its first byte on: as long as it subscribed to nothing that
/// a topic matches, it receives nothing, and is closed for whoever comes when every place is taken.
struct SubscriberInPlace {
    stream: TcpStream,
    /// That of the subscriber, or of whoever is to become one.
    is_alive: Arc<AtomicBool>,
    subscriptions: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl HeldConnection for SubscriberInPlace {
    fn is_silent(&self) -> bool {
        let subscriptions = self
            .subscriptions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        !subscriptions.iter().any(|prefix| is_matched(prefix))
    }

    fn close(&self) {
        // Said first: Windows does not tell the thread that reads that another one closed the connection.
        self.is_alive.store(false, Ordering::Release);
        // A subscriber that left already gives its place back all the same.
        self.stream.shutdown(Shutdown::Both).ok();
    }
}

/// A connection's place among the [`MAX_SUBSCRIBERS`].
type ConnectionSlot = ConnectionPlace<SubscriberInPlace>;

/// A bound PUB socket.
pub struct PubSocket {
    /// None on a Unix socket.
    local_address: Option<SocketAddr>,
    shared: Arc<Shared>,
    /// Wakes the accept thread for its end.
    accept_stop: AcceptStop,
    accept_thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for PubSocket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PubSocket")
            .field("local_address", &self.local_address)
            .finish_non_exhaustive()
    }
}

impl PubSocket {
    /// Binds `address` and accepts subscribers, each of which may have `high_water_mark` messages waiting, or any number for 0.
    ///
    /// # Errors
    ///
    /// The bind's error.
    pub fn bind(address: SocketAddr, high_water_mark: usize) -> io::Result<PubSocket> {
        PubSocket::accepting(Listener::on_port(address)?, high_water_mark)
    }

    /// Accepts the subscribers that call `listener`.
    pub(super) fn accepting(listener: Listener, high_water_mark: usize) -> io::Result<PubSocket> {
        listener.set_nonblocking()?;
        let local_address = listener.local_address()?;
        let shared = Arc::new(Shared {
            subscribers: Mutex::new(Vec::new()),
            high_water_mark,
            is_stopping: AtomicBool::new(false),
            places: ConnectionPlaces::new(MAX_SUBSCRIBERS),
            accept_failures: AcceptFailures::new(ZMQ_LISTENER_NAME),
            serving_threads: AtomicUsize::new(0),
            peak_serving_threads: AtomicUsize::new(0),
        });
        let accept_shared = Arc::clone(&shared);
        let (accept_stop, wait) = accept_wait()?;
        let accept_thread =
            thread::spawn(move || accept_subscribers(&listener, &wait, &accept_shared));
        Ok(PubSocket {
            local_address,
            shared,
            accept_stop,
            accept_thread: Some(accept_thread),
        })
    }

    /// The address it listens on, its port included when the system picked it; none on a Unix socket.
    #[must_use]
    pub fn local_address(&self) -> Option<SocketAddr> {
        self.local_address
    }

    /// Subscribers connected and past their handshake.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.shared.forget_the_gone().len()
    }

    /// The most threads that served a connection at once since the socket was bound.
    #[doc(hidden)]
    #[must_use]
    pub fn peak_serving_threads(&self) -> usize {
        self.shared.peak_serving_threads.load(Ordering::Acquire)
    }

    /// The places taken, a thread each.
    #[doc(hidden)]
    #[must_use]
    pub fn taken_places(&self) -> usize {
        self.shared.places.taken_count()
    }

    /// The places held by a connection that subscribed to nothing: a newcomer could take one.
    #[doc(hidden)]
    #[must_use]
    pub fn silent_places(&self) -> usize {
        self.shared.places.silent_count()
    }

    /// Sends the message `frame_bytes` (already framed) to every subscriber whose subscriptions
    /// match `topic`; a subscriber whose queue is full loses it.
    pub fn publish(&self, topic: &[u8], frame_bytes: Vec<u8>) {
        let message: FramedMessage = Arc::new(frame_bytes);
        for subscriber in self.shared.forget_the_gone().iter() {
            if !subscriber.wants(topic) {
                continue;
            }
            match subscriber.queue.try_send(Arc::clone(&message)) {
                Ok(()) | Err(NotQueued::Full) => {}
                Err(NotQueued::Gone) => {
                    subscriber.is_alive.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Stops accepting; connected subscribers are closed as their threads notice.
    pub fn stop(self) {
        let PubSocket {
            local_address: _,
            shared,
            accept_stop,
            accept_thread,
        } = self;
        shared.is_stopping.store(true, Ordering::Release);
        let mut subscribers = shared
            .subscribers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        subscribers.clear();
        drop(subscribers);
        drop(accept_stop);
        if let Some(handle) = accept_thread {
            // A panicked accept loop has nothing left to stop.
            handle.join().ok();
        }
    }
}

fn accept_subscribers(listener: &Listener, wait: &AcceptWait, shared: &Arc<Shared>) {
    loop {
        match listener.sleep(wait) {
            Ok(AcceptWake::ConnectionWaiting) => {}
            Ok(AcceptWake::Stopped) => return,
            Err(error) => {
                shared.accept_failures.take(&error, Instant::now());
                thread::sleep(ACCEPT_FAILURE_PAUSE);
                continue;
            }
        }
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) => {
                match shared.accept_failures.take(&error, Instant::now()) {
                    // The subscriber left before it was accepted.
                    AcceptStep::WaitForConnection => {}
                    AcceptStep::PauseAfterFailure => thread::sleep(ACCEPT_FAILURE_PAUSE),
                }
                continue;
            }
        };
        // Past the limit, the newcomer takes the place of the oldest subscriber that asked for nothing. Without one,
        // the connection closes here, with no thread made for it.
        let Some(slot) = shared.places.enter() else {
            continue;
        };
        // Held before its handshake: one that never ends it leaves its place as any other that says nothing.
        let subscriptions = Arc::new(Mutex::new(Vec::new()));
        let held_stream = match stream.try_clone() {
            Ok(held_stream) => held_stream,
            Err(error) => {
                crate::log_warning!("{ZMQ_LISTENER_NAME}: a connection could not start: {error}");
                continue;
            }
        };
        let is_alive = Arc::new(AtomicBool::new(true));
        slot.hold(SubscriberInPlace {
            stream: held_stream,
            is_alive: Arc::clone(&is_alive),
            subscriptions: Arc::clone(&subscriptions),
        });
        let connection_shared = Arc::clone(shared);
        let spawned = start_thread(ConnectionThread::ZmqSubscriber, move || {
            serve_subscriber(stream, &connection_shared, slot, &subscriptions, &is_alive);
        });
        if let Err(spawn_error) = spawned {
            // The connection and its place went with the closure the system refused.
            crate::log_warning!("{ZMQ_LISTENER_NAME}: no thread for a connection: {spawn_error}");
        }
    }
}

/// The handshake, then the writer thread and the subscriptions read until the end, which ends the
/// writer too.
fn serve_subscriber(
    mut stream: TcpStream,
    shared: &Shared,
    slot: ConnectionSlot,
    subscriptions: &Arc<Mutex<Vec<Vec<u8>>>>,
    is_alive: &Arc<AtomicBool>,
) {
    let _serving = ServingThread::new(shared);
    let ending = Ending {
        is_alive,
        is_stopping: &shared.is_stopping,
    };
    // An accepted socket keeps the listener's non-blocking mode on BSD systems (macOS).
    if stream.set_nonblocking(false).is_err() || handshake(&stream, ending).is_err() {
        return;
    }
    let Ok(writer_stream) = stream.try_clone() else {
        return;
    };
    let (queue, messages) = message_queue(shared.high_water_mark);
    let writer_alive = Arc::clone(is_alive);
    let slot = Arc::new(slot);
    let writer_slot = Arc::clone(&slot);
    let writer = start_thread(ConnectionThread::ZmqSubscriber, move || {
        write_messages(&writer_stream, &messages, &writer_alive);
        drop(writer_slot);
    });
    if let Err(spawn_error) = writer {
        crate::log_warning!(
            "{ZMQ_LISTENER_NAME}: no writer thread for a subscriber: {spawn_error}"
        );
        return;
    }
    let subscriber = Subscriber {
        subscriptions: Arc::clone(subscriptions),
        queue,
        is_alive: Arc::clone(is_alive),
    };
    shared
        .subscribers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(subscriber);
    let answer = |pong| shared.send_to(is_alive, pong);
    read_subscriptions(&mut stream, subscriptions, ending, &answer);
    is_alive.store(false, Ordering::Release);
    // The writer's queue goes with its subscriber, and its write under way with the sending side:
    // macOS refuses to shut both sides once the peer has shut its own, and leaves the write
    // waiting.
    drop(shared.forget_the_gone());
    stream.shutdown(Shutdown::Write).ok();
}

/// Greetings both ways, then `READY` both ways, all of it within [`HANDSHAKE_TIMEOUT`], and before `ending` comes.
fn handshake(stream: &TcpStream, ending: Ending<'_>) -> Result<(), ()> {
    let deadline = Instant::now().checked_add(HANDSHAKE_TIMEOUT).ok_or(())?;
    let mut timed_stream = HandshakeStream::new(stream, deadline, ending);
    shake_hands(&mut timed_stream, SocketType::Pub).map_err(drop)?;
    stream.set_read_timeout(None).map_err(drop)
}

/// A subscriber's connection for the time of its handshake. Every read is given what is left of the one time that
/// the whole handshake has: a timeout of the socket counts again at each read, and a subscriber that sent one byte
/// at a time, each within it, kept its place for as long as it liked.
struct HandshakeStream<'connection> {
    reader: TimedReader<&'connection TcpStream>,
    /// When the handshake must be over.
    deadline: Instant,
    /// Looked at while it waits: Windows does not tell the thread that reads that its place was given to somebody else.
    ending: Ending<'connection>,
}

impl<'connection> HandshakeStream<'connection> {
    fn new(
        stream: &'connection TcpStream,
        deadline: Instant,
        ending: Ending<'connection>,
    ) -> HandshakeStream<'connection> {
        HandshakeStream {
            reader: TimedReader::new(stream),
            deadline,
            ending,
        }
    }
}

impl Read for HandshakeStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let time_left = self.deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, HANDSHAKE_TOO_LONG));
        }
        let ending = self.ending;
        self.reader
            .read_unless_left(buffer, time_left, || ending.has_come())
    }
}

impl Write for HandshakeStream<'_> {
    // Our greeting and our `READY` are far smaller than the buffer of a socket: no write of the handshake waits
    // for the subscriber, and none needs a time of its own.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut stream = *self.reader.get_ref();
        stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut stream = *self.reader.get_ref();
        stream.flush()
    }
}

/// What ends the reading of a subscriber's frames, besides its connection.
#[derive(Clone, Copy)]
struct Ending<'subscriber> {
    /// Cleared once the subscriber is gone, or left for a newcomer.
    is_alive: &'subscriber AtomicBool,
    /// Set once the node stops.
    is_stopping: &'subscriber AtomicBool,
}

impl Ending<'_> {
    fn has_come(self) -> bool {
        !self.is_alive.load(Ordering::Acquire) || self.is_stopping.load(Ordering::Acquire)
    }
}

/// The connection of a subscriber past its handshake, as its thread reads it: until its end comes, whoever brings it.
struct SubscriberStream<'subscriber> {
    reader: TimedReader<&'subscriber TcpStream>,
    ending: Ending<'subscriber>,
    /// Its longest silence, when it said one.
    longest_silence: Option<Duration>,
}

impl Read for SubscriberStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let ending = self.ending;
        let longest = self.longest_silence.unwrap_or(Duration::MAX);
        self.reader
            .read_unless_left(buffer, longest, || ending.has_come())
    }
}

/// What a subscriber says that the publisher acts on.
enum Said {
    /// A heartbeat, to be answered.
    Heartbeat(Ping),
    /// A subscription taken or cancelled.
    Subscription(Subscription),
    /// Anything else, ignored.
    Nothing,
}

/// The next thing the subscriber says; an error ends its connection.
fn next_said(frames: &mut FrameReader<SubscriberStream<'_>>) -> Result<Said, ()> {
    let frame = frames.next_frame().map_err(drop)?.ok_or(())?;
    if let Some(ping) = Ping::parse(frame.kind, frame.body).map_err(drop)? {
        return Ok(Said::Heartbeat(ping));
    }
    let subscription = Subscription::parse(frame.kind, frame.body).map_err(drop)?;
    Ok(subscription.map_or(Said::Nothing, Said::Subscription))
}

fn read_subscriptions(
    stream: &mut TcpStream,
    subscriptions: &Mutex<Vec<Vec<u8>>>,
    ending: Ending<'_>,
    answer: &dyn Fn(FramedMessage),
) {
    let stream = SubscriberStream {
        reader: TimedReader::new(&*stream),
        ending,
        longest_silence: None,
    };
    let mut frames = FrameReader::new(stream, MAX_FRAME_BODY_BYTES);
    while !ending.has_come() {
        let Ok(said) = next_said(&mut frames) else {
            return;
        };
        let subscription = match said {
            Said::Nothing => continue,
            Said::Heartbeat(ping) => {
                frames.stream_mut().longest_silence = ping.time_to_live;
                answer(Arc::new(ping.pong()));
                continue;
            }
            Said::Subscription(subscription) => subscription,
        };
        let mut held = subscriptions.lock().unwrap_or_else(PoisonError::into_inner);
        match subscription {
            Subscription::Subscribe(prefix)
                if held.len() < MAX_SUBSCRIPTIONS_PER_SUBSCRIBER
                    && prefix.len() <= longest_useful_prefix_bytes() =>
            {
                held.push(prefix);
            }
            Subscription::Cancel(prefix) => {
                if let Some(position) = held.iter().position(|held_prefix| *held_prefix == prefix) {
                    held.remove(position);
                }
            }
            Subscription::Subscribe(_) => {}
        }
    }
}

fn write_messages(stream: &TcpStream, messages: &QueueExit<FramedMessage>, is_alive: &AtomicBool) {
    while let Ok(message) = messages.recv() {
        let is_gone = || !is_alive.load(Ordering::Acquire);
        if write_all_unless_left(stream, &message, is_gone).is_err() {
            is_alive.store(false, Ordering::Release);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::{
        Ending, HANDSHAKE_TIMEOUT, HandshakeStream, MAX_FRAME_BODY_BYTES,
        MAX_SUBSCRIPTIONS_PER_SUBSCRIBER, handshake, read_subscriptions,
    };
    use crate::clock::Instant;
    use crate::zmq::Topic;
    use crate::zmq::zmtp::{
        FrameKind, GREETING_BYTES, SocketType, greeting, shake_hands, write_frame,
    };

    static NEVER: AtomicBool = AtomicBool::new(false);
    static ALWAYS: AtomicBool = AtomicBool::new(true);
    /// Nobody ends the connection but the subscriber.
    const NO_ENDING: Ending<'_> = Ending {
        is_alive: &ALWAYS,
        is_stopping: &NEVER,
    };

    /// Two ends of one connection on the loopback: the subscriber's, then the socket's.
    fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let subscriber = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        (subscriber, stream)
    }

    /// The socket's end of a connection whose subscriber shook hands at once, and what the handshake answered.
    fn shake_hands_with_a_prompt_subscriber() -> (Result<(), ()>, TcpStream) {
        let (mut subscriber, stream) = connected_pair();
        let subscriber_side = thread::spawn(move || {
            shake_hands(&mut subscriber, SocketType::Sub).unwrap();
            subscriber
        });
        let outcome = handshake(&stream, NO_ENDING);
        drop(subscriber_side.join().unwrap());
        (outcome, stream)
    }

    #[test]
    fn passing_a_subscriber_that_shakes_hands_within_the_time_is_through() {
        let (outcome, _stream) = shake_hands_with_a_prompt_subscriber();

        assert_eq!(outcome, Ok(()));
    }

    /// Once the time of the handshake is over, nothing more is read, whatever waits in the socket.
    #[test]
    fn breaking_a_read_past_the_handshake_time_is_refused_as_timed_out() {
        let (mut subscriber, stream) = connected_pair();
        subscriber.write_all(&greeting()).unwrap();
        let mut past_its_time = HandshakeStream::new(&stream, Instant::now(), NO_ENDING);
        let mut first_byte = [0_u8; 1];

        let outcome = past_its_time.read(&mut first_byte);

        assert_eq!(
            outcome.map_err(|error| error.kind()),
            Err(ErrorKind::TimedOut)
        );
    }

    /// The time bounds the handshake, and nothing after it: a subscriber through it may stay silent for as long as
    /// it likes.
    #[test]
    fn neutral_a_subscriber_through_its_handshake_has_no_time_limit_left() {
        let (_outcome, stream) = shake_hands_with_a_prompt_subscriber();

        assert_eq!(stream.read_timeout().unwrap(), None);
    }

    /// The other way: what the socket writes during the handshake reaches the subscriber as it is.
    #[test]
    fn inverse_what_is_written_during_the_handshake_reaches_the_subscriber() {
        let (mut subscriber, stream) = connected_pair();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let mut within_its_time = HandshakeStream::new(&stream, deadline, NO_ENDING);

        within_its_time.write_all(&greeting()).unwrap();

        let mut received = [0_u8; GREETING_BYTES];
        subscriber.read_exact(&mut received).unwrap();
        assert_eq!(received, greeting());
    }

    /// A read is given what is left of the handshake time, never the whole of it again.
    #[test]
    fn derived_a_read_is_given_no_more_than_what_is_left_of_the_handshake_time() {
        let (_subscriber, stream) = connected_pair();
        let start = Instant::now();
        let mut soon_over =
            HandshakeStream::new(&stream, start + HANDSHAKE_TIMEOUT / 20, NO_ENDING);

        let outcome = soon_over.read(&mut [0_u8; 1]);

        let refused = outcome.map_err(|error| error.kind());
        assert_eq!(refused, Err(ErrorKind::TimedOut));
        let time_given = start.elapsed();
        assert!(time_given < HANDSHAKE_TIMEOUT / 2, "{time_given:?}");
    }

    /// The place of one that greets nobody is given to another: its thread ends at once, on Windows too, and not with the time of its handshake.
    #[test]
    fn breaking_a_handshake_whose_place_is_taken_ends_at_once() {
        let (_subscriber, stream) = connected_pair();
        let held = stream.try_clone().unwrap();
        let is_alive = AtomicBool::new(true);
        let ending = Ending {
            is_alive: &is_alive,
            is_stopping: &NEVER,
        };
        let start = Instant::now();

        let outcome = thread::scope(|scope| {
            let serving = scope.spawn(|| handshake(&stream, ending));
            thread::sleep(Duration::from_millis(100));
            is_alive.store(false, Ordering::Release);
            held.shutdown(Shutdown::Both).unwrap();
            serving.join().unwrap()
        });

        assert_eq!(outcome, Err(()));
        let time_taken = start.elapsed();
        assert!(time_taken < HANDSHAKE_TIMEOUT / 2, "{time_taken:?}");
    }

    /// The first byte of a ZMTP 3.0 subscription message, and of a cancellation.
    const SUBSCRIBE: u8 = 1;
    const CANCEL: u8 = 0;
    /// The longest topic one frame carries, after the byte that says what it is.
    const LONGEST_TOPIC_BYTES: usize = MAX_FRAME_BODY_BYTES - 1;

    fn frame_of(kind: u8, topic: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        message.extend_from_slice(topic);
        let mut frame = Vec::new();
        write_frame(&mut frame, FrameKind::LastMessagePart, &message);
        frame
    }

    /// The topics held for a subscriber that sends `frames`, then ends its side.
    fn topics_held_after(frames: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut subscriber = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let sender = thread::spawn(move || {
            for frame in &frames {
                subscriber.write_all(frame).unwrap();
            }
            subscriber.shutdown(Shutdown::Write).unwrap();
        });
        let subscriptions = Mutex::new(Vec::new());
        let is_alive = AtomicBool::new(true);
        let is_stopping = AtomicBool::new(false);
        let ending = Ending {
            is_alive: &is_alive,
            is_stopping: &is_stopping,
        };
        read_subscriptions(&mut stream, &subscriptions, ending, &|_pong| {});
        sender.join().unwrap();
        subscriptions.into_inner().unwrap()
    }

    fn total_bytes(topics: &[Vec<u8>]) -> usize {
        topics.iter().map(Vec::len).sum()
    }

    /// No topic of the node is longer than nine bytes: a longer subscription matches nothing, and
    /// is memory held for nothing.
    #[test]
    fn breaking_subscriptions_are_bounded_in_bytes() {
        let longest_name = Topic::ALL.iter().map(|topic| topic.name().len()).max();
        let useful_bytes = MAX_SUBSCRIPTIONS_PER_SUBSCRIBER * longest_name.unwrap();
        let longest_topic = vec![b'x'; LONGEST_TOPIC_BYTES];
        let frames = vec![frame_of(SUBSCRIBE, &longest_topic); MAX_SUBSCRIPTIONS_PER_SUBSCRIBER];

        let held_bytes = total_bytes(&topics_held_after(frames));

        assert!(held_bytes <= useful_bytes, "{held_bytes} bytes");
    }

    /// The number is bounded too: one subscription past the limit is not kept.
    #[test]
    fn derived_the_subscription_past_the_limit_is_not_kept() {
        let frames = vec![frame_of(SUBSCRIBE, b"rawtx"); MAX_SUBSCRIPTIONS_PER_SUBSCRIBER + 1];

        let held = topics_held_after(frames);

        assert_eq!(held.len(), MAX_SUBSCRIPTIONS_PER_SUBSCRIBER);
    }

    #[test]
    fn neutral_every_topic_of_the_node_is_kept_as_asked() {
        let names = Topic::ALL.map(|topic| topic.name().as_bytes().to_vec());
        let frames = names.iter().map(|name| frame_of(SUBSCRIBE, name)).collect();

        assert_eq!(topics_held_after(frames), names);
    }

    #[test]
    fn inverse_a_cancelled_subscription_gives_its_memory_back() {
        let frames = vec![frame_of(SUBSCRIBE, b"rawtx"), frame_of(CANCEL, b"rawtx")];

        assert_eq!(topics_held_after(frames), Vec::<Vec<u8>>::new());
    }
}
