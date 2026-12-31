//! ZMQ notifications: five topics, each message three frames, the topic, the body, and the topic's
//! own sequence number (four bytes, little-endian), on ZMTP 3.1 PUB sockets written here ([`zmtp`],
//! [`socket`]), at the addresses the operator gives ([`address`]).

pub mod address;
mod listener;
mod message_queue;
#[cfg(target_os = "linux")]
mod network_card;
pub mod socket;
#[cfg(unix)]
mod socket_file;
/// The ZMTP codec, a crate of its own so that the pool's subscriber shares it without depending on
/// the node; re-exported here under its old path.
pub use bitcoin2050_zmtp as zmtp;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin2050_primitives::{IdentifiedBlock, TransactionEncoding, Txid};

use crate::rpc::context::ZmqPublisherFacts;
use crate::services::notifications::{BlockEvent, ChainNotifications, DownloadState};
use address::{PublisherAddress, UnusableAddress};
use bitcoin2050_zmtp::encode_message;
use listener::Listener;
use message_queue::NO_MARK;
use socket::{MAX_SUBSCRIBERS, PubSocket};

/// The messages kept for a subscriber that does not read them; the next are dropped.
pub const DEFAULT_HIGH_WATER_MARK: usize = 1_000;
/// The labels of the `sequence` topic.
const BLOCK_CONNECTED_LABEL: u8 = b'C';
const BLOCK_DISCONNECTED_LABEL: u8 = b'D';
const TRANSACTION_ADDED_LABEL: u8 = b'A';
const TRANSACTION_REMOVED_LABEL: u8 = b'R';

/// A topic the node publishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Topic {
    /// `hashblock`.
    HashBlock,
    /// `hashtx`.
    HashTransaction,
    /// `rawblock`.
    RawBlock,
    /// `rawtx`.
    RawTransaction,
    Sequence,
}

impl Topic {
    /// Every topic, in the order the node lists them (`getzmqnotifications`).
    pub const ALL: [Topic; 5] = [
        Topic::HashBlock,
        Topic::HashTransaction,
        Topic::RawBlock,
        Topic::RawTransaction,
        Topic::Sequence,
    ];

    /// The topic's first frame.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Topic::HashBlock => "hashblock",
            Topic::HashTransaction => "hashtx",
            Topic::RawBlock => "rawblock",
            Topic::RawTransaction => "rawtx",
            Topic::Sequence => "sequence",
        }
    }

    /// The option that enables it (`-zmqpubhashblock`…) and its notification's name.
    #[must_use]
    pub fn notification_name(self) -> String {
        format!("pub{}", self.name())
    }
}

/// One topic to publish, where, with its high-water mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherSetting {
    pub topic: Topic,
    pub address: PublisherAddress,
    /// Messages a subscriber may lag before losing new ones; 0 for one that loses none, however late.
    pub high_water_mark: usize,
}

/// Why the node publishes nothing: the first address where it cannot listen.
#[derive(Debug)]
pub struct PublishRefusal {
    topic: Topic,
    address: PublisherAddress,
    cause: RefusalCause,
}

#[derive(Debug)]
enum RefusalCause {
    /// No computer has such an address.
    Unusable(UnusableAddress),
    /// The system's reason, on this one.
    NotListening(io::Error),
}

impl fmt::Display for RefusalCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefusalCause::Unusable(reason) => write!(formatter, "{reason}"),
            RefusalCause::NotListening(error) => write!(formatter, "{error}"),
        }
    }
}

impl fmt::Display for PublishRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "nothing is published over ZMQ, for the node cannot listen at the address of -zmq{}, '{}': {}",
            self.topic.notification_name(),
            self.address,
            self.cause
        )
    }
}

impl std::error::Error for PublishRefusal {}

/// One topic's notifier: its socket and its own sequence (`nSequence`).
struct Notifier {
    topic: Topic,
    socket: Arc<PubSocket>,
    next_sequence: AtomicU32,
    setting: PublisherSetting,
}

impl Notifier {
    /// Topic, body, then the sequence, which then grows.
    fn send(&self, body: &[u8]) {
        let sequence = self.next_sequence.fetch_add(1, Ordering::AcqRel);
        let topic = self.topic.name().as_bytes();
        let sequence_bytes = sequence.to_le_bytes();
        self.socket
            .publish(topic, encode_message(&[topic, body, &sequence_bytes]));
    }
}

/// The ZMQ publishers of the node.
pub struct ZmqPublishers {
    notifiers: Vec<Notifier>,
}

impl fmt::Debug for ZmqPublishers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ZmqPublishers")
            .field("topic_count", &self.notifiers.len())
            .finish()
    }
}

impl ZmqPublishers {
    /// Binds the sockets of `settings`, one per address.
    ///
    /// # Errors
    ///
    /// [`PublishRefusal`] for the first address where the node cannot listen: nothing is published at the others either, and
    /// whoever counts on them all learns it at once.
    pub fn bind(settings: &[PublisherSetting]) -> Result<ZmqPublishers, PublishRefusal> {
        let mut sockets: Vec<(PublisherAddress, Arc<PubSocket>)> = Vec::new();
        let mut notifiers = Vec::with_capacity(settings.len());
        let mut ordered = settings.to_vec();
        ordered.sort_by_key(|setting| setting.topic);
        for setting in ordered {
            let socket = shared_socket(&mut sockets, &setting).map_err(|cause| PublishRefusal {
                topic: setting.topic,
                address: setting.address.clone(),
                cause,
            })?;
            notifiers.push(Notifier {
                topic: setting.topic,
                socket,
                next_sequence: AtomicU32::new(0),
                setting,
            });
        }
        Ok(ZmqPublishers { notifiers })
    }

    /// What `getzmqnotifications` lists.
    #[must_use]
    pub fn facts(&self) -> Vec<ZmqPublisherFacts> {
        let mut facts = Vec::with_capacity(self.notifiers.len());
        for notifier in &self.notifiers {
            facts.push(ZmqPublisherFacts {
                notification: notifier.topic.notification_name(),
                address: notifier.setting.address.to_string(),
                high_water_mark: u64::try_from(notifier.setting.high_water_mark)
                    .unwrap_or(u64::MAX),
            });
        }
        facts
    }

    /// What the log says of each address that other computers call: anybody there reads what is published, as ZMQ asks for no
    /// password.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for notifier in &self.notifiers {
            let Some(address) = notifier.socket.local_address() else {
                continue;
            };
            if address.ip().to_canonical().is_loopback() {
                continue;
            }
            let topic = notifier.topic.notification_name();
            warnings.push(format!(
                "Whoever reaches {address} reads what -zmq{topic} publishes, without a password, and may take the {MAX_SUBSCRIBERS} places of its subscribers: let a firewall choose who does"
            ));
            if notifier.setting.high_water_mark == NO_MARK {
                warnings.push(format!(
                    "-zmq{topic}hwm=0 keeps every message for a subscriber that reads none, and one that reaches {address} may fill the memory"
                ));
            }
        }
        warnings
    }

    /// The address each topic listens on, after the bind; none for a Unix socket.
    #[must_use]
    pub fn local_address_of(&self, topic: Topic) -> Option<SocketAddr> {
        let notifier = self
            .notifiers
            .iter()
            .find(|notifier| notifier.topic == topic)?;
        notifier.socket.local_address()
    }

    fn send_to(&self, topic: Topic, body: &[u8]) {
        for notifier in &self.notifiers {
            if notifier.topic == topic {
                notifier.send(body);
            }
        }
    }

    fn publishes(&self, topic: Topic) -> bool {
        self.notifiers
            .iter()
            .any(|notifier| notifier.topic == topic)
    }

    /// `hashtx` and `rawtx` of each transaction of `block`, encoded only when `rawtx` is published.
    fn notify_transactions_of(&self, block: &IdentifiedBlock) {
        let is_published_whole = self.publishes(Topic::RawTransaction);
        let transactions = block.block().transactions.iter();
        for (transaction, identifiers) in transactions.zip(block.identifiers()) {
            self.notify_transaction_hash(identifiers.txid);
            if is_published_whole {
                #[cfg(test)]
                TRANSACTIONS_ENCODED.set(TRANSACTIONS_ENCODED.get() + 1);
                let bytes = transaction.encode(TransactionEncoding::WithWitness);
                self.send_to(Topic::RawTransaction, &bytes);
            }
        }
    }

    /// `hashtx`.
    fn notify_transaction_hash(&self, txid: Txid) {
        let hash = display_order(txid.as_hash().as_bytes());
        self.send_to(Topic::HashTransaction, &hash);
    }

    /// `hashtx` and `rawtx`.
    fn notify_transaction(&self, txid: Txid, transaction_bytes: &[u8]) {
        self.notify_transaction_hash(txid);
        self.send_to(Topic::RawTransaction, transaction_bytes);
    }

    /// The hash in display order, the label, the mempool sequence when there is one.
    fn notify_sequence(&self, hash: &[u8; 32], label: u8, mempool_sequence: Option<u64>) {
        let mut body = display_order(hash).to_vec();
        body.push(label);
        if let Some(sequence) = mempool_sequence {
            body.extend_from_slice(&sequence.to_le_bytes());
        }
        self.send_to(Topic::Sequence, &body);
    }
}

/// The socket bound to `setting`'s address: the one already bound there, or a new one.
fn shared_socket(
    sockets: &mut Vec<(PublisherAddress, Arc<PubSocket>)>,
    setting: &PublisherSetting,
) -> Result<Arc<PubSocket>, RefusalCause> {
    for (address, socket) in sockets.iter() {
        if *address == setting.address {
            return Ok(Arc::clone(socket));
        }
    }
    let place = setting.address.place().map_err(RefusalCause::Unusable)?;
    let socket = Listener::listening_at(place)
        .and_then(|listener| PubSocket::accepting(listener, setting.high_water_mark))
        .map_err(RefusalCause::NotListening)?;
    let socket = Arc::new(socket);
    sockets.push((setting.address.clone(), Arc::clone(&socket)));
    Ok(socket)
}

/// A hash in the display order.
fn display_order(bytes: &[u8; 32]) -> [u8; 32] {
    let mut reversed = *bytes;
    reversed.reverse();
    reversed
}

impl ChainNotifications for ZmqPublishers {
    fn block_connected(&self, block: &BlockEvent<'_>) {
        self.notify_transactions_of(block.block);
        self.notify_sequence(
            block.block_hash.as_hash().as_bytes(),
            BLOCK_CONNECTED_LABEL,
            None,
        );
    }

    fn block_disconnected(&self, block: &BlockEvent<'_>) {
        self.notify_transactions_of(block.block);
        self.notify_sequence(
            block.block_hash.as_hash().as_bytes(),
            BLOCK_DISCONNECTED_LABEL,
            None,
        );
    }

    fn tip_updated(&self, block: &BlockEvent<'_>, state: DownloadState) {
        if state == DownloadState::InitialDownload {
            return;
        }
        self.send_to(
            Topic::HashBlock,
            &display_order(block.block_hash.as_hash().as_bytes()),
        );
        if self.publishes(Topic::RawBlock) {
            let bytes = block.block.block().encode(TransactionEncoding::WithWitness);
            self.send_to(Topic::RawBlock, &bytes);
        }
    }

    fn transaction_added(&self, txid: Txid, transaction_bytes: &[u8], mempool_sequence: u64) {
        self.notify_transaction(txid, transaction_bytes);
        self.notify_sequence(
            txid.as_hash().as_bytes(),
            TRANSACTION_ADDED_LABEL,
            Some(mempool_sequence),
        );
    }

    fn transaction_removed(&self, txid: Txid, mempool_sequence: u64) {
        self.notify_sequence(
            txid.as_hash().as_bytes(),
            TRANSACTION_REMOVED_LABEL,
            Some(mempool_sequence),
        );
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the transactions of blocks this thread encoded.
    static TRANSACTIONS_ENCODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod bounds_tests;

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    #[cfg(unix)]
    use std::path::Path;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::zmtp::{FrameKind, GREETING_BYTES, greeting, write_frame};
    use super::*;
    use crate::clock::Instant;
    use crate::test_blocks::{genesis_bytes, identified_genesis};

    /// Where a subscriber calls. The connection to a Unix socket is a `TcpStream` as well, as on the publisher's side.
    pub(super) trait Door {
        fn call(&self) -> TcpStream;
    }

    impl<Same: Door + ?Sized> Door for &Same {
        fn call(&self) -> TcpStream {
            Same::call(self)
        }
    }

    impl Door for SocketAddr {
        fn call(&self) -> TcpStream {
            TcpStream::connect(self).unwrap()
        }
    }

    #[cfg(unix)]
    impl Door for Path {
        fn call(&self) -> TcpStream {
            let stream = std::os::unix::net::UnixStream::connect(self).unwrap();
            TcpStream::from(std::os::fd::OwnedFd::from(stream))
        }
    }

    /// A subscriber speaking ZMTP 3.1 from the specification, independently of the node's socket
    /// code: greeting, `READY` as `SUB`, then a `SUBSCRIBE` command.
    pub(super) fn subscribe(door: impl Door, topic: &[u8]) -> TcpStream {
        let mut subscription = vec![9];
        subscription.extend_from_slice(b"SUBSCRIBE");
        subscription.extend_from_slice(topic);
        shake_hands_then_send(door, Some(&subscription))
    }

    /// A subscriber that shakes hands, sends the command `after_ready` if any, and then says nothing more.
    pub(super) fn shake_hands_then_send(door: impl Door, after_ready: Option<&[u8]>) -> TcpStream {
        let mut stream = door.call();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(&greeting()).unwrap();
        let mut their_greeting = [0_u8; GREETING_BYTES];
        stream.read_exact(&mut their_greeting).unwrap();
        let mut ready = vec![5];
        ready.extend_from_slice(b"READY");
        ready.push(11);
        ready.extend_from_slice(b"Socket-Type");
        ready.extend_from_slice(&3_u32.to_be_bytes());
        ready.extend_from_slice(b"SUB");
        let mut frames = Vec::new();
        write_frame(&mut frames, FrameKind::Command, &ready);
        if let Some(command) = after_ready {
            write_frame(&mut frames, FrameKind::Command, command);
        }
        stream.write_all(&frames).unwrap();
        let mut their_ready_head = [0_u8; 2];
        stream.read_exact(&mut their_ready_head).unwrap();
        let mut their_ready = vec![0_u8; usize::from(their_ready_head[1])];
        stream.read_exact(&mut their_ready).unwrap();
        stream
    }

    pub(super) fn read_message(stream: &mut TcpStream) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        loop {
            let mut flags = [0_u8; 1];
            stream.read_exact(&mut flags).unwrap();
            let has_a_long_size = flags[0] & 2 != 0;
            let mut size_bytes = [0_u8; 8];
            let first_of_the_size = if has_a_long_size { 0 } else { 7 };
            stream
                .read_exact(&mut size_bytes[first_of_the_size..])
                .unwrap();
            let size = usize::try_from(u64::from_be_bytes(size_bytes)).unwrap();
            let mut body = vec![0_u8; size];
            stream.read_exact(&mut body).unwrap();
            frames.push(body);
            let has_more = flags[0] & 1 != 0;
            if !has_more {
                return frames;
            }
        }
    }

    fn publishers(topics: &[Topic]) -> ZmqPublishers {
        crate::test_open_files::make_room_for_many_files();
        let settings: Vec<PublisherSetting> = topics
            .iter()
            .map(|topic| PublisherSetting {
                topic: *topic,
                address: "tcp://127.0.0.1:0".parse().unwrap(),
                high_water_mark: DEFAULT_HIGH_WATER_MARK,
            })
            .collect();
        ZmqPublishers::bind(&settings).unwrap()
    }

    fn wait_for_subscriber(publishers: &ZmqPublishers) {
        wait_until(|| {
            let mut notifiers = publishers.notifiers.iter();
            notifiers.any(|notifier| notifier.socket.subscriber_count() > 0)
        });
    }

    fn wait_for_subscriber_of(publishers: &ZmqPublishers, topic: Topic) {
        wait_until(|| {
            let mut notifiers = publishers.notifiers.iter();
            notifiers
                .any(|notifier| notifier.topic == topic && notifier.socket.subscriber_count() > 0)
        });
    }

    pub(super) fn wait_until(is_subscribed: impl Fn() -> bool) {
        let started = Instant::now();
        while !is_subscribed() {
            assert!(started.elapsed() < Duration::from_secs(10), "no subscriber");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    pub(super) fn block_event(block: &IdentifiedBlock) -> BlockEvent<'_> {
        BlockEvent {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
            height: 1,
            block,
        }
    }

    #[test]
    fn passing_a_new_tip_reaches_a_hashblock_subscriber_with_the_three_frames() {
        let publishers = publishers(&[Topic::HashBlock]);
        let mut stream = subscribe(
            publishers.local_address_of(Topic::HashBlock).unwrap(),
            b"hashblock",
        );
        wait_for_subscriber(&publishers);
        publishers.tip_updated(
            &block_event(&identified_genesis()),
            DownloadState::Following,
        );
        let frames = read_message(&mut stream);
        assert_eq!(
            frames,
            vec![b"hashblock".to_vec(), vec![7; 32], vec![0, 0, 0, 0]]
        );
    }

    #[test]
    fn passing_a_block_is_published_whole_with_its_transactions() {
        let publishers = publishers(&[
            Topic::HashTransaction,
            Topic::RawTransaction,
            Topic::RawBlock,
        ]);
        let block = identified_genesis();
        let coinbase = &block.block().transactions[0];
        let bodies = [
            (
                Topic::HashTransaction,
                "hashtx",
                display_order(coinbase.txid().as_hash().as_bytes()).to_vec(),
            ),
            (
                Topic::RawTransaction,
                "rawtx",
                coinbase.encode(TransactionEncoding::WithWitness),
            ),
            (Topic::RawBlock, "rawblock", genesis_bytes()),
        ];
        for (topic, name, body) in bodies {
            let address = publishers.local_address_of(topic).unwrap();
            let mut stream = subscribe(address, name.as_bytes());
            wait_for_subscriber_of(&publishers, topic);

            publishers.block_connected(&block_event(&block));
            publishers.tip_updated(&block_event(&block), DownloadState::Following);

            let frames = read_message(&mut stream);
            assert_eq!(frames[..2], [name.as_bytes().to_vec(), body], "{name}");
        }
    }

    /// A block has thousands of transactions, and most who listen want no more than its hash.
    #[test]
    fn derived_nothing_is_encoded_for_who_publishes_the_hashes_alone() {
        let block = identified_genesis();
        let encoded_for = |topics: &[Topic]| {
            let publishers = publishers(topics);
            TRANSACTIONS_ENCODED.set(0);
            publishers.block_connected(&block_event(&block));
            publishers.tip_updated(&block_event(&block), DownloadState::Following);
            publishers.block_disconnected(&block_event(&block));
            TRANSACTIONS_ENCODED.get()
        };

        let hashes = [Topic::HashBlock, Topic::HashTransaction, Topic::Sequence];
        assert_eq!(encoded_for(&hashes), 0);
        assert_eq!(encoded_for(&[Topic::RawTransaction]), 2);
    }

    /// With every place but one taken by connections still greeting, a subscriber within the limit
    /// gets its topics.
    #[test]
    fn neutral_a_subscriber_within_the_limit_still_receives_its_topics() {
        let publishers = publishers(&[Topic::HashBlock]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut greeting_only = Vec::with_capacity(MAX_SUBSCRIBERS - 1);
        for _ in 0..MAX_SUBSCRIBERS - 1 {
            let mut connection = TcpStream::connect(address).unwrap();
            let mut their_greeting = [0_u8; GREETING_BYTES];
            connection.read_exact(&mut their_greeting).unwrap();
            greeting_only.push(connection);
        }
        let mut stream = subscribe(address, b"hashblock");
        wait_for_subscriber(&publishers);

        publishers.tip_updated(
            &block_event(&identified_genesis()),
            DownloadState::Following,
        );

        let frames = read_message(&mut stream);
        assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
        drop(greeting_only);
    }

    /// Every place taken by subscribers that shook hands and asked for nothing, for as long as they like: one that
    /// subscribes still gets in, in the place of the oldest of them, and receives its topic.
    #[test]
    fn breaking_subscribers_that_ask_for_nothing_leave_their_place_to_one_that_subscribes() {
        let publishers = publishers(&[Topic::HashBlock]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut asking_nothing = Vec::with_capacity(MAX_SUBSCRIBERS);
        for _ in 0..MAX_SUBSCRIBERS {
            asking_nothing.push(shake_hands_then_send(address, None));
        }

        let mut stream = subscribe(address, b"hashblock");

        let mut left_to_read = Vec::new();
        assert_eq!(asking_nothing[0].read_to_end(&mut left_to_read).unwrap(), 0);
        wait_until_it_receives(&publishers, &mut stream);
        let frames = read_message(&mut stream);
        assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
    }

    /// Every place taken by `strangers`: one that subscribes gets in all the same, at once, and receives its topic.
    fn one_that_subscribes_gets_in_past(strangers: impl Fn(SocketAddr) -> TcpStream) {
        let publishers = publishers(&[Topic::HashBlock]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut in_place = Vec::with_capacity(MAX_SUBSCRIBERS);
        for _ in 0..MAX_SUBSCRIBERS {
            in_place.push(strangers(address));
        }

        let mut stream = subscribe(address, b"hashblock");

        wait_until_it_receives(&publishers, &mut stream);
        let frames = read_message(&mut stream);
        assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
    }

    #[test]
    fn breaking_greetings_that_never_end_leave_their_place_to_one_that_subscribes() {
        one_that_subscribes_gets_in_past(|address| {
            let mut stranger = TcpStream::connect(address).unwrap();
            stranger
                .write_all(&greeting()[..GREETING_BYTES / 2])
                .unwrap();
            stranger
        });
    }

    #[test]
    fn breaking_subscriptions_that_no_topic_matches_leave_their_place_to_one_that_does() {
        one_that_subscribes_gets_in_past(|address| subscribe(address, b"nothing"));
    }

    /// How long a connection of the slow greeting waits between two bytes: well within the time that one read is given.
    const SLOW_GREETING_PAUSE: Duration = Duration::from_secs(3);
    /// How long the test waits for the socket to close a connection whose handshake lasted too long.
    const SLOW_GREETING_END_WAIT: Duration = Duration::from_secs(5);

    /// Sends the first bytes of a greeting through every one of `connections`, one byte and then a pause, for longer
    /// than a whole handshake may last.
    pub(super) fn greet_byte_by_byte_past_the_handshake_time(connections: &mut [TcpStream]) {
        let pauses_in_a_handshake =
            socket::HANDSHAKE_TIMEOUT.as_secs() / SLOW_GREETING_PAUSE.as_secs();
        let byte_count = usize::try_from(pauses_in_a_handshake).unwrap() + 1;
        for greeting_byte in greeting().iter().take(byte_count) {
            for connection in connections.iter_mut() {
                // One that the socket closed already takes no more bytes: the test asserts it afterwards.
                let _is_closed_already = connection.write_all(&[*greeting_byte]).is_err();
            }
            std::thread::sleep(SLOW_GREETING_PAUSE);
        }
    }

    /// Whether the socket closed `connection`: its bytes end, where one kept open makes the read wait its whole time.
    pub(super) fn is_closed_by_the_socket(connection: &mut TcpStream) -> bool {
        if let Err(refusal) = connection.set_read_timeout(Some(SLOW_GREETING_END_WAIT)) {
            // macOS sets nothing on a connection whose other end is closed.
            return refusal.kind() == io::ErrorKind::InvalidInput;
        }
        let mut left_to_read = Vec::new();
        match connection.read_to_end(&mut left_to_read) {
            Ok(_) => true,
            Err(error) => !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
        }
    }

    /// Every place taken by connections that greet one byte at a time, each byte well within the time that one read
    /// is given: the handshake has one time for the whole of it. They are closed once it is over, and one that
    /// subscribes then gets in and receives its topic.
    #[test]
    fn breaking_connections_that_greet_byte_by_byte_lose_their_places_after_the_handshake_time() {
        let publishers = publishers(&[Topic::HashBlock]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut slow_greeters = Vec::with_capacity(MAX_SUBSCRIBERS);
        for _ in 0..MAX_SUBSCRIBERS {
            slow_greeters.push(TcpStream::connect(address).unwrap());
        }

        greet_byte_by_byte_past_the_handshake_time(&mut slow_greeters);

        for (place, connection) in slow_greeters.iter_mut().enumerate() {
            assert!(
                is_closed_by_the_socket(connection),
                "the connection in place {place} greets one byte at a time and keeps its place past the time of a handshake"
            );
        }
        let mut stream = subscribe(address, b"hashblock");
        wait_until_it_receives(&publishers, &mut stream);
        let frames = read_message(&mut stream);
        assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
    }

    /// Publishes a block until every one of `subscribers` has read its topic.
    pub(super) fn publish_to_all(publishers: &ZmqPublishers, subscribers: &mut [TcpStream]) {
        publishers.tip_updated(
            &block_event(&identified_genesis()),
            DownloadState::Following,
        );
        for subscriber in subscribers {
            let frames = read_message(subscriber);
            assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
        }
    }

    /// Subscribers that asked for a topic keep their places: when they hold them all, the newcomer is refused, and none
    /// of them is closed.
    #[test]
    fn neutral_subscribers_that_asked_for_a_topic_are_not_closed_for_a_newcomer() {
        let publishers = publishers(&[Topic::HashBlock]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut holders = Vec::with_capacity(MAX_SUBSCRIBERS);
        for _ in 0..MAX_SUBSCRIBERS {
            let mut subscriber = subscribe(address, b"hashblock");
            // Its subscription is held once a block reaches it.
            while publishers.notifiers[0].socket.subscriber_count() <= holders.len() {
                std::thread::sleep(Duration::from_millis(2));
            }
            wait_until_it_receives(&publishers, &mut subscriber);
            holders.push(subscriber);
        }

        let mut newcomer = TcpStream::connect(address).unwrap();

        newcomer
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut their_greeting = Vec::new();
        let is_refused = match newcomer.read_to_end(&mut their_greeting) {
            Ok(_) => their_greeting.is_empty(),
            Err(error) => error.kind() == io::ErrorKind::ConnectionReset,
        };
        assert!(is_refused);
        for subscriber in &mut holders {
            drain(subscriber);
        }
        publish_to_all(&publishers, &mut holders);
    }

    /// Publishes blocks until `subscriber` shows one on its way.
    pub(super) fn wait_until_it_receives(publishers: &ZmqPublishers, subscriber: &mut TcpStream) {
        let deadline = Instant::now() + Duration::from_secs(10);
        subscriber.set_nonblocking(true).unwrap();
        let mut first_byte = [0_u8; 1];
        while !subscriber
            .peek(&mut first_byte)
            .is_ok_and(|count| count == 1)
        {
            assert!(Instant::now() < deadline, "the subscriber was never served");
            publishers.tip_updated(
                &block_event(&identified_genesis()),
                DownloadState::Following,
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        subscriber.set_nonblocking(false).unwrap();
    }

    /// Reads what `subscriber` was sent so far, and leaves the rest of its life to the next message.
    pub(super) fn drain(subscriber: &mut TcpStream) {
        subscriber.set_nonblocking(true).unwrap();
        let mut received = [0_u8; 4_096];
        while subscriber.read(&mut received).is_ok_and(|count| count > 0) {}
        subscriber.set_nonblocking(false).unwrap();
    }

    fn setting(topic: Topic, address: &str, high_water_mark: usize) -> PublisherSetting {
        PublisherSetting {
            topic,
            address: address.parse().unwrap(),
            high_water_mark,
        }
    }

    fn refusal_of(settings: &[PublisherSetting]) -> String {
        ZmqPublishers::bind(settings).unwrap_err().to_string()
    }

    /// One address is wrong: the others publish nothing either, and the first wrong one is named with its option.
    #[test]
    fn breaking_one_address_where_nobody_can_listen_publishes_nothing_at_all() {
        let good = setting(Topic::HashBlock, "tcp://127.0.0.1:0", 1);

        let refusal = refusal_of(&[good, setting(Topic::RawTransaction, "foo", 1)]);

        assert_eq!(
            refusal,
            "nothing is published over ZMQ, for the node cannot listen at the address of -zmqpubrawtx, 'foo': it starts neither with tcp:// nor with unix:"
        );
    }

    #[test]
    fn breaking_a_port_that_another_program_holds_is_told_with_the_reason_of_the_system() {
        let other_program = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("tcp://{}", other_program.local_addr().unwrap());

        let refusal = refusal_of(&[setting(Topic::HashBlock, &address, 1)]);

        let start = format!(
            "nothing is published over ZMQ, for the node cannot listen at the address of -zmqpubhashblock, '{address}': "
        );
        let reason = refusal.strip_prefix(&start).unwrap();
        assert!(reason.contains("os error"), "{reason}");
    }

    /// Other computers read what is published there: the log says so, and the loopback is spoken of to nobody.
    #[test]
    fn derived_an_address_open_to_a_network_has_its_warning() {
        let everywhere = setting(Topic::HashBlock, "tcp://*:0", 1);
        let without_a_mark = setting(Topic::RawBlock, "tcp://0.0.0.0:0", NO_MARK);
        let at_home = setting(Topic::Sequence, "tcp://127.0.0.1:0", NO_MARK);

        let publishers = ZmqPublishers::bind(&[everywhere, without_a_mark, at_home]).unwrap();

        let of_hashblock = publishers.local_address_of(Topic::HashBlock).unwrap();
        let of_rawblock = publishers.local_address_of(Topic::RawBlock).unwrap();
        let reads = "without a password, and may take the 64 places of its subscribers: let a firewall choose who does";
        assert_eq!(
            publishers.warnings(),
            [
                format!(
                    "Whoever reaches {of_hashblock} reads what -zmqpubhashblock publishes, {reads}"
                ),
                format!(
                    "Whoever reaches {of_rawblock} reads what -zmqpubrawblock publishes, {reads}"
                ),
                format!(
                    "-zmqpubrawblockhwm=0 keeps every message for a subscriber that reads none, and one that reaches {of_rawblock} may fill the memory"
                ),
            ]
        );
    }

    #[test]
    fn neutral_the_calls_list_each_address_as_it_was_given() {
        let settings = [
            setting(Topic::HashTransaction, "tcp://*:0", 7),
            setting(Topic::HashBlock, "tcp://127.0.0.1:0", 1_000),
        ];

        let facts = ZmqPublishers::bind(&settings).unwrap().facts();

        let listed: Vec<(&str, &str, u64)> = facts
            .iter()
            .map(|fact| {
                let (notification, address) = (&fact.notification, &fact.address);
                (
                    notification.as_str(),
                    address.as_str(),
                    fact.high_water_mark,
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("pubhashblock", "tcp://127.0.0.1:0", 1_000),
                ("pubhashtx", "tcp://*:0", 7),
            ]
        );
    }

    #[test]
    fn neutral_the_initial_download_publishes_no_tip() {
        let publishers = publishers(&[Topic::HashBlock, Topic::Sequence]);
        let address = publishers.local_address_of(Topic::HashBlock).unwrap();
        let mut stream = subscribe(address, b"");
        wait_for_subscriber(&publishers);
        publishers.tip_updated(
            &block_event(&identified_genesis()),
            DownloadState::InitialDownload,
        );
        publishers.transaction_removed(Txid::from_hash(Hash256::from_bytes([1; 32])), 9);
        let frames = read_message(&mut stream);
        assert_eq!(
            frames.first().map(Vec::as_slice),
            Some(b"sequence".as_slice())
        );
    }

    #[test]
    fn inverse_connect_then_disconnect_send_c_then_d_with_rising_sequences() {
        let publishers = publishers(&[Topic::Sequence]);
        let mut stream = subscribe(
            publishers.local_address_of(Topic::Sequence).unwrap(),
            b"sequence",
        );
        wait_for_subscriber(&publishers);
        publishers.block_connected(&block_event(&identified_genesis()));
        publishers.block_disconnected(&block_event(&identified_genesis()));
        let connected = read_message(&mut stream);
        let disconnected = read_message(&mut stream);
        assert_eq!(connected.get(1).and_then(|body| body.last()), Some(&b'C'));
        assert_eq!(
            disconnected.get(1).and_then(|body| body.last()),
            Some(&b'D')
        );
        assert_eq!(connected.get(2), Some(&vec![0, 0, 0, 0]));
        assert_eq!(disconnected.get(2), Some(&vec![1, 0, 0, 0]));
    }

    #[test]
    fn derived_a_mempool_addition_carries_the_mempool_sequence_little_endian() {
        let publishers = publishers(&[Topic::Sequence, Topic::RawTransaction]);
        let address = publishers.local_address_of(Topic::Sequence).unwrap();
        let mut stream = subscribe(address, b"sequence");
        wait_for_subscriber(&publishers);
        publishers.transaction_added(Txid::from_hash(Hash256::from_bytes([2; 32])), b"tx", 0x0102);
        let frames = read_message(&mut stream);
        let body = frames.get(1).unwrap();
        assert_eq!(body.len(), 32 + 1 + 8);
        assert_eq!(body.get(32), Some(&b'A'));
        assert_eq!(body.get(33..), Some([2, 1, 0, 0, 0, 0, 0, 0].as_slice()));
        assert_eq!(publishers.facts().len(), 2);
    }
}
