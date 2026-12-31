//! The bytes the node exchanges with its peers, counted.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_p2p::transport::TransportKind;
use bitcoin2050_p2p::v2_transport::SessionId;

use crate::clock::{Instant, Moment};
use crate::message_capture::{MessageCapture, MessageWay};
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_permissions::PeerPermissions;
use crate::upload_target::UploadTarget;

/// Where the bytes of a message of a type the node does not know are counted.
pub const OTHER_MESSAGE_TYPE: &str = "*other*";

/// The message types the node knows.
pub const KNOWN_MESSAGE_TYPES: [&str; 36] = [
    "version",
    "verack",
    "addr",
    "addrv2",
    "sendaddrv2",
    "inv",
    "getdata",
    "merkleblock",
    "getblocks",
    "getheaders",
    "tx",
    "headers",
    "block",
    "getaddr",
    "mempool",
    "ping",
    "pong",
    "notfound",
    "filterload",
    "filteradd",
    "filterclear",
    "sendheaders",
    "feefilter",
    "sendcmpct",
    "cmpctblock",
    "getblocktxn",
    "blocktxn",
    "getcfilters",
    "cfilter",
    "getcfheaders",
    "cfheaders",
    "getcfcheckpt",
    "cfcheckpt",
    "wtxidrelay",
    "sendtxrcncl",
    "feature",
];

/// The name `message_type` is counted under: its own when the node knows it, else
/// [`OTHER_MESSAGE_TYPE`], so that a peer cannot grow the counts with names of its own.
#[must_use]
pub fn counted_message_type(message_type: &str) -> &'static str {
    for known in KNOWN_MESSAGE_TYPES {
        if known == message_type {
            return known;
        }
    }
    OTHER_MESSAGE_TYPE
}

/// The bytes the whole node received and sent, every peer and every attempt included.
#[derive(Debug, Default)]
pub struct NodeTraffic {
    received_bytes: AtomicU64,
    sent_bytes: AtomicU64,
    upload_target: UploadTarget,
    /// Where every message is kept, when the operator asked for it.
    capture: OnceLock<MessageCapture>,
}

/// What [`NodeTraffic`] counted so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrafficTotals {
    /// Bytes received (`totalbytesrecv`).
    pub received_bytes: u64,
    /// Bytes sent (`totalbytessent`).
    pub sent_bytes: u64,
}

impl NodeTraffic {
    /// The most the node sends in a day.
    #[must_use]
    pub fn upload_target(&self) -> &UploadTarget {
        &self.upload_target
    }

    /// Keeps every message of the connections made from now on in `capture`.
    pub fn capture_into(&self, capture: MessageCapture) {
        // Said once, before the first connection.
        self.capture.set(capture).ok();
    }

    /// The totals so far.
    #[must_use]
    pub fn totals(&self) -> TrafficTotals {
        TrafficTotals {
            received_bytes: self.received_bytes.load(Ordering::Relaxed),
            sent_bytes: self.sent_bytes.load(Ordering::Relaxed),
        }
    }
}

/// The bytes of each message type, each way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageTypeBytes {
    /// Bytes received, by message type.
    pub received: BTreeMap<&'static str, u64>,
    /// Bytes sent, by message type.
    pub sent: BTreeMap<&'static str, u64>,
}

/// What one peer's connection exchanged, counted by its reading and writing threads.
#[derive(Debug)]
pub struct PeerTraffic {
    node: Arc<NodeTraffic>,
    received_bytes: AtomicU64,
    sent_bytes: AtomicU64,
    by_message_type: Mutex<MessageTypeBytes>,
    last_receive_seconds: AtomicU64,
    last_send_seconds: AtomicU64,
    connection: Mutex<ConnectionFacts>,
    addresses_processed: AtomicU64,
    addresses_rate_limited: AtomicU64,
    /// The bits of its [`PeerPermissions`], which its threads read.
    permissions: AtomicU8,
    /// The message that it is still sending, when it takes memory.
    unfinished: Mutex<Option<UnfinishedMessage>>,
    /// Who waits to know that the connection is open.
    waiting_caller: Mutex<Option<WaitingCaller>>,
}

/// Who asked for a connection, and is told once, when this is dropped: the connection is open, or will not be.
struct WaitingCaller {
    tell: Option<Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for WaitingCaller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WaitingCaller")
    }
}

impl Drop for WaitingCaller {
    fn drop(&mut self) {
        if let Some(tell) = self.tell.take() {
            tell();
        }
    }
}

/// A message that a peer began and has not ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnfinishedMessage {
    /// Since when it takes memory.
    pub since: Instant,
    /// The memory it takes.
    pub held_bytes: usize,
}

/// What became of the message that was under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastMessage {
    GoesOn,
    /// The one under way now is another.
    Ended,
}

/// The memory of a message that counts: most messages are far smaller, and end at once.
const COUNTED_UNFINISHED_BYTES: usize = 128 * 1024;

/// What a connection's threads know of it beside its bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ConnectionFacts {
    bound_address: Option<SocketAddr>,
    came_through_tor: bool,
    ping_sent_at: Option<Moment>,
    is_open: bool,
    /// Where it leads, once it is open.
    remote_address: Option<PeerEndpoint>,
    transport: Option<SpokenTransport>,
}

/// The transport a connection turned out to speak, and the session it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpokenTransport {
    pub kind: TransportKind,
    /// BIP324's session identifier, in v2.
    pub session_id: Option<SessionId>,
}

/// What [`PeerTraffic`] counted so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerTrafficCounts {
    /// Bytes read from the socket (`bytesrecv`).
    pub received_bytes: u64,
    /// Bytes written to the socket (`bytessent`).
    pub sent_bytes: u64,
    /// The bytes of each message type (`bytesrecv_per_msg`, `bytessent_per_msg`).
    pub by_message_type: MessageTypeBytes,
    /// When bytes were last read, in seconds since 1970, 0 before any (`lastrecv`).
    pub last_receive_seconds: u64,
    /// When bytes were last written, in seconds since 1970, 0 before any (`lastsend`).
    pub last_send_seconds: u64,
    /// The local address of the connection's socket (`addrbind`).
    pub bound_address: Option<SocketAddr>,
    /// Whether the peer came to the address the node keeps for its onion service: who it is, only
    /// Tor knows.
    pub came_through_tor: bool,
    /// How long our `ping` has waited for its `pong`, when one waits (`pingwait`).
    pub ping_wait: Option<Duration>,
    /// Addresses the peer gossiped that were taken (`addr_processed`).
    pub addresses_processed: u64,
    /// Addresses the peer gossiped beyond its rate (`addr_rate_limited`).
    pub addresses_rate_limited: u64,
    /// What the operator lets the peer do (`permissions`).
    pub permissions: PeerPermissions,
}

impl PeerTraffic {
    /// Nothing counted yet; every byte also counts in `node`'s totals.
    #[must_use]
    pub fn new(node: Arc<NodeTraffic>) -> PeerTraffic {
        PeerTraffic {
            node,
            received_bytes: AtomicU64::new(0),
            sent_bytes: AtomicU64::new(0),
            by_message_type: Mutex::new(MessageTypeBytes::default()),
            last_receive_seconds: AtomicU64::new(0),
            last_send_seconds: AtomicU64::new(0),
            connection: Mutex::new(ConnectionFacts::default()),
            addresses_processed: AtomicU64::new(0),
            addresses_rate_limited: AtomicU64::new(0),
            permissions: AtomicU8::new(PeerPermissions::NONE.bits()),
            unfinished: Mutex::new(None),
            waiting_caller: Mutex::new(None),
        }
    }

    /// The message `frame` went `way` on this connection: kept on the disk when the operator asked for it.
    pub(crate) fn capture(&self, way: MessageWay, frame: &MessageFrame) {
        let Some(capture) = self.node.capture.get() else {
            return;
        };
        if let Some(peer) = self.remote_address() {
            capture.keep(peer, way, frame);
        }
    }

    /// Has `tell` called once the connection is open or will not be: now, when it is open already.
    pub fn tell_once_open(&self, tell: impl FnOnce() + Send + 'static) {
        let caller = WaitingCaller {
            tell: Some(Box::new(tell)),
        };
        // Kept under the lock that opens the connection, which then finds it; told after that lock, which is let go first.
        let connection = self.lock_connection();
        if !connection.is_open {
            *self.lock_waiting_caller() = Some(caller);
        }
    }

    /// The connection is open, or was not taken: whoever waits for it knows it.
    pub fn end_the_wait_of_the_caller(&self) {
        let caller = self.lock_waiting_caller().take();
        drop(caller);
    }

    fn lock_waiting_caller(&self) -> MutexGuard<'_, Option<WaitingCaller>> {
        self.waiting_caller
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The message that the peer is sending takes `held_bytes`, one that ended or not since the last time.
    pub fn note_unfinished(&self, held_bytes: usize, last: LastMessage) {
        let mut unfinished = self.lock_unfinished();
        if held_bytes < COUNTED_UNFINISHED_BYTES {
            *unfinished = None;
            return;
        }
        let began = match (*unfinished, last) {
            (Some(known), LastMessage::GoesOn) => known.since,
            (None, _) | (Some(_), LastMessage::Ended) => Instant::now(),
        };
        *unfinished = Some(UnfinishedMessage {
            since: began,
            held_bytes,
        });
    }

    /// The message that the peer began and has not ended, when it takes memory.
    #[must_use]
    pub fn unfinished(&self) -> Option<UnfinishedMessage> {
        *self.lock_unfinished()
    }

    fn lock_unfinished(&self) -> MutexGuard<'_, Option<UnfinishedMessage>> {
        self.unfinished
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets the peer do what `permissions` say, beside what it already may.
    pub fn grant(&self, permissions: PeerPermissions) {
        self.permissions
            .fetch_or(permissions.bits(), Ordering::Relaxed);
    }

    /// What the operator lets the peer do.
    #[must_use]
    pub fn permissions(&self) -> PeerPermissions {
        PeerPermissions::of_bits(self.permissions.load(Ordering::Relaxed))
    }

    /// The local address of the connection's socket.
    pub fn note_bound_address(&self, bound_address: SocketAddr) {
        self.lock_connection().bound_address = Some(bound_address);
    }

    /// The peer came through the node's onion service.
    pub fn note_came_through_tor(&self) {
        self.lock_connection().came_through_tor = true;
    }

    /// Our `ping` left at `sent_at`, awaiting its `pong`.
    pub fn note_ping_sent(&self, sent_at: impl Into<Moment>) {
        self.lock_connection().ping_sent_at = Some(sent_at.into());
    }

    /// When the `ping` still unanswered left, if one is.
    #[must_use]
    pub fn ping_unanswered_since(&self) -> Option<Instant> {
        let sent_at = self.lock_connection().ping_sent_at?;
        Some(sent_at.instant)
    }

    /// The last bytes came and left `ago`.
    #[cfg(test)]
    pub(crate) fn exchanged_last(&self, ago: Duration) {
        let moment_seconds = now_unix_seconds().saturating_sub(ago.as_secs());
        self.last_receive_seconds
            .store(moment_seconds, Ordering::Relaxed);
        self.last_send_seconds
            .store(moment_seconds, Ordering::Relaxed);
    }

    /// How long nothing came from the peer, by the clock of the day; no time at all while its connection is being opened.
    #[must_use]
    pub fn nothing_received_for(&self) -> Duration {
        let received_at_seconds = self.last_receive_seconds.load(Ordering::Relaxed);
        if received_at_seconds == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs(now_unix_seconds().saturating_sub(received_at_seconds))
    }

    /// How long nothing came from the peer, or nothing left for it, the longer of the two, by the
    /// clock of the day.
    #[must_use]
    pub fn silent_for(&self) -> Duration {
        let now_seconds = now_unix_seconds();
        let since = |moment_seconds: u64| {
            // Zero: nothing yet, a connection still being opened.
            let moment_seconds = if moment_seconds == 0 {
                now_seconds
            } else {
                moment_seconds
            };
            now_seconds.saturating_sub(moment_seconds)
        };
        let received = since(self.last_receive_seconds.load(Ordering::Relaxed));
        let sent = since(self.last_send_seconds.load(Ordering::Relaxed));
        Duration::from_secs(received.max(sent))
    }

    /// The `pong` awaited came.
    pub fn note_ping_answered(&self) {
        self.lock_connection().ping_sent_at = None;
    }

    /// Of an address message, `processed` addresses taken and `rate_limited` beyond the peer's
    /// rate.
    pub fn count_addresses(&self, processed: usize, rate_limited: usize) {
        self.addresses_processed
            .fetch_add(byte_count_of(processed), Ordering::Relaxed);
        self.addresses_rate_limited
            .fetch_add(byte_count_of(rate_limited), Ordering::Relaxed);
    }

    /// The connection to `remote_address` is open, before the peer said who it is. What it speaks may show only later
    /// ([`Self::note_transport`]).
    pub fn note_open(&self, remote_address: PeerEndpoint, transport: Option<SpokenTransport>) {
        let mut connection = self.lock_connection();
        connection.is_open = true;
        connection.remote_address = Some(remote_address);
        connection.transport = transport;
        drop(connection);
        self.end_the_wait_of_the_caller();
    }

    /// Whether the connection is open.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.lock_connection().is_open
    }

    /// Where the connection leads, `None` before it is open.
    #[must_use]
    pub fn remote_address(&self) -> Option<PeerEndpoint> {
        self.lock_connection().remote_address
    }

    /// What the connection speaks, once the peer's first bytes showed it.
    pub fn note_transport(&self, transport: SpokenTransport) {
        self.lock_connection().transport = Some(transport);
    }

    /// What the connection speaks, `None` while the peer has not shown it.
    #[must_use]
    pub fn transport(&self) -> Option<SpokenTransport> {
        self.lock_connection().transport
    }

    /// The bytes read from the socket so far.
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        self.received_bytes.load(Ordering::Relaxed)
    }

    /// The bytes written to the socket so far.
    #[must_use]
    pub fn sent_bytes(&self) -> u64 {
        self.sent_bytes.load(Ordering::Relaxed)
    }

    /// `size_bytes` read from the socket.
    pub fn count_received(&self, size_bytes: usize) {
        let size = byte_count_of(size_bytes);
        self.received_bytes.fetch_add(size, Ordering::Relaxed);
        self.node.received_bytes.fetch_add(size, Ordering::Relaxed);
        self.last_receive_seconds
            .store(now_unix_seconds(), Ordering::Relaxed);
    }

    /// Whether the node may still send the peer an old block today.
    #[must_use]
    pub fn may_send_old_blocks(&self) -> bool {
        let target = &self.node.upload_target;
        self.permissions().may_always_download() || target.serves_old_blocks(now_unix_seconds())
    }

    /// `size_bytes` written to the socket.
    pub fn count_sent(&self, size_bytes: usize) {
        let size = byte_count_of(size_bytes);
        self.sent_bytes.fetch_add(size, Ordering::Relaxed);
        self.node.sent_bytes.fetch_add(size, Ordering::Relaxed);
        let now = now_unix_seconds();
        self.node.upload_target.count_sent(size, now);
        self.last_send_seconds.store(now, Ordering::Relaxed);
    }

    /// A message of `message_type` received, `wire_size_bytes` on the wire.
    pub fn count_received_message(&self, message_type: &str, wire_size_bytes: usize) {
        let counted_type = counted_message_type(message_type);
        let mut by_message_type = self.lock_by_message_type();
        add_to(&mut by_message_type.received, counted_type, wire_size_bytes);
    }

    /// A message of `message_type` sent, `wire_size_bytes` on the wire.
    pub fn count_sent_message(&self, message_type: &str, wire_size_bytes: usize) {
        let counted_type = counted_message_type(message_type);
        let mut by_message_type = self.lock_by_message_type();
        add_to(&mut by_message_type.sent, counted_type, wire_size_bytes);
    }

    /// Adds what `other` counted, as if this had counted it: a link's first bytes, counted before
    /// the pool gave it this record.
    pub fn absorb(&self, other: &PeerTrafficCounts) {
        self.received_bytes
            .fetch_add(other.received_bytes, Ordering::Relaxed);
        self.node
            .received_bytes
            .fetch_add(other.received_bytes, Ordering::Relaxed);
        self.sent_bytes
            .fetch_add(other.sent_bytes, Ordering::Relaxed);
        self.node
            .sent_bytes
            .fetch_add(other.sent_bytes, Ordering::Relaxed);
        let mut by_message_type = self.lock_by_message_type();
        for (message_type, size) in &other.by_message_type.received {
            add_count_to(&mut by_message_type.received, message_type, *size);
        }
        for (message_type, size) in &other.by_message_type.sent {
            add_count_to(&mut by_message_type.sent, message_type, *size);
        }
        drop(by_message_type);
        self.last_receive_seconds
            .fetch_max(other.last_receive_seconds, Ordering::Relaxed);
        self.last_send_seconds
            .fetch_max(other.last_send_seconds, Ordering::Relaxed);
        self.addresses_processed
            .fetch_add(other.addresses_processed, Ordering::Relaxed);
        self.addresses_rate_limited
            .fetch_add(other.addresses_rate_limited, Ordering::Relaxed);
    }

    /// Counts the peer's bytes from zero again, the node's totals keeping what was counted: a v2
    /// attempt retried in v1, which the node opens as a new node with counters of its own.
    pub fn start_again(&self) {
        self.received_bytes.store(0, Ordering::Relaxed);
        self.sent_bytes.store(0, Ordering::Relaxed);
        *self.lock_by_message_type() = MessageTypeBytes::default();
        self.last_receive_seconds.store(0, Ordering::Relaxed);
        self.last_send_seconds.store(0, Ordering::Relaxed);
        *self.lock_connection() = ConnectionFacts::default();
        self.addresses_processed.store(0, Ordering::Relaxed);
        self.addresses_rate_limited.store(0, Ordering::Relaxed);
    }

    /// What was counted so far.
    #[must_use]
    pub fn counts(&self) -> PeerTrafficCounts {
        let connection = *self.lock_connection();
        PeerTrafficCounts {
            received_bytes: self.received_bytes.load(Ordering::Relaxed),
            sent_bytes: self.sent_bytes.load(Ordering::Relaxed),
            by_message_type: self.lock_by_message_type().clone(),
            last_receive_seconds: self.last_receive_seconds.load(Ordering::Relaxed),
            last_send_seconds: self.last_send_seconds.load(Ordering::Relaxed),
            bound_address: connection.bound_address,
            came_through_tor: connection.came_through_tor,
            ping_wait: connection.ping_sent_at.map(|sent_at| sent_at.elapsed()),
            addresses_processed: self.addresses_processed.load(Ordering::Relaxed),
            addresses_rate_limited: self.addresses_rate_limited.load(Ordering::Relaxed),
            permissions: self.permissions(),
        }
    }

    fn lock_connection(&self) -> MutexGuard<'_, ConnectionFacts> {
        // A thread that panicked leaves facts that are each whole.
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_by_message_type(&self) -> MutexGuard<'_, MessageTypeBytes> {
        // A counting thread that panicked leaves sums that are still sums.
        self.by_message_type
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The clock, in seconds since 1970.
fn now_unix_seconds() -> u64 {
    crate::clock::unix_seconds()
}

/// A size as a byte count; a `usize` always fits in 64 bits on the node's platforms.
fn byte_count_of(size_bytes: usize) -> u64 {
    u64::try_from(size_bytes).unwrap_or(u64::MAX)
}

fn add_to(counts: &mut BTreeMap<&'static str, u64>, message_type: &'static str, size_bytes: usize) {
    add_count_to(counts, message_type, byte_count_of(size_bytes));
}

fn add_count_to(counts: &mut BTreeMap<&'static str, u64>, message_type: &'static str, size: u64) {
    let count = counts.entry(message_type).or_insert(0);
    *count = count.saturating_add(size);
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use super::{NodeTraffic, OTHER_MESSAGE_TYPE, PeerTraffic, counted_message_type};
    use crate::peer_endpoint::UNKNOWN_ENDPOINT;

    fn peer_of(node: &Arc<NodeTraffic>) -> PeerTraffic {
        PeerTraffic::new(Arc::clone(node))
    }

    #[test]
    fn passing_each_peers_bytes_add_up_in_the_nodes_totals() {
        let node = Arc::new(NodeTraffic::default());
        let first = peer_of(&node);
        let second = peer_of(&node);

        first.count_received(100);
        second.count_received(50);
        first.count_sent(7);

        assert_eq!(first.counts().received_bytes, 100);
        assert_eq!(second.counts().received_bytes, 50);
        assert_eq!(node.totals().received_bytes, 150);
        assert_eq!(node.totals().sent_bytes, 7);
    }

    /// A type the node does not know counts under `*other*`: a peer cannot grow the counts with
    /// names of its own.
    #[test]
    fn breaking_an_unknown_message_type_counts_under_other() {
        let node = Arc::new(NodeTraffic::default());
        let peer = peer_of(&node);

        peer.count_received_message("madeup", 30);
        peer.count_received_message("another", 12);

        let received = peer.counts().by_message_type.received;
        assert_eq!(received.get(OTHER_MESSAGE_TYPE), Some(&42));
        assert_eq!(received.len(), 1);
    }

    /// Counting the messages changes no total: those count the socket's bytes only.
    #[test]
    fn neutral_message_counts_leave_the_byte_totals_alone() {
        let node = Arc::new(NodeTraffic::default());
        let peer = peer_of(&node);

        peer.count_received_message("ping", 32);
        peer.count_sent_message("pong", 32);

        assert_eq!(peer.counts().received_bytes, 0);
        assert_eq!(node.totals().sent_bytes, 0);
    }

    /// The other way: a link's first counts, absorbed by the pool's record, are there as if the
    /// record had counted them, in the node's totals too.
    #[test]
    fn inverse_counts_absorbed_are_kept_as_counted() {
        let node = Arc::new(NodeTraffic::default());
        let first_counter = PeerTraffic::new(Arc::new(NodeTraffic::default()));
        first_counter.count_sent(96);
        first_counter.count_sent_message("version", 126);
        let record = peer_of(&node);

        record.absorb(&first_counter.counts());

        assert_eq!(record.counts(), first_counter.counts());
        assert_eq!(node.totals().sent_bytes, 96);
    }

    /// Counting from zero again forgets the peer's counts, never the node's totals.
    #[test]
    fn neutral_starting_again_keeps_the_nodes_totals() {
        let node = Arc::new(NodeTraffic::default());
        let peer = peer_of(&node);
        peer.count_sent(80);
        peer.count_sent_message("version", 80);

        peer.start_again();

        assert_eq!(peer.counts(), super::PeerTrafficCounts::default());
        assert_eq!(node.totals().sent_bytes, 80);
    }

    /// Whoever waits for a connection is told once: when it opens, when it is refused, at once when it was open, and when nobody
    /// holds the peer any more.
    #[test]
    fn derived_who_waits_for_a_connection_is_told_once_however_it_ends() {
        let node = Arc::new(NodeTraffic::default());
        let (told_sender, told) = mpsc::channel();
        let peer_waited_for = |word: &'static str| {
            let peer = peer_of(&node);
            let sender = told_sender.clone();
            peer.tell_once_open(move || sender.send(word).unwrap());
            peer
        };
        let [opened, refused, forgotten] = ["opened", "refused", "forgotten"].map(peer_waited_for);
        assert!(told.try_recv().is_err());

        opened.note_open(UNKNOWN_ENDPOINT, None);
        refused.end_the_wait_of_the_caller();
        drop(forgotten);
        let sender = told_sender.clone();
        opened.tell_once_open(move || sender.send("already open").unwrap());
        opened.note_open(UNKNOWN_ENDPOINT, None);

        let heard: Vec<&str> = told.try_iter().collect();
        assert_eq!(heard, ["opened", "refused", "forgotten", "already open"]);
    }

    /// Each known type counts under its own name, and the list is the 36.
    #[test]
    fn derived_known_types_count_under_their_own_names() {
        assert_eq!(counted_message_type("cmpctblock"), "cmpctblock");
        assert_eq!(counted_message_type("sendtxrcncl"), "sendtxrcncl");
        assert_eq!(counted_message_type("Ping"), OTHER_MESSAGE_TYPE);
        assert_eq!(super::KNOWN_MESSAGE_TYPES.len(), 36);
    }
}
