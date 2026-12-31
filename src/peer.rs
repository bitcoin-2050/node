//! One peer over TCP: a socket driving the `p2p` crate's transport, v1 or v2 (BIP324), without
//! decoding the blocks.

use crate::logging::{LogCategory, LogLevel, is_logging};
use crate::transport_text::{dropped_text, failure_text};
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::connection::{close_both_sides, close_once_read};
use bitcoin2050_p2p::message::{
    HeadersMessage, InventoryEntry, InventoryList, MessageError, MessageFrame, MessageKind,
    NetworkMessage, PingNonce,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::{
    SentMessage, Transport, TransportError, TransportEvent, TransportKind,
};
use bitcoin2050_p2p::v2_transport::{HandshakeSecrets, SecretsError, SessionId};

use crate::address::{
    AddressEncoding, AddressMessage, AddressMessageError, GETADDR_COMMAND, GossipedAddress,
    MAX_ADDRESSES_PER_MESSAGE,
};
use crate::archive::served_history::HistoryAccess;
use crate::block_filter_serving::{
    GET_FILTER_CHECKPOINT_COMMAND, GET_FILTER_HEADERS_COMMAND, GET_FILTERS_COMMAND,
};
use crate::bloom_filter::{FilterFault, PeerFilter};
use crate::clock::{Instant, nap_within};
use crate::dialer::{DialError, Dialer, ProxyFailure};
use crate::events_in_hand::EventsInHand;
use crate::flow_control::{
    ByteGauge, GaugeWait, MAX_SEND_BUFFER_BYTES, SendQueue, release_written,
};
use crate::i2p::{I2pConnection, I2pError, I2pSession};
use crate::message_capture::MessageWay;
use crate::message_log::{
    line_of_unread_message, name_of_entry, reason_not_to_read, reason_not_to_read_addresses,
};
use crate::negotiation::NegotiationMessage;
use crate::peer_endpoint::{PeerEndpoint, UNKNOWN_ENDPOINT};
use crate::reconciliation::{Reconciliation, ReconciliationRefusal};
use crate::served_chain::{
    BlockTransactionsAnswer, GetDataPeer, HeadersAnswer, OldBlockSending, ServeRefusal, ServedChain,
};
use crate::socket_writes::write_all_unless_left;
use crate::swiftsync::feature::SpentCoinsAccess;
use crate::swiftsync::serving::SpentCoinsAnswer;
use crate::traffic::{LastMessage, NodeTraffic, OTHER_MESSAGE_TYPE, PeerTraffic, SpokenTransport};
use crate::tx_relay::{TransactionRelayMode, is_transaction_inventory};
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use bitcoin2050_swiftsync::{GET_SPENT_COINS_COMMAND, GetSpentCoins};
use bitcoin2050_timed_stream::TimedReader;

/// Bytes read from the socket at once: a v1 header and a good share of a block, without holding
/// much memory per peer.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// The message by which a peer says who it is.
const VERSION_COMMAND: &str = "version";

/// The `pong` handed over for one whose bytes do not read: no ping of ours has the nonce 0.
pub(crate) const UNREADABLE_PONG: PingNonce = PingNonce(0);
/// An inventory entry on the wire: its kind, then its hash.
const INVENTORY_ENTRY_BYTES: usize = 36;
/// What a v2 peer sends at the least behind its key: the end of its garbage, 16 bytes, and an empty packet, 20 (BIP324).
const SHORTEST_V2_START_BYTES: usize = 36;
/// A hash of a locator on the wire.
const LOCATOR_HASH_BYTES: usize = 32;

/// Address tokens, in thousandths of an address, so that the rate stays an integer.
const MILLI_TOKENS_PER_ADDRESS: u64 = 1_000;
/// The tokens a peer starts with: one address.
const INITIAL_ADDRESS_MILLI_TOKENS: u64 = MILLI_TOKENS_PER_ADDRESS;
/// The tokens a peer earns per second: 0.1.
const ADDRESS_MILLI_TOKENS_PER_SECOND: u64 = MILLI_TOKENS_PER_ADDRESS / 10;
/// The most tokens a peer earns with time: 1,000 addresses.
const MAX_EARNED_ADDRESS_MILLI_TOKENS: u64 = 1_000 * MILLI_TOKENS_PER_ADDRESS;
/// The tokens a `getaddr` of ours grants: the answer it asks for.
const GETADDR_ADDRESS_MILLI_TOKENS: u64 = 1_000 * MILLI_TOKENS_PER_ADDRESS;
/// The most addresses waiting in a link for the caller: two full messages. Tokens bound them
/// already; this bounds a caller that never takes them.
const MAX_PENDING_ADDRESSES: usize = 2 * MAX_ADDRESSES_PER_MESSAGE;
/// The most addresses in a message whose addresses the node relays on: larger ones answer a
/// `getaddr`.
const MAX_ADDRESSES_RELAYED_PER_MESSAGE: usize = 10;
/// The type name of a `getblocktxn` message (BIP152).
const GETBLOCKTXN_COMMAND: &str = "getblocktxn";
/// How often a question about the chain looks whether it may be answered, while the node starts.
const AWAITED_CHAIN_LOOK_INTERVAL: Duration = Duration::from_millis(20);
/// The longest question that waits for the chain: a locator of 101 hashes, with room to spare. One waits for
/// each peer at most, so all those that the node may have hold less than a million bytes.
const LONGEST_EARLY_QUESTION_BYTES: usize = 4 * 1024;
/// A block hash on the wire, at the head of a `blocktxn` (BIP152, `BlockTransactions`).
const BLOCK_HASH_SIZE_BYTES: usize = 32;

/// The transport, shared by the link's reading thread and its writer thread.
type SharedTransport = Arc<Mutex<Transport>>;

/// Whether a message of this kind is answered from the chain that the node serves.
fn asks_for_the_chain(command: &CommandName) -> bool {
    let is_a_known_question = matches!(
        MessageKind::from_command(command),
        Some(MessageKind::GetHeaders | MessageKind::GetBlocks | MessageKind::GetData)
    );
    let other_questions = [
        GETBLOCKTXN_COMMAND,
        GET_FILTERS_COMMAND,
        GET_FILTER_HEADERS_COMMAND,
        GET_FILTER_CHECKPOINT_COMMAND,
        GET_SPENT_COINS_COMMAND,
    ];
    is_a_known_question || other_questions.contains(&command.as_text())
}

/// A message for a link's writer thread, and, when someone waits for it, the channel told once its
/// writing starts.
#[derive(Debug)]
pub struct OutgoingMessage {
    pub message: NetworkMessage,
    /// Told `()` as the message starts to be written: how long the peer takes to read it holds nobody
    /// back. `None` when nobody waits.
    pub writing: Option<Sender<()>>,
}

impl OutgoingMessage {
    /// `message`, which nobody waits for.
    #[must_use]
    pub fn new(message: NetworkMessage) -> OutgoingMessage {
        OutgoingMessage {
            message,
            writing: None,
        }
    }
}

/// Which transport a link speaks, or tries first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChoice {
    /// v1 only.
    V1Plaintext,
    /// v2 (BIP324): as the initiator, the encrypted handshake; as the responder, v2 unless the
    /// peer's first bytes are a v1 `version`.
    V2Encrypted,
}

/// What a socket operation was doing when it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketOperation {
    /// Opening the connection.
    Connect,
    /// Setting a timeout or an option.
    Configure,
    /// Reading.
    Read,
    /// Writing.
    Write,
    /// Closing.
    Shutdown,
}

impl fmt::Display for SocketOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocketOperation::Connect => formatter.write_str("connect"),
            SocketOperation::Configure => formatter.write_str("set an option"),
            SocketOperation::Read => formatter.write_str("read"),
            SocketOperation::Write => formatter.write_str("write"),
            SocketOperation::Shutdown => formatter.write_str("close"),
        }
    }
}

/// Why the link to a peer failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerError {
    /// A socket operation failed.
    Socket {
        /// What was being done.
        operation: SocketOperation,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The peer closed the connection.
    PeerClosed,
    /// The transport refused the bytes received, or ours: another network, a message larger than
    /// any block.
    Transport(TransportError),
    /// A message we built is refused by its own bounds: a fault of ours.
    OwnMessage(MessageError),
    /// A message type name of ours is refused: a fault of ours.
    OwnCommand(CommandNameError),
    /// A message of a known type did not decode.
    Message {
        /// Its type name.
        command: CommandName,
        /// What is wrong with it.
        error: MessageError,
    },
    /// An `addr` or `addrv2` message that the node punishes: more addresses than it accepts.
    AddressMisbehaviour(AddressMessageError),
    /// A request the node disconnects the peer for, or that the node could not serve.
    ServeRefused(ServeRefusal),
    /// The operating system gave no randomness for the v2 keys (BIP324).
    V2Secrets(SecretsError),
    /// The transport's lock was poisoned by a thread that panicked holding it: its ciphers may be
    /// half-advanced, so the link cannot go on.
    TransportPoisoned,
    /// The system gave no thread for the connection ([`crate::connection_threads`]).
    NoThread {
        /// The kind of the refusal.
        kind: io::ErrorKind,
    },
    /// A feature negotiation message after the handshake, which the node disconnects for without
    /// punishing ([`crate::negotiation`]).
    NegotiationAfterVerack(NegotiationMessage),
    /// An offer to reconcile payments that came at the wrong time ([`crate::reconciliation`]).
    ReconciliationRefused(ReconciliationRefusal),
    /// The proxy of the peer's network opened no connection ([`crate::dialer`]).
    Proxy(ProxyFailure),
    /// The peer is an onion service, and no proxy leads to Tor.
    NoWayToOnions,
    /// The peer is on I2P, and no router leads there.
    NoWayToI2p,
    /// The router of I2P opened no connection ([`crate::i2p`]).
    I2p(I2pError),
    /// A host name, and nobody may be asked for its address.
    NameNotLookedUp,
}

impl From<DialError> for PeerError {
    fn from(dial_error: DialError) -> PeerError {
        match dial_error {
            DialError::Unreachable { kind } => PeerError::Socket {
                operation: SocketOperation::Connect,
                kind,
            },
            DialError::NotConfigured { kind } => PeerError::Socket {
                operation: SocketOperation::Configure,
                kind,
            },
            DialError::Proxy(failure) => PeerError::Proxy(failure),
            DialError::NoWayToOnions => PeerError::NoWayToOnions,
            DialError::NoWayToI2p => PeerError::NoWayToI2p,
            DialError::I2p(error) => PeerError::I2p(error),
            DialError::NameNotLookedUp => PeerError::NameNotLookedUp,
        }
    }
}

impl fmt::Display for PeerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerError::Socket { operation, kind } => {
                write!(formatter, "the socket cannot {operation}: {kind}")
            }
            PeerError::PeerClosed => formatter.write_str("the peer closed the connection"),
            PeerError::Transport(transport_error) => write!(formatter, "{transport_error}"),
            PeerError::OwnMessage(message_error) => {
                write!(formatter, "our own message is invalid: {message_error}")
            }
            PeerError::OwnCommand(command_error) => {
                write!(
                    formatter,
                    "our own message type is invalid: {command_error}"
                )
            }
            PeerError::Message { command, error } => {
                write!(formatter, "message `{command}` does not decode: {error}")
            }
            PeerError::AddressMisbehaviour(address_error) => {
                write!(formatter, "address gossip: {address_error}")
            }
            PeerError::ServeRefused(refusal) => write!(formatter, "serving: {refusal}"),
            PeerError::V2Secrets(secrets_error) => {
                write!(formatter, "v2 transport keys: {secrets_error}")
            }
            PeerError::NoThread { kind } => {
                write!(formatter, "no thread for the connection: {kind}")
            }
            PeerError::TransportPoisoned => {
                formatter.write_str("the transport's lock was poisoned by a panic")
            }
            PeerError::ReconciliationRefused(refusal) => write!(formatter, "{refusal}"),
            PeerError::NegotiationAfterVerack(message) => {
                write!(
                    formatter,
                    "{} received after verack",
                    message.command_text()
                )
            }
            PeerError::Proxy(failure) => write!(formatter, "{failure}"),
            PeerError::NoWayToOnions => write!(formatter, "{}", DialError::NoWayToOnions),
            PeerError::NoWayToI2p => write!(formatter, "{}", DialError::NoWayToI2p),
            PeerError::I2p(error) => write!(formatter, "through I2P: {error}"),
            PeerError::NameNotLookedUp => {
                write!(formatter, "{}", DialError::NameNotLookedUp)
            }
        }
    }
}

impl std::error::Error for PeerError {}

fn socket_error(operation: SocketOperation) -> impl Fn(io::Error) -> PeerError {
    move |io_error| PeerError::Socket {
        operation,
        kind: io_error.kind(),
    }
}

/// A message from the peer, as the node uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerMessage {
    /// A `block`: its payload as received, not decoded.
    Block(Vec<u8>),
    /// The header of a `cmpctblock` still being received, which holds the work it claims. Nothing proves that the peer sent
    /// it, only that somebody made it: whatever is wrong with it is not held against the peer.
    HeaderAhead(BlockHeader),
    /// Any other message, decoded; unknown types come as `NetworkMessage::Unknown`.
    Decoded(NetworkMessage),
    /// A `getheaders` answered here: what the peer now has of the node's chain.
    HeadersServed(BlockHash),
    /// A `ping` that came while the node's loop was not done with what the peer sent before it: the `pong` leaves once
    /// it is ([`crate::events_in_hand`]).
    PingInTurn(PingNonce),
    /// A message about the peer's filter, and what came of it.
    FilterChanged(Result<(), FilterFault>),
    /// The transaction entries of a `getdata`, when the node relays transactions: the node's loop
    /// answers them from the mempool ([`crate::tx_relay`]).
    TransactionsRequested(Vec<InventoryEntry>),
}

/// The messages read before the handshake ends: its own, and those the node also reads before the
/// peer's `verack`.
const HANDSHAKE_COMMANDS: [&str; 8] = [
    "version",
    "verack",
    "wtxidrelay",
    "sendaddrv2",
    "sendheaders",
    "sendcmpct",
    "sendtxrcncl",
    "feature",
];

/// What a wait on the socket gave.
enum Arrival {
    /// A whole message.
    Message(MessageFrame),
    /// The header of an announcement still being received.
    HeaderAhead(BlockHeader),
    DeadlinePassed,
}

/// What is known of the header of the message being received, if it announces a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderUnderWay {
    /// It is not there yet, or the message is another.
    Unknown,
    /// It is there, for the node to take.
    Read(BlockHeader),
    /// The node has it: the rest of the message is waited for.
    HandedOver,
}

/// Where a connection stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkStage {
    /// The handshake is under way: the peer did not say who it is yet.
    Handshake,
    /// Both sides sent their `verack`, or the link was opened without a handshake.
    Connected,
    /// The link carries one payment ([`crate::private_broadcast`]): the peer is answered nothing else, or its questions would
    /// tell which node this is.
    OnePayment,
}

/// What was read of all that the peer sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadSoFar {
    /// Nothing that is a message of this network.
    NoMessage,
    Messages,
}

/// What ended a wait on a link.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkWake {
    /// A message the link does not answer itself.
    Message(PeerMessage),
    /// The peer gossiped addresses: at rest the pool waits for minutes, and they are not left there
    /// as long.
    AddressesGossiped,
    /// Nothing for the pool before the deadline.
    DeadlinePassed,
}

/// One peer, over a TCP connection, speaking v1 or v2.
#[derive(Debug)]
pub struct PeerLink {
    /// Shared with the writer thread, and with whoever ends the reads ([`PeerLink::socket`]): one
    /// descriptor a connection.
    stream: Arc<TcpStream>,
    /// The only one that waits for the peer: a read that gives up loses nothing.
    reader: TimedReader<Arc<TcpStream>>,
    /// Set by whoever ends the reads from another thread ([`PeerLink::end_the_reads_once`]).
    is_left: Arc<AtomicBool>,
    peer_address: PeerEndpoint,
    transport: SharedTransport,
    /// Bytes received from the peer so far: none means a v2 attempt may be retried in v1.
    received_byte_count: u64,
    read_so_far: ReadSoFar,
    /// The header of the block being announced, once per announcement.
    header_under_way: HeaderUnderWay,
    received_events: VecDeque<TransportEvent>,
    /// The transport's failure, handed back once the messages completed before it are.
    pending_failure: Option<TransportError>,
    dropped_message_count: u64,
    read_chunk: Vec<u8>,
    address_relay: AddressRelay,
    /// The writer thread every send goes to, and the send buffer they count in, once
    /// [`PeerLink::hand_sending_through`] ran.
    writer: Option<SendQueue>,
    /// What the node's loop is not done with, of what the peer sent.
    events_in_hand: EventsInHand,
    /// The peer's filter, when the node takes one from it ([`crate::bloom_filter`]).
    filter: Option<PeerFilter>,
    /// The entries of the peer's `getdata` not answered yet, in order: answered while the send
    /// buffer has room, and no other message of the peer is processed until they are (module
    /// documentation).
    getdata_requests: VecDeque<InventoryEntry>,
    /// A question about the chain that came before the node could answer it
    /// ([`ServedChain::is_awaited`]): no other message is processed until it is answered.
    early_question: Option<MessageFrame>,
    /// The session that a link through I2P needs to stay open.
    i2p_session: Option<Arc<I2pSession>>,
    /// The last block of an answer to `getblocks` cut at its limit.
    continues_after: Option<BlockHash>,
    /// Whether a handshake is under way: only its own messages are read then.
    stage: LinkStage,
    /// Whether the peer said who it is.
    has_their_version: bool,
    /// Whether the record of the peer says what the connection speaks.
    has_shown_transport: bool,
    /// What the node serves the peer.
    served: ServedChain,
    /// Whether the peer asked for transaction relay in its `version`
    peer_relays_transactions: bool,
    /// What the peer may be served of the history: the units of a partial archive once it announced
    /// the archive's feature ([`crate::archive::negotiated`]).
    history_access: HistoryAccess,
    /// Whether the peer negotiated BIP-455 ([`crate::swiftsync::feature`]): its `getbspent` are
    /// answered.
    spent_coins_access: SpentCoinsAccess,
    /// The peer's `getbspent` not answered yet, in order.
    spent_coins_requests: VecDeque<GetSpentCoins>,
    /// The bytes exchanged over the socket, counted here and by the writer thread.
    traffic: Arc<PeerTraffic>,
    /// The peer's number in the node's log, once the pool named it: the `net` lines of each message
    /// received and sent carry it.
    log_number: Option<u64>,
    reconciliation: Reconciliation,
}

/// Of one address message: the addresses taken, and those beyond the peer's rate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AddressesTaken {
    processed: usize,
    rate_limited: usize,
}

/// The addresses a peer gossiped, under the rate limit (module documentation).
#[derive(Debug)]
struct AddressRelay {
    milli_tokens: u64,
    last_update: Instant,
    pending: Vec<GossipedAddress>,
    /// Whether an address message came since the pool last looked, an empty one included: a peer that sends one takes part
    /// in their relay.
    has_heard_a_message: bool,
    /// The pending addresses the node would relay on: from small messages that answer no `getaddr`
    /// of ours.
    pending_relayable: Vec<GossipedAddress>,
    rate_limited_count: u64,
    /// Whether its addresses are taken as fast as they come.
    is_unlimited: bool,
    /// Whether our `getaddr` is still unanswered: its answer is stored, never relayed.
    is_getaddr_unanswered: bool,
    reading: AddressReading,
}

/// What becomes of the addresses that a peer tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressReading {
    Kept,
    /// The peer carries blocks alone.
    LeftAside,
}

impl AddressRelay {
    fn new() -> AddressRelay {
        AddressRelay {
            milli_tokens: INITIAL_ADDRESS_MILLI_TOKENS,
            last_update: Instant::now(),
            pending: Vec::new(),
            has_heard_a_message: false,
            pending_relayable: Vec::new(),
            rate_limited_count: 0,
            is_unlimited: false,
            is_getaddr_unanswered: false,
            reading: AddressReading::Kept,
        }
    }

    /// Adds the tokens earned since the last update, up to the cap.
    fn earn_tokens(&mut self, now: Instant) {
        let elapsed_ms = now.saturating_duration_since(self.last_update).as_millis();
        self.last_update = now;
        if self.milli_tokens >= MAX_EARNED_ADDRESS_MILLI_TOKENS {
            return;
        }
        let elapsed_ms = u64::try_from(elapsed_ms).unwrap_or(u64::MAX);
        let earned = elapsed_ms.saturating_mul(ADDRESS_MILLI_TOKENS_PER_SECOND) / 1_000;
        let topped_up = self.milli_tokens.saturating_add(earned);
        self.milli_tokens = topped_up.min(MAX_EARNED_ADDRESS_MILLI_TOKENS);
    }

    /// Keeps each address a token pays for, and counts the others; notes which ones the node would
    /// relay on, then whether our `getaddr` is answered.
    fn accept(&mut self, addresses: Vec<GossipedAddress>, now: Instant) -> AddressesTaken {
        self.earn_tokens(now);
        self.has_heard_a_message = true;
        let mut taken = AddressesTaken::default();
        let message_size = addresses.len();
        let is_relayable =
            !self.is_getaddr_unanswered && message_size <= MAX_ADDRESSES_RELAYED_PER_MESSAGE;
        for gossiped in addresses {
            let has_token = self.is_unlimited || self.milli_tokens >= MILLI_TOKENS_PER_ADDRESS;
            let has_room = self.pending.len() < MAX_PENDING_ADDRESSES;
            if !has_token || !has_room {
                self.rate_limited_count = self.rate_limited_count.saturating_add(1);
                taken.rate_limited = taken.rate_limited.saturating_add(1);
                continue;
            }
            self.milli_tokens = self.milli_tokens.saturating_sub(MILLI_TOKENS_PER_ADDRESS);
            taken.processed = taken.processed.saturating_add(1);
            if is_relayable {
                self.pending_relayable.push(gossiped.clone());
            }
            self.pending.push(gossiped);
        }
        if message_size < MAX_ADDRESSES_PER_MESSAGE {
            self.is_getaddr_unanswered = false;
        }
        taken
    }
}

/// How a connection the node opens starts.
#[derive(Debug, Clone, Copy)]
pub struct LinkStart {
    /// The network whose messages it speaks.
    pub network: Network,
    /// How long reaching the peer, or its proxy, may take.
    pub connect_timeout: Duration,
    /// The transport tried.
    pub choice: TransportChoice,
}

impl PeerLink {
    /// Opens a connection to `peer_address`, directly, speaking `network`'s v1 transport.
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`] when the connection cannot be opened within `connect_timeout` or
    /// configured.
    pub fn connect(
        peer_address: SocketAddr,
        network: Network,
        connect_timeout: Duration,
    ) -> Result<PeerLink, PeerError> {
        PeerLink::connect_with(
            peer_address,
            network,
            connect_timeout,
            TransportChoice::V1Plaintext,
        )
    }

    /// Opens a connection to `peer_address`, directly, speaking `network`'s transport of `choice`:
    /// with v2, our key and garbage leave at once.
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`] when the connection cannot be opened within `connect_timeout`,
    /// configured or written to; [`PeerError::V2Secrets`] without randomness for the v2 keys.
    pub fn connect_with(
        peer_address: SocketAddr,
        network: Network,
        connect_timeout: Duration,
        choice: TransportChoice,
    ) -> Result<PeerLink, PeerError> {
        let start = LinkStart {
            network,
            connect_timeout,
            choice,
        };
        PeerLink::dial(&Dialer::direct(), peer_address, &start)
    }

    /// Opens a connection to `peer_address` by `dialer`, as `start` says.
    ///
    /// # Errors
    ///
    /// Those of [`PeerLink::connect_with`], and [`PeerError::Proxy`] when the address's proxy opens
    /// no connection.
    pub fn dial(
        dialer: &Dialer,
        peer_address: impl Into<PeerEndpoint>,
        start: &LinkStart,
    ) -> Result<PeerLink, PeerError> {
        let peer_address = peer_address.into();
        let stream = dialer.dial(peer_address, start.connect_timeout)?;
        PeerLink::over_opened(stream, peer_address, start)
    }

    /// The link of `connection`, opened through I2P to the peer at `peer_address`: its session lasts as long as the link.
    ///
    /// # Errors
    ///
    /// Those of [`PeerLink::connect_with`] once the connection is open.
    pub fn through_i2p(
        connection: I2pConnection,
        peer_address: PeerEndpoint,
        start: &LinkStart,
    ) -> Result<PeerLink, PeerError> {
        let mut link = PeerLink::over_opened(connection.stream, peer_address, start)?;
        link.i2p_session = Some(connection.session);
        Ok(link)
    }

    /// As [`PeerLink::dial`], to the host `name` at `port`, which the proxy of names looks up when
    /// there is one: the node then never knows the peer's address.
    ///
    /// # Errors
    ///
    /// Those of [`PeerLink::dial`].
    pub fn dial_name(
        dialer: &Dialer,
        name: &str,
        port: u16,
        start: &LinkStart,
    ) -> Result<PeerLink, PeerError> {
        let stream = dialer.dial_name(name, port, start.connect_timeout)?;
        let address = match dialer.proxy_for_names() {
            Some(_) => UNKNOWN_ENDPOINT,
            None => stream
                .peer_addr()
                .map_or(UNKNOWN_ENDPOINT, PeerEndpoint::from),
        };
        PeerLink::over_opened(stream, address, start)
    }

    /// Our side of a connection just opened.
    fn over_opened(
        stream: TcpStream,
        peer_address: PeerEndpoint,
        start: &LinkStart,
    ) -> Result<PeerLink, PeerError> {
        let transport = match start.choice {
            TransportChoice::V1Plaintext => Transport::new_v1(start.network),
            TransportChoice::V2Encrypted => {
                let secrets = HandshakeSecrets::generate().map_err(PeerError::V2Secrets)?;
                Transport::new_v2_initiator(start.network, secrets)
            }
        };
        let mut link = PeerLink::over(stream, peer_address, transport);
        link.flush()?;
        Ok(link)
    }

    /// A link over a connection the peer opened, answering in `choice`'s transport: with v2, the
    /// responder of BIP324, which falls back to v1 when the peer's first bytes are a v1 `version`.
    ///
    /// # Errors
    ///
    /// [`PeerError::V2Secrets`] without randomness for the v2 keys.
    pub fn accept(
        stream: TcpStream,
        peer_address: impl Into<PeerEndpoint>,
        network: Network,
        choice: TransportChoice,
    ) -> Result<PeerLink, PeerError> {
        let transport = match choice {
            TransportChoice::V1Plaintext => Transport::new_v1(network),
            TransportChoice::V2Encrypted => {
                let secrets = HandshakeSecrets::generate().map_err(PeerError::V2Secrets)?;
                Transport::new_responder(network, secrets)
            }
        };
        Ok(PeerLink::over(stream, peer_address, transport))
    }

    fn over(
        stream: TcpStream,
        peer_address: impl Into<PeerEndpoint>,
        transport: Transport,
    ) -> PeerLink {
        let stream = Arc::new(stream);
        PeerLink {
            reader: TimedReader::new(Arc::clone(&stream)),
            stream,
            is_left: Arc::default(),
            peer_address: peer_address.into(),
            transport: Arc::new(Mutex::new(transport)),
            received_byte_count: 0,
            read_so_far: ReadSoFar::NoMessage,
            header_under_way: HeaderUnderWay::Unknown,
            received_events: VecDeque::new(),
            pending_failure: None,
            dropped_message_count: 0,
            read_chunk: vec![0; READ_CHUNK_BYTES],
            address_relay: AddressRelay::new(),
            writer: None,
            events_in_hand: EventsInHand::default(),
            filter: None,
            getdata_requests: VecDeque::new(),
            early_question: None,
            continues_after: None,
            stage: LinkStage::Connected,
            has_their_version: false,
            has_shown_transport: false,
            served: ServedChain::default(),
            peer_relays_transactions: false,
            history_access: HistoryAccess::AsAnyPeer,
            spent_coins_access: SpentCoinsAccess::NotNegotiated,
            spent_coins_requests: VecDeque::new(),
            traffic: Arc::new(PeerTraffic::new(Arc::new(NodeTraffic::default()))),
            log_number: None,
            reconciliation: Reconciliation::default(),
            i2p_session: None,
        }
    }

    /// Where the connection stands with the reconciliation of its payments ([`crate::reconciliation`]).
    pub(crate) fn reconciliation(&mut self) -> &mut Reconciliation {
        &mut self.reconciliation
    }

    /// Has a `ping` wait for what `events_in_hand` counts.
    pub fn answer_pings_after(&mut self, events_in_hand: EventsInHand) {
        self.events_in_hand = events_in_hand;
    }

    /// Takes the filters that the peer gives into `filter`, which the node's loop reads too.
    pub fn take_filters_into(&mut self, filter: PeerFilter) {
        self.filter = Some(filter);
    }

    /// Names the peer `peer_number` in the node's log from now on: the `net` lines of each message
    /// received and sent carry it.
    pub fn name_in_log(&mut self, peer_number: u64) {
        self.log_number = Some(peer_number);
    }

    /// Counts the link's bytes into `traffic` from now on, the pool's record of the peer, with what
    /// the link counted before (a v2 initiator's key and garbage).
    pub fn count_traffic_into(&mut self, traffic: Arc<PeerTraffic>) {
        traffic.absorb(&self.traffic.counts());
        if let Ok(bound_address) = self.stream.local_addr() {
            traffic.note_bound_address(bound_address);
        }
        let transport = self.shown_transport();
        self.has_shown_transport = transport.is_some();
        traffic.note_open(self.peer_address, transport);
        self.traffic = traffic;
    }

    /// What the connection speaks, once that is sure: v2 only after the peer proved that it holds the same keys.
    fn shown_transport(&self) -> Option<SpokenTransport> {
        let transport = self.lock_transport().ok()?;
        match &*transport {
            Transport::Encrypted(v2_transport) if !v2_transport.is_established() => None,
            Transport::Encrypted(_) | Transport::Plaintext(_) => Some(SpokenTransport {
                kind: transport.kind(),
                session_id: transport.session_id(),
            }),
        }
    }

    /// Notes what the connection speaks in the record of the peer, the first time it is sure.
    fn note_transport_once_shown(&mut self) {
        if self.has_shown_transport {
            return;
        }
        if let Some(transport) = self.shown_transport() {
            self.has_shown_transport = true;
            self.traffic.note_transport(transport);
        }
    }

    /// What the link counted of its bytes.
    #[must_use]
    pub fn traffic(&self) -> &PeerTraffic {
        &self.traffic
    }

    /// The protocol the link speaks now: a responder reads as v2 until the peer shows v1.
    ///
    /// # Errors
    ///
    /// [`PeerError::TransportPoisoned`].
    pub fn transport_kind(&self) -> Result<TransportKind, PeerError> {
        Ok(self.lock_transport()?.kind())
    }

    /// The BIP324 session identifier, once the v2 key exchange is done.
    ///
    /// # Errors
    ///
    /// [`PeerError::TransportPoisoned`].
    pub fn session_id(&self) -> Result<Option<SessionId>, PeerError> {
        Ok(self.lock_transport()?.session_id())
    }

    /// Whether the peer sent no byte at all: a v2 initiator then retries in v1.
    #[must_use]
    pub fn has_received_nothing(&self) -> bool {
        self.received_byte_count == 0
    }

    /// Whether the peer gave its v2 key, then enough for a first packet, and nothing of it could be read.
    #[must_use]
    pub fn holds_only_unreadable_bytes(&self) -> bool {
        let Ok(transport) = self.lock_transport() else {
            return false;
        };
        transport.session_id().is_some()
            && self.read_so_far == ReadSoFar::NoMessage
            && transport.buffered_byte_count() >= SHORTEST_V2_START_BYTES
    }

    fn lock_transport(&self) -> Result<MutexGuard<'_, Transport>, PeerError> {
        self.transport
            .lock()
            .map_err(|_poisoned| PeerError::TransportPoisoned)
    }

    /// Serves the peer from `served` from now on.
    pub fn serve_from(&mut self, served: ServedChain) {
        self.served = served;
    }

    /// The peer carries blocks alone: the addresses that it tells are neither read nor counted, or whoever watches the addresses
    /// told by the node would learn whom it is connected to.
    pub fn read_no_address(&mut self) {
        self.address_relay.reading = AddressReading::LeftAside;
    }

    /// Notes whether the peer asked for transaction relay, once its `version` is known.
    pub fn set_peer_relays_transactions(&mut self, peer_relays_transactions: bool) {
        self.peer_relays_transactions = peer_relays_transactions;
    }

    /// Serves the history to the peer as `access` says: the units of a partial archive once the
    /// peer announced the archive's feature ([`crate::archive::negotiated`]).
    pub fn set_history_access(&mut self, access: HistoryAccess) {
        self.history_access = access;
    }

    fn access_to_the_history(&self) -> HistoryAccess {
        if self.traffic.permissions().is_never_banned() {
            return HistoryAccess::WhateverIsHeld;
        }
        self.history_access
    }

    /// Answers the peer's `getbspent` as `access` says: once it sent BIP-455's feature
    /// ([`crate::swiftsync::feature`]).
    pub fn set_spent_coins_access(&mut self, access: SpentCoinsAccess) {
        self.spent_coins_access = access;
    }

    /// The peer's address.
    #[must_use]
    pub fn peer_address(&self) -> PeerEndpoint {
        self.peer_address
    }

    /// Messages the transport threw away without closing the connection (bad checksum, invalid type
    /// name).
    #[must_use]
    pub fn dropped_message_count(&self) -> u64 {
        self.dropped_message_count
    }

    /// Gossiped addresses dropped by the rate limit.
    #[must_use]
    pub fn rate_limited_address_count(&self) -> u64 {
        self.address_relay.rate_limited_count
    }

    /// The addresses the peer gossiped since the last call.
    pub fn take_gossiped_addresses(&mut self) -> Vec<GossipedAddress> {
        self.address_relay.has_heard_a_message = false;
        std::mem::take(&mut self.address_relay.pending)
    }

    /// The same, `None` when no address message came.
    pub(crate) fn take_gossip(&mut self) -> Option<Vec<GossipedAddress>> {
        let has_heard = std::mem::take(&mut self.address_relay.has_heard_a_message);
        has_heard.then(|| self.take_gossiped_addresses())
    }

    /// Among the addresses gossiped since the last call, those the node relays on to other peers:
    /// from messages of at most ten addresses that answer no `getaddr` of ours.
    pub fn take_relayable_addresses(&mut self) -> Vec<GossipedAddress> {
        std::mem::take(&mut self.address_relay.pending_relayable)
    }

    /// Asks the peer for addresses, and grants it the tokens of a full answer.
    ///
    /// # Errors
    ///
    /// [`PeerError::Transport`] or [`PeerError::Socket`].
    pub fn send_getaddr(&mut self) -> Result<(), PeerError> {
        let command = CommandName::from_text(GETADDR_COMMAND).map_err(PeerError::OwnCommand)?;
        let request = NetworkMessage::Unknown(MessageFrame {
            command,
            payload: Vec::new(),
        });
        let relay = &mut self.address_relay;
        relay.milli_tokens = relay
            .milli_tokens
            .saturating_add(GETADDR_ADDRESS_MILLI_TOKENS);
        relay.is_getaddr_unanswered = true;
        self.send(&request)
    }

    /// Sends a message.
    ///
    /// # Errors
    ///
    /// [`PeerError::Transport`] or [`PeerError::Socket`].
    pub fn send(&mut self, message: &NetworkMessage) -> Result<(), PeerError> {
        match &self.writer {
            Some(writer) => push_to_writer(writer, message.clone()),
            None => self.write_now(message),
        }
    }

    /// Sends a message the link built for the peer, without a copy once a writer thread takes the
    /// sending.
    fn send_owned(&mut self, message: NetworkMessage) -> Result<(), PeerError> {
        match &self.writer {
            Some(writer) => push_to_writer(writer, message),
            None => self.write_now(&message),
        }
    }

    /// Writes `message` from this thread, before a writer thread takes the sending.
    fn write_now(&mut self, message: &NetworkMessage) -> Result<(), PeerError> {
        let frame = message.to_frame();
        self.traffic.capture(MessageWay::Sent, &frame);
        self.lock_transport()?
            .queue_message(&frame)
            .map_err(PeerError::Transport)?;
        self.flush()
    }

    /// Hands every later send to a writer thread, through `writer`, with a send buffer of its own:
    /// [`PeerLink::hand_sending_through`].
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`] when the socket cannot be shared.
    pub fn hand_sending_to(
        &mut self,
        writer: Sender<OutgoingMessage>,
    ) -> Result<LinkWriter, PeerError> {
        self.hand_sending_through(SendQueue::new(writer))
    }

    /// Hands every later send to a writer thread, through `queue`, and returns what that thread
    /// writes with.
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`] when the socket cannot be shared.
    pub fn hand_sending_through(&mut self, queue: SendQueue) -> Result<LinkWriter, PeerError> {
        self.stream
            .set_write_timeout(Some(WRITE_TIMEOUT))
            .map_err(read_timeout_error)?;
        let queued = queue.gauge();
        self.writer = Some(queue);
        Ok(LinkWriter {
            stream: Arc::clone(&self.stream),
            transport: Arc::clone(&self.transport),
            traffic: Arc::clone(&self.traffic),
            log_number: self.log_number,
            queued,
        })
    }

    /// The link's socket: closing its reading side ends the read under way, and every one after, where
    /// [`PeerLink::end_the_reads_once`] was told where to look.
    pub(crate) fn socket(&self) -> Arc<TcpStream> {
        Arc::clone(&self.stream)
    }

    /// Whoever closes the reading side of the socket sets `is_left` before: Windows does not tell the thread that waits.
    pub(crate) fn end_the_reads_once(&mut self, is_left: Arc<AtomicBool>) {
        self.is_left = is_left;
    }

    /// The next message that is not answered here (module documentation), or `None` once `deadline`
    /// passed without one.
    ///
    /// # Errors
    ///
    /// [`PeerError`]: the peer closed, a socket failure, a transport failure, or a known message
    /// that does not decode.
    pub fn receive_before(&mut self, deadline: Instant) -> Result<Option<PeerMessage>, PeerError> {
        loop {
            match self.wait_before(deadline)? {
                LinkWake::Message(message) => return Ok(Some(message)),
                LinkWake::AddressesGossiped => {}
                LinkWake::DeadlinePassed => return Ok(None),
            }
        }
    }

    /// Waits for what concerns the pool: a message that is not answered here, or addresses for
    /// [`PeerLink::take_gossiped_addresses`].
    ///
    /// # Errors
    ///
    /// Those of [`PeerLink::receive_before`].
    pub(crate) fn wait_before(&mut self, deadline: Instant) -> Result<LinkWake, PeerError> {
        loop {
            if self.writer.as_ref().is_some_and(SendQueue::is_closed) {
                return Err(PeerError::PeerClosed);
            }
            self.answer_queued_requests()?;
            if self.is_waiting_for_the_peer_to_read() {
                if self.wait_for_send_room_until(deadline)? == GaugeWait::DeadlinePassed {
                    return Ok(LinkWake::DeadlinePassed);
                }
                continue;
            }
            let frame = if let Some(question) = self.early_question.take() {
                question
            } else {
                let frame = match self.receive_frame_before(deadline)? {
                    Arrival::Message(frame) => frame,
                    Arrival::HeaderAhead(header) => {
                        return Ok(LinkWake::Message(PeerMessage::HeaderAhead(header)));
                    }
                    Arrival::DeadlinePassed => return Ok(LinkWake::DeadlinePassed),
                };
                if let Some(peer_number) = self.log_number {
                    log_received(&frame, peer_number);
                }
                frame
            };
            if self.is_too_early_for(&frame) {
                self.early_question = Some(frame);
                if Instant::now() >= deadline {
                    return Ok(LinkWake::DeadlinePassed);
                }
                std::thread::sleep(AWAITED_CHAIN_LOOK_INTERVAL);
                continue;
            }
            self.traffic.capture(MessageWay::Received, &frame);
            if let Some(message) = self.answer_or_hand_over(frame)? {
                return Ok(LinkWake::Message(message));
            }
            if self.address_relay.has_heard_a_message {
                return Ok(LinkWake::AddressesGossiped);
            }
        }
    }

    /// Whether `frame` asks for a part of the chain while the one that the node holds is still read
    /// from its disk.
    ///
    /// The node calls its peers before that, and not after: a million headers take three seconds to
    /// read, and the first peer takes about as long to answer.
    fn is_too_early_for(&self, frame: &MessageFrame) -> bool {
        self.stage == LinkStage::Connected
            && frame.payload.len() <= LONGEST_EARLY_QUESTION_BYTES
            && asks_for_the_chain(&frame.command)
            && self.served.is_awaited()
    }

    /// Closes both directions of the connection.
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`].
    pub fn close(self) -> Result<(), PeerError> {
        close_both_sides(&self.stream).map_err(socket_error(SocketOperation::Shutdown))
    }

    /// Closes both directions once the peer read what it was sent, a second at most: closed at once,
    /// Windows throws away what the peer has not read yet.
    ///
    /// # Errors
    ///
    /// [`PeerError::Socket`].
    pub(crate) fn close_once_read(self) -> Result<(), PeerError> {
        close_once_read(&self.stream).map_err(socket_error(SocketOperation::Shutdown))
    }

    /// A handshake starts: until [`PeerLink::end_handshake`], its messages alone are read.
    pub(crate) fn begin_handshake(&mut self) {
        self.stage = LinkStage::Handshake;
    }

    /// The handshake is over, both `verack` exchanged: the peer's requests are answered from now
    /// on.
    pub(crate) fn end_handshake(&mut self) {
        self.stage = LinkStage::Connected;
    }

    /// The handshake is over, and the link is there for one payment alone.
    pub(crate) fn carry_one_payment(&mut self) {
        self.stage = LinkStage::OnePayment;
    }

    /// Hands over what the peer says of the one payment, and drops any other message unread.
    fn hand_over_for_one_payment(
        &mut self,
        frame: &MessageFrame,
    ) -> Result<Option<PeerMessage>, PeerError> {
        let kind = MessageKind::from_command(&frame.command);
        if !matches!(kind, Some(MessageKind::GetData | MessageKind::Pong)) {
            crate::log_debug!(
                LogCategory::PrivateBroadcast,
                "Ignoring incoming message '{}', {}",
                frame.command.as_text(),
                self.name_for_the_log()
            );
            return Ok(None);
        }
        let decoded = self.decode_or_drop(frame)?;
        Ok(decoded.map(PeerMessage::Decoded))
    }

    /// Hands over a message of the handshake, and drops any other unread: the node answers nothing
    /// to a stranger that never says who it is.
    fn hand_over_negotiation(
        &mut self,
        frame: &MessageFrame,
    ) -> Result<Option<PeerMessage>, PeerError> {
        let command = frame.command.as_text();
        let is_version = command == VERSION_COMMAND;
        let who = self.name_for_the_log();
        let ignored = if is_version && self.has_their_version {
            Some(format!("redundant version message from {who}"))
        } else if !is_version && !self.has_their_version {
            Some(format!(
                "non-version message before version handshake. Message \"{command}\" from {who}"
            ))
        } else if HANDSHAKE_COMMANDS.contains(&command) {
            None
        } else {
            Some(format!(
                "Unsupported message \"{command}\" prior to verack from {who}"
            ))
        };
        if let Some(line) = ignored {
            crate::log_debug!(LogCategory::Net, "{line}");
            return Ok(None);
        }
        let decoded = self.decode_or_drop(frame)?;
        // One whose bytes do not read says nothing of the peer: the next one is its first.
        self.has_their_version |= matches!(decoded, Some(NetworkMessage::Version(_)));
        Ok(decoded.map(PeerMessage::Decoded))
    }

    /// The peer as the log names it: by its number once it has one.
    pub(crate) fn name_for_the_log(&self) -> String {
        match self.log_number {
            Some(peer_number) => format!("peer={peer_number}"),
            None => self.peer_address.to_string(),
        }
    }

    /// The message of `frame`; `None` for one whose bytes do not read, dropped and counted.
    ///
    /// # Errors
    ///
    /// [`PeerError::Message`] for a list longer than the node takes, which it leaves a peer for.
    fn decode_or_drop(
        &mut self,
        frame: &MessageFrame,
    ) -> Result<Option<NetworkMessage>, PeerError> {
        let error = match NetworkMessage::decode(frame) {
            Ok(message) => return Ok(Some(message)),
            Err(error) => error,
        };
        if is_list_a_peer_is_left_for(&error, frame.payload.len()) {
            return Err(PeerError::Message {
                command: frame.command,
                error,
            });
        }
        let reason = match &error {
            MessageError::Decode(error) => reason_not_to_read(error),
            other => other.to_string(),
        };
        self.drop_unread(frame.command.as_text(), frame.payload.len(), &reason);
        let is_pong = MessageKind::from_command(&frame.command) == Some(MessageKind::Pong);
        if is_pong {
            crate::log_debug!(
                LogCategory::Net,
                "pong {}: Short payload, {} bytes",
                self.name_for_the_log(),
                frame.payload.len()
            );
        }
        Ok(is_pong.then_some(NetworkMessage::Pong(UNREADABLE_PONG)))
    }

    /// Counts a message whose bytes do not read, and says why.
    fn drop_unread(&mut self, command: &str, payload_bytes: usize, reason: &str) {
        self.dropped_message_count = self.dropped_message_count.saturating_add(1);
        let peer = self.name_for_the_log();
        let line = line_of_unread_message(command, payload_bytes, reason, &peer);
        crate::log_debug!(LogCategory::Net, "{line}");
    }

    /// The peer greets again, once the handshake is over.
    fn log_a_greeting_again(&self, greeting: &NetworkMessage) {
        let told = match greeting {
            NetworkMessage::Version(_) => "redundant version message",
            _ => "ignoring redundant verack message",
        };
        let who = self.name_for_the_log();
        crate::log_debug!(LogCategory::Net, "{told} from {who}");
    }

    /// Answers a routine message and returns `None`, or hands the message over.
    fn answer_or_hand_over(
        &mut self,
        frame: MessageFrame,
    ) -> Result<Option<PeerMessage>, PeerError> {
        match self.stage {
            LinkStage::Handshake => return self.hand_over_negotiation(&frame),
            LinkStage::OnePayment => return self.hand_over_for_one_payment(&frame),
            LinkStage::Connected => {}
        }
        if MessageKind::from_command(&frame.command) == Some(MessageKind::Block) {
            return Ok(Some(PeerMessage::Block(frame.payload)));
        }
        if let Some(encoding) = AddressEncoding::from_command_text(frame.command.as_text()) {
            self.take_address_message(encoding, &frame.payload)?;
            return Ok(None);
        }
        if frame.command.as_text() == GETBLOCKTXN_COMMAND {
            self.serve_block_transactions(&frame.payload)?;
            return Ok(None);
        }
        if let Some(answer) = self
            .served
            .answer_filter_request(frame.command.as_text(), &frame.payload)
        {
            self.send_filter_answer(answer)?;
            return Ok(None);
        }
        if let Some(filter) = self.filter.clone()
            && let Some(outcome) = filter.take_message(frame.command.as_text(), &frame.payload)
        {
            self.peer_relays_transactions |= outcome.is_ok();
            return Ok(Some(PeerMessage::FilterChanged(outcome)));
        }
        let is_spent_coins_request = frame.command.as_text() == GET_SPENT_COINS_COMMAND;
        if is_spent_coins_request && self.spent_coins_access == SpentCoinsAccess::Negotiated {
            self.queue_spent_coins_request(&frame.payload)?;
            return Ok(None);
        }
        let Some(message) = self.decode_or_drop(&frame)? else {
            return Ok(None);
        };
        match message {
            NetworkMessage::Version(_) | NetworkMessage::Verack => {
                self.log_a_greeting_again(&message);
                Ok(Some(PeerMessage::Decoded(message)))
            }
            NetworkMessage::Ping(nonce) => {
                if self.events_in_hand.is_any() {
                    return Ok(Some(PeerMessage::PingInTurn(nonce)));
                }
                self.send(&NetworkMessage::Pong(nonce))?;
                Ok(None)
            }
            NetworkMessage::GetHeaders(request) => self.serve_headers(&request),
            NetworkMessage::GetBlocks(request) => {
                self.serve_block_inventory(&request)?;
                Ok(None)
            }
            NetworkMessage::GetData(entries) => self.serve_data(&entries),
            other_message => Ok(Some(PeerMessage::Decoded(other_message))),
        }
    }

    /// Answers a `getheaders`, and hands over what the peer now has.
    fn serve_headers(
        &mut self,
        request: &bitcoin2050_p2p::message::GetHeadersMessage,
    ) -> Result<Option<PeerMessage>, PeerError> {
        let HeadersAnswer::Headers {
            headers,
            best_header_sent,
        } = self.served.answer_getheaders(request)
        else {
            return Ok(None);
        };
        let message = HeadersMessage::new(headers).map_err(PeerError::OwnMessage)?;
        self.send(&NetworkMessage::Headers(message))?;
        Ok(best_header_sent.map(PeerMessage::HeadersServed))
    }

    /// Answers a `getblocks`: an `inv` of the blocks after the locator, nothing when there is none.
    fn serve_block_inventory(
        &mut self,
        request: &bitcoin2050_p2p::message::GetHeadersMessage,
    ) -> Result<(), PeerError> {
        let blocks = self.served.answer_getblocks(request);
        if blocks.hashes.is_empty() {
            return Ok(());
        }
        if blocks.continues_after.is_some() {
            self.continues_after = blocks.continues_after;
        }
        self.send_block_inventory(&blocks.hashes)
    }

    fn send_block_inventory(&mut self, block_hashes: &[BlockHash]) -> Result<(), PeerError> {
        let mut entries = Vec::with_capacity(block_hashes.len());
        for block_hash in block_hashes {
            entries.push(InventoryEntry {
                kind: bitcoin2050_p2p::message::InventoryKind::BLOCK,
                hash: *block_hash.as_hash(),
            });
        }
        let inventory = InventoryList::new(entries).map_err(PeerError::OwnMessage)?;
        self.send(&NetworkMessage::Inventory(inventory))
    }

    /// Once the last block of a cut answer to `getblocks` was asked for and answered, tells the
    /// peer of the tip: it asks for the rest.
    fn tell_tip_after_cut_inventory(&mut self) -> Result<(), PeerError> {
        self.continues_after = None;
        let Some(tip_hash) = self.served.active_tip_hash() else {
            return Ok(());
        };
        self.send_block_inventory(&[tip_hash])
    }

    /// Whether the last block of a cut answer waits among the requests.
    fn has_continuation_queued(&self) -> bool {
        self.continues_after.is_some_and(|block_hash| {
            let mut requests = self.getdata_requests.iter();
            requests.any(|entry| entry.hash == *block_hash.as_hash())
        })
    }

    /// Answers a `getdata`: blocks here; transactions here by `notfound` when the node relays none,
    /// handed to the node's loop otherwise.
    fn serve_data(&mut self, entries: &InventoryList) -> Result<Option<PeerMessage>, PeerError> {
        self.log_what_is_asked(entries.entries());
        if self.served.transaction_relay() == TransactionRelayMode::Disabled {
            self.answer_getdata(entries.entries())?;
            return Ok(None);
        }
        let (transactions, others): (Vec<InventoryEntry>, Vec<InventoryEntry>) = entries
            .entries()
            .iter()
            .partition(|entry| is_transaction_inventory(entry.kind));
        self.answer_getdata(&others)?;
        if transactions.is_empty() {
            return Ok(None);
        }
        Ok(Some(PeerMessage::TransactionsRequested(transactions)))
    }

    fn log_what_is_asked(&self, entries: &[InventoryEntry]) {
        if !is_logging(Some(LogCategory::Net), LogLevel::Debug) {
            return;
        }
        let who = self.name_for_the_log();
        let count = entries.len();
        crate::log_debug!(LogCategory::Net, "received getdata ({count} invsz) {who}");
        if let Some(first) = entries.first() {
            let name = name_of_entry(first);
            crate::log_debug!(LogCategory::Net, "received getdata for: {name} {who}");
        }
    }

    /// Queues `entries` behind those of earlier `getdata`; the next turn of
    /// [`PeerLink::receive_before`] answers them.
    fn answer_getdata(&mut self, entries: &[InventoryEntry]) -> Result<(), PeerError> {
        self.getdata_requests.extend(entries.iter().copied());
        self.answer_queued_getdata()
    }

    /// The queued requests, in the order they came: the `getdata` entries, then the `getbspent`
    /// (only one queue holds requests at a time, since no message is read while one waits).
    fn answer_queued_requests(&mut self) -> Result<(), PeerError> {
        self.answer_queued_getdata()?;
        if !self.getdata_requests.is_empty() {
            return Ok(());
        }
        self.answer_queued_spent_coins()
    }

    /// Queues a `getbspent` of `payload` behind any other; one that does not decode is dropped and
    /// counted.
    fn queue_spent_coins_request(&mut self, payload: &[u8]) -> Result<(), PeerError> {
        let Ok(request) = GetSpentCoins::decode(payload) else {
            self.dropped_message_count = self.dropped_message_count.saturating_add(1);
            return Ok(());
        };
        self.spent_coins_requests.push_back(request);
        self.answer_queued_requests()
    }

    /// One `getbspent` per call, while the send buffer has room, as a block of `getdata`: a request
    /// answered by silence leaves only a log line.
    fn answer_queued_spent_coins(&mut self) -> Result<(), PeerError> {
        while self.send_room_bytes().is_some() {
            let Some(request) = self.spent_coins_requests.pop_front() else {
                return Ok(());
            };
            match self.served.answer_getbspent(&request) {
                SpentCoinsAnswer::Send(answer) => self.send_owned(answer)?,
                SpentCoinsAnswer::Silent(silence) => {
                    crate::log_debug!(
                        LogCategory::Net,
                        "getbspent of {} from {} not answered: {silence}",
                        request.block_hash,
                        self.peer_address
                    );
                }
            }
        }
        Ok(())
    }

    /// Answers what the peer asked while the send buffer has room: the transactions at the head of
    /// the queue, then one block, as long as the peer reads what it is sent.
    fn answer_queued_getdata(&mut self) -> Result<(), PeerError> {
        while !self.getdata_requests.is_empty() {
            if self.send_room_bytes().is_none() {
                return Ok(());
            }
            let peer = GetDataPeer {
                relays_transactions: self.peer_relays_transactions,
                access: self.access_to_the_history(),
                old_blocks: if self.traffic.may_send_old_blocks() {
                    OldBlockSending::Allowed
                } else {
                    OldBlockSending::OverForToday
                },
                filter: self.filter.as_ref(),
            };
            let had_continuation = self.has_continuation_queued();
            let answers = self
                .served
                .answer_one_getdata_call(&mut self.getdata_requests, peer)
                .map_err(PeerError::ServeRefused)?;
            for answer in answers {
                self.send_owned(answer)?;
            }
            if had_continuation && !self.has_continuation_queued() {
                self.tell_tip_after_cut_inventory()?;
            }
        }
        Ok(())
    }

    /// How many bytes may still be queued for the peer; a whole buffer while the link writes its
    /// sends itself; `None` once the buffer passed its bound.
    fn send_room_bytes(&self) -> Option<usize> {
        match &self.writer {
            Some(writer) => writer.room_bytes(),
            None => Some(MAX_SEND_BUFFER_BYTES),
        }
    }

    /// Whether the link must wait for the peer to read before it processes another of its messages.
    fn is_waiting_for_the_peer_to_read(&self) -> bool {
        if !self.getdata_requests.is_empty() || !self.spent_coins_requests.is_empty() {
            return true;
        }
        self.writer.as_ref().is_some_and(SendQueue::is_paused)
    }

    /// Waits until the send buffer is back within its bound or `deadline` passed; a writer thread
    /// gone is the connection lost.
    fn wait_for_send_room_until(&self, deadline: Instant) -> Result<GaugeWait, PeerError> {
        let Some(writer) = &self.writer else {
            return Ok(GaugeWait::Room);
        };
        match writer.wait_for_room_until(deadline) {
            GaugeWait::Closed => Err(PeerError::PeerClosed),
            waited => Ok(waited),
        }
    }

    /// Answers a `getblocktxn`; a request that does not decode is dropped and counted.
    fn send_filter_answer(
        &mut self,
        answer: crate::block_filter_serving::FilterAnswer,
    ) -> Result<(), PeerError> {
        use crate::block_filter_serving::FilterAnswer;
        let messages = match answer {
            FilterAnswer::Messages(messages) => messages,
            FilterAnswer::Nothing => return Ok(()),
            FilterAnswer::Disconnect(refusal) => {
                return Err(PeerError::ServeRefused(ServeRefusal::BlockFilterRequest(
                    refusal,
                )));
            }
        };
        for (command, payload) in messages {
            let command = CommandName::from_text(command).map_err(PeerError::OwnCommand)?;
            self.send_owned(NetworkMessage::Unknown(MessageFrame { command, payload }))?;
        }
        Ok(())
    }

    fn serve_block_transactions(&mut self, payload: &[u8]) -> Result<(), PeerError> {
        let answer = self
            .served
            .answer_getblocktxn_with_access(payload, self.access_to_the_history())
            .map_err(PeerError::ServeRefused)?;
        match answer {
            BlockTransactionsAnswer::Send(message) => {
                if let Some(peer_number) = self.log_number {
                    log_block_transactions_sent(&message, peer_number);
                }
                self.send(&message)
            }
            BlockTransactionsAnswer::QueuedAsGetData(whole_block) => {
                // Answered with the other requests of the peer, within its send buffer.
                self.getdata_requests.push_back(whole_block);
                Ok(())
            }
            BlockTransactionsAnswer::Ignored => Ok(()),
            BlockTransactionsAnswer::Undecodable => {
                self.dropped_message_count = self.dropped_message_count.saturating_add(1);
                Ok(())
            }
        }
    }

    /// Decodes an address message: one worth a punishment is an error, one that does not decode, or that lacks some of what it
    /// announces, is dropped and counted, the addresses of the others are kept under the rate limit.
    fn take_address_message(
        &mut self,
        encoding: AddressEncoding,
        payload: &[u8],
    ) -> Result<(), PeerError> {
        if self.address_relay.reading == AddressReading::LeftAside {
            if let Some(peer_number) = self.log_number {
                crate::log_debug!(
                    LogCategory::Net,
                    "ignoring {} message from block-relay-only peer={peer_number}",
                    encoding.command_text()
                );
            }
            return Ok(());
        }
        match AddressMessage::decode(encoding, payload) {
            Ok(message) => {
                let permissions = self.traffic.permissions();
                self.address_relay.is_unlimited = permissions.has_no_limit_on_addresses();
                let taken = self
                    .address_relay
                    .accept(message.into_addresses(), Instant::now());
                self.traffic
                    .count_addresses(taken.processed, taken.rate_limited);
                Ok(())
            }
            Err(address_error)
                if address_error.is_misbehaviour()
                    && AddressMessage::is_whole(encoding, payload) =>
            {
                if let Some(peer_number) = self.log_number {
                    log_oversized_addresses(encoding, &address_error, peer_number);
                }
                Err(PeerError::AddressMisbehaviour(address_error))
            }
            Err(address_error) => {
                let reason = reason_not_to_read_addresses(&address_error);
                self.drop_unread(encoding.command_text(), payload.len(), &reason);
                Ok(())
            }
        }
    }

    /// The next complete frame, or the header of the block announced after the last one, or neither
    /// once `deadline` passed. After a transport failure, the frames completed before it come
    /// first, then the failure.
    fn receive_frame_before(&mut self, deadline: Instant) -> Result<Arrival, PeerError> {
        loop {
            match self.received_events.pop_front() {
                Some(TransportEvent::Message(frame)) => return Ok(Arrival::Message(frame)),
                Some(TransportEvent::Dropped(dropped)) => {
                    let line = dropped_text(&dropped);
                    crate::log_debug!(LogCategory::Net, "{line}, {}", self.name_for_the_log());
                    self.dropped_message_count = self.dropped_message_count.saturating_add(1);
                }
                None => {
                    if let Some(failure) = self.pending_failure {
                        return Err(PeerError::Transport(failure));
                    }
                    if self.writer.as_ref().is_some_and(SendQueue::is_closed) {
                        return Err(PeerError::PeerClosed);
                    }
                    if let HeaderUnderWay::Read(header) = self.header_under_way {
                        self.header_under_way = HeaderUnderWay::HandedOver;
                        return Ok(Arrival::HeaderAhead(header));
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(Arrival::DeadlinePassed);
                    }
                    self.read_more_within(nap_within(remaining))?;
                }
            }
        }
    }

    /// Reads one chunk within `timeout` and feeds it to the transport; a read that waits its whole
    /// timeout reads nothing and is no error.
    fn read_more_within(&mut self, timeout: Duration) -> Result<(), PeerError> {
        let is_left = || {
            self.is_left.load(Ordering::Acquire)
                || self.writer.as_ref().is_some_and(SendQueue::is_closed)
        };
        let chunk = &mut self.read_chunk;
        let read_size_bytes = match self.reader.read_unless_left(chunk, timeout, is_left) {
            Ok(read_size_bytes) => read_size_bytes,
            Err(io_error) if io_error.kind() == io::ErrorKind::TimedOut => return Ok(()),
            // Left from here, or what Windows says of a connection that is over.
            Err(io_error) if io_error.kind() == io::ErrorKind::ConnectionAborted => {
                return Err(PeerError::PeerClosed);
            }
            Err(io_error) => return Err(socket_error(SocketOperation::Read)(io_error)),
        };
        if read_size_bytes == 0 {
            return Err(PeerError::PeerClosed);
        }
        let read_size = u64::try_from(read_size_bytes).unwrap_or(u64::MAX);
        self.received_byte_count = self.received_byte_count.saturating_add(read_size);
        self.traffic.count_received(read_size_bytes);
        let received = self.read_chunk.get(..read_size_bytes).unwrap_or_default();
        let mut transport = self.lock_transport()?;
        let mut outcome = transport.receive_bytes(received);
        let last = if outcome.events.is_empty() {
            LastMessage::GoesOn
        } else {
            LastMessage::Ended
        };
        self.traffic
            .note_unfinished(transport.reserved_byte_count(), last);
        // A message ended: the one under way is another.
        let known = if outcome.events.is_empty() {
            self.header_under_way
        } else {
            HeaderUnderWay::Unknown
        };
        let header_under_way = match known {
            HeaderUnderWay::Unknown if self.stage == LinkStage::Connected => transport
                .block_header_ahead()
                .map_or(HeaderUnderWay::Unknown, HeaderUnderWay::Read),
            known => known,
        };
        drop(transport);
        self.note_transport_once_shown();
        self.header_under_way = header_under_way;
        self.pending_failure = outcome.failure.take();
        if let Some(line) = self.pending_failure.as_ref().and_then(failure_text) {
            crate::log_debug!(LogCategory::Net, "{line}, {}", self.name_for_the_log());
        }
        for (event, wire_size_bytes) in outcome.into_events_with_wire_sizes() {
            count_received_event(&self.traffic, &event, wire_size_bytes);
            self.received_events.push_back(event);
            self.read_so_far = ReadSoFar::Messages;
        }
        self.flush()
    }

    /// Writes what the transport has queued, until a writer thread takes the sending over: from
    /// then on that thread alone takes the bytes, in order.
    fn flush(&mut self) -> Result<(), PeerError> {
        if self.writer.is_some() {
            return Ok(());
        }
        let (bytes_to_send, sent_messages) = {
            let mut transport = self.lock_transport()?;
            (
                transport.take_bytes_to_send(),
                transport.take_sent_messages(),
            )
        };
        if bytes_to_send.is_empty() {
            return Ok(());
        }
        (&*self.stream)
            .write_all(&bytes_to_send)
            .map_err(socket_error(SocketOperation::Write))?;
        count_sent(&self.traffic, bytes_to_send.len(), &sent_messages);
        Ok(())
    }
}

/// Whether the node leaves a peer for the list `error` tells of, `payload_bytes` long.
fn is_list_a_peer_is_left_for(error: &MessageError, payload_bytes: usize) -> bool {
    let holds =
        |count: usize, entry_bytes: usize| payload_bytes >= count.saturating_mul(entry_bytes);
    match error {
        MessageError::TooManyHeaders { .. } => true,
        MessageError::TooManyInventoryEntries { count, .. } => holds(*count, INVENTORY_ENTRY_BYTES),
        MessageError::TooManyLocatorHashes { count, .. } => holds(*count, LOCATOR_HASH_BYTES),
        MessageError::Decode(_) | MessageError::UserAgentTooLong { .. } => false,
    }
}

/// Queues `message` for the link's writer thread; a writer gone is the connection lost.
fn push_to_writer(writer: &SendQueue, message: NetworkMessage) -> Result<(), PeerError> {
    writer
        .push(OutgoingMessage::new(message))
        .map_err(|_writer_gone| PeerError::PeerClosed)
}

/// A received event in `traffic`: a message under its type, one thrown away under `*other*`.
fn count_received_event(traffic: &PeerTraffic, event: &TransportEvent, wire_size_bytes: usize) {
    match event {
        TransportEvent::Message(frame) => {
            traffic.count_received_message(frame.command.as_text(), wire_size_bytes);
        }
        TransportEvent::Dropped(_) => {
            traffic.count_received_message(OTHER_MESSAGE_TYPE, wire_size_bytes);
        }
    }
}

/// `size_bytes` written in `traffic`, and the messages among them under their types; the rest is
/// the v2 handshake and decoys, which the node counts in the totals only.
fn count_sent(traffic: &PeerTraffic, size_bytes: usize, sent_messages: &[SentMessage]) {
    traffic.count_sent(size_bytes);
    for message in sent_messages {
        traffic.count_sent_message(message.command.as_text(), message.wire_size_bytes);
    }
}

/// What a link's writer thread writes with: the socket, and the transport it shares with the link's
/// reading thread.
#[derive(Debug)]
pub struct LinkWriter {
    stream: Arc<TcpStream>,
    transport: SharedTransport,
    traffic: Arc<PeerTraffic>,
    /// The peer's number in the node's log, when the pool named it.
    log_number: Option<u64>,
    /// The send buffer the messages count in until written ([`crate::flow_control`]).
    queued: Arc<ByteGauge>,
}

/// Closes a send buffer when its writer thread ends, whatever ends it.
struct ClosedOnExit(Arc<ByteGauge>);

impl Drop for ClosedOnExit {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// How long one write to a peer may block before the peer is given up.
const WRITE_TIMEOUT: Duration = Duration::from_mins(20);

/// The most given to a connection in one write: when the node stops, a peer that does not take that much in a second is not waited
/// for ([`crate::peer_pool`]).
pub(crate) const WRITTEN_AT_ONCE_BYTES: usize = 256 * 1024;

/// Writes every message `messages` brings through `writer`'s transport, until the senders hang up
/// or a write fails.
///
/// # Errors
///
/// [`PeerError`] for the write that failed; the caller's link notices the closed socket.
pub fn write_until_closed(
    writer: LinkWriter,
    messages: &Receiver<OutgoingMessage>,
) -> Result<(), PeerError> {
    let LinkWriter {
        stream,
        transport,
        traffic,
        log_number,
        queued,
    } = writer;
    let _closed_on_exit = ClosedOnExit(Arc::clone(&queued));
    for outgoing in messages {
        let frame = outgoing.message.into_frame();
        if let Some(peer_number) = log_number {
            log_sending(&frame, peer_number);
        }
        traffic.capture(MessageWay::Sent, &frame);
        let (bytes_to_send, sent_messages) = {
            let mut locked = transport
                .lock()
                .map_err(|_poisoned| PeerError::TransportPoisoned)?;
            locked.queue_message(&frame).map_err(PeerError::Transport)?;
            (locked.take_bytes_to_send(), locked.take_sent_messages())
        };
        if let Some(writing) = outgoing.writing {
            // A waiter that stopped waiting needs no word.
            writing.send(()).ok();
        }
        for piece in bytes_to_send.chunks(WRITTEN_AT_ONCE_BYTES) {
            queued.start_write();
            write_all_unless_left(&stream, piece, || queued.is_closed())
                .map_err(socket_error(SocketOperation::Write))?;
            queued.end_write();
        }
        count_sent(&traffic, bytes_to_send.len(), &sent_messages);
        release_written(&queued, frame.payload.len());
    }
    Ok(())
}

/// The line for a list of addresses too long, which names the message it came in.
fn log_oversized_addresses(
    encoding: AddressEncoding,
    error: &AddressMessageError,
    peer_number: u64,
) {
    let AddressMessageError::TooManyAddresses { count, .. } = error else {
        return;
    };
    let command = match encoding {
        AddressEncoding::Addr => "addr",
        AddressEncoding::AddrV2 => "addrv2",
    };
    crate::log_debug!(
        LogCategory::Net,
        "Misbehaving: peer={peer_number}: {command} message size = {count}"
    );
}

/// The line for each message received, in the `net` category: its type and its payload's size.
fn log_received(frame: &MessageFrame, peer_number: u64) {
    crate::log_debug!(
        LogCategory::Net,
        "received: {} ({} bytes) peer={peer_number}",
        frame.command.as_text(),
        frame.payload.len()
    );
}

/// The line for each message sent, in the `net` category: its type and its payload's size, written
/// when the message is handed to the transport.
fn log_sending(frame: &MessageFrame, peer_number: u64) {
    crate::log_debug!(
        LogCategory::Net,
        "sending {} ({} bytes) peer={peer_number}",
        frame.command.as_text(),
        frame.payload.len()
    );
}

/// The line for a `blocktxn` answering a `getblocktxn`, in the `cmpctblock` category: the block,
/// the transactions sent and their bytes, read back from the payload only when the category is on.
fn log_block_transactions_sent(message: &NetworkMessage, peer_number: u64) {
    let category = LogCategory::CmpctBlock;
    if !is_logging(Some(category), LogLevel::Debug) {
        return;
    }
    let NetworkMessage::Unknown(frame) = message else {
        return;
    };
    let Some(counts) = block_transactions_counts(&frame.payload) else {
        return;
    };
    crate::log_debug!(
        category,
        "peer={peer_number} misses transactions of the block {}: {} are sent ({} bytes)",
        counts.block_hash,
        counts.transaction_count,
        counts.transaction_bytes
    );
}

/// What a `blocktxn` payload carries, as its log line says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockTransactionsCounts {
    block_hash: BlockHash,
    transaction_count: u64,
    transaction_bytes: usize,
}

/// The block, the transaction count and the transactions' bytes of a `blocktxn` payload the node
/// wrote; `None` for one too short to hold its hash and count.
fn block_transactions_counts(payload: &[u8]) -> Option<BlockTransactionsCounts> {
    let mut reader = bitcoin2050_primitives::ByteReader::new(payload);
    let hash_bytes = reader.read_array::<BLOCK_HASH_SIZE_BYTES>().ok()?;
    let transaction_count = reader.read_compact_size().ok()?;
    Some(BlockTransactionsCounts {
        block_hash: BlockHash::from_hash(bitcoin2050_primitives::Hash256::from_bytes(hash_bytes)),
        transaction_count,
        transaction_bytes: reader.unread_byte_count(),
    })
}

/// The failure to set a read timeout.
fn read_timeout_error(io_error: io::Error) -> PeerError {
    if io_error.kind() == io::ErrorKind::InvalidInput {
        return PeerError::PeerClosed;
    }
    socket_error(SocketOperation::Configure)(io_error)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use bitcoin2050_p2p::command::CommandName;
    use bitcoin2050_p2p::constants::{MAX_LOCATOR_HASHES, PROTOCOL_VERSION};
    use bitcoin2050_p2p::message::{
        BlockLocator, GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryKind,
        InventoryList, MessageError, MessageFrame, MessageKind, NetworkMessage, PingNonce,
    };
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
    use bitcoin2050_p2p::transport::{Transport, TransportEvent};
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

    use super::{
        BlockTransactionsCounts, INVENTORY_ENTRY_BYTES, LinkWake, OutgoingMessage, PeerError,
        PeerLink, PeerMessage, SocketOperation, UNREADABLE_PONG, block_transactions_counts,
        read_timeout_error, write_until_closed,
    };
    use crate::chain_work::ChainWork;
    use crate::clock::Instant;
    use crate::compact_block::encode_block_transactions;
    use crate::flow_control::{MAX_SEND_BUFFER_BYTES, SendQueue};
    use crate::served_chain::{ActiveChainView, ServedChain};
    use crate::test_blocks::{genesis_header, mined_regtest_headers};

    /// The `cmpctblock` line of a `blocktxn` reads its block, count and bytes back from the payload
    /// the node wrote.
    #[test]
    fn passing_a_blocktxn_payload_gives_its_block_count_and_bytes() {
        let block_hash = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
        let payload = encode_block_transactions(&block_hash, &[&[1, 2, 3], &[4, 5]]);

        assert_eq!(
            block_transactions_counts(&payload),
            Some(BlockTransactionsCounts {
                block_hash,
                transaction_count: 2,
                transaction_bytes: 5,
            })
        );
    }

    /// Who waits for a message is told as it leaves, after the messages before it, which nobody waits
    /// for: the peer reads both, in order.
    #[test]
    fn passing_who_waits_for_a_message_is_told_as_it_leaves() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let ours = TcpStream::connect(address).unwrap();
        let (mut theirs, _) = listener.accept().unwrap();
        let mut link = PeerLink::over(ours, address, Transport::new_v1(Network::Regtest));
        let (sender, messages) = mpsc::channel();
        let writer = link.hand_sending_to(sender.clone()).unwrap();
        let writer_thread = std::thread::spawn(move || write_until_closed(writer, &messages));
        let (writing, writing_receiver) = mpsc::channel();

        sender
            .send(OutgoingMessage::new(NetworkMessage::Ping(PingNonce(1))))
            .unwrap();
        sender
            .send(OutgoingMessage {
                message: NetworkMessage::Ping(PingNonce(2)),
                writing: Some(writing),
            })
            .unwrap();

        assert_eq!(
            writing_receiver.recv_timeout(Duration::from_secs(10)),
            Ok(())
        );
        let mut received = vec![0_u8; 2 * (24 + 8)];
        theirs.read_exact(&mut received).unwrap();
        assert_eq!(&received[24..32], &1_u64.to_le_bytes());
        assert_eq!(&received[56..64], &2_u64.to_le_bytes());
        drop(sender);
        drop(link);
        writer_thread.join().unwrap().unwrap();
    }

    /// A peer that reads slowly holds back nobody who waits for the message to leave; it gets all of it all the same.
    #[test]
    fn breaking_a_peer_that_reads_nothing_holds_no_waiter_back() {
        const SMALL_BUFFER_BYTES: usize = 64 * 1024;
        const PAYLOAD_BYTES: usize = 3_000_000;
        const HEADER_BYTES: usize = 24;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        socket2::SockRef::from(&listener)
            .set_recv_buffer_size(SMALL_BUFFER_BYTES)
            .unwrap();
        let address = listener.local_addr().unwrap();
        let ours = TcpStream::connect(address).unwrap();
        socket2::SockRef::from(&ours)
            .set_send_buffer_size(SMALL_BUFFER_BYTES)
            .unwrap();
        let (mut theirs, _) = listener.accept().unwrap();
        let mut link = PeerLink::over(ours, address, Transport::new_v1(Network::Regtest));
        let (sender, messages) = mpsc::channel();
        let writer = link.hand_sending_to(sender.clone()).unwrap();
        let writer_thread = std::thread::spawn(move || write_until_closed(writer, &messages));
        let (writing, writing_receiver) = mpsc::channel();

        let payload: Vec<u8> = (0_u8..=250).cycle().take(PAYLOAD_BYTES).collect();
        let message = NetworkMessage::Unknown(MessageFrame {
            command: CommandName::from_text("cmpctblock").unwrap(),
            payload: payload.clone(),
        });
        sender
            .send(OutgoingMessage {
                message,
                writing: Some(writing),
            })
            .unwrap();

        assert_eq!(
            writing_receiver.recv_timeout(Duration::from_secs(10)),
            Ok(())
        );
        let mut received = vec![0_u8; HEADER_BYTES + PAYLOAD_BYTES];
        theirs.read_exact(&mut received).unwrap();
        assert!(received[HEADER_BYTES..] == payload, "other bytes came");
        drop(sender);
        drop(link);
        writer_thread.join().unwrap().unwrap();
    }

    /// A thread asleep on a peer that says nothing learns that the peer was left, on every system: its
    /// sending is closed, and the reading side of its socket.
    #[test]
    fn passing_a_link_asleep_learns_that_its_peer_was_left() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let ours = TcpStream::connect(address).unwrap();
        let (_silent, _) = listener.accept().unwrap();
        let mut link = PeerLink::over(ours, address, Transport::new_v1(Network::Regtest));
        let (sender, _messages) = mpsc::channel();
        let queue = SendQueue::new(sender);
        let sending = queue.gauge();
        let _writer = link.hand_sending_through(queue).unwrap();
        let socket = link.socket();
        let asleep = std::thread::spawn(move || {
            link.receive_before(Instant::now() + Duration::from_secs(120))
        });
        std::thread::sleep(Duration::from_millis(100));

        let left_at = Instant::now();
        socket.shutdown(std::net::Shutdown::Read).ok();
        sending.close();

        assert_eq!(asleep.join().unwrap(), Err(PeerError::PeerClosed));
        assert!(left_at.elapsed() < Duration::from_secs(10));
    }

    /// A link waiting for its peer to read learns that the connection is lost when its writer
    /// thread dies: the send buffer is closed, not left full for ever.
    #[test]
    fn breaking_a_link_waiting_for_room_learns_that_its_writer_died() {
        const MESSAGES_TO_THE_PEER_GONE: usize = 8;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let ours = TcpStream::connect(address).unwrap();
        let (theirs, _) = listener.accept().unwrap();
        let mut link = PeerLink::over(ours, address, Transport::new_v1(Network::Regtest));
        let (sender, messages) = mpsc::channel();
        let writer = link.hand_sending_to(sender).unwrap();
        // Windows may take a whole message for a peer that is gone: the next ones are refused.
        for _ in 0..MESSAGES_TO_THE_PEER_GONE {
            let frame = MessageFrame {
                command: CommandName::from_text("block").unwrap(),
                payload: vec![0_u8; MAX_SEND_BUFFER_BYTES + 1],
            };
            link.send(&NetworkMessage::Unknown(frame)).unwrap();
        }
        drop(theirs);
        let writer_thread = std::thread::spawn(move || write_until_closed(writer, &messages));

        let received = link.receive_before(Instant::now() + Duration::from_secs(30));

        assert_eq!(received, Err(PeerError::PeerClosed));
        drop(link);
        let writer_result = writer_thread.join().unwrap();
        let Err(PeerError::Socket { operation, kind }) = writer_result else {
            panic!("the writer dies on its socket: {writer_result:?}");
        };
        // The peer gone is seen on the write (a broken pipe, a reset, or on Windows an abort), or, on
        // macOS, already on configuring the socket (an invalid argument; see the test below).
        let is_the_peer_gone = matches!(
            (operation, kind),
            (
                SocketOperation::Write,
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            ) | (SocketOperation::Configure, io::ErrorKind::InvalidInput)
        );
        assert!(is_the_peer_gone, "{operation:?} {kind:?}");
    }

    /// A link over a connection of this machine, and its peer's end.
    fn link_and_peer() -> (PeerLink, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let ours = TcpStream::connect(address).unwrap();
        let (theirs, _) = listener.accept().unwrap();
        let link = PeerLink::over(ours, address, Transport::new_v1(Network::Regtest));
        (link, theirs)
    }

    /// What the peer got, message by message, until `kind` came.
    fn heard_until(theirs: &mut TcpStream, kind: MessageKind) -> Vec<NetworkMessage> {
        let mut transport = Transport::new_v1(Network::Regtest);
        let mut heard = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            let read_bytes = theirs.read(&mut chunk).unwrap();
            assert_ne!(read_bytes, 0, "closed after {heard:?}");
            for event in transport.receive_bytes(&chunk[..read_bytes]).events {
                let TransportEvent::Message(frame) = event else {
                    continue;
                };
                let is_the_last = MessageKind::from_command(&frame.command) == Some(kind);
                heard.push(NetworkMessage::decode(&frame).unwrap());
                if is_the_last {
                    return heard;
                }
            }
        }
    }

    fn getheaders_from(locator: Vec<BlockHash>) -> NetworkMessage {
        NetworkMessage::GetHeaders(GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: BlockLocator::new(locator).unwrap(),
            stop_hash: BlockHash::from_hash(Hash256::ZERO),
        })
    }

    fn write_message(theirs: &mut TcpStream, message: &NetworkMessage) {
        let frame = message.to_frame();
        let bytes = frame_bytes(frame.command.as_text(), frame.payload);
        theirs.write_all(&bytes).unwrap();
    }

    /// A link that serves a chain still on the disk, its peer's end, and that chain, not published yet.
    fn link_before_the_chain() -> (PeerLink, TcpStream, ServedChain) {
        let (mut link, theirs) = link_and_peer();
        let served = ServedChain::default();
        served.await_the_chain_held();
        link.serve_from(served.clone());
        (link, theirs, served)
    }

    fn publish(served: &ServedChain, headers: &[BlockHeader]) {
        served.publish(ActiveChainView {
            heights: SharedBlockHeights::recording(&headers.to_vec().into()),
            headers: headers.to_vec().into(),
            positions: vec![None; headers.len()],
            active_tip_work: ChainWork::from_u128(1),
        });
    }

    /// How long a test listens for what must not come.
    const SILENCE: Duration = Duration::from_millis(200);
    const WITHIN: Duration = Duration::from_secs(30);

    /// The chain of the disk is still read when the peer asks for it, then greets: nothing leaves until the
    /// chain is there. The question is answered with all of it, and before what came after.
    #[test]
    fn derived_a_question_waits_for_the_chain_of_the_disk() {
        let headers = [vec![genesis_header()], mined_regtest_headers(3, 1)].concat();
        let (mut link, mut theirs, served) = link_before_the_chain();
        let question = getheaders_from(vec![headers[0].block_hash()]);
        write_message(&mut theirs, &question);
        write_message(&mut theirs, &NetworkMessage::Ping(PingNonce(7)));

        assert_eq!(link.receive_before(Instant::now() + SILENCE), Ok(None));
        theirs.set_nonblocking(true).unwrap();
        let nothing = theirs.read(&mut [0; 1]).map_err(|error| error.kind());
        assert_eq!(nothing, Err(io::ErrorKind::WouldBlock));
        theirs.set_nonblocking(false).unwrap();

        publish(&served, &headers);
        let told = link.receive_before(Instant::now() + WITHIN);
        let last_hash = headers[3].block_hash();
        assert_eq!(told, Ok(Some(PeerMessage::HeadersServed(last_hash))));
        assert_eq!(link.receive_before(Instant::now() + SILENCE), Ok(None));
        let answer = HeadersMessage::new(headers[1..].to_vec()).unwrap();
        let expected = [
            NetworkMessage::Headers(answer),
            NetworkMessage::Pong(PingNonce(7)),
        ];
        assert_eq!(heard_until(&mut theirs, MessageKind::Pong), expected);
    }

    /// The peer has asked, and left before the chain was there: the link ends as it is told, and holds nothing.
    #[test]
    fn breaking_a_peer_that_leaves_while_its_question_waits_is_let_go() {
        let headers = [vec![genesis_header()], mined_regtest_headers(3, 1)].concat();
        let (mut link, mut theirs, served) = link_before_the_chain();
        write_message(&mut theirs, &getheaders_from(vec![headers[0].block_hash()]));
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(link.receive_before(Instant::now() + SILENCE), Ok(None));

        publish(&served, &headers);

        let deadline = Instant::now() + WITHIN;
        let told = link.receive_before(deadline);
        let last_hash = headers[3].block_hash();
        assert_eq!(told, Ok(Some(PeerMessage::HeadersServed(last_hash))));
        assert_eq!(link.receive_before(deadline), Err(PeerError::PeerClosed));
        assert!(link.early_question.is_none());
    }

    /// The node leaves the peer, or stops, while the question waits: the thread of the link ends at once.
    #[test]
    fn passing_a_peer_left_while_its_question_waits_is_left_at_once() {
        let (mut link, mut theirs, _served) = link_before_the_chain();
        write_message(
            &mut theirs,
            &getheaders_from(vec![genesis_header().block_hash()]),
        );
        let (sender, _messages) = mpsc::channel();
        let queue = SendQueue::new(sender);
        let sending = queue.gauge();
        let _writer = link.hand_sending_through(queue).unwrap();
        let waits = std::thread::spawn(move || link.receive_before(Instant::now() + 4 * WITHIN));
        std::thread::sleep(SILENCE);

        let left_at = Instant::now();
        sending.close();

        assert_eq!(waits.join().unwrap(), Err(PeerError::PeerClosed));
        assert!(left_at.elapsed() < Duration::from_secs(10));
    }

    /// What waits is bounded: a list of a thousand blocks is not kept for each of two hundred peers. It gets what a
    /// node without them answers, nothing, and the peer is heard at once.
    #[test]
    fn neutral_a_long_question_does_not_wait_for_the_chain() {
        const ASKED_BLOCKS: usize = 1_000;
        let (mut link, mut theirs, _served) = link_before_the_chain();
        let entry = InventoryEntry {
            kind: InventoryKind::BLOCK,
            hash: *genesis_header().block_hash().as_hash(),
        };
        let long = InventoryList::new(vec![entry; ASKED_BLOCKS]).unwrap();
        write_message(&mut theirs, &NetworkMessage::GetData(long));
        write_message(&mut theirs, &NetworkMessage::Ping(PingNonce(7)));

        assert_eq!(link.receive_before(Instant::now() + SILENCE), Ok(None));

        assert!(link.early_question.is_none());
        let expected = [NetworkMessage::Pong(PingNonce(7))];
        assert_eq!(heard_until(&mut theirs, MessageKind::Pong), expected);
    }

    /// The longest locator that a peer may send waits as the others do.
    #[test]
    fn inverse_the_longest_locator_waits_for_the_chain() {
        let (mut link, mut theirs, _served) = link_before_the_chain();
        let hashes = vec![genesis_header().block_hash(); MAX_LOCATOR_HASHES];
        write_message(&mut theirs, &getheaders_from(hashes));

        assert_eq!(link.receive_before(Instant::now() + SILENCE), Ok(None));

        assert!(link.early_question.is_some());
    }

    /// The last words of a peer that refuses us, and what a link is given of them.
    fn refusal_and_its_message() -> (Vec<u8>, PeerMessage) {
        let payload = b"too many peers".to_vec();
        let frame = MessageFrame {
            command: CommandName::from_text("reject").unwrap(),
            payload: payload.clone(),
        };
        let message = PeerMessage::Decoded(NetworkMessage::Unknown(frame));
        (frame_bytes("reject", payload), message)
    }

    /// What a link hears that was asleep on a peer when that one said its last words. The peer left ours unread, and closes at once
    /// or as soon as the link has heard it.
    fn heard_asleep(closes: PeerCloses) -> Result<Option<PeerMessage>, PeerError> {
        let (mut link, mut theirs) = link_and_peer();
        link.send(&NetworkMessage::Ping(PingNonce(7))).unwrap();
        theirs.peek(&mut [0; 1]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let asleep = std::thread::spawn(move || link.receive_before(deadline));
        std::thread::sleep(Duration::from_millis(100));

        theirs.write_all(&refusal_and_its_message().0).unwrap();
        let still_open = (closes == PeerCloses::OnceHeard).then_some(theirs);
        let heard = asleep.join().unwrap();
        drop(still_open);
        heard
    }

    /// When a peer closes after its last words.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PeerCloses {
        AtOnce,
        OnceHeard,
    }

    /// Whoever sleeps on a peer hears its last words, though the peer left ours unread and closes at once. Windows then throws away what
    /// it had received, before any read may take it: the link is told that the peer has left, and never hears a silence.
    #[test]
    fn passing_a_link_asleep_hears_the_last_words_of_its_peer() {
        let heard = heard_asleep(PeerCloses::AtOnce);

        let reset = PeerError::Socket {
            operation: SocketOperation::Read,
            kind: io::ErrorKind::ConnectionReset,
        };
        let is_thrown_away = cfg!(windows) && heard == Err(reset);
        if !is_thrown_away {
            assert_eq!(heard, Ok(Some(refusal_and_its_message().1)));
        }
    }

    /// The last words wake the link up by themselves, on every system: it does not take the end of the connection.
    #[test]
    fn derived_a_link_asleep_hears_a_peer_that_has_not_closed_yet() {
        let heard = heard_asleep(PeerCloses::OnceHeard);

        assert_eq!(heard, Ok(Some(refusal_and_its_message().1)));
    }

    /// The system threw its last words away: the peer has left, and is neither silent nor misconfigured.
    #[cfg(windows)]
    #[test]
    fn breaking_a_peer_that_did_not_read_ours_and_left_is_a_reset() {
        let (mut link, mut theirs) = link_and_peer();
        link.send(&NetworkMessage::Ping(PingNonce(7))).unwrap();
        theirs.peek(&mut [0; 1]).unwrap();
        theirs
            .write_all(&frame_bytes("reject", b"too many peers".to_vec()))
            .unwrap();
        drop(theirs);
        std::thread::sleep(Duration::from_millis(50));

        let received = link.receive_before(Instant::now() + Duration::from_secs(30));

        let reset = PeerError::Socket {
            operation: SocketOperation::Read,
            kind: io::ErrorKind::ConnectionReset,
        };
        assert_eq!(received, Err(reset));
    }

    /// The peer says a last thing, a refusal for instance, and closes without reading ours. macOS then takes no timeout
    /// for the socket: the peer was told gone, and its last words were lost.
    #[cfg(not(windows))]
    #[test]
    fn passing_the_last_words_of_a_peer_that_did_not_read_ours_are_received() {
        let (mut link, mut theirs) = link_and_peer();
        link.send(&NetworkMessage::Ping(PingNonce(7))).unwrap();
        theirs.peek(&mut [0; 1]).unwrap();
        let last_words = MessageFrame {
            command: CommandName::from_text("reject").unwrap(),
            payload: b"too many peers".to_vec(),
        };
        theirs
            .write_all(&frame_bytes("reject", last_words.payload.clone()))
            .unwrap();
        drop(theirs);
        std::thread::sleep(Duration::from_millis(50));
        let deadline = Instant::now() + Duration::from_secs(30);

        let received = link.receive_before(deadline);

        let refusal = PeerMessage::Decoded(NetworkMessage::Unknown(last_words));
        assert_eq!(received, Ok(Some(refusal)));
        link.receive_before(deadline).unwrap_err();
        assert!(Instant::now() < deadline);
    }

    /// What the socket was told of a shorter wait does not end a longer one, which lasts until its deadline.
    #[test]
    fn neutral_a_wait_on_a_timeout_already_set_lasts_until_its_deadline() {
        const FIRST_WAIT: Duration = Duration::from_millis(200);
        const LONGER_WAIT: Duration = Duration::from_millis(350);
        let (mut link, _theirs) = link_and_peer();
        assert_eq!(link.receive_before(Instant::now() + FIRST_WAIT), Ok(None));
        let deadline = Instant::now() + LONGER_WAIT;

        let received = link.receive_before(deadline);

        assert_eq!(received, Ok(None));
        assert!(Instant::now() >= deadline);
    }

    /// An empty list of addresses tells none, but it says that its sender takes part in their relay: the pool hears of it.
    #[test]
    fn neutral_an_empty_list_of_addresses_is_heard_all_the_same() {
        const PATIENCE: Duration = Duration::from_secs(20);
        let (mut link, mut theirs) = link_and_peer();
        let mut transport = Transport::new_v1(Network::Regtest);
        let frame = MessageFrame {
            command: CommandName::from_text("addr").unwrap(),
            payload: vec![0],
        };
        transport.queue_message(&frame).unwrap();
        theirs.write_all(&transport.take_bytes_to_send()).unwrap();
        assert_eq!(link.take_gossip(), None);

        let woken = link.wait_before(Instant::now() + PATIENCE);

        assert_eq!(woken, Ok(LinkWake::AddressesGossiped));
        assert_eq!(link.take_gossip(), Some(Vec::new()));
        assert_eq!(link.take_gossip(), None);
    }

    /// Addresses gossiped are handed to the pool as soon as they come, however far the deadline is:
    /// a link at rest reads for two minutes.
    #[test]
    fn derived_addresses_gossiped_do_not_wait_for_the_deadline() {
        const FAR_DEADLINE: Duration = Duration::from_secs(60);
        const LONG_BEFORE_IT: Duration = Duration::from_secs(20);
        let (mut link, mut theirs) = link_and_peer();
        let mut address = Vec::from([1_u8]);
        address.extend(1_766_000_000_u32.to_le_bytes());
        address.extend(1_u64.to_le_bytes());
        address.extend([0; 10]);
        address.extend([0xff, 0xff, 91, 2, 3, 4]);
        address.extend(8_333_u16.to_be_bytes());
        let mut transport = Transport::new_v1(Network::Regtest);
        let frame = MessageFrame {
            command: CommandName::from_text("addr").unwrap(),
            payload: address,
        };
        transport.queue_message(&frame).unwrap();
        theirs.write_all(&transport.take_bytes_to_send()).unwrap();
        let begun = Instant::now();

        let woken = link.wait_before(begun + FAR_DEADLINE);

        assert_eq!(woken, Ok(LinkWake::AddressesGossiped));
        assert_eq!(link.take_gossiped_addresses().len(), 1);
        assert!(begun.elapsed() < LONG_BEFORE_IT);
    }

    /// A frame of `command` holding `payload`, as the peer writes it.
    fn frame_bytes(command: &str, payload: Vec<u8>) -> Vec<u8> {
        let mut transport = Transport::new_v1(Network::Regtest);
        let command = CommandName::from_text(command).unwrap();
        transport
            .queue_message(&MessageFrame { command, payload })
            .unwrap();
        transport.take_bytes_to_send()
    }

    /// Known messages whose bytes do not read are dropped, and the peer kept: the next message is
    /// handed over.
    #[test]
    fn breaking_messages_that_do_not_read_are_dropped_and_the_peer_kept() {
        let (mut link, mut theirs) = link_and_peer();
        for command in [
            "ping",
            "inv",
            "getdata",
            "headers",
            "getheaders",
            "feefilter",
        ] {
            theirs.write_all(&frame_bytes(command, Vec::new())).unwrap();
        }
        // Sixty thousand entries announced, none there.
        let announced_only = vec![0xfd, 0x60, 0xea];
        theirs
            .write_all(&frame_bytes("inv", announced_only))
            .unwrap();
        theirs
            .write_all(&frame_bytes("sendheaders", Vec::new()))
            .unwrap();

        let received = link.receive_before(Instant::now() + Duration::from_secs(60));

        let expected = PeerMessage::Decoded(NetworkMessage::SendHeaders);
        assert_eq!(received, Ok(Some(expected)));
        assert_eq!(link.dropped_message_count, 7);
    }

    /// A list past the limit, all its entries there, is what the node leaves a peer for.
    #[test]
    fn breaking_an_inventory_past_the_limit_ends_the_link() {
        const TOO_MANY: usize = 50_001;
        let (mut link, mut theirs) = link_and_peer();
        let mut payload = vec![0xfd, 0x51, 0xc3];
        payload.resize(payload.len() + TOO_MANY * INVENTORY_ENTRY_BYTES, 0);
        let bytes = frame_bytes("inv", payload);
        let writer = std::thread::spawn(move || {
            theirs.write_all(&bytes).unwrap();
            theirs
        });

        let received = link.receive_before(Instant::now() + Duration::from_secs(60));

        let Err(PeerError::Message { error, .. }) = received else {
            panic!("the peer is left for the list: {received:?}");
        };
        assert_eq!(
            error,
            MessageError::TooManyInventoryEntries {
                count: TOO_MANY,
                limit: 50_000,
            }
        );
        drop(writer.join().unwrap());
    }

    /// A `pong` that does not read is handed over as the one that ends a wait.
    #[test]
    fn derived_a_pong_that_does_not_read_ends_the_wait_for_it() {
        let (mut link, mut theirs) = link_and_peer();
        theirs
            .write_all(&frame_bytes("pong", vec![1, 2, 3]))
            .unwrap();

        let received = link.receive_before(Instant::now() + Duration::from_secs(60));

        let expected = PeerMessage::Decoded(NetworkMessage::Pong(UNREADABLE_PONG));
        assert_eq!(received, Ok(Some(expected)));
    }

    /// A link whose peer was left answers none of the requests it still holds: they were served to
    /// the end of a megabyte, by a thread past the node's count.
    #[test]
    fn breaking_a_link_whose_peer_was_left_answers_nothing_more() {
        let (mut link, _theirs) = link_and_peer();
        let (sender, messages) = mpsc::channel();
        let writer = link.hand_sending_to(sender).unwrap();
        let asked = InventoryEntry::witness_block(BlockHash::from_hash(Hash256::ZERO));
        link.getdata_requests.extend([asked; 3]);
        link.writer.as_ref().unwrap().gauge().close();

        let woken = link.wait_before(Instant::now() + Duration::from_secs(60));

        assert_eq!(woken, Err(PeerError::PeerClosed));
        assert_eq!(link.getdata_requests.len(), 3);
        assert_eq!(messages.try_iter().count(), 0);
        drop(writer);
    }

    /// The end of the reads, asked by whoever holds the link's socket, is the connection closing
    /// for the link. It is said first: Windows tells the thread that reads nothing of it.
    #[test]
    fn inverse_the_reads_of_a_link_end_when_its_socket_stops_reading() {
        let (mut link, _theirs) = link_and_peer();
        let is_left = Arc::new(AtomicBool::new(false));
        link.end_the_reads_once(Arc::clone(&is_left));
        is_left.store(true, Ordering::Release);
        link.socket().shutdown(std::net::Shutdown::Read).unwrap();

        let received = link.receive_before(Instant::now() + Duration::from_secs(60));

        assert_eq!(received, Err(PeerError::PeerClosed));
    }

    /// A payload too short for its hash gives no line rather than a wrong one.
    #[test]
    fn breaking_a_payload_shorter_than_a_hash_gives_no_counts() {
        assert_eq!(block_transactions_counts(&[0; 31]), None);
    }

    /// macOS gives an invalid argument when a socket reset by its peer is configured: that is the
    /// peer closing.
    #[test]
    fn breaking_an_invalid_socket_when_setting_the_timeout_is_the_peer_closing() {
        let refused = io::Error::from(io::ErrorKind::InvalidInput);

        assert_eq!(read_timeout_error(refused), PeerError::PeerClosed);
    }

    /// Any other failure to configure the socket stays one, with its kind.
    #[test]
    fn neutral_another_configuration_failure_keeps_its_kind() {
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);

        assert_eq!(
            read_timeout_error(refused),
            PeerError::Socket {
                operation: SocketOperation::Configure,
                kind: io::ErrorKind::PermissionDenied,
            }
        );
    }
}
