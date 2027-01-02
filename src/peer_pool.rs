//! The node's peers, outbound and inbound: each on a thread of its own, all reporting to one
//! coordinator through a single channel of events.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fmt, thread};

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::{
    GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryKind, InventoryList,
    NetworkMessage, PeerAddress, PingNonce, SendCompactMessage, ServiceFlags,
};
use bitcoin2050_p2p::transport::TransportKind;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use self::added_nodes::AddedNodes;
use self::address_fetches::AddressFetches;
use self::announced_networks::MapCheck;
use self::call_pace::CallPace;
use self::errands::RunningErrand;
pub use self::errands::{Errand, PeerOnErrand};
use self::event_turns::EventTurns;
pub use self::extra_peers::{AtCapacity, AutomaticPeer, ExtraFullRelay, RequestedConnection};
use self::extra_peers::{ExtraPeers, WantedConnection};
use self::fallen_line::FallenLine;
use self::fixed_seed_turn::FixedSeedTurn;
pub use self::fixed_seed_turn::OtherSources;
use self::named_redials::NamedRedials;
use self::newcomer::Newcomer;
use self::opened_port::OpenedPort;
use self::peer_label::PeerLabel;
use self::pings::{SharedPings, send_ping_when_due, take_pong};
use self::places::{PeerPlaces, dial_host};
pub use self::private_links::MOST_PRIVATE_LINKS;
use self::private_links::PrivateLinks;
use self::receive_charge::{receive_charge, relay_charge};
use self::seed_requery::{AskingReason, SeedRequery};
use self::seed_turns::{KnownPeers, SeedTurn, SeedTurns};
use self::thread_stop::{ThreadStop, ThreadStopHandle};
use self::through_i2p::ThroughI2p;
use self::through_tor::{Arrival, ThroughTor};
use crate::address::{AddressMessage, GETADDR_COMMAND, GossipedAddress};
use crate::address_book::{
    AddressBook, AdmissionOutcome, CandidateSelection, DiscouragementOutcome, FailureCount,
    GroupRule, NetGroup, random_below,
};
use crate::address_relay::{
    AnswerCache, AnswerCacheKey, GetAddrDecision, PeerAddressRelay, RelayStart, RelayedAddress,
    draw_broadcast_interval, draw_exponential, is_relayable, relay_destinations,
    select_addresses_to_share,
};
use crate::archive::negotiated::{access_of, feature_message_of};
use crate::block_download::header_hash_of;
use crate::block_download::read_back::BlockReadBack;
use crate::block_patience::{BlockPatience, ReceptionWatch};
use crate::bloom_filter::{FILTER_SERVICE, PeerFilter};
use crate::chain::ChainName;
use crate::clock::Instant;
use crate::clock::seconds_now;
use crate::compact_relay::{
    AnnouncerChange, AnnouncerDirection, BLOCK_TRANSACTIONS_COMMAND, BandwidthMode,
    COMPACT_BLOCK_COMMAND, CompactBlockPeer, HighBandwidthAnnouncers, SendCompactOutcome,
};
use crate::connection_limits::ConnectionLimits;
use crate::connection_threads::{ConnectionThread, ThreadSource};
use crate::departure_text::{departure_text, refused_block_text, silence_text};
use crate::dialer::Dialer;
use crate::dns_seeds::{HostResolver, SeedAnswer};
use crate::events_in_hand::EventsInHand;
use crate::eviction::{
    CandidateDirection, CandidateNetwork, EvictionCandidate, select_peer_to_evict,
};
use crate::flow_control::{
    BufferBounds, ByteGauge, GaugeWait, MAX_RECEIVE_BUFFER_BYTES, PeerBuffers, SendQueue,
};
use crate::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces, OurFeatures,
    PeerHandshake, REQUIRED_PEER_SERVICES, SENDHEADERS_VERSION, TheirVersion,
    complete_feeler_handshake_reporting, complete_inbound_handshake_with_features,
    complete_manual_handshake_reporting, complete_outbound_handshake_reporting,
};
use crate::i2p::I2pNews;
use crate::listener::{AcceptedSocket, ListenError, Listener};
use crate::local_address::{
    AddressAdvertisement, LocalAddressPolicy, LocalAddresses, LocalScore, PeerDirection, PeerView,
};
use crate::logging::{LogCategory, LogLevel};
use crate::message_capture::MessageCapture;
use crate::misbehaviour::{DropCause, DroppedPeer};
use crate::negotiation::NegotiationMessage;
use crate::peer::{
    LinkStart, LinkWake, OutgoingMessage, PeerError, PeerLink, PeerMessage, TransportChoice,
    write_until_closed,
};
use crate::peer_clocks::PeerClocks;
use crate::peer_directions::{NodeHost, NodeToDial};
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork, ReachableNetworks, UNKNOWN_ENDPOINT};
use crate::peer_permissions::{PeerPermissions, PermissionLists};
use crate::reached_addresses::ReachedAddresses;
use crate::receipt_check::{CheckedCopy, CopiedBlock, mutation_of_copy};
use crate::recent_history::push_recent;
use crate::reconciliation;
use crate::relay_roles::{RoleClock, RoleDirection, role_change_line};
use crate::served_blocks::{BlocksNeeded, ServedBlocks};
use crate::served_chain::ServedChain;
use crate::services::requests::LocalRequest;
use crate::siphash::{SipHashKey, siphash_2_4};
use crate::swiftsync::feature::spent_coins_feature_message;
use crate::sync::log_announcement;
use crate::tip_announcement::{Announcement, inventory_of_block};
use crate::traffic::{NodeTraffic, PeerTraffic, PeerTrafficCounts, SpokenTransport, TrafficTotals};
use crate::tx_relay::announcement::TransactionSendRate;
use crate::tx_relay::{
    BloomFilterCommand, TransactionRelayMessage, TransactionRelayMode, is_transaction_inventory,
};
use crate::unrequested_block::{fault_of_unrequested_block, line_bytes_of};
use crate::upload_target::UploadStanding;
use crate::user_agent::OwnUserAgent;
use crate::ways_out::WaysOut;

/// The count of full-relay outbound connections.
pub const DEFAULT_OUTBOUND_PEERS: NonZeroUsize = match NonZeroUsize::new(8) {
    Some(peer_count) => peer_count,
    None => NonZeroUsize::MIN,
};

/// How long a `ping` waits for its answer before the peer is left.
const PING_TIMEOUT: Duration = Duration::from_mins(20);
/// How long nothing may be exchanged with a peer, pinged every two minutes, before it is left.
const INACTIVITY_TIMEOUT: Duration = Duration::from_mins(20);
/// How long a peer's send buffer may stay full without a break before the peer is left.
const FULL_SEND_BUFFER_TIMEOUT: Duration = Duration::from_mins(20);
/// The memory of the messages that the peers who called us began and have not ended, all together: thirty-two of the heaviest blocks. Each of
/// two hundred peers could hold four megabytes, for as long as it wants, by keeping back the last byte of a block.
const MOST_UNFINISHED_BYTES: usize = 128 * 1_000_000;
/// Between two looks for peers that no longer answer.
const SILENCE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Between two pings to a peer: `PING_INTERVAL`.
const PING_INTERVAL: Duration = Duration::from_secs(120);
/// How long the node waits for the answer to a `getheaders` before it may send the peer another:
/// `HEADERS_RESPONSE_TIME`.
pub const HEADERS_RESPONSE_TIME: Duration = Duration::from_mins(2);
/// How often the pool looks at its inbound sockets and its address trickle while it waits for an
/// event: often enough that a new peer is not kept waiting.
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(50);
/// The average time between two feeler connections: `FEELER_INTERVAL`.
pub const FEELER_INTERVAL: Duration = Duration::from_mins(2);
/// The window of the random wait before a feeler connects, so that nodes started together do not
/// knock in step: `FEELER_SLEEP_WINDOW`.
pub const FEELER_SLEEP_WINDOW: Duration = Duration::from_secs(1);

/// A peer of this session, numbered in the order its connection was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(u64);

impl PeerId {
    /// The lowest peer number, the start of a range over peers.
    #[must_use]
    pub const fn lowest() -> PeerId {
        PeerId(0)
    }

    /// A peer number for the tests of the modules that only bookkeep peers.
    #[cfg(test)]
    pub(crate) const fn for_tests(number: u64) -> PeerId {
        PeerId(number)
    }

    /// The peer's number, in the order connections were attempted or accepted.
    #[must_use]
    pub const fn number(self) -> u64 {
        self.0
    }
}

/// The name of a feeler connection: the node keeps its feelers apart from [`ConnectionKind`].
pub const FEELER_NAME: &str = "feeler";
/// Seconds in an hour, for the dial line's age.
const SECONDS_PER_HOUR: f64 = 3_600.0;

/// The line `-debug=net` writes for an address dialled, in the words.
#[must_use]
pub fn dial_log_line(
    transport: TransportChoice,
    connection_type: &str,
    place: impl fmt::Display,
    last_seen_age_seconds: Option<u32>,
) -> String {
    let transport_name = match transport {
        TransportChoice::V1Plaintext => "v1",
        TransportChoice::V2Encrypted => "v2",
    };
    let last_seen_hours = f64::from(last_seen_age_seconds.unwrap_or(0)) / SECONDS_PER_HOUR;
    // A name that `addnode` gave may hold anything.
    let place = place.to_string();
    let place = crate::logging::on_one_line(&place);
    format!(
        "trying {transport_name} connection ({connection_type}) to {place}, lastseen={last_seen_hours:.1}hrs"
    )
}

/// The name of a transport.
#[must_use]
pub const fn transport_name(transport: TransportKind) -> &'static str {
    match transport {
        TransportKind::V1Plaintext => "v1",
        TransportKind::V2Encrypted => "v2",
    }
}

/// The kind of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionKind {
    /// An automatic outbound connection that relays everything.
    OutboundFullRelay,
    /// An automatic outbound connection that relays blocks only, neither addresses nor transactions: who follows a transaction
    /// from node to node never learns of it.
    BlockRelayOnly,
    /// An outbound connection to a peer the operator named (`-connect`).
    Manual,
    /// A connection a peer opened to us.
    Inbound,
}

impl ConnectionKind {
    /// The name of the kind: what `getpeerinfo` and the log say.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            ConnectionKind::OutboundFullRelay => "outbound-full-relay",
            ConnectionKind::BlockRelayOnly => "block-relay-only",
            ConnectionKind::Manual => "manual",
            ConnectionKind::Inbound => "inbound",
        }
    }

    /// Whether the node opened the connection to an address it chose itself, not to a peer the
    /// operator named.
    #[must_use]
    pub const fn is_automatic(self) -> bool {
        match self {
            ConnectionKind::OutboundFullRelay | ConnectionKind::BlockRelayOnly => true,
            ConnectionKind::Manual | ConnectionKind::Inbound => false,
        }
    }

    /// Whether the node opened the connection.
    #[must_use]
    pub const fn is_outbound(self) -> bool {
        match self {
            ConnectionKind::OutboundFullRelay
            | ConnectionKind::BlockRelayOnly
            | ConnectionKind::Manual => true,
            ConnectionKind::Inbound => false,
        }
    }

    /// Whether transactions go through it, one way or the other.
    #[must_use]
    pub const fn carries_transactions(self) -> bool {
        match self {
            ConnectionKind::OutboundFullRelay
            | ConnectionKind::Manual
            | ConnectionKind::Inbound => true,
            ConnectionKind::BlockRelayOnly => false,
        }
    }

    /// How the peer starts with address relay.
    const fn relay_start(self) -> RelayStart {
        match self {
            ConnectionKind::OutboundFullRelay | ConnectionKind::Manual => RelayStart::Enabled,
            ConnectionKind::BlockRelayOnly => RelayStart::Never,
            ConnectionKind::Inbound => RelayStart::OnFirstAddressMessage,
        }
    }
}

/// Which transport the node speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TransportPolicy {
    /// v1 only, and `NODE_P2P_V2` not offered: the library's default, which every test peer of v1
    /// speaks.
    #[default]
    V1Only,
    /// v2 offered (`NODE_P2P_V2`) and tried first, v1 as the fallback: `-v2transport=1`, the
    /// binary's default.
    V2Preferred,
}

/// How the pool shares its connections and which transport it speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkSettings {
    /// The connection slots ([`crate::connection_limits`]).
    pub limits: ConnectionLimits,
    pub transport: TransportPolicy,
    /// What the node calls itself ([`crate::user_agent`]).
    pub user_agent: OwnUserAgent,
    /// How long a peer is not judged by its silence once connected: none, unless the operator gives new peers more time
    /// to say who they are, who has the clock moved for a test.
    pub silence_grace: Duration,
    /// Whether the peers may give filters ([`crate::bloom_filter`]): `-peerbloomfilters`.
    pub takes_filters: bool,
    /// What is held for one peer.
    pub buffers: BufferBounds,
    /// How fast the payments will be announced, once the relay has started.
    pub transaction_send_rate: TransactionSendRate,
}

impl NetworkSettings {
    /// Whether a peer that has `permissions` may give a filter.
    #[must_use]
    pub const fn takes_filters_of(&self, permissions: PeerPermissions) -> bool {
        self.takes_filters || permissions.may_give_a_filter()
    }
}

/// What a connection has shown so far, the likeliest to give an old block first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GivingRecord {
    /// It gave a block since it is connected.
    HasGiven,
    /// This node chose it, and has no block from it yet.
    ChosenByUs,
    /// It came by itself, and gave nothing yet.
    CameByItself,
}

/// Whether a peer at fault is still connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum PeerStanding {
    Left,
    /// It is not left for this, or the operator never bans it.
    Stays,
}

/// A connected peer that says it has every block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryPeer {
    pub peer: PeerId,
    pub record: GivingRecord,
}

/// One connected peer, as the node reports it at the end of a run: what `getpeerinfo` shows of the
/// same connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSummary {
    pub peer: PeerId,
    pub address: PeerEndpoint,
    /// The name it was dialled by, if it was not by its address.
    pub dialled_name: Option<String>,
    /// The kind of the connection.
    pub kind: ConnectionKind,
    /// What its handshake taught: version, transport, session identifier.
    pub handshake: PeerHandshake,
    /// Whether it wants payments: its handshake said so, or the filter it gave since.
    pub relays_transactions: bool,
    /// What it said of compact blocks, and what we asked of it.
    pub compact: CompactBlockPeer,
    /// Its lowest ping round trip, if any was answered.
    pub min_ping: Option<Duration>,
    /// The bytes its connection exchanged so far.
    pub traffic: PeerTrafficCounts,
    /// Its last `ping` round trip, if any was answered.
    pub last_ping: Option<Duration>,
    /// When its connection opened.
    pub connected_at: Instant,
    /// When it last sent us a block we had not, in seconds since 1970, 0 before.
    pub last_block_seconds: u64,
    /// When it last sent us a transaction the mempool took, in seconds since 1970, 0 before.
    pub last_transaction_seconds: u64,
    /// How far its clock was from ours when it gave its `version`, in seconds, positive when it was ahead.
    pub time_offset_seconds: i64,
    /// The address it says it reached us at.
    pub seen_as: Option<SocketAddr>,
    /// Whether it takes part in address relay.
    pub is_address_relay_enabled: bool,
    /// When it last was first to announce a header of more work than our tip, in seconds since
    /// 1970, 0 before.
    pub last_block_announcement_seconds: u64,
    /// Since when it has had us as a high-bandwidth compact block relay, in seconds since 1970
    /// (`bip152_hb_from`).
    pub chose_us_since_seconds: Option<u64>,
    /// Since when we have had it as one, in seconds since 1970 (`bip152_hb_to`).
    pub we_chose_since_seconds: Option<u64>,
}

/// A peer whose connection is open and that has not finished saying who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningPeer {
    pub peer: PeerId,
    pub address: PeerEndpoint,
    /// The name it was dialled by, if it was not by its address.
    pub dialled_name: Option<String>,
    /// The kind of the connection.
    pub kind: ConnectionKind,
    /// What the connection speaks, `None` while the peer has not shown it.
    pub transport: Option<SpokenTransport>,
    /// The bytes its connection exchanged so far.
    pub traffic: PeerTrafficCounts,
    /// When its connection opened.
    pub connected_at: Instant,
}

/// What the pool counted of its inbound peers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboundCounts {
    /// Connections accepted and handed to a peer's thread.
    pub accepted: u64,
    /// Connections refused: no slot and nobody to evict, or a discouraged address with the slots
    /// nearly full.
    pub refused: u64,
    /// Inbound peers evicted to make room.
    pub evicted: u64,
}

impl ConnectionKind {
    /// Where the lines of the life of such a connection go ([`log_connection_line`]).
    const fn log_place(self) -> (Option<LogCategory>, LogLevel) {
        match self {
            ConnectionKind::Inbound => (Some(LogCategory::Net), LogLevel::Debug),
            ConnectionKind::OutboundFullRelay
            | ConnectionKind::BlockRelayOnly
            | ConnectionKind::Manual => (None, LogLevel::Info),
        }
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "peer {}", self.0)
    }
}

/// Why a connection attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The connection could not be opened.
    Connect(PeerError),
    /// The handshake failed.
    Handshake(HandshakeError),
    /// None was opened: the name dialled leads there, where another peer is.
    AlreadyAPeer(PeerEndpoint),
}

/// What a peer's thread reports.
#[derive(Debug)]
pub enum PeerEvent {
    /// The handshake is complete: the peer takes requests.
    Connected {
        peer: PeerId,
        /// Where it is: a name it was dialled by is looked up by now, unless a proxy did it.
        address: PeerEndpoint,
        /// What it said of itself.
        handshake: PeerHandshake,
    },
    /// A peer that connected to us completed its handshake: it takes requests.
    InboundConnected {
        peer: PeerId,
        /// What it said of itself.
        handshake: PeerHandshake,
    },
    /// The connection attempt failed; the thread has ended.
    ConnectionFailed {
        peer: PeerId,
        /// Why.
        error: ConnectionError,
        /// Whether the connection reached its address.
        reach: AddressReach,
    },
    /// A `headers` message.
    Headers {
        peer: PeerId,
        headers: HeadersMessage,
    },
    /// A `block` message, as the peer's bytes.
    Block { peer: PeerId, payload: Vec<u8> },
    /// A `notfound` naming blocks.
    BlocksNotFound {
        peer: PeerId,
        /// The blocks it does not have.
        block_hashes: Vec<BlockHash>,
    },
    /// A `sendheaders`: the peer wants new blocks announced by their headers.
    PrefersHeaders { peer: PeerId },
    /// An `inv` naming blocks: the peer announces it has them.
    BlocksAnnounced {
        peer: PeerId,
        /// The blocks, in the order announced.
        block_hashes: Vec<BlockHash>,
    },
    /// Addresses the peer gossiped, past the rate limit.
    Addresses {
        peer: PeerId,
        addresses: Vec<GossipedAddress>,
        /// Those the node would relay on: from small messages answering no `getaddr` of ours.
        relayable: Vec<GossipedAddress>,
    },
    /// A `getaddr`, which the pool answers ([`crate::address_relay`]).
    AddressesRequested { peer: PeerId },
    /// A connection a peer opened, which the pool weighs itself ([`crate::listener`]).
    InboundConnection(Box<AcceptedSocket>),
    /// What happens on I2P: a peer that calls from there, or the address where they find the node.
    I2p(Box<I2pNews>),
    /// A `pong` to our last `ping`, and how long it took.
    PingAnswered { peer: PeerId, round_trip: Duration },
    /// A `ping` behind events that the coordinator was not done with: the pool answers it in its turn
    /// ([`crate::events_in_hand`]).
    PingInTurn { peer: PeerId, nonce: PingNonce },
    /// A `sendcmpct`: the pool records it ([`crate::compact_relay`]).
    CompactBlocksOffered {
        peer: PeerId,
        message: SendCompactMessage,
    },
    /// A `cmpctblock` (BIP152), as the peer's bytes.
    CompactBlock { peer: PeerId, payload: Vec<u8> },
    /// The header of a `cmpctblock` still being received ([`PeerMessage::HeaderAhead`]).
    HeaderAhead { peer: PeerId, header: BlockHeader },
    /// A `blocktxn` (BIP152), as the peer's bytes.
    BlockTransactions { peer: PeerId, payload: Vec<u8> },
    /// The peer's thread answered a `getheaders`: what the peer now has of the node's chain.
    HeadersServed {
        peer: PeerId,
        /// The last header sent, or the tip when the peer had it already.
        best_header_sent: BlockHash,
    },
    /// The link failed; the thread has ended.
    LinkFailed {
        peer: PeerId,
        /// Why.
        error: PeerError,
    },
    /// A block a peer sent earlier, checked on a thread of the receipt check
    /// ([`crate::receipt_check`]): its verdict travels with the peers' events, so that the download
    /// waits on one channel only.
    CopyChecked(Box<CheckedCopy>),
    /// The validation started a batch: the download, at work while that batch waited, goes on with
    /// the next one. It travels with the peers' events for the same reason, and says nothing to who
    /// takes it later.
    BatchStarted,
    /// A block set aside on the disk, read back on a thread of its own
    /// ([`crate::block_download::read_back`]).
    BlockReadBack(Box<BlockReadBack>),
    /// A message of transaction relay ([`crate::tx_relay`]).
    TransactionRelay {
        peer: PeerId,
        message: TransactionRelayMessage,
    },
    /// A request of the node's interfaces (RPC, REST, mining) to the follower: it travels with the
    /// peers' events for the same reason ([`crate::services::requests`]).
    Local(Box<LocalRequest>),
}

/// How the pool connects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOptions {
    pub chain: ChainName,
    /// Peers kept connected at once.
    pub outbound_peers: NonZeroUsize,
    /// How long opening a connection may take.
    pub connect_timeout: Duration,
    /// How long the handshake may take.
    pub handshake_timeout: Duration,
    /// The height our `version` says until a higher block is connected.
    pub start_height: i32,
}

impl PoolOptions {
    /// How a connection of the pool starts, in the transport `choice`.
    fn link_start(&self, choice: TransportChoice) -> LinkStart {
        LinkStart {
            network: self.chain.p2p_network(),
            connect_timeout: self.connect_timeout,
            choice,
        }
    }
}

/// Whether a connection reached its address
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressReach {
    /// The peer's `version` was taken on a connection the node opened.
    Reached,
    /// The connection failed before, or the peer opened it.
    NotReached,
}

impl AddressReach {
    /// The reach of a connection the node opened whose handshake saw `their_version`.
    const fn of_outbound(their_version: TheirVersion) -> AddressReach {
        match their_version {
            TheirVersion::Accepted => AddressReach::Reached,
            TheirVersion::NotAccepted => AddressReach::NotReached,
        }
    }
}

/// Where the pool takes its addresses from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateOrder {
    /// The operator's peers, in the order given.
    OperatorFirst,
    /// At random.
    Random,
}

/// Why a peer is dialled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AskedBy {
    /// Its count of peers calls for one, or the peer came by itself.
    ThePool,
    /// The operator, beside that count: a node tried once (`addnode onetry`), or known by its name (`-connect`).
    Operator,
    /// It is in the list of nodes added, of which the pool keeps a few at a time ([`added_nodes::MAX_ADDED_PEERS`]).
    TheListOfNodesAdded,
}

/// What a peer said that waits for its judgement.
#[derive(Debug, Default)]
struct PutOffForAPeer {
    /// Its messages that the coordinator took and put off.
    messages: EventsInHand,
    /// The pings that came behind one of them: each is answered once all are judged.
    pongs_owed: Vec<PingNonce>,
}

/// A peer whose thread runs.
#[derive(Debug)]
struct RunningPeer {
    /// Where it said who it is: unspecified before, for one dialled by its name ([`PeerPlaces`] knows it sooner), and for good
    /// when a proxy looks the name up.
    address: PeerEndpoint,
    /// The name it was dialled by, as the operator wrote it.
    dialled_name: Option<String>,
    arrival: Arrival,
    kind: ConnectionKind,
    /// Asks the peer's thread to end once this record is dropped: messages to send go to the writer
    /// thread directly.
    stop: ThreadStopHandle,
    /// The writer thread's queue and the send buffer it counts in, shared with the peer's own
    /// thread ([`crate::flow_control`]).
    outgoing: SendQueue,
    /// The peer's receive buffer: the events its thread handed over and the coordinator has not
    /// taken yet.
    received: Arc<ByteGauge>,
    /// Those of its events that the coordinator is not done with.
    in_hand: EventsInHand,
    put_off: PutOffForAPeer,
    /// What it wants to hear of, once it said so ([`crate::bloom_filter`]).
    filter: PeerFilter,
    is_connected: bool,
    asked_by: AskedBy,
    handshake: Option<PeerHandshake>,
    announcements: PeerAnnouncements,
    facts: PeerFacts,
    compact: CompactBlockPeer,
    address_relay: PeerAddressRelay,
    /// How far its clock was from ours when it gave its `version`, in seconds, positive when it was ahead.
    time_offset_seconds: i64,
    /// The address the peer says it reached us at.
    seen_as: Option<SocketAddr>,
    /// Its pings, which its own thread sends when they are due and a command at any time.
    pings: SharedPings,
    /// The bytes its connection exchanged, counted by its threads.
    traffic: Arc<PeerTraffic>,
    /// Those of the blocks that were let go of because nobody had asked for them.
    unrequested_bytes: u64,
    /// Its last `ping` round trip.
    last_ping: Option<Duration>,
    /// When it last was first to announce a header of more work than our tip, in seconds since
    /// 1970, 0 before.
    last_block_announcement_seconds: u64,
    /// When the node next tells the peer its own address; `None` before the first time.
    next_local_address_send: Option<Instant>,
    /// Since when the peer has had us as a high-bandwidth compact block relay (`bip152_hb_from`,
    /// [`crate::relay_roles`]).
    chose_us: RoleClock,
    /// Since when we have had the peer as one (`bip152_hb_to`).
    we_chose: RoleClock,
    /// When the node last sent the peer a `getheaders` still unanswered; `None` before the first,
    /// or once answered.
    last_getheaders_at: Option<Instant>,
    /// Whether a `getheaders` sent to it has no `headers` after it yet.
    owes_headers: bool,
    /// The blocks it still owes to a download that is over ([`PeerPool::expect_late_copy`]).
    late_copies: HashMap<BlockHash, CopiedBlock>,
    /// The tip that came while it was connecting, which it is told once it is connected.
    owed_tip: Option<BlockHash>,
}

impl RunningPeer {
    /// Whether bytes go both ways, the peer known or not: what an operator calls connected.
    fn has_an_open_connection(&self) -> bool {
        self.is_connected || self.traffic.is_open()
    }

    /// The bytes it sent, without the blocks that nobody had asked for.
    fn useful_bytes(&self) -> u64 {
        let received_bytes = self.traffic.received_bytes();
        received_bytes.saturating_sub(self.unrequested_bytes)
    }
}

/// What the eviction reads of a peer.
#[derive(Debug, Clone, Copy)]
struct PeerFacts {
    connected_at: Instant,
    /// The node's address an inbound peer connected to.
    local_address: Option<SocketAddr>,
    min_ping: Option<Duration>,
    last_block_time_seconds: u64,
    last_transaction_time_seconds: u64,
    has_wanted_services: bool,
    relays_transactions: bool,
    keyed_net_group: u64,
    is_preferred_for_eviction: bool,
}

impl PeerFacts {
    /// Those of a peer that has said nothing yet.
    fn of_a_new_peer(local_address: Option<SocketAddr>, keyed_net_group: u64) -> PeerFacts {
        PeerFacts {
            connected_at: Instant::now(),
            local_address,
            min_ping: None,
            last_block_time_seconds: 0,
            last_transaction_time_seconds: 0,
            has_wanted_services: false,
            relays_transactions: false,
            keyed_net_group,
            is_preferred_for_eviction: false,
        }
    }
}

/// What the pool knows of the chain that the node follows, by which it chooses its peers and what it asks of them.
#[derive(Debug, Clone, Copy, Default)]
struct KnownChain {
    /// The time of the active chain's tip.
    tip_time_seconds: Option<u32>,
    /// The height that [`PeerPool::note_enough_work_from`] gave.
    enough_work_from: Option<u32>,
}

/// What a peer told of the blocks it has, and what the node told it: what the node keeps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerAnnouncements {
    /// Whether it sent `sendheaders`.
    pub prefers_headers: bool,
    /// The last block it announced, by `headers` or `inv`.
    pub last_announced_block: Option<BlockHash>,
    /// The last header the node sent it.
    pub last_header_sent: Option<BlockHash>,
    /// Whether the node sent it `sendheaders`.
    pub is_asked_for_headers: bool,
}

/// The peers, their threads, and the address book they draw from.
#[derive(Debug)]
pub struct PeerPool {
    options: PoolOptions,
    candidate_order: CandidateOrder,
    book: AddressBook,
    peers: BTreeMap<PeerId, RunningPeer>,
    /// Where each of them is, or is being dialled.
    places: PeerPlaces,
    events_sender: Sender<PeerEvent>,
    events: Receiver<PeerEvent>,
    /// Those taken out of `events` and not handed over yet.
    event_turns: EventTurns,
    /// The peers with pings that wait for a message put off.
    owed_a_pong: BTreeSet<PeerId>,
    /// The peer whose event the caller was given last, until it asks for the next.
    peer_in_turn: Option<PeerId>,
    next_peer_number: u64,
    /// The peers told, once connected, the tip that came before.
    owed_tips_told: usize,
    /// The last peers left, of the `dropped_count` left so far.
    dropped_peers: Vec<DroppedPeer>,
    dropped_count: u64,
    spared_local_count: u64,
    /// Whether the node was asked to stop while a loop of the initial sync waits on the pool's
    /// events ([`PeerPool::request_stop`]).
    is_stop_requested: bool,
    /// Whether the operator turned the network off (`setnetworkactive`).
    is_network_off: bool,
    /// Who sent each block of the download under way, so that a block the validation refuses later
    /// is laid at its sender's door.
    block_senders: HashMap<BlockHash, PeerEndpoint>,
    /// What every peer is served.
    served: ServedChain,
    known_chain: KnownChain,
    network: NetworkSettings,
    listener: Option<Listener>,
    local_nonces: LocalNonces,
    /// The key of the keyed network groups and of the address relay's choices: drawn once per pool.
    net_group_key: SipHashKey,
    relay_key: SipHashKey,
    origin: Instant,
    announcers: HighBandwidthAnnouncers,
    answer_cache: AnswerCache,
    inbound_counts: InboundCounts,
    /// The node's own addresses, and how it learns and gives them.
    local_addresses: LocalAddresses,
    local_policy: LocalAddressPolicy,
    /// How far the clocks of the peers it called are from ours.
    peer_clocks: PeerClocks,
    initial_download: InitialDownloadState,
    feelers: Feelers,
    /// The DNS seeds asked again when the pool is stuck, for automatic connections.
    seed_requery: Option<SeedRequery>,
    /// The peers for blocks alone of before the last stop, called before any other.
    anchors: Vec<GossipedAddress>,
    /// Whether the node waits for peers without ever asking a seed (`-dnsseed=0`).
    waits_without_seeds: bool,
    /// The hosts asked for the addresses they know.
    address_fetches: AddressFetches,
    /// The connections opened for one thing, then closed.
    errands: BTreeMap<PeerId, RunningErrand>,
    /// Those that carry a payment given by the operator.
    private_links: PrivateLinks,
    /// The proxies of the connections the pool opens.
    dialer: Dialer,
    /// The networks the pool picks its peers on.
    reachable: ReachableNetworks,
    /// How the peers of Tor reach the node.
    through_tor: ThroughTor,
    from_outside: FromOutside,
    through_i2p: ThroughI2p,
    /// The peers the operator named, to dial again, when the pool never gives them up.
    named_redials: Option<NamedRedials>,
    /// The nodes `addnode` named.
    added_nodes: AddedNodes,
    /// The connections tried past the pool's count.
    extra_peers: ExtraPeers,
    /// Whether the node's own line is up.
    fallen_line: FallenLine,
    /// When the peers that no longer answer are looked for again.
    next_silence_check_at: Instant,
    /// What the operator lets some peers do.
    permission_lists: PermissionLists,
    /// The bytes every connection exchanged, feelers and failed attempts included.
    traffic: Arc<NodeTraffic>,
    /// What each peer sent lately, for the peers that owe blocks.
    receptions: ReceptionWatch,
    /// Where the connections' threads come from.
    threads: ThreadSource,
    /// When the system last refused one.
    thread_refused_at: Option<Instant>,
    /// How fast the peers that the node picks are called.
    call_pace: CallPace,
    /// When the map of the networks of the Internet was last told of.
    map_check: MapCheck,
}

/// How long the book may stay empty, no automatic peer connected, before the DNS seeds are asked
/// again: the minute before its fixed seeds.
pub const SEED_REQUERY_DELAY: Duration = Duration::from_mins(1);

/// The feeler connections: once every automatic outbound slot is taken, about every
/// [`FEELER_INTERVAL`] the node opens a short connection to an address it has not tried, in any
/// network group, completes the version handshake, and closes it.
#[derive(Debug)]
struct Feelers {
    next_at: Instant,
    in_progress: Option<PeerEndpoint>,
    results_sender: Sender<FeelerOutcome>,
    results: Receiver<FeelerOutcome>,
    counts: FeelerCounts,
}

/// What a feeler is opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeelerPurpose {
    /// To know whether an address of the book answers.
    KnowTheAddress,
    /// To know whether the node's own line is up, by a peer that it has already.
    TryTheLine,
}

/// What became of one feeler connection.
#[derive(Debug)]
struct FeelerOutcome {
    purpose: FeelerPurpose,
    address: PeerEndpoint,
    reach: AddressReach,
    /// The services its peer's `version` offered, once the handshake was done.
    services: Option<ServiceFlags>,
}

/// What the pool counted of its feelers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeelerCounts {
    /// Feelers whose handshake completed: their addresses answered.
    pub reached: u64,
    /// Feelers that failed to connect or to complete the handshake.
    pub failed: u64,
}

impl Feelers {
    fn new(now: Instant) -> Feelers {
        let (results_sender, results) = mpsc::channel();
        Feelers {
            next_at: now + draw_exponential(FEELER_INTERVAL),
            in_progress: None,
            results_sender,
            results,
            counts: FeelerCounts::default(),
        }
    }
}

/// Whether the node is in its initial download: what the self-advertisement and the IBD fee filter
/// wait on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InitialDownloadState {
    /// Still syncing: the pool's state until told otherwise.
    #[default]
    InProgress,
    /// Out of it, for good.
    Left,
}

/// How long a peer has to take one write ([`crate::peer::WRITTEN_AT_ONCE_BYTES`]) of what was queued for it when the
/// node's session ends, and then to close.
const LAST_MESSAGES_PATIENCE: Duration = Duration::from_secs(1);
/// How long the peers have, all together: at the slowest pace that is waited for, 256 KiB a second, a send buffer
/// ([`crate::flow_control::MAX_SEND_BUFFER_BYTES`]) is taken in less than four seconds.
const LAST_MESSAGES_LIMIT: Duration = Duration::from_secs(4);

/// What helps the pool and comes from no peer.
#[derive(Debug, Default)]
struct FromOutside {
    /// The DNS seeds asked one after the other at the start; none once a peer answered, or when they are not to be asked.
    seed_turns: Option<SeedTurns>,
    /// The listening port opened on the router, when it is asked for.
    opened_port: Option<OpenedPort>,
    /// The wait before the addresses written in the program are taken; none once they were, or when they are not to be.
    fixed_seed_turn: Option<FixedSeedTurn>,
}

impl Drop for PeerPool {
    /// Leaves every peer in order: what is queued is written as long as the peer takes it, the peer is told that nothing more
    /// comes, and its own closing is waited for. A peer that reads nothing, or by drops, holds the stop a second.
    fn drop(&mut self) {
        self.through_i2p.stop();
        let asked_at = Instant::now();
        let latest = asked_at + LAST_MESSAGES_LIMIT;
        let mut last_taken_at = asked_at;
        let mut leaving = Vec::new();
        for running in self.peers.values() {
            if !running.is_connected {
                continue;
            }
            let queued = running.outgoing.gauge();
            let outcome = queued.wait_until_taken(LAST_MESSAGES_PATIENCE, asked_at, latest);
            if outcome == GaugeWait::Room {
                last_taken_at = Instant::now();
                running.stop.end_sending();
                leaving.push(running);
            }
        }
        let deadline = latest.min(last_taken_at + LAST_MESSAGES_PATIENCE);
        for running in leaving {
            running.stop.wait_for_the_thread(deadline);
        }
    }
}

impl PeerPool {
    /// A pool drawing from `book`, in `candidate_order`. No connection is opened before
    /// [`PeerPool::fill_connections`].
    #[must_use]
    pub fn new(
        options: PoolOptions,
        book: AddressBook,
        candidate_order: CandidateOrder,
    ) -> PeerPool {
        let (events_sender, events) = mpsc::channel();
        PeerPool {
            options,
            candidate_order,
            book,
            known_chain: KnownChain::default(),
            peers: BTreeMap::new(),
            places: PeerPlaces::default(),
            events_sender,
            events,
            event_turns: EventTurns::default(),
            owed_a_pong: BTreeSet::new(),
            peer_in_turn: None,
            next_peer_number: 0,
            owed_tips_told: 0,
            dropped_peers: Vec::new(),
            dropped_count: 0,
            spared_local_count: 0,
            is_stop_requested: false,
            is_network_off: false,
            permission_lists: PermissionLists::default(),
            block_senders: HashMap::new(),
            served: ServedChain::default(),
            network: NetworkSettings::default(),
            listener: None,
            local_nonces: LocalNonces::new(),
            net_group_key: random_sip_key(),
            relay_key: random_sip_key(),
            origin: Instant::now(),
            announcers: HighBandwidthAnnouncers::new(),
            answer_cache: AnswerCache::new(),
            inbound_counts: InboundCounts::default(),
            local_addresses: LocalAddresses::default(),
            local_policy: LocalAddressPolicy::default(),
            peer_clocks: PeerClocks::default(),
            initial_download: InitialDownloadState::InProgress,
            feelers: Feelers::new(Instant::now()),
            threads: ThreadSource::default(),
            thread_refused_at: None,
            call_pace: CallPace::default(),
            map_check: MapCheck::default(),
            seed_requery: None,
            anchors: Vec::new(),
            waits_without_seeds: false,
            address_fetches: AddressFetches::default(),
            errands: BTreeMap::new(),
            private_links: PrivateLinks::default(),
            dialer: Dialer::direct(),
            reachable: ReachableNetworks::default(),
            through_tor: ThroughTor::default(),
            from_outside: FromOutside::default(),
            through_i2p: ThroughI2p::default(),
            named_redials: None,
            added_nodes: AddedNodes::default(),
            extra_peers: ExtraPeers::default(),
            fallen_line: FallenLine::default(),
            next_silence_check_at: Instant::now(),
            traffic: Arc::new(NodeTraffic::default()),
            receptions: ReceptionWatch::default(),
        }
    }

    /// The bytes every connection exchanged so far (`getnettotals`).
    #[must_use]
    pub fn traffic_totals(&self) -> TrafficTotals {
        self.traffic.totals()
    }

    /// Gives the peers to come the permissions of `lists`.
    pub fn grant(&mut self, lists: PermissionLists) {
        self.permission_lists = lists;
    }

    /// What the operator lets `peer` do.
    #[must_use]
    pub fn permissions_of(&self, peer: PeerId) -> PeerPermissions {
        self.peers
            .get(&peer)
            .map_or(PeerPermissions::NONE, |running| {
                running.traffic.permissions()
            })
    }

    /// Sends `limit_bytes` a day at most, 0 for no limit.
    pub fn limit_upload(&mut self, limit_bytes: u64) {
        self.traffic.upload_target().set_limit(limit_bytes);
    }

    /// Keeps every message exchanged with a peer from now on in `capture`.
    pub fn capture_messages(&self, capture: MessageCapture) {
        self.traffic.capture_into(capture);
    }

    /// How much may still be sent today.
    #[must_use]
    pub fn upload_standing(&self) -> UploadStanding {
        let now = crate::clock::unix_seconds();
        self.traffic.upload_target().standing(now)
    }

    /// Picks the peers on `networks` from now on, and tells no address of the node on another.
    pub fn reach(&mut self, networks: ReachableNetworks) {
        self.reachable = networks;
        self.book.reach(networks);
        self.local_addresses = std::mem::take(&mut self.local_addresses).kept_to(networks);
    }

    /// Opens the connections made from now on by `dialer`; before, directly.
    pub fn dial_by(&mut self, dialer: &Dialer) {
        self.dialer = *dialer;
    }

    /// Whether a proxy looks up the names of the peers.
    #[must_use]
    pub fn asks_names_of_a_proxy(&self) -> bool {
        self.dialer.proxy_for_names().is_some()
    }

    /// Asks the chain's DNS seeds again, through `resolver`, whenever the book stays empty with no
    /// automatic peer connected for [`SEED_REQUERY_DELAY`], counted from `now`. When a proxy looks
    /// the names up, `resolver` is never asked: the seeds are asked through the proxy, as often.
    pub fn ask_dns_seeds_again_when_stuck(
        &mut self,
        resolver: Box<dyn HostResolver + Send>,
        now: Instant,
    ) {
        self.seed_requery = Some(SeedRequery::new(resolver, now));
    }

    /// Asks the DNS seeds by turns from `now` on, as long as the peers of the book do not answer ([`seed_turns`]); all of them at once when the book is
    /// empty. To call once the addresses of the last run are there, on a pool that may ask its seeds ([`PeerPool::ask_dns_seeds_again_when_stuck`]).
    pub fn ask_dns_seeds_by_turns(&mut self, now: Instant) {
        let seed_nodes = self.address_fetches.seed_node_count();
        let seeds = self.options.chain.dns_seeds();
        self.from_outside.seed_turns = Some(SeedTurns::starting_at(now, seeds, seed_nodes));
    }

    /// Asks every DNS seed at `now`, whomever the node knows.
    pub fn ask_every_dns_seed(&mut self, now: Instant) {
        self.ask_these_seeds(self.options.chain.dns_seeds().to_vec(), now);
    }

    /// Asks the seeds whose turn has come.
    fn tend_seed_turns(&mut self, now: Instant) {
        let is_asking = self
            .seed_requery
            .as_ref()
            .is_some_and(SeedRequery::is_asking);
        if is_asking || self.from_outside.seed_turns.is_none() {
            return;
        }
        let known = KnownPeers {
            outbound_count: self.connected_full_relay_count(),
            address_count: self.book.remembered_count(),
        };
        let turns = self.from_outside.seed_turns.as_mut();
        let turn = turns.map(|turns| turns.look(now, known));
        match turn {
            Some(SeedTurn::Ask(seeds)) => self.ask_these_seeds(seeds, now),
            Some(SeedTurn::Over) => self.from_outside.seed_turns = None,
            Some(SeedTurn::Wait) | None => {}
        }
    }

    fn ask_these_seeds(&mut self, seeds: Vec<&'static str>, now: Instant) {
        if self.dialer.proxy_for_names().is_some() {
            if let Some(requery) = self.seed_requery.as_mut() {
                requery.note_asked(now);
            }
            self.fetch_addresses_from(&seeds);
            return;
        }
        let port = self.options.chain.default_port();
        let answers = self
            .seed_requery
            .as_mut()
            .and_then(|requery| requery.ask_these(seeds, port, AskingReason::Turn, now));
        if let Some(answers) = answers {
            self.take_seed_answers(answers);
        }
    }

    /// Waits for peers though no seed is ever asked: those the book holds may come back, and others
    /// may connect to the node.
    pub fn wait_for_peers_without_seeds(&mut self) {
        self.waits_without_seeds = true;
    }

    /// Dials the peers the operator named again and again, whatever ended their connection: a node
    /// whose only peer is away at its start waits for it.
    pub fn redial_named_peers_for_ever(&mut self) {
        self.named_redials = Some(NamedRedials::default());
    }

    /// Asks the DNS seeds again when, at `now`, the book has been empty and no automatic peer
    /// connected for [`SEED_REQUERY_DELAY`].
    pub(crate) fn ask_seeds_if_stuck(&mut self, now: Instant) {
        let has_automatic_peer = self
            .peers
            .values()
            .any(|running| running.is_connected && running.kind.is_automatic());
        // A node that calls the peers it is given has no use for more addresses.
        let is_book_empty =
            self.candidate_order == CandidateOrder::Random && !self.book.has_reachable_candidate();
        let is_behind_a_proxy = self.dialer.proxy_for_names().is_some();
        let chain = self.options.chain;
        let Some(requery) = self.seed_requery.as_mut() else {
            return;
        };
        let answers = if has_automatic_peer {
            requery.note_automatic_peer(now);
            requery.answers_since()
        } else if is_book_empty && requery.is_due(now) && is_behind_a_proxy {
            requery.note_asked(now);
            self.fetch_addresses_from(chain.dns_seeds());
            return;
        } else if is_book_empty && requery.is_due(now) {
            requery.ask(chain, now)
        } else {
            requery.answers_since()
        };
        let Some(answers) = answers else {
            return;
        };
        self.take_seed_answers(answers);
    }

    fn take_seed_answers(&mut self, answers: Vec<SeedAnswer>) {
        let mut added_count = 0_usize;
        for answer in answers {
            for address in answer.addresses {
                if self.book.add_seed_address(address) == AdmissionOutcome::Added {
                    added_count = added_count.saturating_add(1);
                }
            }
        }
        let reason = self.seed_requery.as_ref().map(SeedRequery::last_reason);
        match reason {
            Some(AskingReason::Stuck) => crate::log_info!(
                "Asked the DNS seeds again as {} seconds have passed and the address book is empty: {added_count} addresses added",
                SEED_REQUERY_DELAY.as_secs()
            ),
            Some(AskingReason::Turn) | None => {
                crate::log_info!("{added_count} addresses found from DNS seeds");
            }
        }
    }

    /// Shares the connections and speaks the transport `network` says, for the connections opened
    /// or accepted from now on.
    pub fn configure_network(&mut self, network: NetworkSettings) {
        self.network = network;
    }

    /// How fast the payments will be announced, once the relay has started.
    #[must_use]
    pub const fn transaction_send_rate(&self) -> TransactionSendRate {
        self.network.transaction_send_rate
    }

    /// Learns and gives the node's own address as `policy` says ([`crate::local_address`]); before,
    /// the node knows none and advertises none.
    pub fn configure_local_addresses(&mut self, policy: LocalAddressPolicy) {
        self.local_addresses = policy.starting_table(self.reachable);
        self.local_policy = policy;
    }

    /// Has the clocks of the peers called from now on kept in `peer_clocks`, which the interfaces show.
    pub fn share_peer_clocks(&mut self, peer_clocks: PeerClocks) {
        self.peer_clocks = peer_clocks;
    }

    /// Notes where the node stands with its initial download; once left, it stays left.
    pub fn set_initial_download(&mut self, state: InitialDownloadState) {
        if self.initial_download == InitialDownloadState::InProgress {
            self.initial_download = state;
        }
    }

    /// The node's own addresses, as the pool knows them.
    #[must_use]
    pub fn local_addresses(&self) -> &LocalAddresses {
        &self.local_addresses
    }

    /// Listens on every address of `binds`; returns the addresses bound, a port of 0 given replaced
    /// by the one chosen.
    ///
    /// # Errors
    ///
    /// [`ListenError`] for an address that cannot be bound; nothing listens then.
    pub fn listen(&mut self, binds: &[SocketAddr]) -> Result<Vec<SocketAddr>, ListenError> {
        let listener = Listener::bind(binds, &self.events_sender)?;
        let bound = listener.local_addresses().to_vec();
        for address in &bound {
            crate::log_info!("Bound to {address}");
            // A routable address bound with discovery on: the table refuses the rest itself.
            let _admission = self.local_addresses.add(*address, LocalScore::Bound);
        }
        self.listener = Some(listener);
        Ok(bound)
    }

    /// What the pool counted of its inbound peers.
    #[must_use]
    pub fn inbound_counts(&self) -> InboundCounts {
        self.inbound_counts
    }

    /// The services the node offers every peer, `getnetworkinfo`'s `localservices`: those of what
    /// it serves, and `NODE_P2P_V2` when it speaks v2.
    #[must_use]
    pub fn local_services(&self) -> ServiceFlags {
        offer_of(&self.served, self.network, PeerPermissions::NONE).services
    }

    /// Every connected peer, in the order of its connection.
    #[must_use]
    pub fn peer_summaries(&self) -> Vec<PeerSummary> {
        let mut summaries = Vec::new();
        for (peer, running) in &self.peers {
            let Some(handshake) = running.handshake.clone() else {
                continue;
            };
            summaries.push(PeerSummary {
                peer: *peer,
                address: running.address,
                dialled_name: running.dialled_name.clone(),
                kind: running.kind,
                handshake,
                relays_transactions: running.facts.relays_transactions,
                compact: running.compact,
                min_ping: running.facts.min_ping,
                traffic: running.traffic.counts(),
                last_ping: running.last_ping,
                connected_at: running.facts.connected_at,
                last_block_seconds: running.facts.last_block_time_seconds,
                last_transaction_seconds: running.facts.last_transaction_time_seconds,
                time_offset_seconds: running.time_offset_seconds,
                seen_as: running.seen_as,
                is_address_relay_enabled: running.address_relay.is_enabled(),
                last_block_announcement_seconds: running.last_block_announcement_seconds,
                chose_us_since_seconds: running.chose_us.since_seconds(),
                we_chose_since_seconds: running.we_chose.since_seconds(),
            });
        }
        summaries
    }

    /// The peers whose connection is open and that have not finished saying who they are, in the order of their
    /// connection.
    #[must_use]
    pub fn opening_peers(&self) -> Vec<OpeningPeer> {
        let mut opening = Vec::new();
        for (peer, running) in &self.peers {
            if running.handshake.is_some() || !running.traffic.is_open() {
                continue;
            }
            opening.push(OpeningPeer {
                peer: *peer,
                address: self.places.place_of(*peer),
                dialled_name: running.dialled_name.clone(),
                kind: running.kind,
                transport: running.traffic.transport(),
                traffic: running.traffic.counts(),
                connected_at: running.facts.connected_at,
            });
        }
        opening
    }

    /// How many connected peers hold the high-bandwidth role of `direction`.
    #[must_use]
    pub fn high_bandwidth_count(&self, direction: RoleDirection) -> usize {
        let mut held_count: usize = 0;
        for running in self.peers.values() {
            let clock = match direction {
                RoleDirection::PeerChoseUs => running.chose_us,
                RoleDirection::WeChosePeer => running.we_chose,
            };
            if clock.since_seconds().is_some() {
                held_count = held_count.saturating_add(1);
            }
        }
        held_count
    }

    /// Notes whether `peer` holds the high-bandwidth role of `direction` now, and writes the
    /// change, if any, in the `cmpctblock` category ([`crate::relay_roles`]).
    fn observe_high_bandwidth_role(
        &mut self,
        peer: PeerId,
        direction: RoleDirection,
        is_held: bool,
    ) {
        let now_seconds = u64::from(seconds_now());
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        let clock = match direction {
            RoleDirection::PeerChoseUs => &mut running.chose_us,
            RoleDirection::WeChosePeer => &mut running.we_chose,
        };
        let Some(change) = clock.observe(is_held, now_seconds) else {
            return;
        };
        let held_count = self.high_bandwidth_count(direction);
        crate::log_debug!(
            LogCategory::CmpctBlock,
            "{}",
            role_change_line(peer.number(), direction, change, held_count)
        );
    }

    /// The kind of a peer's connection.
    #[must_use]
    pub fn kind_of(&self, peer: PeerId) -> Option<ConnectionKind> {
        Some(self.peers.get(&peer)?.kind)
    }

    /// The shortest time a peer took to answer a `ping`; `None` before its first answer.
    #[must_use]
    pub fn shortest_round_trip_of(&self, peer: PeerId) -> Option<Duration> {
        self.peers.get(&peer)?.facts.min_ping
    }

    /// What a peer told of compact blocks, and what the node asked of it.
    #[must_use]
    pub fn compact_state_of(&self, peer: PeerId) -> Option<CompactBlockPeer> {
        Some(self.peers.get(&peer)?.compact)
    }

    /// Notes that `peer` sent a block new to the node, which its validation accepted: what the
    /// eviction protects.
    pub fn record_novel_block(&mut self, peer: PeerId) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.facts.last_block_time_seconds = u64::from(seconds_now());
        }
    }

    /// Notes that `peer` sent a transaction new to the node, which its mempool took: what the
    /// eviction protects too.
    pub fn record_novel_transaction(&mut self, peer: PeerId) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.facts.last_transaction_time_seconds = u64::from(seconds_now());
        }
    }

    /// Whether the node takes no payment of its peers: it then has next to nothing to rebuild a block from, and asks for
    /// whole ones.
    #[must_use]
    pub fn takes_no_payment(&self) -> bool {
        self.served.transaction_relay() == TransactionRelayMode::OursAlone
    }

    /// Makes `peer` an announcer, once a block it sent is accepted out of the initial download with
    /// nothing else in flight ([`crate::compact_relay`]).
    pub fn select_high_bandwidth_announcer(&mut self, peer: PeerId) {
        if self.takes_no_payment() {
            return;
        }
        let Some(running) = self.peers.get(&peer) else {
            return;
        };
        if !running.compact.provides_compact_blocks {
            return;
        }
        let direction = if running.kind.is_outbound() {
            AnnouncerDirection::Outbound
        } else {
            AnnouncerDirection::Inbound
        };
        for change in self.announcers.select(peer, direction) {
            let (changed, mode, is_announcer) = match change {
                AnnouncerChange::Ask(asked) => (asked, BandwidthMode::High, true),
                AnnouncerChange::Release(released) => (released, BandwidthMode::Low, false),
            };
            if let Some(changed_peer) = self.peers.get_mut(&changed) {
                changed_peer.compact.is_our_announcer = is_announcer;
            }
            self.observe_high_bandwidth_role(changed, RoleDirection::WeChosePeer, is_announcer);
            // A peer gone meanwhile is reported by its own event.
            let _was_sent = self.send(changed, mode.send_compact_message());
        }
    }

    /// Announces `height` in the `version` of the connections opened from now on: the node's state
    /// once a snapshot loaded beside the headers.
    pub fn announce_start_height(&mut self, height: u32) {
        self.options.start_height = i32::try_from(height).unwrap_or(i32::MAX);
    }

    /// Serves the peers connected from now on from `served` ([`crate::served_chain`]); before, a
    /// pool serves nothing: no header, no block.
    pub fn serve_from(&mut self, served: ServedChain) {
        self.served = served;
    }

    /// Local peers that misbehaved and were spared discouragement.
    #[must_use]
    pub fn spared_local_count(&self) -> u64 {
        self.spared_local_count
    }

    /// Starts connection attempts until the pool holds its count of outbound peers, connected or
    /// connecting, then its block-relay-only ones when it picks its peers itself, or until the book
    /// is empty.
    pub fn fill_connections(&mut self) {
        let now = Instant::now();
        self.tell_of_the_map_once_a_day(now);
        self.take_fixed_seeds_when_due(now);
        if self.is_network_off {
            return;
        }
        self.ask_seeds_if_stuck(now);
        self.tend_seed_turns(now);
        if self.is_short_of_threads(now) {
            return;
        }
        self.call_anchors();
        while let Some(wanted) = self.next_call(now) {
            let candidate = match self.candidate_order {
                CandidateOrder::OperatorFirst => {
                    let first_time = self.book.take_oldest_candidate();
                    first_time.or_else(|| self.named_peer_due(Instant::now()))
                }
                CandidateOrder::Random => {
                    let used_groups = self.used_net_groups();
                    let local_addresses = &self.local_addresses;
                    let is_own_address = |address| local_addresses.contains(address);
                    let selection = CandidateSelection {
                        groups: GroupRule::Distinct(&used_groups),
                        is_own_address: &is_own_address,
                        now: Instant::now(),
                        blocks_needed: Some(self.blocks_needed()),
                        failures: self.failure_count(),
                    };
                    match wanted.network {
                        Some(network) => self.book.take_candidate_of(network, &selection),
                        None => self.book.take_candidate(&selection),
                    }
                }
            };
            let Some(address) = candidate else {
                return;
            };
            if self.places.is_taken(address) {
                self.put_off(address);
                return;
            }
            self.spawn_peer(address, wanted.kind);
            self.call_pace.note_call(Instant::now());
        }
    }

    /// The next connection to open, when one may be opened now. The peers that the operator named have a pace of their own.
    fn next_call(&mut self, now: Instant) -> Option<WantedConnection> {
        let is_picked = self.candidate_order == CandidateOrder::Random;
        if is_picked && !self.call_pace.lets_call(Instant::now()) {
            return None;
        }
        self.next_connection(now)
    }

    /// The kind of the next outbound connection to open, if one is missing: full-relay (or manual,
    /// for the operator's peers) first, then block-relay-only. A node that the operator adds to those the
    /// pool picks takes the place of none.
    fn next_outbound_kind(&self) -> Option<ConnectionKind> {
        let kinds: &[ConnectionKind] = match self.candidate_order {
            CandidateOrder::OperatorFirst => &[ConnectionKind::Manual],
            CandidateOrder::Random => &[
                ConnectionKind::OutboundFullRelay,
                ConnectionKind::BlockRelayOnly,
            ],
        };
        let mut kinds = kinds.iter().copied();
        kinds.find(|kind| self.held_count_of(*kind) < self.target_count_of(*kind))
    }

    /// The groups of the outbound peers connected or connecting, but those whose addresses are made from keys: their groups tell nothing of who holds
    /// them.
    fn used_net_groups(&self) -> HashSet<NetGroup> {
        let mut used_groups = HashSet::new();
        for (peer, running) in &self.peers {
            let place = self.places.place_of(*peer);
            let has_a_group = !place.network().has_addresses_made_from_keys();
            if running.kind.is_outbound() && has_a_group {
                used_groups.insert(self.book.group_of(place.host()));
            }
        }
        used_groups
    }

    /// Whether a connection that fails now is its address's fault, or our network's.
    fn failure_count(&self) -> FailureCount {
        let mut connected_groups = HashSet::new();
        let mut key_count = 0_usize;
        for running in self.peers.values() {
            if !running.is_connected || !running.kind.is_outbound() {
                continue;
            }
            if running.address.network().has_addresses_made_from_keys() {
                key_count = key_count.saturating_add(1);
            } else {
                connected_groups.insert(self.book.group_of(running.address.host()));
            }
        }
        FailureCount::with_groups(connected_groups.len().saturating_add(key_count))
    }

    /// Opens a connection to `address` now, beside the pool's count: `addnode`'s `onetry` and
    /// `add`.
    pub fn dial(&mut self, address: impl Into<PeerEndpoint>) {
        let peer = self.spawn_peer(address, ConnectionKind::Manual);
        if let Some(running) = self.peers.get_mut(&peer) {
            running.asked_by = AskedBy::Operator;
        }
    }

    /// [`PeerPool::dial`], of `node`, which the operator wrote as `text`: a name is looked up now, by
    /// the proxy of names when there is one and by the system otherwise. A node that is a peer already,
    /// or is being dialled, is left as it is. It is called in `transport` first, when there is one.
    fn dial_node(
        &mut self,
        text: &str,
        node: &NodeToDial,
        transport: Option<TransportChoice>,
    ) -> Option<PeerId> {
        let is_a_peer = match &node.host {
            NodeHost::Endpoint(endpoint) => self.places.is_taken(*endpoint),
            NodeHost::Name(_) => {
                let mut peers = self.peers.values();
                peers.any(|running| running.dialled_name.as_deref() == Some(text))
            }
        };
        if is_a_peer || self.is_network_off {
            return None;
        }
        let kind = ConnectionKind::Manual;
        let own_transport = self.outbound_transport_for(UNKNOWN_ENDPOINT, kind);
        let transport = transport.unwrap_or(own_transport);
        let peer = match &node.host {
            NodeHost::Endpoint(endpoint) => self.spawn_peer_over(*endpoint, kind, transport),
            NodeHost::Name(name) => {
                let name = DialledName {
                    text: text.to_owned(),
                    host: name.clone(),
                    port: node.port,
                };
                self.spawn_peer_by_name(name, transport)
            }
        };
        if let Some(running) = self.peers.get_mut(&peer) {
            running.asked_by = AskedBy::Operator;
        }
        Some(peer)
    }

    /// The connected outbound peers, in the order of their connection attempts: those the initial
    /// sync downloads from.
    #[must_use]
    pub fn connected_outbound_peers(&self) -> Vec<PeerId> {
        self.connected_where(|running| running.kind.is_outbound())
    }

    /// The connected peers that serve blocks with their witnesses, outbound and inbound.
    #[must_use]
    pub fn block_source_peers(&self) -> Vec<PeerId> {
        self.connected_where(|running| blocks_served_by(running).is_some())
    }

    /// Those of them that the node asks first: the ones it called, and those that the operator never bans.
    #[must_use]
    pub fn preferred_block_sources(&self) -> Vec<PeerId> {
        self.connected_where(|running| {
            let is_trusted = running.traffic.permissions().is_never_banned();
            (running.kind.is_outbound() || is_trusted) && blocks_served_by(running).is_some()
        })
    }

    /// The connected peers that give a block with its witnesses when they have it, whatever they
    /// promise.
    #[must_use]
    pub fn witness_peers(&self) -> Vec<PeerId> {
        self.connected_where(|running| {
            let handshake = running.handshake.as_ref();
            handshake.is_some_and(|handshake| {
                let services = handshake.their_version.services;
                services.contains(ServiceFlags::WITNESS)
            })
        })
    }

    /// Those that serve every block: the only ones asked for the history.
    #[must_use]
    pub fn full_history_peers(&self) -> Vec<PeerId> {
        self.connected_where(offers_every_block)
    }

    /// The same, with what each has shown so far.
    #[must_use]
    pub fn history_peers(&self) -> Vec<HistoryPeer> {
        let mut history_peers = Vec::new();
        for peer in self.full_history_peers() {
            history_peers.push(HistoryPeer {
                peer,
                record: self.giving_record_of(peer),
            });
        }
        history_peers
    }

    fn giving_record_of(&self, peer: PeerId) -> GivingRecord {
        if self.receptions.has_given_a_block(peer) {
            return GivingRecord::HasGiven;
        }
        let running = self.peers.get(&peer);
        if running.is_some_and(|running| running.kind == ConnectionKind::Inbound) {
            return GivingRecord::CameByItself;
        }
        GivingRecord::ChosenByUs
    }

    /// The blocks `peer` serves with their witnesses, if any.
    #[must_use]
    pub fn blocks_served_by(&self, peer: PeerId) -> Option<ServedBlocks> {
        blocks_served_by(self.peers.get(&peer)?)
    }

    /// Notes the time of the active chain's tip, which says how far behind the node is, and so
    /// which peers it needs.
    pub fn note_tip_time(&mut self, tip_time_seconds: u32) {
        self.known_chain.tip_time_seconds = Some(tip_time_seconds);
    }

    /// The blocks the peers the node chooses must serve.
    fn blocks_needed(&self) -> BlocksNeeded {
        self.known_chain
            .tip_time_seconds
            .map_or(BlocksNeeded::Every, |tip_time_seconds| {
                BlocksNeeded::behind(tip_time_seconds, seconds_now())
            })
    }

    /// The connected outbound peers that serve every block with its witnesses.
    #[must_use]
    pub fn outbound_block_source_peers(&self) -> Vec<PeerId> {
        self.connected_where(|running| running.kind.is_outbound() && offers_every_block(running))
    }

    /// Every connected peer: those new blocks are announced to.
    #[must_use]
    pub fn all_connected_peers(&self) -> Vec<PeerId> {
        self.connected_where(|_| true)
    }

    /// Every peer whose connection is open, those still saying who they are and those called for one thing included: the
    /// ones an operator sees.
    #[must_use]
    pub fn peers_with_an_open_connection(&self) -> Vec<PeerId> {
        let mut open = Vec::new();
        for (peer, running) in &self.peers {
            if running.has_an_open_connection() {
                open.push(*peer);
            }
        }
        open.extend(self.peers_on_errands().iter().map(|called| called.peer));
        open
    }

    /// The connected inbound peers.
    #[must_use]
    pub fn inbound_peers(&self) -> Vec<PeerId> {
        self.connected_where(|running| running.kind == ConnectionKind::Inbound)
    }

    fn connected_where(&self, is_wanted: impl Fn(&RunningPeer) -> bool) -> Vec<PeerId> {
        let mut connected = Vec::new();
        for (peer, running) in &self.peers {
            if running.is_connected && is_wanted(running) {
                connected.push(*peer);
            }
        }
        connected
    }

    /// The handshake of a connected peer.
    #[must_use]
    pub fn handshake_of(&self, peer: PeerId) -> Option<&PeerHandshake> {
        self.peers.get(&peer)?.handshake.as_ref()
    }

    /// The address of a peer.
    #[must_use]
    pub fn address_of(&self, peer: PeerId) -> Option<PeerEndpoint> {
        match self.peers.get(&peer) {
            Some(running) => Some(running.address),
            None => self.errands.get(&peer).map(RunningErrand::known_address),
        }
    }

    /// The name that `peer` was dialled by, if it was not by its address.
    #[must_use]
    pub fn dialled_name_of(&self, peer: PeerId) -> Option<&String> {
        match self.peers.get(&peer) {
            Some(running) => running.dialled_name.as_ref(),
            None => self.errands.get(&peer)?.dialled_name(),
        }
    }

    /// What a peer announced, and what the node announced to it.
    #[must_use]
    pub fn announcements_of(&self, peer: PeerId) -> Option<PeerAnnouncements> {
        Some(self.peers.get(&peer)?.announcements)
    }

    /// Remembers that the node sent `peer` headers up to `block_hash`.
    pub fn record_header_sent(&mut self, peer: PeerId, block_hash: BlockHash) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.announcements.last_header_sent = Some(block_hash);
        }
    }

    #[must_use]
    pub fn address_book(&self) -> &AddressBook {
        &self.book
    }

    /// The answers of the addresses called, those of the peers still there up to now.
    pub(crate) fn reached_until_now(&mut self) -> &mut ReachedAddresses {
        let now_seconds = seconds_now();
        let reached = self.book.reached_mut();
        for running in self.peers.values() {
            if running.is_connected && running.kind.is_outbound() {
                reached.note_still_there(&running.address, now_seconds);
            }
        }
        reached
    }

    /// The address book, to offer it addresses from outside the pool's own sources.
    pub fn address_book_mut(&mut self) -> &mut AddressBook {
        &mut self.book
    }

    /// Offers the book an address read back from the peers file: it passes the filters of a
    /// gossiped one, since the file is data from the disk.
    pub fn remember_gossiped_address(&mut self, gossiped: &GossipedAddress) {
        // An address the filters refuse is simply not kept, as for gossip.
        let _outcome = self.book.add_remembered_address(gossiped);
    }

    /// The node is asked to stop: each loop of the initial sync ends at its next round, what it
    /// holds written first.
    pub fn request_stop(&mut self) {
        self.is_stop_requested = true;
    }

    /// Whether the node was asked to stop.
    #[must_use]
    pub fn is_stop_requested(&self) -> bool {
        self.is_stop_requested
    }

    /// A sending end of the pool's events, for the threads that report beside the peers (the
    /// receipt check's).
    #[must_use]
    pub fn event_sender(&self) -> Sender<PeerEvent> {
        self.events_sender.clone()
    }

    /// Asks a peer's thread to send `message`; `false` when the peer is gone.
    #[must_use]
    pub fn send(&mut self, peer: PeerId, message: NetworkMessage) -> bool {
        if let (NetworkMessage::GetHeaders(_), Some(running)) =
            (&message, self.peers.get_mut(&peer))
        {
            running.owes_headers = true;
        }
        self.send_outgoing(peer, OutgoingMessage::new(message))
    }

    /// `peer` sent `headers`: it owes none any more, and has the last one's block.
    fn record_headers(&mut self, peer: PeerId, headers: &HeadersMessage) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.owes_headers = false;
        }
        let last_header = headers.headers().last().map(BlockHeader::block_hash);
        self.record_announced(peer, last_header);
    }

    /// The peers asked for headers that sent none since: what they send first answers that request.
    #[must_use]
    pub fn peers_owing_headers(&self) -> Vec<PeerId> {
        self.connected_where(|running| running.owes_headers)
    }

    /// As [`PeerPool::send`], and the channel told once the message starts to be written
    /// ([`SendQueue::push`]); `None` when the peer is gone.
    pub fn send_awaiting_write(
        &mut self,
        peer: PeerId,
        message: NetworkMessage,
    ) -> Option<Receiver<()>> {
        let (writing, writing_receiver) = mpsc::channel();
        let outgoing = OutgoingMessage {
            message,
            writing: Some(writing),
        };
        if !self.send_outgoing(peer, outgoing) {
            return None;
        }
        Some(writing_receiver)
    }

    /// Sends `request` to `peer`: only when no `getheaders` sent to it in the last
    /// [`HEADERS_RESPONSE_TIME`] still waits for its answer, so that announcements which do not
    /// connect cannot make the node send one each.
    #[must_use]
    pub fn send_getheaders_when_due(
        &mut self,
        peer: PeerId,
        request: GetHeadersMessage,
        now: Instant,
    ) -> bool {
        if self.is_awaiting_headers_from(peer, now) {
            return false;
        }
        let Some(running) = self.peers.get_mut(&peer) else {
            return false;
        };
        running.last_getheaders_at = Some(now);
        self.send(peer, NetworkMessage::GetHeaders(request))
    }

    /// Whether `peer` still has time, at `now`, to answer the last `getheaders`.
    #[must_use]
    pub fn is_awaiting_headers_from(&self, peer: PeerId, now: Instant) -> bool {
        self.headers_awaited_for(peer, now)
            .is_some_and(|waited| waited <= HEADERS_RESPONSE_TIME)
    }

    /// How long ago the last `getheaders` left for `peer`, when it has not answered it.
    #[must_use]
    pub fn headers_awaited_for(&self, peer: PeerId, now: Instant) -> Option<Duration> {
        let sent_at = self.peers.get(&peer)?.last_getheaders_at?;
        Some(now.saturating_duration_since(sent_at))
    }

    /// Asks `peer` to announce its new blocks by their headers from now on (BIP130): once, and only a peer whose protocol knows it.
    pub fn ask_for_announcements_by_headers(&mut self, peer: PeerId) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        let handshake = running.handshake.as_ref();
        let knows_the_message = handshake.is_some_and(|handshake| {
            handshake.their_version.protocol_version >= SENDHEADERS_VERSION
        });
        if running.announcements.is_asked_for_headers || !knows_the_message {
            return;
        }
        running.announcements.is_asked_for_headers = true;
        // A peer gone meanwhile is reported by its own event.
        let _was_sent = self.send(peer, NetworkMessage::SendHeaders);
    }

    /// The chain whose headers the node takes has more work than the least the network has from the block at `height` on.
    pub(crate) fn note_enough_work_from(&mut self, height: u32) {
        self.known_chain.enough_work_from = Some(height);
    }

    /// [`Self::ask_for_announcements_by_headers`], of each peer whose last block announced is one of `chain` that far or
    /// further.
    pub(crate) fn ask_who_shows_enough_work(&mut self, chain: &HeaderChain) {
        let Some(enough_from) = self.known_chain.enough_work_from else {
            return;
        };
        let to_ask = self.connected_where(|running| {
            let announcements = running.announcements;
            let announced = announcements.last_announced_block;
            let height = announced.and_then(|block_hash| chain.height_of(&block_hash));
            let shows_enough = height.is_some_and(|height| height >= enough_from);
            shows_enough && !announcements.is_asked_for_headers
        });
        for peer in to_ask {
            self.ask_for_announcements_by_headers(peer);
        }
    }

    /// Records that `peer` answered the node's `getheaders`, by headers that connect or by an empty
    /// `headers`: the next may leave at once.
    pub fn note_headers_answered(&mut self, peer: PeerId) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.last_getheaders_at = None;
        }
    }

    /// The way to the writer thread of `peer`, for a message that another thread sends it.
    #[must_use]
    pub fn send_queue_of(&self, peer: PeerId) -> Option<SendQueue> {
        let running = self.peers.get(&peer)?;
        running.is_connected.then(|| running.outgoing.clone())
    }

    /// Hands `outgoing` to the peer's writer thread; `false` when the peer is gone.
    fn send_outgoing(&mut self, peer: PeerId, outgoing: OutgoingMessage) -> bool {
        let Some(running) = self.peers.get(&peer) else {
            return false;
        };
        if running.outgoing.push(outgoing).is_ok() {
            return true;
        }
        self.drop_peer(peer, DropCause::Link(PeerError::PeerClosed));
        false
    }

    /// Leaves a peer for `cause`: closes the connection, discourages the address when the cause
    /// calls for it ([`crate::misbehaviour`]), and records it.
    ///
    /// One that the operator never bans stays connected whatever it sends that breaks a rule; it is left
    /// when it does not give what it owes, which the node cannot wait for.
    pub fn drop_peer(&mut self, peer: PeerId, cause: DropCause) {
        let label = self.label_of(peer);
        log_departure(&label, &cause);
        if self.is_never_banned(peer) && cause.is_a_punishment() {
            crate::log_warning!("not punishing noban peer={}: {cause}", peer.number());
            return;
        }
        if self.end_errand(peer) {
            return;
        }
        let Some(running) = self.forget_peer(peer) else {
            return;
        };
        log_roles_ended_by_disconnection(peer, &running);
        self.announcers.forget(peer);
        log_connection_line(
            running.kind,
            format_args!("Disconnecting peer={label}: {cause}"),
        );
        self.keep_address_for_retry(&running, &cause);
        self.record_drop_of(running.address, cause, running.traffic.permissions());
    }

    /// Leaves a peer for `cause`, the fault of something it sent, unless the operator never bans it: the caller goes
    /// on with that one, and has taken back what it asked of it.
    pub fn leave_unless_never_banned(&mut self, peer: PeerId, cause: DropCause) -> PeerStanding {
        if self.is_never_banned(peer) {
            return self.spared(peer, "noban", &cause);
        }
        self.drop_peer(peer, cause);
        PeerStanding::Left
    }

    /// Lets go of the block in `payload`, which `peer` was not asked for, the node knowing the blocks that `is_known` says
    /// ([`crate::unrequested_block`]). Its bytes do not count among those that show that `peer` still gives what it owes.
    pub(crate) fn refuse_unrequested_block(
        &mut self,
        peer: PeerId,
        payload: &[u8],
        is_known: impl Fn(&BlockHash) -> bool,
    ) -> PeerStanding {
        if let Some(running) = self.peers.get_mut(&peer) {
            let bytes = line_bytes_of(payload);
            running.unrequested_bytes = running.unrequested_bytes.saturating_add(bytes);
        }
        if let Some(fault) = fault_of_unrequested_block(payload, is_known) {
            return self.leave_unless_named(peer, fault);
        }
        crate::log_debug!(
            LogCategory::Net,
            "a block never asked of peer={} is not taken",
            peer.number()
        );
        PeerStanding::Stays
    }

    /// The same, for a fault after which the node asks nothing again: a peer that the operator named stays too. Left, it would be
    /// called again at once, for the same fault.
    pub fn leave_unless_named(&mut self, peer: PeerId, cause: DropCause) -> PeerStanding {
        let running = self.peers.get(&peer);
        if running.is_some_and(|running| running.kind == ConnectionKind::Manual) {
            return self.spared(peer, "manually connected", &cause);
        }
        self.leave_unless_never_banned(peer, cause)
    }

    /// Says that `peer`, a `kind` one, stays in spite of `cause`.
    fn spared(&self, peer: PeerId, kind: &str, cause: &DropCause) -> PeerStanding {
        log_departure(&self.label_of(peer), cause);
        crate::log_warning!("not punishing {kind} peer={}: {cause}", peer.number());
        PeerStanding::Stays
    }

    /// `peer`, as the lines of the log name it.
    fn label_of(&self, peer: PeerId) -> PeerLabel {
        PeerLabel::new(peer, self.address_of(peer))
    }

    /// Whether the operator lets `peer` do what others are left for.
    #[must_use]
    pub fn is_never_banned(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|running| running.traffic.permissions().is_never_banned())
    }

    /// Remembers that `peer` sent `block_hash`.
    pub fn record_block_sender(&mut self, block_hash: BlockHash, peer: PeerId) {
        if let Some(running) = self.peers.get(&peer) {
            self.block_senders.insert(block_hash, running.address);
        }
    }

    /// Forgets who sent the blocks of the last download: called as a new one starts, so that the
    /// record holds one download's blocks at most.
    pub fn forget_block_senders(&mut self) {
        self.block_senders.clear();
    }

    /// Who sent `block_hash` in the download under way.
    #[must_use]
    pub fn block_sender(&self, block_hash: &BlockHash) -> Option<PeerEndpoint> {
        self.block_senders.get(block_hash).copied()
    }

    /// Leaves the peer at `address` for `cause`, connected or not: its address is discouraged when
    /// the cause calls for it, and the drop is recorded.
    pub fn drop_address(&mut self, address: impl Into<PeerEndpoint>, cause: DropCause) {
        let address = address.into();
        let mut connected = None;
        for (peer, running) in &self.peers {
            if running.address == address {
                connected = Some(*peer);
            }
        }
        match connected {
            Some(peer) => self.drop_peer(peer, cause),
            None => self.record_drop(address, cause),
        }
    }

    /// The peers left so far, in order.
    #[must_use]
    pub fn dropped_peers(&self) -> &[DroppedPeer] {
        &self.dropped_peers
    }

    /// How many peers were left so far, those no longer in [`PeerPool::dropped_peers`] included.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    /// The peers left since [`PeerPool::dropped_count`] was `count_before`, those kept.
    #[must_use]
    pub fn dropped_since(&self, count_before: u64) -> &[DroppedPeer] {
        let left_since = self.dropped_count.saturating_sub(count_before);
        let left_since = usize::try_from(left_since).unwrap_or(usize::MAX);
        let first = self.dropped_peers.len().saturating_sub(left_since);
        self.dropped_peers.get(first..).unwrap_or_default()
    }

    /// The last peer left, and why: what to report when no peer is left.
    #[must_use]
    pub fn last_dropped_peer(&self) -> Option<&DroppedPeer> {
        self.dropped_peers.last()
    }

    /// Whether an outbound peer may still join: one is connecting, the book has candidates, or the
    /// DNS seeds will be asked again when the book stays empty.
    #[must_use]
    pub fn has_prospects(&self) -> bool {
        self.is_calling_a_peer()
            || self.address_fetches.is_under_way()
            || self.has_candidate_left()
            || (self.seed_requery.is_some() && self.candidate_order == CandidateOrder::Random)
            || self.waits_without_seeds
            || self.named_redials.is_some()
    }

    /// Whether a peer that the node called has still to answer, or to say who it is.
    pub(crate) fn is_calling_a_peer(&self) -> bool {
        let mut called = self.peers.values();
        called.any(|running| running.kind.is_outbound() && !running.is_connected)
    }

    /// Whether the book still gives an address to dial: any the operator named, or one a draw
    /// reaches.
    fn has_candidate_left(&self) -> bool {
        match self.candidate_order {
            CandidateOrder::OperatorFirst => self.book.candidate_count() > 0,
            CandidateOrder::Random => self.book.has_reachable_candidate(),
        }
    }

    /// Notes what each connected peer sent so far, a peer allowed `silence`: what
    /// [`PeerPool::block_patience`] judges by. Called at each turn of whoever downloads.
    pub fn observe_receptions(&mut self, silence: Duration, now: Instant) {
        let received = self
            .peers
            .iter()
            .map(|(peer, running)| (*peer, running.useful_bytes()));
        self.receptions.observe(received, silence, now);
    }

    /// The bytes `peer` has sent since it connected, without the blocks that were let go of because nobody had asked for them;
    /// `None` for a peer that left.
    #[must_use]
    pub fn received_bytes_of(&self, peer: PeerId) -> Option<u64> {
        let running = self.peers.get(&peer)?;
        Some(running.useful_bytes())
    }

    /// `peer` gave the oldest block it owed.
    pub fn note_block_given(&mut self, peer: PeerId) {
        self.receptions.note_block_given(peer, Instant::now());
    }

    /// When a peer that owes a block is late at `now`, `downloading_peer_count` peers owing some
    /// ([`crate::block_patience`]).
    #[must_use]
    pub fn block_patience(
        &self,
        silence: Duration,
        downloading_peer_count: usize,
        now: Instant,
    ) -> BlockPatience<'_> {
        BlockPatience {
            receptions: &self.receptions,
            silence,
            downloading_peer_count,
            now,
        }
    }

    /// Whether `peer` is still in the pool: events of a peer already left are stale.
    #[must_use]
    pub fn is_running(&self, peer: PeerId) -> bool {
        self.peers.contains_key(&peer)
    }

    /// Takes a peer that is left out of the pool, and says so once for each, whatever the reason.
    fn forget_peer(&mut self, peer: PeerId) -> Option<RunningPeer> {
        let running = self.peers.remove(&peer)?;
        self.places.leave(peer);
        crate::log_debug!(
            LogCategory::Net,
            "Cleared nodestate for peer={}",
            peer.number()
        );
        if running.is_connected && running.kind.is_outbound() {
            let reached = self.book.reached_mut();
            reached.note_still_there(&running.address, seconds_now());
        }
        Some(running)
    }

    /// A peer whose connection failed or whose link broke leaves the pool: a failed attempt is a
    /// debug line (they are many), a broken link a line of its connection
    /// ([`log_connection_line`]).
    fn record_failure(&mut self, peer: PeerId, cause: DropCause) {
        let Some(running) = self.forget_peer(peer) else {
            return;
        };
        let label = PeerLabel::new(peer, Some(running.address));
        log_departure(&label, &cause);
        let given = self.options.handshake_timeout;
        if is_out_of_time(&running, &cause, given) {
            let line = silence_text(&running.traffic, given, &label);
            crate::log_debug!(LogCategory::Net, "{line}");
        }
        log_roles_ended_by_disconnection(peer, &running);
        self.announcers.forget(peer);
        if running.is_connected {
            log_connection_line(
                running.kind,
                format_args!("Peer peer={} disconnected: {cause}", peer.number()),
            );
        } else {
            crate::log_debug!(
                LogCategory::Net,
                "connection to peer={} failed: {cause}",
                peer.number()
            );
            self.tell_a_peer_of_another_chain(peer, running.address, &cause);
        }
        self.keep_address_for_retry(&running, &cause);
        self.record_drop_of(running.address, cause, running.traffic.permissions());
    }

    /// Says that a peer is not on the chain of one's own that the node follows. Its nodes are few, and each was
    /// given its file or its challenge by hand: one that has another would else stay alone without a word.
    fn tell_a_peer_of_another_chain(&self, peer: PeerId, address: PeerEndpoint, cause: &DropCause) {
        let DropCause::Connection(ConnectionError::Handshake(error)) = cause else {
            return;
        };
        let has_the_same_for_all = match self.options.chain {
            ChainName::Own(_) => "file (-chainfile)",
            ChainName::OwnSignet(_) => "challenge (-signetchallenge)",
            ChainName::Mainnet
            | ChainName::Testnet3
            | ChainName::Testnet4
            | ChainName::Signet
            | ChainName::Regtest
            | ChainName::TunedRegtest(_) => {
                return;
            }
        };
        if error.tells_another_network() {
            crate::log_warning!(
                "peer={} at {address} is not on this chain: {error}. All the nodes of a chain have the same {has_the_same_for_all}",
                peer.number()
            );
        }
    }

    /// Gives the address of an automatic connection back to the book when it ended without
    /// misbehaviour.
    fn keep_address_for_retry(&mut self, running: &RunningPeer, cause: &DropCause) {
        let RunningPeer {
            address,
            kind,
            asked_by,
            is_connected,
            ..
        } = *running;
        // Neither a block-relay-only peer, which must not be told from the others, nor one that
        // never finished its handshake.
        let shows_in_the_book = match kind {
            ConnectionKind::OutboundFullRelay | ConnectionKind::Manual => is_connected,
            ConnectionKind::BlockRelayOnly | ConnectionKind::Inbound => false,
        };
        if shows_in_the_book {
            self.book.note_connection_ended(address);
        }
        let is_misbehaviour = cause.discouragement() == Discouragement::Discourage;
        if kind.is_automatic() && !is_misbehaviour {
            self.give_back(address);
        }
        if let (ConnectionKind::Manual, Some(redials)) = (kind, self.named_redials.as_mut())
            && asked_by == AskedBy::ThePool
        {
            redials.note_ended(address, Instant::now());
        }
    }

    /// `address`, that the pool was to dial, is that of a peer already, known by its name: it is dialled once that one has left.
    fn put_off(&mut self, address: PeerEndpoint) {
        if self.candidate_order == CandidateOrder::Random {
            self.give_back(address);
            return;
        }
        // Without redials, a peer is dialled once: there it is.
        if let Some(redials) = self.named_redials.as_mut() {
            redials.note_ended(address, Instant::now());
        }
    }

    /// `address` may be drawn again. A node whose operator names the peers draws none: one that it was once told to call is not
    /// among them.
    fn give_back(&mut self, address: PeerEndpoint) {
        if self.candidate_order == CandidateOrder::Random {
            self.book.return_candidate(address);
        }
    }

    /// A peer the operator named, due to be dialled again at `now`.
    fn named_peer_due(&mut self, now: Instant) -> Option<PeerEndpoint> {
        self.named_redials.as_mut()?.take_due(now)
    }

    fn record_drop(&mut self, address: impl Into<PeerEndpoint>, cause: DropCause) {
        let address = address.into();
        let permissions = self.permission_lists.of_address(&address.host());
        self.record_drop_of(address, cause, permissions);
    }

    /// The same, of a peer with `permissions`.
    fn record_drop_of(
        &mut self,
        address: PeerEndpoint,
        cause: DropCause,
        permissions: PeerPermissions,
    ) {
        let is_shared_host = self.through_tor.is_shared_host(&address.host());
        let discouragement = if permissions.is_never_banned() {
            Discouragement::DisconnectOnly
        } else {
            cause.discouragement()
        };
        if discouragement == Discouragement::Discourage && is_shared_host {
            self.spared_local_count = self.spared_local_count.saturating_add(1);
        } else if discouragement == Discouragement::Discourage {
            // A local address is spared: the outcome says which.
            let outcome = self.book.discourage(address);
            if outcome == DiscouragementOutcome::LocalAddressSpared {
                self.spared_local_count = self.spared_local_count.saturating_add(1);
            }
        }
        self.dropped_count = self.dropped_count.saturating_add(1);
        push_recent(
            &mut self.dropped_peers,
            DroppedPeer {
                address,
                cause,
                discouragement,
            },
        );
    }

    /// The next event, or `None` once `deadline` passed.
    pub fn next_event(&mut self, deadline: Instant) -> Option<PeerEvent> {
        loop {
            self.end_the_turn();
            self.send_owed_pongs();
            self.maintain();
            let remaining = deadline.saturating_duration_since(Instant::now());
            let slice = remaining.min(MAINTENANCE_INTERVAL);
            match self.await_event(slice) {
                Ok(PeerEvent::InboundConnection(accepted)) => {
                    self.admit_inbound((*accepted).into());
                }
                Ok(PeerEvent::I2p(news)) => self.take_i2p_news(*news),
                Ok(event) => {
                    self.release_receive_charge(&event);
                    self.peer_in_turn = receive_charge(&event).map(|(peer, _bytes)| peer);
                    self.observe(&event);
                    if !self.takes_for_itself(&event) {
                        return Some(event);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return None,
            }
            // Whatever the pool did by itself, the caller has work of its own at that time.
            if Instant::now() >= deadline {
                return None;
            }
        }
    }

    /// The next event, awaited for `patience` at most.
    fn await_event(&mut self, patience: Duration) -> Result<PeerEvent, RecvTimeoutError> {
        self.event_turns.take_in(&self.events);
        if let Some(event) = self.event_turns.next() {
            return Ok(event);
        }
        self.events.recv_timeout(patience)
    }

    /// Counts among the connected peers those whose handshake is over, though the event that says so still waits for its turn.
    /// Their threads answer them already: what is told from now on to every peer must be told to them, or they never hear of it,
    /// and whoever asks for the peers must find them.
    pub(crate) fn note_who_just_connected(&mut self) {
        self.event_turns.take_in(&self.events);
        let mut turns = std::mem::take(&mut self.event_turns);
        for introduction in turns.introductions_to_note() {
            self.note_introduction(introduction);
        }
        self.event_turns = turns;
    }

    fn note_introduction(&mut self, event: &PeerEvent) {
        match event {
            PeerEvent::Connected {
                peer,
                address,
                handshake,
            } => self.record_dialled(*peer, *address, handshake),
            PeerEvent::InboundConnected { peer, handshake } => {
                self.record_connected(*peer, handshake);
                self.make_room_for_transaction_relay(*peer, "version");
            }
            _ => {}
        }
    }

    /// Whether `event` asks nothing of the caller: a ping, answered in its turn, or a block that a download over since
    /// had asked for.
    fn takes_for_itself(&mut self, event: &PeerEvent) -> bool {
        if let PeerEvent::PingInTurn { peer, nonce } = event {
            self.answer_ping_in_turn(*peer, *nonce);
            return true;
        }
        if let PeerEvent::Block { peer, payload } = event
            && let Some(block) = self.take_late_copy(*peer, payload)
        {
            self.judge_late_copy(*peer, payload, block);
            return true;
        }
        false
    }

    /// Answers a ping that came behind other messages of `peer`, once none of them is put off.
    fn answer_ping_in_turn(&mut self, peer: PeerId, nonce: PingNonce) {
        if let Some(running) = self.peers.get_mut(&peer)
            && running.put_off.messages.is_any()
        {
            running.put_off.pongs_owed.push(nonce);
            self.owed_a_pong.insert(peer);
            return;
        }
        // A peer that left meanwhile awaits nothing.
        let _is_there = self.send(peer, NetworkMessage::Pong(nonce));
    }

    /// Answers the pings that waited for messages judged since.
    fn send_owed_pongs(&mut self) {
        for peer in std::mem::take(&mut self.owed_a_pong) {
            let Some(running) = self.peers.get_mut(&peer) else {
                continue;
            };
            if running.put_off.messages.is_any() {
                self.owed_a_pong.insert(peer);
                continue;
            }
            for nonce in std::mem::take(&mut running.put_off.pongs_owed) {
                self.answer_ping_in_turn(peer, nonce);
            }
        }
    }

    /// The caller is done with the event it was given last: it asks for the next.
    fn end_the_turn(&mut self) {
        let Some(peer) = self.peer_in_turn.take() else {
            return;
        };
        if let Some(running) = self.peers.get(&peer) {
            running.in_hand.note_done();
        }
    }

    /// `peer` was asked for `owed` by a download that is over, and may still send it: its copy is
    /// then dropped, where a block nobody asked for would cost it its place.
    pub(crate) fn expect_late_copy(&mut self, peer: PeerId, owed: CopiedBlock) {
        if let Some(running) = self.peers.get_mut(&peer) {
            running.late_copies.insert(owed.block_hash, owed);
        }
    }

    /// The block `payload` is a copy of, if `peer` owed it to a download that is over; it is then
    /// no longer expected.
    fn take_late_copy(&mut self, peer: PeerId, payload: &[u8]) -> Option<CopiedBlock> {
        let running = self.peers.get_mut(&peer)?;
        if running.late_copies.is_empty() {
            return None;
        }
        running.late_copies.remove(&header_hash_of(payload)?)
    }

    /// A late copy is dropped; a mutated one costs its sender its place, as in time.
    fn judge_late_copy(&mut self, peer: PeerId, payload: &[u8], block: CopiedBlock) {
        if let Some(mutated) = mutation_of_copy(payload, block) {
            self.drop_peer(peer, DropCause::MutatedBlock(mutated));
        }
    }

    /// The pool's own work between events: the address messages due, and the feelers.
    fn maintain(&mut self) {
        self.leave_silent_peers(Instant::now());
        self.tend_the_line(Instant::now());
        self.send_due_addresses();
        self.take_feeler_outcomes();
        let now = Instant::now();
        self.open_feeler_when_due(now);
        self.dial_added_nodes_when_due(now);
        self.tend_address_fetches();
        self.take_tor_news();
        self.take_opened_addresses();
        self.tend_private_links(now);
    }

    /// Leaves the peers whose `pong` is awaited for more than [`PING_TIMEOUT`], and those with whom
    /// nothing was exchanged for [`INACTIVITY_TIMEOUT`], as after a night the machine slept.
    fn leave_silent_peers(&mut self, now: Instant) {
        if now < self.next_silence_check_at {
            return;
        }
        self.next_silence_check_at = now + SILENCE_CHECK_INTERVAL;
        let mut silent = Vec::new();
        for (peer, running) in &self.peers {
            let connected_for = now.saturating_duration_since(running.facts.connected_at);
            let is_spared = connected_for < self.network.silence_grace;
            if !running.is_connected || is_spared {
                continue;
            }
            let has_unanswered_ping = running
                .traffic
                .ping_unanswered_since()
                .is_some_and(|sent_at| now.saturating_duration_since(sent_at) > PING_TIMEOUT);
            let is_buffer_full_for_long = running.outgoing.paused_since().is_some_and(|since| {
                now.saturating_duration_since(since) > FULL_SEND_BUFFER_TIMEOUT
            });
            if has_unanswered_ping {
                let ping_wait = running.traffic.counts().ping_wait.unwrap_or_default();
                crate::log_debug!(
                    LogCategory::Net,
                    "ping timeout: {:.6}s, disconnecting peer={}",
                    ping_wait.as_secs_f64(),
                    peer.number()
                );
                silent.push((*peer, DropCause::PingTimeout));
            } else if running.traffic.silent_for() > INACTIVITY_TIMEOUT {
                silent.push((*peer, DropCause::Inactive));
            } else if is_buffer_full_for_long {
                silent.push((*peer, DropCause::SendBufferFull));
            }
        }
        for (peer, cause) in silent {
            self.drop_peer(peer, cause);
        }
        self.leave_the_oldest_unfinished();
    }

    /// Leaves the peers whose message has been under way for the longest, until those of the others hold no more than
    /// [`MOST_UNFINISHED_BYTES`].
    fn leave_the_oldest_unfinished(&mut self) {
        let mut under_way = Vec::new();
        let mut held_bytes: usize = 0;
        for (peer, running) in &self.peers {
            let is_counted = running.kind == ConnectionKind::Inbound;
            if let Some(unfinished) = running.traffic.unfinished().filter(|_| is_counted) {
                held_bytes = held_bytes.saturating_add(unfinished.held_bytes);
                under_way.push((unfinished.since, unfinished.held_bytes, *peer));
            }
        }
        if held_bytes <= MOST_UNFINISHED_BYTES {
            return;
        }
        under_way.sort_unstable();
        for (_, its_bytes, peer) in under_way {
            if held_bytes <= MOST_UNFINISHED_BYTES {
                return;
            }
            held_bytes = held_bytes.saturating_sub(its_bytes);
            self.drop_peer(peer, DropCause::UnfinishedMessage);
        }
    }

    /// Takes a peer's event out of its receive buffer: its thread may read again once the buffer is
    /// back within its bound.
    fn release_receive_charge(&self, event: &PeerEvent) {
        let Some((peer, charge_bytes)) = receive_charge(event) else {
            return;
        };
        if let Some(running) = self.peers.get(&peer) {
            running.received.remove(charge_bytes);
        }
    }

    /// `message`, which `peer` sent and which was just taken from its receive buffer, is put off: it counts there again, and
    /// the pings after it wait for it, until [`PeerPool::take_message_put_off`]. Returns what it counts, in bytes.
    #[must_use]
    pub fn put_message_off(&self, peer: PeerId, message: &TransactionRelayMessage) -> usize {
        let charge_bytes = relay_charge(message);
        if let Some(running) = self.peers.get(&peer) {
            running.received.add(charge_bytes);
            running.in_hand.note_given();
            running.put_off.messages.note_given();
        }
        charge_bytes
    }

    /// A message of `peer` that was put off, and counted `charge_bytes` meanwhile, is judged.
    pub fn take_message_put_off(&self, peer: PeerId, charge_bytes: usize) {
        if let Some(running) = self.peers.get(&peer) {
            running.received.remove(charge_bytes);
            running.in_hand.note_done();
            running.put_off.messages.note_done();
        }
    }

    /// `peer`'s send and receive buffers, for the coordinator's work for the peer (the relay of
    /// transactions); `None` for a peer the pool does not hold.
    #[must_use]
    pub fn buffers_of(&self, peer: PeerId) -> Option<PeerBuffers> {
        let running = self.peers.get(&peer)?;
        Some(PeerBuffers::new(
            running.outgoing.gauge(),
            Arc::clone(&running.received),
        ))
    }

    /// The bytes of `peer`'s events its thread handed over and the coordinator has not taken yet;
    /// `None` for a peer the pool does not hold.
    #[must_use]
    pub fn received_bytes_waiting(&self, peer: PeerId) -> Option<usize> {
        let running = self.peers.get(&peer)?;
        Some(running.received.held_bytes())
    }

    /// The pool's own bookkeeping of an event.
    fn observe(&mut self, event: &PeerEvent) {
        match event {
            PeerEvent::ConnectionFailed { peer, error, reach } => {
                self.record_failed_attempt(*peer, error, *reach);
            }
            PeerEvent::LinkFailed { peer, error } => {
                self.record_failure(*peer, DropCause::Link(error.clone()));
            }
            PeerEvent::Addresses {
                peer,
                addresses,
                relayable,
            } => self.take_addresses(*peer, addresses, relayable),
            PeerEvent::AddressesRequested { peer } => self.answer_getaddr(*peer),
            PeerEvent::PingAnswered { peer, round_trip } => {
                self.record_round_trip(*peer, *round_trip);
            }
            PeerEvent::CompactBlocksOffered { peer, message } => {
                self.take_send_compact(*peer, message);
            }
            PeerEvent::Headers { peer, headers } => {
                self.record_headers(*peer, headers);
            }
            PeerEvent::BlocksAnnounced { peer, block_hashes } => {
                self.record_announced(*peer, block_hashes.last().copied());
            }
            PeerEvent::HeadersServed {
                peer,
                best_header_sent,
            } => self.record_header_sent(*peer, *best_header_sent),
            PeerEvent::TransactionRelay { peer, message } => self.observe_relay(*peer, message),
            PeerEvent::PrefersHeaders { peer } => {
                if let Some(running) = self.peers.get_mut(peer) {
                    running.announcements.prefers_headers = true;
                }
            }
            PeerEvent::Connected { peer, .. } | PeerEvent::InboundConnected { peer, .. } => {
                if !self.event_turns.was_noted_early(*peer) {
                    self.note_introduction(event);
                }
            }
            // Whoever asks for the peers finds those that the node had answered before he asked.
            PeerEvent::Local(_) => self.note_who_just_connected(),
            PeerEvent::Block { .. }
            | PeerEvent::BlocksNotFound { .. }
            | PeerEvent::CompactBlock { .. }
            | PeerEvent::HeaderAhead { .. }
            | PeerEvent::BlockTransactions { .. }
            | PeerEvent::CopyChecked(_)
            | PeerEvent::BatchStarted
            | PeerEvent::BlockReadBack(_)
            | PeerEvent::InboundConnection(_)
            | PeerEvent::I2p(_)
            // Its answer leaves once it is taken out ([`PeerPool::next_event`]).
            | PeerEvent::PingInTurn { .. } => {}
        }
    }

    /// The connection to `peer` was not opened, or its handshake failed.
    fn record_failed_attempt(
        &mut self,
        peer: PeerId,
        error: &ConnectionError,
        reach: AddressReach,
    ) {
        if reach == AddressReach::Reached {
            self.mark_reached(peer);
        }
        if let ConnectionError::AlreadyAPeer(address) = error {
            self.name_the_peer_at(*address, peer);
        }
        if let Some(running) = self.peers.get(&peer) {
            let called_at = running.facts.connected_at;
            self.call_pace.note_failure(called_at, Instant::now());
        }
        self.record_failure(peer, DropCause::Connection(error.clone()));
    }

    /// The address of `peer`, a connection the node opened whose handshake failed after the peer's
    /// `version` was taken: it counts as tried ([`AddressReach`]).
    fn mark_reached(&mut self, peer: PeerId) {
        if let Some(running) = self.peers.get(&peer) {
            self.book.mark_tried(running.address);
        }
    }

    /// The name `peer` was dialled by leads to `address`, where another peer is: it goes to that one, unless it has a name, and is
    /// not dialled again as long as that one stays.
    fn name_the_peer_at(&mut self, address: PeerEndpoint, peer: PeerId) {
        let dialled = self.peers.get(&peer);
        let Some(name) = dialled.and_then(|running| running.dialled_name.clone()) else {
            return;
        };
        crate::log_info!("Not opening a connection to {name}, already connected to {address}");
        let other = self.places.other_peer_at(address, peer);
        if let Some(running) = other.and_then(|other| self.peers.get_mut(&other)) {
            running.dialled_name.get_or_insert(name);
        }
    }

    fn record_round_trip(&mut self, peer: PeerId, round_trip: Duration) {
        if let Some(running) = self.peers.get_mut(&peer) {
            let facts = &mut running.facts;
            let best = facts
                .min_ping
                .map_or(round_trip, |shortest| shortest.min(round_trip));
            facts.min_ping = Some(best);
            running.last_ping = Some(round_trip);
        }
    }

    /// A peer the node dialled, done with its handshake at `address`.
    fn record_dialled(&mut self, peer: PeerId, address: PeerEndpoint, handshake: &PeerHandshake) {
        // Of a peer dialled by its name, the address is known from here on.
        if let Some(running) = self.peers.get_mut(&peer) {
            running.address = address;
        }
        self.note_answer_of(address);
        self.call_pace.note_answer();
        self.record_connected(peer, handshake);
    }

    /// A peer done with its handshake: what it said, and the facts eviction reads; it is told the tip that came meanwhile.
    fn record_connected(&mut self, peer: PeerId, handshake: &PeerHandshake) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        running.is_connected = true;
        running.handshake = Some(handshake.clone());
        // The node moves the address of an outbound connection to its tried table once the peer's
        // `version` is taken; a handshake that fails after it does the same ([`AddressReach`]).
        let services = handshake.their_version.services;
        running.time_offset_seconds = handshake
            .their_version
            .timestamp_seconds
            .saturating_sub_unsigned(crate::clock::unix_seconds());
        if running.kind.is_outbound() {
            self.book.mark_tried(running.address);
            self.book.set_services(running.address, services);
            self.peer_clocks.add(running.time_offset_seconds);
        }
        running.facts.has_wanted_services = services.contains(REQUIRED_PEER_SERVICES);
        running.facts.relays_transactions = running.kind.carries_transactions()
            && handshake.their_version.relay.wants_transactions();
        running.address_relay =
            PeerAddressRelay::new(running.kind.relay_start(), handshake.wants_addrv2);
        let seen_as = socket_address_of(handshake.their_version.receiver);
        running.seen_as = seen_as;
        // What an inbound peer says it reached us at.
        if running.kind == ConnectionKind::Inbound
            && let Some(seen_as) = seen_as
        {
            self.local_addresses.seen(seen_as);
        }
        // The line, without the address unless the operator wants it.
        log_connection_line(
            running.kind,
            format_args!(
                "New {} {} peer connected: version: {}, blocks={}, peer={}",
                running.kind.name(),
                transport_name(handshake.transport),
                handshake.their_version.protocol_version,
                handshake.their_version.start_height,
                PeerLabel::new(peer, Some(running.address))
            ),
        );
        self.tell_owed_tip(peer);
    }

    /// Notes that `peer` has `block_hash`: a block it sent as a compact block, which the node
    /// records as the peer's best known block, so that the block is never announced back to it.
    pub fn record_block_announced(&mut self, peer: PeerId, block_hash: BlockHash) {
        self.record_announced(peer, Some(block_hash));
    }

    /// Notes that `peer` was first to announce a header of more work than our tip, now.
    pub fn note_block_announcement(&mut self, peer: PeerId) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        running.last_block_announcement_seconds = crate::clock::unix_seconds();
    }

    /// Keeps `block_hash`, when there is one, as the last block `peer` announced.
    fn record_announced(&mut self, peer: PeerId, block_hash: Option<BlockHash>) {
        let (Some(running), Some(announced)) = (self.peers.get_mut(&peer), block_hash) else {
            return;
        };
        running.announcements.last_announced_block = Some(announced);
    }

    fn spawn_peer(&mut self, address: impl Into<PeerEndpoint>, kind: ConnectionKind) -> PeerId {
        let address = self.as_read_here(address.into());
        let transport = self.outbound_transport_for(address, kind);
        self.spawn_peer_over(address, kind, transport)
    }

    /// [`PeerPool::spawn_peer`], in the transport asked for.
    fn spawn_peer_over(
        &mut self,
        address: PeerEndpoint,
        kind: ConnectionKind,
        transport: TransportChoice,
    ) -> PeerId {
        let dialer = self.dialer_of(kind);
        self.spawn_peer_through(&dialer, address, kind, transport)
    }

    /// The same, called by `dialer`.
    fn spawn_peer_through(
        &mut self,
        dialer: &Dialer,
        address: PeerEndpoint,
        kind: ConnectionKind,
        transport: TransportChoice,
    ) -> PeerId {
        crate::log_debug!(
            LogCategory::Net,
            "{}",
            dial_log_line(
                transport,
                kind.name(),
                address,
                self.last_seen_age_of(address, kind)
            )
        );
        let (peer, channels) = self.register_peer(address, kind, None, false);
        let context = OutboundContext {
            ways: self.ways_out_by(dialer),
            ..self.outbound_context(address, kind, transport)
        };
        self.start_peer(peer, DialledPlace::Endpoint(address), context, channels);
        peer
    }

    /// A connection to the host of `name`, whose address nobody knows yet.
    fn spawn_peer_by_name(&mut self, name: DialledName, transport: TransportChoice) -> PeerId {
        let kind = ConnectionKind::Manual;
        crate::log_debug!(
            LogCategory::Net,
            "{}",
            dial_log_line(transport, kind.name(), &name.text, None)
        );
        let (peer, channels) = self.register_peer(UNKNOWN_ENDPOINT, kind, None, false);
        if let Some(running) = self.peers.get_mut(&peer) {
            running.dialled_name = Some(name.text.clone());
        }
        let context = self.outbound_context(UNKNOWN_ENDPOINT, kind, transport);
        self.start_peer(peer, DialledPlace::Name(name), context, channels);
        peer
    }

    fn dialer_of(&self, kind: ConnectionKind) -> Dialer {
        match kind {
            ConnectionKind::Manual => self.dialer.for_a_named_peer(),
            ConnectionKind::OutboundFullRelay
            | ConnectionKind::BlockRelayOnly
            | ConnectionKind::Inbound => self.dialer,
        }
    }

    fn outbound_context(
        &self,
        address: PeerEndpoint,
        kind: ConnectionKind,
        transport: TransportChoice,
    ) -> OutboundContext {
        OutboundContext {
            options: self.options,
            served: self.served.clone(),
            transport,
            network: self.network,
            kind,
            local_nonces: self.local_nonces.clone(),
            peer_services: self.known_services_of(address, kind),
            blocks_needed: self.blocks_needed(),
            ways: self.ways_out_by(&self.dialer_of(kind)),
            permission_lists: self.permission_lists.clone(),
            places: self.places.clone(),
        }
    }

    fn start_peer(
        &mut self,
        peer: PeerId,
        place: DialledPlace,
        context: OutboundContext,
        channels: PeerChannels,
    ) {
        let started = self.threads.start(ConnectionThread::PeerReader, move || {
            run_peer(peer, &place, &context, channels);
        });
        if let Err(refusal) = started {
            self.note_refused_thread(peer, &refusal);
        }
    }

    /// How long ago `address` was last seen, for the dial line: none for a peer the operator named,
    /// which the node dials by name.
    fn last_seen_age_of(&self, address: PeerEndpoint, kind: ConnectionKind) -> Option<u32> {
        if !kind.is_automatic() {
            return None;
        }
        self.book.last_seen_age_seconds(address)
    }

    /// The transport to try first toward `address`: v2 to the operator's peers and to addresses
    /// said to offer it, when the node speaks v2.
    fn outbound_transport_for(
        &self,
        address: PeerEndpoint,
        kind: ConnectionKind,
    ) -> TransportChoice {
        if self.network.transport == TransportPolicy::V1Only {
            return TransportChoice::V1Plaintext;
        }
        let offers_v2 = self
            .book
            .services_of(address)
            .is_some_and(|services| services.contains(ServiceFlags::P2P_V2));
        if kind == ConnectionKind::Manual || offers_v2 {
            return TransportChoice::V2Encrypted;
        }
        TransportChoice::V1Plaintext
    }

    /// The services the node's `version` tells a peer it is known for: those of its address in the
    /// book for an automatic connection.
    fn known_services_of(&self, address: PeerEndpoint, kind: ConnectionKind) -> ServiceFlags {
        match kind {
            ConnectionKind::OutboundFullRelay | ConnectionKind::BlockRelayOnly => {
                self.book.services_of(address).unwrap_or(ServiceFlags::NONE)
            }
            ConnectionKind::Manual | ConnectionKind::Inbound => ServiceFlags::NONE,
        }
    }

    /// A peer at `address` that says nothing: no thread dials it, for the tests.
    #[cfg(test)]
    pub(crate) fn register_silent_peer(
        &mut self,
        address: impl Into<PeerEndpoint>,
        kind: ConnectionKind,
    ) -> PeerId {
        self.register_peer(address, kind, None, false).0
    }

    /// The same, its handshake done.
    #[cfg(test)]
    pub(crate) fn register_connected_peer(
        &mut self,
        address: impl Into<PeerEndpoint>,
        kind: ConnectionKind,
    ) -> PeerId {
        let peer = self.register_silent_peer(address, kind);
        if let Some(running) = self.peers.get_mut(&peer) {
            running.is_connected = true;
        }
        peer
    }

    /// The handshake of `peer` ends as `handshake` says, and its event waits for its turn behind the others.
    #[cfg(test)]
    pub(crate) fn end_handshake_of(&self, peer: PeerId, handshake: PeerHandshake) {
        let address = self.peers[&peer].address;
        let connected = PeerEvent::Connected {
            peer,
            address,
            handshake,
        };
        self.events_sender.send(connected).unwrap();
    }

    /// Counts `size_bytes` as received from `peer`, for the tests.
    #[cfg(test)]
    pub(crate) fn count_received_from(&self, peer: PeerId, size_bytes: usize) {
        self.peers[&peer].traffic.count_received(size_bytes);
    }

    /// The counters of a peer at `address`, with what the operator lets it do when the node dials it.
    fn traffic_of_a_new_peer(
        &self,
        address: PeerEndpoint,
        kind: ConnectionKind,
    ) -> Arc<PeerTraffic> {
        let traffic = Arc::new(PeerTraffic::new(Arc::clone(&self.traffic)));
        if kind.is_outbound() {
            traffic.grant(self.permission_lists.of_outbound(&address.host()));
        }
        traffic
    }

    fn take_peer_number(&mut self) -> PeerId {
        let peer = PeerId(self.next_peer_number);
        self.next_peer_number = self.next_peer_number.saturating_add(1);
        peer
    }

    /// The number of a new peer, whose place is `address`.
    fn number_a_peer_at(&mut self, address: PeerEndpoint) -> PeerId {
        let peer = self.take_peer_number();
        self.places.enter(peer, address);
        peer
    }

    /// `endpoint`, on CJDNS when its address is of that range and the node is there.
    pub(crate) fn as_read_here(&self, endpoint: PeerEndpoint) -> PeerEndpoint {
        if self.reachable.contains(PeerNetwork::Cjdns) {
            endpoint.read_with_cjdns()
        } else {
            endpoint
        }
    }

    /// Numbers a new peer and keeps its record; the channels of its threads.
    fn register_peer(
        &mut self,
        address: impl Into<PeerEndpoint>,
        kind: ConnectionKind,
        local_address: Option<SocketAddr>,
        is_preferred_for_eviction: bool,
    ) -> (PeerId, PeerChannels) {
        let address = self.as_read_here(address.into());
        let peer = self.number_a_peer_at(address);
        let (outgoing_sender, outgoing_receiver) = mpsc::channel();
        let outgoing = SendQueue::bounded(outgoing_sender, self.network.buffers.send_bytes);
        let received = Arc::new(ByteGauge::dating(self.network.buffers.receive_bytes));
        let traffic = self.traffic_of_a_new_peer(address, kind);
        let (stop_handle, stop) = ThreadStop::new(outgoing.gauge(), Arc::clone(&received));
        let channels = PeerChannels {
            stop,
            link_sender: outgoing.clone(),
            outgoing: outgoing_receiver,
            events: self.events_sender.clone(),
            received: Arc::clone(&received),
            in_hand: EventsInHand::default(),
            filter: PeerFilter::default(),
            traffic: Arc::clone(&traffic),
            pings: SharedPings::new(),
            threads: self.threads.clone(),
        };
        let facts = PeerFacts {
            is_preferred_for_eviction,
            ..PeerFacts::of_a_new_peer(local_address, self.keyed_net_group_of(address))
        };
        self.peers.insert(
            peer,
            RunningPeer {
                address,
                dialled_name: None,
                arrival: Arrival::OnItsOwnNetwork,
                kind,
                stop: stop_handle,
                outgoing,
                received,
                put_off: PutOffForAPeer::default(),
                in_hand: channels.in_hand.clone(),
                filter: channels.filter.clone(),
                is_connected: false,
                asked_by: AskedBy::ThePool,
                handshake: None,
                announcements: PeerAnnouncements::default(),
                facts,
                compact: CompactBlockPeer::default(),
                address_relay: PeerAddressRelay::new(kind.relay_start(), false),
                time_offset_seconds: 0,
                seen_as: None,
                next_local_address_send: None,
                traffic,
                unrequested_bytes: 0,
                pings: channels.pings.clone(),
                last_ping: None,
                last_block_announcement_seconds: 0,
                chose_us: RoleClock::new(),
                we_chose: RoleClock::new(),
                last_getheaders_at: None,
                owes_headers: false,
                late_copies: HashMap::new(),
                owed_tip: None,
            },
        );
        (peer, channels)
    }

    /// The address's group hashed under this pool's key.
    fn keyed_net_group_of(&self, address: PeerEndpoint) -> u64 {
        let group = self.book.group_of(address.host());
        siphash_2_4(self.net_group_key, &group.key_bytes())
    }
}

/// The tip that comes while a peer is connecting: kept for it, and told once it is connected, or it would wait for the next.
impl PeerPool {
    /// `tip` is told to each peer that is connecting once it is connected; of several, the last alone.
    pub(crate) fn owe_tip_to_who_is_connecting(&mut self, tip: BlockHash) {
        for running in self.peers.values_mut() {
            if !running.is_connected {
                running.owed_tip = Some(tip);
            }
        }
    }

    /// Tells `peer`, just connected, the tip it is owed, if it is.
    fn tell_owed_tip(&mut self, peer: PeerId) {
        let running = self.peers.get_mut(&peer);
        let Some(tip) = running.and_then(|running| running.owed_tip.take()) else {
            return;
        };
        let Some(inventory) = inventory_of_block(tip) else {
            return;
        };
        log_announcement(&Announcement::Inventory(tip), peer);
        if self.send(peer, inventory) {
            self.owed_tips_told = self.owed_tips_told.saturating_add(1);
        }
    }

    /// How many peers were told, once connected, the tip that came before.
    pub(crate) const fn owed_tips_told(&self) -> usize {
        self.owed_tips_told
    }

    /// Goes on until every peer owed a tip is connected and told, or gone, `patience` at most: what else the peers say is not
    /// answered any more.
    pub(crate) fn tell_owed_tips_within(&mut self, patience: Duration) {
        let deadline = Instant::now() + patience;
        while self.owes_a_tip() && Instant::now() < deadline {
            self.next_event(deadline);
        }
    }

    fn owes_a_tip(&self) -> bool {
        self.peers
            .values()
            .any(|running| running.owed_tip.is_some())
    }
}

/// Feelers (`Feelers`).
impl PeerPool {
    /// What the pool counted of its feelers.
    #[must_use]
    pub fn feeler_counts(&self) -> FeelerCounts {
        self.feelers.counts
    }

    /// Brings the next feeler to `next_feeler_at`
    pub fn schedule_next_feeler_at(&mut self, next_feeler_at: Instant) {
        self.feelers.next_at = next_feeler_at;
    }

    /// Whether a feeler is due: the node picks its own peers, every full-relay and block-relay-only
    /// slot is taken, the total leaves one for it, no feeler runs, and its time has come.
    fn is_feeler_due(&self, now: Instant) -> bool {
        if self.is_network_off
            || self.candidate_order != CandidateOrder::Random
            || self.feelers.in_progress.is_some()
            || !self.has_room_for_one_more_call()
        {
            return false;
        }
        if now <= self.feelers.next_at {
            return false;
        }
        self.next_outbound_kind().is_none()
    }

    /// Whether the connections that the node opens by itself leave one of their total, for a feeler or a peer past the count.
    fn has_room_for_one_more_call(&self) -> bool {
        let automatic_kinds = [
            ConnectionKind::OutboundFullRelay,
            ConnectionKind::BlockRelayOnly,
        ];
        let held_count: usize = automatic_kinds
            .map(|kind| self.held_count_of(kind))
            .iter()
            .sum();
        let most = usize::try_from(self.network.limits.automatic_outbound());
        held_count < most.unwrap_or(usize::MAX)
    }

    /// Opens a feeler when one is due, to an address drawn: any network group, the node's own
    /// addresses and, early, the bad ports passed over.
    fn open_feeler_when_due(&mut self, now: Instant) {
        if !self.is_feeler_due(now) {
            return;
        }
        self.feelers.next_at = now + draw_exponential(FEELER_INTERVAL);
        let local_addresses = &self.local_addresses;
        let is_own_address = |address| local_addresses.contains(address);
        let selection = CandidateSelection {
            groups: GroupRule::Any,
            is_own_address: &is_own_address,
            now,
            blocks_needed: None,
            failures: self.failure_count(),
        };
        let Some(address) = self.book.take_candidate_for_feeler(&selection) else {
            return;
        };
        let transport = self.outbound_transport_for(address, ConnectionKind::OutboundFullRelay);
        self.open_feeler_to(address, transport);
    }

    /// Opens a feeler to `address`.
    fn open_feeler_to(&mut self, address: PeerEndpoint, transport: TransportChoice) {
        self.start_feeler(address, transport, FeelerPurpose::KnowTheAddress);
    }

    /// Calls `address`, a peer that the node has already, to know whether the node's line is up.
    fn call_to_try_the_line(&mut self, address: PeerEndpoint) {
        let transport = self.outbound_transport_for(address, ConnectionKind::OutboundFullRelay);
        self.start_feeler(address, transport, FeelerPurpose::TryTheLine);
    }

    fn start_feeler(
        &mut self,
        address: PeerEndpoint,
        transport: TransportChoice,
        purpose: FeelerPurpose,
    ) {
        self.feelers.in_progress = Some(address);
        crate::log_debug!(
            LogCategory::Net,
            "{}",
            dial_log_line(
                transport,
                FEELER_NAME,
                address,
                self.book.last_seen_age_seconds(address)
            )
        );
        let mut options = self.options;
        let mut wait_before = random_wait_within(FEELER_SLEEP_WINDOW);
        if purpose == FeelerPurpose::TryTheLine {
            options.connect_timeout = fallen_line::CALL_TIMEOUT.min(options.connect_timeout);
            wait_before = Duration::ZERO;
        }
        let context = FeelerContext {
            purpose,
            options,
            served: self.served.clone(),
            transport,
            network: self.network,
            local_nonces: self.local_nonces.clone(),
            peer_services: self.book.services_of(address).unwrap_or(ServiceFlags::NONE),
            results: self.feelers.results_sender.clone(),
            wait_before,
            node_traffic: Arc::clone(&self.traffic),
            ways: self.ways_out_by(&self.dialer),
        };
        let started = self.threads.start(ConnectionThread::Feeler, move || {
            run_feeler(address, &context);
        });
        if started.is_err() {
            // As an address that did not answer: another feeler tries later.
            self.feelers.in_progress = None;
            self.feelers.counts.failed = self.feelers.counts.failed.saturating_add(1);
        }
    }

    /// The feelers done: an address that answered goes back to the candidates.
    fn take_feeler_outcomes(&mut self) {
        while let Ok(outcome) = self.feelers.results.try_recv() {
            self.feelers.in_progress = None;
            if outcome.purpose == FeelerPurpose::TryTheLine {
                self.take_line_outcome(outcome.reach);
                continue;
            }
            match outcome.reach {
                AddressReach::Reached => {
                    self.feelers.counts.reached = self.feelers.counts.reached.saturating_add(1);
                    self.note_answer_of(outcome.address);
                    self.book.mark_tried(outcome.address);
                    if let Some(services) = outcome.services {
                        self.book.set_services(outcome.address, services);
                    }
                    self.give_back(outcome.address);
                }
                AddressReach::NotReached => {
                    self.feelers.counts.failed = self.feelers.counts.failed.saturating_add(1);
                    // It keeps its place.
                    self.give_back(outcome.address);
                }
            }
        }
    }
}

/// A uniform wait in `[0, window)`, to the microsecond.
fn random_wait_within(window: Duration) -> Duration {
    let window_micros = usize::try_from(window.as_micros()).unwrap_or(usize::MAX);
    let wait_micros = u64::try_from(random_below(window_micros)).unwrap_or(0);
    Duration::from_micros(wait_micros)
}

/// What a feeler's thread needs.
struct FeelerContext {
    purpose: FeelerPurpose,
    options: PoolOptions,
    served: ServedChain,
    transport: TransportChoice,
    /// What the node offers beside what it serves: its transports, and its name.
    network: NetworkSettings,
    local_nonces: LocalNonces,
    peer_services: ServiceFlags,
    results: Sender<FeelerOutcome>,
    wait_before: Duration,
    /// The node's totals, where a feeler's bytes count too.
    node_traffic: Arc<NodeTraffic>,
    ways: WaysOut,
}

/// A feeler's thread: the random wait, the connection, the feeler's handshake, then the connection
/// closed and the outcome reported.
fn run_feeler(address: PeerEndpoint, context: &FeelerContext) {
    thread::sleep(context.wait_before);
    let outcome = feel(address, context);
    // The pool may be gone already: then nobody needs the outcome.
    context.results.send(outcome).ok();
}

/// Connects to `address` and completes a feeler's handshake, in v2 first when the context says so
/// and again in v1 when the peer closed on our key without a byte, as for any outbound connection.
fn feel(address: PeerEndpoint, context: &FeelerContext) -> FeelerOutcome {
    let felt = match feel_in(address, context, context.transport) {
        Err(failure) if failure.may_retry_in_v1 => {
            feel_in(address, context, TransportChoice::V1Plaintext)
        }
        outcome => outcome,
    };
    let (reach, services) = match felt {
        Ok(services) => {
            crate::log_debug!(
                LogCategory::Net,
                "feeler connection completed, disconnecting {address}"
            );
            (AddressReach::Reached, Some(services))
        }
        Err(failure) => (failure.reach, None),
    };
    FeelerOutcome {
        purpose: context.purpose,
        address,
        reach,
        services,
    }
}

/// The services the peer offers, once a feeler's handshake with it is done.
fn feel_in(
    address: PeerEndpoint,
    context: &FeelerContext,
    choice: TransportChoice,
) -> Result<ServiceFlags, AttemptFailure> {
    let options = context.options;
    let start = options.link_start(choice);
    let dialled = context.ways.link_to(address, &start);
    let mut link = dialled.map_err(|error| AttemptFailure {
        error: ConnectionError::Connect(error),
        may_retry_in_v1: false,
        reach: AddressReach::NotReached,
    })?;
    link.count_traffic_into(Arc::new(PeerTraffic::new(Arc::clone(
        &context.node_traffic,
    ))));
    let services = offer_of(&context.served, context.network, PeerPermissions::NONE).services;
    let settings = HandshakeSettings {
        start_height: height_to_say(&context.served, &options),
        timeout: options.handshake_timeout,
        offer: HandshakeOffer {
            services,
            transaction_relay: TransactionRelayMode::Disabled,
            user_agent: context.network.user_agent,
        },
        address_relay: AddressRelayRole::Abstains,
        local_nonces: &context.local_nonces,
        peer_services: context.peer_services,
    };
    let handshake = complete_feeler_handshake_reporting(&mut link, &settings);
    let has_received_nothing = link.has_received_nothing();
    if handshake.is_ok() {
        // The peer may have closed first: its address answered all the same.
        link.close_once_read().ok();
    } else {
        close_quietly(link);
    }
    let their_services = handshake.map(|their_version| their_version.services);
    their_services.map_err(|failure| AttemptFailure {
        error: ConnectionError::Handshake(failure.error),
        may_retry_in_v1: choice == TransportChoice::V2Encrypted && has_received_nothing,
        reach: AddressReach::of_outbound(failure.their_version),
    })
}

/// Inbound peers: admission, eviction, the transaction-relaying share.
impl From<AcceptedSocket> for PeerEvent {
    fn from(accepted: AcceptedSocket) -> PeerEvent {
        PeerEvent::InboundConnection(Box::new(accepted))
    }
}

impl From<I2pNews> for PeerEvent {
    fn from(news: I2pNews) -> PeerEvent {
        PeerEvent::I2p(Box::new(news))
    }
}

impl PeerPool {
    /// Takes in the connection of `newcomer`, or refuses it.
    fn admit_inbound(&mut self, newcomer: Newcomer) {
        let came_through_tor = self.came_through_tor(&newcomer);
        let permissions = self.permissions_of_a_newcomer(&newcomer, came_through_tor);
        let is_banned =
            self.book.is_banned(newcomer.address.host()) && !permissions.is_never_banned();
        if self.is_network_off {
            self.refuse_inbound(newcomer, ": not accepting new connections");
            return;
        }
        if is_banned {
            self.refuse_inbound(newcomer, " (banned)");
            return;
        }
        let inbound_count = self
            .peers
            .values()
            .filter(|running| running.kind == ConnectionKind::Inbound)
            .count();
        let max_inbound = usize::try_from(self.network.limits.inbound()).unwrap_or(usize::MAX);
        if came_through_tor {
            self.note_tor_host(newcomer.address.host());
        }
        let is_discouraged = !came_through_tor
            && !permissions.is_never_banned()
            && self
                .book
                .is_discouraged(self.as_read_here(newcomer.address));
        if is_discouraged && inbound_count.saturating_add(1) >= max_inbound {
            self.refuse_inbound(newcomer, " (discouraged)");
            return;
        }
        if inbound_count >= max_inbound {
            let candidates = self.eviction_candidates(None, |_| true);
            let Some(evicted) = select_peer_to_evict(candidates) else {
                crate::log_debug!(
                    LogCategory::Net,
                    "failed to find an eviction candidate - connection dropped (full)"
                );
                self.refuse_inbound(newcomer, " (full)");
                return;
            };
            self.drop_peer(evicted, DropCause::Evicted);
            self.inbound_counts.evicted = self.inbound_counts.evicted.saturating_add(1);
        }
        self.spawn_inbound_peer(newcomer, is_discouraged, permissions);
    }

    fn came_through_tor(&self, newcomer: &Newcomer) -> bool {
        let called_at = newcomer.local_address;
        called_at.is_some_and(|local_address| self.is_kept_for_tor(local_address))
    }

    /// What the operator lets `newcomer` do. The addresses that he named say nothing of who comes through Tor or I2P.
    fn permissions_of_a_newcomer(
        &self,
        newcomer: &Newcomer,
        came_through_tor: bool,
    ) -> PeerPermissions {
        let Some(local_address) = newcomer.local_address else {
            return PeerPermissions::NONE;
        };
        let peer_host = newcomer.ip_address().filter(|_| !came_through_tor);
        self.permission_lists.of_inbound(peer_host, local_address)
    }

    /// Closes a connection the node does not keep, for the reason that ends its line in the log: dropping it closes the
    /// socket.
    fn refuse_inbound(&mut self, newcomer: Newcomer, reason: &str) {
        crate::log_debug!(
            LogCategory::Net,
            "connection from {} dropped{reason}",
            newcomer.address
        );
        self.inbound_counts.refused = self.inbound_counts.refused.saturating_add(1);
        drop(newcomer);
    }

    fn spawn_inbound_peer(
        &mut self,
        newcomer: Newcomer,
        is_discouraged: bool,
        permissions: PeerPermissions,
    ) {
        let came_through_tor = self.came_through_tor(&newcomer);
        let told_address = match newcomer.address {
            PeerEndpoint::Internet(address) => {
                self.address_told_to_inbound(address, came_through_tor)
            }
            elsewhere => elsewhere,
        };
        let Newcomer {
            stream,
            address,
            local_address,
            i2p_session,
        } = newcomer;
        let (peer, channels) = self.register_peer(
            address,
            ConnectionKind::Inbound,
            local_address,
            is_discouraged,
        );
        channels.traffic.grant(permissions);
        self.inbound_counts.accepted = self.inbound_counts.accepted.saturating_add(1);
        if came_through_tor && let Some(running) = self.peers.get_mut(&peer) {
            running.arrival = Arrival::ThroughTor;
            running.traffic.note_came_through_tor();
        }
        let transport = match self.network.transport {
            TransportPolicy::V1Only => TransportChoice::V1Plaintext,
            TransportPolicy::V2Preferred => TransportChoice::V2Encrypted,
        };
        let context = InboundContext {
            options: self.options,
            served: self.served.clone(),
            transport,
            network: self.network,
            local_nonces: self.local_nonces.clone(),
        };
        let started = self.threads.start(ConnectionThread::PeerReader, move || {
            run_inbound_peer(peer, stream, told_address, &context, channels);
            drop(i2p_session);
        });
        if let Err(refusal) = started {
            self.note_refused_thread(peer, &refusal);
        }
    }

    /// A peer that gave a filter, or took it back, wants transactions, though it may have said at first that it does not.
    fn observe_relay(&mut self, peer: PeerId, message: &TransactionRelayMessage) {
        let is_a_filter = matches!(message, TransactionRelayMessage::FilterChanged(Ok(())));
        let Some(running) = self.peers.get_mut(&peer).filter(|_| is_a_filter) else {
            return;
        };
        let wanted_them = running.facts.relays_transactions;
        running.facts.relays_transactions = running.kind.carries_transactions();
        if !wanted_them && running.kind == ConnectionKind::Inbound {
            self.make_room_for_transaction_relay(peer, "filterload");
        }
    }

    /// The filter that `peer` may give; `None` when the node takes none from it.
    #[must_use]
    pub fn filter_of(&self, peer: PeerId) -> Option<PeerFilter> {
        let running = self.peers.get(&peer)?;
        let permissions = running.traffic.permissions();
        let is_taken = self.network.takes_filters_of(permissions);
        is_taken.then(|| running.filter.clone())
    }

    /// An inbound peer asks for transactions: past the share of slots for such peers, another of
    /// them is evicted, or this one leaves. It asked for them by its message `asked_by`.
    fn make_room_for_transaction_relay(&mut self, newcomer: PeerId, asked_by: &str) {
        let relays = self
            .peers
            .get(&newcomer)
            .is_some_and(|running| running.facts.relays_transactions);
        if !relays {
            return;
        }
        let relaying_count = self
            .peers
            .values()
            .filter(|running| {
                running.kind == ConnectionKind::Inbound && running.facts.relays_transactions
            })
            .count();
        let share = usize::try_from(self.network.limits.inbound_full_relay()).unwrap_or(usize::MAX);
        if relaying_count <= share {
            return;
        }
        let candidates =
            self.eviction_candidates(Some(newcomer), |running| running.facts.relays_transactions);
        let Some(evicted) = select_peer_to_evict(candidates) else {
            crate::log_debug!(
                LogCategory::Net,
                "failed to find a tx-relaying eviction candidate - connection dropped after {asked_by} message, peer={}",
                newcomer.number()
            );
            self.drop_peer(newcomer, DropCause::NoTransactionRelaySlot);
            return;
        };
        self.drop_peer(evicted, DropCause::Evicted);
        self.inbound_counts.evicted = self.inbound_counts.evicted.saturating_add(1);
    }

    /// Every peer, but `protected` and those `is_included` leaves out.
    fn eviction_candidates(
        &self,
        protected: Option<PeerId>,
        is_included: impl Fn(&RunningPeer) -> bool,
    ) -> Vec<EvictionCandidate> {
        let mut candidates = Vec::with_capacity(self.peers.len());
        for (peer, running) in &self.peers {
            let is_never_banned = running.traffic.permissions().is_never_banned();
            if Some(*peer) == protected || is_never_banned || !is_included(running) {
                continue;
            }
            candidates.push(self.candidate_of(*peer, running));
        }
        candidates
    }

    fn candidate_of(&self, peer: PeerId, running: &RunningPeer) -> EvictionCandidate {
        let facts = running.facts;
        let since_origin = facts.connected_at.saturating_duration_since(self.origin);
        let direction = if running.kind.is_outbound() {
            CandidateDirection::Outbound
        } else {
            CandidateDirection::Inbound
        };
        let network = match running.connected_network() {
            PeerNetwork::Ipv4 => CandidateNetwork::Ipv4,
            PeerNetwork::Ipv6 => CandidateNetwork::Ipv6,
            PeerNetwork::Onion => CandidateNetwork::Onion,
            PeerNetwork::I2p => CandidateNetwork::I2p,
            PeerNetwork::Cjdns => CandidateNetwork::Cjdns,
        };
        EvictionCandidate {
            peer,
            connected_at_micros: u64::try_from(since_origin.as_micros()).unwrap_or(u64::MAX),
            min_ping: facts.min_ping,
            last_block_time_seconds: facts.last_block_time_seconds,
            last_transaction_time_seconds: facts.last_transaction_time_seconds,
            has_wanted_services: facts.has_wanted_services,
            relays_transactions: facts.relays_transactions,
            has_bloom_filter: running.filter.is_given(),
            keyed_net_group: facts.keyed_net_group,
            is_preferred_for_eviction: facts.is_preferred_for_eviction,
            is_local: running.address.host().is_local(),
            network,
            // Whoever holds it is never a candidate.
            has_noban_permission: false,
            direction,
        }
    }
}

/// Address relay and compact blocks: what the pool does with them.
impl PeerPool {
    /// Gossip from `peer`: into the book, known to the peer, and relayed on; nothing from a
    /// block-relay-only peer, whose addresses the node ignores.
    fn take_addresses(
        &mut self,
        peer: PeerId,
        addresses: &[GossipedAddress],
        relayable: &[GossipedAddress],
    ) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        let start = running.kind.relay_start();
        if start == RelayStart::Never {
            return;
        }
        let source = running.address.host();
        running
            .address_relay
            .take_gossip_from_peer(start, addresses);
        let mut added_count = 0_usize;
        for gossiped in addresses {
            if self.book.add_address_heard_from(gossiped, source) == AdmissionOutcome::Added {
                added_count = added_count.saturating_add(1);
                tell_of_an_added_address(gossiped);
            }
        }
        if added_count > 0 {
            crate::log_debug!(
                LogCategory::AddrMan,
                "Added {added_count} addresses (of {}) from {source}",
                addresses.len()
            );
        }
        let now_seconds = u64::from(seconds_now());
        for gossiped in relayable {
            if is_relayable(gossiped, now_seconds) {
                self.relay_address(peer, gossiped, now_seconds);
            }
        }
    }

    /// `gossiped` queued for the peers its keyed hash picks.
    fn relay_address(&mut self, originator: PeerId, gossiped: &GossipedAddress, now_seconds: u64) {
        let mut candidates = Vec::new();
        for (peer, running) in &self.peers {
            if running.is_connected && running.address_relay.is_enabled() {
                candidates.push((*peer, running.address_relay.can_read(gossiped)));
            }
        }
        let destinations = relay_destinations(
            RelayedAddress::for_node_on(self.reachable, gossiped),
            originator,
            &candidates,
            self.relay_key,
            now_seconds,
        );
        for destination in destinations {
            if let Some(running) = self.peers.get_mut(&destination) {
                running.address_relay.push(gossiped.clone());
            }
        }
    }

    /// A `getaddr` from `peer`, answered once if inbound, from the cache of answers.
    fn answer_getaddr(&mut self, peer: PeerId) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        let start = running.kind.relay_start();
        match running.address_relay.take_getaddr(start) {
            GetAddrDecision::Answer => {}
            GetAddrDecision::IgnoredFromOutbound => {
                crate::log_debug!(
                    LogCategory::Net,
                    "Ignoring \"getaddr\" from {} connection. peer={}",
                    running.kind.name(),
                    peer.number()
                );
                return;
            }
            GetAddrDecision::IgnoredRepeated => {
                crate::log_debug!(
                    LogCategory::Net,
                    "Ignoring repeated \"getaddr\". peer={}",
                    peer.number()
                );
                return;
            }
        }
        let now_seconds = u64::from(seconds_now());
        let book = &self.book;
        let answer = if running.traffic.permissions().has_no_limit_on_addresses() {
            // Fresh ones at each question, not those of the day.
            select_addresses_to_share(book.addresses_to_share(), now_seconds)
        } else {
            let key = AnswerCacheKey {
                is_ipv4: running.address.network() == PeerNetwork::Ipv4,
                local_address: running.facts.local_address.unwrap_or(NO_LOCAL_ADDRESS),
            };
            self.answer_cache
                .answer_for(key, Instant::now(), now_seconds, || {
                    book.addresses_to_share()
                })
        };
        if let Some(asking_peer) = self.peers.get_mut(&peer) {
            for address in answer {
                asking_peer.address_relay.push(address);
            }
        }
    }

    /// For every peer: the node's own address when due, then the address messages due.
    fn send_due_addresses(&mut self) {
        let now = Instant::now();
        self.advertise_own_address(now);
        let mut due = Vec::new();
        for (peer, running) in &mut self.peers {
            if !running.is_connected {
                continue;
            }
            if let Some(message) = running
                .address_relay
                .take_due_message(now, draw_broadcast_interval)
            {
                due.push((*peer, message));
            }
        }
        for (peer, message) in due {
            self.send_address_message(peer, &message);
        }
    }

    /// The self-announcement: each peer told, when due, the address the node is reached at.
    fn advertise_own_address(&mut self, now: Instant) {
        if self.initial_download != InitialDownloadState::Left {
            return;
        }
        for (peer, own_address) in self.own_addresses_due(now) {
            let Some(running) = self.peers.get_mut(&peer) else {
                continue;
            };
            let is_first = running.next_local_address_send.is_none();
            running.next_local_address_send =
                Some(now + draw_exponential(AVERAGE_LOCAL_ADDRESS_BROADCAST_INTERVAL));
            if !is_first {
                running.address_relay.forget_known();
            }
            let Some(gossiped) = own_address else {
                continue;
            };
            crate::log_debug!(
                LogCategory::Net,
                "Advertising address {} to peer={}",
                own_address_text(&gossiped),
                peer.number()
            );
            if !is_first {
                running.address_relay.push(gossiped);
                continue;
            }
            if let Some(message) = running.address_relay.self_announcement(gossiped) {
                self.send_address_message(peer, &message);
            }
        }
    }

    /// The peers to tell an address of the node's at `now`, and which, if one is known: its onion
    /// service to those of Tor, its address of I2P to those of I2P, and to them alone; an address of the Internet to the others, when
    /// the operator lets the node tell it.
    fn own_addresses_due(&self, now: Instant) -> Vec<(PeerId, Option<GossipedAddress>)> {
        let services = self.local_services();
        let now_seconds = seconds_now();
        let own_onion = self.own_onion_as_gossip(services, now_seconds);
        let own_i2p = self.own_i2p_as_gossip(services, now_seconds);
        let tells_socket_address = self.local_policy.advertisement
            == AddressAdvertisement::Ordinary
            && self.listener.is_some();
        let mut due = Vec::new();
        for (peer, running) in &self.peers {
            let is_due = running
                .next_local_address_send
                .is_none_or(|due_at| now > due_at);
            if !running.is_connected || !running.address_relay.is_enabled() || !is_due {
                continue;
            }
            if running.connected_network() == PeerNetwork::Onion {
                if own_onion.is_some() {
                    due.push((*peer, own_onion.clone()));
                }
            } else if running.connected_network() == PeerNetwork::I2p {
                if own_i2p.is_some() {
                    due.push((*peer, own_i2p.clone()));
                }
            } else if tells_socket_address {
                let own_address = self.own_socket_address_for(running);
                let gossiped = own_address
                    .map(|address| self.as_read_here(address.into()))
                    .map(|address| gossiped_own_address(address, services, now_seconds));
                due.push((*peer, gossiped));
            }
        }
        due
    }

    /// The node's address of the Internet or of CJDNS to give `running`, if one is known.
    fn own_socket_address_for(&self, running: &RunningPeer) -> Option<SocketAddr> {
        let view = PeerView {
            peer_address: running.address.connected_address()?,
            seen_as: running.seen_as,
            direction: direction_of(running.kind),
        };
        let listen_port = self.local_policy.listen_port;
        self.local_addresses.address_for_peer(view, listen_port)
    }

    /// Sends `peer` an address message.
    fn send_address_message(&mut self, peer: PeerId, message: &AddressMessage) {
        let Ok(network_message) = crate::compact_relay::bip152_message(
            message.encoding().command_text(),
            message.encode(),
        ) else {
            return;
        };
        // A peer gone meanwhile is reported by its own event.
        let _was_sent = self.send(peer, network_message);
    }

    /// A peer's `sendcmpct`, recorded; a first byte above 1 leaves the peer, discouraged.
    fn take_send_compact(&mut self, peer: PeerId, message: &SendCompactMessage) {
        let Some(running) = self.peers.get_mut(&peer) else {
            return;
        };
        let outcome = running.compact.take_send_compact(message);
        let wants_high_bandwidth = running.compact.wants_high_bandwidth;
        if let SendCompactOutcome::InvalidAnnounceField {
            high_bandwidth_byte,
        } = outcome
        {
            self.drop_peer(
                peer,
                DropCause::InvalidSendCompact {
                    high_bandwidth_byte,
                },
            );
            return;
        }
        self.observe_high_bandwidth_role(peer, RoleDirection::PeerChoseUs, wants_high_bandwidth);
    }
}

/// The `cmpctblock` lines of the high-bandwidth roles a peer held when its connection ended.
fn log_roles_ended_by_disconnection(peer: PeerId, running: &RunningPeer) {
    let now_seconds = u64::from(seconds_now());
    for (direction, clock) in [
        (RoleDirection::PeerChoseUs, running.chose_us),
        (RoleDirection::WeChosePeer, running.we_chose),
    ] {
        let Some(held_seconds) = clock.held_seconds(now_seconds) else {
            continue;
        };
        let role = match direction {
            RoleDirection::PeerChoseUs => "had us as a high-bandwidth compact block relay",
            RoleDirection::WeChosePeer => "was our high-bandwidth compact block relay",
        };
        crate::log_debug!(
            LogCategory::CmpctBlock,
            "peer={} disconnected; it {role} for {held_seconds} s",
            peer.number()
        );
    }
}

/// The average time between two self-announcements to a peer.
const AVERAGE_LOCAL_ADDRESS_BROADCAST_INTERVAL: Duration = Duration::from_hours(24);

/// The address a `version` says it reached, an IPv4 address mapped into IPv6 read back as IPv4;
/// `None` for the empty address.
fn socket_address_of(address: PeerAddress) -> Option<SocketAddr> {
    if address.ip_address.is_unspecified() && address.port == 0 {
        return None;
    }
    let host = match address.ip_address.to_ipv4_mapped() {
        Some(ipv4_address) => IpAddr::V4(ipv4_address),
        None => IpAddr::V6(address.ip_address),
    };
    Some(SocketAddr::new(host, address.port))
}

/// What the answers to an outbound peer are cached under: it is never answered.
const NO_LOCAL_ADDRESS: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// Who opened a connection of `kind`.
const fn direction_of(kind: ConnectionKind) -> PeerDirection {
    match kind {
        ConnectionKind::Inbound => PeerDirection::Inbound,
        ConnectionKind::OutboundFullRelay
        | ConnectionKind::BlockRelayOnly
        | ConnectionKind::Manual => PeerDirection::Outbound,
    }
}

/// The node's own address as gossip: our services, seen now.
fn gossiped_own_address(
    address: PeerEndpoint,
    services: ServiceFlags,
    now_seconds: u32,
) -> GossipedAddress {
    GossipedAddress {
        time_seconds: now_seconds,
        services,
        address: address.network_address(),
        port: address.port(),
    }
}

/// An own address as the log shows it.
fn own_address_text(gossiped: &GossipedAddress) -> String {
    let endpoint = PeerEndpoint::of_gossip(gossiped);
    endpoint.map_or_else(String::new, |endpoint| endpoint.to_string())
}

/// A line of the life of a `kind` connection: always written for one the node opened, a debug line
/// for an inbound one, which strangers open and leave as fast as they like.
#[track_caller]
fn log_connection_line(kind: ConnectionKind, line: fmt::Arguments<'_>) {
    let (category, level) = kind.log_place();
    crate::logging::log(category, level, line);
}

/// A key drawn from the operating system's source for this pool's keyed hashes.
fn random_sip_key() -> SipHashKey {
    let draw = |salt: u64| {
        let random_value = u64::try_from(random_below(usize::MAX)).unwrap_or(0);
        let nanoseconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        random_value ^ u64::from(nanoseconds).rotate_left(32) ^ salt
    };
    SipHashKey {
        first_half: draw(1),
        second_half: draw(2),
    }
}

/// Whether a peer left is discouraged too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discouragement {
    /// Never dialled again in this session.
    Discourage,
    /// Only disconnected.
    DisconnectOnly,
}

/// The channels of a peer's threads.
struct PeerChannels {
    /// What ends the reading thread.
    stop: Arc<ThreadStop>,
    /// The sending end the link's own answers (`pong`) go through, beside the coordinator's
    /// requests, so that the writer thread is the only writer; both count in the same send buffer.
    link_sender: SendQueue,
    outgoing: Receiver<OutgoingMessage>,
    events: Sender<PeerEvent>,
    /// The peer's receive buffer, which each event handed over counts in until the coordinator
    /// takes it.
    received: Arc<ByteGauge>,
    /// Those of its events that the coordinator is not done with.
    in_hand: EventsInHand,
    filter: PeerFilter,
    /// The pool's record of the bytes the connection exchanges.
    traffic: Arc<PeerTraffic>,
    pings: SharedPings,
    /// Where the writer's thread comes from.
    threads: ThreadSource,
}

/// What an outbound peer's thread needs to open its connection.
struct OutboundContext {
    options: PoolOptions,
    served: ServedChain,
    transport: TransportChoice,
    /// What the node offers beside what it serves: its transports, and its name.
    network: NetworkSettings,
    kind: ConnectionKind,
    local_nonces: LocalNonces,
    peer_services: ServiceFlags,
    /// The blocks an automatic peer must serve.
    blocks_needed: BlocksNeeded,
    ways: WaysOut,
    /// What the operator lets the peers do, for one whose address is known only once it is dialled.
    permission_lists: PermissionLists,
    /// Where the other peers are, for one whose name is looked up.
    places: PeerPlaces,
}

/// What an inbound peer's thread needs to answer its peer.
struct InboundContext {
    options: PoolOptions,
    served: ServedChain,
    transport: TransportChoice,
    /// What the node offers beside what it serves: its transports, and its name.
    network: NetworkSettings,
    local_nonces: LocalNonces,
}

/// The host of a peer that the operator named.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DialledName {
    /// As the operator wrote it, its port with it when one was given.
    text: String,
    host: String,
    port: u16,
}

/// What a peer's thread dials.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DialledPlace {
    Endpoint(PeerEndpoint),
    Name(DialledName),
}

/// A peer's thread: connect, handshake, start the writer thread, then read until closed or failed.
fn run_peer(peer: PeerId, place: &DialledPlace, context: &OutboundContext, channels: PeerChannels) {
    let opened = open_link(peer, place, context, &channels);
    let address = opened
        .as_ref()
        .map_or(UNKNOWN_ENDPOINT, |(link, _handshake)| link.peer_address());
    run_connected(peer, opened, channels, |handshake| PeerEvent::Connected {
        peer,
        address,
        handshake,
    });
}

/// An inbound peer's thread: the responder's handshake, which tells the peer it is at
/// `told_address`, then as an outbound peer's.
fn run_inbound_peer(
    peer: PeerId,
    stream: std::net::TcpStream,
    told_address: PeerEndpoint,
    context: &InboundContext,
    channels: PeerChannels,
) {
    // the node never counts an inbound connection as reaching an address.
    let opened = answer_link(peer, stream, told_address, context, &channels).map_err(|error| {
        ConnectionFailure {
            error,
            reach: AddressReach::NotReached,
        }
    });
    run_connected(peer, opened, channels, |handshake| {
        PeerEvent::InboundConnected { peer, handshake }
    });
}

/// After the handshake: reports it, starts the writer thread, reads until closed.
fn run_connected(
    peer: PeerId,
    opened: Result<(PeerLink, PeerHandshake), ConnectionFailure>,
    channels: PeerChannels,
    connected_event: impl FnOnce(PeerHandshake) -> PeerEvent,
) {
    let PeerChannels {
        stop,
        link_sender,
        outgoing,
        events,
        received,
        in_hand,
        filter: _,
        traffic: _,
        pings,
        threads,
    } = channels;
    let (mut link, handshake) = match opened {
        Ok(opened) => opened,
        // The pool left the peer, and has no record of it any more.
        Err(_) if stop.is_asked() => return,
        Err(failure) => {
            let event = PeerEvent::ConnectionFailed {
                peer,
                error: failure.error,
                reach: failure.reach,
            };
            // The coordinator may be gone already: then nobody needs the failure.
            events.send(event).ok();
            return;
        }
    };
    link.answer_pings_after(in_hand.clone());
    // Told first: a peer gone since then was reached all the same, and its address is good.
    if events.send(connected_event(handshake)).is_err() {
        // The coordinator is gone: nobody will ask anything of this peer.
        close_quietly(link);
        return;
    }
    let started = start_writer(&mut link, link_sender, outgoing, &threads);
    let outcome = started.and_then(|()| {
        let reports = PeerReports {
            peer,
            events: &events,
            received: &received,
            in_hand: &in_hand,
            stop: &stop,
            pings: &pings,
        };
        relay(&mut link, &reports)
    });
    if let Err(error) = outcome {
        // The coordinator may be gone already: then nobody needs the failure.
        events.send(PeerEvent::LinkFailed { peer, error }).ok();
    }
    close_quietly(link);
}

/// Hands the link's sending to a thread of its own, which writes as soon as a message comes, while
/// this thread blocks on reading.
fn start_writer(
    link: &mut PeerLink,
    link_sender: SendQueue,
    outgoing: Receiver<OutgoingMessage>,
    threads: &ThreadSource,
) -> Result<(), PeerError> {
    let writer = link.hand_sending_through(link_sender)?;
    let started = threads.start(ConnectionThread::PeerWriter, move || {
        // A failed write needs no report of its own: the reading thread then finds the socket
        // closed, or the coordinator leaves the peer for its silence.
        write_until_closed(writer, &outgoing).ok();
    });
    started.map_err(|refusal| PeerError::NoThread {
        kind: refusal.kind(),
    })
}

/// Opens the connection to `address` and completes the handshake: in v2 first when the context says
/// so, then in v1 when the peer closed on our v2 key without a byte.
fn open_link(
    peer: PeerId,
    place: &DialledPlace,
    context: &OutboundContext,
    channels: &PeerChannels,
) -> Result<(PeerLink, PeerHandshake), ConnectionFailure> {
    match open_link_in(peer, place, context, context.transport, channels) {
        Ok(opened) => Ok(opened),
        Err(failure) if failure.may_retry_in_v1 && !channels.stop.is_asked() => {
            channels.traffic.start_again();
            crate::log_debug!(
                LogCategory::Net,
                "retrying with v1 transport protocol for peer={}",
                peer.number()
            );
            let (link, mut handshake) =
                open_link_in(peer, place, context, TransportChoice::V1Plaintext, channels)?;
            handshake.retried_in_v1 = true;
            Ok((link, handshake))
        }
        Err(failure) => Err(failure.into()),
    }
}

/// A failed attempt, whether the node would retry it in v1, and whether it reached its address.
struct AttemptFailure {
    error: ConnectionError,
    may_retry_in_v1: bool,
    reach: AddressReach,
}

/// A connection that ended before its handshake did: why, and whether it reached its address.
struct ConnectionFailure {
    error: ConnectionError,
    reach: AddressReach,
}

impl From<AttemptFailure> for ConnectionFailure {
    fn from(attempt: AttemptFailure) -> ConnectionFailure {
        ConnectionFailure {
            error: attempt.error,
            reach: attempt.reach,
        }
    }
}

/// Dials `place` for `peer`, and says it in the log.
fn dial_place(
    peer: PeerId,
    place: &DialledPlace,
    context: &OutboundContext,
    choice: TransportChoice,
    channels: &PeerChannels,
) -> Result<PeerLink, AttemptFailure> {
    let start = context.options.link_start(choice);
    let dialled = match place {
        DialledPlace::Endpoint(address) => {
            let dialled = context.ways.link_to(*address, &start);
            dialled.map_err(ConnectionError::Connect)
        }
        DialledPlace::Name(name) => dial_host(peer, name, context, &start),
    };
    let mut link = dialled.map_err(|error| {
        channels.traffic.end_the_wait_of_the_caller();
        AttemptFailure {
            error,
            may_retry_in_v1: false,
            reach: AddressReach::NotReached,
        }
    })?;
    channels.stop.watch_link(&mut link);
    link.name_in_log(peer.number());
    link.count_traffic_into(Arc::clone(&channels.traffic));
    // Before the first word to it, which says whether its transactions are taken.
    if let Some(address) = channels.traffic.remote_address() {
        let permissions = context.permission_lists.of_outbound(&address.host());
        channels.traffic.grant(permissions);
    }
    log_new_connection(peer);
    if choice == TransportChoice::V2Encrypted {
        crate::log_debug!(
            LogCategory::Net,
            "start sending v2 handshake to peer={}",
            peer.number()
        );
    }
    Ok(link)
}

fn open_link_in(
    peer: PeerId,
    place: &DialledPlace,
    context: &OutboundContext,
    choice: TransportChoice,
    channels: &PeerChannels,
) -> Result<(PeerLink, PeerHandshake), AttemptFailure> {
    let options = context.options;
    let mut link = dial_place(peer, place, context, choice, channels)?;
    let offer = outbound_offer_of(context, channels.traffic.permissions());
    link.serve_from(context.served.clone());
    take_the_filters_offered(&mut link, &offer, channels);
    if context.served.reconciles_payments() {
        link.reconciliation().allow();
    }
    let address_relay = match context.kind {
        ConnectionKind::BlockRelayOnly => AddressRelayRole::Abstains,
        ConnectionKind::OutboundFullRelay | ConnectionKind::Manual | ConnectionKind::Inbound => {
            AddressRelayRole::Participates
        }
    };
    let archive_feature = archive_feature_of(&context.served);
    let spent_coins_feature = spent_coins_feature_of(&context.served);
    let features = OurFeatures {
        archive: archive_feature.as_ref(),
        spent_coins: spent_coins_feature.as_ref(),
    };
    let settings = HandshakeSettings {
        start_height: height_to_say(&context.served, &options),
        timeout: options.handshake_timeout,
        offer,
        address_relay,
        local_nonces: &context.local_nonces,
        peer_services: context.peer_services,
    };
    let handshake = match context.kind {
        ConnectionKind::Manual => {
            complete_manual_handshake_reporting(&mut link, &settings, features)
        }
        ConnectionKind::OutboundFullRelay
        | ConnectionKind::BlockRelayOnly
        | ConnectionKind::Inbound => {
            let needed = context.blocks_needed;
            complete_outbound_handshake_reporting(&mut link, &settings, features, needed)
        }
    }
    .map_err(|failure| AttemptFailure {
        error: ConnectionError::Handshake(failure.error.explained_by(&link)),
        may_retry_in_v1: choice == TransportChoice::V2Encrypted && link.has_received_nothing(),
        reach: AddressReach::of_outbound(failure.their_version),
    })?;
    let wants_transactions = handshake.their_version.relay.wants_transactions();
    link.set_peer_relays_transactions(context.kind.carries_transactions() && wants_transactions);
    link.set_history_access(access_of(handshake.peer_archive.as_ref()));
    link.set_spent_coins_access(handshake.peer_spent_coins);
    if context.kind == ConnectionKind::BlockRelayOnly {
        link.read_no_address();
    }
    Ok((link, handshake))
}

/// The responder's side of a connection a peer opened.
fn answer_link(
    peer: PeerId,
    stream: std::net::TcpStream,
    told_address: PeerEndpoint,
    context: &InboundContext,
    channels: &PeerChannels,
) -> Result<(PeerLink, PeerHandshake), ConnectionError> {
    let options = context.options;
    let network = options.chain.p2p_network();
    let mut link = PeerLink::accept(stream, told_address, network, context.transport)
        .map_err(ConnectionError::Connect)?;
    channels.stop.watch_link(&mut link);
    link.name_in_log(peer.number());
    link.count_traffic_into(Arc::clone(&channels.traffic));
    log_new_connection(peer);
    let offer = offer_of(
        &context.served,
        context.network,
        channels.traffic.permissions(),
    );
    link.serve_from(context.served.clone());
    take_the_filters_offered(&mut link, &offer, channels);
    if context.served.reconciles_payments() {
        link.reconciliation().allow();
    }
    let archive_feature = archive_feature_of(&context.served);
    let spent_coins_feature = spent_coins_feature_of(&context.served);
    let features = OurFeatures {
        archive: archive_feature.as_ref(),
        spent_coins: spent_coins_feature.as_ref(),
    };
    let settings = HandshakeSettings {
        start_height: height_to_say(&context.served, &options),
        timeout: options.handshake_timeout,
        offer,
        address_relay: AddressRelayRole::Participates,
        local_nonces: &context.local_nonces,
        // The node takes an inbound peer's address without services.
        peer_services: ServiceFlags::NONE,
    };
    let handshake = complete_inbound_handshake_with_features(&mut link, &settings, features)
        .map_err(|error| ConnectionError::Handshake(error.explained_by(&link)))?;
    link.set_peer_relays_transactions(handshake.their_version.relay.wants_transactions());
    link.set_history_access(access_of(handshake.peer_archive.as_ref()));
    link.set_spent_coins_access(handshake.peer_spent_coins);
    Ok((link, handshake))
}

/// The height our `version` says: that of the last block connected, at the time of the call. The options hold that of the
/// state the node started from, all it knows until that state is served.
fn height_to_say(served: &ServedChain, options: &PoolOptions) -> i32 {
    let tip_height = served
        .active_tip_height()
        .map_or(0, |height| i32::try_from(height).unwrap_or(i32::MAX));
    tip_height.max(options.start_height)
}

/// The line of a connection just opened, by the node or by the peer.
fn log_new_connection(peer: PeerId) {
    crate::log_debug!(LogCategory::Net, "Added connection peer={}", peer.number());
}

/// Whether `running` was left for `cause` because it did not say who it is within `given`.
fn is_out_of_time(running: &RunningPeer, cause: &DropCause, given: Duration) -> bool {
    match cause {
        DropCause::Connection(ConnectionError::Handshake(HandshakeError::Timeout)) => true,
        // It says that nothing could be read, and not whether the peer left or was left.
        DropCause::Connection(ConnectionError::Handshake(HandshakeError::KeysOfAnotherNetwork)) => {
            running.facts.connected_at.elapsed() >= given
        }
        _ => false,
    }
}

/// The line that other nodes write for `cause`, if they have one.
fn log_departure(peer: &PeerLabel, cause: &DropCause) {
    if let Some(text) = refused_block_text(cause) {
        // A peer spoils copies of a true block at will, without any work: its line is for who looks for it.
        if matches!(cause, DropCause::MutatedBlock(_)) {
            crate::log_debug!(LogCategory::Validation, "{text}");
        } else {
            crate::log_info!("{text}");
        }
    }
    if let Some(text) = departure_text(cause, peer) {
        crate::log_debug!(LogCategory::Net, "{text}");
    }
}

/// What the node's `version` offers: the services of what it serves, `NODE_P2P_V2` whenever its
/// policy speaks v2, on a connection in v1 as well, and transaction relay when its mempool takes those of a peer with
/// `permissions`.
fn offer_of(
    served: &ServedChain,
    network: NetworkSettings,
    permissions: PeerPermissions,
) -> HandshakeOffer {
    let base = served.offered_services();
    let mut services = match network.transport {
        TransportPolicy::V1Only => base,
        TransportPolicy::V2Preferred => base.union(ServiceFlags::P2P_V2),
    };
    if network.takes_filters_of(permissions) {
        services = services.union(FILTER_SERVICE);
    }
    HandshakeOffer {
        services,
        transaction_relay: served.transaction_relay().with_a_peer_of(permissions),
        user_agent: network.user_agent,
    }
}

/// Has `link` take the filters of its peer, when the node told it so in `offer`.
fn take_the_filters_offered(link: &mut PeerLink, offer: &HandshakeOffer, channels: &PeerChannels) {
    if offer.services.contains(FILTER_SERVICE) {
        link.take_filters_into(channels.filter.clone());
    }
}

/// The same on a connection that the node opens: no transaction on one for blocks alone, and the peer is told so.
fn outbound_offer_of(context: &OutboundContext, permissions: PeerPermissions) -> HandshakeOffer {
    let mut offer = offer_of(&context.served, context.network, permissions);
    if !context.kind.carries_transactions() {
        offer.transaction_relay = TransactionRelayMode::Disabled;
    }
    offer
}

/// The archive's `feature` the node announces with what it serves, if it keeps an archive
/// ([`crate::archive::negotiated`]).
fn archive_feature_of(served: &ServedChain) -> Option<NetworkMessage> {
    let announcement = served.history().announcement()?;
    feature_message_of(&announcement)
}

/// BIP-455's `feature` when the node serves spent coins ([`crate::swiftsync::serving`]).
fn spent_coins_feature_of(served: &ServedChain) -> Option<NetworkMessage> {
    if !served.serves_spent_coins() {
        return None;
    }
    match spent_coins_feature_message() {
        Ok(feature) => Some(feature),
        Err(command_error) => {
            crate::log_warning!("BIP-455 feature not announced: {command_error}");
            None
        }
    }
}

/// Closes a link whose peer we leave; a failure to close changes nothing for us, the socket is
/// released when the link is dropped anyway.
fn close_quietly(link: PeerLink) {
    // A socket the peer closed first fails to shut down: nothing more to do then.
    link.close().ok();
}

/// Where a peer's thread reports what its peer sent: the coordinator's events, and the peer's
/// receive buffer each event counts in until the coordinator takes it.
struct PeerReports<'reports> {
    peer: PeerId,
    events: &'reports Sender<PeerEvent>,
    received: &'reports ByteGauge,
    in_hand: &'reports EventsInHand,
    /// What the coordinator ends the thread with.
    stop: &'reports ThreadStop,
    pings: &'reports SharedPings,
}

impl PeerReports<'_> {
    /// What the peer's receive buffer holds before the link stops reading.
    fn receive_buffer_bytes(&self) -> usize {
        self.received
            .bound_bytes()
            .unwrap_or(MAX_RECEIVE_BUFFER_BYTES)
    }

    /// The peer's events waiting for the coordinator weigh more than its receive buffer.
    fn is_receive_buffer_full(&self) -> bool {
        self.received.held_bytes() > self.receive_buffer_bytes()
    }

    /// Counts `event` in the receive buffer and hands it to the coordinator; `false` once the
    /// coordinator is gone.
    fn report(&self, event: PeerEvent) -> bool {
        let charge = receive_charge(&event);
        if let Some((_, charge_bytes)) = charge {
            self.received.add(charge_bytes);
            self.in_hand.note_given();
        }
        if self.events.send(event).is_ok() {
            return true;
        }
        if let Some((_, charge_bytes)) = charge {
            self.received.remove(charge_bytes);
        }
        false
    }
}

/// Reads the peer until the coordinator leaves it or goes, or the link fails: asleep until the peer
/// speaks, or the next ping is due.
fn relay(link: &mut PeerLink, reports: &PeerReports<'_>) -> Result<(), PeerError> {
    let peer = reports.peer;
    let pings = reports.pings;
    while !reports.stop.is_asked() {
        send_ping_when_due(link, pings)?;
        let deadline = pings.lock().due_at(Instant::now());
        if reports.is_receive_buffer_full() {
            // The socket is not read until the coordinator has taken enough of what the peer sent.
            let _waited = reports
                .received
                .wait_until_at_most(reports.receive_buffer_bytes(), deadline);
            continue;
        }
        let received = match link.wait_before(deadline) {
            Ok(LinkWake::Message(message)) => Some(message),
            Ok(LinkWake::AddressesGossiped | LinkWake::DeadlinePassed) => None,
            // The coordinator closed what the thread slept on.
            Err(_) if reports.stop.is_asked() => return Ok(()),
            Err(error) => return Err(error),
        };
        refuse_late_negotiation(link, received.as_ref())?;
        let mut outgoing = Vec::new();
        if let Some(message) = received {
            if let PeerMessage::Decoded(NetworkMessage::Pong(nonce)) = &message
                && let Some(round_trip) = take_pong(link, pings, *nonce, peer.number())
            {
                outgoing.push(PeerEvent::PingAnswered { peer, round_trip });
            }
            outgoing.extend(event_of(peer, message));
        }
        let relayable = link.take_relayable_addresses();
        if let Some(addresses) = link.take_gossip() {
            outgoing.push(PeerEvent::Addresses {
                peer,
                addresses,
                relayable,
            });
        }
        for event in outgoing {
            if !reports.report(event) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// The disconnection of a peer that negotiates a feature once the handshake is over.
fn refuse_late_negotiation(
    link: &mut PeerLink,
    received: Option<&PeerMessage>,
) -> Result<(), PeerError> {
    let Some(PeerMessage::Decoded(message)) = received else {
        return Ok(());
    };
    reconciliation::refuse_when_late(link, message).map_err(PeerError::ReconciliationRefused)?;
    match NegotiationMessage::classify(message) {
        Some(late) => Err(PeerError::NegotiationAfterVerack(late)),
        None => Ok(()),
    }
}

/// The events a message from the peer makes, if the coordinator needs them: blocks, headers,
/// `notfound`, block announcements and `sendheaders`, and the messages of transaction relay.
fn event_of(peer: PeerId, message: PeerMessage) -> Vec<PeerEvent> {
    match message {
        PeerMessage::Block(payload) => vec![PeerEvent::Block { peer, payload }],
        PeerMessage::HeaderAhead(header) => vec![PeerEvent::HeaderAhead { peer, header }],
        PeerMessage::Decoded(NetworkMessage::Headers(headers)) => {
            vec![PeerEvent::Headers { peer, headers }]
        }
        PeerMessage::Decoded(NetworkMessage::NotFound(entries)) => {
            events_of_not_found(peer, &entries)
        }
        PeerMessage::Decoded(NetworkMessage::Inventory(entries)) => {
            let block_hashes = block_hashes_of(&entries);
            let mut events = Vec::new();
            if !block_hashes.is_empty() {
                events.push(PeerEvent::BlocksAnnounced { peer, block_hashes });
            }
            events.extend(transaction_event(
                peer,
                &entries,
                TransactionRelayMessage::Inventory,
            ));
            events
        }
        PeerMessage::Decoded(NetworkMessage::SendHeaders) => {
            vec![PeerEvent::PrefersHeaders { peer }]
        }
        PeerMessage::Decoded(NetworkMessage::SendCompact(message)) => {
            vec![PeerEvent::CompactBlocksOffered { peer, message }]
        }
        PeerMessage::Decoded(NetworkMessage::Unknown(frame))
            if is_service_command(frame.command.as_text()) =>
        {
            event_of_unknown(peer, frame.command.as_text(), frame.payload)
                .into_iter()
                .collect()
        }
        PeerMessage::PingInTurn(nonce) => vec![PeerEvent::PingInTurn { peer, nonce }],
        PeerMessage::FilterChanged(outcome) => {
            vec![relay_event(
                peer,
                TransactionRelayMessage::FilterChanged(outcome),
            )]
        }
        PeerMessage::HeadersServed(best_header_sent) => vec![PeerEvent::HeadersServed {
            peer,
            best_header_sent,
        }],
        PeerMessage::TransactionsRequested(entries) => {
            vec![relay_event(peer, TransactionRelayMessage::GetData(entries))]
        }
        PeerMessage::Decoded(other) => relay_message_of(other)
            .map(|relayed| relay_event(peer, relayed))
            .into_iter()
            .collect(),
    }
}

fn tell_of_an_added_address(gossiped: &GossipedAddress) {
    if let Some(endpoint) = PeerEndpoint::of_gossip(gossiped) {
        crate::log_debug!(LogCategory::AddrMan, "Added {endpoint} to new");
    }
}

fn relay_event(peer: PeerId, message: TransactionRelayMessage) -> PeerEvent {
    PeerEvent::TransactionRelay { peer, message }
}

fn events_of_not_found(peer: PeerId, entries: &InventoryList) -> Vec<PeerEvent> {
    let block_hashes = block_hashes_of(entries);
    let mut events = vec![PeerEvent::BlocksNotFound { peer, block_hashes }];
    let transactions = transaction_event(peer, entries, TransactionRelayMessage::NotFound);
    events.extend(transactions);
    events
}

/// The transaction entries of an inventory list, as a relay event, if any.
fn transaction_event(
    peer: PeerId,
    entries: &InventoryList,
    wrap: fn(Vec<InventoryEntry>) -> TransactionRelayMessage,
) -> Option<PeerEvent> {
    let transactions: Vec<InventoryEntry> = entries
        .entries()
        .iter()
        .filter(|entry| is_transaction_inventory(entry.kind))
        .copied()
        .collect();
    if transactions.is_empty() {
        return None;
    }
    Some(PeerEvent::TransactionRelay {
        peer,
        message: wrap(transactions),
    })
}

/// The relay message a decoded message is, if any: `feefilter`, and the types the `p2p` crate does
/// not decode, `tx`, `mempool` and the BIP37 filters, by their type name.
fn relay_message_of(message: NetworkMessage) -> Option<TransactionRelayMessage> {
    match message {
        NetworkMessage::FeeFilter(filter) => Some(TransactionRelayMessage::FeeFilter(
            filter.fee_rate_sats_per_kilo_vbyte,
        )),
        NetworkMessage::Unknown(frame) => match frame.command.as_text() {
            "tx" => Some(TransactionRelayMessage::Transaction(frame.payload)),
            "mempool" => Some(TransactionRelayMessage::MempoolRequest),
            "filterload" => Some(TransactionRelayMessage::BloomFilter(
                BloomFilterCommand::Load,
            )),
            "filteradd" => Some(TransactionRelayMessage::BloomFilter(
                BloomFilterCommand::Add,
            )),
            "filterclear" => Some(TransactionRelayMessage::BloomFilter(
                BloomFilterCommand::Clear,
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a message the `p2p` crate leaves undecoded is one of the services of this module's peers
/// rather than transaction relay: the BIP152 messages and `getaddr`.
fn is_service_command(command_text: &str) -> bool {
    matches!(
        command_text,
        COMPACT_BLOCK_COMMAND | BLOCK_TRANSACTIONS_COMMAND | GETADDR_COMMAND
    )
}

/// The event of a message the `p2p` crate leaves undecoded, by its type name: the BIP152 messages
/// as the peer's bytes, and `getaddr`.
fn event_of_unknown(peer: PeerId, command_text: &str, payload: Vec<u8>) -> Option<PeerEvent> {
    match command_text {
        COMPACT_BLOCK_COMMAND => Some(PeerEvent::CompactBlock { peer, payload }),
        BLOCK_TRANSACTIONS_COMMAND => Some(PeerEvent::BlockTransactions { peer, payload }),
        GETADDR_COMMAND => Some(PeerEvent::AddressesRequested { peer }),
        // `addr` and `addrv2` are taken by the link itself; anything else is chatter.
        _ => None,
    }
}

/// The blocks an inventory list names, in its order.
fn block_hashes_of(entries: &InventoryList) -> Vec<BlockHash> {
    let mut block_hashes = Vec::new();
    for entry in entries.entries() {
        if names_block(entry.kind) {
            block_hashes.push(BlockHash::from_hash(entry.hash));
        }
    }
    block_hashes
}

/// Whether an inventory entry names a block, with or without its witnesses.
fn names_block(kind: InventoryKind) -> bool {
    kind == InventoryKind::BLOCK || kind == InventoryKind::WITNESS_BLOCK
}

mod added_nodes;
mod address_fetches;
mod anchors;
mod announced_networks;
mod call_pace;
mod errands;
mod event_turns;
mod extra_peers;
mod fallen_line;
mod fixed_seed_turn;
mod named_redials;
mod newcomer;
mod opened_port;
mod operator;
mod peer_label;
mod pings;
mod places;
mod private_links;
mod receive_charge;
mod refused_threads;
mod seed_requery;
mod seed_turns;
#[cfg(test)]
mod tests;
mod thread_stop;
mod through_i2p;
mod through_tor;

/// The blocks a peer's `version` offered with their witnesses, once it is connected.
fn blocks_served_by(running: &RunningPeer) -> Option<ServedBlocks> {
    let handshake = running.handshake.as_ref()?;
    ServedBlocks::of_services(handshake.their_version.services)
}

fn offers_every_block(running: &RunningPeer) -> bool {
    blocks_served_by(running) == Some(ServedBlocks::Every)
}
