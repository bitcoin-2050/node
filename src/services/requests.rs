//! What the interfaces ask of the follower ([`crate::follow`]), which alone holds the UTXO set, the
//! storage and the peers.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate};
use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_p2p::message::{MessageFrame, ServiceFlags};
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, OutPoint};
use bitcoin2050_utxo_store::{Coin, CoinWalkSnapshot, OutPoint as SetOutPoint};

use crate::address::GossipedAddress;
use crate::address_book::AddressTableSizes;
use crate::address_book::by_hand::{HandAdmission, PlacedAddress, WantedTable};
use crate::address_relay::WantedAddresses;
use crate::as_map::NetworkNumber;
use crate::ban_list::{Ban, BannedNet};
use crate::clock::Instant;
use crate::dialer::Dialer;
use crate::going_on_alone::WAIT_BEFORE_BEGINNING_A_CHAIN;
use crate::last_blocks_check::LastBlocksCheck;
use crate::mining::proposal::{BlockCheckVerdict, BlockChecks, ChainCheck};
use crate::mining::{MiningError, MiningService};
use crate::old_blocks::fetches::{CheckedOldBlock, FetchOldBlock};
use crate::peer::TransportChoice;
use crate::peer_directions::NodeToDial;
use crate::peer_endpoint::{PeerEndpoint, ReachableNetworks};
use crate::peer_pool::{AtCapacity, PeerEvent, RequestedConnection};
use crate::receipt_check::{ReceivedCopy, decode_submitted_block};
use crate::services::event_queue::Deliveries;
use crate::snapshot_switch::SnapshotSwitch;
use crate::solution_relay::AnnouncedBlock;
use crate::traffic::{PeerTrafficCounts, TrafficTotals};
use crate::tx_relay::announcement::RelayPacing;
use crate::tx_relay::orphanage::AnnouncedOrphan;
use crate::upload_target::UploadStanding;

/// An unspent output, as `gettxout` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinRecord {
    /// Its value.
    pub amount_sats: u64,
    /// Its locking script.
    pub script_pubkey: Vec<u8>,
    /// The height of the block that created it.
    pub height: u32,
    /// Whether a coinbase created it.
    pub is_coinbase: bool,
}

/// What was looked for among the unspent coins, and the last block of the chain when it was: another
/// block may come between a question and its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtTip<Found> {
    /// The height of that block.
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    pub found: Found,
}

impl<Found> AtTip<Found> {
    /// The same block, with what `change` makes of what was found.
    #[must_use]
    pub fn map<Changed>(self, change: impl FnOnce(Found) -> Changed) -> AtTip<Changed> {
        AtTip {
            height: self.height,
            block_hash: self.block_hash,
            found: change(self.found),
        }
    }
}

/// The UTXO set's statistics at the tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinSetStatistics {
    /// The tip's height.
    pub height: u32,
    /// The tip's hash.
    pub best_block: BlockHash,
    /// Transactions with at least one unspent output (`nTransactions`).
    pub transaction_count: u64,
    /// Unspent outputs.
    pub output_count: u64,
    /// The database-independent size estimate.
    pub bogo_size: u64,
    /// Their total value (`total_amount`).
    pub total_amount_sats: u64,
    /// The digest asked for.
    pub digest: CoinSetDigest,
}

/// What the follower hands `gettxoutsetinfo`: a snapshot of the state at its tip, which the caller
/// walks and hashes on its own thread while blocks keep connecting.
#[derive(Debug)]
pub enum CoinSetSource {
    /// The state's coins at the tip, to walk.
    Snapshot(CoinSetSnapshot),
    /// The statistics, computed.
    Statistics(CoinSetStatistics),
}

/// The state's coins as written at a tip ([`CoinWalkSnapshot`]), and the block they stand on, read
/// from the snapshot itself.
#[derive(Debug)]
pub struct CoinSetSnapshot {
    pub coins: CoinWalkSnapshot,
    /// The height of the block the coins stand on.
    pub height: u32,
    /// The hash of that block.
    pub best_block: BlockHash,
}

/// The coins at the tip, whole.
#[derive(Debug)]
pub enum CoinsAtTip {
    /// Those of a state on disk.
    Written(CoinSetSnapshot),
    /// A copy of those of a state held in memory, the small one of a test chain, in no order.
    Copied {
        height: u32,
        best_block: BlockHash,
        coins: Vec<(SetOutPoint, Coin)>,
    },
}

/// What the follower hands `scantxoutset`: the set at its tip, to look through on the caller's own
/// thread, or what it found itself in a set held in memory.
#[derive(Debug)]
pub enum CoinSearch {
    Snapshot(CoinSetSnapshot),
    Found(FoundCoins),
}

/// The coins of some scripts, looked for in the whole set at a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundCoins {
    /// The height of the block the coins stand on.
    pub height: u32,
    /// The hash of that block.
    pub best_block: BlockHash,
    /// How many coins were looked at.
    pub walked_count: u64,
    /// Those found, by transaction and output.
    pub coins: Vec<(SetOutPoint, Coin)>,
}

/// Several unspent coins to look for at once.
#[derive(Debug)]
pub enum CoinLookup {
    /// Those at these outpoints.
    Several {
        outpoints: Vec<OutPoint>,
        /// Each coin, if unspent, in the order of the outpoints.
        reply: Sender<Vec<Option<CoinRecord>>>,
    },
    /// The same, with the block they were looked for at.
    SeveralAtTip {
        outpoints: Vec<OutPoint>,
        /// Nothing before the chain has a block.
        reply: Sender<Option<AtTip<Vec<Option<CoinRecord>>>>>,
    },
    /// Those of these output scripts, in the whole set (`scantxoutset`).
    OfScripts {
        scripts: Arc<HashSet<Vec<u8>>>,
        reply: Sender<Result<CoinSearch, CoinSetUnavailable>>,
    },
}

/// What is asked of the follower about a block the node deleted.
#[derive(Debug)]
pub enum OldBlockRequest {
    /// To ask a peer for it.
    Wanted(FetchOldBlock),
    /// To take the verdict on a copy, looked at on a thread of its own.
    Checked(CheckedOldBlock),
}

/// The digest `gettxoutsetinfo` computes, one per call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinSetHashType {
    /// `hash_serialized_3`, the default.
    Serialized,
    /// `muhash`.
    MuHash,
    /// `none`: the counts only.
    None,
}

/// The set's digest, of the type asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoinSetDigest {
    /// `hash_serialized_3`: SHA-256d of the serialized coins, by outpoint.
    Serialized([u8; 32]),
    /// `muhash`: `MuHash3072` of the serialized coins.
    MuHash([u8; 32]),
    /// No digest asked for.
    None,
}

/// The reason given for a block refused without a rule to name.
pub const GENERIC_REJECTION: &str = "rejected";

/// The follower's verdict on a submitted block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitVerdict {
    /// Connected: `null`.
    Accepted,
    /// Every rule holds, and another chain is followed all the same, one that follows this block having broken a
    /// rule: `null` too, which says that the block is good.
    GoodBesideTheChain,
    /// Already known and valid: `duplicate`.
    Duplicate,
    /// Already known invalid: `duplicate-invalid`.
    DuplicateInvalid,
    /// Valid so far, held off the best chain, never connected: `inconclusive`.
    Inconclusive,
    /// Refused, with the reason (`prev-blk-not-found`, `bad-txnmrklroot`, `high-hash`,
    /// `bad-cb-amount`…).
    Rejected { reason: String },
}

impl SubmitVerdict {
    /// Refused for `reason`.
    #[must_use]
    pub fn rejected_for(reason: &str) -> SubmitVerdict {
        SubmitVerdict::Rejected {
            reason: reason.to_owned(),
        }
    }
}

impl fmt::Display for SubmitVerdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SubmitVerdict::Accepted => formatter.write_str("accepted"),
            SubmitVerdict::GoodBesideTheChain => formatter.write_str("good, beside the chain"),
            SubmitVerdict::Duplicate => formatter.write_str("duplicate"),
            SubmitVerdict::DuplicateInvalid => formatter.write_str("duplicate-invalid"),
            SubmitVerdict::Inconclusive => formatter.write_str("inconclusive"),
            SubmitVerdict::Rejected { reason } => {
                write!(formatter, "{reason}")
            }
        }
    }
}

/// A connected peer, as `getpeerinfo` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSummary {
    /// The peer's number in this session.
    pub peer_number: u64,
    pub address: PeerEndpoint,
    /// The name it was dialled by, if it was not by its address.
    pub dialled_name: Option<String>,
    /// Its `version` message's protocol version.
    pub protocol_version: i32,
    pub user_agent: String,
    /// The services it offers.
    pub services: u64,
    /// Whether it asked for transaction relay (`relaytxes`).
    pub relays_transactions: bool,
    /// The last block it announced, if any.
    pub last_announced_block: Option<BlockHash>,
    /// The last header the node sent it, if any.
    pub last_header_sent: Option<BlockHash>,
    /// Whether it opened the connection (`inbound`).
    pub is_inbound: bool,
    /// The name of the connection's type.
    pub connection_type: &'static str,
    /// The name of the transport (`transport_protocol_type`): `v1` or `v2`.
    pub transport_protocol_type: &'static str,
    /// The BIP324 session identifier in hexadecimal, empty for a v1 connection.
    pub session_id: String,
    /// The bytes its connection exchanged (`bytesrecv`, `bytessent` and their split by message
    /// type), the last times they went each way, the socket's local address, the ping waiting, the
    /// addresses it gossiped.
    pub traffic: PeerTrafficCounts,
    /// The address it says it reached us at (`addrlocal`).
    pub seen_as: Option<SocketAddr>,
    /// When its connection opened, in seconds since 1970 (`conntime`).
    pub connected_at_seconds: u64,
    /// Its `version`'s clock less ours when the connection opened (`timeoffset`).
    pub time_offset_seconds: i64,
    /// When it last sent us a block we had not, in seconds since 1970 (`last_block`).
    pub last_block_seconds: u64,
    /// When it last sent a transaction the mempool took, in seconds since 1970, 0 before.
    pub last_transaction_seconds: u64,
    /// Its last and its lowest `ping` round trips (`pingtime`, `minping`).
    pub last_ping: Option<Duration>,
    /// Its lowest `ping` round trip.
    pub min_ping: Option<Duration>,
    /// Its roles in block and address relay.
    pub roles: PeerRelayRoles,
    /// What the transaction relay keeps of it, when the relay runs.
    pub relay: RelayPeerFacts,
    /// The heights of the blocks asked of it and not received yet, in the order they were asked.
    pub in_flight_heights: Vec<u32>,
    /// The height up to which the work of its headers is counted, before any of them is kept.
    pub counted_headers_height: Option<u32>,
    /// The network of the Internet that announces its address, when the operator gave a map of them.
    pub announced_by: Option<NetworkNumber>,
}

/// A peer's roles in block and address relay, as `getpeerinfo` shows them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerRelayRoles {
    /// Whether we asked it to push new blocks as compact blocks (`bip152_hb_to`).
    pub is_high_bandwidth_to: bool,
    /// Whether it asked us to push new blocks as compact blocks (`bip152_hb_from`).
    pub is_high_bandwidth_from: bool,
    /// Whether it takes part in address relay (`addr_relay_enabled`).
    pub is_address_relay_enabled: bool,
    /// Since when it has had us as a high-bandwidth compact block relay, in seconds since 1970
    /// (`getcompactrelayinfo`).
    pub high_bandwidth_from_since_seconds: Option<u64>,
    /// Since when we have had it as one, in seconds since 1970.
    pub high_bandwidth_to_since_seconds: Option<u64>,
}

/// What the transaction relay keeps of a peer: the starting values when the relay does not run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayPeerFacts {
    /// The mempool sequence when the last `inv` left (`last_inv_sequence`).
    pub last_inventory_sequence: u64,
    /// Transactions waiting to be announced to it (`inv_to_send`).
    pub inventory_to_send: u64,
    /// Its fee filter, satoshis per 1,000 virtual bytes (`minfeefilter`).
    pub fee_filter_sats_per_kilo_vbyte: i64,
}

/// Sends `answer` to the caller of a request; a caller gone before its answer needs none.
pub(crate) fn answer_caller<Answer>(reply: &Sender<Answer>, answer: Answer) {
    reply.send(answer).ok();
}

/// How the node stands towards each network, as `getnetworkinfo` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkReach {
    /// Whether the network is on (`setnetworkactive`).
    pub is_active: bool,
    /// The networks the node picks its peers on.
    pub reachable: ReachableNetworks,
    /// The proxies that lead to them.
    pub dialer: Dialer,
    /// What tells the map of the networks of the Internet from another, when there is one.
    pub map_version: Option<String>,
    /// The addresses the node knows as its own.
    pub local_addresses: Vec<LocalAddressInfo>,
}

/// An address of the node's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalAddressInfo {
    pub endpoint: PeerEndpoint,
    /// How sure the node is of it: the higher, the more.
    pub score: u32,
}

/// A node `addnode add` named, as `getaddednodeinfo` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedNodeInfo {
    /// The node as the caller wrote it.
    pub text: String,
    /// The peer it is connected to, if it is.
    pub connection: Option<AddedNodeConnection>,
}

/// The connection to an added node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddedNodeConnection {
    /// Where the peer is; unspecified when only a proxy knows it.
    pub address: PeerEndpoint,
    /// Whether the peer opened it.
    pub is_inbound: bool,
}

/// Why `gettxoutsetinfo` got no statistics: the reason, written for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSetUnavailable {
    /// What stopped the walk of the set.
    pub reason: String,
}

/// `addnode`'s command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddNodeCommand {
    /// `add`: keep connecting to it.
    Add,
    /// `remove`: forget it.
    Remove,
    /// `onetry`: one attempt.
    OneTry,
}

/// Why `addnode` or `disconnectnode` could not be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCommandRefusal {
    /// `add` of a node already added.
    AlreadyAdded,
    /// `remove` of a node never added.
    NotAdded,
    /// No connected peer has that address or number.
    NotConnected,
}

/// Who `disconnectnode` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisconnectTarget {
    /// The peer at this address, that was not dialled by its name.
    Address(PeerEndpoint),
    /// The peer dialled by this name.
    Name(String),
    PeerNumber(u64),
}

/// What the operator changes of the peers, each with the channel of its answer.
#[derive(Debug)]
pub enum PeerControl {
    /// `ping`: every peer is sent one.
    PingEveryPeer { reply: Sender<()> },
    /// `setban add`.
    Ban {
        net: BannedNet,
        ban: Ban,
        /// Whether it is banned from now on: `false` when it was already.
        reply: Sender<bool>,
    },
    /// `setban remove`.
    Unban {
        net: BannedNet,
        /// Whether it was banned.
        reply: Sender<bool>,
    },
    /// `clearbanned`.
    ClearBans { reply: Sender<()> },
    /// `listbanned`.
    Bans {
        reply: Sender<Vec<(BannedNet, Ban)>>,
    },
    /// `setnetworkactive`.
    SetNetworkActive {
        is_active: bool,
        /// Whether it is.
        reply: Sender<bool>,
    },
    /// `addpeeraddress`: an address for the book.
    AddAddress {
        address: PeerEndpoint,
        table: WantedTable,
        reply: Sender<HandAdmission>,
    },
    /// `getrawaddrman`: the whole book.
    Addresses { reply: Sender<Vec<PlacedAddress>> },
    /// `getnettotals`: how much may still be sent today.
    UploadStanding { reply: Sender<UploadStanding> },
    /// `sendmsgtopeer`: `message`, as it is, to the peer of this number.
    SendMessage {
        peer_number: u64,
        message: MessageFrame,
        /// Whether there is such a peer.
        reply: Sender<bool>,
    },
}

/// What a command asks of what the follower alone holds.
#[derive(Debug)]
pub enum FollowerQuestion {
    /// `dumptxoutset`: the coins at the tip, to go through on the caller's own thread.
    Coins {
        reply: Sender<Result<CoinsAtTip, CoinSetUnavailable>>,
    },
    /// `getorphantxs`: the transactions whose parents are missing.
    Orphans { reply: Sender<Vec<AnnouncedOrphan>> },
    /// `syncwithvalidationinterfacequeue`: what was told so far, for the caller to wait on; `None`
    /// when nobody is told anything.
    Deliveries { reply: Sender<Option<Deliveries>> },
    /// The headers off the active chain told to the interfaces as they are now: they are told from time to time
    /// otherwise.
    HeadersPublished { reply: Sender<()> },
    /// `verifychain`: the last blocks checked again; whether they hold.
    VerifyChain {
        check: LastBlocksCheck,
        reply: Sender<bool>,
    },
}

/// One request to the follower, with the channel of its answer.
#[derive(Debug)]
pub enum LocalRequest {
    /// `submitblock`: validate and connect a block given whole ([`LocalRequests::submit_block`]).
    SubmitBlock {
        copy: ReceivedCopy,
        /// What the peers were told of it before, if they were.
        announced: Option<AnnouncedBlock>,
        /// The verdict.
        reply: Sender<SubmitVerdict>,
    },
    /// An order about the chain itself.
    Chain(ChainCommand),
    /// What a command asks the follower alone.
    Question(FollowerQuestion),
    /// `gettxout`: the unspent coin at an outpoint, in the set at the tip.
    Coin {
        outpoint: OutPoint,
        /// The coin, if unspent; nothing before the chain has a block.
        reply: Sender<Option<AtTip<Option<CoinRecord>>>>,
    },
    /// The coins at several outpoints, or of some scripts.
    CoinLookup(CoinLookup),
    /// A block the node deleted ([`crate::old_blocks`]).
    OldBlock(OldBlockRequest),
    /// `gettxoutsetinfo`: the set to walk, as a snapshot at the tip the caller walks itself, or the
    /// statistics of a set held in memory.
    CoinSetStatistics {
        /// The digest to compute.
        hash_type: CoinSetHashType,
        /// The set's snapshot or statistics, or why the set could not be read.
        reply: Sender<Result<CoinSetSource, CoinSetUnavailable>>,
    },
    /// `getpeerinfo`, `getconnectioncount`: the connected peers.
    Peers {
        /// The peers.
        reply: Sender<Vec<PeerSummary>>,
    },
    /// `getaddednodeinfo`: the nodes `addnode add` named, and their connections.
    AddedNodes {
        /// The added nodes, in the order they were added.
        reply: Sender<Vec<AddedNodeInfo>>,
    },
    /// `getnetworkinfo`'s `tx_send_rate` and `inv_buckets`: the announcement pacing.
    RelayPacing {
        /// The pacing now.
        reply: Sender<RelayPacing>,
    },
    /// `getnettotals`: the bytes every connection exchanged so far.
    NetTotals {
        /// The totals.
        reply: Sender<TrafficTotals>,
    },
    /// `getnetworkinfo`'s `localservices`: the services the node offers its peers.
    LocalServices {
        /// The services.
        reply: Sender<ServiceFlags>,
    },
    /// `getaddrmaninfo`: the address book's tables, by network.
    AddressTableSizes {
        /// The sizes.
        reply: Sender<AddressTableSizes>,
    },
    /// `getnetworkinfo`'s networks and local addresses.
    NetworkReach {
        /// How the node stands towards each network.
        reply: Sender<NetworkReach>,
    },
    /// `getnodeaddresses`: the addresses of the book, those not worth telling left out.
    NodeAddresses {
        /// How many, and on which network.
        wanted: WantedAddresses,
        /// The addresses, drawn in a random order.
        reply: Sender<Vec<GossipedAddress>>,
    },
    /// `addnode`.
    AddNode {
        /// The node as the caller wrote it.
        text: String,
        /// The node, read from `text`.
        node: NodeToDial,
        /// What to do.
        command: AddNodeCommand,
        /// The transport to call it in first; without one, that of any node that the operator names.
        transport: Option<TransportChoice>,
        /// Done, or why not.
        reply: Sender<Result<(), PeerCommandRefusal>>,
    },
    /// `disconnectnode`.
    DisconnectNode {
        /// The peer.
        target: DisconnectTarget,
        /// Done, or why not.
        reply: Sender<Result<(), PeerCommandRefusal>>,
    },
    /// `ping`, `setban`, `listbanned`, `clearbanned` and `setnetworkactive`.
    PeerControl(PeerControl),
    /// `addconnection`, on regtest.
    AddConnection {
        /// The address to dial.
        address: PeerEndpoint,
        /// The kind of the connection.
        requested: RequestedConnection,
        /// The transport to speak.
        transport: TransportChoice,
        /// Opened, or no place for it.
        reply: Sender<Result<(), AtCapacity>>,
    },
    /// `pruneblockchain`: the block files up to `height` pruned, the state written first.
    PruneBlockchain {
        /// The highest height the caller asks to prune, already a height (not a time).
        height: u32,
        /// The height of the last block pruned, or why not.
        reply: Sender<Result<Option<u32>, PruneRefusal>>,
    },
    /// `getblocktemplate`: make the template on the tip, on the node's own coins and mempool,
    /// unless the one kept is still fresh ([`crate::mining`]).
    BlockTemplate {
        /// The clock's time.
        now: UnixTimeSeconds,
        /// Done, or why no template.
        reply: Sender<Result<(), MiningError>>,
    },
    /// `getblocktemplate` in `proposal` mode: judge a block on the tip without its proof of work.
    BlockProposal {
        /// The block proposed.
        block: Block,
        /// The clock's time.
        now: UnixTimeSeconds,
        /// What the chain says of it: the scripts are for the caller.
        reply: Sender<ChainCheck>,
    },
    /// The IPC interface's `createNewBlock`: a new template on the tip with the client's options,
    /// never the one kept for `getblocktemplate` ([`crate::ipc`]).
    IpcBlockTemplate {
        /// The clock's time.
        now: UnixTimeSeconds,
        /// The client's options, checked.
        options: AssemblerOptions,
        /// The template, or why none.
        reply: Sender<Result<BlockTemplate, MiningError>>,
    },
    /// The IPC interface's `checkBlock`: a block judged on the tip with the
    /// client's checks.
    IpcBlockCheck {
        block: Block,
        /// The optional checks to make.
        checks: BlockChecks,
        /// The clock's time.
        now: UnixTimeSeconds,
        /// What the chain says of it: the scripts are for the caller.
        reply: Sender<ChainCheck>,
    },
    /// A request of the template path waits on the follower's lane ([`TemplateLane`]): this wakes
    /// the loop when it waits for events.
    TemplateRequestWaiting,
    /// A request waits on the mempool's own channel (`sendrawtransaction`, `testmempoolaccept`,
    /// `submitpackage`, [`crate::mempool::service::MempoolClient`]).
    MempoolRequestWaiting,
    /// The clock was moved by hand (`setmocktime`): a delay may be over.
    ClockMoved,
    /// `loadtxoutset`: end this session as a stop would, for the program to start another on the snapshot ([`crate::snapshot_switch`]).
    LeaveForASnapshot,
    /// `stop`: shut down as at the end of the run.
    Stop,
}

/// What the operator asks of the chain, with the channel of the answer.
#[derive(Debug)]
pub struct ChainCommand {
    pub order: ChainOrder,
    /// Answered once the best chain is active again.
    pub reply: Sender<Result<(), ChainRefusal>>,
}

/// What is asked of the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainOrder {
    /// `submitheader`: a header that may lead to a better chain.
    SubmitHeader(BlockHeader),
    /// `invalidateblock`: this block and all that follows it are refused.
    Invalidate(BlockHash),
    /// `reconsiderblock`: nothing is held any more against this block, those before and those after.
    Reconsider(BlockHash),
    /// `preciousblock`: this block comes before the others of as much work.
    Prefer(BlockHash),
}

/// Why an order about the chain is not obeyed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainRefusal {
    /// The node knows no such block.
    UnknownBlock,
    /// A header whose parent the node does not know.
    UnknownParent { parent_hash: BlockHash },
    /// A header that breaks a rule.
    Header { reason: String },
    /// The block at `height` was pruned, or its undo data was: the chain cannot go back past it.
    NotOnTheDisk { height: u32 },
    /// The order cannot be written: the next start would forget it.
    NotKept(String),
}

/// Why `pruneblockchain` pruned nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PruneRefusal {
    /// The node keeps every block.
    NotPruneMode,
    /// The chain is so short that no block of it may go.
    ChainTooShort,
    /// The height asked for is above the last block.
    BeyondTip,
    /// The state or the files could not be written: the reason, for the node's log.
    Failed(String),
}

/// Why a request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFailure {
    /// The follower has not started: the node is in its initial sync.
    WarmingUp,
    /// The follower has stopped.
    ShutDown,
}

impl fmt::Display for RequestFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestFailure::WarmingUp => formatter.write_str("it is still in its initial sync"),
            RequestFailure::ShutDown => formatter.write_str("it has stopped following the chain"),
        }
    }
}

impl std::error::Error for RequestFailure {}

/// How long after the start of its sync a node is waited for: twice what it gives to others to answer before it begins its
/// chain alone.
const LONGEST_START: Duration = WAIT_BEFORE_BEGINNING_A_CHAIN.saturating_mul(2);
/// The same for a block given to the node: one that was found is not lost because the node takes, after a restart, those
/// made meanwhile.
const LONGEST_CATCH_UP: Duration = Duration::from_mins(10);
/// How long a question about the coins waits between two steps of the first download, which leave
/// nobody to answer it for a moment.
const LONGEST_STEP: Duration = Duration::from_secs(2);
const TIME_BETWEEN_LOOKS: Duration = Duration::from_millis(20);

/// Who takes the requests: the sync's loops during the initial download, which answer only those
/// about the peers, or the follower, which answers them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestTaker {
    /// The initial sync ([`crate::services::sync_publication`]).
    InitialSync,
    Follower,
}

impl LocalRequest {
    /// Whether the initial sync answers it: the requests about the peers, what was told to those who listen, which is
    /// nothing yet, and the stop; the others need the state, the mempool or the follower's chain.
    #[must_use]
    pub fn is_answered_during_initial_sync(&self) -> bool {
        match self {
            LocalRequest::Peers { .. }
            | LocalRequest::NetTotals { .. }
            | LocalRequest::RelayPacing { .. }
            | LocalRequest::AddedNodes { .. }
            | LocalRequest::LocalServices { .. }
            | LocalRequest::AddressTableSizes { .. }
            | LocalRequest::NetworkReach { .. }
            | LocalRequest::NodeAddresses { .. }
            | LocalRequest::AddNode { .. }
            | LocalRequest::AddConnection { .. }
            | LocalRequest::PeerControl(_)
            | LocalRequest::DisconnectNode { .. }
            | LocalRequest::Question(
                FollowerQuestion::Deliveries { .. } | FollowerQuestion::Orphans { .. },
            )
            | LocalRequest::ClockMoved
            | LocalRequest::LeaveForASnapshot
            | LocalRequest::Stop => true,
            LocalRequest::SubmitBlock { .. }
            | LocalRequest::Chain(_)
            | LocalRequest::Question(_)
            | LocalRequest::Coin { .. }
            | LocalRequest::CoinLookup(_)
            | LocalRequest::OldBlock(_)
            | LocalRequest::CoinSetStatistics { .. }
            | LocalRequest::PruneBlockchain { .. }
            | LocalRequest::BlockTemplate { .. }
            | LocalRequest::BlockProposal { .. }
            | LocalRequest::IpcBlockTemplate { .. }
            | LocalRequest::IpcBlockCheck { .. }
            | LocalRequest::TemplateRequestWaiting
            | LocalRequest::MempoolRequestWaiting => false,
        }
    }

    /// Whether it asks about the coins: the initial sync answers it while it validates blocks
    /// ([`CoinsLane`]).
    fn is_about_the_coins(&self) -> bool {
        matches!(
            self,
            LocalRequest::Coin { .. }
                | LocalRequest::CoinLookup(_)
                | LocalRequest::CoinSetStatistics { .. }
        )
    }

    /// How long after the start of the sync it waits for the follower.
    fn longest_wait(&self) -> Duration {
        if self.is_answered_during_initial_sync() {
            return Duration::ZERO;
        }
        if self.parent_of_its_block().is_some() {
            return LONGEST_CATCH_UP;
        }
        LONGEST_START
    }

    /// The block under the one that it gives the node to judge, if it gives one.
    fn parent_of_its_block(&self) -> Option<BlockHash> {
        let LocalRequest::SubmitBlock { copy, .. } = self else {
            return None;
        };
        Some(copy.decoded.block().header.previous_block_hash)
    }

    /// Whether it belongs to the template path, which the follower serves from its lane
    /// ([`TemplateLane`]) as soon as it can.
    #[must_use]
    pub fn is_on_template_path(&self) -> bool {
        match self {
            LocalRequest::BlockTemplate { .. }
            | LocalRequest::BlockProposal { .. }
            | LocalRequest::IpcBlockTemplate { .. }
            | LocalRequest::IpcBlockCheck { .. } => true,
            LocalRequest::AddressTableSizes { .. }
            | LocalRequest::NetworkReach { .. }
            | LocalRequest::NodeAddresses { .. }
            | LocalRequest::SubmitBlock { .. }
            | LocalRequest::Chain(_)
            | LocalRequest::Question(_)
            | LocalRequest::Coin { .. }
            | LocalRequest::CoinLookup(_)
            | LocalRequest::OldBlock(_)
            | LocalRequest::CoinSetStatistics { .. }
            | LocalRequest::Peers { .. }
            | LocalRequest::NetTotals { .. }
            | LocalRequest::RelayPacing { .. }
            | LocalRequest::AddedNodes { .. }
            | LocalRequest::LocalServices { .. }
            | LocalRequest::AddNode { .. }
            | LocalRequest::DisconnectNode { .. }
            | LocalRequest::PeerControl(_)
            | LocalRequest::AddConnection { .. }
            | LocalRequest::PruneBlockchain { .. }
            | LocalRequest::TemplateRequestWaiting
            | LocalRequest::MempoolRequestWaiting
            | LocalRequest::ClockMoved
            | LocalRequest::LeaveForASnapshot
            | LocalRequest::Stop => false,
        }
    }
}

/// The follower's side of the template lane: the requests of the template path, in the order they
/// were asked, which the follower takes between two pieces of its own work.
#[derive(Debug)]
pub struct TemplateLane {
    waiting: Receiver<LaneRequest>,
}

/// A request on the template lane, and when the interface put it there.
#[derive(Debug)]
pub struct LaneRequest {
    pub request: LocalRequest,
    /// When it entered the lane: what the template's `bench` line times its wait from.
    pub asked_at: Instant,
}

impl TemplateLane {
    /// The oldest request waiting on the lane, if any.
    #[must_use]
    pub fn next_waiting(&self) -> Option<LocalRequest> {
        self.next_waiting_timed()
            .map(|lane_request| lane_request.request)
    }

    /// The oldest request waiting on the lane, with when it was asked, if any.
    #[must_use]
    pub fn next_waiting_timed(&self) -> Option<LaneRequest> {
        // Empty, or no interface sending any more once the follower is detached: either way nothing
        // waits.
        self.waiting.try_recv().ok()
    }
}

/// The initial sync's side of the questions about the coins, which it answers between two batches
/// of blocks and while it waits for blocks, with the coins as they stand then.
#[derive(Debug)]
pub struct CoinsLane {
    waiting: Receiver<LocalRequest>,
    requests: LocalRequests,
}

impl CoinsLane {
    /// The oldest question waiting, if any.
    #[must_use]
    pub fn next_waiting(&self) -> Option<LocalRequest> {
        self.waiting.try_recv().ok()
    }

    /// The next question, awaited; `None` once the lane is closed and none is left.
    #[must_use]
    pub fn wait_for_one(&self) -> Option<LocalRequest> {
        self.waiting.recv().ok()
    }

    /// No question comes from now on. Those that wait are still to be taken.
    pub fn close(&self) {
        self.requests.close_coins_lane();
    }
}

impl Drop for CoinsLane {
    fn drop(&mut self) {
        self.close();
    }
}

/// Whoever takes the requests now: its events channel, who it is, and the sending side of its
/// lanes when it has them.
#[derive(Debug)]
struct Taker {
    events: Sender<PeerEvent>,
    role: RequestTaker,
    since: Instant,
    template_lane: Option<Sender<LaneRequest>>,
    coins_lane: Option<Sender<LocalRequest>>,
}

impl Taker {
    fn is_the_follower(&self) -> bool {
        self.role == RequestTaker::Follower
    }

    fn takes_the_coins(&self) -> bool {
        self.is_the_follower() || self.coins_lane.is_some()
    }
}

/// The taker attached, if any.
type AttachedTaker = Option<Taker>;

/// The way to the follower, shared by every interface thread; empty until the sync or the follower
/// starts and after it stops.
#[derive(Debug, Clone, Default)]
pub struct LocalRequests {
    sender: Arc<Mutex<AttachedTaker>>,
    /// Whether the node was asked to stop: for a thread that waits and takes no request.
    is_stop_asked: Arc<AtomicBool>,
    /// The blocks given to the node that wait for the follower: the block under each.
    waiting_blocks: Arc<Mutex<Vec<BlockHash>>>,
    /// Those who ask for work and wait for the follower.
    work_asked: Arc<AtomicUsize>,
    /// Whether the node starts alone as soon as somebody asks it for work.
    is_started_by_work: Arc<AtomicBool>,
    snapshot_switch: SnapshotSwitch,
}

/// Somebody who asks for work and waits for the follower, for as long as this is held.
struct WorkAsked<'requests>(&'requests AtomicUsize);

impl WorkAsked<'_> {
    fn counted_in(work_asked: &AtomicUsize) -> WorkAsked<'_> {
        work_asked.fetch_add(1, Ordering::AcqRel);
        WorkAsked(work_asked)
    }
}

impl Drop for WorkAsked<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The node starts alone as soon as somebody asks it for work, for as long as this is held.
pub(crate) struct StartedByWork<'requests>(&'requests AtomicBool);

impl Drop for StartedByWork<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A block given to the node that waits for the follower, for as long as this is held.
struct WaitingBlock<'requests> {
    waiting_blocks: &'requests Mutex<Vec<BlockHash>>,
    parent: BlockHash,
}

impl WaitingBlock<'_> {
    fn built_on(parent: BlockHash, waiting_blocks: &Mutex<Vec<BlockHash>>) -> WaitingBlock<'_> {
        lock_waiting(waiting_blocks).push(parent);
        WaitingBlock {
            waiting_blocks,
            parent,
        }
    }
}

impl Drop for WaitingBlock<'_> {
    fn drop(&mut self) {
        let mut parents = lock_waiting(self.waiting_blocks);
        if let Some(position) = parents.iter().position(|parent| *parent == self.parent) {
            parents.swap_remove(position);
        }
    }
}

fn lock_waiting(waiting_blocks: &Mutex<Vec<BlockHash>>) -> MutexGuard<'_, Vec<BlockHash>> {
    // A thread that panicked while holding it left a whole list.
    waiting_blocks
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

impl LocalRequests {
    /// No follower yet.
    #[must_use]
    pub fn new() -> LocalRequests {
        LocalRequests::default()
    }

    /// The follower takes requests from now on, every one through the peers' event channel.
    pub fn attach(&self, events: Sender<PeerEvent>) {
        self.give_to(Taker {
            events,
            role: RequestTaker::Follower,
            since: Instant::now(),
            template_lane: None,
            coins_lane: None,
        });
    }

    /// `taker` takes the requests from now on, and first a stop that was asked while nobody did.
    fn give_to(&self, taker: Taker) {
        let mut attached = self.lock();
        if self.is_stop_asked() {
            let stop = PeerEvent::Local(Box::new(LocalRequest::Stop));
            // One that is gone already has no need of it.
            taker.events.send(stop).ok();
        }
        *attached = Some(taker);
        drop(attached);
        self.snapshot_switch.tell_requests_are_taken();
    }

    /// The follower takes requests from now on.
    #[must_use]
    pub fn attach_with_template_lane(&self, events: Sender<PeerEvent>) -> TemplateLane {
        let (lane_sender, lane_receiver) = mpsc::channel();
        self.give_to(Taker {
            events,
            role: RequestTaker::Follower,
            since: Instant::now(),
            template_lane: Some(lane_sender),
            coins_lane: None,
        });
        TemplateLane {
            waiting: lane_receiver,
        }
    }

    /// The initial sync takes the requests about the peers from now on, through its peers' event
    /// channel; the others are refused as in warm-up.
    pub fn attach_during_initial_sync(&self, events: Sender<PeerEvent>) {
        self.give_to(Taker {
            events,
            role: RequestTaker::InitialSync,
            since: Instant::now(),
            template_lane: None,
            coins_lane: None,
        });
    }

    /// The initial sync takes the questions about the coins too, until what it gets here is closed;
    /// `None` when another takes the requests.
    #[must_use]
    pub fn open_coins_lane(&self) -> Option<CoinsLane> {
        let (lane_sender, lane_receiver) = mpsc::channel();
        let mut attached = self.lock();
        let taker = attached
            .as_mut()
            .filter(|taker| taker.role == RequestTaker::InitialSync)?;
        taker.coins_lane = Some(lane_sender);
        Some(CoinsLane {
            waiting: lane_receiver,
            requests: self.clone(),
        })
    }

    /// No question about the coins comes to the initial sync from now on.
    pub fn close_coins_lane(&self) {
        if let Some(taker) = self.lock().as_mut() {
            taker.coins_lane = None;
        }
    }

    /// The follower takes no request any more.
    pub fn detach(&self) {
        *self.lock() = None;
    }

    /// Whether the follower takes requests.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.lock().is_some()
    }

    /// Whether the follower takes them, and so every request.
    #[must_use]
    pub fn is_following(&self) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|taker| taker.role == RequestTaker::Follower)
    }

    /// Sends the request `make` builds around its answer channel, and waits for the answer. A node that has just started is
    /// waited for: it answers in a moment what it would refuse now.
    ///
    /// # Errors
    ///
    /// [`RequestFailure`]: no follower, or a follower that stopped before answering.
    pub fn ask<Answer>(
        &self,
        make: impl FnOnce(Sender<Answer>) -> LocalRequest,
    ) -> Result<Answer, RequestFailure> {
        let (reply, answer) = mpsc::channel();
        let request = make(reply);
        {
            let parent = request.parent_of_its_block();
            let _waiting =
                parent.map(|parent| WaitingBlock::built_on(parent, &self.waiting_blocks));
            if request.is_about_the_coins() {
                self.wait_for_the_coins()?;
            } else {
                self.wait_for_the_follower(request.longest_wait())?;
            }
        }
        self.send_for(request, &answer)
    }

    /// The verdict on a block: what the chain says of it, asked by the request `make` builds, then its scripts, run here with
    /// what `mining` knows of them.
    ///
    /// # Errors
    ///
    /// Those of [`LocalRequests::ask`].
    pub fn judge_block(
        &self,
        mining: Option<&MiningService>,
        make: impl FnOnce(Sender<ChainCheck>) -> LocalRequest,
    ) -> Result<BlockCheckVerdict, RequestFailure> {
        let check = self.ask(make)?;
        Ok(match (mining, check) {
            (Some(mining), check) => mining.judge_the_rest(check),
            (None, ChainCheck::Judged(verdict)) => verdict,
            (None, ChainCheck::ScriptsLeft { .. }) => {
                BlockCheckVerdict::not_judged("the node serves no mining".to_owned())
            }
        })
    }

    /// Gives the follower the block that `block_bytes` start with, decoded on the thread of the caller: the one
    /// that follows the chain has other blocks and the miners to serve. Bytes that are no block are refused at once.
    ///
    /// # Errors
    ///
    /// Those of [`LocalRequests::ask`].
    pub fn submit_block(&self, block_bytes: Vec<u8>) -> Result<SubmitVerdict, RequestFailure> {
        match decode_submitted_block(block_bytes) {
            Ok(copy) => self.submit_copy(copy),
            Err(_undecodable) => Ok(SubmitVerdict::rejected_for(GENERIC_REJECTION)),
        }
    }

    /// [`LocalRequests::submit_block`], for a block decoded already.
    ///
    /// # Errors
    ///
    /// Those of [`LocalRequests::ask`].
    pub fn submit_copy(&self, copy: ReceivedCopy) -> Result<SubmitVerdict, RequestFailure> {
        self.ask(|reply| LocalRequest::SubmitBlock {
            copy,
            announced: None,
            reply,
        })
    }

    /// [`LocalRequests::ask`] for who waits for the node in its own way: refused at once while nobody takes the request.
    ///
    /// # Errors
    ///
    /// Those of [`LocalRequests::ask`].
    pub fn ask_at_once<Answer>(
        &self,
        make: impl FnOnce(Sender<Answer>) -> LocalRequest,
    ) -> Result<Answer, RequestFailure> {
        let (reply, answer) = mpsc::channel();
        self.send_for(make(reply), &answer)
    }

    /// The answer of the follower, for who does without it when nobody gives it `within` that time.
    pub fn ask_within<Answer>(
        &self,
        within: Duration,
        make: impl FnOnce(Sender<Answer>) -> LocalRequest,
    ) -> Option<Answer> {
        let (reply, answer) = mpsc::channel();
        self.send(make(reply)).ok()?;
        answer.recv_timeout(within).ok()
    }

    fn send_for<Answer>(
        &self,
        request: LocalRequest,
        answer: &Receiver<Answer>,
    ) -> Result<Answer, RequestFailure> {
        self.send(request)?;
        answer
            .recv()
            .map_err(|_follower_gone| RequestFailure::ShutDown)
    }

    /// Waits until the follower takes the requests, `longest` after the start of the sync at most.
    fn wait_for_the_follower(&self, longest: Duration) -> Result<(), RequestFailure> {
        self.wait_until_taken(Taker::is_the_follower, longest, Duration::ZERO)
    }

    /// Waits until somebody answers about the coins: a node that starts, or that goes from one step
    /// of its first download to the next.
    fn wait_for_the_coins(&self) -> Result<(), RequestFailure> {
        self.wait_until_taken(Taker::takes_the_coins, LONGEST_START, LONGEST_STEP)
    }

    /// Waits for a taker that `takes_it`, for `longest` after the start of the sync and for
    /// `at_least` from now, whichever ends last.
    fn wait_until_taken(
        &self,
        takes_it: fn(&Taker) -> bool,
        longest: Duration,
        at_least: Duration,
    ) -> Result<(), RequestFailure> {
        let asked_at = Instant::now();
        loop {
            let start = match self.lock().as_ref() {
                Some(taker) if takes_it(taker) => return Ok(()),
                Some(taker) => taker.since,
                None => asked_at,
            };
            if start.elapsed() >= longest && asked_at.elapsed() >= at_least {
                return Ok(());
            }
            if self.is_stop_asked() {
                return Err(RequestFailure::ShutDown);
            }
            std::thread::sleep(TIME_BETWEEN_LOOKS);
        }
    }

    /// Asks for work on a node that may have nobody to follow: one that starts alone for that does, and is waited for. Another is waited for as for any
    /// request ([`LocalRequests::ask`]).
    ///
    /// # Errors
    ///
    /// [`RequestFailure::ShutDown`] for a node that stops meanwhile.
    pub fn wait_for_a_start_alone(&self) -> Result<(), RequestFailure> {
        let _asked = WorkAsked::counted_in(&self.work_asked);
        let asked_at = Instant::now();
        while !self.is_following() && asked_at.elapsed() < LONGEST_START {
            let start = self.lock().as_ref().map_or(asked_at, |taker| taker.since);
            let may_start_alone = self.is_started_by_work.load(Ordering::Acquire);
            if !may_start_alone && start.elapsed() >= LONGEST_START {
                return Ok(());
            }
            if self.is_stop_asked() {
                return Err(RequestFailure::ShutDown);
            }
            std::thread::sleep(TIME_BETWEEN_LOOKS);
        }
        Ok(())
    }

    /// Sends a request that has no answer. A stop asked while the node goes from one session to another is kept: no other session opens, or the one that
    /// opens takes it.
    ///
    /// # Errors
    ///
    /// [`RequestFailure`]: no follower.
    pub fn send(&self, request: LocalRequest) -> Result<(), RequestFailure> {
        let guard = self.lock();
        if !matches!(request, LocalRequest::Stop) {
            return send_to(guard.as_ref(), request);
        }
        let is_kept = self.keeps_a_stop();
        let sent = send_to(guard.as_ref(), request);
        if sent.is_ok() || is_kept {
            self.is_stop_asked.store(true, Ordering::Release);
            return Ok(());
        }
        sent
    }

    /// Whether a stop asked now is obeyed though nobody takes the requests: the node goes from one session to another. It is kept once: a signal that comes
    /// after it ends the program at once, as before the first session.
    #[must_use]
    pub fn keeps_a_stop(&self) -> bool {
        self.snapshot_switch.is_changing_session() && !self.is_stop_asked()
    }

    /// Whether somebody gave the node a block that waits for the follower.
    #[must_use]
    pub fn is_a_block_waiting(&self) -> bool {
        !lock_waiting(&self.waiting_blocks).is_empty()
    }

    /// The same, for a block on `parent`.
    #[must_use]
    pub fn is_a_block_waiting_on(&self, parent: &BlockHash) -> bool {
        lock_waiting(&self.waiting_blocks).contains(parent)
    }

    /// Has whoever asks for work wait for the follower: the node looks at [`LocalRequests::is_work_asked`], and starts alone for them.
    pub(crate) fn start_for_work(&self) -> StartedByWork<'_> {
        self.is_started_by_work.store(true, Ordering::Release);
        StartedByWork(&self.is_started_by_work)
    }

    /// Whether somebody asks for work and waits for the follower.
    #[must_use]
    pub fn is_work_asked(&self) -> bool {
        self.work_asked.load(Ordering::Acquire) > 0
    }

    /// Whether a request to stop was taken.
    #[must_use]
    pub fn is_stop_asked(&self) -> bool {
        self.is_stop_asked.load(Ordering::Acquire)
    }

    /// What passes between who loads a snapshot, the follower and the program.
    #[must_use]
    pub const fn snapshot_switch(&self) -> &SnapshotSwitch {
        &self.snapshot_switch
    }

    /// Whether the session ends for another to start on a snapshot, and not because the node stops.
    #[must_use]
    pub fn is_leaving_for_a_snapshot(&self) -> bool {
        self.snapshot_switch.asked().is_some() && !self.is_stop_asked()
    }

    fn lock(&self) -> MutexGuard<'_, AttachedTaker> {
        // A thread that panicked while holding it left a whole `Option`.
        self.sender.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Gives `request` to whoever takes the requests.
fn send_to(attached: Option<&Taker>, request: LocalRequest) -> Result<(), RequestFailure> {
    let taker = attached.ok_or(RequestFailure::WarmingUp)?;
    if let Some(lane) = taker
        .coins_lane
        .as_ref()
        .filter(|_| request.is_about_the_coins())
    {
        return lane
            .send(request)
            .map_err(|_closed| RequestFailure::WarmingUp);
    }
    let is_refused_during_sync =
        taker.role == RequestTaker::InitialSync && !request.is_answered_during_initial_sync();
    if is_refused_during_sync {
        return Err(RequestFailure::WarmingUp);
    }
    let event = event_for(taker, request)?;
    taker
        .events
        .send(PeerEvent::Local(Box::new(event)))
        .map_err(|_follower_gone| RequestFailure::ShutDown)
}

/// What goes on `taker`'s events channel for `request`.
fn event_for(taker: &Taker, request: LocalRequest) -> Result<LocalRequest, RequestFailure> {
    let Some(template_lane) = taker.template_lane.as_ref() else {
        return Ok(request);
    };
    if !request.is_on_template_path() {
        return Ok(request);
    }
    let lane_request = LaneRequest {
        request,
        asked_at: Instant::now(),
    };
    template_lane
        .send(lane_request)
        .map_err(|_follower_gone| RequestFailure::ShutDown)?;
    Ok(LocalRequest::TemplateRequestWaiting)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::ChainName;
    use crate::test_blocks::genesis_bytes;

    #[test]
    fn passing_an_attached_follower_answers() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);
        let follower = std::thread::spawn(move || {
            let Ok(PeerEvent::Local(request)) = events.recv() else {
                return;
            };
            if let LocalRequest::Peers { reply } = *request {
                reply.send(Vec::new()).unwrap();
            }
        });
        let peers = requests.ask(|reply| LocalRequest::Peers { reply });
        assert_eq!(peers, Ok(Vec::new()));
        follower.join().unwrap();
    }

    #[test]
    fn breaking_no_follower_means_warming_up() {
        let requests = LocalRequests::new();
        let failure = requests.ask(|reply| LocalRequest::Peers { reply });
        assert_eq!(failure, Err(RequestFailure::WarmingUp));
    }

    /// The follower has a long work under way: whoever can do without its answer goes on.
    #[test]
    fn breaking_a_follower_that_is_busy_is_waited_for_no_longer_than_said() {
        let requests = LocalRequests::new();
        let (events_sender, _events) = mpsc::channel();
        requests.attach(events_sender);
        let asked_at = Instant::now();

        let within = Duration::from_millis(50);
        let peers = requests.ask_within(within, |reply| LocalRequest::Peers { reply });

        assert_eq!(peers, None);
        assert!(asked_at.elapsed() < NEVER_REACHED);
    }

    /// Longer than any of these tests takes.
    const NEVER_REACHED: Duration = Duration::from_secs(60);

    /// A node still in its initial sync.
    fn starting() -> (LocalRequests, Sender<PeerEvent>, Receiver<PeerEvent>) {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender.clone());
        (requests, events_sender, events)
    }

    /// Asked while the node starts, a block is given to it as soon as it follows its chain.
    #[test]
    fn passing_a_request_waits_for_a_node_that_starts() {
        let (requests, events_sender, events) = starting();
        let follower = std::thread::spawn({
            let requests = requests.clone();
            move || {
                std::thread::sleep(TIME_BETWEEN_LOOKS * 3);
                requests.attach(events_sender);
                let Ok(PeerEvent::Local(request)) = events.recv() else {
                    return;
                };
                if let LocalRequest::SubmitBlock { reply, .. } = *request {
                    reply.send(SubmitVerdict::Accepted).unwrap();
                }
            }
        });

        let verdict = requests.submit_block(genesis_bytes());

        assert_eq!(verdict, Ok(SubmitVerdict::Accepted));
        follower.join().unwrap();
    }

    /// The wait is counted from the start of the sync, not from the call: a node that takes hours refuses at once.
    #[test]
    fn breaking_a_node_that_does_not_follow_its_chain_is_waited_for_a_time_only() {
        let limit = TIME_BETWEEN_LOOKS * 3;
        let before = Instant::now();
        let (requests, _events_sender, _events) = starting();

        assert_eq!(requests.wait_for_the_follower(limit), Ok(()));
        assert!(before.elapsed() >= limit);
        assert!(!requests.is_following());

        let again = Instant::now();
        assert_eq!(requests.wait_for_the_follower(limit), Ok(()));
        assert!(again.elapsed() < limit);
    }

    #[test]
    fn neutral_a_node_that_follows_its_chain_is_not_waited_for() {
        let requests = LocalRequests::new();
        let (events_sender, _events) = mpsc::channel();
        requests.attach(events_sender);
        let asked = Instant::now();
        assert_eq!(requests.wait_for_the_follower(NEVER_REACHED), Ok(()));
        assert!(asked.elapsed() < LONGEST_START);
    }

    #[test]
    fn inverse_a_node_that_stops_is_not_waited_for() {
        let (requests, _events_sender, _events) = starting();
        requests.send(LocalRequest::Stop).unwrap();
        assert_eq!(
            requests.wait_for_the_follower(NEVER_REACHED),
            Err(RequestFailure::ShutDown)
        );
    }

    /// What the sync answers itself is asked at once, a block found is held for longer than the rest.
    #[test]
    fn derived_each_request_waits_for_what_it_needs() {
        let (peers_reply, _peers) = mpsc::channel();
        let (block_reply, _verdict) = mpsc::channel();
        let (coin_reply, _coin) = mpsc::channel();
        let peers = LocalRequest::Peers { reply: peers_reply };
        let block = LocalRequest::SubmitBlock {
            copy: decode_submitted_block(genesis_bytes()).unwrap(),
            announced: None,
            reply: block_reply,
        };
        let coin = LocalRequest::Coin {
            outpoint: OutPoint::NULL,
            reply: coin_reply,
        };
        assert_eq!(peers.longest_wait(), Duration::ZERO);
        assert_eq!(block.longest_wait(), LONGEST_CATCH_UP);
        assert_eq!(coin.longest_wait(), LONGEST_START);
    }

    #[test]
    fn neutral_a_detached_follower_is_warming_up_again() {
        let requests = LocalRequests::new();
        let (events_sender, _events) = mpsc::channel();
        requests.attach(events_sender);
        assert!(requests.is_attached());
        requests.detach();
        assert_eq!(
            requests.send(LocalRequest::Stop),
            Err(RequestFailure::WarmingUp)
        );
    }

    #[test]
    fn inverse_a_follower_dropping_the_answer_is_a_shutdown() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);
        let follower = std::thread::spawn(move || drop(events.recv()));
        let failure = requests.ask(|reply| LocalRequest::CoinSetStatistics {
            hash_type: CoinSetHashType::Serialized,
            reply,
        });
        // The answer, a snapshot of the state, has no equality: the variant is checked.
        assert!(
            matches!(failure, Err(RequestFailure::ShutDown)),
            "{failure:?}"
        );
        follower.join().unwrap();
    }

    #[test]
    fn derived_a_follower_gone_refuses_requests() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);
        drop(events);
        assert_eq!(
            requests.send(LocalRequest::Stop),
            Err(RequestFailure::ShutDown)
        );
    }

    /// The sync's loops take only the requests about the peers; once the follower is attached in
    /// its place, every request passes again.
    #[test]
    fn neutral_the_follower_after_the_sync_takes_every_request_again() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender.clone());
        let (reply, _answer) = mpsc::channel();
        assert_eq!(
            requests.send(LocalRequest::Coin {
                outpoint: OutPoint::NULL,
                reply,
            }),
            Err(RequestFailure::WarmingUp)
        );
        let (peers_reply, _peers_answer) = mpsc::channel();
        assert_eq!(
            requests.send(LocalRequest::Peers { reply: peers_reply }),
            Ok(())
        );
        requests.attach(events_sender);
        assert_eq!(requests.send(LocalRequest::Stop), Ok(()));
        assert_eq!(events.try_iter().count(), 2);
    }

    fn coin_question() -> (LocalRequest, Receiver<Option<AtTip<Option<CoinRecord>>>>) {
        let (reply, answer) = mpsc::channel();
        let outpoint = OutPoint::NULL;
        (LocalRequest::Coin { outpoint, reply }, answer)
    }

    /// The initial sync answers about the coins as soon as it validates blocks; the caller does not
    /// wait for the follower.
    #[test]
    fn passing_the_initial_sync_takes_the_questions_about_the_coins() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender);
        let lane = requests.open_coins_lane().unwrap();
        let sync = std::thread::spawn(move || {
            loop {
                if let Some(LocalRequest::Coin { reply, .. }) = lane.next_waiting() {
                    return answer_caller(&reply, None);
                }
                std::thread::sleep(TIME_BETWEEN_LOOKS);
            }
        });

        let outpoint = OutPoint::NULL;
        let answer = requests.ask(|reply| LocalRequest::Coin { outpoint, reply });

        sync.join().unwrap();
        assert_eq!(answer, Ok(None));
        assert_eq!(events.try_iter().count(), 0);
    }

    /// Once the lane is closed, or dropped, the questions are refused as before it.
    #[test]
    fn inverse_a_closed_lane_takes_no_question_and_keeps_those_it_has() {
        let requests = LocalRequests::new();
        let (events_sender, _events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender);
        let lane = requests.open_coins_lane().unwrap();
        assert_eq!(requests.send(coin_question().0), Ok(()));

        lane.close();

        let refused = requests.send(coin_question().0);
        assert_eq!(refused, Err(RequestFailure::WarmingUp));
        assert!(lane.next_waiting().is_some());
        assert!(lane.next_waiting().is_none());
        drop(requests.open_coins_lane().unwrap());
        let refused_again = requests.send(coin_question().0);
        assert_eq!(refused_again, Err(RequestFailure::WarmingUp));
    }

    /// The follower answers about the coins itself, and a node without any chain has none.
    #[test]
    fn neutral_only_the_initial_sync_opens_the_lane_of_the_coins() {
        let requests = LocalRequests::new();
        assert!(requests.open_coins_lane().is_none());
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender);

        assert!(requests.open_coins_lane().is_none());

        assert_eq!(requests.send(coin_question().0), Ok(()));
        assert_eq!(events.try_iter().count(), 1);
    }

    /// A template request a caller sends, as `getblocktemplate` sends it.
    fn template_request() -> (LocalRequest, Receiver<Result<(), MiningError>>) {
        let (reply, answer) = mpsc::channel();
        let request = LocalRequest::BlockTemplate {
            now: UnixTimeSeconds::new(1_700_000_000),
            reply,
        };
        (request, answer)
    }

    /// A template request goes on the follower's lane, and only a wake on the events channel: the
    /// follower answers it from the lane.
    #[test]
    fn passing_a_template_request_reaches_the_lane_and_wakes_the_follower() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        let lane = requests.attach_with_template_lane(events_sender);
        let follower = std::thread::spawn(move || {
            let Ok(PeerEvent::Local(woken)) = events.recv() else {
                return false;
            };
            let is_wake = matches!(*woken, LocalRequest::TemplateRequestWaiting);
            let Some(LocalRequest::BlockTemplate { reply, .. }) = lane.next_waiting() else {
                return false;
            };
            reply.send(Ok(())).unwrap();
            is_wake
        });

        let answer = requests.ask(|reply| LocalRequest::BlockTemplate {
            now: UnixTimeSeconds::new(1_700_000_000),
            reply,
        });

        assert_eq!(answer, Ok(Ok(())));
        assert!(follower.join().unwrap());
    }

    /// The initial sync has no lane and builds no template: a template request is refused as in
    /// warm-up, and nothing reaches its channel.
    #[test]
    fn breaking_a_template_request_during_the_initial_sync_is_refused_as_warming_up() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach_during_initial_sync(events_sender);
        let (request, _answer) = template_request();

        let refusal = requests.send(request);

        assert_eq!(refusal, Err(RequestFailure::WarmingUp));
        assert_eq!(events.try_iter().count(), 0);
    }

    /// A request off the template path still travels with the events, the lane left empty.
    #[test]
    fn neutral_a_request_off_the_template_path_keeps_the_events_channel() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        let lane = requests.attach_with_template_lane(events_sender);
        let (reply, _answer) = mpsc::channel();

        requests.send(LocalRequest::Peers { reply }).unwrap();

        let Ok(PeerEvent::Local(request)) = events.try_recv() else {
            panic!("the request did not reach the events channel");
        };
        assert!(matches!(*request, LocalRequest::Peers { .. }));
        assert!(lane.next_waiting().is_none());
    }

    /// The other side of the lane: a follower that attached without one takes template requests
    /// with its events, as before the lane, and a follower gone with its lane leaves the caller a
    /// shutdown.
    #[test]
    fn inverse_without_a_lane_template_requests_travel_with_the_events_and_a_lane_gone_is_a_shutdown()
     {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        requests.attach(events_sender.clone());
        let (without_lane, _without_lane_answer) = template_request();
        requests.send(without_lane).unwrap();
        let Ok(PeerEvent::Local(received)) = events.try_recv() else {
            panic!("the template request did not reach the events channel");
        };
        assert!(matches!(*received, LocalRequest::BlockTemplate { .. }));

        let lane = requests.attach_with_template_lane(events_sender);
        drop(lane);
        let (after_the_lane_is_gone, _gone_answer) = template_request();

        assert_eq!(
            requests.send(after_the_lane_is_gone),
            Err(RequestFailure::ShutDown)
        );
    }

    /// The wake never overtakes its request: once the follower takes a wake, the request it
    /// announces is on the lane, in the order the callers asked.
    #[test]
    fn derived_each_wake_finds_its_request_already_on_the_lane_in_order() {
        let requests = LocalRequests::new();
        let (events_sender, events) = mpsc::channel();
        let lane = requests.attach_with_template_lane(events_sender);
        let (first, _first_answer) = template_request();
        let (proposal_reply, _proposal_answer) = mpsc::channel();
        let second = LocalRequest::BlockProposal {
            block: Block {
                header: ChainName::Regtest.p2p_network().genesis_header(),
                transactions: Vec::new(),
            },
            now: UnixTimeSeconds::new(1_700_000_000),
            reply: proposal_reply,
        };

        requests.send(first).unwrap();
        requests.send(second).unwrap();

        let wakes = events.try_iter().count();
        assert_eq!(wakes, 2);
        assert!(matches!(
            lane.next_waiting(),
            Some(LocalRequest::BlockTemplate { .. })
        ));
        assert!(matches!(
            lane.next_waiting(),
            Some(LocalRequest::BlockProposal { .. })
        ));
        assert!(lane.next_waiting().is_none());
    }
}
