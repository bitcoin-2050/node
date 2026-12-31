//! The relay of transactions: what peers announce, what the node asks them for, and what it
//! announces in turn.

pub mod announcement;
pub mod download;
#[cfg(test)]
mod download_tests;
pub mod incoming;
mod orphan_turns;
pub mod orphanage;
pub mod outgoing;
pub mod random;
pub mod recent_set;
pub mod request_tracker;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind, NetworkMessage, ServiceFlags};
use bitcoin2050_primitives::{
    Hash256, IdentifiedBlock, Transaction, TransactionIdentifiers, Txid, Wtxid,
};

use crate::services::requests::RelayPeerFacts;
use announcement::{FeeFilterRounder, InventoryBucket, RelayPacing, TransactionSendRate};
use download::{DownloadPeer, TransactionDownload};
use orphan_turns::OrphanTurns;
use random::RelayRandom;
use recent_set::RecentHashes;

use crate::bloom_filter::{FilterFault, PeerFilter};
use crate::clock::Instant;
use crate::flow_control::PeerBuffers;
use crate::logging::LogCategory;
use crate::mempool::entry::MempoolEntry;
use crate::mempool::options::DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE;
use crate::most_recent_block::MostRecentBlockCache;
use crate::peer_permissions::PeerPermissions;
use crate::peer_pool::PeerId;
use crate::private_broadcast::PrivateBroadcast;
use crate::upload_target::UploadStanding;

pub const MSG_TX: InventoryKind = InventoryKind::TRANSACTION;
/// `MSG_WTX` (BIP339).
pub const MSG_WTX: InventoryKind = InventoryKind::from_bits(5);
/// `MSG_WITNESS_TX`: `MSG_TX` with the witness flag (BIP144).
pub const MSG_WITNESS_TX: InventoryKind = InventoryKind::from_bits(1 | (1 << 30));
/// The capacity.
const KNOWN_INVENTORY_CAPACITY: u32 = 50_000;
/// Transactions kept for compact blocks, unless the operator says otherwise.
pub const MAX_EXTRA_TRANSACTIONS_FOR_COMPACT_BLOCKS: usize = 100;

/// What the operator chooses of the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaySettings {
    /// Whose transactions the node takes: `-blocksonly`.
    pub mode: TransactionRelayMode,
    pub transaction_send_rate: TransactionSendRate,
    /// The transactions refused or replaced that are kept for the compact blocks: `-blockreconstructionextratxn`.
    pub most_extra_transactions: usize,
}

impl Default for RelaySettings {
    fn default() -> RelaySettings {
        RelaySettings {
            mode: TransactionRelayMode::Enabled,
            transaction_send_rate: TransactionSendRate::default(),
            most_extra_transactions: MAX_EXTRA_TRANSACTIONS_FOR_COMPACT_BLOCKS,
        }
    }
}

/// Whether the node relays transactions: its `version`'s relay flag, and whether its peers' links
/// hand transaction messages to the node's loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TransactionRelayMode {
    /// No transaction relayed: the relay flag of zero the node sent before its mempool.
    #[default]
    Disabled,
    /// Transactions relayed, as the default (`-blocksonly=0`).
    Enabled,
    /// Those of the node itself alone are sent (`-blocksonly=1`): a peer may give none, unless the operator lets it.
    OursAlone,
}

impl TransactionRelayMode {
    /// The mode on a link with a peer that has `permissions`.
    #[must_use]
    pub const fn with_a_peer_of(self, permissions: PeerPermissions) -> TransactionRelayMode {
        match self {
            TransactionRelayMode::OursAlone if permissions.may_relay() => {
                TransactionRelayMode::Enabled
            }
            _ => self,
        }
    }
}

/// A transaction named by txid or by wtxid (`GenTxid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenTxid {
    /// By txid.
    Txid(Txid),
    /// By wtxid.
    Wtxid(Wtxid),
}

impl GenTxid {
    /// The hash, whichever id it is.
    #[must_use]
    pub fn hash(self) -> Hash256 {
        match self {
            GenTxid::Txid(txid) => *txid.as_hash(),
            GenTxid::Wtxid(wtxid) => *wtxid.as_hash(),
        }
    }

    /// Whether it is a wtxid.
    #[must_use]
    pub fn is_wtxid(self) -> bool {
        matches!(self, GenTxid::Wtxid(_))
    }

    /// `MSG_WTX` names a wtxid, every other transaction kind a txid.
    #[must_use]
    pub fn of_inventory(entry: &InventoryEntry) -> GenTxid {
        if entry.kind == MSG_WTX {
            return GenTxid::Wtxid(Wtxid::from_hash(entry.hash));
        }
        GenTxid::Txid(Txid::from_hash(entry.hash))
    }
}

/// Whether an inventory entry names a transaction.
#[must_use]
pub fn is_transaction_inventory(kind: InventoryKind) -> bool {
    kind == MSG_TX || kind == MSG_WTX || kind == MSG_WITNESS_TX
}

/// The BIP37 messages, which the node answers by disconnection when it does not offer `NODE_BLOOM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BloomFilterCommand {
    /// `filterload`.
    Load,
    /// `filteradd`.
    Add,
    /// `filterclear`.
    Clear,
}

impl fmt::Display for BloomFilterCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BloomFilterCommand::Load => formatter.write_str("filterload"),
            BloomFilterCommand::Add => formatter.write_str("filteradd"),
            BloomFilterCommand::Clear => formatter.write_str("filterclear"),
        }
    }
}

/// A message of transaction relay from a peer, as the peer's thread hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionRelayMessage {
    /// The transaction entries of an `inv`.
    Inventory(Vec<InventoryEntry>),
    /// A `tx`, its payload.
    Transaction(Vec<u8>),
    /// The transaction entries of a `notfound`, if the message was not too long.
    NotFound(Vec<InventoryEntry>),
    /// A `feefilter`, in satoshis per 1,000 virtual bytes.
    FeeFilter(i64),
    /// The transaction entries of a `getdata`.
    GetData(Vec<InventoryEntry>),
    /// A `mempool` (BIP35).
    MempoolRequest,
    /// A BIP37 filter message, which the node does not take from this peer.
    BloomFilter(BloomFilterCommand),
    /// One that it takes, and what the thread of the peer made of it: the filter is changed already.
    FilterChanged(Result<(), FilterFault>),
}

/// Why the relay leaves a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDisconnection {
    /// A `mempool` while the node does not offer `NODE_BLOOM`.
    MempoolRequestWithoutBloom,
    /// A `mempool` once the node has sent what it may in a day.
    MempoolRequestPastTheUploadLimit,
    /// A BIP37 filter message while the node does not offer `NODE_BLOOM`.
    BloomFilterWithoutBloom(BloomFilterCommand),
    /// A filter past its bounds, or something added to none.
    BadFilter(FilterFault),
    /// A `tx` on a link for blocks alone.
    TransactionOnABlocksLink,
    /// A transaction named by an `inv` on a link for blocks alone.
    AnnouncedOnABlocksLink {
        /// The hash it was named by.
        hash: Hash256,
    },
}

impl RelayDisconnection {
    /// Whether the peer spoke of transactions where it was told that the node hears of none: it is left, whatever the operator
    /// lets it do.
    #[must_use]
    pub const fn is_on_a_blocks_link(&self) -> bool {
        matches!(
            self,
            RelayDisconnection::TransactionOnABlocksLink
                | RelayDisconnection::AnnouncedOnABlocksLink { .. }
        )
    }
}

impl fmt::Display for RelayDisconnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RelayDisconnection::MempoolRequestWithoutBloom => {
                formatter.write_str("the list of what waits asked of a node that does not give it")
            }
            RelayDisconnection::MempoolRequestPastTheUploadLimit => {
                formatter.write_str("mempool request with bandwidth limit reached")
            }
            RelayDisconnection::BloomFilterWithoutBloom(command) => {
                write!(
                    formatter,
                    "{command} for a node without the filters of light wallets"
                )
            }
            RelayDisconnection::BadFilter(fault) => write!(formatter, "{fault}"),
            RelayDisconnection::TransactionOnABlocksLink => {
                formatter.write_str("transaction sent in violation of protocol")
            }
            RelayDisconnection::AnnouncedOnABlocksLink { hash } => write!(
                formatter,
                "transaction ({hash}) inv sent in violation of protocol"
            ),
        }
    }
}

/// What the relay asks of the peer pool.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayAction {
    /// Send `message` to `peer`.
    Send {
        peer: PeerId,
        message: NetworkMessage,
    },
    /// Leave `peer`.
    Disconnect {
        peer: PeerId,
        /// Why.
        reason: RelayDisconnection,
    },
    /// `peer` gave a transaction new to the mempool, which took it: the eviction spares such peers.
    NoteTransaction { peer: PeerId },
}

/// What the node opened, or took, a connection for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPurpose {
    BlocksAndTransactions,
    /// It never carries a transaction, and the peer was told so.
    BlocksAlone,
}

/// What the relay learns of a peer at its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayPeerInfo {
    pub purpose: LinkPurpose,
    /// Its `version`'s relay flag: whether it wants transactions announced (BIP37); without it, the
    /// node keeps no transaction relay state for it.
    pub wants_transactions: bool,
    /// It sent `wtxidrelay` before `verack` (BIP339).
    pub relays_by_wtxid: bool,
    /// Whether it connected to the node.
    pub is_inbound: bool,
    /// What it offers: the witnesses of a payment are asked of the peer that has them.
    pub services: ServiceFlags,
    /// The protocol version both speak.
    pub common_version: i32,
    /// Its network (IPv4, IPv6, …): the inbound peers of one network share an announcement timer.
    pub network_key: u64,
}

/// The relay's state for one peer.
#[derive(Debug)]
pub(crate) struct RelayPeer {
    pub(crate) info: RelayPeerInfo,
    /// The (w)txids the peer announced or was announced.
    pub(crate) known: RecentHashes,
    /// The wtxids still to announce.
    pub(crate) to_announce: Vec<Wtxid>,
    /// When the next announcement leaves; `None` until the first.
    pub(crate) next_announcement_at: Option<Instant>,
    /// The mempool sequence when the last `inv` left: a transaction entered before may be fetched.
    pub(crate) last_inventory_sequence: u64,
    /// The peer's fee filter, satoshis per 1,000 virtual bytes.
    pub(crate) fee_filter_received: i64,
    /// The last fee filter sent.
    pub(crate) fee_filter_sent: i64,
    /// When the next fee filter may leave; `None` for at once.
    pub(crate) next_fee_filter_at: Option<Instant>,
    /// The transaction entries of the peer's `getdata` not answered yet, in order.
    pub(crate) pending_get_data: VecDeque<InventoryEntry>,
    /// The peer's send and receive buffers ([`crate::flow_control`]): fresh ones, which nothing
    /// fills, until the node's runtime hands over the pool's.
    pub(crate) buffers: PeerBuffers,
    pub(crate) permissions: PeerPermissions,
    /// Its filter, when the node takes one from it.
    pub(crate) filter: Option<PeerFilter>,
}

impl RelayPeer {
    fn new(info: RelayPeerInfo) -> RelayPeer {
        RelayPeer {
            info,
            known: RecentHashes::new(KNOWN_INVENTORY_CAPACITY),
            to_announce: Vec::new(),
            next_announcement_at: None,
            last_inventory_sequence: 1,
            fee_filter_received: 0,
            fee_filter_sent: 0,
            next_fee_filter_at: None,
            pending_get_data: VecDeque::new(),
            buffers: PeerBuffers::default(),
            permissions: PeerPermissions::NONE,
            filter: None,
        }
    }

    /// Whether it asked for transactions, on a link that carries them.
    pub(crate) fn has_transaction_relay(&self) -> bool {
        self.info.wants_transactions && !self.is_for_blocks_alone()
    }

    pub(crate) fn is_for_blocks_alone(&self) -> bool {
        self.info.purpose == LinkPurpose::BlocksAlone
    }
}

/// A transaction kept for compact block reconstruction, with the bytes a block rebuilt from it is
/// made of, shared, never copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtraTransaction {
    /// Replaced in the mempool: its entry, which holds its bytes.
    Replaced(Arc<MempoolEntry>),
    /// Refused: as the peer sent it.
    Refused(download::ReceivedTransaction),
}

impl ExtraTransaction {
    #[must_use]
    pub fn wtxid(&self) -> Wtxid {
        match self {
            ExtraTransaction::Replaced(entry) => entry.wtxid,
            ExtraTransaction::Refused(received) => received.wtxid,
        }
    }

    /// Its bytes, with witness.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            ExtraTransaction::Replaced(entry) => &entry.raw_bytes,
            ExtraTransaction::Refused(received) => &received.raw_bytes,
        }
    }

    /// The transaction, decoded from those bytes when it arrived.
    #[must_use]
    pub fn transaction(&self) -> &Transaction {
        match self {
            ExtraTransaction::Replaced(entry) => &entry.transaction,
            ExtraTransaction::Refused(received) => &received.transaction,
        }
    }

    /// Its txid and wtxid, hashed from those bytes when it arrived.
    #[must_use]
    pub fn identifiers(&self) -> TransactionIdentifiers {
        match self {
            ExtraTransaction::Replaced(entry) => TransactionIdentifiers {
                txid: entry.txid,
                wtxid: entry.wtxid,
            },
            ExtraTransaction::Refused(received) => TransactionIdentifiers {
                txid: received.txid,
                wtxid: received.wtxid,
            },
        }
    }
}

/// The relay of transactions.
#[derive(Debug)]
pub struct TransactionRelay {
    pub(crate) download: TransactionDownload,
    pub(crate) peers: BTreeMap<PeerId, RelayPeer>,
    pub(crate) inbound_bucket: InventoryBucket,
    pub(crate) outbound_bucket: InventoryBucket,
    pub(crate) next_bucket_check_at: Option<Instant>,
    pub(crate) next_inbound_announcement_at: HashMap<u64, Instant>,
    pub(crate) fee_filter_rounder: FeeFilterRounder,
    pub(crate) random: RelayRandom,
    /// The most recent block, whose transactions are still served once they left the mempool
    /// ([`crate::most_recent_block`]).
    pub(crate) most_recent_block: MostRecentBlockCache,
    /// Transactions refused or replaced, for compact block reconstruction.
    pub(crate) extra_transactions: VecDeque<ExtraTransaction>,
    /// The payments given here that a peer asked for since the mempool was last changed.
    pub(crate) asked_for: BTreeSet<Txid>,
    pub(crate) is_in_initial_download: bool,
    /// Whether the node has sent what it may in a day (`-maxuploadtarget`).
    pub(crate) is_upload_limit_reached: bool,
    pub(crate) orphan_turns: OrphanTurns,
    settings: RelaySettings,
    /// The payments sent without saying that they come from here, which are awaited like those of anybody else.
    private_broadcast: Option<PrivateBroadcast>,
}

impl TransactionRelay {
    /// What the relay keeps of `peer`, for `getpeerinfo`.
    #[must_use]
    pub fn peer_facts(&self, peer: PeerId) -> Option<RelayPeerFacts> {
        let relay_peer = self.peers.get(&peer)?;
        Some(RelayPeerFacts {
            last_inventory_sequence: relay_peer.last_inventory_sequence,
            inventory_to_send: u64::try_from(relay_peer.to_announce.len()).unwrap_or(u64::MAX),
            fee_filter_sats_per_kilo_vbyte: relay_peer.fee_filter_received,
        })
    }

    /// The announcement pacing now.
    #[must_use]
    pub fn pacing(&self) -> RelayPacing {
        RelayPacing {
            transaction_send_rate: self.settings.transaction_send_rate,
            inbound: self.inbound_bucket.info(),
            outbound: self.outbound_bucket.info(),
        }
    }

    /// A relay with no peer, its random choices drawn from `random`.
    #[must_use]
    pub fn new(mut random: RelayRandom) -> TransactionRelay {
        let download_random = RelayRandom::seeded(random.next_u64());
        let settings = RelaySettings::default();
        TransactionRelay {
            download: TransactionDownload::new(download_random),
            peers: BTreeMap::new(),
            inbound_bucket: InventoryBucket::inbound(settings.transaction_send_rate),
            outbound_bucket: InventoryBucket::outbound(settings.transaction_send_rate),
            next_bucket_check_at: None,
            next_inbound_announcement_at: HashMap::new(),
            fee_filter_rounder: FeeFilterRounder::new(DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE),
            random,
            most_recent_block: MostRecentBlockCache::new(),
            extra_transactions: VecDeque::new(),
            asked_for: BTreeSet::new(),
            is_in_initial_download: true,
            is_upload_limit_reached: false,
            orphan_turns: OrphanTurns::default(),
            settings,
            private_broadcast: None,
        }
    }

    /// Tells `broadcast` which of its payments come back from the network.
    pub fn await_private_payments(&mut self, broadcast: PrivateBroadcast) {
        self.private_broadcast = Some(broadcast);
    }

    /// `peer` gave the payment `received`: when it is one of those, it is on its way.
    fn note_come_back(&self, peer: PeerId, received: &download::ReceivedTransaction) {
        let broadcast = self.private_broadcast.as_ref();
        if broadcast.is_some_and(|broadcast| broadcast.settle(&received.wtxid)) {
            crate::log_debug!(
                LogCategory::PrivateBroadcast,
                "Received our privately broadcast transaction (txid={}) from the network from peer={}",
                received.txid,
                peer.number()
            );
        }
    }

    /// Relays as `settings` say from now on, before it has announced anything: both buckets start again.
    pub fn configure(&mut self, settings: RelaySettings) {
        self.settings = settings;
        self.inbound_bucket = InventoryBucket::inbound(settings.transaction_send_rate);
        self.outbound_bucket = InventoryBucket::outbound(settings.transaction_send_rate);
    }

    pub(crate) const fn settings(&self) -> RelaySettings {
        self.settings
    }

    #[must_use]
    pub const fn mode(&self) -> TransactionRelayMode {
        self.settings.mode
    }

    /// Whether `relay_peer` breaks the protocol when it gives, or names, a transaction: it was told that none is taken.
    pub(crate) fn takes_nothing_from(&self, relay_peer: &RelayPeer) -> bool {
        relay_peer.is_for_blocks_alone()
            || self.settings.mode.with_a_peer_of(relay_peer.permissions)
                != TransactionRelayMode::Enabled
    }

    /// Whether the node is in its initial download: transactions are then ignored, and peers asked
    /// for none by a maximal fee filter.
    pub fn set_initial_download(&mut self, is_in_initial_download: bool) {
        if self.is_in_initial_download && !is_in_initial_download {
            // Of old blocks, whose payments a peer may still announce: only those to come are fresh.
            self.download.forget_the_confirmed();
        }
        self.is_in_initial_download = is_in_initial_download;
    }

    /// Takes what the node may still send today: once that is nothing, the payments that wait are told all at once to those
    /// alone who may always ask for them.
    pub fn note_upload_standing(&mut self, standing: UploadStanding) {
        self.is_upload_limit_reached = standing.is_reached;
    }

    /// A peer completed its handshake.
    pub fn peer_connected(&mut self, peer: PeerId, info: RelayPeerInfo) {
        let download_peer = DownloadPeer {
            is_preferred: !info.is_inbound,
            relays_by_wtxid: info.relays_by_wtxid,
        };
        self.download.connected_peer(peer, download_peer);
        self.peers.insert(peer, RelayPeer::new(info));
    }

    /// Answers `peer`'s requests for transactions within its send buffer, and counts those waiting
    /// in its receive buffer, from now on: the pool's buffers of the peer.
    pub fn use_buffers(&mut self, peer: PeerId, buffers: PeerBuffers) {
        if let Some(relay_peer) = self.peers.get_mut(&peer) {
            relay_peer.buffers = buffers;
        }
    }

    /// Tells `peer` only of the payments that `filter` lets through, from now on.
    pub fn use_filter(&mut self, peer: PeerId, filter: PeerFilter) {
        if let Some(relay_peer) = self.peers.get_mut(&peer) {
            relay_peer.filter = Some(filter);
        }
    }

    /// Lets `peer` do what `permissions` say.
    pub fn grant(&mut self, peer: PeerId, permissions: PeerPermissions) {
        if let Some(relay_peer) = self.peers.get_mut(&peer) {
            relay_peer.permissions = permissions;
        }
        if permissions.may_relay() {
            self.download.lift_limits_of(peer);
        }
        if permissions.is_never_banned() {
            self.download.prefer(peer);
        }
    }

    /// A peer left.
    pub fn peer_disconnected(&mut self, peer: PeerId) {
        self.download.disconnected_peer(peer);
        self.peers.remove(&peer);
    }

    /// Whether the relay knows `peer`.
    #[must_use]
    pub fn has_peer(&self, peer: PeerId) -> bool {
        self.peers.contains_key(&peer)
    }

    /// Serves the transactions of `cache`'s block to `getdata` from now on: the follower's most
    /// recent block, which the node replaces in `NewPoWValidBlock` only, never at a connection.
    pub fn use_most_recent_block(&mut self, cache: MostRecentBlockCache) {
        self.most_recent_block = cache;
    }

    /// A block was connected (`BlockConnected` of the download).
    pub fn block_connected(&mut self, block_transactions: &[Transaction]) {
        let mut identifiers = Vec::with_capacity(block_transactions.len());
        for transaction in block_transactions {
            identifiers.push(transaction.identifiers());
        }
        self.download
            .block_connected(block_transactions, &identifiers);
    }

    /// The same for `block`, whose decoding hashed the txid and wtxid of each transaction: nothing
    /// is hashed again at the connection of a block at the tip.
    pub fn block_connected_identified(&mut self, block: &IdentifiedBlock) {
        self.download
            .block_connected(&block.block().transactions, block.identifiers());
    }

    /// A block was disconnected.
    pub fn block_disconnected(&mut self) {
        self.download.block_disconnected();
    }

    /// A new tip: what was refused may be accepted now.
    pub fn tip_changed(&mut self) {
        self.download.active_tip_changed();
    }

    /// Announces each of `wtxids` to every peer, at `now`.
    pub fn announce(&mut self, wtxids: &[Wtxid]) {
        for wtxid in wtxids {
            self.inbound_bucket.push(*wtxid);
            self.outbound_bucket.push(*wtxid);
        }
        self.next_bucket_check_at = None;
    }

    pub(crate) fn permissions_of(&self, peer: PeerId) -> PeerPermissions {
        self.peers
            .get(&peer)
            .map_or(PeerPermissions::NONE, |relay_peer| relay_peer.permissions)
    }

    /// The transactions kept for compact block reconstruction, newest last, which it walks in place
    /// after the mempool.
    #[must_use]
    pub fn extra_transactions(&self) -> &VecDeque<ExtraTransaction> {
        &self.extra_transactions
    }

    /// The orphans kept, for `getorphantxs`.
    #[must_use]
    pub fn orphan_count(&self) -> u64 {
        self.download.orphanage().unique_count()
    }

    /// The oldest leaves once as many as [`RelaySettings::most_extra_transactions`] are kept.
    pub(crate) fn keep_for_compact_blocks(&mut self, kept: ExtraTransaction) {
        self.extra_transactions.push_back(kept);
        while self.extra_transactions.len() > self.settings.most_extra_transactions {
            self.extra_transactions.pop_front();
        }
    }

    /// `peer` knows `hash`, if the node keeps relay state for it.
    pub(crate) fn add_known(&mut self, peer: PeerId, hash: Hash256) {
        let Some(relay_peer) = self.peers.get_mut(&peer) else {
            return;
        };
        if relay_peer.has_transaction_relay() {
            relay_peer.known.insert(hash);
        }
    }
}
