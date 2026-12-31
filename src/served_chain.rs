//! What the node serves to its peers, inbound and outbound alike, as an ordinary peer: the headers
//! of its active chain and the blocks it stored, answered.

mod stale_blocks;

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::message::{
    GetHeadersMessage, InventoryEntry, InventoryKind, InventoryList, MessageError, MessageFrame,
    NetworkMessage, ServiceFlags,
};
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, ByteReader, TransactionEncoding, Txid,
};
use bitcoin2050_swiftsync::GetSpentCoins;

use self::stale_blocks::{StaleBlock, StaleBlocks, TipToJudgeBy};
use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::served_history::{HistoryAccess, HistoryValidity, ServedHistory};
use crate::bloom_filter::PeerFilter;
use crate::chain_work::ChainWork;
use crate::compact_block::{BlockTransactions, BlockTransactionsRequest, ReceivedTransaction};
use crate::compact_relay::{
    BLOCK_TRANSACTIONS_COMMAND, COMPACT_BLOCK_COMMAND, compact_block_from, random_compact_nonce,
};
use crate::flow_control::{MAX_SEND_BUFFER_BYTES, queued_size_bytes};
use crate::handshake::{NODE_SERVICES, PRUNED_NODE_SERVICES};
use crate::linked_headers::{self, is_block_at};
use crate::memory_owners::MemoryOwner;
use crate::most_recent_block::{MostRecentBlock, MostRecentBlockCache, PENDING_CONNECTION_WAIT};
use crate::partial_merkle_tree::TransactionsProof;
use crate::storage::StoredBlockReader;
use crate::storage::block_index::BlockPosition;
use crate::swiftsync::serving::{
    SpentCoinsAnswer, SpentCoinsContext, SpentCoinsSilence, UndoSource, answer_spent_coins,
};
use crate::swiftsync::too_large_answers::TooLargeAnswers;
use crate::tx_relay::TransactionRelayMode;

/// What answers it, and the payments that follow.
const FILTERED_BLOCK_COMMAND: &str = "merkleblock";
const TRANSACTION_COMMAND: &str = "tx";
/// `MSG_FILTERED_BLOCK`.
pub(crate) const FILTERED_BLOCK: InventoryKind = InventoryKind::from_bits(3);
/// `MSG_CMPCT_BLOCK` (BIP152).
pub(crate) const COMPACT_BLOCK: InventoryKind = InventoryKind::from_bits(4);
/// `MSG_WTX` (BIP339).
const WITNESS_TRANSACTION_ID: InventoryKind = InventoryKind::from_bits(5);
/// `MSG_WITNESS_FLAG` (BIP144), set on a type to ask for witnesses.
const WITNESS_FLAG_BITS: u32 = 1 << 30;
/// `MSG_WITNESS_TX`.
const WITNESS_TRANSACTION: InventoryKind = InventoryKind::from_bits(1 | WITNESS_FLAG_BITS);
/// The type name of a `block` message.
const BLOCK_COMMAND: &str = "block";
/// How far below the tip a block is still served in compact form.
const MAX_COMPACT_BLOCK_DEPTH: u32 = 5;
/// How far below the tip a block's transactions are still served alone.
const MAX_BLOCK_TRANSACTIONS_DEPTH: u32 = 10;
/// The recent blocks a pruned node serves, below its tip (BIP159, `NODE_NETWORK_LIMITED`):
/// `NODE_NETWORK_LIMITED_MIN_BLOCKS`.
const NETWORK_LIMITED_MIN_BLOCKS: u32 = 288;
/// The blocks the node adds to that limit for blocks found while the peer asks.
const NETWORK_LIMITED_RACE_BUFFER_BLOCKS: u32 = 2;
/// How much older than the last header a block is an old one: a week.
const OLD_BLOCK_AGE_SECONDS: u32 = 7 * 24 * 60 * 60;
/// The most blocks a `getblocks` is answered with.
const MAX_BLOCKS_PER_GETBLOCKS: usize = 500;
/// The recent blocks a node that prunes still has in an hour (the same place): the 288 it always
/// keeps less the six an hour brings.
const PRUNED_BLOCKS_LIKELY_KEPT: u32 = NETWORK_LIMITED_MIN_BLOCKS - 6;
/// The block intervals within which a tip is recent enough to fetch directly.
const DIRECT_FETCH_BLOCK_INTERVALS: u64 = 20;
/// The target block spacing of every chain the node follows, in seconds.
const TARGET_BLOCK_SPACING_SECONDS: u64 = 10 * 60;

/// The blocks that answer a `getblocks`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlocksAfterLocator {
    /// Their hashes, from the block after the fork on.
    pub hashes: Vec<BlockHash>,
    /// The last of them when the limit cut the answer: asked for that block, the node tells the
    /// peer of its tip, which makes the peer ask for the rest.
    pub continues_after: Option<BlockHash>,
}

/// Why a request ends the connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeRefusal {
    /// A filtered block was asked for, which only a node offering `NODE_BLOOM` serves
    FilteredBlockWithoutBloom,
    /// A block on the active chain could not be read back from the disk
    UnreadableBlock {
        /// The block.
        block_hash: BlockHash,
    },
    /// A message the node built is refused by its own bounds: a fault of the node.
    OwnMessage(MessageError),
    /// A message type name of the node is refused: a fault of the node.
    OwnCommand(CommandNameError),
    /// A `getblocktxn` naming no transaction
    EmptyBlockTransactionsRequest {
        /// The block.
        block_hash: BlockHash,
    },
    /// A pruned node asked for a block more than 288 + 2 below its tip
    BelowNetworkLimitedThreshold {
        /// The block.
        block_hash: BlockHash,
        /// How far below the tip it is.
        depth: u32,
    },
    /// A `getblocktxn` naming a transaction past the block's: a misbehaviour.
    BlockTransactionIndexOutOfRange {
        /// The block.
        block_hash: BlockHash,
        /// The index asked for.
        index: u16,
        /// The block's transactions.
        transaction_count: usize,
    },
    /// An old block was asked for, and the node sent as much as it may today.
    UploadTargetReached { block_hash: BlockHash },
    /// A BIP157 request the node ends the connection for, without `Misbehaving`
    /// ([`crate::block_filter_serving`]).
    BlockFilterRequest(crate::block_filter_serving::FilterRequestRefusal),
}

impl ServeRefusal {
    /// Whether the node also discourages the peer (`Misbehaving`), beyond disconnecting it.
    #[must_use]
    pub const fn is_misbehaviour(&self) -> bool {
        match self {
            ServeRefusal::BlockTransactionIndexOutOfRange { .. } => true,
            ServeRefusal::FilteredBlockWithoutBloom
            | ServeRefusal::BelowNetworkLimitedThreshold { .. }
            | ServeRefusal::UnreadableBlock { .. }
            | ServeRefusal::OwnMessage(_)
            | ServeRefusal::OwnCommand(_)
            | ServeRefusal::EmptyBlockTransactionsRequest { .. }
            | ServeRefusal::UploadTargetReached { .. }
            | ServeRefusal::BlockFilterRequest(_) => false,
        }
    }
}

impl fmt::Display for ServeRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeRefusal::FilteredBlockWithoutBloom => {
                formatter.write_str("a filtered block was asked of a node without NODE_BLOOM")
            }
            ServeRefusal::UnreadableBlock { block_hash } => {
                write!(
                    formatter,
                    "block {block_hash} could not be read back to be served"
                )
            }
            ServeRefusal::OwnMessage(message_error) => {
                write!(formatter, "our own message is invalid: {message_error}")
            }
            ServeRefusal::OwnCommand(command_error) => {
                write!(
                    formatter,
                    "our own message type is invalid: {command_error}"
                )
            }
            ServeRefusal::BelowNetworkLimitedThreshold { block_hash, depth } => write!(
                formatter,
                "block {block_hash}, {depth} below the tip, is below the NODE_NETWORK_LIMITED threshold"
            ),
            ServeRefusal::UploadTargetReached { block_hash } => write!(
                formatter,
                "historical block serving limit reached, block {block_hash} not sent"
            ),
            ServeRefusal::EmptyBlockTransactionsRequest { block_hash } => {
                write!(
                    formatter,
                    "getblocktxn for {block_hash} names no transaction"
                )
            }
            ServeRefusal::BlockTransactionIndexOutOfRange {
                block_hash,
                index,
                transaction_count,
            } => write!(
                formatter,
                "getblocktxn asks for transaction {index} of block {block_hash}, which holds {transaction_count}"
            ),
            ServeRefusal::BlockFilterRequest(refusal) => formatter.write_str(refusal.reason()),
        }
    }
}

/// The answer to a `getblocktxn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockTransactionsAnswer {
    /// This message: a `blocktxn`.
    Send(NetworkMessage),
    /// A block deeper than ten blocks
    QueuedAsGetData(InventoryEntry),
    /// No answer: the block is unknown, off the active chain, or not stored.
    Ignored,
    /// The request does not decode: it is dropped.
    Undecodable,
}

impl std::error::Error for ServeRefusal {}

/// The answer to a `getheaders`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadersAnswer {
    /// No answer at all, to an empty locator whose stop block is unknown or off the active chain.
    Ignored,
    /// A `headers` message with these headers, possibly none.
    Headers {
        /// The headers, in chain order.
        headers: Vec<BlockHeader>,
        /// What the peer now has of the node's chain, for the announcements of new blocks; `None`
        /// when nothing changed.
        best_header_sent: Option<BlockHash>,
    },
}

/// The node's active chain as it serves it, shared between the coordinator and the peers' reading
/// threads.
#[derive(Debug, Clone, Default)]
pub struct ServedChain {
    state: Arc<RwLock<ServedState>>,
    /// The most recent block, served from memory, under a lock of its own.
    most_recent: MostRecentBlockCache,
    /// The last block read for a `getblocktxn`.
    last_decoded: LastDecodedBlock,
    /// The blocks whose spent coins no message carries.
    too_large_spent_coins: TooLargeAnswers,
}

/// The last block read back and decoded for a `getblocktxn`, one of the ten under the tip: several
/// peers ask for transactions of the same one, and each request read and decoded it whole.
#[derive(Debug, Clone, Default)]
struct LastDecodedBlock {
    kept: Arc<Mutex<Option<DecodedBlock>>>,
}

#[derive(Debug, Clone)]
struct DecodedBlock {
    block_hash: BlockHash,
    block: Arc<Block>,
}

impl LastDecodedBlock {
    /// The block `block_hash`, stored at `place`: the one kept, or read, and kept in turn.
    fn block_at(
        &self,
        place: &StoredPlace,
        block_hash: &BlockHash,
    ) -> Result<Arc<Block>, ServeRefusal> {
        let kept = self.lock().clone();
        if let Some(kept) = kept
            && kept.block_hash == *block_hash
        {
            return Ok(kept.block);
        }
        let block_bytes = place.read(block_hash)?;
        let block = Block::decode_exact(&block_bytes).map(Arc::new);
        let block = block.map_err(|_| ServeRefusal::UnreadableBlock {
            block_hash: *block_hash,
        })?;
        *self.lock() = Some(DecodedBlock {
            block_hash: *block_hash,
            block: Arc::clone(&block),
        });
        Ok(block)
    }

    fn lock(&self) -> MutexGuard<'_, Option<DecodedBlock>> {
        // Poisoned or not, it holds one whole block or none.
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a peer may be served.
#[derive(Debug, Default)]
struct ServedState {
    /// The active chain's headers, from the genesis block, then the headers known beyond its tip on
    /// the same chain.
    headers: ChunkedHeaders,
    /// The height of each header of `headers`, checked against `headers`: the index of the chain
    /// they were published from, which the node's chains share ([`SharedBlockHeights`]).
    heights: SharedBlockHeights,
    /// Whether the node has a chain on its disk that is not published yet.
    is_awaited: bool,
    /// Where each block of the active chain is stored, from the genesis block: its length is the
    /// active chain's.
    positions: Vec<Option<BlockPosition>>,
    /// The blocks that left the active chain, still served while they are recent.
    stale_blocks: StaleBlocks,
    /// The active tip's chain work.
    active_tip_work: ChainWork,
    /// The chain's minimum work, below which no header is served.
    minimum_chain_work: ChainWork,
    /// The reader of the stored blocks, when the node stores them.
    reader: Option<Arc<StoredBlockReader>>,
    /// Whether the node prunes its blocks: it then serves the recent ones only.
    is_pruned: bool,
    /// Whether the operator asked for the reconciliation of payments.
    reconciles_payments: bool,
    /// Whether the node relays transactions: their `getdata` then go to the node's loop, which
    /// answers them from the mempool.
    transaction_relay: TransactionRelayMode,
    /// What the node keeps and serves of its history beyond pruning ([`crate::archive`]).
    history: ServedHistory,
    /// Where the spent coins of BIP-455 are read, when the node serves them
    /// ([`crate::swiftsync::serving`]).
    spent_coins: Option<UndoSource>,
    /// The basic filter index, when the node serves BIP157 to its peers (`-peerblockfilters`,
    /// [`crate::block_filter_serving`]).
    block_filters: Option<Arc<crate::block_filter_index::BlockFilterIndex>>,
    /// The memory gauge its bytes go to once the active chain changes, when set
    /// ([`crate::memory_owners`]).
    memory_owner: Option<MemoryOwner>,
}

/// The active chain to publish: its headers and the blocks' positions, from the genesis block, the
/// headers known beyond its tip, and its tip's work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveChainView {
    /// The headers of the active chain, then those known beyond its tip on the same chain, from the
    /// genesis block, in chunks shared with the header chain they come from.
    pub headers: ChunkedHeaders,
    /// The index those headers are recorded in, at their heights: the header chain's, shared
    /// ([`SharedBlockHeights::recording`] for headers recorded nowhere).
    pub heights: SharedBlockHeights,
    /// Where each block of the active chain is stored: as many as its blocks.
    pub positions: Vec<Option<BlockPosition>>,
    /// The active tip's chain work.
    pub active_tip_work: ChainWork,
}

impl ServedChain {
    /// Nothing to serve yet, for a chain of `minimum_chain_work`, blocks read with `reader` when
    /// the node stores them.
    #[must_use]
    pub fn new(minimum_chain_work: ChainWork, reader: Option<StoredBlockReader>) -> ServedChain {
        let state = ServedState {
            minimum_chain_work,
            reader: reader.map(Arc::new),
            ..ServedState::default()
        };
        ServedChain {
            state: Arc::new(RwLock::new(state)),
            most_recent: MostRecentBlockCache::new(),
            last_decoded: LastDecodedBlock::default(),
            too_large_spent_coins: TooLargeAnswers::default(),
        }
    }

    /// The node goes on from a chain that it holds, and that is about to be published: whoever asks for
    /// it meanwhile waits. Told that there is nothing, a peer would not ask again, and a new node that
    /// has no other peer would stay without the chain until the next block.
    pub fn await_the_chain_held(&self) {
        self.update(|state| state.is_awaited = true);
    }

    /// The chain held cannot be served before the headers of the peers have come: nobody waits.
    pub fn answer_without_the_chain_held(&self) {
        self.update(|state| state.is_awaited = false);
    }

    /// Whether a question about the chain is to be answered later.
    #[must_use]
    pub fn is_awaited(&self) -> bool {
        // As for `getheaders`: a poisoned lock serves nothing.
        self.state.read().is_ok_and(|state| state.is_awaited)
    }

    /// The most recent block, which the follower replaces and the peers are served from
    /// ([`crate::most_recent_block`]).
    #[must_use]
    pub fn most_recent_block(&self) -> &MostRecentBlockCache {
        &self.most_recent
    }

    /// Writes its bytes into the gauge of `owner` each time the active chain is published or
    /// extended ([`crate::memory_owners`]).
    pub fn measure_memory_as(&self, owner: MemoryOwner) {
        self.update(|state| state.memory_owner = Some(owner));
    }

    /// Sets its memory gauge, when it has one.
    fn probe_memory(&self) {
        let state = match self.state.read() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(owner) = state.memory_owner else {
            return;
        };
        crate::memory_owners::record_usize(owner, state.position_bytes());
    }

    /// Serves transactions from now on, or stops: set before any peer connects, since the relay
    /// flag of the `version` follows it.
    pub fn set_transaction_relay(&self, mode: TransactionRelayMode) {
        self.update(|state| state.transaction_relay = mode);
    }

    /// The active chain's headers, from the genesis block, in the chunks the served chain shares
    /// with the header chain (the last one copied when cut).
    #[must_use]
    pub fn active_headers(&self) -> ChunkedHeaders {
        // A lock poisoned by a reader that panicked: the state itself is whole, since readers never
        // change it.
        let state = match self.state.read() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut headers = state.headers.clone();
        headers.truncate(state.positions.len());
        headers
    }

    /// The index the heights of the headers served are read in, shared with the chain they were
    /// published from: what a chain published from these headers shares too.
    #[must_use]
    pub fn block_heights(&self) -> SharedBlockHeights {
        // A lock poisoned by a reader that panicked: the state itself is whole, since readers never
        // change it.
        let state = match self.state.read() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state.heights.clone()
    }

    /// The bytes of its own: where each block of the active chain is stored.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        let state = match self.state.read() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        state
            .position_bytes()
            .saturating_add(state.stale_blocks.heap_bytes())
    }

    /// Whether the node relays transactions.
    #[must_use]
    pub fn transaction_relay(&self) -> TransactionRelayMode {
        let Ok(state) = self.state.read() else {
            return TransactionRelayMode::Disabled;
        };
        state.transaction_relay
    }

    /// The services the node offers with what it serves: [`NODE_SERVICES`] when it stores its
    /// blocks.
    #[must_use]
    pub fn offered_services(&self) -> ServiceFlags {
        let Ok(state) = self.state.read() else {
            return ServiceFlags::NONE;
        };
        if state.reader.is_none() {
            return ServiceFlags::NONE;
        }
        let filter_services = if state.block_filters.is_some() {
            ServiceFlags::COMPACT_FILTERS
        } else {
            ServiceFlags::NONE
        };
        if state.serves_limited_history() {
            return PRUNED_NODE_SERVICES.union(filter_services);
        }
        NODE_SERVICES.union(filter_services)
    }

    /// Serves the history as `history` says from now on: set before any peer connects, since the
    /// `version` carries the services it decides.
    pub fn share_history(&self, history: ServedHistory) {
        self.update(|state| state.history = history);
    }

    /// Serves BIP157's filters from `index` from now on: set before any peer connects, since the
    /// `version` announces `NODE_COMPACT_FILTERS` (`-peerblockfilters`).
    pub fn share_block_filters(&self, index: Arc<crate::block_filter_index::BlockFilterIndex>) {
        self.update(|state| state.block_filters = Some(index));
    }

    /// The answer to a BIP157 request of `command`, `None` for another command
    /// ([`crate::block_filter_serving`]).
    #[must_use]
    pub fn answer_filter_request(
        &self,
        command: &str,
        payload: &[u8],
    ) -> Option<crate::block_filter_serving::FilterAnswer> {
        use crate::block_filter_serving::{
            FilterAnswer, FilterRequestRefusal, answer_request, decode_request,
        };
        let request = match decode_request(command, payload)? {
            Ok(request) => request,
            // A request that does not decode is dropped.
            Err(FilterRequestRefusal::Malformed) => return Some(FilterAnswer::Nothing),
            Err(refusal) => return Some(FilterAnswer::Disconnect(refusal)),
        };
        // The index is read from the disk: the lock of the served chain is not held then.
        let (chain, index) = {
            let Ok(state) = self.state.read() else {
                return Some(FilterAnswer::Nothing);
            };
            let chain = ChainToBlock {
                branch: state.stale_branch_to(&request.stop_hash()),
                headers: ServedHeaders::now_in(&state),
            };
            (chain, state.block_filters.clone())
        };
        Some(answer_request(request, &chain, index.as_deref()))
    }

    /// Serves BIP-455's spent coins from `source` from now on: set before any peer connects, since
    /// the handshake announces the feature ([`crate::swiftsync::serving`]).
    pub fn share_spent_coins(&self, source: UndoSource) {
        self.update(|state| state.spent_coins = Some(source));
    }

    /// Whether the node announces BIP-455's feature: it stores its blocks, reads their spent coins,
    /// and its history is validated.
    #[must_use]
    pub fn serves_spent_coins(&self) -> bool {
        let Ok(state) = self.state.read() else {
            return false;
        };
        let has_source = state.reader.is_some() && state.spent_coins.is_some();
        has_source && state.history.validity() == HistoryValidity::Validated
    }

    /// The answer to a `getbspent` of a peer that negotiated BIP-455
    /// ([`crate::swiftsync::serving`]): the block's spent coins, or silence.
    #[must_use]
    pub fn answer_getbspent(&self, request: &GetSpentCoins) -> SpentCoinsAnswer {
        let context = {
            // A lock poisoned by a publisher that panicked: serving nothing is safe.
            let Ok(state) = self.state.read() else {
                return SpentCoinsAnswer::Silent(SpentCoinsSilence::NoSource);
            };
            let height = state.active_height_of(&request.block_hash);
            let history = height.and_then(|height| {
                let blocks = state.history.blocks()?;
                let previous_block_hash = state.header_at(height)?.previous_block_hash;
                Some(crate::swiftsync::serving::HistoryUndo {
                    blocks,
                    height,
                    previous_block_hash,
                })
            });
            SpentCoinsContext {
                source: state.spent_coins.clone(),
                is_on_served_chain: height.is_some(),
                history_validity: state.history.validity(),
                history,
                too_large: self.too_large_spent_coins.clone(),
            }
        };
        answer_spent_coins(&context, request)
    }

    /// What the node keeps and serves of its history.
    #[must_use]
    pub fn history(&self) -> ServedHistory {
        let Ok(state) = self.state.read() else {
            return ServedHistory::default();
        };
        state.history.clone()
    }

    /// Records that the node prunes its blocks: it offers the services of a pruned node from now
    /// on.
    pub fn mark_pruned(&self) {
        self.update(|state| state.is_pruned = true);
    }

    /// Offers to reconcile payments to the peers met from now on ([`crate::reconciliation`]).
    pub fn mark_reconciling(&self) {
        self.update(|state| state.reconciles_payments = true);
    }

    /// Whether the node was asked to reconcile payments with its peers.
    #[must_use]
    pub fn reconciles_payments(&self) -> bool {
        self.state
            .read()
            .is_ok_and(|state| state.reconciles_payments)
    }

    /// Forgets where the blocks of the active chain stored in `pruned_files` were: those files were
    /// pruned, and their blocks are no longer served.
    pub fn forget_blocks_in_files(&self, pruned_files: &[u32]) {
        if pruned_files.is_empty() {
            return;
        }
        self.update(|state| {
            for position in &mut state.positions {
                let is_pruned =
                    position.is_some_and(|stored| pruned_files.contains(&stored.file_number));
                if is_pruned {
                    *position = None;
                }
            }
            state
                .stale_blocks
                .forget_stored_where(|block| pruned_files.contains(&block.position.file_number));
        });
    }

    /// Replaces what is served with `view`, reading its heights in the view's index.
    pub fn publish(&self, view: ActiveChainView) {
        self.update_measured(|state| {
            state.headers = view.headers;
            state.heights = view.heights;
            state.positions = view.positions;
            state.active_tip_work = view.active_tip_work;
            state.is_awaited = false;
        });
    }

    /// The headers known beyond the active tip are others, or more, and the active chain is the same.
    pub fn publish_headers(&self, headers: ChunkedHeaders, heights: SharedBlockHeights) {
        self.update(|state| {
            state.headers = headers;
            state.heights = heights;
        });
    }

    /// Extends the active chain by the blocks after its tip, already among the headers published,
    /// at `positions`, to a tip of `active_tip_work`.
    pub fn extend_active_chain(
        &self,
        positions: Vec<Option<BlockPosition>>,
        active_tip_work: ChainWork,
    ) {
        self.update_measured(|state| {
            state.positions.extend(positions);
            state.positions.truncate(state.headers.len());
            state.active_tip_work = active_tip_work;
        });
    }

    /// Connects `header`, stored at `position`, on the active tip, the new tip of
    /// `active_tip_work`; the headers known beyond the old tip are forgotten.
    pub fn push_active_block(
        &self,
        header: BlockHeader,
        position: Option<BlockPosition>,
        active_tip_work: ChainWork,
    ) {
        self.update(|state| {
            state.forget_headers_beyond_tip();
            let Ok(height) = u32::try_from(state.headers.len()) else {
                return;
            };
            let block_hash = header.block_hash();
            state.stale_blocks.forget(&block_hash);
            state.heights.record(&block_hash, height);
            state.headers.push(header);
            state.positions.push(position);
            state.active_tip_work = active_tip_work;
        });
    }

    /// Disconnects the active tip, the new tip of `active_tip_work`.
    pub fn pop_active_block(&self, active_tip_work: ChainWork) {
        self.update(|state| {
            // The tip's height stays in the shared index: a hash is checked against the header
            // served at its height, which is no longer this one.
            state.forget_headers_beyond_tip();
            state.keep_tip_as_stale();
            state.headers.pop();
            state.positions.pop();
            state.active_tip_work = active_tip_work;
        });
    }

    /// The answer to `request`.
    #[must_use]
    pub fn answer_getheaders(&self, request: &GetHeadersMessage) -> HeadersAnswer {
        // A lock poisoned by a publisher that panicked: serving nothing is safe, and the node stops
        // with that publisher anyway.
        let Ok(state) = self.state.read() else {
            return HeadersAnswer::Ignored;
        };
        state.answer_getheaders(request)
    }

    /// The answer to a `getblocks`.
    #[must_use]
    pub fn answer_getblocks(&self, request: &GetHeadersMessage) -> BlocksAfterLocator {
        // As for `getheaders`: a poisoned lock serves nothing.
        let Ok(state) = self.state.read() else {
            return BlocksAfterLocator::default();
        };
        state.blocks_after(request)
    }

    /// The height of the active tip.
    #[must_use]
    pub fn active_tip_height(&self) -> Option<u32> {
        // A poisoned lock serves nothing.
        self.state.read().ok()?.active_tip_height()
    }

    /// The hash of the active tip.
    #[must_use]
    pub fn active_tip_hash(&self) -> Option<BlockHash> {
        let state = self.state.read().ok()?;
        linked_headers::hash_at(&state.headers, state.active_tip_height()?)
    }

    /// The messages that answer a `getdata` of `entries` for a peer whose send buffer is empty, in
    /// the order.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub fn answer_getdata(
        &self,
        entries: &[InventoryEntry],
        peer_relays_transactions: bool,
    ) -> Result<Vec<NetworkMessage>, ServeRefusal> {
        self.answer_getdata_with_access(entries, peer_relays_transactions, HistoryAccess::AsAnyPeer)
    }

    /// [`ServedChain::answer_getdata`] for a peer of `access`: the units of a partial archive are
    /// served to a peer that negotiated it.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub fn answer_getdata_with_access(
        &self,
        entries: &[InventoryEntry],
        peer_relays_transactions: bool,
        access: HistoryAccess,
    ) -> Result<Vec<NetworkMessage>, ServeRefusal> {
        let mut requests: VecDeque<InventoryEntry> = entries.iter().copied().collect();
        let peer = GetDataPeer {
            relays_transactions: peer_relays_transactions,
            access,
            old_blocks: OldBlockSending::Allowed,
            filter: None,
        };
        self.answer_getdata_within(&mut requests, peer, MAX_SEND_BUFFER_BYTES)
    }

    /// Answers the head of `requests` while the answers fit in `room_bytes` of the peer's send
    /// buffer.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub fn answer_getdata_within(
        &self,
        requests: &mut VecDeque<InventoryEntry>,
        peer: GetDataPeer<'_>,
        room_bytes: usize,
    ) -> Result<Vec<NetworkMessage>, ServeRefusal> {
        let mut answers = Vec::new();
        let mut answered_bytes: usize = 0;
        while !requests.is_empty() && answered_bytes <= room_bytes {
            for answer in self.answer_one_getdata_call(requests, peer)? {
                answered_bytes = answered_bytes.saturating_add(queued_size_bytes(&answer));
                answers.push(answer);
            }
        }
        Ok(answers)
    }

    /// One call over the head of `requests`.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub(crate) fn answer_one_getdata_call(
        &self,
        requests: &mut VecDeque<InventoryEntry>,
        peer: GetDataPeer<'_>,
    ) -> Result<Vec<NetworkMessage>, ServeRefusal> {
        let transactions = take_leading_transactions(requests);
        let mut answers = Vec::new();
        if let Some(other) = requests.pop_front()
            && is_block(other.kind)
        {
            answers.extend(self.answer_block_entry(&other, peer)?);
        }
        answers.extend(not_found_for(&transactions, peer.relays_transactions)?);
        Ok(answers)
    }

    fn answer_block_entry(
        &self,
        entry: &InventoryEntry,
        peer: GetDataPeer<'_>,
    ) -> Result<Vec<NetworkMessage>, ServeRefusal> {
        let block_hash = BlockHash::from_hash(entry.hash);
        let is_filtered = entry.kind == FILTERED_BLOCK;
        if is_filtered && peer.filter.is_none() {
            return Err(ServeRefusal::FilteredBlockWithoutBloom);
        }
        if let Some(form) = form_at_the_tip(entry.kind)
            && let Some(found_here) = self
                .most_recent
                .get_found_here(&block_hash, PENDING_CONNECTION_WAIT)
        {
            return recent_block_answer(&found_here, form).map(|answer| vec![answer]);
        }
        // Whatever the wait came to, the request is then answered from what is served.
        let _outcome = self
            .most_recent
            .wait_while_pending(&block_hash, PENDING_CONNECTION_WAIT);
        let recent = self.most_recent.current();
        let planned = {
            let Ok(state) = self.state.read() else {
                return Ok(Vec::new());
            };
            // A filtered block costs as much to make as an old one to read.
            let is_costly = is_filtered || state.is_old(&block_hash);
            if peer.old_blocks == OldBlockSending::OverForToday && is_costly {
                return Err(ServeRefusal::UploadTargetReached { block_hash });
            }
            state.plan_block(entry, recent.as_deref(), peer.access)?
        };
        let Some(BlockPlan { form, place }) = planned else {
            return Ok(Vec::new());
        };
        if let Some(filter) = peer.filter.filter(|_| is_filtered) {
            let block_bytes = match (place, recent) {
                (Some(place), _) => place.read(&block_hash)?,
                (None, Some(recent)) => recent.block_bytes().to_vec(),
                (None, None) => return Ok(Vec::new()),
            };
            return filtered_block_answer(&block_bytes, block_hash, filter);
        }
        let answer = match (place, recent) {
            (Some(place), _) => {
                let block_bytes = place.read(&block_hash)?;
                stored_block_answer(block_bytes, block_hash, form)?
            }
            (None, Some(recent)) => recent_block_answer(&recent, form)?,
            (None, None) => return Ok(Vec::new()),
        };
        Ok(vec![answer])
    }

    /// The answer to a `getblocktxn` of `payload` (module documentation), the history served as to
    /// any peer.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub fn answer_getblocktxn(
        &self,
        payload: &[u8],
    ) -> Result<BlockTransactionsAnswer, ServeRefusal> {
        self.answer_getblocktxn_with_access(payload, HistoryAccess::AsAnyPeer)
    }

    /// [`ServedChain::answer_getblocktxn`] for a peer of `access`.
    ///
    /// # Errors
    ///
    /// [`ServeRefusal`]: a request the node disconnects the peer for.
    pub fn answer_getblocktxn_with_access(
        &self,
        payload: &[u8],
        access: HistoryAccess,
    ) -> Result<BlockTransactionsAnswer, ServeRefusal> {
        let Ok(request) = BlockTransactionsRequest::decode(&mut ByteReader::new(payload)) else {
            return Ok(BlockTransactionsAnswer::Undecodable);
        };
        if request.indexes.is_empty() {
            return Err(ServeRefusal::EmptyBlockTransactionsRequest {
                block_hash: request.block_hash,
            });
        }
        let recent = self
            .most_recent
            .get_once_kept(&request.block_hash, PENDING_CONNECTION_WAIT);
        if let Some(recent) = recent {
            return recent_block_transactions(&recent, &request);
        }
        let block_hash = request.block_hash;
        let planned = {
            let Ok(state) = self.state.read() else {
                return Ok(BlockTransactionsAnswer::Ignored);
            };
            state.plan_block_transactions(&block_hash, access)?
        };
        let place = match planned {
            BlockTransactionsPlan::Ignore => return Ok(BlockTransactionsAnswer::Ignored),
            BlockTransactionsPlan::QueueAsGetData => {
                let whole_block = InventoryEntry::witness_block(block_hash);
                return Ok(BlockTransactionsAnswer::QueuedAsGetData(whole_block));
            }
            BlockTransactionsPlan::Read(place) => place,
        };
        let block = self.last_decoded.block_at(&place, &block_hash)?;
        let answer = BlockTransactions {
            block_hash,
            transactions: transactions_at(&block, block_hash, &request.indexes)?,
        };
        let message = frame_of(BLOCK_TRANSACTIONS_COMMAND, answer.encode())?;
        Ok(BlockTransactionsAnswer::Send(message))
    }

    fn update(&self, change: impl FnOnce(&mut ServedState)) {
        // A lock poisoned by a reader that panicked: the state itself is whole, since readers never
        // change it.
        let mut state = match self.state.write() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        change(&mut state);
    }

    /// [`Self::update`], then its memory gauge set: the active chain's positions changed.
    fn update_measured(&self, change: impl FnOnce(&mut ServedState)) {
        self.update(change);
        self.probe_memory();
    }
}

/// The headers of the active chain at one moment, their chunks and index shared with the served
/// chain: what a BIP157 request is answered on.
struct ServedHeaders {
    headers: ChunkedHeaders,
    heights: SharedBlockHeights,
    tip_height: Option<u32>,
}

impl ServedHeaders {
    fn now_in(state: &ServedState) -> ServedHeaders {
        ServedHeaders {
            headers: state.headers.clone(),
            heights: state.heights.clone(),
            tip_height: state.active_tip_height(),
        }
    }
}

/// The chain that ends at a block somebody asks about: the active one, or, for a block that left it lately and is still
/// served, the way to that block.
struct ChainToBlock {
    headers: ServedHeaders,
    /// The blocks off the active chain, the first of them first, with their heights; none for a block on it.
    branch: Vec<(u32, BlockHash)>,
}

impl crate::block_filter_serving::FilterChain for ChainToBlock {
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        let off_the_chain = self.branch.iter().find(|(_, hash)| hash == block_hash);
        match off_the_chain {
            Some((height, _)) => Some(*height),
            None => self.headers.active_height_of(block_hash),
        }
    }

    fn active_hash_at(&self, height: u32) -> Option<BlockHash> {
        let is_past_the_fork = self
            .branch
            .first()
            .is_some_and(|(first_height, _)| height >= *first_height);
        if !is_past_the_fork {
            return self.headers.active_hash_at(height);
        }
        let on_the_branch = self.branch.iter().find(|(place, _)| *place == height);
        on_the_branch.map(|(_, hash)| *hash)
    }
}

impl crate::block_filter_serving::FilterChain for ServedHeaders {
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        let is_served_at = |height| is_block_at(&self.headers, height, block_hash);
        self.heights
            .height_of(block_hash, is_served_at)
            .filter(|height| Some(*height) <= self.tip_height)
    }

    fn active_hash_at(&self, height: u32) -> Option<BlockHash> {
        if Some(height) > self.tip_height {
            return None;
        }
        linked_headers::hash_at(&self.headers, height)
    }
}

impl ServedState {
    /// The bytes of where each block of the active chain is stored, at their capacity.
    fn position_bytes(&self) -> usize {
        let position_bytes = size_of::<Option<BlockPosition>>();
        self.positions.capacity().saturating_mul(position_bytes)
    }

    /// The height of the header `block_hash`, if it is served: a candidate of the shared index,
    /// checked against the headers served.
    fn height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        let headers = &self.headers;
        let is_served_at = |height: u32| is_block_at(headers, height, block_hash);
        self.heights.height_of(block_hash, is_served_at)
    }

    /// The height of the active tip, if there is one.
    fn active_tip_height(&self) -> Option<u32> {
        let block_count = u32::try_from(self.positions.len()).ok()?;
        block_count.checked_sub(1)
    }

    /// The height of `block_hash` if it is on the active chain.
    fn active_height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        let height = self.height_of(block_hash)?;
        let tip_height = self.active_tip_height()?;
        if height > tip_height {
            return None;
        }
        Some(height)
    }

    fn header_at(&self, height: u32) -> Option<&BlockHeader> {
        let index = usize::try_from(height).ok()?;
        self.headers.get(index)
    }

    /// Whether the node serves its history as a pruned node does (BIP159): it prunes, or stands on
    /// a snapshot not validated, and is not a full archive whose history is validated.
    fn serves_limited_history(&self) -> bool {
        self.is_pruned && !self.history.offers_whole_history()
    }

    /// The refusal, by a pruned node, of a block more than 288 + 2 below its tip, so as not to leak
    /// its prune height, whether it still holds the block or not.
    fn check_network_limited_threshold(
        &self,
        block_hash: &BlockHash,
        height: u32,
        access: HistoryAccess,
    ) -> Result<(), ServeRefusal> {
        if !self.serves_limited_history() || access == HistoryAccess::WhateverIsHeld {
            return Ok(());
        }
        let Some(tip_height) = self.active_tip_height() else {
            return Ok(());
        };
        let depth = tip_height.saturating_sub(height);
        let deepest_served =
            NETWORK_LIMITED_MIN_BLOCKS.saturating_add(NETWORK_LIMITED_RACE_BUFFER_BLOCKS);
        let is_kept_unit = self.history.serves_kept_height(height, access);
        if depth > deepest_served && !is_kept_unit {
            return Err(ServeRefusal::BelowNetworkLimitedThreshold {
                block_hash: *block_hash,
                depth,
            });
        }
        Ok(())
    }

    /// Whether the block at `height` is close enough to a recent tip to be served in compact form.
    fn serves_compact_at(&self, height: u32) -> bool {
        let Some(tip_height) = self.active_tip_height() else {
            return false;
        };
        let is_near_tip = height.saturating_add(MAX_COMPACT_BLOCK_DEPTH) >= tip_height;
        let tip_time = self.header_at(tip_height).map_or(0, |tip| tip.time);
        is_near_tip && is_recent(tip_time)
    }

    /// Where the active block `block_hash` is stored, and its height, if it is served: on the
    /// active chain, stored, and the node reading its blocks.
    fn served_block_place(&self, block_hash: &BlockHash) -> Option<(BlockPosition, u32)> {
        let height = self.active_height_of(block_hash)?;
        let index = usize::try_from(height).ok()?;
        let position = self.positions.get(index).copied().flatten()?;
        self.reader.as_ref()?;
        Some((position, height))
    }

    /// The active tip is about to leave the chain: still served while it is recent, if it is
    /// stored.
    fn keep_tip_as_stale(&mut self) {
        let Some(height) = self.active_tip_height() else {
            return;
        };
        let position = self.positions.last().copied().flatten();
        let (Some(header), Some(position)) = (self.header_at(height).copied(), position) else {
            return;
        };
        self.stale_blocks.add(StaleBlock {
            header,
            block_hash: header.block_hash(),
            height,
            chain_work: self.active_tip_work,
            position,
        });
    }

    /// The block `block_hash`, off the active chain
    fn stale_block(&self, block_hash: &BlockHash) -> Option<StaleBlock> {
        let tip_header = *self.header_at(self.active_tip_height()?)?;
        let tip = TipToJudgeBy {
            header: tip_header,
            chain_work: self.active_tip_work,
        };
        self.stale_blocks.served(block_hash, tip)
    }

    /// The blocks from the active chain to `block_hash`, itself included, when it is served off that chain; none
    /// otherwise.
    fn stale_branch_to(&self, block_hash: &BlockHash) -> Vec<(u32, BlockHash)> {
        let mut branch = Vec::new();
        let mut next = *block_hash;
        while let Some(block) = self.stale_block(&next) {
            branch.push((block.height, block.block_hash));
            next = block.header.previous_block_hash;
        }
        if self.active_height_of(&next).is_none() {
            // The way back is not known to its end.
            return Vec::new();
        }
        branch.reverse();
        branch
    }

    /// The height of `block_hash`, on the active chain or served off it.
    fn requestable_height_of(&self, block_hash: &BlockHash) -> Option<u32> {
        self.active_height_of(block_hash)
            .or_else(|| Some(self.stale_block(block_hash)?.height))
    }

    /// Where the block `block_hash` is read, if it is served: the active chainstate's storage, or
    /// the history's directory under a snapshot ([`crate::archive::history_blocks`]).
    fn place_of(&self, block_hash: &BlockHash) -> Option<StoredPlace> {
        if let Some(stale) = self.stale_block(block_hash) {
            return Some(StoredPlace {
                files: StoredFiles::Active(Arc::clone(self.reader.as_ref()?)),
                position: stale.position,
                height: stale.height,
            });
        }
        if let Some((position, height)) = self.served_block_place(block_hash) {
            return Some(StoredPlace {
                files: StoredFiles::Active(Arc::clone(self.reader.as_ref()?)),
                position,
                height,
            });
        }
        let height = self.history_block_height(block_hash)?;
        let blocks = self.history.blocks()?;
        let position = blocks.positions().position_at(height)?;
        Some(StoredPlace {
            files: StoredFiles::History(blocks),
            position,
            height,
        })
    }

    /// The height of the active block `block_hash` when the history's directory holds it.
    fn history_block_height(&self, block_hash: &BlockHash) -> Option<u32> {
        let height = self.active_height_of(block_hash)?;
        let blocks = self.history.blocks()?;
        blocks.positions().position_at(height)?;
        Some(height)
    }

    /// What `getblocktxn` handler does of `block_hash`, a block that is not the most recent one.
    fn plan_block_transactions(
        &self,
        block_hash: &BlockHash,
        access: HistoryAccess,
    ) -> Result<BlockTransactionsPlan, ServeRefusal> {
        let Some(place) = self.place_of(block_hash) else {
            return Ok(BlockTransactionsPlan::Ignore);
        };
        let tip_height = self.active_tip_height().unwrap_or(place.height);
        if place.height.saturating_add(MAX_BLOCK_TRANSACTIONS_DEPTH) < tip_height {
            // The node turns the request into a `getdata` of the whole block, which meets the
            // pruned node's threshold: checked at once, the same refusal the node makes when it
            // comes to that `getdata`.
            self.check_network_limited_threshold(block_hash, place.height, access)?;
            return Ok(BlockTransactionsPlan::QueueAsGetData);
        }
        Ok(BlockTransactionsPlan::Read(place))
    }

    /// Keeps the headers of the active chain only: the heights of those beyond stay in the shared
    /// index, each checked against the header served at its height.
    fn forget_headers_beyond_tip(&mut self) {
        let block_count = self.positions.len();
        self.headers.truncate(block_count);
    }

    fn answer_getheaders(&self, request: &GetHeadersMessage) -> HeadersAnswer {
        let Some(tip_height) = self.active_tip_height() else {
            return HeadersAnswer::Headers {
                headers: Vec::new(),
                best_header_sent: None,
            };
        };
        if self.active_tip_work < self.minimum_chain_work {
            return HeadersAnswer::Headers {
                headers: Vec::new(),
                best_header_sent: None,
            };
        }
        let start_height = if request.locator.hashes().is_empty() {
            if let Some(stale) = self.stale_block(&request.stop_hash) {
                return HeadersAnswer::Headers {
                    headers: vec![stale.header],
                    best_header_sent: Some(stale.block_hash),
                };
            }
            let Some(stop_height) = self.active_height_of(&request.stop_hash) else {
                return HeadersAnswer::Ignored;
            };
            stop_height
        } else {
            self.fork_with(request.locator.hashes(), tip_height)
                .saturating_add(1)
        };
        let headers = self.headers_from(start_height, tip_height, &request.stop_hash);
        let tip_hash = self.header_at(tip_height).map(BlockHeader::block_hash);
        let best_header_sent = headers.last().map(BlockHeader::block_hash).or(tip_hash);
        HeadersAnswer::Headers {
            headers,
            best_header_sent,
        }
    }

    /// The blocks after the fork with the locator of `request`, up to its stop hash, that block
    /// left out, or the tip.
    fn blocks_after(&self, request: &GetHeadersMessage) -> BlocksAfterLocator {
        let mut blocks = BlocksAfterLocator::default();
        let Some(tip_height) = self.active_tip_height() else {
            return blocks;
        };
        let fork_height = self.fork_with(request.locator.hashes(), tip_height);
        for height in fork_height.saturating_add(1)..=tip_height {
            let Some(header) = self.header_at(height) else {
                break;
            };
            let block_hash = header.block_hash();
            if block_hash == request.stop_hash || !self.keeps_block_at(height, tip_height) {
                break;
            }
            blocks.hashes.push(block_hash);
            if blocks.hashes.len() >= MAX_BLOCKS_PER_GETBLOCKS {
                blocks.continues_after = Some(block_hash);
                break;
            }
        }
        blocks
    }

    /// Whether the block at `height` is worth announcing: a node that prunes keeps it stored, and
    /// will for an hour.
    fn keeps_block_at(&self, height: u32, tip_height: u32) -> bool {
        if !self.is_pruned {
            return true;
        }
        let is_stored = usize::try_from(height)
            .ok()
            .and_then(|index| self.positions.get(index))
            .is_some_and(Option::is_some);
        let depth = tip_height.saturating_sub(height);
        is_stored && depth < PRUNED_BLOCKS_LIKELY_KEPT
    }

    /// The height of the first locator hash on the active chain.
    fn fork_with(&self, locator: &[BlockHash], tip_height: u32) -> u32 {
        for block_hash in locator {
            let Some(height) = self.height_of(block_hash) else {
                continue;
            };
            return height.min(tip_height);
        }
        0
    }

    /// The headers from `start_height` to the tip at `tip_height`, at most `MAX_HEADERS_RESULTS`,
    /// stopping after `stop_hash`.
    fn headers_from(
        &self,
        start_height: u32,
        tip_height: u32,
        stop_hash: &BlockHash,
    ) -> Vec<BlockHeader> {
        let stop_height = self
            .height_of(stop_hash)
            .filter(|height| *height >= start_height);
        let last_height = stop_height.map_or(tip_height, |height| height.min(tip_height));
        let count = last_height.saturating_add(1).saturating_sub(start_height);
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        let mut headers = Vec::with_capacity(count.min(MAX_HEADERS_PER_MESSAGE));
        for height in start_height..=last_height {
            let Some(header) = self.header_at(height) else {
                break;
            };
            headers.push(*header);
            if headers.len() >= MAX_HEADERS_PER_MESSAGE {
                break;
            }
        }
        headers
    }

    /// Answers `entry`: the most recent block from memory when it is `recent`, any other from the
    /// disk; `None` for a block not served.
    /// Whether the block `block_hash` is a week older than the last header known.
    fn is_old(&self, block_hash: &BlockHash) -> bool {
        let time_of = |height: u32| Some(self.header_at(height)?.time);
        let last_height = self.headers.len().checked_sub(1);
        let last_time = last_height
            .and_then(|height| u32::try_from(height).ok())
            .and_then(time_of);
        let own_time = self.height_of(block_hash).and_then(time_of);
        match (last_time, own_time) {
            (Some(last_time), Some(own_time)) => {
                last_time.saturating_sub(own_time) > OLD_BLOCK_AGE_SECONDS
            }
            (None, _) | (_, None) => false,
        }
    }

    fn plan_block(
        &self,
        entry: &InventoryEntry,
        recent: Option<&MostRecentBlock>,
        access: HistoryAccess,
    ) -> Result<Option<BlockPlan>, ServeRefusal> {
        let block_hash = BlockHash::from_hash(entry.hash);
        if let Some(height) = self.requestable_height_of(&block_hash) {
            self.check_network_limited_threshold(&block_hash, height, access)?;
        }
        let is_recent = recent.is_some_and(|kept| kept.block_hash() == block_hash);
        if is_recent
            && self.served_block_place(&block_hash).is_none()
            && self.stale_block(&block_hash).is_none()
        {
            return Ok(None);
        }
        let Some(place) = self.place_of(&block_hash) else {
            return Ok(None);
        };
        let form = if entry.kind == COMPACT_BLOCK && self.serves_compact_at(place.height) {
            BlockForm::Compact
        } else if entry.kind == InventoryKind::BLOCK {
            BlockForm::WithoutWitnesses
        } else {
            BlockForm::Whole
        };
        Ok(Some(BlockPlan {
            form,
            place: (!is_recent).then_some(place),
        }))
    }
}

/// The files a served block is read from.
enum StoredFiles {
    /// The active chainstate's.
    Active(Arc<StoredBlockReader>),
    /// The history's, under a snapshot.
    History(Arc<HistoryBlocks>),
}

/// Where a served block is read.
struct StoredPlace {
    files: StoredFiles,
    position: BlockPosition,
    height: u32,
}

impl StoredPlace {
    /// The bytes of the block `block_hash`, read back and checked against its hash
    fn read(&self, block_hash: &BlockHash) -> Result<Vec<u8>, ServeRefusal> {
        let bytes = match &self.files {
            StoredFiles::Active(reader) => reader.read_block(self.position, block_hash),
            StoredFiles::History(blocks) => blocks.reader().read_block(self.position, block_hash),
        };
        bytes.map_err(|_| ServeRefusal::UnreadableBlock {
            block_hash: *block_hash,
        })
    }
}

/// What a `getblocktxn` comes to.
enum BlockTransactionsPlan {
    /// Nothing: the block is not served.
    Ignore,
    /// The block is too deep: it is sent whole, as for a `getdata`.
    QueueAsGetData,
    /// Its transactions, from the block read there.
    Read(StoredPlace),
}

/// How a block answers a `getdata`.
struct BlockPlan {
    form: BlockForm,
    /// Where it is read; `None` for the most recent block, kept in memory.
    place: Option<StoredPlace>,
}

/// The form of a block sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockForm {
    /// As a compact block (BIP152).
    Compact,
    /// Without its witnesses (`MSG_BLOCK`).
    WithoutWitnesses,
    /// Its bytes.
    Whole,
}

/// The form that a `getdata` of `kind` asks a block at the tip in; `None` for a kind that no block is given in.
fn form_at_the_tip(kind: InventoryKind) -> Option<BlockForm> {
    match kind {
        COMPACT_BLOCK => Some(BlockForm::Compact),
        InventoryKind::BLOCK => Some(BlockForm::WithoutWitnesses),
        InventoryKind::WITNESS_BLOCK => Some(BlockForm::Whole),
        _other => None,
    }
}

/// The `block_hash` stored, whose bytes are `block_bytes`, in `form`.
fn stored_block_answer(
    block_bytes: Vec<u8>,
    block_hash: BlockHash,
    form: BlockForm,
) -> Result<NetworkMessage, ServeRefusal> {
    match form {
        BlockForm::Compact => compact_block_answer(block_bytes, block_hash),
        BlockForm::WithoutWitnesses => block_message(without_witnesses(&block_bytes, block_hash)?),
        BlockForm::Whole => block_message(block_bytes),
    }
}

/// The most recent block `recent` in `form`: its compact form as first pushed, its bytes, or its
/// bytes without witnesses.
fn recent_block_answer(
    recent: &MostRecentBlock,
    form: BlockForm,
) -> Result<NetworkMessage, ServeRefusal> {
    match form {
        BlockForm::Compact => frame_of(COMPACT_BLOCK_COMMAND, recent.compact_payload().to_vec()),
        BlockForm::WithoutWitnesses => block_message(without_witnesses(
            recent.block_bytes(),
            recent.block_hash(),
        )?),
        BlockForm::Whole => block_message(recent.block_bytes().to_vec()),
    }
}

/// What a `getdata`'s answers depend on in the peer that sent it.
#[derive(Debug, Clone, Copy)]
pub struct GetDataPeer<'link> {
    /// The peer asked for transaction relay: its transactions not found get a `notfound`.
    pub relays_transactions: bool,
    /// The history it may be served ([`HistoryAccess`]).
    pub access: HistoryAccess,
    pub old_blocks: OldBlockSending,
    /// Its filter, when the node takes one from it: a filtered block is given to nobody else.
    pub filter: Option<&'link PeerFilter>,
}

/// Whether the blocks older than a week still leave today (`-maxuploadtarget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldBlockSending {
    Allowed,
    /// The node keeps what it may still send for the new ones.
    OverForToday,
}

/// The `blocktxn` answering `request` from the most recent block, whatever its validation has come
/// to.
fn recent_block_transactions(
    recent: &MostRecentBlock,
    request: &BlockTransactionsRequest,
) -> Result<BlockTransactionsAnswer, ServeRefusal> {
    let payload = recent
        .block_transactions_payload(request)
        .map_err(
            |out_of_range| ServeRefusal::BlockTransactionIndexOutOfRange {
                block_hash: request.block_hash,
                index: out_of_range.index,
                transaction_count: out_of_range.transaction_count,
            },
        )?;
    let message = frame_of(BLOCK_TRANSACTIONS_COMMAND, payload)?;
    Ok(BlockTransactionsAnswer::Send(message))
}

/// Whether a tip of header time `tip_time_seconds` is recent.
pub(crate) fn is_recent(tip_time_seconds: u32) -> bool {
    let now_seconds = crate::clock::unix_seconds();
    let window_seconds = DIRECT_FETCH_BLOCK_INTERVALS.saturating_mul(TARGET_BLOCK_SPACING_SECONDS);
    u64::from(tip_time_seconds) > now_seconds.saturating_sub(window_seconds)
}

/// The compact form of the stored block `block_bytes`, with a fresh nonce; the whole block with its
/// witnesses when the system gives no randomness for the nonce, the other valid answer.
fn compact_block_answer(
    block_bytes: Vec<u8>,
    block_hash: BlockHash,
) -> Result<NetworkMessage, ServeRefusal> {
    let block = Block::decode_exact(&block_bytes)
        .map_err(|_| ServeRefusal::UnreadableBlock { block_hash })?;
    let compact = random_compact_nonce().and_then(|nonce| compact_block_from(&block, nonce));
    match compact {
        Some(compact) => frame_of(COMPACT_BLOCK_COMMAND, compact.encode()),
        None => block_message(block_bytes),
    }
}

/// The block `block_bytes` for a light wallet: the proof that the payments `filter` lets through are in it (BIP37), then
/// these payments, which the wallet could not ask for one by one. Nothing for a peer without a filter.
fn filtered_block_answer(
    block_bytes: &[u8],
    block_hash: BlockHash,
    filter: &PeerFilter,
) -> Result<Vec<NetworkMessage>, ServeRefusal> {
    if !filter.is_given() {
        return Ok(Vec::new());
    }
    let block = Block::decode_exact(block_bytes)
        .map_err(|_| ServeRefusal::UnreadableBlock { block_hash })?;
    let mut txids = Vec::with_capacity(block.transactions.len());
    let mut given = Vec::new();
    for transaction in &block.transactions {
        let txid = transaction.txid();
        txids.push(txid);
        if filter.lets_through(&txid, transaction) {
            given.push((txid, transaction));
        }
    }
    let proved: Vec<Txid> = given.iter().map(|(txid, _)| *txid).collect();
    let proof = TransactionsProof::new(block.header, &txids, &proved);
    let mut answers = vec![frame_of(FILTERED_BLOCK_COMMAND, proof.encode())?];
    for (_, transaction) in given {
        let bytes = transaction.encode(TransactionEncoding::WithoutWitness);
        answers.push(frame_of(TRANSACTION_COMMAND, bytes)?);
    }
    Ok(answers)
}

/// The transactions of `block` at `indexes`, with their witnesses.
fn transactions_at(
    block: &Block,
    block_hash: BlockHash,
    indexes: &[u16],
) -> Result<Vec<ReceivedTransaction>, ServeRefusal> {
    let mut transactions = Vec::with_capacity(indexes.len());
    for index in indexes {
        let position = usize::from(*index);
        let Some(transaction) = block.transactions.get(position) else {
            return Err(ServeRefusal::BlockTransactionIndexOutOfRange {
                block_hash,
                index: *index,
                transaction_count: block.transactions.len(),
            });
        };
        transactions.push(ReceivedTransaction::from_transaction(transaction.clone()));
    }
    Ok(transactions)
}

/// A message of type `command_text` carrying `payload`.
fn frame_of(command_text: &str, payload: Vec<u8>) -> Result<NetworkMessage, ServeRefusal> {
    let command = CommandName::from_text(command_text).map_err(ServeRefusal::OwnCommand)?;
    Ok(NetworkMessage::Unknown(MessageFrame { command, payload }))
}

/// The block `block_bytes` serialized without its witnesses, for a `MSG_BLOCK` request.
fn without_witnesses(block_bytes: &[u8], block_hash: BlockHash) -> Result<Vec<u8>, ServeRefusal> {
    let block = Block::decode_exact(block_bytes)
        .map_err(|_| ServeRefusal::UnreadableBlock { block_hash })?;
    Ok(block.encode(TransactionEncoding::WithoutWitness))
}

/// A `block` message carrying `payload` as it is: the bytes stored are the network format.
fn block_message(payload: Vec<u8>) -> Result<NetworkMessage, ServeRefusal> {
    frame_of(BLOCK_COMMAND, payload)
}

/// The `notfound` the node sends for `transactions`: the node holds none; nothing when the peer did
/// not ask for transaction relay, or when there is none.
fn not_found_for(
    transactions: &[InventoryEntry],
    peer_relays_transactions: bool,
) -> Result<Option<NetworkMessage>, ServeRefusal> {
    if transactions.is_empty() || !peer_relays_transactions {
        return Ok(None);
    }
    let list = InventoryList::new(transactions.to_vec()).map_err(ServeRefusal::OwnMessage)?;
    Ok(Some(NetworkMessage::NotFound(list)))
}

/// Takes the transaction entries at the head of `requests`.
fn take_leading_transactions(requests: &mut VecDeque<InventoryEntry>) -> Vec<InventoryEntry> {
    let transaction_count = requests
        .iter()
        .take_while(|entry| is_transaction(entry.kind))
        .count();
    requests.drain(..transaction_count).collect()
}

fn is_transaction(kind: InventoryKind) -> bool {
    kind == InventoryKind::TRANSACTION
        || kind == WITNESS_TRANSACTION_ID
        || kind == WITNESS_TRANSACTION
}

fn is_block(kind: InventoryKind) -> bool {
    kind == InventoryKind::BLOCK
        || kind == FILTERED_BLOCK
        || kind == COMPACT_BLOCK
        || kind == InventoryKind::WITNESS_BLOCK
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, PROTOCOL_VERSION};
    use bitcoin2050_p2p::message::{
        BlockLocator, GetHeadersMessage, InventoryEntry, InventoryKind, NetworkMessage,
        ServiceFlags,
    };
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

    use super::{
        ActiveChainView, BlockTransactionsAnswer, COMPACT_BLOCK, FILTERED_BLOCK, HeadersAnswer,
        ServeRefusal, ServedChain, WITNESS_TRANSACTION_ID,
    };
    use crate::chain_work::ChainWork;
    use crate::compact_block::{BlockTransactions, BlockTransactionsRequest};
    use crate::handshake::NODE_SERVICES;
    use crate::most_recent_block::MostRecentBlock;
    use crate::storage::NodeStorage;
    use crate::test_blocks::{genesis_bytes, genesis_hash, genesis_header, spend_of_seed};
    use bitcoin2050_primitives::{Block, ByteReader};

    /// `count` headers, each on the one before it, from regtest's genesis block.
    fn chain_of(count: usize) -> Vec<BlockHeader> {
        let mut headers = vec![genesis_header()];
        while headers.len() < count {
            let mut next = genesis_header();
            next.previous_block_hash = headers.last().unwrap().block_hash();
            next.nonce = u32::try_from(headers.len()).unwrap();
            headers.push(next);
        }
        headers
    }

    /// A served chain of `count` blocks, all active, none stored, above its minimum work.
    fn served_chain_of(count: usize) -> (ServedChain, Vec<BlockHeader>) {
        let headers = chain_of(count);
        let served = ServedChain::new(ChainWork::ZERO, None);
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &headers.clone().into(),
            ),
            headers: headers.clone().into(),
            positions: vec![None; count],
            active_tip_work: ChainWork::from_u128(1),
        });
        (served, headers)
    }

    /// More headers have come from the peers, and no block: the active chain is served as it was, where its blocks
    /// are included.
    #[test]
    fn neutral_headers_published_alone_leave_the_active_chain() {
        const ACTIVE_BLOCKS: usize = 4;
        let (served, _) = served_chain_of(ACTIVE_BLOCKS);
        let more: super::ChunkedHeaders = chain_of(2 * ACTIVE_BLOCKS).into();
        let heights = bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(&more);
        let before = served.active_tip_hash();

        served.publish_headers(more.clone(), heights);

        assert_eq!(
            (served.active_tip_height(), served.active_tip_hash()),
            (Some(3), before)
        );
        let state = served.state.read().unwrap();
        assert_eq!(state.headers, more);
        assert_eq!(state.positions, vec![None; ACTIVE_BLOCKS]);
        assert_eq!(state.active_tip_work, ChainWork::from_u128(1));
    }

    /// The served chain holds the headers it is given in the chunks it is given, shared with the
    /// header chain they come from: none is copied, whatever the length.
    #[test]
    fn derived_the_served_chain_shares_the_header_chains_chunks() {
        let headers = chain_of(bitcoin2050_p2p::chunked_headers::HEADER_CHUNK_LEN * 2 + 3);
        let header_chain_headers = super::ChunkedHeaders::from(headers.clone());
        let served = ServedChain::new(ChainWork::ZERO, None);
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &header_chain_headers,
            ),
            headers: header_chain_headers.clone(),
            positions: vec![None; headers.len()],
            active_tip_work: ChainWork::from_u128(1),
        });
        let shared_after_publish = served
            .state
            .read()
            .unwrap()
            .headers
            .shared_chunk_count(&header_chain_headers);
        let mut next = *headers.last().unwrap();
        next.previous_block_hash = next.block_hash();
        served.push_active_block(next, None, ChainWork::from_u128(2));

        let state = served.state.read().unwrap();
        assert_eq!(shared_after_publish, 3);
        assert_eq!(state.headers.shared_chunk_count(&header_chain_headers), 2);
        assert_eq!(header_chain_headers.len(), headers.len());
        assert_eq!(state.headers.len(), headers.len() + 1);
    }

    /// The zero hash: the "no stop", as many headers as allowed.
    fn no_stop_hash() -> BlockHash {
        BlockHash::from_hash(Hash256::ZERO)
    }

    fn getheaders(locator: Vec<BlockHash>, stop_hash: BlockHash) -> GetHeadersMessage {
        GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: BlockLocator::new(locator).unwrap(),
            stop_hash,
        }
    }

    fn sent(answer: HeadersAnswer) -> (Vec<BlockHeader>, Option<BlockHash>) {
        match answer {
            HeadersAnswer::Headers {
                headers,
                best_header_sent,
            } => (headers, best_header_sent),
            HeadersAnswer::Ignored => panic!("no answer"),
        }
    }

    fn scratch_directory(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-served-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        directory
    }

    /// A served chain of the genesis block alone, stored in `directory`.
    fn stored_genesis(directory: &Path) -> ServedChain {
        let mut storage = NodeStorage::open(directory, NetworkMagic::REGTEST).unwrap();
        storage.add_header(0, genesis_header());
        let position = storage
            .store_block(&genesis_hash(), &genesis_bytes(), 1)
            .unwrap();
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &vec![genesis_header()].into(),
            ),
            headers: vec![genesis_header()].into(),
            positions: vec![Some(position)],
            active_tip_work: ChainWork::from_u128(1),
        });
        served
    }

    fn entry(kind: InventoryKind, block_hash: BlockHash) -> InventoryEntry {
        InventoryEntry {
            kind,
            hash: *block_hash.as_hash(),
        }
    }

    #[test]
    fn passing_headers_after_the_locators_fork_are_served_to_the_tip() {
        let (served, headers) = served_chain_of(10);

        let answer =
            served.answer_getheaders(&getheaders(vec![headers[3].block_hash()], no_stop_hash()));

        let (sent_headers, best_header_sent) = sent(answer);
        assert_eq!(sent_headers, headers[4..].to_vec());
        assert_eq!(best_header_sent, Some(headers[9].block_hash()));
    }

    /// A stop block the peer already has, or that the chain does not hold, stops nothing
    #[test]
    fn neutral_a_stop_block_before_the_fork_or_unknown_stops_nothing() {
        let (served, headers) = served_chain_of(10);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([0xab; 32]));

        for stop_hash in [headers[2].block_hash(), headers[4].block_hash(), unknown] {
            let request = getheaders(vec![headers[4].block_hash()], stop_hash);
            let (sent_headers, _) = sent(served.answer_getheaders(&request));

            assert_eq!(sent_headers, headers[5..].to_vec());
        }
    }

    fn hashes_of(headers: &[BlockHeader]) -> Vec<BlockHash> {
        headers.iter().map(BlockHeader::block_hash).collect()
    }

    #[test]
    fn passing_getblocks_is_answered_by_the_blocks_after_the_locators_fork() {
        let (served, headers) = served_chain_of(10);

        let answer =
            served.answer_getblocks(&getheaders(vec![headers[3].block_hash()], no_stop_hash()));

        assert_eq!(answer.hashes, hashes_of(&headers[4..]));
        assert_eq!(answer.continues_after, None);
    }

    /// The node stops before the stop block, where `getheaders` stops after it.
    #[test]
    fn inverse_getblocks_leaves_the_stop_block_out_where_getheaders_sends_it() {
        let (served, headers) = served_chain_of(10);
        let request = getheaders(vec![headers[3].block_hash()], headers[6].block_hash());

        let blocks = served.answer_getblocks(&request);
        let (sent_headers, _) = sent(served.answer_getheaders(&request));

        assert_eq!(blocks.hashes, hashes_of(&headers[4..6]));
        assert_eq!(sent_headers, headers[4..=6].to_vec());
    }

    /// The five hundredth block cuts the answer, and is the one whose request makes the node tell
    /// its tip.
    #[test]
    fn derived_an_answer_to_getblocks_is_cut_at_five_hundred_blocks() {
        let (served, headers) = served_chain_of(super::MAX_BLOCKS_PER_GETBLOCKS + 20);

        let cut = served.answer_getblocks(&getheaders(Vec::new(), no_stop_hash()));
        let last_sent = headers[super::MAX_BLOCKS_PER_GETBLOCKS].block_hash();
        let rest = served.answer_getblocks(&getheaders(vec![last_sent], no_stop_hash()));

        assert_eq!(super::MAX_BLOCKS_PER_GETBLOCKS, 500);
        assert_eq!(cut.hashes, hashes_of(&headers[1..=500]));
        assert_eq!(cut.continues_after, Some(last_sent));
        assert_eq!(rest.hashes, hashes_of(&headers[501..]));
        assert_eq!(rest.continues_after, None);
    }

    /// A node that prunes announces none of the blocks it no longer has.
    #[test]
    fn breaking_a_pruned_node_announces_no_block_it_does_not_keep() {
        let (served, headers) = served_chain_of(10);
        let request = getheaders(vec![headers[3].block_hash()], no_stop_hash());
        served.mark_pruned();

        let answer = served.answer_getblocks(&request);

        assert_eq!(answer, super::BlocksAfterLocator::default());
    }

    #[test]
    fn neutral_getblocks_at_the_tip_or_without_a_chain_announces_nothing() {
        let (served, headers) = served_chain_of(10);
        let at_the_tip = getheaders(vec![headers[9].block_hash()], no_stop_hash());
        let empty_chain = ServedChain::new(ChainWork::ZERO, None);

        let nothing = super::BlocksAfterLocator::default();
        assert_eq!(served.answer_getblocks(&at_the_tip), nothing);
        assert_eq!(empty_chain.answer_getblocks(&at_the_tip), nothing);
        assert_eq!(served.active_tip_hash(), Some(headers[9].block_hash()));
        assert_eq!(empty_chain.active_tip_hash(), None);
    }

    #[test]
    fn passing_a_stored_block_is_served_as_stored() {
        let directory = scratch_directory("witness");
        let served = stored_genesis(&directory);

        let answers = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap();

        let [NetworkMessage::Unknown(frame)] = answers.as_slice() else {
            panic!("not one block: {answers:?}");
        };
        assert_eq!(frame.command.as_text(), "block");
        assert_eq!(frame.payload, genesis_bytes());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A stored block that a reorganisation takes off the chain is still served, its header alone
    /// and whole, until the tip is a month past it; then neither is, as a block never seen.
    #[test]
    fn inverse_a_block_off_the_chain_is_served_for_a_month() {
        let directory = scratch_directory("stale");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        storage.add_header(0, genesis_header());
        let position = storage
            .store_block(&genesis_hash(), &genesis_bytes(), 1)
            .unwrap();
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        // The one block there is to store stands here for the second of a chain.
        let first = BlockHeader {
            nonce: 1,
            ..genesis_header()
        };
        let headers = super::ChunkedHeaders::from(vec![first, genesis_header()]);
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(&headers),
            headers,
            positions: vec![None, Some(position)],
            active_tip_work: ChainWork::from_u128(2),
        });
        let tip_after = |days: u32| BlockHeader {
            nonce: 2,
            time: genesis_header().time + days * 86_400,
            ..genesis_header()
        };
        let requests = [InventoryEntry::witness_block(genesis_hash())];
        let header_alone = getheaders(Vec::new(), genesis_hash());

        served.pop_active_block(ChainWork::from_u128(1));
        served.push_active_block(tip_after(29), None, ChainWork::from_u128(3));
        let recent_header = sent(served.answer_getheaders(&header_alone));
        let recent_block = served.answer_getdata(&requests, true).unwrap();
        served.push_active_block(tip_after(31), None, ChainWork::from_u128(4));
        let old_header = served.answer_getheaders(&header_alone);
        let old_block = served.answer_getdata(&requests, true).unwrap();

        assert_eq!(
            recent_header,
            (vec![genesis_header()], Some(genesis_hash()))
        );
        let [NetworkMessage::Unknown(frame)] = recent_block.as_slice() else {
            panic!("not one block: {recent_block:?}");
        };
        assert_eq!(frame.payload, genesis_bytes());
        assert_eq!(old_header, HeadersAnswer::Ignored);
        assert_eq!(old_block, Vec::new());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Below the minimum chain work, an empty `headers`, and what the peer has stays as it was.
    #[test]
    fn breaking_below_the_minimum_work_the_answer_is_empty() {
        let headers = chain_of(3);
        let served = ServedChain::new(ChainWork::from_u128(1_000), None);
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &headers.clone().into(),
            ),
            headers: headers.clone().into(),
            positions: vec![None; 3],
            active_tip_work: ChainWork::from_u128(999),
        });

        let answer =
            served.answer_getheaders(&getheaders(vec![headers[0].block_hash()], no_stop_hash()));

        assert_eq!(
            answer,
            HeadersAnswer::Headers {
                headers: Vec::new(),
                best_header_sent: None
            }
        );
    }

    /// A filtered block asked of a node without `NODE_BLOOM` ends the connection.
    #[test]
    fn breaking_a_filtered_block_request_is_refused() {
        let (served, headers) = served_chain_of(2);

        let refused =
            served.answer_getdata(&[entry(FILTERED_BLOCK, headers[1].block_hash())], true);

        assert_eq!(refused, Err(ServeRefusal::FilteredBlockWithoutBloom));
    }

    /// An empty locator asks for the stop block's header alone: none when it is off the active
    /// chain.
    #[test]
    fn breaking_an_empty_locator_for_an_unknown_stop_block_gets_no_answer() {
        let (served, _) = served_chain_of(3);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([3; 32]));

        let answer = served.answer_getheaders(&getheaders(Vec::new(), unknown));

        assert_eq!(answer, HeadersAnswer::Ignored);
    }

    /// A block the node does not have gets silence, never `notfound`; a block not stored either.
    #[test]
    fn neutral_a_missing_or_unstored_block_gets_silence() {
        let (served, headers) = served_chain_of(3);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([7; 32]));
        let requests = [
            InventoryEntry::witness_block(unknown),
            InventoryEntry::witness_block(headers[2].block_hash()),
        ];

        let answers = served.answer_getdata(&requests, true).unwrap();

        assert_eq!(answers, Vec::new());
    }

    /// Transactions get `notfound` only from a peer that asked for transaction relay.
    #[test]
    fn neutral_transactions_get_notfound_only_when_the_peer_relays() {
        let (served, _) = served_chain_of(1);
        let transaction = entry(
            WITNESS_TRANSACTION_ID,
            BlockHash::from_hash(Hash256::from_bytes([1; 32])),
        );

        let relaying = served.answer_getdata(&[transaction], true).unwrap();
        let not_relaying = served.answer_getdata(&[transaction], false).unwrap();

        let [NetworkMessage::NotFound(list)] = relaying.as_slice() else {
            panic!("not one notfound: {relaying:?}");
        };
        assert_eq!(list.entries(), &[transaction]);
        assert_eq!(not_relaying, Vec::new());
    }

    /// A locator hash beyond the tip, on the same chain: the peer has the node's chain, nothing is
    /// sent, and it has the tip.
    #[test]
    fn neutral_a_peer_ahead_of_the_node_gets_no_header() {
        let headers = chain_of(6);
        let served = ServedChain::new(ChainWork::ZERO, None);
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &headers.clone().into(),
            ),
            headers: headers.clone().into(),
            positions: vec![None; 4],
            active_tip_work: ChainWork::from_u128(1),
        });

        let answer =
            served.answer_getheaders(&getheaders(vec![headers[5].block_hash()], no_stop_hash()));

        let (sent_headers, best_header_sent) = sent(answer);
        assert_eq!(sent_headers, Vec::new());
        assert_eq!(best_header_sent, Some(headers[3].block_hash()));
    }

    /// A block disconnected, then another connected in its place: the new branch is served, the old
    /// block no longer.
    #[test]
    fn inverse_a_disconnected_tip_is_no_longer_served_and_its_replacement_is() {
        let (served, headers) = served_chain_of(4);
        let mut replacement = headers[3];
        replacement.nonce = 99;

        served.pop_active_block(ChainWork::from_u128(1));
        served.push_active_block(replacement, None, ChainWork::from_u128(2));

        let answer =
            served.answer_getheaders(&getheaders(vec![headers[2].block_hash()], no_stop_hash()));
        let (sent_headers, _) = sent(answer);
        assert_eq!(sent_headers, vec![replacement]);
        let old_tip = served.answer_getheaders(&getheaders(Vec::new(), headers[3].block_hash()));
        assert_eq!(old_tip, HeadersAnswer::Ignored);
    }

    /// At most the 2,000 headers per answer; and an answer stops at its stop hash.
    #[test]
    fn derived_an_answer_holds_at_most_2000_headers_and_stops_at_the_stop_hash() {
        let (served, headers) = served_chain_of(MAX_HEADERS_PER_MESSAGE + 10);

        let full =
            served.answer_getheaders(&getheaders(vec![headers[0].block_hash()], no_stop_hash()));
        let stopped = served.answer_getheaders(&getheaders(
            vec![headers[0].block_hash()],
            headers[5].block_hash(),
        ));

        let (full_headers, full_best) = sent(full);
        assert_eq!(full_headers.len(), MAX_HEADERS_PER_MESSAGE);
        assert_eq!(
            full_best,
            Some(headers[MAX_HEADERS_PER_MESSAGE].block_hash())
        );
        let (stopped_headers, _) = sent(stopped);
        assert_eq!(stopped_headers, headers[1..=5].to_vec());
    }

    /// The order for a `getdata`: the transactions at the head, then one block, then their
    /// `notfound`.
    #[test]
    fn derived_getdata_follows_the_order_and_the_services_follow_the_storage() {
        let directory = scratch_directory("order");
        let served = stored_genesis(&directory);
        let transaction = entry(
            InventoryKind::TRANSACTION,
            BlockHash::from_hash(Hash256::from_bytes([2; 32])),
        );
        let requests = [
            transaction,
            entry(COMPACT_BLOCK, genesis_hash()),
            transaction,
        ];

        let answers = served.answer_getdata(&requests, true).unwrap();

        let kinds: Vec<&str> = answers
            .iter()
            .map(|answer| match answer {
                NetworkMessage::Unknown(_) => "block",
                NetworkMessage::NotFound(_) => "notfound",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, vec!["block", "notfound", "notfound"]);
        assert_eq!(served.offered_services(), NODE_SERVICES);
        assert_eq!(
            ServedChain::default().offered_services(),
            ServiceFlags::NONE
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A pruned node offers BIP159's limited services, not `NODE_NETWORK`.
    #[test]
    fn passing_a_pruned_node_offers_the_limited_services() {
        let directory = scratch_directory("pruned-services");
        let served = stored_genesis(&directory);

        served.mark_pruned();

        assert_eq!(
            served.offered_services(),
            crate::handshake::PRUNED_NODE_SERVICES
        );
        assert!(!served.offered_services().contains(ServiceFlags::NETWORK));
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A block whose file was pruned gets the silence, never an error.
    #[test]
    fn breaking_a_pruned_block_is_no_longer_served() {
        let directory = scratch_directory("pruned-block");
        let served = stored_genesis(&directory);

        served.forget_blocks_in_files(&[1]);
        let served_before = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap();
        served.forget_blocks_in_files(&[0]);

        let answers = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap();
        assert_eq!(
            served_before.len(),
            1,
            "another file's pruning changes nothing"
        );
        assert_eq!(answers, Vec::new());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// Forgetting where blocks were stored leaves their headers served as they were.
    #[test]
    fn neutral_forgetting_blocks_keeps_their_headers_served() {
        let directory = scratch_directory("pruned-headers");
        let served = stored_genesis(&directory);

        served.forget_blocks_in_files(&[0]);

        let answer = served.answer_getheaders(&getheaders(Vec::new(), genesis_hash()));
        let (sent_headers, _) = sent(answer);
        assert_eq!(sent_headers, [genesis_header()]);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The `getblocktxn` payload asking `indexes` of `block_hash`.
    fn getblocktxn_payload(block_hash: BlockHash, indexes: Vec<u16>) -> Vec<u8> {
        BlockTransactionsRequest {
            block_hash,
            indexes,
        }
        .encode()
    }

    /// A second request for the same block reads no file: the block is kept as it was decoded.
    #[test]
    fn derived_a_second_getblocktxn_of_the_same_block_reads_no_file() {
        let directory = scratch_directory("blocktxn-kept");
        let served = stored_genesis(&directory);
        let request = getblocktxn_payload(genesis_hash(), vec![0]);
        let answer = || served.answer_getblocktxn(&request);

        let first = answer().unwrap();
        std::fs::write(directory.join("blocks-00000.dat"), []).unwrap();
        let without_its_file = answer().unwrap();
        served.last_decoded.lock().take().unwrap();
        let without_the_block_kept = answer();

        assert!(matches!(first, BlockTransactionsAnswer::Send(_)));
        assert_eq!(without_its_file, first);
        assert_eq!(
            without_the_block_kept,
            Err(ServeRefusal::UnreadableBlock {
                block_hash: genesis_hash()
            })
        );
    }

    #[test]
    fn passing_getblocktxn_of_a_stored_tip_block_gets_its_transactions() {
        let directory = scratch_directory("blocktxn");
        let served = stored_genesis(&directory);

        let answer = served
            .answer_getblocktxn(&getblocktxn_payload(genesis_hash(), vec![0]))
            .unwrap();

        let BlockTransactionsAnswer::Send(NetworkMessage::Unknown(frame)) = answer else {
            panic!("no blocktxn: {answer:?}");
        };
        assert_eq!(frame.command.as_text(), "blocktxn");
        let decoded = BlockTransactions::decode(&mut ByteReader::new(&frame.payload)).unwrap();
        assert_eq!(decoded.block_hash, genesis_hash());
        assert_eq!(decoded.transactions.len(), 1);
        let genesis = Block::decode_exact(&genesis_bytes()).unwrap();
        assert_eq!(decoded.transactions[0].transaction, genesis.transactions[0]);
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn breaking_getblocktxn_past_the_blocks_transactions_is_misbehaviour() {
        let directory = scratch_directory("blocktxn-range");
        let served = stored_genesis(&directory);

        let refused = served
            .answer_getblocktxn(&getblocktxn_payload(genesis_hash(), vec![0, 1]))
            .unwrap_err();

        assert_eq!(
            refused,
            ServeRefusal::BlockTransactionIndexOutOfRange {
                block_hash: genesis_hash(),
                index: 1,
                transaction_count: 1,
            }
        );
        assert!(refused.is_misbehaviour());
        std::fs::remove_dir_all(&directory).ok();
    }

    #[test]
    fn breaking_getblocktxn_without_an_index_disconnects_without_misbehaviour() {
        let directory = scratch_directory("blocktxn-empty");
        let served = stored_genesis(&directory);

        let refused = served
            .answer_getblocktxn(&getblocktxn_payload(genesis_hash(), Vec::new()))
            .unwrap_err();

        assert_eq!(
            refused,
            ServeRefusal::EmptyBlockTransactionsRequest {
                block_hash: genesis_hash()
            }
        );
        assert!(!refused.is_misbehaviour());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// An unknown block gets silence, and bytes that do not decode are dropped.
    #[test]
    fn neutral_getblocktxn_of_an_unknown_block_or_garbage_gets_no_answer() {
        let directory = scratch_directory("blocktxn-unknown");
        let served = stored_genesis(&directory);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        assert_eq!(
            served.answer_getblocktxn(&getblocktxn_payload(unknown, vec![0])),
            Ok(BlockTransactionsAnswer::Ignored)
        );
        assert_eq!(
            served.answer_getblocktxn(&[1, 2, 3]),
            Ok(BlockTransactionsAnswer::Undecodable)
        );
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A compact block asked of an old tip (regtest's genesis, of 2011) is answered with the whole
    /// block with its witnesses.
    #[test]
    fn inverse_a_compact_request_of_an_old_tip_gets_the_whole_block() {
        let directory = scratch_directory("compact-old");
        let served = stored_genesis(&directory);

        let answers = served
            .answer_getdata(&[entry(COMPACT_BLOCK, genesis_hash())], false)
            .unwrap();

        let [NetworkMessage::Unknown(frame)] = answers.as_slice() else {
            panic!("one answer expected: {answers:?}");
        };
        assert_eq!(frame.command.as_text(), "block");
        assert_eq!(frame.payload, genesis_bytes());
        std::fs::remove_dir_all(&directory).ok();
    }
    /// A block on the genesis block, of three transactions, its bytes, and its decoding: what the
    /// follower keeps as the most recent block.
    fn block_on_genesis() -> (Block, Vec<u8>) {
        let mut header = genesis_header();
        header.previous_block_hash = genesis_hash();
        let block = Block {
            header,
            transactions: vec![spend_of_seed(1), spend_of_seed(2), spend_of_seed(3)],
        };
        let bytes = block.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
        (block, bytes)
    }

    fn as_most_recent(block: &Block, bytes: &[u8]) -> MostRecentBlock {
        let decoded = Block::decode_exact_with_identifiers(bytes).unwrap();
        let compact = crate::compact_relay::compact_block_from(block, 3).unwrap();
        MostRecentBlock::new(bytes.to_vec(), &decoded, compact).unwrap()
    }

    /// Keeps `block` as the most recent block of `served`, being connected.
    fn keep_as_most_recent(served: &ServedChain, block: &Block, bytes: &[u8]) {
        let kept = as_most_recent(block, bytes);
        served.most_recent_block().replace(kept);
    }

    /// A peer told by its header asks for the block at once, in one of three forms: none waits for the connection, which here
    /// never ends.
    #[test]
    fn passing_a_block_found_here_is_given_before_its_connection_in_the_form_asked() {
        let directory = scratch_directory("found-here");
        let served = stored_genesis(&directory);
        let (block, bytes) = block_on_genesis();
        let kept = as_most_recent(&block, &bytes);
        let short_form = kept.compact_payload().to_vec();
        served.most_recent_block().replace_with_found_here(kept);
        let forms = [
            (COMPACT_BLOCK, "cmpctblock", short_form),
            (InventoryKind::WITNESS_BLOCK, "block", bytes),
            (
                InventoryKind::BLOCK,
                "block",
                block.encode(bitcoin2050_primitives::TransactionEncoding::WithoutWitness),
            ),
        ];

        for (kind, command, payload) in forms {
            let answers = served
                .answer_getdata(&[entry(kind, block.header.block_hash())], true)
                .unwrap();
            let [NetworkMessage::Unknown(frame)] = answers.as_slice() else {
                panic!("one answer expected: {answers:?}");
            };
            assert_eq!(frame.command.as_text(), command);
            assert_eq!(frame.payload, payload);
        }
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The most recent block's transactions are served before it is connected: it is on no chain
    /// the node serves yet.
    #[test]
    fn passing_getblocktxn_of_the_most_recent_block_is_answered_before_its_connection() {
        let directory = scratch_directory("recent-blocktxn");
        let served = stored_genesis(&directory);
        let (block, bytes) = block_on_genesis();
        keep_as_most_recent(&served, &block, &bytes);

        let answer = served
            .answer_getblocktxn(&getblocktxn_payload(block.header.block_hash(), vec![2]))
            .unwrap();

        let BlockTransactionsAnswer::Send(NetworkMessage::Unknown(frame)) = answer else {
            panic!("no blocktxn: {answer:?}");
        };
        let decoded = BlockTransactions::decode(&mut ByteReader::new(&frame.payload)).unwrap();
        assert_eq!(decoded.transactions[0].transaction, block.transactions[2]);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// An index past the most recent block's transactions is the misbehaviour, as for a block read
    /// from the disk.
    #[test]
    fn breaking_getblocktxn_past_the_most_recent_blocks_transactions_is_misbehaviour() {
        let directory = scratch_directory("recent-blocktxn-range");
        let served = stored_genesis(&directory);
        let (block, bytes) = block_on_genesis();
        keep_as_most_recent(&served, &block, &bytes);
        let block_hash = block.header.block_hash();

        let refusal = served
            .answer_getblocktxn(&getblocktxn_payload(block_hash, vec![3]))
            .unwrap_err();

        assert_eq!(
            refusal,
            ServeRefusal::BlockTransactionIndexOutOfRange {
                block_hash,
                index: 3,
                transaction_count: 3,
            }
        );
        assert!(refusal.is_misbehaviour());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// The memory replaces the disk, never the conditions: the most recent block, no longer being
    /// connected and on no chain served, gets silence to `getdata`.
    #[test]
    fn neutral_the_most_recent_block_off_the_served_chain_gets_silence() {
        let directory = scratch_directory("recent-off-chain");
        let served = stored_genesis(&directory);
        let (block, bytes) = block_on_genesis();
        keep_as_most_recent(&served, &block, &bytes);
        served.most_recent_block().settle();

        let answers = served
            .answer_getdata(
                &[InventoryEntry::witness_block(block.header.block_hash())],
                true,
            )
            .unwrap();

        assert_eq!(answers, Vec::new());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A `getdata` of the most recent block while it is being connected waits for the connection,
    /// then gets the block.
    #[test]
    fn inverse_a_getdata_during_the_connection_is_answered_once_connected() {
        let directory = scratch_directory("recent-pending");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        storage.add_header(0, genesis_header());
        let genesis_position = storage
            .store_block(&genesis_hash(), &genesis_bytes(), 1)
            .unwrap();
        let (block, bytes) = block_on_genesis();
        storage.add_header(1, block.header);
        let block_hash = block.header.block_hash();
        let position = storage.store_block(&block_hash, &bytes, 3).unwrap();
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &vec![genesis_header()].into(),
            ),
            headers: vec![genesis_header()].into(),
            positions: vec![Some(genesis_position)],
            active_tip_work: ChainWork::from_u128(1),
        });
        keep_as_most_recent(&served, &block, &bytes);
        let connecting = served.clone();
        let header = block.header;
        let connection = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            connecting.push_active_block(header, Some(position), ChainWork::from_u128(2));
            connecting.most_recent_block().settle();
        });

        let answers = served
            .answer_getdata(&[InventoryEntry::witness_block(block_hash)], true)
            .unwrap();
        connection.join().unwrap();

        let [NetworkMessage::Unknown(frame)] = answers.as_slice() else {
            panic!("not one block: {answers:?}");
        };
        assert_eq!(frame.payload, bytes);
        std::fs::remove_dir_all(&directory).ok();
    }
    /// A pruned node's chain of `block_count` blocks, the genesis block stored and readable at
    /// height 0, the others unstored.
    fn pruned_chain_storing_genesis(directory: &Path, block_count: usize) -> ServedChain {
        let mut storage = NodeStorage::open(directory, NetworkMagic::REGTEST).unwrap();
        storage.add_header(0, genesis_header());
        let genesis_position = storage
            .store_block(&genesis_hash(), &genesis_bytes(), 1)
            .unwrap();
        let mut positions = vec![None; block_count];
        positions[0] = Some(genesis_position);
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &chain_of(block_count).into(),
            ),
            headers: chain_of(block_count).into(),
            positions,
            active_tip_work: ChainWork::from_u128(1),
        });
        served.mark_pruned();
        served
    }

    /// A pruned node asked for a block more than 288 + 2 below its tip refuses it and disconnects
    /// the peer, without discouraging it, even when it still holds the block.
    #[test]
    fn breaking_a_pruned_node_refuses_a_block_below_the_limited_threshold() {
        let directory = scratch_directory("limited-threshold");
        let served = pruned_chain_storing_genesis(&directory, 292);

        let refusal = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap_err();

        assert_eq!(
            refusal,
            ServeRefusal::BelowNetworkLimitedThreshold {
                block_hash: genesis_hash(),
                depth: 291,
            }
        );
        assert!(!refusal.is_misbehaviour());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// At 288 + 2 below the tip exactly, the block is still served by a pruned node.
    #[test]
    fn neutral_a_pruned_node_serves_a_block_at_the_threshold() {
        let directory = scratch_directory("limited-at-threshold");
        let served = pruned_chain_storing_genesis(&directory, 291);

        let answers = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap();

        let [NetworkMessage::Unknown(frame)] = answers.as_slice() else {
            panic!("not one block: {answers:?}");
        };
        assert_eq!(frame.payload, genesis_bytes());
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A node that keeps every block serves any depth: the threshold is a pruned node's.
    #[test]
    fn inverse_a_full_node_serves_a_block_below_the_threshold() {
        let directory = scratch_directory("limited-full-node");
        let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
        storage.add_header(0, genesis_header());
        let position = storage
            .store_block(&genesis_hash(), &genesis_bytes(), 1)
            .unwrap();
        let mut positions = vec![None; 400];
        positions[0] = Some(position);
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        served.publish(ActiveChainView {
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &chain_of(400).into(),
            ),
            headers: chain_of(400).into(),
            positions,
            active_tip_work: ChainWork::from_u128(1),
        });

        let answers = served
            .answer_getdata(&[InventoryEntry::witness_block(genesis_hash())], true)
            .unwrap();

        assert_eq!(answers.len(), 1);
        std::fs::remove_dir_all(&directory).ok();
    }

    /// A `getblocktxn` of a block deeper than ten blocks turns into a `getdata` of the whole block:
    /// below the threshold, a pruned node refuses it the same way.
    #[test]
    fn derived_a_deep_getblocktxn_meets_the_same_threshold() {
        let directory = scratch_directory("limited-blocktxn");
        let served = pruned_chain_storing_genesis(&directory, 300);
        // Refused by its depth: its file is not looked at.
        std::fs::write(directory.join("blocks-00000.dat"), []).unwrap();

        let refusal = served
            .answer_getblocktxn(&getblocktxn_payload(genesis_hash(), vec![0]))
            .unwrap_err();

        assert_eq!(
            refusal,
            ServeRefusal::BelowNetworkLimitedThreshold {
                block_hash: genesis_hash(),
                depth: 299,
            }
        );
        std::fs::remove_dir_all(&directory).ok();
    }
}

/// The background chainstate's served chain sharing the active chain's index of heights instead of
/// keeping one of its own.
#[cfg(test)]
mod shared_heights_tests {
    use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
    use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{ActiveChainView, ServedChain};
    use crate::chain_work::ChainWork;

    /// `count` headers, each on the one before it.
    fn linked_headers(count: u32) -> Vec<BlockHeader> {
        let mut headers: Vec<BlockHeader> = Vec::new();
        for height in 0..count {
            let previous_block_hash = headers
                .last()
                .map_or_else(BlockHash::default, BlockHeader::block_hash);
            headers.push(BlockHeader {
                version: 4,
                previous_block_hash,
                merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
                time: 1_700_000_000 + height,
                bits: 0x207f_ffff,
                nonce: height,
            });
        }
        headers
    }

    /// The active chain's index of `headers`.
    fn active_heights(headers: &[BlockHeader]) -> SharedBlockHeights {
        SharedBlockHeights::recording(&headers.to_vec().into())
    }

    /// A served chain of the first `count` of `headers`, its heights read in `heights`.
    fn served_of(
        headers: &[BlockHeader],
        count: usize,
        heights: &SharedBlockHeights,
    ) -> ServedChain {
        let served = ServedChain::new(ChainWork::ZERO, None);
        let mut chunked = ChunkedHeaders::new();
        for header in headers.iter().take(count) {
            chunked.push(*header);
        }
        served.publish(ActiveChainView {
            headers: chunked,
            heights: heights.clone(),
            positions: vec![None; count],
            active_tip_work: ChainWork::from_u128(1),
        });
        served
    }

    fn height_in(served: &ServedChain, header: &BlockHeader) -> Option<u32> {
        served.state.read().unwrap().height_of(&header.block_hash())
    }

    #[test]
    fn passing_heights_are_read_in_the_shared_index() {
        let headers = linked_headers(20);
        let heights = active_heights(&headers);

        let served = served_of(&headers, 12, &heights);

        for (height, header) in (0_u32..).zip(&headers).take(12) {
            assert_eq!(height_in(&served, header), Some(height));
        }
    }

    #[test]
    fn breaking_a_block_beyond_the_headers_served_is_not_served() {
        let headers = linked_headers(20);
        let heights = active_heights(&headers);

        let served = served_of(&headers, 12, &heights);

        assert_eq!(height_in(&served, &headers[15]), None);
    }

    #[test]
    fn neutral_a_served_chain_never_published_has_an_index_of_its_own() {
        let served = ServedChain::new(ChainWork::ZERO, None);
        let headers = linked_headers(3);

        served.push_active_block(headers[0], None, ChainWork::from_u128(1));

        assert_eq!(height_in(&served, &headers[0]), Some(0));
        assert_eq!(served.block_heights().len(), 1);
    }

    #[test]
    fn inverse_a_block_pushed_on_the_tip_is_found_then_left_once_popped() {
        let headers = linked_headers(20);
        let heights = active_heights(&headers[..12]);
        let served = served_of(&headers, 12, &heights);

        served.push_active_block(headers[12], None, ChainWork::from_u128(2));

        assert_eq!(height_in(&served, &headers[12]), Some(12));
        served.pop_active_block(ChainWork::from_u128(1));
        assert_eq!(height_in(&served, &headers[12]), None);
        assert_eq!(heights.len(), 13);
    }

    #[test]
    fn derived_a_served_chain_shares_the_index_it_was_published_with() {
        let headers = linked_headers(20);
        let heights = active_heights(&headers);

        let served = served_of(&headers, 12, &heights);

        assert!(served.block_heights().is_shared_with(&heights));
        assert_eq!(heights.len(), 20);
        assert_eq!(
            served.heap_bytes(),
            12 * size_of::<Option<super::BlockPosition>>()
        );
    }
}
