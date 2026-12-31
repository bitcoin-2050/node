//! The blocks of a chain whose headers are known, from every connected peer at once, handed over in
//! chain order and in batches as the `validation` crate's validator takes them.

use std::collections::HashMap;
use std::fmt;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_consensus::NetworkParameters;
use bitcoin2050_p2p::constants::PROTOCOL_VERSION;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::{
    GetHeadersMessage, InventoryEntry, InventoryList, MessageError, NetworkMessage,
};
use bitcoin2050_primitives::{
    BlockHash, BlockHeader, ByteReader, DecodeError, Hash256, IdentifiedBlock,
};
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, BlockBatch, ReceivedBatch, SourceWaker,
};
use bitcoin2050_validation::check::{CheckedRules, DecodedBlocks};

use crate::awaited_block::ValidationWait;
use crate::block_memory::{waiting_block_bytes, waiting_copy_bytes};
use crate::block_rules::{
    CheckedDownloadError, ContextualFacts, ReceiptRefusal, contextual_facts_along,
};
use crate::block_scheduler::{BlockScheduler, Receipt, SlowPeer};
use crate::block_spill::{BlockSpill, SpillError, SpillPeaks, SpilledBlock};
use crate::chain::ChainName;
use crate::chainstate_share::ChainstateRole;
use crate::clock::Instant;
use crate::coins_cache::worst_cache_growth_of;
use crate::download_rates::{DownloadRates, WholeDownload, WorkingPeer, is_judged_by_rate};
use crate::header_rules::ChainAncestry;
use crate::lent_blocks::{self, HistoryPriority, LentBlocks, LentCounts, LoanRequest, PeerLoad};
use crate::logging::LogCategory;
use crate::memory_owners::{self, MemoryOwner};
use crate::misbehaviour::DropCause;
use crate::outbound_upkeep::OutboundTimings;
use crate::peer::PeerError;
use crate::peer_pool::{ConnectionKind, PeerEvent, PeerId, PeerPool, PeerStanding};
use crate::receipt_check::{
    CheckedCopy, CopiedBlock, CopyRefusal, DEFAULT_RECEIPT_CHECK_THREADS, ExpectedBlock,
    ReceiptCheckers, ReceiptJob, ReceivedCopy, VerdictOrder, WaitingCopy, check_job,
    mutation_of_copy,
};
use crate::services::peer_facts::InFlightHeights;
use crate::services::sync_publication::answer_during_initial_sync;
use crate::shared_chain::{EarlyEnd, SharedChain, shared_chain_of};

mod own_blocks;
pub mod read_back;
mod stopping;

pub use own_blocks::{OwnBlockReader, OwnBlocks, OwnPlace};
pub use read_back::read_back_spilled;
pub use stopping::DownloadStop;

use read_back::ReadBackThreads;

/// How long a batch may take to fill, from its first block.
const LONGEST_BATCH_FILLING: Duration = Duration::from_secs(1);

/// How long the download waits for an event before it looks again at the slow peers: well under the
/// shortest stalling timeout of 2 s.
const EVENT_WAIT: Duration = Duration::from_millis(100);
/// How long one round of the download waits for an event while its next batch waits for the
/// validation, which ends the wait when it starts that batch ([`PeerEvent::BatchStarted`]).
const TEND_EVENT_WAIT: Duration = Duration::from_millis(1);

/// Why a block could not be downloaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadError {
    /// The link to the peer failed.
    Peer(PeerError),
    /// The next block did not come in time.
    Timeout {
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
    },
    /// The peer held the window back past the stalling timeout.
    Stalling {
        /// The height of the block it held back.
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
    },
    /// The peer's rate lagged the others' by more than the allowed deviation over the last sample
    /// period ([`crate::download_rates`]).
    LaggingRate {
        /// Its bytes of blocks a second.
        rate_bytes_per_second: u64,
        /// The mean of the peers sampled.
        mean_bytes_per_second: u64,
    },
    /// No connected peer has a block we need, and no other peer may join.
    BlockNotFound {
        /// The block it named.
        block_hash: BlockHash,
    },
    /// The peer sent another block than the next one expected.
    UnexpectedBlock {
        /// The height expected.
        height: u32,
        /// The hash the header chain holds there.
        expected: BlockHash,
        /// The hash of the block received.
        received: BlockHash,
    },
    /// The block's header hashes as expected, but the rest does not decode as a block.
    UndecodableBlock {
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
        /// Where and why the decoding stopped.
        decode_error: DecodeError,
    },
    /// The peer sent a block we did not ask it for.
    UnrequestedBlock {
        /// The hash of the block received, if its header decodes.
        received: Option<BlockHash>,
    },
    /// More blocks than heights fit in 32 bits.
    HeightOverflow,
    /// The download was given no contextual facts for the block at this height: a fault of the
    /// node, which computes them for every block it fetches.
    MissingContext {
        /// The block's height.
        height: u32,
    },
    /// A block handed over in order was never kept when its copy passed: a fault of the node.
    LostBlock {
        /// The block's height.
        height: u32,
    },
    /// The copy of a block spilled to disk while it waited for its turn did not come back as it was
    /// written ([`crate::block_spill`]): a fault of the local storage, never of a peer nor of the
    /// block.
    SpillFault {
        /// The block's height.
        height: u32,
        /// The block expected.
        block_hash: BlockHash,
        /// What went wrong.
        cause: SpillFaultCause,
    },
    /// The node held the block, and what is on its disk no longer is that block.
    OwnBlockLost {
        height: u32,
        /// What is wrong with it.
        reason: String,
    },
    /// Every peer was left, and no other may join.
    NoPeerLeft,
    /// A message we built is refused by its own bounds: a fault of ours.
    OwnMessage(MessageError),
    /// The background chainstate's loan was closed while its download still waited for blocks
    /// ([`crate::lent_blocks`]).
    LoanClosed,
}

impl fmt::Display for DownloadError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per variant, each its own message: splitting them would scatter the texts"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadError::Peer(peer_error) => write!(formatter, "{peer_error}"),
            DownloadError::Timeout { height, block_hash } => write!(
                formatter,
                "block {block_hash} at height {height} did not come in time"
            ),
            DownloadError::Stalling { height, block_hash } => write!(
                formatter,
                "the peer held block {block_hash} at height {height} past the stalling timeout"
            ),
            DownloadError::LaggingRate {
                rate_bytes_per_second,
                mean_bytes_per_second,
            } => write_lagging_rate(formatter, *rate_bytes_per_second, *mean_bytes_per_second),
            DownloadError::BlockNotFound { block_hash } => {
                write!(formatter, "the peer does not have block {block_hash}")
            }
            DownloadError::UnexpectedBlock {
                height,
                expected,
                received,
            } => write!(
                formatter,
                "expected block {expected} at height {height}, received {received}"
            ),
            DownloadError::UndecodableBlock {
                height,
                block_hash,
                decode_error,
            } => write!(
                formatter,
                "block {block_hash} at height {height} does not decode: {decode_error}"
            ),
            DownloadError::UnrequestedBlock {
                received: Some(block_hash),
            } => write!(
                formatter,
                "the peer sent block {block_hash}, never asked of it"
            ),
            DownloadError::UnrequestedBlock { received: None } => formatter
                .write_str("the peer sent a block without a header, never asked of it"),
            DownloadError::HeightOverflow => formatter.write_str("more blocks than heights"),
            DownloadError::MissingContext { height } => write!(
                formatter,
                "no contextual facts were given for the block at height {height}"
            ),
            DownloadError::LostBlock { height } => write!(
                formatter,
                "the block at height {height} was lost after its check"
            ),
            DownloadError::SpillFault {
                height,
                block_hash,
                cause,
            } => write!(
                formatter,
                "the copy of block {block_hash} at height {height} spilled to disk did not come back: {cause}; a fault of the local storage, not of the block nor of a peer"
            ),
            DownloadError::OwnBlockLost { height, reason } => {
                write!(formatter, "the block at height {height} on the disk of the node: {reason}")
            }
            DownloadError::NoPeerLeft => formatter.write_str("no peer is left to download from"),
            DownloadError::OwnMessage(message_error) => {
                write!(formatter, "our own message is invalid: {message_error}")
            }
            DownloadError::LoanClosed => formatter.write_str(
                "the background chainstate's loan of blocks was closed while blocks were still awaited",
            ),
        }
    }
}

impl std::error::Error for DownloadError {}

/// The text of [`DownloadError::LaggingRate`].
fn write_lagging_rate(
    formatter: &mut fmt::Formatter<'_>,
    rate_bytes_per_second: u64,
    mean_bytes_per_second: u64,
) -> fmt::Result {
    write!(
        formatter,
        "the peer gave {rate_bytes_per_second} B/s, far below the mean of {mean_bytes_per_second} B/s"
    )
}

/// Why a spilled copy did not come back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillFaultCause {
    /// The spill file could not be read.
    Storage(SpillError),
    /// The bytes read back are another block's, or no block's: the file was damaged.
    OtherBytes,
}

impl fmt::Display for SpillFaultCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpillFaultCause::Storage(spill_error) => write!(formatter, "{spill_error}"),
            SpillFaultCause::OtherBytes => {
                formatter.write_str("the bytes read back are not the block written")
            }
        }
    }
}

impl From<PeerError> for DownloadError {
    fn from(peer_error: PeerError) -> DownloadError {
        DownloadError::Peer(peer_error)
    }
}

/// The memory a batch handed to the validation may hold by default: its blocks' bytes, their decoded
/// forms and the rules they passed, some three times their bytes.
pub const DEFAULT_BATCH_MEMORY_BYTES: NonZeroUsize =
    match NonZeroUsize::new(DEFAULT_BATCH_MEMORY_MEBIBYTES * BYTES_PER_MEBIBYTE) {
        Some(batch_memory_bytes) => batch_memory_bytes,
        None => NonZeroUsize::MIN,
    };

/// [`DEFAULT_BATCH_MEMORY_BYTES`], in mebibytes.
const DEFAULT_BATCH_MEMORY_MEBIBYTES: usize = 88;

/// Bytes in a mebibyte.
const BYTES_PER_MEBIBYTE: usize = 1024 * 1024;

/// What the blocks of a batch may take before it closes, beside its limits in bytes and in blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchRoom {
    /// Their memory, bytes and decoded forms together.
    pub memory_bytes: usize,
    /// What their coins may bring to the coins cache ([`worst_cache_growth_of`]).
    pub coin_growth_bytes: u64,
}

impl BatchRoom {
    /// `memory_bytes`, and no bound on the coins.
    #[must_use]
    pub const fn of_memory(memory_bytes: usize) -> BatchRoom {
        BatchRoom {
            memory_bytes,
            coin_growth_bytes: u64::MAX,
        }
    }
}

/// How blocks are asked for, and how much memory a batch handed to the validation holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadOptions {
    blocks_in_flight: NonZeroUsize,
    request_group_blocks: NonZeroUsize,
    block_timeout: Duration,
    receipt_check_threads: NonZeroUsize,
    batch_memory_bytes: NonZeroUsize,
    batch_coin_growth_bytes: u64,
}

impl DownloadOptions {
    /// At most `blocks_in_flight` blocks asked for beyond the first block not handed over yet (the
    /// window), at most `request_group_blocks` in flight from one peer (no more than the window),
    /// and a peer that delivers nothing for `block_timeout` while it has blocks in flight is left.
    #[must_use]
    pub fn new(
        blocks_in_flight: NonZeroUsize,
        request_group_blocks: NonZeroUsize,
        block_timeout: Duration,
    ) -> DownloadOptions {
        DownloadOptions {
            blocks_in_flight,
            request_group_blocks: request_group_blocks.min(blocks_in_flight),
            block_timeout,
            receipt_check_threads: DEFAULT_RECEIPT_CHECK_THREADS,
            batch_memory_bytes: DEFAULT_BATCH_MEMORY_BYTES,
            batch_coin_growth_bytes: u64::MAX,
        }
    }

    /// The same options, a batch closed once its blocks may grow the coins cache by
    /// `batch_coin_growth_bytes`, counted on their own outputs and inputs.
    #[must_use]
    pub fn with_batch_coin_growth_bytes(self, batch_coin_growth_bytes: u64) -> DownloadOptions {
        DownloadOptions {
            batch_coin_growth_bytes,
            ..self
        }
    }

    /// What a batch may hold before it closes.
    #[must_use]
    pub fn batch_room(&self) -> BatchRoom {
        BatchRoom {
            memory_bytes: self.batch_memory_bytes.get(),
            coin_growth_bytes: self.batch_coin_growth_bytes,
        }
    }

    /// The same options, a batch closed once its blocks hold `batch_memory_bytes`, their bytes and
    /// decoded forms together; a batch holds one block at least.
    #[must_use]
    pub fn with_batch_memory_bytes(self, batch_memory_bytes: NonZeroUsize) -> DownloadOptions {
        DownloadOptions {
            batch_memory_bytes,
            ..self
        }
    }

    /// The memory a batch's blocks may hold before it closes.
    #[must_use]
    pub fn batch_memory_bytes(&self) -> NonZeroUsize {
        self.batch_memory_bytes
    }

    /// The same options, the copies checked on `receipt_check_threads` threads.
    #[must_use]
    pub fn with_receipt_check_threads(
        self,
        receipt_check_threads: NonZeroUsize,
    ) -> DownloadOptions {
        DownloadOptions {
            receipt_check_threads,
            ..self
        }
    }

    /// The threads checking the copies received.
    #[must_use]
    pub fn receipt_check_threads(&self) -> NonZeroUsize {
        self.receipt_check_threads
    }

    /// The window: blocks asked for beyond the first block not handed over yet.
    #[must_use]
    pub fn blocks_in_flight(&self) -> NonZeroUsize {
        self.blocks_in_flight
    }

    /// Blocks in flight from one peer, never more than the window.
    #[must_use]
    pub fn request_group_blocks(&self) -> NonZeroUsize {
        self.request_group_blocks
    }
}

/// The blocks a download fetches: of `chain`, in the order of `block_hashes`, the first at
/// `first_height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksToDownload {
    /// The chain whose rules check each copy on receipt.
    pub chain: ChainName,
    /// The blocks, in chain order.
    pub block_hashes: Vec<BlockHash>,
    /// The height of the first.
    pub first_height: u32,
    /// What the contextual block rules read of each block's chain.
    pub context: ContextOnReceipt,
}

/// The blocks a download fetches along the header chain they come from: of `chain`, the
/// `block_count` blocks of `header_chain` from `first_height`.
#[derive(Debug, Clone, Copy)]
pub struct HeaderChainBlocks<'chain> {
    /// The chain whose rules check each copy on receipt.
    pub chain: ChainName,
    /// The headers the blocks are downloaded along, from the genesis block.
    pub header_chain: &'chain HeaderChain,
    /// The parameters the contextual rules read.
    pub network: &'static NetworkParameters,
    /// The height of the first block.
    pub first_height: u32,
    /// How many blocks, the first one included.
    pub block_count: usize,
}

/// Where a download finds what the contextual rules read of each block's chain.
#[derive(Debug)]
enum ReceiptContext<'chain> {
    /// Given with the download.
    Given(ContextOnReceipt),
    /// Read in the header chain as each copy is checked.
    AlongHeaderChain {
        header_chain: &'chain HeaderChain,
        network: &'static NetworkParameters,
    },
}

/// What the contextual block rules read of the blocks a download fetches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextOnReceipt {
    /// The genesis block, which the node loads without the contextual rules.
    GenesisBlock,
    /// For each block, in the download's order, what its rules read of its chain.
    Blocks(Vec<ContextualFacts>),
}

/// A block handed over in order once its copy passed its check.
#[derive(Debug)]
enum ReceivedBlock {
    /// The copy passed, and its turn is near.
    Accepted(Box<ReadyCopy>),
    /// The copy passed, and waits as it came.
    Waiting(WaitingCopy),
    /// A thread decodes the copy.
    BeingDecoded(Arc<WaitingCopy>),
    /// The copy passed, and its bytes wait in the spill file, past the memory budget.
    Spilled(SpilledBlock),
    /// Its bytes are on their way back from the spill file, where the block still waits.
    ComingBack(SpilledBlock),
    /// A thread reads it among the blocks of the node.
    BeingRead,
    /// The copy is the block, and the block breaks a contextual rule: the batches end at it.
    RuleBroken(ReceiptRefusal),
}

/// A copy decoded, its turn near, with the rules the block already passed by itself: the validation
/// takes them as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyCopy {
    /// The block's bytes, and the block decoded from them.
    pub copy: ReceivedCopy,
    /// `None` when they were not checked ahead, or refuse the block: the validation runs them.
    pub checked_rules: Option<CheckedRules>,
    /// The memory it all takes, counted once: that goes through the whole block.
    held_bytes: usize,
}

impl ReadyCopy {
    pub(crate) fn new(copy: ReceivedCopy, checked_rules: Option<CheckedRules>) -> ReadyCopy {
        let rules_bytes = checked_rules.as_ref().map_or(0, CheckedRules::held_bytes);
        ReadyCopy {
            held_bytes: waiting_bytes_of(&copy).saturating_add(rules_bytes),
            copy,
            checked_rules,
        }
    }
}

impl From<ReceivedCopy> for ReadyCopy {
    fn from(copy: ReceivedCopy) -> ReadyCopy {
        ReadyCopy::new(copy, None)
    }
}

/// A batch being filled: its blocks, each decoded, their bytes so far, and the memory they hold,
/// bytes and decoded forms together.
#[derive(Debug, Default)]
pub(crate) struct BatchFilling {
    /// When its first block joined it.
    started_at: Option<Instant>,
    batch: Option<BlockBatch>,
    decoded: Vec<(Arc<IdentifiedBlock>, Option<CheckedRules>)>,
    size_bytes: usize,
    held_bytes: usize,
    coin_growth_bytes: u64,
}

impl BatchFilling {
    /// Adds the block `ready`, `block_hash` at `height`.
    ///
    /// # Errors
    ///
    /// [`DownloadError::UndecodableBlock`] when its bytes hold no header: no copy checked at its
    /// receipt is so short.
    pub(crate) fn push(
        &mut self,
        ready: impl Into<ReadyCopy>,
        block_hash: BlockHash,
        height: u32,
    ) -> Result<(), DownloadError> {
        let ready = ready.into();
        let ReadyCopy {
            copy,
            checked_rules,
            held_bytes: copy_held_bytes,
        } = ready;
        let copy_size_bytes = copy.bytes.len();
        let filling = self
            .batch
            .get_or_insert_with(|| BlockBatch::starting_at(height));
        filling
            .push(copy.bytes)
            .map_err(|decode_error| DownloadError::UndecodableBlock {
                height,
                block_hash,
                decode_error,
            })?;
        self.started_at.get_or_insert_with(Instant::now);
        self.size_bytes = self.size_bytes.saturating_add(copy_size_bytes);
        self.held_bytes = self.held_bytes.saturating_add(copy_held_bytes);
        let coin_growth_bytes = worst_cache_growth_of(copy.decoded.block());
        self.coin_growth_bytes = self.coin_growth_bytes.saturating_add(coin_growth_bytes);
        self.decoded.push((copy.decoded, checked_rules));
        Ok(())
    }

    /// The memory its blocks hold so far, bytes and decoded forms.
    pub(crate) fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Whether the batch reached either of `limits`, or takes all its `room`.
    pub(crate) fn is_full(&self, limits: BatchLimits, room: BatchRoom) -> bool {
        let block_count = self.batch.as_ref().map_or(0, BlockBatch::len);
        self.size_bytes >= limits.target_bytes
            || block_count >= limits.max_blocks
            || self.held_bytes >= room.memory_bytes
            || self.coin_growth_bytes >= room.coin_growth_bytes
    }

    const fn has_blocks(&self) -> bool {
        self.batch.is_some()
    }

    /// Whether the batch holds blocks for [`LONGEST_BATCH_FILLING`] already.
    pub(crate) fn is_due(&self, now: Instant) -> bool {
        self.started_at.is_some_and(|started_at| {
            now.saturating_duration_since(started_at) >= LONGEST_BATCH_FILLING
        })
    }

    /// The batch filled, with its blocks decoded; `None` when it holds no block.
    pub(crate) fn into_received_batch(self) -> Option<ReceivedBatch> {
        let batch = self.batch?;
        Some(ReceivedBatch {
            batch,
            decoded_blocks: Some(DecodedBlocks::with_checked_rules(self.decoded)),
        })
    }
}

/// The memory of the batches handed to the validation: the one it holds and the one filling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BatchMemory {
    filling_bytes: usize,
    in_validation_bytes: usize,
}

impl BatchMemory {
    /// A new batch starts filling: the batch filled last went to the validation.
    pub(crate) fn start_filling(&mut self) {
        self.in_validation_bytes = self.filling_bytes;
        self.filling_bytes = 0;
    }

    /// The batch filling holds `filling_bytes` now.
    pub(crate) fn note_filling(&mut self, filling_bytes: usize) {
        self.filling_bytes = filling_bytes;
    }

    /// The two batches together.
    pub(crate) fn total_bytes(self) -> usize {
        self.in_validation_bytes.saturating_add(self.filling_bytes)
    }
}

/// The heights at which a sync writes its state while one download goes on: every `interval_blocks`
/// blocks after `base_height`, the height the download starts after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHeights {
    interval_blocks: NonZeroU32,
    base_height: u32,
}

impl CheckpointHeights {
    /// Every `interval_blocks` blocks after `base_height`. An interval wider than a height is held
    /// at the widest height, which no chain reaches: no checkpoint, as meant.
    #[must_use]
    pub fn new(interval_blocks: NonZeroUsize, base_height: u32) -> CheckpointHeights {
        let interval_blocks = NonZeroU32::try_from(interval_blocks).unwrap_or(NonZeroU32::MAX);
        CheckpointHeights {
            interval_blocks,
            base_height,
        }
    }

    /// Whether the state is written after the block at `height`.
    #[must_use]
    pub fn contains(&self, height: u32) -> bool {
        let Some(blocks_after_base) = height.checked_sub(self.base_height) else {
            return false;
        };
        blocks_after_base > 0 && blocks_after_base % self.interval_blocks == 0
    }

    /// Whether one of these heights comes after `earlier_height`, or after the start of the download when
    /// there is none, and up to `height`.
    #[must_use]
    pub fn passed_one_since(&self, earlier_height: Option<u32>, height: u32) -> bool {
        let intervals_up_to =
            |reached: u32| reached.saturating_sub(self.base_height) / self.interval_blocks;
        intervals_up_to(height) > earlier_height.map_or(0, intervals_up_to)
    }
}

/// What a download fetches: of `chain`, the blocks its scheduler hands out, the first at
/// `first_height`, checked on receipt with what `context` gives.
struct FetchedBlocks<'chain> {
    chain: ChainName,
    scheduler: BlockScheduler<'chain>,
    first_height: u32,
    context: ReceiptContext<'chain>,
}

/// The download of `block_hashes`, the first at `first_height`, from the pool's peers.
#[derive(Debug)]
pub struct PoolDownload<'pool> {
    pool: &'pool mut PeerPool,
    chain: ChainName,
    scheduler: BlockScheduler<'pool>,
    first_height: u32,
    context: ReceiptContext<'pool>,
    /// The blocks received and checked, waiting for their turn: their bytes and the block decoded
    /// from them, handed to the validation together.
    received: HashMap<usize, ReceivedBlock>,
    /// A block refused for a contextual rule, handed over after the batch before it.
    pending_refusal: Option<ReceiptRefusal>,
    options: DownloadOptions,
    batch_limits: BatchLimits,
    checkers: ReceiptCheckers,
    verdict_order: VerdictOrder,
    /// Where copies past the memory budget wait, if the download has a directory for it.
    spill: Option<BlockSpill>,
    /// The threads that bring them back before their turn, with the spill.
    read_back_threads: Option<ReadBackThreads>,
    /// The blocks that the node holds already, if any ([`PoolDownload::holding`]).
    own_blocks: Option<OwnBlocks>,
    /// Memory the copies kept waiting for their turn take: their bytes and their decoded form
    /// ([`crate::block_memory`]).
    in_memory_bytes: usize,
    /// The heights a batch closes after, if set: the state is written at those heights while the
    /// download goes on.
    batch_boundary: Option<CheckpointHeights>,
    /// The first position no peer may give.
    unavailable_from: Option<usize>,
    /// A failure met while the download tended its peers between two batches, given with the next
    /// batch.
    pending_failure: Option<DownloadError>,
    /// Each peer's bytes of blocks in the current sample period, to leave the peers that lag the
    /// others.
    rates: DownloadRates,
    /// The memory of the batches handed to the validation, for the memory probe.
    batch_memory: BatchMemory,
    /// How long the validation has waited for its next block, for the `bench` lines.
    validation_wait: ValidationWait,
    /// How long it has waited for blocks since the download began.
    validation_waited: Duration,
    /// How long it has waited for the next one.
    next_block_wait: NextBlockWait,
    /// The chainstate whose gauges the download sets: the active one, unless the session validates
    /// the background chainstate ([`PoolDownload::measure_memory_as`]).
    memory_role: ChainstateRole,
    /// The background chainstate's loan, if the download lends its peers' spare budget to it
    /// ([`PoolDownload::lending_to`]).
    loan: Option<LentBlocks>,
    /// Set for a download that may end before its chain does
    /// ([`PoolDownload::ending_where_the_peers_do`]).
    chain_end: Option<ChainEnd>,
    /// How the download ends when the node stops ([`PoolDownload::stopping_as`]).
    stop: DownloadStop,
}

/// How long the validation has waited for one block, the time it spent on others left out.
#[derive(Debug, Clone, Copy, Default)]
struct NextBlockWait {
    position: usize,
    waited: Duration,
}

impl NextBlockWait {
    /// The validation has `waited` more for the block at `position`.
    fn add(&mut self, position: usize, waited: Duration) {
        let before = self.waited_for(position);
        *self = NextBlockWait {
            position,
            waited: before.saturating_add(waited),
        };
    }

    fn waited_for(&self, position: usize) -> Duration {
        if self.position == position {
            self.waited
        } else {
            Duration::ZERO
        }
    }
}

/// What a download that may end before its chain does knows of it.
#[derive(Debug, Clone)]
pub struct ChainEnd {
    /// The peer that gave the end of the header chain: it has it whole.
    pub header_peer: Option<PeerId>,
    /// Where the download says that it ended early.
    pub early_end: EarlyEnd,
}

impl<'pool> PoolDownload<'pool> {
    /// A download of `blocks`, from the peers of `pool`, handed over in batches within
    /// `batch_limits`.
    #[must_use]
    pub fn new(
        pool: &'pool mut PeerPool,
        blocks: BlocksToDownload,
        options: DownloadOptions,
        batch_limits: BatchLimits,
    ) -> PoolDownload<'pool> {
        let BlocksToDownload {
            chain,
            block_hashes,
            first_height,
            context,
        } = blocks;
        let scheduler = BlockScheduler::new(
            block_hashes,
            options.blocks_in_flight.get(),
            options.request_group_blocks.get(),
        );
        let fetched = FetchedBlocks {
            chain,
            scheduler,
            first_height,
            context: ReceiptContext::Given(context),
        };
        Self::fetching(pool, fetched, options, batch_limits)
    }

    /// A download of `blocks` along their header chain, from the peers of `pool`, handed over in
    /// batches within `batch_limits`.
    #[must_use]
    pub fn along_header_chain(
        pool: &'pool mut PeerPool,
        blocks: HeaderChainBlocks<'pool>,
        options: DownloadOptions,
        batch_limits: BatchLimits,
    ) -> PoolDownload<'pool> {
        let scheduler = BlockScheduler::along_header_chain(
            blocks.header_chain,
            blocks.first_height,
            blocks.block_count,
            options.blocks_in_flight.get(),
            options.request_group_blocks.get(),
        );
        let fetched = FetchedBlocks {
            chain: blocks.chain,
            scheduler,
            first_height: blocks.first_height,
            context: ReceiptContext::AlongHeaderChain {
                header_chain: blocks.header_chain,
                network: blocks.network,
            },
        };
        Self::fetching(pool, fetched, options, batch_limits)
    }

    /// The download of `fetched`, nothing received yet.
    fn fetching(
        pool: &'pool mut PeerPool,
        fetched: FetchedBlocks<'pool>,
        options: DownloadOptions,
        batch_limits: BatchLimits,
    ) -> PoolDownload<'pool> {
        let checkers = ReceiptCheckers::start(options.receipt_check_threads, &pool.event_sender());
        PoolDownload {
            pool,
            chain: fetched.chain,
            scheduler: fetched.scheduler,
            first_height: fetched.first_height,
            context: fetched.context,
            received: HashMap::new(),
            pending_refusal: None,
            options,
            batch_limits,
            checkers,
            verdict_order: VerdictOrder::new(),
            spill: None,
            read_back_threads: None,
            own_blocks: None,
            in_memory_bytes: 0,
            batch_boundary: None,
            unavailable_from: None,
            pending_failure: None,
            rates: DownloadRates::starting_at(Instant::now()),
            batch_memory: BatchMemory::default(),
            validation_wait: ValidationWait::default(),
            validation_waited: Duration::ZERO,
            next_block_wait: NextBlockWait::default(),
            memory_role: ChainstateRole::Active,
            loan: None,
            chain_end: None,
            stop: DownloadStop::default(),
        }
    }

    /// The same download, along a header chain whose end the peers may not have.
    #[must_use]
    pub fn ending_where_the_peers_do(mut self, chain_end: ChainEnd) -> PoolDownload<'pool> {
        self.chain_end = Some(chain_end);
        self
    }

    /// The same download, each peer's budget of blocks in flight that its own blocks leave lent to
    /// the background chainstate through `loan`.
    #[must_use]
    pub fn lending_to(mut self, loan: LentBlocks) -> PoolDownload<'pool> {
        self.loan = Some(loan);
        self
    }

    /// The same download, each batch closed after the block at each of `checkpoints`, so that the
    /// state can be written at exactly those heights between two batches while the download goes
    /// on.
    #[must_use]
    pub fn closing_batches_at(mut self, checkpoints: CheckpointHeights) -> PoolDownload<'pool> {
        self.batch_boundary = Some(checkpoints);
        self
    }

    /// Whether the batch must close after the block at `height`.
    fn is_batch_boundary(&self, height: u32) -> bool {
        self.batch_boundary
            .is_some_and(|checkpoints| checkpoints.contains(height))
    }

    /// The same download, copies past `spill`'s memory budget spilled to it while they wait for
    /// their turn ([`crate::block_spill`]).
    #[must_use]
    pub fn spilling_to(mut self, spill: BlockSpill) -> PoolDownload<'pool> {
        let thread_count = self.options.receipt_check_threads();
        self.read_back_threads = Some(ReadBackThreads::start(thread_count, self.pool));
        self.spill = Some(spill);
        self
    }

    /// The most the download's spill held at once, if it has one.
    #[must_use]
    pub fn spill_peaks(&self) -> Option<SpillPeaks> {
        self.spill.as_ref().map(BlockSpill::peaks)
    }

    /// The next batch, or `None` once every block was handed over, or the node stops.
    ///
    /// # Errors
    ///
    /// [`CheckedDownloadError::Download`] with [`DownloadError::NoPeerLeft`] once no peer is left
    /// (the pool's last dropped peer says why), or [`DownloadError::BlockNotFound`] for a block no
    /// peer has.
    pub fn next_batch(&mut self) -> Option<Result<BlockBatch, CheckedDownloadError>> {
        let received = self.next_received_batch()?;
        Some(received.map(|filled| filled.batch))
    }

    /// The next batch as [`PoolDownload::next_batch`] gives it, with its blocks decoded, once each,
    /// when their copies were checked on receipt.
    ///
    /// # Errors
    ///
    /// As [`PoolDownload::next_batch`].
    pub fn next_received_batch(&mut self) -> Option<Result<ReceivedBatch, CheckedDownloadError>> {
        if let Some(failure) = self.pending_failure.take() {
            return Some(Err(CheckedDownloadError::Download(failure)));
        }
        if let Some(refusal) = self.pending_refusal.take() {
            return Some(Err(CheckedDownloadError::Refused(refusal)));
        }
        if self.scheduler.is_complete() {
            return None;
        }
        if self.is_stopped() {
            return None;
        }
        self.fill_batch().transpose()
    }

    /// The next batch; `None` when the download ended early with nothing left to give.
    fn fill_batch(&mut self) -> Result<Option<ReceivedBatch>, CheckedDownloadError> {
        self.batch_memory.start_filling();
        self.note_batch_memory(0);
        let mut filling = BatchFilling::default();
        loop {
            while let Some(position) = self.take_ready_position() {
                let block_hash = self.hash_at(position)?;
                let height = self.height_of(position)?;
                let received = self
                    .received
                    .remove(&position)
                    .ok_or(DownloadError::LostBlock { height })?;
                let ready = match received {
                    ReceivedBlock::Accepted(ready) => {
                        self.in_memory_bytes =
                            self.in_memory_bytes.saturating_sub(ready.held_bytes);
                        self.note_blocks_ahead();
                        *ready
                    }
                    ReceivedBlock::Waiting(copy) => self.decode_here(copy, height)?.into(),
                    // `take_ready_position` leaves them until they are back.
                    ReceivedBlock::BeingDecoded(_)
                    | ReceivedBlock::BeingRead
                    | ReceivedBlock::Spilled(_)
                    | ReceivedBlock::ComingBack(_) => {
                        return Err(DownloadError::LostBlock { height }.into());
                    }
                    ReceivedBlock::RuleBroken(refusal) => {
                        return self.close_before_refusal(filling, refusal).map(Some);
                    }
                };
                filling.push(ready, block_hash, height)?;
                self.note_batch_memory(filling.held_bytes);
                let is_closing = filling.is_full(self.batch_limits, self.options.batch_room())
                    || self.scheduler.is_complete()
                    || self.is_batch_boundary(height);
                if is_closing {
                    return filling
                        .into_received_batch()
                        .map(Some)
                        .ok_or(CheckedDownloadError::Download(DownloadError::NoPeerLeft));
                }
            }
            if self.scheduler.is_complete() {
                return Ok(filling.into_received_batch());
            }
            if self.is_stopped() {
                return Ok(filling.into_received_batch());
            }
            if filling.is_due(Instant::now()) || (filling.has_blocks() && self.has_nobody_to_ask())
            {
                return Ok(filling.into_received_batch());
            }
            if let Err(unavailable) = self.unavailable_now() {
                return match filling.into_received_batch() {
                    Some(batch) => Ok(Some(batch)),
                    None => Err(CheckedDownloadError::Download(unavailable)),
                };
            }
            self.advance_while_awaited()?;
            self.report_long_wait(Instant::now())?;
        }
    }

    /// Says in the `bench` lines which block the validation has waited for these last seconds, and
    /// who owes it.
    fn report_long_wait(&mut self, now: Instant) -> Result<(), DownloadError> {
        let position = self.scheduler.next_delivery_position();
        let Some(waited) = self.validation_wait.note(position, now) else {
            return Ok(());
        };
        let Some(awaited) = self.scheduler.awaited_block(now) else {
            return Ok(());
        };
        let height = self.height_of(position)?;
        crate::log_debug!(
            LogCategory::Bench,
            "download: the validation has waited {:.0} s for the block at height {height}, {} received after it: {awaited}",
            waited.as_secs_f64(),
            self.received.len()
        );
        Ok(())
    }

    /// The batch filled before a block refused for a contextual rule, the refusal kept for the next
    /// call; the refusal itself when no block comes before it.
    fn close_before_refusal(
        &mut self,
        filling: BatchFilling,
        refusal: ReceiptRefusal,
    ) -> Result<ReceivedBatch, CheckedDownloadError> {
        let Some(batch) = filling.into_received_batch() else {
            return Err(CheckedDownloadError::Refused(refusal));
        };
        self.pending_refusal = Some(refusal);
        Ok(batch)
    }

    /// One round while the next batch waits for the validation.
    pub fn tend(&mut self) {
        if self.pending_failure.is_some() {
            return;
        }
        if let Err(failure) = self.advance_within(TEND_EVENT_WAIT, HistoryPriority::ActiveFirst) {
            self.pending_failure = Some(failure);
        }
    }

    /// [`PoolDownload::tend`], an event awaited at most `event_wait`.
    pub fn tend_for(&mut self, event_wait: Duration) {
        if self.pending_failure.is_some() {
            return;
        }
        if let Err(failure) = self.advance_within(event_wait, HistoryPriority::HalfThePeers) {
            self.pending_failure = Some(failure);
        }
    }

    /// The blocks received and checked, waiting for the validation, in memory or spilled.
    #[must_use]
    pub fn waiting_block_count(&self) -> usize {
        self.received.len()
    }

    /// Whether half the window or more was received and waits for the validation: it is then the
    /// validation that sets the pace, and the peers have time for the history.
    fn has_validation_enough_ahead(&self) -> bool {
        self.received.len() >= self.options.blocks_in_flight.get() / 2
    }

    /// Announces `height` in the `version` of the connections the pool opens from now on
    /// ([`PeerPool::announce_start_height`]).
    pub fn announce_start_height(&mut self, height: u32) {
        self.pool.announce_start_height(height);
    }

    /// One round: new peers join, requests leave, slow peers are left, then one event is awaited
    /// and taken.
    fn advance(&mut self) -> Result<(), DownloadError> {
        self.advance_within(EVENT_WAIT, HistoryPriority::ActiveFirst)
    }

    /// One round while the validation waits for blocks: the time it takes is counted.
    fn advance_while_awaited(&mut self) -> Result<(), DownloadError> {
        let waiting_since = Instant::now();
        let outcome = self.advance();
        let waited = waiting_since.elapsed();
        self.validation_waited += waited;
        self.next_block_wait
            .add(self.scheduler.next_delivery_position(), waited);
        outcome
    }

    /// One round, an event awaited at most `event_wait`, the background chainstate's blocks ahead
    /// of this download's as `priority` says.
    fn advance_within(
        &mut self,
        event_wait: Duration,
        priority: HistoryPriority,
    ) -> Result<(), DownloadError> {
        let now = Instant::now();
        for peer in self.pool.outbound_block_source_peers() {
            self.welcome_peer(peer, now);
        }
        let priority = if self.has_validation_enough_ahead() {
            HistoryPriority::HalfThePeers
        } else {
            priority
        };
        self.lend_ahead(priority, now)?;
        self.send_requests(now)?;
        self.lend_spare_budgets(now)?;
        self.bring_back_next_blocks()?;
        self.pool
            .observe_receptions(self.options.block_timeout, now);
        self.leave_late_borrowed_peers(now);
        self.leave_bad_lent_senders();
        self.leave_slow_peer(now)?;
        self.leave_lagging_peer(now);
        self.leave_useless_peer(now);
        self.end_where_the_peers_do(now)?;
        self.pool.fill_connections();
        self.check_some_peer_is_left()?;
        let deadline = now + event_wait;
        let Some(event) = self.pool.next_event(deadline) else {
            return Ok(());
        };
        self.take_event(event)
    }

    /// Takes `peer` in the download. Its height says which blocks of the chain it has, until the
    /// headers it is asked for say it better, whether it is on another branch too.
    fn welcome_peer(&mut self, peer: PeerId, now: Instant) {
        if self.scheduler.has_peer(peer) {
            return;
        }
        self.scheduler.add_peer(peer, now);
        if let Some(loan) = self.loan.as_ref() {
            loan.put_on_trial(peer);
        }
        let (Some(chain_end), Some(header_chain)) = (&self.chain_end, self.header_chain()) else {
            return;
        };
        if chain_end.header_peer == Some(peer) {
            return;
        }
        let start_height = self
            .pool
            .handshake_of(peer)
            .map_or(0, |handshake| handshake.their_version.start_height);
        let last_height = u32::try_from(start_height).unwrap_or(0);
        let shared_end = self.position_after(last_height);
        self.scheduler.limit_peer(peer, shared_end);
        let before_the_last = header_chain.tip_height().saturating_sub(1);
        // No chain is long enough for its locator to pass the message's bound.
        let Ok(locator) = header_chain.locator_from(before_the_last) else {
            return;
        };
        let request = GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator,
            stop_hash: BlockHash::from_hash(Hash256::ZERO),
        };
        // A peer gone meanwhile is reported by its own event.
        let _was_sent = self.pool.send(peer, NetworkMessage::GetHeaders(request));
    }

    /// The header chain the blocks come from, when the download follows one.
    fn header_chain(&self) -> Option<&'pool HeaderChain> {
        match &self.context {
            ReceiptContext::Given(_) => None,
            ReceiptContext::AlongHeaderChain { header_chain, .. } => Some(header_chain),
        }
    }

    /// A peer that has just shown a block of enough work is asked to announce the next ones by their headers.
    fn ask_who_shows_enough_work(&mut self) {
        if let Some(header_chain) = self.header_chain() {
            self.pool.ask_who_shows_enough_work(header_chain);
        }
    }

    /// The position after the block at `height`: 0 for a block under the first one.
    fn position_after(&self, height: u32) -> usize {
        let blocks_up_to = height.saturating_add(1).saturating_sub(self.first_height);
        usize::try_from(blocks_up_to).unwrap_or(usize::MAX)
    }

    /// Notes which blocks of the chain `peer` has, as the headers it sent say.
    fn take_headers(&mut self, peer: PeerId, headers: &[BlockHeader]) {
        let (Some(_), Some(header_chain)) = (&self.chain_end, self.header_chain()) else {
            return;
        };
        match shared_chain_of(headers, header_chain) {
            SharedChain::UpTo(height) => {
                self.scheduler
                    .extend_peer(peer, self.position_after(height));
            }
            SharedChain::LeavesAfter(height) => {
                self.scheduler.limit_peer(peer, self.position_after(height));
            }
            SharedChain::Unknown => {}
        }
    }

    /// Notes that `peer` has the blocks it announced.
    fn take_announcement(&mut self, peer: PeerId, block_hashes: &[BlockHash]) {
        for block_hash in block_hashes {
            if let Some(position) = self.scheduler.position_of(block_hash) {
                self.scheduler.extend_peer(peer, position.saturating_add(1));
            }
        }
    }

    /// Ends the download before the block that only a silent peer claims to have, or that nobody
    /// gives, if it waits for one: the follower goes on from there, along the peers' chains.
    fn end_where_the_peers_do(&mut self, now: Instant) -> Result<(), DownloadError> {
        let Some(chain_end) = &self.chain_end else {
            return Ok(());
        };
        let position = self.scheduler.next_delivery_position();
        let waited = self.next_block_wait.waited_for(position);
        let unshared_end = self.scheduler.find_unshared_end(now);
        let Some(end) = unshared_end.or_else(|| self.scheduler.find_ungiven_end(waited)) else {
            return Ok(());
        };
        let early_end = chain_end.early_end.clone();
        self.end_before(end, &early_end)
    }

    /// Ends the download before the block at `position`, that nobody gives, and says it in `early_end`.
    fn end_before(&mut self, position: usize, early_end: &EarlyEnd) -> Result<(), DownloadError> {
        let height = self.height_of(position)?;
        let block_hash = self.hash_at(position)?;
        crate::log_info!(
            "download: block {block_hash} at height {height} is given by nobody: the sync ends before it"
        );
        early_end.note(height.saturating_sub(1));
        self.scheduler.end_before(position);
        Ok(())
    }

    /// Whether the download ended before its chain did.
    fn ended_early(&self) -> bool {
        self.chain_end
            .as_ref()
            .is_some_and(|chain_end| chain_end.early_end.last_height().is_some())
    }

    fn send_requests(&mut self, now: Instant) -> Result<(), DownloadError> {
        let lent = self
            .loan
            .as_ref()
            .map_or_else(LentCounts::default, LentBlocks::lent_counts);
        for (peer, block_hashes) in self.scheduler.plan_requests_beside(now, &lent) {
            let request = getdata_for(&block_hashes)?;
            // A peer gone meanwhile is reported by its own event; its blocks then wait.
            if !self.pool.send(peer, request) {
                self.forget_peer(peer);
            }
        }
        Ok(())
    }

    /// Asks the peers for the background chainstate's blocks that go ahead of this download's
    /// ([`LentBlocks::lend_ahead`]).
    fn lend_ahead(&mut self, priority: HistoryPriority, now: Instant) -> Result<(), DownloadError> {
        let Some(loan) = self.loan.clone() else {
            return Ok(());
        };
        let per_peer_limit = self.options.request_group_blocks.get();
        let requests = loan.lend_ahead(&self.lending_loads(), priority, per_peer_limit, now);
        self.send_lent_requests(requests)
    }

    /// Lends each full-relay outbound peer what its budget leaves once this download's blocks are
    /// asked: the background chainstate's blocks, from the same peers.
    fn lend_spare_budgets(&mut self, now: Instant) -> Result<(), DownloadError> {
        let Some(loan) = self.loan.clone() else {
            return Ok(());
        };
        let per_peer_limit = self.options.request_group_blocks.get();
        let requests = loan.lend_round(&self.lending_loads(), per_peer_limit, now);
        self.send_lent_requests(requests)
    }

    /// The peers the history is asked of, with what this download has in flight from each.
    fn lending_loads(&self) -> Vec<PeerLoad> {
        let mut loads = Vec::new();
        for peer in self.pool.outbound_block_source_peers() {
            loads.push(PeerLoad {
                peer,
                active_in_flight: self.scheduler.in_flight_places_of(peer),
            });
        }
        loads
    }

    fn send_lent_requests(&mut self, requests: Vec<LoanRequest>) -> Result<(), DownloadError> {
        for request in requests {
            let message = getdata_for(&request.block_hashes)?;
            // A peer gone meanwhile is reported by its own event; its loans then go back.
            if !self.pool.send(request.peer, message) {
                self.forget_peer(request.peer);
            }
        }
        Ok(())
    }

    /// Leaves the peers late with a block lent to them, as with a block of this download: the
    /// timeout looks at a peer's oldest block in flight, whichever chainstate asked for it.
    fn leave_late_borrowed_peers(&mut self, now: Instant) {
        let Some(loan) = self.loan.clone() else {
            return;
        };
        let patience = self.pool.block_patience(
            self.options.block_timeout,
            self.scheduler.downloading_peer_count(),
            now,
        );
        for late in loan.release_overdue(now, patience) {
            let failure = DownloadError::Timeout {
                height: late.height,
                block_hash: late.block_hash,
            };
            self.leave_peer(late.peer, failure);
        }
    }

    /// Leaves the peers whose copies the background chainstate refused, for the cause it gave, as
    /// this download leaves the senders of its own bad copies.
    fn leave_bad_lent_senders(&mut self) {
        let Some(loan) = self.loan.clone() else {
            return;
        };
        for (peer, cause) in loan.take_bad_senders() {
            self.forget_peer(peer);
            self.pool.drop_peer(peer, cause);
        }
    }

    fn leave_slow_peer(&mut self, now: Instant) -> Result<(), DownloadError> {
        let patience = self.pool.block_patience(
            self.options.block_timeout,
            self.scheduler.downloading_peer_count(),
            now,
        );
        let Some(slow_peer) = self.scheduler.find_slow_peer(now, patience) else {
            return Ok(());
        };
        let (peer, position, is_stalling) = match slow_peer {
            SlowPeer::Stalling { peer, position } => (peer, position, true),
            SlowPeer::Silent { peer, position } => (peer, position, false),
        };
        let height = self.height_of(position)?;
        let block_hash = self.hash_at(position)?;
        let failure = if is_stalling {
            DownloadError::Stalling { height, block_hash }
        } else {
            DownloadError::Timeout { height, block_hash }
        };
        self.leave_peer(peer, failure);
        Ok(())
    }

    /// Leaves the full-relay peer whose download lagged the others' most over the last sample
    /// period, if one did ([`crate::download_rates`]).
    fn leave_lagging_peer(&mut self, now: Instant) {
        let judged_peers = self.peers_judged_by_rate();
        let judged_period = self.rates.current_period();
        self.rates.note_whole_download(WholeDownload {
            received_bytes: self.pool.traffic_totals().received_bytes,
            validation_waited: self.validation_waited,
        });
        let Some(lagging) = self.rates.lagging_peer(now, &judged_peers) else {
            return;
        };
        crate::log_debug!(
            LogCategory::Bench,
            "download: peer={} gave {} B/s against {} B/s on average over the last {} s: left for another, next judgement in {} s",
            lagging.peer.number(),
            lagging.rate_bytes_per_second,
            lagging.mean_bytes_per_second,
            judged_period.as_secs(),
            self.rates.current_period().as_secs()
        );
        let failure = DownloadError::LaggingRate {
            rate_bytes_per_second: lagging.rate_bytes_per_second,
            mean_bytes_per_second: lagging.mean_bytes_per_second,
        };
        self.leave_peer(lagging.peer, failure);
    }

    /// Leaves a peer the node chose itself that has had no block to give for a while: another one
    /// takes its place. At once, or nearly, when nobody has the next block.
    fn leave_useless_peer(&mut self, now: Instant) {
        if self.loan.is_some() {
            // Behind the tip, it still gives the background chainstate its blocks.
            return;
        }
        let patience = if self.scheduler.has_giver_for_the_next_block() {
            OutboundTimings::EXPECTED.chain_sync
        } else {
            OutboundTimings::EXPECTED.minimum_connection
        };
        let useless = self.scheduler.peers_with_nothing_to_give(now, patience);
        let chosen_by_the_node = useless.into_iter().find(|peer| {
            self.pool
                .kind_of(*peer)
                .is_some_and(ConnectionKind::is_automatic)
        });
        if let Some(peer) = chosen_by_the_node {
            self.forget_peer(peer);
            self.pool.drop_peer(peer, DropCause::OldChain);
        }
    }

    /// The peers with blocks in flight whose connection is judged by its rate
    /// ([`is_judged_by_rate`]).
    fn peers_judged_by_rate(&self) -> Vec<WorkingPeer> {
        let mut judged_peers = Vec::new();
        for peer in self.scheduler.working_peers() {
            let is_judged = self.pool.kind_of(peer).is_some_and(is_judged_by_rate);
            let received_bytes = self.pool.received_bytes_of(peer);
            if let Some(received_bytes) = received_bytes.filter(|_| is_judged) {
                judged_peers.push(WorkingPeer {
                    peer,
                    received_bytes,
                });
            }
        }
        judged_peers
    }

    /// Whether the next block is to come from a peer, and none is connected: it comes nobody knows when.
    fn has_nobody_to_ask(&self) -> bool {
        let next = self.scheduler.next_delivery_position();
        let is_there = self.received.contains_key(&next) || self.is_own_block(next);
        !is_there && self.pool.connected_outbound_peers().is_empty()
    }

    /// Fails with the last peer's failure once no peer is connected and none may join. The blocks of the node ask for none, and a node that started from
    /// them goes on from the last one that it could read.
    fn check_some_peer_is_left(&mut self) -> Result<(), DownloadError> {
        if self.scheduler.is_complete() || self.is_next_block_its_own() {
            return Ok(());
        }
        let has_peers = !self.pool.connected_outbound_peers().is_empty();
        if has_peers || self.pool.has_prospects() {
            return Ok(());
        }
        let chain_end = self
            .chain_end
            .as_ref()
            .filter(|_| self.own_blocks.is_some());
        let Some(early_end) = chain_end.map(|chain_end| chain_end.early_end.clone()) else {
            return Err(DownloadError::NoPeerLeft);
        };
        self.end_before(self.scheduler.next_delivery_position(), &early_end)
    }

    fn take_event(&mut self, event: PeerEvent) -> Result<(), DownloadError> {
        match event {
            PeerEvent::Block { peer, payload } => self.take_block(peer, payload),
            PeerEvent::BlocksNotFound { peer, block_hashes } => {
                self.take_not_found(peer, &block_hashes);
                Ok(())
            }
            PeerEvent::LinkFailed { peer, .. } | PeerEvent::ConnectionFailed { peer, .. } => {
                self.forget_peer(peer);
                Ok(())
            }
            PeerEvent::Connected { peer, .. } => {
                self.welcome_peer(peer, Instant::now());
                Ok(())
            }
            PeerEvent::Headers { peer, headers } => {
                self.take_headers(peer, headers.headers());
                self.ask_who_shows_enough_work();
                Ok(())
            }
            PeerEvent::BlocksAnnounced { peer, block_hashes } => {
                self.take_announcement(peer, &block_hashes);
                self.ask_who_shows_enough_work();
                Ok(())
            }
            // Addresses already went to the book, and what a peer announces to its pool record;
            // inbound peers and compact blocks do not take part in the initial sync.
            PeerEvent::Local(request) => {
                let scheduler = &self.scheduler;
                let first_height = self.first_height;
                let in_flight_of = || in_flight_heights_of(scheduler, first_height);
                answer_during_initial_sync(self.pool, *request, in_flight_of);
                Ok(())
            }
            PeerEvent::Addresses { .. }
            | PeerEvent::PrefersHeaders { .. }
            | PeerEvent::HeadersServed { .. }
            | PeerEvent::PingInTurn { .. }
            | PeerEvent::InboundConnected { .. }
            | PeerEvent::AddressesRequested { .. }
            | PeerEvent::InboundConnection(_)
            | PeerEvent::I2p(_)
            | PeerEvent::PingAnswered { .. }
            | PeerEvent::CompactBlocksOffered { .. }
            | PeerEvent::CompactBlock { .. }
            | PeerEvent::HeaderAhead { .. }
            | PeerEvent::BlockTransactions { .. }
            | PeerEvent::BatchStarted
            | PeerEvent::TransactionRelay { .. } => Ok(()),
            PeerEvent::CopyChecked(checked) => {
                self.take_verdict(*checked);
                Ok(())
            }
            PeerEvent::BlockReadBack(back) => self.take_read_back(*back),
        }
    }

    /// Finds the block among those in flight from its peer, in whatever order they come, then hands its copy to the
    /// receipt check; or lets go of it.
    fn take_block(&mut self, peer: PeerId, payload: Vec<u8>) -> Result<(), DownloadError> {
        if !self.pool.is_running(peer) {
            return Ok(());
        }
        let Some(payload) = self.keep_unless_lent(peer, payload) else {
            return Ok(());
        };
        let received = header_hash_of(&payload);
        let asked_position =
            received.and_then(|received| self.scheduler.position_in_flight(peer, &received));
        let Some(position) = asked_position else {
            self.refuse_block_not_asked(peer, &payload);
            return Ok(());
        };
        let height = self.height_of(position)?;
        let expected = self.hash_at(position)?;
        if self.scheduler.is_awaited_first(peer, position) {
            self.pool.note_block_given(peer);
        }
        self.scheduler.note_delivered_bytes(payload.len());
        let receipt = self
            .scheduler
            .receive_for_check(peer, &expected, Instant::now());
        if receipt == Receipt::AlreadyTaken {
            // Late, the block was asked of another peer, whose copy came first: only a mutated copy
            // still says something, of its sender.
            let block = CopiedBlock {
                chain: self.chain,
                height,
                block_hash: expected,
            };
            if let Some(mutated) = mutation_of_copy(&payload, block) {
                self.leave_for_copy(peer, DropCause::MutatedBlock(mutated));
            }
            return Ok(());
        }
        self.verdict_order.await_copy(peer, position, expected);
        let contextual = self.contextual_facts_at(position, height)?;
        let job = ReceiptJob {
            peer,
            position,
            expected: ExpectedBlock {
                chain: self.chain,
                height,
                block_hash: expected,
                contextual,
            },
            payload,
        };
        if let Err(unqueued) = self.checkers.submit(job) {
            // No checking thread is left: the copy is checked here, as before.
            self.take_verdict(check_job(*unqueued));
        }
        Ok(())
    }

    /// Lets go of the block in `payload`, none of those `peer` owes: what it owes, it still does
    /// ([`crate::unrequested_block`]).
    fn refuse_block_not_asked(&mut self, peer: PeerId, payload: &[u8]) {
        if self.ended_early() {
            // Asked before the end was moved: the follower asks for it again.
            return;
        }
        let header_chain = self.header_chain();
        let scheduler = &self.scheduler;
        let is_known = |block_hash: &BlockHash| {
            let is_on_the_chain =
                header_chain.is_some_and(|chain| chain.height_of(block_hash).is_some());
            is_on_the_chain || scheduler.position_of(block_hash).is_some()
        };
        let standing = self.pool.refuse_unrequested_block(peer, payload, is_known);
        if standing == PeerStanding::Left {
            self.forget_peer(peer);
        }
    }

    /// Takes the verdict on a copy, and applies those now due, in the order each peer sent its
    /// copies ([`VerdictOrder`]).
    fn take_verdict(&mut self, checked: CheckedCopy) {
        for due in self.verdict_order.arrive(checked) {
            self.apply_verdict(due);
        }
    }

    /// Applies the verdict on a copy: a copy that passed waits for its turn, a refused one costs
    /// its sender.
    fn apply_verdict(&mut self, checked: CheckedCopy) {
        let CheckedCopy {
            peer,
            position,
            block_hash,
            verdict,
        } = checked;
        let is_awaited = self.scheduler.is_checking(peer, position)
            && self.scheduler.hash_at(position) == Some(block_hash);
        if !is_awaited {
            return;
        }
        match verdict {
            Ok(copy) => {
                self.scheduler.note_good_bytes(copy.bytes.len());
                self.keep_received(peer, position, ReceivedBlock::Waiting(copy));
            }
            Err(CopyRefusal::RuleBroken(refusal)) => {
                self.keep_received(peer, position, ReceivedBlock::RuleBroken(refusal));
            }
            Err(CopyRefusal::NotTheBlock(failure)) => self.leave_peer(peer, failure),
            Err(CopyRefusal::Mutated(mutated)) => {
                self.leave_for_copy(peer, DropCause::MutatedBlock(mutated));
            }
            Err(CopyRefusal::Unmarked(refused)) => {
                self.leave_for_copy(peer, DropCause::InvalidBlock(refused));
            }
        }
    }

    /// Offers the loan `peer`'s block: `None` when it answered a block lent to that peer; the bytes back
    /// otherwise, for this download.
    fn keep_unless_lent(&mut self, peer: PeerId, payload: Vec<u8>) -> Option<Vec<u8>> {
        let Some(loan) = self.loan.as_ref() else {
            return Some(payload);
        };
        match loan.deliver(peer, payload) {
            lent_blocks::Delivery::Taken => {
                self.pool.note_block_given(peer);
                None
            }
            lent_blocks::Delivery::NotLent(payload) => Some(payload),
        }
    }

    /// Takes `peer`'s `notfound`: its blocks wait for another peer; one that no peer may give any
    /// more stops the download once its turn comes ([`Self::unavailable_now`]).
    fn take_not_found(&mut self, peer: PeerId, block_hashes: &[BlockHash]) {
        if let Some(loan) = self.loan.as_ref() {
            let lent_count = loan.not_found(peer, block_hashes);
            if lent_count > 0 {
                crate::log_debug!(
                    LogCategory::Net,
                    "peer={} has not {lent_count} block(s) lent to it for the background chainstate: asked of another",
                    peer.number()
                );
            }
        }
        let Some(unavailable) = self.scheduler.not_found(peer, block_hashes) else {
            return;
        };
        if self.pool.has_prospects() {
            return;
        }
        let first_unavailable = self
            .unavailable_from
            .map_or(unavailable, |earlier| earlier.min(unavailable));
        self.unavailable_from = Some(first_unavailable);
    }

    /// The failure of a block no peer may give, once its turn has come: every block before it was
    /// handed over.
    fn unavailable_now(&self) -> Result<(), DownloadError> {
        let Some(position) = self.unavailable_from else {
            return Ok(());
        };
        if position != self.scheduler.next_delivery_position() {
            return Ok(());
        }
        let block_hash = self.hash_at(position)?;
        Err(DownloadError::BlockNotFound { block_hash })
    }

    /// Keeps the block at `position`, whose copy `peer` sent passed its check, for its turn, and
    /// remembers its sender, whom a refusal of the block later concerns.
    fn keep_received(&mut self, peer: PeerId, position: usize, received: ReceivedBlock) {
        self.scheduler.confirm_checked(peer, position);
        let kept = match received {
            ReceivedBlock::Waiting(copy) => self.keep_or_spill(copy),
            other => other,
        };
        self.received.insert(position, kept);
        if let Some(block_hash) = self.scheduler.hash_at(position) {
            self.pool.record_block_sender(block_hash, peer);
        }
    }

    /// A copy kept in memory while the memory budget allows, spilled otherwise.
    fn keep_or_spill(&mut self, copy: WaitingCopy) -> ReceivedBlock {
        let would_hold_bytes = self
            .in_memory_bytes
            .saturating_add(waiting_copy_bytes(&copy));
        let Some(spill) = self
            .spill
            .as_mut()
            .filter(|spill| would_hold_bytes > spill.memory_budget_bytes())
        else {
            self.in_memory_bytes = would_hold_bytes;
            self.note_blocks_ahead();
            return ReceivedBlock::Waiting(copy);
        };
        match spill.write_identified(&copy.bytes, &copy.identifiers) {
            Ok(spilled) => ReceivedBlock::Spilled(spilled),
            Err(spill_error) => {
                crate::log_warning!("{spill_error}: the block stays in memory");
                self.in_memory_bytes = would_hold_bytes;
                self.note_blocks_ahead();
                ReceivedBlock::Waiting(copy)
            }
        }
    }

    /// The download's gauges are the chainstate of `role`'s.
    pub fn measure_memory_as(&mut self, role: ChainstateRole) {
        self.memory_role = role;
    }

    /// Sets the memory probe's gauge of the blocks received ahead of the validation and held in
    /// memory ([`crate::memory_owners`]).
    fn note_blocks_ahead(&self) {
        let owner = MemoryOwner::blocks_ahead_of(self.memory_role);
        memory_owners::record_usize(owner, self.in_memory_bytes);
    }

    /// Sets the memory probe's gauge of the batches handed to the validation: the one it holds and
    /// the one filling, `filling_bytes` so far.
    fn note_batch_memory(&mut self, filling_bytes: usize) {
        self.batch_memory.note_filling(filling_bytes);
        let owner = MemoryOwner::validation_batches_of(self.memory_role);
        memory_owners::record_usize(owner, self.batch_memory.total_bytes());
    }

    /// What the contextual rules read of the block at `position`, at `height`; `None` for the
    /// genesis block.
    fn contextual_facts_at(
        &self,
        position: usize,
        height: u32,
    ) -> Result<Option<ContextualFacts>, DownloadError> {
        match &self.context {
            ReceiptContext::Given(ContextOnReceipt::GenesisBlock) => Ok(None),
            ReceiptContext::Given(ContextOnReceipt::Blocks(facts)) => facts
                .get(position)
                .copied()
                .map(Some)
                .ok_or(DownloadError::MissingContext { height }),
            ReceiptContext::AlongHeaderChain {
                header_chain,
                network,
            } => {
                let ancestry = ChainAncestry {
                    chain: header_chain,
                };
                // The header chain holds every block of the download and its ancestors: an unknown
                // parent cannot be met; were it, the block's context is missing.
                let facts = contextual_facts_along(&ancestry, network, height)
                    .map_err(|_unknown_parent| DownloadError::MissingContext { height })?;
                Ok(Some(facts))
            }
        }
    }

    /// Takes `peer` out of the download.
    fn forget_peer(&mut self, peer: PeerId) {
        self.scheduler.remove_peer(peer);
        self.verdict_order.forget_peer(peer);
        self.rates.forget(peer);
        if let Some(loan) = self.loan.as_ref() {
            loan.release_peer(peer);
        }
    }

    /// The block is asked again: of another peer, or of this one if the operator never bans it.
    fn leave_for_copy(&mut self, peer: PeerId, cause: DropCause) {
        self.forget_peer(peer);
        if self.pool.leave_unless_never_banned(peer, cause) == PeerStanding::Stays {
            self.welcome_peer(peer, Instant::now());
        }
    }

    fn leave_peer(&mut self, peer: PeerId, failure: DownloadError) {
        self.forget_peer(peer);
        self.pool.drop_peer(peer, DropCause::Download(failure));
    }

    fn hash_at(&self, position: usize) -> Result<BlockHash, DownloadError> {
        self.scheduler
            .hash_at(position)
            .ok_or(DownloadError::HeightOverflow)
    }

    /// The height of the block at `position`.
    fn height_of(&self, position: usize) -> Result<u32, DownloadError> {
        let offset = u32::try_from(position).map_err(|_| DownloadError::HeightOverflow)?;
        self.first_height
            .checked_add(offset)
            .ok_or(DownloadError::HeightOverflow)
    }
}

impl Drop for PoolDownload<'_> {
    /// The download over, its blocks ahead and its batches leave the gauges.
    fn drop(&mut self) {
        for (peer, positions) in self.scheduler.in_flight_by_peer() {
            for position in positions {
                // A position asked for has its height and its hash.
                if let (Ok(height), Ok(block_hash)) =
                    (self.height_of(position), self.hash_at(position))
                {
                    let owed = CopiedBlock {
                        chain: self.chain,
                        height,
                        block_hash,
                    };
                    self.pool.expect_late_copy(peer, owed);
                }
            }
        }
        memory_owners::record(MemoryOwner::blocks_ahead_of(self.memory_role), 0);
        memory_owners::record(MemoryOwner::validation_batches_of(self.memory_role), 0);
    }
}

impl BatchSource for PoolDownload<'_> {
    type Error = CheckedDownloadError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, CheckedDownloadError>> {
        PoolDownload::next_received_batch(self)
    }

    fn tends_while_waiting(&self) -> bool {
        true
    }

    fn tend(&mut self) {
        PoolDownload::tend(self);
    }

    fn waker(&self) -> Option<SourceWaker> {
        let events = self.pool.event_sender();
        Some(Box::new(move || {
            // A pool gone has no download to wake.
            events.send(PeerEvent::BatchStarted).ok();
        }))
    }
}

/// The heights of the blocks in flight from each peer of `scheduler`, oldest first, the first
/// position at `first_height`, for `getpeerinfo`'s `inflight`.
fn in_flight_heights_of(scheduler: &BlockScheduler<'_>, first_height: u32) -> InFlightHeights {
    let mut heights = InFlightHeights::none();
    for (peer, positions) in scheduler.in_flight_by_peer() {
        for position in positions {
            // A position without a height is never asked: the download stops at its
            // `HeightOverflow` first. There is nothing to show for one.
            let height = u32::try_from(position)
                .ok()
                .and_then(|offset| first_height.checked_add(offset));
            if let Some(height) = height {
                heights.push(peer, height);
            }
        }
    }
    heights
}

/// The memory a copy waiting for its turn takes: its bytes and its decoded form, together
/// ([`crate::block_memory`]), so that the budget bounds what the heap really holds.
fn waiting_bytes_of(copy: &ReceivedCopy) -> usize {
    waiting_block_bytes(copy.bytes.capacity(), &copy.decoded)
}

/// A `getdata` for `block_hashes`, with their witnesses.
pub(crate) fn getdata_for(block_hashes: &[BlockHash]) -> Result<NetworkMessage, DownloadError> {
    let mut entries = Vec::with_capacity(block_hashes.len());
    for block_hash in block_hashes {
        entries.push(InventoryEntry::witness_block(*block_hash));
    }
    let request = InventoryList::new(entries).map_err(DownloadError::OwnMessage)?;
    Ok(NetworkMessage::GetData(request))
}

/// The hash of the header at the start of `payload`, if it decodes.
pub(crate) fn header_hash_of(payload: &[u8]) -> Option<BlockHash> {
    let header = BlockHeader::decode(&mut ByteReader::new(payload)).ok()?;
    Some(header.block_hash())
}

/// Checks that the header at the start of `payload` hashes to `expected`, the block at `height`:
/// what decides, on the download's thread, that a copy is the one awaited.
///
/// # Errors
///
/// [`DownloadError::UnexpectedBlock`] when the header hashes to another block,
/// [`DownloadError::UndecodableBlock`] when it does not decode.
pub fn check_copy_header(
    payload: &[u8],
    height: u32,
    expected: BlockHash,
) -> Result<(), DownloadError> {
    let header = BlockHeader::decode(&mut ByteReader::new(payload)).map_err(|decode_error| {
        DownloadError::UndecodableBlock {
            height,
            block_hash: expected,
            decode_error,
        }
    })?;
    let received = header.block_hash();
    if received != expected {
        return Err(DownloadError::UnexpectedBlock {
            height,
            expected,
            received,
        });
    }
    Ok(())
}

#[cfg(test)]
mod batch_memory_tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, BlockView, ByteReader};
    use bitcoin2050_validation::chain::BatchLimits;

    use super::{
        BatchFilling, BatchMemory, BatchRoom, DEFAULT_BATCH_MEMORY_BYTES, DownloadError,
        DownloadOptions, LONGEST_BATCH_FILLING, waiting_bytes_of,
    };
    use crate::chain::ChainName;
    use crate::clock::Instant;
    use crate::coins_cache::worst_cache_growth_of;
    use crate::genesis::genesis_block_bytes;
    use crate::receipt_check::ReceivedCopy;

    /// A copy of the regtest genesis block, decoded as a received copy is.
    fn copy() -> ReceivedCopy {
        let bytes = genesis_block_bytes(ChainName::Regtest);
        let view = BlockView::decode(&mut ByteReader::new(&bytes)).unwrap();
        let decoded = view.to_identified_block();
        ReceivedCopy::new(bytes, decoded)
    }

    /// No limit but the memory.
    const ONLY_MEMORY: BatchLimits = BatchLimits {
        target_bytes: usize::MAX,
        max_blocks: usize::MAX,
    };

    #[test]
    fn passing_a_batch_closes_once_its_blocks_hold_the_memory_bound() {
        let held_bytes = waiting_bytes_of(&copy());
        let mut filling = BatchFilling::default();

        filling.push(copy(), BlockHash::default(), 1).unwrap();
        filling.push(copy(), BlockHash::default(), 2).unwrap();
        let full_at_two = filling.is_full(ONLY_MEMORY, BatchRoom::of_memory(3 * held_bytes));
        filling.push(copy(), BlockHash::default(), 3).unwrap();

        assert!(!full_at_two);
        assert!(filling.is_full(ONLY_MEMORY, BatchRoom::of_memory(3 * held_bytes)));
        assert_eq!(filling.held_bytes, 3 * held_bytes);
    }

    /// A copy too short for a header has no hash to be named by: it is refused, and the batch stays
    /// as it was.
    #[test]
    fn breaking_a_copy_too_short_for_a_header_joins_no_batch() {
        let mut filling = BatchFilling::default();
        let mut short = copy();
        short.bytes.truncate(79);

        let refused = filling.push(short, BlockHash::default(), 7).unwrap_err();

        assert!(
            matches!(refused, DownloadError::UndecodableBlock { height: 7, .. }),
            "{refused:?}"
        );
        assert_eq!(filling.held_bytes, 0);
        assert!(!filling.is_due(Instant::now() + 2 * LONGEST_BATCH_FILLING));
    }

    /// A slow line fills no batch: the validation takes what came after a while, counted from the
    /// first block, and nothing while none came.
    #[test]
    fn derived_a_batch_is_due_a_while_after_its_first_block() {
        let mut filling = BatchFilling::default();
        let before_the_first = Instant::now();
        assert!(!filling.is_due(before_the_first + 2 * LONGEST_BATCH_FILLING));

        filling.push(copy(), BlockHash::default(), 1).unwrap();
        let after_the_first = Instant::now();

        assert!(!filling.is_due(before_the_first + LONGEST_BATCH_FILLING / 2));
        assert!(filling.is_due(after_the_first + LONGEST_BATCH_FILLING));
    }

    /// The coins of its blocks close a batch too, counted as the blocks are: one output and one input
    /// each here, whatever the bytes.
    #[test]
    fn breaking_a_batch_never_grows_the_coins_cache_past_its_share() {
        let growth_bytes = worst_cache_growth_of(copy().decoded.block());
        let room = BatchRoom {
            memory_bytes: usize::MAX,
            coin_growth_bytes: 3 * growth_bytes,
        };
        let mut filling = BatchFilling::default();
        let mut block_count = 0;
        while !filling.is_full(ONLY_MEMORY, room) {
            filling
                .push(copy(), BlockHash::default(), block_count)
                .unwrap();
            block_count += 1;
        }

        assert_eq!(block_count, 3);
        assert_eq!(filling.coin_growth_bytes, 3 * growth_bytes);
    }

    /// A block larger than the bound still goes to the validation, in a batch of its own.
    #[test]
    fn derived_a_block_above_the_bound_makes_a_batch_of_its_own() {
        let mut filling = BatchFilling::default();

        filling.push(copy(), BlockHash::default(), 1).unwrap();

        assert!(filling.is_full(ONLY_MEMORY, BatchRoom::of_memory(1)));
        let batch = filling.into_received_batch().unwrap();
        assert_eq!(batch.batch.len(), 1);
    }

    /// Under a bound it does not reach, a batch closes at its bytes as before.
    #[test]
    fn neutral_a_bound_not_reached_leaves_the_byte_target_alone() {
        let block_bytes = copy().bytes.len();
        let byte_limits = BatchLimits {
            target_bytes: 2 * block_bytes,
            max_blocks: usize::MAX,
        };
        let mut filling = BatchFilling::default();

        filling.push(copy(), BlockHash::default(), 1).unwrap();
        let full_at_one = filling.is_full(byte_limits, BatchRoom::of_memory(usize::MAX));
        filling.push(copy(), BlockHash::default(), 2).unwrap();

        assert!(!full_at_one);
        assert!(filling.is_full(byte_limits, BatchRoom::of_memory(usize::MAX)));
    }

    /// A batch filled then handed over: the validation holds it while the next fills, and it is
    /// gone once that next one is handed over in turn.
    #[test]
    fn inverse_a_batch_handed_over_is_counted_until_the_next_is() {
        let mut memory = BatchMemory::default();
        memory.start_filling();
        memory.note_filling(300);

        memory.start_filling();
        let first_in_validation = memory.total_bytes();
        memory.note_filling(200);
        let both = memory.total_bytes();
        memory.start_filling();

        assert_eq!(first_in_validation, 300);
        assert_eq!(both, 500);
        assert_eq!(memory.total_bytes(), 200);
    }

    /// The options bound a batch by default, and keep the bound they are given.
    #[test]
    fn derived_the_options_carry_the_default_bound_and_the_one_given() {
        let options = DownloadOptions::new(
            NonZeroUsize::MIN,
            NonZeroUsize::MIN,
            Duration::from_secs(60),
        );
        let given_bytes = NonZeroUsize::new(1_000).unwrap();

        let bounded = options.with_batch_memory_bytes(given_bytes);

        assert_eq!(options.batch_memory_bytes(), DEFAULT_BATCH_MEMORY_BYTES);
        assert_eq!(bounded.batch_memory_bytes(), given_bytes);
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use std::net::SocketAddr;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::{BatchLimits, BatchSource};

    use super::{
        BlocksToDownload, CheckpointHeights, ContextOnReceipt, DownloadOptions, EVENT_WAIT,
        PoolDownload,
    };
    use crate::address_book::AddressBook;
    use crate::chain::ChainName;
    use crate::clock::Instant;
    use crate::download_rates::RATE_SAMPLE_PERIOD;
    use crate::lent_blocks::{HistoryPriority, LentBlocks, PeerLoad};
    use crate::misbehaviour::DropCause;
    use crate::outbound_upkeep::OutboundTimings;
    use crate::peer_pool::{
        CandidateOrder, ConnectionKind, PeerEvent, PeerId, PeerPool, PoolOptions,
    };

    /// A pool that knows no address.
    fn empty_pool() -> PeerPool {
        let pool_options = PoolOptions {
            chain: ChainName::Regtest,
            outbound_peers: NonZeroUsize::MIN,
            connect_timeout: Duration::from_secs(1),
            handshake_timeout: Duration::from_secs(1),
            start_height: 0,
        };
        PeerPool::new(pool_options, AddressBook::new(), CandidateOrder::Random)
    }

    /// The download of `block_count` blocks, one asked of a peer at a time, which no peer has given yet.
    fn download_of(block_count: u8, pool: &mut PeerPool) -> PoolDownload<'_> {
        let hash_of = |number| BlockHash::from_hash(Hash256::from_bytes([number; 32]));
        let blocks = BlocksToDownload {
            chain: ChainName::Regtest,
            block_hashes: (1..=block_count).map(hash_of).collect(),
            first_height: 1,
            context: ContextOnReceipt::GenesisBlock,
        };
        let window = NonZeroUsize::new(usize::from(block_count)).unwrap();
        let limits = BatchLimits {
            target_bytes: 1,
            max_blocks: 1,
        };
        let options = DownloadOptions::new(window, NonZeroUsize::MIN, Duration::from_mins(1));
        PoolDownload::new(pool, blocks, options, limits)
    }

    fn address_of(last_octet: u8) -> SocketAddr {
        SocketAddr::from(([203, 0, 114, last_octet], 8_333))
    }

    /// `peer_count` peers of `pool`, at the addresses 1, 2 and so on.
    fn silent_peers(peer_count: u8, pool: &mut PeerPool) -> Vec<PeerId> {
        let kind = ConnectionKind::OutboundFullRelay;
        (1..=peer_count)
            .map(|octet| pool.register_silent_peer(address_of(octet), kind))
            .collect()
    }

    /// `download` asks each of `peers` for a block, and the first period of ten seconds they are judged
    /// over starts: when.
    fn start_judging(download: &mut PoolDownload<'_>, peers: &[PeerId]) -> Instant {
        let now = Instant::now();
        for peer in peers {
            download.scheduler.add_peer(*peer, now);
        }
        download.scheduler.plan_requests(now);
        let period_start = now + RATE_SAMPLE_PERIOD;
        download.leave_lagging_peer(period_start);
        period_start
    }

    /// Each of `peers` gives the megabytes of `given`, in the same order.
    fn give(download: &PoolDownload<'_>, peers: &[PeerId], given: &[usize]) {
        for (peer, megabytes) in peers.iter().zip(given) {
            download
                .pool
                .count_received_from(*peer, megabytes * 1_000_000);
        }
    }

    fn addresses_left(pool: &PeerPool) -> Vec<Option<SocketAddr>> {
        let dropped = pool.dropped_peers();
        dropped
            .iter()
            .map(|peer| peer.address.socket_address())
            .collect()
    }

    /// The start of a batch ends the wait for the peers, who have nothing to say.
    #[test]
    fn passing_the_start_of_a_batch_ends_the_wait_for_the_peers() {
        const PEER_WAIT: Duration = Duration::from_secs(5);
        let mut pool = empty_pool();
        silent_peers(1, &mut pool);
        let mut download = download_of(2, &mut pool);
        let wake = download.waker().unwrap();

        let start = Instant::now();
        wake();
        download.tend_for(PEER_WAIT);

        assert!(start.elapsed() < PEER_WAIT);
    }

    /// A start seen before its event leaves the event behind: whoever takes it does nothing of it.
    #[test]
    fn neutral_the_start_of_a_batch_changes_nothing_in_the_download() {
        let mut pool = empty_pool();
        silent_peers(1, &mut pool);
        let mut download = download_of(2, &mut pool);

        download.take_event(PeerEvent::BatchStarted).unwrap();

        assert_eq!(download.waiting_block_count(), 0);
        assert!(download.pending_failure.is_none());
        drop(download);
        assert_eq!(addresses_left(&pool), []);
    }

    /// A height of the plan goes by between the last checkpoint and the block, or none does. An interval no
    /// chain reaches has none.
    #[test]
    fn inverse_a_height_of_the_plan_goes_by_once() {
        let every_ten = CheckpointHeights::new(NonZeroUsize::new(10).unwrap(), 5);
        assert!(!every_ten.passed_one_since(None, 14));
        assert!(every_ten.passed_one_since(None, 15));
        assert!(!every_ten.passed_one_since(Some(15), 24));
        assert!(!every_ten.passed_one_since(Some(17), 24));
        assert!(every_ten.passed_one_since(Some(17), 25));

        let never = CheckpointHeights::new(NonZeroUsize::MAX, 5);
        assert!(!never.passed_one_since(None, 1_000_000));
    }

    /// The first peer gives between a quarter and a half of the mean: it costs time only when the
    /// validation waits.
    #[test]
    fn passing_a_slow_peer_leaves_its_place_while_the_validation_waits() {
        let left_after_a_wait_of = |waited| {
            let mut pool = empty_pool();
            let peers = silent_peers(4, &mut pool);
            let mut download = download_of(4, &mut pool);
            let period_start = start_judging(&mut download, &peers);
            give(&download, &peers, &[20, 50, 50, 50]);
            download.validation_waited = waited;
            download.leave_lagging_peer(period_start + RATE_SAMPLE_PERIOD);
            drop(download);
            addresses_left(&pool)
        };

        assert_eq!(
            left_after_a_wait_of(Duration::from_secs(5)),
            [Some(address_of(1))]
        );
        assert_eq!(left_after_a_wait_of(Duration::ZERO), []);
    }

    /// The bytes of the whole download are what says that the departures help.
    #[test]
    fn passing_the_next_judgement_comes_soon_while_the_whole_download_grows() {
        let mut pool = empty_pool();
        let peers = silent_peers(6, &mut pool);
        let mut download = download_of(6, &mut pool);
        let mut period_start = start_judging(&mut download, &peers);

        for (left_count, others_give) in [(0, 50), (1, 80), (2, 200)] {
            let staying = &peers[left_count..];
            give(&download, staying, &[1]);
            give(&download, &staying[1..], &[others_give; 5]);
            download.validation_waited += RATE_SAMPLE_PERIOD;
            period_start += RATE_SAMPLE_PERIOD;
            download.leave_lagging_peer(period_start);
        }

        assert_eq!(download.rates.current_period(), RATE_SAMPLE_PERIOD);
        drop(download);
        assert_eq!(
            addresses_left(&pool),
            [1, 2, 3].map(|octet| Some(address_of(octet)))
        );
    }

    /// A peer met by the download gives one block of the history before it is asked for more.
    #[test]
    fn breaking_a_new_peer_is_lent_one_block_of_the_history_first() {
        let mut pool = empty_pool();
        let peer = pool.register_connected_peer(address_of(1), ConnectionKind::OutboundFullRelay);
        let loan = LentBlocks::new();
        for height in 1..=5_u8 {
            let block_hash = BlockHash::from_hash(Hash256::from_bytes([height; 32]));
            loan.want(u32::from(height), block_hash);
        }
        let mut download = download_of(1, &mut pool).lending_to(loan.clone());

        download.welcome_peer(peer, Instant::now());

        let idle = PeerLoad {
            peer,
            active_in_flight: 0,
        };
        let requests = loan.lend_round(&[idle], 16, Instant::now());
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].block_hashes.len(), 1);
    }

    /// What says that the blocks are short: the rounds the validation waits for, and those alone.
    #[test]
    fn derived_only_the_rounds_the_validation_waits_for_are_counted() {
        let mut pool = empty_pool();
        pool.register_silent_peer(address_of(1), ConnectionKind::Manual);
        let mut download = download_of(1, &mut pool);

        download.tend_for(EVENT_WAIT);
        let while_it_worked = download.validation_waited;
        download.advance_while_awaited().unwrap();

        assert_eq!(while_it_worked, Duration::ZERO);
        assert!(download.validation_waited >= EVENT_WAIT);
    }

    /// Two peers whose chain ends before the first block wanted, for longer than the node bears: the
    /// one it chose itself leaves its place to another, the operator's stays.
    #[test]
    fn breaking_a_peer_with_nothing_to_give_leaves_its_place_and_a_named_one_stays() {
        let mut pool = empty_pool();
        let chosen = pool.register_silent_peer(address_of(1), ConnectionKind::OutboundFullRelay);
        let named = pool.register_silent_peer(address_of(2), ConnectionKind::Manual);
        let long_ago = Instant::now()
            .checked_sub(2 * OutboundTimings::EXPECTED.minimum_connection)
            .unwrap();
        let mut download = download_of(1, &mut pool);
        for peer in [chosen, named] {
            download.scheduler.add_peer(peer, long_ago);
            download.scheduler.limit_peer(peer, 0);
        }

        // With nobody left to give the block, the round may end in an error of its own.
        let _round = download.advance_within(Duration::ZERO, HistoryPriority::ActiveFirst);
        drop(download);

        let dropped = pool.dropped_peers();
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].address, address_of(1));
        assert_eq!(dropped[0].cause, DropCause::OldChain);
        assert!(pool.kind_of(named).is_some());
    }

    fn every_25_after_100() -> CheckpointHeights {
        CheckpointHeights::new(NonZeroUsize::new(25).unwrap(), 100)
    }

    #[test]
    fn derived_checkpoints_fall_every_interval_after_the_base() {
        let checkpoints = every_25_after_100();

        assert!(checkpoints.contains(125));
        assert!(checkpoints.contains(150));
        assert!(!checkpoints.contains(124));
        assert!(!checkpoints.contains(126));
    }

    #[test]
    fn neutral_heights_at_or_under_the_base_are_never_checkpoints() {
        let checkpoints = every_25_after_100();

        assert!(!checkpoints.contains(100));
        assert!(!checkpoints.contains(75));
        assert!(!checkpoints.contains(0));
    }
}
