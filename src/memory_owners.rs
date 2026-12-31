//! Memory by owner: each large structure of the node writes its heap bytes into its gauge when it
//! changes, and the processes write one `bench` line of every gauge at their steps (a batch stored,
//! a block connected at the tip, a phase reached).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::chainstate_share::ChainstateRole;
use crate::clock::Instant;
use crate::logging::LogCategory;

/// Bytes in a mebibyte, for the lines.
const BYTES_PER_MEBIBYTE: f64 = 1_048_576.0;

/// The fewest seconds between two lines of one periodic step: a step that comes at each batch
/// writes at most one line in this time, while a phase reached always writes.
pub const PERIODIC_LINE_INTERVAL: Duration = Duration::from_secs(10);

/// A large structure of the node whose bytes are measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemoryOwner {
    /// The active chainstate's header chain: its header chunks, shared with the served and
    /// published chains, then held by the follower's chain once the sync is over.
    ActiveHeaderChain,
    /// The background chainstate's header chain: the chunks it does not share with the active one's.
    BackgroundHeaderChain,
    /// The active chainstate's block index in memory: its entries and its index of hashes.
    ActiveBlockIndex,
    /// The background chainstate's block index in memory.
    BackgroundBlockIndex,
    /// The active chainstate's coins cache.
    ActiveCoinsCache,
    /// The background chainstate's coins cache.
    BackgroundCoinsCache,
    /// The active chainstate's engine, resident (`utxo-store`, `PageStore::resident_bytes`).
    ActiveEngine,
    /// The background chainstate's engine, resident.
    BackgroundEngine,
    /// The chain published to the interfaces: its records and its entries off the chain.
    PublishedChain,
    /// The background chainstate's published chain: its records, those of its pruned blocks folded
    /// ([`crate::services::chain_view::FoldedBlocks`]).
    BackgroundPublishedChain,
    /// The one index of block heights the node's chains share
    /// ([`bitcoin2050_p2p::shared_block_heights`]).
    BlockHeights,
    /// The chain the active chainstate's session serves to the peers: where each block of the
    /// active chain is stored.
    ServedChain,
    /// The chain the background chainstate's session serves to its peers.
    BackgroundServedChain,
    /// The follower's active chain: the work of each block's chain.
    FollowerChain,
    /// The blocks received ahead of the validation, held in memory before they spill.
    BlocksAhead,
    /// The background chainstate's blocks received ahead of its validation.
    BackgroundBlocksAhead,
    /// The batches of blocks handed to the validation: the one it validates and the next one
    /// filled, each block's bytes and decoded form.
    ValidationBatches,
    /// The background chainstate's batches handed to its validation.
    BackgroundValidationBatches,
    /// The validated batches the storage thread holds, queued or being written: each block's bytes
    /// and decoded form (their changes and spent coins are not counted).
    BatchesToStore,
    /// The background chainstate's validated batches its storage thread holds.
    BackgroundBatchesToStore,
    /// The mempool's transactions (`usage` of `getmempoolinfo`).
    Mempool,
    /// The confirmed coins the mempool's transactions spend, kept for the templates and the tip's
    /// connection.
    MempoolCoins,
    /// The transaction index's records in memory and the sparse keys of its runs.
    TransactionIndex,
    /// The same of the index of who spends each output.
    SpenderIndex,
    /// The block filter index's places in memory.
    BlockFilterIndex,
    /// The address index's rows of the last blocks, and what it keeps of its files.
    AddressIndex,
}

/// Every owner, in the order of the lines.
pub const ALL_OWNERS: [MemoryOwner; 26] = [
    MemoryOwner::ActiveHeaderChain,
    MemoryOwner::BackgroundHeaderChain,
    MemoryOwner::ActiveBlockIndex,
    MemoryOwner::BackgroundBlockIndex,
    MemoryOwner::ActiveCoinsCache,
    MemoryOwner::BackgroundCoinsCache,
    MemoryOwner::ActiveEngine,
    MemoryOwner::BackgroundEngine,
    MemoryOwner::PublishedChain,
    MemoryOwner::BackgroundPublishedChain,
    MemoryOwner::BlockHeights,
    MemoryOwner::ServedChain,
    MemoryOwner::BackgroundServedChain,
    MemoryOwner::FollowerChain,
    MemoryOwner::BlocksAhead,
    MemoryOwner::BackgroundBlocksAhead,
    MemoryOwner::ValidationBatches,
    MemoryOwner::BackgroundValidationBatches,
    MemoryOwner::BatchesToStore,
    MemoryOwner::BackgroundBatchesToStore,
    MemoryOwner::Mempool,
    MemoryOwner::MempoolCoins,
    MemoryOwner::TransactionIndex,
    MemoryOwner::BlockFilterIndex,
    MemoryOwner::AddressIndex,
    MemoryOwner::SpenderIndex,
];

impl MemoryOwner {
    /// Its name in the lines.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            MemoryOwner::ActiveHeaderChain => "header_chain",
            MemoryOwner::BackgroundHeaderChain => "background_header_chain",
            MemoryOwner::ActiveBlockIndex => "block_index",
            MemoryOwner::BackgroundBlockIndex => "background_block_index",
            MemoryOwner::ActiveCoinsCache => "coins_cache",
            MemoryOwner::BackgroundCoinsCache => "background_coins_cache",
            MemoryOwner::ActiveEngine => "engine",
            MemoryOwner::BackgroundEngine => "background_engine",
            MemoryOwner::PublishedChain => "published_chain",
            MemoryOwner::BackgroundPublishedChain => "background_published_chain",
            MemoryOwner::BlockHeights => "block_heights",
            MemoryOwner::ServedChain => "served_chain",
            MemoryOwner::BackgroundServedChain => "background_served_chain",
            MemoryOwner::FollowerChain => "follower_chain",
            MemoryOwner::BlocksAhead => "blocks_ahead",
            MemoryOwner::BackgroundBlocksAhead => "background_blocks_ahead",
            MemoryOwner::ValidationBatches => "validation_batches",
            MemoryOwner::BackgroundValidationBatches => "background_validation_batches",
            MemoryOwner::BatchesToStore => "batches_to_store",
            MemoryOwner::BackgroundBatchesToStore => "background_batches_to_store",
            MemoryOwner::Mempool => "mempool",
            MemoryOwner::MempoolCoins => "mempool_coins",
            MemoryOwner::TransactionIndex => "txindex",
            MemoryOwner::BlockFilterIndex => "blockfilterindex",
            MemoryOwner::AddressIndex => "addressindex",
            MemoryOwner::SpenderIndex => "txospenderindex",
        }
    }

    /// Its gauge's place.
    const fn slot(self) -> usize {
        match self {
            MemoryOwner::ActiveHeaderChain => 0,
            MemoryOwner::BackgroundHeaderChain => 1,
            MemoryOwner::ActiveBlockIndex => 2,
            MemoryOwner::BackgroundBlockIndex => 3,
            MemoryOwner::ActiveCoinsCache => 4,
            MemoryOwner::BackgroundCoinsCache => 5,
            MemoryOwner::ActiveEngine => 6,
            MemoryOwner::BackgroundEngine => 7,
            MemoryOwner::PublishedChain => 8,
            MemoryOwner::BackgroundPublishedChain => 9,
            MemoryOwner::BlockHeights => 10,
            MemoryOwner::ServedChain => 11,
            MemoryOwner::BackgroundServedChain => 12,
            MemoryOwner::FollowerChain => 13,
            MemoryOwner::BlocksAhead => 14,
            MemoryOwner::BackgroundBlocksAhead => 15,
            MemoryOwner::ValidationBatches => 16,
            MemoryOwner::BackgroundValidationBatches => 17,
            MemoryOwner::BatchesToStore => 18,
            MemoryOwner::BackgroundBatchesToStore => 19,
            MemoryOwner::Mempool => 20,
            MemoryOwner::MempoolCoins => 21,
            MemoryOwner::TransactionIndex => 22,
            MemoryOwner::BlockFilterIndex => 23,
            MemoryOwner::AddressIndex => 24,
            MemoryOwner::SpenderIndex => 25,
        }
    }

    /// The owner of a chainstate's header chain.
    #[must_use]
    pub const fn header_chain_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ActiveHeaderChain,
            ChainstateRole::Background => MemoryOwner::BackgroundHeaderChain,
        }
    }

    /// The owner of a chainstate's block index.
    #[must_use]
    pub const fn block_index_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ActiveBlockIndex,
            ChainstateRole::Background => MemoryOwner::BackgroundBlockIndex,
        }
    }

    /// The owner of a chainstate's coins cache.
    #[must_use]
    pub const fn coins_cache_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ActiveCoinsCache,
            ChainstateRole::Background => MemoryOwner::BackgroundCoinsCache,
        }
    }

    /// The owner of a chainstate's published chain.
    #[must_use]
    pub const fn published_chain_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::PublishedChain,
            ChainstateRole::Background => MemoryOwner::BackgroundPublishedChain,
        }
    }

    /// The owner of the chain a chainstate's session serves.
    #[must_use]
    pub const fn served_chain_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ServedChain,
            ChainstateRole::Background => MemoryOwner::BackgroundServedChain,
        }
    }

    /// The owner of a chainstate's engine.
    #[must_use]
    pub const fn engine_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ActiveEngine,
            ChainstateRole::Background => MemoryOwner::BackgroundEngine,
        }
    }

    /// The owner of a chainstate's blocks received ahead of its validation.
    #[must_use]
    pub const fn blocks_ahead_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::BlocksAhead,
            ChainstateRole::Background => MemoryOwner::BackgroundBlocksAhead,
        }
    }

    /// The owner of a chainstate's batches handed to its validation.
    #[must_use]
    pub const fn validation_batches_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::ValidationBatches,
            ChainstateRole::Background => MemoryOwner::BackgroundValidationBatches,
        }
    }

    /// The owner of a chainstate's validated batches its storage thread holds.
    #[must_use]
    pub const fn batches_to_store_of(role: ChainstateRole) -> MemoryOwner {
        match role {
            ChainstateRole::Active => MemoryOwner::BatchesToStore,
            ChainstateRole::Background => MemoryOwner::BackgroundBatchesToStore,
        }
    }
}

/// What the chainstate of `role` holds, which all goes with it.
const fn owners_of(role: ChainstateRole) -> [MemoryOwner; 9] {
    [
        MemoryOwner::header_chain_of(role),
        MemoryOwner::block_index_of(role),
        MemoryOwner::coins_cache_of(role),
        MemoryOwner::engine_of(role),
        MemoryOwner::published_chain_of(role),
        MemoryOwner::served_chain_of(role),
        MemoryOwner::blocks_ahead_of(role),
        MemoryOwner::validation_batches_of(role),
        MemoryOwner::batches_to_store_of(role),
    ]
}

/// The gauges: one atomic word for each owner.
#[derive(Debug)]
pub struct MemoryGauges {
    bytes_by_slot: [AtomicU64; ALL_OWNERS.len()],
}

impl MemoryGauges {
    /// Every gauge at zero.
    #[must_use]
    pub const fn new() -> MemoryGauges {
        MemoryGauges {
            bytes_by_slot: [const { AtomicU64::new(0) }; ALL_OWNERS.len()],
        }
    }

    /// Sets the bytes of `owner`.
    pub fn record(&self, owner: MemoryOwner, bytes: u64) {
        if let Some(gauge) = self.bytes_by_slot.get(owner.slot()) {
            gauge.store(bytes, Ordering::Relaxed);
        }
    }

    /// The chainstate of `role` is gone: every gauge of its own is at zero.
    pub fn forget_chainstate(&self, role: ChainstateRole) {
        for owner in owners_of(role) {
            self.record(owner, 0);
        }
    }

    /// The bytes of `owner`, as last set.
    #[must_use]
    pub fn bytes_of(&self, owner: MemoryOwner) -> u64 {
        self.bytes_by_slot
            .get(owner.slot())
            .map_or(0, |gauge| gauge.load(Ordering::Relaxed))
    }

    /// The line of every gauge at `step`: the total, then each owner holding bytes.
    #[must_use]
    pub fn line_at(&self, step: &str) -> String {
        let mut total_bytes: u64 = 0;
        let mut parts = Vec::new();
        for owner in ALL_OWNERS {
            let bytes = self.bytes_of(owner);
            if bytes == 0 {
                continue;
            }
            total_bytes = total_bytes.saturating_add(bytes);
            parts.push(format!("{} {:.1}", owner.name(), mebibytes(bytes)));
        }
        format!(
            "memory at {step}: {:.1} MiB measured; {}",
            mebibytes(total_bytes),
            parts.join(", ")
        )
    }
}

impl Default for MemoryGauges {
    fn default() -> Self {
        MemoryGauges::new()
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a line in mebibytes with one decimal: a gauge above 2^52 bytes cannot exist"
)]
fn mebibytes(bytes: u64) -> f64 {
    bytes as f64 / BYTES_PER_MEBIBYTE
}

/// The node's gauges.
static GAUGES: MemoryGauges = MemoryGauges::new();

/// Sets the bytes of `owner` in the node's gauges.
pub fn record(owner: MemoryOwner, bytes: u64) {
    GAUGES.record(owner, bytes);
}

/// Sets the bytes of `owner`, counted as a `usize`, in the node's gauges.
pub fn record_usize(owner: MemoryOwner, bytes: usize) {
    GAUGES.record(owner, u64::try_from(bytes).unwrap_or(u64::MAX));
}

/// The chainstate of `role` is gone, and its gauges with it.
pub fn forget_chainstate(role: ChainstateRole) {
    GAUGES.forget_chainstate(role);
}

/// The bytes of `owner` in the node's gauges.
#[must_use]
pub fn bytes_of(owner: MemoryOwner) -> u64 {
    GAUGES.bytes_of(owner)
}

/// The line of the node's gauges at `step`, for a caller that writes it later.
#[must_use]
pub fn line_at(step: &str) -> String {
    GAUGES.line_at(step)
}

/// Writes the `bench` line of the node's gauges at `step`: a phase reached, or any step worth a
/// line of its own; then the line of its connections' threads and descriptors, and that of its writes.
pub fn log_at(step: &str) {
    crate::log_debug!(LogCategory::Bench, "{}", GAUGES.line_at(step));
    crate::log_debug!(
        LogCategory::Bench,
        "{}",
        crate::connection_threads::line_at(step)
    );
    crate::log_debug!(LogCategory::Bench, "{}", crate::disk_writes::line_at(step));
}

/// A step that comes often (each batch, each block) and writes its line at most once in
/// [`PERIODIC_LINE_INTERVAL`].
#[derive(Debug, Default)]
pub struct PeriodicLine {
    last_written: Mutex<Option<Instant>>,
}

impl PeriodicLine {
    /// A step that has written no line yet.
    #[must_use]
    pub const fn new() -> PeriodicLine {
        PeriodicLine {
            last_written: Mutex::new(None),
        }
    }

    /// Whether a line is due at `now`; when it is, `now` becomes the last line's time.
    pub fn is_due(&self, now: Instant) -> bool {
        let mut last_written = self
            .last_written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let is_due = last_written
            .is_none_or(|last| now.saturating_duration_since(last) >= PERIODIC_LINE_INTERVAL);
        if is_due {
            *last_written = Some(now);
        }
        is_due
    }

    /// Writes the node's line at `step` when one is due.
    pub fn log_when_due(&self, step: &str) {
        if self.is_due(Instant::now()) {
            log_at(step);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_recorded_owner_is_in_the_line_with_its_mebibytes() {
        let gauges = MemoryGauges::new();
        gauges.record(MemoryOwner::ActiveBlockIndex, 3 * 1_048_576);

        let line = gauges.line_at("a batch stored");

        assert_eq!(
            line,
            "memory at a batch stored: 3.0 MiB measured; block_index 3.0"
        );
    }

    #[test]
    fn breaking_a_periodic_step_writes_no_second_line_within_its_interval() {
        let step = PeriodicLine::new();
        let start = Instant::now();

        assert!(step.is_due(start));
        assert!(!step.is_due(start + Duration::from_secs(1)));
        assert!(step.is_due(start + PERIODIC_LINE_INTERVAL));
    }

    #[test]
    fn neutral_owners_at_zero_are_left_out_of_the_line() {
        let gauges = MemoryGauges::new();

        assert_eq!(
            gauges.line_at("start"),
            "memory at start: 0.0 MiB measured; "
        );
        gauges.record(MemoryOwner::Mempool, 1_048_576);
        gauges.record(MemoryOwner::Mempool, 0);
        assert_eq!(
            gauges.line_at("start"),
            "memory at start: 0.0 MiB measured; "
        );
    }

    /// The history validated, the lines after it count what the node still holds.
    #[test]
    fn derived_a_chainstate_gone_is_counted_no_more() {
        let gauges = MemoryGauges::new();
        for owner in ALL_OWNERS {
            gauges.record(owner, 1_048_576);
        }

        gauges.forget_chainstate(ChainstateRole::Background);

        let line = gauges.line_at("the end of the history");
        assert!(!line.contains("background"), "{line}");
        assert_eq!(gauges.bytes_of(MemoryOwner::ActiveEngine), 1_048_576);
        assert_eq!(gauges.bytes_of(MemoryOwner::BlockHeights), 1_048_576);
    }

    #[test]
    fn inverse_a_chainstate_role_picks_its_own_owner() {
        let roles = [ChainstateRole::Active, ChainstateRole::Background];
        let pairs = roles.map(|role| {
            (
                MemoryOwner::coins_cache_of(role),
                MemoryOwner::engine_of(role),
            )
        });

        assert_eq!(
            pairs,
            [
                (MemoryOwner::ActiveCoinsCache, MemoryOwner::ActiveEngine),
                (
                    MemoryOwner::BackgroundCoinsCache,
                    MemoryOwner::BackgroundEngine
                ),
            ]
        );
        assert_ne!(
            MemoryOwner::block_index_of(ChainstateRole::Active),
            MemoryOwner::block_index_of(ChainstateRole::Background)
        );
    }

    #[test]
    fn derived_the_total_is_the_sum_of_the_owners_and_every_slot_is_distinct() {
        let gauges = MemoryGauges::new();
        for (position, owner) in ALL_OWNERS.iter().enumerate() {
            assert_eq!(owner.slot(), position, "{}", owner.name());
            gauges.record(*owner, 1_048_576);
        }

        let line = gauges.line_at("all");

        let expected_start = format!(
            "memory at all: {}.0 MiB measured; header_chain 1.0",
            ALL_OWNERS.len()
        );
        assert!(line.starts_with(&expected_start), "{line}");
        assert_eq!(line.matches(" 1.0").count(), ALL_OWNERS.len());
    }

    /// The published and the served chains of each chainstate have their own gauges, as its header
    /// chain and its block index have.
    #[test]
    fn inverse_the_published_and_served_chains_pick_their_role_owner() {
        let active = ChainstateRole::Active;
        let background = ChainstateRole::Background;

        assert_eq!(
            MemoryOwner::published_chain_of(active),
            MemoryOwner::PublishedChain
        );
        assert_eq!(
            MemoryOwner::published_chain_of(background),
            MemoryOwner::BackgroundPublishedChain
        );
        assert_eq!(
            MemoryOwner::served_chain_of(active),
            MemoryOwner::ServedChain
        );
        assert_eq!(
            MemoryOwner::served_chain_of(background),
            MemoryOwner::BackgroundServedChain
        );
    }

    /// The blocks ahead, the batches validated and the batches to store pick their role's owner:
    /// the background chainstate's download never overwrites the active one's.
    #[test]
    fn inverse_the_download_and_storage_batches_pick_their_role_owner() {
        let active = ChainstateRole::Active;
        let background = ChainstateRole::Background;

        assert_eq!(
            MemoryOwner::blocks_ahead_of(active),
            MemoryOwner::BlocksAhead
        );
        assert_eq!(
            MemoryOwner::blocks_ahead_of(background),
            MemoryOwner::BackgroundBlocksAhead
        );
        assert_eq!(
            MemoryOwner::validation_batches_of(active),
            MemoryOwner::ValidationBatches
        );
        assert_eq!(
            MemoryOwner::validation_batches_of(background),
            MemoryOwner::BackgroundValidationBatches
        );
        assert_eq!(
            MemoryOwner::batches_to_store_of(active),
            MemoryOwner::BatchesToStore
        );
        assert_eq!(
            MemoryOwner::batches_to_store_of(background),
            MemoryOwner::BackgroundBatchesToStore
        );
    }

    /// Every owner has a name of its own in the lines.
    #[test]
    fn derived_every_owner_has_a_distinct_name() {
        let mut names: Vec<&str> = ALL_OWNERS.iter().map(|owner| owner.name()).collect();
        names.sort_unstable();
        names.dedup();

        assert_eq!(names.len(), ALL_OWNERS.len());
        assert!(names.contains(&"block_heights"));
    }
}
