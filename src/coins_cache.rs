//! The node's coins cache, bounded in bytes.

use std::mem::size_of;

use bitcoin2050_primitives::Block;
use bitcoin2050_utxo_store::{Coin, OutPoint};
use bitcoin2050_validation::chain::BatchLimits;
use bitcoin2050_validation::prepared_set::{
    MIN_SCRIPT_HEAP_BYTES, PreparedSet, heap_bytes_of_script,
};

use crate::chainstate_share::{ChainstateRole, ChainstateShare};

/// Bytes in a mebibyte, the unit of `-dbcache`.
pub const MEBIBYTE_BYTES: u64 = 1 << 20;
/// `MIN_DBCACHE_BYTES`: 4 MiB.
pub const MIN_DBCACHE_BYTES: u64 = 4 * MEBIBYTE_BYTES;
/// 450 MiB, its default below 4 GiB of RAM.
pub const DEFAULT_CACHE_BYTES: u64 = 450 * MEBIBYTE_BYTES;
/// 1 GiB, its default on a 64-bit machine with at least
/// [`HIGH_DEFAULT_DBCACHE_MIN_TOTAL_RAM_BYTES`] of RAM.
pub const HIGH_DEFAULT_DBCACHE_BYTES: u64 = 1024 * MEBIBYTE_BYTES;
/// 4 GiB.
pub const HIGH_DEFAULT_DBCACHE_MIN_TOTAL_RAM_BYTES: u64 = 4096 * MEBIBYTE_BYTES;
/// 2 GiB of the machine's memory, left to all that is not the cache.
const RESERVED_RAM_BYTES: u64 = 2048 * MEBIBYTE_BYTES;
/// 2 MiB.
const MAX_BLOCK_DB_CACHE_BYTES: u64 = 2 * MEBIBYTE_BYTES;
/// 8 MiB.
const MAX_COINS_DB_CACHE_BYTES: u64 = 8 * MEBIBYTE_BYTES;
/// The node gives the block index's database an eighth of the total (`kernel::CacheSizes`).
const BLOCK_DB_CACHE_DIVISOR: u64 = 8;
/// The node gives the coins database half of what remains (`kernel::CacheSizes`).
const COINS_DB_CACHE_DIVISOR: u64 = 2;

/// A batch of blocks grows the cache by at most this fraction of the bound, however its blocks are
/// made, so that one batch cannot carry the cache far past it: the node's choice, a quarter.
const BATCH_GROWTH_DIVISOR: u64 = 4;
/// The fewest bytes a block gives an output: its 8-byte amount and the one-byte `CompactSize`
/// length of an empty script.
const MIN_SERIALIZED_OUTPUT_BYTES: u64 = 9;
/// The fewest bytes a block gives an input.
const MIN_SERIALIZED_INPUT_BYTES: u64 = 41;
/// A hash table just past a doubling holds twice the buckets its entries need at its load, and a
/// list grown by doubling twice the places its entries need.
const JUST_DOUBLED_FACTOR: u64 = 2;

/// An entry of the `validation` crate's set: its keyed outpoint (a 64-bit hash and the outpoint)
/// and the coin (`prepared_set.rs`, `CoinTable`).
const MEMORY_SET_ENTRY_BYTES: usize = size_of::<((u64, OutPoint), Coin)>();
/// An outpoint of the node's record of the coins brought from the engine, with its hash.
const OUTPOINT_ENTRY_BYTES: usize = size_of::<(u64, OutPoint)>();
/// The standard library's hash table (hashbrown) fills its buckets up to 7/8.
const HASH_TABLE_LOAD_NUMERATOR: usize = 7;
const HASH_TABLE_LOAD_DENOMINATOR: usize = 8;
/// Below eight entries, the table takes four or eight buckets.
const HASH_TABLE_SMALL_CAPACITY: usize = 8;
const HASH_TABLE_SMALLEST_BUCKETS: usize = 4;
/// One control byte per bucket.
const HASH_TABLE_CONTROL_BYTES_PER_BUCKET: u64 = 1;

/// The total database cache, `-dbcache`, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbCache {
    total_bytes: u64,
}

/// How the node splits its database cache (`kernel::CacheSizes`), in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheSizes {
    /// The block index's database cache.
    pub block_tree_db_bytes: u64,
    /// The coins database's own cache.
    pub coins_db_bytes: u64,
    /// The coins cache: the bound the node keeps its own under.
    pub coins_bytes: u64,
}

impl DbCache {
    /// `-dbcache=<mebibytes>`: a negative value counts as zero, the shift
    /// saturates, and the result is at least [`MIN_DBCACHE_BYTES`].
    #[must_use]
    pub fn from_mebibytes(mebibytes: i64) -> DbCache {
        let non_negative = u64::try_from(mebibytes).unwrap_or(0);
        let total_bytes = non_negative.saturating_mul(MEBIBYTE_BYTES);
        DbCache {
            total_bytes: total_bytes.max(MIN_DBCACHE_BYTES),
        }
    }

    /// The default on a machine of `total_ram_bytes`, unknown when `None` (an unknown size counts
    /// as zero).
    #[must_use]
    pub fn by_ram(total_ram_bytes: Option<u64>) -> DbCache {
        let is_large_machine =
            total_ram_bytes.unwrap_or(0) >= HIGH_DEFAULT_DBCACHE_MIN_TOTAL_RAM_BYTES;
        let total_bytes = if is_large_machine {
            HIGH_DEFAULT_DBCACHE_BYTES
        } else {
            DEFAULT_CACHE_BYTES
        };
        DbCache { total_bytes }
    }

    /// The total, in bytes.
    #[must_use]
    pub fn total_bytes(self) -> u64 {
        self.total_bytes
    }

    /// Whether it takes more than three quarters of what a machine of `total_ram_bytes` has beside [`RESERVED_RAM_BYTES`]. The
    /// default of a small machine never does.
    #[must_use]
    pub fn is_oversized_for(self, total_ram_bytes: u64) -> bool {
        let available_bytes = total_ram_bytes.saturating_sub(RESERVED_RAM_BYTES);
        let three_quarters_bytes = (available_bytes / 4).saturating_mul(3);
        self.total_bytes > three_quarters_bytes.max(DEFAULT_CACHE_BYTES)
    }

    /// What the operator is told of a cache too large for a machine of `total_ram_bytes`, in the words of other nodes.
    #[must_use]
    pub fn oversized_warning(self, total_ram_bytes: u64) -> Option<String> {
        if !self.is_oversized_for(total_ram_bytes) {
            return None;
        }
        Some(format!(
            "-dbcache is {} MiB, and this machine has {} MiB of memory in all: that may be too much.",
            self.total_bytes / MEBIBYTE_BYTES,
            total_ram_bytes / MEBIBYTE_BYTES
        ))
    }

    /// The split of the total (`kernel::CacheSizes`).
    #[must_use]
    pub fn sizes(self) -> CacheSizes {
        let block_tree_db_bytes =
            (self.total_bytes / BLOCK_DB_CACHE_DIVISOR).min(MAX_BLOCK_DB_CACHE_BYTES);
        let after_block_tree = self.total_bytes.saturating_sub(block_tree_db_bytes);
        let coins_db_bytes =
            (after_block_tree / COINS_DB_CACHE_DIVISOR).min(MAX_COINS_DB_CACHE_BYTES);
        CacheSizes {
            block_tree_db_bytes,
            coins_db_bytes,
            coins_bytes: after_block_tree.saturating_sub(coins_db_bytes),
        }
    }
}

/// The bound the node keeps its coins cache under, in bytes: the coins cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinsCacheBudget {
    bytes: u64,
}

impl CoinsCacheBudget {
    /// The coins cache of `dbcache`.
    #[must_use]
    pub fn of_dbcache(dbcache: DbCache) -> CoinsCacheBudget {
        CoinsCacheBudget {
            bytes: dbcache.sizes().coins_bytes,
        }
    }

    /// A bound of `bytes` exactly, below the smallest when a test needs it.
    #[must_use]
    pub const fn of_bytes(bytes: u64) -> CoinsCacheBudget {
        CoinsCacheBudget { bytes }
    }

    /// The bound, in bytes.
    #[must_use]
    pub fn bytes(self) -> u64 {
        self.bytes
    }

    /// The most a batch may grow the cache: a quarter of the bound. A batch is closed once its blocks
    /// may come to it ([`worst_cache_growth_of`]).
    #[must_use]
    pub fn most_batch_growth_bytes(self) -> u64 {
        self.bytes / BATCH_GROWTH_DIVISOR
    }

    /// `limits` with batches whose blocks' coins cannot grow the cache by more than a quarter of
    /// the bound, however they are made: for blocks nobody decoded yet, known by their bytes alone.
    #[must_use]
    pub fn batch_limits_within(self, limits: BatchLimits) -> BatchLimits {
        let block_share_bytes = self.most_batch_growth_bytes() / worst_cache_bytes_per_block_byte();
        let share_bytes = usize::try_from(block_share_bytes).unwrap_or(usize::MAX);
        BatchLimits {
            target_bytes: limits.target_bytes.min(share_bytes).max(1),
            max_blocks: limits.max_blocks,
        }
    }
}

impl Default for CoinsCacheBudget {
    /// The coins cache of the default on a machine whose RAM is unknown: 440 MiB of 450.
    fn default() -> CoinsCacheBudget {
        CoinsCacheBudget::of_dbcache(DbCache::by_ram(None))
    }
}

/// What the coins cache holds, in estimated bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheUsage {
    /// The coins the blocks since the last write touched, and the record of those brought from the
    /// engine.
    pub since_last_write_bytes: u64,
    /// The coins earlier writes wrote and kept, clean.
    pub kept_bytes: u64,
}

impl CacheUsage {
    /// Every part.
    #[must_use]
    pub fn total_bytes(self) -> u64 {
        self.since_last_write_bytes.saturating_add(self.kept_bytes)
    }
}

/// What a set of the `validation` crate holds, as the cache counts it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoinsHeld {
    /// The coins held now.
    pub coin_count: usize,
    /// The most coins held since the set was last emptied.
    pub coins_peak: usize,
    /// The heap of the scripts of the coins held, estimated
    /// ([`bitcoin2050_validation::prepared_set::estimated_script_heap_bytes`]).
    pub script_heap_bytes: u64,
}

/// The estimated bytes of the coins kept by the writes: a set of the `validation` crate, its table
/// and its scripts.
#[must_use]
pub fn kept_coins_bytes(kept: CoinsHeld) -> u64 {
    coin_table_bytes(kept, MEMORY_SET_ENTRY_BYTES)
}

/// The bytes a set of the `validation` crate takes: its tables as they are, and its scripts.
#[must_use]
pub fn coin_set_bytes(coins: &PreparedSet) -> u64 {
    coins
        .table_bytes()
        .saturating_add(coins.script_heap_bytes())
}

/// A table that held at most `held.coins_peak` coins of `entry_bytes` each, with the heap of the
/// scripts of the coins it holds, each counted by its own size, where one size for all let a cache
/// of long scripts pass its bound.
fn coin_table_bytes(held: CoinsHeld, entry_bytes: usize) -> u64 {
    let table = hash_table_bytes(held.coins_peak.max(held.coin_count), entry_bytes);
    table.saturating_add(held.script_heap_bytes)
}

/// The most estimated bytes `block` can bring to the coins cache before the next write: a coin for
/// each of its outputs, with its script, and one read from the engine for each of its inputs.
#[must_use]
pub fn worst_cache_growth_of(block: &Block) -> u64 {
    let entry_bytes = worst_table_bytes_per_entry(MEMORY_SET_ENTRY_BYTES);
    let mut growth_bytes: u64 = 0;
    for transaction in &block.transactions {
        let input_count = u64::try_from(transaction.inputs.len()).unwrap_or(u64::MAX);
        let spent_bytes = input_count.saturating_mul(worst_bytes_of_a_spent_coin());
        growth_bytes = growth_bytes.saturating_add(spent_bytes);
        for output in &transaction.outputs {
            let script_bytes = heap_bytes_of_script(&output.script_pubkey);
            growth_bytes = growth_bytes
                .saturating_add(entry_bytes)
                .saturating_add(script_bytes);
        }
    }
    growth_bytes
}

/// The most estimated bytes of the coins cache one byte of a block can bring before the next write.
#[must_use]
pub fn worst_cache_bytes_per_block_byte() -> u64 {
    let per_output_byte = worst_bytes_of_a_created_coin().div_ceil(MIN_SERIALIZED_OUTPUT_BYTES);
    let per_input_byte = worst_bytes_of_a_spent_coin().div_ceil(MIN_SERIALIZED_INPUT_BYTES);
    per_output_byte.max(per_input_byte)
}

/// The most estimated bytes a coin of the smallest output adds to the cache before the next write: its
/// entry, which holds its script too, in the memory's table, the table just past a doubling. A script long
/// enough to take bytes of its own has given more of them to the block.
fn worst_bytes_of_a_created_coin() -> u64 {
    worst_table_bytes_per_entry(MEMORY_SET_ENTRY_BYTES)
}

/// The most estimated bytes a coin a block spends from the engine adds to the cache before the next
/// write.
fn worst_bytes_of_a_spent_coin() -> u64 {
    let in_memory = worst_table_bytes_per_entry(MEMORY_SET_ENTRY_BYTES);
    let brought = worst_table_bytes_per_entry(OUTPOINT_ENTRY_BYTES);
    in_memory
        .saturating_add(MIN_SCRIPT_HEAP_BYTES)
        .saturating_add(brought)
}

/// The most estimated bytes one entry of `entry_bytes` adds to a hash table ([`hash_table_bytes`]):
/// just past a doubling, the table holds twice the buckets its entries need at its load of 7/8.
fn worst_table_bytes_per_entry(entry_bytes: usize) -> u64 {
    let entry = u64::try_from(entry_bytes).unwrap_or(u64::MAX);
    let bucket_bytes = entry.saturating_add(HASH_TABLE_CONTROL_BYTES_PER_BUCKET);
    let load_numerator = u64::try_from(HASH_TABLE_LOAD_NUMERATOR).unwrap_or(u64::MAX);
    let load_denominator = u64::try_from(HASH_TABLE_LOAD_DENOMINATOR).unwrap_or(u64::MAX);
    let scaled_buckets = JUST_DOUBLED_FACTOR.saturating_mul(load_denominator);
    bucket_bytes
        .saturating_mul(scaled_buckets)
        .div_ceil(load_numerator)
}

/// The bytes of a hash table of the standard library holding `entry_count` entries of `entry_bytes`
/// each.
#[must_use]
pub fn hash_table_bytes(entry_count: usize, entry_bytes: usize) -> u64 {
    if entry_count == 0 {
        return 0;
    }
    let buckets = u64::try_from(buckets_for(entry_count)).unwrap_or(u64::MAX);
    let entry = u64::try_from(entry_bytes).unwrap_or(u64::MAX);
    let bucket_bytes = entry.saturating_add(HASH_TABLE_CONTROL_BYTES_PER_BUCKET);
    buckets.saturating_mul(bucket_bytes)
}

/// The buckets of a table grown to hold `entry_count` entries.
fn buckets_for(entry_count: usize) -> usize {
    if entry_count < HASH_TABLE_SMALL_CAPACITY {
        if entry_count < HASH_TABLE_SMALLEST_BUCKETS {
            return HASH_TABLE_SMALLEST_BUCKETS;
        }
        return HASH_TABLE_SMALL_CAPACITY;
    }
    let adjusted =
        entry_count.saturating_mul(HASH_TABLE_LOAD_DENOMINATOR) / HASH_TABLE_LOAD_NUMERATOR;
    adjusted.checked_next_power_of_two().unwrap_or(usize::MAX)
}

/// What became of the coins cache during a run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheReport {
    /// The bound of the coins cache and the engine's resident memory together, in bytes.
    pub bound_bytes: u64,
    /// Writes of the state because the cache neared or passed its bound.
    pub writes_on_bound: u64,
    /// The most the coins cache held when checked, in estimated bytes.
    pub peak_usage_bytes: u64,
    /// The largest growth of the cache over one batch, in estimated bytes.
    pub largest_batch_growth_bytes: u64,
    /// The most the engine kept resident when checked, in bytes.
    pub engine_resident_peak_bytes: u64,
    /// The most the coins cache and the engine held together when checked, in bytes: what the bound
    /// bounds.
    pub peak_with_engine_bytes: u64,
    /// The mempool's limit whose unused part the coins cache could hold, in bytes.
    pub lent_mempool_limit_bytes: u64,
}

/// Why the state is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteCause {
    /// The coins cache neared or passed its bound.
    CacheBound,
    /// A checkpoint of the sync, the follower's interval, or the shutdown.
    Checkpoint,
    /// The same, when the coins cache kept whole would call for a write on its bound at once
    /// ([`CacheWatch::cause_of_checkpoint`]).
    CheckpointOfLargeCache,
}

impl WriteCause {
    /// What the write leaves in the coins cache. A periodic write keeps it.
    #[must_use]
    pub fn cache_after(self) -> CacheAfterWrite {
        match self {
            WriteCause::CacheBound | WriteCause::CheckpointOfLargeCache => {
                CacheAfterWrite::KeptYoungest
            }
            WriteCause::Checkpoint => CacheAfterWrite::Kept,
        }
    }
}

/// The share of the coins cache a write on its bound keeps, its youngest coins: a quarter of what
/// the cache held when the write began (the node's choice).
pub const YOUNG_COINS_SHARE_DIVISOR: u64 = 4;

/// What a write of the state leaves in the coins cache: the two writes of its cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheAfterWrite {
    /// `Sync`: the dirty coins are written, the unspent ones stay in the cache, clean, the spent
    /// ones go.
    Kept,
    /// `Flush`: the dirty coins are written and the cache empties.
    Emptied,
    /// The dirty coins are written, as by both of the writes; then the cache keeps its youngest
    /// coins, by creation height, up to [`YOUNG_COINS_SHARE_DIVISOR`] of what it held, and drops
    /// the others.
    KeptYoungest,
}

/// The watch over the coins cache, from one check to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheWatch {
    budget: CoinsCacheBudget,
    last_usage_bytes: u64,
    /// What the state's engine keeps resident, as last noted: counted in the bound with the coins.
    engine_resident_bytes: u64,
    /// The mempool's limit (`-maxmempool`), whose unused part the coins cache may hold; zero when
    /// the node runs no mempool.
    lent_mempool_limit_bytes: u64,
    /// What the mempool holds, as last noted. Zero until noted, as the mempool of an initial
    /// download holds nothing.
    mempool_usage_bytes: u64,
    /// The confirmed coins the mempool's transactions spend, kept in memory for its templates
    /// ([`crate::mempool::confirmed_coins`]): inside the bound.
    mempool_coins_bytes: u64,
    report: CacheReport,
    /// The share of `-dbcache` with the other chainstate, while the history under a snapshot is
    /// validated in the background: the bound then follows it.
    share: Option<ChainstateShare>,
}

impl CacheWatch {
    /// A watch over a cache of `budget`, not yet checked.
    #[must_use]
    pub fn new(budget: CoinsCacheBudget) -> CacheWatch {
        CacheWatch {
            budget,
            last_usage_bytes: 0,
            engine_resident_bytes: 0,
            lent_mempool_limit_bytes: 0,
            mempool_usage_bytes: 0,
            mempool_coins_bytes: 0,
            report: CacheReport {
                bound_bytes: budget.bytes(),
                ..CacheReport::default()
            },
            share: None,
        }
    }

    /// This watch, its bound taken from `share` from now on: the chainstate's engine plus its part
    /// of what both chainstates' engines leave, refreshed at each note of the engine.
    #[must_use]
    pub fn sharing(mut self, share: ChainstateShare) -> CacheWatch {
        self.budget = share.cache_budget();
        self.report.bound_bytes = self.budget.bytes();
        self.share = Some(share);
        self
    }

    /// The bound watched.
    #[must_use]
    pub fn budget(&self) -> CoinsCacheBudget {
        self.budget
    }

    /// The role of the chainstate whose cache it watches: the active one unless it shares the cache
    /// with a background chainstate as that one.
    #[must_use]
    pub fn role(&self) -> ChainstateRole {
        self.share
            .as_ref()
            .map_or(ChainstateRole::Active, ChainstateShare::role)
    }

    /// What the state's engine keeps resident, as last noted.
    #[must_use]
    pub fn engine_resident_bytes(&self) -> u64 {
        self.engine_resident_bytes
    }

    /// Takes what the state's engine keeps resident now (its script tables, the directories and
    /// filters of its files): the bound counts it with the coins, and the coins cache gets what it
    /// leaves.
    pub fn note_engine_resident(&mut self, engine_resident_bytes: u64) {
        self.engine_resident_bytes = engine_resident_bytes;
        let report = &mut self.report;
        report.engine_resident_peak_bytes =
            report.engine_resident_peak_bytes.max(engine_resident_bytes);
        if let Some(share) = &self.share {
            share.note_engine_resident(engine_resident_bytes);
            self.budget = share.cache_budget();
            self.report.bound_bytes = self.budget.bytes();
        }
    }

    /// Lends the coins cache what a mempool of `mempool_limit_bytes` leaves unused: its total space
    /// is its own size plus the mempool's limit less the mempool's usage, never below zero.
    pub fn lend_mempool_limit(&mut self, mempool_limit_bytes: u64) {
        self.lent_mempool_limit_bytes = mempool_limit_bytes;
        self.report.lent_mempool_limit_bytes = mempool_limit_bytes;
    }

    /// Takes what the mempool holds now: the coins cache may hold what it leaves of its lent limit.
    pub fn note_mempool_usage(&mut self, mempool_usage_bytes: u64) {
        self.mempool_usage_bytes = mempool_usage_bytes;
    }

    /// Takes the memory of the confirmed coins the mempool keeps for its templates: they count
    /// inside the bound, so the coins cache and the engine get that much less.
    pub fn note_mempool_coins(&mut self, mempool_coins_bytes: u64) {
        self.mempool_coins_bytes = mempool_coins_bytes;
    }

    /// The space the coins cache and the engine may hold together now: the bound, and what the
    /// mempool leaves of its lent limit.
    #[must_use]
    pub fn total_space_bytes(&self) -> u64 {
        let unused_mempool_bytes = self
            .lent_mempool_limit_bytes
            .saturating_sub(self.mempool_usage_bytes);
        self.budget
            .bytes()
            .saturating_add(unused_mempool_bytes)
            .saturating_sub(self.mempool_coins_bytes)
    }

    /// Takes the usage after a batch or a block.
    pub fn calls_for_write(&mut self, usage: CacheUsage) -> bool {
        let usage_bytes = usage.total_bytes();
        let growth_bytes = usage_bytes.saturating_sub(self.last_usage_bytes);
        let with_engine_bytes = usage_bytes.saturating_add(self.engine_resident_bytes);
        let report = &mut self.report;
        report.largest_batch_growth_bytes = report.largest_batch_growth_bytes.max(growth_bytes);
        report.peak_usage_bytes = report.peak_usage_bytes.max(usage_bytes);
        report.peak_with_engine_bytes = report.peak_with_engine_bytes.max(with_engine_bytes);
        self.last_usage_bytes = usage_bytes;
        self.leaves_no_room(usage)
    }

    /// Whether the next batch could carry the coins cache, holding `usage`, and the engine past the
    /// bound.
    fn leaves_no_room(&self, usage: CacheUsage) -> bool {
        let expected_after_next = usage
            .total_bytes()
            .saturating_add(self.engine_resident_bytes)
            .saturating_add(self.report.largest_batch_growth_bytes);
        expected_after_next > self.total_space_bytes()
    }

    /// The cause of a checkpoint's write, given what the coins cache would hold after it if it kept
    /// every coin.
    #[must_use]
    pub fn cause_of_checkpoint(&self, usage_if_kept: CacheUsage) -> WriteCause {
        if self.leaves_no_room(usage_if_kept) {
            return WriteCause::CheckpointOfLargeCache;
        }
        WriteCause::Checkpoint
    }

    /// Takes a write of the state for `cause`, and the usage once done.
    pub fn record_write(&mut self, cause: WriteCause, usage_after: CacheUsage) {
        let report = &mut self.report;
        match cause {
            WriteCause::CacheBound => {
                report.writes_on_bound = report.writes_on_bound.saturating_add(1);
            }
            WriteCause::Checkpoint | WriteCause::CheckpointOfLargeCache => {}
        }
        self.last_usage_bytes = usage_after.total_bytes();
    }

    /// What became of the cache so far.
    #[must_use]
    pub fn report(&self) -> CacheReport {
        self.report
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, TransactionEncoding};
    use bitcoin2050_validation::chain::BatchLimits;

    use super::{
        BATCH_GROWTH_DIVISOR, CacheAfterWrite, CacheUsage, CacheWatch, CoinsCacheBudget, DbCache,
        HIGH_DEFAULT_DBCACHE_BYTES, MEBIBYTE_BYTES, MIN_DBCACHE_BYTES, MIN_SERIALIZED_INPUT_BYTES,
        MIN_SERIALIZED_OUTPUT_BYTES, WriteCause, hash_table_bytes, worst_bytes_of_a_created_coin,
        worst_bytes_of_a_spent_coin, worst_cache_bytes_per_block_byte, worst_cache_growth_of,
        worst_table_bytes_per_entry,
    };
    use crate::chain::ChainName;
    use crate::genesis::genesis_block_bytes;

    fn usage(bytes: u64) -> CacheUsage {
        CacheUsage {
            since_last_write_bytes: bytes,
            kept_bytes: 0,
        }
    }

    /// A watch that shares no cache watches the active chainstate's: its memory gauges are the
    /// active ones (`crate::memory_owners`).
    #[test]
    fn passing_a_checkpoint_keeps_a_cache_with_room_and_empties_a_large_one() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));
        assert!(!watch.calls_for_write(usage(100)));
        watch.note_engine_resident(300);

        let with_room = watch.cause_of_checkpoint(usage(600));
        let without_room = watch.cause_of_checkpoint(usage(601));

        assert_eq!(with_room, WriteCause::Checkpoint);
        assert_eq!(with_room.cache_after(), CacheAfterWrite::Kept);
        assert_eq!(without_room, WriteCause::CheckpointOfLargeCache);
        assert_eq!(without_room.cache_after(), CacheAfterWrite::KeptYoungest);
    }

    /// Asking for a checkpoint's cause notes nothing: the watch goes on as if not asked, and a
    /// checkpoint of a large cache counts among no writes on the bound.
    #[test]
    fn neutral_a_checkpoint_of_a_large_cache_is_no_write_on_the_bound() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));
        let before = watch.clone();

        let cause = watch.cause_of_checkpoint(usage(5_000));

        assert_eq!(watch, before);
        watch.record_write(cause, usage(200));
        assert_eq!(watch.report().writes_on_bound, 0);
        assert!(!watch.calls_for_write(usage(250)));
    }

    #[test]
    fn neutral_a_watch_without_a_share_watches_the_active_chainstate() {
        let watch = CacheWatch::new(CoinsCacheBudget::of_dbcache(DbCache::by_ram(None)));

        assert_eq!(
            watch.role(),
            crate::chainstate_share::ChainstateRole::Active
        );
    }

    /// The default `-dbcache` splits into 2 MiB for the block index's database, 8 MiB for the coins
    /// database, and the rest for the coins cache: 440 MiB of 450, 1,014 of 1,024.
    #[test]
    fn passing_the_defaults_leave_the_rest_to_the_coins_cache() {
        let fixed_default = DbCache::by_ram(None).sizes();
        let large_machine = DbCache::by_ram(Some(36 * 1024 * MEBIBYTE_BYTES)).sizes();

        assert_eq!(fixed_default.block_tree_db_bytes, 2 * MEBIBYTE_BYTES);
        assert_eq!(fixed_default.coins_db_bytes, 8 * MEBIBYTE_BYTES);
        assert_eq!(fixed_default.coins_bytes, 440 * MEBIBYTE_BYTES);
        assert_eq!(large_machine.coins_bytes, 1014 * MEBIBYTE_BYTES);
    }

    /// Below the smallest cache, a value is raised to 4 MiB, a negative one too; 4 MiB splits into
    /// half a mebibyte, 1.75 and 1.75.
    #[test]
    fn breaking_a_cache_below_the_minimum_is_raised_to_it() {
        let negative = DbCache::from_mebibytes(-5);
        let too_small = DbCache::from_mebibytes(1);

        assert_eq!(negative.total_bytes(), MIN_DBCACHE_BYTES);
        assert_eq!(too_small.total_bytes(), MIN_DBCACHE_BYTES);
        let sizes = too_small.sizes();
        assert_eq!(sizes.block_tree_db_bytes, MEBIBYTE_BYTES / 2);
        assert_eq!(sizes.coins_db_bytes, 7 * MEBIBYTE_BYTES / 4);
        assert_eq!(sizes.coins_bytes, 7 * MEBIBYTE_BYTES / 4);
    }

    /// The sizes that nodes check themselves with: each cache is the largest one that nothing is said of, and a byte more is too much. Where
    /// they come from is in the `NOTICE` file at the root.
    #[test]
    fn breaking_a_cache_past_three_quarters_of_the_memory_left_is_too_large() {
        const GIBIBYTE_BYTES: u64 = 1024 * MEBIBYTE_BYTES;
        assert!(!DbCache::from_mebibytes(4).is_oversized_for(GIBIBYTE_BYTES));
        let known = [
            (1, 450),
            (2, 450),
            (3, 768),
            (8, 4_608),
            (16, 10_752),
            (32, 23_040),
        ];
        for (ram_gibibytes, largest_mebibytes) in known {
            let total_ram_bytes = ram_gibibytes * GIBIBYTE_BYTES;
            let largest = DbCache::from_mebibytes(largest_mebibytes);
            let one_byte_more = DbCache {
                total_bytes: largest.total_bytes() + 1,
            };
            assert_eq!(largest.oversized_warning(total_ram_bytes), None);
            assert!(one_byte_more.is_oversized_for(total_ram_bytes));
        }

        let told = DbCache::from_mebibytes(16_384).oversized_warning(8 * GIBIBYTE_BYTES);
        let sentence = "-dbcache is 16384 MiB, and this machine has 8192 MiB of memory in all: that may be too much.";
        assert_eq!(told.as_deref(), Some(sentence));
    }

    /// A machine just under 4 GiB, or of unknown size, gets the kernel's 450 MiB; a value given is
    /// kept whatever the machine; a huge one saturates.
    #[test]
    fn neutral_the_machine_changes_only_the_default() {
        let just_under = DbCache::by_ram(Some(4096 * MEBIBYTE_BYTES - 1));
        let given = DbCache::from_mebibytes(100);

        assert_eq!(just_under.total_bytes(), 450 * MEBIBYTE_BYTES);
        assert_eq!(given.total_bytes(), 100 * MEBIBYTE_BYTES);
        assert_eq!(DbCache::from_mebibytes(i64::MAX).total_bytes(), u64::MAX);
        let at_four = DbCache::by_ram(Some(4096 * MEBIBYTE_BYTES));
        assert_eq!(at_four.total_bytes(), HIGH_DEFAULT_DBCACHE_BYTES);
    }

    /// While the batches grow the cache evenly, it never passes its bound: the watch calls for the
    /// write one batch ahead.
    #[test]
    fn derived_with_even_batches_the_cache_never_passes_its_bound() {
        let bound_bytes = 10_000;
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(bound_bytes));
        let mut cache_bytes = 0;
        let mut writes = 0;
        for _ in 0..1_000 {
            cache_bytes += 737;
            if watch.calls_for_write(usage(cache_bytes)) {
                cache_bytes = bound_bytes / 10;
                writes += 1;
                watch.record_write(WriteCause::CacheBound, usage(cache_bytes));
            }
        }

        assert!(watch.report().peak_usage_bytes <= bound_bytes);
        assert_eq!(watch.report().writes_on_bound, writes);
        assert!(writes > 50);
    }

    /// Lent nothing, the watch calls for each write when one never lent does; lent something, later.
    #[test]
    fn neutral_a_watch_lent_nothing_decides_as_one_never_lent() {
        let writes_after = |lent_bytes: Option<u64>| {
            let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(10_000));
            watch.note_engine_resident(300);
            if let Some(lent_bytes) = lent_bytes {
                watch.lend_mempool_limit(lent_bytes);
            }
            let mut cache_bytes = 0;
            let mut written_after = Vec::new();
            for batch in 0..200_u64 {
                cache_bytes += 500 + 37 * (batch % 11);
                if watch.calls_for_write(usage(cache_bytes)) {
                    cache_bytes = 0;
                    watch.record_write(WriteCause::CacheBound, usage(cache_bytes));
                    written_after.push(batch);
                }
            }
            written_after
        };

        let never_lent = writes_after(None);

        assert_eq!(writes_after(Some(0)), never_lent);
        assert!(writes_after(Some(5_000)).len() < never_lent.len());
    }

    #[test]
    fn neutral_an_unknown_memory_is_a_small_machine() {
        let default = DbCache::by_ram(None);

        assert_eq!(default.total_bytes(), 450 * MEBIBYTE_BYTES);
    }

    /// The watch calls for a write once the cache is past its bound, or one batch's growth from it;
    /// after the write, the usage it is told starts the next growth.
    #[test]
    fn inverse_a_write_brings_the_watch_back_under_its_bound() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));

        assert!(!watch.calls_for_write(usage(300)));
        assert!(!watch.calls_for_write(usage(600)));
        assert!(watch.calls_for_write(usage(800)));
        watch.record_write(WriteCause::CacheBound, usage(100));
        assert!(!watch.calls_for_write(usage(300)));
        watch.record_write(WriteCause::Checkpoint, usage(0));
        assert!(!watch.calls_for_write(usage(300)));

        let report = watch.report();
        assert_eq!(report.writes_on_bound, 1);
        assert_eq!(report.peak_usage_bytes, 800);
        assert_eq!(report.largest_batch_growth_bytes, 300);
    }

    /// The table estimate follows hashbrown's growth: four buckets below four entries, eight below
    /// eight, then a power of two at 7/8; each bucket an entry and its control byte.
    #[test]
    fn derived_the_estimates_follow_the_tables_growth_and_the_batches_the_bound() {
        assert_eq!(hash_table_bytes(0, 10), 0);
        assert_eq!(hash_table_bytes(3, 10), 4 * 11);
        assert_eq!(hash_table_bytes(7, 10), 8 * 11);
        assert_eq!(hash_table_bytes(14, 10), 16 * 11);
        assert_eq!(hash_table_bytes(15, 10), 32 * 11);
        let limits = BatchLimits {
            target_bytes: 128 * 1024 * 1024,
            max_blocks: 50_000,
        };
        assert_eq!(worst_cache_bytes_per_block_byte(), 27);
        let small = CoinsCacheBudget::of_bytes(4_000_000).batch_limits_within(limits);
        assert_eq!(small.target_bytes, 37_037);
        assert_eq!(small.max_blocks, 50_000);
        let tiny = CoinsCacheBudget::of_bytes(0).batch_limits_within(limits);
        assert_eq!(tiny.target_bytes, 1);
        let large = CoinsCacheBudget::default().batch_limits_within(limits);
        assert_eq!(large.target_bytes, 4_271_976);
    }

    /// The batch limits the daemon starts with: 128 MiB, 50,000 blocks.
    fn binary_limits() -> BatchLimits {
        BatchLimits {
            target_bytes: 128 * 1024 * 1024,
            max_blocks: 50_000,
        }
    }

    /// The bytes of the batches `budget` allows, as a `u64`.
    fn allowed_batch_bytes(budget: CoinsCacheBudget) -> u64 {
        let limits = budget.batch_limits_within(binary_limits());
        u64::try_from(limits.target_bytes).unwrap()
    }

    /// A block of one transaction with these outputs' scripts, and `input_count` inputs.
    fn block_of(scripts: &[Vec<u8>], input_count: usize) -> Block {
        let genesis = genesis_block_bytes(ChainName::Regtest);
        let mut block = Block::decode_exact(&genesis).unwrap();
        let transaction = &mut block.transactions[0];
        let (input, output) = (
            transaction.inputs[0].clone(),
            transaction.outputs[0].clone(),
        );
        transaction.inputs = vec![input; input_count];
        transaction.outputs.clear();
        for script in scripts {
            let mut paid = output.clone();
            paid.script_pubkey = script.clone().into();
            transaction.outputs.push(paid);
        }
        block
    }

    /// Each output counts with its script and each input with the coin it spends; a script longer than
    /// an address's costs what it is.
    #[test]
    fn passing_a_blocks_growth_is_that_of_its_own_coins() {
        let one_of_each = worst_cache_growth_of(&block_of(&[vec![0x51]], 1));
        let coins = worst_bytes_of_a_created_coin() + worst_bytes_of_a_spent_coin();
        let long_script = vec![0x51; 10_000];

        assert_eq!(one_of_each, coins);
        assert_eq!(
            worst_cache_growth_of(&block_of(&[vec![0x51]], 3)),
            coins + 2 * worst_bytes_of_a_spent_coin()
        );
        let with_a_long_one = worst_cache_growth_of(&block_of(&[vec![0x51], long_script], 1));
        assert!(with_a_long_one >= coins + worst_bytes_of_a_created_coin() + 9_000);
    }

    /// However a block is made, its own count never passes what its bytes alone allow: a batch closed
    /// on the first holds at least as many blocks, and grows the cache by no more.
    #[test]
    fn inverse_a_blocks_growth_never_passes_what_its_bytes_allow() {
        let shapes = [
            (vec![Vec::new(); 5_000], 1),
            (vec![vec![0x51; 25]; 300], 4),
            (vec![vec![0x51; 600]; 50], 900),
            (vec![vec![0x51; 9_999]], 1),
        ];
        for (scripts, input_count) in shapes {
            let block = block_of(&scripts, input_count);
            let encoded = block.encode(TransactionEncoding::WithWitness);
            let block_bytes = u64::try_from(encoded.len()).unwrap();

            let growth = worst_cache_growth_of(&block);

            assert!(
                growth <= block_bytes * worst_cache_bytes_per_block_byte(),
                "{growth} for {block_bytes} bytes"
            );
        }
    }

    /// A batch of the size the bound allows, made only of outputs of the fewest bytes, grows the
    /// cache by a quarter of the bound at most, every table just past a doubling.
    #[test]
    fn passing_a_batch_of_the_smallest_outputs_grows_the_cache_by_a_quarter_at_most() {
        let budget = CoinsCacheBudget::of_bytes(100 * MEBIBYTE_BYTES);

        let outputs = allowed_batch_bytes(budget) / MIN_SERIALIZED_OUTPUT_BYTES;
        let worst_growth_bytes = outputs * worst_bytes_of_a_created_coin();

        assert!(worst_growth_bytes <= budget.bytes() / BATCH_GROWTH_DIVISOR);
    }

    /// The old sizing, a quarter of the bound in block bytes, let one batch of the smallest outputs
    /// grow the cache several times past its bound.
    #[test]
    fn breaking_a_quarter_of_the_bound_in_block_bytes_could_not_hold_the_cache() {
        let budget = CoinsCacheBudget::of_bytes(100 * MEBIBYTE_BYTES);
        let old_batch_bytes = budget.bytes() / BATCH_GROWTH_DIVISOR;

        let outputs = old_batch_bytes / MIN_SERIALIZED_OUTPUT_BYTES;
        let worst_growth_bytes = outputs * worst_bytes_of_a_created_coin();

        assert!(worst_growth_bytes > 6 * budget.bytes());
        assert!(allowed_batch_bytes(budget) < old_batch_bytes);
    }

    /// What the bound does not limit stays as given: the blocks of a batch, and a target already
    /// below the share; a bound too small for one byte still lets a batch hold its block.
    #[test]
    fn neutral_the_bound_leaves_the_block_count_and_a_smaller_target_alone() {
        let budget = CoinsCacheBudget::of_bytes(100 * MEBIBYTE_BYTES);
        let small_target = BatchLimits {
            target_bytes: 1_000,
            max_blocks: 7,
        };

        let kept = budget.batch_limits_within(small_target);
        let tiny = CoinsCacheBudget::of_bytes(0).batch_limits_within(binary_limits());

        assert_eq!(kept, small_target);
        assert_eq!(tiny.target_bytes, 1);
        assert_eq!(tiny.max_blocks, binary_limits().max_blocks);
    }

    /// The other direction: the allowed bytes are the most that keep the worst growth within the
    /// share; one byte more of every batch's blocks could pass it.
    #[test]
    fn inverse_the_allowed_bytes_are_the_most_the_share_takes() {
        let budget = CoinsCacheBudget::of_bytes(100 * MEBIBYTE_BYTES);
        let share_bytes = budget.bytes() / BATCH_GROWTH_DIVISOR;
        let ratio = worst_cache_bytes_per_block_byte();

        let allowed = allowed_batch_bytes(budget);

        assert!(allowed * ratio <= share_bytes);
        assert!((allowed + 1) * ratio > share_bytes);
    }

    /// The worst ratio derives from the model's tables and the smallest serialized output and
    /// input; outputs, which a block gives in 9 bytes, cost the cache the most per byte.
    #[test]
    fn derived_the_worst_ratio_comes_from_the_smallest_output() {
        let per_output_byte = worst_bytes_of_a_created_coin().div_ceil(MIN_SERIALIZED_OUTPUT_BYTES);
        let per_input_byte = worst_bytes_of_a_spent_coin().div_ceil(MIN_SERIALIZED_INPUT_BYTES);

        assert_eq!(worst_cache_bytes_per_block_byte(), per_output_byte);
        assert!(per_output_byte > per_input_byte);
        assert_eq!(worst_table_bytes_per_entry(13), 32);
        assert_eq!(hash_table_bytes(8, 13), 16 * 14);
    }

    /// The bound of the engine tests below, and what the engine keeps resident in them: four tenths
    /// of the bound, about the mainnet's share (some 480 MiB of 1,014).
    const ENGINE_TEST_BOUND_BYTES: u64 = 10_000;
    const ENGINE_TEST_RESIDENT_BYTES: u64 = 4_000;
    /// The growth of the coins cache over one batch in the engine tests.
    const ENGINE_TEST_BATCH_GROWTH_BYTES: u64 = 737;

    /// Batches that grow the coins cache evenly, the engine noted before each check as the node
    /// notes it; the coins cache emptied at each write. Returns the watch.
    fn watch_through_batches(engine_resident_bytes: Option<u64>) -> CacheWatch {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(ENGINE_TEST_BOUND_BYTES));
        let mut cache_bytes = 0;
        for _ in 0..1_000 {
            cache_bytes += ENGINE_TEST_BATCH_GROWTH_BYTES;
            if let Some(resident_bytes) = engine_resident_bytes {
                watch.note_engine_resident(resident_bytes);
            }
            if watch.calls_for_write(usage(cache_bytes)) {
                cache_bytes = 0;
                watch.record_write(WriteCause::CacheBound, usage(cache_bytes));
            }
        }
        watch
    }

    /// With the engine noted, the coins cache gets what the engine leaves of the bound: a usage
    /// that fits alone calls for a write once the engine's bytes are added.
    #[test]
    fn passing_the_coins_cache_gets_what_the_engine_leaves_of_the_bound() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));
        watch.note_engine_resident(400);

        assert!(!watch.calls_for_write(usage(300)));
        assert!(watch.calls_for_write(usage(500)));
        assert_eq!(watch.engine_resident_bytes(), 400);
    }

    /// An engine that alone holds more than the bound leaves the coins nothing: every check calls
    /// for a write, even of an empty cache, and the report shows the engine past the bound.
    #[test]
    fn breaking_an_engine_past_the_bound_calls_for_a_write_at_every_check() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));
        watch.note_engine_resident(1_200);

        assert!(watch.calls_for_write(usage(0)));
        watch.record_write(WriteCause::CacheBound, usage(0));
        assert!(watch.calls_for_write(usage(0)));
        let report = watch.report();
        assert_eq!(report.engine_resident_peak_bytes, 1_200);
        assert_eq!(report.peak_with_engine_bytes, 1_200);
        assert!(report.engine_resident_peak_bytes > report.bound_bytes);
    }

    /// A state without an engine (a set held whole in memory notes none) keeps the whole bound for
    /// its coins: the same writes as an engine of zero bytes.
    #[test]
    fn neutral_without_an_engine_the_coins_keep_the_whole_bound() {
        let without_engine = watch_through_batches(None).report();
        let empty_engine = watch_through_batches(Some(0)).report();

        assert_eq!(without_engine, empty_engine);
        assert!(
            without_engine.peak_usage_bytes > ENGINE_TEST_BOUND_BYTES - ENGINE_TEST_RESIDENT_BYTES
        );
        assert_eq!(without_engine.engine_resident_peak_bytes, 0);
    }

    /// An engine that shrinks (a merge frees a segment's filter) gives its room back to the coins:
    /// a usage that called for a write beside the larger engine fits beside the smaller one.
    #[test]
    fn inverse_an_engine_that_shrinks_gives_its_room_back_to_the_coins() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(1_000));
        watch.note_engine_resident(600);
        let beside_the_larger = watch.calls_for_write(usage(300));
        watch.record_write(WriteCause::CacheBound, usage(0));
        watch.note_engine_resident(100);
        let beside_the_smaller = watch.calls_for_write(usage(300));

        assert!(beside_the_larger);
        assert!(!beside_the_smaller);
        assert_eq!(watch.report().engine_resident_peak_bytes, 600);
    }

    /// While the batches grow the coins cache evenly, the coins and the engine together never pass
    /// the bound, so the coins never pass what the engine leaves.
    #[test]
    fn derived_the_coins_and_the_engine_together_never_pass_the_bound() {
        let report = watch_through_batches(Some(ENGINE_TEST_RESIDENT_BYTES)).report();

        assert!(
            report.peak_with_engine_bytes <= ENGINE_TEST_BOUND_BYTES,
            "{report:?}"
        );
        assert!(report.peak_usage_bytes <= ENGINE_TEST_BOUND_BYTES - ENGINE_TEST_RESIDENT_BYTES);
        assert_eq!(
            report.engine_resident_peak_bytes,
            ENGINE_TEST_RESIDENT_BYTES
        );
    }

    /// The mempool limit of the lending tests, and the bound beside it.
    const LENT_MEMPOOL_LIMIT_BYTES: u64 = 300;
    const LENDING_BOUND_BYTES: u64 = 1_000;

    fn lending_watch() -> CacheWatch {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(LENDING_BOUND_BYTES));
        watch.lend_mempool_limit(LENT_MEMPOOL_LIMIT_BYTES);
        watch
    }

    /// The growth of the coins cache per check in the lending tests: small, so that the largest
    /// growth seen stays small beside the bound.
    const LENDING_STEP_BYTES: u64 = 100;

    /// Checks usages from one step to `top_bytes`, a step at a time; whether the last check called
    /// for a write.
    fn climb_to(watch: &mut CacheWatch, top_bytes: u64) -> bool {
        let mut calls_for_write = false;
        let mut bytes = LENDING_STEP_BYTES;
        while bytes <= top_bytes {
            calls_for_write = watch.calls_for_write(usage(bytes));
            bytes += LENDING_STEP_BYTES;
        }
        calls_for_write
    }

    /// An empty mempool, as during the initial download, lends its whole limit: a usage past the
    /// bound but within the bound and the limit calls for no write, and one past both does.
    #[test]
    fn passing_an_empty_mempool_lends_its_whole_limit_to_the_coins() {
        let mut watch = lending_watch();

        let past_the_bound = climb_to(&mut watch, 1_100);
        let past_both = watch.calls_for_write(usage(1_250));

        assert!(!past_the_bound);
        assert!(past_both);
        assert_eq!(
            watch.report().lent_mempool_limit_bytes,
            LENT_MEMPOOL_LIMIT_BYTES
        );
    }

    /// A mempool past its limit lends nothing, never less than nothing.
    #[test]
    fn breaking_a_mempool_past_its_limit_lends_nothing() {
        let mut watch = lending_watch();
        watch.note_mempool_usage(LENT_MEMPOOL_LIMIT_BYTES + 50);

        assert_eq!(watch.total_space_bytes(), LENDING_BOUND_BYTES);
        assert!(!watch.calls_for_write(usage(400)));
        assert!(watch.calls_for_write(usage(900)));
    }

    /// A watch that lends no mempool space (a node without a mempool) decides as before, whatever
    /// usage is noted.
    #[test]
    fn neutral_a_bound_without_lending_ignores_the_mempool() {
        let mut lending_nothing = CacheWatch::new(CoinsCacheBudget::of_bytes(LENDING_BOUND_BYTES));
        let mut noted = CacheWatch::new(CoinsCacheBudget::of_bytes(LENDING_BOUND_BYTES));
        noted.note_mempool_usage(250);

        for bytes in [300, 600, 800, 1_000] {
            assert_eq!(
                lending_nothing.calls_for_write(usage(bytes)),
                noted.calls_for_write(usage(bytes))
            );
        }
    }

    /// A mempool that fills takes its space back from the coins, and gives it back as it empties.
    #[test]
    fn inverse_a_mempool_that_fills_then_empties_takes_then_gives_back_its_space() {
        let mut watch = lending_watch();
        watch.note_mempool_usage(LENT_MEMPOOL_LIMIT_BYTES);
        let beside_a_full_mempool = climb_to(&mut watch, LENDING_BOUND_BYTES);
        watch.record_write(WriteCause::CacheBound, usage(0));
        watch.note_mempool_usage(0);
        let beside_an_empty_mempool = climb_to(&mut watch, LENDING_BOUND_BYTES);

        assert!(beside_a_full_mempool);
        assert!(!beside_an_empty_mempool);
    }

    /// While the batches grow the coins cache evenly beside an engine and an empty mempool, the
    /// coins and the engine never pass the bound and the lent limit together.
    #[test]
    fn derived_the_coins_and_the_engine_stay_within_the_bound_and_the_lent_limit() {
        let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(ENGINE_TEST_BOUND_BYTES));
        watch.lend_mempool_limit(ENGINE_TEST_RESIDENT_BYTES);
        let mut cache_bytes = 0;
        for _ in 0..1_000 {
            cache_bytes += ENGINE_TEST_BATCH_GROWTH_BYTES;
            watch.note_engine_resident(ENGINE_TEST_RESIDENT_BYTES);
            if watch.calls_for_write(usage(cache_bytes)) {
                cache_bytes = 0;
                watch.record_write(WriteCause::CacheBound, usage(cache_bytes));
            }
        }

        let report = watch.report();
        let total_space = ENGINE_TEST_BOUND_BYTES + ENGINE_TEST_RESIDENT_BYTES;
        assert!(report.peak_with_engine_bytes <= total_space, "{report:?}");
        assert!(report.peak_usage_bytes > ENGINE_TEST_BOUND_BYTES - ENGINE_TEST_RESIDENT_BYTES);
    }

    /// `prevector<28>` keeps a script of up to 28 bytes inside the coin.
    const INLINE_SCRIPT_BYTES: usize = 28;
    /// The allocator's quantum of small blocks, by which an estimate may pass what is really given.
    const MALLOC_QUANTUM_BYTES: u64 = 16;

    /// The memory of a script of `script_bytes`: nothing inside the coin, the allocator's estimate
    /// past it.
    fn dynamic_usage(script_bytes: usize) -> u64 {
        if script_bytes <= INLINE_SCRIPT_BYTES {
            return 0;
        }
        let rounded = (script_bytes + 31) >> 4 << 4;
        u64::try_from(rounded).unwrap()
    }

    /// Each script is counted by its size: never below the count but for the quantum the estimate
    /// adds, and above it where the node's `Vec` has no room inside the coin.
    #[test]
    fn derived_the_counted_bytes_follow_the_scripts() {
        for script_bytes in [0, 28, 29, 100, 10_000] {
            let counted =
                bitcoin2050_validation::prepared_set::estimated_script_heap_bytes(script_bytes);
            let needed = dynamic_usage(script_bytes);
            assert!(
                counted + MALLOC_QUANTUM_BYTES >= needed,
                "{script_bytes} bytes: {counted} counted, {needed} needed"
            );
            assert!(counted >= u64::try_from(script_bytes).unwrap());
        }
    }

    /// The estimate of a set's coins adds the heap of its scripts as given, one coin of a
    /// 10,000-byte script weighing more than its script.
    #[test]
    fn passing_a_set_counts_its_scripts_heap_beside_its_table() {
        let held = super::CoinsHeld {
            coin_count: 1,
            coins_peak: 1,
            script_heap_bytes: 10_240,
        };
        let without_scripts = super::CoinsHeld {
            script_heap_bytes: 0,
            ..held
        };

        let difference = super::kept_coins_bytes(held) - super::kept_coins_bytes(without_scripts);

        assert_eq!(difference, 10_240);
    }
}
