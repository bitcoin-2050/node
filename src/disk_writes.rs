//! What the node gives the disk, by what it is for: each writer of files counts its bytes here, for the measures
//! ([`crate::metrics`]) and for one `bench` line beside the memory's.

use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050_utxo_store::StoreStatistics;

use crate::chainstate_share::ChainstateRole;

/// Bytes in a megabyte, for the lines.
const BYTES_PER_MEGABYTE: u64 = 1_000_000;

/// Why bytes are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WritePurpose {
    /// The blocks received before their turn that the memory has no room for ([`crate::block_spill`]), and those kept
    /// from one run to the next ([`crate::kept_blocks`]).
    BlocksAhead,
    /// The block files.
    Blocks,
    /// The undo files.
    UndoData,
    /// The log of the block index.
    BlockIndex,
    /// The coins spent since a block, kept in place of the blocks left out ([`crate::storage::spent_logs`]).
    SpentCoins,
    /// The coins the active chainstate's cache gives its engine.
    CoinRuns,
    /// The same coins, written again when small runs are merged.
    CoinRunMerges,
    /// The segments written again when they take the runs in.
    CoinRounds,
    /// [`WritePurpose::CoinRuns`] of the background chainstate.
    BackgroundCoinRuns,
    /// [`WritePurpose::CoinRunMerges`] of the background chainstate.
    BackgroundCoinRunMerges,
    /// [`WritePurpose::CoinRounds`] of the background chainstate.
    BackgroundCoinRounds,
    /// The files of the address index, as the blocks come ([`crate::address_index`]).
    AddressIndex,
    /// The same rows, written again when files are put together.
    AddressIndexMerges,
}

/// Every purpose, in the order of the lines.
pub const ALL_PURPOSES: [WritePurpose; 13] = [
    WritePurpose::BlocksAhead,
    WritePurpose::Blocks,
    WritePurpose::UndoData,
    WritePurpose::BlockIndex,
    WritePurpose::SpentCoins,
    WritePurpose::CoinRuns,
    WritePurpose::CoinRunMerges,
    WritePurpose::CoinRounds,
    WritePurpose::BackgroundCoinRuns,
    WritePurpose::BackgroundCoinRunMerges,
    WritePurpose::BackgroundCoinRounds,
    WritePurpose::AddressIndex,
    WritePurpose::AddressIndexMerges,
];

impl WritePurpose {
    /// Its name in the lines and the measures.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            WritePurpose::BlocksAhead => "blocks_ahead",
            WritePurpose::Blocks => "blocks",
            WritePurpose::UndoData => "undo_data",
            WritePurpose::BlockIndex => "block_index",
            WritePurpose::SpentCoins => "spent_coins",
            WritePurpose::CoinRuns => "coin_runs",
            WritePurpose::CoinRunMerges => "coin_run_merges",
            WritePurpose::CoinRounds => "coin_rounds",
            WritePurpose::BackgroundCoinRuns => "background_coin_runs",
            WritePurpose::BackgroundCoinRunMerges => "background_coin_run_merges",
            WritePurpose::BackgroundCoinRounds => "background_coin_rounds",
            WritePurpose::AddressIndex => "address_index",
            WritePurpose::AddressIndexMerges => "address_index_merges",
        }
    }

    /// Its counter's place.
    const fn slot(self) -> usize {
        match self {
            WritePurpose::BlocksAhead => 0,
            WritePurpose::Blocks => 1,
            WritePurpose::UndoData => 2,
            WritePurpose::BlockIndex => 3,
            WritePurpose::CoinRuns => 4,
            WritePurpose::CoinRunMerges => 5,
            WritePurpose::CoinRounds => 6,
            WritePurpose::BackgroundCoinRuns => 7,
            WritePurpose::BackgroundCoinRunMerges => 8,
            WritePurpose::BackgroundCoinRounds => 9,
            WritePurpose::SpentCoins => 10,
            WritePurpose::AddressIndex => 11,
            WritePurpose::AddressIndexMerges => 12,
        }
    }
}

/// The counters: one atomic word for each purpose.
#[derive(Debug)]
pub struct WriteCounters {
    bytes_by_slot: [AtomicU64; ALL_PURPOSES.len()],
}

impl WriteCounters {
    /// Nothing written.
    #[must_use]
    pub const fn new() -> WriteCounters {
        WriteCounters {
            bytes_by_slot: [const { AtomicU64::new(0) }; ALL_PURPOSES.len()],
        }
    }

    /// Counts `bytes` written for `purpose`.
    pub fn add(&self, purpose: WritePurpose, bytes: u64) {
        if let Some(counter) = self.bytes_by_slot.get(purpose.slot()) {
            counter.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// Takes what the engine of the chainstate of `role` counted itself since it was opened.
    pub fn take_engine_totals(&self, role: ChainstateRole, statistics: &StoreStatistics) {
        let [runs, merges, rounds] = match role {
            ChainstateRole::Active => [
                WritePurpose::CoinRuns,
                WritePurpose::CoinRunMerges,
                WritePurpose::CoinRounds,
            ],
            ChainstateRole::Background => [
                WritePurpose::BackgroundCoinRuns,
                WritePurpose::BackgroundCoinRunMerges,
                WritePurpose::BackgroundCoinRounds,
            ],
        };
        self.set(runs, statistics.run_written_bytes);
        self.set(merges, statistics.run_merge_written_bytes);
        self.set(rounds, statistics.compaction_written_bytes);
    }

    fn set(&self, purpose: WritePurpose, bytes: u64) {
        if let Some(counter) = self.bytes_by_slot.get(purpose.slot()) {
            counter.store(bytes, Ordering::Relaxed);
        }
    }

    /// The bytes written for `purpose` so far.
    #[must_use]
    pub fn bytes_of(&self, purpose: WritePurpose) -> u64 {
        self.bytes_by_slot
            .get(purpose.slot())
            .map_or(0, |counter| counter.load(Ordering::Relaxed))
    }

    /// The line of every counter at `step`: the total, then each purpose something was written for.
    #[must_use]
    pub fn line_at(&self, step: &str) -> String {
        let mut total_bytes: u64 = 0;
        let mut parts = Vec::new();
        for purpose in ALL_PURPOSES {
            let bytes = self.bytes_of(purpose);
            if bytes == 0 {
                continue;
            }
            total_bytes = total_bytes.saturating_add(bytes);
            parts.push(format!("{} {}", purpose.name(), bytes / BYTES_PER_MEGABYTE));
        }
        format!(
            "written at {step}: {} MB in files; {}",
            total_bytes / BYTES_PER_MEGABYTE,
            parts.join(", ")
        )
    }
}

impl Default for WriteCounters {
    fn default() -> Self {
        WriteCounters::new()
    }
}

/// The node's counters.
static COUNTERS: WriteCounters = WriteCounters::new();

/// Counts `bytes` written for `purpose` in the node's counters.
pub fn count(purpose: WritePurpose, bytes: u64) {
    COUNTERS.add(purpose, bytes);
}

/// [`count`] for a length in memory.
pub fn count_usize(purpose: WritePurpose, bytes: usize) {
    COUNTERS.add(purpose, u64::try_from(bytes).unwrap_or(u64::MAX));
}

/// Takes what the engine of the chainstate of `role` counted, in the node's counters.
pub fn take_engine_totals(role: ChainstateRole, statistics: &StoreStatistics) {
    COUNTERS.take_engine_totals(role, statistics);
}

/// The bytes the node wrote for `purpose` since it started.
#[must_use]
pub fn bytes_of(purpose: WritePurpose) -> u64 {
    COUNTERS.bytes_of(purpose)
}

/// The line of the node's counters at `step`.
#[must_use]
pub fn line_at(step: &str) -> String {
    COUNTERS.line_at(step)
}

/// What the system says of the process's own writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemCount {
    /// The bytes that were to reach the disk, whatever file they are in.
    pub given_bytes: u64,
    /// Those of files removed or cut before the system had written them: they never reached it.
    pub spared_bytes: u64,
}

/// Where Linux tells what a process reads and writes.
#[cfg(target_os = "linux")]
const PROCESS_IO_PATH: &str = "/proc/self/io";
/// Its two lines read here.
const GIVEN_BYTES_FIELD: &str = "write_bytes";
const SPARED_BYTES_FIELD: &str = "cancelled_write_bytes";

/// The system's own count, where it keeps one: Linux.
#[must_use]
pub fn system_count() -> Option<SystemCount> {
    #[cfg(target_os = "linux")]
    let text = std::fs::read_to_string(PROCESS_IO_PATH).ok();
    #[cfg(not(target_os = "linux"))]
    let text: Option<String> = None;
    system_count_in(&text?)
}

/// The count that `text`, the content of `/proc/<process>/io`, gives.
fn system_count_in(text: &str) -> Option<SystemCount> {
    let field = |name: &str| {
        text.lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(field_name, _)| *field_name == name)
            .and_then(|(_, value)| value.trim().parse::<u64>().ok())
    };
    Some(SystemCount {
        given_bytes: field(GIVEN_BYTES_FIELD)?,
        spared_bytes: field(SPARED_BYTES_FIELD)?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bitcoin2050_utxo_store::StoreStatistics;

    use super::{ALL_PURPOSES, SystemCount, WriteCounters, WritePurpose, system_count_in};
    use crate::chainstate_share::ChainstateRole;

    const LINUX_IO: &str = "rchar: 10\nwchar: 20\nsyscr: 1\nsyscw: 2\nread_bytes: 4096\n\
                            write_bytes: 8192\ncancelled_write_bytes: 512\n";

    #[test]
    fn passing_what_is_written_adds_up_by_purpose() {
        let counters = WriteCounters::new();
        counters.add(WritePurpose::Blocks, 2_000_000);
        counters.add(WritePurpose::Blocks, 1_000_000);
        counters.add(WritePurpose::BlocksAhead, 4_000_000);

        assert_eq!(counters.bytes_of(WritePurpose::Blocks), 3_000_000);
        assert_eq!(
            counters.line_at("height 5"),
            "written at height 5: 7 MB in files; blocks_ahead 4, blocks 3"
        );
    }

    #[test]
    fn neutral_an_engine_s_totals_replace_its_last_ones_and_no_other() {
        let counters = WriteCounters::new();
        counters.add(WritePurpose::Blocks, 7);
        let mut statistics = StoreStatistics {
            run_written_bytes: 10,
            run_merge_written_bytes: 20,
            compaction_written_bytes: 30,
            ..StoreStatistics::default()
        };
        counters.take_engine_totals(ChainstateRole::Active, &statistics);
        statistics.run_written_bytes = 15;
        counters.take_engine_totals(ChainstateRole::Active, &statistics);

        assert_eq!(counters.bytes_of(WritePurpose::CoinRuns), 15);
        assert_eq!(counters.bytes_of(WritePurpose::CoinRunMerges), 20);
        assert_eq!(counters.bytes_of(WritePurpose::CoinRounds), 30);
        assert_eq!(counters.bytes_of(WritePurpose::Blocks), 7);
        assert_eq!(counters.bytes_of(WritePurpose::BackgroundCoinRuns), 0);
    }

    #[test]
    fn inverse_the_system_s_count_is_read_back_from_its_text() {
        let expected = SystemCount {
            given_bytes: 8192,
            spared_bytes: 512,
        };
        assert_eq!(system_count_in(LINUX_IO), Some(expected));
    }

    #[test]
    fn breaking_a_text_without_the_two_fields_gives_no_count() {
        let without_the_last_line = LINUX_IO.replace("cancelled_write_bytes: 512\n", "");
        assert_eq!(system_count_in(&without_the_last_line), None);
        assert_eq!(system_count_in("write_bytes: many\n"), None);
    }

    #[test]
    fn derived_every_purpose_has_its_own_name_and_counter() {
        let names: BTreeSet<&str> = ALL_PURPOSES.iter().map(|purpose| purpose.name()).collect();
        assert_eq!(names.len(), ALL_PURPOSES.len());
        let counters = WriteCounters::new();
        for (position, purpose) in ALL_PURPOSES.into_iter().enumerate() {
            let bytes = u64::try_from(position).unwrap() + 1;
            counters.add(purpose, bytes);
            assert_eq!(counters.bytes_of(purpose), bytes);
        }
    }
}
