//! The life of each new block at the tip, stage by stage, in the `bench` category of the node's
//! log: what a miner measures first is how fast a node adopts a new block and passes it on.

use std::collections::VecDeque;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use crate::clock::Instant;
use crate::storage::block_files::BlockRecordOrigin;

/// The blocks followed at once.
pub const MAX_FOLLOWED_BLOCKS: usize = 16;

/// Microseconds in a millisecond, for the lines' fractions.
const MICROSECONDS_PER_MILLISECOND: f64 = 1_000.0;

/// A stage of a new block at the tip, in the order a block normally goes through them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipStage {
    /// Its header was received and kept, with more work than the tip.
    HeaderReceived,
    /// Its compact block was received.
    CompactBlockReceived,
    /// The transactions missing from the compact block were asked for (`getblocktxn`).
    TransactionsRequested,
    /// It was rebuilt from its compact block.
    Reconstructed,
    /// It was received whole (`block`).
    BlockReceived,
    /// It passed the checks that need no coins.
    ChecksPassed,
    /// Its compact block was pushed to high-bandwidth peers before its connection.
    RelayedEarly,
    /// It was connected: validated against the UTXO set, stored, the new tip.
    Connected,
    /// It was announced to the peers after its connection.
    Announced,
}

impl TipStage {
    /// The stage as its line says it.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            TipStage::HeaderReceived => "header received",
            TipStage::CompactBlockReceived => "cmpctblock received",
            TipStage::TransactionsRequested => "getblocktxn sent",
            TipStage::Reconstructed => "reconstructed",
            TipStage::BlockReceived => "block received",
            TipStage::ChecksPassed => "checks without the UTXO set passed",
            TipStage::RelayedEarly => "relayed before connection",
            TipStage::Connected => "connected",
            TipStage::Announced => "announced",
        }
    }
}

/// When a stage came, measured from the block's first sighting and from its previous stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageTiming {
    /// Since the block was first seen.
    pub since_first_seen: Duration,
    /// Since the block's previous stage; equal to `since_first_seen` at the first one.
    pub since_previous_stage: Duration,
}

/// A block followed.
#[derive(Debug, Clone, Copy)]
struct FollowedBlock {
    block_hash: BlockHash,
    first_seen_at: Instant,
    previous_stage_at: Instant,
}

/// The new blocks at the tip being followed, oldest first.
#[derive(Debug, Clone, Default)]
pub struct TipTimeline {
    followed: VecDeque<FollowedBlock>,
}

impl TipTimeline {
    /// No block followed yet.
    #[must_use]
    pub fn new() -> TipTimeline {
        TipTimeline::default()
    }

    /// How many blocks are followed now.
    #[must_use]
    pub fn followed_count(&self) -> usize {
        self.followed.len()
    }

    /// Notes that `block_hash` reached a stage at `noted_at`: its timing.
    pub fn note(&mut self, block_hash: BlockHash, noted_at: Instant) -> StageTiming {
        let Some(followed) = self.followed_mut(&block_hash) else {
            self.follow(block_hash, noted_at);
            return StageTiming {
                since_first_seen: Duration::ZERO,
                since_previous_stage: Duration::ZERO,
            };
        };
        let timing = StageTiming {
            since_first_seen: noted_at.saturating_duration_since(followed.first_seen_at),
            since_previous_stage: noted_at.saturating_duration_since(followed.previous_stage_at),
        };
        followed.previous_stage_at = followed.previous_stage_at.max(noted_at);
        timing
    }

    /// Stops following `block_hash`: it was announced, or will never be.
    pub fn forget(&mut self, block_hash: &BlockHash) {
        self.followed
            .retain(|followed| followed.block_hash != *block_hash);
    }

    fn followed_mut(&mut self, block_hash: &BlockHash) -> Option<&mut FollowedBlock> {
        self.followed
            .iter_mut()
            .find(|followed| followed.block_hash == *block_hash)
    }

    fn follow(&mut self, block_hash: BlockHash, first_seen_at: Instant) {
        if self.followed.len() >= MAX_FOLLOWED_BLOCKS {
            self.followed.pop_front();
        }
        self.followed.push_back(FollowedBlock {
            block_hash,
            first_seen_at,
            previous_stage_at: first_seen_at,
        });
    }
}

/// A stage of a block at the tip, as its line says it; `detail` follows the stage's description (a
/// peer, counts), empty when there is none.
#[must_use]
pub fn stage_line(
    block_hash: &BlockHash,
    height: u32,
    stage: TipStage,
    timing: StageTiming,
    detail: &str,
) -> String {
    format!(
        "tip block {block_hash} height={height}: {}{detail} at +{:.3}ms (+{:.3}ms after the previous stage)",
        stage.description(),
        milliseconds_of(timing.since_first_seen),
        milliseconds_of(timing.since_previous_stage)
    )
}

/// The line of a template answered on the tip block `block_hash` at `height`.
#[must_use]
pub fn template_line(
    block_hash: &BlockHash,
    height: u32,
    since_publication: Duration,
    work: Duration,
) -> String {
    format!(
        "template on tip block {block_hash} height={height}: answered at +{:.3}ms after the tip's publication ({:.3}ms of work)",
        milliseconds_of(since_publication),
        milliseconds_of(work)
    )
}

/// What a template's line adds once the template was built: how many transactions' scripts its
/// validity check ran, and how many the mempool's script execution cache spared.
#[must_use]
pub fn scripts_suffix(run_count: usize, from_cache_count: usize) -> String {
    format!(", scripts run for {run_count} transactions, {from_cache_count} from the cache")
}

/// What a template's line adds when it was made beside the follower, the mempool lent for as long as its transactions were chosen.
#[must_use]
pub fn lent_suffix(lent_for: Duration) -> String {
    let lent_for_ms = milliseconds_of(lent_for);
    format!(", beside the follower, the mempool lent for {lent_for_ms:.3}ms of them")
}

/// What a template's line adds when its request came through the template lane.
#[must_use]
pub fn asked_suffix(since_publication: Duration) -> String {
    format!(", asked at +{:.3}ms", milliseconds_of(since_publication))
}

/// What the connection of one block took, part by part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectSample {
    /// Whether the block came from memory (received) rather than the disk.
    pub source: BlockSource,
    /// Taking the block: from memory, or read back and checked from the disk.
    pub load: Duration,
    /// The validation against the UTXO set.
    pub validation: Duration,
    /// Storing the block and its undo data.
    pub storing: Duration,
    /// What follows: the active chain, the mempool, the interfaces.
    pub postprocess: Duration,
}

/// Where the block a connection takes came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockSource {
    /// Received, still in memory.
    #[default]
    Memory,
    /// Read back from the disk.
    Disk,
}

impl ConnectSample {
    /// The whole connection.
    #[must_use]
    pub fn total(&self) -> Duration {
        self.load
            .saturating_add(self.validation)
            .saturating_add(self.storing)
            .saturating_add(self.postprocess)
    }
}

/// The connections so far, summed part by part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectTimes {
    validation: Duration,
    storing: Duration,
    postprocess: Duration,
    total: Duration,
    block_count: u32,
}

impl ConnectTimes {
    /// No connection yet.
    #[must_use]
    pub fn new() -> ConnectTimes {
        ConnectTimes::default()
    }

    /// The blocks counted.
    #[must_use]
    pub fn block_count(&self) -> u32 {
        self.block_count
    }

    /// Adds `sample` to the sums, for a log that takes no line of it.
    pub fn count(&mut self, sample: &ConnectSample) {
        self.block_count = self.block_count.saturating_add(1);
        self.validation = self.validation.saturating_add(sample.validation);
        self.storing = self.storing.saturating_add(sample.storing);
        self.postprocess = self.postprocess.saturating_add(sample.postprocess);
        self.total = self.total.saturating_add(sample.total());
    }

    /// Adds `sample` and returns the lines to log for it.
    pub fn add(&mut self, sample: &ConnectSample) -> Vec<String> {
        self.count(sample);
        let mut lines = Vec::new();
        match sample.source {
            BlockSource::Memory => lines.push("  - Using cached block".to_owned()),
            BlockSource::Disk => {}
        }
        lines.push(format!(
            "  - Load block from disk: {:.2}ms",
            milliseconds_of(sample.load)
        ));
        lines.push(self.cumulative_line("  - Connect total", sample.validation, self.validation));
        lines.push(self.cumulative_line(
            "  - Store block and undo data",
            sample.storing,
            self.storing,
        ));
        lines.push(self.cumulative_line(
            "  - Connect postprocess",
            sample.postprocess,
            self.postprocess,
        ));
        lines.push(self.cumulative_line("- Connect block", sample.total(), self.total));
        lines
    }

    /// `%s: %.2fms [%.2fs (%.2fms/blk)]`: this block, the sum, the mean per block.
    fn cumulative_line(&self, label: &str, this_block: Duration, sum: Duration) -> String {
        cumulative_line(label, this_block, sum, self.block_count)
    }
}

/// `%s: %.2fms [%.2fs (%.2fms/blk)]`: this block, the sum over `block_count` blocks, the mean per
/// block.
fn cumulative_line(label: &str, this_block: Duration, sum: Duration, block_count: u32) -> String {
    let mean_milliseconds = milliseconds_of(sum) / f64::from(block_count.max(1));
    format!(
        "{label}: {:.2}ms [{:.2}s ({mean_milliseconds:.2}ms/blk)]",
        milliseconds_of(this_block),
        sum.as_secs_f64()
    )
}

/// What storing one connected block took, part by part.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreSample {
    /// How the block's record data was made; `None` for a block stored before.
    pub block_record_origin: Option<BlockRecordOrigin>,
    /// Making the block's record data: the compression of a compact directory, or the wait for the
    /// record made off the connection path.
    pub block_record: Duration,
    /// Writing the block's record.
    pub block_write: Duration,
    /// The undo data encoded, compressed in a compact directory, and written.
    pub undo: Duration,
}

/// The line of a block record's part, which says how the record was made.
const fn block_record_label(origin: Option<BlockRecordOrigin>) -> &'static str {
    match origin {
        Some(BlockRecordOrigin::PlainBytes) => "    - Block record (raw)",
        Some(BlockRecordOrigin::CompressedWhenStored) => {
            "    - Block record (compressed when stored)"
        }
        Some(BlockRecordOrigin::PreparedAhead) => "    - Block record (prepared ahead)",
        None => "    - Block record (stored before)",
    }
}

/// The stores so far, summed part by part, as [`ConnectTimes`] sums the connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreTimes {
    block_record: Duration,
    block_write: Duration,
    undo: Duration,
    block_count: u32,
}

impl StoreTimes {
    /// No store yet.
    #[must_use]
    pub fn new() -> StoreTimes {
        StoreTimes::default()
    }

    /// Adds `sample` to the sums, for a log that takes no line of it.
    pub fn count(&mut self, sample: &StoreSample) {
        self.block_count = self.block_count.saturating_add(1);
        self.block_record = self.block_record.saturating_add(sample.block_record);
        self.block_write = self.block_write.saturating_add(sample.block_write);
        self.undo = self.undo.saturating_add(sample.undo);
    }

    /// Adds `sample` and returns its lines, one per part, in the order of the store, worded as the
    /// lines below a step (` - `); its own wording for the undo data.
    pub fn add(&mut self, sample: &StoreSample) -> Vec<String> {
        self.count(sample);
        let block_record_label = block_record_label(sample.block_record_origin);
        let parts = [
            (block_record_label, sample.block_record, self.block_record),
            ("    - Write block", sample.block_write, self.block_write),
            ("    - Write undo data", sample.undo, self.undo),
        ];
        let mut lines = Vec::with_capacity(parts.len());
        for (label, this_block, sum) in parts {
            lines.push(cumulative_line(label, this_block, sum, self.block_count));
        }
        lines
    }
}

/// `duration` in milliseconds, with its microseconds as the fraction.
fn milliseconds_of(duration: Duration) -> f64 {
    let microseconds = u32::try_from(duration.as_micros()).unwrap_or(u32::MAX);
    f64::from(microseconds) / MICROSECONDS_PER_MILLISECOND
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use crate::storage::block_files::BlockRecordOrigin;

    use super::{
        BlockSource, ConnectSample, ConnectTimes, MAX_FOLLOWED_BLOCKS, StageTiming, StoreSample,
        StoreTimes, TipStage, TipTimeline, asked_suffix, scripts_suffix, stage_line, template_line,
    };
    use crate::clock::Instant;

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn milliseconds(count: u64) -> Duration {
        Duration::from_millis(count)
    }

    /// A block's stages are timed from its first sighting and from the stage before.
    #[test]
    fn passing_each_stage_is_timed_from_the_first_sighting_and_the_previous_stage() {
        let mut timeline = TipTimeline::new();
        let start = Instant::now();

        let first = timeline.note(block(1), start);
        let second = timeline.note(block(1), start + milliseconds(3));
        let third = timeline.note(block(1), start + milliseconds(10));

        assert_eq!(first.since_first_seen, Duration::ZERO);
        assert_eq!(second.since_first_seen, milliseconds(3));
        assert_eq!(third.since_first_seen, milliseconds(10));
        assert_eq!(third.since_previous_stage, milliseconds(7));
    }

    /// Past the bound, the oldest block is forgotten: a stage of it starts a new timeline instead
    /// of growing the timeline without end.
    #[test]
    fn breaking_past_the_bound_the_oldest_block_is_forgotten() {
        let mut timeline = TipTimeline::new();
        let start = Instant::now();
        for number in 0..=u8::try_from(MAX_FOLLOWED_BLOCKS).unwrap() {
            timeline.note(block(number), start);
        }

        let restarted = timeline.note(block(0), start + milliseconds(50));

        assert_eq!(timeline.followed_count(), MAX_FOLLOWED_BLOCKS);
        assert_eq!(restarted.since_first_seen, Duration::ZERO);
    }

    /// One block's stages leave another block's timeline as it was.
    #[test]
    fn neutral_another_blocks_stages_do_not_move_a_timeline() {
        let mut timeline = TipTimeline::new();
        let start = Instant::now();
        timeline.note(block(1), start);
        timeline.note(block(2), start + milliseconds(4));

        let later = timeline.note(block(1), start + milliseconds(6));

        assert_eq!(later.since_previous_stage, milliseconds(6));
    }

    /// A block forgotten after its announcement starts again from its next sighting: a block
    /// disconnected and connected again is timed anew.
    #[test]
    fn inverse_a_forgotten_block_starts_again() {
        let mut timeline = TipTimeline::new();
        let start = Instant::now();
        timeline.note(block(1), start);

        timeline.forget(&block(1));
        let again = timeline.note(block(1), start + milliseconds(20));

        assert_eq!(timeline.followed_count(), 1);
        assert_eq!(again.since_first_seen, Duration::ZERO);
    }

    /// The line names the block, its height and the stage, with microseconds.
    #[test]
    fn derived_a_stage_line_carries_the_block_and_microsecond_times() {
        let timing = StageTiming {
            since_first_seen: Duration::from_micros(12_345),
            since_previous_stage: Duration::from_micros(678),
        };

        let line = stage_line(&block(7), 900, TipStage::Connected, timing, " peer=3");

        assert_eq!(
            line,
            format!(
                "tip block {} height=900: connected peer=3 at +12.345ms (+0.678ms after the previous stage)",
                block(7)
            )
        );
    }

    /// The lines of each block, whose sums and means grow with it.
    #[test]
    fn derived_connect_lines_follow_the_wording_and_sums() {
        let mut times = ConnectTimes::new();
        let sample = ConnectSample {
            source: BlockSource::Memory,
            load: Duration::from_micros(250),
            validation: milliseconds(40),
            storing: milliseconds(5),
            postprocess: milliseconds(1),
        };
        times.add(&sample);

        let lines = times.add(&sample);

        assert_eq!(times.block_count(), 2);
        assert_eq!(lines[0], "  - Using cached block");
        assert_eq!(lines[1], "  - Load block from disk: 0.25ms");
        assert_eq!(lines[2], "  - Connect total: 40.00ms [0.08s (40.00ms/blk)]");
        assert_eq!(lines[5], "- Connect block: 46.25ms [0.09s (46.25ms/blk)]");
        let from_disk = ConnectSample {
            source: BlockSource::Disk,
            ..sample
        };
        assert!(times.add(&from_disk)[0].starts_with("  - Load block from disk"));
    }

    /// The store's parts, one line each in the store's order, the sums and the means growing with
    /// each block; the wording for the undo data.
    #[test]
    fn derived_store_lines_name_each_part_with_its_sum() {
        let mut times = StoreTimes::new();
        let sample = StoreSample {
            block_record_origin: Some(BlockRecordOrigin::CompressedWhenStored),
            block_record: Duration::from_micros(4_250),
            block_write: Duration::from_micros(310),
            undo: Duration::from_micros(1_020),
        };
        times.add(&sample);

        let lines = times.add(&sample);

        assert_eq!(
            lines,
            [
                "    - Block record (compressed when stored): 4.25ms [0.01s (4.25ms/blk)]",
                "    - Write block: 0.31ms [0.00s (0.31ms/blk)]",
                "    - Write undo data: 1.02ms [0.00s (1.02ms/blk)]",
            ]
        );
    }

    /// A block stored before takes no time: its line says zero, and the mean falls.
    #[test]
    fn neutral_a_block_stored_before_adds_nothing_but_its_count() {
        let mut times = StoreTimes::new();
        times.add(&StoreSample {
            block_record_origin: Some(BlockRecordOrigin::PreparedAhead),
            block_record: milliseconds(6),
            ..StoreSample::default()
        });

        let lines = times.add(&StoreSample::default());

        assert_eq!(
            lines[0],
            "    - Block record (stored before): 0.00ms [0.01s (3.00ms/blk)]"
        );
    }

    /// A template's line names the tip it is built on, with microseconds.
    #[test]
    fn derived_a_template_line_carries_the_tip_and_microsecond_times() {
        let line = template_line(
            &block(9),
            901,
            Duration::from_micros(4_321),
            Duration::from_micros(987),
        );

        assert_eq!(
            line,
            format!(
                "template on tip block {} height=901: answered at +4.321ms after the tip's publication (0.987ms of work)",
                block(9)
            )
        );
    }

    /// A built template's line ends with the scripts its check ran and those the cache spared.
    #[test]
    fn derived_a_built_templates_line_carries_its_script_counts() {
        let line = format!(
            "{}{}",
            template_line(&block(9), 901, Duration::ZERO, Duration::ZERO),
            scripts_suffix(2, 2_998)
        );

        assert!(
            line.ends_with(
                "(0.000ms of work), scripts run for 2 transactions, 2998 from the cache"
            ),
            "{line}"
        );
    }

    /// A template asked through the lane says when, in microseconds.
    #[test]
    fn derived_a_lane_requests_line_says_when_it_was_asked() {
        assert_eq!(
            asked_suffix(Duration::from_micros(1_250)),
            ", asked at +1.250ms"
        );
    }
}
