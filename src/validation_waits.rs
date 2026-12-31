//! What the thread that validates the blocks waits for, and how long: added up for the interfaces, and
//! a line in the log for each long wait. A node that stands still says why.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bitcoin2050_utxo_store::MaintenanceWaits;

use crate::chainstate_share::ChainstateRole;

/// A wait of this length or more has its line in the log: shorter ones are those of a node that works.
pub(crate) const LONG_WAIT: Duration = Duration::from_secs(5);

/// What the validation waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitedFor {
    /// The next blocks, from the peers.
    Blocks,
    /// The threads that store the blocks: they are behind.
    BlockStorage,
    /// The coins of the write before, still on their way to the disk.
    CoinsBeingWritten,
    /// The merges of the coins on the disk: too many writes wait for them.
    CoinsToMerge,
    /// The rounds that take the merged coins in: too many bytes wait for them.
    CoinsToTakeIn,
    /// Everything the engine of the coins has to do, before its table is made again.
    EngineJobs,
    /// The table of the scripts that many coins share.
    ScriptTable,
    /// The prune after the write before.
    Pruning,
    /// The coins cache, that a write empties or sorts out: work of the thread itself, during which no
    /// block is validated.
    CoinsCache,
}

/// Every wait, in the order of the lines.
pub const ALL_WAITS: [WaitedFor; 9] = [
    WaitedFor::Blocks,
    WaitedFor::BlockStorage,
    WaitedFor::CoinsBeingWritten,
    WaitedFor::CoinsToMerge,
    WaitedFor::CoinsToTakeIn,
    WaitedFor::EngineJobs,
    WaitedFor::ScriptTable,
    WaitedFor::Pruning,
    WaitedFor::CoinsCache,
];

impl WaitedFor {
    /// Its name in the lines and the measures.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            WaitedFor::Blocks => "blocks",
            WaitedFor::BlockStorage => "block_storage",
            WaitedFor::CoinsBeingWritten => "coins_being_written",
            WaitedFor::CoinsToMerge => "coins_to_merge",
            WaitedFor::CoinsToTakeIn => "coins_to_take_in",
            WaitedFor::EngineJobs => "engine_jobs",
            WaitedFor::ScriptTable => "script_table",
            WaitedFor::Pruning => "pruning",
            WaitedFor::CoinsCache => "coins_cache",
        }
    }

    const fn slot(self) -> usize {
        match self {
            WaitedFor::Blocks => 0,
            WaitedFor::BlockStorage => 1,
            WaitedFor::CoinsBeingWritten => 2,
            WaitedFor::CoinsToMerge => 3,
            WaitedFor::CoinsToTakeIn => 4,
            WaitedFor::EngineJobs => 5,
            WaitedFor::ScriptTable => 6,
            WaitedFor::Pruning => 7,
            WaitedFor::CoinsCache => 8,
        }
    }
}

/// What a state on disk waited for since it was opened, and what its table of shared scripts took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StateWaits {
    /// The waits for the engine's maintenance.
    pub maintenance: MaintenanceWaits,
    /// Making the table, the waits for the maintenance left out.
    pub script_table: Duration,
}

/// The waits of one step of the validation, by what was waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct StepWaits {
    waited_by_slot: [Duration; ALL_WAITS.len()],
}

impl StepWaits {
    /// One wait, and nothing else.
    pub(crate) fn one(waited_for: WaitedFor, waited: Duration) -> StepWaits {
        let mut waits = StepWaits::default();
        waits.add(waited_for, waited);
        waits
    }

    /// A write of the state that took `took` in all, whose waits went from `before` to `after`: what
    /// no wait explains is work on the coins cache.
    pub(crate) fn of_state_write(
        before: StateWaits,
        after: StateWaits,
        pruning: Duration,
        took: Duration,
    ) -> StepWaits {
        let maintenance = after.maintenance.since(&before.maintenance);
        let script_table = after.script_table.saturating_sub(before.script_table);
        let mut waits = StepWaits::default();
        waits.add(WaitedFor::CoinsBeingWritten, maintenance.run_under_way);
        waits.add(WaitedFor::CoinsToMerge, maintenance.too_many_runs);
        waits.add(WaitedFor::CoinsToTakeIn, maintenance.too_large_runs);
        waits.add(WaitedFor::EngineJobs, maintenance.every_job);
        waits.add(WaitedFor::ScriptTable, script_table);
        waits.add(WaitedFor::Pruning, pruning);
        let unexplained = took.saturating_sub(waits.total());
        waits.add(WaitedFor::CoinsCache, unexplained);
        waits
    }

    fn add(&mut self, waited_for: WaitedFor, waited: Duration) {
        if let Some(total) = self.waited_by_slot.get_mut(waited_for.slot()) {
            *total = total.saturating_add(waited);
        }
    }

    pub(crate) fn waited_for(&self, waited_for: WaitedFor) -> Duration {
        self.waited_by_slot
            .get(waited_for.slot())
            .copied()
            .unwrap_or_default()
    }

    pub(crate) fn total(&self) -> Duration {
        self.waited_by_slot.iter().sum()
    }

    /// Whether the step has its line in the log.
    pub(crate) fn is_long(&self) -> bool {
        self.total() >= LONG_WAIT
    }
}

/// The parts of a step, the longest first, those under a tenth of a second left out.
impl fmt::Display for StepWaits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        const SHORTEST_TOLD: Duration = Duration::from_millis(100);
        let mut parts: Vec<(Duration, WaitedFor)> = ALL_WAITS
            .into_iter()
            .map(|waited_for| (self.waited_for(waited_for), waited_for))
            .filter(|(waited, _)| *waited >= SHORTEST_TOLD)
            .collect();
        parts.sort_by_key(|(waited, _)| std::cmp::Reverse(*waited));
        for (position, (waited, waited_for)) in parts.into_iter().enumerate() {
            let separator = if position == 0 { "" } else { ", " };
            let (name, seconds) = (waited_for.name(), waited.as_secs_f64());
            write!(formatter, "{separator}{name} {seconds:.1} s")?;
        }
        Ok(())
    }
}

/// The waits of the node's validations since it started: the active chainstate's, then the one that
/// validates the history.
#[derive(Debug)]
pub(crate) struct WaitTotals {
    active_nanoseconds: [AtomicU64; ALL_WAITS.len()],
    background_nanoseconds: [AtomicU64; ALL_WAITS.len()],
}

impl WaitTotals {
    pub(crate) const fn new() -> WaitTotals {
        WaitTotals {
            active_nanoseconds: [const { AtomicU64::new(0) }; ALL_WAITS.len()],
            background_nanoseconds: [const { AtomicU64::new(0) }; ALL_WAITS.len()],
        }
    }

    fn of_role(&self, role: ChainstateRole) -> &[AtomicU64; ALL_WAITS.len()] {
        match role {
            ChainstateRole::Active => &self.active_nanoseconds,
            ChainstateRole::Background => &self.background_nanoseconds,
        }
    }

    /// Adds the waits of a step of the validation of `role`.
    pub(crate) fn add(&self, role: ChainstateRole, step: &StepWaits) {
        for (total, waited) in self.of_role(role).iter().zip(step.waited_by_slot) {
            let nanoseconds = u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX);
            total.fetch_add(nanoseconds, Ordering::Relaxed);
        }
    }

    pub(crate) fn waited(&self, role: ChainstateRole, waited_for: WaitedFor) -> Duration {
        let total = self.of_role(role).get(waited_for.slot());
        Duration::from_nanos(total.map_or(0, |nanoseconds| nanoseconds.load(Ordering::Relaxed)))
    }
}

static TOTALS: WaitTotals = WaitTotals::new();

/// Counts the waits of a step of the validation of `role`, at `height`, and writes their line when they
/// are long.
pub(crate) fn note_step(role: ChainstateRole, height: Option<u32>, step: &StepWaits) {
    TOTALS.add(role, step);
    if step.is_long() {
        crate::log_info!("{}", long_wait_line(role, height, step));
    }
}

fn long_wait_line(role: ChainstateRole, height: Option<u32>, step: &StepWaits) -> String {
    let prefix = match role {
        ChainstateRole::Active => "",
        ChainstateRole::Background => "[background validation] ",
    };
    let place = height.map_or_else(
        || "before the first block".to_owned(),
        |last_height| format!("after block {last_height}"),
    );
    let seconds = step.total().as_secs_f64();
    format!("{prefix}no block validated for {seconds:.1} s {place}: {step}")
}

/// How long the validation of `role` waited for `waited_for` since the node started.
#[must_use]
pub fn waited(role: ChainstateRole, waited_for: WaitedFor) -> Duration {
    TOTALS.waited(role, waited_for)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEIGHT: Option<u32> = Some(800_000);

    const fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// A state that waited for the four jobs of its engine, a second more for each, and made its table.
    fn state_waits() -> StateWaits {
        StateWaits {
            maintenance: MaintenanceWaits {
                run_under_way: seconds(1),
                too_many_runs: seconds(2),
                too_large_runs: seconds(3),
                every_job: seconds(4),
            },
            script_table: seconds(5),
        }
    }

    #[test]
    fn passing_a_long_wait_says_what_was_waited_for_the_longest_first() {
        let step = StepWaits::of_state_write(
            StateWaits::default(),
            state_waits(),
            seconds(6),
            seconds(28),
        );

        assert_eq!(
            long_wait_line(ChainstateRole::Active, HEIGHT, &step),
            "no block validated for 28.0 s after block 800000: coins_cache 7.0 s, pruning 6.0 s, script_table 5.0 s, engine_jobs 4.0 s, coins_to_take_in 3.0 s, coins_to_merge 2.0 s, coins_being_written 1.0 s"
        );
    }

    #[test]
    fn breaking_a_wait_just_under_the_limit_has_no_line() {
        let just_under = LONG_WAIT.checked_sub(Duration::from_millis(1)).unwrap();

        assert!(!StepWaits::one(WaitedFor::Blocks, just_under).is_long());
        assert!(StepWaits::one(WaitedFor::Blocks, LONG_WAIT).is_long());
    }

    /// The validation of the history counts apart, and says it is the one that waits.
    #[test]
    fn neutral_the_waits_of_the_history_leave_those_of_the_tip_as_they_are() {
        let totals = WaitTotals::new();
        let step = StepWaits::one(WaitedFor::Blocks, seconds(9));

        totals.add(ChainstateRole::Background, &step);

        let waited = |role| totals.waited(role, WaitedFor::Blocks);
        assert_eq!(waited(ChainstateRole::Background), seconds(9));
        assert_eq!(waited(ChainstateRole::Active), Duration::ZERO);
        assert_eq!(
            long_wait_line(ChainstateRole::Background, None, &step),
            "[background validation] no block validated for 9.0 s before the first block: blocks 9.0 s"
        );
    }

    /// Only what was waited during the write counts, not what the state waited before it.
    #[test]
    fn inverse_the_waits_before_a_write_are_not_its_own() {
        let step = StepWaits::of_state_write(state_waits(), state_waits(), seconds(0), seconds(2));

        assert_eq!(step, StepWaits::one(WaitedFor::CoinsCache, seconds(2)));
    }

    #[test]
    fn derived_every_wait_has_a_place_and_a_name_of_its_own() {
        let mut names = Vec::new();
        for (position, waited_for) in ALL_WAITS.into_iter().enumerate() {
            assert_eq!(waited_for.slot(), position);
            names.push(waited_for.name());
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ALL_WAITS.len());
    }
}
