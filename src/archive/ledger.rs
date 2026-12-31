//! The byte budget of a partial archive, across every storage directory that keeps its units.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::{fmt, io};

use bitcoin2050_partial_archives::ArchiveUnit;

use crate::archive::plan::PartialArchivePlan;
use crate::archive::small_files::{read_bounded_text, write_replacing};
use crate::system_files::Refusal;

/// The limit file's first line: what the file is, and the version of its form.
const LIMIT_FILE_HEADER: &str = "bitcoin2050 archive limit 1";
/// The prefix of the line naming the first unit no longer kept.
const LIMIT_LINE_PREFIX: &str = "first-unit-not-kept=";
/// The longest limit file read: three short lines; anything longer is not one of ours.
const MAX_LIMIT_FILE_BYTES: u64 = 1024;

/// Why the limit file could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveLedgerError {
    /// The file exists and could not be read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file is not a limit file: a wrong header, a missing or malformed line, or too long.
    Malformed {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        reason: &'static str,
    },
    /// The file could not be written.
    Unwritable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
}

impl fmt::Display for ArchiveLedgerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveLedgerError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "archive limit {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ArchiveLedgerError::Malformed { path, reason } => {
                write!(formatter, "archive limit {}: {reason}", path.display())
            }
            ArchiveLedgerError::Unwritable { path, kind } => {
                write!(
                    formatter,
                    "writing archive limit {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
        }
    }
}

impl std::error::Error for ArchiveLedgerError {}

/// The bytes each wanted unit holds in one storage directory.
pub type UnitUsage = BTreeMap<ArchiveUnit, u64>;

/// The budget's book, shared by the storage directories of one node.
#[derive(Debug, Clone)]
pub struct ArchiveLedger {
    shared: Arc<Mutex<LedgerState>>,
}

#[derive(Debug)]
struct LedgerState {
    /// The operator's plan, as the ledger was opened with it.
    base_plan: PartialArchivePlan,
    /// The plan in force: the operator's, or with the keeper's extra class.
    plan: PartialArchivePlan,
    limit_file: PathBuf,
    limit: Option<ArchiveUnit>,
    usage_by_directory: BTreeMap<PathBuf, UnitUsage>,
}

impl ArchiveLedger {
    /// The ledger of `plan`, its limit read from `limit_file` when that file names the same plan.
    ///
    /// # Errors
    ///
    /// [`ArchiveLedgerError::Unreadable`] or [`ArchiveLedgerError::Malformed`].
    pub fn open(
        limit_file: &Path,
        plan: PartialArchivePlan,
    ) -> Result<ArchiveLedger, ArchiveLedgerError> {
        let limit = read_limit_file(limit_file, &plan)?;
        let state = LedgerState {
            base_plan: plan.clone(),
            plan,
            limit_file: limit_file.to_path_buf(),
            limit,
            usage_by_directory: BTreeMap::new(),
        };
        Ok(ArchiveLedger {
            shared: Arc::new(Mutex::new(state)),
        })
    }

    /// The plan the ledger keeps the budget of.
    #[must_use]
    pub fn plan(&self) -> PartialArchivePlan {
        self.state().plan.clone()
    }

    /// The operator's plan, the one the ledger was opened with, whatever extra class the keeper
    /// added since ([`ArchiveLedger::replace_plan`]).
    #[must_use]
    pub fn base_plan(&self) -> PartialArchivePlan {
        self.state().base_plan.clone()
    }

    /// The first unit no longer kept, if the budget was ever reached.
    #[must_use]
    pub fn limit(&self) -> Option<ArchiveUnit> {
        self.state().limit
    }

    /// Whether `unit` is kept: wanted by the plan, and below the limit.
    #[must_use]
    pub fn keeps_unit(&self, unit: ArchiveUnit) -> bool {
        let state = self.state();
        state.plan.wants_unit(unit) && is_below_limit(unit, state.limit)
    }

    /// Whether the block at `height` is kept.
    #[must_use]
    pub fn keeps_height(&self, height: u32) -> bool {
        let unit = self.state().plan.unit_size.unit_of(height);
        self.keeps_unit(unit)
    }

    /// The bytes the kept units hold, all directories together, as last reported.
    #[must_use]
    pub fn kept_bytes(&self) -> u64 {
        let state = self.state();
        let mut kept_bytes = 0_u64;
        for usage in state.usage_by_directory.values() {
            for (unit, unit_bytes) in usage {
                if is_below_limit(*unit, state.limit) {
                    kept_bytes = kept_bytes.saturating_add(*unit_bytes);
                }
            }
        }
        kept_bytes
    }

    /// Whether the budget has room for one class more, as heavy as those of the plan are on average. Past
    /// its budget, the archive drops its last units: a class added without room would cost the node some of
    /// its own.
    #[must_use]
    pub fn has_room_for_a_class(&self) -> bool {
        if self.limit().is_some() {
            return false;
        }
        let plan = self.plan();
        let kept_bytes = self.kept_bytes();
        let kept_class_count = u64::try_from(plan.classes.kept().len()).unwrap_or(u64::MAX);
        let class_bytes = kept_bytes.div_ceil(kept_class_count.max(1));
        kept_bytes.saturating_add(class_bytes) <= plan.budget_bytes
    }

    /// Takes the report of `directory`, which replaces its last one, and gives the limit: lowered,
    /// and written to the limit file first, when the units now pass the budget.
    ///
    /// # Errors
    ///
    /// [`ArchiveLedgerError::Unwritable`]: the lowered limit could not be written; the ledger keeps
    /// the earlier one, so that no file is pruned for a limit a restart would forget.
    pub fn record_usage(
        &self,
        directory: &Path,
        usage: UnitUsage,
    ) -> Result<Option<ArchiveUnit>, ArchiveLedgerError> {
        let mut state = self.state();
        state
            .usage_by_directory
            .insert(directory.to_path_buf(), usage);
        let first_over_budget = first_unit_over_budget(&state);
        let lowered = match (first_over_budget, state.limit) {
            (Some(candidate), Some(current)) if candidate < current => Some(candidate),
            (Some(candidate), None) => Some(candidate),
            _ => None,
        };
        if let Some(new_limit) = lowered {
            write_limit_file(&state.limit_file, &state.plan, new_limit)?;
            crate::log_info!(
                "archive: the budget of {} bytes is reached at unit {new_limit}; no unit from it on is kept",
                state.plan.budget_bytes
            );
            state.limit = Some(new_limit);
        }
        Ok(state.limit)
    }

    /// Forgets the report of `directory`, which no longer exists or no longer holds the archive's
    /// units (a `SwiftSync` attempt's, once concluded or removed).
    pub fn forget_directory(&self, directory: &Path) {
        self.state().usage_by_directory.remove(directory);
    }

    /// Replaces the plan with `plan` (another set of classes chosen at run time,
    /// [`crate::archive::keeper`]).
    ///
    /// # Errors
    ///
    /// [`ArchiveLedgerError`]: the limit file does not read.
    pub fn replace_plan(&self, plan: PartialArchivePlan) -> Result<(), ArchiveLedgerError> {
        let mut state = self.state();
        let limit = read_limit_file(&state.limit_file, &plan)?;
        state.plan = plan;
        state.limit = limit;
        Ok(())
    }

    fn state(&self) -> MutexGuard<'_, LedgerState> {
        // A lock poisoned by a holder that panicked: every change is made in one assignment, so the
        // state is whole.
        match self.shared.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Whether `unit` lies below `limit`, when there is one.
fn is_below_limit(unit: ArchiveUnit, limit: Option<ArchiveUnit>) -> bool {
    limit.is_none_or(|first_not_kept| unit < first_not_kept)
}

/// The first unit, in height order, at which the reported bytes of every directory pass the plan's
/// budget.
fn first_unit_over_budget(state: &LedgerState) -> Option<ArchiveUnit> {
    let mut bytes_by_unit: BTreeMap<ArchiveUnit, u64> = BTreeMap::new();
    for usage in state.usage_by_directory.values() {
        for (unit, unit_bytes) in usage {
            let total = bytes_by_unit.entry(*unit).or_default();
            *total = total.saturating_add(*unit_bytes);
        }
    }
    let mut cumulative_bytes = 0_u64;
    for (unit, unit_bytes) in bytes_by_unit {
        cumulative_bytes = cumulative_bytes.saturating_add(unit_bytes);
        if cumulative_bytes > state.plan.budget_bytes {
            return Some(unit);
        }
    }
    None
}

/// The limit `limit_file` names for `plan`: none without a file, or when it names another plan.
fn read_limit_file(
    limit_file: &Path,
    plan: &PartialArchivePlan,
) -> Result<Option<ArchiveUnit>, ArchiveLedgerError> {
    let text = match read_bounded_text(limit_file, MAX_LIMIT_FILE_BYTES) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ArchiveLedgerError::Unreadable {
                path: limit_file.to_path_buf(),
                kind: error.kind(),
            });
        }
    };
    let malformed = |reason| ArchiveLedgerError::Malformed {
        path: limit_file.to_path_buf(),
        reason,
    };
    let parsed = parse_limit_text(&text).map_err(malformed)?;
    if parsed.plan_signature != plan.signature() {
        crate::log_info!(
            "archive: the limit in {} belongs to another plan ({}); it does not hold for {}",
            limit_file.display(),
            parsed.plan_signature,
            plan.signature()
        );
        return Ok(None);
    }
    Ok(Some(parsed.limit))
}

/// A limit file's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitText {
    /// The plan it was written under.
    pub plan_signature: String,
    /// The first unit no longer kept.
    pub limit: ArchiveUnit,
}

/// Reads the limit file's text: three lines, the header, the plan's signature, the limit, each
/// ended by a line feed and made of printable ASCII only, so that the text the ledger writes back
/// is the text read.
///
/// # Errors
///
/// What is wrong with the text.
pub fn parse_limit_text(text: &str) -> Result<LimitText, &'static str> {
    let Some(body) = text.strip_suffix('\n') else {
        return Err("the text does not end with a line feed");
    };
    let mut lines = body.split('\n');
    if lines.next() != Some(LIMIT_FILE_HEADER) {
        return Err("not an archive limit file (wrong first line)");
    }
    let Some(plan_signature) = lines.next() else {
        return Err("the plan's line is missing");
    };
    if !is_printable_line(plan_signature) {
        return Err("the plan's line holds a character that is not printable ASCII");
    }
    let Some(limit_line) = lines.next() else {
        return Err("the limit's line is missing");
    };
    let Some(number_text) = limit_line.strip_prefix(LIMIT_LINE_PREFIX) else {
        return Err("the limit's line does not start with first-unit-not-kept=");
    };
    let number = number_text
        .parse::<u32>()
        .ok()
        // `+5` and `005` read as a number the ledger would write back otherwise.
        .filter(|number| number.to_string() == number_text)
        .ok_or("the limit is not a unit number")?;
    if lines.next().is_some() {
        return Err("text after the limit's line");
    }
    Ok(LimitText {
        plan_signature: plan_signature.to_owned(),
        limit: ArchiveUnit::new(number),
    })
}

/// Whether `line` holds printable ASCII only, spaces included.
fn is_printable_line(line: &str) -> bool {
    line.bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

/// The text of a limit file naming `limit` under `plan`.
#[must_use]
pub fn limit_text(plan: &PartialArchivePlan, limit: ArchiveUnit) -> String {
    format!(
        "{LIMIT_FILE_HEADER}\n{}\n{LIMIT_LINE_PREFIX}{}\n",
        plan.signature(),
        limit.number()
    )
}

/// Writes the limit file whole, synced, in place of the earlier one ([`write_replacing`]).
fn write_limit_file(
    limit_file: &Path,
    plan: &PartialArchivePlan,
    limit: ArchiveUnit,
) -> Result<(), ArchiveLedgerError> {
    let text = limit_text(plan, limit);
    write_replacing(limit_file, text.as_bytes()).map_err(|error| ArchiveLedgerError::Unwritable {
        path: limit_file.to_path_buf(),
        kind: error.kind(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin2050_partial_archives::{ArchiveClasses, ArchiveUnit, UnitSize};

    use super::{ArchiveLedger, ArchiveLedgerError, UnitUsage, limit_text, parse_limit_text};
    use crate::archive::plan::PartialArchivePlan;

    static NEXT_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

    fn scratch(name: &str) -> PathBuf {
        let number = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let directory = crate::test_folders::own_folder().join(format!(
            "node-archive-ledger-{}-{name}-{number}",
            std::process::id()
        ));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn plan_with_budget(budget_bytes: u64) -> PartialArchivePlan {
        PartialArchivePlan {
            classes: ArchiveClasses::parse("2:0").unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(10).unwrap()),
            budget_bytes,
        }
    }

    fn usage(units: &[(u32, u64)]) -> UnitUsage {
        let mut usage = BTreeMap::new();
        for (number, unit_bytes) in units {
            usage.insert(ArchiveUnit::new(*number), *unit_bytes);
        }
        usage
    }

    /// Under the budget, every wanted unit is kept and no limit is written.
    #[test]
    fn passing_units_within_the_budget_are_all_kept() {
        let directory = scratch("within");
        let limit_file = directory.join("archive.limit");
        let ledger = ArchiveLedger::open(&limit_file, plan_with_budget(100)).unwrap();

        let limit = ledger
            .record_usage(Path::new("blocks"), usage(&[(0, 40), (2, 60)]))
            .unwrap();

        assert_eq!(limit, None);
        assert!(ledger.keeps_unit(ArchiveUnit::new(2)));
        assert!(!ledger.keeps_unit(ArchiveUnit::new(1)));
        assert_eq!(ledger.kept_bytes(), 100);
        assert!(!limit_file.exists());
    }

    /// One class weighs 50 of 100 bytes, then 51: a second one fits, then does not, nor once the budget was
    /// reached.
    #[test]
    fn derived_a_class_more_has_room_when_the_budget_holds_it_too() {
        let directory = scratch("room");
        let ledger =
            ArchiveLedger::open(&directory.join("archive.limit"), plan_with_budget(100)).unwrap();
        let storage = Path::new("blocks");
        assert!(ledger.has_room_for_a_class());

        ledger.record_usage(storage, usage(&[(0, 50)])).unwrap();
        assert!(ledger.has_room_for_a_class());

        ledger.record_usage(storage, usage(&[(0, 51)])).unwrap();
        assert!(!ledger.has_room_for_a_class());

        ledger
            .record_usage(storage, usage(&[(0, 30), (2, 80)]))
            .unwrap();
        assert_eq!(ledger.kept_bytes(), 30);
        assert!(!ledger.has_room_for_a_class());
    }

    /// Two directories together pass the budget: the first unit, in height order, at which the
    /// total passes it is no longer kept, nor any after it.
    #[test]
    fn breaking_units_past_the_budget_are_dropped_from_the_first_over_it() {
        let directory = scratch("over");
        let ledger =
            ArchiveLedger::open(&directory.join("archive.limit"), plan_with_budget(100)).unwrap();
        ledger
            .record_usage(Path::new("blocks"), usage(&[(8, 50)]))
            .unwrap();

        let limit = ledger
            .record_usage(Path::new("background"), usage(&[(0, 30), (2, 30), (4, 30)]))
            .unwrap();

        assert_eq!(limit, Some(ArchiveUnit::new(8)));
        assert!(ledger.keeps_unit(ArchiveUnit::new(4)));
        assert!(!ledger.keeps_unit(ArchiveUnit::new(8)));
        assert!(!ledger.keeps_unit(ArchiveUnit::new(10)));
        assert_eq!(ledger.kept_bytes(), 90);
    }

    /// The limit only moves down: a later report under the budget does not raise it.
    #[test]
    fn neutral_a_report_under_the_budget_never_raises_the_limit() {
        let directory = scratch("never-raised");
        let ledger =
            ArchiveLedger::open(&directory.join("archive.limit"), plan_with_budget(100)).unwrap();
        ledger
            .record_usage(Path::new("blocks"), usage(&[(0, 80), (2, 80)]))
            .unwrap();

        let limit = ledger
            .record_usage(Path::new("blocks"), usage(&[(0, 80)]))
            .unwrap();

        assert_eq!(limit, Some(ArchiveUnit::new(2)));
    }

    /// The limit written is read back by the next ledger of the same plan, and ignored by a ledger
    /// of another plan.
    #[test]
    fn inverse_the_limit_written_is_read_back_for_the_same_plan_only() {
        let directory = scratch("restart");
        let limit_file = directory.join("archive.limit");
        let first = ArchiveLedger::open(&limit_file, plan_with_budget(100)).unwrap();
        first
            .record_usage(Path::new("blocks"), usage(&[(0, 80), (2, 80)]))
            .unwrap();

        let reopened = ArchiveLedger::open(&limit_file, plan_with_budget(100)).unwrap();
        let other_plan = ArchiveLedger::open(&limit_file, plan_with_budget(1_000)).unwrap();

        assert_eq!(reopened.limit(), Some(ArchiveUnit::new(2)));
        assert_eq!(other_plan.limit(), None);
    }

    /// A damaged limit file stops the ledger with the reason, rather than keeping more than the
    /// budget.
    #[test]
    fn breaking_a_damaged_limit_file_is_refused_with_its_reason() {
        let directory = scratch("damaged");
        let limit_file = directory.join("archive.limit");
        std::fs::write(
            &limit_file,
            "bitcoin2050 archive limit 1\nplan\nfirst-unit-not-kept=x\n",
        )
        .unwrap();

        let refused = ArchiveLedger::open(&limit_file, plan_with_budget(100)).unwrap_err();

        assert_eq!(
            refused,
            ArchiveLedgerError::Malformed {
                path: limit_file,
                reason: "the limit is not a unit number"
            }
        );
    }

    /// A control character in the plan's line is refused.
    #[test]
    fn breaking_a_control_character_in_the_plans_line_is_refused() {
        let found_by_fuzzing = "bitcoin2050 archive limit 1\n6et=200000\u{0}\u{0}00000\r\r\r\nfirst-unit-not-kept=1250";
        let with_carriage_return = "bitcoin2050 archive limit 1\nclasses=4:1 unit=10 budget=100\r\nfirst-unit-not-kept=2\n";

        assert_eq!(
            parse_limit_text(found_by_fuzzing),
            Err("the text does not end with a line feed")
        );
        assert_eq!(
            parse_limit_text(&format!("{found_by_fuzzing}\n")),
            Err("the plan's line holds a character that is not printable ASCII")
        );
        assert_eq!(
            parse_limit_text(with_carriage_return),
            Err("the plan's line holds a character that is not printable ASCII")
        );
    }

    /// The file's text reads back to what was written.
    #[test]
    fn derived_the_limit_text_reads_back_to_its_plan_and_limit() {
        let plan = plan_with_budget(100);

        let text = limit_text(&plan, ArchiveUnit::new(42));
        let parsed = parse_limit_text(&text).unwrap();

        assert_eq!(parsed.plan_signature, plan.signature());
        assert_eq!(parsed.limit, ArchiveUnit::new(42));
        assert_eq!(
            parse_limit_text(&format!("{text}more\n")),
            Err("text after the limit's line")
        );
    }
}
