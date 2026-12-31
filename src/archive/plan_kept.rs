//! The plan that a partial archive is kept with, in the directory of the node.
//!
//! One digit mistyped in `-archive-classes` names other classes, and the blocks of the former ones would be deleted at the next pruning, without a word: days
//! of download. A node does not start with other classes than those that it wrote here.

use std::path::{Path, PathBuf};
use std::{fmt, io};

use crate::archive::plan::PartialArchivePlan;
use crate::archive::small_files::{read_bounded_text, write_replacing};

/// Two numbers and at most every class of an archive.
const MAX_PLAN_FILE_BYTES: u64 = 1 << 20;

/// Why the archive is not opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanKeptError {
    /// It was kept with another plan.
    OtherPlan {
        /// The file that says so.
        file: PathBuf,
        kept: String,
        asked: String,
    },
    /// The file is not read, or not written.
    FileSystem { file: PathBuf, kind: io::ErrorKind },
}

impl fmt::Display for PlanKeptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanKeptError::OtherPlan { file, kept, asked } => write!(
                formatter,
                "archive: this node keeps the blocks of {kept}, and it is now asked for {asked}: the others would be deleted. To go on as before, ask for the \
                 same -archive-classes and -archive-unit-blocks. To have them deleted, remove {} and start again",
                file.display()
            ),
            PlanKeptError::FileSystem { file, kind } => {
                write!(formatter, "archive: {}: {kind}", file.display())
            }
        }
    }
}

impl std::error::Error for PlanKeptError {}

/// Refuses a `plan` that keeps other blocks than the one that `file` names, or writes this one there when there is none yet. The bytes that the archive may
/// take are not looked at: a smaller number says by itself that some blocks go.
///
/// # Errors
///
/// [`PlanKeptError`].
pub fn keep_the_plan_of(file: &Path, plan: &PartialArchivePlan) -> Result<(), PlanKeptError> {
    let failure = |error: &io::Error| PlanKeptError::FileSystem {
        file: file.to_path_buf(),
        kind: error.kind(),
    };
    let asked = format!(
        "classes {}, units of {} blocks",
        plan.classes,
        plan.unit_size.blocks()
    );
    let kept = match read_bounded_text(file, MAX_PLAN_FILE_BYTES) {
        Ok(text) => text.trim_end().to_owned(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let text = format!("{asked}\n");
            return write_replacing(file, text.as_bytes()).map_err(|refusal| failure(&refusal));
        }
        Err(error) => return Err(failure(&error)),
    };
    if kept == asked {
        return Ok(());
    }
    Err(PlanKeptError::OtherPlan {
        file: file.to_path_buf(),
        kept,
        asked,
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};

    use super::*;

    fn plan(classes: &str, unit_blocks: u32, budget_bytes: u64) -> PartialArchivePlan {
        PartialArchivePlan {
            classes: ArchiveClasses::parse(classes).unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(unit_blocks).unwrap()),
            budget_bytes,
        }
    }

    fn plan_file(name: &str) -> PathBuf {
        let directory = crate::test_folders::own_folder().join(name);
        std::fs::create_dir_all(&directory).unwrap();
        directory.join("archive.plan")
    }

    #[test]
    fn passing_the_same_plan_goes_on() {
        let file = plan_file("plan-same");
        keep_the_plan_of(&file, &plan("40:3", 2_016, 100)).unwrap();

        assert_eq!(keep_the_plan_of(&file, &plan("40:3", 2_016, 100)), Ok(()));
    }

    /// Another class, another count of classes, another size of the units: each names other blocks.
    #[test]
    fn breaking_a_plan_of_other_blocks_is_refused_with_both() {
        let file = plan_file("plan-other");
        keep_the_plan_of(&file, &plan("40:3", 2_016, 100)).unwrap();
        for (classes, unit_blocks) in [("40:4", 2_016), ("4:3", 2_016), ("40:3", 201)] {
            let refused = keep_the_plan_of(&file, &plan(classes, unit_blocks, 100)).unwrap_err();

            let told = refused.to_string();
            assert!(
                told.contains("classes 40:3, units of 2016 blocks"),
                "{told}"
            );
            let asked = format!("classes {classes}, units of {unit_blocks} blocks");
            assert!(told.contains(&asked), "{told}");
        }
    }

    #[test]
    fn neutral_the_bytes_that_it_may_take_are_the_operators() {
        let file = plan_file("plan-bytes");
        keep_the_plan_of(&file, &plan("40:3", 2_016, 100)).unwrap();

        assert_eq!(keep_the_plan_of(&file, &plan("40:3", 2_016, 50)), Ok(()));
    }

    /// He wants the others gone, and does what he is told.
    #[test]
    fn inverse_without_the_file_the_other_plan_takes_its_place() {
        let file = plan_file("plan-removed");
        keep_the_plan_of(&file, &plan("40:3", 2_016, 100)).unwrap();
        std::fs::remove_file(&file).unwrap();

        keep_the_plan_of(&file, &plan("40:4", 2_016, 100)).unwrap();

        assert_eq!(keep_the_plan_of(&file, &plan("40:4", 2_016, 100)), Ok(()));
    }

    #[test]
    fn derived_the_refusal_names_the_file_to_remove() {
        let file = plan_file("plan-named");
        keep_the_plan_of(&file, &plan("40:3", 2_016, 100)).unwrap();

        let refused = keep_the_plan_of(&file, &plan("40:5", 2_016, 100)).unwrap_err();

        assert!(refused.to_string().contains(&file.display().to_string()));
    }
}
