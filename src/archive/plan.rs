//! What a partial archive keeps: some classes of units, and how many bytes they may take.

use bitcoin2050_partial_archives::{ArchiveClasses, ArchiveUnit, UnitSize};

/// A partial archive: the classes kept, the size of their units, and the bytes of block and undo
/// files they may take at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialArchivePlan {
    /// The classes kept.
    pub classes: ArchiveClasses,
    /// The blocks of a unit.
    pub unit_size: UnitSize,
    /// The bytes the kept units' files may take, all storage directories together.
    pub budget_bytes: u64,
}

impl PartialArchivePlan {
    /// Whether the plan keeps the unit of `height`, its budget aside.
    #[must_use]
    pub fn wants_height(&self, height: u32) -> bool {
        self.wants_unit(self.unit_size.unit_of(height))
    }

    /// Whether the plan keeps `unit`, its budget aside.
    #[must_use]
    pub fn wants_unit(&self, unit: ArchiveUnit) -> bool {
        self.classes.keeps_unit(unit)
    }

    /// The units of the plan's classes among those holding `lowest_height` to `highest_height`, in
    /// order: what a block file of those heights holds of the plan.
    #[must_use]
    pub fn wanted_units_between(
        &self,
        lowest_height: u32,
        highest_height: u32,
    ) -> Vec<ArchiveUnit> {
        let first_unit = self.unit_size.unit_of(lowest_height).number();
        let last_unit = self.unit_size.unit_of(highest_height).number();
        let mut wanted = Vec::new();
        for number in first_unit..=last_unit {
            let unit = ArchiveUnit::new(number);
            if self.wants_unit(unit) {
                wanted.push(unit);
            }
        }
        wanted
    }

    /// The plan in one line, which names it in the archive's limit file: a limit set under another
    /// plan does not hold for this one.
    #[must_use]
    pub fn signature(&self) -> String {
        format!(
            "classes={} unit={} budget={}",
            self.classes,
            self.unit_size.blocks(),
            self.budget_bytes
        )
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_partial_archives::{
        ArchiveClasses, ArchiveUnit, STANDARD_UNIT_BLOCKS, UnitSize,
    };

    use super::PartialArchivePlan;

    fn plan(text: &str, unit_blocks: u32) -> PartialArchivePlan {
        PartialArchivePlan {
            classes: ArchiveClasses::parse(text).unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(unit_blocks).unwrap()),
            budget_bytes: 1_000,
        }
    }

    /// Of 20 classes, class 3 keeps the units 3, 23, 43...: heights 6,048 to 8,063, then 46,368 to
    /// 48,383.
    #[test]
    fn passing_a_class_keeps_one_unit_in_every_class_count() {
        let kept = plan("20:3", STANDARD_UNIT_BLOCKS.get());

        assert!(kept.wants_height(6_048));
        assert!(kept.wants_height(8_063));
        assert!(!kept.wants_height(8_064));
        assert!(!kept.wants_height(6_047));
        assert!(kept.wants_height(46_368));
        assert!(kept.wants_height(48_383));
        assert!(!kept.wants_height(48_384));
    }

    /// A file's heights name the wanted units it holds, and the signature names the plan.
    #[test]
    fn derived_the_units_of_a_file_and_the_plans_signature() {
        let kept = plan("4:1,3", 10);

        let units = kept.wanted_units_between(5, 42);

        assert_eq!(units, vec![ArchiveUnit::new(1), ArchiveUnit::new(3)]);
        assert_eq!(kept.signature(), "classes=4:1,3 unit=10 budget=1000");
    }
}
