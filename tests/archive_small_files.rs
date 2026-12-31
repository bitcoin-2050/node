//! The archive's small files.

use std::collections::BTreeSet;
use std::num::NonZeroU16;

use bitcoin2050::archive::ledger::{limit_text, parse_limit_text};
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::archive::replication::{choice_text, parse_choice_text};
use bitcoin2050_partial_archives::{ArchiveClasses, ArchiveUnit, ExtraClass, UnitSize};

fn plan() -> PartialArchivePlan {
    let class_count = NonZeroU16::new(20).unwrap();
    PartialArchivePlan {
        classes: ArchiveClasses::new(class_count, BTreeSet::from([3])).unwrap(),
        unit_size: UnitSize::STANDARD,
        budget_bytes: 1_000,
    }
}

#[test]
fn passing_the_texts_the_node_writes_read_back() {
    let extra = ExtraClass {
        class: 7,
        since_unix_seconds: 1_800_000_000,
    };

    let limit = parse_limit_text(&limit_text(&plan(), ArchiveUnit::new(5))).unwrap();

    assert_eq!(limit.limit, ArchiveUnit::new(5));
    assert_eq!(parse_choice_text(&choice_text(extra)), Ok(extra));
}

/// `parse_limit_text` says that the text written back is the text read.
#[test]
fn inverse_a_limit_text_that_reads_is_the_text_the_node_writes() {
    let written = limit_text(&plan(), ArchiveUnit::new(5));
    for other_form in ["=+5\n", "=005\n"] {
        let other = written.replace("=5\n", other_form);
        assert_ne!(other, written);
        assert_eq!(
            parse_limit_text(&other),
            Err("the limit is not a unit number"),
            "{other:?}"
        );
    }
}
