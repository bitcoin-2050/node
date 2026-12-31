//! The replication of the archive's classes as the node sees it.

use std::collections::{BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use bitcoin2050_partial_archives::{ArchiveAnnouncement, ClassHolders, ExtraClass};

use crate::address_book::{NetGroup, is_local, net_group_of};
use crate::archive::plan::PartialArchivePlan;
use crate::archive::sampling::HolderSample;
use crate::archive::small_files::{read_bounded_text, write_replacing};
use crate::system_files::Refusal;

/// The choice file's first line.
const CHOICE_FILE_HEADER: &str = "bitcoin2050 archive choice 1";
/// The prefix of its class line.
const CLASS_PREFIX: &str = "class=";
/// The prefix of its time line.
const SINCE_PREFIX: &str = "since=";
/// The longest choice file read.
const MAX_CHOICE_FILE_BYTES: u64 = 256;

/// Counts, for each class of `plan`, the peers among `samples` that served it, verified: a peer
/// announcing the same unit and class count counts for each class it served.
#[must_use]
pub fn count_verified_holders(plan: &PartialArchivePlan, samples: &[HolderSample]) -> ClassHolders {
    let class_count = plan.classes.class_count().get();
    let mut places_by_class = vec![HashSet::new(); usize::from(class_count)];
    for sample in samples {
        let Some(announcement) = &sample.announcement else {
            continue;
        };
        let place = HolderPlace::of_address(sample.address);
        let verified = sample.verified_classes();
        for class in held_classes_of_plan(plan, announcement, &verified) {
            if let Some(places) = places_by_class.get_mut(usize::from(class)) {
                places.insert(place);
            }
        }
    }
    let by_class = places_by_class
        .iter()
        .map(|places| u32::try_from(places.len()).unwrap_or(u32::MAX))
        .collect();
    ClassHolders::new(by_class)
}

/// Where a copy is, as far as its loss goes: the peers of one network group, those of one host
/// among them, are taken to be lost together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum HolderPlace {
    Local(SocketAddr),
    Network(NetGroup),
}

impl HolderPlace {
    fn of_address(address: SocketAddr) -> HolderPlace {
        if is_local(address.ip()) {
            HolderPlace::Local(address)
        } else {
            HolderPlace::Network(net_group_of(address.ip()))
        }
    }
}

/// The classes of `plan` a peer that announced `announcement` and served `verified` holds.
fn held_classes_of_plan(
    plan: &PartialArchivePlan,
    announcement: &ArchiveAnnouncement,
    verified: &BTreeSet<u16>,
) -> BTreeSet<u16> {
    let class_count = plan.classes.class_count().get();
    let is_whole_chain = announcement.class_count == 1 && verified.contains(&0);
    if is_whole_chain {
        return (0..class_count).collect();
    }
    let is_same_plan = announcement.class_count == class_count
        && announcement.unit_blocks == plan.unit_size.blocks().get();
    if !is_same_plan {
        return BTreeSet::new();
    }
    verified.clone()
}

/// Why the choice file could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChoiceFileError {
    /// The file exists and could not be read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The file is not a choice file.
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

impl fmt::Display for ChoiceFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChoiceFileError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "archive choice {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            ChoiceFileError::Malformed { path, reason } => {
                write!(formatter, "archive choice {}: {reason}", path.display())
            }
            ChoiceFileError::Unwritable { path, kind } => {
                write!(
                    formatter,
                    "writing archive choice {}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
        }
    }
}

impl std::error::Error for ChoiceFileError {}

/// The extra class `choice_file` names, none without the file.
///
/// # Errors
///
/// [`ChoiceFileError::Unreadable`] or [`ChoiceFileError::Malformed`].
pub fn read_choice(choice_file: &Path) -> Result<Option<ExtraClass>, ChoiceFileError> {
    let text = match read_bounded_text(choice_file, MAX_CHOICE_FILE_BYTES) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ChoiceFileError::Unreadable {
                path: choice_file.to_path_buf(),
                kind: error.kind(),
            });
        }
    };
    parse_choice_text(&text)
        .map(Some)
        .map_err(|reason| ChoiceFileError::Malformed {
            path: choice_file.to_path_buf(),
            reason,
        })
}

/// Writes `extra` to `choice_file`, whole and synced, in place of the earlier choice.
///
/// # Errors
///
/// [`ChoiceFileError::Unwritable`].
pub fn write_choice(choice_file: &Path, extra: ExtraClass) -> Result<(), ChoiceFileError> {
    write_replacing(choice_file, choice_text(extra).as_bytes()).map_err(|error| {
        ChoiceFileError::Unwritable {
            path: choice_file.to_path_buf(),
            kind: error.kind(),
        }
    })
}

/// The text of a choice file naming `extra`.
#[must_use]
pub fn choice_text(extra: ExtraClass) -> String {
    format!(
        "{CHOICE_FILE_HEADER}\n{CLASS_PREFIX}{}\n{SINCE_PREFIX}{}\n",
        extra.class, extra.since_unix_seconds
    )
}

/// Reads a choice file's text: its header, the class, the time, each line ended by a line feed,
/// nothing after.
///
/// # Errors
///
/// What is wrong with the text.
pub fn parse_choice_text(text: &str) -> Result<ExtraClass, &'static str> {
    let Some(body) = text.strip_suffix('\n') else {
        return Err("the text does not end with a line feed");
    };
    let mut lines = body.split('\n');
    if lines.next() != Some(CHOICE_FILE_HEADER) {
        return Err("not an archive choice file (wrong first line)");
    }
    let class = lines
        .next()
        .and_then(|line| line.strip_prefix(CLASS_PREFIX))
        .ok_or("the class's line is missing")?
        .parse::<u16>()
        .map_err(|_| "the class is not a number from 0 to 65535")?;
    let since_unix_seconds = lines
        .next()
        .and_then(|line| line.strip_prefix(SINCE_PREFIX))
        .ok_or("the time's line is missing")?
        .parse::<u64>()
        .map_err(|_| "the time is not a number of seconds")?;
    if lines.next().is_some() {
        return Err("text after the time's line");
    }
    Ok(ExtraClass {
        class,
        since_unix_seconds,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::SocketAddr;
    use std::num::NonZeroU32;

    use bitcoin2050_partial_archives::{
        ArchiveAnnouncement, ArchiveClasses, ChoiceRules, ClassHolders, ExtraClass, ExtraDecision,
        Situation, UnitSize, decide_extra_class,
    };

    use super::{choice_text, count_verified_holders, parse_choice_text};
    use crate::archive::plan::PartialArchivePlan;
    use crate::archive::sampling::{ClassSample, HolderSample};

    fn plan() -> PartialArchivePlan {
        PartialArchivePlan {
            classes: ArchiveClasses::parse("4:1").unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(50).unwrap()),
            budget_bytes: 1 << 30,
        }
    }

    fn sample(class_count: u16, unit_blocks: u32, served: &[(u16, usize, usize)]) -> HolderSample {
        let mut classes = Vec::new();
        for (class, asked, verified) in served {
            classes.push(ClassSample {
                class: *class,
                asked: *asked,
                verified: *verified,
                silent: asked - verified,
                ..ClassSample::default()
            });
        }
        HolderSample {
            address: SocketAddr::from(([127, 0, 0, 1], 1)),
            announcement: Some(ArchiveAnnouncement {
                unit_blocks,
                class_count,
                served_classes: served.iter().map(|(class, _, _)| *class).collect(),
            }),
            classes,
        }
    }

    fn holders(counts: &[u32]) -> ClassHolders {
        ClassHolders::new(counts.to_vec())
    }

    /// What a node whose plan is class 1 decides, looking from class 0 first.
    fn decide(counts: &[u32], extra: Option<ExtraClass>, now_unix_seconds: u64) -> ExtraDecision {
        decide_drawn(counts, extra, now_unix_seconds, 0)
    }

    /// The same, for the node whose number is `drawn`.
    fn decide_drawn(
        counts: &[u32],
        extra: Option<ExtraClass>,
        now_unix_seconds: u64,
        drawn: u64,
    ) -> ExtraDecision {
        let situation = Situation {
            holders: &holders(counts),
            own_classes: &BTreeSet::from([1]),
            not_found: &BTreeSet::new(),
            extra,
            has_room_for_extra: true,
            now_unix_seconds,
            drawn,
        };
        decide_extra_class(&situation, &ChoiceRules::default())
    }

    /// What a node that keeps `plan_class` adopts, looking from `first_looked_at`.
    fn adopted_from(counts: &[u32], plan_class: u16, first_looked_at: u64) -> ExtraDecision {
        let situation = Situation {
            holders: &holders(counts),
            own_classes: &BTreeSet::from([plan_class]),
            not_found: &BTreeSet::new(),
            extra: None,
            has_room_for_extra: true,
            now_unix_seconds: 0,
            drawn: first_looked_at,
        };
        decide_extra_class(&situation, &ChoiceRules::default())
    }

    /// Verified holders of the same plan count for their classes, a full archive for every class; a
    /// class served only in part counts for nothing.
    #[test]
    fn passing_verified_holders_are_counted_per_class() {
        let samples = vec![
            sample(4, 50, &[(1, 4, 4), (3, 4, 3)]),
            HolderSample {
                address: SocketAddr::from(([127, 0, 0, 1], 2)),
                ..sample(1, 2016, &[(0, 4, 4)])
            },
        ];

        let counted = count_verified_holders(&plan(), &samples);

        assert_eq!(counted, holders(&[1, 2, 1, 1]));
    }

    /// A peer that sent a wrong or mutated block counts for no class; another plan counts for none
    /// either.
    #[test]
    fn breaking_a_liar_or_another_plan_counts_for_nothing() {
        let mut liar = sample(4, 50, &[(2, 4, 3)]);
        liar.classes[0].refuted = 1;
        liar.classes[0].silent = 0;
        let other_plan = sample(40, 2016, &[(2, 4, 4)]);

        let counted = count_verified_holders(&plan(), &[liar, other_plan]);

        assert_eq!(counted, holders(&[0, 0, 0, 0]));
    }

    /// One archive named three times is one copy, and so are three archives of one network group;
    /// three in groups apart are three.
    #[test]
    fn breaking_one_archive_named_three_times_is_one_holder() {
        let holder_at = |octets: [u8; 4], port: u16| HolderSample {
            address: SocketAddr::from((octets, port)),
            ..sample(4, 50, &[(2, 4, 4)])
        };
        let named_three_times = vec![holder_at([127, 0, 0, 1], 1); 3];
        let in_one_group = vec![
            holder_at([150, 1, 0, 1], 1),
            holder_at([150, 1, 9, 9], 1),
            holder_at([150, 1, 0, 1], 2),
        ];
        let apart = vec![
            holder_at([150, 1, 0, 1], 1),
            holder_at([150, 2, 0, 1], 1),
            holder_at([150, 3, 0, 1], 1),
        ];

        let holders_of =
            |samples: &[HolderSample]| count_verified_holders(&plan(), samples).holders_of(2);

        assert_eq!(holders_of(&named_three_times), 1);
        assert_eq!(holders_of(&in_one_group), 1);
        assert_eq!(holders_of(&apart), 3);
    }

    /// Every class with three verified holders or more: nothing to adopt, nothing changes.
    #[test]
    fn neutral_no_class_at_risk_changes_nothing() {
        let decision = decide(&[3, 5, 4, 3], None, 0);

        assert_eq!(decision, ExtraDecision::Keep);
    }

    /// Adopted, then kept within the hold and the gap, then switched past both: the hysteresis both
    /// ways.
    #[test]
    fn inverse_the_extra_class_is_adopted_then_switched_only_past_hold_and_gap() {
        let hold_seconds = ChoiceRules::default().minimum_hold_seconds;
        let extra = Some(ExtraClass {
            class: 2,
            since_unix_seconds: 0,
        });

        let adopted = decide(&[5, 5, 0, 4], None, 0);
        // Of those who may leave a class, few do at a time: this node is one of them.
        let drawn = (0..1_000)
            .find(|drawn| {
                decide_drawn(&[0, 5, 3, 4], extra, hold_seconds, *drawn) != ExtraDecision::Keep
            })
            .unwrap();
        let within_hold = decide_drawn(&[0, 5, 3, 4], extra, hold_seconds - 1, drawn);
        let within_gap = decide_drawn(&[1, 5, 3, 4], extra, hold_seconds, drawn);
        let switched = decide_drawn(&[0, 5, 3, 4], extra, hold_seconds, drawn);

        assert_eq!(adopted, ExtraDecision::Adopt { class: 2 });
        assert_eq!(within_hold, ExtraDecision::Keep);
        assert_eq!(within_gap, ExtraDecision::Keep);
        assert_eq!(switched, ExtraDecision::Switch { left: 2, taken: 0 });
    }

    /// The operator added the extra class to the plan. Its place is free for the class nobody
    /// holds, at once: it is no extra class any more, however long it was held.
    #[test]
    fn breaking_an_extra_class_now_in_the_plan_leaves_its_place_to_a_class_nobody_holds() {
        let now_in_the_plan = Some(ExtraClass {
            class: 1,
            since_unix_seconds: 0,
        });

        let decision = decide(&[5, 1, 0, 5], now_in_the_plan, 1);

        assert_eq!(decision, ExtraDecision::Adopt { class: 2 });
    }

    /// A young network, no class held by anyone: twenty nodes that look from twenty classes add
    /// twenty different ones.
    #[test]
    fn breaking_nodes_of_a_young_network_do_not_all_add_the_same_class() {
        const CLASS_COUNT: u16 = 20;
        let nobody_holds_anything = [0; CLASS_COUNT as usize];

        let mut added = BTreeSet::new();
        for first_looked_at in 0..CLASS_COUNT {
            let plan_class = (first_looked_at + 1) % CLASS_COUNT;
            let decision = adopted_from(&nobody_holds_anything, plan_class, first_looked_at.into());
            assert_eq!(
                decision,
                ExtraDecision::Adopt {
                    class: first_looked_at
                }
            );
            added.insert(first_looked_at);
        }

        assert_eq!(added.len(), usize::from(CLASS_COUNT));
    }

    /// Where a node looks from settles ties only: the one rarest class is taken from everywhere, a
    /// class already kept is passed over, and a start past the last class goes round.
    #[test]
    fn neutral_where_a_node_looks_from_only_settles_ties() {
        for first_looked_at in 0..8 {
            assert_eq!(
                adopted_from(&[2, 0, 1, 2], 1, first_looked_at),
                ExtraDecision::Adopt { class: 2 }
            );
        }
        assert_eq!(
            adopted_from(&[0; 4], 3, 3),
            ExtraDecision::Adopt { class: 0 }
        );
        assert_eq!(adopted_from(&[], 1, 3), ExtraDecision::Keep);
    }

    /// The choice file reads back to what was written, and refuses what is not one.
    #[test]
    fn derived_the_choice_text_reads_back_and_refuses_damage() {
        let extra = ExtraClass {
            class: 17,
            since_unix_seconds: 1_797_740_603,
        };

        let text = choice_text(extra);

        assert_eq!(parse_choice_text(&text), Ok(extra));
        assert_eq!(
            parse_choice_text(&format!("{text}more\n")),
            Err("text after the time's line")
        );
        assert_eq!(
            parse_choice_text("bitcoin2050 archive choice 1\nclass=x\nsince=1\n"),
            Err("the class is not a number from 0 to 65535")
        );
    }
}
