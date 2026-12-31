//! The archive's options: `--archive-classes`, `--archive-budget` and `--archive-unit-blocks` on
//! the binary's command line, and their command names in the settings (`-archiveclasses`,
//! `-archivebudget`, `-archiveunitblocks`).

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeSet;
use std::num::{NonZeroU16, NonZeroU32};

use bitcoin2050::archive::negotiated::feature_message_of;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::arguments::{
    ArchiveArguments, ArgumentError, DEFAULT_ARCHIVE_BUDGET_MEBIBYTES, OptionName, parse_arguments,
};
use bitcoin2050::interface_options::split_interface_arguments;
use bitcoin2050::settings::data_directory::Platform;
use bitcoin2050::settings::{SettingsSources, read_settings};
use bitcoin2050_partial_archives::{
    ArchiveAnnouncement, ArchiveClasses, MAX_CLASS_COUNT, UnitSize,
};

/// Bytes in a mebibyte.
const MEBIBYTE_BYTES: u64 = 1024 * 1024;

fn words(text: &[&str]) -> Vec<String> {
    text.iter().map(|word| (*word).to_owned()).collect()
}

fn line(chain: &str, extra: &[&str]) -> Vec<String> {
    let mut line = words(&["--chain", chain, "--state-file", "/data/utxo-set.bin"]);
    line.extend(words(extra));
    line
}

fn archive_of(chain: &str, extra: &[&str]) -> Result<ArchiveArguments, ArgumentError> {
    parse_arguments(&line(chain, extra)).map(|arguments| arguments.archive)
}

/// A pruned node with classes and a budget: a partial archive of those classes, in standard units,
/// the budget in bytes.
#[test]
fn passing_classes_and_a_budget_make_a_partial_archive() {
    let archive = archive_of(
        "main",
        &[
            "--prune",
            "550",
            "--archive-classes",
            "40:3",
            "--archive-budget",
            "19073",
        ],
    )
    .unwrap();

    let expected = PartialArchivePlan {
        classes: ArchiveClasses::new(40.try_into().unwrap(), BTreeSet::from([3])).unwrap(),
        unit_size: UnitSize::STANDARD,
        budget_bytes: 19_073 * MEBIBYTE_BYTES,
    };
    assert_eq!(archive, ArchiveArguments::Partial(expected));
}

/// Classes without pruning, a budget or a unit without classes, a unit off regtest: each refused
/// with its reason.
#[test]
fn breaking_archive_options_out_of_place_are_refused_with_their_reason() {
    let without_prune = archive_of("main", &["--archive-classes", "40:3"]).unwrap_err();
    let budget_alone =
        archive_of("main", &["--prune", "550", "--archive-budget", "100"]).unwrap_err();
    let unit_on_main = archive_of(
        "main",
        &[
            "--prune",
            "550",
            "--archive-classes",
            "4:1",
            "--archive-unit-blocks",
            "10",
        ],
    )
    .unwrap_err();
    let bad_class =
        archive_of("main", &["--prune", "550", "--archive-classes", "4:4"]).unwrap_err();

    assert_eq!(
        without_prune,
        ArgumentError::InvalidValue {
            option: OptionName::ArchiveClasses,
            value: "40:3".to_owned(),
            reason: "needs --prune: without pruning, every block is kept already".to_owned(),
        }
    );
    assert_eq!(
        budget_alone,
        ArgumentError::InvalidValue {
            option: OptionName::ArchiveBudget,
            value: "100".to_owned(),
            reason: "needs --archive-classes".to_owned(),
        }
    );
    assert_eq!(
        unit_on_main,
        ArgumentError::InvalidValue {
            option: OptionName::ArchiveUnitBlocks,
            value: "10".to_owned(),
            reason: "regtest only".to_owned(),
        }
    );
    assert_eq!(
        bad_class,
        ArgumentError::InvalidValue {
            option: OptionName::ArchiveClasses,
            value: "4:4".to_owned(),
            reason: "archive class 4 is not below the class count 4".to_owned(),
        }
    );
}

/// More classes than an announcement holds are refused at the start, whether the class is named or
/// drawn from the seed. The node kept such an archive and told no peer.
#[test]
fn breaking_more_classes_than_an_announcement_holds_are_refused() {
    for text in ["4041:3", "65535:3", "4041:seed", "65535:seed"] {
        let refused =
            archive_of("main", &["--prune", "550", "--archive-classes", text]).unwrap_err();

        let class_count = text.split(':').next().unwrap();
        assert_eq!(
            refused,
            ArgumentError::InvalidValue {
                option: OptionName::ArchiveClasses,
                value: text.to_owned(),
                reason: format!(
                    "archive classes: {class_count} classes, {MAX_CLASS_COUNT} at most"
                ),
            }
        );
    }
}

/// The largest count is taken, named or drawn, and its announcement makes a message.
#[test]
fn inverse_the_largest_class_count_is_kept_and_announced() {
    let largest = NonZeroU16::new(MAX_CLASS_COUNT).unwrap();
    let named = archive_of("main", &["--prune", "550", "--archive-classes", "4040:3"]).unwrap();
    let drawn = archive_of(
        "main",
        &["--prune", "550", "--archive-classes", "4040:seed"],
    )
    .unwrap();

    let ArchiveArguments::Partial(plan) = named else {
        panic!("not a partial archive: {named:?}");
    };
    let ArchiveArguments::PartialFromSeed { class_count, .. } = drawn else {
        panic!("not drawn from the seed: {drawn:?}");
    };
    let announcement = ArchiveAnnouncement {
        unit_blocks: plan.unit_size.blocks().get(),
        class_count: plan.classes.class_count().get(),
        served_classes: plan.classes.kept().clone(),
    };
    assert_eq!(plan.classes.class_count(), largest);
    assert_eq!(class_count, largest);
    assert!(feature_message_of(&announcement).is_some());
}

/// The crate alone reads the classes, for the node too: digits and nothing else.
#[test]
fn derived_the_node_reads_classes_as_the_crate_does() {
    let refused =
        archive_of("main", &["--prune", "550", "--archive-classes", "40:+3"]).unwrap_err();

    assert_eq!(
        refused,
        ArgumentError::InvalidValue {
            option: OptionName::ArchiveClasses,
            value: "40:+3".to_owned(),
            reason: ArchiveClasses::parse("40:+3").unwrap_err().to_string(),
        }
    );
}

/// Without archive options, nothing changes: a pruned node keeps no archive, a node that does not
/// prune keeps every block.
#[test]
fn neutral_without_archive_options_the_archive_follows_pruning() {
    assert_eq!(
        archive_of("main", &["--prune", "550"]).unwrap(),
        ArchiveArguments::NoArchive
    );
    assert_eq!(archive_of("main", &[]).unwrap(), ArchiveArguments::Full);
    assert_eq!(
        archive_of("main", &["--prune", "0"]).unwrap(),
        ArchiveArguments::Full
    );
}

/// The syntax in the settings gives the same archive as the binary's own words; the default budget
/// is 50 GB.
#[test]
fn inverse_the_settings_syntax_gives_the_same_archive() {
    let home =
        test_folders::own_folder().join(format!("node-archive-arguments-{}", std::process::id()));
    // A directory left by an earlier run of the same process number is stale.
    let _stale = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let command_line = words(&[
        &format!("-datadir={}", home.display()),
        "-regtest",
        "-prune=550",
        "-archiveclasses=4:1,3",
        "-archiveunitblocks=10",
    ]);

    let settings = read_settings(&SettingsSources {
        command_line: &command_line,
        home_directory: Some(&home),
        platform: Platform::MacOs,
    })
    .unwrap();
    let (_interfaces, node_words) = split_interface_arguments(&settings.words).unwrap();
    let archive = parse_arguments(&node_words).unwrap().archive;

    let expected = PartialArchivePlan {
        classes: ArchiveClasses::parse("4:1,3").unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(10).unwrap()),
        budget_bytes: DEFAULT_ARCHIVE_BUDGET_MEBIBYTES * MEBIBYTE_BYTES,
    };
    assert_eq!(archive, ArchiveArguments::Partial(expected));
    let _left_behind = std::fs::remove_dir_all(&home);
}

/// The default budget is 50 GB, written in mebibytes.
#[test]
fn derived_the_default_budget_is_fifty_gigabytes() {
    let fifty_gigabytes = 50_000_000_000_u64;

    let budget_bytes = DEFAULT_ARCHIVE_BUDGET_MEBIBYTES * MEBIBYTE_BYTES;

    assert!(budget_bytes <= fifty_gigabytes);
    assert!(fifty_gigabytes - budget_bytes < MEBIBYTE_BYTES);
}

/// The keeper's peers and full archives, and a class drawn from the seed: read as given.
#[test]
fn passing_the_keepers_peers_and_a_seed_class_are_read() {
    let arguments = parse_arguments(&line(
        "regtest",
        &[
            "--prune",
            "550",
            "--archive-classes",
            "40:seed",
            "--archive-peer",
            "127.0.0.1:39446",
            "--archive-peer",
            "127.0.0.1:39448",
            "--archive-source",
            "127.0.0.1:39444",
            "--archive-round-seconds",
            "5",
        ],
    ))
    .unwrap();

    assert_eq!(
        arguments.archive,
        ArchiveArguments::PartialFromSeed {
            class_count: 40.try_into().unwrap(),
            unit_size: UnitSize::STANDARD,
            budget_bytes: DEFAULT_ARCHIVE_BUDGET_MEBIBYTES * MEBIBYTE_BYTES,
        }
    );
    assert_eq!(arguments.archive_network.peers.len(), 2);
    assert_eq!(
        arguments.archive_network.sources,
        vec!["127.0.0.1:39444".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert_eq!(
        arguments.archive_network.round_interval,
        std::time::Duration::from_secs(5)
    );
}

/// Keeper peers without a partial archive: refused with the reason.
#[test]
fn breaking_keeper_peers_without_a_partial_archive_are_refused() {
    let refused =
        archive_of("main", &["--prune", "550", "--archive-peer", "127.0.0.1:1"]).unwrap_err();

    assert_eq!(
        refused,
        ArgumentError::InvalidValue {
            option: OptionName::ArchivePeer,
            value: "127.0.0.1:1".to_owned(),
            reason: "needs --archive-classes".to_owned(),
        }
    );
}
