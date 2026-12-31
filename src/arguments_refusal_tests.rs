//! Every line the node refuses to start with, and what it answers.

use super::*;

const BLOCK_HASH: &str = "00000000d02da501a6f3572e81bed75111a4902398a526ee3e1689498e0fe7b6";
const NOT_A_NUMBER: &str = "invalid digit found in string";
const NOT_AN_ADDRESS: &str = "invalid socket address syntax";

/// A line of `chain` with `more`, the words of its options separated by spaces.
fn read(chain: &str, more: &str) -> Result<NodeArguments, ArgumentError> {
    let line = format!("--chain {chain} --state-file /tmp/state.bin {more}");
    let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
    parse_arguments(&words)
}

/// Checks that each regtest line is refused with its message.
fn check_refusals(cases: &[(&str, String)]) {
    for (more, message) in cases {
        let refusal = read("regtest", more).unwrap_err();
        assert_eq!(refusal.to_string(), *message, "{more}");
    }
}

/// A word that is no option, an option without its value, given twice, or missing.
#[test]
fn breaking_a_line_that_does_not_read_says_which_word() {
    check_refusals(&[
        ("--color 1", "unknown option `--color`".to_owned()),
        ("--port", "--port needs a value".to_owned()),
        ("--port 1 --port 2", "--port is given twice".to_owned()),
    ]);
    assert_eq!(
        parse_arguments(&[]).unwrap_err().to_string(),
        "--chain is required"
    );
    let unknown_chain = read("moon", "").unwrap_err().to_string();
    assert!(
        unknown_chain.starts_with("--chain `moon`: "),
        "{unknown_chain}"
    );
}

/// A value that is no number, no address, or not one of the words the option takes.
#[test]
fn breaking_a_value_of_the_wrong_kind_says_why() {
    check_refusals(&[
        (
            "--peer the/moon",
            format!("--peer `the/moon`: {NOT_AN_ADDRESS}"),
        ),
        (
            "--max-connections many",
            format!("--max-connections `many`: {NOT_A_NUMBER}"),
        ),
        ("--prune all", format!("--prune `all`: {NOT_A_NUMBER}")),
        (
            "--follow-minutes long",
            format!("--follow-minutes `long`: {NOT_A_NUMBER}"),
        ),
        (
            "--follow-minutes 18446744073709551615",
            "--follow-minutes `18446744073709551615`: too many minutes".to_owned(),
        ),
        (
            "--follow-minutes 5 --state-write-minutes often",
            format!("--state-write-minutes `often`: {NOT_A_NUMBER}"),
        ),
        (
            "--state-write-minutes 5",
            "--state-write-minutes `5`: goes with --follow-minutes only".to_owned(),
        ),
        (
            "--utxo-state cloud",
            "--utxo-state `cloud`: is `memory` or `disk`".to_owned(),
        ),
        (
            "--block-encoding zip",
            "--block-encoding `zip`: is `compact` or `raw`".to_owned(),
        ),
        ("--fastprune yes", "--fastprune `yes`: is 0 or 1".to_owned()),
    ]);
}

/// The listening options, read by a module of their own, are named as they are on the line.
#[test]
fn breaking_each_listening_option_is_named_as_written() {
    for (more, start) in [
        ("--listen maybe", "--listen `maybe`: "),
        ("--listen 1 --bind moon", "--bind `moon`: "),
        ("--listen 1 --port moon", "--port `moon`: "),
        ("--listen 1 --externalip moon:x", "--externalip `moon:x`: "),
        ("--listen 1 --discover maybe", "--discover `maybe`: "),
        (
            "--listen 1 --advertise-address maybe",
            "--advertise-address `maybe`: ",
        ),
    ] {
        let refusal = read("regtest", more).unwrap_err().to_string();
        assert!(refusal.starts_with(start), "{more}: {refusal}");
    }
}

/// A number that no port has is refused in the words of every other option that takes a port.
#[test]
fn derived_a_port_out_of_range_is_refused_as_for_the_other_options() {
    for number in ["0", "65536"] {
        let line = format!("--listen 1 --port {number}");
        let refusal = read("regtest", &line).unwrap_err().to_string();
        assert_eq!(
            refusal,
            format!("Invalid port specified in -port: '{number}'")
        );
    }
}

/// `SwiftSync` needs its hints and a server, each of its values read.
#[test]
fn breaking_a_swiftsync_option_alone_or_wrong_is_refused() {
    let complete = "--swiftsync-hints /tmp/hints --swiftsync-server 127.0.0.1:8333";
    let wrong_window = format!("{complete} --swiftsync-own-records few");
    check_refusals(&[
        (
            "--swiftsync-own-records 10",
            "--swiftsync-own-records `10`: needs --swiftsync-hints".to_owned(),
        ),
        (
            "--swiftsync-hints /tmp/hints --swiftsync-server moon",
            format!("--swiftsync-server `moon`: {NOT_AN_ADDRESS}"),
        ),
        (
            wrong_window.as_str(),
            format!("--swiftsync-own-records `few`: {NOT_A_NUMBER}"),
        ),
    ]);
    assert!(read("regtest", complete).is_ok());
}

/// A partial archive needs pruning and its classes, each of its values read.
#[test]
fn breaking_an_archive_option_alone_or_wrong_is_refused() {
    let partial = "--prune 1 --archive-classes 4:0";
    let with = |option: &str| format!("{partial} {option}");
    let wrong_values = [
        ("--archive-budget much", NOT_A_NUMBER),
        ("--archive-budget 18446744073709551615", "too large"),
        ("--archive-unit-blocks many", NOT_A_NUMBER),
        ("--archive-peer moon", NOT_AN_ADDRESS),
        ("--archive-source moon", NOT_AN_ADDRESS),
        ("--archive-round-seconds soon", NOT_A_NUMBER),
        ("--archive-round-blocks some", NOT_A_NUMBER),
    ];

    assert!(read("regtest", partial).is_ok());
    for (option, reason) in wrong_values {
        let refusal = read("regtest", &with(option)).unwrap_err().to_string();
        let (flag, value) = option.split_once(' ').unwrap();
        assert_eq!(refusal, format!("{flag} `{value}`: {reason}"));
    }
    check_refusals(&[
        (
            "--archive-unit-blocks 10",
            "--archive-unit-blocks `10`: needs --archive-classes".to_owned(),
        ),
        (
            "--archive-peer 127.0.0.1:1",
            "--archive-peer `127.0.0.1:1`: needs --archive-classes".to_owned(),
        ),
        (
            "--prune 1 --archive-classes many:seed",
            format!("--archive-classes `many:seed`: {NOT_A_NUMBER}"),
        ),
    ]);
    let on_the_main_chain = read("main", &with("--archive-unit-blocks 10")).unwrap_err();
    assert_eq!(
        on_the_main_chain.to_string(),
        "--archive-unit-blocks `10`: regtest only"
    );
}

/// The three fields of the test anchor, each wrong in its turn.
#[test]
fn breaking_a_test_anchor_with_one_wrong_field_is_refused() {
    let set_hash = "1".repeat(64);
    let read_anchor = |anchor: &str| {
        let more =
            format!("--utxo-state disk --snapshot /tmp/s --regtest-snapshot-anchor {anchor}");
        read("regtest", &more)
    };

    assert!(read_anchor(&format!("7:{BLOCK_HASH}:{set_hash}")).is_ok());
    for anchor in [
        format!("x:{BLOCK_HASH}:{set_hash}"),
        format!("7:x:{set_hash}"),
        format!("7:{BLOCK_HASH}:x"),
        format!("7:{BLOCK_HASH}:{set_hash}:8"),
    ] {
        assert_eq!(
            read_anchor(&anchor).unwrap_err().to_string(),
            format!(
                "--regtest-snapshot-anchor `{anchor}`: is <height>:<base block hash>:<hash_serialized_3>"
            )
        );
    }
}

/// The archive's rhythm, when given, is the one kept.
#[test]
fn passing_the_archives_peers_and_rhythm_are_read() {
    let archive_line = "--prune 1 --archive-classes 4:0 --archive-peer 127.0.0.1:1 \
                        --archive-source 127.0.0.1:2 --archive-round-seconds 9 \
                        --archive-round-blocks 3";

    let network = read("regtest", archive_line).unwrap().archive_network;

    assert_eq!(network.peers, [SocketAddr::from(([127, 0, 0, 1], 1))]);
    assert_eq!(network.sources, [SocketAddr::from(([127, 0, 0, 1], 2))]);
    assert_eq!(network.round_interval, Duration::from_secs(9));
    assert_eq!(network.blocks_per_round, 3);
}
