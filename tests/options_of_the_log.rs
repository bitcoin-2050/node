//! `-loglevel` and `-loglevelalways`: which lines of a category are written, and how each starts.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::{Daemon, Network, fresh_directory, refusal_to_start};
use serde_json::json;

const ALONE: &str = "-connect=0";
/// What the log says of the answer to each call, at the debug level.
const AN_ANSWER: &str = "[http] HTTPResponse (status code: 200";

fn log_after_a_call(name: &str, options: &[&str]) -> String {
    // Without the lines of the calls themselves: the log is else read once one of them is there, and a level may leave them out.
    let given = [&[ALONE, "-debug=http", "-debugexclude=rpc"], options].concat();
    let mut node = Daemon::start_with(name, &given);
    node.expect("uptime", &json!([]));
    node.log()
}

#[test]
fn passing_the_debug_lines_of_a_category_are_left_out_at_the_level_info() {
    let log = log_after_a_call("log-level", &["-loglevel=info"]);
    assert!(!log.contains(AN_ANSWER), "{log}");
}

/// The level of a category counts before that of all of them, wherever it is given.
#[test]
fn inverse_a_category_keeps_its_debug_lines_when_the_others_lose_theirs() {
    let options = ["-loglevel=http:debug", "-loglevel=info"];
    let log = log_after_a_call("log-level-apart", &options);
    assert!(log.contains(AN_ANSWER), "{log}");
}

#[test]
fn neutral_the_debug_lines_are_written_without_a_level() {
    let log = log_after_a_call("log-level-usual", &[]);
    assert!(log.contains(AN_ANSWER), "{log}");
}

#[test]
fn derived_every_line_names_its_category_and_its_level_when_asked() {
    let log = log_after_a_call("log-level-named", &["-loglevelalways"]);

    assert!(
        log.contains("[http:debug] HTTPResponse (status code: 200"),
        "{log}"
    );
    let has_a_level = |line: &&str| line.contains(":info] ") || line.contains(":debug] ");
    let without = log.lines().filter(|line| !has_a_level(line));
    let without: Vec<_> = without
        .filter(|line| !line.contains(":warning] "))
        .collect();
    assert_eq!(without, Vec::<&str>::new());
}

#[test]
fn breaking_a_level_that_does_not_exist_is_refused() {
    let cases = [
        (
            "-loglevel=abc",
            "Unsupported global logging level -loglevel=abc. Valid values: info, debug, trace.",
        ),
        (
            "-loglevel=net:abc",
            "Unsupported category-specific logging level -loglevel=net:abc.",
        ),
        (
            "-nologlevel",
            "Negating of -loglevel is meaningless and therefore forbidden",
        ),
    ];
    for (option, reason) in cases {
        let directory = fresh_directory("log-no-level");
        let refusal = refusal_to_start(Network::Regtest, &directory, &[ALONE, option]);
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(refusal.contains(reason), "{option}: {refusal}");
    }
}
