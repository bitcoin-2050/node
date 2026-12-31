//! A `bitcoin.conf` made for another node, whose values are not written as this one asks: the node starts, takes them with
//! the same meaning, and says what it understood.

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
use serde_json::{Value, json};

/// Started on a file whose section of regtest holds `lines`.
fn start_on(name: &str, lines: &str) -> Daemon {
    let directory = fresh_directory(name);
    let file = format!("[regtest]\nconnect=0\n{lines}\n");
    std::fs::write(directory.join("bitcoin.conf"), file).unwrap();
    Daemon::start_in(&directory, &[])
}

/// What the program wrote on the screen of whoever started it.
fn screen_of(daemon: &Daemon) -> String {
    std::fs::read_to_string(daemon.directory.join("errors.txt")).unwrap()
}

fn call(daemon: &mut Daemon, method: &str) -> Value {
    daemon.expect(method, &json!([]))
}

#[test]
fn passing_a_number_counts_by_its_first_digits() {
    let lines = "maxmempool=50MB\ndatacarriersize=1.5\nlimitclustercount=+20";
    let mut daemon = start_on("loose-numbers", lines);

    let mempool = call(&mut daemon, "getmempoolinfo");

    assert_eq!(mempool["maxmempool"], 50_000_000);
    assert_eq!(mempool["maxdatacarriersize"], 1);
    assert_eq!(mempool["limitclustercount"], 20);
}

#[test]
fn inverse_a_switch_is_on_with_any_number_but_zero() {
    let mut daemon = start_on("loose-switches", "txindex=2\npermitbaremultisig=00");

    let indexes = call(&mut daemon, "getindexinfo");
    let mempool = call(&mut daemon, "getmempoolinfo");

    assert!(indexes["txindex"].is_object(), "{indexes}");
    assert_eq!(mempool["permitbaremultisig"], false);
}

/// `true` starts with no number: here as elsewhere, it is 0. Whoever wrote it reads so where the program was started, and in
/// the log.
#[test]
fn breaking_a_value_that_does_the_reverse_of_what_it_says_is_told() {
    let lines = "permitbaremultisig=true\nmaxmempool=50MB\ntxindex=no";
    let mut daemon = start_on("loose-told", lines);

    let mempool = call(&mut daemon, "getmempoolinfo");

    assert_eq!(mempool["permitbaremultisig"], false);
    let told = [
        "permitbaremultisig=true means 0 here: write permitbaremultisig=1 to turn it on, permitbaremultisig=0 to turn it off",
        "maxmempool=50MB means 50 here: write a whole number",
    ];
    let screen = screen_of(&daemon);
    let log = daemon.log();
    for sentence in told {
        assert!(screen.contains(&format!("Warning: {sentence}")), "{screen}");
        assert!(log.contains(sentence), "{log}");
    }
    assert_eq!(screen.matches(" here").count(), told.len(), "{screen}");
}

#[test]
fn neutral_values_written_as_asked_are_told_nothing_of() {
    let daemon = start_on("strict-values", "permitbaremultisig=1\nmaxmempool=50");

    assert_eq!(screen_of(&daemon), "");
}

/// `rpcwhitelistdefault=true` would be 0, and leave every command to the users without a list: the node does not start, and
/// says what to write.
#[test]
fn breaking_a_protection_written_as_a_word_stops_the_start() {
    let directory = fresh_directory("loose-protection");
    let lines = "rpcwhitelist=clerk:getblockcount\nrpcwhitelistdefault=true";
    let file = format!("[regtest]\nconnect=0\n{lines}\n");
    std::fs::write(directory.join("bitcoin.conf"), file).unwrap();

    let said = refusal_to_start(Network::Regtest, &directory, &[]);

    std::fs::remove_dir_all(&directory).unwrap();
    let expected = "Error: rpcwhitelistdefault=true means 0 here, and this option is there to protect you: write rpcwhitelistdefault=1 to turn it on, rpcwhitelistdefault=0 to turn it off";
    assert!(said.contains(expected), "{said}");
}

/// A number past what the option takes is told in the log alone: it does what was meant, as far as it can.
#[test]
fn neutral_a_number_out_of_range_is_told_in_the_log_alone() {
    let daemon = start_on("number-out-of-range", "rpcworkqueue=0");

    assert_eq!(screen_of(&daemon), "");
    assert!(daemon.log().contains("rpcworkqueue=0 means 1 here"));
}

/// Of a value given twice, only the one that counts is told of.
#[test]
fn derived_a_value_that_does_not_count_is_told_nothing_of() {
    let daemon = start_on("loose-and-replaced", "maxmempool=50\nmaxmempool=lots");

    assert_eq!(screen_of(&daemon), "");
}

/// An empty line for a node to add adds none, and the log says it is left aside.
#[test]
fn neutral_an_empty_node_to_add_is_left_aside() {
    let mut daemon = start_on("empty-addnode", "addnode=\naddnode=some.node.invalid");

    let added = call(&mut daemon, "getaddednodeinfo");

    assert_eq!(added.as_array().unwrap().len(), 1, "{added}");
    assert_eq!(added[0]["addednode"], "some.node.invalid");
    assert!(daemon.log().contains("Ignoring empty -addnode value"));
}

#[test]
fn neutral_the_mark_of_a_topic_that_is_not_published_does_not_stop_the_node() {
    let daemon = start_on("orphan-mark", "zmqpubrawblockhwm=10");

    let told = "-zmqpubrawblockhwm changes nothing without -zmqpubrawblock";
    assert!(daemon.log().contains(told));
}
