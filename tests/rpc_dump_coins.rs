//! `dumptxoutset`: the coins of today and those of an earlier block, written by the node itself, and
//! loaded by another.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(100);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const MISC_ERROR: i64 = -1;
const TYPE_ERROR: i64 = -3;
const INVALID_ADDRESS_OR_KEY: i64 = -5;
const INVALID_PARAMETER: i64 = -8;

/// What the node says of its coins at one of its blocks.
struct Then {
    height: Value,
    block_hash: Value,
    set_hash: Value,
    coin_count: Value,
}

fn state_of(daemon: &mut Daemon) -> Then {
    let info = daemon.expect("gettxoutsetinfo", &json!(["hash_serialized_3"]));
    Then {
        height: info["height"].clone(),
        block_hash: info["bestblock"].clone(),
        set_hash: info["hash_serialized_3"].clone(),
        coin_count: info["txouts"].clone(),
    }
}

/// A node whose last blocks spend coins, make some, and spend what they make; and its coins after each
/// of those blocks.
fn node_with_payments(name: &str, options: &[&str]) -> (Daemon, Vec<Then>) {
    let mut daemon = Daemon::start_with(name, options);
    daemon.expect("createwallet", &json!(["miner"]));
    let own_address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([110, own_address]));
    let mut states = vec![state_of(&mut daemon)];
    for amount in 1..=6 {
        // The second payment of a block spends the change of the first.
        for _ in 0..2 {
            daemon.expect("sendtoaddress", &json!([FOREIGN_ADDRESS, amount]));
        }
        daemon.expect("generatetoaddress", &json!([1, own_address]));
        states.push(state_of(&mut daemon));
    }
    (daemon, states)
}

fn assert_tells(answer: &Value, then: &Then) {
    assert_eq!(answer["base_height"], then.height);
    assert_eq!(answer["base_hash"], then.block_hash);
    assert_eq!(answer["txoutset_hash"], then.set_hash);
    assert_eq!(answer["coins_written"], then.coin_count);
}

const ALONE: [&str; 2] = ["-connect=0", "-fallbackfee=0.0002"];

#[test]
fn passing_the_coins_of_each_earlier_block_are_written() {
    let (mut daemon, states) = node_with_payments("dump-earlier", &ALONE);
    let last = states.last().unwrap();

    let latest = daemon.expect("dumptxoutset", &json!(["latest.dat", "latest"]));

    assert_tells(&latest, last);
    let transactions = daemon.expect("getchaintxstats", &json!([]))["txcount"].clone();
    assert_eq!(latest["nchaintx"], transactions);
    let written = daemon.directory.join("regtest").join("latest.dat");
    assert_eq!(latest["path"], json!(written.display().to_string()));
    for (position, then) in states.iter().enumerate() {
        let by_hash = position % 2 == 0;
        let block = if by_hash {
            &then.block_hash
        } else {
            &then.height
        };
        let params = json!([format!("{position}.dat"), "rollback", {"rollback": block}]);
        assert_tells(&daemon.expect("dumptxoutset", &params), then);
    }
    assert_eq!(state_of(&mut daemon).set_hash, last.set_hash);
}

/// A state on disk, as the real network has it, is written as one in memory is.
#[test]
fn derived_a_state_on_disk_gives_the_same_coins() {
    let options = [ALONE[0], ALONE[1], "-utxo-state=disk"];
    let (mut daemon, states) = node_with_payments("dump-disk", &options);

    for (position, then) in states.iter().enumerate() {
        let params = json!([format!("{position}.dat"), "rollback", {"rollback": then.height}]);
        assert_tells(&daemon.expect("dumptxoutset", &params), then);
    }
}

fn unfinished_files_of(folder: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(folder).unwrap();
    entries
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains(".dat."))
        .collect()
}

#[test]
fn breaking_what_cannot_be_written_is_refused_and_leaves_no_file() {
    let (mut daemon, _) = node_with_payments("dump-refusals", &ALONE);
    let folder = daemon.directory.join("regtest");
    std::fs::write(folder.join("taken.dat"), "mine").unwrap();
    let taken = folder.join("taken.dat").display().to_string();
    let nowhere = folder.join("no/where.dat").display().to_string();
    let refused = [
        (
            json!(["a.dat"]),
            INVALID_PARAMETER,
            "Invalid snapshot type \"\" specified. Please specify \"rollback\" or \"latest\""
                .to_owned(),
        ),
        (
            json!(["a.dat", "moon"]),
            INVALID_PARAMETER,
            "Invalid snapshot type \"moon\" specified. Please specify \"rollback\" or \"latest\""
                .to_owned(),
        ),
        (
            json!(["a.dat", "latest", {"rollback": 5}]),
            INVALID_PARAMETER,
            "Invalid snapshot type \"latest\" specified with rollback option".to_owned(),
        ),
        (
            json!(["a.dat", "rollback", {"rollback": 5000}]),
            INVALID_PARAMETER,
            "Target block height 5000 after current tip 116".to_owned(),
        ),
        (
            json!(["a.dat", "rollback", {"rollback": "11".repeat(32)}]),
            INVALID_ADDRESS_OR_KEY,
            "Block not found".to_owned(),
        ),
        (
            json!(["a.dat", "rollback", {"rollback": 100, "in_memory": 1}]),
            TYPE_ERROR,
            "JSON value of type number is not of expected type bool".to_owned(),
        ),
        (
            json!(["taken.dat", "latest"]),
            INVALID_PARAMETER,
            format!(
                "{taken} already exists. If you are sure this is what you want, move it out of the way first"
            ),
        ),
        (
            json!([nowhere, "latest"]),
            INVALID_PARAMETER,
            format!("Couldn't open file {nowhere}.incomplete for writing."),
        ),
    ];

    for (params, code, message) in refused {
        daemon.assert_refused("dumptxoutset", &params, code, &message);
    }
    assert_eq!(std::fs::read(folder.join("taken.dat")).unwrap(), b"mine");
    assert_eq!(unfinished_files_of(&folder), Vec::<PathBuf>::new());
}

/// The option is there, though it names no block.
#[test]
fn breaking_a_null_rollback_beside_the_last_block_is_refused() {
    let (mut daemon, _) = node_with_payments("dump-null-rollback", &ALONE);
    daemon.assert_refused(
        "dumptxoutset",
        &json!(["a.dat", "latest", {"rollback": null}]),
        INVALID_PARAMETER,
        "Invalid snapshot type \"latest\" specified with rollback option",
    );
}

/// The option says how blocks are undone, and nobody else reads it: the coins of the last block are written whatever it holds.
#[test]
fn neutral_an_option_of_no_use_for_the_last_block_is_not_read() {
    let (mut daemon, _) = node_with_payments("dump-option-of-no-use", &ALONE);
    let plain = daemon.expect("dumptxoutset", &json!(["plain.dat", "latest"]));
    let unread = [
        json!({"in_memory": 1}),
        json!({"in_memory": "yes"}),
        json!({"moon": 1}),
    ];

    for (number, options) in unread.into_iter().enumerate() {
        let name = format!("{number}.dat");
        let written = daemon.expect("dumptxoutset", &json!([name, "latest", options]));
        assert_eq!(written["txoutset_hash"], plain["txoutset_hash"]);
    }
}

/// Blocks pruned cannot be undone: the node says so, and nothing is written.
#[test]
fn breaking_a_block_before_those_kept_is_refused() {
    let options = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut daemon = Daemon::start_with("dump-pruned", &options);
    daemon.expect("generatetoaddress", &json!([600, FOREIGN_ADDRESS]));
    daemon.expect("pruneblockchain", &json!([500]));

    daemon.assert_refused(
        "dumptxoutset",
        &json!(["a.dat", "rollback", {"rollback": 5}]),
        MISC_ERROR,
        "Could not roll back to requested height since necessary block data is already pruned.",
    );

    assert!(!daemon.directory.join("regtest/a.dat").exists());
    assert!(!daemon.directory.join("regtest/a.dat.incomplete").exists());
}

/// A node that knows what to expect starts from the file, and has the coins of the first.
#[test]
fn inverse_another_node_starts_from_the_file() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let options = [
        "-connect=0",
        "-listen=1",
        "-fallbackfee=0.0002",
        bind.as_str(),
    ];
    let (mut first, states) = node_with_payments("dump-first", &options);
    let base = &states[2];
    let params = json!(["base.dat", "rollback", {"rollback": base.height}]);
    let written = first.expect("dumptxoutset", &params);

    let snapshot = format!("-snapshot={}", written["path"].as_str().unwrap());
    let anchor = format!(
        "-regtest-snapshot-anchor={}:{}:{}",
        base.height,
        base.block_hash.as_str().unwrap(),
        base.set_hash.as_str().unwrap()
    );
    let peer = format!("-connect=127.0.0.1:{port}");
    let mut second = Daemon::start_with(
        "dump-second",
        &["-utxo-state=disk", &peer, &snapshot, &anchor],
    );

    let started = Instant::now();
    let last = states.last().unwrap();
    while second.expect("getbestblockhash", &json!([])) != last.block_hash {
        assert!(started.elapsed() < WITHIN, "the second node never arrives");
        thread::sleep(POLL);
    }
    assert_eq!(state_of(&mut second).set_hash, last.set_hash);
}

/// However the changes are kept meanwhile.
#[test]
fn neutral_a_file_written_twice_is_the_same_file() {
    let (mut daemon, states) = node_with_payments("dump-twice", &ALONE);
    let block = &states[1].height;

    for (name, is_in_memory) in [("one.dat", false), ("two.dat", true)] {
        let options = json!({"rollback": block, "in_memory": is_in_memory});
        daemon.expect("dumptxoutset", &json!([name, "rollback", options]));
    }

    let folder = daemon.directory.join("regtest");
    let one = std::fs::read(folder.join("one.dat")).unwrap();
    assert_eq!(one, std::fs::read(folder.join("two.dat")).unwrap());
    assert_ne!(one, b"");
}
