//! A node that keeps a part of the history, on two real daemons: the blocks of its class stay when the others go, and
//! those it lacks are fetched from a node that has them all.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant};

use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use daemon::test_folders;
use serde_json::{Value, json};

const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// How long a daemon is given for what it does by itself: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(120);
/// Enough blocks for half of them to be old enough to go.
const TIP_HEIGHT: u32 = 1_000;
/// The last height asked to be pruned.
const PRUNED_UP_TO: u32 = 700;
/// The blocks of one piece of the history.
const UNIT_BLOCKS: u32 = 10;

/// A node with every block, which listens at the address given with it.
fn full_node(name: &str) -> (Daemon, String) {
    let address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={address}");
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-listen=1", "-prune=0", &bind]);
    daemon.expect("generatetoaddress", &json!([TIP_HEIGHT, ANY_ADDRESS]));
    (daemon, address)
}

fn wait_until(what: &str, mut is_reached: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_reached() {
        assert!(started.elapsed() < WITHIN, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_the_tip(daemon: &mut Daemon) {
    wait_until("the tip was not reached", || {
        daemon.expect("getblockcount", &json!([])) == TIP_HEIGHT
    });
}

/// The block at `height`, as its bytes, if the node has it.
fn block_at(daemon: &mut Daemon, height: u32) -> Option<Value> {
    let hash = daemon.expect("getblockhash", &json!([height]));
    daemon.call("getblock", &json!([hash, 0])).ok()
}

/// Prunes what it may, whole files at a time; the last height gone.
fn prune(daemon: &mut Daemon) -> u32 {
    let mut answer = None;
    // Refused while the node is still in its first synchronization.
    wait_until("the node never pruned", || {
        answer = daemon.call("pruneblockchain", &json!([PRUNED_UP_TO])).ok();
        answer.is_some()
    });
    let last = u32::try_from(answer.unwrap().as_u64().unwrap()).unwrap();
    assert!(last > PRUNED_UP_TO / 2, "{last}");
    last
}

/// Up to `last`, the node has the blocks `is_kept` says and no other, and gives each as `full`
/// does.
fn check_kept(daemon: &mut Daemon, full: &mut Daemon, last: u32, is_kept: impl Fn(u32) -> bool) {
    for height in (1..=last).step_by(7) {
        let given = block_at(daemon, height);
        if is_kept(height) {
            assert_eq!(given, block_at(full, height), "{height}");
        } else {
            assert_eq!(given, None, "{height}");
        }
    }
}

/// The class of a block, when there are two: the pieces of the history are dealt in turn.
fn class_of(height: u32) -> u32 {
    (height / UNIT_BLOCKS) % 2
}

/// The options of a node that keeps `archive`, fed by the node at `address`.
fn archive_options(archive: &str, address: &str) -> Vec<String> {
    vec![
        format!("-connect={address}"),
        "-prune=1".to_owned(),
        "-fastprune".to_owned(),
        format!("-archiveclasses={archive}"),
        format!("-archiveunitblocks={UNIT_BLOCKS}"),
        "-archivebudget=100".to_owned(),
        format!("-archivesource={address}"),
        "-archiveroundseconds=1".to_owned(),
    ]
}

fn start_with(name: &str, options: &[String]) -> Daemon {
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    Daemon::start_with(name, &options)
}

#[test]
fn passing_the_blocks_of_its_class_stay_when_the_others_go() {
    let (mut full, address) = full_node("archive-full");
    let mut keeper = start_with("archive-class", &archive_options("2:1", &address));
    wait_for_the_tip(&mut keeper);

    let last = prune(&mut keeper);

    check_kept(&mut keeper, &mut full, last, |height| class_of(height) == 1);
    let told = "a partial archive of 2:1 (units of 10 blocks), within 104857600 bytes";
    assert!(keeper.log().contains(told));
}

/// A node that had pruned everything and is then asked for a class fetches its blocks from the full
/// one.
#[test]
fn inverse_the_blocks_missing_of_its_class_are_fetched() {
    let (mut full, address) = full_node("archive-fetch-full");
    let connect = format!("-connect={address}");
    let mut keeper = Daemon::start_with("archive-fetch", &[&connect, "-prune=1", "-fastprune"]);
    wait_for_the_tip(&mut keeper);
    let last = prune(&mut keeper);
    let before = block_at(&mut keeper, 5);

    let options = archive_options("2:0", &address);
    let options: Vec<&str> = options.iter().map(String::as_str).collect();
    keeper.restart(&options);
    wait_until("the class was not fetched", || {
        block_at(
            &mut keeper,
            last - last % (2 * UNIT_BLOCKS) - 2 * UNIT_BLOCKS + 5,
        )
        .is_some()
    });

    assert_eq!(before, None);
    check_kept(&mut keeper, &mut full, last, |height| class_of(height) == 0);
}

/// Without an archive, everything asked to go goes.
#[test]
fn neutral_without_an_archive_every_old_block_goes() {
    let (mut full, address) = full_node("archive-none-full");
    let connect = format!("-connect={address}");
    let mut pruned = Daemon::start_with("archive-none", &[&connect, "-prune=1", "-fastprune"]);
    wait_for_the_tip(&mut pruned);

    let last = prune(&mut pruned);

    check_kept(&mut pruned, &mut full, last, |_height| false);
}

/// The class drawn by chance is the node's for good: the next start keeps the same one.
#[test]
fn derived_a_class_drawn_by_chance_is_kept_from_one_start_to_the_next() {
    let (_full, address) = full_node("archive-seed-full");
    let options = archive_options("40:seed", &address);
    let mut keeper = start_with("archive-seed", &options);
    let drawn_of = |log: &str| {
        let starts = |line: &&str| line.contains("a partial archive of 40:");
        let lines: Vec<&str> = log.lines().filter(starts).collect();
        let last = lines.last().unwrap();
        last.split("archive of ").nth(1).unwrap().to_owned()
    };
    let first = drawn_of(&keeper.log());

    let again: Vec<&str> = options.iter().map(String::as_str).collect();
    keeper.restart(&again);

    assert_eq!(drawn_of(&keeper.log()), first);
}

/// A limit already recorded for another plan, or classes that do not exist: refused at the start.
#[test]
fn breaking_an_archive_that_cannot_be_is_refused() {
    let directory =
        test_folders::own_folder().join(format!("node-archive-bad-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for classes in ["2:2", "0:0", "40", "40:sead"] {
        let refused = std::process::Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .args([
                "-regtest",
                "-prune=1",
                "-listen=0",
                "-connect=0",
                "-server=0",
            ])
            .arg(format!("-archiveclasses={classes}"))
            .arg(format!("-datadir={}", directory.display()))
            .output()
            .unwrap();
        let errors = String::from_utf8(refused.stderr).unwrap();
        assert_eq!(refused.status.code(), Some(1), "{classes}");
        assert!(errors.contains(&format!("`{classes}`")), "{errors}");
    }
    std::fs::remove_dir_all(&directory).unwrap();
}
