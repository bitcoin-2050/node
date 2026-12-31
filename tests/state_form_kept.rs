//! The form of the state when the data directory is already there: a node goes on with the coins it has, whatever the default
//! of its chain has become, and says so.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::{Path, PathBuf};

use daemon::{Daemon, Network, fresh_directory, refusal_to_go_on};
use serde_json::{Value, json};

/// The first three blocks of a private testnet4, one a line.
const BLOCKS: &str = include_str!("data/private-testnet4/blocks-1-to-3.hex");
const BLOCK_COUNT: u64 = 3;
/// A private chain, and nobody else.
const ALONE: [&str; 3] = ["-dnsseed=0", "-connect=0", "-minimumchainwork=0"];
const IN_MEMORY: &str = "-utxo-state=memory";
/// The longest wait for a node that reads its own blocks again, in milliseconds.
const WAIT_MS: u64 = 60_000;
const ON_DISK: &str = "-utxo-state=disk";

fn start(directory: &Path, more_options: &[&str]) -> Daemon {
    let options: Vec<&str> = ALONE.iter().chain(more_options).copied().collect();
    Daemon::start_on_in(Network::Testnet4, directory, &options)
}

fn give_the_blocks(daemon: &mut Daemon) {
    for block in BLOCKS.lines() {
        assert_eq!(daemon.expect("submitblock", &json!([block])), Value::Null);
    }
}

fn height_of(daemon: &mut Daemon) -> Value {
    daemon.expect("getblockcount", &json!([]))
}

fn state_file_in(directory: &Path) -> PathBuf {
    directory.join("testnet4").join("utxo-set.bin")
}

fn state_directory_in(directory: &Path) -> PathBuf {
    directory.join("testnet4").join("chainstate")
}

/// A directory made by a node that kept its state in memory, as testnet4 once did by default.
fn directory_of_the_former_form(name: &str) -> PathBuf {
    let directory = fresh_directory(name);
    let mut former = start(&directory, &[IN_MEMORY]);
    give_the_blocks(&mut former);
    former.leave();
    assert!(state_file_in(&directory).exists());
    assert!(!state_directory_in(&directory).exists());
    directory
}

#[test]
fn passing_a_directory_of_the_former_form_goes_on_from_its_last_block() {
    let directory = directory_of_the_former_form("state-form-former");

    let mut node = start(&directory, &[]);

    assert_eq!(height_of(&mut node), BLOCK_COUNT);
    assert!(
        node.log().contains("the node goes on with them"),
        "{}",
        node.log()
    );
    node.leave();
    assert!(!state_directory_in(&directory).exists());
}

/// Asked for the other form, the node starts again, says it, and leaves the former coins whole: without the option, it is back
/// where it was. Its blocks are in its files: alone, it reads them again for the new form, and nobody has to give them back.
#[test]
fn breaking_the_other_form_asked_for_starts_again_and_loses_nothing() {
    let directory = directory_of_the_former_form("state-form-asked");
    let former_coins = std::fs::read(state_file_in(&directory)).unwrap();

    let mut on_disk = start(&directory, &[ON_DISK]);

    let log = on_disk.log();
    assert!(
        log.contains("starts its chain again from the first block"),
        "{log}"
    );
    let reached = on_disk.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(reached["height"], BLOCK_COUNT);
    on_disk.leave();
    assert_eq!(
        std::fs::read(state_file_in(&directory)).unwrap(),
        former_coins
    );
    let mut back = start(&directory, &[IN_MEMORY]);
    assert_eq!(height_of(&mut back), BLOCK_COUNT);
}

/// The other form was asked for once. Without the option, the node goes on with the coins it had before, as it said, though the other form is the default of
/// its chain; and a start that asks again for the other form does not change which ones these are.
#[test]
fn inverse_without_the_option_the_node_is_back_on_the_coins_it_had() {
    let directory = directory_of_the_former_form("state-form-tried");
    for _ in 0..2 {
        let mut tried = start(&directory, &[ON_DISK]);
        let reached = tried.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
        assert_eq!(reached["height"], BLOCK_COUNT);
        tried.leave();
    }

    let mut back = start(&directory, &[]);

    let last_start = back.log();
    let last_start = last_start.rsplit("bitcoin2050d version").next().unwrap();
    assert!(
        last_start.contains("the coins of this data directory are in memory, written to one file: the node goes on with them"),
        "{last_start}"
    );
    assert_eq!(height_of(&mut back), BLOCK_COUNT);
}

#[test]
fn neutral_a_new_directory_takes_the_default_without_a_word() {
    let directory = fresh_directory("state-form-new");

    let mut node = start(&directory, &[]);
    give_the_blocks(&mut node);

    assert!(
        !node.log().contains("the coins of this data directory"),
        "{}",
        node.log()
    );
    node.leave();
    assert!(state_directory_in(&directory).exists());
    assert!(!state_file_in(&directory).exists());
}

/// The other way round: regtest keeps its state in memory unless asked, and goes on with one that is on the disk.
#[test]
fn inverse_a_regtest_directory_on_the_disk_goes_on_too() {
    let directory = fresh_directory("state-form-regtest");
    let options = ["-dnsseed=0", "-connect=0"];
    let on_disk = [options[0], options[1], ON_DISK];
    let mut node = Daemon::start_on_in(Network::Regtest, &directory, &on_disk);
    let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    node.expect("generatetoaddress", &json!([5, address]));
    node.leave();

    let mut again = Daemon::start_on_in(Network::Regtest, &directory, &options);

    assert_eq!(height_of(&mut again), 5);
}

/// The same blocks leave the same coins in both forms.
#[test]
fn derived_both_forms_hold_the_same_coins() {
    let mut sums = Vec::new();
    for (name, form) in [
        ("state-form-memory", IN_MEMORY),
        ("state-form-disk", ON_DISK),
    ] {
        let mut node = start(&fresh_directory(name), &[form]);
        give_the_blocks(&mut node);
        let coins = node.expect("gettxoutsetinfo", &json!(["muhash"]));
        sums.push((coins["muhash"].clone(), coins["txouts"].clone()));
    }

    assert_eq!(sums.first(), sums.last());
    assert!(sums.iter().all(|(muhash, _)| muhash.is_string()));
}

/// The option was dropped: which coins the node is back on, and how to have the others for good.
#[test]
fn derived_a_directory_with_both_forms_says_how_to_keep_the_other() {
    let directory = directory_of_the_former_form("state-form-both");
    start(&directory, &[ON_DISK]).leave();

    let back = start(&directory, &[]);

    let told = "It holds others, of -utxo-state=disk: start it with this option to go on with those, and remove `utxo-set.bin` to keep them for good";
    let log = back.log();
    assert!(log.contains(told), "{log}");
}

/// The other form was taken for good, and the node pruned since: the coins it had before cannot be brought to the present. Nothing is damaged, and
/// nothing is to be thrown away.
#[test]
fn breaking_former_coins_whose_next_blocks_are_deleted_send_back_to_the_others() {
    const PRUNING: [&str; 3] = ["-connect=0", "-fastprune", "-prune=1"];
    const PRUNING_ON_DISK: [&str; 4] = ["-connect=0", "-fastprune", "-prune=1", ON_DISK];
    let anybody = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    let mut former = Daemon::start_with("state-form-left-behind", &PRUNING);
    former.expect("generatetoaddress", &json!([100, anybody]));
    let directory = former.directory.clone();
    former.leave();
    let mut others = Daemon::start_in(&directory, &PRUNING_ON_DISK);
    others.expect("waitforblockheight", &json!([100, WAIT_MS]));
    others.expect("generatetoaddress", &json!([900, anybody]));
    others.expect("pruneblockchain", &json!([700]));
    others.leave();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &PRUNING);

    let told = "the coins in memory, written to one file stand at height 100, and the blocks after them are deleted: the node cannot bring them to the present.\nThis data directory holds others, on the disk, in `chainstate`. Start it with -utxo-state=disk to go on with those, and remove `utxo-set.bin` to keep them for good.";
    assert!(refusal.contains(told), "{refusal}");
    std::fs::remove_file(directory.join("regtest").join("utxo-set.bin")).unwrap();
    let mut for_good = Daemon::start_in(&directory, &PRUNING);
    assert_eq!(height_of(&mut for_good), 1_000);
}
