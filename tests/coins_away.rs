//! The coins of a node that prunes are on a disk of their own, which is not there at one start and is back at the next. Nothing was lost: what follows the chain
//! goes back with it and comes back with it, since the blocks to read it again are gone.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use daemon::Daemon;
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const PRUNES: [&str; 4] = ["-connect=0", "-prune=1", "-fastprune", "-utxo-state=disk"];
const BLOCKS: u32 = 700;
const PRUNED_UP_TO: u32 = 400;
const PATIENCE: Duration = Duration::from_secs(60);
const WAIT_MS: u64 = 60_000;
const A_WHILE: Duration = Duration::from_secs(2);
/// The coins on the disk, and the file that names their chain.
const COINS: [&str; 2] = ["chainstate", "chainstate.chain"];
/// What is there while a state is being made, beside its folder.
const CREATION_MARK: &str = "chainstate.creating";

/// Starts `node` with `options` once without its coins, and once more with them back; `meanwhile` is told of it in between.
fn start_once_without_the_coins(
    node: &mut Daemon,
    options: &[&str],
    meanwhile: impl FnOnce(&mut Daemon),
) {
    let directory = node.directory.join("regtest");
    let away = node.directory.join("away");
    node.restart_after(options, || {
        fs::create_dir(&away).unwrap();
        for name in COINS {
            fs::rename(directory.join(name), away.join(name)).unwrap();
        }
    });
    assert_eq!(node.expect("getblockcount", &json!([])), json!(0));
    meanwhile(node);
    node.restart_after(options, || {
        fs::remove_dir_all(directory.join(COINS[0])).unwrap();
        for name in COINS {
            fs::rename(away.join(name), directory.join(name)).unwrap();
        }
    });
}

#[test]
fn breaking_a_start_without_the_coins_takes_nothing_from_the_wallet() {
    let mut node = Daemon::start_with("coins-away", &PRUNES);
    let keep_loaded = json!(["savings", false, false, "", false, true, true]);
    node.expect("createwallet", &keep_loaded);
    let home: Value = node.expect("getnewaddress", &json!([]));
    node.expect("generatetoaddress", &json!([5, home]));
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    let height = node.expect("getblockcount", &json!([]));
    let balance = node.expect("getbalance", &json!([]));

    start_once_without_the_coins(&mut node, &PRUNES, |node| {
        // The wallet says what this chain paid it, and does not read half of the other for a new key.
        assert_eq!(node.expect("getbalance", &json!([])), json!(0.0));
        let refused = node.call("rescanblockchain", &json!([]));
        let refusal = refused.unwrap_err().to_string();
        assert!(
            refusal.contains("The node is behind the last block that this wallet read"),
            "{refusal}"
        );
    });

    assert_eq!(node.expect("getblockcount", &json!([])), height);
    assert_eq!(node.expect("getbalance", &json!([])), balance);
    node.expect("generatetoaddress", &json!([1, ANYBODY]));
    assert_eq!(node.expect("getbalance", &json!([])), balance);
}

/// The start without the coins was cut while it made an empty state in their place, and what says so is beside their folder. The coins that come back are not
/// what was being made.
#[test]
fn breaking_coins_that_come_back_are_not_taken_for_a_state_whose_creation_was_cut() {
    let mut node = Daemon::start_with("coins-back-beside-a-mark", &PRUNES);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    let height = node.expect("getblockcount", &json!([]));
    let mark = node.directory.join("regtest").join(CREATION_MARK);

    start_once_without_the_coins(&mut node, &PRUNES, |_| {});
    node.restart_after(&PRUNES, || fs::write(&mark, "").unwrap());

    assert_eq!(node.expect("getblockcount", &json!([])), height);
    assert!(!mark.exists());
}

/// What the indexes know of a block that this node no longer has.
fn told_of_an_old_block(node: &mut Daemon) -> [Value; 2] {
    let block_hash = node.expect("getblockhash", &json!([PRUNED_UP_TO / 2]));
    [
        node.expect("gettxoutsetinfo", &json!(["muhash", PRUNED_UP_TO / 2])),
        node.expect("getblockfilter", &json!([block_hash])),
    ]
}

/// Waits until every index of `node` is at the last block, for as long as an index made again would take.
fn wait_for_the_indexes(node: &mut Daemon, height: &Value) {
    let at_the_tip = json!({"synced": true, "best_block_height": height});
    let started = Instant::now();
    loop {
        let told = node.expect("getindexinfo", &json!([]));
        let mut indexes = told.as_object().unwrap().values();
        if indexes.all(|index_told| *index_told == at_the_tip) {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{told}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The blocks that the statistics came from are gone: they are kept for the chain that comes back.
#[test]
fn inverse_a_start_without_the_coins_takes_nothing_from_the_indexes() {
    let mut options = PRUNES.to_vec();
    options.extend(["-coinstatsindex=1", "-blockfilterindex=1"]);
    let mut node = Daemon::start_with("coins-away-indexes", &options);
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    let height = node.expect("getblockcount", &json!([]));
    wait_for_the_indexes(&mut node, &height);
    node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    let told_before = told_of_an_old_block(&mut node);

    start_once_without_the_coins(&mut node, &options, |node| {
        // Long enough for an index that would follow the chain down.
        std::thread::sleep(A_WHILE);
        let told = node.expect("getindexinfo", &json!([]));
        assert_eq!(told["coinstatsindex"]["synced"], json!(false), "{told}");
    });

    wait_for_the_indexes(&mut node, &height);
    assert_eq!(told_of_an_old_block(&mut node), told_before);
    node.expect("generatetoaddress", &json!([1, ANYBODY]));
    let next_height = node.expect("getblockcount", &json!([]));
    wait_for_the_indexes(&mut node, &next_height);
}

/// The files of the index of the transactions, by name.
fn files_of_the_transactions(directory: &Path) -> BTreeSet<String> {
    let files = fs::read_dir(directory.join("regtest/indexes/txindex")).unwrap();
    files
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect()
}

/// Asked once for another form of its coins, a node with every block connects them all again. Its indexes have these blocks already, and write none of them
/// twice.
#[test]
fn neutral_the_blocks_connected_again_are_not_indexed_again() {
    let whole = |form| {
        [
            "-connect=0",
            "-prune=0",
            "-txindex=1",
            "-coinstatsindex=1",
            form,
        ]
    };
    let mut node = Daemon::start_with("coins-in-another-form", &whole("-utxo-state=disk"));
    node.expect("generatetoaddress", &json!([BLOCKS, ANYBODY]));
    let height = node.expect("getblockcount", &json!([]));
    wait_for_the_indexes(&mut node, &height);
    let directory = node.directory.clone();
    node.leave();
    let files_before = files_of_the_transactions(&directory);

    let mut other_form = Daemon::start_in(&directory, &whole("-utxo-state=memory"));
    other_form.expect("waitforblockheight", &json!([height, WAIT_MS]));
    wait_for_the_indexes(&mut other_form, &height);
    other_form.leave();

    let files_after = files_of_the_transactions(&directory);
    assert_eq!(files_after, files_before);
}
