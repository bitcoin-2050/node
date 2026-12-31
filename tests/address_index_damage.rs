//! The address index on a disk that changes one of its files: the node goes on, reads the lost blocks again when it has them, and says
//! what its owner may do when it has deleted them.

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
use std::time::{Duration, Instant};

use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const PAID_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const OTHER_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const WHOLE: [&str; 3] = ["-connect=0", "-prune=0", "-addressindex=1"];
const PRUNED: [&str; 4] = ["-connect=0", "-prune=1", "-fastprune", "-addressindex=1"];
/// The blocks of a node that keeps them all, those of the first file of the index, then those of the second.
const FIRST_BLOCKS: u32 = 40;
const NEXT_BLOCKS: u32 = 20;
/// Enough blocks for a node that prunes to delete the first files of them.
const PRUNED_BLOCKS: u32 = 1_000;
const PRUNED_UP_TO: u32 = 700;
/// In the first page of a file: found by who reads it, and not when it is opened.
const IN_A_PAGE: usize = 40;
const READ_AGAIN: &str = "are read again for the address index";

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < PATIENCE, "waited for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A node with every block, whose index is in two files for each table.
fn whole_node(name: &str) -> Daemon {
    let mut node = Daemon::start_with(name, &WHOLE);
    node.expect("generatetoaddress", &json!([FIRST_BLOCKS, PAID_ADDRESS]));
    node.restart(&WHOLE);
    node.expect("generatetoaddress", &json!([NEXT_BLOCKS, PAID_ADDRESS]));
    node
}

/// A node that has deleted its first blocks.
fn pruned_node(name: &str) -> Daemon {
    let mut node = Daemon::start_with(name, &PRUNED);
    node.expect("generatetoaddress", &json!([PRUNED_BLOCKS, PAID_ADDRESS]));
    node.restart(&PRUNED);
    node.expect("pruneblockchain", &json!([PRUNED_UP_TO]));
    node
}

/// The files of the index that hold what the scripts did, the oldest blocks first.
fn script_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory.join("regtest/indexes/address")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if name.starts_with("scripts-") {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn change_a_bit(path: &Path, offset_bytes: usize) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[offset_bytes] ^= 4;
    std::fs::write(path, bytes).unwrap();
}

/// Changes a bit of what the opening of a file reads: its description, at its end.
fn change_a_bit_of_its_end(path: &Path) {
    let length_bytes = usize::try_from(std::fs::metadata(path).unwrap().len()).unwrap();
    change_a_bit(path, length_bytes - 40);
}

/// The last block leaves the chain, and two others take its place.
fn replace_the_last_block(node: &mut Daemon) {
    let last = node.expect("getbestblockhash", &json!([]));
    node.expect("invalidateblock", &json!([last]));
    node.expect("generatetoaddress", &json!([2, OTHER_ADDRESS]));
}

/// The index has every block, and gives what the unspent coins of each address say.
fn assert_the_index_is_right(node: &mut Daemon) {
    wait_for("the whole index", || {
        node.expect("getindexinfo", &json!([]))["addressindex"]["synced"] == true
    });
    for address in [PAID_ADDRESS, OTHER_ADDRESS] {
        let scripts = json!(["start", [format!("addr({address})")]]);
        let coins = node.expect("scantxoutset", &scripts);
        let balance = node.expect("getaddressbalance", &json!([address]));
        assert_eq!(balance["balance"], coins["total_amount"], "{address}");
        assert_eq!(balance["bestblock"], coins["bestblock"], "{address}");
    }
}

fn refused_balance(node: &mut Daemon) -> String {
    let asked: Value = json!([PAID_ADDRESS]);
    node.call("getaddressbalance", &asked)
        .unwrap_err()
        .to_string()
}

/// The last block is replaced, and the file that must be cut for it is damaged: the node goes on, and makes the file again.
#[test]
fn breaking_a_file_damaged_under_a_branch_left_is_made_again() {
    let mut node = whole_node("index-cut-damaged");
    let directory = node.directory.clone();
    node.restart_after(&WHOLE, || {
        change_a_bit(script_files(&directory).last().unwrap(), IN_A_PAGE);
    });

    replace_the_last_block(&mut node);

    assert_the_index_is_right(&mut node);
    assert_eq!(
        node.expect("getblockcount", &json!([])),
        FIRST_BLOCKS + NEXT_BLOCKS + 1
    );
    let log = node.log();
    assert!(log.contains(READ_AGAIN), "{log}");
}

/// The first file is damaged where the start reads it: every block is read again, and the node starts.
#[test]
fn breaking_a_file_damaged_where_the_start_reads_it_is_made_again() {
    let mut node = whole_node("index-start-damaged");
    let directory = node.directory.clone();

    node.restart_after(&WHOLE, || {
        change_a_bit_of_its_end(&script_files(&directory)[0]);
    });

    assert_the_index_is_right(&mut node);
    assert!(node.log().contains(READ_AGAIN));
}

/// A search meets the damage: its answer is refused, never wrong, and the file is made again with the next block.
#[test]
fn inverse_a_damage_met_by_a_search_is_mended_with_the_next_block() {
    let mut node = whole_node("index-search-damaged");
    let directory = node.directory.clone();
    node.restart_after(&WHOLE, || {
        change_a_bit(&script_files(&directory)[0], IN_A_PAGE);
    });
    let refusal = refused_balance(&mut node);

    node.expect("generatetoaddress", &json!([1, OTHER_ADDRESS]));

    assert!(refusal.contains("damaged at byte"), "{refusal}");
    assert_the_index_is_right(&mut node);
}

/// A node that has deleted its first blocks cannot make the file again: it goes on without the index, which says why, and its next start
/// says what to do.
#[test]
fn breaking_a_damage_that_cannot_be_mended_stops_the_index_and_not_the_node() {
    let mut node = pruned_node("index-pruned-damaged");
    let directory = node.directory.clone();
    node.restart_after(&PRUNED, || {
        change_a_bit(&script_files(&directory)[0], IN_A_PAGE);
    });

    replace_the_last_block(&mut node);
    node.expect("generatetoaddress", &json!([3, OTHER_ADDRESS]));

    assert_eq!(node.expect("getblockcount", &json!([])), PRUNED_BLOCKS + 4);
    let refusal = refused_balance(&mut node);
    assert!(
        refusal.contains("the address index stops here"),
        "{refusal}"
    );
    let info = node.expect("getindexinfo", &json!([]));
    assert_eq!(info["addressindex"]["synced"], false);
    node.leave();
    let said = refusal_to_go_on(Network::Regtest, &directory, &PRUNED);
    assert!(said.contains("has to be made again"), "{said}");
    assert!(
        said.contains("start it again with -addressindex=1"),
        "{said}"
    );
}

/// The same at the start: the refusal names the damage and the command that starts again, and nothing is erased.
#[test]
fn derived_a_start_that_cannot_mend_says_what_to_do_and_erases_nothing() {
    let node = pruned_node("index-pruned-start");
    let directory = node.directory.clone();
    node.leave();
    let files_before = script_files(&directory);
    change_a_bit_of_its_end(&files_before[0]);

    let said = refusal_to_go_on(Network::Regtest, &directory, &PRUNED);

    assert!(said.contains("damaged at byte"), "{said}");
    assert!(said.contains("Nothing has been removed"), "{said}");
    assert_eq!(script_files(&directory), files_before);
    let mut without_the_index = Daemon::start_in(&directory, &PRUNED[..3]);
    let count = without_the_index.expect("getblockcount", &json!([]));
    assert_eq!(count, PRUNED_BLOCKS);
}

/// An index that nothing damaged is not read again, whatever leaves the chain.
#[test]
fn neutral_a_whole_index_is_not_made_again() {
    let mut node = whole_node("index-undamaged");
    node.restart(&WHOLE);

    replace_the_last_block(&mut node);

    assert_the_index_is_right(&mut node);
    assert!(!node.log().contains(READ_AGAIN));
}

/// A file of an earlier day, put back in the place of the one of the same name: it holds the blocks of a branch that was left since. What these blocks
/// did is no longer in the chain, and the last file, which follows the chain, does not tell.
#[test]
fn breaking_a_file_of_a_branch_left_is_made_again() {
    let mut node = whole_node("index-former-file");
    let directory = node.directory.clone();
    node.restart(&WHOLE);
    let former_file = script_files(&directory).pop().unwrap();
    let former_bytes = std::fs::read(&former_file).unwrap();
    let first_left = node.expect("getblockhash", &json!([FIRST_BLOCKS + 1]));
    node.expect("invalidateblock", &json!([first_left]));
    node.expect("generatetoaddress", &json!([NEXT_BLOCKS, OTHER_ADDRESS]));
    node.restart(&WHOLE);
    node.expect("generatetoaddress", &json!([NEXT_BLOCKS, OTHER_ADDRESS]));

    node.restart_after(&WHOLE, || {
        assert!(former_file.is_file() && script_files(&directory).last() != Some(&former_file));
        std::fs::write(&former_file, &former_bytes).unwrap();
    });

    assert_the_index_is_right(&mut node);
    let log = node.log();
    assert!(log.contains("holds the blocks of another branch"), "{log}");
}
