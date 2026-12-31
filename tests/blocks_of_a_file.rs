//! `-loadblock`: a node takes the blocks of a file that another one wrote, with nobody to ask.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHeader, ByteReader, hex};
use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: &str = "-connect=0";
const MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
const WAIT_MS: u64 = 60_000;
const BLOCK_COUNT: usize = 110;

/// The blocks of a chain, from the first one of the network, and what its node says of its coins.
struct Chain {
    blocks: Vec<Vec<u8>>,
    coins: Value,
}

impl Chain {
    fn made_by(name: &str) -> Chain {
        let mut node = Daemon::start_with(name, &[ALONE]);
        node.expect("generatetoaddress", &json!([BLOCK_COUNT, ANYBODY]));
        let mut blocks = Vec::new();
        for height in 0..=BLOCK_COUNT {
            let block_hash = node.expect("getblockhash", &json!([height]));
            let block = node.expect("getblock", &json!([block_hash, 0]));
            blocks.push(hex::decode(block.as_str().unwrap()).unwrap());
        }
        let coins = coins_of(&mut node);
        Chain { blocks, coins }
    }
}

/// The coins of `node`: how many, their amount, and the hash of them all.
fn coins_of(node: &mut Daemon) -> Value {
    let mut said = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    said.as_object_mut().unwrap().remove("disk_size");
    said
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

/// Writes a file of `blocks` in `directory`, each after `magic` and its size.
fn file_of<'block>(
    directory: &Path,
    name: &str,
    magic: [u8; 4],
    blocks: impl IntoIterator<Item = &'block Vec<u8>>,
) -> PathBuf {
    let mut bytes = Vec::new();
    for block in blocks {
        bytes.extend_from_slice(&magic);
        bytes.extend_from_slice(&u32::try_from(block.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(block);
    }
    let path = directory.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn load(path: &Path) -> String {
    format!("-loadblock={}", path.display())
}

/// A new node, alone, and the directory of its files.
fn new_node(name: &str) -> (Daemon, PathBuf) {
    let node = Daemon::start_with(name, &[ALONE]);
    let directory = node.directory.clone();
    (node, directory)
}

/// The blocks are in two files, the last one first: the node goes to the end of the chain, and then no longer needs the files.
#[test]
fn passing_a_new_node_takes_the_chain_from_files() {
    let chain = Chain::made_by("loadblock-maker");
    let (mut node, directory) = new_node("loadblock");
    let first_part = file_of(&directory, "first.dat", MAGIC, &chain.blocks[..60]);
    let second_part = file_of(
        &directory,
        "second.dat",
        MAGIC,
        chain.blocks[60..].iter().rev(),
    );

    node.restart(&[ALONE, &load(&second_part), &load(&first_part)]);

    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut node), chain.coins);
    assert!(node.log().contains("Loaded 60 blocks from external file"));
    std::fs::remove_file(first_part).unwrap();
    std::fs::remove_file(second_part).unwrap();
    node.restart(&[ALONE]);
    let last_hash = chain.coins["bestblock"].clone();
    let kept = node.expect("getblock", &json!([last_hash, 0]));
    assert_eq!(
        hex::decode(kept.as_str().unwrap()).unwrap(),
        chain.blocks[BLOCK_COUNT]
    );
}

/// The node goes on from the blocks that it has.
#[test]
fn inverse_a_node_that_has_the_first_blocks_takes_the_others() {
    let chain = Chain::made_by("loadblock-maker-rest");
    let (mut node, directory) = new_node("loadblock-rest");
    for block in &chain.blocks[1..=40] {
        node.expect("submitblock", &json!([hex::encode(block)]));
    }
    let file = file_of(&directory, "whole.dat", MAGIC, &chain.blocks);

    node.restart(&[ALONE, &load(&file)]);

    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut node), chain.coins);
}

/// What the file has of another network is no block, and an option taken back asks for nothing.
#[test]
fn neutral_the_blocks_of_another_network_are_not_taken() {
    let chain = Chain::made_by("loadblock-maker-other");
    let (mut node, directory) = new_node("loadblock-other");
    let of_main = file_of(
        &directory,
        "main.dat",
        [0xf9, 0xbe, 0xb4, 0xd9],
        &chain.blocks,
    );
    let whole = file_of(&directory, "whole.dat", MAGIC, &chain.blocks);

    for options in [
        vec![load(&of_main)],
        vec![load(&whole), "-noloadblock".to_owned()],
    ] {
        let mut all = vec![ALONE];
        all.extend(options.iter().map(String::as_str));
        node.restart(&all);

        assert_eq!(height_of(&mut node), 0);
    }
}

/// A file that is not there stops nobody. A payment changed in a block does: the chain ends before it.
#[test]
fn breaking_a_missing_file_or_a_damaged_block_is_told_and_the_node_goes_on() {
    let mut chain = Chain::made_by("loadblock-maker-damaged");
    let (mut node, directory) = new_node("loadblock-damaged");
    let missing = directory.join("missing.dat");
    let last_byte = chain.blocks[50].last_mut().unwrap();
    *last_byte ^= 1;
    let damaged = file_of(&directory, "damaged.dat", MAGIC, &chain.blocks);

    node.restart(&[ALONE, &load(&missing), &load(&damaged)]);

    node.expect("waitforblockheight", &json!([49, WAIT_MS]));
    assert_eq!(height_of(&mut node), 49);
    let log = node.log();
    let not_opened = format!("Could not open blocks file {}", missing.display());
    assert!(log.contains(&not_opened), "{log}");
    assert!(
        log.contains("at height 50 is on the disk and does not read"),
        "{log}"
    );
}

/// A block whose parent is in no file, and that the node does not know, has no place in the chain: the log counts them.
#[test]
fn derived_the_log_counts_the_blocks_that_nothing_leads_to() {
    let chain = Chain::made_by("loadblock-maker-hole");
    let (mut node, directory) = new_node("loadblock-hole");
    let with_a_hole = chain.blocks[..30].iter().chain(&chain.blocks[31..]);
    let file = file_of(&directory, "hole.dat", MAGIC, with_a_hole);

    node.restart(&[ALONE, &load(&file)]);

    node.expect("waitforblockheight", &json!([29, WAIT_MS]));
    let left_out = format!(
        "{} of these blocks come after one that this node does not know",
        BLOCK_COUNT - 30
    );
    assert!(node.log().contains(&left_out), "{}", node.log());
}

impl Chain {
    fn hash_at(&self, height: usize) -> String {
        let header = BlockHeader::decode(&mut ByteReader::new(&self.blocks[height])).unwrap();
        header.block_hash().to_string()
    }

    /// The heights, among `heights`, of the blocks that `node` has on its disk, byte for byte.
    fn held_by(&self, node: &mut Daemon, heights: RangeInclusive<usize>) -> Vec<usize> {
        let is_held = |height: &usize| {
            let said = node.call("getblock", &json!([self.hash_at(*height), 0]));
            said.is_ok_and(|block| block == json!(hex::encode(&self.blocks[*height])))
        };
        heights.filter(is_held).collect()
    }
}

/// A new node that nobody calls, which knows every header of `chain` and none of its blocks.
fn node_that_knows_the_headers(name: &str, chain: &Chain) -> (Daemon, PathBuf) {
    let (mut node, directory) = new_node(name);
    for block in &chain.blocks[1..] {
        let header = hex::encode(&block[..BLOCK_HEADER_SIZE_BYTES]);
        node.expect("submitheader", &json!([header]));
    }
    (node, directory)
}

/// The node has every block of the file, those after a hole too: the files may go, and only the block that is missing has to come.
#[test]
fn passing_the_blocks_after_a_hole_are_kept() {
    let chain = Chain::made_by("loadblock-maker-kept");
    let (mut node, directory) = node_that_knows_the_headers("loadblock-kept", &chain);
    let with_a_hole = chain.blocks[..30].iter().chain(&chain.blocks[31..]);
    let file = file_of(&directory, "hole.dat", MAGIC, with_a_hole);

    node.restart(&[ALONE, &load(&file)]);
    node.expect("waitforblockheight", &json!([29, WAIT_MS]));
    std::fs::remove_file(file).unwrap();
    node.restart(&[ALONE]);

    assert_eq!(height_of(&mut node), 29);
    let after_the_hole = 31..=BLOCK_COUNT;
    let held = chain.held_by(&mut node, after_the_hole.clone());
    assert_eq!(held, after_the_hole.collect::<Vec<_>>());
    node.expect("submitblock", &json!([hex::encode(&chain.blocks[30])]));
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut node), chain.coins);
}

/// A block changed on the disk is told and left out, before the hole as after it, and those that follow it are kept.
#[test]
fn breaking_a_damaged_block_after_a_hole_is_told_and_left_out() {
    let chain = Chain::made_by("loadblock-maker-two-damaged");
    let (first_run, directory) = node_that_knows_the_headers("loadblock-two-damaged", &chain);
    first_run.leave();
    let mut damaged = chain.blocks.clone();
    for height in [50, 70] {
        *damaged[height].last_mut().unwrap() ^= 1;
    }
    let with_a_hole = damaged[..60].iter().chain(&damaged[61..]);
    let file = file_of(&directory, "damaged.dat", MAGIC, with_a_hole);

    import_until_the_end(&directory, &file, &[]);
    let mut node = Daemon::start_in(&directory, &[ALONE]);

    node.expect("waitforblockheight", &json!([49, WAIT_MS]));
    let mut held = (51..=BLOCK_COUNT).collect::<Vec<_>>();
    held.retain(|height| ![60, 70].contains(height));
    assert_eq!(chain.held_by(&mut node, 50..=BLOCK_COUNT), held);
    for height in [50, 70] {
        let left_out = format!(
            "Block {} at height {height} of the files is left out: ",
            chain.hash_at(height)
        );
        assert!(node.log().contains(&left_out), "{}", node.log());
    }
}

/// The same file given again adds nothing to the disk.
#[test]
fn neutral_the_same_file_given_twice_is_stored_once() {
    let chain = Chain::made_by("loadblock-maker-twice");
    let (first_run, directory) = node_that_knows_the_headers("loadblock-twice", &chain);
    first_run.leave();
    let file = file_of(&directory, "after.dat", MAGIC, &chain.blocks[31..]);
    let sizes = [1, 2].map(|_time| {
        import_until_the_end(&directory, &file, &[]);
        let mut node = Daemon::start_in(&directory, &[ALONE]);
        let told = node.expect("getblockchaininfo", &json!([]));
        node.leave();
        told["size_on_disk"].as_u64().unwrap()
    });

    assert_eq!(sizes[0], sizes[1]);
    let mut node = Daemon::start_in(&directory, &[ALONE]);
    assert_eq!(
        chain.held_by(&mut node, 1..=BLOCK_COUNT).len(),
        BLOCK_COUNT - 30
    );
}

/// Runs the node on `directory`, with `options` too, until it has read `file`, and stops by itself.
fn import_until_the_end(directory: &Path, file: &Path, options: &[&str]) {
    let status = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .args(["-regtest", "-listen=0", "-listenonion=0", ALONE])
        .args(["-stopafterblockimport", &load(file)])
        .args(options)
        .arg(format!("-datadir={}", directory.display()))
        .arg(format!("-rpcport={}", unused_local_port()))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
}

/// The node prunes only when it is asked: a block that it had, and removed, comes back with the file.
#[test]
fn inverse_a_pruned_block_comes_back_from_a_file() {
    const ASKED_AND_SMALL_FILES: [&str; 3] = [ALONE, "-prune=1", "-fastprune"];
    const MORE_BLOCKS: usize = 700;
    let chain = Chain::made_by("loadblock-maker-pruned");
    let directory = daemon::fresh_directory("loadblock-pruned");
    let mut pruned = Daemon::start_in(&directory, &ASKED_AND_SMALL_FILES);
    for block in &chain.blocks[1..] {
        pruned.expect("submitblock", &json!([hex::encode(block)]));
    }
    pruned.expect("generatetoaddress", &json!([MORE_BLOCKS, ANYBODY]));
    pruned.expect("pruneblockchain", &json!([MORE_BLOCKS / 2]));
    assert_eq!(chain.held_by(&mut pruned, 1..=BLOCK_COUNT), [0; 0]);

    pruned.leave();
    let whole = file_of(&directory, "whole.dat", MAGIC, &chain.blocks);
    import_until_the_end(&directory, &whole, &ASKED_AND_SMALL_FILES[1..]);
    let mut node = Daemon::start_in(&directory, &ASKED_AND_SMALL_FILES);

    let tip = json!([BLOCK_COUNT + MORE_BLOCKS, WAIT_MS]);
    node.expect("waitforblockheight", &tip);
    let everyone = (1..=BLOCK_COUNT).collect::<Vec<_>>();
    assert_eq!(chain.held_by(&mut node, 1..=BLOCK_COUNT), everyone);
}

/// The files are given one after the other, the last blocks first, to a node that stops after each: it goes to the end of the chain with the last file.
#[test]
fn derived_the_files_may_be_given_one_by_one_in_any_order() {
    let chain = Chain::made_by("loadblock-maker-one-by-one");
    let (first_run, directory) = node_that_knows_the_headers("loadblock-one-by-one", &chain);
    first_run.leave();
    for (name, heights) in [("c", 80..111), ("b", 40..80), ("a", 1..40)] {
        let file = file_of(&directory, name, MAGIC, &chain.blocks[heights]);
        import_until_the_end(&directory, &file, &[]);
        std::fs::remove_file(file).unwrap();
    }

    let mut node = Daemon::start_in(&directory, &[ALONE]);

    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut node), chain.coins);
}
