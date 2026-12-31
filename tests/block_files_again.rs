//! `-reindex`: the node keeps its block files, makes everything else again from them, and downloads nothing that they hold.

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
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A block made in the same second for the same address is the same block: the one that takes the place of another pays this one.
const SOMEBODY_ELSE: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const ALONE_WITH_COINS_IN_MEMORY: [&str; 3] = ["-connect=0", "-txindex", "-utxo-state=memory"];
const ALONE_WITH_COINS_ON_DISK: [&str; 3] = ["-connect=0", "-txindex", "-utxo-state=disk"];
const ALONE: &str = "-connect=0";
const REINDEX: &str = "-reindex";
const FIRST_BLOCK_FILE: &str = "blocks-00000.dat";
const INDEX: &str = "block-index.log";
const KEY: &str = "obfuscation.key";
const ENCODING: &str = "block-encoding";
const WAIT_MS: u64 = 60_000;
const WITHIN: Duration = Duration::from_millis(WAIT_MS);
const BLOCK_COUNT: u32 = 120;
/// Enough for the node to write its coins several times on the way: on the disk, it does so every 250 blocks.
const LONG_CHAIN: u32 = 2_500;
/// A block after the first of those writes.
const PAST_THE_FIRST_COINS_WRITTEN: u32 = 500;

fn mine(node: &mut Daemon, block_count: u32) {
    node.expect("generatetoaddress", &json!([block_count, ANYBODY]));
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

fn wait_for_height(node: &mut Daemon, height: u32) -> Value {
    node.expect("waitforblockheight", &json!([height, WAIT_MS]))["hash"].clone()
}

/// The coins of `node`: how many, their amount, and the hash of them all.
fn coins_of(node: &mut Daemon) -> Value {
    let mut said = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    said.as_object_mut().unwrap().remove("disk_size");
    said
}

fn blocks_of(node: &Daemon) -> PathBuf {
    node.directory.join("regtest").join("blocks")
}

/// `options`, and the one that has the files read again.
fn with_reindex<'words>(options: &[&'words str]) -> Vec<&'words str> {
    [options, &[REINDEX][..]].concat()
}

/// Changes one byte in the middle of what `file` holds, `part` of it from its start in thousandths.
fn damage(file: &Path, part: usize) {
    let mut bytes = std::fs::read(file).unwrap();
    let written = bytes.iter().rposition(|byte| *byte != 0).unwrap();
    bytes[written * part / 1_000] ^= 1;
    std::fs::write(file, bytes).unwrap();
}

/// The coins and the index of the transactions are made again, the same, with nobody to ask; the blocks are taken back out as before.
#[test]
fn passing_everything_is_made_again_from_the_block_files() {
    for options in [ALONE_WITH_COINS_IN_MEMORY, ALONE_WITH_COINS_ON_DISK] {
        let mut node = Daemon::start_with("reindex", &options);
        mine(&mut node, BLOCK_COUNT);
        let coins = coins_of(&mut node);
        let tip = node.expect("getblock", &json!([coins["bestblock"]]));
        let blocks = std::fs::read(blocks_of(&node).join(FIRST_BLOCK_FILE)).unwrap();

        node.restart(&with_reindex(&options));

        assert_eq!(wait_for_height(&mut node, BLOCK_COUNT), coins["bestblock"]);
        assert_eq!(coins_of(&mut node), coins);
        let found = format!(
            "Reindexing finished: {} blocks found in 1 files",
            BLOCK_COUNT + 1
        );
        assert!(node.log().contains(&found), "{}", node.log());
        let kept = std::fs::read(blocks_of(&node).join(FIRST_BLOCK_FILE)).unwrap();
        assert!(kept == blocks, "the block files changed");
        node.expect("getrawtransaction", &json!([tip["tx"][0]]));
        node.expect("invalidateblock", &json!([coins["bestblock"]]));
        assert_eq!(height_of(&mut node), BLOCK_COUNT - 1);
        node.restart(&options);
        node.expect("generatetoaddress", &json!([2, SOMEBODY_ELSE]));
        assert_eq!(height_of(&mut node), BLOCK_COUNT + 1);
    }
}

/// Said with a zero, the option asks for nothing.
#[test]
fn neutral_nothing_is_read_again_when_the_operator_says_no() {
    for refusal in ["-reindex=0", "-noreindex"] {
        let mut node = Daemon::start_with("reindex-not-asked", &ALONE_WITH_COINS_IN_MEMORY);
        mine(&mut node, 5);

        node.restart(&["-connect=0", "-utxo-state=memory", refusal]);

        assert_eq!(height_of(&mut node), 5);
        assert!(!node.log().contains("Reindexing"));
    }
}

/// Without their key nothing in the files reads: the node says so, and leaves everything as it was.
#[test]
fn breaking_files_whose_key_is_lost_are_left_as_they_are() {
    let mut node = Daemon::start_with("reindex-key", &ALONE_WITH_COINS_IN_MEMORY);
    mine(&mut node, 5);
    let (directory, blocks) = (node.directory.clone(), blocks_of(&node));
    node.leave();
    let key = std::fs::read(blocks.join(KEY)).unwrap();
    std::fs::remove_file(blocks.join(KEY)).unwrap();
    std::fs::remove_file(blocks.join(INDEX)).unwrap();

    let options = with_reindex(&ALONE_WITH_COINS_IN_MEMORY);
    let refusal = refusal_to_go_on(Network::Regtest, &directory, &options);

    assert!(refusal.contains("obfuscation.key is missing"), "{refusal}");
    std::fs::write(blocks.join(KEY), key).unwrap();
    let mut again = Daemon::start_in(&directory, &options);
    wait_for_height(&mut again, 5);
}

/// A block damaged in the files is the only one asked of a peer.
#[test]
fn breaking_a_damaged_block_is_taken_from_a_peer_and_the_others_from_the_disk() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let connect = format!("-connect=127.0.0.1:{port}");
    let mut giver = Daemon::start_with("reindex-giver", &["-listen=1", &bind]);
    mine(&mut giver, BLOCK_COUNT);
    let mut node = Daemon::start_with("reindex-damaged", &[&connect]);
    let tip = wait_for_height(&mut node, BLOCK_COUNT);
    let first_blocks = blocks_of(&node).join(FIRST_BLOCK_FILE);

    node.restart_after(&with_reindex(&[&connect]), || damage(&first_blocks, 500));

    assert_eq!(wait_for_height(&mut node, BLOCK_COUNT), tip);
    assert_eq!(coins_of(&mut node), coins_of(&mut giver));
    let peers = giver.expect("getpeerinfo", &json!([]));
    let sent_bytes = peers[0]["bytessent_per_msg"]["block"].as_u64().unwrap();
    assert!((1..1_000).contains(&sent_bytes), "{sent_bytes}");
}

/// Starts the program on `directory` with `options`, and waits for nothing.
fn start_unwatched(directory: &Path, options: &[&str]) -> Child {
    let port = format!("-rpcport={}", unused_local_port());
    Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        // The log would be cut at its start once it is long, and what is read of it starts where it ended before.
        .args(["-regtest", "-listen=0", "-listenonion=0", "-shrinkdebugfile=0", &port])
        .arg(format!("-datadir={}", directory.display()))
        .args(options)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// Starts the program on `directory` with `options`, and kills it after `delay`.
fn start_and_kill(directory: &Path, options: &[&str], delay: Duration) {
    let mut program = start_unwatched(directory, options);
    std::thread::sleep(delay);
    program.kill().unwrap();
    program.wait().unwrap();
}

/// Starts the program on `directory` with `options`, and kills it once its log tells `words`. Gives the time that it took to come there.
fn kill_once_told(directory: &Path, options: &[&str], words: &str) -> Duration {
    let length = length_of_the_log(directory);
    let mut program = start_unwatched(directory, options);
    let started = Instant::now();
    while !log_since(directory, length).contains(words) {
        assert!(started.elapsed() < WITHIN, "its log never tells `{words}`");
        std::thread::sleep(Duration::from_millis(2));
    }
    let taken = started.elapsed();
    program.kill().unwrap();
    program.wait().unwrap();
    taken
}

/// What the node said since its log had `length` bytes.
fn log_since(directory: &Path, length: usize) -> String {
    let log = std::fs::read_to_string(directory.join("regtest/debug.log")).unwrap();
    log[length..].to_owned()
}

/// Where a kill cut a node that was validating its chain again.
#[derive(Debug, PartialEq, Eq)]
enum Cut {
    TooEarly,
    InTheMiddle,
    TooLate,
}

/// Where the node was cut, as its log says after its first `length` bytes.
fn cut_told_after(directory: &Path, length: usize) -> Cut {
    let since = log_since(directory, length);
    let is_told = |height: u32| since.contains(&format!(" height={height} "));
    if is_told(LONG_CHAIN) {
        Cut::TooLate
    } else if is_told(PAST_THE_FIRST_COINS_WRITTEN) {
        Cut::InTheMiddle
    } else {
        Cut::TooEarly
    }
}

/// Starts to read the files of `directory` again, and kills the node on its way to the last block, once it has written coins. The log says when:
/// a node starts in two seconds or in three, and then all its blocks take less than one. Too late, it tries again.
fn cut_in_the_middle(directory: &Path, options: &[&str]) {
    const MOST_TRIES: usize = 60;
    let past_the_first_coins = format!(" height={PAST_THE_FIRST_COINS_WRITTEN} ");
    for _ in 0..MOST_TRIES {
        let length = length_of_the_log(directory);
        kill_once_told(directory, &with_reindex(options), &past_the_first_coins);
        if cut_told_after(directory, length) == Cut::InTheMiddle {
            return;
        }
    }
    panic!("never cut in the middle");
}

fn length_of_the_log(directory: &Path) -> usize {
    let log = std::fs::metadata(directory.join("regtest/debug.log")).unwrap();
    usize::try_from(log.len()).unwrap()
}

/// Killed while it reads its files, wipes what was made from them or writes their index, the node starts again without the option, with all that it had.
#[test]
fn breaking_a_kill_before_the_first_block_loses_nothing() {
    /// The kills are as far from one another as this part of the time that the new index takes, and go a little further than it.
    const PARTS: u32 = 16;
    let options = ALONE_WITH_COINS_ON_DISK;
    let mut node = Daemon::start_with("reindex-killed-early", &options);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let directory = node.directory.clone();
    node.leave();
    let whole = kill_once_told(&directory, &with_reindex(&options), "Reindexing finished");
    for part in 1..=PARTS + 1 {
        let delay = whole * part / PARTS;
        start_and_kill(&directory, &with_reindex(&options), delay);

        let mut again = Daemon::start_in(&directory, &options);
        wait_for_height(&mut again, BLOCK_COUNT);
        assert_eq!(coins_of(&mut again), coins, "killed after {delay:?}");
        again.leave();
    }
}

/// The node is killed on its way to its last block, then started without the option: it ends as a node that was never cut, with the same coins
/// and the same blocks to take back.
#[test]
fn derived_a_node_killed_in_the_middle_ends_as_one_that_was_not() {
    for options in [ALONE_WITH_COINS_IN_MEMORY, ALONE_WITH_COINS_ON_DISK] {
        let mut node = Daemon::start_with("reindex-never-cut", &options);
        mine(&mut node, LONG_CHAIN);
        let directory = node.directory.clone();
        node.leave();
        let cut_directory = daemon::fresh_directory("reindex-cut");
        copy_directory(&directory.join("regtest"), &cut_directory.join("regtest"));

        cut_in_the_middle(&cut_directory, &options);

        let mut cut = Daemon::start_in(&cut_directory, &options);
        let mut never_cut = Daemon::start_in(&directory, &with_reindex(&options));
        let tip = wait_for_height(&mut never_cut, LONG_CHAIN);
        assert_eq!(wait_for_height(&mut cut, LONG_CHAIN), tip);
        let coins = coins_of(&mut never_cut);
        assert_eq!(coins_of(&mut cut), coins);
        for ended in [&mut cut, &mut never_cut] {
            ended.expect("invalidateblock", &json!([tip]));
        }
        assert_eq!(height_of(&mut cut), LONG_CHAIN - 1);
        assert_eq!(coins_of(&mut cut), coins_of(&mut never_cut));
    }
}

/// The rules of the witnesses are moved under the last block: those above were never judged by them, and the node asks for it before it goes on.
#[test]
fn breaking_blocks_older_than_the_rules_of_the_witnesses_are_to_be_judged_again() {
    let late = [ALONE, "-testactivationheight=segwit@10"];
    let early = [ALONE, "-testactivationheight=segwit@5"];
    let mut node = Daemon::start_with("witness-rules", &late);
    mine(&mut node, 8);
    let directory = node.directory.clone();
    node.leave();

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &early);

    let told = "Witness data for blocks after height 5 requires validation. Please restart with -reindex..\nPlease restart with -reindex or -reindex-chainstate to recover.";
    assert!(refusal.contains(told), "{refusal}");
    let mut again = Daemon::start_in(&directory, &late);
    wait_for_height(&mut again, 8);
    again.restart(&with_reindex(&early));
    // From there on, a block that promises witnesses has none.
    wait_for_height(&mut again, 4);
    again.restart(&early);
    assert_eq!(height_of(&mut again), 4);
}

fn copy_directory(original: &Path, copy: &Path) {
    std::fs::create_dir_all(copy).unwrap();
    for entry in std::fs::read_dir(original).unwrap() {
        let entry = entry.unwrap();
        let copied = copy.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_directory(&entry.path(), &copied);
        } else {
            std::fs::copy(entry.path(), copied).unwrap();
        }
    }
}

/// The index of the blocks is damaged, or gone, and with it the file that says how they are written: the block files are enough.
#[test]
fn inverse_a_node_that_lost_the_index_of_its_blocks_finds_them_again() {
    let mut node = Daemon::start_with("reindex-lost", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let blocks = blocks_of(&node);
    let damages: [&dyn Fn(); 2] = [&|| damage(&blocks.join(INDEX), 300), &|| {
        std::fs::remove_file(blocks.join(INDEX)).unwrap();
        std::fs::remove_file(blocks.join(ENCODING)).unwrap();
    }];
    for damaged in damages {
        node.restart_after(&with_reindex(&ALONE_WITH_COINS_ON_DISK), damaged);

        wait_for_height(&mut node, BLOCK_COUNT);
        assert_eq!(coins_of(&mut node), coins);
    }
}

/// The list of the blocks is damaged, and a block with it: the node says to start once with `-reindex`. Done, it is back at the tip, and a peer gave
/// that block alone.
#[test]
fn passing_what_the_refusal_says_brings_the_node_back() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let connect = format!("-connect=127.0.0.1:{port}");
    let mut giver = Daemon::start_with("reindex-advice-giver", &["-listen=1", &bind]);
    mine(&mut giver, BLOCK_COUNT);
    let mut node = Daemon::start_with("reindex-advice", &[&connect]);
    let tip = wait_for_height(&mut node, BLOCK_COUNT);
    let (directory, blocks) = (node.directory.clone(), blocks_of(&node));
    node.leave();
    damage(&blocks.join(INDEX), 300);
    damage(&blocks.join(FIRST_BLOCK_FILE), 600);

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &[&connect]);

    assert!(
        refusal.contains("Otherwise start once with -reindex"),
        "{refusal}"
    );
    let mut again = Daemon::start_in(&directory, &with_reindex(&[&connect]));
    assert_eq!(wait_for_height(&mut again, BLOCK_COUNT), tip);
    assert_eq!(coins_of(&mut again), coins_of(&mut giver));
    let peers = giver.expect("getpeerinfo", &json!([]));
    let sent_bytes = peers[0]["bytessent_per_msg"]["block"].as_u64().unwrap();
    assert!((1..1_000).contains(&sent_bytes), "{sent_bytes}");
}

/// A node that deletes its old blocks has nothing to begin with: it is told to start over, and `-reindex` is not named.
#[test]
fn neutral_a_node_that_prunes_is_told_to_start_over() {
    let pruning = ["-connect=0", "-prune=550"];
    let mut node = Daemon::start_with("reindex-advice-pruned", &pruning);
    mine(&mut node, 5);
    let (directory, blocks) = (node.directory.clone(), blocks_of(&node));
    node.leave();
    damage(&blocks.join(INDEX), 300);

    let refusal = refusal_to_go_on(Network::Regtest, &directory, &pruning);

    let told = "Otherwise remove the folders blocks and chainstate (or utxo-set.bin), leave the wallets, and start again: the node downloads and validates the chain anew.";
    assert!(refusal.contains(told), "{refusal}");
    assert!(!refusal.contains(REINDEX), "{refusal}");
}

/// A node that deletes its old blocks starts from the first one again, and keeps those it has for when their turn comes.
#[test]
fn derived_a_node_that_pruned_starts_again_from_the_first_block() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let connect = format!("-connect=127.0.0.1:{port}");
    let mut giver = Daemon::start_with("reindex-pruned-giver", &["-listen=1", &bind]);
    mine(&mut giver, 800);
    let pruned = ["-prune=1", "-fastprune=1"];
    let mut node = Daemon::start_with("reindex-pruned", &[&pruned[..], &[&connect]].concat());
    let tip = wait_for_height(&mut node, 800);
    node.expect("pruneblockchain", &json!([500]));

    node.restart(&with_reindex(&[&pruned[..], &["-connect=0"]].concat()));

    assert_eq!(height_of(&mut node), 0);
    let header = node.expect("getblockheader", &json!([tip]));
    assert_eq!(header["height"], 800);
    node.restart(&[&pruned[..], &[&connect]].concat());
    assert_eq!(wait_for_height(&mut node, 800), tip);
    assert_eq!(coins_of(&mut node), coins_of(&mut giver));
}
