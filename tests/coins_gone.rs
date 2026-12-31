//! The coins are gone and the blocks are still there, a folder not mounted or left out of a copy: the node says it, and makes its coins
//! again from its own files, with nobody to ask.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::path::Path;

use daemon::local_ports::unused_local_port;
use daemon::{Daemon, Network, refusal_to_go_on};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// A block made in the same second for the same address is the same block: the other chain pays this one.
const SOMEBODY_ELSE: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";
const ALONE: [&str; 1] = ["-connect=0"];
const ALONE_WITH_COINS_IN_MEMORY: [&str; 2] = ["-connect=0", "-utxo-state=memory"];
const ALONE_WITH_COINS_ON_DISK: [&str; 2] = ["-connect=0", "-utxo-state=disk"];
/// What the names of the files of the coins start with, kept in memory, and their folder, kept on the disk.
const NAME_OF_THE_COINS: &str = "utxo-set";
const FOLDER_OF_THE_COINS: &str = "chainstate";
const WAIT_MS: u64 = 60_000;
const BLOCK_COUNT: u32 = 150;
/// What the node writes when it finds its blocks without their coins.
const WARNING_OF_LOST_COINS: &str = "its coins are gone";
/// What it writes when its files cannot give them back.
const WARNING_OF_NO_WAY_BACK: &str = "cannot be made again";
/// What it writes when it is asked for its coins in the form it does not have.
const NOTICE_OF_THE_OTHER_FORM: &str = "starts its chain again from the first block";

fn mine(node: &mut Daemon, block_count: u32) {
    node.expect("generatetoaddress", &json!([block_count, ANYBODY]));
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

/// The coins of `node`: how many, their amount, and the hash of them all.
fn coins_of(node: &mut Daemon) -> Value {
    let mut said = node.expect("gettxoutsetinfo", &json!(["muhash"]));
    said.as_object_mut().unwrap().remove("disk_size");
    said
}

/// Removes every file and folder of the coins in `directory`, that of the chain, whatever their form.
fn remove_the_coins(directory: &Path) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with(NAME_OF_THE_COINS) {
            std::fs::remove_file(&path).unwrap();
        }
        if name.starts_with(FOLDER_OF_THE_COINS) && path.is_dir() {
            std::fs::remove_dir_all(&path).unwrap();
        }
    }
}

/// What a node of 150 blocks had before its coins were removed, and the node started again alone without them.
struct WithoutItsCoins {
    tip: Value,
    coins: Value,
    node: Daemon,
}

fn node_started_without_its_coins(name: &str, arguments: &[&str]) -> WithoutItsCoins {
    let mut node = Daemon::start_with(name, arguments);
    mine(&mut node, BLOCK_COUNT);
    let tip = node.expect("getbestblockhash", &json!([]));
    let coins = coins_of(&mut node);
    let directory = node.directory.join("regtest");
    node.restart_after(arguments, || remove_the_coins(&directory));
    WithoutItsCoins { tip, coins, node }
}

/// The file of the coins is gone: the node comes back to its tip with the same coins, alone, and goes on.
#[test]
fn passing_a_node_without_its_coins_makes_them_again_from_its_own_blocks() {
    let mut started = node_started_without_its_coins("coins-gone", &ALONE);
    let node = &mut started.node;

    let reached = node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));

    assert_eq!(reached["hash"], started.tip);
    assert_eq!(coins_of(node), started.coins);
    mine(node, 1);
    assert_eq!(height_of(node), BLOCK_COUNT + 1);
}

/// The same with the coins kept on the disk, their folder gone.
#[test]
fn inverse_a_node_without_the_folder_of_its_coins_makes_it_again() {
    let mut started =
        node_started_without_its_coins("coins-folder-gone", &ALONE_WITH_COINS_ON_DISK);
    let node = &mut started.node;

    let reached = node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));

    assert_eq!(reached["hash"], started.tip);
    assert_eq!(coins_of(node), started.coins);
    mine(node, 1);
    assert_eq!(height_of(node), BLOCK_COUNT + 1);
}

/// It says so, once, as a warning that names the block it goes back to.
#[test]
fn derived_the_log_warns_that_the_coins_are_gone_and_names_the_block() {
    let mut started = node_started_without_its_coins("coins-gone-said", &ALONE);
    started
        .node
        .expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));

    let log = started.node.log();

    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(WARNING_OF_LOST_COINS))
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("[warning]"), "{}", warnings[0]);
    assert!(
        warnings[0].contains(&format!("block {BLOCK_COUNT} ")),
        "{}",
        warnings[0]
    );
    assert!(
        warnings[0].contains(started.tip.as_str().unwrap()),
        "{}",
        warnings[0]
    );
}

/// A node that starts for the first time, or again with its coins, has lost nothing and says nothing of it.
#[test]
fn neutral_a_node_with_its_coins_or_without_any_block_says_nothing() {
    let mut node = Daemon::start_with("coins-there", &ALONE);
    assert_eq!(height_of(&mut node), 0);
    mine(&mut node, 5);

    node.restart(&ALONE);

    assert_eq!(height_of(&mut node), 5);
    let log = node.log();
    assert!(!log.contains(WARNING_OF_LOST_COINS), "{log}");
    assert!(!log.contains(WARNING_OF_NO_WAY_BACK), "{log}");
}

/// Coins kept in the other form are not coins gone: asked for the form it does not have, a node says nothing of lost coins. What
/// it does of its chain then is the matter of `state_form_kept.rs`.
#[test]
fn neutral_coins_kept_in_the_other_form_are_not_coins_gone() {
    let mut node = Daemon::start_with("coins-in-the-other-form", &ALONE_WITH_COINS_IN_MEMORY);
    mine(&mut node, 5);

    node.restart(&ALONE_WITH_COINS_ON_DISK);

    let log = node.log();
    assert!(log.contains(NOTICE_OF_THE_OTHER_FORM), "{log}");
    assert!(!log.contains(WARNING_OF_LOST_COINS), "{log}");
}

/// What the log says of a stored block that no longer reads.
const WARNING_OF_A_DAMAGED_BLOCK: &str = "is damaged on the disk";

/// The messages that carry a block, whole or in parts.
const MESSAGES_OF_BLOCKS: [&str; 3] = ["block", "cmpctblock", "blocktxn"];

/// With a peer that holds the whole chain, a node without its coins asks it for none of the blocks it has in its own files.
#[test]
fn breaking_a_node_without_its_coins_asks_its_peer_for_no_block_it_has() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let mut source = Daemon::start_with("coins-gone-source", &["-connect=0", "-listen=1", &bind]);
    mine(&mut source, BLOCK_COUNT);
    let tip = source.expect("getbestblockhash", &json!([]));
    let connect = format!("-connect=127.0.0.1:{port}");
    let beside_the_source = [connect.as_str()];
    let mut node = Daemon::start_with("coins-gone-beside", &beside_the_source);
    let synced = node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(synced["hash"], tip);
    let directory = node.directory.join("regtest");

    node.restart_after(&beside_the_source, || remove_the_coins(&directory));

    let reached = node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(reached["hash"], tip);
    let peers = source.expect("getpeerinfo", &json!([]));
    let peers = peers.as_array().unwrap();
    assert_eq!(peers.len(), 1, "{peers:?}");
    for message in MESSAGES_OF_BLOCKS {
        let sent = &peers[0]["bytessent_per_msg"][message];
        assert_eq!(*sent, Value::Null, "{message}");
    }
}

/// Changes one byte of the last record of `file_name`, among the files of the blocks of the chain in `directory`.
fn damage_the_last_record(directory: &Path, file_name: &str) {
    let file = directory.join("blocks").join(file_name);
    let mut bytes = std::fs::read(&file).unwrap();
    // The file is longer than what is written in it: the last record ends at the last byte that is not zero.
    let end_of_the_records = bytes.iter().rposition(|byte| *byte != 0).unwrap();
    bytes[end_of_the_records - 10] ^= 1;
    std::fs::write(&file, bytes).unwrap();
}

fn damage_the_last_block(directory: &Path) {
    damage_the_last_record(directory, "blocks-00000.dat");
}

/// The coins are gone and a block of the files is damaged: the node says that its files cannot give the coins back, and which
/// file, and still answers.
#[test]
fn breaking_files_that_cannot_give_the_coins_back_are_said_so() {
    let mut node = Daemon::start_with("coins-gone-block-damaged", &ALONE);
    mine(&mut node, BLOCK_COUNT);
    let directory = node.directory.join("regtest");

    node.restart_after(&ALONE, || {
        remove_the_coins(&directory);
        damage_the_last_block(&directory);
    });

    assert!(height_of(&mut node).as_u64().unwrap() < u64::from(BLOCK_COUNT));
    let log = node.log();
    let refusals: Vec<&str> = log
        .lines()
        .filter(|line| line.contains(WARNING_OF_NO_WAY_BACK))
        .collect();
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(refusals[0].contains("[warning]"), "{}", refusals[0]);
    assert!(
        refusals[0].contains(&format!("block {BLOCK_COUNT}:")),
        "{}",
        refusals[0]
    );
    assert!(refusals[0].contains("blocks-00000.dat"), "{}", refusals[0]);
}

/// A block of the files is damaged above the coins: alone, the node goes up to the block under it, stays there, and starts again as often as one wants.
/// With a peer it gets the block again, and its files are whole from then on.
#[test]
fn breaking_a_damaged_block_above_the_coins_is_asked_for_again() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let mut source = Daemon::start_with("block-above-source", &["-connect=0", "-listen=1", &bind]);
    mine(&mut source, BLOCK_COUNT);
    let connect = format!("-connect=127.0.0.1:{port}");
    let beside_the_source = [connect.as_str()];
    let mut node = Daemon::start_with("block-above-the-coins", &beside_the_source);
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    let directory = node.directory.join("regtest");

    node.restart_after(&ALONE, || {
        remove_the_coins(&directory);
        damage_the_last_block(&directory);
    });
    node.expect("waitforblockheight", &json!([BLOCK_COUNT - 1, WAIT_MS]));
    // Time to go one block too far.
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert_eq!(height_of(&mut node), BLOCK_COUNT - 1);
    node.restart_after(&ALONE, || {});
    assert_eq!(height_of(&mut node), BLOCK_COUNT - 1);

    node.restart_after(&beside_the_source, || {});
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    node.restart_after(&ALONE, || {});
    assert_eq!(height_of(&mut node), BLOCK_COUNT);
}

/// The same without a new start: a peer that comes later brings the block.
#[test]
fn inverse_a_damaged_block_comes_back_with_the_first_peer() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let mut source = Daemon::start_with("block-later-source", &["-connect=0", "-listen=1", &bind]);
    mine(&mut source, BLOCK_COUNT);
    let connect = format!("-connect=127.0.0.1:{port}");
    let mut node = Daemon::start_with("block-comes-later", &[connect.as_str()]);
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    let directory = node.directory.join("regtest");
    node.restart_after(&ALONE, || {
        remove_the_coins(&directory);
        damage_the_last_block(&directory);
    });
    node.expect("waitforblockheight", &json!([BLOCK_COUNT - 1, WAIT_MS]));

    let address = format!("127.0.0.1:{port}");
    node.expect("addnode", &json!([address, "onetry"]));

    let reached = node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(reached["height"], json!(BLOCK_COUNT));
    let log = node.log();
    assert_eq!(log.matches(WARNING_OF_A_DAMAGED_BLOCK).count(), 1, "{log}");
    node.restart_after(&ALONE, || {});
    assert_eq!(height_of(&mut node), BLOCK_COUNT);
}

/// The peer is there from the start: it gives the whole chain again, and what it gives takes the place of the damaged block. Left there, that one would be
/// found at the next start.
#[test]
fn derived_the_block_that_a_peer_gives_again_is_the_one_kept() {
    let port = unused_local_port();
    let bind = format!("-bind=127.0.0.1:{port}");
    let mut source = Daemon::start_with("block-again-source", &["-connect=0", "-listen=1", &bind]);
    mine(&mut source, BLOCK_COUNT);
    let connect = format!("-connect=127.0.0.1:{port}");
    let beside_the_source = [connect.as_str()];
    let mut node = Daemon::start_with("block-given-again", &beside_the_source);
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    let directory = node.directory.join("regtest");

    node.restart_after(&beside_the_source, || {
        remove_the_coins(&directory);
        damage_the_last_block(&directory);
    });
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    node.restart(&ALONE);

    assert_eq!(height_of(&mut node), BLOCK_COUNT);
    assert_eq!(node.expect("verifychain", &json!([4, 0])), json!(true));
}

/// The coins put back from an older copy, and the undo data of the last block damaged: the connection of the block makes it again. Kept, it would be found
/// at the next start, and the owner told to remove everything.
#[test]
fn breaking_damaged_undo_data_above_the_coins_is_written_again() {
    let mut node = Daemon::start_with("undo-above-the-coins", &ALONE_WITH_COINS_IN_MEMORY);
    mine(&mut node, BLOCK_COUNT - 10);
    let directory = node.directory.join("regtest");
    let coins = directory.join("utxo-set.bin");
    let older = directory.join("older-coins");
    node.restart_after(&ALONE_WITH_COINS_IN_MEMORY, || {
        std::fs::copy(&coins, &older).unwrap();
    });
    mine(&mut node, 10);

    node.restart_after(&ALONE_WITH_COINS_IN_MEMORY, || {
        std::fs::rename(&older, &coins).unwrap();
        damage_the_last_record(&directory, "undo-00000.dat");
    });
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    node.restart(&ALONE_WITH_COINS_IN_MEMORY);

    assert_eq!(height_of(&mut node), BLOCK_COUNT);
    assert_eq!(node.expect("verifychain", &json!([4, 0])), json!(true));
}

/// The folder of the coins is a link to another disk, which came back empty: the coins are made again there, and not on the disk of the link.
#[cfg(unix)]
#[test]
fn neutral_the_coins_made_again_stay_behind_their_link() {
    let mut node = Daemon::start_with("coins-behind-a-link", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, 10);
    let folder = node.directory.join("regtest/chainstate");
    let other_disk = node.directory.join("other-disk");

    node.restart_after(&ALONE_WITH_COINS_ON_DISK, || {
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::create_dir(&other_disk).unwrap();
        std::os::unix::fs::symlink(&other_disk, &folder).unwrap();
    });
    node.expect("waitforblockheight", &json!([10, WAIT_MS]));

    assert!(folder.is_symlink());
    assert!(std::fs::read_dir(&other_disk).unwrap().next().is_some());
}

/// The small file that names the chain is lost, and its owner does what the refusal says: writes that word alone in it. An editor ends it with a new line.
#[test]
fn passing_the_name_of_the_chain_written_by_hand_is_read() {
    let mut node = Daemon::start_with("chain-named-by-hand", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, 10);
    let name = node.directory.join("regtest/chainstate.chain");

    for written in ["regtest\n", "regtest\r\n", " regtest "] {
        node.restart_after(&ALONE_WITH_COINS_ON_DISK, || {
            std::fs::write(&name, written).unwrap();
        });

        assert_eq!(height_of(&mut node), 10, "{written:?}");
    }
}

/// The undo data of the last block is damaged, and the node has every block: its coins removed, they are made again, and that data with them. Nothing is
/// asked of any peer.
#[test]
fn breaking_damaged_undo_data_is_made_again_with_the_coins() {
    let mut node = Daemon::start_with("undo-with-the-coins", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let directory = node.directory.join("regtest");

    node.restart_after(&ALONE_WITH_COINS_ON_DISK, || {
        remove_the_coins(&directory);
        damage_the_last_record(&directory, "undo-00000.dat");
    });
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    node.restart(&ALONE_WITH_COINS_ON_DISK);

    assert_eq!(height_of(&mut node), BLOCK_COUNT);
    assert_eq!(coins_of(&mut node), coins);
    assert_eq!(node.expect("verifychain", &json!([4, 0])), json!(true));
}

/// A copy put back by another user: the blocks are whole, and the system does not let the node read them. Nothing is to remove.
#[cfg(unix)]
#[test]
fn breaking_blocks_that_the_system_keeps_from_the_node_are_not_called_corrupted() {
    use std::os::unix::fs::PermissionsExt;

    let mut node = Daemon::start_with("blocks-of-another-user", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, 10);
    let data_directory = node.directory.clone();
    node.leave();
    let blocks = data_directory.join("regtest/blocks/blocks-00000.dat");
    std::fs::set_permissions(&blocks, std::fs::Permissions::from_mode(0o000)).unwrap();

    let refusal = refusal_to_go_on(Network::Regtest, &data_directory, &ALONE_WITH_COINS_ON_DISK);

    assert!(refusal.contains("permission denied"), "{refusal}");
    assert!(!refusal.contains("remove the blocks"), "{refusal}");
    std::fs::set_permissions(&blocks, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut read_again = Daemon::start_in(&data_directory, &ALONE_WITH_COINS_ON_DISK);
    assert_eq!(height_of(&mut read_again), 10);
}

/// How many blocks stood above the one that the operator refuses.
const BLOCKS_ABOVE_THE_REFUSED: u32 = 1;

/// The operator refused a block and the node went back under it; then its coins are gone. The coins made again are those of the
/// chain it was on, under the refused block: what followed that block was connected once, and is not connected again.
#[test]
fn breaking_a_block_refused_by_the_operator_is_not_connected_again_with_the_coins() {
    let mut node = Daemon::start_with("coins-gone-under-a-refusal", &ALONE);
    mine(&mut node, BLOCK_COUNT);
    let refused_height = BLOCK_COUNT - BLOCKS_ABOVE_THE_REFUSED;
    let refused = node.expect("getblockhash", &json!([refused_height]));
    node.expect("invalidateblock", &json!([refused]));
    let height_kept = refused_height - 1;
    assert_eq!(height_of(&mut node), height_kept);
    let tip = node.expect("getbestblockhash", &json!([]));
    let coins = coins_of(&mut node);
    let directory = node.directory.join("regtest");

    node.restart_after(&ALONE, || remove_the_coins(&directory));
    let reached = node.expect("waitforblockheight", &json!([height_kept, WAIT_MS]));

    assert_eq!(reached["hash"], tip);
    assert_eq!(height_of(&mut node), height_kept);
    assert_eq!(coins_of(&mut node), coins);
    let log = node.log();
    let warning = log
        .lines()
        .find(|line| line.contains(WARNING_OF_LOST_COINS))
        .unwrap();
    assert!(
        warning.contains(&format!("block {height_kept} ")),
        "{warning}"
    );
}

/// The block of `node` on its tip, and the coins its chain gives.
fn tip_and_coins_of(node: &mut Daemon) -> (Value, Value) {
    let tip = node.expect("getbestblockhash", &json!([]));
    (tip, coins_of(node))
}

/// Two chains of the same work, both connected once, and the operator prefers the second; then the coins are gone. A preference
/// is not written: the coins made again are those of the chain known first, whole, the log names its last block, and the operator
/// may prefer the other chain again.
#[test]
fn derived_of_two_chains_of_the_same_work_the_one_known_first_gives_the_coins() {
    let mut node = Daemon::start_with("coins-gone-of-two-chains", &ALONE);
    mine(&mut node, BLOCK_COUNT);
    let first = tip_and_coins_of(&mut node);
    node.expect("invalidateblock", &json!([first.0]));
    node.expect("generatetoaddress", &json!([1, SOMEBODY_ELSE]));
    let second = tip_and_coins_of(&mut node);
    node.expect("reconsiderblock", &json!([first.0]));
    assert_eq!(tip_and_coins_of(&mut node), first);
    node.expect("preciousblock", &json!([second.0]));
    assert_eq!(tip_and_coins_of(&mut node), second);
    let directory = node.directory.join("regtest");

    node.restart_after(&ALONE, || remove_the_coins(&directory));
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));

    assert_eq!(tip_and_coins_of(&mut node), first);
    let log = node.log();
    let warning = log
        .lines()
        .find(|line| line.contains(WARNING_OF_LOST_COINS))
        .unwrap();
    assert!(warning.contains(first.0.as_str().unwrap()), "{warning}");
    node.expect("preciousblock", &json!([second.0]));
    assert_eq!(tip_and_coins_of(&mut node), second);
}

const ALONE_AND_PRUNING: [&str; 4] = ["-connect=0", "-utxo-state=disk", "-fastprune", "-prune=1"];
const BLOCKS_BEFORE_PRUNING: u32 = 1_000;
/// Under the last 288 blocks, which nothing deletes.
const HEIGHT_TO_PRUNE: u32 = 700;

/// Changes a byte of the list of the files of the coins in `directory`, that of the chain: they do not open.
fn damage_the_coins(directory: &Path) {
    let list = directory.join(FOLDER_OF_THE_COINS).join("MANIFEST");
    let mut bytes = std::fs::read(&list).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(list, bytes).unwrap();
}

/// The coins do not open and every block is there: the node has its owner remove the coins alone, and that is enough, with nobody to ask.
#[test]
fn passing_damaged_coins_are_made_again_by_doing_what_the_refusal_says() {
    let mut node = Daemon::start_with("coins-damaged-alone", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let data_directory = node.directory.clone();
    let directory = data_directory.join("regtest");
    node.leave();
    damage_the_coins(&directory);

    let refusal = refusal_to_go_on(Network::Regtest, &data_directory, &ALONE_WITH_COINS_ON_DISK);

    let advice = "Otherwise remove the folder chainstate alone, leave blocks and the wallets, and start again: the node has every block, and makes its coins again from them without downloading anything.";
    assert!(refusal.contains("are not whole"), "{refusal}");
    assert!(refusal.contains(advice), "{refusal}");
    std::fs::remove_dir_all(directory.join(FOLDER_OF_THE_COINS)).unwrap();
    let mut repaired = Daemon::start_in(&data_directory, &ALONE_WITH_COINS_ON_DISK);
    repaired.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut repaired), coins);
}

/// A node that deleted old blocks cannot make its coins again: it says that both folders go, however it is started.
#[test]
fn breaking_damaged_coins_of_a_node_that_pruned_take_the_blocks_with_them() {
    let mut node = Daemon::start_with("coins-damaged-pruned", &ALONE_AND_PRUNING);
    mine(&mut node, BLOCKS_BEFORE_PRUNING);
    node.expect("pruneblockchain", &json!([HEIGHT_TO_PRUNE]));
    let data_directory = node.directory.clone();
    node.leave();
    damage_the_coins(&data_directory.join("regtest"));

    let refusals = [
        refusal_to_go_on(Network::Regtest, &data_directory, &ALONE_AND_PRUNING),
        refusal_to_go_on(Network::Regtest, &data_directory, &ALONE_WITH_COINS_ON_DISK),
    ];

    let advice = "Otherwise remove the folders blocks and chainstate, leave the wallets, and start again: the node downloads and validates the chain anew.";
    for refusal in refusals {
        assert!(refusal.contains(advice), "{refusal}");
    }
}

/// Kept in memory, the coins are one file, whose name the node says.
const FILE_OF_THE_COINS: &str = "utxo-set.bin";
const PRUNING_WITH_COINS_IN_MEMORY: [&str; 4] =
    ["-connect=0", "-utxo-state=memory", "-fastprune", "-prune=1"];

/// Changes four bytes in the middle of the file of the coins in `directory`, that of the chain.
fn damage_the_file_of_the_coins(directory: &Path) {
    let file = directory.join(FILE_OF_THE_COINS);
    let mut bytes = std::fs::read(&file).unwrap();
    let middle = bytes.len() / 2;
    for byte in &mut bytes[middle..middle + 4] {
        *byte ^= 0xff;
    }
    std::fs::write(file, bytes).unwrap();
}

/// What the node says of that file in `directory`, before what its owner does.
fn file_not_whole(directory: &Path) -> String {
    format!(
        "the state file's checksum does not match: damaged.\nThe coins in {} are not whole: they were copied while their node ran, or the disk lost some.\nIf they are a copy, stop that node and copy its directory again. Otherwise ",
        directory.join(FILE_OF_THE_COINS).display()
    )
}

/// The same for the coins kept in memory, whose one file is damaged.
#[test]
fn passing_a_damaged_file_of_coins_is_made_again_by_doing_what_the_refusal_says() {
    let mut node = Daemon::start_with("coins-file-damaged", &ALONE_WITH_COINS_IN_MEMORY);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let data_directory = node.directory.clone();
    let directory = data_directory.join("regtest");
    node.leave();
    damage_the_file_of_the_coins(&directory);

    let refusal = refusal_to_go_on(
        Network::Regtest,
        &data_directory,
        &ALONE_WITH_COINS_IN_MEMORY,
    );

    let advice = "remove the file utxo-set.bin alone, leave blocks and the wallets, and start again: the node has every block, and makes its coins again from them without downloading anything.";
    let told = file_not_whole(&directory) + advice;
    assert!(refusal.contains(&told), "{refusal}");
    std::fs::remove_file(directory.join(FILE_OF_THE_COINS)).unwrap();
    let mut repaired = Daemon::start_in(&data_directory, &ALONE_WITH_COINS_IN_MEMORY);
    repaired.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut repaired), coins);
}

/// Without all its blocks, the node has its owner remove them with the file, and starts from nothing.
#[test]
fn breaking_a_damaged_file_of_coins_of_a_node_that_pruned_takes_the_blocks_with_it() {
    let mut node = Daemon::start_with("coins-file-pruned", &PRUNING_WITH_COINS_IN_MEMORY);
    mine(&mut node, BLOCKS_BEFORE_PRUNING);
    node.expect("pruneblockchain", &json!([HEIGHT_TO_PRUNE]));
    let data_directory = node.directory.clone();
    let directory = data_directory.join("regtest");
    node.leave();
    damage_the_file_of_the_coins(&directory);

    let refusal = refusal_to_go_on(
        Network::Regtest,
        &data_directory,
        &PRUNING_WITH_COINS_IN_MEMORY,
    );

    let advice = "remove the file utxo-set.bin and the folder blocks, leave the wallets, and start again: the node downloads and validates the chain anew.";
    let told = file_not_whole(&directory) + advice;
    assert!(refusal.contains(&told), "{refusal}");
    std::fs::remove_file(directory.join(FILE_OF_THE_COINS)).unwrap();
    std::fs::remove_dir_all(directory.join("blocks")).unwrap();
    let mut from_nothing = Daemon::start_in(&data_directory, &PRUNING_WITH_COINS_IN_MEMORY);
    assert_eq!(height_of(&mut from_nothing), 0);
}

/// Where the file of the coins says its format, after its first eight bytes.
const PLACE_OF_THE_FORMAT: std::ops::Range<usize> = 8..12;

/// A node put back to its former version: nothing is wrong with the coins, and its owner has the choice, the cheaper one first.
#[test]
fn breaking_coins_of_a_later_version_are_said_to_be_so() {
    let mut node = Daemon::start_with("coins-too-new", &ALONE_WITH_COINS_IN_MEMORY);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let data_directory = node.directory.clone();
    node.leave();
    let file = data_directory.join("regtest").join("utxo-set.bin");
    let mut later = std::fs::read(&file).unwrap();
    later[PLACE_OF_THE_FORMAT].copy_from_slice(&3_u32.to_le_bytes());
    std::fs::write(&file, &later).unwrap();

    let refusal = refusal_to_go_on(
        Network::Regtest,
        &data_directory,
        &ALONE_WITH_COINS_IN_MEMORY,
    );

    let place = file.display();
    let told = format!(
        "a later version of the node wrote the coins in {place} (format 3, and this version reads up to 2). Nothing is wrong with them, and nothing was changed: start that version again.\nTo go on with this one, remove {place} alone, leave blocks and the wallets, and start: the node has every block, and makes its coins again from them without downloading anything."
    );
    assert!(refusal.contains(&told), "{refusal}");
    assert_eq!(std::fs::read(&file).unwrap(), later);
    std::fs::remove_file(&file).unwrap();
    let mut without_them = Daemon::start_in(&data_directory, &ALONE_WITH_COINS_IN_MEMORY);
    without_them.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut without_them), coins);
}

/// The coins of a node alone with 150 blocks, before it starts again and once it has, `added` to its options.
fn coins_before_and_after(name: &str, arguments: &[&str], added: &str) -> (Value, Value, Daemon) {
    let mut node = Daemon::start_with(name, arguments);
    mine(&mut node, BLOCK_COUNT);
    let before = coins_of(&mut node);
    let mut with_it = arguments.to_vec();
    with_it.push(added);
    node.restart_after(&with_it, || {});
    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    let after = coins_of(&mut node);
    (before, after, node)
}

/// The operator asks for it, the coins being there: they are wiped, made again, and the same. The node goes on.
#[test]
fn passing_the_coins_are_made_again_when_the_operator_asks() {
    for arguments in [ALONE_WITH_COINS_IN_MEMORY, ALONE_WITH_COINS_ON_DISK] {
        let (before, after, mut node) =
            coins_before_and_after("coins-asked", &arguments, "-reindex-chainstate");

        assert_eq!(after, before);
        assert!(node.log().contains("The coins are wiped"));
        assert!(!node.log().contains(WARNING_OF_LOST_COINS));
        mine(&mut node, 1);
        assert_eq!(height_of(&mut node), BLOCK_COUNT + 1);
    }
}

/// Said with a zero, the option asks for nothing.
#[test]
fn neutral_the_coins_stay_when_the_operator_says_no() {
    let (before, after, node) =
        coins_before_and_after("coins-not-asked", &ALONE, "-reindex-chainstate=0");

    assert_eq!(after, before);
    assert!(!node.log().contains("The coins are wiped"));
}

/// A node that pruned cannot make its coins again: it says which block it lacks, and keeps the coins that it has.
#[test]
fn breaking_a_node_without_all_its_blocks_keeps_the_coins_it_has() {
    let pruned = ["-connect=0", "-prune=1", "-fastprune=1"];
    let mut node = Daemon::start_with("coins-asked-pruned", &pruned);
    mine(&mut node, 800);
    node.expect("pruneblockchain", &json!([500]));
    let coins = coins_of(&mut node);
    let directory = node.directory.clone();
    node.leave();

    let with_it = ["-connect=0", "-fastprune=1", "-reindex-chainstate"];
    let refusal = refusal_to_go_on(Network::Regtest, &directory, &with_it);

    assert!(
        refusal.contains("-reindex-chainstate: the node does not hold block 1"),
        "{refusal}"
    );
    let mut again = Daemon::start_in(&directory, &pruned);
    assert_eq!(coins_of(&mut again), coins);
}

/// Coins damaged on the disk stop a start; with the option, nobody has to remove them by hand.
#[test]
fn inverse_damaged_coins_are_wiped_and_made_again_when_the_operator_asks() {
    let mut node = Daemon::start_with("coins-asked-damaged", &ALONE_WITH_COINS_ON_DISK);
    mine(&mut node, BLOCK_COUNT);
    let coins = coins_of(&mut node);
    let directory = node.directory.join("regtest");

    let with_it = ["-connect=0", "-utxo-state=disk", "-reindex-chainstate"];
    node.restart_after(&with_it, || damage_the_coins(&directory));

    node.expect("waitforblockheight", &json!([BLOCK_COUNT, WAIT_MS]));
    assert_eq!(coins_of(&mut node), coins);
}

/// Without the block assumed valid, or below the work asked for, every script is run: the log says why, as in a first download.
#[test]
fn derived_the_log_says_whether_the_scripts_are_run_while_the_coins_are_made_again() {
    let unknown = format!("-assumevalid={}", "12".repeat(32));
    let cases = [
        ("-assumevalid=0".to_owned(), "assumevalid=0 (always verify)"),
        (unknown, "assumevalid hash not in headers"),
    ];
    for (option, reason) in cases {
        let (_before, _after, mut node) = coins_before_and_after(
            "coins-asked-scripts",
            &["-connect=0", &option],
            "-reindex-chainstate",
        );

        let first = node.expect("getblockhash", &json!([1]));
        let told = format!(
            "Enabling script verification at block #1 ({}): {reason}.",
            first.as_str().unwrap()
        );
        let log = node.log();
        // The first run said it too, when it mined that block.
        let (_first_run, since) = log.split_once("The coins are wiped").unwrap();
        assert!(since.contains(&told), "{told}");
    }
}
