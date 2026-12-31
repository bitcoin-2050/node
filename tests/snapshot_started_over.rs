//! A node that started from a snapshot, when its coins go: what is beside them says what they were, and what is left of a first life.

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

use daemon::{Daemon, Network, local_ports::unused_local_port, refusal_to_go_on};
use serde_json::{Value, json};

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ON_THE_DISK: &str = "-utxo-state=disk";
const ALONE: &str = "-connect=0";
const WHOLE: &str = "-prune=0";
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);
/// The folders beside the wallets that a node may be told to remove.
const FOLDERS: [&str; 4] = ["blocks", "chainstate", "archive", "background"];

fn chainstates_of(node: &mut Daemon) -> Vec<Value> {
    let told = node.expect("getchainstates", &json!([]));
    told["chainstates"].as_array().unwrap().clone()
}

/// Whether `node` says that one of its chainstates has a history that it did not check yet.
fn has_a_history_to_check(node: &mut Daemon) -> bool {
    let chainstates = chainstates_of(node);
    chainstates
        .iter()
        .any(|chainstate| chainstate["validated"] == json!(false))
}

/// A node whose blocks are those of the snapshot, and what the others start with.
struct Source {
    /// It serves its blocks for as long as this is held.
    _running: Daemon,
    peer: String,
    base_height: Value,
    base_hash: String,
    snapshot: String,
    /// What the snapshot has to be.
    anchor: String,
}

impl Source {
    fn start(name: &str) -> Source {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut node = Daemon::start_with(name, &[ALONE, ON_THE_DISK, WHOLE, "-listen=1", &bind]);
        node.expect("generatetoaddress", &json!([20, ANYBODY]));
        let base = node.expect("gettxoutsetinfo", &json!(["hash_serialized_3"]));
        let written = node.expect("dumptxoutset", &json!(["base.dat", "latest"]));
        let base_hash = base["bestblock"].as_str().unwrap().to_owned();
        Source {
            _running: node,
            peer: format!("-connect=127.0.0.1:{port}"),
            snapshot: format!("-snapshot={}", written["path"].as_str().unwrap()),
            anchor: format!(
                "-regtest-snapshot-anchor={}:{base_hash}:{}",
                base["height"],
                base["hash_serialized_3"].as_str().unwrap()
            ),
            base_height: base["height"].clone(),
            base_hash,
        }
    }

    /// The directory of a node that has the coins of the snapshot, and nobody to give it the blocks under them.
    fn node_without_its_history(&self, name: &str) -> PathBuf {
        let options = [ALONE, ON_THE_DISK, &self.snapshot, &self.anchor];
        let node = Daemon::start_with(name, &options);
        let directory = node.directory.clone();
        node.leave();
        directory
    }

    fn wait_until_the_history_is_checked(&self, node: &mut Daemon) {
        let started = Instant::now();
        loop {
            let chainstates = chainstates_of(node);
            let is_checked = chainstates.len() == 1
                && chainstates[0]["validated"] == json!(true)
                && chainstates[0]["bestblockhash"] == json!(self.base_hash);
            if is_checked {
                return;
            }
            assert!(started.elapsed() < PATIENCE, "{chainstates:?}");
            std::thread::sleep(POLL);
        }
    }
}

#[test]
fn neutral_a_snapshot_has_a_history_to_check_at_each_start() {
    let source = Source::start("started-again-source");
    let directory = source.node_without_its_history("started-again");

    let mut node = Daemon::start_in(
        &directory,
        &[ALONE, ON_THE_DISK, &source.snapshot, &source.anchor],
    );

    assert!(has_a_history_to_check(&mut node));
}

/// The coins of the snapshot are still there: they are no surer than before.
#[test]
fn breaking_a_reindex_that_fails_does_not_make_a_snapshot_validated() {
    let source = Source::start("reindex-refused-source");
    let directory = source.node_without_its_history("reindex-refused");
    let blocks = directory.join("regtest/blocks");
    let reindex = format!("-reindex-chainstate={}", blocks.display());
    let tip_height = format!("-tip-height={}", source.base_height);
    let tip_hash = format!("-tip-hash={}", source.base_hash);
    let options = [ALONE, ON_THE_DISK, &reindex, &tip_height, &tip_hash];

    refusal_to_go_on(Network::Regtest, &directory, &options);

    let mut node = Daemon::start_in(
        &directory,
        &[ALONE, ON_THE_DISK, &source.snapshot, &source.anchor],
    );
    assert!(has_a_history_to_check(&mut node));
}

/// Its coins are damaged before the history is checked: what is there of the history goes too, or the next start takes it for its own.
#[test]
fn breaking_coins_damaged_under_a_history_name_its_folder() {
    let source = Source::start("damaged-early-source");
    let directory = source.node_without_its_history("damaged-early");
    change_the_manifest_of(&directory.join("regtest"));

    let options = [ALONE, ON_THE_DISK, &source.snapshot, &source.anchor];
    let refusal = refusal_to_go_on(Network::Regtest, &directory, &options);

    let advice = "remove the folders blocks and background and the folder chainstate, leave";
    assert!(refusal.contains(advice), "{refusal}");
}

fn change_the_manifest_of(directory: &Path) {
    let manifest = directory.join("chainstate/MANIFEST");
    let mut bytes = std::fs::read(&manifest).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    std::fs::write(&manifest, bytes).unwrap();
}

/// Its coins are damaged once the history is checked and kept. It is told what to remove, starts from the snapshot again, checks the history again, and
/// starts the time after as well.
#[test]
fn breaking_a_node_told_to_start_over_starts_more_than_once() {
    let source = Source::start("started-over-source");
    let options = [
        source.peer.as_str(),
        ON_THE_DISK,
        WHOLE,
        &source.snapshot,
        &source.anchor,
    ];
    let mut node = Daemon::start_with("started-over", &options);
    source.wait_until_the_history_is_checked(&mut node);
    node.restart(&options);
    let directory = node.directory.join("regtest");
    let data_directory = node.directory.clone();
    node.leave();
    change_the_manifest_of(&directory);

    let refusal = refusal_to_go_on(Network::Regtest, &data_directory, &options);
    let (_, advice) = refusal.rsplit_once("remove ").unwrap();
    let (to_remove, _) = advice.split_once(", leave").unwrap();
    for name in FOLDERS {
        if to_remove.contains(name) {
            std::fs::remove_dir_all(directory.join(name)).unwrap();
        }
    }

    let mut started_over = Daemon::start_in(&data_directory, &options);
    source.wait_until_the_history_is_checked(&mut started_over);
    started_over.restart(&options);
    source.wait_until_the_history_is_checked(&mut started_over);
}
