//! `loadtxoutset`: a snapshot takes the place of the coins of a node that runs, and the node goes on.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind, InventoryList, NetworkMessage};
use bitcoin2050_primitives::BlockHash;
use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};
use support::RegtestChain;
use support::rpc_client::{self, RpcClient};
use support::scripted_peer::ScriptedPeer;

const ANYBODY: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ALONE: &str = "-connect=0";
const ON_THE_DISK: &str = "-utxo-state=disk";
/// The blocks that the node has when the snapshot comes.
const HEIGHT_BEFORE: u32 = 5;
const BASE_HEIGHT: u32 = 20;
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const LOADING_FOLDER: &str = "snapshot-loading";
const NOT_LOADED: i64 = -32_603;

/// A node at the block of the snapshot, and what the others need of it.
struct Source {
    node: Daemon,
    peer: String,
    snapshot: PathBuf,
    base_height: u32,
    base_hash: String,
    /// The options of a node that takes this snapshot for a known one.
    trust: [String; 2],
}

impl Source {
    fn start(name: &str) -> Source {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut node = Daemon::start_with(name, &[ALONE, "-prune=0", "-listen=1", &bind]);
        node.expect("generatetoaddress", &json!([BASE_HEIGHT, ANYBODY]));
        Source::at_the_tip_of(node, format!("127.0.0.1:{port}"))
    }

    /// The same node, whose snapshot is of the block after.
    fn one_block_later(self) -> Source {
        let Source { mut node, peer, .. } = self;
        node.expect("generatetoaddress", &json!([1, ANYBODY]));
        Source::at_the_tip_of(node, peer)
    }

    fn at_the_tip_of(mut node: Daemon, peer: String) -> Source {
        let base_height = height_of(&mut node).as_u64().unwrap();
        let file = format!("base-{base_height}.dat");
        let written = node.expect("dumptxoutset", &json!([file, "latest"]));
        let text_of = |field: &str| written[field].as_str().unwrap().to_owned();
        let (snapshot, base_hash) = (text_of("path"), text_of("base_hash"));
        Source {
            node,
            peer,
            trust: [
                format!("-snapshot={snapshot}"),
                format!(
                    "-regtest-snapshot-anchor={base_height}:{base_hash}:{}",
                    text_of("txoutset_hash")
                ),
            ],
            snapshot: PathBuf::from(snapshot),
            base_height: u32::try_from(base_height).unwrap(),
            base_hash,
        }
    }

    fn block_at(&mut self, height: u32) -> Value {
        let hash = self.node.expect("getblockhash", &json!([height]));
        self.node.expect("getblock", &json!([hash, 0]))
    }

    /// The options of a node that knows this snapshot: it has coins, and so does not load it at its start.
    fn options<'words>(&'words self, others: &[&'words str]) -> Vec<&'words str> {
        let mut options = vec![ALONE, ON_THE_DISK, &self.trust[0], &self.trust[1]];
        options.extend(others);
        options
    }

    /// A node with the first blocks, that knows the headers of the others.
    fn node_that_knows_the_headers(&mut self, name: &str, others: &[&str]) -> Daemon {
        let mut node = Daemon::start_with(name, &[ALONE, ON_THE_DISK]);
        for height in 1..=HEIGHT_BEFORE {
            node.expect("submitblock", &json!([self.block_at(height)]));
        }
        node.restart(&self.options(others));
        for height in HEIGHT_BEFORE + 1..=self.base_height {
            node.expect("submitheader", &json!([self.block_at(height)]));
        }
        node
    }

    fn load_in(&self, node: &mut Daemon) -> Value {
        node.expect("loadtxoutset", &json!([self.snapshot]))
    }
}

fn height_of(node: &mut Daemon) -> Value {
    node.expect("getblockcount", &json!([]))
}

fn coins_of(node: &mut Daemon) -> Value {
    let mut said = node.expect("gettxoutsetinfo", &json!(["hash_serialized_3"]));
    said.as_object_mut().unwrap().remove("disk_size");
    said
}

fn chainstates_of(node: &mut Daemon) -> Vec<Value> {
    let told = node.expect("getchainstates", &json!([]));
    told["chainstates"].as_array().unwrap().clone()
}

fn loading_folder_of(node: &Daemon) -> PathBuf {
    node.directory.join("regtest").join(LOADING_FOLDER)
}

fn wait_until_the_history_is_validated(node: &mut Daemon) {
    let started = Instant::now();
    loop {
        let chainstates = chainstates_of(node);
        if chainstates.len() == 1 && chainstates[0]["validated"] == json!(true) {
            return;
        }
        assert!(started.elapsed() < PATIENCE, "{chainstates:?}");
        std::thread::sleep(POLL);
    }
}

#[test]
fn passing_the_node_goes_on_from_the_snapshot_and_validates_the_history_from_where_it_was() {
    let mut source = Source::start("live-source");
    let mut node = source.node_that_knows_the_headers("live", &[]);

    let loaded = source.load_in(&mut node);

    assert_eq!(loaded["coins_loaded"], BASE_HEIGHT);
    assert_eq!(loaded["base_height"], BASE_HEIGHT);
    assert_eq!(loaded["tip_hash"], json!(source.base_hash));
    assert_eq!(loaded["path"], json!(source.snapshot));
    assert_eq!(height_of(&mut node), BASE_HEIGHT);
    assert_eq!(coins_of(&mut node), coins_of(&mut source.node));
    let chainstates = chainstates_of(&mut node);
    assert_eq!(chainstates[0]["blocks"], HEIGHT_BEFORE);
    assert_eq!(chainstates[1]["blocks"], BASE_HEIGHT);
    assert_eq!(chainstates[1]["validated"], json!(false));
    assert!(!loading_folder_of(&node).exists());
    node.expect("addnode", &json!([source.peer, "onetry"]));
    wait_until_the_history_is_validated(&mut node);
    assert_eq!(coins_of(&mut node), coins_of(&mut source.node));
}

/// Asks the node at `address` for the blocks of `hashes`, again and again until it hangs up: how many it gave.
fn blocks_given_until_it_leaves(address: SocketAddr, hashes: &[BlockHash]) -> usize {
    let mut peer = ScriptedPeer::call(address, &RegtestChain::new());
    let entries = hashes.iter().map(|hash| InventoryEntry {
        kind: InventoryKind::WITNESS_BLOCK,
        hash: *hash.as_hash(),
    });
    let asked = NetworkMessage::GetData(InventoryList::new(entries.collect()).unwrap());
    let started = Instant::now();
    while !peer.is_closed && started.elapsed() < PATIENCE {
        let expected = peer.received_blocks.len() + hashes.len();
        if peer.heard.iter().any(|command| command == "verack") {
            peer.send(&asked);
        }
        peer.serve_until(POLL, |peer| peer.received_blocks.len() >= expected);
    }
    peer.received_blocks.len()
}

/// Asks `caller` for the blocks of `hashes`, and for the count of the coins, again and again until `is_over`: how many times the node gave each.
fn answers_until(
    is_over: &AtomicBool,
    mut caller: RpcClient,
    hashes: &[BlockHash],
) -> (usize, usize) {
    let (mut blocks, mut walks) = (0, 0);
    while !is_over.load(Ordering::Acquire) {
        for hash in hashes {
            let block = caller.call("getblock", &json!([hash.to_string(), 0]), PATIENCE);
            blocks += usize::from(block.is_ok());
        }
        let coins = caller.call("gettxoutsetinfo", &json!([]), PATIENCE);
        walks += usize::from(coins.is_ok());
    }
    (blocks, walks)
}

/// Old blocks and the coins are read without a rest, by a peer and by a caller: the node has their files open. It closes them for the change, since Windows gives
/// no other name to a folder that has an open file.
#[test]
fn passing_the_change_is_made_while_old_blocks_and_coins_are_read() {
    let mut source = Source::start("live-read-source");
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let bind = format!("-bind={address}");
    let mut node = source.node_that_knows_the_headers("live-read", &["-listen=1", &bind]);
    let hash_at = |height: u32| {
        let hash = source.node.expect("getblockhash", &json!([height]));
        hash.as_str().unwrap().parse::<BlockHash>().unwrap()
    };
    let hashes: Vec<BlockHash> = (1..=HEIGHT_BEFORE).map(hash_at).collect();
    let caller = node.another_caller();
    let is_over = AtomicBool::new(false);

    let (given_to_the_peer, (blocks, walks)) = std::thread::scope(|scope| {
        let peer = scope.spawn(|| blocks_given_until_it_leaves(address, &hashes));
        let answers = scope.spawn(|| answers_until(&is_over, caller, &hashes));
        std::thread::sleep(10 * POLL);
        source.load_in(&mut node);
        is_over.store(true, Ordering::Release);
        (peer.join().unwrap(), answers.join().unwrap())
    });

    assert!(given_to_the_peer > 0 && blocks > 0 && walks > 0);
    assert_eq!(height_of(&mut node), BASE_HEIGHT);
    assert_eq!(coins_of(&mut node), coins_of(&mut source.node));
    let chainstates = chainstates_of(&mut node);
    assert_eq!(chainstates[0]["blocks"], HEIGHT_BEFORE);
}

/// The usual moment: the node is in its first download, and none of its peers has said a word yet.
#[test]
fn passing_a_node_in_its_first_download_goes_on_from_the_snapshot() {
    let mut source = Source::start("live-first-source");
    let mut node = source.node_that_knows_the_headers("live-first", &[]);
    let silent_peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = format!("-connect={}", silent_peer.local_addr().unwrap());
    let [snapshot, anchor] = &source.trust;
    node.restart(&[ON_THE_DISK, snapshot, anchor, &peer]);

    source.load_in(&mut node);

    let peers = node.expect("getaddednodeinfo", &json!([]));
    assert!(peers.is_array());
    assert_eq!(height_of(&mut node), BASE_HEIGHT);
    assert_eq!(coins_of(&mut node), coins_of(&mut source.node));
    let ended = node.call("stop", &json!([]));
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(node.departure(PATIENCE).unwrap().exit_code, Some(0));
}

/// Each reason in the words of other nodes; the coins stay those of the node, and nothing of the file is left.
#[test]
fn breaking_a_snapshot_refused_says_why_and_changes_nothing() {
    let mut source = Source::start("live-refused-source");
    let mut node = Daemon::start_with("live-refused", &[ALONE, ON_THE_DISK]);
    node.expect("submitblock", &json!([source.block_at(1)]));
    node.restart(&source.options(&[]));
    let coins = coins_of(&mut node);
    let absent = node.directory.join("regtest").join("absent.dat");
    let unopened = format!("Couldn't open file {} for reading.", absent.display());

    node.assert_refused("loadtxoutset", &json!(["absent.dat"]), -8, &unopened);
    let unknown = format!(
        "The base block header ({}) must appear in the headers chain. Make sure all headers are syncing, and call loadtxoutset again",
        source.base_hash
    );
    node.assert_refused(
        "loadtxoutset",
        &json!([source.snapshot]),
        NOT_LOADED,
        &not_loaded(&unknown, &source.snapshot),
    );
    for height in 2..=BASE_HEIGHT {
        node.expect("submitheader", &json!([source.block_at(height)]));
    }
    assert_each_change_of_the_file_is_refused(&mut node, &source.snapshot);

    assert_eq!(coins_of(&mut node), coins);
    assert!(!loading_folder_of(&node).exists());
    assert_eq!(chainstates_of(&mut node).len(), 1);
}

/// What the node says of the snapshot at `path` that it does not load.
fn not_loaded(reason: &str, path: &Path) -> String {
    format!(
        "Unable to load UTXO snapshot: {reason}. ({})",
        path.display()
    )
}

/// The file of `snapshot` cut, longer, then with another last byte.
fn assert_each_change_of_the_file_is_refused(node: &mut Daemon, snapshot: &Path) {
    let whole = std::fs::read(snapshot).unwrap();
    let changed_path = node.directory.join("changed.dat");
    let mut last_byte_changed = whole.clone();
    *last_byte_changed.last_mut().unwrap() ^= 1;
    let changed = [
        (
            whole[..whole.len() - 1].to_vec(),
            "Population failed: Bad snapshot format or truncated snapshot after deserializing 19 coins",
        ),
        (
            [whole.as_slice(), &[0]].concat(),
            "Population failed: Bad snapshot - coins left over after deserializing 20 coins",
        ),
    ];
    for (bytes, reason) in changed {
        std::fs::write(&changed_path, bytes).unwrap();
        let expected = not_loaded(reason, &changed_path);
        node.assert_refused(
            "loadtxoutset",
            &json!([changed_path]),
            NOT_LOADED,
            &expected,
        );
    }
    std::fs::write(&changed_path, last_byte_changed).unwrap();
    let refusal = node
        .call("loadtxoutset", &json!([changed_path]))
        .unwrap_err();
    assert!(
        refusal
            .to_string()
            .contains("Population failed: Bad snapshot content hash: expected")
    );
}

/// An index that reads each block once, from the first one, cannot follow the node on a snapshot. The command says so before it opens the file, in the words of
/// a start with that snapshot, and the node goes on with its index.
#[test]
fn breaking_a_node_that_indexes_its_addresses_takes_no_snapshot_however_it_is_given() {
    let mut source = Source::start("live-indexed-source");
    let mut node = source.node_that_knows_the_headers("live-indexed", &["-addressindex=1"]);
    let reason = "-addressindex reads each block once, from the first one, and a node that starts from a snapshot does not have those under it: go without the snapshot, or start the node without -addressindex";

    for path in [source.snapshot.clone(), node.directory.join("absent.dat")] {
        let expected = not_loaded(reason, &path);
        node.assert_refused("loadtxoutset", &json!([path]), NOT_LOADED, &expected);
    }

    assert!(!loading_folder_of(&node).exists());
    for height in HEIGHT_BEFORE + 1..=BASE_HEIGHT {
        node.expect("submitblock", &json!([source.block_at(height)]));
    }
    let paid = node.expect("getaddresshistory", &json!([ANYBODY]));
    assert_eq!(paid["blocks"][0]["height"], BASE_HEIGHT);
    let directory = daemon::fresh_directory("live-indexed-start");
    let at_a_start = daemon::refusal_to_go_on(
        daemon::Network::Regtest,
        &directory,
        &source.options(&["-addressindex=1"]),
    );
    assert!(at_a_start.contains(reason), "{at_a_start}");
}

/// Asked to stop at any moment of the change, the node stops, by itself and well: its commands of the end are run, and the next start has its own coins or those
/// of the snapshot.
#[test]
fn breaking_a_stop_at_any_moment_of_the_change_stops_the_node() {
    const PARTS: u32 = 10;
    let mut source = Source::start("live-stopped-source");
    let stopped = source.node_that_knows_the_headers("live-stopped", &[]);
    let kept = stopped.directory.clone();
    stopped.leave();
    let mut whole = None;
    for part in 0..=PARTS {
        let directory = daemon::fresh_directory(&format!("live-stopped-{part}"));
        copy_directory(&kept, &directory);
        let ended = directory.join("ended");
        let at_the_end = format!("-shutdownnotify=echo > {}", ended.display());
        let mut node = Daemon::start_in(&directory, &source.options(&[&at_the_end]));
        let Some(time) = whole else {
            let started = Instant::now();
            source.load_in(&mut node);
            whole = Some(started.elapsed());
            continue;
        };
        let mut caller = node.another_caller();
        let mut operator = node.another_caller();
        let path = json!([source.snapshot]);
        let calling = std::thread::spawn(move || caller.call("loadtxoutset", &path, PATIENCE));
        std::thread::sleep(time * part / PARTS);

        let answer = operator.call("stop", &json!([]), PATIENCE);

        assert_eq!(answer.unwrap(), "Bitcoin 2050 stopping", "{part}");
        let left = node.departure(PATIENCE).unwrap();
        assert_eq!(left.exit_code, Some(0), "{part}: {}", left.errors);
        assert!(ended.exists(), "{part}");
        let _cut = calling.join().unwrap();
        node.start_again(&source.options(&[]));
        let height = height_of(&mut node);
        assert!(
            [HEIGHT_BEFORE, BASE_HEIGHT]
                .contains(&u32::try_from(height.as_u64().unwrap()).unwrap())
        );
        if height == HEIGHT_BEFORE {
            assert_eq!(chainstates_of(&mut node).len(), 1, "{part}");
            source.load_in(&mut node);
        }
        assert_eq!(coins_of(&mut node), coins_of(&mut source.node), "{part}");
        assert!(!loading_folder_of(&node).exists(), "{part}");
    }
}

/// The disk refuses the change: the command says why once the node is back with its coins, and whoever is answered may ask for something else at once. Once the
/// disk takes it, the same command does its work.
#[test]
fn inverse_a_change_that_the_disk_refuses_gives_the_node_back() {
    let mut source = Source::start("live-given-back-source");
    let mut node = source.node_that_knows_the_headers("live-given-back", &[]);
    let coins = coins_of(&mut node);
    // Where the node notes that the change begins, before it moves anything.
    let in_the_way = node
        .directory
        .join("regtest/snapshot-exchange-onward-0.new");
    std::fs::create_dir(&in_the_way).unwrap();

    let refused = node.call("loadtxoutset", &json!([source.snapshot]));

    let told = refused.unwrap_err().to_string();
    assert!(told.contains("snapshot-exchange-onward-0"), "{told}");
    assert_eq!(coins_of(&mut node), coins);
    assert_eq!(chainstates_of(&mut node).len(), 1);
    assert!(!loading_folder_of(&node).exists());
    std::fs::remove_dir(&in_the_way).unwrap();
    source.load_in(&mut node);
    assert_eq!(height_of(&mut node), BASE_HEIGHT);
}

/// The network is far ahead of the snapshot, and nobody gives its blocks: the command answers all the same, since the node may have days of them to download.
#[test]
fn derived_the_command_does_not_wait_for_the_rest_of_the_network() {
    const BLOCKS_AFTER: u32 = 5;
    let mut source = Source::start("live-behind-source");
    let mut node = source.node_that_knows_the_headers("live-behind", &[]);
    source
        .node
        .expect("generatetoaddress", &json!([BLOCKS_AFTER, ANYBODY]));
    for height in BASE_HEIGHT + 1..=BASE_HEIGHT + BLOCKS_AFTER {
        node.expect("submitheader", &json!([source.block_at(height)]));
    }

    source.load_in(&mut node);

    let chain = node.expect("getblockchaininfo", &json!([]));
    assert_eq!(chain["blocks"], BASE_HEIGHT);
    assert_eq!(chain["headers"], BASE_HEIGHT + BLOCKS_AFTER);
}

/// The node is not started again for whoever looks at it: its commands of the start and of the end are not run, it calls the nodes that it was told to,
/// and stays cut off when it was.
#[test]
fn neutral_the_change_is_no_new_start() {
    let mut source = Source::start("live-same-source");
    let told = daemon::fresh_directory("live-same-told");
    let at_the_start = format!("-startupnotify=echo >> {}", told.join("start").display());
    let at_the_end = format!("-shutdownnotify=echo >> {}", told.join("end").display());
    let mut node = source.node_that_knows_the_headers("live-same", &[&at_the_start, &at_the_end]);
    node.expect("addnode", &json!(["127.0.0.1:9", "add"]));
    node.expect("setnetworkactive", &json!([false]));
    let mut other_caller = node.another_caller();

    source.load_in(&mut node);

    // An `echo` alone writes an empty line, and on Windows whether it is on: one line for each time that it is run.
    let lines = |file: &str| {
        let written = std::fs::read_to_string(told.join(file));
        written.map_or(0, |text| text.lines().count())
    };
    assert_eq!((lines("start"), lines("end")), (1, 0));
    let added = node.expect("getaddednodeinfo", &json!([]));
    assert_eq!(added[0]["addednode"], "127.0.0.1:9");
    let network = node.expect("getnetworkinfo", &json!([]));
    assert_eq!(network["networkactive"], json!(false));
    let height = other_caller.call("getblockcount", &json!([]), PATIENCE);
    assert_eq!(height.unwrap(), BASE_HEIGHT);
}

/// A node that knows the headers, stopped, and copied for each of its kills.
struct KilledAgain {
    source: Source,
    kept: PathBuf,
}

impl KilledAgain {
    fn start(name: &str) -> KilledAgain {
        let mut source = Source::start(&format!("{name}-source"));
        let stopped = source.node_that_knows_the_headers(name, &[]);
        let kept = stopped.directory.clone();
        stopped.leave();
        KilledAgain { source, kept }
    }

    fn copy(&self, name: &str) -> Daemon {
        let directory = daemon::fresh_directory(name);
        copy_directory(&self.kept, &directory);
        Daemon::start_in(&directory, &self.source.options(&[]))
    }

    /// Kills the copy `name` once `wait` returns, while it loads the snapshot: the next start has its own coins or those of the snapshot, whole, and what the
    /// loading made is not left behind.
    fn assert_whole_after_a_kill(&mut self, name: &str, wait: impl FnOnce(&Path)) {
        let mut node = self.copy(name);
        let source = &mut self.source;
        let mut caller = node.another_caller();
        let path = json!([source.snapshot]);
        let calling = std::thread::spawn(move || caller.call("loadtxoutset", &path, PATIENCE));
        wait(&node.directory.join("regtest"));
        node.restart_after_a_kill(&source.options(&[]));
        let _cut = calling.join().unwrap();

        let height = height_of(&mut node);
        let chainstates = chainstates_of(&mut node);
        if height == HEIGHT_BEFORE {
            assert_eq!(chainstates.len(), 1, "{name}: {chainstates:?}");
            source.load_in(&mut node);
        }
        assert_eq!(height_of(&mut node), BASE_HEIGHT, "{name}");
        assert_eq!(coins_of(&mut node), coins_of(&mut source.node), "{name}");
        let blocks_behind = chainstates_of(&mut node)[0]["blocks"].clone();
        assert_eq!(blocks_behind, HEIGHT_BEFORE, "{name}");
        assert!(!loading_folder_of(&node).exists(), "{name}");
    }
}

#[test]
fn inverse_a_kill_at_any_moment_leaves_one_or_the_other() {
    const PARTS: u32 = 12;
    let mut killed = KilledAgain::start("live-killed");
    let mut whole = killed.copy("live-killed-whole");
    let started = Instant::now();
    killed.source.load_in(&mut whole);
    let time = started.elapsed();
    drop(whole);

    for part in 1..=PARTS {
        let moment = time * part / PARTS;
        killed.assert_whole_after_a_kill(&format!("live-killed-{part}"), |_directory| {
            std::thread::sleep(moment);
        });
    }
}

/// Whether the coins of the node and those of the snapshot are changing places, or have: the change may be over between two looks.
fn has_begun_to_change(directory: &Path) -> bool {
    let entries = std::fs::read_dir(directory).unwrap();
    let mut names = entries.filter_map(|entry| entry.ok()?.file_name().into_string().ok());
    names.any(|name| name.starts_with("snapshot-exchange-") || name == "chainstate.snapshot")
}

/// The change is a small part of the loading: here each kill falls in it, or right after.
#[test]
fn breaking_a_kill_at_any_step_of_the_change_leaves_one_or_the_other() {
    const KILLS: u32 = 24;
    const BETWEEN_TWO: Duration = Duration::from_millis(3);
    let mut killed = KilledAgain::start("live-killed-changing");
    for kill in 0..KILLS {
        killed.assert_whole_after_a_kill(&format!("live-killed-step-{kill}"), |directory| {
            let started = Instant::now();
            while !has_begun_to_change(directory) {
                assert!(started.elapsed() < PATIENCE, "the change never began");
                std::thread::yield_now();
            }
            std::thread::sleep(kill * BETWEEN_TWO);
        });
    }
}

/// Another program reads one of the blocks for longer than the node waits. The command says what to close; the node goes on with its coins, nothing being asked
/// of its owner, and the same command does its work once the file is closed.
#[cfg(windows)]
#[test]
fn breaking_a_block_file_open_elsewhere_refuses_the_change_and_leaves_the_node_as_it_was() {
    let mut source = Source::start("live-held-source");
    let mut node = source.node_that_knows_the_headers("live-held", &[]);
    let coins = coins_of(&mut node);
    let blocks = node.directory.join("regtest").join("blocks");
    let held = std::fs::File::open(blocks.join("blocks-00000.dat")).unwrap();

    let refused = node.call("loadtxoutset", &json!([source.snapshot]));

    let told = refused.unwrap_err().to_string();
    assert!(
        told.contains("Close the program that has one of its files open"),
        "{told}"
    );
    assert!(node.log().contains("blocks-00000.dat is open in a program"));
    assert_eq!(coins_of(&mut node), coins);
    assert_eq!(chainstates_of(&mut node).len(), 1);
    assert!(!loading_folder_of(&node).exists());
    drop(held);
    source.load_in(&mut node);
    assert_eq!(height_of(&mut node), BASE_HEIGHT);
}

/// A node that took a snapshot is one that started from it: it takes no other, and finds it again when it starts.
#[test]
fn derived_the_node_stands_on_its_snapshot_from_then_on() {
    let mut source = Source::start("live-kept-source");
    let mut node = source.node_that_knows_the_headers("live-kept", &[]);
    source.load_in(&mut node);
    let path = source.snapshot.display().to_string();
    let again = format!(
        "Unable to load UTXO snapshot: Can't activate a snapshot-based chainstate more than once. ({path})"
    );
    node.assert_refused("loadtxoutset", &json!([path]), NOT_LOADED, &again);

    node.restart(&source.options(&[]));

    assert_eq!(height_of(&mut node), BASE_HEIGHT);
    assert_eq!(chainstates_of(&mut node).len(), 2);
    let next = source
        .node
        .expect("generatetoaddress", &json!([1, ANYBODY]))[0]
        .clone();
    let block = source.node.expect("getblock", &json!([next, 0]));
    node.expect("submitblock", &json!([block]));
    assert_eq!(height_of(&mut node), BASE_HEIGHT + 1);
}

/// A wallet that has read the chain up to the snapshot asks for no block before it, whatever block it was made at. One that stopped before is told when it
/// can be opened: once the history is there.
#[test]
fn derived_a_wallet_saved_at_the_block_of_the_snapshot_opens_before_the_history_is_there() {
    let mut source = Source::start("live-wallets-source");
    let folder = daemon::fresh_directory("live-wallets-saved");
    let saved = |name: &str| json!([folder.join(name)]);
    let node_with_wallet = &mut source.node;
    node_with_wallet.expect("createwallet", &json!(["early"]));
    node_with_wallet.expect("backupwallet", &saved("early.dat"));
    let mut source = source.one_block_later();
    source.node.expect("backupwallet", &saved("late.dat"));
    let mut node = source.node_that_knows_the_headers("live-wallets", &[]);
    source.load_in(&mut node);

    let late = json!(["late", folder.join("late.dat")]);
    let early = json!(["early", folder.join("early.dat")]);

    assert_eq!(node.expect("restorewallet", &late)["name"], "late");
    let told = format!(
        "Wallet loading failed. Error loading wallet. Wallet requires blocks to be downloaded, and software does not currently support loading wallets while blocks are being downloaded out of order when using assumeutxo snapshots. Wallet should be able to load successfully after node sync reaches height {}",
        source.base_height
    );
    node.assert_refused("restorewallet", &early, -4, &told);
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
