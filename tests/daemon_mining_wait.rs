//! A miner's program asks for work with the cooldown on: the node makes it wait while its chain is behind, and gives
//! work on the newest block it has. The program speaks to it over a Unix socket.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use bitcoin2050_ipc::node_client::{CreateOptions, MiningClient, NodeConnection};
use bitcoin2050_primitives::{Block, BlockHash};
use daemon::Daemon;
use serde_json::json;
use support::recent_chain::recent_base_chain;
use support::running_node::listener;
use support::scripted_peer::{ScriptedPeer, header_of};
use support::{RegtestChain, rpc_client};

const ANY_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
/// Far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// What a call that must keep waiting is watched for.
const STILL_WAITING: Duration = Duration::from_millis(500);
/// How long the node waits for a block it knows one step ahead of its tip.
const ONE_BLOCK_WAIT: Duration = Duration::from_secs(3);

/// A socket whose path is short enough for the system.
struct Socket {
    path: PathBuf,
}

impl Socket {
    fn new(name: &str) -> Socket {
        let file_name = format!("wait{}{name}", std::process::id());
        Socket {
            path: support::test_folders::own_folder().join(file_name),
        }
    }

    fn option(&self) -> String {
        format!("-ipcbind=unix:{}", self.path.display())
    }

    fn connect(&self) -> NodeConnection {
        NodeConnection::connect(&self.path, "test").unwrap()
    }
}

/// The block under the work given.
fn built_on(mining: &MiningClient) -> Option<BlockHash> {
    let template = mining
        .create_new_block(CreateOptions::default(), Some(true))
        .unwrap()?;
    let block = Block::decode_exact(&template.get_block().unwrap()).unwrap();
    Some(block.header.previous_block_hash)
}

/// A node at the tip of a chain of today, whose peer tells of the next block and keeps it.
struct Behind {
    daemon: Daemon,
    /// Gone, the node would look elsewhere for the block it awaits.
    _peer: ScriptedPeer,
    socket: Socket,
    base: RegtestChain,
    longer: RegtestChain,
}

impl Behind {
    fn start(name: &str) -> Behind {
        let base = recent_base_chain();
        let mut longer = base.clone();
        longer.mine_empty_blocks(1);
        let (listener, address) = listener();
        let socket = Socket::new(name);
        let served = base.clone();
        let serving = std::thread::spawn(move || {
            let mut peer = ScriptedPeer::accept(&listener, &served);
            peer.serve_until_followed();
            peer
        });
        let connect = format!("-connect={address}");
        let daemon = Daemon::start_with(name, &[&connect, "-v2transport=0", &socket.option()]);
        let mut peer = serving.join().unwrap();
        let next = longer.tip().block_hash;
        peer.withheld = Some(next);
        peer.blocks = longer.block_bytes();
        peer.send_headers(vec![header_of(peer.blocks.last().unwrap())]);
        assert!(peer.serve_until(WITHIN, |peer| peer.asked_blocks.contains(&next)));
        Behind {
            daemon,
            _peer: peer,
            socket,
            base,
            longer,
        }
    }
}

/// The block comes while the miner waits: the work is built on it.
#[test]
fn passing_the_block_awaited_is_the_one_the_work_is_built_on() {
    let mut behind = Behind::start("wait-comes");
    let connection = behind.socket.connect();
    let mining = connection.make_mining().unwrap();
    let block = behind.longer.blocks.last().unwrap();
    let block_hex = bitcoin::consensus::encode::serialize_hex(block);

    let asking = std::thread::spawn(move || built_on(&mining));
    std::thread::sleep(STILL_WAITING);
    let is_waiting = !asking.is_finished();
    behind.daemon.expect("submitblock", &json!([block_hex]));
    let parent = asking.join().unwrap();

    assert!(is_waiting);
    assert_eq!(parent, Some(behind.longer.tip().block_hash));
}

/// The block never comes: the miner gets work on the tip there is, once the wait is over.
#[test]
fn breaking_a_block_that_never_comes_holds_the_miner_back_a_short_time() {
    let behind = Behind::start("wait-never");
    let connection = behind.socket.connect();
    let mining = connection.make_mining().unwrap();

    let started = Instant::now();
    let parent = built_on(&mining);
    let waited = started.elapsed();

    assert_eq!(parent, Some(behind.base.tip().block_hash));
    assert!(waited >= ONE_BLOCK_WAIT, "{waited:?}");
}

/// A node at the tip makes nobody wait.
#[test]
fn neutral_a_node_at_the_tip_gives_work_at_once() {
    let socket = Socket::new("wait-none");
    let mut daemon = Daemon::start_with("wait-none", &["-connect=0", &socket.option()]);
    daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let best = daemon.expect("getbestblockhash", &json!([]));
    let connection = socket.connect();
    let mining = connection.make_mining().unwrap();

    let started = Instant::now();
    let parent = built_on(&mining).unwrap();

    assert!(started.elapsed() < ONE_BLOCK_WAIT);
    assert_eq!(parent.to_string(), best);
}

/// The first block of a network is years old: the miner waits for the first new one.
#[test]
fn derived_an_old_chain_gives_no_work_before_a_new_block() {
    let socket = Socket::new("wait-old");
    let mut daemon = Daemon::start_with("wait-old", &["-connect=0", &socket.option()]);
    let connection = socket.connect();
    let mining = connection.make_mining().unwrap();

    let asking = std::thread::spawn(move || built_on(&mining));
    std::thread::sleep(STILL_WAITING);
    let is_waiting = !asking.is_finished();
    daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));
    let best = daemon.expect("getbestblockhash", &json!([]));
    let parent = asking.join().unwrap().unwrap();

    assert!(is_waiting);
    assert_eq!(parent.to_string(), best);
}

/// Told to stop waiting, the node gives nothing, and the next question is answered as usual.
#[test]
fn inverse_a_wait_interrupted_gives_nothing() {
    let socket = Socket::new("wait-cut");
    let mut daemon = Daemon::start_with("wait-cut", &["-connect=0", &socket.option()]);
    let connection = socket.connect();
    let mining = connection.make_mining().unwrap();
    let waiting = mining.on_thread(connection.new_thread("waiter").unwrap());

    let asking = std::thread::spawn(move || built_on(&waiting));
    std::thread::sleep(STILL_WAITING);
    mining.interrupt().unwrap();
    let interrupted = asking.join().unwrap();
    daemon.expect("generatetoaddress", &json!([1, ANY_ADDRESS]));

    assert_eq!(interrupted, None);
    assert!(built_on(&mining).is_some());
}
