//! What a peer is told when the node moves to another branch: the new tip, once.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use bitcoin::hex::FromHex;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{NODE_SERVICES, complete_handshake_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050_p2p::message::{NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::{BlockHash, BlockHeader};
use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const PING: PingNonce = PingNonce(0x2050);
const OUR_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const THEIR_ADDRESS: &str = "bcrt1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qzf4jry";

fn mine(node: &mut Daemon, block_count: usize, address: &str) -> Vec<Value> {
    let hashes = node.expect("generatetoaddress", &json!([block_count, address]));
    hashes.as_array().unwrap().clone()
}

/// The blocks of another branch of `block_count` blocks from the genesis block, in order.
fn another_branch(name: &str, block_count: usize) -> Vec<Value> {
    let mut miner = Daemon::start(name);
    let hashes = mine(&mut miner, block_count, THEIR_ADDRESS);
    let mut blocks = Vec::new();
    for hash in hashes {
        blocks.push(miner.expect("getblock", &json!([hash, 0])));
    }
    blocks
}

fn decoded(block: &Value) -> bitcoin::Block {
    let bytes = Vec::<u8>::from_hex(block.as_str().unwrap()).unwrap();
    bitcoin::consensus::deserialize(&bytes).unwrap()
}

fn hash_of(block: &Value) -> BlockHash {
    decoded(block).block_hash().to_string().parse().unwrap()
}

/// `block` with one satoshi too many for the miner, and the work of its new header done.
fn with_too_much_for_the_miner(block: &Value) -> Value {
    let mut spoilt = decoded(block);
    spoilt.txdata[0].output[0].value += bitcoin::Amount::from_sat(1);
    spoilt.header.merkle_root = spoilt.compute_merkle_root().unwrap();
    with_its_work_done(spoilt)
}

/// `block` after `parent` instead of its own, and the work of its new header done.
fn moved_after(block: &Value, parent: BlockHash) -> Value {
    let mut moved = decoded(block);
    moved.header.prev_blockhash = parent.to_string().parse().unwrap();
    with_its_work_done(moved)
}

fn with_its_work_done(mut block: bitcoin::Block) -> Value {
    let target = block.header.target();
    while block.header.validate_pow(target).is_err() {
        block.header.nonce += 1;
    }
    json!(bitcoin::consensus::encode::serialize_hex(&block))
}

/// A node that others call, and the only peer that did.
struct Told {
    node: Daemon,
    link: PeerLink,
}

impl Told {
    fn new(name: &str) -> Told {
        Told::with_option(name, "-listen=1")
    }

    fn with_option(name: &str, option: &str) -> Told {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut node = Daemon::start_with(name, &["-listen=1", &bind, option]);
        // Its first block takes the node out of the initial download.
        mine(&mut node, 1, OUR_ADDRESS);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let choice = TransportChoice::V1Plaintext;
        let mut link = PeerLink::connect_with(address, Network::Regtest, WITHIN, choice).unwrap();
        complete_handshake_offering(&mut link, 0, WITHIN, NODE_SERVICES).unwrap();
        let mut told = Told { node, link };
        told.tips_told();
        told
    }

    /// The last block of each announcement that came since the last time.
    fn tips_told(&mut self) -> Vec<BlockHash> {
        // The node writes to a peer in the order of what it has to say, once a call made after it is answered.
        self.node
            .expect("syncwithvalidationinterfacequeue", &json!([]));
        self.link.send(&NetworkMessage::Ping(PING)).unwrap();
        let deadline = Instant::now() + WITHIN;
        let mut tips = Vec::new();
        loop {
            assert!(Instant::now() < deadline, "the node says nothing more");
            let Some(PeerMessage::Decoded(message)) = self.link.receive_before(deadline).unwrap()
            else {
                continue;
            };
            match message {
                NetworkMessage::Pong(PING) => return tips,
                NetworkMessage::Headers(headers) => {
                    tips.extend(headers.headers().last().map(BlockHeader::block_hash));
                }
                NetworkMessage::Inventory(inventory) => {
                    let last = inventory.entries().last();
                    tips.extend(last.map(|entry| BlockHash::from_hash(entry.hash)));
                }
                _ => {}
            }
        }
    }

    fn tip(&mut self) -> BlockHash {
        let text = self.node.expect("getbestblockhash", &json!([]));
        text.as_str().unwrap().parse().unwrap()
    }
}

#[test]
fn passing_a_longer_branch_is_told_once_by_its_tip() {
    let branch = another_branch("news-branch", 5);
    let mut told = Told::new("news-told");
    mine(&mut told.node, 2, OUR_ADDRESS);
    told.tips_told();

    for block in &branch {
        told.node.expect("submitblock", &json!([block]));
    }

    // Of the five blocks, the fourth is the first that does better than the three it leaves.
    assert_eq!(told.tips_told().len(), 2);
    assert_eq!(told.node.expect("getblockcount", &json!([])), json!(5));
}

#[test]
fn neutral_each_block_after_the_tip_is_told() {
    let mut told = Told::new("news-each");
    for _ in 0..3 {
        mine(&mut told.node, 1, OUR_ADDRESS);
        let tip = told.tip();
        assert_eq!(told.tips_told(), [tip]);
    }
}

/// The first there stays the tip: the node goes nowhere, and has nothing to tell.
#[test]
fn neutral_a_branch_of_the_same_work_leaves_the_node_where_it_is() {
    let branch = another_branch("news-equal-branch", 3);
    let mut told = Told::new("news-equal");
    mine(&mut told.node, 2, OUR_ADDRESS);
    let tip = told.tip();
    told.tips_told();

    for block in &branch {
        told.node.expect("submitblock", &json!([block]));
    }

    assert_eq!(told.tip(), tip);
    assert_eq!(told.tips_told(), []);
}

/// The change takes the node long enough here to be asked many times meanwhile. A block on the way is worse than the one left,
/// and no other node ever gives it.
#[test]
fn derived_whoever_asks_during_the_change_is_given_no_block_on_the_way() {
    let branch = another_branch("news-asked-branch", 42);
    let mut node = Daemon::start("news-asked");
    let left = mine(&mut node, 40, OUR_ADDRESS).pop().unwrap();
    let is_over = Arc::new(AtomicBool::new(false));
    let (mut caller, until) = (node.another_caller(), Arc::clone(&is_over));
    let asking = thread::spawn(move || {
        let mut answers = Vec::new();
        while !until.load(Ordering::Acquire) {
            let tip = caller.call("getbestblockhash", &json!([]), WITHIN);
            answers.push(tip.unwrap());
            answers.dedup();
        }
        answers
    });

    for block in &branch[..41] {
        node.expect("submitblock", &json!([block]));
    }
    let better = node.expect("getbestblockhash", &json!([]));
    thread::sleep(Duration::from_millis(100));
    is_over.store(true, Ordering::Release);

    assert_ne!(better, left);
    assert_eq!(asking.join().unwrap(), [left, better]);
}

/// A branch of as much work, then one block more that is false: the node goes there and comes back.
#[test]
fn inverse_a_branch_that_turns_out_false_is_not_told() {
    let branch = another_branch("news-false-branch", 4);
    let mut told = Told::new("news-false");
    mine(&mut told.node, 2, OUR_ADDRESS);
    let tip = told.tip();
    told.tips_told();
    for block in &branch[..3] {
        told.node.expect("submitblock", &json!([block]));
    }

    let false_block = with_too_much_for_the_miner(&branch[3]);
    let verdict = told.node.expect("submitblock", &json!([false_block]));

    assert_eq!(verdict, "bad-cb-amount");
    assert_eq!(told.tip(), tip);
    assert_eq!(told.tips_told(), []);
}

/// The first block of a branch is false, and only the last gives the branch more work: the node goes there, finds the first false, and comes back.
/// The last one was never judged itself: whoever gave it is told so, and not that it breaks a rule.
#[test]
fn breaking_a_block_on_a_false_one_is_not_said_to_break_a_rule() {
    let branch = another_branch("news-false-root-branch", 3);
    let mut told = Told::new("news-false-root");
    mine(&mut told.node, 2, OUR_ADDRESS);
    let tip = told.tip();
    let mut given = with_too_much_for_the_miner(&branch[0]);
    let mut verdicts = vec![told.node.expect("submitblock", &json!([given]))];

    for block in &branch[1..] {
        given = moved_after(block, hash_of(&given));
        verdicts.push(told.node.expect("submitblock", &json!([given])));
    }

    assert_eq!(verdicts, ["inconclusive"; 3]);
    assert_eq!(told.tip(), tip);
}

/// The operator prefers another tip of as much work: the chain stops there, and whoever follows the node is told.
#[test]
fn passing_the_tip_that_the_operator_prefers_is_told() {
    let branch = another_branch("news-preferred-branch", 3);
    let preferred = hash_of(&branch[2]);
    let mut told = Told::new("news-preferred");
    mine(&mut told.node, 2, OUR_ADDRESS);
    for block in &branch {
        told.node.expect("submitblock", &json!([block]));
    }
    told.tips_told();

    told.node
        .expect("preciousblock", &json!([preferred.to_string()]));

    assert_eq!(told.tip(), preferred);
    assert_eq!(told.tips_told(), [preferred]);
}

#[test]
fn derived_the_command_run_at_each_block_runs_for_the_tip_that_the_operator_prefers() {
    let branch = another_branch("news-command-branch", 3);
    let preferred = hash_of(&branch[2]).to_string();
    let directory = daemon::fresh_directory("news-command-written");
    let written = directory.join("tips");
    // These quotes are read by the shell of Windows too.
    let command = format!("-blocknotify=echo %s >> \"{}\"", written.display());
    let mut told = Told::with_option("news-command", &command);
    mine(&mut told.node, 2, OUR_ADDRESS);
    for block in &branch {
        told.node.expect("submitblock", &json!([block]));
    }

    told.node.expect("preciousblock", &json!([preferred]));

    let deadline = Instant::now() + WITHIN;
    while !std::fs::read_to_string(&written).is_ok_and(|tips| tips.contains(&preferred)) {
        assert!(Instant::now() < deadline, "the command did not run");
        thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_dir_all(&directory).unwrap();
}

/// The best block goes back at the operator's order: a program that keeps it from this command alone would stay on a block that the node left.
#[test]
fn breaking_the_command_run_at_each_block_runs_for_the_tip_left_by_an_invalidated_block() {
    let directory = daemon::fresh_directory("news-invalidated-written");
    let written = directory.join("tips");
    let command = format!("-blocknotify=echo %s >> \"{}\"", written.display());
    let mut told = Told::with_option("news-invalidated", &command);
    // Each command runs apart from the others: the next one starts once this one has written.
    let wait_for_lines = |count: usize| {
        let deadline = Instant::now() + WITHIN;
        loop {
            let tips = std::fs::read_to_string(&written).unwrap_or_default();
            if tips.lines().count() >= count {
                return tips;
            }
            assert!(Instant::now() < deadline, "{count} lines, and not: {tips}");
            thread::sleep(Duration::from_millis(20));
        }
    };
    // The one that the node started with.
    let first = told.tip();
    wait_for_lines(1);
    mine(&mut told.node, 1, OUR_ADDRESS);
    let parent = told.tip();
    wait_for_lines(2);
    mine(&mut told.node, 1, OUR_ADDRESS);
    let tip = told.tip();
    wait_for_lines(3);

    told.node
        .expect("invalidateblock", &json!([tip.to_string()]));

    let tips = wait_for_lines(4);
    let tips: Vec<&str> = tips.lines().map(str::trim).collect();
    assert_eq!(
        tips,
        [first, parent, tip, parent].map(|hash| hash.to_string())
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
