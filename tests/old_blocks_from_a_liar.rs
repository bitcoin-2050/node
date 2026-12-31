//! A peer that gives another block than the old one it was asked for: it is left, nothing of what it gave is
//! shown, and the block comes from the next one. A peer that says nothing: whoever waits for it does not
//! keep the node from answering the others, and what it gives at last is left unread.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
mod support;

use std::fmt::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin2050_p2p::message::{InventoryEntry, InventoryList, NetworkMessage};
use bitcoin2050_primitives::{Block, BlockHash, TransactionEncoding};
use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::{Value, json};
use support::rpc_client::{RpcClient, RpcCookie};
use support::scripted_peer::ScriptedPeer;
use support::{RegtestChain, rpc_client};

/// Enough blocks for whole files to be deleted, the last 288 staying.
const BLOCK_COUNT: u32 = 1_000;
/// Seconds between two blocks of the test chain.
const BLOCK_SPACING_SECONDS: u64 = 600;
const DELETED_HEIGHT: usize = 50;
const PATIENCE: Duration = Duration::from_secs(60);

/// What a liar gives in the place of a block: the same header, another transaction under it.
fn mutated(block_bytes: &[u8]) -> Vec<u8> {
    let mut block = Block::decode_exact(block_bytes).unwrap();
    block.transactions[0].lock_time ^= 1;
    let mut bytes = block.header.encode();
    bytes.push(u8::try_from(block.transactions.len()).unwrap());
    for transaction in &block.transactions {
        bytes.extend(transaction.encode(TransactionEncoding::WithWitness));
    }
    bytes
}

/// What a peer does with what it is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Conduct {
    Honest,
    /// Its block at [`DELETED_HEIGHT`] is another one.
    Lies,
    /// It answers nothing, and reads what it was asked once it speaks again.
    Mute,
}

/// A peer that serves `chain` on every connection the node opens, as its conduct says.
struct Liar {
    address: String,
    conduct: Arc<Mutex<Conduct>>,
    connections: Arc<AtomicUsize>,
    /// How many times it looked at whether it lies.
    turns: Arc<AtomicUsize>,
    is_over: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Liar {
    fn serving(chain: RegtestChain) -> Liar {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let conduct = Arc::new(Mutex::new(Conduct::Honest));
        let connections = Arc::new(AtomicUsize::new(0));
        let turns = Arc::new(AtomicUsize::new(0));
        let is_over = Arc::new(AtomicBool::new(false));
        let (thread_conduct, thread_is_over) = (Arc::clone(&conduct), Arc::clone(&is_over));
        let (thread_connections, thread_turns) = (Arc::clone(&connections), Arc::clone(&turns));
        let thread = thread::spawn(move || {
            while !thread_is_over.load(Ordering::Acquire) {
                let mut peer = ScriptedPeer::accept(&listener, &chain);
                thread_connections.fetch_add(1, Ordering::AcqRel);
                let honest = peer.blocks[DELETED_HEIGHT].clone();
                while !peer.is_closed && !thread_is_over.load(Ordering::Acquire) {
                    let current = *thread_conduct.lock().unwrap();
                    peer.blocks[DELETED_HEIGHT] = match current {
                        Conduct::Lies => mutated(&honest),
                        Conduct::Honest | Conduct::Mute => honest.clone(),
                    };
                    thread_turns.fetch_add(1, Ordering::AcqRel);
                    if current == Conduct::Mute {
                        thread::sleep(Duration::from_millis(10));
                    } else {
                        peer.serve_once();
                    }
                }
            }
        });
        Liar {
            address,
            conduct,
            connections,
            turns,
            is_over,
            thread: Some(thread),
        }
    }

    /// Changes its conduct: once this returns, what it does next follows it.
    fn set_conduct(&self, conduct: Conduct) {
        *self.conduct.lock().unwrap() = conduct;
        let turns_before = self.turns.load(Ordering::Acquire);
        wait_for("two turns of the liar", || {
            self.turns.load(Ordering::Acquire) >= turns_before + 2
        });
    }
}

impl Drop for Liar {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::Release);
        // The thread may be waiting for a connection: this one is the last.
        TcpStream::connect(&self.address).ok();
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
    }
}

fn wait_for(what: &str, mut is_there: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_there() {
        assert!(started.elapsed() < PATIENCE, "waited for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The pruned daemon, at the tip of the chain of `peers`, its first blocks deleted.
fn pruned_daemon(name: &str, peers: &[&Liar], tip_height: u32, more_arguments: &[&str]) -> Daemon {
    let connects: Vec<String> = peers
        .iter()
        .map(|peer| format!("-connect={}", peer.address))
        .collect();
    let mut arguments: Vec<&str> = connects.iter().map(String::as_str).collect();
    arguments.extend([
        "-v2transport=0",
        "-prune=1",
        "-fastprune",
        "-fetcholdblocks=1",
    ]);
    arguments.extend(more_arguments);
    let mut node = Daemon::start_with(name, &arguments);
    wait_for("the tip", || {
        node.expect("getblockcount", &json!([])) == tip_height
    });
    wait_for("the deleted blocks", || {
        let pruned = node.call("pruneblockchain", &json!([tip_height - 300]));
        pruned.is_ok_and(|height| height.as_u64() > Some(100))
    });
    node
}

/// A chain whose last block is of a few minutes ago.
fn long_chain() -> RegtestChain {
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let chain_seconds = u64::from(BLOCK_COUNT) * BLOCK_SPACING_SECONDS;
    let start_seconds = since_1970.as_secs() - chain_seconds;
    let mut chain = RegtestChain::new();
    chain.mine_at_time(u32::try_from(start_seconds).unwrap());
    chain.mine_empty_blocks(BLOCK_COUNT - 2);
    chain
}

fn hex_of(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

/// The false block is never shown, its sender is left, and the block comes once a peer gives it.
#[test]
fn breaking_a_peer_that_gives_another_block_is_left() {
    let chain = long_chain();
    let (tip_height, honest) = (
        chain.tip_height(),
        chain.block_bytes()[DELETED_HEIGHT].clone(),
    );
    let liar = Liar::serving(chain);
    let mut node = pruned_daemon("liar", &[&liar], tip_height, &[]);
    let block_hash = node.expect("getblockhash", &json!([DELETED_HEIGHT]));
    let connections_before = liar.connections.load(Ordering::Acquire);

    liar.set_conduct(Conduct::Lies);
    let refusal = node.call("getblock", &json!([block_hash, 0])).unwrap_err();

    assert!(
        refusal
            .to_string()
            .contains("Block not available (pruned data)"),
        "{refusal}"
    );
    wait_for("another connection", || {
        liar.connections.load(Ordering::Acquire) > connections_before
    });
    assert!(node.log().contains("mutated"), "the log tells why");

    liar.set_conduct(Conduct::Honest);
    let expected: String = hex_of(&honest);
    wait_for("the block", || {
        let given = node.call("getblock", &json!([block_hash, 0]));
        given.is_ok_and(|given| given == expected.as_str())
    });
}

/// Four calls for blocks that no peer gives, on a node with four threads to answer: two of them wait, the
/// two others are refused at once, and whoever asks for something else is answered meanwhile.
#[test]
fn derived_those_who_wait_for_old_blocks_leave_the_node_answering() {
    let chain = long_chain();
    let tip_height = chain.tip_height();
    let mute = Liar::serving(chain);
    let mut node = pruned_daemon("waiting", &[&mute], tip_height, &["-rpcthreads=4"]);
    let hashes: Vec<Value> = (40..44)
        .map(|height| node.expect("getblockhash", &json!([height])))
        .collect();
    mute.set_conduct(Conduct::Mute);

    let started = Instant::now();
    let callers: Vec<JoinHandle<(String, Duration)>> = hashes
        .into_iter()
        .map(|block_hash| {
            let mut client = second_client(&node);
            thread::spawn(move || {
                let asked = json!([block_hash, 0]);
                let refusal = client.call("getblock", &asked, PATIENCE).unwrap_err();
                (refusal.to_string(), started.elapsed())
            })
        })
        .collect();
    // Long enough for the four calls to be there.
    thread::sleep(Duration::from_secs(2));
    let asked_at = Instant::now();
    node.expect("getblockcount", &json!([]));
    assert!(asked_at.elapsed() < Duration::from_secs(1));

    let answers = callers.into_iter().map(|caller| caller.join().unwrap());
    let (at_once, waited): (Vec<_>, Vec<_>) =
        answers.partition(|(_refusal, after)| *after < Duration::from_secs(5));
    assert_eq!((at_once.len(), waited.len()), (2, 2));
    for (refusal, _after) in at_once {
        assert!(refusal.contains("enough calls wait"), "{refusal}");
    }
    for (refusal, _after) in waited {
        assert!(refusal.contains("Block not available"), "{refusal}");
        assert!(!refusal.contains("enough calls wait"), "{refusal}");
    }
}

/// Two peers asked for the same block, and one of them is late: its copy comes when the block is here. It is
/// another block under the same header, and nobody sees it: that copy is not read, and its sender, which did
/// what it was asked, stays.
#[test]
fn neutral_the_copy_that_comes_after_the_block_is_not_read_and_its_peer_stays() {
    let chain = long_chain();
    let tip_height = chain.tip_height();
    let late = Liar::serving(chain.clone());
    let helper = Liar::serving(chain);
    let mut node = pruned_daemon("late-copy", &[&late, &helper], tip_height, &[]);
    let block_hash = node.expect("getblockhash", &json!([DELETED_HEIGHT]));
    late.set_conduct(Conduct::Mute);
    helper.set_conduct(Conduct::Mute);
    let connections_before = late.connections.load(Ordering::Acquire);

    let mut client = second_client(&node);
    let asked = json!([block_hash, 0]);
    let caller = thread::spawn(move || client.call("getblock", &asked, PATIENCE));
    let request = format!("old block {} asked of peer=", block_hash.as_str().unwrap());
    wait_for("the requests to both", || {
        node.log().matches(&request).count() == 2
    });
    let copies_before = node.log().matches("received: block (").count();
    helper.set_conduct(Conduct::Honest);
    caller.join().unwrap().unwrap();
    late.set_conduct(Conduct::Lies);
    wait_for("the late copy", || {
        node.log().matches("received: block (").count() >= copies_before + 2
    });

    // It would be left as soon as its copy is looked at.
    thread::sleep(Duration::from_secs(1));
    assert_eq!(late.connections.load(Ordering::Acquire), connections_before);
    assert!(!node.log().contains("mutated"), "the copy was read");
    let peers = node.expect("getpeerinfo", &json!([]));
    assert_eq!(peers.as_array().unwrap().len(), 2);
}

/// Five visitors that say they have the whole chain and never answer, beside the peer that gave it: that one is
/// asked first, each time.
#[test]
fn breaking_visitors_that_never_answer_do_not_keep_an_old_block_away() {
    const MUTE_VISITORS: usize = 5;
    let chain = long_chain();
    let tip_height = chain.tip_height();
    let source = Liar::serving(chain.clone());
    let own_address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={own_address}");
    let mut node = pruned_daemon(
        "mute-visitors",
        &[&source],
        tip_height,
        &["-listen=1", &bind],
    );
    let mut visitors = Vec::new();
    for _visitor in 0..MUTE_VISITORS {
        let mut visitor = ScriptedPeer::call(own_address.parse().unwrap(), &chain);
        // The node knows it, and it says nothing from now on.
        assert!(visitor.serve_until(PATIENCE, |peer| !peer.asked_headers_from.is_empty()));
        visitors.push(visitor);
    }
    wait_for("the visitors", || {
        let peers = node.expect("getpeerinfo", &json!([]));
        peers.as_array().unwrap().len() == MUTE_VISITORS + 1
    });

    for height in DELETED_HEIGHT..DELETED_HEIGHT + 3 {
        let block_hash = node.expect("getblockhash", &json!([height]));
        node.expect("getblock", &json!([block_hash, 0]));
    }

    let asked = peers_asked_for_old_blocks(&node);
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(asked.iter().all(|peer| *peer == asked[0]), "{asked:?}");
    drop(visitors);
}

/// A second peer that the node chose, and that came after the chain was here: it gave nothing yet, and stays
/// behind the one that did.
#[test]
fn derived_the_peer_that_gave_the_chain_goes_before_one_that_gave_nothing() {
    let chain = long_chain();
    let tip_height = chain.tip_height();
    let source = Liar::serving(chain.clone());
    let newcomer = Liar::serving(chain);
    let mut node = pruned_daemon("newcomer", &[&source], tip_height, &[]);
    node.expect("addnode", &json!([newcomer.address, "onetry"]));
    wait_for("the newcomer", || {
        let peers = node.expect("getpeerinfo", &json!([]));
        peers.as_array().unwrap().len() == 2
    });
    newcomer.set_conduct(Conduct::Mute);

    for height in DELETED_HEIGHT..DELETED_HEIGHT + 3 {
        let block_hash = node.expect("getblockhash", &json!([height]));
        node.expect("getblock", &json!([block_hash, 0]));
    }

    let asked = peers_asked_for_old_blocks(&node);
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(asked.iter().all(|peer| *peer == asked[0]), "{asked:?}");
}

/// The number of each peer asked for an old block, in order, as the log says.
fn peers_asked_for_old_blocks(node: &Daemon) -> Vec<String> {
    let log = node.log();
    let requests = log
        .lines()
        .filter_map(|line| line.split_once(" asked of peer="));
    requests.map(|(_block, peer)| peer.to_owned()).collect()
}

/// Another client of the same node, for a call that lasts.
fn second_client(node: &Daemon) -> RpcClient {
    let cookie = node.directory.join("regtest/.cookie");
    RpcClient::new(
        node.rpc_address,
        RpcCookie::read_from_file(&cookie).unwrap(),
    )
}

/// A block brought back is for the interfaces: a peer that asks for it gets nothing, as before, while the
/// last block is given to the same peer.
#[test]
fn neutral_a_block_brought_back_is_never_served_to_a_peer() {
    let chain = long_chain();
    let tip_height = chain.tip_height();
    let source = Liar::serving(chain.clone());
    let own_address = format!("127.0.0.1:{}", unused_local_port());
    let bind = format!("-bind={own_address}");
    let mut node = pruned_daemon("not-served", &[&source], tip_height, &["-listen=1", &bind]);
    let block_hash = node.expect("getblockhash", &json!([DELETED_HEIGHT]));
    node.expect("getblock", &json!([block_hash, 0]));

    let mut curious = ScriptedPeer::call(own_address.parse().unwrap(), &chain);
    let hashes = curious.hashes();
    let tip_hash = *hashes.last().unwrap();
    curious.serve_until(PATIENCE, |peer| !peer.asked_headers_from.is_empty());
    curious.send(&request_for(tip_hash));
    assert!(curious.serve_until(PATIENCE, |peer| !peer.received_blocks.is_empty()));
    curious.send(&request_for(hashes[DELETED_HEIGHT]));
    curious.serve_until(Duration::from_secs(2), |peer| {
        peer.received_blocks.len() > 1
    });
    assert_eq!(curious.received_blocks.len(), 1);
}

fn request_for(block_hash: BlockHash) -> NetworkMessage {
    let entry = InventoryEntry::witness_block(block_hash);
    NetworkMessage::GetData(InventoryList::new(vec![entry]).unwrap())
}
