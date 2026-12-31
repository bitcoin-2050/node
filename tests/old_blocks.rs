//! A node that deleted its first blocks, and another that has them all: a block asked of the peer by
//! hand, and one asked for by itself as soon as somebody wants it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::time::{Duration, Instant};

use daemon::Daemon;
use daemon::local_ports::unused_local_port;
use serde_json::{Value, json};

const PATIENCE: Duration = Duration::from_secs(60);
const BLOCK_COUNT: u32 = 1_000;
/// Up to where the pruned node is told to delete its blocks, whole files at a time.
const PRUNED_HEIGHT: u32 = 700;
/// A height whose block it deleted.
const DELETED_HEIGHT: u32 = 50;
const MINING_SCRIPT_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const NO_SUCH_BLOCK: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

/// A node with every block, and one that deleted the first ones, connected to it.
struct PrunedAndWhole {
    whole: Daemon,
    pruned: Daemon,
}

impl PrunedAndWhole {
    fn start(name: &str, more_arguments: &[&str]) -> PrunedAndWhole {
        let whole_address = format!("127.0.0.1:{}", unused_local_port());
        let bind = format!("-bind={whole_address}");
        let listening = ["-listen=1", "-connect=0", "-prune=0", &bind];
        let mut whole = Daemon::start_with(&format!("{name}-whole"), &listening);
        let mining = json!([BLOCK_COUNT, MINING_SCRIPT_ADDRESS]);
        whole.expect("generatetoaddress", &mining);

        let connect = format!("-connect={whole_address}");
        let mut arguments = vec![connect.as_str(), "-prune=1", "-fastprune"];
        arguments.extend(more_arguments);
        let pruned = Daemon::start_with(&format!("{name}-pruned"), &arguments);
        let mut nodes = PrunedAndWhole { whole, pruned };
        nodes.wait_for("the same tip", |nodes| {
            nodes.pruned.expect("getblockcount", &json!([])) == BLOCK_COUNT
        });
        // Refused as long as the first synchronization is not over.
        nodes.wait_for("the end of the first blocks", |nodes| {
            let answer = nodes
                .pruned
                .call("pruneblockchain", &json!([PRUNED_HEIGHT]));
            answer.is_ok_and(|height| height.as_u64() > Some(u64::from(DELETED_HEIGHT)))
        });
        nodes
    }

    fn wait_for(&mut self, what: &str, is_there: impl Fn(&mut PrunedAndWhole) -> bool) {
        let started = Instant::now();
        while !is_there(self) {
            assert!(started.elapsed() < PATIENCE, "waited for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn hash_at(&mut self, height: u32) -> Value {
        self.whole.expect("getblockhash", &json!([height]))
    }

    /// The number of the whole node among the peers of the other.
    fn peer_number(&mut self) -> Value {
        self.pruned.expect("getpeerinfo", &json!([]))[0]["id"].clone()
    }
}

#[test]
fn passing_a_deleted_block_comes_back_from_the_peer_named() {
    let mut nodes = PrunedAndWhole::start("named", &[]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    let deleted = "Block not available (pruned data)";
    nodes
        .pruned
        .assert_refused("getblock", &json!([block_hash]), -1, deleted);

    let peer = nodes.peer_number();
    let asked = nodes
        .pruned
        .expect("getblockfrompeer", &json!([block_hash, peer]));

    assert_eq!(asked, json!({}));
    nodes.wait_for("the block", |nodes| {
        nodes.pruned.call("getblock", &json!([block_hash])).is_ok()
    });
    let expected = nodes.whole.expect("getblock", &json!([block_hash, 0]));
    assert_eq!(
        nodes.pruned.expect("getblock", &json!([block_hash, 0])),
        expected
    );
    nodes.pruned.assert_refused(
        "getblockfrompeer",
        &json!([block_hash, peer]),
        -1,
        "Block already downloaded",
    );
}

/// The operator has the block from elsewhere, and gives it back by hand; once it is there, it is one too many.
#[test]
fn inverse_a_deleted_block_given_by_hand_is_kept_again() {
    let mut nodes = PrunedAndWhole::start("by-hand", &[]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    let block = nodes.whole.expect("getblock", &json!([block_hash, 0]));

    let first = nodes.pruned.expect("submitblock", &json!([block]));
    let again = nodes.pruned.expect("submitblock", &json!([block]));

    assert_eq!(first, "inconclusive");
    assert_eq!(again, "duplicate");
    let read = nodes.pruned.expect("getblock", &json!([block_hash, 0]));
    assert_eq!(read, block);
}

#[test]
fn passing_a_deleted_block_comes_back_by_itself_when_it_is_wanted() {
    let mut nodes = PrunedAndWhole::start("by-itself", &["-fetcholdblocks=1"]);
    for height in [1, DELETED_HEIGHT, 120] {
        let block_hash = nodes.hash_at(height);
        for verbosity in [0, 1] {
            let wanted = json!([block_hash, verbosity]);
            assert_eq!(
                nodes.pruned.expect("getblock", &wanted),
                nodes.whole.expect("getblock", &wanted),
                "height {height}, verbosity {verbosity}"
            );
        }
        let coinbase = nodes.whole.expect("getblock", &json!([block_hash]))["tx"][0].clone();
        let transaction = json!([coinbase, 1, block_hash]);
        assert_eq!(
            nodes.pruned.expect("getrawtransaction", &transaction),
            nodes.whole.expect("getrawtransaction", &transaction)
        );
    }
}

#[test]
fn breaking_a_block_that_cannot_be_asked_for_is_refused_with_the_reason() {
    let mut nodes = PrunedAndWhole::start("refused", &[]);
    let deleted = nodes.hash_at(DELETED_HEIGHT);
    let held = nodes.hash_at(BLOCK_COUNT);
    let refusals = [
        (json!([NO_SUCH_BLOCK, 0]), "Block header missing"),
        (json!([held, 0]), "Block already downloaded"),
        (json!([deleted, 9_999]), "Peer does not exist"),
        (json!([deleted, -1]), "Peer does not exist"),
    ];
    for (params, message) in refusals {
        nodes
            .pruned
            .assert_refused("getblockfrompeer", &params, -1, message);
    }
}

/// Nobody to ask: the caller is told, in a bounded time.
#[test]
fn breaking_without_a_peer_the_caller_is_told_in_time() {
    let mut nodes = PrunedAndWhole::start("alone", &["-fetcholdblocks=1"]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    nodes
        .pruned
        .restart(&["-connect=0", "-prune=1", "-fastprune", "-fetcholdblocks=1"]);

    let started = Instant::now();
    nodes.pruned.assert_refused(
        "getblock",
        &json!([block_hash]),
        -1,
        "Block not available (pruned data): no connected peer that has the whole chain is free",
    );

    assert!(started.elapsed() < Duration::from_secs(40));
}

/// Without the option, nothing is asked of anyone, and nothing is written.
#[test]
fn neutral_without_the_option_nothing_is_asked_nor_kept() {
    let mut nodes = PrunedAndWhole::start("off", &[]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    let before =
        nodes.whole.expect("getpeerinfo", &json!([]))[0]["bytessent_per_msg"]["block"].clone();

    let deleted = "Block not available (pruned data)";
    for _again in 0..3 {
        nodes
            .pruned
            .assert_refused("getblock", &json!([block_hash]), -1, deleted);
    }

    let after =
        nodes.whole.expect("getpeerinfo", &json!([]))[0]["bytessent_per_msg"]["block"].clone();
    assert_eq!(after, before);
    let old_blocks = nodes.pruned.directory.join("regtest").join("old-blocks");
    assert!(!old_blocks.exists());
}

/// A block brought back stays after a restart without any peer, and its header is the one the chain has.
#[test]
fn inverse_a_block_brought_back_is_read_again_without_asking() {
    let mut nodes = PrunedAndWhole::start("kept", &["-fetcholdblocks=1"]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    let first = nodes.pruned.expect("getblock", &json!([block_hash, 0]));

    nodes
        .pruned
        .restart(&["-connect=0", "-prune=1", "-fastprune"]);

    assert_eq!(
        nodes.pruned.expect("getblock", &json!([block_hash, 0])),
        first
    );
}

/// Many callers of the same block share one request.
#[test]
fn derived_the_same_block_wanted_by_many_is_asked_once() {
    let mut nodes = PrunedAndWhole::start("shared", &["-fetcholdblocks=1"]);
    let block_hash = nodes.hash_at(DELETED_HEIGHT);
    let cookie = nodes.pruned.directory.join("regtest").join(".cookie");
    let address = nodes.pruned.rpc_address;
    let mut callers = Vec::new();
    for _caller in 0..8 {
        let cookie = rpc_client::RpcCookie::read_from_file(&cookie).unwrap();
        let wanted = json!([block_hash, 0]);
        callers.push(std::thread::spawn(move || {
            let mut client = rpc_client::RpcClient::new(address, cookie);
            client.call("getblock", &wanted, PATIENCE).unwrap()
        }));
    }
    for caller in callers {
        let given = caller.join().unwrap();
        assert!(given.as_str().unwrap().len() > 160);
    }

    let log = nodes.pruned.log();
    let asked = log.matches("asked of peer=").count();
    assert_eq!(asked, 1, "{asked} requests for one block");
}
