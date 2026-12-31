//! Two daemons that meet: what each says of the other, the blocks and the payments that go from one to the other,
//! the branch that wins when both have mined alone, and the same set of coins at the end.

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
const MATURE_HEIGHT: u32 = 101;

/// One that others can call, with a wallet, and one that calls.
struct Peers {
    called: Daemon,
    caller: Daemon,
    /// Where the first is called.
    called_at: String,
    address: Value,
}

impl Peers {
    fn start(name: &str) -> Peers {
        let called_at = format!("127.0.0.1:{}", unused_local_port());
        let bind = format!("-bind={called_at}");
        let arguments = ["-listen=1", "-connect=0", "-fallbackfee=0.0001", &bind];
        let mut called = Daemon::start_with(&format!("{name}-called"), &arguments);
        called.expect("createwallet", &json!(["savings"]));
        let address = called.expect("getnewaddress", &json!([]));
        Peers {
            called,
            caller: Daemon::start(&format!("{name}-caller")),
            called_at,
            address,
        }
    }

    fn mine_on_the_called(&mut self, block_count: u32) -> Value {
        let params = json!([block_count, self.address]);
        self.called.expect("generatetoaddress", &params)
    }

    fn meet(&mut self) {
        let once = json!([self.called_at, "onetry"]);
        self.caller.expect("addnode", &once);
        self.wait_for("a connection", |peers| {
            let connections = json!([]);
            peers.caller.expect("getconnectioncount", &connections) == 1
                && peers.called.expect("getconnectioncount", &connections) == 1
        });
    }

    fn wait_for_the_same_tip(&mut self) {
        self.wait_for("the same tip", |peers| {
            let best = json!([]);
            peers.caller.expect("getbestblockhash", &best)
                == peers.called.expect("getbestblockhash", &best)
        });
    }

    fn wait_for(&mut self, what: &str, is_there: impl Fn(&mut Peers) -> bool) {
        let started = Instant::now();
        while !is_there(self) {
            assert!(started.elapsed() < PATIENCE, "waited for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn passing_two_nodes_meet_share_what_they_have_and_part() {
    let mut peers = Peers::start("meet");
    peers.mine_on_the_called(MATURE_HEIGHT);
    peers.meet();
    peers.wait_for_the_same_tip();
    let outgoing = peers.caller.expect("getpeerinfo", &json!([]));
    assert_eq!(outgoing[0]["addr"], peers.called_at.as_str());
    assert_eq!(outgoing[0]["inbound"], false);
    let incoming = peers.called.expect("getpeerinfo", &json!([]));
    assert_eq!(incoming[0]["inbound"], true);

    let payment = json!([peers.address, 1]);
    let txid = peers.called.expect("sendtoaddress", &payment);
    peers.wait_for("the payment", |peers| {
        peers.caller.expect("getrawmempool", &json!([])) == json!([txid])
    });
    peers.mine_on_the_called(1);
    peers.wait_for_the_same_tip();
    assert_eq!(peers.caller.expect("getrawmempool", &json!([])), json!([]));

    let number = outgoing[0]["id"].clone();
    peers.caller.expect("disconnectnode", &json!(["", number]));
    peers.wait_for("the end", |peers| {
        peers.called.expect("getconnectioncount", &json!([])) == 0
    });
    let gone = "Node not found in connected nodes";
    let by_address = json!([peers.called_at]);
    peers
        .caller
        .assert_refused("disconnectnode", &by_address, -29, gone);
}

/// A node added is called again whenever it is not there, until it is removed.
#[test]
fn inverse_a_node_added_is_removed_by_the_name_it_was_given() {
    let mut peers = Peers::start("added");
    let add = json!([peers.called_at, "add"]);
    let remove = json!([peers.called_at, "remove"]);
    let never_added = "Error: Node could not be removed. It has not been added previously.";
    peers
        .caller
        .assert_refused("addnode", &remove, -24, never_added);
    peers.caller.expect("addnode", &add);
    peers
        .caller
        .assert_refused("addnode", &add, -23, "Error: Node already added");
    let called_at = peers.called_at.clone();
    peers.wait_for("the node added", |peers| {
        let added = peers.caller.expect("getaddednodeinfo", &json!([called_at]));
        added[0]["connected"] == true
    });
    peers.caller.expect("addnode", &remove);
    assert_eq!(
        peers.caller.expect("getaddednodeinfo", &json!([])),
        json!([])
    );
    let empty = "Error: Node address cannot be empty";
    peers
        .caller
        .assert_refused("addnode", &json!(["", "add"]), -8, empty);
}

/// Each has mined alone: the longer branch wins, and the other stays known as a branch.
#[test]
fn inverse_the_longer_branch_replaces_the_one_mined_alone() {
    let mut peers = Peers::start("branches");
    let alone = peers.mine_on_the_called(2);
    // Paid to one address in the same second, two nodes would mine the same blocks.
    let another_address = peers.called.expect("getnewaddress", &json!([]));
    let elsewhere = json!([5, another_address]);
    let longer = peers.caller.expect("generatetoaddress", &elsewhere);
    peers.meet();
    peers.wait_for_the_same_tip();
    assert_eq!(peers.called.expect("getblockcount", &json!([])), 5);
    let tips = peers.called.expect("getchaintips", &json!([]));
    assert_eq!(
        tips[0],
        json!({"height": 5, "hash": longer[4], "branchlen": 0, "status": "active"})
    );
    assert_eq!(
        tips[1],
        json!({"height": 2, "hash": alone[1], "branchlen": 2, "status": "valid-fork"})
    );
    let left = peers.called.expect("getblockheader", &json!([alone[1]]));
    assert_eq!(left["confirmations"], -1);
}

/// Two nodes at the same block have the same coins, whichever way they are counted.
#[test]
fn derived_two_nodes_at_the_same_block_hold_the_same_coins() {
    let mut peers = Peers::start("coins");
    peers.mine_on_the_called(20);
    peers.meet();
    peers.wait_for_the_same_tip();
    for hash_type in ["hash_serialized_3", "muhash", "none"] {
        let params = json!([hash_type]);
        let ours = peers.called.expect("gettxoutsetinfo", &params);
        let theirs = peers.caller.expect("gettxoutsetinfo", &params);
        assert_eq!(ours["txouts"], 20);
        assert_eq!(ours["total_amount"], 1_000.0);
        assert_eq!(ours[hash_type], theirs[hash_type], "{hash_type}");
        assert_eq!(ours["bestblock"], theirs["bestblock"]);
    }
    let unknown = "'crc32' is not a valid hash_type";
    peers
        .caller
        .assert_refused("gettxoutsetinfo", &json!(["crc32"]), -8, unknown);
    let past = "Querying specific block heights requires coinstatsindex";
    peers
        .caller
        .assert_refused("gettxoutsetinfo", &json!(["none", 3]), -8, past);
}
