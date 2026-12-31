//! What waits beside a block, on the node itself: `getmempoolfeeratediagram`, `getorphantxs` and
//! `syncwithvalidationinterfacequeue`; the payments come from another node by `sendmsgtopeer`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::thread;
use std::time::{Duration, Instant};

use daemon::{Daemon, local_ports::unused_local_port};
use serde_json::{Value, json};

const WITHIN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const MISC_ERROR: i64 = -1;
const TYPE_ERROR: i64 = -3;
const INVALID_PARAMETER: i64 = -8;

/// A node with coins to spend, and one it is connected to that knows none of its payments.
struct Pair {
    owner: Daemon,
    other: Daemon,
    /// The number the owner gives to the other.
    peer_number: Value,
}

impl Pair {
    fn new(name: &str) -> Pair {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let other_options = ["-connect=0", "-listen=1", bind.as_str()];
        let mut other = Daemon::start_with(&format!("{name}-other"), &other_options);
        let mut owner = owner_of_coins(name);
        let address = format!("127.0.0.1:{port}");
        owner.expect("addnode", &json!([address, "add"]));
        let height = owner.expect("getblockcount", &json!([]));
        wait_until(|| other.expect("getblockcount", &json!([])) == height);
        let peers = owner.expect("getpeerinfo", &json!([]));
        Pair {
            owner,
            other,
            peer_number: peers[0]["id"].clone(),
        }
    }

    fn send_payment(&mut self, transaction_hex: &Value) {
        let message = json!([self.peer_number, "tx", transaction_hex]);
        assert_eq!(self.owner.expect("sendmsgtopeer", &message), json!({}));
    }
}

fn owner_of_coins(name: &str) -> Daemon {
    let options = ["-connect=0", "-fallbackfee=0.0002"];
    let mut daemon = Daemon::start_with(name, &options);
    daemon.expect("createwallet", &json!(["miner"]));
    let address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([103, address]));
    daemon
}

fn wait_until(mut is_done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !is_done() {
        assert!(started.elapsed() < WITHIN, "it never came");
        thread::sleep(POLL);
    }
}

/// A payment signed and not sent, that spends the first output of `parent`, or a coin of the wallet.
fn signed_payment(owner: &mut Daemon, spent: &Value, bitcoins: f64) -> Value {
    let made = owner.expect(
        "createrawtransaction",
        &json!([[spent], [{FOREIGN_ADDRESS: bitcoins}]]),
    );
    owner.expect("signrawtransactionwithwallet", &json!([made]))["hex"].clone()
}

/// A payment and one that spends it, both signed by the wallet, neither sent.
fn parent_and_child(owner: &mut Daemon) -> (Value, Value) {
    let own_address = owner.expect("getnewaddress", &json!([]));
    let coin = owner.expect("listunspent", &json!([]))[0].clone();
    let spent = json!({"txid": coin["txid"], "vout": coin["vout"]});
    let made = owner.expect(
        "createrawtransaction",
        &json!([[spent], [{own_address.as_str().unwrap(): 49.999}]]),
    );
    let parent = owner.expect("signrawtransactionwithwallet", &json!([made]))["hex"].clone();
    let decoded = owner.expect("decoderawtransaction", &json!([parent]));
    let output = &decoded["vout"][0];
    let made_after = owner.expect(
        "createrawtransaction",
        &json!([[{"txid": decoded["txid"], "vout": 0}], [{FOREIGN_ADDRESS: 49.998}]]),
    );
    let script = &output["scriptPubKey"]["hex"];
    let known =
        json!([{"txid": decoded["txid"], "vout": 0, "scriptPubKey": script, "amount": 49.999}]);
    let child = owner.expect("signrawtransactionwithwallet", &json!([made_after, known]));
    assert_eq!(child["complete"], true);
    (parent, child["hex"].clone())
}

/// A payment that comes before the one it spends waits, and both enter when the other comes.
#[test]
fn passing_a_payment_that_comes_before_its_parent_waits_for_it() {
    let mut pair = Pair::new("views-orphan");
    let (parent, child) = parent_and_child(&mut pair.owner);
    let decoded = pair.owner.expect("decoderawtransaction", &json!([child]));

    pair.send_payment(&child);

    let other = &mut pair.other;
    wait_until(|| other.expect("getorphantxs", &json!([])) == json!([decoded["txid"]]));
    let orphan = &other.expect("getorphantxs", &json!([2]))[0];
    assert_eq!(orphan["wtxid"], decoded["hash"]);
    assert_eq!(orphan["bytes"], decoded["size"]);
    assert_eq!(orphan["vsize"], decoded["vsize"]);
    assert_eq!(orphan["vsize_bip141"], decoded["vsize"]);
    assert_eq!(orphan["weight"], decoded["weight"]);
    let peers = other.expect("getpeerinfo", &json!([]));
    assert_eq!(orphan["from"], json!([peers[0]["id"]]));
    assert_eq!(orphan["hex"], child);
    assert!(
        other.expect("getorphantxs", &json!([1]))[0]
            .get("hex")
            .is_none()
    );

    pair.send_payment(&parent);
    wait_until(|| pair.other.expect("getorphantxs", &json!([])) == json!([]));
    let waiting = pair.other.expect("getrawmempool", &json!([]));
    assert_eq!(waiting.as_array().unwrap().len(), 2);
}

/// Each point of the diagram is the best the miner can do with that weight.
#[test]
fn passing_the_diagram_gathers_the_fees_the_best_first() {
    let mut daemon = owner_of_coins("views-diagram");
    let empty = daemon.expect("getmempoolfeeratediagram", &json!([]));
    assert_eq!(empty, json!([{"weight": 0, "fee": 0.0}]));
    let coins = daemon.expect("listunspent", &json!([]));
    for (coin, paid) in coins.as_array().unwrap().iter().zip([49.999, 49.9, 49.99]) {
        let spent = json!({"txid": coin["txid"], "vout": coin["vout"]});
        let payment = signed_payment(&mut daemon, &spent, paid);
        daemon.expect("sendrawtransaction", &json!([payment, 0]));
    }

    let diagram = daemon.expect("getmempoolfeeratediagram", &json!([]));

    let fees: Vec<f64> = diagram
        .as_array()
        .unwrap()
        .iter()
        .map(|point| point["fee"].as_f64().unwrap())
        .collect();
    assert_eq!(fees, [0.0, 0.1, 0.11, 0.111]);
    let vsize = daemon.expect("getmempoolinfo", &json!([]))["bytes"]
        .as_u64()
        .unwrap();
    let last_weight = diagram[3]["weight"].as_u64().unwrap();
    assert!((vsize - 3) * 4 < last_weight && last_weight <= vsize * 4);
}

#[test]
fn breaking_a_message_or_a_verbosity_that_is_none_is_refused() {
    let mut daemon = Daemon::start("views-refusals");
    let refused = [
        (
            "getorphantxs",
            json!([3]),
            INVALID_PARAMETER,
            "Invalid verbosity value 3",
        ),
        (
            "getorphantxs",
            json!([true]),
            TYPE_ERROR,
            "Verbosity was boolean but only integer allowed",
        ),
        (
            "sendmsgtopeer",
            json!([0, "tx", "00"]),
            MISC_ERROR,
            "Error: Could not send message to peer",
        ),
        (
            "sendmsgtopeer",
            json!([-1, "tx", "00"]),
            MISC_ERROR,
            "Error: Could not send message to peer",
        ),
        (
            "sendmsgtopeer",
            json!([0, "thirteen_long", "00"]),
            INVALID_PARAMETER,
            "Error: msg_type too long, max length is 12",
        ),
        (
            "sendmsgtopeer",
            json!([0, "tx", "0"]),
            INVALID_PARAMETER,
            "Error parsing input for msg",
        ),
    ];

    for (method, params, code, message) in refused {
        daemon.assert_refused(method, &params, code, message);
    }
}

/// A message no node knows is let by, and the peer stays.
#[test]
fn neutral_a_message_of_an_unknown_kind_changes_nothing() {
    let mut pair = Pair::new("views-unknown");

    let message = json!([pair.peer_number, "moon", "ffff"]);
    pair.owner.expect("sendmsgtopeer", &message);
    let other = &mut pair.other;
    wait_until(|| {
        let peers = other.expect("getpeerinfo", &json!([]));
        !peers[0]["bytesrecv_per_msg"]["*other*"].is_null()
    });

    assert_eq!(other.expect("getconnectioncount", &json!([])), 1);
    assert_eq!(other.expect("getorphantxs", &json!([])), json!([]));
}

/// Nothing to wait for is no wait.
#[test]
fn derived_the_wait_for_what_is_told_ends_at_once() {
    let mut daemon = Daemon::start("views-wait");
    daemon.expect("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));

    let answer = daemon.expect("syncwithvalidationinterfacequeue", &json!([]));

    assert_eq!(answer, Value::Null);
}
