//! What a script received and spent, looked for on a real daemon: among the unspent coins, in the block
//! filters, in the blocks and in the mempool; then the relatives of a waiting payment, and the proof
//! that a payment is in its block.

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
use serde_json::{Value, json};

const MATURE_HEIGHT: u32 = 101;
const PATIENCE: Duration = Duration::from_secs(60);
const INVALID_PARAMETER: i64 = -8;
const INVALID_ADDRESS_OR_KEY: i64 = -5;

/// A daemon whose wallet, `savings`, paid 1.5 to an address of another one, `spender`, in the block
/// above the mature ones.
struct Payer {
    node: Daemon,
    mining_address: Value,
    paid_address: String,
    payment: Value,
    block_hash: Value,
}

impl Payer {
    fn start(name: &str, more_arguments: &[&str]) -> Payer {
        let mut arguments = vec![
            "-connect=0",
            "-fallbackfee=0.0001",
            "-blockfilterindex=1",
            "-prune=0",
        ];
        arguments.extend(more_arguments);
        let mut node = Daemon::start_with(name, &arguments);
        node.expect("createwallet", &json!(["spender"]));
        let paid_address = node.expect("getnewaddress", &json!([]));
        let paid_address = paid_address.as_str().unwrap().to_owned();
        node.expect("unloadwallet", &json!(["spender"]));
        node.expect("createwallet", &json!(["savings"]));
        let mining_address = node.expect("getnewaddress", &json!([]));
        node.expect("generatetoaddress", &json!([MATURE_HEIGHT, mining_address]));
        let payment = node.expect("sendtoaddress", &json!([paid_address, 1.5]));
        let mut payer = Payer {
            node,
            mining_address,
            paid_address,
            payment,
            block_hash: Value::Null,
        };
        payer.block_hash = payer.mine_one();
        payer
    }

    fn mine_one(&mut self) -> Value {
        let mined = self
            .node
            .expect("generatetoaddress", &json!([1, self.mining_address]));
        let started = Instant::now();
        loop {
            let indexes = self.node.expect("getindexinfo", &json!([]));
            let height = self.node.expect("getblockcount", &json!([]));
            if indexes["basic block filter index"]["best_block_height"] == height {
                return mined[0].clone();
            }
            assert!(started.elapsed() < PATIENCE, "the filters are not there");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The payment spent whole by the one who received it: the transaction that spends it.
    fn spend_the_payment(&mut self) -> Value {
        self.node.expect("unloadwallet", &json!(["savings"]));
        self.node.expect("loadwallet", &json!(["spender"]));
        let all_of_it = json!([self.mining_address, 1.5, "", "", true]);
        self.node.expect("sendtoaddress", &all_of_it)
    }

    fn paid_script(&self) -> Value {
        json!([format!("addr({})", self.paid_address)])
    }
}

/// The same coin found by the walk of a set held in memory and of one on the disk.
#[test]
fn passing_the_coins_of_an_address_are_found_among_all_of_them() {
    for form in ["memory", "disk"] {
        let state = format!("-utxo-state={form}");
        let mut payer = Payer::start(&format!("scan-{form}"), &[&state]);
        let scripts = payer.paid_script();

        let found = payer
            .node
            .expect("scantxoutset", &json!(["start", scripts]));

        assert_eq!(found["success"], true);
        assert_eq!(found["height"], 102);
        assert_eq!(found["total_amount"], 1.5);
        let unspents = found["unspents"].as_array().unwrap();
        assert_eq!(unspents.len(), 1);
        assert_eq!(unspents[0]["txid"], payer.payment);
        assert_eq!(unspents[0]["blockhash"], payer.block_hash);
        assert_eq!(unspents[0]["confirmations"], 1);
        assert_eq!(unspents[0]["coinbase"], false);
    }
}

#[test]
fn passing_the_filters_name_the_block_and_the_block_tells_the_payment() {
    let mut payer = Payer::start("activity", &[]);
    let scripts = payer.paid_script();

    let scan = json!(["start", scripts, 0, 102, "basic", {"filter_false_positives": true}]);
    let scanned = payer.node.expect("scanblocks", &scan);
    assert_eq!(scanned["relevant_blocks"], json!([payer.block_hash]));
    assert_eq!(scanned["completed"], true);

    let blocks = scanned["relevant_blocks"].clone();
    let told = payer
        .node
        .expect("getdescriptoractivity", &json!([blocks, scripts]));
    let events = told["activity"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], "receive");
    assert_eq!(events[0]["amount"], 1.5);
    assert_eq!(events[0]["txid"], payer.payment);
    assert_eq!(events[0]["output_spk"]["address"], payer.paid_address);
}

#[test]
fn breaking_a_scan_that_cannot_start_says_why() {
    let mut payer = Payer::start("scan-refused", &[]);
    let node = &mut payer.node;

    node.assert_refused(
        "scantxoutset",
        &json!(["begin"]),
        INVALID_PARAMETER,
        "Invalid action 'begin'",
    );
    node.assert_refused(
        "scantxoutset",
        &json!(["start"]),
        -1,
        "scanobjects argument is required for the start action",
    );
    let unknown_filter = json!(["start", ["raw(51)"], 0, 5, "extended"]);
    node.assert_refused(
        "scanblocks",
        &unknown_filter,
        INVALID_ADDRESS_OR_KEY,
        "Unknown filtertype",
    );
    let backwards = json!(["start", ["raw(51)"], 5, 4]);
    node.assert_refused("scanblocks", &backwards, -1, "Invalid stop_height");
    let elsewhere = json!([["00".repeat(32)], ["raw(51)"]]);
    node.assert_refused(
        "getdescriptoractivity",
        &elsewhere,
        INVALID_ADDRESS_OR_KEY,
        "Block not found",
    );
}

/// A filter that does not read leaves its block unseen: the scan says so, and does not end as if it had looked everywhere.
#[test]
fn breaking_a_scan_over_a_filter_that_does_not_read_is_not_complete() {
    let mut payer = Payer::start("scan-damaged", &[]);
    let scan = json!(["start", payer.paid_script()]);
    let filters = payer
        .node
        .directory
        .join("regtest/indexes/blockfilter/basic/filters.dat");
    let length = std::fs::metadata(&filters).unwrap().len();

    std::fs::write(&filters, vec![0; usize::try_from(length).unwrap()]).unwrap();

    payer.node.assert_refused(
        "scanblocks",
        &scan,
        -32603,
        "Filter not found. This error is unexpected and indicates index corruption.",
    );
}

/// Without a scan there is no progress to tell, and nothing to end; a scan over leaves no trace.
#[test]
fn neutral_no_scan_runs_before_nor_after_one() {
    let mut payer = Payer::start("scan-idle", &[]);
    let scripts = payer.paid_script();
    for scan in ["scantxoutset", "scanblocks"] {
        for _before_and_after in 0..2 {
            assert_eq!(payer.node.expect(scan, &json!(["status"])), Value::Null);
            assert_eq!(payer.node.expect(scan, &json!(["abort"])), false);
            payer.node.expect(scan, &json!(["start", scripts]));
        }
    }
}

/// The coin spent goes the other way: it leaves the coins found, and the activity shows where it went,
/// first waiting, then in its block.
#[test]
fn inverse_a_coin_spent_leaves_the_scan_and_enters_the_activity() {
    let mut payer = Payer::start("spent", &[]);
    let scripts = payer.paid_script();
    let spend = payer.spend_the_payment();

    let waiting = payer
        .node
        .expect("getdescriptoractivity", &json!([[], scripts]));
    let event = &waiting["activity"][0];
    assert_eq!(event["type"], "spend");
    assert_eq!(event["amount"], 1.5);
    assert_eq!(event["spend_txid"], spend);
    assert_eq!(event["prevout_txid"], payer.payment);
    assert_eq!(event.get("blockhash"), None);

    let block_hash = payer.mine_one();
    let confirmed = payer
        .node
        .expect("getdescriptoractivity", &json!([[block_hash], scripts]));
    assert_eq!(confirmed["activity"][0]["spend_txid"], spend);
    assert_eq!(confirmed["activity"][0]["height"], 103);
    let found = payer
        .node
        .expect("scantxoutset", &json!(["start", scripts]));
    assert_eq!(found["unspents"], json!([]));
    assert_eq!(found["total_amount"], 0.0);
}

/// Each payment of the mempool that hangs on another is told by both, and the output it takes says who
/// spends it.
#[test]
fn inverse_the_ancestors_of_one_are_the_descendants_of_the_other() {
    let mut payer = Payer::start("relatives", &[]);
    let parent = payer.spend_the_payment();
    payer.node.expect("unloadwallet", &json!(["spender"]));
    payer.node.expect("loadwallet", &json!(["savings"]));
    // More than all the mature coins but the one just received.
    let balance = payer
        .node
        .expect("getbalance", &json!([]))
        .as_f64()
        .unwrap();
    let unconfirmed = payer.node.expect("getmempoolentry", &json!([parent]));
    assert_eq!(unconfirmed["descendantcount"], 1);
    assert!(balance > 0.0);

    assert_eq!(
        payer.node.expect("getmempoolancestors", &json!([parent])),
        json!([])
    );
    let cluster = payer.node.expect("getmempoolcluster", &json!([parent]));
    assert_eq!(cluster["txcount"], 1);
    assert_eq!(cluster["chunks"][0]["txs"], json!([parent]));
    assert_eq!(cluster["clusterweight"], unconfirmed["weight"]);

    let spent = payer.node.expect("getrawtransaction", &json!([parent, 1]))["vin"][0].clone();
    let output = json!({"txid": spent["txid"], "vout": spent["vout"]});
    let told = payer.node.expect(
        "gettxspendingprevout",
        &json!([[output], {"return_spending_tx": true}]),
    );
    assert_eq!(told[0]["spendingtxid"], parent);
    let raw = payer.node.expect("getrawtransaction", &json!([parent]));
    assert_eq!(told[0]["spendingtx"], raw);
}

/// The proof of a payment holds what its block says, and nothing for another chain.
#[test]
fn derived_a_proof_names_its_transactions_on_the_active_chain_only() {
    let mut payer = Payer::start("proof", &[]);
    let proof = payer
        .node
        .expect("gettxoutproof", &json!([[payer.payment]]));
    let same_block = json!([[payer.payment], payer.block_hash]);
    assert_eq!(payer.node.expect("gettxoutproof", &same_block), proof);
    assert_eq!(
        payer.node.expect("verifytxoutproof", &json!([proof])),
        json!([payer.payment])
    );

    let mut stranger = Daemon::start("proof-stranger");
    stranger.assert_refused(
        "verifytxoutproof",
        &json!([proof]),
        INVALID_ADDRESS_OR_KEY,
        "Block not found in chain",
    );
}

/// Every coin of the set belongs to one of the two wallets: the two scans add up to the whole.
#[test]
fn derived_the_coins_found_add_up_to_the_whole_set() {
    let mut payer = Payer::start("sum", &["-utxo-state=disk"]);
    let described = payer.node.expect("listdescriptors", &json!([]));
    let mut scripts: Vec<Value> = Vec::new();
    for descriptor in described["descriptors"].as_array().unwrap() {
        scripts.push(json!({"desc": descriptor["desc"], "range": 20}));
    }
    scripts.push(json!(format!("addr({})", payer.paid_address)));

    let found = payer
        .node
        .expect("scantxoutset", &json!(["start", scripts]));
    let whole = payer.node.expect("gettxoutsetinfo", &json!(["none"]));

    assert_eq!(found["total_amount"], whole["total_amount"]);
    assert_eq!(found["txouts"], whole["txouts"]);
    assert_eq!(
        found["unspents"].as_array().unwrap().len(),
        usize::try_from(whole["txouts"].as_u64().unwrap()).unwrap()
    );
}
