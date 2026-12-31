//! A payment that spends many outputs of one transaction: every input points to the same one, which the node holds once.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use daemon::Daemon;
use serde_json::{Map, Value, json};

const INVALID_PARAMETER: i64 = -8;
const PIECE_COUNT: usize = 100;
const PIECE_BTC: f64 = 0.1;
const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

/// A daemon whose wallet has a coin to spend, and the address that mined it.
fn start_with_a_coin(name: &str) -> (Daemon, Value) {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["own"]));
    let miner = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([101, miner]));
    (daemon, miner)
}

/// Taproot coins do without the transaction that they come from: the PSBT stays short, and the wallet signs them all.
#[test]
fn passing_every_piece_of_a_coin_is_spent_together() {
    let (mut daemon, miner) = start_with_a_coin("psbt-pieces");
    let mut pieces = Map::new();
    for _ in 0..PIECE_COUNT {
        let address = daemon.expect("getnewaddress", &json!(["", "bech32m"]));
        pieces.insert(address.as_str().unwrap().to_owned(), json!(PIECE_BTC));
    }
    let txid = daemon.expect("sendmany", &json!(["", pieces]));
    let transaction = daemon.expect("getrawtransaction", &json!([txid, true]));
    let mut inputs = Vec::new();
    for output in transaction["vout"].as_array().unwrap() {
        if output["value"] == json!(PIECE_BTC) {
            inputs.push(json!({"txid": txid, "vout": output["n"]}));
        }
    }
    assert_eq!(inputs.len(), PIECE_COUNT);
    let paid = json!([{ FOREIGN_ADDRESS: 9.9 }]);
    let payment = daemon.expect("createpsbt", &json!([inputs, paid]));

    let updated = daemon.expect("utxoupdatepsbt", &json!([payment]));
    let signed = daemon.expect("walletprocesspsbt", &json!([updated]));

    assert!(updated.as_str().unwrap().len() < 20_000);
    assert_eq!(signed["complete"], true);
    daemon.expect("generateblock", &json!([miner, [txid, signed["hex"]]]));
    let scanned = json!(["start", [format!("addr({FOREIGN_ADDRESS})")]]);
    let found = daemon.expect("scantxoutset", &scanned);
    assert_eq!(found["total_amount"], 9.9);
}

/// The coins of an earlier kind are written with their transaction, once for each input. Here one transaction of ninety thousand bytes, named again
/// and again: no wallet would read it all back.
#[test]
fn breaking_a_psbt_too_long_to_be_read_is_refused_with_its_size() {
    const DATA_BYTES: usize = 90_000;
    const INPUT_COUNT: usize = 1_200;
    let (mut daemon, _miner) = start_with_a_coin("psbt-too-long");
    let outputs = json!([{ FOREIGN_ADDRESS: 1 }, {"data": "00".repeat(DATA_BYTES)}]);
    let unfunded = daemon.expect("createrawtransaction", &json!([[], outputs]));
    let funded = daemon.expect("fundrawtransaction", &json!([unfunded]));
    let signed = daemon.expect("signrawtransactionwithwallet", &json!([funded["hex"]]));
    let txid = daemon.expect("sendrawtransaction", &json!([signed["hex"]]));
    let inputs = vec![json!({"txid": txid, "vout": 0}); INPUT_COUNT];
    let paid = json!([{ FOREIGN_ADDRESS: 0.9 }]);
    let payment = daemon.expect("createpsbt", &json!([inputs, paid]));

    // Without its witness, as a PSBT writes it.
    let size_bytes = funded["hex"].as_str().unwrap().len() / 2;
    let sentence = format!(
        "The PSBT would hold {} bytes of the transactions that its inputs spend from, and a wallet reads 100000000 at most: spend them in several transactions",
        size_bytes * INPUT_COUNT
    );
    for (method, params) in [
        ("utxoupdatepsbt", json!([payment])),
        ("descriptorprocesspsbt", json!([payment, []])),
        ("walletprocesspsbt", json!([payment])),
    ] {
        daemon.assert_refused(method, &params, INVALID_PARAMETER, &sentence);
    }
}
