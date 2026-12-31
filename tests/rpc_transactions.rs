//! The commands about one transaction, on a real daemon: what the wallet makes and keeps to itself is decoded, tried,
//! sent, found among what waits and then in its block, and each refusal says why.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::fmt::Write;

use bitcoin2050_primitives::{
    SerializedAmount, Transaction, TransactionEncoding, TransactionOutput,
};
use daemon::Daemon;
use rpc_client::RpcError;
use serde_json::{Value, json};

const MATURE_HEIGHT: u32 = 101;
const NO_SUCH_HASH: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

/// Two daemons that do not know each other, on the same chain: one has a wallet and pays, and the other is given
/// the payment by hand, as anyone's node is.
struct TwoNodes {
    payer: Daemon,
    judge: Daemon,
    address: Value,
}

impl TwoNodes {
    fn start(name: &str) -> TwoNodes {
        let payer_arguments = ["-connect=0", "-fallbackfee=0.0001"];
        let mut payer = Daemon::start_with(&format!("{name}-payer"), &payer_arguments);
        payer.expect("createwallet", &json!(["savings"]));
        let address = payer.expect("getnewaddress", &json!([]));
        let judge_arguments = ["-connect=0", "-txindex=1"];
        let judge = Daemon::start_with(&format!("{name}-judge"), &judge_arguments);
        let mut nodes = TwoNodes {
            payer,
            judge,
            address,
        };
        nodes.mine(MATURE_HEIGHT);
        nodes
    }

    /// Mines on the payer, and hands each block over.
    fn mine(&mut self, block_count: u32) -> Vec<Value> {
        let mined = self
            .payer
            .expect("generatetoaddress", &json!([block_count, self.address]));
        let hashes = mined.as_array().unwrap().clone();
        for hash in &hashes {
            let block = self.payer.expect("getblock", &json!([hash, 0]));
            let verdict = self.judge.expect("submitblock", &json!([block]));
            assert_eq!(verdict, Value::Null);
        }
        hashes
    }

    /// A payment of the wallet: its txid and its bytes.
    fn payment(&mut self, coins: f64) -> (String, String) {
        let txid = self
            .payer
            .expect("sendtoaddress", &json!([self.address, coins]));
        let kept = self.payer.expect("gettransaction", &json!([txid]));
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        (text(&txid), text(&kept["hex"]))
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.judge.expect(method, params)
    }

    fn refusal(&mut self, method: &str, params: &Value) -> (i64, String) {
        match self.judge.call(method, params).unwrap_err() {
            RpcError::Remote { code, message } => (code, message),
            RpcError::Failed(reason) => unreachable!("{method} {params}: {reason}"),
        }
    }

    fn assert_refused(&mut self, method: &str, params: &Value, code: i64, message: &str) {
        let expected = (code, message.to_owned());
        assert_eq!(self.refusal(method, params), expected, "{method} {params}");
    }
}

/// `hex` with its outputs changed, its signatures therefore no longer good.
fn with_outputs(hex: &str, change: impl FnOnce(&mut Vec<TransactionOutput>)) -> String {
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let mut transaction = Transaction::decode_exact(&bytes).unwrap();
    change(&mut transaction.outputs);
    let encoded = transaction.encode(TransactionEncoding::WithWitness);
    let mut changed_hex = String::with_capacity(encoded.len() * 2);
    for byte in encoded {
        write!(changed_hex, "{byte:02x}").unwrap();
    }
    changed_hex
}

/// Decoded, tried without being sent, then sent: it waits.
#[test]
fn passing_a_payment_is_tried_then_sent_and_waits() {
    let mut nodes = TwoNodes::start("tx-waits");
    let (txid, hex) = nodes.payment(1.0);
    let decoded = nodes.ask("decoderawtransaction", &json!([hex]));
    assert_eq!(decoded["txid"], txid.as_str());
    let as_witness = nodes.ask("decoderawtransaction", &json!([hex, true]));
    assert_eq!(as_witness, decoded);

    let tried = nodes.ask("testmempoolaccept", &json!([[hex]]));
    assert_eq!(tried[0]["txid"], txid.as_str());
    assert_eq!(tried[0]["allowed"], true);
    let nothing_sent = nodes.ask("getrawmempool", &json!([]));
    assert_eq!(nothing_sent, json!([]));
    let sent = nodes.ask("sendrawtransaction", &json!([hex]));
    assert_eq!(sent, txid.as_str());
    let entry = nodes.ask("getmempoolentry", &json!([txid]));
    assert_eq!(entry["fees"]["base"], tried[0]["fees"]["base"]);
    assert_eq!(entry["height"], MATURE_HEIGHT);
    assert_eq!(entry["depends"], json!([]));
    let waiting = nodes.ask("getrawtransaction", &json!([txid, 1]));
    assert_eq!(waiting["hex"], hex.as_str());
    assert_eq!(waiting.get("blockhash"), None);
}

/// In a block, it is found with its block, its fee and the coin it spent, and nobody sends it again.
#[test]
fn inverse_a_payment_in_a_block_is_found_with_it() {
    let mut nodes = TwoNodes::start("tx-confirmed");
    let (txid, hex) = nodes.payment(1.0);
    let tried = nodes.ask("testmempoolaccept", &json!([[hex]]));
    let block_hash = nodes.mine(1)[0].clone();
    nodes.mine(1);
    let confirmed = nodes.ask("getrawtransaction", &json!([txid, 2]));
    assert_eq!(confirmed["blockhash"], block_hash);
    assert_eq!(confirmed["confirmations"], 2);
    assert_eq!(confirmed["fee"], tried[0]["fees"]["base"]);
    assert_eq!(confirmed["vin"][0]["prevout"]["value"], 50.0);
    let in_its_block = nodes.ask("getrawtransaction", &json!([txid, 1, block_hash]));
    assert_eq!(in_its_block["in_active_chain"], true);
    let bytes = nodes.ask("getrawtransaction", &json!([txid]));
    assert_eq!(bytes, hex.as_str());
    let refusal = "Transaction outputs already in utxo set";
    nodes.assert_refused("sendrawtransaction", &json!([hex]), -27, refusal);
}

/// The block of a payment leaves the chain: asked with that block, the node says that it is no longer followed and counts no confirmation.
#[test]
fn breaking_a_payment_whose_block_left_has_no_confirmation() {
    let mut nodes = TwoNodes::start("tx-left");
    let (txid, _) = nodes.payment(1.0);
    let block_hash = nodes.mine(1)[0].clone();
    nodes.mine(1);
    let question = json!([txid, 1, block_hash]);
    let followed = nodes.ask("getrawtransaction", &question);
    assert_eq!(followed["confirmations"], 2);

    nodes.ask("invalidateblock", &json!([block_hash]));

    let left = nodes.ask("getrawtransaction", &question);
    assert_eq!(left["in_active_chain"], false);
    assert_eq!(left["confirmations"], 0);
    assert_eq!(left["blockhash"], block_hash);
}

#[test]
fn breaking_bytes_that_pay_nobody_are_refused_before_anyone_sees_them() {
    let mut nodes = TwoNodes::start("tx-refused");
    let (_, hex) = nodes.payment(1.0);
    let not_decoded = "TX decode failed. Make sure the tx has at least one input.";
    for garbage in ["zz", "00", &hex[..hex.len() - 2]] {
        nodes.assert_refused("sendrawtransaction", &json!([garbage]), -22, not_decoded);
        nodes.assert_refused(
            "decoderawtransaction",
            &json!([garbage]),
            -22,
            "TX decode failed",
        );
    }
    let too_dear = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)";
    nodes.assert_refused(
        "sendrawtransaction",
        &json!([hex, 0.000_000_01]),
        -25,
        too_dear,
    );
    let burning = with_outputs(&hex, |outputs| {
        outputs.push(TransactionOutput {
            value: SerializedAmount(1_000),
            script_pubkey: vec![0x6a].into(),
        });
    });
    let burnt = "Unspendable output exceeds maximum configured by user (maxburnamount)";
    nodes.assert_refused("sendrawtransaction", &json!([burning]), -25, burnt);
    assert_eq!(nodes.ask("getrawmempool", &json!([])), json!([]));
}

/// Changed after its signature, a payment is refused for what is wrong with it first: more money than its coins
/// hold, or a signature that is no longer good.
#[test]
fn breaking_a_payment_changed_by_another_is_refused() {
    let mut nodes = TwoNodes::start("tx-changed");
    let (_, hex) = nodes.payment(1.0);
    for (amounts, reason) in [
        ([6_000_000_000, 1_000_000], "bad-txns-in-belowout"),
        ([2_000, 4_999_990_000], "script-verify-flag-failed"),
    ] {
        let changed = with_outputs(&hex, |outputs| {
            for (output, amount_sats) in outputs.iter_mut().zip(amounts) {
                output.value = SerializedAmount(amount_sats);
            }
        });
        let (code, message) = nodes.refusal("sendrawtransaction", &json!([changed]));
        assert_eq!(code, -26, "{message}");
        assert!(message.contains(reason), "{message}");
    }
}

/// A payment that spends what the node does not know, then one that spends the same coin as another.
#[test]
fn breaking_a_payment_without_its_coins_is_refused() {
    let mut nodes = TwoNodes::start("tx-coins");
    let (_, parent) = nodes.payment(49.0);
    let (_, child) = nodes.payment(48.0);
    let missing = "bad-txns-inputs-missingorspent";
    nodes.assert_refused("sendrawtransaction", &json!([child]), -25, missing);
    let tried = nodes.ask("testmempoolaccept", &json!([[child]]));
    assert_eq!(tried[0]["allowed"], false);
    assert_eq!(tried[0]["reject-reason"], "missing-inputs");
    nodes.ask("sendrawtransaction", &json!([parent]));
    nodes.ask("sendrawtransaction", &json!([child]));
    let waiting = nodes.ask("getrawmempool", &json!([]));
    assert_eq!(waiting.as_array().unwrap().len(), 2);
}

#[test]
fn breaking_a_transaction_nobody_knows_is_not_found_and_says_where_it_was_looked_for() {
    let mut nodes = TwoNodes::start("tx-unknown");
    let (txid, _) = nodes.payment(1.0);
    let hint = "Use gettransaction for wallet transactions.";
    let unknown = format!("No such mempool or blockchain transaction. {hint}");
    nodes.assert_refused("getrawtransaction", &json!([NO_SUCH_HASH]), -5, &unknown);
    let block_hash = nodes.ask("getblockhash", &json!([1]));
    let in_the_block = format!("No such transaction found in the provided block. {hint}");
    let params = json!([txid, 1, block_hash]);
    nodes.assert_refused("getrawtransaction", &params, -5, &in_the_block);
    let in_no_block = json!([txid, 1, NO_SUCH_HASH]);
    nodes.assert_refused(
        "getrawtransaction",
        &in_no_block,
        -5,
        "Block hash not found",
    );
    let not_waiting = "Transaction not in mempool";
    nodes.assert_refused("getmempoolentry", &json!([txid]), -5, not_waiting);
}
