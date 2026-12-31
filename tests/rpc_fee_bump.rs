//! A payment that waits is replaced by one that pays miners more: never both, never twice, and never forgotten.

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
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ARGUMENTS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
/// Three coins can be spent.
const BLOCK_COUNT: u32 = 103;
const WALLET_ERROR: i64 = -4;
const INVALID_ADDRESS: i64 = -5;
const INVALID_PARAMETER: i64 = -8;
const SATS_PER_COIN: f64 = 1e8;

/// A daemon whose wallet sent one payment that waits.
struct Payer {
    daemon: Daemon,
    payment: Value,
}

impl Payer {
    fn start(name: &str) -> Payer {
        let mut daemon = Daemon::start_with(name, &ARGUMENTS);
        daemon.expect("createwallet", &json!(["payer"]));
        let address = daemon.expect("getnewaddress", &json!([]));
        daemon.expect("generatetoaddress", &json!([BLOCK_COUNT, address]));
        let payment = daemon.expect(
            "sendtoaddress",
            &json!([
                FOREIGN_ADDRESS,
                1.5,
                "rent",
                "the owner",
                false,
                true,
                null,
                "unset",
                null,
                2
            ]),
        );
        Payer { daemon, payment }
    }

    fn ask(&mut self, method: &str, params: &Value) -> Value {
        self.daemon.expect(method, params)
    }

    /// The transaction, decoded.
    fn decoded(&mut self, txid: &Value) -> Value {
        self.ask("gettransaction", &json!([txid, null, true]))["decoded"].clone()
    }

    fn mine(&mut self) {
        self.ask("generatetoaddress", &json!([1, FOREIGN_ADDRESS]));
    }
}

fn outpoints_of(decoded: &Value) -> Vec<(Value, Value)> {
    let inputs = decoded["vin"].as_array().unwrap();
    inputs
        .iter()
        .map(|input| (input["txid"].clone(), input["vout"].clone()))
        .collect()
}

fn amount_paid_to(decoded: &Value, address: &str) -> f64 {
    let outputs = decoded["vout"].as_array().unwrap();
    outputs
        .iter()
        .find(|output| output["scriptPubKey"]["address"] == address)
        .map_or(0.0, |output| output["value"].as_f64().unwrap())
}

/// The same coins, the same payment, a larger fee: the mempool holds the second alone, and each knows the other.
#[test]
fn passing_a_payment_that_waits_is_replaced_at_the_rate_asked() {
    let mut payer = Payer::start("bump");
    let original = payer.payment.clone();
    let before = payer.decoded(&original);

    let bumped = payer.ask("bumpfee", &json!([original, {"fee_rate": 20}]));

    let replacement = bumped["txid"].clone();
    let after = payer.decoded(&replacement);
    assert_eq!(payer.ask("getrawmempool", &json!([])), json!([replacement]));
    for outpoint in outpoints_of(&before) {
        assert!(outpoints_of(&after).contains(&outpoint));
    }
    assert_eq!(amount_paid_to(&after, FOREIGN_ADDRESS), 1.5);
    let fee_sats = bumped["fee"].as_f64().unwrap() * SATS_PER_COIN;
    let rate = fee_sats / after["vsize"].as_f64().unwrap();
    assert!((20.0..20.5).contains(&rate), "{rate}");
    assert_eq!(bumped["errors"], json!([]));

    let known = payer.ask("gettransaction", &json!([replacement]));
    let replaced = payer.ask("gettransaction", &json!([original]));
    assert_eq!(known["replaces_txid"], original);
    assert_eq!(replaced["replaced_by_txid"], replacement);
    assert_eq!(
        (&known["comment"], &known["to"]),
        (&json!("rent"), &json!("the owner"))
    );
}

/// Without a rate, the replacement pays at least 5 satoshis more for each virtual byte than what it replaces.
#[test]
fn derived_each_replacement_pays_more_than_the_one_before() {
    let mut payer = Payer::start("bump-again");
    let mut latest = payer.payment.clone();
    let mut latest_fee = 0.0;
    for _ in 0..3 {
        let bumped = payer.ask("bumpfee", &json!([latest]));
        let vsize = payer.decoded(&bumped["txid"])["vsize"].as_f64().unwrap();
        let (old, new) = (
            bumped["origfee"].as_f64().unwrap(),
            bumped["fee"].as_f64().unwrap(),
        );
        assert!((new - old) * SATS_PER_COIN >= 5.0 * vsize, "{bumped}");
        assert!(old >= latest_fee);
        latest = bumped["txid"].clone();
        latest_fee = new;
    }
    assert_eq!(payer.ask("getrawmempool", &json!([])), json!([latest]));
    payer.mine();
    assert_eq!(
        payer.ask("gettransaction", &json!([latest]))["confirmations"],
        1
    );
}

#[test]
fn breaking_a_payment_that_cannot_be_replaced_is_left_as_it_is() {
    let mut payer = Payer::start("bump-refused");
    let payment = payer.payment.clone();
    let unknown = "ab".repeat(32);
    payer.daemon.assert_refused(
        "bumpfee",
        &json!([unknown]),
        INVALID_ADDRESS,
        "Invalid or non-wallet transaction id",
    );
    let refused_options = [
        (
            json!({"fee_rate": 1_000_000}),
            WALLET_ERROR,
            "Specified or calculated fee 1.41 is too high (cannot be higher than -maxtxfee 0.10)",
        ),
        (
            json!({"outputs": [{FOREIGN_ADDRESS: 1}], "original_change_index": 0}),
            INVALID_PARAMETER,
            "The options 'outputs' and 'original_change_index' are incompatible. You can only either specify a new set of outputs, or designate a change output to be recycled.",
        ),
        (
            json!({"original_change_index": 2}),
            INVALID_PARAMETER,
            "Change position is out of range",
        ),
        (json!({"nonsense": 1}), -3, "Unexpected key nonsense"),
    ];
    for (options, code, message) in &refused_options {
        for method in ["bumpfee", "psbtbumpfee"] {
            let params = json!([payment, options]);
            payer.daemon.assert_refused(method, &params, *code, message);
        }
    }
    let refusal = payer
        .daemon
        .call("bumpfee", &json!([payment, {"fee_rate": 2}]))
        .unwrap_err();
    assert!(
        refusal.to_string().contains("Insufficient total fee"),
        "{refusal}"
    );
    assert_eq!(payer.ask("getrawmempool", &json!([])), json!([payment]));
}

#[test]
fn breaking_a_payment_already_replaced_or_mined_is_not_replaced_again() {
    let mut payer = Payer::start("bump-twice");
    let payment = payer.payment.clone();
    let bumped = payer.ask("bumpfee", &json!([payment]))["txid"].clone();
    let already = format!(
        "Cannot bump transaction {} which was already bumped by transaction {}",
        payment.as_str().unwrap(),
        bumped.as_str().unwrap()
    );
    payer
        .daemon
        .assert_refused("bumpfee", &json!([payment]), WALLET_ERROR, &already);
    payer.mine();
    let is_spent = payer.daemon.call("bumpfee", &json!([bumped])).unwrap_err();
    assert!(
        is_spent.to_string().ends_with("is already spent"),
        "{is_spent}"
    );
}

/// A payment whose change is spent already stays: its replacement would undo the second one.
#[test]
fn breaking_a_payment_someone_built_upon_is_not_replaced() {
    let mut payer = Payer::start("bump-child");
    let payment = payer.payment.clone();
    let decoded = payer.decoded(&payment);
    let change = u32::from(decoded["vout"][0]["scriptPubKey"]["address"] == FOREIGN_ADDRESS);
    let child = json!([[FOREIGN_ADDRESS], null, "unset", 2, {"inputs": [{"txid": payment, "vout": change}]}]);
    payer.ask("sendall", &child);

    payer.daemon.assert_refused(
        "bumpfee",
        &json!([payment]),
        INVALID_PARAMETER,
        "Transaction has descendants in the wallet",
    );
}

/// Its child left the mempool and its owner gave it up: nothing is built upon the payment any more.
#[test]
fn inverse_a_payment_whose_child_is_given_up_is_replaced() {
    let mut payer = Payer::start("bump-child-given-up");
    let payment = payer.payment.clone();
    let decoded = payer.decoded(&payment);
    let change = u32::from(decoded["vout"][0]["scriptPubKey"]["address"] == FOREIGN_ADDRESS);
    let child = json!([[FOREIGN_ADDRESS], null, "unset", 1, {"inputs": [{"txid": payment, "vout": change}]}]);
    let child = payer.ask("sendall", &child)["txid"].clone();
    // The node now asks for more than the child pays, and for less than the payment does.
    let dearer = [
        "-connect=0",
        "-fallbackfee=0.0001",
        "-wallet=payer",
        "-minrelaytxfee=0.000015",
    ];
    payer.daemon.restart(&dearer);
    assert_eq!(payer.ask("getrawmempool", &json!([])), json!([payment]));
    payer.ask("abandontransaction", &json!([child]));

    let bumped = payer.ask("bumpfee", &json!([payment, {"fee_rate": 30}]));

    let waiting = payer.ask("getrawmempool", &json!([]));
    assert_eq!(waiting, json!([bumped["txid"]]));
}

/// Killed right after, the wallet knows both transactions, sends the last one again and counts the money once.
#[test]
fn inverse_a_replacement_survives_a_power_cut() {
    let arguments = ["-connect=0", "-fallbackfee=0.0001", "-wallet=payer"];
    let mut payer = Payer::start("bump-killed");
    let payment = payer.payment.clone();
    // The chain is written once the node stops: only what follows is at the mercy of the kill.
    payer.daemon.restart(&arguments);
    payer.ask("getbalances", &json!([]));
    let bumped = payer.ask("bumpfee", &json!([payment, {"fee_rate": 30}]));

    payer.daemon.restart_after_a_kill(&arguments);

    let replaced = payer.ask("gettransaction", &json!([payment]));
    let known = payer.ask("gettransaction", &json!([bumped["txid"]]));
    assert_eq!(replaced["replaced_by_txid"], bumped["txid"]);
    assert_eq!(known["replaces_txid"], payment);
    payer.ask("getbalances", &json!([]));
    assert_eq!(
        payer.ask("getrawmempool", &json!([])),
        json!([bumped["txid"]])
    );
    payer.mine();
    let spent = 1.5 + bumped["fee"].as_f64().unwrap();
    let balance = payer.ask("getbalance", &json!([])).as_f64().unwrap();
    // One more reward ripened with the block just mined.
    let rewards = f64::from(BLOCK_COUNT - 99) * 50.0;
    assert!((rewards - spent - balance).abs() < 1e-7, "{balance}");
}

/// The PSBT of a replacement changes nothing: it is signed and sent, or not, by whoever holds it.
#[test]
fn neutral_a_psbt_of_the_replacement_leaves_the_wallet_as_it_was() {
    let mut payer = Payer::start("bump-psbt");
    let payment = payer.payment.clone();
    for version in [0, 2] {
        let options = json!({"fee_rate": 15, "psbt_version": version});
        let bumped = payer.ask("psbtbumpfee", &json!([payment, options]));
        let decoded = payer.ask("decodepsbt", &json!([bumped["psbt"]]));

        assert_eq!(decoded["psbt_version"], version);
        assert_eq!(decoded["fee"], bumped["fee"]);
        let has_key_path = decoded["inputs"][0].get("bip32_derivs").is_some();
        assert!(has_key_path, "a device finds its key");
        assert!(decoded["inputs"][0].get("partial_signatures").is_none());
        assert_eq!(payer.ask("getrawmempool", &json!([])), json!([payment]));
    }
    let known = payer.ask("gettransaction", &json!([payment]));
    assert!(known.get("replaced_by_txid").is_none());
}

/// The options may be given among the names of a call.
#[test]
fn passing_an_option_is_given_by_its_own_name() {
    let mut payer = Payer::start("bump-named");
    let payment = payer.payment.clone();

    let conflict = json!({"txid": payment, "fee_rate": 9, "options": {"replaceable": false}});
    payer.daemon.assert_refused(
        "bumpfee",
        &conflict,
        INVALID_PARAMETER,
        "Parameter options conflicts with parameter fee_rate",
    );
    let bumped = payer.ask(
        "bumpfee",
        &json!({"txid": payment, "fee_rate": 9, "replaceable": false}),
    );

    let decoded = payer.decoded(&bumped["txid"]);
    assert_eq!(decoded["vin"][0]["sequence"], 0xffff_fffe_u32);
}
