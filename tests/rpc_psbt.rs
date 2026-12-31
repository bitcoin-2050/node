//! A transaction signed by several, each on its own node: it is worth something once enough of them have signed, and
//! only the transaction they all saw.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin2050::rpc::script_display::descriptor_checksum;
use daemon::Daemon;
use serde_json::{Value, json};

const FOREIGN_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
const ARGUMENTS: [&str; 2] = ["-connect=0", "-fallbackfee=0.0001"];
const UNLOCK_NEEDED: i64 = -13;
const DESERIALIZATION: i64 = -22;
const INVALID_PARAMETER: i64 = -8;

/// A daemon with three signers, and a wallet that watches the coin two of them can spend.
struct Partners {
    daemon: Daemon,
}

impl Partners {
    fn start(name: &str) -> Partners {
        let mut daemon = Daemon::start_with(name, &ARGUMENTS);
        let mut keys = Vec::new();
        for signer in ["ada", "ben", "cid"] {
            daemon.expect("createwallet", &json!([signer]));
            let address = daemon.expect("getnewaddress", &json!([]));
            let known = daemon.expect("getaddressinfo", &json!([address]));
            let path = known["hdkeypath"]
                .as_str()
                .unwrap()
                .trim_start_matches('m')
                .to_owned();
            let fingerprint = known["hdmasterfingerprint"].as_str().unwrap();
            keys.push(format!(
                "[{fingerprint}{path}]{}",
                known["pubkey"].as_str().unwrap()
            ));
            daemon.expect("unloadwallet", &json!([signer]));
        }
        let script = format!("wsh(sortedmulti(2,{}))", keys.join(","));
        let descriptor = format!("{script}#{}", descriptor_checksum(&script));
        daemon.expect("createwallet", &json!(["vault", true, true]));
        let imported = daemon.expect(
            "importdescriptors",
            &json!([[{"desc": descriptor, "timestamp": "now"}]]),
        );
        assert_eq!(imported[0]["success"], true, "{imported}");
        let address =
            daemon.expect("listreceivedbyaddress", &json!([0, true]))[0]["address"].clone();
        daemon.expect("generatetoaddress", &json!([101, address]));
        Partners { daemon }
    }

    /// The vault emptied to a stranger, unsigned: the wallet has no key.
    fn proposal(&mut self) -> Value {
        let made = self
            .daemon
            .expect("sendall", &json!([[FOREIGN_ADDRESS], null, "unset", 2]));
        assert_eq!(made["complete"], false);
        assert!(made.get("txid").is_none());
        made["psbt"].clone()
    }

    /// What `signer` makes of `psbt`, its wallet alone open.
    fn processed_by(&mut self, signer: &str, params: &Value) -> Value {
        let open = self.daemon.expect("listwallets", &json!([]));
        for name in open.as_array().unwrap() {
            self.daemon.expect("unloadwallet", &json!([name]));
        }
        self.daemon.expect("loadwallet", &json!([signer]));
        self.daemon.expect("walletprocesspsbt", params)
    }

    fn signed_by(&mut self, signer: &str, psbt: &Value) -> Value {
        self.processed_by(signer, &json!([psbt]))
    }
}

/// Two of three sign the same proposal apart; put together, it is a transaction the network takes.
#[test]
fn passing_two_of_three_signatures_made_apart_are_enough() {
    let mut partners = Partners::start("psbt-apart");
    let proposal = partners.proposal();

    let by_ada = partners.signed_by("ada", &proposal);
    let by_cid = partners.signed_by("cid", &proposal);

    assert_eq!(
        (&by_ada["complete"], &by_cid["complete"]),
        (&json!(false), &json!(false))
    );
    let together = partners
        .daemon
        .expect("combinepsbt", &json!([[by_ada["psbt"], by_cid["psbt"]]]));
    let signed = partners.daemon.expect("finalizepsbt", &json!([together]));
    assert_eq!(signed["complete"], true);
    partners
        .daemon
        .expect("sendrawtransaction", &json!([signed["hex"]]));
}

/// One after the other gives the same transaction as apart, in either order.
#[test]
fn inverse_signing_in_turn_gives_the_same_transaction() {
    let mut partners = Partners::start("psbt-in-turn");
    let proposal = partners.proposal();
    let mut signed = Vec::new();
    for order in [["ada", "ben"], ["ben", "ada"]] {
        let first = partners.signed_by(order[0], &proposal);
        let second = partners.signed_by(order[1], &first["psbt"]);
        assert_eq!(second["complete"], true);
        signed.push(second["hex"].clone());
    }
    assert_eq!(signed[0], signed[1]);
}

/// One signature of the two is no transaction: it says so, and gives the PSBT back.
#[test]
fn breaking_too_few_signatures_make_no_transaction() {
    let mut partners = Partners::start("psbt-too-few");
    let proposal = partners.proposal();
    let by_ada = partners.signed_by("ada", &proposal);
    let twice = partners.signed_by("ada", &by_ada["psbt"]);

    for psbt in [&proposal, &by_ada["psbt"], &twice["psbt"]] {
        let answer = partners.daemon.expect("finalizepsbt", &json!([psbt]));
        assert_eq!(answer["complete"], false);
        assert_eq!(answer["psbt"], *psbt);
        assert!(answer.get("hex").is_none());
    }
}

/// Two proposals that differ do not mix, nor does a signature of one count for the other.
#[test]
fn breaking_what_two_partners_saw_differently_does_not_combine() {
    let mut partners = Partners::start("psbt-mixed");
    let proposal = partners.proposal();
    let other = partners
        .daemon
        .expect("sendall", &json!([[FOREIGN_ADDRESS], null, "unset", 3]))["psbt"]
        .clone();
    let by_ada = partners.signed_by("ada", &proposal);
    let by_ben = partners.signed_by("ben", &other);

    let daemon = &mut partners.daemon;
    daemon.assert_refused(
        "combinepsbt",
        &json!([[by_ada["psbt"], by_ben["psbt"]]]),
        INVALID_PARAMETER,
        "PSBTs not compatible (different transactions)",
    );
    daemon.assert_refused(
        "decodepsbt",
        &json!(["cHNidA=="]),
        DESERIALIZATION,
        "TX decode failed byte 0: input ends early, 5 bytes needed, 4 available",
    );
    daemon.assert_refused(
        "joinpsbts",
        &json!([[proposal, other]]),
        INVALID_PARAMETER,
        "joinpsbts only operates on version 0 PSBTs",
    );
}

/// Whoever asks for a signature that covers less must say so to the signer: a PSBT alone does not decide it.
#[test]
fn breaking_a_signature_that_covers_less_is_never_made_unasked() {
    let mut partners = Partners::start("psbt-sighash");
    let proposal = partners.proposal();
    let covering_nothing =
        partners.processed_by("ada", &json!([proposal, true, "NONE"]))["psbt"].clone();
    let asking_nothing =
        partners.processed_by("ada", &json!([proposal, false, "NONE"]))["psbt"].clone();
    for psbt in [&covering_nothing, &asking_nothing] {
        let shown = partners.daemon.expect("decodepsbt", &json!([psbt]));
        assert_eq!(shown["inputs"][0]["sighash"], "NONE");
    }

    partners.daemon.expect("unloadwallet", &json!(["ada"]));
    partners.daemon.expect("loadwallet", &json!(["ben"]));
    // Signed already or only asked for, the unusual type is refused.
    for psbt in [&covering_nothing, &asking_nothing] {
        partners.daemon.assert_refused(
            "walletprocesspsbt",
            &json!([psbt]),
            DESERIALIZATION,
            "Specified sighash value does not match value stored in PSBT",
        );
    }
    partners.daemon.assert_refused(
        "walletprocesspsbt",
        &json!([proposal, true, "SOME"]),
        INVALID_PARAMETER,
        "'SOME' is not a valid sighash parameter.",
    );
}

/// A wallet with nothing to do with the coin adds nothing; a locked one tells its keys, and signs only once opened.
#[test]
fn neutral_a_stranger_or_a_locked_wallet_signs_nothing() {
    let mut partners = Partners::start("psbt-stranger");
    let proposal = partners.proposal();
    partners.daemon.expect("createwallet", &json!(["stranger"]));
    partners.daemon.expect("unloadwallet", &json!(["vault"]));
    let by_stranger = partners
        .daemon
        .expect("walletprocesspsbt", &json!([proposal]));
    assert_eq!(by_stranger, json!({"psbt": proposal, "complete": false}));

    partners.processed_by("ben", &json!([proposal, false]));
    partners.daemon.expect("encryptwallet", &json!(["secret"]));
    partners.daemon.assert_refused(
        "walletprocesspsbt",
        &json!([proposal]),
        UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first.",
    );
    let described = partners
        .daemon
        .expect("walletprocesspsbt", &json!([proposal, false]));
    assert_eq!(described["complete"], false);
}

/// What is shown of a PSBT adds up: its coins less its outputs are its fee.
#[test]
fn derived_the_fee_shown_is_what_the_outputs_leave() {
    let mut partners = Partners::start("psbt-fee");
    let proposal = partners.proposal();

    let shown = partners.daemon.expect("decodepsbt", &json!([proposal]));

    let coin = shown["inputs"][0]["witness_utxo"]["amount"]
        .as_f64()
        .unwrap();
    let paid = shown["outputs"][0]["amount"].as_f64().unwrap();
    let fee = shown["fee"].as_f64().unwrap();
    assert_eq!(coin, 50.0);
    assert!((coin - paid - fee).abs() < 1e-9);
    assert_eq!(
        shown["inputs"][0]["bip32_derivs"].as_array().unwrap().len(),
        3
    );
    assert_eq!(shown["inputs"][0]["witness_script"]["type"], "multisig");
}
