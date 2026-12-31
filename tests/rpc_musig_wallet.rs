//! A wallet whose key is made by several signers together, `musig()`, on a real daemon: each of them has a wallet, all the wallets have the
//! same addresses, and a PSBT tells each signer what the others need to know.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::sync::Barrier;
use std::time::Duration;

use bitcoin2050::chain::ChainName;
use bitcoin2050::random::NodeRandom;
use bitcoin2050::rpc::auth::decode_base64;
use bitcoin2050::rpc::script_display::descriptor_checksum;
use bitcoin2050::tools::cli::connection::encode_base64;
use bitcoin2050::wallet::keys::extended::ExtendedPrivateKey;
use daemon::Daemon;
use rpc_client::RpcError;
use serde_json::{Value, json};

const MATURE_HEIGHT: u32 = 101;
const PATIENCE: Duration = Duration::from_secs(60);
/// BIP341's point without a known private key: a tree under it is spent by its leaves.
const POINT_WITHOUT_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

fn extended_key(byte: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap()
}

/// The keys of the signers 1 to `count`, the private one of `signer` alone.
fn keys_of(signer: u8, count: u8) -> String {
    let keys = (1..=count).map(|byte| {
        let key = extended_key(byte);
        if byte == signer {
            key.encode(ChainName::Regtest).into_string()
        } else {
            key.to_public().encode(ChainName::Regtest)
        }
    });
    keys.collect::<Vec<_>>().join(",")
}

/// The node of one signer, whose wallet has the addresses of `descriptor`.
fn signer(name: &str, descriptor: &str) -> Daemon {
    let mut daemon = Daemon::start_with(name, &["-connect=0", "-fallbackfee=0.0001"]);
    daemon.expect("createwallet", &json!(["shared", false, true]));
    let request = json!({
        "desc": format!("{descriptor}#{}", descriptor_checksum(descriptor)),
        "active": true,
        "range": [0, 9],
        "timestamp": "now",
    });
    let imported = daemon.expect("importdescriptors", &json!([[request]]));
    assert_eq!(imported[0]["success"], true, "{imported}");
    daemon
}

/// The PSBT of a payment of the first coin of the wallet, and what it says.
fn payment(daemon: &mut Daemon) -> (Value, Value) {
    let address = daemon.expect("getnewaddress", &json!(["", "bech32m"]));
    daemon.expect("generatetoaddress", &json!([MATURE_HEIGHT, address]));
    let options = json!({"change_type": "bech32m", "changePosition": 1});
    let asked = json!([[], [{address.as_str().unwrap(): 5}], 0, options]);
    let funded = daemon.expect("walletcreatefundedpsbt", &asked);
    let decoded = daemon.expect("decodepsbt", &json!([funded["psbt"]]));
    (funded["psbt"].clone(), decoded)
}

/// The paths told for the keys of `part`, an input or an output, without what they start from.
fn paths_told(part: &Value) -> Vec<&str> {
    let told = part["taproot_bip32_derivs"].as_array().unwrap();
    let mut paths: Vec<&str> = told
        .iter()
        .map(|one| one["path"].as_str().unwrap())
        .collect();
    paths.sort_unstable();
    paths
}

/// Whatever key each of them holds, the signers are paid at the same address.
#[test]
fn passing_every_signer_has_the_same_addresses() {
    let addresses = [1, 2].map(|number| {
        let descriptor = format!("tr(musig({})/<0;1>/*)", keys_of(number, 2));
        let mut daemon = signer(&format!("musig-address-{number}"), &descriptor);
        daemon.expect("getnewaddress", &json!(["", "bech32m"]))
    });
    assert_eq!(addresses[0], addresses[1]);
}

/// The coin and the change say who signs together, and where the key of each comes from.
#[test]
fn passing_a_payment_tells_who_signs_together() {
    let descriptor = format!("tr(musig({})/<0;1>/*)", keys_of(1, 3));
    let (_psbt, decoded) = payment(&mut signer("musig-told", &descriptor));

    let (coin, change) = (&decoded["inputs"][0], &decoded["outputs"][1]);
    for (part, last_path) in [(coin, "m/0/0"), (change, "m/1/0")] {
        let together = part["musig2_participant_pubkeys"].as_array().unwrap();
        assert_eq!(together.len(), 1);
        assert_eq!(
            together[0]["participant_pubkeys"].as_array().unwrap().len(),
            3
        );
        // The keys of the signers as they are, and the one that they make, derived.
        assert_eq!(paths_told(part), ["m", "m", "m", last_path]);
    }
}

/// What a leaf asks is told with the leaf.
#[test]
fn derived_the_signers_of_a_leaf_are_told_with_their_leaf() {
    let leaves = format!("pk(musig({})/<0;1>/*)", keys_of(1, 2));
    let descriptor = format!("tr({POINT_WITHOUT_KEY},{leaves})");
    let (_psbt, decoded) = payment(&mut signer("musig-leaf", &descriptor));

    let coin = &decoded["inputs"][0];
    let told = coin["taproot_bip32_derivs"].as_array().unwrap();
    let in_the_leaf = told
        .iter()
        .filter(|one| one["leaf_hashes"].as_array().unwrap().len() == 1);
    assert_eq!(in_the_leaf.count(), 3);
}

/// One signer alone completes nothing.
#[test]
fn breaking_one_signer_does_not_pay_alone() {
    let descriptor = format!("tr(musig({})/<0;1>/*)", keys_of(1, 2));
    let mut daemon = signer("musig-alone", &descriptor);
    let (psbt, _decoded) = payment(&mut daemon);

    let signed = daemon.expect("walletprocesspsbt", &json!([psbt]));

    assert_eq!(signed["complete"], false);
    let address = daemon.expect("getnewaddress", &json!(["", "bech32m"]));
    daemon.assert_refused(
        "sendtoaddress",
        &json!([address, 1]),
        -6,
        "Signing transaction failed",
    );
}

/// The keys of the others are never the wallet's own, and none of them is one that it can derive from.
#[test]
fn neutral_the_keys_of_the_others_are_not_told_as_its_own() {
    let descriptor = format!("tr(musig({})/<0;1>/*)", keys_of(1, 2));
    let mut daemon = signer("musig-own-keys", &descriptor);

    let own = daemon.expect("gethdkeys", &json!([]));
    let listed = daemon.expect("listdescriptors", &json!([true]));

    assert_eq!(own, json!([]));
    let private = listed["descriptors"][0]["desc"].as_str().unwrap();
    assert_eq!(private.matches("tprv").count(), 1, "{private}");
    assert_eq!(private.matches("tpub").count(), 1, "{private}");
}

/// The text of a descriptor, read again by another wallet, gives the same addresses.
#[test]
fn inverse_the_descriptor_listed_gives_the_same_addresses() {
    let descriptor = format!("rawtr(musig({})/<0;1>/*)", keys_of(1, 2));
    let mut daemon = signer("musig-listed", &descriptor);
    let address = daemon.expect("getnewaddress", &json!(["", "bech32m"]));

    let listed = daemon.expect("listdescriptors", &json!([]));

    let descriptors = listed["descriptors"].as_array().unwrap();
    let receiving = descriptors
        .iter()
        .find(|one| one["internal"] == false)
        .unwrap();
    let derived = daemon.expect("deriveaddresses", &json!([receiving["desc"], [0, 0]]));
    assert_eq!(derived, json!([address]));
}

/// Three signers, each on a node of its own, for `made_of`, a descriptor from the keys that each of them knows; and the PSBT of a payment.
fn three_signers(name: &str, made_of: impl Fn(&str) -> String) -> ([Daemon; 3], Value) {
    let mut signers = [1, 2, 3].map(|number| {
        let descriptor = made_of(&format!("musig({})/<0;1>/*", keys_of(number, 3)));
        signer(&format!("{name}-{number}"), &descriptor)
    });
    let (psbt, _decoded) = payment(&mut signers[0]);
    (signers, psbt)
}

/// `psbt` given to each of `signers`, and what they made of it put together.
fn one_round(signers: &mut [Daemon], psbt: &Value) -> Value {
    let given = signers.iter_mut().map(|signer| {
        let processed = signer.expect("walletprocesspsbt", &json!([psbt]));
        assert_eq!(processed["complete"], false);
        processed["psbt"].clone()
    });
    let given: Vec<Value> = given.collect();
    signers[0].expect("combinepsbt", &json!([given]))
}

/// How many nonces and partial signatures the first input of `psbt` has.
fn shares_of(daemon: &mut Daemon, psbt: &Value) -> (usize, usize) {
    let decoded = daemon.expect("decodepsbt", &json!([psbt]));
    let input = &decoded["inputs"][0];
    let count = |name: &str| input[name].as_array().map_or(0, Vec::len);
    (count("musig2_pubnonces"), count("musig2_partial_sigs"))
}

/// Two rounds, the nonces then the signatures, and the payment is one that anybody could have made with one key.
#[test]
fn passing_three_signers_pay_together_in_two_rounds() {
    let by_the_key = |musig: &str| format!("tr({musig})");
    let in_a_leaf = |musig: &str| format!("tr({POINT_WITHOUT_KEY},pkh({musig}))");
    let by_the_output = |musig: &str| format!("rawtr({musig})");
    let shapes = [
        ("musig-key", &by_the_key as &dyn Fn(&str) -> String),
        ("musig-in-leaf", &in_a_leaf),
        ("musig-output", &by_the_output),
    ];
    for (name, made_of) in shapes {
        let (mut signers, psbt) = three_signers(name, made_of);

        let with_nonces = one_round(&mut signers, &psbt);
        assert_eq!(shares_of(&mut signers[0], &with_nonces), (3, 0), "{name}");
        let with_shares = one_round(&mut signers, &with_nonces);
        assert_eq!(shares_of(&mut signers[0], &with_shares), (3, 3), "{name}");

        let paid = signers[0].expect("finalizepsbt", &json!([with_shares]));
        assert_eq!(paid["complete"], true, "{name}");
        signers[0].expect("sendrawtransaction", &json!([paid["hex"]]));
    }
}

/// One of the three does not answer: the two others sign nothing, and nothing is paid.
#[test]
fn breaking_two_signers_out_of_three_sign_nothing() {
    let (mut signers, psbt) = three_signers("musig-absent", |musig| format!("tr({musig})"));

    let with_nonces = one_round(&mut signers[..2], &psbt);
    let again = one_round(&mut signers[..2], &with_nonces);

    assert_eq!(shares_of(&mut signers[0], &again), (2, 0));
    let refused = signers[0].expect("finalizepsbt", &json!([again]));
    assert_eq!(refused["complete"], false);
}

/// A nonce signs once. Whoever gives the same payment again, with the same nonces or with others beside it, gets no second signature: two of
/// them would give the private key away.
#[test]
fn breaking_a_nonce_that_signed_does_not_sign_again() {
    let (mut signers, psbt) = three_signers("musig-again", |musig| format!("tr({musig})"));
    let with_nonces = one_round(&mut signers, &psbt);
    let first = signers[1].expect("walletprocesspsbt", &json!([with_nonces]));
    assert_eq!(shares_of(&mut signers[0], &first["psbt"]), (3, 1));

    let second = signers[1].expect("walletprocesspsbt", &json!([with_nonces]));

    assert_eq!(shares_of(&mut signers[0], &second["psbt"]), (3, 0));
}

/// The node is started again between the two rounds: the nonce that its wallet gave cannot sign any more. The answer says so, and what to do.
#[test]
fn derived_a_nonce_lost_by_a_restart_is_told_in_the_answer() {
    let descriptor = format!("tr(musig({})/<0;1>/*)", keys_of(1, 2));
    let mut daemon = signer("musig-nonce-lost", &descriptor);
    let (psbt, _decoded) = payment(&mut daemon);
    let first = daemon.expect("walletprocesspsbt", &json!([psbt]));

    daemon.restart(&["-connect=0"]);
    daemon.expect("loadwallet", &json!(["shared"]));
    let second = daemon.expect("walletprocesspsbt", &json!([first["psbt"]]));

    assert_eq!(first["warnings"], Value::Null);
    let warnings = second["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = warnings[0].as_str().unwrap();
    assert!(
        warning.contains("does not have its secret side"),
        "{warning}"
    );
    assert!(warning.contains("start again"), "{warning}");
}

/// Eight callers give the same payment at the same time: the wallet signs for one of them.
#[test]
fn breaking_callers_at_the_same_time_get_one_signature() {
    let (mut signers, psbt) = three_signers("musig-at-once", |musig| format!("tr({musig})"));
    let with_nonces = one_round(&mut signers, &psbt);
    let start = Barrier::new(8);

    let answers: Vec<Value> = std::thread::scope(|scope| {
        let callers: Vec<_> = (0..8)
            .map(|_| {
                let (mut caller, start) = (signers[1].another_caller(), &start);
                let asked = json!([with_nonces]);
                scope.spawn(move || {
                    start.wait();
                    let answer = caller.call("walletprocesspsbt", &asked, PATIENCE);
                    answer.unwrap()
                })
            })
            .collect();
        let answers = callers.into_iter().map(|caller| caller.join().unwrap());
        answers.collect()
    });

    let shares = answers
        .iter()
        .map(|answer| shares_of(&mut signers[0], &answer["psbt"]).1);
    assert_eq!(shares.sum::<usize>(), 1);
}

/// The nonces of `participant` that made a partial signature in `psbt`.
fn nonces_that_signed(decoded: &Value, participant: &str) -> Vec<String> {
    let mut signed = Vec::new();
    for input in decoded["inputs"].as_array().unwrap() {
        let entries = |name: &str| input[name].as_array().cloned().unwrap_or_default();
        let nonces = entries("musig2_pubnonces");
        for share in entries("musig2_partial_sigs") {
            let is_its_nonce = |nonce: &&Value| {
                ["participant_pubkey", "aggregate_pubkey", "leaf_hash"]
                    .iter()
                    .all(|field| nonce[field] == share[field])
            };
            if share["participant_pubkey"] == participant {
                let nonce = nonces.iter().find(is_its_nonce).unwrap();
                signed.push(nonce["pubnonce"].as_str().unwrap().to_owned());
            }
        }
    }
    signed
}

/// `psbt` with one byte changed, wherever it is.
fn damaged(psbt: &Value, random: &mut NodeRandom) -> String {
    let mut bytes = decode_base64(psbt.as_str().unwrap()).unwrap();
    let place = random.index_below(bytes.len());
    bytes[place] ^= u8::try_from(1 + random.random_range(255)).unwrap();
    String::from_utf8(encode_base64(&bytes)).unwrap()
}

/// Another signer sends the payment back with one byte changed, again and again: the node answers each time, and each nonce makes one signature,
/// for the damaged payment or for the sound one.
#[test]
fn breaking_a_damaged_payment_gets_no_second_signature_from_a_nonce() {
    const DAMAGED_PAYMENTS: usize = 50;
    const NOT_A_PSBT: i64 = -22;
    let (mut signers, psbt) = three_signers("musig-damaged", |musig| format!("tr({musig})"));
    let with_own_nonce = signers[1].expect("walletprocesspsbt", &json!([psbt]));
    let own_nonce = signers[1].expect("decodepsbt", &json!([with_own_nonce["psbt"]]));
    let own_key = &own_nonce["inputs"][0]["musig2_pubnonces"][0]["participant_pubkey"];
    let own_key = own_key.as_str().unwrap();
    let mut random = NodeRandom::seeded(0x6d75_7369);
    let mut used = Vec::new();
    let mut used_by_damaged = 0;

    for _ in 0..DAMAGED_PAYMENTS {
        let with_nonces = one_round(&mut signers, &psbt);
        let changed = json!(damaged(&with_nonces, &mut random));
        for given in [&changed, &changed, &with_nonces, &with_nonces] {
            let processed = match signers[1].call("walletprocesspsbt", &json!([given])) {
                Ok(processed) => processed,
                Err(RpcError::Remote { code, .. }) if code == NOT_A_PSBT => continue,
                Err(refusal) => panic!("{refusal}"),
            };
            let decoded = signers[1].expect("decodepsbt", &json!([processed["psbt"]]));
            let signed = nonces_that_signed(&decoded, own_key);
            used_by_damaged += usize::from(given == &changed && !signed.is_empty());
            used.extend(signed);
        }
    }

    assert_eq!(used.len(), DAMAGED_PAYMENTS);
    used.sort_unstable();
    used.dedup();
    assert_eq!(used.len(), DAMAGED_PAYMENTS, "a nonce signed twice");
    assert!(used_by_damaged > 0, "some damages leave a payment to sign");
}

/// A nonce is never on the disk: the copy of a wallet, made between the two rounds, has none of them, and does not sign what the wallet that
/// was copied signs.
#[test]
fn breaking_a_copy_of_the_wallet_does_not_sign_with_its_nonces() {
    let (mut signers, psbt) = three_signers("musig-copy", |musig| format!("tr({musig})"));
    let with_nonces = one_round(&mut signers, &psbt);
    let signer = &mut signers[1];
    let copy = daemon::fresh_directory("musig-copy-file").with_extension("dat");
    signer.expect("backupwallet", &json!([copy]));

    let by_the_wallet = signer.expect("walletprocesspsbt", &json!([with_nonces]));
    signer.expect("unloadwallet", &json!(["shared"]));
    signer.expect("restorewallet", &json!(["copy", copy]));
    let by_the_copy = signer.expect("walletprocesspsbt", &json!([with_nonces]));
    let from_the_start = signer.expect("walletprocesspsbt", &json!([psbt]));

    assert_eq!(shares_of(signer, &by_the_wallet["psbt"]), (3, 1));
    assert_eq!(shares_of(signer, &by_the_copy["psbt"]), (3, 0));
    assert_eq!(shares_of(signer, &from_the_start["psbt"]), (1, 0));
    std::fs::remove_file(copy).unwrap();
}

/// A node killed between the two rounds has lost its nonces: it does not sign with them, and the payment starts again from its beginning.
#[test]
fn inverse_a_node_killed_between_the_rounds_starts_the_payment_again() {
    let (mut signers, psbt) = three_signers("musig-killed", |musig| format!("tr({musig})"));
    let with_nonces = one_round(&mut signers, &psbt);
    signers[1].restart_after_a_kill(&["-connect=0", "-wallet=shared"]);

    let after_the_kill = signers[1].expect("walletprocesspsbt", &json!([with_nonces]));
    assert_eq!(shares_of(&mut signers[0], &after_the_kill["psbt"]), (3, 0));

    let with_new_nonces = one_round(&mut signers, &psbt);
    assert_ne!(with_new_nonces, with_nonces);
    let with_shares = one_round(&mut signers, &with_new_nonces);
    let paid = signers[0].expect("finalizepsbt", &json!([with_shares]));
    assert_eq!(paid["complete"], true);
}

/// Asked only to describe, a wallet gives no nonce.
#[test]
fn neutral_a_wallet_that_does_not_sign_gives_no_nonce() {
    let (mut signers, psbt) = three_signers("musig-look", |musig| format!("tr({musig})"));

    let described = signers[1].expect("walletprocesspsbt", &json!([psbt, false]));

    assert_eq!(shares_of(&mut signers[0], &described["psbt"]), (0, 0));
}

/// A payment goes through a wallet that has nothing to do with it: what the signers told each other is still there after it.
#[test]
fn neutral_a_wallet_that_is_no_signer_changes_nothing() {
    let mut daemon = signer(
        "musig-stranger",
        &format!("tr(musig({})/<0;1>/*)", keys_of(1, 2)),
    );
    let (psbt, _decoded) = payment(&mut daemon);
    let with_nonce = daemon.expect("walletprocesspsbt", &json!([psbt]));
    let decoded = daemon.expect("decodepsbt", &json!([with_nonce["psbt"]]));
    for part in [&decoded["inputs"][0], &decoded["outputs"][0]] {
        assert!(part["musig2_participant_pubkeys"].is_array(), "{part}");
    }

    daemon.expect("unloadwallet", &json!(["shared"]));
    daemon.expect("createwallet", &json!(["other"]));
    let given_back = daemon.expect("walletprocesspsbt", &json!([with_nonce["psbt"]]));

    assert_eq!(given_back["psbt"], with_nonce["psbt"]);
}

/// A wallet that lacks the key of one signer says so when it is made, and one that has them all does not.
#[test]
fn derived_a_wallet_says_that_it_lacks_the_key_of_a_signer() {
    let every_key = [1, 2].map(|byte| extended_key(byte).encode(ChainName::Regtest).into_string());
    let missing =
        "Not all private keys provided. Some wallet functionality may return unexpected errors";
    for (name, keys, warnings) in [
        ("musig-every-key", every_key.join(","), Value::Null),
        ("musig-one-key", keys_of(1, 2), json!([missing])),
    ] {
        let mut daemon = Daemon::start_with(name, &["-connect=0"]);
        daemon.expect("createwallet", &json!(["shared", false, true]));
        let descriptor = format!("tr(musig({keys})/7)");
        let with_checksum = format!("{descriptor}#{}", descriptor_checksum(&descriptor));
        let request = json!({"desc": with_checksum, "timestamp": "now"});

        let imported = daemon.expect("importdescriptors", &json!([[request]]));

        assert_eq!(imported[0]["success"], true);
        assert_eq!(imported[0]["warnings"], warnings, "{name}");
    }
}
