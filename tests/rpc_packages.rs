//! Payments given together, on a real daemon: a child pays for its parent, replaces what waits, takes the dust its
//! parent leaves, and each refusal says which rule it is.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/free_coins.rs"]
mod free_coins;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Witness};
use free_coins::{COIN_SATS, FreeCoins, free_output, free_script, output_of, payment, simple};
use serde_json::{Value, json};

/// The version of the payments whose rules allow a parent without a fee.
const TRUC: i32 = 3;

fn wtxid_of(transaction: &Transaction) -> String {
    transaction.compute_wtxid().to_string()
}

/// An output of nothing that anyone may spend, whose only use is to raise a fee.
fn empty_anchor() -> TxOut {
    TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]),
    }
}

fn hexes(package: &[&Transaction]) -> Value {
    json!(
        package
            .iter()
            .copied()
            .map(serialize_hex)
            .collect::<Vec<_>>()
    )
}

/// `package` submitted together.
fn submit(free: &mut FreeCoins, package: &[&Transaction]) -> Value {
    free.daemon
        .expect("submitpackage", &json!([hexes(package)]))
}

/// Submits `package`, which is refused as a whole with `message`; nothing enters.
fn assert_package_refused(free: &mut FreeCoins, package: &[&Transaction], message: &str) -> Value {
    let before = free.waiting_count();
    let answer = submit(free, package);
    assert_eq!(answer["package_msg"], message);
    assert_eq!(free.waiting_count(), before);
    answer["tx-results"].clone()
}

/// Refused alone, a parent without a fee enters with the child that pays for both, at their
/// common rate.
#[test]
fn passing_a_child_pays_for_its_parent() {
    let mut free = FreeCoins::start("package-pays");
    let parent = simple(TRUC, free.coins[0], COIN_SATS, 0);
    let child = simple(TRUC, output_of(&parent, 0), COIN_SATS, 5_000);

    let alone = assert_package_refused(&mut free, &[&parent], "transaction failed");
    let answer = submit(&mut free, &[&parent, &child]);

    let refusal = alone[wtxid_of(&parent)]["error"].as_str().unwrap();
    assert!(refusal.starts_with("min relay fee not met"), "{refusal}");
    assert_eq!(answer["package_msg"], "success");
    assert_eq!(answer["replaced-transactions"], json!([]));
    let both = json!([wtxid_of(&parent), wtxid_of(&child)]);
    for (member, fee) in [(&parent, 0.0), (&child, 0.000_05)] {
        let result = &answer["tx-results"][wtxid_of(member)];
        assert_eq!(result["txid"], member.compute_txid().to_string());
        for size in ["vsize_adjusted", "vsize", "vsize_bip141"] {
            assert_eq!(result[size], member.vsize(), "{size}");
        }
        assert_eq!(result["fees"]["base"], fee);
        assert_eq!(result["fees"]["effective-includes"], both);
    }
    assert_eq!(free.waiting_count(), 2);
}

/// Given again, the payments are there already; the same payment with another witness names the
/// one that is there.
#[test]
fn neutral_a_package_given_again_changes_nothing() {
    let mut free = FreeCoins::start("package-again");
    let parent = simple(TRUC, free.coins[0], COIN_SATS, 0);
    let child = simple(TRUC, output_of(&parent, 0), COIN_SATS, 5_000);
    submit(&mut free, &[&parent, &child]);

    let again = submit(&mut free, &[&parent, &child]);
    let mut same_child = child.clone();
    same_child.input[0].witness = Witness::from_slice(&[vec![9], free_script().into_bytes()]);
    let otherwise = submit(&mut free, &[&parent, &same_child]);

    let there = &again["tx-results"][wtxid_of(&child)];
    assert_eq!(there["fees"], json!({"base": 0.000_05}));
    assert_eq!(
        otherwise["tx-results"][wtxid_of(&same_child)],
        json!({
            "txid": child.compute_txid().to_string(),
            "other-wtxid": wtxid_of(&child)
        })
    );
    assert_eq!(free.waiting_count(), 2);
}

/// A package that pays more takes the place of a payment that waits, and names it.
#[test]
fn inverse_a_package_takes_the_place_of_what_it_spends_again() {
    let mut free = FreeCoins::start("package-replaces");
    let waiting = simple(2, free.coins[0], COIN_SATS, 1_000);
    free.daemon
        .expect("sendrawtransaction", &json!([serialize_hex(&waiting)]));
    let parent = simple(TRUC, free.coins[0], COIN_SATS, 1_500);
    let child = simple(TRUC, output_of(&parent, 0), COIN_SATS - 1_500, 20_000);

    let answer = submit(&mut free, &[&parent, &child]);

    assert_eq!(answer["package_msg"], "success");
    let replaced = json!([waiting.compute_txid().to_string()]);
    assert_eq!(answer["replaced-transactions"], replaced);
    assert_eq!(free.waiting_count(), 2);
    let gone = "Transaction not in mempool";
    let asked = json!([waiting.compute_txid().to_string()]);
    free.daemon
        .assert_refused("getmempoolentry", &asked, -5, gone);
}

/// A parent may leave an output of nothing, when its child takes it.
#[test]
fn derived_an_empty_output_is_allowed_when_the_child_spends_it() {
    let mut free = FreeCoins::start("package-anchor");
    let spent = [(free.coins[0], false)];
    let outputs = vec![free_output(COIN_SATS), empty_anchor()];
    let parent = payment(TRUC, &spent, 1, outputs);
    let leaves_it = simple(TRUC, output_of(&parent, 0), COIN_SATS, 5_000);
    let takes_it = payment(
        TRUC,
        &[
            (output_of(&parent, 0), false),
            (output_of(&parent, 1), true),
        ],
        1,
        vec![free_output(COIN_SATS - 5_000)],
    );

    let refused = submit(&mut free, &[&parent, &leaves_it]);
    assert_eq!(refused["package_msg"], "unspent-dust");
    let reason = refused["tx-results"][wtxid_of(&leaves_it)]["error"].clone();
    let reason = reason.as_str().unwrap();
    assert!(
        reason.starts_with("missing-ephemeral-spends, tx "),
        "{reason}"
    );
    assert_eq!(free.waiting_count(), 0);

    let accepted = submit(&mut free, &[&parent, &takes_it]);
    assert_eq!(accepted["package_msg"], "success");
    assert_eq!(free.waiting_count(), 2);
}

/// What a package may not be, before any of it is judged.
#[test]
fn breaking_a_list_that_is_no_package_is_refused_at_once() {
    let mut free = FreeCoins::start("package-shape");
    let parent = simple(2, free.coins[0], COIN_SATS, 1_000);
    let child = simple(2, output_of(&parent, 0), COIN_SATS - 1_000, 1_000);
    let stranger = simple(2, free.coins[1], COIN_SATS, 1_000);
    let spends_both = payment(
        2,
        &[
            (output_of(&child, 0), false),
            (output_of(&parent, 0), false),
        ],
        1,
        vec![free_output(1_000)],
    );
    let mut burning = child.clone();
    burning.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a]);
    let topology =
        "package topology disallowed. not child-with-parents or parents depend on each other.";
    let burnt = "Unspendable output exceeds maximum configured by user (maxburnamount)";
    let count = "Array must contain between 1 and 25 transactions.";
    let kind = "JSON value of type number is not of expected type string";
    let rate = "Fee rates larger than or equal to 1BTC/kvB are not accepted";

    for (params, code, message) in [
        (json!([hexes(&[&parent, &stranger])]), -25, topology),
        (json!([hexes(&[&child, &parent])]), -25, topology),
        (
            json!([hexes(&[&parent, &child, &spends_both])]),
            -25,
            topology,
        ),
        (json!([hexes(&[&parent, &burning])]), -25, burnt),
        (json!([[]]), -8, count),
        (json!([[5]]), -3, kind),
        (json!([hexes(&[&parent, &child]), 1]), -8, rate),
    ] {
        free.daemon
            .assert_refused("submitpackage", &params, code, message);
    }
    assert_eq!(free.waiting_count(), 0);
}

/// What a package breaks once it is judged: each member has its own answer, or none.
#[test]
fn breaking_a_package_refused_by_a_rule_names_it_for_each_member() {
    let mut free = FreeCoins::start("package-rules");
    let missing = OutPoint {
        txid: free.coins[0].txid,
        vout: 7,
    };
    let parent = simple(TRUC, free.coins[0], COIN_SATS, 0);
    let too_much = simple(TRUC, output_of(&parent, 0), COIN_SATS, 4_000_000_000);
    let mixed_child = simple(2, output_of(&parent, 0), COIN_SATS, 5_000);
    let cheap_child = simple(TRUC, output_of(&parent, 0), COIN_SATS, 1);
    let lost_child = payment(
        TRUC,
        &[(output_of(&parent, 0), false), (missing, false)],
        1,
        vec![free_output(1_000)],
    );

    let dear = assert_package_refused(&mut free, &[&parent, &too_much], "transaction failed");
    assert_eq!(dear[wtxid_of(&too_much)]["error"], "max feerate exceeded");
    let mixed = submit(&mut free, &[&parent, &mixed_child]);
    let message = mixed["package_msg"].as_str().unwrap();
    assert!(message.starts_with("TRUC-violation, "), "{message}");
    // Each member keeps the answer it had alone, before the package was judged.
    for (member, alone) in [
        (&parent, "min relay fee not met, 0 < "),
        (&mixed_child, "bad-txns-inputs-missingorspent"),
    ] {
        let result = &mixed["tx-results"][wtxid_of(member)];
        let reason = result["error"].as_str().unwrap();
        assert!(reason.starts_with(alone), "{reason}");
    }
    let cheap = assert_package_refused(&mut free, &[&parent, &cheap_child], "transaction failed");
    let reason = cheap[wtxid_of(&cheap_child)]["error"].as_str().unwrap();
    assert!(reason.starts_with("min relay fee not met"), "{reason}");
    let lost = assert_package_refused(&mut free, &[&parent, &lost_child], "transaction failed");
    let lost_reason = lost[wtxid_of(&lost_child)]["error"].as_str().unwrap();
    assert!(
        lost_reason.starts_with("bad-txns-inputs-missingorspent"),
        "{lost_reason}"
    );
    assert_eq!(free.waiting_count(), 0);
}

/// Two parents that spend one coin cannot be judged together: nothing is said of either.
#[test]
fn breaking_a_package_whose_members_conflict_is_judged_for_none_of_them() {
    let mut free = FreeCoins::start("package-conflict");
    let first = simple(TRUC, free.coins[0], COIN_SATS, 5_000);
    let second = simple(TRUC, free.coins[0], COIN_SATS, 6_000);
    let child = payment(
        TRUC,
        &[
            (output_of(&first, 0), false),
            (output_of(&second, 0), false),
        ],
        1,
        vec![free_output(COIN_SATS)],
    );
    let package = [&first, &second, &child];

    let results = assert_package_refused(&mut free, &package, "conflict-in-package");

    for member in package {
        let result = &results[wtxid_of(member)];
        assert_eq!(result["error"], "package-not-validated");
    }
}
