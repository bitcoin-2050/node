//! What a wallet answers of a payment that it signs with others: what a refusal costs, what is said of a nonce that cannot sign, which record
//! of a share is read, and whose keys are only looked at.

use std::collections::BTreeSet;
use std::sync::Arc;

use bitcoin2050_primitives::{OutPoint, Transaction};

use super::musig_payment_tests::{
    FOREIGN_OUTPUT_KEY, SIGNING, add_leaves, aggregate_of, ask_together, extended_key, fill,
    first_script, key_of_number, key_text, nonce_count, payment_of, share_count, wallet_of, x_only,
};
use super::psbt::PsbtFill;
use super::test_support::{foreign_script, payment, transaction_of_a_megabyte};
use crate::psbt::sign::{Finalizing, PsbtSignError};
use crate::psbt::{GlobalKey, Psbt, PsbtInput, PsbtVersion};
use crate::random::NodeRandom;
use crate::script_signing::musig_shares::NonceTrouble;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::hashes::hash160;
use crate::wallet::keys::PublicKey;
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::path::{ChildNumber, KeyPath};
use crate::wallet::script::pay_to_taproot;

/// `tr(musig(A,B))`, whose private key is that of `signer`.
fn common_key(signer: u8) -> String {
    format!("tr(musig({},{}))", key_text(1, signer), key_text(2, signer))
}

/// An input that spends the output `index` of `source`, known by its amount and script alone.
fn input_spending(source: &Transaction, index: usize) -> PsbtInput {
    let outpoint = OutPoint {
        txid: source.txid(),
        output_index: u32::try_from(index).unwrap(),
    };
    let spending = payment(&[outpoint], &[]);
    let mut input = Psbt::from_transaction(&spending, PsbtVersion::Two)
        .inputs
        .remove(0);
    input.witness_utxo = Some(source.outputs[index].clone());
    input
}

/// Each coin of the others comes with the whole transaction that made it: together they are longer than what a wallet reads. The refusal comes
/// before any signature, and the nonce of the wallet still signs once they are left out.
#[test]
fn neutral_a_payment_refused_for_its_size_uses_no_nonce() {
    /// One megabyte each, and a hundred are allowed.
    const COINS_OF_OTHERS: usize = 101;
    let wallets = [1, 2].map(|signer| wallet_of(&[common_key(signer)], 1));
    let source = Arc::new(transaction_of_a_megabyte(
        &foreign_script(),
        COINS_OF_OTHERS,
    ));
    let mut waiting = payment_of(&[first_script(&wallets[0])]);
    let of_the_others = (0..COINS_OF_OTHERS).map(|index| input_spending(&source, index));
    waiting.inputs.extend(of_the_others);
    for wallet in &wallets {
        fill(wallet, &mut waiting).unwrap();
    }
    let mut too_large = waiting.clone();
    for input in &mut too_large.inputs[1..] {
        input.previous_transaction = Some(Arc::clone(&source));
    }

    let refused = fill(&wallets[0], &mut too_large);
    fill(&wallets[0], &mut waiting).unwrap();

    assert!(
        matches!(refused, Err(PsbtSignError::TooLarge(_))),
        "{refused:?}"
    );
    assert_eq!(share_count(&waiting), 1);
}

/// The nonce of the wallet is lost, and the wallet pays by a leaf that asks for another of its keys: the payment is complete, and nobody is told to
/// start again.
#[test]
fn neutral_a_payment_complete_by_another_way_says_nothing_of_a_lost_nonce() {
    let with_leaf_key = |leaf_key: String| {
        let signers = format!("{},{}", key_text(1, 1), key_text(2, 1));
        format!("tr(musig({signers}),pk({leaf_key}))")
    };
    let before = wallet_of(&[with_leaf_key(key_text(3, 1))], 1);
    let after_a_restart = wallet_of(&[with_leaf_key(key_text(3, 3))], 1);
    let mut psbt = payment_of(&[first_script(&before)]);
    fill(&before, &mut psbt).unwrap();
    assert_eq!(nonce_count(&psbt), 1);
    let to_the_end = PsbtFill {
        finalizing: Finalizing::Finalize,
        ..SIGNING
    };
    let mut random = NodeRandom::from_system().unwrap();

    let kept_in_parts = fill(&after_a_restart, &mut psbt.clone()).unwrap();
    let filled = after_a_restart
        .fill_psbt(&mut psbt, to_the_end, &mut random)
        .unwrap();

    assert_eq!(kept_in_parts.nonce_trouble, Some(NonceTrouble::Unknown));
    assert!(filled.is_complete);
    assert_eq!(filled.nonce_trouble, None);
}

/// Two coins, and the nonce of one of them is lost, whichever it is: the other one, which waits for nothing, does not hide it. The coins are of one
/// descriptor of the wallet, or of two.
#[test]
fn breaking_a_nonce_lost_for_one_coin_is_told_whatever_the_other_coins_say() {
    let other_common_key = format!("tr(musig({},{}))", key_text(1, 1), key_text(3, 1));
    let one_descriptor = vec![common_key(1)];
    let two_descriptors = vec![common_key(1), other_common_key];
    for descriptors in [one_descriptor, two_descriptors] {
        let [before, after_a_restart] = [(), ()].map(|()| wallet_of(&descriptors, 1));
        let scripts = before.managers.values().map(|manager| {
            let expanded = manager.expand_from_cache(0).unwrap();
            expanded.script_pubkeys[0].clone()
        });
        let scripts: Vec<Vec<u8>> = scripts.cycle().take(2).collect();
        let mut with_nonces = payment_of(&scripts);
        fill(&before, &mut with_nonces).unwrap();
        for untouched in [0, 1] {
            let mut psbt = with_nonces.clone();
            psbt.inputs[untouched].musig_public_nonces.clear();

            let filled = fill(&after_a_restart, &mut psbt).unwrap();

            assert_eq!(
                filled.nonce_trouble,
                Some(NonceTrouble::Unknown),
                "{} descriptors, coin {untouched} has no nonce yet",
                descriptors.len()
            );
        }
    }
}

/// Thirty-two zeros after the common key say the same as nothing: of two records of one share, the first is kept, as another node keeps it.
#[test]
fn neutral_two_records_of_one_share_are_read_as_another_node_reads_them() {
    const MARK: [u8; 32] = [0xab; 32];
    const OTHER_SHARE: [u8; 32] = [3; 32];
    let [wallet, other] = [1, 2].map(|signer| wallet_of(&[common_key(signer)], 1));
    let mut psbt = payment_of(&[first_script(&wallet)]);
    for signer in [&wallet, &other, &wallet] {
        fill(signer, &mut psbt).unwrap();
    }
    let shares = &mut psbt.inputs[0].musig_partial_signatures;
    let (session, given) = shares
        .first_key_value()
        .map(|(session, given)| (*session, given.clone()))
        .unwrap();
    let written_again = given.keys().map(|participant| (*participant, OTHER_SHARE));
    shares.insert((session.0, MARK), written_again.collect());
    let mut bytes = psbt.encode().unwrap();
    let is_mark = |window: &[u8]| window == MARK;
    let mark = bytes.windows(MARK.len()).position(is_mark).unwrap();
    bytes[mark..mark + MARK.len()].fill(0);

    let read = crate::psbt::decode::decode_psbt(&bytes).unwrap();

    assert_eq!(given.len(), 1);
    assert_eq!(read.inputs[0].musig_partial_signatures[&session], given);
}

/// Coins whose key is made by a hundred strangers, none of whom signed: whether anybody did is known once the key is made. That is work to look, of
/// which a payment has little, and not to sign: 25,000 points, where these ask for 30,000.
#[test]
fn breaking_the_keys_of_coins_that_nobody_signed_for_are_only_looked_at() {
    const STRANGERS: u32 = 100;
    const COINS: usize = 300;
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    let strangers: Vec<secp256k1::PublicKey> = (0..STRANGERS).map(key_of_number).collect();
    let aggregate = aggregate_of(&strangers);
    let mut psbt = payment_of(&vec![pay_to_taproot(&FOREIGN_OUTPUT_KEY); COINS]);
    for input in &mut psbt.inputs {
        let told = strangers.iter().map(secp256k1::PublicKey::serialize);
        input.musig_participants.insert(aggregate, told.collect());
        input.taproot_internal_key = Some(aggregate[1..].try_into().unwrap());
    }

    let outcome = fill(&wallet, &mut psbt);

    assert_eq!(outcome, Err(PsbtSignError::TooMuchWork));
}

/// A payment gives the extended key of a common one, with a chain code of its own, and asks for a key derived from it (BIP373): the wallet follows
/// it, and takes its part. Without that key, or with that of another chain code, nothing leads from one to the other.
#[test]
fn inverse_the_extended_key_that_a_payment_gives_leads_the_wallet_to_its_part() {
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    let expanded = wallet.managers.values().next().unwrap();
    let expanded = expanded.expand_from_cache(0).unwrap();
    let own_key = *expanded.keys.values().next().unwrap().0.inner();
    let participants = [own_key, key_of_number(5)];
    let aggregate = aggregate_of(&participants);
    let usual = ExtendedPublicKey::of_aggregate(PublicKey::from_slice(&aggregate).unwrap());
    let with_chain_code_of = |byte: u8| ExtendedPublicKey {
        chain_code: extended_key(byte).to_public().chain_code,
        ..usual.clone()
    };
    let step = ChildNumber::normal(7);
    let given = with_chain_code_of(9);
    let derived = given.derive_child(step).unwrap();
    let derived_key = x_only(derived.public_key.inner());
    let mut without_it = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    ask_together(&mut without_it, &participants, &[own_key], 0);
    add_leaves(&mut without_it, &derived_key, 1);
    let origin = KeyOrigin {
        fingerprint: hash160(&aggregate)[..4].try_into().unwrap(),
        path: KeyPath::from_steps(vec![step]),
    };
    let key_paths = &mut without_it.inputs[0].taproot_key_paths;
    key_paths.insert(derived_key, (BTreeSet::new(), origin));

    let nonces_given = [None, Some(with_chain_code_of(8)), Some(given)].map(|extended| {
        let mut psbt = without_it.clone();
        psbt.global_keys.extend(extended.as_ref().map(global_key));
        fill(&wallet, &mut psbt).unwrap();
        nonce_count(&psbt)
    });

    assert_eq!(nonces_given, [0, 0, 1]);
}

/// `extended` as a PSBT gives it, from nobody.
fn global_key(extended: &ExtendedPublicKey) -> GlobalKey {
    const VERSION_BYTES: usize = 4;
    let mut serialized = [0; 78];
    serialized[VERSION_BYTES..].copy_from_slice(&extended.to_unversioned_bytes());
    GlobalKey {
        serialized,
        origin: KeyOrigin {
            fingerprint: [0; 4],
            path: KeyPath::default(),
        },
    }
}
