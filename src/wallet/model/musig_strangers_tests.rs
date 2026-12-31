//! The signatures that several make, and who else writes in the payment: what a stranger can cost, what he can hide, what is said to the signers, and
//! what is left in the memory.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use super::musig_payment_tests::{
    FOREIGN_OUTPUT_KEY, SIGNING, add_leaves, aggregate_of, ask_together, extended_key, fill,
    first_script, key_of_number, key_text, nonce_count, payment_of, share_count,
    threshold_descriptor, wallet_of, x_only,
};
use super::psbt::PsbtFill;
use crate::chain::ChainName;
use crate::psbt::sign::PsbtSignError;
use crate::psbt::{GlobalKey, Psbt};
use crate::random::NodeRandom;
use crate::rpc::json::hex_string;
use crate::script_signing::KeyOrigins;
use crate::script_signing::musig_shares::NonceTrouble;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
use crate::wallet::hashes::hash160;
use crate::wallet::keys::extended::{CHILDREN_DERIVED, ExtendedPublicKey};
use crate::wallet::keys::path::{ChildNumber, KeyPath};
use crate::wallet::script::pay_to_taproot;

/// `tr(musig(A,B)/0/*)`, whose first private key is that of `signer`.
fn derived_common_key(signer: u8) -> String {
    format!(
        "tr(musig({},{})/0/*)",
        key_text(1, signer),
        key_text(2, signer)
    )
}

fn common_key(signer: u8) -> String {
    format!("tr(musig({},{}))", key_text(1, signer), key_text(2, signer))
}

/// A stranger adds a global extended key for the common one, with another chain code: the wallet, which knows how its own coin is derived, signs
/// all the same.
#[test]
fn neutral_a_wrong_extended_key_does_not_hide_the_way_that_the_wallet_knows() {
    let wallet = wallet_of(&[derived_common_key(1)], 1);
    let script = first_script(&wallet);
    let mut psbt = payment_of(&[script]);
    let expanded = wallet
        .managers
        .values()
        .next()
        .unwrap()
        .expand_from_cache(0)
        .unwrap();
    let aggregate = *expanded.aggregate_keys.first_key_value().unwrap().0;
    let wrong = ExtendedPublicKey {
        chain_code: extended_key(9).to_public().chain_code,
        ..ExtendedPublicKey::of_aggregate(aggregate)
    };
    let mut serialized = [0; 78];
    serialized[4..].copy_from_slice(&wrong.to_unversioned_bytes());
    psbt.global_keys.push(GlobalKey {
        serialized,
        origin: KeyOrigin {
            fingerprint: [0; 4],
            path: KeyPath::default(),
        },
    });

    fill(&wallet, &mut psbt).unwrap();

    assert_eq!(nonce_count(&psbt), 1);
}

/// A stranger says that the common key of the coin is derived another way: the wallet knows the right one.
#[test]
fn neutral_a_wrong_way_to_the_common_key_does_not_hide_the_one_that_the_wallet_knows() {
    let wallet = wallet_of(&[derived_common_key(1)], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);
    let mut told = psbt.clone();
    fill(&wallet, &mut told).unwrap();
    let internal_key = told.inputs[0].taproot_internal_key.unwrap();
    let (leaves, right) = told.inputs[0].taproot_key_paths[&internal_key].clone();
    let wrong = KeyOrigin {
        path: KeyPath::from_steps(vec![ChildNumber::normal(1), ChildNumber::normal(0)]),
        ..right
    };
    let key_paths = &mut psbt.inputs[0].taproot_key_paths;
    key_paths.insert(internal_key, (leaves, wrong));

    fill(&wallet, &mut psbt).unwrap();

    assert_eq!(nonce_count(&psbt), 1);
}

/// Thirty-two bytes written in the name of the wallet, once every nonce is there, do not keep its signature back.
#[test]
fn neutral_a_false_share_in_the_name_of_the_wallet_does_not_keep_its_own_back() {
    const FALSE_SHARE: [u8; 32] = [1; 32];
    let [wallet, other] = [1, 2].map(|signer| wallet_of(&[common_key(signer)], 1));
    let mut psbt = payment_of(&[first_script(&wallet)]);
    fill(&wallet, &mut psbt).unwrap();
    fill(&other, &mut psbt).unwrap();
    let own = extended_key(1).to_public().public_key.inner().serialize();
    let session = *psbt.inputs[0]
        .musig_public_nonces
        .first_key_value()
        .unwrap()
        .0;
    let shares = &mut psbt.inputs[0].musig_partial_signatures;
    shares.clear();
    shares.entry(session).or_default().insert(own, FALSE_SHARE);

    let filled = fill(&wallet, &mut psbt).unwrap();

    let given = psbt.inputs[0].musig_partial_signatures[&session][&own];
    assert!(
        given != FALSE_SHARE || filled.nonce_trouble.is_some(),
        "nothing is said"
    );
}

/// Both sign at the same time, each its own copy, as signers do. Who asks the first wallet again with the copy of the second is told to put the two
/// copies together, which pay.
#[test]
fn breaking_two_copies_signed_apart_are_not_said_to_be_lost() {
    let [wallet, other] = [1, 2].map(|signer| wallet_of(&[common_key(signer)], 1));
    let mut with_nonces = payment_of(&[first_script(&wallet)]);
    fill(&wallet, &mut with_nonces).unwrap();
    fill(&other, &mut with_nonces).unwrap();
    let (mut first_copy, mut second_copy) = (with_nonces.clone(), with_nonces);
    fill(&wallet, &mut first_copy).unwrap();
    fill(&other, &mut second_copy).unwrap();

    let asked_again = fill(&wallet, &mut second_copy.clone()).unwrap();

    let mut together = first_copy;
    together.combine(&second_copy).unwrap();
    let mut random = NodeRandom::from_system().unwrap();
    assert!(together.finalize(&mut random).unwrap(), "nothing is lost");
    assert_eq!(asked_again.nonce_trouble, Some(NonceTrouble::Signed));
}

/// The wallet never gave a nonce for this payment: a stranger wrote one in its name. It is not said to have forgotten it.
#[test]
fn breaking_a_nonce_that_a_stranger_wrote_is_not_said_to_be_one_that_the_wallet_gave() {
    let [wallet, other] = [1, 2].map(|signer| wallet_of(&[common_key(signer)], 1));
    let mut psbt = payment_of(&[first_script(&wallet)]);
    fill(&other, &mut psbt).unwrap();
    let own = extended_key(1).to_public().public_key.inner().serialize();
    let nonces = psbt.inputs[0]
        .musig_public_nonces
        .values_mut()
        .next()
        .unwrap();
    let of_the_other = nonces.values().next().unwrap().clone();
    nonces.insert(own, of_the_other);

    let filled = fill(&wallet, &mut psbt).unwrap();

    assert_eq!(filled.nonce_trouble, Some(NonceTrouble::Unknown));
}

/// The same key twice, the second time by the way that leads to it: no payment spends it either, and nothing is said.
#[test]
fn breaking_the_same_signer_named_in_two_ways_is_warned_of() {
    let root = extended_key(1).to_public();
    let child = root.derive_child(ChildNumber::normal(0)).unwrap();
    let hex = hex_string(&child.public_key.to_bytes());
    let twice = format!("tr(musig({}/0,{hex}))", key_text(1, 1));
    let parsed = parse(&twice, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    let wallet = wallet_of(&[twice], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);
    for _round in 0..3 {
        fill(&wallet, &mut psbt).unwrap();
    }

    assert_eq!(share_count(&psbt), 0, "a payment spends it");
    assert_eq!(parsed.descriptors[0].warnings().len(), 1);
}

/// `leaf_count` leaves of a stranger, who makes a common key alone and says that the key of each leaf is `step_count` steps from it. He has every
/// nonce and every share, whatever they are: nobody of the wallet is named.
fn payment_of_long_ways(leaf_count: u32, step_count: usize) -> Psbt {
    let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    let stranger = key_of_number(77);
    let aggregate = aggregate_of(&[stranger]);
    let key = x_only(&key_of_number(78));
    add_leaves(&mut psbt, &key, leaf_count);
    let input = &mut psbt.inputs[0];
    let told = vec![stranger.serialize()];
    input.musig_participants.insert(aggregate, told);
    let origin = KeyOrigin {
        fingerprint: hash160(&aggregate)[..4].try_into().unwrap(),
        path: KeyPath::from_steps(vec![ChildNumber::normal(1); step_count]),
    };
    let named = (BTreeSet::new(), origin);
    input.taproot_key_paths.insert(key, named);
    let leaves: Vec<[u8; 32]> = input
        .taproot_leaf_scripts
        .keys()
        .map(|(leaf, version)| crate::wallet::descriptor::taproot::leaf_hash(*version, leaf))
        .collect();
    let mut signing_key = [2; 33];
    signing_key[1..].copy_from_slice(&key);
    for leaf_hash in leaves {
        let session = (signing_key, leaf_hash);
        let nonce = BTreeMap::from([(stranger.serialize(), vec![2; 66])]);
        input.musig_public_nonces.insert(session, nonce);
        let share = BTreeMap::from([(stranger.serialize(), [1; 32])]);
        input.musig_partial_signatures.insert(session, share);
    }
    psbt
}

/// Nobody has a key here, and nothing can be signed: the steps that a stranger tells of are only looked at, and he may not ask for more of them than
/// what is allowed to look: 25,000 points.
#[test]
fn breaking_the_steps_of_a_stranger_are_not_counted_as_a_signature_of_the_wallet() {
    const POINTS_TO_LOOK: usize = 25_000;
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    let mut psbt = payment_of_long_ways(120, 255);
    let before = CHILDREN_DERIVED.get();

    let outcome = fill(&wallet, &mut psbt);

    let derived = CHILDREN_DERIVED.get() - before;
    assert!(
        derived <= POINTS_TO_LOOK,
        "{derived} steps taken, and the payment is {outcome:?}"
    );
}

/// How long the worst payment of a stranger takes, who knows nothing of the wallet.
#[test]
#[ignore = "a measure, for a program built to be fast"]
fn derived_how_long_the_steps_of_a_stranger_take() {
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    for leaf_count in [98, 4_700] {
        let mut psbt = payment_of_long_ways(leaf_count, 255);
        let size_bytes = psbt.encode().unwrap().len();
        let start = Instant::now();
        let outcome = fill(&wallet, &mut psbt);
        println!(
            "{leaf_count} leaves of 255 steps, {size_bytes} bytes: {:?}, {outcome:?}",
            start.elapsed()
        );
    }
}

/// How long the extended keys that a payment gives take, of which nobody asks anything.
#[test]
#[ignore = "a measure, for a program built to be fast"]
fn derived_how_long_the_extended_keys_of_a_payment_take() {
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    for key_count in [0_u32, 10_000, 100_000] {
        let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
        let one = extended_key(3).to_public();
        for number in 0..key_count {
            let mut serialized = [0; 78];
            serialized[4..].copy_from_slice(&one.to_unversioned_bytes());
            // Another chain code: another extended key of the same public one.
            serialized[13..17].copy_from_slice(&number.to_be_bytes());
            psbt.global_keys.push(GlobalKey {
                serialized,
                origin: KeyOrigin {
                    fingerprint: [0; 4],
                    path: KeyPath::default(),
                },
            });
        }
        let size_bytes = psbt.encode().unwrap().len();
        let start = Instant::now();
        fill(&wallet, &mut psbt).unwrap();
        println!(
            "{key_count} extended keys, {size_bytes} bytes: {:?}",
            start.elapsed()
        );
    }
}

/// The wallet of `signer`, of five out of nine, as people have one: the addresses that it gives, and those of its change.
fn wallet_with_its_change(signer: u8) -> super::Wallet {
    let receiving = threshold_descriptor(5, 9, signer);
    let change = receiving.replace("/0/*", "/1/*");
    wallet_of(&[receiving, change], 1)
}

/// What `wallet` answers to a payment of `coin_count` coins, all of the script of its first address.
fn answer_to_many_coins(
    wallet: &super::Wallet,
    script: &[u8],
    coin_count: usize,
) -> (Result<(), PsbtSignError>, usize) {
    let mut psbt = payment_of(&vec![script.to_vec(); coin_count]);
    let outcome = fill(wallet, &mut psbt).map(|_| ());
    (outcome, nonce_count(&psbt))
}

/// The heaviest payment of five signers out of nine that nodes relay spends 763 coins: it is said to be signed.
#[test]
#[ignore = "long, for a program built to be fast"]
fn passing_the_heaviest_payment_of_five_signers_out_of_nine_gets_its_nonces() {
    let alone = wallet_of(&[threshold_descriptor(5, 9, 1)], 1);
    let with_change = wallet_with_its_change(1);
    let script = first_script(&alone);
    let mut most = BTreeMap::new();
    for (name, wallet) in [
        ("one descriptor", &alone),
        ("with its change", &with_change),
    ] {
        let (mut taken, mut refused) = (0, 1_024);
        while refused - taken > 1 {
            let coin_count = usize::midpoint(taken, refused);
            let start = Instant::now();
            let (outcome, nonces) = answer_to_many_coins(wallet, &script, coin_count);
            println!(
                "{name}, {coin_count} coins: {outcome:?}, {nonces} nonces, {:?}",
                start.elapsed()
            );
            if outcome.is_ok() {
                taken = coin_count;
            } else {
                refused = coin_count;
            }
        }
        most.insert(name, taken);
    }
    assert!(most.values().all(|taken| *taken >= 763), "{most:?}");
}

/// The second round of the same payment, once the five have given their nonces.
#[test]
#[ignore = "long, for a program built to be fast"]
fn passing_the_second_round_of_a_heavy_payment_is_signed() {
    const COINS: usize = 200;
    let wallets = [1, 2, 3, 4, 5].map(wallet_with_its_change);
    let script = first_script(&wallets[0]);
    let mut psbt = payment_of(&vec![script; COINS]);
    for (round, wallet) in wallets.iter().chain(&wallets).enumerate() {
        let start = Instant::now();
        let outcome = fill(wallet, &mut psbt);
        println!("call {round}: {outcome:?}, {:?}", start.elapsed());
        assert!(outcome.is_ok());
    }
}

/// Asked to hide where its keys come from, the wallet writes none of it: not in a leaf, not for its change, not in the second round.
#[test]
fn neutral_what_is_hidden_is_written_nowhere() {
    let leaf = |signer| {
        let common = format!("musig({},{})", key_text(1, signer), key_text(2, signer));
        let nobody = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
        format!(
            "tr({nobody},{{pk({common}/0/*),pk({})}})",
            key_text(3, signer)
        )
    };
    let wallets = [1, 2].map(|signer| wallet_of(&[derived_common_key(signer), leaf(signer)], 1));
    let scripts: Vec<Vec<u8>> = wallets[0]
        .managers
        .values()
        .map(|manager| manager.expand_from_cache(0).unwrap().script_pubkeys[0].clone())
        .collect();
    let mut psbt = payment_of(&scripts);
    psbt.outputs[0].script_pubkey.clone_from(&scripts[0]);
    let hidden = PsbtFill {
        origins: KeyOrigins::Hidden,
        ..SIGNING
    };
    for _round in 0..2 {
        for wallet in &wallets {
            let mut random = NodeRandom::from_system().unwrap();
            wallet.fill_psbt(&mut psbt, hidden, &mut random).unwrap();
            assert!(
                psbt.inputs
                    .iter()
                    .all(|input| input.taproot_key_paths.is_empty())
            );
            assert!(psbt.inputs.iter().all(|input| input.key_paths.is_empty()));
            assert!(
                psbt.outputs
                    .iter()
                    .all(|output| output.taproot_key_paths.is_empty())
            );
            assert_eq!(psbt.global_keys.len(), 0);
        }
    }
    assert!(share_count(&psbt) + usize::from(!psbt.inputs[0].taproot_key_signature.is_empty()) > 0);
    // `ask_together` tells where a key comes from: what somebody else told is left as it was.
    let mut told = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    let keys = [key_of_number(1), key_of_number(2)];
    ask_together(&mut told, &keys, &keys, 1);
    let before = told.inputs[0].taproot_key_paths.clone();
    let mut random = NodeRandom::from_system().unwrap();
    wallets[0]
        .fill_psbt(&mut told, hidden, &mut random)
        .unwrap();
    assert_eq!(told.inputs[0].taproot_key_paths, before);
}

/// How much memory and time the nonces that a stranger asks for take, who knows one public key of the wallet.
#[test]
#[ignore = "a measure, for a program built to be fast"]
fn derived_what_the_nonces_of_a_stranger_take() {
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    let manager = wallet.managers.values().next().unwrap();
    let expanded = manager.expand_from_cache(0).unwrap();
    let own = *expanded.keys.values().next().unwrap().0.inner();
    let [waiting_wallet] = [&wallet];
    let mut waiting = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    ask_together(&mut waiting, &[own, key_of_number(9)], &[own], 1);
    fill(waiting_wallet, &mut waiting).unwrap();
    for number in 10..14 {
        let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
        ask_together(&mut psbt, &[own, key_of_number(number)], &[own], 60_000);
        let size_bytes = psbt.encode().unwrap().len();
        let start = Instant::now();
        let outcome = fill(&wallet, &mut psbt);
        println!(
            "{size_bytes} bytes: {outcome:?}, {:?}, {} nonces",
            start.elapsed(),
            nonce_count(&psbt)
        );
    }
}

/// A payment of `input_count` coins of somebody else, each naming the same `key_count` keys of `wallet`: a signer beside it knows them all.
fn payment_naming_the_same_keys(
    wallet: &super::Wallet,
    input_count: usize,
    key_count: i32,
) -> Psbt {
    let manager = wallet.managers.values().next().unwrap();
    let mut psbt = payment_of(&vec![pay_to_taproot(&FOREIGN_OUTPUT_KEY); input_count]);
    for position in 0..key_count {
        let expanded = manager.expand_from_cache(position).unwrap();
        let key = expanded.keys.values().next().unwrap().0.x_only();
        for input in &mut psbt.inputs {
            let origin = KeyOrigin {
                fingerprint: [0; 4],
                path: KeyPath::default(),
            };
            input
                .taproot_key_paths
                .insert(key, (BTreeSet::new(), origin));
        }
    }
    psbt
}

fn wallet_of_two_keys(position_count: i32) -> super::Wallet {
    let text = format!("tr({}/0/*,pk({}/0/*))", key_text(1, 1), key_text(2, 2));
    wallet_of(&[text], position_count)
}

/// Forty inputs that name the same fifty keys: each position is derived once, not once for each input.
#[test]
fn breaking_keys_named_by_every_input_are_not_derived_for_each_of_them() {
    let wallet = wallet_of_two_keys(50);
    let derived_for = |input_count: usize| {
        let mut psbt = payment_naming_the_same_keys(&wallet, input_count, 50);
        let before = CHILDREN_DERIVED.get();
        let outcome = fill(&wallet, &mut psbt);
        (CHILDREN_DERIVED.get() - before, outcome.is_ok())
    };

    let (for_one, for_forty) = (derived_for(1), derived_for(40));

    assert!(
        for_forty.0 < 2 * for_one.0,
        "{for_one:?} for one input, {for_forty:?} for forty"
    );
}

/// How long that takes.
#[test]
#[ignore = "a measure, for a program built to be fast"]
fn derived_how_long_keys_named_by_every_input_take() {
    let wallet = wallet_of_two_keys(1_000);
    for input_count in [1, 10, 50] {
        let mut psbt = payment_naming_the_same_keys(&wallet, input_count, 1_000);
        let size_bytes = psbt.encode().unwrap().len();
        let start = Instant::now();
        let outcome = fill(&wallet, &mut psbt);
        println!(
            "{input_count} inputs, {size_bytes} bytes: {:?}, {outcome:?}",
            start.elapsed()
        );
    }
}

/// A text that opens `and_v` without end, as a command reads it.
#[test]
#[ignore = "a measure, for a program built to be fast"]
fn derived_what_a_text_that_opens_and_v_without_end_takes() {
    let text = format!("wsh({})", "and_v(".repeat(5_000_000));
    let start = Instant::now();
    let read = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional);
    println!(
        "{} bytes of text: {:?}, refused: {}",
        text.len(),
        start.elapsed(),
        read.is_err()
    );
}

/// Twenty keys of the wallet named by one coin of somebody else: they are gathered to sign, and a table that grows moves what it holds. None of them is
/// left anywhere in the memory.
#[cfg(target_os = "linux")]
#[test]
fn breaking_twenty_keys_gathered_to_sign_are_left_nowhere_in_the_memory() {
    use crate::script_signing::memory_search_test_support::{Masked, write_over_the_stack};

    const KEYS: i32 = 20;
    /// A seed that no other test has: the others run at the same time.
    const SIGNER: u8 = 201;
    let text = format!(
        "tr({}/*,pk({}/*))",
        key_text(SIGNER, SIGNER),
        key_text(SIGNER - 1, SIGNER - 1)
    );
    let wallet = wallet_of(&[text], KEYS);
    let mut psbt = payment_naming_the_same_keys(&wallet, 1, KEYS);
    let searched_at = |position: u32| {
        let derived = extended_key(SIGNER).derive_child(ChildNumber::normal(position));
        Masked::starting(&derived.unwrap().private_key.secret_bytes()[..])
    };
    let searched: Vec<Masked> = (0..KEYS.unsigned_abs()).map(searched_at).collect();
    write_over_the_stack(100);

    fill(&wallet, &mut psbt).unwrap();
    write_over_the_stack(100);

    let left: Vec<usize> = searched.iter().map(Masked::places_in_memory).collect();
    assert_eq!(left, [0; KEYS as usize]);
}
