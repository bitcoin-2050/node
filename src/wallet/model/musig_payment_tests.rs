//! Payments that a wallet signs with others: what they may ask, what a stranger may write in them, and what is said when they cannot be signed.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};
use secp256k1::musig::KeyAggCache;

use super::addresses::DescriptorImport;
use super::psbt::{PsbtFill, PsbtFillError, PsbtFilled, PsbtSigning};
use super::test_support::{foreign_script, payment};
use super::{CreateOptions, InitialContents, Wallet};
use crate::chain::ChainName;
use crate::psbt::sign::{Finalizing, PsbtSignError};
use crate::psbt::{ControlBlock, Psbt, PsbtVersion};
use crate::random::NodeRandom;
use crate::script_signing::KeyOrigins;
use crate::script_signing::musig_shares::{NonceTrouble, SESSIONS_MADE};
use crate::script_signing::work::POINTS_TO_SIGN;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
use crate::wallet::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::keys::path::KeyPath;
use crate::wallet::options::WalletOptions;
use crate::wallet::script::{OP_CHECKSIG, pay_to_taproot, push_data};
use crate::wallet::storage::memory::MemoryStore;

const OP_CHECKSIGADD: u8 = 0xba;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_1: u8 = 0x51;
/// BIP341's point without a known private key.
const POINT_WITHOUT_KEY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
/// A key of nobody, on the curve.
pub(super) const FOREIGN_OUTPUT_KEY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

pub(super) const SIGNING: PsbtFill = PsbtFill {
    signing: PsbtSigning::Sign,
    sighash_type: None,
    finalizing: Finalizing::KeepParts,
    origins: KeyOrigins::Told,
};

pub(super) fn extended_key(byte: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap()
}

/// The key of `byte`, the private one when `signer` holds it.
pub(super) fn key_text(byte: u8, signer: u8) -> String {
    let key = extended_key(byte);
    if byte == signer {
        key.encode(ChainName::Regtest).into_string()
    } else {
        key.to_public().encode(ChainName::Regtest)
    }
}

/// A wallet of `descriptors`, each at the positions 0 to `range_end`.
pub(super) fn wallet_of(descriptors: &[String], range_end: i32) -> Wallet {
    let create = CreateOptions {
        contents: InitialContents::Blank,
        ..CreateOptions::default()
    };
    let store = Box::new(MemoryStore::new());
    // The tests spend the first positions alone: a thousand more, made in advance for each leaf, would take them minutes.
    let options = WalletOptions {
        keypool_size: 1,
        ..WalletOptions::default()
    };
    let mut wallet = Wallet::create("review", ChainName::Regtest, store, options, &create).unwrap();
    for text in descriptors {
        let parsed = parse(text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
        for descriptor in parsed.descriptors {
            let is_range = descriptor.is_range();
            let import = DescriptorImport {
                descriptor,
                keys: parsed.keys.clone(),
                range: (0, if is_range { range_end } else { 1 }, 0),
                creation_time: 0,
                label: String::new(),
                is_internal: false,
            };
            wallet.import_descriptor(&import).unwrap();
        }
    }
    wallet
}

/// The script of the first position of the first descriptor of `wallet`.
pub(super) fn first_script(wallet: &Wallet) -> Vec<u8> {
    let manager = wallet.managers.values().next().unwrap();
    let expanded = manager.expand_from_cache(0).unwrap();
    expanded.script_pubkeys[0].clone()
}

/// A payment that spends one coin of each of `scripts`.
pub(super) fn payment_of(scripts: &[Vec<u8>]) -> Psbt {
    let coins: Vec<OutPoint> = (0..scripts.len())
        .map(|index| OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
            output_index: u32::try_from(index).unwrap(),
        })
        .collect();
    let transaction = payment(&coins, &[(foreign_script(), 1_000)]);
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    for (input, script) in psbt.inputs.iter_mut().zip(scripts) {
        input.witness_utxo = Some(TransactionOutput {
            value: SerializedAmount(100_000),
            script_pubkey: script.clone().into(),
        });
    }
    psbt
}

pub(super) fn fill(wallet: &Wallet, psbt: &mut Psbt) -> Result<PsbtFilled, PsbtSignError> {
    let mut random = NodeRandom::from_system().unwrap();
    let filled = wallet.fill_psbt(psbt, SIGNING, &mut random);
    filled.map_err(|error| match error {
        PsbtFillError::Psbt(refusal) => refusal,
        PsbtFillError::Wallet(damage) => panic!("{damage}"),
    })
}

pub(super) fn key_of_number(number: u32) -> secp256k1::PublicKey {
    let mut secret = [0x42; 32];
    secret[..4].copy_from_slice(&number.to_be_bytes());
    *PrivateKey::from_bytes(&secret, true)
        .unwrap()
        .public_key()
        .inner()
}

pub(super) fn x_only(key: &secp256k1::PublicKey) -> [u8; 32] {
    key.x_only_public_key().0.to_byte_array()
}

fn origin_of_nobody() -> KeyOrigin {
    KeyOrigin {
        fingerprint: [0; 4],
        path: KeyPath::default(),
    }
}

/// `count` leaves that all ask for `key`, each with another key beside it: `multi_a(1,key,other)`.
pub(super) fn add_leaves(psbt: &mut Psbt, key: &[u8; 32], count: u32) {
    for number in 0..count {
        let mut other = [7; 32];
        other[..4].copy_from_slice(&number.to_be_bytes());
        let mut leaf = Vec::new();
        push_data(&mut leaf, key);
        leaf.push(OP_CHECKSIG);
        push_data(&mut leaf, &other);
        leaf.extend_from_slice(&[OP_CHECKSIGADD, OP_1, OP_NUMEQUAL]);
        let sibling = leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf);
        let block = [&[TAPSCRIPT_LEAF_VERSION][..], &FOREIGN_OUTPUT_KEY, &sibling].concat();
        let blocks = BTreeSet::from([ControlBlock(block)]);
        let leaves = &mut psbt.inputs[0].taproot_leaf_scripts;
        leaves.insert((leaf, TAPSCRIPT_LEAF_VERSION), blocks);
    }
}

pub(super) fn aggregate_of(participants: &[secp256k1::PublicKey]) -> [u8; 33] {
    let references: Vec<&secp256k1::PublicKey> = participants.iter().collect();
    KeyAggCache::new(&references).agg_pk_full().serialize()
}

/// Names `participants` as those that make their common key, whose leaves are `leaf_count`, and says where `known` comes from: the wallet finds
/// its key so.
pub(super) fn ask_together(
    psbt: &mut Psbt,
    participants: &[secp256k1::PublicKey],
    known: &[secp256k1::PublicKey],
    leaf_count: u32,
) {
    let aggregate = aggregate_of(participants);
    let serialized = participants.iter().map(secp256k1::PublicKey::serialize);
    let input = &mut psbt.inputs[0];
    input
        .musig_participants
        .insert(aggregate, serialized.collect());
    for key in known {
        let named = (BTreeSet::new(), origin_of_nobody());
        input.taproot_key_paths.insert(x_only(key), named);
    }
    add_leaves(psbt, &aggregate[1..].try_into().unwrap(), leaf_count);
}

pub(super) fn nonce_count(psbt: &Psbt) -> usize {
    let nonces = psbt
        .inputs
        .iter()
        .flat_map(|input| input.musig_public_nonces.values());
    nonces.map(BTreeMap::len).sum()
}

pub(super) fn share_count(psbt: &Psbt) -> usize {
    let shares = psbt
        .inputs
        .iter()
        .flat_map(|input| input.musig_partial_signatures.values());
    shares.map(BTreeMap::len).sum()
}

/// A key of the wallet is told with the leaves that ask for it, and not with those of others: what is written back would grow as the product.
#[test]
fn breaking_a_key_is_told_with_the_leaves_that_ask_for_it_alone() {
    const LEAF_COUNT: u32 = 500;
    const KEYS_NAMED: u32 = 100;
    let descriptor = format!("tr({}/0/*)", key_text(1, 1));
    let wallet = wallet_of(&[descriptor], i32::try_from(KEYS_NAMED).unwrap());
    let manager = wallet.managers.values().next().unwrap();
    let own_id = extended_key(1)
        .to_public()
        .public_key
        .key_id()
        .fingerprint();
    let mut own_keys = Vec::new();
    for position in 0..i32::try_from(KEYS_NAMED).unwrap() {
        let expanded = manager.expand_from_cache(position).unwrap();
        let own = expanded
            .keys
            .values()
            .find(|(_, origin)| origin.fingerprint == own_id);
        own_keys.push(*own.unwrap().0.inner());
    }
    let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    ask_together(&mut psbt, &own_keys, &own_keys, 0);
    // A key of nobody in every leaf: none of them concerns the wallet.
    add_leaves(&mut psbt, &x_only(&key_of_number(1)), LEAF_COUNT);

    fill(&wallet, &mut psbt).unwrap();

    let told: usize = psbt.inputs[0]
        .taproot_key_paths
        .values()
        .map(|(leaves, _)| leaves.len())
        .sum();
    assert_eq!(told, 0, "no leaf asks for a key of the wallet");
}

/// The two rounds of `psbt` by the wallets of two signers.
fn two_rounds(wallets: &[Wallet; 2], psbt: &Psbt) -> Result<Psbt, PsbtSignError> {
    let mut shared = psbt.clone();
    for _round in 0..2 {
        for wallet in wallets {
            fill(wallet, &mut shared)?;
        }
    }
    Ok(shared)
}

/// The leaves of `threshold` signers out of `signer_count`, each a common key, under a key of nobody.
pub(super) fn threshold_descriptor(threshold: usize, signer_count: u8, signer: u8) -> String {
    let mut leaves = Vec::new();
    for choice in 0_u32..1 << signer_count {
        if choice.count_ones() as usize != threshold {
            continue;
        }
        let keys = (1..=signer_count).filter(|byte| choice >> (byte - 1) & 1 == 1);
        let keys: Vec<String> = keys.map(|byte| key_text(byte, signer)).collect();
        leaves.push(format!("pk(musig({})/0/*)", keys.join(",")));
    }
    let mut tree = leaves;
    while tree.len() > 1 {
        let pairs = tree.chunks(2).map(|pair| match pair {
            [left, right] => format!("{{{left},{right}}}"),
            alone => alone[0].clone(),
        });
        tree = pairs.collect();
    }
    format!("tr({POINT_WITHOUT_KEY},{})", tree[0])
}

/// Five signers out of nine, a leaf for each choice of them. Every coin costs the same, and the heaviest payment that nodes relay spends 763 of them:
/// what one costs, over the two rounds, leaves room for all.
#[test]
fn passing_five_signers_out_of_nine_spend_as_many_coins_as_a_payment_holds() {
    /// The first signer is in seventy of the hundred and twenty-six choices.
    const LEAVES_OF_A_SIGNER: usize = 70;
    const COINS_OF_THE_HEAVIEST_PAYMENT: u64 = 763;
    const POINTS_ALLOWED: u64 = 1_200_000;
    let wallets = [1, 2, 3, 4, 5].map(|signer| wallet_of(&[threshold_descriptor(5, 9, signer)], 1));
    let mut psbt = payment_of(&[first_script(&wallets[0])]);
    let counted_before = POINTS_TO_SIGN.get();
    fill(&wallets[0], &mut psbt).unwrap();
    let first_round = POINTS_TO_SIGN.get() - counted_before;
    assert_eq!(nonce_count(&psbt), LEAVES_OF_A_SIGNER);
    for wallet in &wallets[1..] {
        fill(wallet, &mut psbt).unwrap();
    }

    let counted_between = POINTS_TO_SIGN.get();
    fill(&wallets[0], &mut psbt).unwrap();
    let second_round = POINTS_TO_SIGN.get() - counted_between;

    assert!(share_count(&psbt) > 0);
    for points in [first_round, second_round] {
        assert!(
            points * COINS_OF_THE_HEAVIEST_PAYMENT <= POINTS_ALLOWED,
            "{points}"
        );
    }
}

/// Whatever nonces a payment got in the first round are there in the second one.
#[test]
fn inverse_every_nonce_given_in_the_first_round_signs_in_the_second() {
    const LEAF_COUNT: u32 = 200;
    let wallets =
        [1, 2].map(|signer| wallet_of(&[format!("wpkh({}/0)", key_text(signer, signer))], 1));
    let keys: Vec<secp256k1::PublicKey> = wallets
        .iter()
        .map(|wallet| {
            let manager = wallet.managers.values().next().unwrap();
            *manager
                .expand_from_cache(0)
                .unwrap()
                .keys
                .values()
                .next()
                .unwrap()
                .0
                .inner()
        })
        .collect();
    let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
    ask_together(&mut psbt, &keys, &keys, LEAF_COUNT);

    let signed = two_rounds(&wallets, &psbt).unwrap();

    assert_eq!(nonce_count(&signed), 2 * LEAF_COUNT as usize);
    assert_eq!(share_count(&signed), nonce_count(&signed));
}

/// An input that is refused beside another one: the answer is an error, and no nonce was used for it.
#[test]
fn neutral_a_refused_call_uses_no_nonce() {
    let descriptor = |signer| {
        format!(
            "tr(musig({},{})/0/*)",
            key_text(1, signer),
            key_text(2, signer)
        )
    };
    let wallets = [1, 2].map(|signer| wallet_of(&[descriptor(signer)], 1));
    let script = first_script(&wallets[0]);
    let mut waiting = payment_of(&[script.clone(), script]);
    for wallet in &wallets {
        fill(wallet, &mut waiting).unwrap();
    }
    let mut asks_for_another_type = waiting.clone();
    asks_for_another_type.inputs[1].sighash_type = Some(3);

    let refused = fill(&wallets[0], &mut asks_for_another_type);
    fill(&wallets[0], &mut waiting).unwrap();

    assert_eq!(refused, Err(PsbtSignError::SighashMismatch));
    assert_eq!(
        share_count(&waiting),
        2,
        "both inputs are signed once the payment is right"
    );
}

/// Asked not to tell where its keys come from, a wallet takes its part all the same in a common key that is derived.
#[test]
fn neutral_a_wallet_that_hides_its_origins_takes_its_part_all_the_same() {
    let descriptor = format!("tr(musig({},{})/0/*)", key_text(1, 1), key_text(2, 1));
    let wallet = wallet_of(&[descriptor], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);
    let hidden = PsbtFill {
        origins: KeyOrigins::Hidden,
        ..SIGNING
    };

    let filled = wallet.fill_psbt(&mut psbt, hidden, &mut NodeRandom::from_system().unwrap());

    assert!(!filled.unwrap().is_complete);
    assert_eq!(nonce_count(&psbt), 1);
    assert!(
        psbt.inputs[0].taproot_key_paths.is_empty(),
        "nothing is told"
    );
}

/// A wallet whose only key at a position is a common one still has the key of a signer: another node finds it when a PSBT names it.
#[test]
fn inverse_the_key_of_a_signer_is_found_when_a_payment_names_it() {
    let with = |second: &str| {
        format!(
            "tr(musig({}/0/*,{}/0/*){second})",
            key_text(1, 1),
            key_text(2, 1)
        )
    };
    let alone = wallet_of(&[with("")], 1);
    let beside_a_leaf = wallet_of(&[with(&format!(",pk({}/0/*)", key_text(3, 1)))], 1);
    let own_id = extended_key(1)
        .to_public()
        .public_key
        .key_id()
        .fingerprint();
    let nonces = [alone, beside_a_leaf].map(|wallet| {
        let manager = wallet.managers.values().next().unwrap();
        let expanded = manager.expand_from_cache(0).unwrap();
        let own = expanded
            .keys
            .values()
            .find(|(_, origin)| origin.fingerprint == own_id);
        let own_key = *own.unwrap().0.inner();
        let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
        ask_together(&mut psbt, &[own_key, key_of_number(9)], &[own_key], 1);
        fill(&wallet, &mut psbt).unwrap();
        nonce_count(&psbt)
    });
    assert_eq!(nonces, [1, 1]);
}

/// The wallet of the first of two signers, and a payment that spends one of its coins.
fn wallet_and_payment() -> (Wallet, Psbt) {
    let descriptor = format!("tr(musig({},{}))", key_text(1, 1), key_text(2, 1));
    let wallet = wallet_of(&[descriptor], 1);
    let psbt = payment_of(&[first_script(&wallet)]);
    (wallet, psbt)
}

/// The signers of a coin of the wallet are known by the wallet: a payment that names them in another order does not make it forget.
#[test]
fn neutral_signers_told_in_another_order_do_not_hide_those_of_the_wallet() {
    let (wallet, mut psbt) = wallet_and_payment();
    let expanded = wallet
        .managers
        .values()
        .next()
        .unwrap()
        .expand_from_cache(0)
        .unwrap();
    let (aggregate, participants) = expanded.aggregate_keys.first_key_value().unwrap();
    let reversed = participants.iter().rev().map(|key| key.inner().serialize());
    let told = &mut psbt.inputs[0].musig_participants;
    told.insert(aggregate.inner().serialize(), reversed.collect());

    fill(&wallet, &mut psbt).unwrap();

    assert_eq!(nonce_count(&psbt), 1);
}

/// Thirty-two bytes that anybody may write in the name of another signer do not keep the wallet from giving its nonce.
#[test]
fn neutral_a_share_that_comes_too_early_does_not_keep_the_nonce_back() {
    let (wallet, psbt) = wallet_and_payment();
    let mut with_nonce = psbt.clone();
    fill(&wallet, &mut with_nonce).unwrap();
    let session = *with_nonce.inputs[0]
        .musig_public_nonces
        .first_key_value()
        .unwrap()
        .0;
    let mut with_a_share = psbt;
    let other_signer = extended_key(2).to_public().public_key.inner().serialize();
    let shares = &mut with_a_share.inputs[0].musig_partial_signatures;
    shares
        .entry(session)
        .or_default()
        .insert(other_signer, [1; 32]);

    fill(&wallet, &mut with_a_share).unwrap();

    assert_eq!(nonce_count(&with_a_share), 1);
}

/// The same signer twice: a payment has room for one nonce of each key, so that no coin sent there is spent by this key. Whoever imports it is told.
#[test]
fn derived_a_common_key_that_no_payment_can_spend_is_warned_of() {
    let twice = format!("tr(musig({0},{0}))", key_text(1, 1));
    let parsed = parse(&twice, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    let wallet = wallet_of(&[twice], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);
    for _round in 0..3 {
        fill(&wallet, &mut psbt).unwrap();
    }
    assert_eq!(
        share_count(&psbt),
        0,
        "a payment spends it: no warning is needed"
    );

    let warnings = parsed.descriptors[0].warnings();
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].starts_with("musig() names the same key twice"),
        "{warnings:?}"
    );
    let two_signers = format!("tr(musig({},{}))", key_text(1, 1), key_text(2, 1));
    let other = parse(
        &two_signers,
        ChainName::Regtest,
        ChecksumRequirement::Optional,
    )
    .unwrap();
    assert_eq!(other.descriptors[0].warnings(), Vec::<String>::new());
}

/// Thirty-two zeros after the common key say the same as nothing: the first record is kept, as another node keeps it.
#[test]
fn neutral_two_records_of_one_nonce_are_read_as_another_node_reads_them() {
    const MARK: [u8; 32] = [0xab; 32];
    let (wallet, mut psbt) = wallet_and_payment();
    fill(&wallet, &mut psbt).unwrap();
    let nonces = &mut psbt.inputs[0].musig_public_nonces;
    let (session, given) = nonces
        .first_key_value()
        .map(|(key, value)| (*key, value.clone()))
        .unwrap();
    let first = given.values().next().unwrap().clone();
    let other_nonces = given.keys().map(|participant| (*participant, vec![3; 66]));
    nonces.insert((session.0, MARK), other_nonces.collect());
    let mut bytes = psbt.encode().unwrap();
    let mark = bytes.windows(32).position(|window| window == MARK).unwrap();
    bytes[mark..mark + 32].fill(0);

    let read = crate::psbt::decode::decode_psbt(&bytes);

    let kept = &read.unwrap().inputs[0].musig_public_nonces[&session];
    assert_eq!(kept.values().next(), Some(&first));
}

/// Participants who do not make the key named with them make nothing: the wallet gives no nonce for a key that is not theirs.
#[test]
fn passing_a_key_that_its_participants_do_not_make_gets_no_nonce() {
    let wallet = wallet_of(&[format!("wpkh({}/0)", key_text(1, 1))], 1);
    let own = wallet
        .managers
        .values()
        .next()
        .unwrap()
        .expand_from_cache(0)
        .unwrap();
    let own_key = *own.keys.values().next().unwrap().0.inner();
    let participants = [own_key, key_of_number(5)];
    let nonces = [aggregate_of(&participants), key_of_number(6).serialize()].map(|named| {
        let mut psbt = payment_of(&[pay_to_taproot(&FOREIGN_OUTPUT_KEY)]);
        ask_together(&mut psbt, &participants, &[own_key], 0);
        let input = &mut psbt.inputs[0];
        input.musig_participants.clear();
        let serialized = participants.iter().map(secp256k1::PublicKey::serialize);
        input.musig_participants.insert(named, serialized.collect());
        add_leaves(&mut psbt, &named[1..].try_into().unwrap(), 1);
        fill(&wallet, &mut psbt).unwrap();
        nonce_count(&psbt)
    });
    assert_eq!(nonces, [1, 0]);
}

/// The nonces of the inputs of `psbt`, each once.
fn distinct_nonces(psbt: &Psbt) -> BTreeSet<Vec<u8>> {
    let inputs = psbt.inputs.iter();
    let given = inputs.flat_map(|input| input.musig_public_nonces.values());
    given.flat_map(|nonces| nonces.values().cloned()).collect()
}

/// Two coins of one address have two nonces, and so has a coin named twice when each input signs for itself alone: what is signed is then the
/// same to the last byte.
#[test]
fn passing_two_inputs_never_share_a_nonce() {
    const ALL_FOR_ITSELF: i32 = 0x81;
    let descriptor = format!("tr(musig({},{}))", key_text(1, 1), key_text(2, 1));
    let wallet = wallet_of(&[descriptor], 1);
    let script = first_script(&wallet);
    let mut two_coins = payment_of(&[script.clone(), script]);
    let mut one_coin_twice = two_coins.clone();
    one_coin_twice.inputs[1].previous_output = one_coin_twice.inputs[0].previous_output;
    let mut random = NodeRandom::from_system().unwrap();

    fill(&wallet, &mut two_coins).unwrap();
    let for_itself = PsbtFill {
        sighash_type: Some(ALL_FOR_ITSELF),
        ..SIGNING
    };
    wallet
        .fill_psbt(&mut one_coin_twice, for_itself, &mut random)
        .unwrap();

    assert_eq!(distinct_nonces(&two_coins).len(), 2);
    assert_eq!(distinct_nonces(&one_coin_twice).len(), 2);
}

/// The attack that a nonce must resist: the same payment comes back with another nonce in the name of the other signer.
#[test]
fn passing_a_payment_sent_back_with_another_nonce_gets_no_second_signature() {
    let descriptor = |signer| format!("tr(musig({},{}))", key_text(1, signer), key_text(2, signer));
    let [wallet, other] = [1, 2].map(|signer| wallet_of(&[descriptor(signer)], 1));
    let mut with_own_nonce = payment_of(&[first_script(&wallet)]);
    fill(&wallet, &mut with_own_nonce).unwrap();
    let sent_back = [(), ()].map(|()| {
        let mut sent_back = with_own_nonce.clone();
        fill(&other, &mut sent_back).unwrap();
        let shares = &mut sent_back.inputs[0].musig_partial_signatures;
        shares.clear();
        sent_back
    });
    assert_ne!(sent_back[0], sent_back[1]);

    let shares = sent_back.map(|mut psbt| {
        // The nonce of the other one alone is not enough for it to have signed.
        fill(&wallet, &mut psbt).unwrap();
        share_count(&psbt)
    });

    assert_eq!(shares, [1, 0]);
}

/// Two keys of the wallet in one common key: the nonces of all are put together once for both of them.
#[test]
fn derived_the_nonces_of_all_are_put_together_once() {
    let descriptor = format!("tr(musig({},{}))", key_text(1, 1), key_text(2, 2));
    let wallet = wallet_of(&[descriptor], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);
    fill(&wallet, &mut psbt).unwrap();
    assert_eq!(nonce_count(&psbt), 2);
    let made_before = SESSIONS_MADE.get();

    fill(&wallet, &mut psbt).unwrap();

    assert_eq!(share_count(&psbt), 2);
    assert_eq!(SESSIONS_MADE.get() - made_before, 1);
}

/// A nonce whose secret side is gone: the payment cannot be signed with it, and whoever asks is told why. A payment that only waits for the others is
/// not warned of, nor one that this wallet signed.
#[test]
fn breaking_a_nonce_without_its_secret_side_is_told() {
    let descriptor = |signer| format!("tr(musig({},{}))", key_text(1, signer), key_text(2, signer));
    let [wallet, restarted, other] = [1, 1, 2].map(|signer| wallet_of(&[descriptor(signer)], 1));
    let mut psbt = payment_of(&[first_script(&wallet)]);

    let waits = fill(&wallet, &mut psbt).unwrap();
    fill(&other, &mut psbt).unwrap();
    let after_a_restart = fill(&restarted, &mut psbt.clone()).unwrap();
    let signed = fill(&wallet, &mut psbt.clone()).unwrap();
    let mut signed_once = psbt.clone();
    signed_once.inputs[0].musig_partial_signatures.clear();
    let asked_twice = fill(&wallet, &mut signed_once).unwrap();

    assert_eq!(waits.nonce_trouble, None);
    assert_eq!(after_a_restart.nonce_trouble, Some(NonceTrouble::Unknown));
    assert_eq!(signed.nonce_trouble, None);
    assert_eq!(asked_twice.nonce_trouble, Some(NonceTrouble::Signed));
}

/// A leaf is told to the signers of the key that it asks for.
#[test]
fn passing_the_signers_of_a_leaf_are_told_with_it() {
    let common = format!("musig({},{})", key_text(1, 1), key_text(2, 1));
    let descriptor = format!("tr({POINT_WITHOUT_KEY},pk({common}))");
    let wallet = wallet_of(&[descriptor], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);

    fill(&wallet, &mut psbt).unwrap();

    let signers = [1, 2].map(|byte| x_only(extended_key(byte).to_public().public_key.inner()));
    for signer in signers {
        let (leaves, _origin) = &psbt.inputs[0].taproot_key_paths[&signer];
        assert_eq!(leaves.len(), 1);
    }
}

/// Two leaves, each for a common key of its own: a leaf is told to those who sign it, and to nobody else.
#[test]
fn neutral_the_signers_of_another_leaf_are_not_told_of_this_one() {
    let common = |one, other| format!("musig({},{})", key_text(one, 1), key_text(other, 1));
    let leaves = [common(1, 2), common(3, 4)].map(|common| format!("pk({common})"));
    let descriptor = format!("tr({POINT_WITHOUT_KEY},{{{},{}}})", leaves[0], leaves[1]);
    let wallet = wallet_of(&[descriptor], 1);
    let mut psbt = payment_of(&[first_script(&wallet)]);

    fill(&wallet, &mut psbt).unwrap();

    let told_to = |byte| {
        let signer = x_only(extended_key(byte).to_public().public_key.inner());
        let (leaves_told, _origin) = &psbt.inputs[0].taproot_key_paths[&signer];
        leaves_told.clone()
    };
    assert_eq!([1, 2, 3, 4].map(|signer| told_to(signer).len()), [1; 4]);
    assert_eq!(told_to(1), told_to(2));
    assert_eq!(told_to(3), told_to(4));
    assert_ne!(told_to(1), told_to(3));
}
