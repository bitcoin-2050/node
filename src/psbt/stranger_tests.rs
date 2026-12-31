//! PSBTs of a stranger: their scripts, their keys and their signatures are all what the stranger wants, and nothing has verified them yet. What they
//! cost is counted, not timed.

use std::cell::Cell;
use std::thread::LocalKey;

use bitcoin2050_primitives::{Hash256, OutPoint, Txid};
use secp256k1::musig::KeyAggCache;

use super::previous::MAX_PSBT_BYTES;
use super::sign::PsbtSignError;
use super::*;
use crate::random::NodeRandom;
use crate::rpc::methods;
use crate::script_signing::data::KEYS_HASHED;
use crate::script_signing::musig::AGGREGATE_KEYS_MADE;
use crate::script_signing::taproot::LEAVES_LOOKED_INTO;
use crate::tools::tx_tool::miniscript::STACKS_COMPARED;
use crate::wallet::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::wallet::hashes::hash160;
use crate::wallet::keys::extended::{CHILDREN_DERIVED, ExtendedPublicKey};
use crate::wallet::keys::path::{ChildNumber, KeyPath};
use crate::wallet::keys::{PrivateKey, PublicKey};
use crate::wallet::rpc::psbt::WALLET_PROCESS_PSBT;
use crate::wallet::script::{
    OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, pay_to_taproot, push_data,
    push_number,
};

const OP_SWAP: u8 = 0x7c;
const OP_ADD: u8 = 0x93;
const OP_CHECKSIGVERIFY: u8 = 0xad;
/// A key on the curve.
const OUTPUT_KEY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

/// A payment of one taproot coin, which `leaf` may spend.
fn payment_with(leaf: &[u8]) -> Psbt {
    payment_with_leaves(&[leaf.to_vec()])
}

/// A payment of one taproot coin, which each of `leaves` may spend.
fn payment_with_leaves(leaves: &[Vec<u8>]) -> Psbt {
    let transaction = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(90_000),
            script_pubkey: pay_to_taproot(&OUTPUT_KEY).into(),
        }],
        lock_time: 0,
    };
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    let input = &mut psbt.inputs[0];
    input.witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: pay_to_taproot(&OUTPUT_KEY).into(),
    });
    for leaf in leaves {
        // Each at a place of its own in the tree.
        let sibling = leaf_hash(TAPSCRIPT_LEAF_VERSION, leaf);
        let control_block = [&[TAPSCRIPT_LEAF_VERSION][..], &OUTPUT_KEY, &sibling].concat();
        input
            .taproot_leaf_scripts
            .entry((leaf.clone(), TAPSCRIPT_LEAF_VERSION))
            .or_default()
            .insert(ControlBlock(control_block));
    }
    psbt
}

fn invented_key(number: u16) -> [u8; 32] {
    let mut key = [1; 32];
    key[..2].copy_from_slice(&number.to_le_bytes());
    key
}

/// Finalizes `psbt`, which stays as it was, and gives how much `counter` grew.
fn work_to_leave_as_it_was(psbt: &Psbt, counter: &'static LocalKey<Cell<usize>>) -> usize {
    let mut finalized = psbt.clone();
    let counted_before = counter.with(Cell::get);

    let is_complete = finalized.finalize(&mut NodeRandom::from_system().unwrap());

    assert!(!is_complete.unwrap());
    assert_eq!(&finalized, psbt);
    counter.with(Cell::get) - counted_before
}

/// A leaf of thousands of keys, each one signed, is more than any witness holds.
#[test]
fn breaking_a_leaf_of_more_keys_than_a_witness_holds_costs_little() {
    const KEY_COUNT: u16 = 9_000;
    let mut leaf = Vec::new();
    for number in 0..KEY_COUNT {
        let is_first = number == 0;
        leaf.extend_from_slice(if is_first { &[] } else { &[OP_SWAP] });
        push_data(&mut leaf, &invented_key(number));
        leaf.push(OP_CHECKSIG);
        leaf.extend_from_slice(if is_first { &[] } else { &[OP_ADD] });
    }
    push_number(&mut leaf, i64::from(KEY_COUNT / 2));
    leaf.push(OP_EQUAL);
    let mut psbt = payment_with(&leaf);
    let hash = leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf);
    for number in 0..KEY_COUNT {
        let place = (invented_key(number), hash);
        let signatures = &mut psbt.inputs[0].taproot_script_signatures;
        signatures.insert(place, vec![7; 64]);
    }

    let compared = work_to_leave_as_it_was(&psbt, &STACKS_COMPARED);

    assert!((1..=600_000).contains(&compared), "{compared}");
}

/// A leaf may ask for thousands of keys by their hashes, and the PSBT name as many: each one is hashed once, not once for each question.
#[test]
fn breaking_a_leaf_of_thousands_of_key_hashes_costs_one_hash_for_each_key_named() {
    const KEY_COUNT: u16 = 8_000;
    let mut leaf = Vec::new();
    for number in 1..KEY_COUNT {
        leaf.extend_from_slice(&[OP_DUP, OP_HASH160]);
        push_data(&mut leaf, &hash160(&invented_key(number)));
        leaf.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIGVERIFY]);
    }
    push_data(&mut leaf, &invented_key(0));
    leaf.push(OP_CHECKSIG);
    let mut psbt = payment_with(&leaf);
    let origin = KeyOrigin {
        fingerprint: [0; 4],
        path: KeyPath::default(),
    };
    for number in 0..KEY_COUNT {
        let named = &mut psbt.inputs[0].taproot_key_paths;
        named.insert(invented_key(number), (BTreeSet::new(), origin.clone()));
    }

    let hashed = work_to_leave_as_it_was(&psbt, &KEYS_HASHED);

    assert_eq!(hashed, usize::from(KEY_COUNT));
}

/// A PSBT may name thousands of common keys, and its leaf ask for thousands of keys: a common key that nobody signed for is not made at all, let
/// alone for each key of the leaf.
#[test]
fn breaking_thousands_of_common_keys_that_nobody_signed_for_cost_nothing() {
    const KEY_COUNT: u16 = 2_000;
    let mut leaf = Vec::new();
    let mut participants = MusigParticipants::new();
    for number in 1..KEY_COUNT {
        let key = invented_key(number);
        push_data(&mut leaf, &key);
        leaf.push(OP_CHECKSIGVERIFY);
        let compressed = |prefix: u8| -> [u8; 33] {
            let form = [&[prefix][..], &key].concat();
            form.try_into().unwrap()
        };
        participants.insert(compressed(2), vec![compressed(3); 3]);
    }
    push_data(&mut leaf, &invented_key(0));
    leaf.push(OP_CHECKSIG);
    let mut psbt = payment_with(&leaf);
    psbt.inputs[0].musig_participants = participants;

    let made = work_to_leave_as_it_was(&psbt, &AGGREGATE_KEYS_MADE);

    assert_eq!(made, 0);
}

/// A key that `signer_count` signers make together, the two of them by turns, then the one derived from it by `steps`.
struct CommonKey {
    participants: Vec<[u8; 33]>,
    key: [u8; 33],
    origin: KeyOrigin,
    derived: PublicKey,
}

impl CommonKey {
    fn made_by(signer_count: usize, steps: &[ChildNumber]) -> CommonKey {
        let keys = [1, 2].map(|byte| PrivateKey::from_bytes(&[byte; 32], true).unwrap());
        let keys = keys.map(|key| *key.public_key().inner());
        let signers: Vec<&secp256k1::PublicKey> = keys.iter().cycle().take(signer_count).collect();
        let common = KeyAggCache::new(&signers).agg_pk_full();
        let extended = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common));
        let key = common.serialize();
        CommonKey {
            participants: signers.iter().map(|signer| signer.serialize()).collect(),
            key,
            origin: KeyOrigin {
                fingerprint: hash160(&key)[..4].try_into().unwrap(),
                path: KeyPath::from_steps(steps.to_vec()),
            },
            derived: extended.derive_path(steps).unwrap().public_key,
        }
    }

    /// A payment whose leaf asks `times` for the derived key: each signer gave a nonce and a share, neither of them any good.
    fn payment(&self, times: usize) -> Psbt {
        let mut leaf = Vec::new();
        for _ in 0..times {
            push_data(&mut leaf, &self.derived.x_only());
            leaf.push(OP_CHECKSIGVERIFY);
        }
        push_data(&mut leaf, &invented_key(0));
        leaf.push(OP_CHECKSIG);
        let mut psbt = payment_with(&leaf);
        let input = &mut psbt.inputs[0];
        let participants = self.participants.clone();
        input.musig_participants.insert(self.key, participants);
        let named = (BTreeSet::new(), self.origin.clone());
        let key_paths = &mut input.taproot_key_paths;
        key_paths.insert(self.derived.x_only(), named);
        let session = (
            self.derived.to_bytes().try_into().unwrap(),
            leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf),
        );
        let nonces = input.musig_public_nonces.entry(session).or_default();
        let shares = input.musig_partial_signatures.entry(session).or_default();
        for participant in &self.participants {
            nonces.insert(*participant, vec![0; 66]);
            shares.insert(*participant, [0xff; 32]);
        }
        psbt
    }
}

/// One signer named ten thousand times and another who gives nothing: a thousand leaves that ask for their key go through the list a few times, then
/// the payment is refused.
#[test]
fn breaking_leaves_whose_long_list_of_signers_lacks_one_are_refused_as_too_much_work() {
    let [first, last] = [1, 2].map(|number| {
        let mut key = [0x02; 33];
        key[1..].copy_from_slice(&invented_key(number));
        key
    });
    let mut asked = [0x02; 33];
    asked[1..].copy_from_slice(&OUTPUT_KEY);
    let leaves = (0..1_000).map(|number| {
        let mut leaf = Vec::new();
        push_data(&mut leaf, &invented_key(number));
        leaf.push(OP_CHECKSIGVERIFY);
        push_data(&mut leaf, &OUTPUT_KEY);
        leaf.push(OP_CHECKSIG);
        leaf
    });
    let leaves: Vec<Vec<u8>> = leaves.collect();
    let mut psbt = payment_with_leaves(&leaves);
    let input = &mut psbt.inputs[0];
    let mut signers = vec![first; 10_000];
    signers.push(last);
    input.musig_participants.insert(asked, signers);
    for leaf in &leaves {
        let session = (asked, leaf_hash(TAPSCRIPT_LEAF_VERSION, leaf));
        input
            .musig_public_nonces
            .insert(session, [(first, vec![0; 66])].into());
        input
            .musig_partial_signatures
            .insert(session, [(first, [1; 32])].into());
    }

    let refused = psbt.finalize(&mut NodeRandom::from_system().unwrap());

    assert_eq!(refused, Err(PsbtSignError::TooMuchWork));
}

/// A leaf may ask for the same key again and again: a key without a signature is asked once in each leaf.
#[test]
fn breaking_a_key_that_a_leaf_asks_for_a_thousand_times_is_looked_for_once() {
    let steps = [ChildNumber::normal(4), ChildNumber::normal(5)];
    let psbt = CommonKey::made_by(2, &steps).payment(1_000);

    let steps_derived = work_to_leave_as_it_was(&psbt, &CHILDREN_DERIVED);

    assert_eq!(steps_derived, steps.len());
}

/// The same signers may be named over and over: a key of thirty thousand is refused before it is made.
#[test]
fn breaking_a_common_key_of_too_many_signers_is_refused_before_it_is_made() {
    let psbt = CommonKey::made_by(30_000, &[ChildNumber::normal(4)]).payment(1);
    let made_before = AGGREGATE_KEYS_MADE.with(Cell::get);

    let refused = psbt
        .clone()
        .finalize(&mut NodeRandom::from_system().unwrap());

    assert_eq!(refused, Err(PsbtSignError::TooMuchWork));
    assert_eq!(AGGREGATE_KEYS_MADE.with(Cell::get), made_before);
}

/// `thresh(threshold, l:1, s:l:1, …)`: a thousand children that take a 0 or a 1 each.
fn widest_leaf(threshold: i64) -> Vec<u8> {
    const CHOICE: [u8; 5] = [0x63, 0x00, 0x67, 0x51, 0x68];
    let mut leaf = CHOICE.to_vec();
    for _ in 1..1_000 {
        leaf.push(OP_SWAP);
        leaf.extend_from_slice(&CHOICE);
        leaf.push(OP_ADD);
    }
    push_number(&mut leaf, threshold);
    leaf.push(OP_EQUAL);
    leaf
}

/// Fifty of the widest leaves are looked into, a quarter of what is allowed; of four hundred, no more is looked into once the work allowed is done,
/// and whoever asked is told why.
#[test]
fn breaking_hundreds_of_the_widest_leaves_are_refused_as_too_much_work() {
    let mut random = NodeRandom::from_system().unwrap();
    let leaves: Vec<Vec<u8>> = (17..417).map(widest_leaf).collect();
    let fifty = payment_with_leaves(&leaves[..50]);
    assert_eq!(fifty.clone().finalize(&mut random), Ok(false));

    let all = payment_with_leaves(&leaves);
    let compared_before = STACKS_COMPARED.with(Cell::get);
    let looked_into_before = LEAVES_LOOKED_INTO.with(Cell::get);
    let refused = all.clone().finalize(&mut random);

    let compared = STACKS_COMPARED.with(Cell::get) - compared_before;
    assert_eq!(refused, Err(PsbtSignError::TooMuchWork));
    assert!((99_000_000..=100_000_000).contains(&compared), "{compared}");
    let looked_into = LEAVES_LOOKED_INTO.with(Cell::get) - looked_into_before;
    assert!((199..=201).contains(&looked_into), "{looked_into}");
    let analysis = all.analyze(20, &mut random).unwrap_err();
    assert_eq!(
        analysis.0,
        "PSBT is not valid. Its inputs ask for more work than any payment does"
    );
}

/// The inputs of one payment share the work: many small ones cost no more than a large one.
#[test]
fn derived_the_inputs_of_a_payment_share_the_work_allowed() {
    let mut payment = payment_with_leaves(&(17..67).map(widest_leaf).collect::<Vec<_>>());
    let input = payment.inputs[0].clone();
    for place in 1..5 {
        let mut another = input.clone();
        another.previous_output.output_index = place;
        payment.inputs.push(another);
    }

    let refused = payment.finalize(&mut NodeRandom::from_system().unwrap());

    assert_eq!(refused, Err(PsbtSignError::TooMuchWork));
}

/// The help of each command that looks into a PSBT tells what is too much for it.
#[test]
fn derived_the_help_tells_what_is_refused_of_a_psbt() {
    let longest = MAX_PSBT_BYTES.to_string();
    let updating = methods::psbt_descriptors::METHODS.iter();
    for method in updating.chain([&WALLET_PROCESS_PSBT]) {
        let is_told = method
            .summary
            .contains("more work than any payment does is refused")
            && method.summary.contains(&longest);
        assert!(is_told, "{}: {}", method.name, method.summary);
    }
    for (method_name, sentence) in [
        ("finalizepsbt", "more work than any payment does is refused"),
        (
            "analyzepsbt",
            "more work than any payment does is not valid",
        ),
    ] {
        let made = methods::psbt::METHODS
            .iter()
            .chain(methods::psbt_making::METHODS);
        let method = made.into_iter().find(|method| method.name == method_name);
        assert!(method.unwrap().summary.contains(sentence), "{method_name}");
    }
}
