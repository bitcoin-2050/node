//! A private key that a fault of the memory changed since its public one was computed: what it signs is given to nobody.

use bitcoin2050_script::sighash::{SpentOutput, TransactionDigests};

use crate::script_signing::data::SignatureData;
use crate::script_signing::produce::{Creator, SignatureSource, produce_signature};
use crate::script_signing::taproot::TaprootSigning;
use crate::script_signing::{KeyPair, Keystore};
use crate::wallet::descriptor::taproot::build_output;
use crate::wallet::keys::PrivateKey;
use crate::wallet::model::test_support::{foreign_script, payment};
use crate::wallet::script::{multi_a, pay_to_taproot, pay_to_witness_public_key_hash};

const SECRET: [u8; 32] = [7; 32];
const COIN_SATS: u64 = 50_000;

fn key() -> PrivateKey {
    PrivateKey::from_bytes(&SECRET, true).unwrap()
}

fn x_only() -> [u8; 32] {
    key().public_key().x_only()
}

/// The key, one bit of which is another since its public key was computed when `is_damaged`.
fn keystore(is_damaged: bool) -> Keystore {
    let mut secret = SECRET;
    secret[20] ^= u8::from(is_damaged);
    let private = PrivateKey::from_bytes(&secret, true).unwrap();
    let public = key().public_key();
    let mut keystore = Keystore::default();
    keystore
        .keys
        .insert(public.key_id().0, KeyPair { private, public });
    keystore
}

/// What is known of a coin locked by `script_pubkey` once `keystore` has signed for it.
fn signed_with(keystore: &Keystore, script_pubkey: Vec<u8>) -> SignatureData {
    let coin = [SpentOutput {
        amount_sats: COIN_SATS,
        script_pubkey,
    }];
    let transaction = payment(&[], &[(foreign_script(), 49_000)]);
    let digests = TransactionDigests::new(&transaction, &coin).unwrap();
    let creator = Creator {
        digests: &digests,
        input_index: 0,
        hash_type: 0,
        keystore,
        taproot: TaprootSigning::Signed { auxiliary: [9; 32] },
        source: SignatureSource::PrivateKeys,
    };
    let mut data = SignatureData::default();
    produce_signature(&creator, &coin[0].script_pubkey, &mut data);
    data
}

/// The signatures by the key itself of a taproot coin whose internal key it is.
fn signature_by_internal_key(is_damaged: bool) -> usize {
    let output = build_output(&x_only(), &[]).unwrap();
    let script_pubkey = pay_to_taproot(&output.output_key);
    let mut keystore = keystore(is_damaged);
    keystore.taproot_outputs.insert(output.output_key, output);
    key_signature_count(&signed_with(&keystore, script_pubkey))
}

/// The signatures in a leaf of a coin whose internal key is somebody else's.
fn signatures_in_a_leaf(is_damaged: bool) -> usize {
    let other = PrivateKey::from_bytes(&[8; 32], true).unwrap();
    let leaf = multi_a(1, &[x_only()]);
    let output = build_output(&other.public_key().x_only(), &[(0, leaf)]).unwrap();
    let script_pubkey = pay_to_taproot(&output.output_key);
    let mut keystore = keystore(is_damaged);
    keystore.taproot_outputs.insert(output.output_key, output);
    let data = signed_with(&keystore, script_pubkey);
    data.taproot.script_signatures.len()
}

fn key_signature_count(data: &SignatureData) -> usize {
    usize::from(!data.taproot.key_signature.is_empty())
}

/// The signatures made for a coin of each kind: by the hash of the key, by the output key itself, by the internal key, in a leaf.
fn signature_counts(is_damaged: bool) -> [usize; 4] {
    let by_hash = pay_to_witness_public_key_hash(&key().public_key().key_id().0);
    let by_hash = signed_with(&keystore(is_damaged), by_hash);
    let by_output_key = signed_with(&keystore(is_damaged), pay_to_taproot(&x_only()));
    [
        by_hash.signatures.len(),
        key_signature_count(&by_output_key),
        signature_by_internal_key(is_damaged),
        signatures_in_a_leaf(is_damaged),
    ]
}

#[test]
fn passing_a_key_that_is_whole_signs_for_each_kind_of_coin() {
    assert_eq!(signature_counts(false), [1; 4]);
}

/// A signature made while a key is damaged may tell something of it: nobody gets it.
#[test]
fn breaking_what_a_damaged_key_signs_is_given_to_nobody() {
    assert_eq!(signature_counts(true), [0; 4]);
}
