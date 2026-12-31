//! Every known descriptor signs, at each of its positions, what the rules of the network then accept; or does not, when something lacks.

#[path = "wrong_key_tests.rs"]
mod wrong_key_tests;

use std::sync::Arc;

use bitcoin2050_primitives::{Transaction, Witness};
use bitcoin2050_script::SpentOutput;
use bitcoin2050_script::sighash::TransactionDigests;
use serde_json::Value;

use super::data::{SignatureData, data_from_transaction};
use super::musig_shares::SecretNonces;
use super::produce::{Creator, SignatureSource, produce_signature};
use super::taproot::TaprootSigning;
use super::{KeyOrigins, Keystore};
use crate::chain::ChainName;
use crate::psbt::Preimages;
use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
use crate::wallet::descriptor::{Descriptor, SigningKeys};
use crate::wallet::model::test_support::{foreign_script, payment};

/// The descriptors whose keys are all there, those of several paths counted once for each path.
const SIGNED_DESCRIPTORS: usize = 101;
/// The nonces, the partial signatures, and what they make.
const ROUNDS_OF_MUSIG: usize = 3;
const FINAL_SEQUENCE: u64 = 0xffff_ffff;

fn has_flag(row: &Value, name: &str) -> bool {
    let flags = row["flags"].as_array().unwrap();
    // One list for the descriptor, or one for each of its paths.
    let of_each_path = flags.iter().filter_map(Value::as_array).flatten();
    flags.iter().chain(of_each_path).any(|flag| flag == name)
}

fn bytes_of(hex: &Value) -> Vec<u8> {
    crate::tools::tx_tool::script::strict_hex(hex.as_str().unwrap()).unwrap()
}

/// The secrets of a row, each of them under its hash whatever the hash is.
fn preimages_of(row: &Value) -> Preimages {
    let pairs = row["preimages"].as_array().into_iter().flatten();
    let known: std::collections::BTreeMap<_, _> = pairs
        .map(|pair| (bytes_of(&pair[0]), bytes_of(&pair[1])))
        .collect();
    Preimages {
        ripemd160: known.clone(),
        sha256: known.clone(),
        hash160: known.clone(),
        hash256: known,
    }
}

/// The spending of a coin of a row: without a value, as the table has it.
struct Spend<'row> {
    row: &'row Value,
    transaction: Transaction,
    keystore: Keystore,
}

impl<'row> Spend<'row> {
    fn new(row: &'row Value, keystore: Keystore) -> Spend<'row> {
        let mut transaction = payment(&[], &[(foreign_script(), 0)]);
        transaction.version = 2;
        transaction.lock_time = u32::try_from(row["lock_time"].as_u64().unwrap_or(0)).unwrap();
        let sequence = row["sequence"].as_u64().unwrap_or(FINAL_SEQUENCE);
        transaction.inputs[0].sequence = u32::try_from(sequence).unwrap();
        Spend {
            row,
            transaction,
            keystore,
        }
    }

    /// Whether the coin of `script` is spent, for the rules of the network, once it was signed `round_count` times.
    fn is_signed_after(&self, round_count: usize, script: &[u8]) -> bool {
        let coin = [SpentOutput {
            amount_sats: 0,
            script_pubkey: script.to_vec(),
        }];
        let digests = TransactionDigests::new(&self.transaction, &coin).unwrap();
        let mut data = SignatureData {
            preimages: preimages_of(self.row),
            ..SignatureData::default()
        };
        for round in 1..=round_count {
            let randomness = u8::try_from(round).unwrap();
            let creator = Creator {
                digests: &digests,
                input_index: 0,
                hash_type: 0,
                keystore: &self.keystore,
                taproot: TaprootSigning::Signed {
                    auxiliary: [randomness; 32],
                },
                source: SignatureSource::PrivateKeys,
            };
            produce_signature(&creator, script, &mut data);
        }
        let mut signed = self.transaction.clone();
        signed.inputs[0].script_sig = data.script_sig;
        signed.inputs[0].witness = Witness::from_items(&data.witness);
        let signed_digests = TransactionDigests::new(&signed, &coin).unwrap();
        data_from_transaction(&signed_digests, 0, script).is_complete
    }
}

/// How a coin of a descriptor is spent by whoever has all its private keys.
#[derive(Debug, PartialEq, Eq)]
enum Signed {
    AtOnce,
    /// The keys that several make together give their nonces, then their partial signatures.
    InRounds,
    Never,
}

fn expected_of(row: &Value, descriptor_text: &str) -> Signed {
    let asks_for_a_secret = ["160(", "256("]
        .iter()
        .any(|hash| descriptor_text.contains(hash));
    let lacks_a_secret = asks_for_a_secret && preimages_of(row).sha256.is_empty();
    // A PSBT has room for one nonce of each key: a key that is there twice cannot give two of them (BIP373).
    let has_a_signer_twice = has_flag(row, "MUSIG") && has_flag(row, "UNIQUE_XPUBS");
    if has_flag(row, "SIGNABLE_FAILS") || lacks_a_secret || has_a_signer_twice {
        return Signed::Never;
    }
    // The other keys of a mixed descriptor sign alone.
    if has_flag(row, "MUSIG") && !has_flag(row, "MIXED_MUSIG") {
        return Signed::InRounds;
    }
    Signed::AtOnce
}

/// The keys of `descriptor` at `position`, those that several make included.
fn keystore_at(
    descriptor: &Descriptor,
    position: u32,
    keys: &SigningKeys,
) -> (Keystore, Vec<Vec<u8>>) {
    let (output, _cache) = descriptor.expand(position, Some(keys), None).unwrap();
    let mut keystore = Keystore::default();
    keystore.add_expanded(&output, KeyOrigins::Told);
    let private_keys = descriptor.private_keys_at(position, keys).unwrap();
    for (_key_id, key) in private_keys.iter() {
        keystore.add_bare_key(key.clone());
    }
    keystore.sign_together_with(&Arc::new(SecretNonces::default()).of_a_payment());
    (keystore, output.script_pubkeys)
}

fn check_signatures(row: &Value, keys: &SigningKeys, descriptor: &Descriptor) {
    let text = descriptor.to_string_public(ChainName::Mainnet);
    let expected = expected_of(row, &text);
    let position_count = if descriptor.is_range() { 3 } else { 1 };
    for position in 0..position_count {
        let (keystore, scripts) = keystore_at(descriptor, position, keys);
        let spend = Spend::new(row, keystore);
        for script in &scripts {
            let signed = if spend.is_signed_after(1, script) {
                Signed::AtOnce
            } else if spend.is_signed_after(ROUNDS_OF_MUSIG, script) {
                Signed::InRounds
            } else {
                Signed::Never
            };
            assert_eq!(signed, expected, "{position} {text}");
        }
    }
}

#[test]
fn passing_every_known_descriptor_signs_what_the_network_accepts() {
    let known = include_str!("../../tests/data/reference/descriptors.json");
    let known: Value = serde_json::from_str(known).unwrap();
    let mut signed = 0;
    for part in ["valid", "of several paths"] {
        for row in known[part].as_array().unwrap() {
            if has_flag(row, "MISSING_PRIVKEYS") && !has_flag(row, "SIGNABLE") {
                continue;
            }
            let private = row["private"].as_str().unwrap();
            let parsed = parse(private, ChainName::Mainnet, ChecksumRequirement::Optional).unwrap();
            for descriptor in &parsed.descriptors {
                check_signatures(row, &parsed.keys, descriptor);
                signed += 1;
            }
        }
    }
    assert_eq!(signed, SIGNED_DESCRIPTORS);
}
