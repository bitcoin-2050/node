//! A payment of a stranger names keys that the wallet has never seen. What it costs is counted, not timed.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};

use super::addresses::DescriptorImport;
use super::psbt::{PsbtFill, PsbtSigning};
use super::test_support::{foreign_script, payment};
use super::{CreateOptions, InitialContents, Wallet};
use crate::chain::ChainName;
use crate::psbt::sign::Finalizing;
use crate::psbt::{Psbt, PsbtVersion};
use crate::random::NodeRandom;
use crate::script_signing::KeyOrigins;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::extended::{CHILDREN_DERIVED, ExtendedPrivateKey};
use crate::wallet::keys::path::KeyPath;
use crate::wallet::options::WalletOptions;
use crate::wallet::script::pay_to_taproot;
use crate::wallet::storage::memory::MemoryStore;

const POSITION_COUNT: i32 = 1_000;

fn key_text(byte: u8) -> String {
    let key = ExtendedPrivateKey::from_seed(&[byte; 16]).unwrap();
    key.encode(ChainName::Regtest).into_string()
}

/// A wallet with two keys at each of its positions.
fn wallet_of_two_keys() -> Wallet {
    let create = CreateOptions {
        contents: InitialContents::Blank,
        ..CreateOptions::default()
    };
    let store = Box::new(MemoryStore::new());
    let options = WalletOptions::default();
    let mut wallet = Wallet::create("named", ChainName::Regtest, store, options, &create).unwrap();
    let text = format!("tr({}/0/*,pk({}/0/*))", key_text(1), key_text(2));
    let mut parsed = parse(&text, ChainName::Regtest, ChecksumRequirement::Optional).unwrap();
    let import = DescriptorImport {
        descriptor: parsed.descriptors.remove(0),
        keys: parsed.keys,
        range: (0, POSITION_COUNT, 0),
        creation_time: 0,
        label: String::new(),
        is_internal: false,
    };
    wallet.import_descriptor(&import).unwrap();
    wallet
}

fn key_of_nobody(number: u32) -> [u8; 32] {
    let mut secret = [0x42; 32];
    secret[..4].copy_from_slice(&number.to_be_bytes());
    let key = PrivateKey::from_bytes(&secret, true).unwrap();
    key.public_key().x_only()
}

/// The payment of a coin of nobody that names `keys`.
fn payment_naming(keys: &[[u8; 32]]) -> Psbt {
    let coin = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
        output_index: 0,
    };
    let transaction = payment(&[coin], &[(foreign_script(), 1_000)]);
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    let input = &mut psbt.inputs[0];
    input.witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: pay_to_taproot(&key_of_nobody(0)).into(),
    });
    for key in keys {
        let origin = KeyOrigin {
            fingerprint: [0; 4],
            path: KeyPath::default(),
        };
        let named = (BTreeSet::new(), origin);
        input.taproot_key_paths.insert(*key, named);
    }
    psbt
}

/// How many keys `wallet` derives to take its part in a payment that names `keys`.
fn derived_for(wallet: &Wallet, keys: &[[u8; 32]]) -> usize {
    let mut psbt = payment_naming(keys);
    let fill = PsbtFill {
        signing: PsbtSigning::Sign,
        sighash_type: None,
        finalizing: Finalizing::KeepParts,
        origins: KeyOrigins::Told,
    };
    let mut random = NodeRandom::seeded(1);
    let derived_before = CHILDREN_DERIVED.get();
    wallet.fill_psbt(&mut psbt, fill, &mut random).unwrap();
    CHILDREN_DERIVED.get() - derived_before
}

/// Keys that nobody here has cost no derivation, however many positions the wallet has.
#[test]
fn breaking_keys_of_nobody_are_looked_for_without_a_derivation() {
    let wallet = wallet_of_two_keys();
    let keys: Vec<[u8; 32]> = (1..=20).map(key_of_nobody).collect();

    assert_eq!(derived_for(&wallet, &keys), 0);
}

/// The two keys of one position, both named: the position is derived once.
#[test]
fn derived_two_keys_of_a_position_cost_no_more_than_one() {
    let wallet = wallet_of_two_keys();
    let manager = wallet.managers().values().next().unwrap();
    let output = manager.expand_from_cache(700).unwrap();
    let keys: BTreeSet<[u8; 32]> = output.keys.values().map(|(key, _)| key.x_only()).collect();
    let keys: Vec<[u8; 32]> = keys.into_iter().collect();
    assert_eq!(keys.len(), 2);

    let for_one = derived_for(&wallet, &keys[..1]);

    assert!(for_one > 0);
    assert_eq!(derived_for(&wallet, &keys), for_one);
}
