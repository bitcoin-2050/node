//! A payment tells of a key that many signers make together, one of them this wallet, and asks for it in many leaves. What it costs is counted,
//! not timed.

use std::collections::BTreeSet;

use bitcoin2050_primitives::{Hash256, OutPoint, SerializedAmount, TransactionOutput, Txid};
use secp256k1::PublicKey;
use secp256k1::musig::KeyAggCache;

use super::Wallet;
use super::psbt::{PsbtFill, PsbtFillError, PsbtSigning};
use super::test_support::{foreign_script, payment, test_wallet};
use crate::psbt::sign::{Finalizing, PsbtSignError};
use crate::psbt::{ControlBlock, Psbt, PsbtVersion};
use crate::random::NodeRandom;
use crate::script_signing::{KeyOrigins, PARTICIPANTS_LOOKED_FOR};
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::wallet::keys::PrivateKey;
use crate::wallet::keys::path::KeyPath;
use crate::wallet::script::{OP_CHECKSIG, pay_to_taproot, push_data};

const OP_CHECKSIGVERIFY: u8 = 0xad;

fn key_of_nobody(number: u32) -> PublicKey {
    let mut secret = [0x42; 32];
    secret[..4].copy_from_slice(&number.to_be_bytes());
    let key = PrivateKey::from_bytes(&secret, true).unwrap();
    *key.public_key().inner()
}

fn x_only(key: &PublicKey) -> [u8; 32] {
    key.x_only_public_key().0.to_byte_array()
}

/// A key that `wallet` signs with.
fn own_key(wallet: &Wallet) -> PublicKey {
    let manager = wallet.managers().values().next().unwrap();
    let output = manager.expand_from_cache(0).unwrap();
    *output.keys.values().next().unwrap().0.inner()
}

/// A payment that `wallet` and `other_signers` more would make together, whose key `leaf_count` leaves ask for.
fn payment_together(wallet: &Wallet, other_signers: u32, leaf_count: u32) -> Psbt {
    let coin = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
        output_index: 0,
    };
    let transaction = payment(&[coin], &[(foreign_script(), 1_000)]);
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    let output_key = x_only(&key_of_nobody(0));
    let input = &mut psbt.inputs[0];
    input.witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: pay_to_taproot(&output_key).into(),
    });

    let own_key = own_key(wallet);
    let mut participants: Vec<PublicKey> = (1..=other_signers).map(key_of_nobody).collect();
    participants.push(own_key);
    let references: Vec<&PublicKey> = participants.iter().collect();
    let common_key = KeyAggCache::new(&references).agg_pk_full();
    let told = participants.iter().map(PublicKey::serialize).collect();
    input
        .musig_participants
        .insert(common_key.serialize(), told);
    let origin = KeyOrigin {
        fingerprint: [0; 4],
        path: KeyPath::default(),
    };
    let named = (BTreeSet::new(), origin);
    input.taproot_key_paths.insert(x_only(&own_key), named);

    for number in 0..leaf_count {
        let mut leaf = Vec::new();
        push_data(&mut leaf, &x_only(&key_of_nobody(number)));
        leaf.push(OP_CHECKSIGVERIFY);
        push_data(&mut leaf, &x_only(&common_key));
        leaf.push(OP_CHECKSIG);
        let beside = leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf);
        let block = [&[TAPSCRIPT_LEAF_VERSION][..], &output_key, &beside].concat();
        let blocks = BTreeSet::from([ControlBlock(block)]);
        let leaves = &mut input.taproot_leaf_scripts;
        leaves.insert((leaf, TAPSCRIPT_LEAF_VERSION), blocks);
    }
    psbt
}

/// What `wallet` says of `psbt`, and how many participants it looked for.
fn filled(wallet: &Wallet, psbt: &mut Psbt) -> (Result<bool, PsbtSignError>, usize) {
    let fill = PsbtFill {
        signing: PsbtSigning::Sign,
        sighash_type: None,
        finalizing: Finalizing::KeepParts,
        origins: KeyOrigins::Told,
    };
    let mut random = NodeRandom::seeded(1);
    let looked_for_before = PARTICIPANTS_LOOKED_FOR.get();
    let filled = wallet.fill_psbt(psbt, fill, &mut random);
    let outcome = filled.map(|filled| filled.is_complete);
    let outcome = outcome.map_err(|error| match error {
        PsbtFillError::Psbt(refusal) => refusal,
        PsbtFillError::Wallet(damage) => panic!("{damage}"),
    });
    (outcome, PARTICIPANTS_LOOKED_FOR.get() - looked_for_before)
}

/// One nonce for each leaf, and each participant looked at once.
#[test]
fn passing_a_payment_of_twenty_signers_gets_a_nonce_for_each_leaf() {
    let wallet = test_wallet();
    let mut psbt = payment_together(&wallet, 19, 30);

    let (outcome, looked_for) = filled(&wallet, &mut psbt);

    assert_eq!(outcome, Ok(false));
    assert_eq!(psbt.inputs[0].musig_public_nonces.len(), 30);
    assert_eq!(looked_for, 20);
}

/// Two thousand leaves of two thousand signers: refused once they have cost what a payment may, and nobody was looked for at each leaf.
#[test]
fn breaking_many_leaves_of_a_key_of_many_signers_are_refused_as_too_much_work() {
    let wallet = test_wallet();
    let mut psbt = payment_together(&wallet, 1_999, 2_000);

    let (outcome, looked_for) = filled(&wallet, &mut psbt);

    assert_eq!(outcome, Err(PsbtSignError::TooMuchWork));
    assert_eq!(looked_for, 2_000);
}
