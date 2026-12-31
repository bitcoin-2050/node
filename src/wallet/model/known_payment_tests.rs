//! The payment that nodes check their wallets against (BIP174, the role of the updater): what a wallet of three descriptors writes in it, byte for
//! byte. Where it comes from is in the `NOTICE` file at the root.

use bitcoin2050_primitives::Transaction;
use serde_json::Value;

use super::addresses::DescriptorImport;
use super::psbt::{PsbtFill, PsbtSigning};
use super::transaction::{TransactionState, WalletTransaction};
use super::{CreateOptions, InitialContents, Wallet};
use crate::chain::ChainName;
use crate::psbt::Psbt;
use crate::psbt::decode::decode_psbt;
use crate::psbt::sign::Finalizing;
use crate::random::NodeRandom;
use crate::rpc::json::{decode_hex, hex_string};
use crate::script_signing::KeyOrigins;
use crate::wallet::descriptor::parse::{ChecksumRequirement, parse};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::memory::MemoryStore;

/// The positions of each descriptor that the wallet knows, and the next one.
const RANGE: (i32, i32, i32) = (0, 10, 0);

fn known_payment() -> Value {
    let json = include_str!("../../../tests/data/reference/described_payment.json");
    serde_json::from_str(json).unwrap()
}

fn bytes_of(digits: &Value) -> Vec<u8> {
    decode_hex(digits.as_str().unwrap()).unwrap()
}

/// A wallet that knows the transactions and the descriptors of the payment.
fn wallet_of(known: &Value) -> Wallet {
    let create = CreateOptions {
        contents: InitialContents::Blank,
        ..CreateOptions::default()
    };
    let store = Box::new(MemoryStore::new());
    let options = WalletOptions::default();
    let mut wallet = Wallet::create("known", ChainName::Mainnet, store, options, &create).unwrap();
    for digits in known["known"].as_array().unwrap() {
        let transaction = Transaction::decode_exact(&bytes_of(digits)).unwrap();
        let state = TransactionState::Inactive {
            is_abandoned: false,
        };
        let received = WalletTransaction::new(transaction, state, 0);
        wallet.transactions.insert(received.txid, received);
    }
    for text in known["descriptors"].as_array().unwrap() {
        let text = text.as_str().unwrap();
        let mut parsed = parse(text, ChainName::Mainnet, ChecksumRequirement::Optional).unwrap();
        let import = DescriptorImport {
            descriptor: parsed.descriptors.remove(0),
            keys: parsed.keys,
            range: RANGE,
            creation_time: 0,
            label: String::new(),
            is_internal: false,
        };
        wallet.import_descriptor(&import).unwrap();
    }
    wallet
}

/// Fills `payment`, and says whether it is complete then.
fn is_complete_once_filled(wallet: &Wallet, payment: &mut Psbt, signing: PsbtSigning) -> bool {
    let fill = PsbtFill {
        signing,
        sighash_type: None,
        finalizing: Finalizing::Finalize,
        origins: KeyOrigins::Told,
    };
    wallet
        .fill_psbt(payment, fill, &mut NodeRandom::seeded(1))
        .unwrap()
        .is_complete
}

#[test]
fn passing_a_wallet_describes_the_known_payment_to_the_byte() {
    let known = known_payment();
    let wallet = wallet_of(&known);
    let mut payment = decode_psbt(&bytes_of(&known["before"])).unwrap();

    let is_complete = is_complete_once_filled(&wallet, &mut payment, PsbtSigning::DescribeOnly);

    assert!(!is_complete);
    let written = payment.encode().unwrap();
    assert_eq!(hex_string(&written), known["after"].as_str().unwrap());
}

/// The same wallet has every key: it signs what it described.
#[test]
fn inverse_the_wallet_that_describes_the_known_payment_signs_it_too() {
    let known = known_payment();
    let wallet = wallet_of(&known);
    let mut payment = decode_psbt(&bytes_of(&known["after"])).unwrap();

    assert!(is_complete_once_filled(
        &wallet,
        &mut payment,
        PsbtSigning::Sign
    ));
}
