//! Payments of many coins of one large transaction. A signer wants to see what each coin is worth: it is written with the transaction that made it,
//! again for each input, unless every coin is of taproot, whose signatures cover the amounts.

use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

use super::Wallet;
use super::musig_payment_tests::{SIGNING, first_script, key_text, wallet_of};
use super::psbt::{PsbtFill, PsbtFillError, PsbtFilled};
use super::test_support::{foreign_script, payment, transaction_of_a_megabyte};
use super::transaction::{TransactionState, WalletTransaction};
use crate::psbt::sign::{Finalizing, PsbtSignError};
use crate::psbt::{Psbt, PsbtInput, PsbtVersion};
use crate::random::NodeRandom;

/// Of a megabyte each, where a hundred are allowed.
const COINS: u32 = 101;
/// Each input signs for itself alone: the signatures do not cover the amounts of the others.
const ALL_FOR_ITSELF: i32 = 0x81;
const TO_THE_END: PsbtFill = PsbtFill {
    finalizing: Finalizing::Finalize,
    ..SIGNING
};

/// A wallet of one key, on taproot and on the addresses before it, and the transactions that paid each of the two.
struct RichWallet {
    wallet: Wallet,
    on_taproot: Txid,
    on_the_older_address: Txid,
}

impl RichWallet {
    fn new() -> RichWallet {
        let descriptors = ["tr", "wpkh"].map(|kind| format!("{kind}({}/0)", key_text(1, 1)));
        let paid = descriptors.each_ref().map(|descriptor| {
            let wallet = wallet_of(std::slice::from_ref(descriptor), 1);
            let script = first_script(&wallet);
            transaction_of_a_megabyte(&script, usize::try_from(COINS).unwrap())
        });
        let mut wallet = wallet_of(&descriptors, 1);
        let [on_taproot, on_the_older_address] = paid.map(|transaction| {
            let received = received(transaction);
            let txid = received.txid;
            wallet.transactions.insert(txid, received);
            txid
        });
        RichWallet {
            wallet,
            on_taproot,
            on_the_older_address,
        }
    }

    fn fill(&self, psbt: &mut Psbt, fill: PsbtFill) -> Result<PsbtFilled, PsbtSignError> {
        let mut random = NodeRandom::from_system().unwrap();
        let filled = self.wallet.fill_psbt(psbt, fill, &mut random);
        filled.map_err(|error| match error {
            PsbtFillError::Psbt(refusal) => refusal,
            PsbtFillError::Wallet(damage) => panic!("{damage}"),
        })
    }
}

fn received(transaction: Transaction) -> WalletTransaction {
    let state = TransactionState::Inactive {
        is_abandoned: false,
    };
    WalletTransaction::new(transaction, state, 0)
}

/// The first `count` coins of the transaction `txid`.
fn coins_of(txid: Txid, count: u32) -> Vec<OutPoint> {
    let coin = |output_index| OutPoint { txid, output_index };
    (0..count).map(coin).collect()
}

fn payment_of_coins(coins: &[OutPoint]) -> Psbt {
    let spending = payment(coins, &[(foreign_script(), 1_000)]);
    Psbt::from_transaction(&spending, PsbtVersion::Two)
}

fn is_too_large(outcome: &Result<PsbtFilled, PsbtSignError>) -> bool {
    matches!(outcome, Err(PsbtSignError::TooLarge(_)))
}

/// Someone who cut a coin in many spends them all: what the wallet gives back does without their transaction.
#[test]
fn passing_every_taproot_coin_of_a_large_transaction_is_spent_at_once() {
    const LONGEST_PAYMENT_BYTES: usize = 100_000;
    let rich = RichWallet::new();
    let mut psbt = payment_of_coins(&coins_of(rich.on_taproot, COINS));

    let filled = rich.fill(&mut psbt, TO_THE_END);

    assert!(
        filled.as_ref().is_ok_and(|filled| filled.is_complete),
        "{filled:?}"
    );
    assert!(psbt.encode().unwrap().len() < LONGEST_PAYMENT_BYTES);
}

/// The coins of the older addresses are written with their transaction: these make more than a wallet reads.
#[test]
fn breaking_as_many_coins_of_the_older_addresses_are_refused() {
    let rich = RichWallet::new();
    let mut psbt = payment_of_coins(&coins_of(rich.on_the_older_address, COINS));

    let outcome = rich.fill(&mut psbt, TO_THE_END);

    assert!(is_too_large(&outcome), "{outcome:?}");
}

/// One coin of an older address among those of taproot, and every transaction is written.
#[test]
fn inverse_one_coin_of_an_older_address_brings_every_transaction_back() {
    let rich = RichWallet::new();
    let mut coins = coins_of(rich.on_taproot, COINS);
    coins.extend(coins_of(rich.on_the_older_address, 1));
    let mut psbt = payment_of_coins(&coins);

    let outcome = rich.fill(&mut psbt, TO_THE_END);

    assert!(is_too_large(&outcome), "{outcome:?}");
}

/// Asked to sign for each input alone, or by an input that wants it: the transactions stay, and the refusal comes before any signature.
#[test]
fn neutral_signatures_that_cover_one_input_keep_the_transactions() {
    let rich = RichWallet::new();
    let for_itself = PsbtFill {
        sighash_type: Some(ALL_FOR_ITSELF),
        ..TO_THE_END
    };
    let mut psbt = payment_of_coins(&coins_of(rich.on_taproot, COINS));

    let outcome = rich.fill(&mut psbt, for_itself);

    assert!(is_too_large(&outcome), "{outcome:?}");
    assert!(!psbt.inputs.iter().any(PsbtInput::is_final));
}

/// What is foreseen before the signatures is what is done after them, whatever the coins, the hash type and what was signed before.
#[test]
fn derived_what_is_foreseen_of_the_transactions_is_what_is_written() {
    let rich = RichWallet::new();
    let taproot = coins_of(rich.on_taproot, 2);
    let older = coins_of(rich.on_the_older_address, 1);
    let both = [&taproot[..], &older].concat();
    let mut foreseen_and_done = Vec::new();
    for coins in [taproot, older, both] {
        for sighash_type in [None, Some(ALL_FOR_ITSELF)] {
            let fill = PsbtFill {
                sighash_type,
                ..TO_THE_END
            };
            let mut psbt = payment_of_coins(&coins);
            let find = |txid: &Txid| Some(rich.wallet.transactions.get(txid)?.transaction.clone());
            psbt.add_previous_transactions(|_input| true, find).unwrap();
            let is_foreseen = psbt.will_do_without_transactions(sighash_type);

            rich.fill(&mut psbt, fill).unwrap();

            let is_done = psbt
                .inputs
                .iter()
                .all(|input| input.previous_transaction.is_none());
            assert_eq!(is_foreseen, is_done, "{} coins, {fill:?}", coins.len());
            foreseen_and_done.push(is_done);
        }
    }
    assert_eq!(foreseen_and_done, [true, false, false, false, false, false]);
}
