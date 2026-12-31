//! Tests of the transactions kept during a reorganisation, in the five families.

use bitcoin2050_primitives::Txid;

use super::super::usage::disconnected_transaction_usage;
use super::{DisconnectedTransaction, DisconnectedTransactions};
use crate::test_mempool::{FEE_SATS, TEST_COIN_VALUE_SATS, bytes_of, confirmed_outpoint, spending};

fn payment(index: u8) -> DisconnectedTransaction {
    let transaction = spending(
        &[confirmed_outpoint(index)],
        &[TEST_COIN_VALUE_SATS - FEE_SATS],
    );
    DisconnectedTransaction {
        raw_bytes: bytes_of(&transaction),
        txid: transaction.identifiers().txid,
        entry_height: None,
        transaction,
    }
}

fn payments(indexes: std::ops::Range<u8>) -> Vec<DisconnectedTransaction> {
    indexes.map(payment).collect()
}

fn txids_of(transactions: &[DisconnectedTransaction]) -> Vec<Txid> {
    transactions
        .iter()
        .map(|disconnected| disconnected.txid)
        .collect()
}

/// Three blocks left from the tip down, of three payments each.
fn three_blocks_left() -> DisconnectedTransactions {
    let mut waiting = DisconnectedTransactions::new();
    for block in [6..9, 3..6, 0..3] {
        assert_eq!(waiting.add_block(payments(block)), []);
    }
    waiting
}

#[test]
fn passing_the_payments_of_the_blocks_left_come_back_in_the_order_of_the_chain() {
    let mut waiting = three_blocks_left();

    let taken = waiting.take();

    assert_eq!(txids_of(&taken), txids_of(&payments(0..9)));
    assert!(waiting.is_empty());
    assert_eq!(waiting.usage_bytes(), 0);
}

#[test]
fn breaking_a_payment_in_two_blocks_left_waits_once_at_its_older_place() {
    let mut waiting = three_blocks_left();
    let usage_before = waiting.usage_bytes();

    assert_eq!(waiting.add_block(payments(7..8)), []);

    assert_eq!(waiting.usage_bytes(), usage_before);
    let taken = txids_of(&waiting.take());
    assert_eq!(taken.len(), 9);
    assert_eq!(taken[0], payment(7).txid);
}

#[test]
fn neutral_a_block_of_other_payments_takes_none_away() {
    let mut waiting = three_blocks_left();
    let usage_before = waiting.usage_bytes();

    waiting.remove_for_block(&txids_of(&payments(20..30)));

    assert_eq!(waiting.usage_bytes(), usage_before);
    assert_eq!(txids_of(&waiting.take()), txids_of(&payments(0..9)));
}

#[test]
fn inverse_the_payments_that_the_new_branch_confirms_wait_no_more() {
    let mut waiting = three_blocks_left();

    waiting.remove_for_block(&txids_of(&payments(1..8)));
    let left = waiting.clone().take();
    waiting.remove_for_block(&txids_of(&left));

    assert_eq!(txids_of(&left), [payment(0).txid, payment(8).txid]);
    assert!(waiting.is_empty());
    assert_eq!(waiting.usage_bytes(), 0);
}

/// What is counted at each change is what a count of all those that wait would give.
#[test]
fn derived_the_memory_counted_is_that_of_the_payments_that_wait() {
    let mut waiting = DisconnectedTransactions::new();
    for first in (0..60).step_by(3).rev() {
        assert_eq!(waiting.add_block(payments(first..first + 3)), []);
        if first % 2 == 0 {
            waiting.remove_for_block(&[payment(first + 1).txid]);
        }

        let mut counted_again = 0;
        for disconnected in waiting.clone().take() {
            counted_again += disconnected_transaction_usage(&disconnected.transaction);
        }
        assert_eq!(waiting.usage_bytes(), counted_again);
    }
    assert_eq!(waiting.take().len(), 50);
}
