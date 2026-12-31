//! A wallet reads the blocks that its scripts are in, and knows as much as one that reads them all.

use std::collections::BTreeMap;

use bitcoin2050_primitives::{Transaction, Txid};

use super::catch_up::{ChainBlock, WalletChain};
use super::test_support::{
    TestChain, foreign_script, loaded_again, payment, receiving_script, test_wallet,
};
use super::transaction::{TransactionState, WalletTransaction};
use super::{LastBlock, Wallet};
use crate::wallet::context::LoadedWallet;

const NOW: u32 = 1_800_000_100;
/// As many as a wallet of the tests derives in advance.
const DERIVED_IN_ADVANCE: usize = 3;

/// What a wallet knows of its payments, and the heights of the blocks it read for it.
#[derive(Debug, PartialEq, Eq)]
struct Learned {
    transactions: BTreeMap<Txid, WalletTransaction>,
    read_heights: Vec<i32>,
}

/// A wallet that stands at the first block of a chain, and has read none of those after it.
struct LeftBehind {
    chain: TestChain,
    wallet: Wallet,
}

impl LeftBehind {
    fn new() -> LeftBehind {
        let chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        LeftBehind { chain, wallet }
    }

    /// The scripts that the wallet gives one after the other, asked of a copy of it.
    fn next_scripts(&self, count: usize) -> Vec<Vec<u8>> {
        let mut copy = loaded_again(&self.wallet);
        (0..count).map(|_| receiving_script(&mut copy)).collect()
    }

    /// Six payments, each to the last script that the wallet has once it knows the payment before, with two blocks of others after each.
    fn paid_to_its_last_script_each_time() -> LeftBehind {
        let mut left_behind = LeftBehind::new();
        let scripts = left_behind.next_scripts(6 * DERIVED_IN_ADVANCE);
        let last_ones = scripts.chunks(DERIVED_IN_ADVANCE).filter_map(<[_]>::last);
        for (script, amount_sats) in last_ones.zip(1_000..) {
            let paid = payment(&[], &[(script.clone(), amount_sats)]);
            left_behind.chain.mine(vec![paid]);
            left_behind.chain.mine(Vec::new());
            left_behind.chain.mine(Vec::new());
        }
        left_behind
    }

    fn tip(&self) -> ChainBlock {
        self.chain.tip().unwrap()
    }

    /// What the wallet learns up to the tip, from the filters or without them.
    fn catches_up(&mut self, has_filters: bool) -> Learned {
        self.chain.keep_filters(has_filters);
        self.chain.take_read_heights();
        let loaded = LoadedWallet::alone(loaded_again(&self.wallet));

        let wallet = loaded.catch_up(&self.chain, NOW).unwrap();

        assert_eq!(wallet.last_block_height(), self.tip().height);
        self.learned_by(&wallet)
    }

    /// The same for a wallet that stands at the tip already, and is asked to read every block again.
    fn reads_again(&mut self, has_filters: bool) -> Learned {
        let tip = self.tip();
        let mut at_the_tip = loaded_again(&self.wallet);
        let last_block = LastBlock {
            block_hash: tip.block_hash,
            height: tip.height,
        };
        at_the_tip.set_last_block(Some(last_block)).unwrap();
        self.chain.keep_filters(has_filters);
        self.chain.take_read_heights();
        let loaded = LoadedWallet::alone(at_the_tip);
        let rescan = loaded.rescan().reserve().unwrap();

        let report = rescan
            .read_blocks(&loaded, &self.chain, 1..=tip.height, NOW)
            .unwrap();

        assert_eq!(report.last_read_height, Some(tip.height));
        self.learned_by(&loaded.lock())
    }

    fn learned_by(&self, wallet: &Wallet) -> Learned {
        let transactions = wallet.transactions().iter();
        Learned {
            transactions: transactions
                .map(|(txid, known)| (*txid, known.clone()))
                .collect(),
            read_heights: self.chain.take_read_heights(),
        }
    }
}

#[test]
fn passing_a_wallet_far_behind_reads_the_blocks_that_pay_it_and_no_other() {
    let mut left_behind = LeftBehind::paid_to_its_last_script_each_time();

    let learned = left_behind.catches_up(true);

    assert_eq!(learned.read_heights, [1, 4, 7, 10, 13, 16]);
    assert_eq!(learned.transactions.len(), 6);
}

/// The other way to read the same blocks: its owner asks.
#[test]
fn inverse_the_blocks_read_again_are_those_that_pay_the_wallet() {
    let mut left_behind = LeftBehind::paid_to_its_last_script_each_time();

    let learned = left_behind.reads_again(true);

    assert_eq!(learned.read_heights, [1, 4, 7, 10, 13, 16]);
    assert_eq!(learned.transactions.len(), 6);
}

/// Its payments, their order and their dates.
#[test]
fn neutral_a_wallet_learns_the_same_with_the_filters_and_without() {
    let mut left_behind = LeftBehind::paid_to_its_last_script_each_time();

    let (caught_up, slowly_caught_up) =
        (left_behind.catches_up(true), left_behind.catches_up(false));
    let (read_again, slowly_read_again) = (
        left_behind.reads_again(true),
        left_behind.reads_again(false),
    );

    assert_eq!(caught_up.transactions, slowly_caught_up.transactions);
    assert_eq!(read_again.transactions, slowly_read_again.transactions);
    assert_eq!(slowly_caught_up.read_heights, (1..=18).collect::<Vec<_>>());
    assert_eq!(slowly_read_again.read_heights, (1..=18).collect::<Vec<_>>());
}

#[test]
fn breaking_a_block_without_a_filter_is_read() {
    let mut left_behind = LeftBehind::paid_to_its_last_script_each_time();
    left_behind.chain.leave_without_filter(4);
    left_behind.chain.leave_without_filter(5);

    let caught_up = left_behind.catches_up(true);
    let read_again = left_behind.reads_again(true);

    assert_eq!(caught_up.read_heights, [1, 4, 5, 7, 10, 13, 16]);
    assert_eq!(caught_up.transactions.len(), 6);
    assert_eq!(read_again, caught_up);
}

/// The block that takes a payment from the wallet pays somebody else, with coins that were never the wallet's: its filter tells nothing.
#[test]
fn breaking_a_payment_that_others_take_back_is_seen_whatever_the_filters_tell() {
    let mut left_behind = LeftBehind::new();
    let script = receiving_script(&mut left_behind.wallet);
    let promised = payment(&[], &[(script, 5_000)]);
    let promised_txid = promised.txid();
    left_behind
        .wallet
        .transaction_added_to_mempool(&promised, NOW)
        .unwrap();
    left_behind.chain.mine(Vec::new());
    let taken_back = left_behind.chain.mine(vec![taking_back(&promised)]);

    let caught_up = left_behind.catches_up(true);

    assert_eq!(
        caught_up.transactions[&promised_txid].state,
        TransactionState::BlockConflicted {
            block_hash: taken_back.block_hash,
            block_height: 2,
        }
    );
}

/// The coins of `promised` spent elsewhere.
fn taking_back(promised: &Transaction) -> Transaction {
    let spent = promised.inputs[0].previous_output;
    payment(&[spent], &[(foreign_script(), 4_000)])
}

/// A node that follows the chain has each block at once, and its filter a little later.
#[test]
fn derived_the_block_that_has_just_come_is_read_until_its_filter_is_made() {
    let mut left_behind = LeftBehind::new();
    left_behind.chain.mine(Vec::new());
    let once_made = left_behind.catches_up(true);

    left_behind.chain.leave_without_filter(1);
    let before = left_behind.catches_up(true);

    assert_eq!(once_made.read_heights, Vec::<i32>::new());
    assert_eq!(before.read_heights, [1]);
}
