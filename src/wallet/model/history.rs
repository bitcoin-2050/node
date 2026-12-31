//! The wallet's history.

use std::collections::BTreeSet;

use bitcoin2050_primitives::Txid;

use super::transaction::{TransactionState, WalletTransaction};
use super::{Wallet, WalletError};
use crate::rpc::addresses::Destination;
use crate::rpc::script_display::extract_destination;

/// One output a wallet transaction sent or received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputEntry {
    /// Its address, when its script has one.
    pub destination: Option<Destination>,
    pub amount_sats: i64,
    /// Its position in the transaction.
    pub vout: u32,
    /// Its script.
    pub script_pubkey: Vec<u8>,
}

/// What a wallet transaction sent, received and paid in fee.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransactionAmounts {
    /// The outputs received, the wallet's.
    pub received: Vec<OutputEntry>,
    /// The outputs sent, when the wallet funded the transaction.
    pub sent: Vec<OutputEntry>,
    /// The fee, when the wallet funded the transaction.
    pub fee_sats: i64,
}

/// Whether change outputs are listed among the outputs sent (`include_change`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOutputs {
    /// Left out, as `listtransactions` and `gettransaction` do.
    LeftOut,
    Listed,
}

/// Why a transaction could not be abandoned.
#[derive(Debug)]
pub enum AbandonError {
    /// The wallet has no such transaction.
    Unknown,
    /// It is confirmed, conflicted or in the mempool.
    NotEligible,
    /// The wallet's store refused.
    Wallet(WalletError),
}

impl Wallet {
    /// What `wallet_transaction` sent, received and paid: with a debit, every output is sent
    /// (change only when asked) and the fee is the debit less the outputs.
    #[must_use]
    pub fn amounts_of(
        &self,
        wallet_transaction: &WalletTransaction,
        change: ChangeOutputs,
    ) -> TransactionAmounts {
        let transaction = &wallet_transaction.transaction;
        let debit_sats = self.debit_of(transaction);
        let mut amounts = TransactionAmounts::default();
        if debit_sats > 0 {
            amounts.fee_sats = debit_sats.saturating_sub(total_output_sats(wallet_transaction));
        }
        for (index, output) in transaction.outputs.iter().enumerate() {
            let is_mine = self.is_mine(&output.script_pubkey);
            if debit_sats > 0 {
                let is_change = self.is_change_script(&output.script_pubkey);
                if change == ChangeOutputs::LeftOut && is_change {
                    continue;
                }
            } else if !is_mine {
                continue;
            }
            let entry = OutputEntry {
                destination: extract_destination(&output.script_pubkey),
                amount_sats: output.value.0,
                vout: u32::try_from(index).unwrap_or(u32::MAX),
                script_pubkey: output.script_pubkey.to_vec(),
            };
            if debit_sats > 0 {
                amounts.sent.push(entry.clone());
            }
            if is_mine {
                amounts.received.push(entry);
            }
        }
        amounts
    }

    /// What `wallet_transaction` pays the wallet, 0 for an immature coinbase.
    #[must_use]
    pub fn mature_credit_of(&self, wallet_transaction: &WalletTransaction) -> i64 {
        if self.is_immature_coinbase(wallet_transaction) {
            return 0;
        }
        self.credit_of(&wallet_transaction.transaction)
    }

    /// The other wallet transactions spending what `wallet_transaction` spends.
    #[must_use]
    pub fn conflicts_of(&self, wallet_transaction: &WalletTransaction) -> BTreeSet<Txid> {
        let mut conflicts = BTreeSet::new();
        for input in &wallet_transaction.transaction.inputs {
            let Some(spenders) = self.spends.get(&input.previous_output) else {
                continue;
            };
            if spenders.len() <= 1 {
                continue;
            }
            conflicts.extend(spenders.iter().copied());
        }
        conflicts.remove(&wallet_transaction.txid);
        conflicts
    }

    /// The wallet's transactions, oldest first in the wallet's order.
    #[must_use]
    pub fn ordered_transactions(&self) -> Vec<&WalletTransaction> {
        let mut ordered: Vec<&WalletTransaction> = self.transactions.values().collect();
        ordered.sort_by_key(|wallet_transaction| wallet_transaction.order_position);
        ordered
    }

    /// Marks `txid` and the wallet transactions spending it abandoned, when it is in no block,
    /// conflicted by none, and not in the mempool.
    ///
    /// # Errors
    ///
    /// [`AbandonError`].
    pub fn abandon_transaction(&mut self, txid: &Txid) -> Result<(), AbandonError> {
        let Some(wallet_transaction) = self.transactions.get(txid) else {
            return Err(AbandonError::Unknown);
        };
        let is_block_to_come = self.read_ahead.is_some() && self.blocks_left.contains_key(txid);
        let is_eligible = self.depth_of(wallet_transaction) == 0
            && wallet_transaction.state != TransactionState::InMempool
            && !is_block_to_come;
        if !is_eligible {
            return Err(AbandonError::NotEligible);
        }
        self.update_descendants(*txid, &|state| match state {
            TransactionState::Inactive {
                is_abandoned: false,
            } => Some(TransactionState::Inactive { is_abandoned: true }),
            TransactionState::Inactive { is_abandoned: true }
            | TransactionState::BlockConflicted { .. }
            | TransactionState::Confirmed { .. }
            | TransactionState::InMempool => None,
        })
        .map_err(AbandonError::Wallet)
    }
}

/// The sum of a transaction's outputs.
fn total_output_sats(wallet_transaction: &WalletTransaction) -> i64 {
    let mut total_sats: i64 = 0;
    for output in &wallet_transaction.transaction.outputs {
        total_sats = total_sats.saturating_add(output.value.0);
    }
    total_sats
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{OutPoint, Transaction};

    use super::*;
    use crate::wallet::descriptor::OutputType;
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, payment, receiving_script, test_wallet,
    };

    const NOW: u32 = 1_800_000_100;

    fn coin(transaction: &Transaction) -> OutPoint {
        OutPoint {
            txid: transaction.txid(),
            output_index: 0,
        }
    }

    /// A wallet paid `amount_sats` in block 1.
    fn funded_wallet(amount_sats: i64) -> (Wallet, Transaction) {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let script = receiving_script(&mut wallet);
        let funding = payment(&[], &[(script, amount_sats)]);
        chain.mine(vec![funding.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        (wallet, funding)
    }

    #[test]
    fn passing_a_received_payment_is_one_received_output_and_no_fee() {
        let (wallet, funding) = funded_wallet(80_000);

        let amounts = wallet.amounts_of(
            &wallet.transactions()[&funding.txid()],
            ChangeOutputs::LeftOut,
        );

        assert_eq!(amounts.sent, Vec::<OutputEntry>::new());
        assert_eq!(amounts.fee_sats, 0);
        assert_eq!(amounts.received.len(), 1);
        assert_eq!(amounts.received[0].amount_sats, 80_000);
        assert_eq!(amounts.received[0].vout, 0);
    }

    #[test]
    fn passing_a_spend_sends_its_payment_with_the_fee_and_leaves_the_change_out_entirely() {
        let (mut wallet, funding) = funded_wallet(80_000);
        let change = wallet.new_change_script(OutputType::Bech32).unwrap();
        let spend = payment(
            &[coin(&funding)],
            &[(foreign_script(), 30_000), (change, 49_000)],
        );
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();

        let amounts = wallet.amounts_of(
            &wallet.transactions()[&spend.txid()],
            ChangeOutputs::LeftOut,
        );

        assert_eq!(amounts.fee_sats, 1_000);
        assert_eq!(amounts.sent.len(), 1);
        assert_eq!(amounts.sent[0].amount_sats, 30_000);
        assert_eq!(
            amounts.received,
            Vec::<OutputEntry>::new(),
            "a change output left out is skipped, received side included"
        );
        let with_change =
            wallet.amounts_of(&wallet.transactions()[&spend.txid()], ChangeOutputs::Listed);
        assert_eq!(with_change.sent.len(), 2);
        assert_eq!(with_change.received.len(), 1);
    }

    #[test]
    fn breaking_a_confirmed_or_unknown_transaction_is_not_abandoned() {
        let (mut wallet, funding) = funded_wallet(80_000);
        let unknown = payment(&[], &[(foreign_script(), 1)]).txid();

        assert!(matches!(
            wallet.abandon_transaction(&funding.txid()),
            Err(AbandonError::NotEligible)
        ));
        assert!(matches!(
            wallet.abandon_transaction(&unknown),
            Err(AbandonError::Unknown)
        ));
    }

    #[test]
    fn neutral_the_wallets_order_is_the_order_it_saw_its_transactions() {
        let (mut wallet, funding) = funded_wallet(80_000);
        let script = receiving_script(&mut wallet);
        let later = payment(&[], &[(script, 5_000)]);
        wallet.transaction_added_to_mempool(&later, NOW).unwrap();

        let ordered: Vec<Txid> = wallet
            .ordered_transactions()
            .iter()
            .map(|wallet_transaction| wallet_transaction.txid)
            .collect();

        assert_eq!(ordered, vec![funding.txid(), later.txid()]);
    }

    #[test]
    fn inverse_abandoning_a_spend_out_of_the_mempool_frees_its_coin_and_abandons_its_child() {
        let (mut wallet, funding) = funded_wallet(80_000);
        let change = wallet.new_change_script(OutputType::Bech32).unwrap();
        let spend = payment(&[coin(&funding)], &[(change, 79_000)]);
        let child = payment(&[coin(&spend)], &[(foreign_script(), 78_000)]);
        wallet.transaction_added_to_mempool(&spend, NOW).unwrap();
        wallet.transaction_added_to_mempool(&child, NOW).unwrap();
        wallet
            .transaction_removed_from_mempool(&child.txid())
            .unwrap();
        wallet
            .transaction_removed_from_mempool(&spend.txid())
            .unwrap();
        assert!(wallet.is_spent(&coin(&funding)));

        wallet.abandon_transaction(&spend.txid()).unwrap();

        assert!(wallet.transactions()[&spend.txid()].state.is_abandoned());
        assert!(wallet.transactions()[&child.txid()].state.is_abandoned());
        assert!(!wallet.is_spent(&coin(&funding)));
    }

    #[test]
    fn derived_two_spends_of_one_coin_name_each_other_as_conflicts() {
        let (mut wallet, funding) = funded_wallet(80_000);
        let first = payment(&[coin(&funding)], &[(foreign_script(), 70_000)]);
        let second = payment(&[coin(&funding)], &[(foreign_script(), 60_000)]);
        wallet.transaction_added_to_mempool(&first, NOW).unwrap();
        wallet.transaction_added_to_mempool(&second, NOW).unwrap();

        let first_conflicts = wallet.conflicts_of(&wallet.transactions()[&first.txid()]);
        let funding_conflicts = wallet.conflicts_of(&wallet.transactions()[&funding.txid()]);

        assert_eq!(first_conflicts, BTreeSet::from([second.txid()]));
        assert_eq!(funding_conflicts, BTreeSet::new());
    }
}
