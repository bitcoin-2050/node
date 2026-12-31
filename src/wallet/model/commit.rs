//! A transaction the wallet built, kept before it goes to the mempool: inactive with its comments,
//! then in the mempool as soon as the mempool takes it, so that its change can be spent at once.

use bitcoin2050_primitives::{Transaction, Txid};

use super::sync::Arrival;
use super::transaction::TransactionState;
use super::{Wallet, WalletError};
use crate::wallet::log::{WalletLogCategory, log_wallet};
use crate::wallet::storage::RecordBatch;

/// The comments `sendtoaddress` keeps with a transaction (`comment`, `comment_to`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransactionComments {
    /// What the transaction is for.
    pub comment: Option<String>,
    /// To whom.
    pub comment_to: Option<String>,
}

/// How often a payment left the mempool: compared before it is given to the mempool and after the answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MempoolExits(u64);

impl MempoolExits {
    pub(super) fn count_one(&mut self) {
        self.0 = self.0.saturating_add(1);
    }
}

impl Wallet {
    /// Keeps `transaction`, built by the wallet, as inactive with `comments` (`CommitTransaction`'s
    /// `AddToWallet`): whole, in one write, or not at all.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn commit_transaction(
        &mut self,
        transaction: &Transaction,
        comments: TransactionComments,
        now: u32,
    ) -> Result<(), WalletError> {
        let txid = transaction.txid();
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!("CommitTransaction: {}", txid.as_hash().to_display_hex()),
        );
        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        let mut batch = RecordBatch::new();
        let arrival = Arrival {
            received_at: now,
            block_date: None,
        };
        self.keep_transaction(transaction, inactive, arrival, &mut batch);
        if let Some(kept) = self.transactions.get_mut(&txid) {
            kept.comment = comments.comment;
            kept.comment_to = comments.comment_to;
        }
        self.put_transaction(&txid, &mut batch);
        self.write(&batch)
    }

    /// Keeps `transaction`, which replaces the wallet's `replaced`, with the comments of that one:
    /// both know it from then on, in one write, or neither does.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn commit_replacement(
        &mut self,
        transaction: &Transaction,
        replaced: &Txid,
        now: u32,
    ) -> Result<(), WalletError> {
        let txid = transaction.txid();
        log_wallet(
            WalletLogCategory::Default,
            &self.name,
            &format!(
                "CommitTransaction: {} replaces {}",
                txid.as_hash().to_display_hex(),
                replaced.as_hash().to_display_hex()
            ),
        );
        let inactive = TransactionState::Inactive {
            is_abandoned: false,
        };
        let arrival = Arrival {
            received_at: now,
            block_date: None,
        };
        let mut batch = RecordBatch::new();
        self.keep_transaction(transaction, inactive, arrival, &mut batch);
        let original = self.transactions.get(replaced).cloned();
        if let (Some(kept), Some(original)) = (self.transactions.get_mut(&txid), original) {
            kept.replaces_txid = Some(*replaced);
            kept.comment = original.comment;
            kept.comment_to = original.comment_to;
            kept.messages = original.messages;
        }
        self.put_transaction(&txid, &mut batch);
        for variant in self.malleated_forms_of(replaced) {
            if let Some(kept) = self.transactions.get_mut(&variant) {
                kept.replaced_by_txid = Some(txid);
            }
            self.put_transaction(&variant, &mut batch);
        }
        self.write(&batch)
    }

    /// Someone may sign a payment anew under another txid: what its owner wrote of it, and what it replaces, go with the new
    /// one, `txid`, as with the first.
    pub(super) fn take_notes_of_the_same_payment(&mut self, txid: &Txid) {
        let forms = self.malleated_forms_of(txid);
        let others = forms.iter().filter(|form| *form != txid);
        let first = others
            .filter_map(|form| self.transactions.get(form))
            .min_by_key(|form| form.order_position)
            .cloned();
        if let (Some(first), Some(kept)) = (first, self.transactions.get_mut(txid)) {
            kept.from = first.from;
            kept.message = first.message;
            kept.comment = first.comment;
            kept.comment_to = first.comment_to;
            kept.messages = first.messages;
            kept.replaces_txid = first.replaces_txid;
            kept.replaced_by_txid = first.replaced_by_txid;
            kept.time_smart = first.time_smart;
        }
    }

    /// `txid` and the wallet's transactions that differ from it by their signatures alone: a
    /// signature outside a witness is part of the txid, and others can write it anew.
    fn malleated_forms_of(&self, txid: &Txid) -> Vec<Txid> {
        let Some(original) = self.transactions.get(txid) else {
            return Vec::new();
        };
        let unsigned_txid = txid_without_signatures(&original.transaction);
        let mut forms = vec![*txid];
        for conflict in self.conflicts_of(original) {
            let is_same_payment = self
                .transactions
                .get(&conflict)
                .is_some_and(|other| txid_without_signatures(&other.transaction) == unsigned_txid);
            if is_same_payment {
                forms.push(conflict);
            }
        }
        forms
    }

    /// How often `txid` left the mempool so far: to be asked before it is given to the mempool, for
    /// [`Wallet::note_accepted_since`].
    #[must_use]
    pub fn mempool_exits_of(&self, txid: &Txid) -> MempoolExits {
        self.mempool_exits.get(txid).copied().unwrap_or_default()
    }

    /// The mempool answered that it took `txid`, given to it after `exits_before` was read. The wallet
    /// is not held while the mempool answers: a payment that left again meanwhile is not there any
    /// more, and nothing would say so a second time.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn note_accepted_since(
        &mut self,
        txid: &Txid,
        exits_before: MempoolExits,
    ) -> Result<(), WalletError> {
        if self.mempool_exits_of(txid) != exits_before {
            return Ok(());
        }
        self.note_accepted_by_mempool(txid)
    }

    /// The mempool took `txid`: it is in the mempool from now on, before the mempool's own event
    /// arrives.
    ///
    /// # Errors
    ///
    /// [`WalletError::Store`].
    pub fn note_accepted_by_mempool(&mut self, txid: &Txid) -> Result<(), WalletError> {
        let Some(kept) = self.transactions.get_mut(txid) else {
            return Ok(());
        };
        if kept.state
            != (TransactionState::Inactive {
                is_abandoned: false,
            })
        {
            return Ok(());
        }
        kept.state = TransactionState::InMempool;
        self.write_transaction(txid)
    }
}

/// The txid `transaction` would have without what its signers wrote.
fn txid_without_signatures(transaction: &Transaction) -> Txid {
    let mut unsigned = transaction.clone();
    for input in &mut unsigned.inputs {
        input.script_sig.clear();
    }
    unsigned.txid()
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::OutPoint;

    use super::*;
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, payment, receiving_script, test_wallet,
    };

    const NOW: u32 = 1_800_000_100;

    /// A wallet and its payment, with a comment.
    fn wallet_with_a_noted_payment() -> (Wallet, Transaction) {
        let mut chain = TestChain::new();
        let mut wallet = test_wallet();
        wallet.catch_up(&chain, NOW).unwrap();
        let funding = payment(&[], &[(receiving_script(&mut wallet), 80_000)]);
        chain.mine(vec![funding.clone()]);
        wallet.catch_up(&chain, NOW).unwrap();
        let coin = OutPoint {
            txid: funding.txid(),
            output_index: 0,
        };
        let paid = payment(&[coin], &[(foreign_script(), 70_000)]);
        let comments = TransactionComments {
            comment: Some("the rent".to_owned()),
            comment_to: Some("the owner".to_owned()),
        };
        wallet.commit_transaction(&paid, comments, NOW).unwrap();
        (wallet, paid)
    }

    fn signed_anew(paid: &Transaction) -> Transaction {
        let mut again = paid.clone();
        again.inputs[0].script_sig = vec![1, 7];
        again
    }

    fn comment_of(wallet: &Wallet, transaction: &Transaction) -> Option<String> {
        wallet.transactions()[&transaction.txid()].comment.clone()
    }

    #[test]
    fn passing_a_payment_signed_anew_keeps_what_was_written_of_it() {
        let (mut wallet, paid) = wallet_with_a_noted_payment();
        let again = signed_anew(&paid);

        wallet.transaction_added_to_mempool(&again, NOW).unwrap();

        assert_ne!(again.txid(), paid.txid());
        assert_eq!(comment_of(&wallet, &again).as_deref(), Some("the rent"));
    }

    /// Each names the other: the change of the first is not spent any more, and the second may enter the mempool in its place.
    #[test]
    fn inverse_a_payment_and_its_replacement_name_each_other() {
        let (mut wallet, paid) = wallet_with_a_noted_payment();
        let mut replacement = paid.clone();
        replacement.outputs[0].value.0 = 60_000;

        wallet
            .commit_replacement(&replacement, &paid.txid(), NOW)
            .unwrap();

        let known = wallet.transactions();
        let (first, second) = (&known[&paid.txid()], &known[&replacement.txid()]);
        assert_eq!(first.replaced_by_txid, Some(second.txid));
        assert_eq!(second.replaces_txid, Some(first.txid));
    }

    /// It spends the same coin and pays something else: nobody wrote anything of it.
    #[test]
    fn breaking_another_payment_with_the_same_coin_takes_no_note() {
        let (mut wallet, paid) = wallet_with_a_noted_payment();
        let mut other = signed_anew(&paid);
        other.outputs[0].value.0 -= 1;

        wallet.transaction_added_to_mempool(&other, NOW).unwrap();

        assert_eq!(comment_of(&wallet, &other), None);
    }

    /// The payment signed anew is in the file with its comment.
    #[test]
    fn derived_the_notes_taken_are_written() {
        let (mut wallet, paid) = wallet_with_a_noted_payment();
        let again = signed_anew(&paid);
        wallet.transaction_added_to_mempool(&again, NOW).unwrap();

        wallet.return_to_stored_records().unwrap();

        assert_eq!(comment_of(&wallet, &again).as_deref(), Some("the rent"));
    }
}
