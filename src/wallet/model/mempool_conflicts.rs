//! The payments of the wallet that a transaction of the mempool keeps out of it: it spends one of their coins, or it is
//! the only child that a parent may have there.
//!
//! Such a payment is not coming: the coins it alone spends are free again, until its rival leaves the mempool. Nothing of
//! this is written: a wallet that is loaded is told of the whole mempool.

use std::collections::{BTreeSet, HashMap};

use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

use super::Wallet;
use super::transaction::{TransactionState, WalletTransaction};

/// The version of the transactions that have one unconfirmed child at most (BIP431).
const ONE_CHILD_VERSION: i32 = 3;

/// Who keeps whom out of the mempool.
#[derive(Debug, Default)]
pub(super) struct MempoolConflicts {
    rivals_by_payment: HashMap<Txid, BTreeSet<Txid>>,
    payments_by_rival: HashMap<Txid, BTreeSet<Txid>>,
}

impl MempoolConflicts {
    fn note(&mut self, rival: Txid, payments: BTreeSet<Txid>) {
        for payment in &payments {
            let rivals = self.rivals_by_payment.entry(*payment).or_default();
            rivals.insert(rival);
        }
        if !payments.is_empty() {
            let kept_out = self.payments_by_rival.entry(rival).or_default();
            kept_out.extend(payments);
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.payments_by_rival.is_empty()
    }

    /// `rival` left the mempool, for a block or for anything else.
    pub(super) fn lift(&mut self, rival: &Txid) {
        for payment in self.payments_by_rival.remove(rival).unwrap_or_default() {
            let Some(rivals) = self.rivals_by_payment.get_mut(&payment) else {
                continue;
            };
            rivals.remove(rival);
            if rivals.is_empty() {
                self.rivals_by_payment.remove(&payment);
            }
        }
    }
}

impl Wallet {
    /// The transactions of the mempool that keep `payment` out of it, in the order of their identifiers.
    pub fn mempool_rivals_of(&self, payment: &Txid) -> impl Iterator<Item = &Txid> {
        let rivals = self.mempool_conflicts.rivals_by_payment.get(payment);
        rivals.into_iter().flatten()
    }

    /// The transactions known to be in the mempool: the payments of the wallet, and those that keep one out.
    pub(in crate::wallet) fn known_in_mempool(&self) -> BTreeSet<Txid> {
        let payments = self.transactions.values();
        let mut known: BTreeSet<Txid> = payments
            .filter(|payment| payment.state == TransactionState::InMempool)
            .map(|payment| payment.txid)
            .collect();
        known.extend(self.mempool_conflicts.payments_by_rival.keys());
        known
    }

    /// Whether a transaction of the mempool keeps `payment` out of it.
    #[must_use]
    pub fn is_kept_out_of_mempool(&self, payment: &Txid) -> bool {
        let conflicts = &self.mempool_conflicts;
        conflicts.rivals_by_payment.contains_key(payment)
    }

    /// Whether nothing in the mempool keeps `payment` out of it, but what it was made to replace: it pays more than that
    /// one, which a node stopped at once may have written in its place.
    #[must_use]
    pub fn may_enter_mempool(&self, payment: &WalletTransaction) -> bool {
        let mut rivals = self.mempool_rivals_of(&payment.txid);
        rivals.all(|rival| self.has_replaced(payment, rival))
    }

    /// Whether `payment` replaces `earlier`, at once or one replacement after the other.
    fn has_replaced(&self, payment: &WalletTransaction, earlier: &Txid) -> bool {
        let one_before = |txid: &Txid| self.transactions.get(txid)?.replaces_txid;
        std::iter::successors(payment.replaces_txid, one_before)
            // What a damaged file says may go round in circles.
            .take(self.transactions.len())
            .any(|replaced| replaced == *earlier)
    }

    /// `transaction` is in the mempool: the payments that cannot be there with it, and those that spend them.
    pub(super) fn note_mempool_rival(&mut self, transaction: &Transaction) {
        let txid = transaction.txid();
        let mut kept_out = BTreeSet::new();
        for rival in self.spenders_of_the_coins_of(transaction) {
            self.add_with_descendants(rival, &txid, &mut kept_out);
        }
        if transaction.version == ONE_CHILD_VERSION {
            for sibling in self.siblings_of(transaction) {
                self.add_with_descendants(sibling, &txid, &mut kept_out);
            }
        }
        self.mempool_conflicts.note(txid, kept_out);
    }

    /// The payments that spend another output of an unconfirmed parent of `transaction`.
    fn siblings_of(&self, transaction: &Transaction) -> Vec<Txid> {
        let mut siblings = Vec::new();
        for input in &transaction.inputs {
            let parent = self.transactions.get(&input.previous_output.txid);
            if let Some(parent) = parent.filter(|parent| self.is_awaiting_a_block(parent)) {
                siblings.extend(self.spenders_of_the_outputs_of(parent));
            }
        }
        siblings
    }

    /// Whether `payment` is in no block, and may still enter one: neither abandoned nor kept out.
    fn is_awaiting_a_block(&self, payment: &WalletTransaction) -> bool {
        match payment.state {
            TransactionState::InMempool => true,
            TransactionState::Inactive { is_abandoned } => {
                !is_abandoned && !self.is_kept_out_of_mempool(&payment.txid)
            }
            TransactionState::Confirmed { .. } | TransactionState::BlockConflicted { .. } => false,
        }
    }

    fn spenders_of_the_outputs_of(&self, payment: &WalletTransaction) -> Vec<Txid> {
        let mut spenders = Vec::new();
        for output_index in 0..payment.transaction.outputs.len() {
            let outpoint = OutPoint {
                txid: payment.txid,
                output_index: u32::try_from(output_index).unwrap_or(u32::MAX),
            };
            spenders.extend(self.spends.get(&outpoint).into_iter().flatten().copied());
        }
        spenders
    }

    /// Adds `payment` and every payment that spends its outputs, one after the other, to `found`, `rival` left aside.
    fn add_with_descendants(&self, payment: Txid, rival: &Txid, found: &mut BTreeSet<Txid>) {
        let mut pending = vec![payment];
        while let Some(current) = pending.pop() {
            if current == *rival || !found.insert(current) {
                continue;
            }
            if let Some(known) = self.transactions.get(&current) {
                pending.extend(self.spenders_of_the_outputs_of(known));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::descriptor::OutputType;
    use crate::wallet::model::catch_up::WalletChain;
    use crate::wallet::model::coins::SpendType;
    use crate::wallet::model::commit::TransactionComments;
    use crate::wallet::model::sync::BlockFacts;
    use crate::wallet::model::test_support::{
        TestChain, foreign_script, joining, payment, receiving_script, test_wallet,
    };
    use crate::wallet::resubmission::PaymentAge;

    const NOW: u32 = 1_800_000_100;

    fn coin(transaction: &Transaction, output_index: u32) -> OutPoint {
        OutPoint {
            txid: transaction.txid(),
            output_index,
        }
    }

    /// A wallet with two coins, and its payment that spends both, which another one that spends the second put out of
    /// the mempool.
    struct Scene {
        chain: TestChain,
        wallet: Wallet,
        funding: Transaction,
        kept_out: Transaction,
        rival: Transaction,
    }

    impl Scene {
        fn new() -> Scene {
            let mut chain = TestChain::new();
            let mut wallet = test_wallet();
            wallet.catch_up(&chain, NOW).unwrap();
            let script = receiving_script(&mut wallet);
            let funding = payment(&[], &[(script.clone(), 80_000), (script, 60_000)]);
            chain.mine(vec![funding.clone()]);
            wallet.catch_up(&chain, NOW).unwrap();
            let both = [coin(&funding, 0), coin(&funding, 1)];
            let change = wallet.new_change_script(OutputType::Bech32).unwrap();
            let kept_out = payment(&both, &[(change, 130_000)]);
            let rival = payment(&[coin(&funding, 1)], &[(foreign_script(), 50_000)]);
            wallet.transaction_added_to_mempool(&kept_out, NOW).unwrap();
            wallet
                .transaction_removed_from_mempool(&kept_out.txid())
                .unwrap();
            Scene {
                chain,
                wallet,
                funding,
                kept_out,
                rival,
            }
        }

        fn rivals(&self) -> Vec<Txid> {
            let kept_out = self.kept_out.txid();
            let rivals = self.wallet.mempool_rivals_of(&kept_out);
            rivals.copied().collect()
        }

        fn is_first_coin_spent(&self) -> bool {
            self.wallet.is_spent(&coin(&self.funding, 0))
        }
    }

    #[test]
    fn passing_the_coins_that_a_payment_kept_out_alone_spends_are_free() {
        let mut scene = Scene::new();
        assert!(scene.is_first_coin_spent());

        let rival = scene.rival.clone();
        scene
            .wallet
            .transaction_added_to_mempool(&rival, NOW)
            .unwrap();

        assert_eq!(scene.rivals(), [rival.txid()]);
        assert!(!scene.is_first_coin_spent());
        let first = scene.wallet.spend_type_of(&coin(&scene.funding, 0));
        assert_eq!(first, SpendType::Unspent);
        let second = scene.wallet.spend_type_of(&coin(&scene.funding, 1));
        assert_eq!(second, SpendType::Mempool);
    }

    #[test]
    fn inverse_a_rival_that_leaves_the_mempool_lets_the_payment_come_back() {
        let mut scene = Scene::new();
        let rival = scene.rival.clone();
        scene
            .wallet
            .transaction_added_to_mempool(&rival, NOW)
            .unwrap();

        scene
            .wallet
            .transaction_removed_from_mempool(&rival.txid())
            .unwrap();

        assert_eq!(scene.rivals(), []);
        assert!(scene.is_first_coin_spent());
    }

    /// Stopped at once, the node finds in the file of its mempool the payment that was replaced since, twice perhaps.
    #[test]
    fn inverse_a_replacement_is_not_kept_out_by_what_it_replaces() {
        let mut scene = Scene::new();
        let first = scene.rival.clone();
        let spent = [coin(&scene.funding, 1)];
        let second = payment(&spent, &[(foreign_script(), 40_000)]);
        let third = payment(&spent, &[(foreign_script(), 30_000)]);
        let wallet = &mut scene.wallet;
        let comments = TransactionComments::default();
        wallet.commit_transaction(&first, comments, NOW).unwrap();
        for (replacement, replaced) in [(&second, &first), (&third, &second)] {
            let replaced = replaced.txid();
            wallet
                .commit_replacement(replacement, &replaced, NOW)
                .unwrap();
        }

        wallet.transaction_added_to_mempool(&first, NOW).unwrap();

        let waiting = wallet.unconfirmed_payments(PaymentAge::Any);
        let waiting: Vec<Txid> = waiting.iter().map(Transaction::txid).collect();
        assert_eq!(waiting, [first.txid(), second.txid(), third.txid()]);
        assert!(wallet.is_kept_out_of_mempool(&third.txid()));
    }

    #[test]
    fn neutral_a_payment_that_shares_no_coin_keeps_nothing_out() {
        let mut scene = Scene::new();
        let stranger = payment(&[], &[(foreign_script(), 1_000)]);

        scene
            .wallet
            .transaction_added_to_mempool(&stranger, NOW)
            .unwrap();

        assert_eq!(scene.rivals(), []);
        assert!(scene.is_first_coin_spent());
    }

    /// Whoever saw the mempool before the block tells of the payment after it: it stays in its block, and keeps nothing
    /// out.
    #[test]
    fn breaking_a_payment_in_a_block_stays_there_when_the_mempool_is_told_late() {
        let mut scene = Scene::new();
        let rival = scene.rival.clone();
        scene.chain.mine(vec![rival.clone()]);
        scene.wallet.catch_up(&scene.chain, NOW).unwrap();

        for late in [rival.clone(), scene.kept_out.clone()] {
            scene
                .wallet
                .transaction_added_to_mempool(&late, NOW)
                .unwrap();
        }

        let state_of = |txid| scene.wallet.transactions()[&txid].state;
        let rival_state = state_of(rival.txid());
        let kept_out_state = state_of(scene.kept_out.txid());
        assert!(
            matches!(rival_state, TransactionState::Confirmed { .. }),
            "{rival_state:?}"
        );
        assert!(
            matches!(kept_out_state, TransactionState::BlockConflicted { .. }),
            "{kept_out_state:?}"
        );
        assert_eq!(scene.rivals(), []);
    }

    /// Its block left the chain: the payment is back in the mempool for good.
    #[test]
    fn inverse_a_payment_whose_block_left_comes_back_to_the_mempool() {
        let mut scene = Scene::new();
        let rival = scene.rival.clone();
        let mined = scene.chain.mine(vec![rival.clone()]);
        scene.wallet.catch_up(&scene.chain, NOW).unwrap();
        let block = scene.chain.read_block(&mined).unwrap();
        let facts = BlockFacts {
            block_hash: mined.block_hash,
            height: mined.height,
            previous_hash: mined.previous_hash,
            date: joining(&block),
            transactions: &block.transactions,
        };
        scene.wallet.block_disconnected(&facts, NOW).unwrap();

        scene
            .wallet
            .transaction_added_to_mempool(&rival, NOW)
            .unwrap();

        let state = scene.wallet.transactions()[&rival.txid()].state;
        assert_eq!(state, TransactionState::InMempool);
        assert_eq!(scene.rivals(), [rival.txid()]);
    }

    /// In a block, the rival is no longer in the mempool: the block is what the payment conflicts with.
    #[test]
    fn breaking_a_rival_that_enters_a_block_is_no_rival_of_the_mempool_any_more() {
        let mut scene = Scene::new();
        let rival = scene.rival.clone();
        scene
            .wallet
            .transaction_added_to_mempool(&rival, NOW)
            .unwrap();

        scene.chain.mine(vec![rival]);
        scene.wallet.catch_up(&scene.chain, NOW).unwrap();

        assert_eq!(scene.rivals(), []);
        let state = scene.wallet.transactions()[&scene.kept_out.txid()].state;
        assert!(matches!(state, TransactionState::BlockConflicted { .. }));
        assert!(!scene.is_first_coin_spent());
    }

    #[test]
    fn derived_what_spends_a_payment_kept_out_is_kept_out_with_it() {
        let mut scene = Scene::new();
        let child = payment(&[coin(&scene.kept_out, 0)], &[(foreign_script(), 1_000)]);
        scene
            .wallet
            .transaction_added_to_mempool(&child, NOW)
            .unwrap();
        scene
            .wallet
            .transaction_removed_from_mempool(&child.txid())
            .unwrap();

        let rival = scene.rival.clone();
        scene
            .wallet
            .transaction_added_to_mempool(&rival, NOW)
            .unwrap();

        assert!(scene.wallet.is_kept_out_of_mempool(&child.txid()));
        assert!(!scene.wallet.is_spent(&coin(&scene.kept_out, 0)));
    }

    /// Two children of one unconfirmed parent cannot both be in the mempool, though they share no coin.
    #[test]
    fn derived_the_only_child_of_a_parent_keeps_its_siblings_out() {
        let mut scene = Scene::new();
        let script = receiving_script(&mut scene.wallet);
        let one_child_only = |mut transaction: Transaction| {
            transaction.version = ONE_CHILD_VERSION;
            transaction
        };
        let outputs = [(script.clone(), 70_000), (script, 9_000)];
        let parent = one_child_only(payment(&[coin(&scene.funding, 0)], &outputs));
        let first = one_child_only(payment(&[coin(&parent, 0)], &[(foreign_script(), 1_000)]));
        let second = one_child_only(payment(&[coin(&parent, 1)], &[(foreign_script(), 1_000)]));
        let wallet = &mut scene.wallet;
        wallet.transaction_added_to_mempool(&parent, NOW).unwrap();
        wallet.transaction_added_to_mempool(&first, NOW).unwrap();
        wallet
            .transaction_removed_from_mempool(&first.txid())
            .unwrap();

        wallet.transaction_added_to_mempool(&second, NOW).unwrap();

        let first = first.txid();
        let rivals: Vec<_> = wallet.mempool_rivals_of(&first).copied().collect();
        assert_eq!(rivals, [second.txid()]);
    }
}
