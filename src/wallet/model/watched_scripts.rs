//! The blocks that a wallet passes over without reading them: their filters (BIP158) tell that none of its scripts is there.

use bitcoin2050_primitives::Transaction;

use super::Wallet;
use super::catch_up::{ChainBlock, WalletChain};
use super::transaction::TransactionState;

/// The scripts of a wallet, as the filters of the blocks are asked for them.
#[derive(Debug, Clone)]
pub(in crate::wallet) struct WatchedScripts {
    scripts: Vec<Vec<u8>>,
}

/// What the filter of a block tells a wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::wallet) enum FilterAnswer {
    /// The block has none of its scripts.
    PassOver,
    /// It may have one, or has no filter.
    Read,
}

impl WatchedScripts {
    /// Those of `wallet`, when `chain` has filters and `wallet` may pass over a block.
    pub(in crate::wallet) fn when_useful_to(
        wallet: &Wallet,
        chain: &dyn WalletChain,
    ) -> Option<WatchedScripts> {
        if !chain.has_block_filters() || wallet.waits_for_a_payment_of_others() {
            return None;
        }
        Some(WatchedScripts {
            scripts: wallet.every_script(),
        })
    }

    /// Takes the scripts that `wallet` has derived since: a payment to its last ones makes it derive others.
    pub(in crate::wallet) fn follow(&mut self, wallet: &Wallet) {
        if !self.are_all_of(wallet) {
            self.scripts = wallet.every_script();
        }
    }

    /// Whether `wallet` has derived no other since.
    pub(in crate::wallet) fn are_all_of(&self, wallet: &Wallet) -> bool {
        self.scripts.len() == wallet.script_count()
    }

    pub(in crate::wallet) fn answer_for(
        &self,
        chain: &dyn WalletChain,
        block: &ChainBlock,
    ) -> FilterAnswer {
        match chain.may_have_one_of(block, &self.scripts) {
            Some(false) => FilterAnswer::PassOver,
            Some(true) | None => FilterAnswer::Read,
        }
    }
}

impl Wallet {
    fn script_count(&self) -> usize {
        let managers = self.managers().values();
        managers.map(|manager| manager.scripts().len()).sum()
    }

    fn every_script(&self) -> Vec<Vec<u8>> {
        let managers = self.managers().values();
        let scripts = managers.flat_map(|manager| manager.scripts().map(|(script, _)| script));
        scripts.cloned().collect()
    }

    /// Whether a payment that is in no block yet spends coins of others. Whoever made it may spend them elsewhere instead: a block then takes this
    /// payment from the wallet, and has none of its scripts.
    fn waits_for_a_payment_of_others(&self) -> bool {
        self.transactions().values().any(|known| {
            let is_waiting = matches!(
                known.state,
                TransactionState::InMempool | TransactionState::Inactive { .. }
            );
            is_waiting && !known.is_coinbase() && self.spends_coins_of_others(&known.transaction)
        })
    }

    fn spends_coins_of_others(&self, transaction: &Transaction) -> bool {
        let mut spent = transaction
            .inputs
            .iter()
            .map(|input| &input.previous_output);
        spent.any(|outpoint| self.own_output_at(outpoint).is_none())
    }
}
