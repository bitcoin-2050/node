//! The payments that wait and touch some scripts: they pay one, or spend a coin that one locks. All of it is read from what the mempool
//! holds already, so that looking for an address costs no reading of coins, however many payments wait.

use std::sync::Arc;

use bitcoin2050_block_template::graph::ChunkKey;
use bitcoin2050_primitives::{OutPoint, Txid};

use super::Mempool;
use super::entry::MempoolEntry;

/// A coin spent: what it was worth, and its script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpentOutput {
    pub amount_sats: i64,
    pub script_pubkey: Vec<u8>,
}

/// A payment that touches a script looked for, or that may.
#[derive(Debug, Clone)]
pub struct PaymentFound {
    pub entry: Arc<MempoolEntry>,
    /// The coin of each input, in order; `None` for one that the mempool does not hold: the chain alone can tell it.
    pub spent: Vec<Option<SpentOutput>>,
}

/// Where a payment stands in mining order: its chunk, then its place there.
type PlaceInMiningOrder = (ChunkKey, usize);

impl Mempool {
    /// The payments that touch a script that `is_wanted`, in mining order. After a block was taken back, the mempool holds no
    /// confirmed coin of those that waited then ([`Mempool::release_confirmed_coins`]): each of them is given too, its coins unknown.
    #[must_use]
    pub fn payments_touching(&self, is_wanted: impl Fn(&[u8]) -> bool) -> Vec<PaymentFound> {
        let mut found: Vec<_> = self
            .entries
            .values()
            .map(|held| &held.entry)
            .filter(|entry| self.may_touch(entry, &is_wanted))
            .collect();
        found.sort_by_cached_key(|entry| self.place_in_mining_order(&entry.txid));
        let mut payments = Vec::with_capacity(found.len());
        for entry in found {
            let inputs = entry.transaction.inputs.iter();
            let spent = inputs.map(|input| {
                let (amount_sats, script) = self.known_coin(&input.previous_output)?;
                Some(SpentOutput {
                    amount_sats,
                    script_pubkey: script.to_vec(),
                })
            });
            payments.push(PaymentFound {
                spent: spent.collect(),
                entry: Arc::clone(entry),
            });
        }
        payments
    }

    fn may_touch(&self, entry: &MempoolEntry, is_wanted: &impl Fn(&[u8]) -> bool) -> bool {
        let transaction = &entry.transaction;
        let mut outputs = transaction.outputs.iter();
        if outputs.any(|output| is_wanted(&output.script_pubkey)) {
            return true;
        }
        let mut inputs = transaction.inputs.iter();
        inputs.any(|input| {
            self.known_coin(&input.previous_output)
                .is_none_or(|(_amount_sats, script)| is_wanted(script))
        })
    }

    /// The coin at `outpoint`, that a held payment spends: confirmed, or made by another one that waits.
    fn known_coin(&self, outpoint: &OutPoint) -> Option<(i64, &[u8])> {
        if let Some(coin) = self.confirmed_coin(outpoint) {
            let amount_sats = i64::try_from(coin.amount_sats).unwrap_or(i64::MAX);
            return Some((amount_sats, &coin.script_pubkey));
        }
        let parent = self.entry(&outpoint.txid)?;
        let position = usize::try_from(outpoint.output_index).ok()?;
        let output = parent.transaction.outputs.get(position)?;
        Some((output.value.0, &output.script_pubkey))
    }

    fn place_in_mining_order(&self, txid: &Txid) -> Option<PlaceInMiningOrder> {
        let cluster = self.graph.cluster(self.graph.cluster_of(txid)?)?;
        cluster.chunks().iter().find_map(|chunk| {
            let place = chunk.transactions.iter().position(|held| held == txid)?;
            Some((chunk.key, place))
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Transaction, Witness};

    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
        witness_script_hash_output,
    };

    /// `OP_TRUE OP_VERIFY OP_TRUE`: anybody spends it too, and its script is not the one of the other coins.
    const WANTED_WITNESS_SCRIPT: [u8; 3] = [0x51, 0x69, 0x51];

    fn is_wanted(script: &[u8]) -> bool {
        script == witness_script_hash_output(&WANTED_WITNESS_SCRIPT)
    }

    /// A payment to the script wanted, one that spends it, and one that has nothing to do with it.
    struct Scene {
        mempool: Mempool,
        payer: Transaction,
        spender: Transaction,
    }

    fn scene() -> Scene {
        let chain = TestChain::with_coins(2);
        let mut mempool = Mempool::new(MempoolOptions::default());
        let mut payer = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        payer.outputs[0].script_pubkey = witness_script_hash_output(&WANTED_WITNESS_SCRIPT).into();
        let left_sats = TEST_COIN_VALUE_SATS - 2 * FEE_SATS;
        let mut spender = spending(&[output_of(&payer, 0)], &[left_sats]);
        spender.inputs[0].witness = Witness::from_items(vec![WANTED_WITNESS_SCRIPT.to_vec()]);
        let stranger = spending(&[confirmed_outpoint(1)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        for transaction in [&payer, &spender, &stranger] {
            accept(&mut mempool, &chain, transaction).unwrap();
        }
        Scene {
            mempool,
            payer,
            spender,
        }
    }

    fn txids_of(payments: &[PaymentFound]) -> Vec<Txid> {
        payments.iter().map(|payment| payment.entry.txid).collect()
    }

    #[test]
    fn passing_a_payment_is_found_by_what_it_pays_and_by_what_it_spends() {
        let scene = scene();

        let payments = scene.mempool.payments_touching(is_wanted);

        let expected = [scene.payer.txid(), scene.spender.txid()];
        assert_eq!(txids_of(&payments), expected);
        let coin_of_the_payer = SpentOutput {
            amount_sats: scene.payer.outputs[0].value.0,
            script_pubkey: witness_script_hash_output(&WANTED_WITNESS_SCRIPT),
        };
        assert_eq!(payments[1].spent, [Some(coin_of_the_payer)]);
    }

    /// Each one given would have its coins copied, and those of the chain read again, for nothing.
    #[test]
    fn breaking_a_payment_that_touches_nothing_wanted_is_not_given() {
        let payments = scene().mempool.payments_touching(|_script| false);

        assert_eq!(payments.len(), 0);
    }

    /// Whoever looks for a script must not be told that nothing waits because the mempool forgot a coin.
    #[test]
    fn neutral_a_payment_whose_coin_is_no_longer_held_is_given_with_the_coin_unknown() {
        let mut scene = scene();
        scene.mempool.release_confirmed_coins();

        let payments = scene.mempool.payments_touching(|_script| false);

        assert_eq!(
            payments.len(),
            2,
            "all but the one that spends a waiting one"
        );
        assert!(payments.iter().all(|payment| payment.spent == [None]));
    }

    /// Whatever the fees, alone or one behind the other.
    #[test]
    fn derived_the_payments_come_in_the_order_of_the_blocks() {
        let chain = TestChain::with_coins(6);
        let mut mempool = Mempool::new(MempoolOptions::default());
        for (index, fee_sats) in [(0, 900), (1, 5_000), (2, 300), (3, 5_000), (4, 1_200)] {
            let parent = spending(
                &[confirmed_outpoint(index)],
                &[TEST_COIN_VALUE_SATS - fee_sats],
            );
            let child_fee_sats = 700 * u64::from(index);
            let left_sats = TEST_COIN_VALUE_SATS - fee_sats - child_fee_sats - 200;
            accept(&mut mempool, &chain, &parent).unwrap();
            accept(
                &mut mempool,
                &chain,
                &spending(&[output_of(&parent, 0)], &[left_sats]),
            )
            .unwrap();
        }

        let payments = mempool.payments_touching(|_script| true);

        let mut in_blocks = Vec::new();
        for chunk in mempool.chunks_in_mining_order() {
            in_blocks.extend(chunk.entries.iter().map(|entry| entry.txid));
        }
        assert_eq!(in_blocks.len(), 10);
        assert_eq!(txids_of(&payments), in_blocks);
    }
}
