//! The mempool compared with itself and with the coins under it (`-checkmempool`): its indexes hold the same payments, each payment spends coins
//! that are there and that nobody else spends, the order of mining puts no payment before those it follows, and the totals are the sums.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::sync::Arc;

use bitcoin2050_primitives::{OutPoint, Txid};
use bitcoin2050_validation::verify::COINBASE_MATURITY_BLOCKS;

use super::chain_view::{ChainCoin, ChainView};
use super::entry::MempoolEntry;
use super::{HeldEntry, Mempool, entry_usage};

/// A part of the mempool that holds each payment once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolPart {
    /// The payments by their identifier with signatures.
    ByWtxid,
    /// The list that the reconstruction of blocks walks.
    ShuffledList,
    /// The payments by the time they came at.
    ByTime,
    /// The graph of the payments that follow others.
    Graph,
}

impl fmt::Display for MempoolPart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            MempoolPart::ByWtxid => "the index by wtxid",
            MempoolPart::ShuffledList => "the shuffled list",
            MempoolPart::ByTime => "the index by time",
            MempoolPart::Graph => "the graph",
        })
    }
}

/// What the mempool counts as it changes, and could count again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolTotal {
    SizeVbytes,
    FeeSats,
    UsageBytes,
    GraphUsageBytes,
    /// The outputs spent by the payments that wait.
    SpentOutputs,
}

/// The first thing found that does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokenMempool {
    /// `part` holds as many payments as `held`, and there are `expected`.
    Count {
        part: MempoolPart,
        held: usize,
        expected: usize,
    },
    /// `part` does not say of this payment what the payment says of itself.
    Misplaced { part: MempoolPart, txid: Txid },
    /// A payment that makes the coins of a block waits for a block.
    Coinbase { txid: Txid },
    /// An output that `txid` spends is noted as spent by nobody, or by another.
    SpenderUnknown { txid: Txid, outpoint: OutPoint },
    /// An output that `txid` spends is neither in the chain nor of a payment that waits, or may not be spent yet.
    CoinMissing { txid: Txid, outpoint: OutPoint },
    /// The fee kept is not what the coins spent leave.
    Fee {
        txid: Txid,
        kept_sats: i64,
        expected_sats: i128,
    },
    /// A payment is mined before one that it follows.
    MinedTooEarly { txid: Txid },
    /// Payments that follow one another are more, or heavier, than the limits let.
    ClusterTooLarge { txid: Txid },
    Total {
        total: MempoolTotal,
        kept: i128,
        expected: i128,
    },
}

impl fmt::Display for BrokenMempool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrokenMempool::Count {
                part,
                held,
                expected,
            } => write!(
                formatter,
                "{part} holds {held} transactions, the mempool {expected}"
            ),
            BrokenMempool::Misplaced { part, txid } => {
                write!(formatter, "{part} does not hold {txid} as it is")
            }
            BrokenMempool::Coinbase { txid } => {
                write!(formatter, "{txid} is the coinbase of a block")
            }
            BrokenMempool::SpenderUnknown { txid, outpoint } => write!(
                formatter,
                "{txid} is not noted as what spends {}:{}",
                outpoint.txid, outpoint.output_index
            ),
            BrokenMempool::CoinMissing { txid, outpoint } => write!(
                formatter,
                "{txid} spends {}:{}, which is not there to be spent",
                outpoint.txid, outpoint.output_index
            ),
            BrokenMempool::Fee {
                txid,
                kept_sats,
                expected_sats,
            } => write!(
                formatter,
                "{txid} pays {expected_sats} satoshis of fees, not {kept_sats}"
            ),
            BrokenMempool::MinedTooEarly { txid } => {
                write!(formatter, "{txid} is mined before what it follows")
            }
            BrokenMempool::ClusterTooLarge { txid } => {
                write!(formatter, "the cluster of {txid} is past the limits")
            }
            BrokenMempool::Total {
                total,
                kept,
                expected,
            } => write!(formatter, "{total:?} is {expected}, not {kept}"),
        }
    }
}

impl std::error::Error for BrokenMempool {}

/// What the payments add up to, one after the other.
#[derive(Default)]
struct Sums {
    vsize_vbytes: i128,
    fee_sats: i128,
    usage_bytes: i128,
    inputs: i128,
}

impl Mempool {
    /// Compares the mempool with itself, and with the coins of `chain`.
    ///
    /// # Errors
    ///
    /// The first thing that does not hold.
    pub fn check(&self, chain: &dyn ChainView) -> Result<(), BrokenMempool> {
        self.check_counts()?;
        let mut sums = Sums::default();
        for (txid, held) in &self.entries {
            self.check_places(txid, held)?;
            self.check_coins(chain, &held.entry)?;
            sums.add(&held.entry);
        }
        self.check_mining_order()?;
        self.check_totals(&sums)
    }

    fn check_counts(&self) -> Result<(), BrokenMempool> {
        let expected = self.entries.len();
        for (part, held) in [
            (MempoolPart::ByWtxid, self.txid_by_wtxid.len()),
            (
                MempoolPart::ShuffledList,
                self.randomized_entries.as_slice().len(),
            ),
            (MempoolPart::ByTime, self.entries_by_time.len()),
            (MempoolPart::Graph, self.graph.transaction_count()),
        ] {
            if held != expected {
                return Err(BrokenMempool::Count {
                    part,
                    held,
                    expected,
                });
            }
        }
        Ok(())
    }

    /// Whether each index says of the payment what it says of itself.
    fn check_places(&self, txid: &Txid, held: &HeldEntry) -> Result<(), BrokenMempool> {
        let entry = &held.entry;
        let shuffled = self.randomized_entries.as_slice();
        let is_in_the_list = shuffled
            .get(held.randomized_position)
            .is_some_and(|(wtxid, listed)| *wtxid == entry.wtxid && Arc::ptr_eq(listed, entry));
        let by_time = self.entries_by_time.get(&held.place_in_time);
        for (part, is_right) in [
            (
                MempoolPart::ByWtxid,
                self.txid_by_wtxid.get(&entry.wtxid) == Some(txid),
            ),
            (MempoolPart::ShuffledList, is_in_the_list),
            (MempoolPart::ByTime, by_time == Some(txid)),
            (MempoolPart::Graph, self.is_graph_right_about(entry)),
        ] {
            if !is_right {
                return Err(BrokenMempool::Misplaced { part, txid: *txid });
            }
        }
        Ok(())
    }

    /// Whether the graph has `entry`, and the payments that spend its outputs as those that follow it.
    fn is_graph_right_about(&self, entry: &MempoolEntry) -> bool {
        let followers: BTreeSet<Txid> = self
            .graph
            .children_of(&entry.txid)
            .iter()
            .copied()
            .collect();
        let spenders = self.spenders.of_outputs_of(&entry.txid);
        self.graph.cluster_of(&entry.txid).is_some() && followers.into_iter().eq(spenders)
    }

    /// Whether each coin that `entry` spends is there for it alone, and whether they leave the fee that is kept.
    fn check_coins(
        &self,
        chain: &dyn ChainView,
        entry: &MempoolEntry,
    ) -> Result<(), BrokenMempool> {
        let txid = entry.txid;
        if entry.transaction.is_coinbase() {
            return Err(BrokenMempool::Coinbase { txid });
        }
        let mut left_sats: i128 = 0;
        for input in &entry.transaction.inputs {
            let outpoint = input.previous_output;
            if self.spenders.spender_of(&outpoint) != Some(txid) {
                return Err(BrokenMempool::SpenderUnknown { txid, outpoint });
            }
            let amount_sats = self
                .amount_to_spend(chain, &outpoint)
                .ok_or(BrokenMempool::CoinMissing { txid, outpoint })?;
            left_sats += amount_sats;
        }
        for output in &entry.transaction.outputs {
            left_sats -= i128::from(output.value.0);
        }
        if left_sats != i128::from(entry.fee_sats) {
            return Err(BrokenMempool::Fee {
                txid,
                kept_sats: entry.fee_sats,
                expected_sats: left_sats,
            });
        }
        Ok(())
    }

    /// What `outpoint` holds, when the next block may spend it: an output of a payment that waits, or a coin of the chain.
    fn amount_to_spend(&self, chain: &dyn ChainView, outpoint: &OutPoint) -> Option<i128> {
        if let Some(parent) = self.entries.get(&outpoint.txid) {
            let output_index = usize::try_from(outpoint.output_index).ok()?;
            let output = parent.entry.transaction.outputs.get(output_index)?;
            return Some(output.value.0.into());
        }
        let coin = chain.coin(outpoint)?;
        let next_height = chain.tip().height.saturating_add(1);
        is_mature(&coin, next_height).then_some(coin.amount_sats.into())
    }

    /// Whether each payment comes after those it follows, in clusters within the limits.
    fn check_mining_order(&self) -> Result<(), BrokenMempool> {
        let mut mined = HashSet::with_capacity(self.entries.len());
        for key in self.graph.chunks_in_mining_order() {
            let cluster = self.graph.cluster(key.cluster());
            let chunk = cluster.and_then(|cluster| cluster.chunks().get(key.chunk_index()));
            for txid in chunk.iter().flat_map(|chunk| &chunk.transactions) {
                if !self.follows_only(txid, &mined) {
                    return Err(BrokenMempool::MinedTooEarly { txid: *txid });
                }
                mined.insert(*txid);
            }
            let first = cluster.and_then(|cluster| cluster.linearization().next());
            if let Some(txid) = first.filter(|txid| self.is_cluster_too_large(txid)) {
                return Err(BrokenMempool::ClusterTooLarge { txid });
            }
        }
        if mined.len() != self.entries.len() {
            return Err(BrokenMempool::Count {
                part: MempoolPart::Graph,
                held: mined.len(),
                expected: self.entries.len(),
            });
        }
        Ok(())
    }

    /// Whether the payments that `txid` follows are all in `mined`.
    fn follows_only(&self, txid: &Txid, mined: &HashSet<Txid>) -> bool {
        let Some(held) = self.entries.get(txid) else {
            return false;
        };
        let inputs = &held.entry.transaction.inputs;
        let mut parents = inputs.iter().map(|input| input.previous_output.txid);
        parents.all(|parent| !self.entries.contains_key(&parent) || mined.contains(&parent))
    }

    fn is_cluster_too_large(&self, txid: &Txid) -> bool {
        let cluster_id = self.graph.cluster_of(txid);
        let Some(cluster) = cluster_id.and_then(|cluster_id| self.graph.cluster(cluster_id)) else {
            return true;
        };
        let weights = cluster
            .linearization()
            .map(|member| self.graph.weight_units_of(&member));
        let weight_units = weights.fold(0, i64::saturating_add);
        let transaction_count = cluster.transaction_count();
        // One payment alone may be as heavy as it likes: it was taken by itself.
        transaction_count > 1
            && self
                .graph
                .limits()
                .are_exceeded_by(transaction_count, weight_units)
    }

    fn check_totals(&self, sums: &Sums) -> Result<(), BrokenMempool> {
        let spent_outputs = i128::try_from(self.spenders.count()).unwrap_or(i128::MAX);
        for (total, kept, expected) in [
            (
                MempoolTotal::SizeVbytes,
                i128::from(self.total_vsize_vbytes),
                sums.vsize_vbytes,
            ),
            (
                MempoolTotal::FeeSats,
                i128::from(self.total_fee_sats),
                sums.fee_sats,
            ),
            (
                MempoolTotal::UsageBytes,
                i128::from(self.usage_bytes),
                sums.usage_bytes,
            ),
            (
                MempoolTotal::GraphUsageBytes,
                i128::from(self.graph_usage_bytes),
                i128::from(self.graph_usage_recounted()),
            ),
            (MempoolTotal::SpentOutputs, spent_outputs, sums.inputs),
        ] {
            if kept != expected {
                return Err(BrokenMempool::Total {
                    total,
                    kept,
                    expected,
                });
            }
        }
        Ok(())
    }
}

impl Sums {
    fn add(&mut self, entry: &MempoolEntry) {
        let input_count = entry.transaction.inputs.len();
        self.vsize_vbytes += i128::from(entry.vsize_vbytes);
        self.fee_sats += i128::from(entry.fee_sats);
        self.usage_bytes += i128::from(entry_usage(entry));
        self.inputs += i128::try_from(input_count).unwrap_or(i128::MAX);
    }
}

/// Whether the block at `next_height` may spend `coin`.
fn is_mature(coin: &ChainCoin, next_height: u32) -> bool {
    let age_blocks = next_height.saturating_sub(coin.height);
    !coin.is_coinbase || age_blocks >= COINBASE_MATURITY_BLOCKS
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Transaction;

    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{
        FEE_SATS, NOW_SECONDS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint,
        output_of, spending,
    };

    /// A payment of a coin of the chain, and one that follows it.
    struct Family {
        chain: TestChain,
        mempool: Mempool,
        parent: Txid,
        child: Txid,
    }

    fn family() -> Family {
        let chain = TestChain::with_coins(1);
        let mut mempool = Mempool::new(MempoolOptions::default());
        let parent = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let child = spending(
            &[output_of(&parent, 0)],
            &[TEST_COIN_VALUE_SATS - 2 * FEE_SATS],
        );
        accept(&mut mempool, &chain, &parent).unwrap();
        accept(&mut mempool, &chain, &child).unwrap();
        let txid_of = |transaction: &Transaction| transaction.identifiers().txid;
        Family {
            chain,
            parent: txid_of(&parent),
            child: txid_of(&child),
            mempool,
        }
    }

    /// What the check says of the family once `damage` was done to it.
    fn found_after(damage: impl FnOnce(&mut Family)) -> BrokenMempool {
        let mut family = family();
        damage(&mut family);
        family.mempool.check(&family.chain).unwrap_err()
    }

    #[test]
    fn passing_a_mempool_that_holds_together_is_whole() {
        let family = family();
        assert_eq!(family.mempool.check(&family.chain), Ok(()));
    }

    /// A payment missing from one of the indexes, or placed wrong in it.
    #[test]
    fn breaking_an_index_that_lost_a_payment_is_named() {
        let count_of = |part| BrokenMempool::Count {
            part,
            held: 1,
            expected: 2,
        };
        let without_a_wtxid = found_after(|family| {
            let wtxid = family.mempool.entry(&family.child).unwrap().wtxid;
            family.mempool.txid_by_wtxid.remove(&wtxid);
        });
        assert_eq!(without_a_wtxid, count_of(MempoolPart::ByWtxid));
        let without_a_place = found_after(|family| {
            family.mempool.randomized_entries.remove(1);
        });
        assert_eq!(without_a_place, count_of(MempoolPart::ShuffledList));
        let without_a_time = found_after(|family| {
            family.mempool.entries_by_time.pop_first();
        });
        assert_eq!(without_a_time, count_of(MempoolPart::ByTime));
        let without_a_node = found_after(|family| {
            let child = family.child;
            family.mempool.remove_from_graph(&[child]).unwrap();
        });
        assert_eq!(without_a_node, count_of(MempoolPart::Graph));

        let misplaced = found_after(|family| {
            for held in family.mempool.entries.values_mut() {
                held.randomized_position = 0;
            }
        });
        let BrokenMempool::Misplaced { part, .. } = misplaced else {
            panic!("{misplaced:?}");
        };
        assert_eq!(part, MempoolPart::ShuffledList);
    }

    #[test]
    fn breaking_a_coin_that_is_not_there_to_be_spent_is_named() {
        let outpoint = confirmed_outpoint(0);
        let unknown = found_after(|family| family.mempool.spenders.remove(&outpoint));
        let BrokenMempool::SpenderUnknown {
            outpoint: named, ..
        } = unknown
        else {
            panic!("{unknown:?}");
        };
        assert_eq!(named, outpoint);

        // Its coin is spent in the chain, and the payment waits all the same.
        let mut damaged = family();
        let parent = damaged.mempool.entry(&damaged.parent).unwrap().clone();
        damaged.chain.confirm(&parent.transaction);
        let expected = BrokenMempool::CoinMissing {
            txid: damaged.parent,
            outpoint,
        };
        assert_eq!(damaged.mempool.check(&damaged.chain), Err(expected));
    }

    #[test]
    fn breaking_a_fee_that_the_coins_do_not_leave_is_named() {
        let fee = found_after(|family| {
            let held = family.mempool.entries.get_mut(&family.parent).unwrap();
            let mut entry = (*held.entry).clone();
            entry.fee_sats += 1;
            let entry = Arc::new(entry);
            held.entry = Arc::clone(&entry);
            let position = held.randomized_position;
            family.mempool.randomized_entries.replace(position, &entry);
        });
        let BrokenMempool::Fee {
            kept_sats,
            expected_sats,
            ..
        } = fee
        else {
            panic!("{fee:?}");
        };
        assert_eq!(i128::from(kept_sats), expected_sats + 1);
    }

    #[test]
    fn breaking_a_total_that_is_not_the_sum_is_named() {
        let named = [
            (
                found_after(|family| family.mempool.total_vsize_vbytes += 1),
                MempoolTotal::SizeVbytes,
            ),
            (
                found_after(|family| family.mempool.total_fee_sats += 1),
                MempoolTotal::FeeSats,
            ),
            (
                found_after(|family| family.mempool.usage_bytes += 1),
                MempoolTotal::UsageBytes,
            ),
            (
                found_after(|family| family.mempool.graph_usage_bytes += 1),
                MempoolTotal::GraphUsageBytes,
            ),
            (
                found_after(|family| {
                    let stranger = confirmed_outpoint(7);
                    family.mempool.spenders.insert(stranger, family.child);
                }),
                MempoolTotal::SpentOutputs,
            ),
        ];
        for (found, expected) in named {
            let BrokenMempool::Total {
                total,
                kept,
                expected: sum,
            } = found
            else {
                panic!("{found:?}");
            };
            assert_eq!(total, expected);
            assert_eq!(kept, sum + 1);
        }
    }

    #[test]
    fn neutral_an_empty_mempool_is_whole() {
        let mempool = Mempool::new(MempoolOptions::default());
        assert_eq!(mempool.check(&TestChain::with_coins(0)), Ok(()));
    }

    /// The parent confirmed: the child spends a coin of the chain from then on.
    #[test]
    fn inverse_what_a_block_takes_leaves_a_whole_mempool() {
        let mut family = family();
        let parent = family.mempool.entry(&family.parent).unwrap().clone();
        family.chain.confirm(&parent.transaction);
        let height = family.chain.tip().height;
        let confirmed = [(&*parent.transaction, family.parent)];
        let removed = family
            .mempool
            .remove_for_block(confirmed, height, NOW_SECONDS);
        removed.unwrap();

        assert_eq!(family.mempool.len(), 1);
        assert_eq!(family.mempool.check(&family.chain), Ok(()));
    }

    /// The operator reads the line of the log: it names the payment and the coin.
    #[test]
    fn derived_what_is_broken_is_told_with_its_names() {
        let family = family();
        let outpoint = confirmed_outpoint(0);
        let broken = BrokenMempool::CoinMissing {
            txid: family.parent,
            outpoint,
        };
        let expected = format!(
            "{} spends {}:{}, which is not there to be spent",
            family.parent, outpoint.txid, outpoint.output_index
        );
        assert_eq!(broken.to_string(), expected);
    }
}
