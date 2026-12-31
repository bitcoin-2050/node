//! What a new transaction must add to its fee when the unconfirmed ones it spends from pay less
//! than its own rate: miners take it with its parents or not at all.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use bitcoin2050_primitives::{OutPoint, Txid};

use super::Mempool;
use super::fee_rate::FeeRate;

/// A transaction of the mempool that is not mined yet, in the block imagined here.
#[derive(Debug, Clone)]
struct Unmined {
    fee_sats: i64,
    size_vbytes: i64,
    parents: BTreeSet<Txid>,
}

/// A size and a fee, added up.
#[derive(Debug, Clone, Copy, Default)]
struct Package {
    fee_sats: i64,
    size_vbytes: i64,
}

impl Package {
    fn add(&mut self, transaction: &Unmined) {
        self.fee_sats = self.fee_sats.saturating_add(transaction.fee_sats);
        self.size_vbytes = self.size_vbytes.saturating_add(transaction.size_vbytes);
    }

    /// What it lacks to pay `rate`, negative when it pays more.
    fn lacks(&self, rate: FeeRate) -> i64 {
        rate.fee_for(self.size_vbytes).saturating_sub(self.fee_sats)
    }

    fn rate(&self) -> FeeRate {
        FeeRate::from_fee_and_size(self.fee_sats, self.size_vbytes)
    }
}

/// The transactions around the coins to spend that miners would leave out at a rate.
#[derive(Debug)]
pub struct LowFeeParents {
    rate: FeeRate,
    unmined: BTreeMap<Txid, Unmined>,
}

impl LowFeeParents {
    /// Those around `outpoints` in `mempool`, once every transaction that pays `rate` with its
    /// ancestors is mined. A transaction that spends one of `outpoints` already is about to be
    /// replaced: it counts for nothing, nor do its descendants.
    #[must_use]
    pub fn around(mempool: &Mempool, outpoints: &[OutPoint], rate: FeeRate) -> LowFeeParents {
        let mut replaced: HashSet<Txid> = HashSet::new();
        let mut related: BTreeSet<Txid> = BTreeSet::new();
        for outpoint in outpoints {
            if !mempool.contains_txid(&outpoint.txid) {
                continue;
            }
            if let Some(spender) = mempool.spender_of(outpoint) {
                replaced.extend(mempool.descendants_of(&spender));
                replaced.insert(spender);
            }
            if !related.contains(&outpoint.txid) {
                related.extend(mempool.cluster_members(&outpoint.txid));
            }
        }
        related.retain(|txid| !replaced.contains(txid));
        let mut parents = LowFeeParents {
            rate,
            unmined: related
                .into_iter()
                .filter_map(|txid| Some((txid, unmined_of(mempool, &txid)?)))
                .collect(),
        };
        parents.mine_what_pays_the_rate();
        parents
    }

    /// What spending the outputs of `txid` adds to the fee, 0 when its transaction is confirmed or
    /// pays enough.
    #[must_use]
    pub fn missing_fee_of(&self, txid: &Txid) -> i64 {
        let Some(transaction) = self.unmined.get(txid) else {
            return 0;
        };
        let mut alone = Package::default();
        alone.add(transaction);
        let with_ancestors = self.package_of(&self.with_ancestors([*txid]));
        with_ancestors
            .lacks(self.rate)
            .max(alone.lacks(self.rate))
            .max(0)
    }

    /// What spending the outputs of all of `txids` in one transaction adds to its fee: a parent they
    /// share counts once.
    #[must_use]
    pub fn missing_fee_of_all(&self, txids: impl IntoIterator<Item = Txid>) -> i64 {
        let together = self.with_ancestors(txids);
        self.package_of(&together).lacks(self.rate).max(0)
    }

    /// `txids` and their ancestors, those not mined.
    fn with_ancestors(&self, txids: impl IntoIterator<Item = Txid>) -> BTreeSet<Txid> {
        let mut pending: Vec<Txid> = txids.into_iter().collect();
        let mut found = BTreeSet::new();
        while let Some(txid) = pending.pop() {
            let Some(transaction) = self.unmined.get(&txid) else {
                continue;
            };
            if found.insert(txid) {
                pending.extend(transaction.parents.iter().copied());
            }
        }
        found
    }

    fn package_of(&self, txids: &BTreeSet<Txid>) -> Package {
        let mut package = Package::default();
        for txid in txids {
            if let Some(transaction) = self.unmined.get(txid) {
                package.add(transaction);
            }
        }
        package
    }

    /// Takes out, best first, each transaction that pays the rate with its ancestors, and them with
    /// it.
    fn mine_what_pays_the_rate(&mut self) {
        while let Some(best) = self.best() {
            let mined = self.with_ancestors([best]);
            if self.package_of(&mined).lacks(self.rate) > 0 {
                return;
            }
            for txid in &mined {
                self.unmined.remove(txid);
            }
        }
    }

    /// The transaction a miner would take first: that of the best rate, alone or with its ancestors,
    /// whichever is worse.
    fn best(&self) -> Option<Txid> {
        let mut best: Option<(FeeRate, Txid)> = None;
        for (txid, transaction) in &self.unmined {
            let alone = FeeRate::from_fee_and_size(transaction.fee_sats, transaction.size_vbytes);
            let with_ancestors = self.package_of(&self.with_ancestors([*txid])).rate();
            let rate = if with_ancestors < alone {
                with_ancestors
            } else {
                alone
            };
            // Of two that are equal, the first by txid.
            let is_better = best
                .as_ref()
                .is_none_or(|(best_rate, _)| rate.cmp(best_rate) == Ordering::Greater);
            if is_better {
                best = Some((rate, *txid));
            }
        }
        best.map(|(_, txid)| txid)
    }
}

fn unmined_of(mempool: &Mempool, txid: &Txid) -> Option<Unmined> {
    let entry = mempool.entry(txid)?;
    Some(Unmined {
        fee_sats: mempool.counted_fee_of(entry),
        size_vbytes: i64::try_from(entry.vsize_vbytes).unwrap_or(i64::MAX),
        parents: mempool.parents_of(txid).into_iter().collect(),
    })
}

#[cfg(test)]
#[path = "known_parent_fees_tests.rs"]
mod known_parent_fees_tests;

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::*;

    fn txid(name: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([name; 32]))
    }

    /// The transactions of `described`, each a name, a fee, a size and its parents' names.
    fn parents_at(rate_sats_per_kvb: i64, described: &[(u8, i64, i64, &[u8])]) -> LowFeeParents {
        let unmined = described
            .iter()
            .map(|(name, fee_sats, size_vbytes, parents)| {
                let transaction = Unmined {
                    fee_sats: *fee_sats,
                    size_vbytes: *size_vbytes,
                    parents: parents.iter().map(|parent| txid(*parent)).collect(),
                };
                (txid(*name), transaction)
            });
        let mut parents = LowFeeParents {
            rate: FeeRate::per_kilo_vbyte(rate_sats_per_kvb),
            unmined: unmined.collect(),
        };
        parents.mine_what_pays_the_rate();
        parents
    }

    #[test]
    fn passing_a_parent_that_pays_too_little_is_paid_up_to_the_rate() {
        let parents = parents_at(10_000, &[(1, 200, 200, &[])]);

        assert_eq!(parents.missing_fee_of(&txid(1)), 10 * 200 - 200);
    }

    #[test]
    fn neutral_a_parent_that_pays_the_rate_or_is_confirmed_asks_for_nothing() {
        let parents = parents_at(10_000, &[(1, 2_000, 200, &[])]);

        assert_eq!(parents.missing_fee_of(&txid(1)), 0);
        assert_eq!(parents.missing_fee_of(&txid(9)), 0);
        assert_eq!(parents.missing_fee_of_all([txid(1), txid(9)]), 0);
    }

    /// A child that pays for its parent has them both mined: its other outputs owe nothing.
    #[test]
    fn inverse_a_child_that_pays_for_its_parent_leaves_nothing_to_pay() {
        let parents = parents_at(10_000, &[(1, 200, 200, &[]), (2, 5_000, 200, &[1])]);

        assert_eq!(parents.missing_fee_of(&txid(1)), 0);
        assert_eq!(parents.missing_fee_of(&txid(2)), 0);
    }

    #[test]
    fn derived_a_grandparent_shared_by_two_parents_is_paid_once() {
        let described: [(u8, i64, i64, &[u8]); 3] = [
            (1, 1_000, 1_000, &[]),
            (2, 100, 100, &[1]),
            (3, 100, 100, &[1]),
        ];
        let parents = parents_at(10_000, &described);

        assert_eq!(parents.missing_fee_of(&txid(2)), 9 * 1_100);
        assert_eq!(parents.missing_fee_of(&txid(3)), 9 * 1_100);
        assert_eq!(
            parents.missing_fee_of_all([txid(2), txid(3)]),
            9 * 1_200,
            "the grandparent counts once"
        );
    }

    /// A child worth less than its parent: with it, they pay the rate; alone, it does not.
    #[test]
    fn breaking_a_child_that_lives_on_its_parent_still_owes_its_own_part() {
        let parents = parents_at(10_000, &[(1, 10_000, 200, &[]), (2, 100, 100, &[1])]);

        assert_eq!(parents.missing_fee_of(&txid(1)), 0);
        assert_eq!(parents.missing_fee_of(&txid(2)), 900);
    }
}
