//! The mempool as it stood at one moment, for a command that describes it at length.
//!
//! Taking the picture copies references: some milliseconds for a full mempool. Everything that
//! follows from it, who descends from whom and what it all pays, is worked out once the mempool is
//! let go. A change waits for whoever reads the mempool, and whoever comes after waits for that
//! change: held for as long as an answer takes to write, the mempool gives no miner any work.

use std::collections::HashMap;
use std::sync::Arc;

use bitcoin2050_primitives::Txid;

use super::entry::MempoolEntry;
#[cfg(test)]
use super::looks;
use super::service::SharedMempool;
use super::{Mempool, MiningChunk};

/// What a chunk weighs and pays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkTotals {
    /// Signature operations counted.
    pub adjusted_weight_units: i64,
    pub fee_sats: i64,
}

/// A transaction of a picture, with what the mempool alone knows of it.
#[derive(Debug, Clone)]
pub struct PicturedTransaction {
    pub entry: Arc<MempoolEntry>,
    /// Its fee, with what the operator added.
    pub counted_fee_sats: i64,
    /// Those of the chunk it is mined in.
    pub chunk_totals: ChunkTotals,
    pub is_unbroadcast: bool,
}

/// Transactions of the mempool at one moment, those a miner takes first ahead. Whoever is held with
/// one of them, as its ancestor or its descendant, is there too.
#[derive(Debug, Clone, Default)]
pub struct MempoolPicture {
    transactions: Vec<PicturedTransaction>,
}

impl SharedMempool {
    /// Every transaction held, the mempool let go before the picture is given.
    #[must_use]
    pub fn picture(&self) -> MempoolPicture {
        MempoolPicture::of_all(&self.read())
    }

    /// The same of the cluster of `txid` alone, empty when it is not held.
    #[must_use]
    pub fn picture_of_cluster(&self, txid: &Txid) -> MempoolPicture {
        MempoolPicture::of_cluster(&self.read(), txid)
    }
}

impl MempoolPicture {
    /// Every transaction of `mempool`.
    fn of_all(mempool: &Mempool) -> MempoolPicture {
        MempoolPicture::of_chunks(mempool, &mempool.chunks_in_mining_order())
    }

    /// The cluster of `txid`, empty when it is not held.
    fn of_cluster(mempool: &Mempool, txid: &Txid) -> MempoolPicture {
        MempoolPicture::of_chunks(mempool, &mempool.cluster_chunks(txid))
    }

    fn of_chunks(mempool: &Mempool, chunks: &[MiningChunk]) -> MempoolPicture {
        let count = chunks.iter().map(|chunk| chunk.entries.len()).sum();
        let mut transactions = Vec::with_capacity(count);
        for chunk in chunks {
            let chunk_totals = ChunkTotals {
                adjusted_weight_units: chunk.adjusted_weight_units,
                fee_sats: chunk.fee_sats,
            };
            for entry in &chunk.entries {
                transactions.push(PicturedTransaction {
                    entry: Arc::clone(entry),
                    counted_fee_sats: mempool.counted_fee_of(entry),
                    chunk_totals,
                    is_unbroadcast: mempool.is_unbroadcast(&entry.txid),
                });
            }
        }
        MempoolPicture { transactions }
    }

    /// The same, with who spends whom.
    #[must_use]
    pub fn with_relatives(self) -> PictureWithRelatives {
        let mut position_of = HashMap::with_capacity(self.transactions.len());
        for (position, transaction) in self.transactions.iter().enumerate() {
            position_of.insert(transaction.entry.txid, position);
        }
        let mut parents = Vec::with_capacity(self.transactions.len());
        let mut children = vec![Vec::new(); self.transactions.len()];
        for (position, transaction) in self.transactions.iter().enumerate() {
            let parents_of_it = parents_among(&position_of, &transaction.entry);
            for parent in &parents_of_it {
                if let Some(children_of_parent) = children.get_mut(*parent) {
                    children_of_parent.push(position);
                }
            }
            parents.push(parents_of_it);
        }
        PictureWithRelatives {
            transactions: self.transactions,
            position_of,
            parents,
            children,
        }
    }
}

/// The places of the transactions that `entry` spends, each once.
fn parents_among(position_of: &HashMap<Txid, usize>, entry: &MempoolEntry) -> Vec<usize> {
    let mut parents = Vec::new();
    for input in &entry.transaction.inputs {
        if let Some(parent) = position_of.get(&input.previous_output.txid)
            && !parents.contains(parent)
        {
            parents.push(*parent);
        }
    }
    parents
}

/// A [`MempoolPicture`] with who spends whom, each transaction named by its place in the picture.
#[derive(Debug, Clone)]
pub struct PictureWithRelatives {
    transactions: Vec<PicturedTransaction>,
    position_of: HashMap<Txid, usize>,
    parents: Vec<Vec<usize>>,
    children: Vec<Vec<usize>>,
}

impl PictureWithRelatives {
    /// Every transaction, those a miner takes first ahead.
    pub fn members(&self) -> impl Iterator<Item = Member<'_>> {
        (0..self.transactions.len()).filter_map(|position| self.member_at(position))
    }

    /// `txid`, when it is there.
    #[must_use]
    pub fn member(&self, txid: &Txid) -> Option<Member<'_>> {
        self.member_at(*self.position_of.get(txid)?)
    }

    fn member_at(&self, position: usize) -> Option<Member<'_>> {
        #[cfg(test)]
        looks::note();
        Some(Member {
            picture: self,
            position,
            transaction: self.transactions.get(position)?,
        })
    }
}

/// A transaction among its relatives.
#[derive(Debug, Clone, Copy)]
pub struct Member<'picture> {
    picture: &'picture PictureWithRelatives,
    position: usize,
    transaction: &'picture PicturedTransaction,
}

impl<'picture> Member<'picture> {
    #[must_use]
    pub fn transaction(&self) -> &'picture PicturedTransaction {
        self.transaction
    }

    #[must_use]
    pub fn txid(&self) -> &'picture Txid {
        &self.transaction.entry.txid
    }

    /// The transactions it spends, each once.
    #[must_use]
    pub fn parents(&self) -> Vec<Member<'picture>> {
        self.named_in(&self.picture.parents)
    }

    /// Those that spend it, each once.
    #[must_use]
    pub fn children(&self) -> Vec<Member<'picture>> {
        self.named_in(&self.picture.children)
    }

    /// It, then every ancestor of it.
    #[must_use]
    pub fn with_ancestors(self) -> Vec<Member<'picture>> {
        self.with_all_reached_by(Member::parents)
    }

    /// It, then every descendant of it.
    #[must_use]
    pub fn with_descendants(self) -> Vec<Member<'picture>> {
        self.with_all_reached_by(Member::children)
    }

    fn named_in(&self, relatives: &[Vec<usize>]) -> Vec<Member<'picture>> {
        let mut named = Vec::new();
        for position in relatives.get(self.position).into_iter().flatten() {
            named.extend(self.picture.member_at(*position));
        }
        named
    }

    /// A cluster has few transactions: those already reached are looked for in the list itself.
    fn with_all_reached_by(
        self,
        next_of: fn(&Member<'picture>) -> Vec<Member<'picture>>,
    ) -> Vec<Member<'picture>> {
        let mut reached = vec![self];
        let mut looked_at = 0;
        while let Some(member) = reached.get(looked_at).copied() {
            for next in next_of(&member) {
                if !reached.iter().any(|known| known.position == next.position) {
                    reached.push(next);
                }
            }
            looked_at = looked_at.saturating_add(1);
        }
        reached
    }
}

/// What several transactions come to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FamilyTotals {
    pub count: u64,
    pub size_vbytes: u64,
    /// With what the operator added.
    pub fees_sats: i64,
}

impl FamilyTotals {
    #[must_use]
    pub fn over(members: &[Member<'_>]) -> FamilyTotals {
        let mut totals = FamilyTotals::default();
        for member in members {
            let transaction = member.transaction();
            totals.count = totals.count.saturating_add(1);
            totals.size_vbytes = totals
                .size_vbytes
                .saturating_add(transaction.entry.vsize_vbytes);
            totals.fees_sats = totals
                .fees_sats
                .saturating_add(transaction.counted_fee_sats);
        }
        totals
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

    use super::{FamilyTotals, Member};
    use crate::mempool::Mempool;
    use crate::mempool::events::RemovalReason;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::service::SharedMempool;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, output_of, spending,
    };

    const HALF_SATS: u64 = (TEST_COIN_VALUE_SATS - FEE_SATS) / 2;
    const FEE_ADDED_SATS: i64 = 300;

    /// A payment to two, each of whom pays `last`, and `apart`, which has nothing to do with them.
    struct Family {
        shared: SharedMempool,
        first: Txid,
        left: Txid,
        right: Txid,
        last: Txid,
        apart: Txid,
    }

    impl Family {
        fn new() -> Family {
            let first = spending(&[confirmed_outpoint(0)], &[HALF_SATS, HALF_SATS]);
            let left = paying(&[output_of(&first, 0)], HALF_SATS - FEE_SATS);
            let right = paying(&[output_of(&first, 1)], HALF_SATS - FEE_SATS);
            let both = [output_of(&left, 0), output_of(&right, 0)];
            let last = paying(&both, 2 * HALF_SATS - 3 * FEE_SATS);
            let apart = paying(&[confirmed_outpoint(1)], TEST_COIN_VALUE_SATS - FEE_SATS);
            let chain = TestChain::with_coins(2);
            let mut mempool = Mempool::new(MempoolOptions::default());
            for transaction in [&first, &left, &right, &last, &apart] {
                accept(&mut mempool, &chain, transaction).unwrap();
            }
            mempool.prioritise(left.txid(), FEE_ADDED_SATS).unwrap();
            mempool.add_unbroadcast(apart.txid());
            Family {
                shared: SharedMempool::new(mempool),
                first: first.txid(),
                left: left.txid(),
                right: right.txid(),
                last: last.txid(),
                apart: apart.txid(),
            }
        }
    }

    fn paying(spent: &[OutPoint], value_sats: u64) -> Transaction {
        spending(spent, &[value_sats])
    }

    /// Their txids, sorted.
    fn txids_of(members: &[Member<'_>]) -> Vec<Txid> {
        sorted(members.iter().map(|member| *member.txid()).collect())
    }

    fn sorted(mut txids: Vec<Txid>) -> Vec<Txid> {
        txids.sort_unstable();
        txids
    }

    fn sats(amount: u64) -> i64 {
        i64::try_from(amount).unwrap()
    }

    #[test]
    fn passing_a_transaction_reached_by_two_ways_counts_once() {
        let family = Family::new();
        let picture = family.shared.picture().with_relatives();
        let last = picture.member(&family.last).unwrap();
        let everyone = sorted(vec![family.first, family.left, family.right, family.last]);
        let ancestors = last.with_ancestors();
        assert_eq!(txids_of(&ancestors), everyone);
        let totals = FamilyTotals::over(&ancestors);
        assert_eq!(totals.count, 4);
        assert_eq!(totals.fees_sats, sats(4 * FEE_SATS) + FEE_ADDED_SATS);
        let first = picture.member(&family.first).unwrap();
        assert_eq!(txids_of(&first.with_descendants()), everyone);
    }

    #[test]
    fn breaking_a_transaction_that_is_not_held_has_no_picture() {
        let family = Family::new();
        let unknown = paying(&[confirmed_outpoint(9)], TEST_COIN_VALUE_SATS).txid();
        let cluster = family.shared.picture_of_cluster(&unknown).with_relatives();
        assert_eq!(cluster.members().count(), 0);
        assert!(cluster.member(&unknown).is_none());
        let whole = family.shared.picture().with_relatives();
        assert!(whole.member(&unknown).is_none());
    }

    #[test]
    fn neutral_a_picture_taken_does_not_follow_the_mempool() {
        let family = Family::new();
        let picture = family.shared.picture();
        let mut mempool = family.shared.write();
        mempool
            .remove_entries(&[family.apart], RemovalReason::Replaced)
            .unwrap();
        drop(mempool);
        let picture = picture.with_relatives();
        let apart = picture.member(&family.apart).unwrap();
        assert!(apart.transaction().is_unbroadcast);
        assert_eq!(txids_of(&apart.with_ancestors()), vec![family.apart]);
        let taken_since = family.shared.picture().with_relatives();
        assert!(taken_since.member(&family.apart).is_none());
    }

    #[test]
    fn inverse_whoever_spends_a_transaction_is_spent_by_it() {
        let family = Family::new();
        let picture = family.shared.picture().with_relatives();
        for member in picture.members() {
            for parent in member.parents() {
                assert!(txids_of(&parent.children()).contains(member.txid()));
            }
            for child in member.children() {
                assert!(txids_of(&child.parents()).contains(member.txid()));
            }
        }
        let last = picture.member(&family.last).unwrap();
        let sides = sorted(vec![family.left, family.right]);
        assert_eq!(txids_of(&last.parents()), sides);
    }

    #[test]
    fn derived_a_cluster_alone_says_of_its_members_what_the_whole_picture_says() {
        let family = Family::new();
        let whole = family.shared.picture().with_relatives();
        let cluster = family.shared.picture_of_cluster(&family.right);
        let cluster = cluster.with_relatives();
        assert_eq!(cluster.members().count(), 4);
        for alone in cluster.members() {
            let among_all = whole.member(alone.txid()).unwrap();
            let (alone_told, told) = (alone.transaction(), among_all.transaction());
            assert_eq!(alone_told.chunk_totals, told.chunk_totals);
            assert_eq!(alone_told.counted_fee_sats, told.counted_fee_sats);
            assert_eq!(
                FamilyTotals::over(&alone.with_ancestors()),
                FamilyTotals::over(&among_all.with_ancestors())
            );
            assert_eq!(
                FamilyTotals::over(&alone.with_descendants()),
                FamilyTotals::over(&among_all.with_descendants())
            );
        }
    }
}
