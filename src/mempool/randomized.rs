//! Every mempool entry with its wtxid, side by side in one vector, in no particular order: what
//! compact block reconstruction walks (BIP152).

use std::sync::Arc;

use bitcoin2050_primitives::{Txid, Wtxid};

use super::entry::MempoolEntry;

/// The entries, each with its wtxid.
#[derive(Debug, Default)]
pub(crate) struct RandomizedEntries {
    list: Vec<(Wtxid, Arc<MempoolEntry>)>,
}

impl RandomizedEntries {
    /// Adds `entry` at the end; its place.
    pub(crate) fn push(&mut self, entry: &Arc<MempoolEntry>) -> usize {
        let position = self.list.len();
        self.list.push((entry.wtxid, Arc::clone(entry)));
        position
    }

    /// Removes the entry at `position`, the last one taking its place, and shrinks the vector once
    /// it is less than half full.
    pub(crate) fn remove(&mut self, position: usize) -> Option<Txid> {
        if position >= self.list.len() {
            return None;
        }
        self.list.swap_remove(position);
        if self.list.len().saturating_mul(2) < self.list.capacity() {
            self.list.shrink_to_fit();
        }
        let (_, moved) = self.list.get(position)?;
        Some(moved.txid)
    }

    /// Puts `entry` at `position`, in place of the same transaction's former entry.
    pub(crate) fn replace(&mut self, position: usize, entry: &Arc<MempoolEntry>) {
        if let Some(slot) = self.list.get_mut(position) {
            *slot = (entry.wtxid, Arc::clone(entry));
        }
    }

    /// The entries with their wtxids, in their order.
    pub(crate) fn as_slice(&self) -> &[(Wtxid, Arc<MempoolEntry>)] {
        &self.list
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin2050_primitives::{Hash256, Txid, Wtxid};

    use super::RandomizedEntries;
    use crate::mempool::Mempool;
    use crate::mempool::entry::MempoolEntry;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{
        FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, spending,
    };

    /// `count` real entries, taken from a mempool that accepted them.
    fn entries(count: u8) -> Vec<Arc<MempoolEntry>> {
        let chain = TestChain::with_coins(count);
        let mut mempool = Mempool::new(MempoolOptions::default());
        let mut held = Vec::new();
        for index in 0..count {
            let spend = spending(
                &[confirmed_outpoint(index)],
                &[TEST_COIN_VALUE_SATS - FEE_SATS],
            );
            accept(&mut mempool, &chain, &spend).unwrap();
            held.push(Arc::clone(mempool.entry(&spend.txid()).unwrap()));
        }
        held
    }

    fn txids_of(randomized: &RandomizedEntries) -> Vec<Txid> {
        randomized
            .as_slice()
            .iter()
            .map(|(_, entry)| entry.txid)
            .collect()
    }

    #[test]
    fn passing_entries_are_kept_with_their_wtxids_in_order() {
        let held = entries(3);
        let mut randomized = RandomizedEntries::default();

        let positions: Vec<usize> = held.iter().map(|entry| randomized.push(entry)).collect();

        assert_eq!(positions, vec![0, 1, 2]);
        for ((wtxid, kept), entry) in randomized.as_slice().iter().zip(&held) {
            assert_eq!(*wtxid, entry.wtxid);
            assert!(Arc::ptr_eq(kept, entry));
        }
    }

    #[test]
    fn breaking_a_place_beyond_the_end_removes_nothing() {
        let held = entries(2);
        let mut randomized = RandomizedEntries::default();
        randomized.push(&held[0]);
        randomized.push(&held[1]);

        assert_eq!(randomized.remove(2), None);
        assert_eq!(txids_of(&randomized), vec![held[0].txid, held[1].txid]);
    }

    /// Removing the last entry moves nothing.
    #[test]
    fn neutral_removing_the_last_entry_moves_no_other() {
        let held = entries(3);
        let mut randomized = RandomizedEntries::default();
        for entry in &held {
            randomized.push(entry);
        }

        assert_eq!(randomized.remove(2), None);
        assert_eq!(txids_of(&randomized), vec![held[0].txid, held[1].txid]);
    }

    /// An entry pushed then removed leaves the others as they were, the last one moved into its
    /// place and named.
    #[test]
    fn inverse_a_removed_entry_is_replaced_by_the_last_which_is_named() {
        let held = entries(4);
        let mut randomized = RandomizedEntries::default();
        for entry in &held {
            randomized.push(entry);
        }

        let moved = randomized.remove(1);

        assert_eq!(moved, Some(held[3].txid));
        assert_eq!(
            txids_of(&randomized),
            vec![held[0].txid, held[3].txid, held[2].txid]
        );
    }

    /// A replaced entry keeps its place, with the new entry's wtxid; the vector shrinks once less
    /// than half full.
    #[test]
    fn derived_a_replacement_keeps_the_place_and_the_vector_shrinks() {
        let held = entries(8);
        let mut randomized = RandomizedEntries::default();
        for entry in &held {
            randomized.push(entry);
        }
        let mut replacement = MempoolEntry::clone(&held[2]);
        replacement.wtxid = Wtxid::from_hash(Hash256::from_bytes([9; 32]));
        let replacement = Arc::new(replacement);

        randomized.replace(2, &replacement);
        for _ in 0..5 {
            randomized.remove(0);
        }

        assert!(randomized.as_slice().len() * 2 >= randomized.list.capacity());
        let kept_replacement = randomized
            .as_slice()
            .iter()
            .find(|(_, entry)| Arc::ptr_eq(entry, &replacement));
        assert_eq!(
            kept_replacement.map(|(wtxid, _)| *wtxid),
            Some(replacement.wtxid)
        );
    }
}
