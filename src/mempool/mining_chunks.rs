//! The mempool as a block template reads it: its chunks in the mining order, best first.

use std::sync::Arc;

use bitcoin2050_block_template::graph::ChunkKey;
use bitcoin2050_block_template::units::{Sats, SigopCost, WeightUnits};
use bitcoin2050_block_template::{
    ChunkEntries, ChunkSource, MempoolEntry as TemplateEntry, MiningChunk as TemplateChunk,
    MissingEntry,
};
use bitcoin2050_primitives::{TransactionIdentifiers, Txid};

use super::Mempool;
use super::entry::MempoolEntry;

impl ChunkSource for Mempool {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<TemplateChunk, MissingEntry>> {
        self.graph
            .chunks_in_mining_order()
            .filter_map(|key| self.template_chunk(key))
    }
}

impl Mempool {
    /// The held transaction `txid` as a template carries it.
    pub(crate) fn entry_for_templates(&self, txid: &Txid) -> Option<Arc<TemplateEntry>> {
        self.entry(txid)?.for_templates.clone()
    }

    /// The held transactions `txids`, those of a chunk, as a template carries them.
    pub(super) fn entries_for_templates(
        &self,
        txids: &[Txid],
    ) -> Result<ChunkEntries, MissingEntry> {
        let entry_of = |txid: &Txid| {
            let entry = self.entry_for_templates(txid);
            entry.ok_or(MissingEntry { txid: *txid })
        };
        txids.iter().map(entry_of).collect()
    }

    /// The chunk `key`; `None` for a key the graph no longer holds, which it never gives.
    fn template_chunk(&self, key: &ChunkKey) -> Option<Result<TemplateChunk, MissingEntry>> {
        let cluster = self.graph.cluster(key.cluster())?;
        let chunks = cluster.chunks();
        let chunk = chunks.get(key.chunk_index())?;
        let entries = match self.entries_for_templates(&chunk.transactions) {
            Ok(entries) => entries,
            Err(missing) => return Some(Err(missing)),
        };
        Some(Ok(TemplateChunk {
            entries,
            fee_and_weight: key.fee_and_weight(),
            cluster: key.cluster(),
            is_last_of_its_cluster: key.chunk_index().saturating_add(1) == chunks.len(),
        }))
    }
}

/// A node mempool entry in the form a template carries; `None` for a negative fee, which no
/// admission lets in.
pub(super) fn template_entry_of(entry: &MempoolEntry) -> Option<TemplateEntry> {
    let fee_sats = u64::try_from(entry.fee_sats).ok()?;
    Some(TemplateEntry {
        // Shared with the mempool, never copied.
        transaction: Arc::clone(&entry.transaction),
        raw_bytes: Arc::clone(&entry.raw_bytes),
        identifiers: TransactionIdentifiers {
            txid: entry.txid,
            wtxid: entry.wtxid,
        },
        fee: Sats::new(fee_sats),
        weight: WeightUnits::new(entry.weight_units),
        sigop_cost: SigopCost::new(entry.sigop_cost),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::test_mempool::{FEE_SATS, TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    fn mempool_of_one() -> (Mempool, Txid) {
        let payment = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        let mut mempool = Mempool::new(MempoolOptions::default());
        mempool.hold_for_tests(&payment);
        (mempool, payment.txid())
    }

    /// What a template takes is what the mempool holds, and the same one for every template.
    #[test]
    fn derived_what_templates_take_of_a_transaction_is_made_once_and_says_the_same() {
        let (mempool, txid) = mempool_of_one();
        let held = mempool.entry(&txid).unwrap();

        let first = mempool.entry_for_templates(&txid).unwrap();
        let second = mempool.entry_for_templates(&txid).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&first.transaction, &held.transaction));
        assert_eq!(Some((*first).clone()), template_entry_of(held));
    }

    /// No block can hold a transaction that pays less than nothing: no template is given it.
    #[test]
    fn breaking_a_negative_fee_makes_nothing_for_templates() {
        let (mempool, txid) = mempool_of_one();
        let mut held = MempoolEntry::clone(mempool.entry(&txid).unwrap());

        held.fee_sats = -1;

        assert_eq!(template_entry_of(&held), None);
    }
}
