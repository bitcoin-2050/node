//! The mempool as a block will leave it, read while the block is still validated: what the next template is
//! made of, ready when the verdict comes. The mempool itself does not change.

use bitcoin2050_block_template::graph::{GraphWithout, PlacedChunk};
use bitcoin2050_block_template::identifier_tables::IdentifierSet;
use bitcoin2050_block_template::{ChunkSource, MiningChunk as TemplateChunk, MissingEntry};
use bitcoin2050_primitives::{IdentifiedBlock, OutPoint, Transaction, Txid};

use super::chain_view::ChainCoin;
use super::{Mempool, MempoolFault};

/// A mempool without what a block at `height` confirms or conflicts with.
#[derive(Debug)]
pub struct MempoolAfterBlock<'mempool> {
    mempool: &'mempool Mempool,
    /// The transactions of the block that the mempool holds.
    confirmed: IdentifierSet<Txid>,
    graph: GraphWithout<'mempool>,
    /// How many transactions leave.
    leaving_count: usize,
    height: u32,
}

/// A confirmed coin that the mempool knows, read in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinInMemory<'mempool> {
    /// Its value.
    pub amount_sats: u64,
    /// Its locking script.
    pub script_pubkey: &'mempool [u8],
    /// The height of the block that created it.
    pub height: u32,
    /// Whether a coinbase created it.
    pub is_coinbase: bool,
}

impl Mempool {
    /// How many transactions leave with `block`: those it holds, and those it conflicts with.
    #[must_use]
    pub fn leaving_count_of(&self, block: &IdentifiedBlock) -> usize {
        let (confirmed, conflicting) = self.confirmed_and_conflicting(block);
        let mut leaving = confirmed;
        leaving.extend(self.with_descendants(&conflicting));
        leaving.len()
    }

    /// The mempool once `block`, at `height`, is connected.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn after_block(
        &self,
        block: &IdentifiedBlock,
        height: u32,
    ) -> Result<MempoolAfterBlock<'_>, MempoolFault> {
        let (confirmed, conflicting) = self.confirmed_and_conflicting(block);
        self.after_leaving(confirmed, &conflicting, height)
    }

    /// The transactions held that `block` confirms, and those held that spend what another of its own spends.
    fn confirmed_and_conflicting(
        &self,
        block: &IdentifiedBlock,
    ) -> (IdentifierSet<Txid>, Vec<Txid>) {
        let mut confirmed = IdentifierSet::default();
        confirmed.reserve(block.identifiers().len());
        let mut conflicting = Vec::new();
        let transactions = block.block().transactions.iter();
        for (transaction, identifiers) in transactions.zip(block.identifiers()) {
            if self.contains_txid(&identifiers.txid) {
                // Held, it is itself the one spender of its coins that the mempool knows.
                confirmed.insert(identifiers.txid);
                continue;
            }
            conflicting.extend(self.spenders_of_inputs(transaction));
        }
        (confirmed, conflicting)
    }

    /// The mempool once a block at `height` is connected of which only the transactions `confirmed` are known, all of them
    /// held: the others are taken to conflict with nothing here, which whoever has them must look at.
    ///
    /// # Errors
    ///
    /// [`MempoolFault`] from the graph.
    pub fn after_confirmed(
        &self,
        confirmed: IdentifierSet<Txid>,
        height: u32,
    ) -> Result<MempoolAfterBlock<'_>, MempoolFault> {
        self.after_leaving(confirmed, &[], height)
    }

    /// The coins that the transactions of `block` outside `confirmed` spend. `None` when a template made of
    /// [`Mempool::after_confirmed`] is not that of `block`: a transaction outside takes a coin that one held here spends, as
    /// one that is held itself does, or `confirmed` names one that is not in the block.
    #[must_use]
    pub fn spent_outside_of(
        &self,
        confirmed: &IdentifierSet<Txid>,
        block: &IdentifiedBlock,
    ) -> Option<Vec<OutPoint>> {
        let mut found_count: usize = 0;
        let mut spent = Vec::new();
        let transactions = block.block().transactions.iter().zip(block.identifiers());
        // The coinbase spends nothing.
        for (transaction, identifiers) in transactions.skip(1) {
            if confirmed.contains(&identifiers.txid) {
                found_count = found_count.saturating_add(1);
                continue;
            }
            for input in &transaction.inputs {
                if self.spender_of(&input.previous_output).is_some() {
                    return None;
                }
                spent.push(input.previous_output);
            }
        }
        (found_count == confirmed.len()).then_some(spent)
    }

    fn after_leaving(
        &self,
        confirmed: IdentifierSet<Txid>,
        conflicting: &[Txid],
        height: u32,
    ) -> Result<MempoolAfterBlock<'_>, MempoolFault> {
        let mut leaving = confirmed.clone();
        leaving.extend(self.with_descendants(conflicting));
        let graph = self.graph.without(&leaving).map_err(MempoolFault::Graph)?;
        Ok(MempoolAfterBlock {
            mempool: self,
            confirmed,
            graph,
            leaving_count: leaving.len(),
            height,
        })
    }

    /// The held transactions that spend what `transaction` spends.
    fn spenders_of_inputs(&self, transaction: &Transaction) -> Vec<Txid> {
        let inputs = transaction.inputs.iter();
        inputs
            .filter_map(|input| self.spender_of(&input.previous_output))
            .collect()
    }
}

impl MempoolAfterBlock<'_> {
    /// How many transactions the block takes out, confirmed or in conflict with it.
    #[must_use]
    pub fn leaving_count(&self) -> usize {
        self.leaving_count
    }

    /// The confirmed coin at `outpoint` once the block is connected, if a transaction that stays spends it: one
    /// confirmed before, or created by a transaction of the block the mempool held.
    #[must_use]
    pub fn confirmed_coin(&self, outpoint: &OutPoint) -> Option<ChainCoin> {
        self.coin_in_memory(outpoint).map(|coin| ChainCoin {
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.to_vec(),
            height: coin.height,
            is_coinbase: coin.is_coinbase,
        })
    }

    /// [`MempoolAfterBlock::confirmed_coin`], its script left where it is: a full block asks for thousands of them.
    #[must_use]
    pub fn coin_in_memory(&self, outpoint: &OutPoint) -> Option<CoinInMemory<'_>> {
        if let Some(coin) = self.mempool.confirmed_coin(outpoint) {
            return Some(CoinInMemory {
                amount_sats: coin.amount_sats,
                script_pubkey: &coin.script_pubkey,
                height: coin.height,
                is_coinbase: coin.is_coinbase,
            });
        }
        if !self.confirmed.contains(&outpoint.txid) {
            return None;
        }
        let creator = self.mempool.entry(&outpoint.txid)?;
        let position = usize::try_from(outpoint.output_index).ok()?;
        let output = creator.transaction.outputs.get(position)?;
        Some(CoinInMemory {
            amount_sats: u64::try_from(output.value.0).ok()?,
            script_pubkey: output.script_pubkey.as_slice(),
            height: self.height,
            is_coinbase: false,
        })
    }

    fn template_chunk(&self, chunk: &PlacedChunk<'_>) -> Result<TemplateChunk, MissingEntry> {
        Ok(TemplateChunk {
            entries: self.mempool.entries_for_templates(chunk.transactions)?,
            fee_and_weight: chunk.key.fee_and_weight(),
            cluster: chunk.key.cluster(),
            is_last_of_its_cluster: chunk.is_last_of_its_cluster,
        })
    }
}

impl ChunkSource for MempoolAfterBlock<'_> {
    fn chunks_in_mining_order(&self) -> impl Iterator<Item = Result<TemplateChunk, MissingEntry>> {
        self.graph
            .placed_chunks()
            .map(|chunk| self.template_chunk(&chunk))
    }
}
