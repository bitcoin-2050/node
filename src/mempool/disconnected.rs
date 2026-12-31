//! The transactions of the blocks that a reorganisation disconnects, kept until its end: those that the new branch does not
//! confirm go back to the mempool.

use std::collections::{BTreeMap, HashMap};

use bitcoin2050_primitives::{Transaction, Txid};

use super::usage::disconnected_transaction_usage;

/// The memory the disconnected transactions may hold, 20 MB, counted as [`disconnected_transaction_usage`].
const MAX_DISCONNECTED_POOL_USAGE_BYTES: u64 = 20_000_000;

/// One transaction of a disconnected block.
#[derive(Debug, Clone)]
pub struct DisconnectedTransaction {
    pub transaction: Transaction,
    /// Its bytes with witness.
    pub raw_bytes: Vec<u8>,
    pub txid: Txid,
    /// The height of the chain that it comes back on, when its block was the last to leave; `None` for that of the chain at the end.
    pub entry_height: Option<u32>,
}

/// One that waits, with what it counts for in the bound.
#[derive(Debug, Clone)]
struct Waiting {
    disconnected: DisconnectedTransaction,
    usage_bytes: u64,
}

/// The transactions of the blocks disconnected during one reorganisation, oldest first, bounded in
/// memory. A block costs its own transactions alone, however many wait.
#[derive(Debug, Clone, Default)]
pub struct DisconnectedTransactions {
    /// By their place on the chain left, counted down from zero: the blocks are given from the tip down.
    by_place: BTreeMap<i64, Waiting>,
    places: HashMap<Txid, i64>,
    lowest_place: i64,
    usage_bytes: u64,
}

impl DisconnectedTransactions {
    /// An empty pool.
    #[must_use]
    pub fn new() -> DisconnectedTransactions {
        DisconnectedTransactions::default()
    }

    /// Adds the transactions of a disconnected block, blocks given from the tip down: they go
    /// before those already gathered. Past the bound, the most recent leave: their identifiers are returned.
    #[must_use]
    pub fn add_block(&mut self, block_transactions: Vec<DisconnectedTransaction>) -> Vec<Txid> {
        for disconnected in block_transactions.into_iter().rev() {
            self.add_before_the_others(disconnected);
        }
        let mut evicted = Vec::new();
        while self.usage_bytes > MAX_DISCONNECTED_POOL_USAGE_BYTES {
            let Some((_place, most_recent)) = self.by_place.pop_last() else {
                break;
            };
            let txid = most_recent.disconnected.txid;
            self.places.remove(&txid);
            self.usage_bytes = self.usage_bytes.saturating_sub(most_recent.usage_bytes);
            evicted.push(txid);
        }
        evicted
    }

    fn add_before_the_others(&mut self, disconnected: DisconnectedTransaction) {
        // Two coinbases of the first years are in two blocks each: one of them waits.
        self.remove(&disconnected.txid);
        let usage_bytes = disconnected_transaction_usage(&disconnected.transaction);
        self.usage_bytes = self.usage_bytes.saturating_add(usage_bytes);
        self.lowest_place = self.lowest_place.saturating_sub(1);
        self.places.insert(disconnected.txid, self.lowest_place);
        let waiting = Waiting {
            disconnected,
            usage_bytes,
        };
        self.by_place.insert(self.lowest_place, waiting);
    }

    fn remove(&mut self, txid: &Txid) {
        let removed = self
            .places
            .remove(txid)
            .and_then(|place| self.by_place.remove(&place));
        if let Some(waiting) = removed {
            self.usage_bytes = self.usage_bytes.saturating_sub(waiting.usage_bytes);
        }
    }

    /// The memory the node counts for the waiting transactions.
    #[must_use]
    pub fn usage_bytes(&self) -> u64 {
        self.usage_bytes
    }

    /// Drops the transactions a connected block confirms.
    pub fn remove_for_block(&mut self, block_txids: &[Txid]) {
        // Nothing waits outside a reorganisation: no identifier of the block to look for.
        if self.is_empty() {
            return;
        }
        for txid in block_txids {
            self.remove(txid);
        }
    }

    /// Whether no transaction waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_place.is_empty()
    }

    /// The transactions, oldest first, the pool emptied.
    pub fn take(&mut self) -> Vec<DisconnectedTransaction> {
        let taken = std::mem::take(self);
        let mut transactions = Vec::with_capacity(taken.by_place.len());
        for waiting in taken.by_place.into_values() {
            transactions.push(waiting.disconnected);
        }
        transactions
    }
}

#[cfg(test)]
#[path = "disconnected_tests.rs"]
mod tests;
