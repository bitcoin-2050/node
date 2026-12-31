//! The confirmed coins the mempool's transactions spend, kept in memory while those transactions
//! are held: what the coins cache keeps of them.

use std::mem::size_of;

use bitcoin2050_block_template::identifier_tables::IdentifierMap;
use bitcoin2050_primitives::OutPoint;

use super::chain_view::ChainCoin;

/// What a hash table's entry costs beside its key and value: the control byte and the bucket's
/// share.
const TABLE_OVERHEAD_BYTES_PER_ENTRY: usize = size_of::<usize>();

/// The confirmed coins spent by the mempool's transactions.
#[derive(Debug, Default)]
pub struct ConfirmedCoins {
    coins: IdentifierMap<OutPoint, ChainCoin>,
    usage_bytes: u64,
}

impl ConfirmedCoins {
    /// Keeps `coin`, spent at `outpoint` by a transaction the mempool now holds.
    pub fn hold(&mut self, outpoint: OutPoint, coin: ChainCoin) {
        let added_bytes = entry_usage_bytes(&coin);
        if let Some(previous) = self.coins.insert(outpoint, coin) {
            self.usage_bytes = self
                .usage_bytes
                .saturating_sub(entry_usage_bytes(&previous));
        }
        self.usage_bytes = self.usage_bytes.saturating_add(added_bytes);
    }

    /// Lets go of the coin at `outpoint`, its spender gone from the mempool.
    pub fn release(&mut self, outpoint: &OutPoint) {
        if let Some(released) = self.coins.remove(outpoint) {
            self.usage_bytes = self
                .usage_bytes
                .saturating_sub(entry_usage_bytes(&released));
        }
    }

    /// Lets go of every coin: a block left the chain, and with it the coins its transactions
    /// created.
    pub fn release_all(&mut self) {
        self.coins.clear();
        self.coins.shrink_to_fit();
        self.usage_bytes = 0;
    }

    /// The coin at `outpoint`, if a held transaction spends it.
    #[must_use]
    pub fn coin(&self, outpoint: &OutPoint) -> Option<&ChainCoin> {
        self.coins.get(outpoint)
    }

    /// How many coins are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.coins.len()
    }

    /// Whether no coin is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.coins.is_empty()
    }

    /// The memory the coins take, estimated as the node estimates its coins cache's: counted in the
    /// `-dbcache` bound.
    #[must_use]
    pub fn usage_bytes(&self) -> u64 {
        self.usage_bytes
    }
}

/// One entry's estimated memory: its key, its value, the script's heap, the table's share.
fn entry_usage_bytes(coin: &ChainCoin) -> u64 {
    let entry_bytes = size_of::<OutPoint>()
        .saturating_add(size_of::<ChainCoin>())
        .saturating_add(coin.script_pubkey.capacity())
        .saturating_add(TABLE_OVERHEAD_BYTES_PER_ENTRY);
    u64::try_from(entry_bytes).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Hash256, Txid};

    use super::*;

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([byte; 32])),
            output_index: 0,
        }
    }

    fn coin(amount_sats: u64) -> ChainCoin {
        ChainCoin {
            amount_sats,
            script_pubkey: vec![0x51; 22],
            height: 100,
            is_coinbase: false,
        }
    }

    #[test]
    fn passing_a_held_coin_reads_back_whole() {
        let mut table = ConfirmedCoins::default();

        table.hold(outpoint(1), coin(5_000));

        assert_eq!(table.coin(&outpoint(1)), Some(&coin(5_000)));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn breaking_a_coin_never_held_is_absent() {
        let table = ConfirmedCoins::default();

        assert_eq!(table.coin(&outpoint(2)), None);
        assert!(table.is_empty());
    }

    #[test]
    fn neutral_releasing_an_absent_coin_changes_nothing() {
        let mut table = ConfirmedCoins::default();
        table.hold(outpoint(1), coin(5_000));
        let usage_before = table.usage_bytes();

        table.release(&outpoint(9));

        assert_eq!(table.usage_bytes(), usage_before);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn inverse_hold_then_release_leaves_the_table_empty_at_zero_bytes() {
        let mut table = ConfirmedCoins::default();
        table.hold(outpoint(1), coin(5_000));
        table.hold(outpoint(2), coin(7_000));

        table.release(&outpoint(1));
        table.release(&outpoint(2));

        assert!(table.is_empty());
        assert_eq!(table.usage_bytes(), 0);
    }

    #[test]
    fn derived_holding_the_same_outpoint_twice_counts_its_bytes_once() {
        let mut table = ConfirmedCoins::default();
        table.hold(outpoint(1), coin(5_000));
        let usage_once = table.usage_bytes();

        table.hold(outpoint(1), coin(5_000));

        assert_eq!(table.usage_bytes(), usage_once);
        table.release_all();
        assert_eq!(table.usage_bytes(), 0);
        assert!(table.is_empty());
    }
}
