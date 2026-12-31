//! What the mempool reads of the chain: the coins at the active tip and the tip's context.

use bitcoin2050_primitives::{BlockHash, OutPoint};
use bitcoin2050_script::ScriptFlags;

/// An unspent output of the chain, as the mempool's checks read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainCoin {
    /// Its value.
    pub amount_sats: u64,
    /// Its locking script.
    pub script_pubkey: Vec<u8>,
    /// The height of the block that created it.
    pub height: u32,
    /// Whether a coinbase created it (maturity, BIP34).
    pub is_coinbase: bool,
}

/// The active chain's tip, as the mempool's checks read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTip {
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    /// Its median time past (BIP113), the cutoff of the next block's lock times.
    pub median_time_past_seconds: i64,
}

/// The chain under the mempool: the coins at the tip, and the tip's context.
pub trait ChainView {
    /// The unspent output `outpoint` at the tip, or `None` (spent, or never created).
    fn coin(&self, outpoint: &OutPoint) -> Option<ChainCoin>;

    /// The active tip.
    fn tip(&self) -> ChainTip;

    /// The median time past of the active chain's block at `height`, or `None` past the tip:
    /// BIP68's time locks count from the block before a coin's.
    fn median_time_past_at(&self, height: u32) -> Option<i64>;

    /// The hash of the active chain's block at `height`, or `None` past the tip: a lock point stays
    /// valid while its block is on the active chain.
    fn block_hash_at(&self, height: u32) -> Option<BlockHash>;

    /// The script flags of the tip block: the mempool checks scripts again under them once the
    /// standard flags pass.
    fn tip_script_flags(&self) -> ScriptFlags;
}
