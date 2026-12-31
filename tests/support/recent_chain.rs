//! A chain whose tip is of today, so that the node takes new blocks as they come.

use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::Block;

use super::{
    COINBASE_MATURITY_BLOCKS, CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS,
    anyone_can_spend, spend,
};

/// Seconds between two blocks of the test chain.
const BLOCK_SPACING_SECONDS: u64 = 600;
/// How many block intervals before now the chain starts: its tip stays within the direct-fetch
/// window of twenty intervals.
const START_INTERVALS_AGO: u64 = 110;

/// A chain whose blocks are recent, so that the node leaves its initial download.
pub(crate) fn recent_base_chain() -> RegtestChain {
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let start_seconds = now_seconds - START_INTERVALS_AGO * BLOCK_SPACING_SECONDS;
    let mut chain = RegtestChain::new();
    chain.mine_at_time(u32::try_from(start_seconds).unwrap());
    chain.mine_empty_blocks(COINBASE_MATURITY_BLOCKS + 1);
    chain
}

/// `base` and two more blocks, each spending a mature coinbase: a transaction no mempool of the
/// node holds.
pub(crate) fn extended(base: &RegtestChain) -> RegtestChain {
    let mut chain = base.clone();
    for spent_height in [1, 2] {
        let coinbase = base.coinbase_outpoint(spent_height);
        let paid = anyone_can_spend(SUBSIDY_SATS - FEE_SATS);
        chain.mine(vec![spend(&[coinbase], vec![paid])], CoinbaseClaim::Subsidy);
    }
    chain
}

pub(crate) fn decoded_blocks(chain: &RegtestChain) -> Vec<Block> {
    chain
        .block_bytes()
        .iter()
        .map(|bytes| Block::decode_exact(bytes).unwrap())
        .collect()
}
