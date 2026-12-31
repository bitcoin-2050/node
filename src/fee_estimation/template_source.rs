//! What the mempool fee estimator reads at a request, from the chain the follower publishes and the
//! shared mempool.

use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::BlockHash;

use super::TemplateFeeRates;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::service::SharedMempool;
use crate::mining::assembler::selected_chunk_fee_rates;
use crate::mining::clock_now;
use crate::services::chain_view::PublishedChain;

/// The published chain and the shared mempool, read for one estimate.
#[derive(Debug, Clone, Copy)]
pub struct PublishedTemplateFeeRates<'node> {
    /// The chain the follower publishes.
    pub chain: &'node PublishedChain,
    /// The node's mempool.
    pub mempool: &'node SharedMempool,
}

impl TemplateFeeRates for PublishedTemplateFeeRates<'_> {
    fn tip(&self) -> Option<BlockHash> {
        Some(self.chain.tip()?.block_hash)
    }

    fn chunk_fee_rates(&self) -> Option<Vec<FeeRate>> {
        let tip = self.chain.tip()?;
        let height = BlockHeight::new(tip.height.checked_add(1)?);
        let median_time_past = self.chain.median_time_past(&tip);
        let cutoff = UnixTimeSeconds::new(i64::from(median_time_past));
        let mempool = self.mempool.read();
        // A selection that overflows builds no template: the estimator then answers the "Failed to
        // create block template".
        selected_chunk_fee_rates(&mempool, height, cutoff).ok()
    }

    fn floor(&self) -> FeeRate {
        self.mempool
            .read()
            .summary(self.now_seconds())
            .minimum_fee_rate
    }

    fn now_seconds(&self) -> i64 {
        clock_now().seconds()
    }
}
