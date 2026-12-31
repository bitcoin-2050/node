//! What the node tells a wallet that builds a transaction: from the node's fee estimator, mempool
//! and published chain. Without a mempool, the defaults.

use std::collections::BTreeMap;

use bitcoin2050_primitives::{OutPoint, Transaction, Txid};

use crate::fee_estimation::SharedFeeEstimator;
use crate::fee_estimation::block_policy::EstimateMode;
use crate::mempool::fee_rate::FeeRate;
use crate::mempool::options::{
    DEFAULT_DUST_RELAY_FEE_SATS_PER_KILO_VBYTE, DEFAULT_INCREMENTAL_RELAY_FEE_SATS_PER_KILO_VBYTE,
    DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE,
};
use crate::mempool::parent_fees::LowFeeParents;
use crate::mempool::service::{MempoolClient, SharedMempool};
use crate::rpc::table::CallScope;
use crate::services::chain_view::PublishedChain;
use crate::wallet::model::Wallet;
use crate::wallet::spend::build::{DEFAULT_PACKAGE_LIMITS, SpendEnvironment};
use crate::wallet::spend::fees::{FeeEstimate, WalletFeeSource};
use crate::wallet::spend::selection::MempoolFootprint;

/// The node's estimator, mempool and chain, for one build.
#[derive(Debug, Clone, Copy)]
pub struct NodeSpendEnvironment<'scope> {
    /// The fee estimator, when the node runs one.
    pub fee_estimator: Option<&'scope SharedFeeEstimator>,
    /// The mempool, when the node runs one.
    pub mempool: Option<&'scope SharedMempool>,
    /// The published chain.
    pub chain: &'scope PublishedChain,
}

impl<'scope> NodeSpendEnvironment<'scope> {
    /// What the node of `scope` runs.
    #[must_use]
    pub fn from_scope(scope: &CallScope<'scope>) -> NodeSpendEnvironment<'scope> {
        let context = scope.context;
        NodeSpendEnvironment {
            fee_estimator: context.fee_estimator.as_ref(),
            mempool: context.mempool.as_ref().map(MempoolClient::shared),
            chain: &context.chain,
        }
    }

    /// The increment a replacement adds to what it replaces.
    #[must_use]
    pub fn incremental_relay_fee_rate(&self) -> FeeRate {
        match self.mempool {
            Some(mempool) => mempool.read().options().incremental_relay_fee_rate,
            None => FeeRate::per_kilo_vbyte(DEFAULT_INCREMENTAL_RELAY_FEE_SATS_PER_KILO_VBYTE),
        }
    }

    /// Whether the mempool holds a transaction that spends an output of `txid`.
    #[must_use]
    pub fn has_children_in_mempool(&self, txid: &Txid) -> bool {
        self.mempool
            .is_some_and(|mempool| !mempool.read().children_of(txid).is_empty())
    }
}

impl WalletFeeSource for NodeSpendEnvironment<'_> {
    fn fee_estimate(&self, target_blocks: u32, is_conservative: bool) -> Option<FeeEstimate> {
        let estimator = self.fee_estimator?;
        let mode = if is_conservative {
            EstimateMode::Conservative
        } else {
            EstimateMode::Economical
        };
        let estimation = estimator.fee_rate_estimate(target_blocks, mode).ok()?;
        Some(FeeEstimate {
            fee_rate: estimation.fee_rate,
            returned_target_blocks: estimation.returned_target_blocks,
        })
    }

    fn maximum_target_blocks(&self) -> u32 {
        self.fee_estimator
            .map_or(0, SharedFeeEstimator::maximum_target_blocks)
    }

    fn mempool_minimum_fee_rate(&self) -> FeeRate {
        let Some(mempool) = self.mempool else {
            return FeeRate::ZERO;
        };
        let now_seconds = crate::rpc::methods::now_seconds();
        mempool.read().minimum_fee_rate_at(now_seconds)
    }

    fn relay_minimum_fee_rate(&self) -> FeeRate {
        match self.mempool {
            Some(mempool) => mempool.read().options().min_relay_fee_rate,
            None => FeeRate::per_kilo_vbyte(DEFAULT_MIN_RELAY_FEE_SATS_PER_KILO_VBYTE),
        }
    }

    fn relay_dust_fee_rate(&self) -> FeeRate {
        match self.mempool {
            Some(mempool) => mempool.read().options().dust_relay_fee_rate,
            None => FeeRate::per_kilo_vbyte(DEFAULT_DUST_RELAY_FEE_SATS_PER_KILO_VBYTE),
        }
    }
}

impl SpendEnvironment for NodeSpendEnvironment<'_> {
    fn ancestry(&self, txid: &Txid) -> MempoolFootprint {
        let Some(mempool) = self.mempool else {
            return MempoolFootprint::default();
        };
        let mempool = mempool.read();
        if mempool.entry(txid).is_none() {
            return MempoolFootprint::default();
        }
        MempoolFootprint {
            ancestors: mempool.ancestors_of(txid).len().saturating_add(1),
            cluster_count: mempool.cluster_members(txid).len(),
        }
    }

    fn package_limits(&self) -> (usize, usize) {
        self.mempool.map_or(DEFAULT_PACKAGE_LIMITS, |mempool| {
            mempool.read().options().wallet_package_limits
        })
    }

    fn links_too_many(&self, transaction: &Transaction) -> bool {
        self.mempool
            .is_some_and(|mempool| mempool.read().links_too_many(transaction))
    }

    fn is_initial_download(&self) -> bool {
        self.chain
            .tip()
            .is_none_or(|tip| self.chain.is_catching_up(&tip))
    }

    fn last_block_time(&self, wallet: &Wallet) -> Option<i64> {
        let last_block = wallet.last_block()?;
        let entry = self.chain.entry_of(&last_block.block_hash)?;
        Some(i64::from(entry.header.time))
    }

    fn now_seconds(&self) -> i64 {
        crate::rpc::methods::now_seconds()
    }

    fn missing_parent_fees(
        &self,
        outpoints: &[OutPoint],
        rate: FeeRate,
    ) -> BTreeMap<OutPoint, i64> {
        let Some(mempool) = self.mempool else {
            return BTreeMap::new();
        };
        let parents = LowFeeParents::around(&mempool.read(), outpoints, rate);
        outpoints
            .iter()
            .map(|outpoint| (*outpoint, parents.missing_fee_of(&outpoint.txid)))
            .collect()
    }

    fn missing_parent_fee_of_all(&self, outpoints: &[OutPoint], rate: FeeRate) -> i64 {
        let Some(mempool) = self.mempool else {
            return 0;
        };
        let parents = LowFeeParents::around(&mempool.read(), outpoints, rate);
        parents.missing_fee_of_all(outpoints.iter().map(|outpoint| outpoint.txid))
    }
}
