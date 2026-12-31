//! What the mempool tells its readers: each transaction added and each removed, with the mempool
//! sequence number the node attaches to them.

use bitcoin2050_primitives::{Txid, Wtxid};

/// Why a transaction left the mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemovalReason {
    /// Older than the expiry (`EXPIRY`).
    Expiry,
    /// Evicted to stay under the size limit (`SIZELIMIT`).
    SizeLimit,
    /// No longer valid after a reorganisation (`REORG`).
    Reorg,
    /// Confirmed by a block (`BLOCK`).
    Block,
    /// In conflict with a block's transaction (`CONFLICT`).
    Conflict,
    /// Replaced by a transaction paying more (`REPLACED`).
    Replaced,
}

impl RemovalReason {
    /// The name of the reason.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            RemovalReason::Expiry => "expiry",
            RemovalReason::SizeLimit => "sizelimit",
            RemovalReason::Reorg => "reorg",
            RemovalReason::Block => "block",
            RemovalReason::Conflict => "conflict",
            RemovalReason::Replaced => "replaced",
        }
    }
}

/// A change of the mempool, in the order it happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MempoolEvent {
    /// A transaction entered.
    Added {
        txid: Txid,
        wtxid: Wtxid,
        /// The mempool sequence number of the addition.
        sequence: u64,
    },
    /// A transaction left. The node notifies its listeners of every removal but those of
    /// [`RemovalReason::Block`]; the event is kept for all, the reader filters.
    Removed {
        txid: Txid,
        wtxid: Wtxid,
        /// Why.
        reason: RemovalReason,
        /// The mempool sequence number of the removal.
        sequence: u64,
    },
}

impl MempoolEvent {
    /// Whether a transaction left for the block that holds it now: whoever hears of the block needs no other word of it.
    #[must_use]
    pub const fn is_confirmation(&self) -> bool {
        matches!(
            self,
            MempoolEvent::Removed {
                reason: RemovalReason::Block,
                ..
            }
        )
    }
}

/// What the fee estimator hears of the mempool, in the order it happened; the follower's runtime
/// adds whether the chain was current ([`crate::fee_estimation`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstimationNote {
    /// A transaction entered.
    Added(AddedForEstimation),
    /// A transaction left other than by a block.
    Removed { txid: Txid },
}

/// A transaction that entered, as the estimator reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddedForEstimation {
    pub txid: Txid,
    pub fee_sats: i64,
    /// Its virtual size.
    pub vsize_vbytes: u64,
    /// The tip's height when it entered.
    pub entry_height: u32,
    /// Whether the mempool's limits applied.
    pub limits: crate::fee_estimation::MempoolLimits,
    /// How it was submitted.
    pub submission: crate::fee_estimation::SubmissionKind,
    /// Whether it has mempool parents, once added.
    pub parents: crate::fee_estimation::MempoolParents,
}
