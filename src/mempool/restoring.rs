//! The transactions of a mempool file taken in again, at the start or on request (`importmempool`).

use std::sync::Arc;

use bitcoin2050_primitives::Txid;

use super::Mempool;
use super::accept::{AcceptArguments, AcceptContext};
use super::persistence::StoredTransaction;

/// What of a file is believed, beside its transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreRules {
    pub times: RestoredTimes,
    pub priorities: RestoredPriorities,
}

/// When a transaction read back is said to have come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoredTimes {
    /// When the file says.
    AsWritten,
    /// Now.
    Now,
}

/// Whether the fees that the file says were added by hand are added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoredPriorities {
    Added,
    Ignored,
}

impl RestoreRules {
    /// The node's own file, read back at the start: it is believed whole.
    pub const OWN_FILE: RestoreRules = RestoreRules {
        times: RestoredTimes::AsWritten,
        priorities: RestoredPriorities::Added,
    };
}

/// What became of the transactions of a file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MempoolLoad {
    /// Accepted again.
    pub accepted: u64,
    /// Refused now.
    pub failed: u64,
    /// Older than the expiry.
    pub expired: u64,
    /// Held already.
    pub already_there: u64,
}

impl MempoolLoad {
    /// This and `other` together.
    #[must_use]
    pub fn and(self, other: MempoolLoad) -> MempoolLoad {
        MempoolLoad {
            accepted: self.accepted.saturating_add(other.accepted),
            failed: self.failed.saturating_add(other.failed),
            expired: self.expired.saturating_add(other.expired),
            already_there: self.already_there.saturating_add(other.already_there),
        }
    }
}

/// Judges each of `transactions` as a new one, unless it is too old to be held.
pub fn restore(
    mempool: &mut Mempool,
    transactions: Vec<StoredTransaction>,
    rules: RestoreRules,
    context: AcceptContext<'_>,
) -> MempoolLoad {
    let expiry_seconds = i64::try_from(mempool.options().expiry.as_secs()).unwrap_or(i64::MAX);
    let oldest_kept = context.now_seconds.saturating_sub(expiry_seconds);
    let mut load = MempoolLoad::default();
    for stored in transactions {
        let entry_time_seconds = match rules.times {
            RestoredTimes::AsWritten => stored.entry_time_seconds,
            RestoredTimes::Now => context.now_seconds,
        };
        let txid = stored.transaction.identifiers().txid;
        add_priority(mempool, txid, stored.fee_delta_sats, rules);
        if entry_time_seconds <= oldest_kept {
            load.expired = load.expired.saturating_add(1);
            continue;
        }
        let outcome = mempool.accept_transaction(
            Arc::unwrap_or_clone(stored.transaction),
            Arc::unwrap_or_clone(stored.raw_bytes),
            context,
            &AcceptArguments::single(entry_time_seconds),
        );
        match outcome {
            Ok(_) => load.accepted = load.accepted.saturating_add(1),
            Err(_) if mempool.contains_txid(&txid) => {
                load.already_there = load.already_there.saturating_add(1);
            }
            Err(_) => load.failed = load.failed.saturating_add(1),
        }
    }
    load
}

/// Adds the fee of a file to `txid`, if the rules say so.
pub fn add_priority(mempool: &mut Mempool, txid: Txid, fee_delta_sats: i64, rules: RestoreRules) {
    if fee_delta_sats == 0 || rules.priorities == RestoredPriorities::Ignored {
        return;
    }
    if let Err(fault) = mempool.prioritise(txid, fee_delta_sats) {
        crate::log_warning!("a priority read back is left out: {fault}");
    }
}
