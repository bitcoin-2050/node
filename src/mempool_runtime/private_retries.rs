//! The payments sent in private ([`crate::private_broadcast`]) that did not come back in time: each is judged again, then given to
//! one more peer, or given up when no node would take it any more.

use std::sync::Arc;
use std::time::Duration;

use super::MempoolRuntime;
use crate::address_book::random_below;
use crate::clock::{self, Instant};
use crate::logging::LogCategory;
use crate::mempool::Mempool;
use crate::mempool::accept::{AcceptArguments, AcceptContext, AcceptFailure};
use crate::private_broadcast::{PrivateBroadcast, PrivatePayment};

/// The shortest time between two looks, and what is added to it at random: nobody can tell this node by its regularity.
const SHORTEST_INTERVAL: Duration = Duration::from_mins(2);
const INTERVAL_SPREAD_MS: usize = 60_000;
/// How many payments a turn of the loop judges: their scripts take time.
const JUDGED_PER_TURN: usize = 16;

/// The payments sent in private, and those to judge again.
#[derive(Debug, Default)]
pub(super) struct PrivateRetries {
    broadcast: Option<PrivateBroadcast>,
    /// `None` before the first look.
    next_look_at: Option<Instant>,
    to_judge: Vec<Arc<PrivatePayment>>,
}

impl PrivateRetries {
    pub(super) fn has_some_to_judge(&self) -> bool {
        !self.to_judge.is_empty()
    }

    /// Takes the payments that are late, when it is time to look.
    pub(super) fn look_when_due(&mut self) {
        let now = Instant::now();
        let Some(broadcast) = &self.broadcast else {
            return;
        };
        if self.has_some_to_judge() || self.next_look_at.is_some_and(|due_at| now < due_at) {
            return;
        }
        let spread_ms = u64::try_from(random_below(INTERVAL_SPREAD_MS)).unwrap_or(0);
        self.next_look_at = Some(now + SHORTEST_INTERVAL + Duration::from_millis(spread_ms));
        self.to_judge = broadcast.late_payments(clock::now());
    }

    /// Judges some of them against `held`, which keeps none.
    pub(super) fn judge_some(&mut self, held: &mut Mempool, context: AcceptContext<'_>) {
        let Some(broadcast) = &self.broadcast else {
            return;
        };
        let left = self.to_judge.len().saturating_sub(JUDGED_PER_TURN);
        for late in self.to_judge.drain(left..) {
            judge(&late, broadcast, held, context);
        }
    }
}

fn judge(
    late: &PrivatePayment,
    broadcast: &PrivateBroadcast,
    held: &mut Mempool,
    context: AcceptContext<'_>,
) {
    let judged = held.accept_transaction(
        late.payment.transaction.clone(),
        late.payment.raw_bytes.clone(),
        context,
        &AcceptArguments::test_only(context.now_seconds),
    );
    let PrivatePayment { txid, wtxid, .. } = late;
    match judged {
        Ok(_) if broadcast.plan_one_more_peer(wtxid) => crate::log_debug!(
            LogCategory::PrivateBroadcast,
            "Reattempting broadcast of stale txid={txid} wtxid={wtxid}"
        ),
        Ok(_) => {}
        Err(AcceptFailure::Rejected(rejection)) => {
            crate::log_debug!(
                LogCategory::PrivateBroadcast,
                "txid={txid} wtxid={wtxid} is no longer sent in private: {}",
                rejection.reason.reason()
            );
            broadcast.settle(wtxid);
        }
        // Of the mempool, not of the payment: the next look judges it again.
        Err(AcceptFailure::Fault(fault)) => {
            crate::log_warning!("mempool: a payment sent in private is not judged: {fault}");
        }
    }
}

impl MempoolRuntime {
    /// Has the payments of `broadcast`, if the operator wants one, carried without saying where they come from.
    #[must_use]
    pub fn sending_privately(mut self, broadcast: Option<PrivateBroadcast>) -> MempoolRuntime {
        if let Some(broadcast) = &broadcast {
            self.relay.await_private_payments(broadcast.clone());
        }
        self.private_retries.broadcast = broadcast;
        self
    }

    /// The payments sent so, for the peers' pool to carry.
    #[must_use]
    pub fn private_broadcast(&self) -> Option<&PrivateBroadcast> {
        self.private_retries.broadcast.as_ref()
    }
}
