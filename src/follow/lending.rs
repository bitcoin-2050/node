//! The follower as the background chainstate's lender.

use crate::clock::Instant;

use bitcoin2050_primitives::BlockHash;

use super::{BLOCK_TIMEOUT, Follower};
use crate::block_download::{DownloadError, getdata_for};
use crate::compact_receipt::MAX_BLOCKS_IN_FLIGHT_PER_PEER;
use crate::lent_blocks::{Delivery, LentBlocks, LentCounts, PeerLoad};
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;
use crate::state::UtxoState;

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// The loan the follower lends to, when a background chainstate borrows.
    pub(super) fn lent_loan(&self) -> Option<LentBlocks> {
        self.session
            .loan
            .as_ref()
            .and_then(|role| role.lent())
            .cloned()
    }

    /// Whether a background chainstate still asks for the blocks of its history.
    pub(super) fn is_history_borrowed(&self) -> bool {
        self.lent_loan().is_some_and(|loan| loan.is_open())
    }

    /// The blocks in flight from each peer for the background chainstate: the follower's own
    /// requests share each peer's budget with them.
    pub(super) fn lent_counts(&self) -> LentCounts {
        self.lent_loan()
            .map_or_else(LentCounts::default, |loan| loan.lent_counts())
    }

    /// One round of the loan: each peer that serves every block lent what its budget leaves, the
    /// late ones and the senders of bad copies left.
    pub(super) fn serve_loan(&mut self) {
        let Some(loan) = self.lent_loan() else {
            return;
        };
        self.lend_spare_budgets(&loan);
        self.leave_late_borrowed_peers(&loan);
        self.leave_bad_lent_senders(&loan);
        self.leave_slow_lender(&loan);
    }

    /// `peer` has just connected: one block of the history says whether it gives any.
    pub(super) fn put_lender_on_trial(&self, peer: PeerId) {
        if let Some(loan) = self.lent_loan() {
            loan.put_on_trial(peer);
        }
    }

    /// Leaves the peer that holds the history back most, if one does ([`super::slow_lenders`]).
    fn leave_slow_lender(&mut self, loan: &LentBlocks) {
        let now = Instant::now();
        let slowest = self
            .slow_lenders
            .peer_to_leave(now, &self.session.pool, loan);
        let Some(slowest) = slowest else {
            return;
        };
        crate::log_debug!(
            LogCategory::Bench,
            "history: peer={} gave {} B/s against {} B/s on average: left for another",
            slowest.peer.number(),
            slowest.rate_bytes_per_second,
            slowest.mean_bytes_per_second
        );
        let lagging = DownloadError::LaggingRate {
            rate_bytes_per_second: slowest.rate_bytes_per_second,
            mean_bytes_per_second: slowest.mean_bytes_per_second,
        };
        self.forget_requests_of(slowest.peer);
        self.session
            .pool
            .drop_peer(slowest.peer, DropCause::Download(lagging));
    }

    fn lend_spare_budgets(&mut self, loan: &LentBlocks) {
        let mut loads = Vec::new();
        for peer in self.session.pool.full_history_peers() {
            loads.push(PeerLoad {
                peer,
                active_in_flight: self.in_flight.peer_request_count(peer),
            });
        }
        let requests = loan.lend_round(&loads, MAX_BLOCKS_IN_FLIGHT_PER_PEER, Instant::now());
        for request in requests {
            let Ok(message) = getdata_for(&request.block_hashes) else {
                // At most a peer's budget of hashes, far under the message's bound: the blocks go
                // back to the loan for the next round.
                loan.release_peer(request.peer);
                continue;
            };
            // A peer gone meanwhile is reported by its own event; its loans then go back.
            if !self.session.pool.send(request.peer, message) {
                loan.release_peer(request.peer);
            }
        }
    }

    /// Leaves the peers late with a block lent to them, as with a block of the tip.
    fn leave_late_borrowed_peers(&mut self, loan: &LentBlocks) {
        let now = Instant::now();
        let downloading_peer_count = self.in_flight.downloading_peer_count();
        let patience = self
            .session
            .pool
            .block_patience(BLOCK_TIMEOUT, downloading_peer_count, now);
        for late in loan.release_overdue(now, patience) {
            let timeout = DownloadError::Timeout {
                height: late.height,
                block_hash: late.block_hash,
            };
            self.forget_requests_of(late.peer);
            self.session
                .pool
                .drop_peer(late.peer, DropCause::Download(timeout));
        }
    }

    /// Leaves the peers whose copies the background chainstate refused, for the cause it gave.
    fn leave_bad_lent_senders(&mut self, loan: &LentBlocks) {
        for (peer, cause) in loan.take_bad_senders() {
            self.forget_requests_of(peer);
            self.session.pool.drop_peer(peer, cause);
        }
    }

    /// Offers the loan `peer`'s whole block: `None` when it answered a block lent to that peer; the
    /// bytes back otherwise, for the follower.
    pub(super) fn keep_unless_lent(&mut self, peer: PeerId, payload: Vec<u8>) -> Option<Vec<u8>> {
        let Some(loan) = self.lent_loan() else {
            return Some(payload);
        };
        match loan.deliver(peer, payload) {
            Delivery::Taken => {
                self.session.pool.note_block_given(peer);
                None
            }
            Delivery::NotLent(payload) => Some(payload),
        }
    }

    /// Gives back to the loan the blocks lent to `peer` among `block_hashes`, which it said it does
    /// not have: asked of another peer.
    pub(super) fn take_lent_not_found(&mut self, peer: PeerId, block_hashes: &[BlockHash]) {
        let Some(loan) = self.lent_loan() else {
            return;
        };
        let lent_count = loan.not_found(peer, block_hashes);
        if lent_count > 0 {
            crate::log_debug!(
                LogCategory::Net,
                "peer={} has not {lent_count} block(s) lent to it for the background chainstate: asked of another",
                peer.number()
            );
        }
    }
}
