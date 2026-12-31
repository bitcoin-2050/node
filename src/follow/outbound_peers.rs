//! The follower tends the node's own connections, as [`crate::outbound_upkeep`] decides: a peer
//! that stays on an old chain is asked once, then left.

use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::Follower;
use super::announced_blocks::HeaderTurn;
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::outbound_upkeep::{
    Benchmark, ChainSyncStep, ChainSyncWatch, OutboundCandidate, OutboundTimings, TipAge,
    TipFreshness, block_relay_peer_to_leave, full_relay_peer_to_leave,
};
use crate::peer_pool::{AutomaticPeer, ConnectionKind, ExtraFullRelay, PeerId};
use crate::served_chain::is_recent;
use crate::state::UtxoState;

/// Between two rounds: the delays are of minutes, and a round looks at the few peers that the node picked.
const ROUND_INTERVAL: Duration = Duration::from_secs(1);

/// Between two writings of the addresses that answered: what a power cut costs.
const REACHED_WRITE_INTERVAL: Duration = Duration::from_mins(15);

/// The instants of the delays given to a peer that is behind: they go by the seconds of the clock, as in other nodes, so that a
/// delay ends at the same second there and here.
#[derive(Debug)]
struct SecondsOfTheClock {
    started_at: Instant,
    started_seconds: u64,
}

impl SecondsOfTheClock {
    fn starting_at(now: Instant) -> SecondsOfTheClock {
        SecondsOfTheClock {
            started_at: now,
            started_seconds: crate::clock::unix_seconds(),
        }
    }

    fn now(&self) -> Instant {
        let passed_seconds = crate::clock::unix_seconds().saturating_sub(self.started_seconds);
        self.started_at + Duration::from_secs(passed_seconds)
    }
}

/// What the follower remembers of the node's own connections.
#[derive(Debug)]
pub(super) struct OutboundTending {
    timings: OutboundTimings,
    seconds: SecondsOfTheClock,
    chains: ChainSyncWatch,
    tip_age: TipAge,
    seen_tip: Option<BlockHash>,
    next_round_at: Instant,
    next_extra_check_at: Instant,
    next_reached_write_at: Instant,
}

impl OutboundTending {
    pub(super) fn new(timings: OutboundTimings, now: Instant) -> OutboundTending {
        OutboundTending {
            timings,
            seconds: SecondsOfTheClock::starting_at(now),
            chains: ChainSyncWatch::new(timings),
            tip_age: TipAge::new(now, &timings),
            seen_tip: None,
            next_round_at: now,
            next_extra_check_at: now + timings.extra_peer_check,
            next_reached_write_at: now + REACHED_WRITE_INTERVAL,
        }
    }

    /// A peer connected, or gave headers: the time it has to show its chain runs from now, not from the next round.
    pub(super) fn begin_a_round(&mut self, now: Instant) {
        self.next_round_at = now;
    }

    /// Whether a round is due; the next one is then put off. A new tip makes it due: the time of the peers that are behind it
    /// runs from then.
    fn starts_round(&mut self, now: Instant, tip: Option<BlockHash>) -> bool {
        let is_new_tip = self.seen_tip != tip;
        if is_new_tip {
            self.seen_tip = tip;
            self.tip_age.note_change(now);
        }
        if now < self.next_round_at && !is_new_tip {
            return false;
        }
        self.next_round_at = now + ROUND_INTERVAL.min(self.timings.extra_peer_check);
        true
    }

    /// Whether it is time to look for a peer too many.
    fn is_extra_check_due(&mut self, now: Instant) -> bool {
        if now < self.next_extra_check_at {
            return false;
        }
        self.next_extra_check_at = now + self.timings.extra_peer_check;
        true
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// One round, when due.
    pub(super) fn tend_outbound_peers(&mut self) {
        let now = Instant::now();
        let tip_hash = self.active.tip_as_chain_tip().map(|tip| tip.block_hash);
        if !self.outbound.starts_round(now, tip_hash) {
            return;
        }
        let pool = &self.session.pool;
        self.outbound
            .chains
            .keep_connected(|peer| pool.address_of(*peer).is_some());
        self.header_sources
            .keep_connected(|peer| pool.address_of(*peer).is_some());
        self.consider_the_chains(self.outbound.seconds.now());
        if self.outbound.is_extra_check_due(now) {
            self.leave_peers_too_many(now);
        }
        self.look_at_the_tips_age(now);
        if now >= self.outbound.next_reached_write_at {
            self.outbound.next_reached_write_at = now + REACHED_WRITE_INTERVAL;
            self.session.write_reached_addresses_or_tell();
        }
    }

    /// Whether each peer the node chose itself still follows the best chain.
    fn consider_the_chains(&mut self, now: Instant) {
        let tip = Benchmark {
            height: self.active.tip_height(),
            work: self.active.tip_work(),
        };
        for full_relay in self.peers_of(ConnectionKind::OutboundFullRelay) {
            if let Some(best) = self.peer_chains.best_work_of(full_relay) {
                self.outbound
                    .chains
                    .note_headers(full_relay, best, tip.work);
            }
            self.consider_the_chain_of(full_relay, tip, now);
        }
        for block_relay in self.peers_of(ConnectionKind::BlockRelayOnly) {
            self.consider_the_chain_of(block_relay, tip, now);
        }
    }

    fn peers_of(&self, kind: ConnectionKind) -> Vec<PeerId> {
        let connected = self.session.pool.automatic_peers(kind);
        connected.iter().map(|found| found.peer).collect()
    }

    /// One that the node has not asked for headers yet has nothing to show.
    fn consider_the_chain_of(&mut self, peer: PeerId, tip: Benchmark, now: Instant) {
        if self.header_sources.turn_of(peer) == HeaderTurn::Awaited {
            return;
        }
        let best = self.peer_chains.best_work_of(peer);
        let step = self.outbound.chains.consider(peer, best, tip, now);
        match step {
            ChainSyncStep::Wait => {}
            ChainSyncStep::AskFrom(benchmark) => {
                crate::log_debug!(
                    LogCategory::Net,
                    "sending getheaders to outbound peer={} to verify chain work (benchmark height: {})",
                    peer.number(),
                    benchmark.height
                );
                self.ask_for_headers_before(peer, benchmark.height);
            }
            ChainSyncStep::Leave => self.leave_outbound(peer, DropCause::OldChain),
        }
    }

    /// The peer that brought the least leaves, when there is one too many of its kind.
    fn leave_peers_too_many(&mut self, now: Instant) {
        let timings = self.outbound.timings;
        let block_relay = self.candidates_past_the_target(ConnectionKind::BlockRelayOnly);
        if let Some(peer) = block_relay_peer_to_leave(&block_relay, now, &timings) {
            self.leave_outbound(peer, DropCause::OneTooMany);
        }
        let full_relay = self.candidates_past_the_target(ConnectionKind::OutboundFullRelay);
        if let Some(peer) = full_relay_peer_to_leave(&full_relay, now, &timings) {
            self.leave_outbound(peer, DropCause::OneTooMany);
            // A peer was found since the tip looked stale: no other is tried until it does again.
            let pool = &mut self.session.pool;
            pool.try_extra_full_relay_peer(ExtraFullRelay::NotWanted);
        }
    }

    fn candidates_past_the_target(&self, kind: ConnectionKind) -> Vec<OutboundCandidate> {
        let past_the_target = self.session.pool.peers_past_the_target(kind);
        let mut candidates = Vec::with_capacity(past_the_target.len());
        for found in past_the_target {
            candidates.push(self.candidate_of(&found));
        }
        candidates
    }

    fn candidate_of(&self, found: &AutomaticPeer) -> OutboundCandidate {
        let is_protected = self.outbound.chains.is_protected(found.peer);
        OutboundCandidate {
            peer: found.peer,
            connected_at: found.connected_at,
            last_block_seconds: found.last_block_seconds,
            last_announcement_seconds: found.last_announcement_seconds,
            is_spared: is_protected || found.is_alone_on_its_network,
            has_blocks_in_flight: self.in_flight.peer_request_count(found.peer) > 0,
        }
    }

    /// One more peer is tried while the tip may be stale; and, once the tip is recent, one more
    /// block-relay-only peer from time to time, and those that the operator wants past the usual count.
    fn look_at_the_tips_age(&mut self, now: Instant) {
        let timings = self.outbound.timings;
        let has_blocks_in_flight = !self.in_flight.is_empty();
        let freshness = self
            .outbound
            .tip_age
            .check_when_due(now, has_blocks_in_flight, &timings);
        let pool = &mut self.session.pool;
        match freshness {
            None => {}
            Some(TipFreshness::Fresh) => {
                pool.try_extra_full_relay_peer(ExtraFullRelay::NotWanted);
            }
            Some(TipFreshness::MayBeStale) => {
                crate::log_info!("No new block for long: one more peer is asked");
                pool.try_extra_full_relay_peer(ExtraFullRelay::Wanted);
            }
        }
        let is_tip_recent = self
            .active
            .header_at(self.active.tip_height())
            .is_some_and(|tip_header| is_recent(tip_header.time));
        if is_tip_recent {
            pool.start_extra_block_relay_peers(timings.extra_block_relay, now);
        }
        // While the history under a snapshot is validated, its blocks are asked of the peers of a node without the option.
        if is_tip_recent && !self.is_history_borrowed() {
            self.session.pool.call_more_peers();
        }
    }

    fn leave_outbound(&mut self, peer: PeerId, cause: DropCause) {
        self.forget_requests_of(peer);
        self.session.pool.drop_peer(peer, cause);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Between two rounds, a peer that connects is looked at without waiting for the next one: its delay starts then.
    #[test]
    fn passing_a_peer_that_connects_begins_a_round() {
        let start = Instant::now();
        let mut tending = OutboundTending::new(OutboundTimings::EXPECTED, start);
        assert!(tending.starts_round(start, None));
        assert!(!tending.starts_round(start, None));

        tending.begin_a_round(start);

        assert!(tending.starts_round(start, None));
        assert!(!tending.starts_round(start, None));
    }
}
