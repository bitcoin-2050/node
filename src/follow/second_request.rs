//! The next block, asked of one more peer when the one that owes it takes longer than most do. A peer that tells of a block gives it
//! within a second nine times in ten; now and then it takes ten, or never answers, and meanwhile the miners work on the block before
//! for nothing. A node that has just started depends on that one peer: nobody pushes blocks to it yet.
//!
//! What each peer sees is ordinary: it is asked for the compact form of a block that it told of. As few are asked at once as may push
//! the same block, and the last place is for a peer that the node chose, whatever those that called it do.

use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::Follower;
use crate::blocks_in_flight::{
    AskedForm, CompactProgress, InFlightRequest, MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK,
};
use crate::clock::Instant;
use crate::compact_receipt::MAX_BLOCKS_IN_FLIGHT_PER_PEER;
use crate::logging::LogCategory;
use crate::peer_pool::{ConnectionKind, PeerId};
use crate::state::UtxoState;

/// How long a compact block asked for may take to come. It is some tens of kilobytes: on two servers, three quarters of the peers asked
/// first gave it sooner.
const COMPACT_BLOCK_WAIT: Duration = Duration::from_millis(700);
/// How long a peer may take to give a compact block and all that the node misses of it, which may be a megabyte.
const MISSING_TRANSACTIONS_WAIT: Duration = Duration::from_secs(2);

/// How far back from the last block a peer told of the next one is looked for. Farther from the tip, the node is catching up.
const MAX_BLOCKS_WALKED_BACK: usize = 4;

/// The peers that each of the next blocks was asked of beside the first: each is once, whatever it answered.
#[derive(Debug, Default)]
pub(super) struct AskedBesideOthers {
    requests: Vec<(BlockHash, PeerId)>,
}

impl AskedBesideOthers {
    fn was_asked(&self, peer: PeerId, block_hash: BlockHash) -> bool {
        self.requests.contains(&(block_hash, peer))
    }

    fn note(&mut self, peer: PeerId, block_hash: BlockHash) {
        self.requests.push((block_hash, peer));
    }

    /// Forgets the blocks that `is_awaited` says no more.
    fn keep_awaited(&mut self, is_awaited: impl Fn(&BlockHash) -> bool) {
        self.requests
            .retain(|(block_hash, _peer)| is_awaited(block_hash));
    }
}

/// How long `request` may last before one more peer is asked too; `None` for a whole block: on a slow line it takes a minute, and a
/// second copy would only slow the first.
fn longest_wait(request: &InFlightRequest) -> Option<Duration> {
    match (&request.compact, request.form) {
        (CompactProgress::Awaited, AskedForm::Compact) => Some(COMPACT_BLOCK_WAIT),
        (CompactProgress::Rebuilding(_), AskedForm::Compact | AskedForm::Whole) => {
            Some(MISSING_TRANSACTIONS_WAIT)
        }
        (CompactProgress::Awaited, AskedForm::Whole)
        | (CompactProgress::Spent, AskedForm::Compact | AskedForm::Whole) => None,
    }
}

/// Whether `request` has lasted at `now` for longer than it may before one more peer is asked.
fn is_awaited_too_long(request: &InFlightRequest, now: Instant) -> bool {
    let waited = now.saturating_duration_since(request.sent_at);
    longest_wait(request).is_some_and(|longest_wait| waited > longest_wait)
}

/// Who may take the next of the places that a block has among the peers asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    ForAnybody,
    ForOutbound,
}

/// The next place, once `owing_count` peers owe the block; `None` when they are as many as may be.
fn next_place(owing_count: usize, is_owed_by_outbound: bool) -> Option<Place> {
    let places_left = MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK.saturating_sub(owing_count);
    match places_left {
        0 => None,
        1 if !is_owed_by_outbound => Some(Place::ForOutbound),
        _ => Some(Place::ForAnybody),
    }
}

/// A peer that has the block and may be asked for it.
#[derive(Debug, Clone, Copy)]
struct Holder {
    peer: PeerId,
    /// Whether the node chose it.
    is_outbound: bool,
    /// `None` before it answered a `ping`.
    round_trip: Option<Duration>,
}

/// Which of `holders` takes `place`: one that the node chose before one that called it, then the nearest.
fn best_holder(holders: &[Holder], place: Place) -> Option<PeerId> {
    let may_take_it = |holder: &&Holder| place == Place::ForAnybody || holder.is_outbound;
    let best = holders.iter().filter(may_take_it).min_by_key(|holder| {
        (
            !holder.is_outbound,
            holder.round_trip.unwrap_or(Duration::MAX),
        )
    })?;
    Some(best.peer)
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Asks one more of the peers that told of the next block for it, once the last one asked takes too long.
    pub(super) fn ask_one_more_for_the_next_block(&mut self) {
        let in_flight = &self.in_flight;
        self.late_block
            .asked_beside_others
            .keep_awaited(|block_hash| in_flight.is_requested(block_hash));
        for block_hash in self.next_blocks_awaited_too_long() {
            let Some(peer) = self.one_more_holder_of(block_hash) else {
                continue;
            };
            crate::log_debug!(
                LogCategory::Net,
                "block {block_hash} not here yet: asked of peer={} too",
                peer.number()
            );
            self.late_block.asked_beside_others.note(peer, block_hash);
            self.request_blocks_of(peer, &[block_hash], true);
        }
    }

    /// The blocks after the tip whose last request lasts for too long: one, or rivals.
    fn next_blocks_awaited_too_long(&self) -> Vec<BlockHash> {
        let Some(tip) = self.active.tip() else {
            return Vec::new();
        };
        let is_after_the_tip = |block_hash: &BlockHash| {
            let entry = self.tree.get(block_hash);
            entry.is_some_and(|entry| entry.header.previous_block_hash == tip.block_hash)
        };
        let now = Instant::now();
        let mut awaited_too_long = Vec::new();
        for (block_hash, last_request) in self.in_flight.last_requests() {
            if is_awaited_too_long(last_request, now) && is_after_the_tip(&block_hash) {
                awaited_too_long.push(block_hash);
            }
        }
        awaited_too_long
    }

    /// Whom to ask for `block_hash` too, if anybody.
    fn one_more_holder_of(&self, block_hash: BlockHash) -> Option<PeerId> {
        let pool = &self.session.pool;
        let is_outbound =
            |peer: PeerId| pool.kind_of(peer).is_some_and(ConnectionKind::is_outbound);
        let place = next_place(
            self.in_flight.request_count(&block_hash),
            self.in_flight
                .is_requested_from_any(&block_hash, is_outbound),
        )?;
        let mut holders = Vec::new();
        for peer in pool.witness_peers() {
            if self.may_be_asked_too(peer, block_hash) {
                holders.push(Holder {
                    peer,
                    is_outbound: is_outbound(peer),
                    round_trip: pool.shortest_round_trip_of(peer),
                });
            }
        }
        best_holder(&holders, place)
    }

    /// Whether `peer` told of `block_hash`, gives compact blocks, and was not asked for this one.
    fn may_be_asked_too(&self, peer: PeerId, block_hash: BlockHash) -> bool {
        let provides_compact_blocks = self
            .session
            .pool
            .compact_state_of(peer)
            .is_some_and(|compact| compact.provides_compact_blocks);
        provides_compact_blocks
            && self.has_told_of(peer, block_hash)
            && !self.in_flight.is_requested_from(&block_hash, peer)
            && !self
                .late_block
                .asked_beside_others
                .was_asked(peer, block_hash)
            && self.in_flight.peer_request_count(peer) < MAX_BLOCKS_IN_FLIGHT_PER_PEER
    }

    /// Whether `peer` told of `block_hash`, or of one of the blocks just after it.
    fn has_told_of(&self, peer: PeerId, block_hash: BlockHash) -> bool {
        let ends = self.peer_chains.ends_of(peer);
        ends.into_iter().any(|end| {
            let mut walked_hash = end;
            for _ in 0..MAX_BLOCKS_WALKED_BACK {
                if walked_hash == block_hash {
                    return true;
                }
                let Some(entry) = self.tree.get(&walked_hash) else {
                    return false;
                };
                walked_hash = entry.header.previous_block_hash;
            }
            false
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        AskedBesideOthers, COMPACT_BLOCK_WAIT, Holder, Place, best_holder, is_awaited_too_long,
        next_place,
    };
    use crate::blocks_in_flight::{BlocksInFlight, CompactProgress};
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    const PEER: PeerId = PeerId::for_tests(1);
    const OTHER: PeerId = PeerId::for_tests(2);
    const BLOCK: BlockHash = BlockHash::from_hash(Hash256::from_bytes([1; 32]));
    const RIVAL: BlockHash = BlockHash::from_hash(Hash256::from_bytes([2; 32]));

    const A_MOMENT: Duration = Duration::from_millis(1);

    /// The block asked of the peer, and when.
    fn asked_of_the_peer() -> (BlocksInFlight, Instant) {
        let mut in_flight = BlocksInFlight::new();
        let asked_at = Instant::now();
        in_flight.request(BLOCK, PEER, asked_at);
        (in_flight, asked_at)
    }

    fn is_too_long(in_flight: &BlocksInFlight, now: Instant) -> bool {
        let (block_hash, last_request) = in_flight.last_requests().next().unwrap();
        assert_eq!(block_hash, BLOCK);
        is_awaited_too_long(last_request, now)
    }

    #[test]
    fn passing_a_compact_block_asked_for_is_awaited_for_a_moment_only() {
        let (mut in_flight, asked_at) = asked_of_the_peer();
        in_flight.note_asked_as_compact(&BLOCK, PEER);
        let last_moment = asked_at + COMPACT_BLOCK_WAIT;

        assert!(!is_too_long(&in_flight, last_moment));
        assert!(is_too_long(&in_flight, last_moment + A_MOMENT));
    }

    /// Asked for whole, or after a compact block that could not be rebuilt.
    #[test]
    fn neutral_a_whole_block_is_not_asked_of_one_more_peer_so_soon() {
        let (mut in_flight, asked_at) = asked_of_the_peer();
        let a_minute_later = asked_at + Duration::from_secs(60);
        assert!(!is_too_long(&in_flight, a_minute_later));

        in_flight.note_asked_as_compact(&BLOCK, PEER);
        *in_flight.compact_progress_mut(&BLOCK, PEER).unwrap() = CompactProgress::Spent;

        assert!(!is_too_long(&in_flight, a_minute_later));
    }

    #[test]
    fn breaking_a_peer_is_asked_once_for_a_block() {
        let mut asked = AskedBesideOthers::default();
        asked.note(PEER, BLOCK);

        assert!(asked.was_asked(PEER, BLOCK));
        assert!(!asked.was_asked(OTHER, BLOCK));
    }

    fn holder(number: u64, is_outbound: bool, round_trip_ms: Option<u64>) -> Holder {
        Holder {
            peer: PeerId::for_tests(number),
            is_outbound,
            round_trip: round_trip_ms.map(Duration::from_millis),
        }
    }

    /// The nearest is asked, and one whose distance nobody knows after the others.
    #[test]
    fn passing_the_nearest_of_those_that_have_the_block_is_asked() {
        let holders = [
            holder(1, true, None),
            holder(2, true, Some(200)),
            holder(3, true, Some(90)),
        ];

        let nearest = Some(PeerId::for_tests(3));
        assert_eq!(best_holder(&holders, Place::ForAnybody), nearest);
        assert_eq!(best_holder(&[], Place::ForAnybody), None);
    }

    /// Whoever calls the node from next door does not take the place of a peer that the node chose.
    #[test]
    fn breaking_a_caller_comes_after_every_peer_that_the_node_chose() {
        let caller = holder(1, false, Some(1));
        let chosen = holder(2, true, None);

        let first = Some(chosen.peer);
        assert_eq!(best_holder(&[caller, chosen], Place::ForAnybody), first);
        assert_eq!(best_holder(&[caller], Place::ForAnybody), Some(caller.peer));
        assert_eq!(best_holder(&[caller], Place::ForOutbound), None);
    }

    /// Three at most, and the last of them one that the node chose, unless one of these owes the block already.
    #[test]
    fn breaking_callers_never_take_every_place() {
        assert_eq!(next_place(1, false), Some(Place::ForAnybody));
        assert_eq!(next_place(2, false), Some(Place::ForOutbound));
        assert_eq!(next_place(2, true), Some(Place::ForAnybody));
        assert_eq!(next_place(3, true), None);
        assert_eq!(next_place(4, false), None);
    }

    /// Two rivals are awaited at once, then one of them only.
    #[test]
    fn inverse_who_was_asked_is_forgotten_with_the_block() {
        let mut asked = AskedBesideOthers::default();
        asked.note(PEER, BLOCK);
        asked.note(PEER, RIVAL);

        asked.keep_awaited(|block_hash| *block_hash == RIVAL);

        assert!(!asked.was_asked(PEER, BLOCK));
        assert!(asked.was_asked(PEER, RIVAL));
    }

    /// Asked of a second peer, the block is awaited from that one: a third is asked no sooner.
    #[test]
    fn derived_the_wait_starts_again_with_each_peer_asked() {
        let (mut in_flight, asked_at) = asked_of_the_peer();
        in_flight.note_asked_as_compact(&BLOCK, PEER);
        let asked_again_at = asked_at + COMPACT_BLOCK_WAIT + A_MOMENT;
        in_flight.request(BLOCK, OTHER, asked_again_at);
        in_flight.note_asked_as_compact(&BLOCK, OTHER);
        let last_moment = asked_again_at + COMPACT_BLOCK_WAIT;

        assert!(!is_too_long(&in_flight, last_moment));
        assert!(is_too_long(&in_flight, last_moment + A_MOMENT));
    }
}
