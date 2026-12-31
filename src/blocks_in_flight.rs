//! The blocks asked of peers and not received yet.

use std::collections::{HashMap, HashSet};

use bitcoin2050_primitives::BlockHash;

use crate::block_patience::LatenessRule;
use crate::block_reconstruction::PartialBlock;
use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// The most peers a block is in flight from at once, all but the first by compact blocks.
pub const MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK: usize = 3;

/// Where the compact block of one request stands.
#[derive(Debug, Clone, Default)]
pub enum CompactProgress {
    /// No compact block from this peer for this block: a whole block, or a compact block not
    /// received yet, is awaited.
    #[default]
    Awaited,
    /// Its compact block is being rebuilt, its missing transactions asked.
    Rebuilding(Box<PartialBlock>),
    /// Its rebuild was tried and failed, and the whole block asked of it.
    Spent,
}

impl CompactProgress {
    /// Whether a compact block from this peer was taken up for this block.
    #[must_use]
    pub fn has_compact_block(&self) -> bool {
        match self {
            CompactProgress::Awaited => false,
            CompactProgress::Rebuilding(_) | CompactProgress::Spent => true,
        }
    }
}

/// In which form a peer was asked for a block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AskedForm {
    /// Whole, or not asked at all: the peer pushed it.
    #[default]
    Whole,
    /// As a compact block.
    Compact,
}

/// One block asked of one peer.
#[derive(Debug, Clone)]
pub struct InFlightRequest {
    /// The peer asked.
    pub peer: PeerId,
    /// In which form it was asked.
    pub form: AskedForm,
    /// When it was asked.
    pub sent_at: Instant,
    /// Its place among every request made, in the order they were made.
    pub asked_number: u64,
    /// Its compact block, if any.
    pub compact: CompactProgress,
}

/// Whose requests of a block to forget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalScope {
    /// That peer's only.
    Peer(PeerId),
    /// Every peer's: the block is at hand.
    Everyone,
}

/// What asking a peer for a block did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// The request was added, after any other.
    Added,
    /// The block was in flight from that peer already: nothing changed.
    AlreadyFromPeer,
}

/// The blocks in flight, each with its requests in the order they were made.
#[derive(Debug, Clone, Default)]
pub struct BlocksInFlight {
    requests: HashMap<BlockHash, Vec<InFlightRequest>>,
    /// The place of the next request among every request made.
    next_asked_number: u64,
}

impl BlocksInFlight {
    /// Nothing in flight.
    #[must_use]
    pub fn new() -> BlocksInFlight {
        BlocksInFlight::default()
    }

    /// Whether nothing is in flight.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    /// Every request in flight, of every block.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.requests.values().map(Vec::len).sum()
    }

    /// Whether `block_hash` is in flight from any peer.
    #[must_use]
    pub fn is_requested(&self, block_hash: &BlockHash) -> bool {
        self.requests.contains_key(block_hash)
    }

    /// How many peers `block_hash` is in flight from.
    #[must_use]
    pub fn request_count(&self, block_hash: &BlockHash) -> usize {
        self.requests.get(block_hash).map_or(0, Vec::len)
    }

    /// The peer `block_hash` was asked of last, if any still owes it.
    #[must_use]
    pub fn last_asked_for(&self, block_hash: &BlockHash) -> Option<PeerId> {
        let last_request = self.requests.get(block_hash)?.last()?;
        Some(last_request.peer)
    }

    /// Each block in flight, with the last request of it.
    pub fn last_requests(&self) -> impl Iterator<Item = (BlockHash, &InFlightRequest)> {
        self.requests
            .iter()
            .filter_map(|(block_hash, requests)| Some((*block_hash, requests.last()?)))
    }

    /// Whether `block_hash` is in flight from `peer`.
    #[must_use]
    pub fn is_requested_from(&self, block_hash: &BlockHash, peer: PeerId) -> bool {
        self.request_of(block_hash, peer).is_some()
    }

    /// Whether `peer` is first in line for `block_hash`, or nobody is.
    #[must_use]
    pub fn is_first_in_flight(&self, block_hash: &BlockHash, peer: PeerId) -> bool {
        let Some(first) = self
            .requests
            .get(block_hash)
            .and_then(|requests| requests.first())
        else {
            return true;
        };
        first.peer == peer
    }

    /// Whether any peer `is_outbound` keeps is asked for `block_hash`.
    #[must_use]
    pub fn is_requested_from_any(
        &self,
        block_hash: &BlockHash,
        is_outbound: impl Fn(PeerId) -> bool,
    ) -> bool {
        let Some(requests) = self.requests.get(block_hash) else {
            return false;
        };
        requests.iter().any(|request| is_outbound(request.peer))
    }

    /// How many blocks `peer` is asked for.
    #[must_use]
    pub fn peer_request_count(&self, peer: PeerId) -> usize {
        let mut count: usize = 0;
        for requests in self.requests.values() {
            if requests.iter().any(|request| request.peer == peer) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// How many blocks each peer is asked for, of those that are asked for any.
    #[must_use]
    pub fn request_counts(&self) -> HashMap<PeerId, usize> {
        let mut counts: HashMap<PeerId, usize> = HashMap::new();
        // A peer is asked for a block once at most.
        for request in self.requests.values().flatten() {
            let count = counts.entry(request.peer).or_default();
            *count = count.saturating_add(1);
        }
        counts
    }

    /// When each peer that owes blocks was asked for the oldest of them.
    #[must_use]
    pub fn oldest_request_times(&self) -> HashMap<PeerId, Instant> {
        let mut oldest_times: HashMap<PeerId, Instant> = HashMap::new();
        for request in self.requests.values().flatten() {
            let oldest = oldest_times.entry(request.peer).or_insert(request.sent_at);
            *oldest = request.sent_at.min(*oldest);
        }
        oldest_times
    }

    /// Every request in flight, its block and its peer, in the order they were made.
    #[must_use]
    pub fn requests_in_asked_order(&self) -> Vec<(BlockHash, PeerId)> {
        let mut numbered_requests = Vec::with_capacity(self.total_count());
        for (block_hash, block_requests) in &self.requests {
            for request in block_requests {
                numbered_requests.push((request.asked_number, *block_hash, request.peer));
            }
        }
        numbered_requests.sort_unstable_by_key(|(asked_number, _block_hash, _peer)| *asked_number);
        let mut requests = Vec::with_capacity(numbered_requests.len());
        for (_asked_number, block_hash, peer) in numbered_requests {
            requests.push((block_hash, peer));
        }
        requests
    }

    /// The request of `block_hash` made of `peer`, if any.
    #[must_use]
    pub fn request_of(&self, block_hash: &BlockHash, peer: PeerId) -> Option<&InFlightRequest> {
        self.requests
            .get(block_hash)?
            .iter()
            .find(|request| request.peer == peer)
    }

    /// The compact block of the request of `block_hash` made of `peer`, to change it.
    pub fn compact_progress_mut(
        &mut self,
        block_hash: &BlockHash,
        peer: PeerId,
    ) -> Option<&mut CompactProgress> {
        let requests = self.requests.get_mut(block_hash)?;
        let request = requests.iter_mut().find(|request| request.peer == peer)?;
        Some(&mut request.compact)
    }

    /// Records that `block_hash` was asked of `peer` at `sent_at`: after every other request of the
    /// block, unless that peer was asked already.
    pub fn request(
        &mut self,
        block_hash: BlockHash,
        peer: PeerId,
        sent_at: Instant,
    ) -> RequestOutcome {
        let asked_number = self.next_asked_number;
        let requests = self.requests.entry(block_hash).or_default();
        if requests.iter().any(|request| request.peer == peer) {
            return RequestOutcome::AlreadyFromPeer;
        }
        requests.push(InFlightRequest {
            peer,
            form: AskedForm::Whole,
            sent_at,
            asked_number,
            compact: CompactProgress::Awaited,
        });
        self.next_asked_number = asked_number.saturating_add(1);
        RequestOutcome::Added
    }

    /// Notes that `peer` was asked for `block_hash` as a compact block.
    pub fn note_asked_as_compact(&mut self, block_hash: &BlockHash, peer: PeerId) {
        let requests = self.requests.get_mut(block_hash);
        let mut requests = requests.into_iter().flatten();
        if let Some(request) = requests.find(|request| request.peer == peer) {
            request.form = AskedForm::Compact;
        }
    }

    /// Forgets the requests of `block_hash` that `scope` names.
    pub fn remove(&mut self, block_hash: &BlockHash, scope: RemovalScope) {
        let Some(requests) = self.requests.get_mut(block_hash) else {
            return;
        };
        match scope {
            RemovalScope::Peer(peer) => requests.retain(|request| request.peer != peer),
            RemovalScope::Everyone => requests.clear(),
        }
        if requests.is_empty() {
            self.requests.remove(block_hash);
        }
    }

    /// Forgets every request made of `peer`: it left.
    pub fn forget_peer(&mut self, peer: PeerId) {
        self.requests.retain(|_, requests| {
            requests.retain(|request| request.peer != peer);
            !requests.is_empty()
        });
    }

    /// Whether `block_hash` is the oldest block `peer` owes.
    #[must_use]
    pub fn is_oldest_from(&self, block_hash: &BlockHash, peer: PeerId) -> bool {
        let Some(request) = self.request_of(block_hash, peer) else {
            return false;
        };
        let mut requests_of_peer = self.requests.values().flatten();
        !requests_of_peer
            .any(|other| other.peer == peer && other.asked_number < request.asked_number)
    }

    /// The peers that owe blocks.
    #[must_use]
    pub fn downloading_peer_count(&self) -> usize {
        let owing: HashSet<PeerId> = self
            .requests
            .values()
            .flatten()
            .map(|request| request.peer)
            .collect();
        owing.len()
    }

    /// A request that `lateness` finds late at `now`, if any: its block and its peer.
    #[must_use]
    pub fn first_overdue(
        &self,
        lateness: impl LatenessRule,
        now: Instant,
    ) -> Option<(BlockHash, PeerId)> {
        for (block_hash, requests) in &self.requests {
            for request in requests {
                let waited = now.saturating_duration_since(request.sent_at);
                if lateness.is_late(request.peer, waited) {
                    return Some((*block_hash, request.peer));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        BlocksInFlight, CompactProgress, MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK, RemovalScope,
        RequestOutcome,
    };
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// A block asked of several peers keeps them in order: the first asked is first in flight, and
    /// each peer counts it once.
    #[test]
    fn passing_requests_of_one_block_keep_their_order() {
        let mut in_flight = BlocksInFlight::new();
        let now = Instant::now();

        for number in 1..=3 {
            assert_eq!(
                in_flight.request(block(1), peer(number), now),
                RequestOutcome::Added
            );
        }

        assert_eq!(
            in_flight.request_count(&block(1)),
            MAX_COMPACT_BLOCK_REQUESTS_PER_BLOCK
        );
        assert!(in_flight.is_first_in_flight(&block(1), peer(1)));
        assert!(!in_flight.is_first_in_flight(&block(1), peer(2)));
        assert_eq!(in_flight.peer_request_count(peer(2)), 1);
        assert_eq!(in_flight.total_count(), 3);
    }

    /// Asking a peer twice for the same block changes nothing.
    #[test]
    fn breaking_a_second_request_of_the_same_peer_is_not_added() {
        let mut in_flight = BlocksInFlight::new();
        let now = Instant::now();
        in_flight.request(block(1), peer(1), now);

        let outcome = in_flight.request(block(1), peer(1), now);

        assert_eq!(outcome, RequestOutcome::AlreadyFromPeer);
        assert_eq!(in_flight.request_count(&block(1)), 1);
    }

    /// Forgetting one peer's request leaves the others, the next one first in line.
    #[test]
    fn neutral_removing_one_peers_request_leaves_the_others() {
        let mut in_flight = BlocksInFlight::new();
        let now = Instant::now();
        in_flight.request(block(1), peer(1), now);
        in_flight.request(block(1), peer(2), now);
        in_flight.request(block(2), peer(1), now);

        in_flight.remove(&block(1), RemovalScope::Peer(peer(1)));

        assert!(in_flight.is_requested_from(&block(1), peer(2)));
        assert!(in_flight.is_first_in_flight(&block(1), peer(2)));
        assert!(in_flight.is_requested_from(&block(2), peer(1)));
    }

    /// A block at hand is forgotten for everyone, a peer gone for every block; the first in flight
    /// of nothing is anyone.
    #[test]
    fn inverse_removing_for_everyone_or_a_peer_empties_what_it_named() {
        let mut in_flight = BlocksInFlight::new();
        let now = Instant::now();
        in_flight.request(block(1), peer(1), now);
        in_flight.request(block(1), peer(2), now);
        in_flight.request(block(2), peer(2), now);

        in_flight.remove(&block(1), RemovalScope::Everyone);
        in_flight.forget_peer(peer(2));

        assert!(in_flight.is_empty());
        assert!(in_flight.is_first_in_flight(&block(1), peer(3)));
    }

    /// The compact block of a request is the one of its peer; a request past its timeout is found;
    /// an outbound peer among the asked is found.
    #[test]
    fn derived_progress_timeouts_and_outbound_requests_follow_each_request() {
        let mut in_flight = BlocksInFlight::new();
        let start = Instant::now();
        in_flight.request(block(1), peer(1), start);
        in_flight.request(block(1), peer(2), start + Duration::from_secs(5));
        *in_flight.compact_progress_mut(&block(1), peer(2)).unwrap() = CompactProgress::Spent;

        let first_progress = &in_flight.request_of(&block(1), peer(1)).unwrap().compact;
        assert!(!first_progress.has_compact_block());
        assert!(
            in_flight
                .request_of(&block(1), peer(2))
                .unwrap()
                .compact
                .has_compact_block()
        );
        let overdue =
            in_flight.first_overdue(Duration::from_secs(10), start + Duration::from_secs(12));
        assert_eq!(overdue, Some((block(1), peer(1))));
        assert!(in_flight.is_requested_from_any(&block(1), |asked| asked == peer(2)));
        assert!(!in_flight.is_requested_from_any(&block(1), |asked| asked == peer(9)));
    }

    /// The requests are listed in the order they were sent, whatever the order of the blocks'
    /// hashes in the map; a block raced by two peers is listed for each.
    #[test]
    fn derived_requests_are_listed_in_the_order_they_were_sent() {
        let mut in_flight = BlocksInFlight::new();
        let start = Instant::now();
        let later = start + Duration::from_millis(5);
        let latest = start + Duration::from_millis(9);
        in_flight.request(block(9), peer(1), start);
        in_flight.request(block(2), peer(1), later);
        in_flight.request(block(9), peer(2), latest);

        let asked = in_flight.requests_in_asked_order();

        assert_eq!(
            asked,
            vec![
                (block(9), peer(1)),
                (block(2), peer(1)),
                (block(9), peer(2))
            ]
        );
    }

    /// A request removed leaves the order of the others as it was.
    #[test]
    fn inverse_a_removed_request_leaves_the_asked_order() {
        let mut in_flight = BlocksInFlight::new();
        let start = Instant::now();
        in_flight.request(block(3), peer(1), start);
        in_flight.request(block(1), peer(1), start + Duration::from_millis(1));
        in_flight.request(block(2), peer(1), start + Duration::from_millis(2));

        in_flight.remove(&block(1), RemovalScope::Everyone);

        assert_eq!(
            in_flight.requests_in_asked_order(),
            vec![(block(3), peer(1)), (block(2), peer(1))]
        );
    }

    /// Two blocks asked at one instant keep the order they were asked in, whatever their hashes.
    #[test]
    fn inverse_requests_sent_at_one_instant_keep_the_order_asked() {
        let mut in_flight = BlocksInFlight::new();
        let now = Instant::now();
        in_flight.request(block(9), peer(1), now);
        in_flight.request(block(2), peer(1), now);

        assert_eq!(
            in_flight.requests_in_asked_order(),
            vec![(block(9), peer(1)), (block(2), peer(1))]
        );
    }
}
