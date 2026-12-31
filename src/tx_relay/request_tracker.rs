//! Which peer to ask for which announced transaction, and when.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

use bitcoin2050_primitives::Hash256;

use super::GenTxid;
use crate::clock::Instant;
use crate::peer_pool::PeerId;

/// Where one announcement stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnnouncementState {
    /// Waiting for its request time.
    Delayed,
    /// Ready, not the best.
    Ready,
    /// Ready and the best of its transaction: to be requested.
    Best,
    /// Requested, waiting for an answer until its expiry.
    Requested,
    /// Answered, expired, or refused: used up.
    Completed,
}

impl AnnouncementState {
    /// Whether the announcement waits for its time: its request time, or its expiry.
    fn is_timed(self) -> bool {
        matches!(
            self,
            AnnouncementState::Delayed | AnnouncementState::Requested
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct Announcement {
    peer: PeerId,
    announced: GenTxid,
    is_preferred: bool,
    /// The request time while a candidate, the expiry once requested.
    time: Instant,
    state: AnnouncementState,
    sequence: u64,
}

/// What one peer has in the tracker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PeerAnnouncements {
    /// Its announcements by hash.
    hashes: HashSet<Hash256>,
    /// Its announcements requested and awaiting an answer.
    in_flight: usize,
    /// Its best announcements, by order of announcement (the `BEST` part).
    best: BTreeSet<(u64, Hash256)>,
}

/// An announcement's place in the time index: its time, its sequence, its hash.
type TimedKey = (Instant, u64, Hash256);

/// The announcements of every peer.
#[derive(Debug)]
pub struct RequestTracker {
    by_hash: HashMap<Hash256, Vec<Announcement>>,
    by_peer: HashMap<PeerId, PeerAnnouncements>,
    /// The delayed and requested announcements by their time.
    by_time: BTreeSet<TimedKey>,
    /// The last time point: a later one moves only what came due.
    last_time_point: Option<Instant>,
    next_sequence: u64,
    priority_salt: RandomState,
}

impl Default for RequestTracker {
    fn default() -> RequestTracker {
        RequestTracker::new()
    }
}

impl RequestTracker {
    /// An empty tracker, with a fresh salt for its priorities.
    #[must_use]
    pub fn new() -> RequestTracker {
        RequestTracker {
            by_hash: HashMap::new(),
            by_peer: HashMap::new(),
            by_time: BTreeSet::new(),
            last_time_point: None,
            next_sequence: 0,
            priority_salt: RandomState::new(),
        }
    }

    /// `peer` announced `announced`, which may be requested from `request_time` on. A second
    /// announcement of the same hash by the same peer is ignored.
    pub fn received_inventory(
        &mut self,
        peer: PeerId,
        announced: GenTxid,
        is_preferred: bool,
        request_time: Instant,
    ) {
        let hash = announced.hash();
        let announcements = self.by_hash.entry(hash).or_default();
        if announcements.iter().any(|existing| existing.peer == peer) {
            return;
        }
        let sequence = self.next_sequence;
        announcements.push(Announcement {
            peer,
            announced,
            is_preferred,
            time: request_time,
            state: AnnouncementState::Delayed,
            sequence,
        });
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.by_peer.entry(peer).or_default().hashes.insert(hash);
        self.by_time.insert((request_time, sequence, hash));
    }

    /// Moves the clock to `now`, then returns what to ask `peer` for, in the order announced.
    /// `expired` receives the requests that timed out.
    pub fn requestable(
        &mut self,
        peer: PeerId,
        now: Instant,
        expired: &mut Vec<(PeerId, GenTxid)>,
    ) -> Vec<GenTxid> {
        self.set_time_point(now, expired);
        let Some(peer_announcements) = self.by_peer.get(&peer) else {
            return Vec::new();
        };
        let mut selected = Vec::with_capacity(peer_announcements.best.len());
        for (_sequence, hash) in &peer_announcements.best {
            let Some(announcements) = self.by_hash.get(hash) else {
                continue;
            };
            let Some(position) = position_of(announcements, peer) else {
                continue;
            };
            if let Some(best) = announcements.get(position) {
                selected.push(best.announced);
            }
        }
        selected
    }

    /// `peer` was asked for `hash`; the request expires at `expiry`. A request of the same transaction to another peer ends.
    pub fn requested(&mut self, peer: PeerId, hash: &Hash256, expiry: Instant) {
        let Some(announcements) = self.by_hash.get(hash) else {
            return;
        };
        let Some(position) = announcements
            .iter()
            .position(|announcement| announcement.peer == peer && is_candidate(announcement.state))
        else {
            return;
        };
        // One request at a time for a transaction: the one before, if any, is waited for no more.
        let others: Vec<(usize, AnnouncementState)> = announcements
            .iter()
            .enumerate()
            .filter(|(other, _announcement)| *other != position)
            .filter_map(|(other, announcement)| match announcement.state {
                AnnouncementState::Best => Some((other, AnnouncementState::Ready)),
                AnnouncementState::Requested => Some((other, AnnouncementState::Completed)),
                AnnouncementState::Delayed
                | AnnouncementState::Ready
                | AnnouncementState::Completed => None,
            })
            .collect();
        for (other, state) in others {
            self.set_state(hash, other, state, None);
        }
        self.set_state(hash, position, AnnouncementState::Requested, Some(expiry));
    }

    /// `peer` answered for `hash`, with the transaction or a `notfound`: its announcement is used
    /// up.
    pub fn received_response(&mut self, peer: PeerId, hash: &Hash256) {
        let Some(announcements) = self.by_hash.get(hash) else {
            return;
        };
        let open: Vec<usize> = announcements
            .iter()
            .enumerate()
            .filter(|(_, announcement)| {
                announcement.peer == peer && announcement.state != AnnouncementState::Completed
            })
            .map(|(position, _announcement)| position)
            .collect();
        for position in open {
            self.set_state(hash, position, AnnouncementState::Completed, None);
        }
        self.reselect(hash);
    }

    /// Every announcement of `hash` is dropped.
    pub fn forget(&mut self, hash: &Hash256) {
        let Some(announcements) = self.by_hash.remove(hash) else {
            return;
        };
        for announcement in &announcements {
            self.uncount(hash, announcement);
        }
    }

    /// `peer`'s announcements are dropped, and its requests go to the next best peers.
    pub fn disconnected_peer(&mut self, peer: PeerId) {
        let Some(peer_announcements) = self.by_peer.get(&peer) else {
            return;
        };
        let hashes: Vec<Hash256> = peer_announcements.hashes.iter().copied().collect();
        for hash in hashes {
            let Some(position) = self
                .by_hash
                .get(&hash)
                .and_then(|announcements| position_of(announcements, peer))
            else {
                continue;
            };
            let Some(removed) = self
                .by_hash
                .get_mut(&hash)
                .map(|announcements| announcements.remove(position))
            else {
                continue;
            };
            self.uncount(&hash, &removed);
            self.reselect(&hash);
        }
        self.by_peer.remove(&peer);
    }

    /// `Count`: the announcements of `peer` still tracked.
    #[must_use]
    pub fn count(&self, peer: PeerId) -> usize {
        self.by_peer
            .get(&peer)
            .map_or(0, |peer_announcements| peer_announcements.hashes.len())
    }

    /// The requests to `peer` awaiting an answer.
    #[must_use]
    pub fn count_in_flight(&self, peer: PeerId) -> usize {
        self.by_peer
            .get(&peer)
            .map_or(0, |peer_announcements| peer_announcements.in_flight)
    }

    /// The peers that announced `hash` and may still give it: those not asked yet, and the one whose answer is awaited.
    #[must_use]
    pub fn candidate_peers(&self, hash: &Hash256) -> Vec<PeerId> {
        let Some(announcements) = self.by_hash.get(hash) else {
            return Vec::new();
        };
        announcements
            .iter()
            .filter(|announcement| announcement.state != AnnouncementState::Completed)
            .map(|announcement| announcement.peer)
            .collect()
    }

    /// `Size`: every announcement tracked.
    #[must_use]
    pub fn size(&self) -> usize {
        self.by_hash.values().map(Vec::len).sum()
    }

    /// Expired requests complete, candidates whose time came become ready, then each transaction
    /// touched has its best candidate chosen, and fully used transactions are forgotten.
    fn set_time_point(&mut self, now: Instant, expired: &mut Vec<(PeerId, GenTxid)>) {
        let went_back = self.last_time_point.is_some_and(|last| now < last);
        self.last_time_point = Some(now);
        if went_back {
            self.set_time_point_on_every_announcement(now, expired);
            return;
        }
        let mut touched: HashSet<Hash256> = HashSet::new();
        while let Some(&(time, sequence, hash)) = self.by_time.first() {
            if time > now {
                break;
            }
            self.by_time.pop_first();
            let Some(position) = self.position_of_sequence(&hash, sequence) else {
                continue;
            };
            self.advance(&hash, position, now, expired);
            touched.insert(hash);
        }
        for hash in touched {
            self.reselect(&hash);
        }
    }

    /// The time point of a clock that went back: every announcement moves to `now`.
    fn set_time_point_on_every_announcement(
        &mut self,
        now: Instant,
        expired: &mut Vec<(PeerId, GenTxid)>,
    ) {
        let hashes: Vec<Hash256> = self.by_hash.keys().copied().collect();
        for hash in hashes {
            let count = self.by_hash.get(&hash).map_or(0, Vec::len);
            for position in 0..count {
                self.advance(&hash, position, now, expired);
            }
            self.reselect(&hash);
        }
    }

    /// One announcement's state at `now`.
    fn advance(
        &mut self,
        hash: &Hash256,
        position: usize,
        now: Instant,
        expired: &mut Vec<(PeerId, GenTxid)>,
    ) {
        let Some(announcement) = self
            .by_hash
            .get(hash)
            .and_then(|announcements| announcements.get(position))
            .copied()
        else {
            return;
        };
        let is_due = announcement.time <= now;
        let next_state = match announcement.state {
            AnnouncementState::Requested if is_due => {
                expired.push((announcement.peer, announcement.announced));
                AnnouncementState::Completed
            }
            AnnouncementState::Delayed if is_due => AnnouncementState::Ready,
            AnnouncementState::Ready | AnnouncementState::Best if !is_due => {
                AnnouncementState::Delayed
            }
            AnnouncementState::Delayed
            | AnnouncementState::Ready
            | AnnouncementState::Best
            | AnnouncementState::Requested
            | AnnouncementState::Completed => return,
        };
        self.set_state(hash, position, next_state, None);
    }

    /// Moves the announcement at `position` of `hash` to `state`, its time to `time` when given,
    /// and keeps the peer's counts and the indexes in step: the one place a state changes.
    fn set_state(
        &mut self,
        hash: &Hash256,
        position: usize,
        state: AnnouncementState,
        time: Option<Instant>,
    ) {
        let Some(announcement) = self
            .by_hash
            .get_mut(hash)
            .and_then(|announcements| announcements.get_mut(position))
        else {
            return;
        };
        let before = *announcement;
        announcement.state = state;
        if let Some(new_time) = time {
            announcement.time = new_time;
        }
        let after = *announcement;
        if before.state.is_timed() {
            self.by_time.remove(&(before.time, before.sequence, *hash));
        }
        if after.state.is_timed() {
            self.by_time.insert((after.time, after.sequence, *hash));
        }
        let Some(peer_announcements) = self.by_peer.get_mut(&after.peer) else {
            return;
        };
        update_peer_counts(peer_announcements, &before, &after, hash);
    }

    /// Takes `announcement`, which left `hash`'s list, out of its peer's counts and of the time
    /// index.
    fn uncount(&mut self, hash: &Hash256, announcement: &Announcement) {
        if announcement.state.is_timed() {
            self.by_time
                .remove(&(announcement.time, announcement.sequence, *hash));
        }
        let Some(peer_announcements) = self.by_peer.get_mut(&announcement.peer) else {
            return;
        };
        peer_announcements.hashes.remove(hash);
        peer_announcements
            .best
            .remove(&(announcement.sequence, *hash));
        if announcement.state == AnnouncementState::Requested {
            peer_announcements.in_flight = peer_announcements.in_flight.saturating_sub(1);
        }
        if peer_announcements.hashes.is_empty() {
            self.by_peer.remove(&announcement.peer);
        }
    }

    /// Where the announcement of `sequence` stands in `hash`'s list.
    fn position_of_sequence(&self, hash: &Hash256, sequence: u64) -> Option<usize> {
        self.by_hash
            .get(hash)?
            .iter()
            .position(|announcement| announcement.sequence == sequence)
    }

    /// Chooses the best ready candidate of `hash` when none is requested, and forgets the
    /// transaction once nothing is left to try.
    fn reselect(&mut self, hash: &Hash256) {
        let Some(announcements) = self.by_hash.get(hash) else {
            return;
        };
        let has_open = announcements
            .iter()
            .any(|announcement| announcement.state != AnnouncementState::Completed);
        if !has_open {
            self.forget(hash);
            return;
        }
        let is_requested = announcements
            .iter()
            .any(|announcement| announcement.state == AnnouncementState::Requested);
        let best = self.best_ready_position(hash, announcements);
        let ready_states: Vec<(usize, AnnouncementState)> = announcements
            .iter()
            .enumerate()
            .filter(|(_, announcement)| {
                matches!(
                    announcement.state,
                    AnnouncementState::Ready | AnnouncementState::Best
                )
            })
            .map(|(position, announcement)| (position, announcement.state))
            .collect();
        for (position, state) in ready_states {
            let is_chosen = !is_requested && Some(position) == best;
            let wanted = if is_chosen {
                AnnouncementState::Best
            } else {
                AnnouncementState::Ready
            };
            if wanted != state {
                self.set_state(hash, position, wanted, None);
            }
        }
    }

    /// The ready announcement of highest priority.
    fn best_ready_position(&self, hash: &Hash256, announcements: &[Announcement]) -> Option<usize> {
        let mut best: Option<(u64, usize)> = None;
        for (position, announcement) in announcements.iter().enumerate() {
            let is_ready = matches!(
                announcement.state,
                AnnouncementState::Ready | AnnouncementState::Best
            );
            if !is_ready {
                continue;
            }
            let priority = self.priority(hash, announcement.peer, announcement.is_preferred);
            if best.is_none_or(|(best_priority, _)| priority > best_priority) {
                best = Some((priority, position));
            }
        }
        best.map(|(_priority, position)| position)
    }

    /// A salted hash of the transaction and the peer, its top bit set for a preferred peer; the
    /// peer by its number's bytes, where its text was allocated for each hash.
    fn priority(&self, hash: &Hash256, peer: PeerId, is_preferred: bool) -> u64 {
        let mut hasher = self.priority_salt.build_hasher();
        hasher.write(hash.as_bytes());
        hasher.write(&peer.number().to_le_bytes());
        let low_bits = hasher.finish() >> 1;
        low_bits | (u64::from(is_preferred) << 63)
    }
}

/// A peer's counts and best announcements after one of its announcements went from `before` to
/// `after`.
fn update_peer_counts(
    peer_announcements: &mut PeerAnnouncements,
    before: &Announcement,
    after: &Announcement,
    hash: &Hash256,
) {
    if before.state == AnnouncementState::Requested {
        peer_announcements.in_flight = peer_announcements.in_flight.saturating_sub(1);
    }
    if after.state == AnnouncementState::Requested {
        peer_announcements.in_flight = peer_announcements.in_flight.saturating_add(1);
    }
    if before.state == AnnouncementState::Best {
        peer_announcements.best.remove(&(before.sequence, *hash));
    }
    if after.state == AnnouncementState::Best {
        peer_announcements.best.insert((after.sequence, *hash));
    }
}

/// Where `peer`'s announcement stands in a transaction's list.
fn position_of(announcements: &[Announcement], peer: PeerId) -> Option<usize> {
    announcements
        .iter()
        .position(|announcement| announcement.peer == peer)
}

/// Whether an announcement may still be requested.
fn is_candidate(state: AnnouncementState) -> bool {
    matches!(
        state,
        AnnouncementState::Delayed | AnnouncementState::Ready | AnnouncementState::Best
    )
}

#[cfg(test)]
#[path = "known_requests_tests.rs"]
mod known_requests_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{Hash256, Txid, Wtxid};

    use super::RequestTracker;
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;
    use crate::tx_relay::GenTxid;

    fn wtxid(byte: u8) -> GenTxid {
        GenTxid::Wtxid(Wtxid::from_hash(Hash256::from_bytes([byte; 32])))
    }

    #[test]
    fn passing_an_announcement_is_requested_once_its_time_comes() {
        let mut tracker = RequestTracker::new();
        let start = Instant::now();
        let peer = PeerId::for_tests(1);
        tracker.received_inventory(peer, wtxid(1), true, start + Duration::from_secs(2));
        let mut expired = Vec::new();

        assert_eq!(tracker.requestable(peer, start, &mut expired), Vec::new());
        assert_eq!(
            tracker.requestable(peer, start + Duration::from_secs(2), &mut expired),
            vec![wtxid(1)]
        );
    }

    #[test]
    fn breaking_a_transaction_is_never_asked_of_two_peers_at_once() {
        let mut tracker = RequestTracker::new();
        let now = Instant::now();
        let (first, second) = (PeerId::for_tests(1), PeerId::for_tests(2));
        tracker.received_inventory(first, wtxid(1), true, now);
        tracker.received_inventory(second, wtxid(1), true, now);
        let mut expired = Vec::new();
        let asked_first = tracker.requestable(first, now, &mut expired);
        let asked_second = tracker.requestable(second, now, &mut expired);

        assert_eq!(asked_first.len() + asked_second.len(), 1);
    }

    #[test]
    fn breaking_an_expired_request_goes_to_the_next_peer() {
        let mut tracker = RequestTracker::new();
        let now = Instant::now();
        let (first, second) = (PeerId::for_tests(1), PeerId::for_tests(2));
        tracker.received_inventory(first, wtxid(1), true, now);
        tracker.received_inventory(second, wtxid(1), false, now);
        let mut expired = Vec::new();
        assert_eq!(
            tracker.requestable(first, now, &mut expired),
            vec![wtxid(1)]
        );
        tracker.requested(first, &wtxid(1).hash(), now + Duration::from_secs(60));
        let later = now + Duration::from_secs(61);

        assert_eq!(
            tracker.requestable(second, later, &mut expired),
            vec![wtxid(1)]
        );
        assert_eq!(expired, vec![(first, wtxid(1))]);
    }

    #[test]
    fn neutral_a_second_announcement_by_the_same_peer_changes_nothing() {
        let mut tracker = RequestTracker::new();
        let now = Instant::now();
        let peer = PeerId::for_tests(1);
        tracker.received_inventory(peer, wtxid(1), true, now);
        tracker.received_inventory(peer, wtxid(1), true, now);

        assert_eq!(tracker.count(peer), 1);
    }

    #[test]
    fn inverse_a_notfound_completes_the_request_and_forgets_the_transaction() {
        let mut tracker = RequestTracker::new();
        let now = Instant::now();
        let peer = PeerId::for_tests(1);
        tracker.received_inventory(peer, wtxid(1), true, now);
        let mut expired = Vec::new();
        tracker.requestable(peer, now, &mut expired);
        tracker.requested(peer, &wtxid(1).hash(), now + Duration::from_secs(60));
        assert_eq!(tracker.count_in_flight(peer), 1);
        tracker.received_response(peer, &wtxid(1).hash());

        assert_eq!(tracker.size(), 0);
    }

    #[test]
    fn derived_a_preferred_peer_wins_over_one_that_is_not() {
        for round in 0_u8..20 {
            let mut tracker = RequestTracker::new();
            let now = Instant::now();
            let (preferred, other) = (PeerId::for_tests(1), PeerId::for_tests(2));
            let announced = GenTxid::Txid(Txid::from_hash(Hash256::from_bytes([round; 32])));
            tracker.received_inventory(other, announced, false, now);
            tracker.received_inventory(preferred, announced, true, now);
            let mut expired = Vec::new();

            assert_eq!(
                tracker.requestable(preferred, now, &mut expired),
                vec![announced]
            );
        }
    }

    /// A peer's counts and best announcements, counted afresh from every announcement.
    fn recount(tracker: &RequestTracker, peer: PeerId) -> (usize, usize, Vec<GenTxid>) {
        let mut total = 0;
        let mut in_flight = 0;
        let mut best = Vec::new();
        for announcements in tracker.by_hash.values() {
            for announcement in announcements.iter().filter(|kept| kept.peer == peer) {
                total += 1;
                if announcement.state == super::AnnouncementState::Requested {
                    in_flight += 1;
                }
                if announcement.state == super::AnnouncementState::Best {
                    best.push((announcement.sequence, announcement.announced));
                }
            }
        }
        best.sort_unstable_by_key(|(sequence, _)| *sequence);
        (
            total,
            in_flight,
            best.into_iter().map(|(_, announced)| announced).collect(),
        )
    }

    /// The counts kept as announcements change, and the best ones a peer is asked for, equal a full
    /// recount after every operation of a seeded sequence of announcements, requests, answers,
    /// expiries, forgettings and departures.
    #[test]
    fn derived_per_peer_counts_equal_a_full_recount_after_every_operation() {
        let mut tracker = RequestTracker::new();
        let start = Instant::now();
        let peers = [
            PeerId::for_tests(1),
            PeerId::for_tests(2),
            PeerId::for_tests(3),
        ];
        let mut state: u64 = 2_050;
        let mut expired = Vec::new();
        for step in 0_u64..2_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let peer = peers[usize::try_from(state >> 62).unwrap() % peers.len()];
            let announced = wtxid(u8::try_from((state >> 40) % 24).unwrap());
            let now = start + Duration::from_millis(step * 10);
            match (state >> 32) % 6 {
                0 | 1 => {
                    let is_preferred = (state >> 20).is_multiple_of(2);
                    tracker.received_inventory(peer, announced, is_preferred, now);
                }
                2 => {
                    for asked in tracker.requestable(peer, now, &mut expired) {
                        tracker.requested(peer, &asked.hash(), now + Duration::from_millis(500));
                    }
                }
                3 => tracker.received_response(peer, &announced.hash()),
                4 => tracker.forget(&announced.hash()),
                _ => tracker.disconnected_peer(peer),
            }
            for checked in peers {
                let (total, in_flight, best) = recount(&tracker, checked);
                assert_eq!(tracker.count(checked), total, "step {step}");
                assert_eq!(tracker.count_in_flight(checked), in_flight, "step {step}");
                let indexed: Vec<GenTxid> =
                    tracker.by_peer.get(&checked).map_or_else(Vec::new, |kept| {
                        kept.best
                            .iter()
                            .map(|(_, hash)| {
                                tracker.by_hash[hash]
                                    .iter()
                                    .find(|announcement| announcement.peer == checked)
                                    .unwrap()
                                    .announced
                            })
                            .collect()
                    });
                assert_eq!(indexed, best, "step {step}");
            }
        }
    }

    /// A peer's queries cost nothing of another peer's announcements.
    #[test]
    fn neutral_another_peers_announcements_leave_a_peers_counts_alone() {
        let mut tracker = RequestTracker::new();
        let now = Instant::now();
        let (crowded, alone) = (PeerId::for_tests(1), PeerId::for_tests(2));
        for index in 0_u32..5_000 {
            let mut bytes = [0_u8; 32];
            bytes[..4].copy_from_slice(&index.to_le_bytes());
            let announced = GenTxid::Wtxid(Wtxid::from_hash(Hash256::from_bytes(bytes)));
            tracker.received_inventory(crowded, announced, true, now);
        }
        tracker.received_inventory(alone, wtxid(255), true, now);

        assert_eq!(tracker.count(crowded), 5_000);
        assert_eq!(tracker.count(alone), 1);
        assert_eq!(
            tracker.by_peer.get(&alone).map(|kept| kept.hashes.len()),
            Some(1)
        );
    }
}
