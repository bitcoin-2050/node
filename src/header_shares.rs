//! The headers of a chain whose `headers` messages are known to end at given blocks, asked of every connected
//! peer together: each gives other messages, where one alone would make all of them wait for its line. The fastest gives
//! those that come next. Another one gives those that are wanted later than it takes to answer, or none.
//!
//! The ends are a hint: those the node carries ([`crate::header_message_ends`]), or those a first walk of the chain
//! noted. An answer is kept only when its 2,000 headers go from one end to the next, each after the one before: a peer
//! cannot change a byte of it. The header sync takes the answers in their order, and checks every rule as without this.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::message::HeadersMessage;
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::clock::Instant;
use crate::header_sync_peers::OwedAnswers;
use crate::peer_pool::PeerId;

/// The messages asked, or come and not taken yet: 10 MB of headers at most. At a hundred a second, the last one is wanted more
/// than half a second after it was asked: time for a peer on the other side of the world.
const MESSAGES_SHARED_OUT: usize = 64;
/// The requests in flight to a fast peer, so that it always has one to answer: 1.3 MB of headers.
const MOST_REQUESTS_OF_A_PEER: usize = 8;
/// The requests in flight to a slow one: one on its way while it answers the one before.
const FEWEST_REQUESTS_OF_A_PEER: usize = 2;
/// A peer that takes up to this many times as long as the fastest one is fast too.
const FAST_PEER_FACTOR: u32 = 2;
/// The weight of what is known of a peer's answers beside its last one: it changes with the line, and one answer says little.
const EARLIER_ANSWERS_WEIGHT: u32 = 3;
/// The same for the time between two messages taken: they come by bursts.
const EARLIER_MESSAGES_WEIGHT: u32 = 15;
/// Each time the message the sync waits for is this late, one more peer is asked for it. On a slow line, where messages come
/// further apart, it is late after [`LATE_MESSAGE_INTERVALS`] of them.
const LATE_MESSAGE: Duration = Duration::from_millis(200);
const LATE_MESSAGE_INTERVALS: u32 = 3;
/// The time a peer is given to answer as long as nobody knows it: a connection starts slowly.
const FIRST_ANSWER_TIME: Duration = Duration::from_secs(1);

/// A request to send: the headers after `start`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SharedRequest {
    pub(crate) peer: PeerId,
    pub(crate) start: BlockHash,
}

/// What a `headers` message is to the messages shared out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SharedAnswer {
    /// The headers of one of them.
    Kept,
    /// Another peer gave these headers before.
    Late,
    /// The peer's chain does not go from one end to the next: it is asked nothing more.
    Refused,
    /// Nothing was asked: an announcement.
    Unasked,
}

/// What the sharing cost, for the probe line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SharingCost {
    pub(crate) taken_messages: u64,
    pub(crate) late_answers: u64,
    pub(crate) refused_answers: u64,
}

/// The headers after `start`, up to `end`.
#[derive(Debug)]
struct SharedMessage {
    start: BlockHash,
    end: BlockHash,
    /// The peers that it is awaited from, the first one asked first, but for those that keep it from the others no more.
    holders: Vec<PeerId>,
    /// Every peer asked for it: none is asked twice, its answer being on its way.
    asked: Vec<PeerId>,
    answer: Option<(PeerId, HeadersMessage)>,
}

#[derive(Debug, Default)]
struct SharingPeer {
    /// Where the messages asked of it start, and when each was asked, in the order it answers.
    in_flight: VecDeque<(BlockHash, Instant)>,
    /// The time from a request to its answer, of late.
    answer_time: Option<Duration>,
    is_set_aside: bool,
}

/// The mean of `last` and of what was `known` before it, which counts for `earlier_weight` times as much.
fn mean_of_late(known: Option<Duration>, last: Duration, earlier_weight: u32) -> Duration {
    let Some(known) = known else {
        return last;
    };
    let weighed = known.saturating_mul(earlier_weight);
    weighed.saturating_add(last) / earlier_weight.saturating_add(1)
}

/// What a sharing taught of its peers, for the next one: how long each takes to answer, and those that were set aside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KnownPeers {
    answer_times: BTreeMap<PeerId, Duration>,
    set_aside: BTreeSet<PeerId>,
    message_interval: Option<Duration>,
}

/// The messages of a chain shared out among peers.
#[derive(Debug)]
pub(crate) struct SharedHeaders {
    /// The messages asked or about to be, the one the sync waits for first; never empty while there is one to take.
    window: VecDeque<SharedMessage>,
    /// Where the messages after the window end.
    next_ends: VecDeque<BlockHash>,
    peers: BTreeMap<PeerId, SharingPeer>,
    /// The answers to what was asked before the sharing.
    owed: OwedAnswers,
    /// When one more peer is asked for the first message of the window.
    late_at: Instant,
    /// When the last message was taken.
    taken_at: Instant,
    /// The time between two messages taken, of late.
    message_interval: Option<Duration>,
    /// The peers that gave a message.
    givers: BTreeSet<PeerId>,
    cost: SharingCost,
}

impl SharedHeaders {
    /// The messages that go from each of `message_ends` to the next, to peers that still owe the answers `owed`, and of which
    /// `known` was learned; `None` when there is no such message.
    pub(crate) fn new(
        message_ends: &[BlockHash],
        owed: OwedAnswers,
        known: KnownPeers,
        now: Instant,
    ) -> Option<SharedHeaders> {
        let (first, next_ends) = message_ends.split_first()?;
        if next_ends.is_empty() {
            return None;
        }
        let mut peers: BTreeMap<PeerId, SharingPeer> = BTreeMap::new();
        for (peer, answer_time) in known.answer_times {
            peers.entry(peer).or_default().answer_time = Some(answer_time);
        }
        for peer in known.set_aside {
            peers.entry(peer).or_default().is_set_aside = true;
        }
        let mut shared = SharedHeaders {
            window: VecDeque::new(),
            next_ends: next_ends.iter().copied().collect(),
            peers,
            owed,
            late_at: now + LATE_MESSAGE,
            taken_at: now,
            message_interval: known.message_interval,
            givers: BTreeSet::new(),
            cost: SharingCost::default(),
        };
        shared.fill_window(*first);
        Some(shared)
    }

    /// The window as long as it may be, `start` being where the first message starts when it is empty.
    fn fill_window(&mut self, start: BlockHash) {
        let mut start = self.window.back().map_or(start, |last| last.end);
        while self.window.len() < MESSAGES_SHARED_OUT {
            let Some(end) = self.next_ends.pop_front() else {
                return;
            };
            self.window.push_back(SharedMessage {
                start,
                end,
                holders: Vec::new(),
                asked: Vec::new(),
                answer: None,
            });
            start = end;
        }
    }

    /// Where the message the sync waits for starts; `None` once every message was taken.
    pub(crate) fn awaited_start(&self) -> Option<BlockHash> {
        self.window.front().map(|message| message.start)
    }

    /// The message the sync waits for, once it came, with the peer that gave it.
    pub(crate) fn take_awaited(&mut self, now: Instant) -> Option<(PeerId, HeadersMessage)> {
        let answer = self.window.front_mut()?.answer.take()?;
        let taken = self.window.pop_front()?;
        self.fill_window(taken.end);
        let interval = now.saturating_duration_since(self.taken_at);
        let of_late = mean_of_late(self.message_interval, interval, EARLIER_MESSAGES_WEIGHT);
        self.message_interval = Some(of_late);
        self.taken_at = now;
        self.late_at = now + self.late_after();
        self.cost.taken_messages = self.cost.taken_messages.saturating_add(1);
        Some(answer)
    }

    /// How long the message the sync waits for may take before it is late.
    fn late_after(&self) -> Duration {
        let interval = self.message_interval.unwrap_or(Duration::ZERO);
        LATE_MESSAGE.max(interval.saturating_mul(LATE_MESSAGE_INTERVALS))
    }

    /// When to look again for a late message, without any event.
    pub(crate) fn late_at(&self) -> Instant {
        self.late_at
    }

    /// The requests to send now, given the `connected` peers.
    pub(crate) fn next_requests(
        &mut self,
        connected: &[PeerId],
        now: Instant,
    ) -> Vec<SharedRequest> {
        for peer in connected {
            self.peers.entry(*peer).or_default();
        }
        let mut requests = Vec::new();
        if now >= self.late_at {
            self.late_at = now + self.late_after();
            if let Some(request) = self.request_for_the_late_message(connected, now) {
                requests.push(request);
                self.release_what_a_silent_peer_holds();
            }
        }
        // A peer with nothing to give now lets the next one have its turn.
        let mut candidates = connected.to_vec();
        while let Some(peer) = self.least_busy_peer(&candidates) {
            if let Some(index) = self.next_message_for(peer) {
                requests.extend(self.ask(peer, index, now));
            } else {
                candidates.retain(|candidate| *candidate != peer);
            }
        }
        requests
    }

    /// The message to ask of `peer`: the first that nobody was asked for, when it is the fastest or nobody gave any yet. Another one
    /// gets the last of the window, unless it would make the sync wait for it.
    fn next_message_for(&self, peer: PeerId) -> Option<usize> {
        let is_free = |message: &SharedMessage| {
            message.answer.is_none() && message.holders.is_empty() && !message.asked.contains(&peer)
        };
        let is_first_served = match self.fastest_known_peer() {
            Some(fastest) => fastest == peer,
            None => true,
        };
        if is_first_served {
            return self.window.iter().position(is_free);
        }
        let index = self.window.iter().rposition(is_free)?;
        let messages_before = u32::try_from(index).unwrap_or(u32::MAX);
        let interval = self.message_interval.unwrap_or(Duration::MAX);
        let wanted_in = interval.saturating_mul(messages_before);
        let answer_time = self.answer_time_of(peer).unwrap_or(FIRST_ANSWER_TIME);
        // Half as much again: the time of an answer varies.
        let safe_time = answer_time.saturating_mul(3) / 2;
        (safe_time <= wanted_in).then_some(index)
    }

    /// The late message was asked of a peer that never answered: what else it holds goes to others, and would be late too.
    fn release_what_a_silent_peer_holds(&mut self) {
        let late = self.window.front().filter(|late| late.answer.is_none());
        let Some(holder) = late.and_then(|late| late.holders.first().copied()) else {
            return;
        };
        if self.answer_time_of(holder).is_none() {
            self.release_messages_of(holder);
        }
    }

    /// The first message of the window, asked of the fastest peer that was not asked for it.
    fn request_for_the_late_message(
        &mut self,
        connected: &[PeerId],
        now: Instant,
    ) -> Option<SharedRequest> {
        let late = self.window.front()?;
        if late.answer.is_some() {
            return None;
        }
        let peer = connected
            .iter()
            .copied()
            .filter(|peer| !late.asked.contains(peer))
            .filter(|peer| !self.is_set_aside(*peer))
            .min_by_key(|peer| self.answer_time_of(*peer).unwrap_or(Duration::MAX))?;
        self.ask(peer, 0, now)
    }

    /// Records the message at `index` of the window as asked of `peer`.
    fn ask(&mut self, peer: PeerId, index: usize, now: Instant) -> Option<SharedRequest> {
        let message = self.window.get_mut(index)?;
        message.holders.push(peer);
        message.asked.push(peer);
        let start = message.start;
        self.peers
            .entry(peer)
            .or_default()
            .in_flight
            .push_back((start, now));
        Some(SharedRequest { peer, start })
    }

    /// Of the `connected` peers with room for a request, the one with the fewest in flight, the fastest of these.
    fn least_busy_peer(&self, connected: &[PeerId]) -> Option<PeerId> {
        let mut candidates = connected.to_vec();
        candidates.retain(|peer| !self.is_set_aside(*peer));
        let peer_count = candidates.len();
        let known_times = candidates
            .iter()
            .filter_map(|peer| self.answer_time_of(*peer));
        let shortest = known_times.min();
        candidates.retain(|peer| {
            let own = self.answer_time_of(*peer);
            self.in_flight_of(*peer) < allowed_in_flight(own, shortest, peer_count)
        });
        candidates.into_iter().min_by_key(|peer| {
            let answer_time = self.answer_time_of(*peer).unwrap_or(Duration::MAX);
            (self.in_flight_of(*peer), answer_time)
        })
    }

    fn in_flight_of(&self, peer: PeerId) -> usize {
        self.peers
            .get(&peer)
            .map_or(0, |found| found.in_flight.len())
    }

    fn answer_time_of(&self, peer: PeerId) -> Option<Duration> {
        self.peers.get(&peer)?.answer_time
    }

    fn is_set_aside(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|found| found.is_set_aside)
    }

    /// Whether a peer gave one of the messages: the chain they make is then that of the network.
    pub(crate) fn has_a_giver(&self) -> bool {
        !self.givers.is_empty()
    }

    /// Whether one of the `connected` peers may still be asked.
    pub(crate) fn has_a_peer(&self, connected: &[PeerId]) -> bool {
        connected.iter().any(|peer| !self.is_set_aside(*peer))
    }

    /// `headers`, sent by `peer`: kept when it is one of the messages.
    pub(crate) fn take_answer(
        &mut self,
        peer: PeerId,
        headers: HeadersMessage,
        now: Instant,
    ) -> SharedAnswer {
        if self.owed.take_one(peer) {
            self.cost.late_answers = self.cost.late_answers.saturating_add(1);
            return SharedAnswer::Late;
        }
        let Some((start, asked_at)) = self.oldest_request_of(peer) else {
            return SharedAnswer::Unasked;
        };
        if is_an_announcement(headers.headers(), start) {
            return SharedAnswer::Unasked;
        }
        if let Some(sender) = self.peers.get_mut(&peer) {
            sender.in_flight.pop_front();
            let last = now.saturating_duration_since(asked_at);
            let of_late = mean_of_late(sender.answer_time, last, EARLIER_ANSWERS_WEIGHT);
            sender.answer_time = Some(of_late);
        }
        let awaiting = self
            .window
            .iter_mut()
            .find(|message| message.start == start && message.answer.is_none());
        let Some(message) = awaiting else {
            self.cost.late_answers = self.cost.late_answers.saturating_add(1);
            return SharedAnswer::Late;
        };
        if !goes_from_one_end_to_the_next(headers.headers(), message.start, message.end) {
            self.cost.refused_answers = self.cost.refused_answers.saturating_add(1);
            self.set_aside(peer);
            return SharedAnswer::Refused;
        }
        message.answer = Some((peer, headers));
        self.givers.insert(peer);
        SharedAnswer::Kept
    }

    fn oldest_request_of(&self, peer: PeerId) -> Option<(BlockHash, Instant)> {
        self.peers.get(&peer)?.in_flight.front().copied()
    }

    /// `peer` is asked nothing more, and what it was asked for goes to others.
    fn set_aside(&mut self, peer: PeerId) {
        self.peers.entry(peer).or_default().is_set_aside = true;
        self.release_messages_of(peer);
    }

    /// What `peer` was asked for goes to others; what it still sends is taken if nobody gave it before.
    fn release_messages_of(&mut self, peer: PeerId) {
        for message in &mut self.window {
            message.holders.retain(|holder| *holder != peer);
        }
    }

    /// `peer` is gone: nothing more comes from it.
    pub(crate) fn peer_left(&mut self, peer: PeerId) {
        self.set_aside(peer);
        self.peers.remove(&peer);
        self.owed.forget(peer);
    }

    /// The peer that answers the soonest, of those not set aside; any of them before the first answer.
    pub(crate) fn fastest_peer(&self) -> Option<PeerId> {
        self.fastest_peer_where(|_any| true)
    }

    /// [`SharedHeaders::fastest_peer`], of those that `is_wanted` takes.
    pub(crate) fn fastest_peer_where(&self, is_wanted: impl Fn(PeerId) -> bool) -> Option<PeerId> {
        let asked = self.peers.iter().filter(|(_, found)| !found.is_set_aside);
        asked
            .filter(|(peer, _)| is_wanted(**peer))
            .min_by_key(|(_, found)| found.answer_time.unwrap_or(Duration::MAX))
            .map(|(peer, _)| *peer)
    }

    /// [`SharedHeaders::fastest_peer`], once a peer has answered.
    fn fastest_known_peer(&self) -> Option<PeerId> {
        let fastest = self.fastest_peer()?;
        self.answer_time_of(fastest).map(|_| fastest)
    }

    /// What was learned of the peers, for the sharing that follows.
    pub(crate) fn known_peers(&self) -> KnownPeers {
        let mut known = KnownPeers::default();
        for (peer, found) in &self.peers {
            if let Some(answer_time) = found.answer_time {
                known.answer_times.insert(*peer, answer_time);
            }
            if found.is_set_aside {
                known.set_aside.insert(*peer);
            }
        }
        known.message_interval = self.message_interval;
        known
    }

    /// The peers behind the chain shared out, or on another one. None when nobody gave any message of it: the chain itself is
    /// then not that of the network.
    pub(crate) fn peers_behind(&self) -> Vec<PeerId> {
        if !self.has_a_giver() {
            return Vec::new();
        }
        let peers = self.peers.iter().filter(|(_, found)| found.is_set_aside);
        peers.map(|(peer, _)| *peer).collect()
    }

    pub(crate) fn cost(&self) -> SharingCost {
        self.cost
    }

    /// How many peers gave a message at least.
    pub(crate) fn giving_peer_count(&self) -> usize {
        self.givers.len()
    }

    /// The answers still to come, whether for the messages or for what was asked before them.
    pub(crate) fn owed_answers(&self) -> OwedAnswers {
        let mut owed = self.owed.clone();
        for (peer, found) in &self.peers {
            owed.add(*peer, found.in_flight.len());
        }
        owed
    }
}

/// The requests in flight to a peer that answers in `own` time, where the fastest of `peer_count` takes `shortest`: all of
/// [`MOST_REQUESTS_OF_A_PEER`] for a fast one, then as many times fewer as it is slower. They share them alike before the first answer.
fn allowed_in_flight(
    own: Option<Duration>,
    shortest: Option<Duration>,
    peer_count: usize,
) -> usize {
    let Some(shortest) = shortest else {
        let share = MOST_REQUESTS_OF_A_PEER / peer_count.max(1);
        return share.max(FEWEST_REQUESTS_OF_A_PEER);
    };
    let Some(own) = own else {
        return FEWEST_REQUESTS_OF_A_PEER;
    };
    let fast = shortest.saturating_mul(FAST_PEER_FACTOR);
    let times_slower = own.as_micros().div_ceil(fast.as_micros().max(1)).max(1);
    let share = usize::try_from(times_slower).map_or(FEWEST_REQUESTS_OF_A_PEER, |times| {
        MOST_REQUESTS_OF_A_PEER / times
    });
    share.max(FEWEST_REQUESTS_OF_A_PEER)
}

/// Whether `headers`, from a peer asked for those after `start`, is the announcement of a new block and not the answer: a few
/// headers that start elsewhere.
fn is_an_announcement(headers: &[BlockHeader], start: BlockHash) -> bool {
    let starts_elsewhere = headers
        .first()
        .is_some_and(|first| first.previous_block_hash != start);
    starts_elsewhere && headers.len() < MAX_HEADERS_PER_MESSAGE
}

/// Whether `headers` is a whole message whose headers follow one another from `start` to `end`.
fn goes_from_one_end_to_the_next(
    headers: &[BlockHeader],
    start: BlockHash,
    end: BlockHash,
) -> bool {
    if headers.len() != MAX_HEADERS_PER_MESSAGE {
        return false;
    }
    let mut previous_hash = start;
    for hashed in HashedHeader::of_each(headers) {
        if hashed.header().previous_block_hash != previous_hash {
            return false;
        }
        previous_hash = hashed.block_hash();
    }
    previous_hash == end
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
    use bitcoin2050_p2p::message::HeadersMessage;
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};

    use super::{
        FEWEST_REQUESTS_OF_A_PEER, KnownPeers, LATE_MESSAGE, MESSAGES_SHARED_OUT,
        MOST_REQUESTS_OF_A_PEER, SharedAnswer, SharedHeaders, SharedRequest, allowed_in_flight,
    };
    use crate::clock::Instant;
    use crate::header_sync_peers::OwedAnswers;
    use crate::peer_pool::PeerId;
    use crate::test_blocks::{genesis_hash, mined_regtest_headers};

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// A chain of whole messages, with where each one starts and the last one ends.
    struct TestChain {
        headers: Vec<BlockHeader>,
        ends: Vec<BlockHash>,
    }

    impl TestChain {
        fn of_messages(count: usize) -> TestChain {
            TestChain::variant(count, 1)
        }

        /// Another chain for each `variant`, from the same first block.
        fn variant(count: usize, variant: u8) -> TestChain {
            let headers = mined_regtest_headers(count * MAX_HEADERS_PER_MESSAGE, variant);
            let mut ends = vec![genesis_hash()];
            for message in headers.chunks(MAX_HEADERS_PER_MESSAGE) {
                ends.push(message.last().unwrap().block_hash());
            }
            TestChain { headers, ends }
        }

        /// What an honest peer answers to the request for the headers after `start`.
        fn after(&self, start: BlockHash) -> Vec<BlockHeader> {
            let index = self.ends.iter().position(|end| *end == start).unwrap();
            let first = index * MAX_HEADERS_PER_MESSAGE;
            self.headers[first..first + MAX_HEADERS_PER_MESSAGE].to_vec()
        }

        fn answer(&self, request: SharedRequest) -> HeadersMessage {
            HeadersMessage::new(self.after(request.start)).unwrap()
        }

        fn shared(&self, now: Instant) -> SharedHeaders {
            SharedHeaders::new(
                &self.ends,
                OwedAnswers::default(),
                KnownPeers::default(),
                now,
            )
            .unwrap()
        }
    }

    /// The ends of `count` messages nobody will give.
    fn far_ends(count: u8) -> Vec<BlockHash> {
        (0..=count)
            .map(|seed| BlockHash::from_hash(Hash256::from_bytes([seed; 32])))
            .collect()
    }

    /// Three peers, six messages: two each, taken in the order of the chain though they come in the opposite one.
    #[test]
    fn passing_each_peer_gives_other_messages_taken_in_their_order() {
        let chain = TestChain::of_messages(6);
        let now = Instant::now();
        let mut shared = chain.shared(now);
        let connected = [peer(1), peer(2), peer(3)];

        let requests = shared.next_requests(&connected, now);

        for asked in connected {
            let own = requests.iter().filter(|request| request.peer == asked);
            assert_eq!(own.count(), 2);
        }
        for asked in connected.iter().rev() {
            for request in requests.iter().filter(|request| request.peer == *asked) {
                let answer = shared.take_answer(*asked, chain.answer(*request), now);
                assert_eq!(answer, SharedAnswer::Kept);
            }
        }
        let mut taken = Vec::new();
        while let Some((_, headers)) = shared.take_awaited(now) {
            taken.extend_from_slice(headers.headers());
        }
        assert_eq!(taken, chain.headers);
        assert_eq!(shared.awaited_start(), None);
    }

    /// A header changed in the middle, a message cut short, an empty one, and one of another chain: none is kept, its sender
    /// is asked nothing more, and another peer is asked at once.
    #[test]
    fn breaking_an_answer_that_leaves_the_known_chain_is_refused_and_asked_of_another() {
        let chain = TestChain::of_messages(1);
        let whole = chain.after(genesis_hash());
        let mut changed = whole.clone();
        changed[1_000].time += 1;
        let cut_short = whole[..1_999].to_vec();
        let another_chain = TestChain::variant(1, 2).headers;
        for wrong in [changed, cut_short, Vec::new(), another_chain] {
            let now = Instant::now();
            let mut shared = chain.shared(now);
            let requests = shared.next_requests(&[peer(1)], now);
            assert_eq!(requests.len(), 1);

            let answer = shared.take_answer(peer(1), HeadersMessage::new(wrong).unwrap(), now);

            assert_eq!(answer, SharedAnswer::Refused);
            assert_eq!(shared.take_awaited(now), None);
            assert!(!shared.has_a_peer(&[peer(1)]));
            let again = shared.next_requests(&[peer(1), peer(2)], now);
            let asked_of_another = SharedRequest {
                peer: peer(2),
                start: genesis_hash(),
            };
            assert_eq!(again, [asked_of_another]);
        }
    }

    /// The peer that answers the soonest is not the one to ask when it does not have what comes next: the soonest of the others is, if
    /// there is one.
    #[test]
    fn breaking_the_fastest_peer_is_passed_over_where_it_is_not_wanted() {
        let chain = TestChain::of_messages(3);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let requests = shared.next_requests(&[peer(1), peer(2), peer(3)], start);
        for request in &requests {
            let answer_time =
                Duration::from_millis(10) * u32::try_from(request.peer.number()).unwrap();
            shared.take_answer(request.peer, chain.answer(*request), start + answer_time);
        }

        assert_eq!(shared.fastest_peer(), Some(peer(1)));
        let fastest_ahead = shared.fastest_peer_where(|candidate| candidate != peer(1));
        assert_eq!(fastest_ahead, Some(peer(2)));
        assert_eq!(shared.fastest_peer_where(|_any| false), None);
    }

    /// A new block announced while the peer owes an answer: the answer is awaited all the same.
    #[test]
    fn neutral_an_announcement_is_not_the_answer() {
        let chain = TestChain::of_messages(1);
        let now = Instant::now();
        let mut shared = chain.shared(now);
        let requests = shared.next_requests(&[peer(1)], now);
        let new_block = mined_regtest_headers(3, 9)[2];

        let announced =
            shared.take_answer(peer(1), HeadersMessage::new(vec![new_block]).unwrap(), now);
        let unasked = shared.take_answer(peer(2), chain.answer(requests[0]), now);
        let answer = shared.take_answer(peer(1), chain.answer(requests[0]), now);

        assert_eq!(announced, SharedAnswer::Unasked);
        assert_eq!(unasked, SharedAnswer::Unasked);
        assert_eq!(answer, SharedAnswer::Kept);
    }

    /// The messages asked of a peer that leaves go to the others.
    #[test]
    fn inverse_what_a_peer_that_left_was_asked_goes_to_the_others() {
        let chain = TestChain::of_messages(4);
        let now = Instant::now();
        let mut shared = chain.shared(now);
        let requests = shared.next_requests(&[peer(1), peer(2)], now);
        let lost: Vec<_> = requests
            .iter()
            .filter(|request| request.peer == peer(1))
            .map(|request| request.start)
            .collect();
        assert_eq!(lost.len(), 2);

        shared.peer_left(peer(1));
        let again = shared.next_requests(&[peer(2)], now);

        let starts: Vec<_> = again.iter().map(|request| request.start).collect();
        assert_eq!(starts, lost);
        assert!(again.iter().all(|request| request.peer == peer(2)));
        assert_eq!(shared.fastest_peer(), Some(peer(2)));
    }

    /// The first message does not come from a peer that never answered: another one is asked for it, and for all that this one holds.
    /// What the silent one gives in the end serves, if nobody gave it before.
    #[test]
    fn breaking_what_a_silent_peer_holds_is_asked_of_another() {
        let chain = TestChain::of_messages(2);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let first = shared.next_requests(&[peer(1)], start);
        assert_eq!(first.len(), 2);
        let connected = [peer(1), peer(2)];

        let too_soon = start + LATE_MESSAGE.saturating_sub(Duration::from_millis(1));
        assert_eq!(shared.next_requests(&connected, too_soon), []);
        let late = start + LATE_MESSAGE;
        let again = shared.next_requests(&connected, late);

        let asked_of_the_other: Vec<_> = first
            .iter()
            .map(|request| SharedRequest {
                peer: peer(2),
                ..*request
            })
            .collect();
        assert_eq!(again, asked_of_the_other);
        shared.take_answer(peer(2), chain.answer(again[0]), late);
        let from_the_silent_one = [
            shared.take_answer(peer(1), chain.answer(first[0]), late),
            shared.take_answer(peer(1), chain.answer(first[1]), late),
        ];
        assert_eq!(
            from_the_silent_one,
            [SharedAnswer::Late, SharedAnswer::Kept]
        );
    }

    /// A peer asked for every message, then found silent, then left alone: its answers are on their way, and it is asked for none
    /// of them again.
    #[test]
    fn breaking_a_peer_is_not_asked_twice_for_a_message() {
        let chain = TestChain::of_messages(2);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let first = shared.next_requests(&[peer(1)], start);
        assert_eq!(first.len(), 2);
        let late = start + LATE_MESSAGE;
        assert_eq!(shared.next_requests(&[peer(1), peer(2)], late).len(), 2);

        shared.peer_left(peer(2));
        let again = shared.next_requests(&[peer(1)], late + LATE_MESSAGE);

        assert_eq!(again, []);
        for request in first {
            let answer = shared.take_answer(peer(1), chain.answer(request), late);
            assert_eq!(answer, SharedAnswer::Kept);
        }
    }

    /// Two peers that never answer, beside a good one: half a second for each at most, and not a wait for each message. The clock is
    /// that of the test, so the time is the same on any machine.
    #[test]
    fn breaking_two_silent_peers_cost_half_a_second_each_and_not_a_wait_for_each_message() {
        const MESSAGES: usize = 12;
        const COST_OF_A_SILENT_PEER: Duration = Duration::from_millis(500);
        const STEP: Duration = Duration::from_millis(10);
        let chain = TestChain::of_messages(MESSAGES);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let connected = [peer(1), peer(2), peer(3)];

        let mut now = start;
        let mut taken = 0;
        while taken < MESSAGES && now < start + 20 * LATE_MESSAGE {
            let requests = shared.next_requests(&connected, now);
            now += STEP;
            for request in requests {
                if request.peer == peer(3) {
                    shared.take_answer(peer(3), chain.answer(request), now);
                }
            }
            while shared.take_awaited(now).is_some() {
                taken += 1;
            }
        }

        assert_eq!(taken, MESSAGES);
        let waited = now.duration_since(start);
        assert!(waited <= 2 * COST_OF_A_SILENT_PEER, "{waited:?}");
    }

    /// A slow peer beside a fast one, that gives a message each 10 ms: it is asked for nothing that it would give too late, and is asked
    /// again once the fast one slows down.
    #[test]
    fn neutral_a_slow_peer_is_asked_for_what_is_wanted_later_than_it_answers() {
        let now = Instant::now();
        let known = |interval: u64| KnownPeers {
            answer_times: BTreeMap::from([
                (peer(1), Duration::from_millis(40)),
                (peer(2), Duration::from_millis(900)),
            ]),
            message_interval: Some(Duration::from_millis(interval)),
            ..KnownPeers::default()
        };
        let requests_of_the_slow_one = |interval: u64| {
            let owed = OwedAnswers::default();
            let shared = SharedHeaders::new(&far_ends(200), owed, known(interval), now);
            let requests = shared.unwrap().next_requests(&[peer(1), peer(2)], now);
            requests
                .iter()
                .filter(|request| request.peer == peer(2))
                .count()
        };

        assert_eq!(requests_of_the_slow_one(10), 0);
        assert_eq!(requests_of_the_slow_one(40), FEWEST_REQUESTS_OF_A_PEER);
    }

    /// The fastest peer gives what comes next, the others what is wanted last.
    #[test]
    fn passing_the_fastest_peer_gives_what_comes_next() {
        let chain = TestChain::of_messages(12);
        let now = Instant::now();
        let mut shared = chain.shared(now);
        let fast = shared.next_requests(&[peer(1)], now);
        for request in &fast {
            shared.take_answer(peer(1), chain.answer(*request), now);
        }
        assert_eq!(fast.len(), MOST_REQUESTS_OF_A_PEER);

        let requests = shared.next_requests(&[peer(1), peer(2)], now);

        let starts_of = |asked: PeerId| -> Vec<BlockHash> {
            let own = requests.iter().filter(|request| request.peer == asked);
            own.map(|request| request.start).collect()
        };
        assert_eq!(starts_of(peer(1)), chain.ends[8..10]);
        assert_eq!(starts_of(peer(2)), [chain.ends[11], chain.ends[10]]);
    }

    /// Where a message comes each second, as through several relays, the next one is not late after 200 ms: asking it of one peer
    /// more each time would fill that line.
    #[test]
    fn neutral_on_a_slow_line_a_message_has_more_time_before_it_is_late() {
        let known = KnownPeers {
            message_interval: Some(Duration::from_secs(1)),
            ..KnownPeers::default()
        };
        let chain = TestChain::of_messages(4);
        let mut now = Instant::now();
        let owed = OwedAnswers::default();
        let mut shared = SharedHeaders::new(&chain.ends, owed, known, now).unwrap();
        let requests = shared.next_requests(&[peer(1)], now);
        now += Duration::from_secs(1);
        shared.take_answer(peer(1), chain.answer(requests[0]), now);
        assert!(shared.take_awaited(now).is_some());
        let connected = [peer(1), peer(2)];

        let too_soon = shared.next_requests(&connected, now + Duration::from_secs(2));
        let late = shared.next_requests(&connected, now + Duration::from_secs(3));

        assert_eq!(too_soon, []);
        assert_eq!(late.len(), 1);
    }

    /// Alone, a slow peer keeps its place: nobody else would answer.
    #[test]
    fn neutral_a_slow_peer_without_any_other_is_still_asked() {
        let chain = TestChain::of_messages(2);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let requests = shared.next_requests(&[peer(1)], start);

        let much_later = start + 10 * LATE_MESSAGE;
        assert_eq!(shared.next_requests(&[peer(1)], much_later), []);
        shared.take_answer(peer(1), chain.answer(requests[0]), much_later);

        assert_eq!(shared.take_awaited(much_later).unwrap().0, peer(1));
        assert!(shared.has_a_peer(&[peer(1)]));
    }

    /// Eight requests to a peer that takes up to twice the time of the fastest, then as many times fewer as it is slower, and two at
    /// least. Before the first answer, they share eight.
    #[test]
    fn derived_the_requests_in_flight_follow_the_time_each_peer_takes() {
        let time = |milliseconds| Some(Duration::from_millis(milliseconds));
        for (own, shortest, peer_count, expected) in [
            (None, None, 1, 8),
            (None, None, 3, 2),
            (None, time(50), 1, 2),
            (time(50), time(50), 9, 8),
            (time(100), time(50), 9, 8),
            (time(200), time(50), 9, 4),
            (time(5_000), time(50), 9, 2),
            (time(0), time(0), 2, 8),
        ] {
            assert_eq!(allowed_in_flight(own, shortest, peer_count), expected);
        }
    }

    /// A peer that joins later and answers sooner takes the first place, though the other one gave much more.
    #[test]
    fn inverse_a_faster_peer_that_joins_later_becomes_the_first() {
        let chain = TestChain::of_messages(12);
        let start = Instant::now();
        let mut shared = chain.shared(start);
        let of_the_first = shared.next_requests(&[peer(1)], start);
        let later = start + Duration::from_millis(150);
        for request in &of_the_first {
            shared.take_answer(peer(1), chain.answer(*request), later);
        }
        let connected = [peer(1), peer(2)];
        let requests = shared.next_requests(&connected, later);
        let of_the_second = requests.iter().find(|request| request.peer == peer(2));
        let soon = later + Duration::from_millis(20);

        shared.take_answer(peer(2), chain.answer(*of_the_second.unwrap()), soon);

        assert_eq!(shared.fastest_peer(), Some(peer(2)));
        assert_eq!(shared.known_peers().answer_times.len(), 2);
    }

    /// However many peers there are, what is asked never goes past the window: neither does the memory.
    #[test]
    fn derived_the_messages_asked_never_go_past_the_window() {
        let now = Instant::now();
        let mut shared = SharedHeaders::new(
            &far_ends(200),
            OwedAnswers::default(),
            KnownPeers::default(),
            now,
        )
        .unwrap();
        let crowd: Vec<_> = (1..=100).map(peer).collect();

        let requests = shared.next_requests(&crowd, now);

        assert_eq!(requests.len(), MESSAGES_SHARED_OUT);
    }

    /// What a peer still owed from before comes first: dropped, and the answers after it are taken for what they are. What is
    /// in flight at the end is owed in its turn.
    #[test]
    fn derived_the_answers_owed_go_from_one_sync_to_the_next() {
        let chain = TestChain::of_messages(2);
        let now = Instant::now();
        let owed = OwedAnswers::from_peers([peer(1)]);
        let mut shared = SharedHeaders::new(&chain.ends, owed, KnownPeers::default(), now).unwrap();
        let requests = shared.next_requests(&[peer(1)], now);

        let older = shared.take_answer(peer(1), chain.answer(requests[1]), now);
        let first = shared.take_answer(peer(1), chain.answer(requests[0]), now);

        assert_eq!(older, SharedAnswer::Late);
        assert_eq!(first, SharedAnswer::Kept);
        let mut owed_after = shared.owed_answers();
        assert!(owed_after.take_one(peer(1)));
        assert!(!owed_after.take_one(peer(1)));
    }

    /// The second walk starts with what the first one taught: the fastest peer has eight requests at once, and the one that was late
    /// has none.
    #[test]
    fn derived_the_next_sharing_knows_the_peers() {
        let chain = TestChain::of_messages(12);
        let now = Instant::now();
        let mut first_walk = chain.shared(now);
        for request in first_walk.next_requests(&[peer(1)], now) {
            first_walk.take_answer(peer(1), chain.answer(request), now);
        }
        first_walk.set_aside(peer(2));

        let known = first_walk.known_peers();
        let owed = first_walk.owed_answers();
        let mut second_walk = SharedHeaders::new(&chain.ends, owed, known, now).unwrap();
        let requests = second_walk.next_requests(&[peer(1), peer(2)], now);

        assert_eq!(requests.len(), MOST_REQUESTS_OF_A_PEER);
        assert!(requests.iter().all(|request| request.peer == peer(1)));
    }

    /// One end alone says where a request starts, and not where its answer ends.
    #[test]
    fn neutral_without_two_ends_nothing_is_shared() {
        let now = Instant::now();
        for ends in [Vec::new(), far_ends(0)] {
            assert!(
                SharedHeaders::new(&ends, OwedAnswers::default(), KnownPeers::default(), now)
                    .is_none()
            );
        }
    }
}
