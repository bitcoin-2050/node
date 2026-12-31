//! A slow header peer, met: the peers a header sync asks, one more per block another peer
//! announces; the deadline of a whole header sync from one peer; and the two lines of header
//! progress.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Duration;

use bitcoin2050_consensus::UnixTimeSeconds;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::message::HeadersMessage;
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, compact_size_length_bytes};

use crate::clock::Instant;
use crate::header_rules::NodeClock;
use crate::header_sync::{ChainPosition, HeaderProgress};
use crate::peer_pool::PeerId;

/// How long the first peer asked for headers may take, before what each header adds.
pub const HEADERS_DOWNLOAD_TIMEOUT_BASE: Duration = Duration::from_mins(15);
/// What each header still expected adds to that time.
pub const HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER: Duration = Duration::from_millis(1);
/// The block spacing the consensus targets on every chain the node ships: ten minutes.
pub const TARGET_BLOCK_SPACING_SECONDS: u64 = 600;
/// A best header older than this keeps a header sync initial
pub const INITIAL_SYNC_HEADER_AGE_SECONDS: u64 = 24 * 60 * 60;
/// At most one presync line each this often: the four per second.
pub const PRESYNC_LOG_INTERVAL: Duration = Duration::from_millis(250);
/// The share of a whole, in percent.
const PERCENT: f64 = 100.0;

/// The seconds from a header of `header_time` to `now`; none for a header from the future.
fn header_age_seconds(header_time: u32, now: UnixTimeSeconds) -> u64 {
    let age_seconds = now.seconds().saturating_sub(i64::from(header_time));
    u64::try_from(age_seconds).unwrap_or(0)
}

/// The blocks expected after a header of `header_time` at `now`, one each ten minutes.
#[must_use]
pub fn blocks_expected_after(header_time: u32, now: UnixTimeSeconds) -> u64 {
    header_age_seconds(header_time, now) / TARGET_BLOCK_SPACING_SECONDS
}

/// How far along the chain a header at `height` of `header_time` stands, in percent: `100 * height
/// / (height + blocks_left)`.
#[must_use]
pub fn progress_percent(height: u32, header_time: u32, now: UnixTimeSeconds) -> f64 {
    let blocks_left = blocks_expected_after(header_time, now);
    let height_blocks = u64::from(height);
    let expected_blocks = height_blocks.saturating_add(blocks_left);
    if expected_blocks == 0 {
        return PERCENT;
    }
    let exact_ratio = f64_of(height_blocks) / f64_of(expected_blocks);
    PERCENT * exact_ratio
}

/// `count` as a float: exact up to 2^53, far beyond any block count.
#[expect(
    clippy::cast_precision_loss,
    reason = "block counts stay far below 2^53, where the conversion is exact"
)]
fn f64_of(count: u64) -> f64 {
    count as f64
}

/// The line logged while the headers are read a first time, only to count their work.
#[must_use]
pub fn presync_line(height: u32, header_time: u32, now: UnixTimeSeconds) -> String {
    let percent = progress_percent(height, header_time, now);
    format!("Pre-synchronizing blockheaders, height: {height} (~{percent:.2}%)")
}

/// The line as headers join the chain during the initial download.
#[must_use]
pub fn sync_line(height: u32, header_time: u32, now: UnixTimeSeconds) -> String {
    let percent = progress_percent(height, header_time, now);
    format!("Synchronizing blockheaders, height: {height} (~{percent:.2}%)")
}

/// When a header sync from one peer, started at `started` from a best header of `header_time`, is
/// due: the base, plus one millisecond per header expected since.
#[must_use]
pub fn headers_download_deadline(
    started: Instant,
    base: Duration,
    header_time: u32,
    now: UnixTimeSeconds,
) -> Instant {
    let expected_headers = blocks_expected_after(header_time, now);
    let expected_headers = u32::try_from(expected_headers).unwrap_or(u32::MAX);
    let per_header = HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER.saturating_mul(expected_headers);
    started + base.saturating_add(per_header)
}

/// What the deadline of a header sync looks at, when a request is about to leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeadlineCheck {
    pub now: Instant,
    /// When the sync from this peer is due.
    pub deadline: Instant,
    /// The time of the best header so far.
    pub best_header_time: u32,
    /// Now, by the clock.
    pub now_time: UnixTimeSeconds,
    /// Whether another connected peer could serve the headers.
    pub has_another_peer: bool,
}

impl DeadlineCheck {
    /// Whether the peer is left for its slowness: past its deadline, the best header still older
    /// than a day, and another peer at hand.
    #[must_use]
    pub fn leaves_the_peer(self) -> bool {
        if self.now <= self.deadline || !self.has_another_peer {
            return false;
        }
        let best_header_age = header_age_seconds(self.best_header_time, self.now_time);
        best_header_age >= INITIAL_SYNC_HEADER_AGE_SECONDS
    }
}

/// The pacing of the presync lines: at most one each [`PRESYNC_LOG_INTERVAL`].
#[derive(Debug, Default)]
pub struct PresyncPacing {
    last_line: Cell<Option<Instant>>,
}

impl PresyncPacing {
    /// No line written yet.
    #[must_use]
    pub fn new() -> PresyncPacing {
        PresyncPacing::default()
    }

    /// Whether a line is due at `now`; if so, `now` is the last line's time.
    pub fn is_due(&self, now: Instant) -> bool {
        if let Some(last) = self.last_line.get()
            && now < last + PRESYNC_LOG_INTERVAL
        {
            return false;
        }
        self.last_line.set(Some(now));
        true
    }
}

/// What the initial sync does as its headers grow: the two progress lines at info, then what
/// `inner` does (the publication of the state's tip to the interfaces).
pub struct InitialSyncProgress<'inner> {
    inner: Option<&'inner dyn HeaderProgress>,
    presync_pacing: PresyncPacing,
}

impl<'inner> InitialSyncProgress<'inner> {
    /// The lines, then `inner`, if any.
    #[must_use]
    pub fn new(inner: Option<&'inner dyn HeaderProgress>) -> InitialSyncProgress<'inner> {
        InitialSyncProgress {
            inner,
            presync_pacing: PresyncPacing::new(),
        }
    }
}

impl HeaderProgress for InitialSyncProgress<'_> {
    fn headers_appended(&self, chain: &HeaderChain) {
        let position = ChainPosition::of_chain(chain);
        let line = sync_line(position.height, position.tip_time, NodeClock::System.now());
        crate::log_info!("{line}");
        if let Some(inner) = self.inner {
            inner.headers_appended(chain);
        }
    }

    fn headers_given_up(&self, chain: &HeaderChain) {
        if let Some(inner) = self.inner {
            inner.headers_given_up(chain);
        }
    }

    fn presync_reached(&self, height: u32, header_time: u32) {
        if !self.presync_pacing.is_due(Instant::now()) {
            return;
        }
        let line = presync_line(height, header_time, NodeClock::System.now());
        crate::log_info!("{line}");
    }
}

/// The requests between the first races.
const FIRST_RACE_INTERVAL_REQUESTS: u64 = 8;
/// The most requests between two races: two answers more each 128, under two hundredths more bytes.
const LONGEST_RACE_INTERVAL_REQUESTS: u64 = 128;

/// When other peers race for a request beside the first one. Often at first, while the peers connect and
/// none is known; then twice as rarely each time the first peer stays ahead.
///
/// The race is for a request that nobody was sent before: a peer asked for eight answers in a row would
/// give one of them sooner than a faster peer just asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RacePace {
    requests_made: u64,
    next_race_at: u64,
    interval_requests: u64,
}

/// How a race ended for the first peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaceOutcome {
    /// It stays the first.
    KeptItsPlace,
    /// Another took its place, or no other peer was there to race.
    NotSettled,
}

impl Default for RacePace {
    fn default() -> RacePace {
        RacePace {
            requests_made: 0,
            next_race_at: 0,
            interval_requests: FIRST_RACE_INTERVAL_REQUESTS,
        }
    }
}

impl RacePace {
    /// Counts one more request; whether peers race for it.
    pub fn start_request(&mut self) -> bool {
        let is_race = self.requests_made == self.next_race_at;
        self.requests_made = self.requests_made.saturating_add(1);
        is_race
    }

    #[must_use]
    pub fn requests_made(&self) -> u64 {
        self.requests_made
    }

    /// The race just run ended with `outcome`: when the next one comes.
    pub fn note_outcome(&mut self, outcome: RaceOutcome) {
        if outcome == RaceOutcome::NotSettled {
            self.interval_requests = FIRST_RACE_INTERVAL_REQUESTS;
        }
        self.next_race_at = self.next_race_at.saturating_add(self.interval_requests);
        self.interval_requests = self
            .interval_requests
            .saturating_mul(2)
            .min(LONGEST_RACE_INTERVAL_REQUESTS);
    }

    /// The requests to come before the next race: those that may be sent ahead to the first peer.
    #[must_use]
    pub fn requests_before_next_race(&self) -> usize {
        let left = self.next_race_at.saturating_sub(self.requests_made);
        usize::try_from(left).unwrap_or(usize::MAX)
    }
}

/// What a peer's `headers` answer is to the sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerRole {
    /// It answers the current request: the loop takes it.
    Current,
    /// It answers an older request: dropped, and its peer asked the current one.
    Stale,
    /// Nothing was asked of its peer: an announcement, or a peer outside the set.
    Unasked,
    /// Its peer lost a race and left the set while its request was in flight: dropped, its peer
    /// asked nothing more.
    Dismissed,
}

/// The `headers` answers a sync dropped, with their payload bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedAnswers {
    /// Answers to an older request.
    pub stale_count: u64,
    /// Their payload bytes.
    pub stale_bytes: u64,
    /// Answers of dismissed peers.
    pub dismissed_count: u64,
    /// Their payload bytes.
    pub dismissed_bytes: u64,
}

impl DroppedAnswers {
    /// Counts an answer of `payload_bytes` the sync gave `role`: only a dropped one counts.
    pub fn record(&mut self, role: AnswerRole, payload_bytes: u64) {
        match role {
            AnswerRole::Stale => {
                self.stale_count = self.stale_count.saturating_add(1);
                self.stale_bytes = self.stale_bytes.saturating_add(payload_bytes);
            }
            AnswerRole::Dismissed => {
                self.dismissed_count = self.dismissed_count.saturating_add(1);
                self.dismissed_bytes = self.dismissed_bytes.saturating_add(payload_bytes);
            }
            AnswerRole::Current | AnswerRole::Unasked => {}
        }
    }

    /// The probe line of a sync that made `request_count` requests.
    #[must_use]
    pub fn probe_line(&self, request_count: u64) -> String {
        format!(
            "headers: {request_count} requests, dropped {} stale answers ({} bytes) and {} answers of dismissed peers ({} bytes)",
            self.stale_count, self.stale_bytes, self.dismissed_count, self.dismissed_bytes
        )
    }
}

/// The payload bytes of `headers` as the encoder writes it, its count then each header with its
/// empty transaction count.
#[must_use]
pub fn headers_payload_bytes(headers: &HeadersMessage) -> u64 {
    let header_count = u64::try_from(headers.headers().len()).unwrap_or(u64::MAX);
    let count_bytes = u64::try_from(compact_size_length_bytes(header_count)).unwrap_or(u64::MAX);
    let entry_bytes = u64::try_from(BLOCK_HEADER_SIZE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(EMPTY_TRANSACTION_COUNT_BYTES);
    header_count
        .saturating_mul(entry_bytes)
        .saturating_add(count_bytes)
}

/// The bytes of the empty transaction count after each header of a `headers` message.
const EMPTY_TRANSACTION_COUNT_BYTES: u64 = 1;

/// The number of a request of the sync, in the order the loop made them.
pub type RequestNumber = u64;

/// The peers that still owe `headers` answers when a sync ends, and how many. The sync that follows from
/// the same pool starts from them: what they send first answers the sync before, and is no fault of theirs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwedAnswers {
    peers: HashMap<PeerId, usize>,
}

/// The peers a header sync asks, and the `getheaders` each has in flight: one, but for those sent ahead of
/// the current request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPeers {
    members: BTreeSet<PeerId>,
    /// Oldest first, the order a peer answers in; never an empty list.
    in_flight: BTreeMap<PeerId, VecDeque<RequestNumber>>,
    joined_by_announcement: HashSet<PeerId>,
    last_triggering_block: Option<BlockHash>,
    current_request: RequestNumber,
    /// The last number given: that of the current request, or of the last one sent ahead of it.
    last_request: RequestNumber,
    /// The peers racing for the current request, beside the first peer ([`SyncPeers::race_with`]).
    racers: BTreeSet<PeerId>,
    /// How many races each peer ran: those that ran the fewest go first.
    races_run: HashMap<PeerId, u32>,
    /// What the peers that lost a race with requests in flight still send, dropped when it comes.
    dismissed: OwedAnswers,
    /// The peers behind the headers asked for, or on another chain: they race no more.
    behind: BTreeSet<PeerId>,
}

impl OwedAnswers {
    /// The answers `peers` owe, one each.
    #[must_use]
    pub fn from_peers(peers: impl IntoIterator<Item = PeerId>) -> OwedAnswers {
        OwedAnswers {
            peers: peers.into_iter().map(|peer| (peer, 1)).collect(),
        }
    }

    /// `peer` owes `count` answers more.
    pub(crate) fn add(&mut self, peer: PeerId, count: usize) {
        if count == 0 {
            return;
        }
        let owed_count = self.peers.entry(peer).or_default();
        *owed_count = owed_count.saturating_add(count);
    }

    /// Whether a message from `peer` is one of the answers it owes, one fewer from then on.
    pub(crate) fn take_one(&mut self, peer: PeerId) -> bool {
        let Some(owed_count) = self.peers.get_mut(&peer) else {
            return false;
        };
        *owed_count = owed_count.saturating_sub(1);
        if *owed_count == 0 {
            self.peers.remove(&peer);
        }
        true
    }

    /// `peer` is gone, with what it owed.
    pub(crate) fn forget(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }

    fn is_owed_by(&self, peer: PeerId) -> bool {
        self.peers.contains_key(&peer)
    }
}

/// The number of the current request before a sync makes one.
const BEFORE_ANY_REQUEST: RequestNumber = 0;

impl SyncPeers {
    /// The set of the first sync peer alone.
    #[must_use]
    pub fn new(first: PeerId) -> SyncPeers {
        SyncPeers {
            members: BTreeSet::from([first]),
            in_flight: BTreeMap::new(),
            joined_by_announcement: HashSet::new(),
            last_triggering_block: None,
            current_request: BEFORE_ANY_REQUEST,
            last_request: BEFORE_ANY_REQUEST,
            racers: BTreeSet::new(),
            races_run: HashMap::new(),
            dismissed: OwedAnswers::default(),
            behind: BTreeSet::new(),
        }
    }

    /// The set of the first sync peer alone, after a sync that left the answers `owed`. A first peer that
    /// owes one is asked once it came: until then its request is an older one.
    #[must_use]
    pub fn after(owed: OwedAnswers, first: PeerId) -> SyncPeers {
        let mut peers = SyncPeers::new(first);
        peers.dismissed = owed;
        peers.await_what_is_owed_by(first);
        peers
    }

    /// `peer` is asked once the answers it owes came: they are to requests older than any of this sync.
    fn await_what_is_owed_by(&mut self, peer: PeerId) {
        if let Some(owed_count) = self.dismissed.peers.remove(&peer) {
            let older_requests = VecDeque::from(vec![BEFORE_ANY_REQUEST; owed_count]);
            self.in_flight.insert(peer, older_requests);
        }
    }

    /// The `connected` peers that owe an answer, `count` at most, race for the current request: each is asked once what it owes
    /// came. For a sync that has nobody else to ask.
    pub fn race_with_who_owes(&mut self, connected: &[PeerId], count: usize) {
        let mut candidates = connected.to_vec();
        candidates.retain(|peer| !self.members.contains(peer) && !self.behind.contains(peer));
        for peer in candidates.into_iter().take(count) {
            self.await_what_is_owed_by(peer);
            self.members.insert(peer);
            self.racers.insert(peer);
        }
    }

    /// The answers still owed, whether the sync waits for them or not.
    #[must_use]
    pub fn owed_answers(&self) -> OwedAnswers {
        let mut owed = self.dismissed.clone();
        for (peer, requests) in &self.in_flight {
            owed.add(*peer, requests.len());
        }
        owed
    }

    /// Whether `peer` may race: outside the set, owing no answer, and not behind.
    #[must_use]
    pub fn may_race(&self, peer: PeerId) -> bool {
        !self.members.contains(&peer)
            && !self.dismissed.is_owed_by(peer)
            && !self.behind.contains(&peer)
    }

    /// `peer` does not have the headers asked for: it leaves the set, and races no more.
    pub fn leave_behind(&mut self, peer: PeerId) {
        self.dismiss(peer);
        self.behind.insert(peer);
    }

    /// `peers` race for the current request beside the sync peers.
    pub fn race_with(&mut self, peers: &[PeerId]) -> usize {
        let mut joined_count = 0;
        for peer in peers {
            if self.may_race(*peer) {
                self.members.insert(*peer);
                self.racers.insert(*peer);
                let races_run = self.races_run.entry(*peer).or_default();
                *races_run = races_run.saturating_add(1);
                joined_count += 1;
            }
        }
        joined_count
    }

    /// The next racers among the `connected` peers, `count` at most: those that ran the fewest races,
    /// so that each has its turn and the fastest is found.
    #[must_use]
    pub fn next_racers(&self, connected: &[PeerId], count: usize) -> Vec<PeerId> {
        let mut candidates = connected.to_vec();
        candidates.retain(|peer| self.may_race(*peer));
        candidates.sort_by_key(|peer| self.races_run.get(peer).copied().unwrap_or(0));
        candidates.truncate(count);
        candidates
    }

    /// Whether nobody is left to ask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Whether a race is on.
    #[must_use]
    pub fn is_racing(&self) -> bool {
        !self.racers.is_empty()
    }

    /// The peers racing for the current request.
    #[must_use]
    pub fn racer_count(&self) -> usize {
        self.racers.len()
    }

    /// Whether `peer` races for the current request.
    #[must_use]
    pub fn is_racer(&self, peer: PeerId) -> bool {
        self.racers.contains(&peer)
    }

    /// The race settled by `winner`'s answer: every other racer leaves the set, its answer still in
    /// flight dropped when it comes. The racers that left.
    pub fn settle_race(&mut self, winner: PeerId) -> Vec<PeerId> {
        let racers = std::mem::take(&mut self.racers);
        let mut left = Vec::new();
        for racer in racers {
            if racer != winner {
                self.dismiss(racer);
                left.push(racer);
            }
        }
        left
    }

    /// `peer` leaves the set for good during this sync: the answers it still owes are dropped when
    /// they come.
    pub fn dismiss(&mut self, peer: PeerId) {
        self.members.remove(&peer);
        self.racers.remove(&peer);
        if let Some(requests) = self.in_flight.remove(&peer) {
            self.dismissed.add(peer, requests.len());
        }
    }

    /// A new current request: the others in flight, sent ahead or not, become stale.
    pub fn start_request(&mut self) {
        self.last_request = self.last_request.saturating_add(1);
        self.current_request = self.last_request;
    }

    /// The request `number`, sent ahead, is the current one: those before it become stale.
    pub fn reach_request(&mut self, number: RequestNumber) {
        self.current_request = number;
    }

    /// The sync peers with nothing in flight: those the current request goes to.
    #[must_use]
    pub fn idle_peers(&self) -> Vec<PeerId> {
        let mut idle = Vec::new();
        for peer in &self.members {
            if !self.in_flight.contains_key(peer) {
                idle.push(*peer);
            }
        }
        idle
    }

    /// The current request left for `peer`.
    pub fn record_sent(&mut self, peer: PeerId) {
        self.in_flight
            .entry(peer)
            .or_default()
            .push_back(self.current_request);
    }

    /// A request that will follow the current one left for `peer`; its number, to be reached
    /// ([`SyncPeers::reach_request`]) when its turn comes.
    pub fn record_sent_ahead(&mut self, peer: PeerId) -> RequestNumber {
        self.last_request = self.last_request.saturating_add(1);
        self.in_flight
            .entry(peer)
            .or_default()
            .push_back(self.last_request);
        self.last_request
    }

    /// Whether `peer` has nothing in flight.
    #[must_use]
    pub fn is_idle(&self, peer: PeerId) -> bool {
        !self.in_flight.contains_key(&peer)
    }

    /// A `headers` message from `peer`: what it answers. Its oldest request, if any, is no longer in
    /// flight.
    pub fn answer_from(&mut self, peer: PeerId) -> AnswerRole {
        if self.dismissed.take_one(peer) {
            return AnswerRole::Dismissed;
        }
        let Some(request) = self.take_oldest_request(peer) else {
            return AnswerRole::Unasked;
        };
        if request == self.current_request {
            return AnswerRole::Current;
        }
        AnswerRole::Stale
    }

    fn take_oldest_request(&mut self, peer: PeerId) -> Option<RequestNumber> {
        let requests = self.in_flight.get_mut(&peer)?;
        let oldest = requests.pop_front();
        if requests.is_empty() {
            self.in_flight.remove(&peer);
        }
        oldest
    }

    /// The oldest request `peer` has in flight: the one its next answer is for.
    fn oldest_request_of(&self, peer: PeerId) -> Option<RequestNumber> {
        self.in_flight.get(&peer)?.front().copied()
    }

    /// A `headers` message from `peer` that does not follow the current request: the answer to an
    /// older one, or an announcement, the answer awaited still on its way.
    pub fn unrelated_headers_from(&mut self, peer: PeerId) -> AnswerRole {
        if self.owes(peer) {
            return AnswerRole::Unasked;
        }
        self.answer_from(peer)
    }

    /// Whether the next answer of `peer` is the one to the current request.
    #[must_use]
    pub fn owes(&self, peer: PeerId) -> bool {
        self.oldest_request_of(peer) == Some(self.current_request)
    }

    /// A block `block_hash`, not in the chain, announced by `peer`: whether `peer` joins the set.
    /// At most one peer joins per block, and a peer joins this way once.
    pub fn announcement(&mut self, peer: PeerId, block_hash: BlockHash) -> bool {
        let is_new_block = self.last_triggering_block != Some(block_hash);
        let may_join = !self.members.contains(&peer)
            && !self.joined_by_announcement.contains(&peer)
            && is_new_block;
        if !may_join {
            return false;
        }
        self.members.insert(peer);
        self.joined_by_announcement.insert(peer);
        self.last_triggering_block = Some(block_hash);
        true
    }

    /// `peer` left: it is asked nothing more.
    pub fn leave(&mut self, peer: PeerId) {
        self.members.remove(&peer);
        self.racers.remove(&peer);
        self.in_flight.remove(&peer);
        self.dismissed.forget(peer);
        self.behind.remove(&peer);
    }

    /// Whether `peer` is a sync peer.
    #[must_use]
    pub fn contains(&self, peer: PeerId) -> bool {
        self.members.contains(&peer)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        AnswerRole, DeadlineCheck, HEADERS_DOWNLOAD_TIMEOUT_BASE, INITIAL_SYNC_HEADER_AGE_SECONDS,
        LONGEST_RACE_INTERVAL_REQUESTS, PRESYNC_LOG_INTERVAL, PresyncPacing, RaceOutcome, RacePace,
        SyncPeers, TARGET_BLOCK_SPACING_SECONDS, headers_download_deadline, presync_line,
        progress_percent, sync_line,
    };
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    fn block(seed: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([seed; 32]))
    }

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// The numbers of the first `count` requests that peers race for, each race ended as `outcome` says.
    fn races_among(count: u64, outcome: impl Fn(u64) -> RaceOutcome) -> Vec<u64> {
        let mut pace = RacePace::default();
        let mut races = Vec::new();
        for request in 0..count {
            if pace.start_request() {
                races.push(request);
                pace.note_outcome(outcome(request));
            }
        }
        races
    }

    /// A first peer that stays ahead is raced less and less, and never left alone for good.
    #[test]
    fn passing_the_races_grow_rare_while_the_first_peer_stays_ahead() {
        let races = races_among(500, |_| RaceOutcome::KeptItsPlace);

        assert_eq!(races, [0, 8, 24, 56, 120, 248, 376]);
    }

    /// A peer that takes the first place is raced soon: it is only the best of three.
    #[test]
    fn inverse_a_new_first_peer_is_raced_soon_again() {
        let races = races_among(100, |request| {
            if request == 24 {
                RaceOutcome::NotSettled
            } else {
                RaceOutcome::KeptItsPlace
            }
        });

        assert_eq!(races, [0, 8, 24, 32, 48, 80]);
    }

    /// The request to be raced for is sent to nobody before its race.
    #[test]
    fn derived_no_request_is_sent_ahead_past_the_next_race() {
        let mut pace = RacePace::default();
        let mut sent_ahead_up_to = 0;
        let mut race_count = 0;
        for request in 0..3 * LONGEST_RACE_INTERVAL_REQUESTS {
            if pace.start_request() {
                race_count += 1;
                assert!(sent_ahead_up_to <= request, "request {request}");
                pace.note_outcome(RaceOutcome::KeptItsPlace);
            }
            let ahead = u64::try_from(pace.requests_before_next_race().min(8)).unwrap();
            sent_ahead_up_to = request + 1 + ahead;
        }
        assert_eq!(race_count, 7);
    }

    /// A new block announced by its header, while the peer still owes the headers asked: they are
    /// awaited all the same.
    #[test]
    fn breaking_an_announcement_is_not_the_answer_awaited() {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        peers.record_sent(peer(1));

        let announcement = peers.unrelated_headers_from(peer(1));
        let answer = peers.answer_from(peer(1));

        assert_eq!(announcement, AnswerRole::Unasked);
        assert_eq!(answer, AnswerRole::Current);
    }

    /// Headers that follow no request are, from a peer that owes an older answer, that answer.
    #[test]
    fn neutral_an_older_answer_is_still_counted_as_one() {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        peers.record_sent(peer(1));
        peers.start_request();

        assert_eq!(peers.unrelated_headers_from(peer(1)), AnswerRole::Stale);
        assert!(!peers.owes(peer(1)));
    }

    /// The clock of these tests.
    const NOW: UnixTimeSeconds = UnixTimeSeconds::new(2_000_000_000);

    /// The time of a header `age_seconds` before `NOW`.
    fn header_time_before(age_seconds: u64) -> u32 {
        let age = i64::try_from(age_seconds).unwrap();
        u32::try_from(NOW.seconds() - age).unwrap()
    }

    #[test]
    fn passing_the_answer_to_the_current_request_is_taken() {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        for idle in peers.idle_peers() {
            peers.record_sent(idle);
        }

        assert_eq!(peers.answer_from(peer(1)), AnswerRole::Current);
        assert_eq!(peers.idle_peers(), vec![peer(1)]);
    }

    /// An answer to an older request is not taken: the loop's request moved on.
    /// Race after race, the peers take turns: the fastest of nine is tried within five races.
    #[test]
    fn breaking_the_same_peers_do_not_race_every_time() {
        let connected: Vec<PeerId> = (1..=9).map(peer).collect();
        let mut peers = SyncPeers::new(peer(1));
        let mut raced = Vec::new();

        for _ in 0..4 {
            let racers = peers.next_racers(&connected, 2);
            peers.start_request();
            peers.race_with(&racers);
            for racer in &racers {
                peers.record_sent(*racer);
                peers.answer_from(*racer);
            }
            peers.settle_race(peer(1));
            raced.extend(racers);
        }

        assert_eq!(raced, connected[1..]);
        assert_eq!(peers.next_racers(&connected, 2), connected[1..3]);
    }

    /// Several requests sent to one peer: each answer is for the oldest, whose turn has come or not.
    #[test]
    fn passing_answers_to_requests_sent_ahead_come_in_the_order_they_left() {
        let first = peer(1);
        let mut peers = SyncPeers::new(first);
        peers.start_request();
        peers.record_sent(first);
        let second_request = peers.record_sent_ahead(first);
        let third_request = peers.record_sent_ahead(first);

        for request in [second_request, third_request] {
            assert!(peers.owes(first));
            assert_eq!(peers.answer_from(first), AnswerRole::Current);
            assert!(!peers.owes(first));
            peers.reach_request(request);
        }

        assert_eq!(peers.answer_from(first), AnswerRole::Current);
        assert!(peers.is_idle(first));
    }

    /// The loop asks for something else: every answer to what was sent ahead is dropped, and only then
    /// is the peer asked again.
    #[test]
    fn inverse_requests_sent_ahead_for_nothing_are_all_stale() {
        let first = peer(1);
        let mut peers = SyncPeers::new(first);
        peers.start_request();
        peers.record_sent_ahead(first);
        peers.record_sent_ahead(first);

        peers.start_request();

        assert_eq!(peers.idle_peers(), Vec::new());
        assert_eq!(peers.answer_from(first), AnswerRole::Stale);
        assert!(!peers.is_idle(first));
        assert_eq!(peers.unrelated_headers_from(first), AnswerRole::Stale);
        assert_eq!(peers.idle_peers(), vec![first]);
    }

    /// A peer that lost the race owes as many answers as it had requests: the next sync drops them all,
    /// and no more.
    #[test]
    fn breaking_every_answer_of_a_dismissed_peer_is_dropped_and_no_other() {
        let (first, winner) = (peer(1), peer(2));
        let mut peers = SyncPeers::new(first);
        peers.race_with(&[winner]);
        peers.start_request();
        peers.record_sent(first);
        peers.record_sent_ahead(first);
        peers.record_sent_ahead(first);

        peers.dismiss(first);
        let mut next_sync = SyncPeers::after(peers.owed_answers(), winner);

        for _ in 0..3 {
            assert!(!next_sync.may_race(first));
            assert_eq!(next_sync.answer_from(first), AnswerRole::Dismissed);
        }
        assert!(next_sync.may_race(first));
        assert_eq!(next_sync.answer_from(first), AnswerRole::Unasked);
    }

    #[test]
    fn breaking_an_answer_to_an_older_request_is_stale() {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        peers.record_sent(peer(1));
        peers.announcement(peer(2), block(7));
        peers.record_sent(peer(2));
        assert_eq!(peers.answer_from(peer(2)), AnswerRole::Current);

        peers.start_request();

        assert_eq!(peers.answer_from(peer(1)), AnswerRole::Stale);
        assert_eq!(peers.answer_from(peer(3)), AnswerRole::Unasked);
    }

    /// Without an announcement the set is the first peer alone: the sync asks it only, as before.
    #[test]
    fn neutral_without_an_announcement_only_the_first_peer_is_asked() {
        let mut peers = SyncPeers::new(peer(1));
        for _ in 0..3 {
            peers.start_request();
            assert_eq!(peers.idle_peers(), vec![peer(1)]);
            peers.record_sent(peer(1));
            assert_eq!(peers.answer_from(peer(1)), AnswerRole::Current);
        }
        assert!(!peers.contains(peer(2)));
    }

    /// A peer that left is asked nothing more, and its late answer is unasked.
    #[test]
    fn inverse_a_peer_that_left_is_asked_no_more() {
        let mut peers = SyncPeers::new(peer(1));
        peers.announcement(peer(2), block(7));
        peers.start_request();
        peers.record_sent(peer(2));

        peers.leave(peer(2));

        assert_eq!(peers.idle_peers(), vec![peer(1)]);
        assert_eq!(peers.answer_from(peer(2)), AnswerRole::Unasked);
    }

    /// One peer joins per block announced, and each peer joins this way once.
    #[test]
    fn derived_one_peer_joins_per_announced_block_and_each_peer_once() {
        let mut peers = SyncPeers::new(peer(1));

        let second_joins = peers.announcement(peer(2), block(7));
        let third_on_the_same_block = peers.announcement(peer(3), block(7));
        let third_on_a_new_block = peers.announcement(peer(3), block(8));
        let second_again = peers.announcement(peer(2), block(9));
        let first_announcing = peers.announcement(peer(1), block(10));

        assert!(second_joins);
        assert!(!third_on_the_same_block);
        assert!(third_on_a_new_block);
        assert!(!second_again);
        assert!(!first_announcing);
        assert_eq!(peers.idle_peers(), vec![peer(1), peer(2), peer(3)]);
    }

    /// The deadline: fifteen minutes, plus a millisecond per header expected since the best header,
    /// at one header each ten minutes.
    #[test]
    fn derived_the_deadline_is_a_base_plus_a_millisecond_per_expected_header() {
        let started = Instant::now();
        let expected_headers: u64 = 900_000;
        let header_time = header_time_before(expected_headers * TARGET_BLOCK_SPACING_SECONDS);

        let deadline =
            headers_download_deadline(started, HEADERS_DOWNLOAD_TIMEOUT_BASE, header_time, NOW);

        let per_headers = Duration::from_millis(expected_headers);
        assert_eq!(
            deadline,
            started + HEADERS_DOWNLOAD_TIMEOUT_BASE + per_headers
        );
    }

    fn check_past_deadline(has_another_peer: bool, best_header_age_seconds: u64) -> DeadlineCheck {
        let deadline = Instant::now();
        DeadlineCheck {
            now: deadline + Duration::from_secs(1),
            deadline,
            best_header_time: header_time_before(best_header_age_seconds),
            now_time: NOW,
            has_another_peer,
        }
    }

    /// Past its deadline, with its best header older than a day, the sync peer is left when another
    /// peer could serve.
    #[test]
    fn passing_a_sync_peer_past_its_deadline_is_left_when_another_can_serve() {
        let check = check_past_deadline(true, INITIAL_SYNC_HEADER_AGE_SECONDS + 1);

        assert!(check.leaves_the_peer());
    }

    /// The node keeps its only peer, and keeps a peer once the headers reach the last day.
    #[test]
    fn neutral_the_only_peer_or_a_recent_header_keeps_the_sync_peer() {
        let alone = check_past_deadline(false, INITIAL_SYNC_HEADER_AGE_SECONDS + 1);
        let caught_up = check_past_deadline(true, INITIAL_SYNC_HEADER_AGE_SECONDS - 1);
        let mut before_deadline = check_past_deadline(true, INITIAL_SYNC_HEADER_AGE_SECONDS + 1);
        before_deadline.now = before_deadline.deadline;

        assert!(!alone.leaves_the_peer());
        assert!(!caught_up.leaves_the_peer());
        assert!(!before_deadline.leaves_the_peer());
    }

    /// The two lines, word for word, with its share of the chain.
    #[test]
    fn derived_the_progress_lines_keep_their_words() {
        let header_time = header_time_before(300 * TARGET_BLOCK_SPACING_SECONDS);

        assert_eq!(
            presync_line(900, header_time, NOW),
            "Pre-synchronizing blockheaders, height: 900 (~75.00%)"
        );
        assert_eq!(
            sync_line(900, header_time, NOW),
            "Synchronizing blockheaders, height: 900 (~75.00%)"
        );
        assert!((progress_percent(0, header_time, NOW)).abs() < f64::EPSILON);
    }

    /// At most four presync lines per second: one at once, none within a quarter of a second, the
    /// next after it.
    #[test]
    fn breaking_presync_lines_are_paced_to_four_per_second() {
        let pacing = PresyncPacing::new();
        let start = Instant::now();

        let first = pacing.is_due(start);
        let too_soon = pacing.is_due(start + PRESYNC_LOG_INTERVAL / 2);
        let after_interval = pacing.is_due(start + PRESYNC_LOG_INTERVAL);

        assert!(first);
        assert!(!too_soon);
        assert!(after_interval);
    }
}

/// Peers racing for a request beside the first one: the first answer wins, the others leave the set
/// and their late answers are dropped.
#[cfg(test)]
mod race_tests {
    use super::{AnswerRole, SyncPeers};
    use crate::peer_pool::PeerId;

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// The set of peer 1 with peers 2 and 3 racing for the current request, each sent it.
    fn raced_set() -> SyncPeers {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        peers.race_with(&[peer(2), peer(3)]);
        for idle in peers.idle_peers() {
            peers.record_sent(idle);
        }
        peers
    }

    #[test]
    fn passing_the_racers_are_asked_and_the_first_answer_settles_the_race() {
        let mut peers = raced_set();

        let role = peers.answer_from(peer(3));
        let left = peers.settle_race(peer(3));

        assert_eq!(role, AnswerRole::Current);
        assert_eq!(left, vec![peer(2)]);
        assert!(peers.contains(peer(3)));
        assert!(!peers.contains(peer(2)));
        assert!(!peers.is_racing());
    }

    /// A racer that lost answers late: its answer is dropped, and it is asked nothing more.
    #[test]
    fn breaking_a_lost_racers_late_answer_is_dismissed() {
        let mut peers = raced_set();
        peers.answer_from(peer(1));
        peers.settle_race(peer(1));
        peers.start_request();

        let late = peers.answer_from(peer(2));

        assert_eq!(late, AnswerRole::Dismissed);
        assert_eq!(peers.idle_peers(), vec![peer(1)]);
        assert_eq!(peers.answer_from(peer(2)), AnswerRole::Unasked);
    }

    /// A sync peer, or a peer whose lost race is still awaited, does not race again.
    #[test]
    fn neutral_a_sync_peer_or_a_dismissed_peer_does_not_race() {
        let mut peers = raced_set();
        peers.answer_from(peer(1));
        peers.settle_race(peer(1));

        let joined = peers.race_with(&[peer(1), peer(2)]);

        assert_eq!(joined, 0);
        assert_eq!(peers.racer_count(), 0);
    }

    /// A racer that wins replaces the first peer, which the source dismisses: the set then holds
    /// the winner alone.
    #[test]
    fn inverse_a_winning_racer_takes_the_first_peers_place() {
        let mut peers = raced_set();
        peers.answer_from(peer(2));
        let is_racer = peers.is_racer(peer(2));
        peers.settle_race(peer(2));

        peers.dismiss(peer(1));

        assert!(is_racer);
        assert!(peers.contains(peer(2)));
        assert!(!peers.contains(peer(1)));
        assert_eq!(peers.answer_from(peer(1)), AnswerRole::Dismissed);
    }

    /// The racers count as they join, and a peer that leaves stops racing.
    #[test]
    fn derived_racers_count_as_they_join_and_leave() {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();

        let joined = peers.race_with(&[peer(2), peer(3), peer(2)]);
        peers.leave(peer(3));

        assert_eq!(joined, 2);
        assert_eq!(peers.racer_count(), 1);
        assert!(peers.is_racer(peer(2)));
        assert!(!peers.is_racer(peer(3)));
    }
}

/// What a sync leaves unanswered, and the one that follows.
#[cfg(test)]
mod owed_answer_tests {
    use super::{AnswerRole, OwedAnswers, SyncPeers};
    use crate::peer_pool::PeerId;

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// A sync of peers 1, 2 and 3, each asked: peer 1 answered, which settled the race, then was asked again.
    fn sync_that_ends() -> SyncPeers {
        let mut peers = SyncPeers::new(peer(1));
        peers.start_request();
        peers.race_with(&[peer(2), peer(3)]);
        for idle in peers.idle_peers() {
            peers.record_sent(idle);
        }
        peers.answer_from(peer(1));
        peers.settle_race(peer(1));
        peers.start_request();
        peers.record_sent(peer(1));
        peers
    }

    /// The request of the new sync, sent to each peer that may be asked.
    fn ask(peers: &mut SyncPeers) -> Vec<PeerId> {
        peers.start_request();
        let asked = peers.idle_peers();
        for idle in &asked {
            peers.record_sent(*idle);
        }
        asked
    }

    #[test]
    fn passing_a_peer_that_owes_nothing_is_asked_at_once() {
        let mut peers = SyncPeers::after(sync_that_ends().owed_answers(), peer(4));

        assert_eq!(ask(&mut peers), vec![peer(4)]);
        assert_eq!(peers.answer_from(peer(4)), AnswerRole::Current);
    }

    /// The first peer of the new sync owes an answer to the one before: it is not taken for its own.
    #[test]
    fn breaking_an_answer_owed_by_the_new_first_peer_is_stale() {
        let mut peers = SyncPeers::after(sync_that_ends().owed_answers(), peer(2));

        assert_eq!(ask(&mut peers), Vec::new());
        assert_eq!(peers.answer_from(peer(2)), AnswerRole::Stale);
        assert_eq!(peers.idle_peers(), vec![peer(2)]);
    }

    /// Another peer's owed answer is dropped, and that peer races only once it came.
    #[test]
    fn breaking_an_answer_owed_by_another_peer_is_dismissed() {
        let mut peers = SyncPeers::after(sync_that_ends().owed_answers(), peer(4));
        ask(&mut peers);
        assert!(!peers.may_race(peer(3)));
        assert_eq!(peers.race_with(&[peer(3)]), 0);

        assert_eq!(peers.answer_from(peer(3)), AnswerRole::Dismissed);

        assert!(peers.may_race(peer(3)));
        assert_eq!(peers.race_with(&[peer(3)]), 1);
    }

    #[test]
    fn neutral_after_a_sync_that_is_owed_nothing_the_set_is_a_new_one() {
        assert_eq!(
            SyncPeers::after(OwedAnswers::default(), peer(1)),
            SyncPeers::new(peer(1))
        );
    }

    /// The other way: once every answer came, nothing is owed.
    #[test]
    fn inverse_an_answer_that_came_is_no_longer_owed() {
        let mut peers = sync_that_ends();
        for number in 1..=3 {
            peers.answer_from(peer(number));
        }

        assert_eq!(peers.owed_answers(), OwedAnswers::default());
    }

    /// The answers owed pass from sync to sync, as long as they do not come.
    #[test]
    fn derived_the_answers_owed_outlive_several_syncs() {
        let first = sync_that_ends().owed_answers();
        let second = SyncPeers::after(first.clone(), peer(2)).owed_answers();

        assert_eq!(second, first);
    }
}

#[cfg(test)]
mod dropped_answer_tests {
    use bitcoin2050_p2p::message::{HeadersMessage, NetworkMessage};
    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use super::{AnswerRole, DroppedAnswers, headers_payload_bytes};

    /// `count` headers, all alike: their bytes are what is counted, not their content.
    fn headers(count: usize) -> HeadersMessage {
        let header = BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_296_688_602,
            bits: 0x207f_ffff,
            nonce: 0,
        };
        HeadersMessage::new(vec![header; count]).unwrap()
    }

    #[test]
    fn passing_a_stale_answer_is_counted_with_its_bytes() {
        let mut dropped = DroppedAnswers::default();

        dropped.record(AnswerRole::Stale, headers_payload_bytes(&headers(2_000)));

        assert_eq!(dropped.stale_count, 1);
        assert_eq!(dropped.stale_bytes, 3 + 2_000 * 81);
        assert_eq!(dropped.dismissed_count, 0);
    }

    /// Counts at their limit stay there rather than wrap to a small, false number.
    #[test]
    fn derived_counts_at_their_limit_stay_at_it() {
        let mut dropped = DroppedAnswers {
            dismissed_count: u64::MAX,
            dismissed_bytes: u64::MAX - 1,
            ..DroppedAnswers::default()
        };

        dropped.record(AnswerRole::Dismissed, 162_003);

        assert_eq!(dropped.dismissed_count, u64::MAX);
        assert_eq!(dropped.dismissed_bytes, u64::MAX);
    }

    /// The answers the loop takes, and announcements, cost nothing to the races.
    #[test]
    fn neutral_taken_and_unasked_answers_are_not_counted() {
        let mut dropped = DroppedAnswers::default();

        dropped.record(AnswerRole::Current, 162_003);
        dropped.record(AnswerRole::Unasked, 81 + 1);

        assert_eq!(dropped, DroppedAnswers::default());
    }

    /// The bytes counted are the bytes the encoder writes for the same message.
    #[test]
    fn inverse_the_counted_bytes_are_the_encoded_payload() {
        for count in [0, 1, 252, 253, 2_000] {
            let message = headers(count);
            let encoded = NetworkMessage::Headers(message.clone()).encode_payload();

            assert_eq!(
                headers_payload_bytes(&message),
                u64::try_from(encoded.len()).unwrap(),
                "{count}"
            );
        }
    }

    /// The probe line names each count, apart.
    #[test]
    fn derived_the_probe_line_names_each_count() {
        let mut dropped = DroppedAnswers::default();
        dropped.record(AnswerRole::Stale, 100);
        dropped.record(AnswerRole::Dismissed, 40);
        dropped.record(AnswerRole::Dismissed, 2);

        assert_eq!(
            dropped.probe_line(57),
            "headers: 57 requests, dropped 1 stale answers (100 bytes) and 2 answers of dismissed peers (42 bytes)"
        );
    }
}
