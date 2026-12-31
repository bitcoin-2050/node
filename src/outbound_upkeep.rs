//! What keeps the node's own connections useful: a node all of whose peers fall silent, stay behind
//! or hide the end of the chain would otherwise keep them for ever, and follow nobody.

use std::collections::HashMap;
use std::time::Duration;

use crate::chain_work::ChainWork;
use crate::clock::Instant;
use crate::download_rates::RATE_SAMPLE_PERIOD;
use crate::peer_pool::PeerId;

/// Full-relay peers protected.
const MAX_PROTECTED_PEERS: usize = 4;

/// The delays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundTimings {
    /// What a peer behind has to catch up.
    pub chain_sync: Duration,
    /// What it has to answer the last request (`HEADERS_RESPONSE_TIME`).
    pub headers_response: Duration,
    /// Without a new tip, how long before it may be stale: three times the ten minutes between two
    /// blocks.
    pub stale_tip: Duration,
    /// Between two looks at the age of the tip.
    pub stale_check: Duration,
    /// Between two looks at the peers past the count.
    pub extra_peer_check: Duration,
    /// How long a peer stays at least before it leaves as one too many.
    pub minimum_connection: Duration,
    /// The average time between two block-relay-only peers tried.
    pub extra_block_relay: Duration,
    /// How long the peers that owe the history blocks are judged over, at least.
    pub lender_judgement: Duration,
}

impl OutboundTimings {
    /// The delays the node runs with.
    pub const EXPECTED: OutboundTimings = OutboundTimings {
        chain_sync: Duration::from_mins(20),
        headers_response: Duration::from_mins(2),
        stale_tip: Duration::from_mins(30),
        stale_check: Duration::from_mins(10),
        extra_peer_check: Duration::from_secs(45),
        minimum_connection: Duration::from_secs(30),
        extra_block_relay: Duration::from_mins(5),
        lender_judgement: RATE_SAMPLE_PERIOD,
    };
}

impl Default for OutboundTimings {
    fn default() -> OutboundTimings {
        OutboundTimings::EXPECTED
    }
}

/// A block of the active chain a peer is measured against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Benchmark {
    pub height: u32,
    /// The work of its chain.
    pub work: ChainWork,
}

/// What is asked of a peer behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CatchUp {
    benchmark: Benchmark,
    deadline: Instant,
    was_asked: bool,
}

/// What an outbound peer's chain calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSyncStep {
    /// Nothing now.
    Wait,
    /// One request for the headers from the block before this one on: the peer shows that it has
    /// it, or leaves.
    AskFrom(Benchmark),
    /// The peer had its time: it is left.
    Leave,
}

/// The chains of the automatic outbound peers, watched.
#[derive(Debug)]
pub struct ChainSyncWatch {
    timings: OutboundTimings,
    behind: HashMap<PeerId, CatchUp>,
    protected: Vec<PeerId>,
}

impl ChainSyncWatch {
    /// No peer watched yet, the delays being `timings`.
    #[must_use]
    pub fn new(timings: OutboundTimings) -> ChainSyncWatch {
        ChainSyncWatch {
            timings,
            behind: HashMap::new(),
            protected: Vec::new(),
        }
    }

    /// `peer`, a full-relay one, showed headers of `best` work while the tip has `tip`: it is
    /// protected when its chain is as good, and fewer than four are.
    pub fn note_headers(&mut self, peer: PeerId, best: ChainWork, tip: ChainWork) {
        let has_room = self.protected.len() < MAX_PROTECTED_PEERS;
        if has_room && best >= tip && !self.protected.contains(&peer) {
            self.protected.push(peer);
        }
    }

    /// Whether `peer` is protected.
    #[must_use]
    pub fn is_protected(&self, peer: PeerId) -> bool {
        self.protected.contains(&peer)
    }

    /// Whether `peer`, whose best known chain has `best` work, still follows `tip`.
    pub fn consider(
        &mut self,
        peer: PeerId,
        best: Option<ChainWork>,
        tip: Benchmark,
        now: Instant,
    ) -> ChainSyncStep {
        if self.is_protected(peer) {
            return ChainSyncStep::Wait;
        }
        let has_work = |wanted: ChainWork| best.is_some_and(|best| best >= wanted);
        if has_work(tip.work) {
            self.behind.remove(&peer);
            return ChainSyncStep::Wait;
        }
        let under_way = self
            .behind
            .get(&peer)
            .copied()
            .filter(|catch_up| !has_work(catch_up.benchmark.work));
        let Some(mut catch_up) = under_way else {
            // Behind for the first time, or it reached the tip of then and not today's.
            let catch_up = CatchUp {
                benchmark: tip,
                deadline: now + self.timings.chain_sync,
                was_asked: false,
            };
            self.behind.insert(peer, catch_up);
            return ChainSyncStep::Wait;
        };
        if now <= catch_up.deadline {
            return ChainSyncStep::Wait;
        }
        if catch_up.was_asked {
            return ChainSyncStep::Leave;
        }
        catch_up.was_asked = true;
        catch_up.deadline = now + self.timings.headers_response;
        self.behind.insert(peer, catch_up);
        ChainSyncStep::AskFrom(catch_up.benchmark)
    }

    /// Forgets the peers `is_connected` does not know: their protection goes to others.
    pub fn keep_connected(&mut self, is_connected: impl Fn(&PeerId) -> bool) {
        self.behind.retain(|peer, _| is_connected(peer));
        self.protected.retain(|peer| is_connected(peer));
    }
}

/// The age of the tip, and when it is looked at.
#[derive(Debug, Clone, Copy)]
pub struct TipAge {
    changed_at: Instant,
    next_check_at: Instant,
}

/// Whether one more outbound peer is wanted, once looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TipFreshness {
    /// No tip for long, nothing on its way: one more peer may know of one.
    MayBeStale,
    /// The tip is recent, or blocks are coming.
    Fresh,
}

impl TipAge {
    /// A tip that changed at `now`.
    #[must_use]
    pub fn new(now: Instant, timings: &OutboundTimings) -> TipAge {
        TipAge {
            changed_at: now,
            next_check_at: now + timings.stale_check,
        }
    }

    /// The tip changed at `now`.
    pub const fn note_change(&mut self, now: Instant) {
        self.changed_at = now;
    }

    /// How the tip stands, when it is time to look: `has_blocks_in_flight` says whether some are on
    /// their way.
    pub fn check_when_due(
        &mut self,
        now: Instant,
        has_blocks_in_flight: bool,
        timings: &OutboundTimings,
    ) -> Option<TipFreshness> {
        if now <= self.next_check_at {
            return None;
        }
        self.next_check_at = now + timings.stale_check;
        let age = now.saturating_duration_since(self.changed_at);
        let is_stale = age > timings.stale_tip && !has_blocks_in_flight;
        Some(if is_stale {
            TipFreshness::MayBeStale
        } else {
            TipFreshness::Fresh
        })
    }
}

/// What is read of an automatic outbound peer to choose the one too many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundCandidate {
    /// The peer: a higher number connected later.
    pub peer: PeerId,
    /// When its connection opened.
    pub connected_at: Instant,
    /// When it last sent a block new to the node, in seconds since 1970, 0 before.
    pub last_block_seconds: u64,
    /// When it last announced a block of more work than the tip, in seconds since 1970, 0 before.
    pub last_announcement_seconds: u64,
    /// Whether it is protected, or the node's only peer on its network.
    pub is_spared: bool,
    /// Whether a block is asked of it.
    pub has_blocks_in_flight: bool,
}

impl OutboundCandidate {
    /// Whether it may leave now: connected long enough to have shown something, and no block asked
    /// of it.
    fn may_leave(&self, now: Instant, timings: &OutboundTimings) -> bool {
        let connected_for = now.saturating_duration_since(self.connected_at);
        connected_for >= timings.minimum_connection && !self.has_blocks_in_flight
    }
}

/// Of the full-relay peers, one too many, the one to leave: that announced a block the longest ago,
/// the latest connected among equals.
#[must_use]
pub fn full_relay_peer_to_leave(
    candidates: &[OutboundCandidate],
    now: Instant,
    timings: &OutboundTimings,
) -> Option<PeerId> {
    let worst = candidates
        .iter()
        .filter(|candidate| !candidate.is_spared)
        .min_by_key(|candidate| {
            let latest_first = std::cmp::Reverse(candidate.peer.number());
            (candidate.last_announcement_seconds, latest_first)
        })?;
    worst.may_leave(now, timings).then_some(worst.peer)
}

/// Of the block-relay-only peers, one too many, the one to leave: the latest connected, unless it
/// sent a block more recently than the one before it, which then leaves.
#[must_use]
pub fn block_relay_peer_to_leave(
    candidates: &[OutboundCandidate],
    now: Instant,
    timings: &OutboundTimings,
) -> Option<PeerId> {
    let mut latest_first: Vec<&OutboundCandidate> = candidates.iter().collect();
    latest_first.sort_unstable_by_key(|candidate| std::cmp::Reverse(candidate.peer.number()));
    let youngest = latest_first.first()?;
    let chosen = match latest_first.get(1) {
        Some(next) if youngest.last_block_seconds > next.last_block_seconds => next,
        Some(_) | None => youngest,
    };
    chosen.may_leave(now, timings).then_some(chosen.peer)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        Benchmark, ChainSyncStep, ChainSyncWatch, OutboundCandidate, OutboundTimings, TipAge,
        TipFreshness, block_relay_peer_to_leave, full_relay_peer_to_leave,
    };
    use crate::chain_work::ChainWork;
    use crate::clock::Instant;
    use crate::peer_pool::PeerId;

    const TIMINGS: OutboundTimings = OutboundTimings::EXPECTED;
    const A_MOMENT: Duration = Duration::from_secs(1);

    fn work(amount: u128) -> ChainWork {
        ChainWork::from_u128(amount)
    }

    fn tip(height: u32) -> Benchmark {
        Benchmark {
            height,
            work: work(u128::from(height)),
        }
    }

    fn candidate(number: u64, announced: u64, connected_at: Instant) -> OutboundCandidate {
        OutboundCandidate {
            peer: PeerId::for_tests(number),
            connected_at,
            last_block_seconds: announced,
            last_announcement_seconds: announced,
            is_spared: false,
            has_blocks_in_flight: false,
        }
    }

    /// A peer that stays behind is asked once, after twenty minutes, then left two minutes later.
    #[test]
    fn breaking_a_peer_that_stays_behind_is_asked_once_then_left() {
        let mut watch = ChainSyncWatch::new(TIMINGS);
        let peer = PeerId::for_tests(1);
        let begun = Instant::now();
        let mut look = |moment: Instant| watch.consider(peer, Some(work(90)), tip(100), moment);

        assert_eq!(look(begun), ChainSyncStep::Wait);
        assert_eq!(look(begun + TIMINGS.chain_sync), ChainSyncStep::Wait);
        let asked_at = begun + TIMINGS.chain_sync + A_MOMENT;
        assert_eq!(look(asked_at), ChainSyncStep::AskFrom(tip(100)));
        assert_eq!(
            look(asked_at + TIMINGS.headers_response),
            ChainSyncStep::Wait
        );
        assert_eq!(
            look(asked_at + TIMINGS.headers_response + A_MOMENT),
            ChainSyncStep::Leave
        );
    }

    /// A peer that never told anything of its chain is behind too.
    #[test]
    fn breaking_a_peer_that_says_nothing_of_its_chain_is_left() {
        let mut watch = ChainSyncWatch::new(TIMINGS);
        let peer = PeerId::for_tests(1);
        let begun = Instant::now();
        let mut look = |moment: Instant| watch.consider(peer, None, tip(100), moment);
        look(begun);
        let asked_at = begun + TIMINGS.chain_sync + A_MOMENT;
        look(asked_at);

        let last_look = look(asked_at + TIMINGS.headers_response + A_MOMENT);

        assert_eq!(last_look, ChainSyncStep::Leave);
    }

    /// The answer that shows the tip of then gives the peer its time again.
    #[test]
    fn passing_a_peer_that_catches_up_stays() {
        let mut watch = ChainSyncWatch::new(TIMINGS);
        let peer = PeerId::for_tests(1);
        let begun = Instant::now();
        watch.consider(peer, Some(work(90)), tip(100), begun);
        let asked_at = begun + TIMINGS.chain_sync + A_MOMENT;
        watch.consider(peer, Some(work(90)), tip(103), asked_at);
        let past_the_answer = asked_at + TIMINGS.headers_response + A_MOMENT;

        let at_the_tip_of_then = watch.consider(peer, Some(work(100)), tip(103), past_the_answer);
        let much_later = past_the_answer + TIMINGS.chain_sync;
        let at_the_tip = watch.consider(peer, Some(work(103)), tip(103), much_later);

        assert_eq!(at_the_tip_of_then, ChainSyncStep::Wait);
        assert_eq!(at_the_tip, ChainSyncStep::Wait);
        assert!(watch.behind.is_empty());
    }

    /// Four peers that showed a chain as good as the node's are never left for it: the fifth has no
    /// such place until one of them goes.
    #[test]
    fn neutral_four_peers_are_protected_and_give_their_place_back() {
        let mut watch = ChainSyncWatch::new(TIMINGS);
        let begun = Instant::now();
        for number in 1..=5 {
            watch.note_headers(PeerId::for_tests(number), work(100), work(100));
        }
        watch.note_headers(PeerId::for_tests(6), work(99), work(100));
        let late = begun + TIMINGS.chain_sync * 3;
        let first = PeerId::for_tests(1);
        watch.consider(first, Some(work(100)), tip(200), begun);

        let step = watch.consider(first, Some(work(100)), tip(200), late);

        assert_eq!(step, ChainSyncStep::Wait);
        assert!(watch.is_protected(PeerId::for_tests(4)));
        assert!(!watch.is_protected(PeerId::for_tests(5)));
        watch.keep_connected(|peer| *peer != first);
        watch.note_headers(PeerId::for_tests(5), work(100), work(100));
        assert!(watch.is_protected(PeerId::for_tests(5)));
        assert!(!watch.is_protected(PeerId::for_tests(6)));
    }

    #[test]
    fn inverse_a_new_tip_or_blocks_on_their_way_make_the_tip_fresh() {
        let begun = Instant::now();
        let mut age = TipAge::new(begun, &TIMINGS);
        let past_stale = begun + TIMINGS.stale_tip + TIMINGS.stale_check;

        assert_eq!(age.check_when_due(begun + A_MOMENT, false, &TIMINGS), None);
        assert_eq!(
            age.check_when_due(past_stale, true, &TIMINGS),
            Some(TipFreshness::Fresh)
        );
        let next = past_stale + TIMINGS.stale_check + A_MOMENT;
        assert_eq!(
            age.check_when_due(next, false, &TIMINGS),
            Some(TipFreshness::MayBeStale)
        );
        age.note_change(next);
        assert_eq!(
            age.check_when_due(next + TIMINGS.stale_check + A_MOMENT, false, &TIMINGS),
            Some(TipFreshness::Fresh)
        );
    }

    /// Of nine full-relay peers, the one that announced a block the longest ago leaves, the latest
    /// connected among equals; not one spared, just connected, or giving a block.
    #[test]
    fn derived_the_full_relay_peer_that_brought_least_leaves() {
        let begun = Instant::now();
        let now = begun + Duration::from_mins(5);
        let chosen = |candidates: &[OutboundCandidate]| {
            full_relay_peer_to_leave(candidates, now, &TIMINGS).map(PeerId::number)
        };
        let old_and_silent = candidate(3, 0, begun);
        let new_and_silent = candidate(9, 0, begun);
        let useful = candidate(1, 500, begun);

        assert_eq!(chosen(&[useful, old_and_silent, new_and_silent]), Some(9));
        let spared = OutboundCandidate {
            is_spared: true,
            ..new_and_silent
        };
        assert_eq!(chosen(&[useful, old_and_silent, spared]), Some(3));
        let just_connected = OutboundCandidate {
            connected_at: now,
            ..new_and_silent
        };
        assert_eq!(chosen(&[useful, old_and_silent, just_connected]), None);
        let giving = OutboundCandidate {
            has_blocks_in_flight: true,
            ..new_and_silent
        };
        assert_eq!(chosen(&[useful, giving]), None);
        assert_eq!(chosen(&[]), None);
    }

    /// The latest block-relay-only peer leaves, unless it brought a block more recently than the
    /// one before it.
    #[test]
    fn derived_the_latest_block_relay_peer_leaves_unless_it_brought_a_block() {
        let begun = Instant::now();
        let now = begun + Duration::from_mins(5);
        let chosen = |candidates: &[OutboundCandidate]| {
            block_relay_peer_to_leave(candidates, now, &TIMINGS).map(PeerId::number)
        };

        let first = candidate(1, 100, begun);
        let second = candidate(2, 300, begun);
        assert_eq!(chosen(&[first, second, candidate(7, 0, begun)]), Some(7));
        assert_eq!(chosen(&[first, second, candidate(7, 300, begun)]), Some(7));
        assert_eq!(chosen(&[first, second, candidate(7, 301, begun)]), Some(2));
    }

    #[test]
    fn derived_the_delays_are_as_expected() {
        assert_eq!(TIMINGS.chain_sync, Duration::from_mins(20));
        assert_eq!(TIMINGS.headers_response, Duration::from_mins(2));
        assert_eq!(TIMINGS.stale_tip, Duration::from_mins(30));
        assert_eq!(TIMINGS.stale_check, Duration::from_mins(10));
        assert_eq!(TIMINGS.extra_peer_check, Duration::from_secs(45));
        assert_eq!(TIMINGS.minimum_connection, Duration::from_secs(30));
        assert_eq!(TIMINGS.extra_block_relay, Duration::from_mins(5));
    }
}
