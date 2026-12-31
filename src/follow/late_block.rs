//! The block the follower waits for, held too long by the peer it was asked of: every block after it waits with it, and a peer that
//! sends anything at all keeps its place for minutes. That peer is late, and with it every other that gave nothing for as long: what
//! they owe is asked of the others, in its turn along the branch, and nothing more is asked of them while another may give it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use super::Follower;
use super::branch_sources::{WantedBlock, take_source_of};
use super::branch_walks::{BranchWalks, Reach, WalkedBranch};
use super::second_request::AskedBesideOthers;
use crate::block_scheduler::STALLING_TIMEOUT_DEFAULT;
use crate::clock::Instant;
use crate::compact_receipt::MAX_BLOCKS_IN_FLIGHT_PER_PEER;
use crate::hole_patience::{BlockingRequest, HolePatience, UsualDeliveryTime};
use crate::logging::LogCategory;
use crate::peer_pool::PeerId;
use crate::state::UtxoState;

/// How long a block that holds no other back may take at least, whatever the line: the time of a large one on a slow line.
const LATE_BLOCK_WAIT: Duration = Duration::from_secs(10);

/// What waits for the first block missing on a branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldBack {
    /// Blocks that came after it, from peers that give theirs.
    Blocks,
    Nothing,
}

/// Whether a block ever came: before, nothing says how fast the line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineSpeed {
    Known,
    Unknown,
}

/// The wait for the first block missing on the best branch, and the peers that made it last.
#[derive(Debug, Default)]
pub(super) struct LateBlockWatch {
    patience: HolePatience,
    /// The time whole blocks take to come.
    usual_delivery_time: UsualDeliveryTime,
    /// The peers that owe blocks for too long, until they give the oldest they owe.
    late_peers: BTreeSet<PeerId>,
    /// When each peer last gave the oldest block it owed.
    given_at: BTreeMap<PeerId, Instant>,
    /// Whom the next block was asked of beside the first.
    pub(super) asked_beside_others: AskedBesideOthers,
}

impl LateBlockWatch {
    /// A whole block came `delivery_time` after it was asked.
    pub(super) fn note_block_received(&mut self, delivery_time: Duration) {
        self.usual_delivery_time.note(delivery_time);
        self.patience.note_block_taken();
    }

    /// `peer` gave at `now` the oldest block it owed: it holds nothing back any more.
    pub(super) fn note_giver(&mut self, peer: PeerId, now: Instant) {
        self.late_peers.remove(&peer);
        self.given_at.insert(peer, now);
    }

    /// Whether `peer` holds back what it owes.
    pub(super) fn is_late(&self, peer: PeerId) -> bool {
        self.late_peers.contains(&peer)
    }

    /// `peer` left.
    pub(super) fn forget(&mut self, peer: PeerId) {
        self.late_peers.remove(&peer);
        self.given_at.remove(&peer);
    }

    fn line_speed(&self) -> LineSpeed {
        match self.usual_delivery_time.late_after() {
            Some(_) => LineSpeed::Known,
            None => LineSpeed::Unknown,
        }
    }

    /// The least that a block may take. When blocks that came after it wait for it, the line is as fast as they came: nothing
    /// more is allowed for a slow one.
    fn shortest_wait(&self, held_back: HeldBack) -> Duration {
        match (held_back, self.usual_delivery_time.late_after()) {
            (HeldBack::Blocks, Some(late_after)) => late_after.max(STALLING_TIMEOUT_DEFAULT),
            (HeldBack::Nothing, Some(late_after)) => late_after.max(LATE_BLOCK_WAIT),
            (HeldBack::Blocks | HeldBack::Nothing, None) => LATE_BLOCK_WAIT,
        }
    }

    /// Whether `blocking` has been awaited at `now` for less than any block may take.
    fn is_just_asked(&self, blocking: BlockingRequest, now: Instant) -> bool {
        self.patience.waited(blocking, now) <= STALLING_TIMEOUT_DEFAULT
    }

    /// Whether `blocking` has been awaited at `now` for longer than it may take.
    fn runs_out(
        &mut self,
        blocking: Option<BlockingRequest>,
        held_back: HeldBack,
        now: Instant,
    ) -> bool {
        let shortest_wait = self.shortest_wait(held_back);
        self.patience.runs_out(blocking, shortest_wait, now)
    }

    /// The peer of `blocking` is late, and so is each of those that owe blocks since the moment `oldest_request_times` says, and
    /// gave none for as long as a block may take: one after the other, each would hold the branch back as long. How many are.
    fn note_late(
        &mut self,
        blocking: BlockingRequest,
        held_back: HeldBack,
        oldest_request_times: &HashMap<PeerId, Instant>,
        now: Instant,
    ) -> usize {
        let shortest_wait = self.shortest_wait(held_back);
        let late_count_before = self.late_peers.len();
        self.late_peers.insert(blocking.peer);
        for (peer, asked_at) in oldest_request_times {
            let given_at = self.given_at.get(peer);
            let silent_since = given_at.map_or(*asked_at, |given_at| *given_at.max(asked_at));
            if now.saturating_duration_since(silent_since) > shortest_wait {
                self.late_peers.insert(*peer);
            }
        }
        self.late_peers.len().saturating_sub(late_count_before)
    }
}

impl<Set: UtxoState> Follower<'_, '_, Set> {
    /// Looks at the first block missing on `walked`: when the one asked last holds it too long, that peer is late, and what it
    /// owes is to be asked of the others. Before any block came, nothing says how fast the line is: the block alone is asked of
    /// one more of the `connected` peers.
    pub(super) fn look_for_a_late_block(
        &mut self,
        walks: &BranchWalks,
        walked: &WalkedBranch,
        connected: &[PeerId],
    ) {
        let now = Instant::now();
        let blocking = self.request_the_branch_waits_for(walked);
        let held_back = match blocking {
            // The branch is not looked at for nothing at each block that comes.
            Some(blocking) if !self.late_block.is_just_asked(blocking, now) => {
                self.what_is_held_back_on(walked)
            }
            Some(_) | None => HeldBack::Nothing,
        };
        if !self.late_block.runs_out(blocking, held_back, now) {
            return;
        }
        let Some(blocking) = blocking else {
            return;
        };
        if self.late_block.line_speed() == LineSpeed::Unknown {
            self.ask_one_more_for(blocking, walks, walked, connected);
            return;
        }
        let oldest_request_times = self.in_flight.oldest_request_times();
        let late_count = self
            .late_block
            .note_late(blocking, held_back, &oldest_request_times, now);
        crate::log_debug!(
            LogCategory::Net,
            "block {} late from peer={}: what {late_count} silent peer(s) owe is asked of the others too",
            blocking.block_hash,
            blocking.peer.number()
        );
    }

    /// Whether a peer that is not late owes `block_hash`.
    pub(super) fn is_asked_in_time(&self, block_hash: &BlockHash) -> bool {
        let is_in_time = |peer: PeerId| !self.late_block.is_late(peer);
        self.in_flight.is_requested_from_any(block_hash, is_in_time)
    }

    /// The last request of the first block of `walked` that is not at hand; `None` when those who owe it are known to be late.
    fn request_the_branch_waits_for(&self, walked: &WalkedBranch) -> Option<BlockingRequest> {
        let block_hash = walked.first_missing_block()?;
        let peer = self.in_flight.last_asked_for(&block_hash)?;
        let is_waited_for = self.is_asked_in_time(&block_hash);
        is_waited_for.then_some(BlockingRequest { block_hash, peer })
    }

    /// Whether blocks of `walked` at hand wait for the first that is missing.
    fn what_is_held_back_on(&self, walked: &WalkedBranch) -> HeldBack {
        let mut from_the_first_missing = walked.blocks_within(Reach::Window);
        if from_the_first_missing.any(|(_, block_hash)| self.connectable.is_waiting(&block_hash)) {
            HeldBack::Blocks
        } else {
            HeldBack::Nothing
        }
    }

    /// Asks one more of the `connected` peers for the block of `blocking`, the first missing on `walked`: the one that owes the
    /// least, which others that keep their blocks do not.
    fn ask_one_more_for(
        &mut self,
        blocking: BlockingRequest,
        walks: &BranchWalks,
        walked: &WalkedBranch,
        connected: &[PeerId],
    ) {
        let block_hash = blocking.block_hash;
        let Some((position, _)) = walked.blocks_within(Reach::Window).next() else {
            return;
        };
        let mut sources = self.sources_among(connected);
        sources.retain(|source| !self.in_flight.is_requested_from(&block_hash, source.peer));
        sources.sort_by_key(|source| Reverse(source.room));
        for source in &mut sources {
            source.room = MAX_BLOCKS_IN_FLIGHT_PER_PEER;
        }
        self.place_on_branch(&mut sources, walks, walked);
        let wanted = self.wanted_block(position, block_hash);
        let Some(peer) = take_source_of(&mut sources, wanted) else {
            return;
        };
        crate::log_debug!(
            LogCategory::Net,
            "block {block_hash} late from peer={}: asked of peer={} too",
            blocking.peer.number(),
            peer.number()
        );
        self.request_blocks_of(peer, &[block_hash], false);
    }

    /// The block `block_hash`, at `position` of a branch, as its source is chosen.
    pub(super) fn wanted_block(&self, position: usize, block_hash: BlockHash) -> WantedBlock {
        let known = self.tree.get(&block_hash);
        WantedBlock {
            position,
            height: known.map_or(0, |entry| entry.height),
            announcer: known.and_then(|entry| entry.announced_by),
            is_owed: self.in_flight.is_requested(&block_hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{HeldBack, LATE_BLOCK_WAIT, LateBlockWatch};
    use crate::clock::Instant;
    use crate::hole_patience::BlockingRequest;
    use crate::peer_pool::PeerId;

    const HOLDER: PeerId = PeerId::for_tests(1);
    const GIVER: PeerId = PeerId::for_tests(2);
    const OTHER_HOLDER: PeerId = PeerId::for_tests(3);
    /// As long as a small block takes on a good line.
    const SOON: Duration = Duration::from_millis(100);
    const TWO_SECONDS: Duration = Duration::from_secs(2);
    const A_MOMENT: Duration = Duration::from_millis(1);

    const AWAITED: BlockingRequest = BlockingRequest {
        block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        peer: HOLDER,
    };

    /// A watch where blocks take `delivery_time`, and that awaits one from the holder since the moment given with it.
    fn watch_on_a_line(delivery_time: Duration, held_back: HeldBack) -> (LateBlockWatch, Instant) {
        let mut watch = LateBlockWatch::default();
        watch.note_block_received(delivery_time);
        let start = Instant::now();
        assert!(!watch.runs_out(Some(AWAITED), held_back, start));
        (watch, start)
    }

    #[test]
    fn passing_a_block_that_holds_others_back_is_late_after_two_seconds() {
        let (mut watch, start) = watch_on_a_line(SOON, HeldBack::Blocks);
        let too_late = start + TWO_SECONDS + A_MOMENT;

        assert!(!watch.runs_out(Some(AWAITED), HeldBack::Blocks, start + TWO_SECONDS));
        assert!(watch.runs_out(Some(AWAITED), HeldBack::Blocks, too_late));
    }

    /// Until two seconds have gone by nothing can be late, and the branch is not looked at for the blocks that wait.
    #[test]
    fn neutral_a_block_just_asked_is_told_without_a_look_at_its_branch() {
        let (watch, start) = watch_on_a_line(SOON, HeldBack::Blocks);

        assert!(watch.is_just_asked(AWAITED, start + TWO_SECONDS));
        assert!(!watch.is_just_asked(AWAITED, start + TWO_SECONDS + A_MOMENT));
        assert!(watch.is_just_asked(
            BlockingRequest {
                peer: GIVER,
                ..AWAITED
            },
            start + 5 * TWO_SECONDS
        ));
    }

    /// The first block of all may be large, and its line slow: nothing tells.
    #[test]
    fn breaking_nothing_is_late_before_ten_seconds_on_a_line_nobody_knows() {
        let mut watch = LateBlockWatch::default();
        let start = Instant::now();
        let too_late = start + LATE_BLOCK_WAIT + A_MOMENT;
        assert!(!watch.runs_out(Some(AWAITED), HeldBack::Blocks, start));

        assert!(!watch.runs_out(Some(AWAITED), HeldBack::Blocks, start + LATE_BLOCK_WAIT));
        assert!(watch.runs_out(Some(AWAITED), HeldBack::Blocks, too_late));
    }

    /// Where the blocks that wait took two seconds each, one is late after six.
    #[test]
    fn neutral_a_slow_line_or_a_block_alone_keeps_a_longer_wait() {
        let slow = Duration::from_secs(6);
        for (delivery_time, held_back, wait) in [
            (TWO_SECONDS, HeldBack::Blocks, slow),
            (SOON, HeldBack::Nothing, LATE_BLOCK_WAIT),
        ] {
            let (mut watch, start) = watch_on_a_line(delivery_time, held_back);

            assert!(!watch.runs_out(Some(AWAITED), held_back, start + wait));
            assert!(watch.runs_out(Some(AWAITED), held_back, start + wait + A_MOMENT));
        }
    }

    #[test]
    fn inverse_a_late_peer_that_gives_the_block_it_owes_is_late_no_more() {
        let (mut watch, start) = watch_on_a_line(SOON, HeldBack::Blocks);
        watch.note_late(AWAITED, HeldBack::Blocks, &HashMap::new(), start);
        assert!(watch.is_late(HOLDER));

        watch.note_giver(GIVER, start);
        assert!(watch.is_late(HOLDER));
        watch.note_giver(HOLDER, start);

        assert!(!watch.is_late(HOLDER));
    }

    /// Many peers may keep their blocks: they are found late together, not one every two seconds. One that gives, or that was
    /// asked a moment ago, is not.
    #[test]
    fn derived_the_peers_that_gave_nothing_for_as_long_are_late_with_it() {
        let just_asked = PeerId::for_tests(4);
        let (mut watch, start) = watch_on_a_line(SOON, HeldBack::Blocks);
        let now = start + TWO_SECONDS + A_MOMENT;
        watch.note_giver(GIVER, now);
        let asked_at = HashMap::from([
            (HOLDER, start),
            (OTHER_HOLDER, start),
            (GIVER, start),
            (just_asked, now),
        ]);

        let late_count = watch.note_late(AWAITED, HeldBack::Blocks, &asked_at, now);

        assert_eq!(late_count, 2);
        let is_late = [HOLDER, OTHER_HOLDER, GIVER, just_asked].map(|peer| watch.is_late(peer));
        assert_eq!(is_late, [true, true, false, false]);
    }
}
