//! Which block to ask which peer for, and which peer holds the download back.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Duration;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;

use crate::awaited_block::{AwaitedBlock, AwaitedState, OwingPeer};
use crate::block_patience::LatenessRule;
use crate::block_sizes::BlockSizes;
use crate::clock::Instant;
use crate::hole_patience::{
    BlockingRequest, HolePatience, MOST_PEERS_ASKED_FOR_A_BLOCK, UsualDeliveryTime,
};
use crate::lent_blocks::LentCounts;
use crate::logging::LogCategory;
use crate::peer_pool::PeerId;

/// The stalling timeout at rest.
pub const STALLING_TIMEOUT_DEFAULT: Duration = Duration::from_secs(2);
/// The stalling timeout at most, after repeated stalls.
pub const STALLING_TIMEOUT_MAX: Duration = Duration::from_secs(64);
/// The share of the stalling timeout kept at each block handed over, in percent
const STALLING_TIMEOUT_KEPT_PERCENT: u32 = 85;

/// The scale of a percentage.
const PERCENT_SCALE: u32 = 100;

/// How long a block of the end of the chain that some peer does not have may keep the download
/// waiting: the stalling timeout at rest.
const UNSHARED_BLOCK_WAIT: Duration = STALLING_TIMEOUT_DEFAULT;
/// The blocks of the end of the chain given up after that wait: a day of blocks, the margin the
/// node gives a branch under its tip.
const CHAIN_END_BLOCKS: usize = 144;
/// How long a block of the end of the chain that every peer claims to have may keep the validation
/// waiting: most of what an operator asks waits for the end of the download. A slow line gives the
/// largest block in that time at 135 kB/s.
const UNGIVEN_BLOCK_WAIT: Duration = Duration::from_secs(30);
/// How long a block further from the end may have no connected peer to give it before the download
/// ends there: whoever had it may only be away for a moment.
const NO_GIVER_WAIT: Duration = Duration::from_mins(10);

/// The silence after which a peer asked for blocks counts as giving none. In the replays, one never
/// answered, and another gave a block every 19 s.
const GIVES_NOTHING_AFTER: Duration = Duration::from_secs(5);

/// The blocks the validation comes to first: about the batch it waits for whole. One of them late
/// holds back all the others, however many came after it.
const NEAR_BLOCKS: usize = 256;
/// The silence under which a peer that owes blocks is not late, however fast the others are.
const SHORTEST_LATENESS: Duration = Duration::from_millis(500);
/// The copies of late blocks asked at once of a peer with nothing else to give.
const COPIES_PER_PEER: usize = 4;
/// The peers that may owe a block before the validation waits for it: its first peer and one more.
const MOST_PEERS_ASKED_AHEAD: usize = 2;

/// How much longer the window of small blocks is than that of today's, at most: three seconds of the
/// first blocks of the chain, which come five thousand a second. The slowest of ten peers may take that
/// long to give its share, and the others would wait at the end of a shorter one. The blocks of such a
/// window weigh 64 MiB at most, those of a place being that much smaller.
const MOST_WINDOW_GROWTH: usize = 16;
/// The bytes of blocks received or asked ahead of the validation while it has its next block: some four seconds of its work.
/// It then sets the pace, and more would only wait on the disk, written and read back for nothing.
const MOST_BYTES_AHEAD: usize = 512 * 1024 * 1024;

/// The state of one block of the download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockState {
    /// To be asked of a peer: never asked, given back by a peer that left or did not have it, or
    /// late from a peer that may still send it.
    Waiting,
    /// Asked of a peer, the last one if several were.
    InFlight(PeerId),
    /// Arrived from a peer, its check on receipt under way.
    Checking(PeerId),
    /// Received and checked, waiting to be handed over in order.
    Received,
    /// Handed over.
    Delivered,
}

/// One peer's share of the download.
#[derive(Debug)]
struct PeerShare {
    /// Positions asked of the peer, oldest first: the order most peers answer in, and none has to.
    in_flight: VecDeque<usize>,
    /// When the peer last gave the block it owed for the longest, or the one the validation waits for; or was first asked while
    /// idle. The other blocks say nothing of those it keeps: were they counted, a peer would hold the download for as long as
    /// it has some to give.
    last_progress: Instant,
    /// When the peer last gave a block, whichever; or was first asked while idle.
    last_given: Instant,
    /// Positions the peer said it does not have.
    lacking: HashSet<usize>,
    /// The first position past the blocks the peer's chain shares with the download's; `None` while
    /// nothing says that it stops before the end.
    shared_end: Option<usize>,
    /// Since when the peer holds the window back, if it does.
    stalling_since: Option<Instant>,
}

impl PeerShare {
    /// The peer is asked for blocks at `now`: its time starts.
    fn start_waiting(&mut self, now: Instant) {
        self.last_progress = now;
        self.last_given = now;
    }

    /// Whether the peer may have the block at `position`, as far as is known.
    fn may_give(&self, position: usize) -> bool {
        !self.stops_before(position) && !self.lacking.contains(&position)
    }

    /// Whether the peer, asked for blocks, has given none for [`GIVES_NOTHING_AFTER`], or for
    /// `late_after` where every block takes long.
    fn gives_nothing(&self, late_after: Duration, now: Instant) -> bool {
        let silent_for = now.saturating_duration_since(self.last_progress);
        silent_for > GIVES_NOTHING_AFTER.max(late_after)
    }

    /// Whether the peer's chain is known not to have the block at `position`.
    fn stops_before(&self, position: usize) -> bool {
        self.shared_end
            .is_some_and(|shared_end| shared_end <= position)
    }
}

/// What a received block is to the download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Receipt {
    /// A block in flight from that peer, whatever was asked of it before: taken.
    Expected {
        /// Its position in the download.
        position: usize,
    },
    /// A block in flight from that peer, late: another peer's copy came first.
    AlreadyTaken,
    /// Not in flight from that peer: never asked of it, or given already.
    OutOfOrder {
        /// The oldest position the peer still owes, if it has one in flight.
        expected_position: Option<usize>,
    },
}

/// A peer to disconnect, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlowPeer {
    /// It holds the window's first missing block past the stalling timeout.
    Stalling {
        peer: PeerId,
        /// The position it holds back.
        position: usize,
    },
    /// It delivered nothing for longer than the block timeout.
    Silent {
        peer: PeerId,
        /// The oldest position in flight from it.
        position: usize,
    },
}

/// The hashes of a download's blocks, in chain order, and the position of each.
#[derive(Debug)]
enum ScheduledHashes<'chain> {
    /// Listed for the download: a few blocks (the genesis block, the tests).
    Listed {
        hashes: Vec<BlockHash>,
        positions_by_hash: HashMap<BlockHash, usize>,
    },
    /// Read in the header chain the blocks come from, which holds them already.
    AlongHeaderChain {
        header_chain: &'chain HeaderChain,
        first_height: u32,
        block_count: usize,
    },
}

impl ScheduledHashes<'_> {
    /// A list of `hashes`, the first position of each kept.
    fn listed(hashes: Vec<BlockHash>) -> Self {
        let mut positions_by_hash = HashMap::with_capacity(hashes.len());
        for (position, block_hash) in hashes.iter().enumerate() {
            positions_by_hash.entry(*block_hash).or_insert(position);
        }
        ScheduledHashes::Listed {
            hashes,
            positions_by_hash,
        }
    }

    fn block_count(&self) -> usize {
        match self {
            ScheduledHashes::Listed { hashes, .. } => hashes.len(),
            ScheduledHashes::AlongHeaderChain { block_count, .. } => *block_count,
        }
    }

    /// Keeps the first `kept_count` blocks.
    fn truncate(&mut self, kept_count: usize) {
        match self {
            ScheduledHashes::Listed {
                hashes,
                positions_by_hash,
            } => {
                hashes.truncate(kept_count);
                positions_by_hash.retain(|_, position| *position < kept_count);
            }
            ScheduledHashes::AlongHeaderChain { block_count, .. } => {
                *block_count = kept_count.min(*block_count);
            }
        }
    }

    fn hash_at(&self, position: usize) -> Option<BlockHash> {
        match self {
            ScheduledHashes::Listed { hashes, .. } => hashes.get(position).copied(),
            ScheduledHashes::AlongHeaderChain {
                header_chain,
                first_height,
                block_count,
            } => {
                if position >= *block_count {
                    return None;
                }
                let offset = u32::try_from(position).ok()?;
                header_chain.hash_at(first_height.checked_add(offset)?)
            }
        }
    }

    fn position_of(&self, block_hash: &BlockHash) -> Option<usize> {
        match self {
            ScheduledHashes::Listed {
                positions_by_hash, ..
            } => positions_by_hash.get(block_hash).copied(),
            ScheduledHashes::AlongHeaderChain {
                header_chain,
                first_height,
                block_count,
            } => {
                let height = header_chain.height_of(block_hash)?;
                let position = usize::try_from(height.checked_sub(*first_height)?).ok()?;
                (position < *block_count).then_some(position)
            }
        }
    }
}

/// The blocks of one download, by position, and the peers sharing it.
#[derive(Debug)]
pub struct BlockScheduler<'chain> {
    hashes: ScheduledHashes<'chain>,
    states: Vec<BlockState>,
    next_delivery: usize,
    /// No position before this one waits for a peer.
    first_waiting: usize,
    window_blocks: usize,
    /// The first position past the window: it never moves back, so that every block asked is within.
    window_end: usize,
    /// The first position that no peer was ever asked for.
    never_asked_from: usize,
    per_peer_blocks: usize,
    /// The sizes of the last blocks: small ones are asked many at a time, further ahead.
    sizes: BlockSizes,
    peers: BTreeMap<PeerId, PeerShare>,
    stalling_timeout: Duration,
    /// The time blocks take to come from the peers.
    usual_delivery_time: UsualDeliveryTime,
    /// The wait for the block the validation waits for.
    hole_patience: HolePatience,
    /// Since when no connected peer may give the next block to hand over.
    without_giver_since: Option<Instant>,
}

impl<'chain> BlockScheduler<'chain> {
    /// A download of `block_hashes`, in chain order, at most `window_blocks` asked beyond the first
    /// block not handed over, at most `per_peer_blocks` in flight from one peer.
    #[must_use]
    pub fn new(
        block_hashes: Vec<BlockHash>,
        window_blocks: usize,
        per_peer_blocks: usize,
    ) -> BlockScheduler<'chain> {
        Self::over(
            ScheduledHashes::listed(block_hashes),
            window_blocks,
            per_peer_blocks,
        )
    }

    /// A download of the `block_count` blocks of `header_chain` from `first_height`, their hashes
    /// and positions read in the header chain, never copied; otherwise as [`BlockScheduler::new`].
    #[must_use]
    pub fn along_header_chain(
        header_chain: &'chain HeaderChain,
        first_height: u32,
        block_count: usize,
        window_blocks: usize,
        per_peer_blocks: usize,
    ) -> BlockScheduler<'chain> {
        let hashes = ScheduledHashes::AlongHeaderChain {
            header_chain,
            first_height,
            block_count,
        };
        Self::over(hashes, window_blocks, per_peer_blocks)
    }

    fn over(
        hashes: ScheduledHashes<'chain>,
        window_blocks: usize,
        per_peer_blocks: usize,
    ) -> BlockScheduler<'chain> {
        let states = vec![BlockState::Waiting; hashes.block_count()];
        let window_blocks = window_blocks.max(1);
        BlockScheduler {
            hashes,
            states,
            next_delivery: 0,
            first_waiting: 0,
            window_blocks,
            window_end: window_blocks,
            never_asked_from: 0,
            per_peer_blocks: per_peer_blocks.max(1),
            sizes: BlockSizes::default(),
            peers: BTreeMap::new(),
            stalling_timeout: STALLING_TIMEOUT_DEFAULT,
            usual_delivery_time: UsualDeliveryTime::default(),
            hole_patience: HolePatience::default(),
            without_giver_since: None,
        }
    }

    /// The position of the next block to hand over.
    #[must_use]
    pub fn next_delivery_position(&self) -> usize {
        self.next_delivery
    }

    /// Whether every block was handed over.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.next_delivery >= self.hashes.block_count()
    }

    /// The hash of the block at `position`.
    #[must_use]
    pub fn hash_at(&self, position: usize) -> Option<BlockHash> {
        self.hashes.hash_at(position)
    }

    /// The position of `block_hash` in the download.
    #[must_use]
    pub fn position_of(&self, block_hash: &BlockHash) -> Option<usize> {
        self.hashes.position_of(block_hash)
    }

    /// The oldest position in flight from `peer`: the block it owes for the longest.
    #[must_use]
    pub fn oldest_in_flight(&self, peer: PeerId) -> Option<usize> {
        self.peers.get(&peer)?.in_flight.front().copied()
    }

    /// The position of `block_hash`, if it is in flight from `peer`.
    #[must_use]
    pub fn position_in_flight(&self, peer: PeerId, block_hash: &BlockHash) -> Option<usize> {
        let position = self.position_of(block_hash)?;
        let in_flight = &self.peers.get(&peer)?.in_flight;
        in_flight.contains(&position).then_some(position)
    }

    /// Whether the block at `position` is the one that `peer` owes for the longest, or the one the validation waits for: a peer that
    /// gives it holds nothing back.
    #[must_use]
    pub fn is_awaited_first(&self, peer: PeerId, position: usize) -> bool {
        position == self.next_delivery || self.oldest_in_flight(peer) == Some(position)
    }

    /// The peers with blocks in flight, by number: those whose rate is measured
    /// ([`crate::download_rates`]).
    #[must_use]
    pub fn working_peers(&self) -> Vec<PeerId> {
        let mut working = Vec::new();
        for (peer, share) in &self.peers {
            if !share.in_flight.is_empty() {
                working.push(*peer);
            }
        }
        working.sort_unstable();
        working
    }

    /// Every peer sharing the download, by number, with the positions in flight from it, oldest
    /// first: the order they were asked in. A copy under check is no longer in flight.
    #[must_use]
    pub fn in_flight_by_peer(&self) -> Vec<(PeerId, Vec<usize>)> {
        let mut by_peer = Vec::with_capacity(self.peers.len());
        for (peer, share) in &self.peers {
            by_peer.push((*peer, share.in_flight.iter().copied().collect()));
        }
        by_peer.sort_unstable_by_key(|(peer, _positions)| *peer);
        by_peer
    }

    /// The stalling timeout now.
    #[must_use]
    pub fn stalling_timeout(&self) -> Duration {
        self.stalling_timeout
    }

    /// The peers sharing the download.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// The peers that owe blocks.
    #[must_use]
    pub fn downloading_peer_count(&self) -> usize {
        let owing = self.peers.values();
        owing.filter(|share| !share.in_flight.is_empty()).count()
    }

    /// A peer joins the download.
    pub fn add_peer(&mut self, peer: PeerId, now: Instant) {
        self.peers.entry(peer).or_insert_with(|| PeerShare {
            in_flight: VecDeque::new(),
            last_progress: now,
            last_given: now,
            lacking: HashSet::new(),
            shared_end: None,
            stalling_since: None,
        });
    }

    /// Whether `peer` takes part in the download.
    #[must_use]
    pub fn has_peer(&self, peer: PeerId) -> bool {
        self.peers.contains_key(&peer)
    }

    /// The chain of `peer` shares the blocks before `shared_end` with the download's, and no other:
    /// those asked of it past that wait for another peer.
    pub fn limit_peer(&mut self, peer: PeerId, shared_end: usize) {
        let Some(share) = self.peers.get_mut(&peer) else {
            return;
        };
        share.shared_end = Some(shared_end);
        let (kept, given_back): (VecDeque<usize>, VecDeque<usize>) = share
            .in_flight
            .iter()
            .partition(|position| **position < shared_end);
        share.in_flight = kept;
        for position in given_back {
            self.give_back(peer, position);
        }
    }

    /// The chain of `peer` has the blocks before `shared_end` at least.
    pub fn extend_peer(&mut self, peer: PeerId, shared_end: usize) {
        if let Some(share) = self.peers.get_mut(&peer) {
            let is_known_already = share.shared_end.is_none_or(|known| known >= shared_end);
            if !is_known_already {
                share.shared_end = Some(shared_end);
            }
        }
    }

    /// The next block to hand over, when the download should end before it.
    #[must_use]
    pub fn find_unshared_end(&mut self, now: Instant) -> Option<usize> {
        let position = self.next_delivery;
        let without_giver_for = self.time_without_giver(now);
        let is_unshared = self
            .peers
            .values()
            .any(|share| share.stops_before(position));
        if !is_unshared {
            return None;
        }
        let is_near_the_end = self.is_near_the_end(position);
        let is_given_up = match self.states.get(position)? {
            BlockState::Waiting => {
                without_giver_for.is_some_and(|wait| is_near_the_end || wait > NO_GIVER_WAIT)
            }
            BlockState::InFlight(holder) => is_near_the_end && self.is_silent(*holder, now),
            BlockState::Checking(_) | BlockState::Received | BlockState::Delivered => false,
        };
        is_given_up.then_some(position)
    }

    /// The next block to hand over, when the download should end before it because the validation
    /// has `waited` for it too long, whoever claims to have it.
    #[must_use]
    pub fn find_ungiven_end(&self, waited: Duration) -> Option<usize> {
        let position = self.next_delivery;
        let is_to_come = matches!(
            self.states.get(position)?,
            BlockState::Waiting | BlockState::InFlight(_)
        );
        let longest_wait = if self.is_near_the_end(position) {
            UNGIVEN_BLOCK_WAIT
        } else {
            NO_GIVER_WAIT
        };
        (is_to_come && waited > longest_wait).then_some(position)
    }

    fn is_near_the_end(&self, position: usize) -> bool {
        self.hashes.block_count().saturating_sub(position) <= CHAIN_END_BLOCKS
    }

    /// Whether some connected peer may give the next block to hand over.
    #[must_use]
    pub fn has_giver_for_the_next_block(&self) -> bool {
        let position = self.next_delivery;
        self.peers.values().any(|share| share.may_give(position))
    }

    /// How long the next block has had no connected peer to give it; `None` while some peer may.
    fn time_without_giver(&mut self, now: Instant) -> Option<Duration> {
        if self.has_giver_for_the_next_block() {
            self.without_giver_since = None;
            return None;
        }
        let since = *self.without_giver_since.get_or_insert(now);
        Some(now.saturating_duration_since(since))
    }

    /// The peers with no block to give, whose chain ends before the next one, for `patience`.
    #[must_use]
    pub fn peers_with_nothing_to_give(&self, now: Instant, patience: Duration) -> Vec<PeerId> {
        let mut useless = Vec::new();
        for (peer, share) in &self.peers {
            let idle_for = now.saturating_duration_since(share.last_progress);
            if share.stops_before(self.next_delivery) && idle_for > patience {
                useless.push(*peer);
            }
        }
        useless
    }

    /// Whether `peer` delivered nothing for [`UNSHARED_BLOCK_WAIT`].
    fn is_silent(&self, peer: PeerId, now: Instant) -> bool {
        self.peers.get(&peer).is_some_and(|share| {
            now.saturating_duration_since(share.last_progress) > UNSHARED_BLOCK_WAIT
        })
    }

    /// Ends the download before the block at `end`: it and those after it are no longer asked for.
    pub fn end_before(&mut self, end: usize) {
        self.hashes.truncate(end);
        self.states.truncate(end);
        for share in self.peers.values_mut() {
            share.in_flight.retain(|position| *position < end);
        }
    }

    /// A peer leaves: its blocks in flight, and its copies still under check, wait for another.
    pub fn remove_peer(&mut self, peer: PeerId) {
        let Some(share) = self.peers.remove(&peer) else {
            return;
        };
        for position in share.in_flight {
            self.give_back(peer, position);
        }
        // A copy under check was asked within the window, and the window only moves past blocks
        // handed over, so its position is still in the window.
        for position in self.next_delivery..self.window_end() {
            if self.is_checking(peer, position) {
                self.set_state(position, BlockState::Waiting);
            }
        }
    }

    /// The requests to send: for each peer with room, the next waiting blocks of the window it has
    /// not said it lacks, oldest first.
    pub fn plan_requests(&mut self, now: Instant) -> Vec<(PeerId, Vec<BlockHash>)> {
        self.plan_requests_beside(now, &LentCounts::default())
    }

    /// [`BlockScheduler::plan_requests`], each peer's room shared with the blocks `lent` in flight
    /// from it for the background chainstate; a peer with lent blocks in flight is not idle.
    pub fn plan_requests_beside(
        &mut self,
        now: Instant,
        lent: &LentCounts,
    ) -> Vec<(PeerId, Vec<BlockHash>)> {
        self.ask_late_blocks_elsewhere(now);
        self.pass_blocks_asked_already();
        let mut requests = Vec::new();
        for peer in self.peers_least_busy_first(lent) {
            let assigned = self.assign_to(peer, lent.count_of(peer), now);
            if !assigned.is_empty() {
                requests.push((peer, assigned));
            }
        }
        requests.extend(self.copy_late_blocks_to_idle_peers(now, lent));
        self.mark_staller(now, lent);
        requests
    }

    /// Asks the peers with nothing left to fetch in the window for the near blocks that others are
    /// late with: whichever copy comes first is taken. While a block still waits for a peer, each has
    /// something to fetch, and no block is asked twice.
    fn copy_late_blocks_to_idle_peers(
        &mut self,
        now: Instant,
        lent: &LentCounts,
    ) -> Vec<(PeerId, Vec<BlockHash>)> {
        let mut late_positions = VecDeque::from(self.near_late_positions(now));
        let mut requests = Vec::new();
        for peer in self.peers_least_busy_first(lent) {
            if late_positions.is_empty() {
                break;
            }
            if self.in_flight_count_of(peer) > 0 {
                continue;
            }
            // The history's blocks take their part of the room, but do not make the peer busy.
            let room = self.per_peer_blocks.saturating_sub(lent.count_of(peer));
            let copied = self.ask_copies_of(peer, &mut late_positions, room, now);
            if !copied.is_empty() {
                requests.push((peer, copied));
            }
        }
        requests
    }

    /// The near blocks in flight from a peer that gave nothing for longer than blocks usually take,
    /// and that no other peer owes, first to last.
    fn near_late_positions(&self, now: Instant) -> Vec<usize> {
        // Before any block came, nothing says how fast the line is, and none is late.
        let Some(late_after) = self.usual_delivery_time.late_after() else {
            return Vec::new();
        };
        let late_after = late_after.max(SHORTEST_LATENESS);
        let near_end = self.next_delivery.saturating_add(NEAR_BLOCKS);
        let mut late_positions = Vec::new();
        for position in self.next_delivery..self.window_end().min(near_end) {
            let Some(BlockState::InFlight(holder)) = self.states.get(position).copied() else {
                continue;
            };
            let is_late = self.peers.get(&holder).is_some_and(|share| {
                now.saturating_duration_since(share.last_progress) > late_after
            });
            if is_late && self.owing_count(position) < MOST_PEERS_ASKED_AHEAD {
                late_positions.push(position);
            }
        }
        late_positions
    }

    /// Takes from `late_positions` those `peer` may give, [`COPIES_PER_PEER`] and its `room` at most,
    /// now in flight from it too.
    fn ask_copies_of(
        &mut self,
        peer: PeerId,
        late_positions: &mut VecDeque<usize>,
        room: usize,
        now: Instant,
    ) -> Vec<BlockHash> {
        let most_copies = COPIES_PER_PEER.min(room);
        let Some(share) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        let mut left = VecDeque::new();
        let mut asked = Vec::new();
        while let Some(position) = late_positions.pop_front() {
            if asked.len() < most_copies && share.may_give(position) {
                asked.push(position);
            } else {
                left.push_back(position);
            }
        }
        *late_positions = left;
        if !asked.is_empty() {
            share.start_waiting(now);
            share.in_flight.extend(asked.iter().copied());
        }
        let mut block_hashes = Vec::with_capacity(asked.len());
        for position in asked {
            self.set_state(position, BlockState::InFlight(peer));
            block_hashes.extend(self.hashes.hash_at(position));
        }
        block_hashes
    }

    /// The peers that owe the block at `position`.
    fn owing_count(&self, position: usize) -> usize {
        self.peers
            .values()
            .filter(|share| share.in_flight.contains(&position))
            .count()
    }

    /// The peers, those with the fewest blocks in flight first: the first blocks waiting go to who
    /// gives them soonest.
    fn peers_least_busy_first(&self, lent: &LentCounts) -> Vec<PeerId> {
        let mut loads = Vec::with_capacity(self.peers.len());
        for (peer, share) in &self.peers {
            let load = share.in_flight.len().saturating_add(lent.count_of(*peer));
            loads.push((load, *peer));
        }
        loads.sort_unstable();
        loads.into_iter().map(|(_load, peer)| peer).collect()
    }

    /// The blocks in flight from `peer` for this download.
    #[must_use]
    pub fn in_flight_count_of(&self, peer: PeerId) -> usize {
        self.peers
            .get(&peer)
            .map_or(0, |share| share.in_flight.len())
    }

    /// The places that the blocks in flight from `peer` take: one each, unless they are small.
    #[must_use]
    pub fn in_flight_places_of(&self, peer: PeerId) -> usize {
        self.sizes.places_of(self.in_flight_count_of(peer))
    }

    /// Takes a block a peer sent, named by its header's hash, and checked at once.
    pub fn receive(&mut self, peer: PeerId, block_hash: &BlockHash, now: Instant) -> Receipt {
        let receipt = self.receive_for_check(peer, block_hash, now);
        if let Receipt::Expected { position } = receipt {
            self.confirm_checked(peer, position);
        }
        receipt
    }

    /// Takes a block a peer sent, named by its header's hash, whose check on receipt is still to
    /// come: it is no longer in flight, and is not handed over before
    /// [`BlockScheduler::confirm_checked`].
    pub fn receive_for_check(
        &mut self,
        peer: PeerId,
        block_hash: &BlockHash,
        now: Instant,
    ) -> Receipt {
        let received_position = self.hashes.position_of(block_hash);
        let is_awaited_first =
            received_position.is_some_and(|position| self.is_awaited_first(peer, position));
        let Some(share) = self.peers.get_mut(&peer) else {
            return Receipt::OutOfOrder {
                expected_position: None,
            };
        };
        let expected_position = share.in_flight.front().copied();
        // The first place for a peer that answers in the order asked, as most do.
        let place = share
            .in_flight
            .iter()
            .position(|asked| Some(*asked) == received_position);
        let Some(position) = place.and_then(|place| share.in_flight.remove(place)) else {
            return Receipt::OutOfOrder { expected_position };
        };
        let delivery_time = now.saturating_duration_since(share.last_given);
        share.last_given = now;
        if is_awaited_first {
            share.last_progress = now;
            share.stalling_since = None;
            self.usual_delivery_time.note(delivery_time);
        }
        let is_awaited = matches!(
            self.states.get(position),
            Some(BlockState::Waiting | BlockState::InFlight(_))
        );
        if !is_awaited {
            return Receipt::AlreadyTaken;
        }
        self.set_state(position, BlockState::Checking(peer));
        self.forget_stalls_over(position);
        Receipt::Expected { position }
    }

    /// The block at `position` came: a peer that still owes a copy of it holds nothing back any
    /// more. Marked for ever, it was left for a block another had given.
    fn forget_stalls_over(&mut self, position: usize) {
        for share in self.peers.values_mut() {
            if share.in_flight.contains(&position) {
                share.stalling_since = None;
            }
        }
    }

    /// Puts the block the validation has waited for too long among those to ask again. Its peer
    /// still owes it: whichever copy comes first is taken.
    fn ask_late_blocks_elsewhere(&mut self, now: Instant) {
        // Before any block came, nothing says how fast the line is, and none is late.
        let Some(late_after) = self.usual_delivery_time.late_after() else {
            return;
        };
        let blocking = self.request_the_validation_waits_for();
        if !self.hole_patience.runs_out(blocking, late_after, now) {
            return;
        }
        let Some(blocking) = blocking else {
            return;
        };
        let Some(late_share) = self.peers.get(&blocking.peer) else {
            return;
        };
        let goes_whole =
            late_share.gives_nothing(late_after, now) || !self.others_have_to_give(blocking.peer);
        let owed = if goes_whole {
            late_share.in_flight.clone()
        } else {
            VecDeque::from([self.next_delivery])
        };
        let mut asked_again = 0_usize;
        for position in owed {
            if self.may_be_asked_elsewhere(position) {
                self.give_back(blocking.peer, position);
                asked_again = asked_again.saturating_add(1);
            }
        }
        crate::log_debug!(
            LogCategory::Net,
            "block {} late from peer={}: it and {} more asked of other peers too",
            blocking.block_hash,
            blocking.peer.number(),
            asked_again.saturating_sub(1)
        );
    }

    /// The next block to hand over, while it has not come: who owes it, and how far each is from
    /// giving it.
    #[must_use]
    pub fn awaited_block(&self, now: Instant) -> Option<AwaitedBlock> {
        let position = self.next_delivery;
        let state = match self.states.get(position)? {
            BlockState::Waiting => AwaitedState::ToBeAsked,
            BlockState::InFlight(_) => AwaitedState::Asked,
            BlockState::Checking(_) => AwaitedState::UnderCheck,
            BlockState::Received | BlockState::Delivered => return None,
        };
        let mut owed_by = Vec::new();
        for (peer, share) in &self.peers {
            let Some(place) = share.in_flight.iter().position(|owed| *owed == position) else {
                continue;
            };
            owed_by.push(OwingPeer {
                peer: *peer,
                blocks_before: place,
                silent_for: now.saturating_duration_since(share.last_progress),
            });
        }
        let others = self
            .peers
            .values()
            .filter(|share| !share.in_flight.contains(&position));
        let idle_peer_count = others
            .clone()
            .filter(|share| share.in_flight.is_empty())
            .count();
        Some(AwaitedBlock {
            position,
            state,
            owed_by,
            other_peer_count: others.count(),
            idle_peer_count,
        })
    }

    /// Whether a peer other than `late_peer` may still be asked for a block of the window that
    /// waits: it has better to do than to give a second copy of one on its way.
    fn others_have_to_give(&self, late_peer: PeerId) -> bool {
        let mut window = self.next_delivery..self.window_end();
        window.any(|position| {
            let is_waiting = self.states.get(position) == Some(&BlockState::Waiting);
            let mut others = self.peers.iter().filter(|(peer, _)| **peer != late_peer);
            is_waiting && others.any(|(_, share)| share.may_give(position))
        })
    }

    /// The request for the next block to hand over, when another peer may give it.
    fn request_the_validation_waits_for(&self) -> Option<BlockingRequest> {
        let position = self.next_delivery;
        let Some(BlockState::InFlight(holder)) = self.states.get(position).copied() else {
            return None;
        };
        if !self.may_be_asked_elsewhere(position) {
            return None;
        }
        Some(BlockingRequest {
            block_hash: self.hashes.hash_at(position)?,
            peer: holder,
        })
    }

    /// Whether the block at `position` may be asked of a peer that does not owe it yet, and not of
    /// too many at once.
    fn may_be_asked_elsewhere(&self, position: usize) -> bool {
        let mut owing_count = 0_usize;
        let mut has_another = false;
        for share in self.peers.values() {
            if share.in_flight.contains(&position) {
                owing_count = owing_count.saturating_add(1);
            } else {
                has_another |= share.may_give(position);
            }
        }
        has_another && owing_count < MOST_PEERS_ASKED_FOR_A_BLOCK
    }

    /// The block at `position` waits for a peer again, if `peer` is the one it was last asked of: a
    /// copy under check, received, or in flight from another peer stays so.
    fn give_back(&mut self, peer: PeerId, position: usize) {
        if self.states.get(position) == Some(&BlockState::InFlight(peer)) {
            self.set_state(position, BlockState::Waiting);
        }
    }

    /// Whether the block at `position` waits for the check of the copy `peer` sent.
    #[must_use]
    pub fn is_checking(&self, peer: PeerId, position: usize) -> bool {
        self.states.get(position) == Some(&BlockState::Checking(peer))
    }

    /// The copy `peer` sent of the block at `position` passed its check: the block may be handed
    /// over.
    pub fn confirm_checked(&mut self, peer: PeerId, position: usize) -> bool {
        if !self.is_checking(peer, position) {
            return false;
        }
        self.set_state(position, BlockState::Received);
        true
    }

    /// The block at `position` was kept from an earlier run and passed its check: no peer is asked
    /// for it. `false`, and nothing changes, when it is not waiting for a peer.
    pub fn take_kept(&mut self, position: usize) -> bool {
        if self.states.get(position) != Some(&BlockState::Waiting) {
            return false;
        }
        self.set_state(position, BlockState::Received);
        true
    }

    /// The block at `position`, held since [`Self::take_kept`], is no longer: a peer is asked for it. `false`, and nothing changes, for one that is
    /// not held.
    pub fn ask_for_a_kept_one(&mut self, position: usize) -> bool {
        if self.states.get(position) != Some(&BlockState::Received) {
            return false;
        }
        self.set_state(position, BlockState::Waiting);
        true
    }

    /// A peer said it does not have these blocks: they wait for another peer. Returns the position
    /// of the first one no connected peer may still give, if any.
    pub fn not_found(&mut self, peer: PeerId, block_hashes: &[BlockHash]) -> Option<usize> {
        let share = self.peers.get_mut(&peer)?;
        let mut given_back = Vec::new();
        for block_hash in block_hashes {
            let Some(position) = self.hashes.position_of(block_hash) else {
                continue;
            };
            share.lacking.insert(position);
            if let Some(index) = share
                .in_flight
                .iter()
                .position(|queued| *queued == position)
            {
                share.in_flight.remove(index);
                given_back.push(position);
            }
        }
        for position in given_back {
            self.give_back(peer, position);
        }
        self.first_unavailable_block()
    }

    /// The first waiting block that no connected peer may give, if any.
    #[must_use]
    pub fn first_unavailable_block(&self) -> Option<usize> {
        let window_end = self.window_end();
        for position in self.next_delivery..window_end {
            let is_waiting = self.states.get(position) == Some(&BlockState::Waiting);
            if is_waiting && !self.peers.values().any(|share| share.may_give(position)) {
                return Some(position);
            }
        }
        None
    }

    /// The next block to hand over, if it was received: its position.
    pub fn take_deliverable(&mut self) -> Option<usize> {
        if self.states.get(self.next_delivery) != Some(&BlockState::Received) {
            return None;
        }
        let position = self.next_delivery;
        self.set_state(position, BlockState::Delivered);
        self.next_delivery = self.next_delivery.saturating_add(1);
        self.move_window();
        self.relax_stalling_timeout();
        self.hole_patience.note_block_taken();
        Some(position)
    }

    /// A peer to disconnect for holding the download back, if any, or for a block it owes and
    /// `lateness` finds late; the stalling timeout doubles for the next one.
    pub fn find_slow_peer(
        &mut self,
        now: Instant,
        lateness: impl LatenessRule,
    ) -> Option<SlowPeer> {
        if let Some(stalling) = self.find_staller_past_timeout(now) {
            self.stalling_timeout = self
                .stalling_timeout
                .saturating_mul(2)
                .min(STALLING_TIMEOUT_MAX);
            return Some(stalling);
        }
        for (peer, share) in &self.peers {
            let Some(position) = share.in_flight.front().copied() else {
                continue;
            };
            let waited = now.saturating_duration_since(share.last_progress);
            if lateness.is_late(*peer, waited) {
                return Some(SlowPeer::Silent {
                    peer: *peer,
                    position,
                });
            }
        }
        None
    }

    fn find_staller_past_timeout(&self, now: Instant) -> Option<SlowPeer> {
        for (peer, share) in &self.peers {
            let Some(since) = share.stalling_since else {
                continue;
            };
            if now.saturating_duration_since(since) <= self.stalling_timeout {
                continue;
            }
            let position = share
                .in_flight
                .front()
                .copied()
                .unwrap_or(self.next_delivery);
            return Some(SlowPeer::Stalling {
                peer: *peer,
                position,
            });
        }
        None
    }

    /// Whether `peer` still owes a block that had to be asked of another.
    fn owes_late_blocks(&self, peer: PeerId) -> bool {
        let Some(share) = self.peers.get(&peer) else {
            return false;
        };
        let mut owed = share.in_flight.iter();
        owed.any(|position| self.states.get(*position) != Some(&BlockState::InFlight(peer)))
    }

    /// Moves [`Self::first_waiting`] to the first block of the window that waits for a peer.
    fn pass_blocks_asked_already(&mut self) {
        let window_end = self.window_end();
        let mut position = self.first_waiting.max(self.next_delivery);
        while position < window_end && self.states.get(position) != Some(&BlockState::Waiting) {
            position = position.saturating_add(1);
        }
        self.first_waiting = position;
    }

    /// Gives `peer` the next waiting blocks of the window, up to its room, less the `lent_count`
    /// places taken by the blocks in flight from it for the background chainstate.
    fn assign_to(&mut self, peer: PeerId, lent_count: usize, now: Instant) -> Vec<BlockHash> {
        let asking_end = self.asking_end();
        // A peer whose blocks had to be asked of another gives those first: one late on purpose had
        // every sixteen blocks asked twice, for as long as it was fed.
        if self.owes_late_blocks(peer) {
            return Vec::new();
        }
        let Some(share) = self.peers.get_mut(&peer) else {
            return Vec::new();
        };
        let places = self.per_peer_blocks.saturating_sub(lent_count);
        let most_blocks = self.sizes.blocks_in(places);
        let room = most_blocks.saturating_sub(share.in_flight.len());
        let was_idle = share.in_flight.is_empty();
        let mut assigned_positions = Vec::new();
        for position in self.first_waiting..asking_end {
            if assigned_positions.len() >= room {
                break;
            }
            let is_waiting = self.states.get(position) == Some(&BlockState::Waiting);
            let is_owed_already = share.in_flight.contains(&position);
            if is_waiting && !is_owed_already && share.may_give(position) {
                assigned_positions.push(position);
            }
        }
        if was_idle && !assigned_positions.is_empty() {
            share.start_waiting(now);
        }
        share.in_flight.extend(assigned_positions.iter().copied());
        let mut assigned_hashes = Vec::with_capacity(assigned_positions.len());
        for position in assigned_positions {
            self.never_asked_from = self.never_asked_from.max(position.saturating_add(1));
            self.set_state(position, BlockState::InFlight(peer));
            if let Some(block_hash) = self.hashes.hash_at(position) {
                assigned_hashes.push(block_hash);
            }
        }
        assigned_hashes
    }

    /// The stall detection: a peer left idle because the window holds it back, nothing it could
    /// fetch inside the window and a block it could fetch just past it, makes the holder of the
    /// window's first missing block the staller.
    fn mark_staller(&mut self, now: Instant, lent: &LentCounts) {
        let Some(first_missing) = self.first_missing_position() else {
            return;
        };
        let does_validation_wait_for_it = first_missing == self.next_delivery;
        if !does_validation_wait_for_it {
            return;
        }
        let Some(BlockState::InFlight(staller)) = self.states.get(first_missing).copied() else {
            return;
        };
        let is_held_back = self.peers.iter().any(|(peer, share)| {
            let is_idle = share.in_flight.is_empty() && lent.count_of(*peer) == 0;
            *peer != staller && is_idle && self.is_held_back_by_window(share)
        });
        if !is_held_back {
            return;
        }
        if let Some(share) = self.peers.get_mut(&staller)
            && share.stalling_since.is_none()
        {
            crate::log_debug!(LogCategory::Net, "Stall started peer={}", staller.number());
            share.stalling_since = Some(now);
        }
    }

    /// Whether `share`'s peer would fetch a block were the window one larger: nothing it may fetch
    /// lies inside the window, and the first block it may fetch lies past it.
    fn is_held_back_by_window(&self, share: &PeerShare) -> bool {
        let may_fetch = |position: &usize| {
            self.states.get(*position) == Some(&BlockState::Waiting) && share.may_give(*position)
        };
        let window_end = self.window_end();
        let fetchable_in_window =
            (self.next_delivery..window_end).any(|position| may_fetch(&position));
        if fetchable_in_window {
            return false;
        }
        // Past what its chain has, there is nothing to look for: the whole chain at every round.
        let chain_end = self.hashes.block_count();
        let search_end = share.shared_end.map_or(chain_end, |end| end.min(chain_end));
        (window_end..search_end).any(|position| may_fetch(&position))
    }

    /// The first position not received yet.
    fn first_missing_position(&self) -> Option<usize> {
        let window_end = self.window_end();
        (self.next_delivery..window_end).find(|position| {
            let state = self.states.get(*position).copied();
            matches!(state, Some(BlockState::Waiting | BlockState::InFlight(_)))
        })
    }

    /// The first position past the window, or past the last block.
    fn window_end(&self) -> usize {
        self.window_end.min(self.hashes.block_count())
    }

    /// The first position that no peer is asked for yet: the window's end, or a nearer one while the validation has its
    /// next block and enough after it. While it waits for one, the others go on to the window's end; and a block given
    /// back by its peer is asked again at once, wherever it is.
    fn asking_end(&self) -> usize {
        let is_next_block_here = matches!(
            self.states.get(self.next_delivery),
            Some(BlockState::Received | BlockState::Checking(_))
        );
        if !is_next_block_here {
            return self.window_end();
        }
        let blocks_ahead = MOST_BYTES_AHEAD / self.sizes.expected_bytes();
        let end_ahead = self.next_delivery.saturating_add(blocks_ahead.max(1));
        self.window_end().min(end_ahead.max(self.never_asked_from))
    }

    /// Moves the window on, after a block was handed over or the blocks changed size.
    fn move_window(&mut self) {
        let growth = self.sizes.blocks_per_place().min(MOST_WINDOW_GROWTH);
        let window_blocks = self.window_blocks.saturating_mul(growth);
        let window_end = self.next_delivery.saturating_add(window_blocks);
        self.window_end = self.window_end.max(window_end);
    }

    /// A peer sent a copy of `block_bytes`, not checked yet.
    pub(crate) fn note_delivered_bytes(&mut self, block_bytes: usize) {
        self.sizes.note_delivered(block_bytes);
    }

    /// A copy of `block_bytes` passed its check.
    pub(crate) fn note_good_bytes(&mut self, block_bytes: usize) {
        self.sizes.note_good(block_bytes);
        self.move_window();
    }

    fn relax_stalling_timeout(&mut self) {
        self.stalling_timeout = relaxed_stalling_timeout(self.stalling_timeout);
    }

    fn set_state(&mut self, position: usize, state: BlockState) {
        if state == BlockState::Waiting {
            self.first_waiting = self.first_waiting.min(position);
        }
        if let Some(slot) = self.states.get_mut(position) {
            *slot = state;
        }
    }
}

/// The stalling timeout after a block handed over: 85 % of `timeout`, cut to whole seconds. The
/// node kept the fractions.
pub(crate) fn relaxed_stalling_timeout(timeout: Duration) -> Duration {
    // The timeout never exceeds STALLING_TIMEOUT_MAX, so the product cannot overflow; the ceiling
    // keeps that true for any caller.
    let kept = timeout
        .min(STALLING_TIMEOUT_MAX)
        .saturating_mul(STALLING_TIMEOUT_KEPT_PERCENT)
        / PERCENT_SCALE;
    let whole_seconds = Duration::from_secs(kept.as_secs());
    whole_seconds.max(STALLING_TIMEOUT_DEFAULT)
}

#[cfg(test)]
mod bytes_ahead;
#[cfg(test)]
mod slow_peers;
#[cfg(test)]
mod small_blocks;
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{
        BlockScheduler, CHAIN_END_BLOCKS, NO_GIVER_WAIT, Receipt, STALLING_TIMEOUT_DEFAULT,
        STALLING_TIMEOUT_MAX, SlowPeer, UNGIVEN_BLOCK_WAIT, UNSHARED_BLOCK_WAIT,
    };
    use crate::clock::Instant;
    use crate::hole_patience::MOST_PEERS_ASKED_FOR_A_BLOCK;
    use crate::lent_blocks::{LentBlocks, LentCounts};
    use crate::peer_pool::PeerId;
    use crate::sync::{BLOCK_DOWNLOAD_WINDOW, REQUEST_GROUP_BLOCKS};

    const BLOCK_TIMEOUT: Duration = Duration::from_secs(60);

    fn hashes(count: u8) -> Vec<BlockHash> {
        (0..count)
            .map(|index| BlockHash::from_hash(Hash256::from_bytes([index; 32])))
            .collect()
    }

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// `count` distinct hashes, past the 256 of [`hashes`].
    fn many_hashes(count: u32) -> Vec<BlockHash> {
        (0..count)
            .map(|index| {
                let mut bytes = [0_u8; 32];
                bytes[..4].copy_from_slice(&index.to_le_bytes());
                BlockHash::from_hash(Hash256::from_bytes(bytes))
            })
            .collect()
    }

    /// `peer` sends the oldest block it has in flight, if any.
    fn deliver_oldest(scheduler: &mut BlockScheduler, sender: PeerId, now: Instant) {
        let Some(position) = scheduler.oldest_in_flight(sender) else {
            return;
        };
        let block_hash = scheduler.hash_at(position).unwrap();
        scheduler.receive(sender, &block_hash, now);
    }

    /// Two peers share a download of twelve blocks, the first of which has them all and the second
    /// the first ten.
    fn scheduler_of_a_shared_chain(now: Instant) -> BlockScheduler<'static> {
        let mut scheduler = BlockScheduler::new(hashes(12), 100, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(2), now);
        scheduler.limit_peer(peer(2), 10);
        scheduler
    }

    /// Hands over every block that `sender` has in flight before `end`.
    fn give_blocks_before(
        scheduler: &mut BlockScheduler<'_>,
        sender: PeerId,
        end: usize,
        now: Instant,
    ) {
        while let Some(position) = scheduler.oldest_in_flight(sender) {
            if position >= end {
                break;
            }
            let block_hash = scheduler.hash_at(position).unwrap();
            scheduler.receive(sender, &block_hash, now);
            while scheduler.take_deliverable().is_some() {}
        }
    }

    #[test]
    fn passing_a_peer_is_asked_only_for_the_blocks_its_chain_has() {
        let now = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(12), 100, 16);
        scheduler.add_peer(peer(2), now);
        scheduler.limit_peer(peer(2), 10);

        let requests = scheduler.plan_requests(now);

        assert_eq!(requests, vec![(peer(2), hashes(12)[..10].to_vec())]);
    }

    /// The first peer gives ten blocks and keeps silent on the eleventh, which the second does not
    /// have.
    #[test]
    fn breaking_a_block_only_a_silent_peer_has_ends_the_download_before_it() {
        let now = Instant::now();
        let mut scheduler = scheduler_of_a_shared_chain(now);
        scheduler.plan_requests(now);
        give_blocks_before(&mut scheduler, peer(1), 10, now);

        let within_the_wait = scheduler.find_unshared_end(now + UNSHARED_BLOCK_WAIT);
        let past_the_wait =
            scheduler.find_unshared_end(now + UNSHARED_BLOCK_WAIT + Duration::from_millis(1));

        assert_eq!((within_the_wait, past_the_wait), (None, Some(10)));
    }

    /// Every peer claims to have the block and none gives it: the end of the chain waits thirty
    /// seconds for it, and what comes before ten minutes.
    #[test]
    fn breaking_a_block_that_nobody_gives_ends_the_download_before_it() {
        let now = Instant::now();
        let mut near_the_end = BlockScheduler::new(hashes(12), 100, 16);
        let one_too_many = u8::try_from(CHAIN_END_BLOCKS + 1).unwrap();
        let mut far_from_it = BlockScheduler::new(hashes(one_too_many), 100, 16);
        let just_past = Duration::from_millis(1);
        for (scheduler, longest_wait) in [
            (&mut near_the_end, UNGIVEN_BLOCK_WAIT),
            (&mut far_from_it, NO_GIVER_WAIT),
        ] {
            scheduler.add_peer(peer(1), now);
            scheduler.plan_requests(now);

            assert_eq!(scheduler.find_ungiven_end(longest_wait), None);
            assert_eq!(
                scheduler.find_ungiven_end(longest_wait + just_past),
                Some(0)
            );
        }
    }

    /// A block that came waits for the validation, not the validation for it.
    #[test]
    fn neutral_a_block_given_ends_no_download_however_long_it_waits() {
        let now = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(1), 100, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.plan_requests(now);
        scheduler.receive(peer(1), &hashes(1)[0], now);

        assert_eq!(scheduler.find_ungiven_end(NO_GIVER_WAIT * 2), None);
    }

    /// Nobody claims to lack the block: the silent peer is left after the block timeout, as before,
    /// and the download goes on with another.
    #[test]
    fn neutral_a_block_every_peer_has_ends_no_download() {
        let now = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(12), 100, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(2), now);
        scheduler.plan_requests(now);

        assert_eq!(
            scheduler.find_unshared_end(now + Duration::from_secs(3_600)),
            None
        );
    }

    /// Far from the end of the chain, a peer that says it stops there costs a slow one nothing: a
    /// liar would end the download of a node on a slow link at every block.
    #[test]
    fn neutral_a_slow_peer_far_from_the_end_keeps_its_blocks() {
        let now = Instant::now();
        let block_count = u32::try_from(CHAIN_END_BLOCKS + 1).unwrap();
        let mut scheduler = BlockScheduler::new(many_hashes(block_count), 1_000, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(2), now);
        scheduler.limit_peer(peer(2), 0);
        scheduler.plan_requests(now);
        let an_hour_later = now + Duration::from_secs(3_600);
        let first_answer = scheduler.find_unshared_end(an_hour_later);

        // One block closer, the same silence ends it.
        give_blocks_before(&mut scheduler, peer(1), 1, now);

        assert_eq!(first_answer, None);
        assert_eq!(scheduler.find_unshared_end(an_hour_later), Some(1));
    }

    /// Far from the end of the chain, blocks that no connected peer has wait for another one:
    /// whoever had them may only be away for a moment.
    #[test]
    fn breaking_a_low_peer_left_alone_far_from_the_end_ends_no_download() {
        let now = Instant::now();
        let block_count = u32::try_from(CHAIN_END_BLOCKS + 1).unwrap();
        let mut scheduler = BlockScheduler::new(many_hashes(block_count), 1_000, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(2), now);
        scheduler.limit_peer(peer(2), 0);
        scheduler.plan_requests(now);

        scheduler.remove_peer(peer(1));

        assert_eq!(scheduler.find_unshared_end(now), None);
        assert_eq!(scheduler.find_unshared_end(now + NO_GIVER_WAIT), None);
        // The peer that had them comes back in time: the wait starts again at its next absence.
        scheduler.add_peer(peer(1), now);
        let much_later = now + NO_GIVER_WAIT * 2;
        assert_eq!(scheduler.find_unshared_end(much_later), None);
        scheduler.remove_peer(peer(1));
        assert_eq!(scheduler.find_unshared_end(much_later), None);
        let for_good = much_later + NO_GIVER_WAIT + Duration::from_millis(1);
        assert_eq!(scheduler.find_unshared_end(for_good), Some(0));
    }

    /// A peer with nothing to give is not looked for along the whole chain at every round: a chain a
    /// hundred times longer takes about the same time, on any machine.
    #[test]
    fn breaking_an_idle_low_peer_does_not_cost_the_length_of_the_chain() {
        const ROUNDS: u32 = 500;
        const SHORT_CHAIN_BLOCKS: u32 = 3_000;
        const MOST_TIMES_SLOWER: u32 = 10;
        /// The least of them is the one that nothing else on the machine interrupted.
        const TRIES: usize = 5;
        let time_of_rounds = |block_count: u32| {
            let now = Instant::now();
            let mut scheduler = BlockScheduler::new(many_hashes(block_count), 1_024, 16);
            scheduler.add_peer(peer(1), now);
            scheduler.add_peer(peer(2), now);
            scheduler.limit_peer(peer(2), 0);
            let started = Instant::now();
            for _ in 0..ROUNDS {
                scheduler.plan_requests(now);
            }
            started.elapsed()
        };

        let least_time = |block_count| (0..TRIES).map(|_try| time_of_rounds(block_count)).min();
        let on_a_short_chain = least_time(SHORT_CHAIN_BLOCKS).unwrap();
        let on_a_long_chain = least_time(SHORT_CHAIN_BLOCKS * 100).unwrap();

        assert!(
            on_a_long_chain < on_a_short_chain * MOST_TIMES_SLOWER,
            "{on_a_long_chain:?} against {on_a_short_chain:?}"
        );
    }

    /// A peer whose chain ends before the next block keeps its place for a while, one that has the
    /// block as long as it likes.
    #[test]
    fn neutral_only_a_peer_with_nothing_to_give_is_named_after_a_while() {
        let now = Instant::now();
        let patience = Duration::from_mins(20);
        let mut scheduler = BlockScheduler::new(hashes(12), 100, 16);
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(2), now);
        scheduler.limit_peer(peer(2), 0);

        let in_time = scheduler.peers_with_nothing_to_give(now + patience, patience);
        let past_it = now + patience + Duration::from_millis(1);
        let after = scheduler.peers_with_nothing_to_give(past_it, patience);

        assert_eq!((in_time, after), (vec![], vec![peer(2)]));
    }

    /// The other way round: a peer that turns out to have more is asked for more, and the blocks
    /// asked of one that turns out to have fewer go to another.
    #[test]
    fn inverse_what_a_peer_has_may_grow_and_shrink() {
        let now = Instant::now();
        let mut scheduler = scheduler_of_a_shared_chain(now);
        scheduler.plan_requests(now);
        assert_eq!(scheduler.in_flight_count_of(peer(1)), 12);

        scheduler.limit_peer(peer(1), 4);
        scheduler.extend_peer(peer(2), 12);
        let requests = scheduler.plan_requests(now);

        assert_eq!(scheduler.in_flight_count_of(peer(1)), 4);
        assert_eq!(requests, vec![(peer(2), hashes(12)[4..].to_vec())]);
    }

    /// When the only peer that had the end leaves, nobody may give it: the download ends at once,
    /// complete with the blocks before it.
    #[test]
    fn derived_a_download_ended_early_is_complete() {
        let now = Instant::now();
        let mut scheduler = scheduler_of_a_shared_chain(now);
        scheduler.plan_requests(now);
        give_blocks_before(&mut scheduler, peer(1), 10, now);
        scheduler.remove_peer(peer(1));
        assert_eq!(scheduler.find_unshared_end(now), Some(10));
        assert!(!scheduler.is_complete());

        scheduler.end_before(10);

        assert!(scheduler.is_complete());
        assert_eq!(scheduler.hash_at(10), None);
        assert_eq!(scheduler.position_of(&hashes(12)[10]), None);
        assert_eq!(scheduler.plan_requests(now), Vec::new());
    }

    /// Four blocks of window, one block per peer: peer 1 has given blocks 1 and 3 and is idle, peer
    /// 0 has given block 0 and owes block 2.
    fn window_filled_around_block_2(start: Instant) -> (BlockScheduler<'static>, Vec<BlockHash>) {
        let block_hashes = hashes(12);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 1);
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(0), &block_hashes[0], start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[1], start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[3], start);
        (scheduler, block_hashes)
    }

    /// A window can be full of blocks the validation has not taken yet: the peer that owes the next
    /// one, at its far end, holds nobody back. The idle one is only asked for a copy of it, once.
    #[test]
    fn neutral_a_window_full_of_blocks_not_validated_yet_has_no_staller() {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_filled_around_block_2(start);

        let mut asked = Vec::new();
        for seconds in 0..30 {
            let now = start + Duration::from_secs(seconds);
            asked.extend(scheduler.plan_requests(now));
            assert_eq!(scheduler.find_slow_peer(now, BLOCK_TIMEOUT), None);
        }
        assert_eq!(asked, vec![(peer(1), vec![block_hashes[2]])]);
    }

    /// Two peers, four blocks each at most, a window of eight: peer 1 gave its four, peer 0 none.
    fn window_waiting_for_peer_0(start: Instant) -> (BlockScheduler<'static>, Vec<BlockHash>) {
        let block_hashes = hashes(20);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 8, 4);
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        for _ in 0..4 {
            let soon = start + Duration::from_millis(100);
            deliver_oldest(&mut scheduler, peer(1), soon);
        }
        (scheduler, block_hashes)
    }

    /// The blocks a silent peer owes are asked of the idle one before the validation has waited for
    /// them two seconds; its copies are taken, and the late ones then change nothing.
    #[test]
    fn passing_an_idle_peer_takes_the_late_blocks_the_validation_comes_to() {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_waiting_for_peer_0(start);
        let late = start + Duration::from_millis(700);
        assert!(late < start + STALLING_TIMEOUT_DEFAULT);

        let asked = scheduler.plan_requests(late);

        assert_eq!(asked, vec![(peer(1), block_hashes[..4].to_vec())]);
        for block_hash in &block_hashes[..4] {
            let receipt = scheduler.receive(peer(1), block_hash, late);
            assert!(matches!(receipt, Receipt::Expected { .. }), "{receipt:?}");
        }
        for block_hash in &block_hashes[..4] {
            let receipt = scheduler.receive(peer(0), block_hash, late);
            assert_eq!(receipt, Receipt::AlreadyTaken);
        }
        let handed_over = std::iter::from_fn(|| scheduler.take_deliverable()).count();
        assert_eq!(handed_over, 8);
    }

    /// Two copies of a block, never three, before the validation waits for it: a third idle peer is
    /// asked for nothing.
    #[test]
    fn breaking_a_late_block_is_copied_once_however_many_peers_are_idle() {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_waiting_for_peer_0(start);
        scheduler.add_peer(peer(2), start);
        scheduler.add_peer(peer(3), start);

        let mut asked = Vec::new();
        for milliseconds in [700, 800, 900, 1_000] {
            let now = start + Duration::from_millis(milliseconds);
            for (_peer, copies) in scheduler.plan_requests(now) {
                asked.extend(copies);
            }
        }

        assert_eq!(asked, block_hashes[..4]);
    }

    /// While the peer that owes them gives its blocks, or while a block waits for a peer, none is
    /// asked twice.
    #[test]
    fn neutral_no_block_is_copied_while_its_peer_gives_or_another_waits() {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_waiting_for_peer_0(start);
        let mut now = start;
        for block_hash in &block_hashes[..3] {
            now += Duration::from_millis(400);
            scheduler.receive(peer(0), block_hash, now);
            assert_eq!(scheduler.plan_requests(now), Vec::new());
        }

        // The window opens: the idle peer has a block of its own to fetch, the late one is not copied.
        assert_eq!(scheduler.take_deliverable(), Some(0));
        let much_later = now + Duration::from_secs(5);
        let asked = scheduler.plan_requests(much_later);

        assert_eq!(asked, vec![(peer(1), vec![block_hashes[8]])]);
    }

    /// The other side: once the validation took the blocks before it, the same peer that still owes
    /// the same block holds the others back as soon as the window is full again.
    #[test]
    fn inverse_the_same_peer_is_a_staller_once_the_validation_waits_for_its_block() {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_filled_around_block_2(start);
        assert_eq!(scheduler.take_deliverable(), Some(0));
        assert_eq!(scheduler.take_deliverable(), Some(1));
        assert_eq!(scheduler.take_deliverable(), None);
        for position in [4, 5] {
            scheduler.plan_requests(start);
            scheduler.receive(peer(1), &block_hashes[position], start);
        }

        scheduler.plan_requests(start);
        let past_timeout = start + STALLING_TIMEOUT_DEFAULT + Duration::from_millis(1);

        assert_eq!(
            scheduler.find_slow_peer(past_timeout, BLOCK_TIMEOUT),
            Some(SlowPeer::Stalling {
                peer: peer(0),
                position: 2
            })
        );
    }

    /// At the end of the download, an idle peer is not held back by the window: nothing lies past
    /// it, and the node marks no staller (its walk stops at the target before the window's end).
    #[test]
    fn neutral_no_staller_is_marked_at_the_end_of_the_download() {
        let block_hashes = hashes(3);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 3, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[2], start);

        scheduler.plan_requests(start);
        let past_the_stalling_timeout = start + STALLING_TIMEOUT_DEFAULT * 5;

        assert_eq!(
            scheduler.find_slow_peer(past_the_stalling_timeout, BLOCK_TIMEOUT),
            None
        );
    }

    /// Twelve blocks, the end of the chain, in a window that holds them all: peer 0 owes the first
    /// `owed_by_the_slow_one`, peer 1 gave the others, one every tenth of a second.
    fn end_held_back_by_peer_0(
        owed_by_the_slow_one: usize,
        start: Instant,
    ) -> (BlockScheduler<'static>, Instant) {
        let mut scheduler = BlockScheduler::new(hashes(12), 1_024, 16);
        scheduler.add_peer(peer(0), start);
        scheduler.limit_peer(peer(0), owed_by_the_slow_one);
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.extend_peer(peer(0), 12);
        let mut now = start;
        while scheduler.oldest_in_flight(peer(1)).is_some() {
            now += Duration::from_millis(100);
            deliver_oldest(&mut scheduler, peer(1), now);
        }
        (scheduler, now)
    }

    /// Plans until the blocks of peer 0, silent for a second and more, are late, and gives the requests
    /// then made: the other peer has nothing else to do.
    fn requests_once_the_blocks_are_late(
        scheduler: &mut BlockScheduler<'_>,
        start: Instant,
    ) -> Vec<(PeerId, Vec<BlockHash>)> {
        let late_at = start + 3 * Duration::from_millis(100);
        assert_eq!(scheduler.plan_requests(late_at), Vec::new());
        scheduler.plan_requests(start + Duration::from_secs(1))
    }

    /// Once: every block of the end received but those of one slow peer, which nobody else was
    /// asked for, for 220 seconds.
    #[test]
    fn passing_the_last_blocks_a_slow_peer_owes_are_asked_of_another() {
        let start = Instant::now();
        let (mut scheduler, now) = end_held_back_by_peer_0(3, start);

        let requests = requests_once_the_blocks_are_late(&mut scheduler, start);

        assert_eq!(requests, vec![(peer(1), hashes(12)[..3].to_vec())]);
        give_blocks_before(&mut scheduler, peer(1), 12, now + Duration::from_secs(5));
        assert!(scheduler.is_complete());
        assert!(scheduler.has_peer(peer(0)));
    }

    /// The replay again: the peer that owes the next block has others to send first, one a second,
    /// never silent, while another peer has nothing to do.
    #[test]
    fn passing_a_block_deep_in_a_busy_peers_queue_is_asked_of_an_idle_one() {
        let start = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(12), 1_024, 16);
        scheduler.add_peer(peer(2), start);
        scheduler.limit_peer(peer(2), 6);
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        // The first six blocks come after the six others in the queue of peer 0.
        scheduler.remove_peer(peer(2));
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(1), start);
        let mut requests = Vec::new();
        for second in 1..=5 {
            let now = start + Duration::from_secs(second);
            deliver_oldest(&mut scheduler, peer(0), now);
            requests.push(scheduler.plan_requests(now));
        }

        // All it owes, the one it is about to send included.
        let mut still_owed = hashes(12)[..6].to_vec();
        still_owed.push(hashes(12)[11]);
        assert_eq!(requests[..4], vec![Vec::new(); 4]);
        assert_eq!(requests[4], vec![(peer(1), still_owed)]);
        assert_eq!(scheduler.oldest_in_flight(peer(0)), Some(11));
    }

    /// The first blocks waiting go to the peer that owes the fewest, which gives them soonest.
    #[test]
    fn derived_the_least_busy_peer_is_asked_first() {
        let now = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(6), 1_024, 3);
        scheduler.add_peer(peer(0), now);
        scheduler.limit_peer(peer(0), 2);
        scheduler.plan_requests(now);
        scheduler.extend_peer(peer(0), 6);
        scheduler.add_peer(peer(1), now);

        let requests = scheduler.plan_requests(now);

        let expected = vec![
            (peer(1), hashes(6)[2..5].to_vec()),
            (peer(0), hashes(6)[5..].to_vec()),
        ];
        assert_eq!(requests, expected);
    }

    /// The late copy of a block another peer gave first is dropped, its sender kept.
    #[test]
    fn breaking_a_copy_that_comes_second_is_not_taken_twice() {
        let start = Instant::now();
        let (mut scheduler, now) = end_held_back_by_peer_0(3, start);
        requests_once_the_blocks_are_late(&mut scheduler, start);
        let later = now + Duration::from_secs(5);
        deliver_oldest(&mut scheduler, peer(1), later);

        let late_copy = scheduler.receive(peer(0), &hashes(12)[0], later);
        let next_late_copy = scheduler.receive(peer(0), &hashes(12)[1], later);

        assert_eq!(late_copy, Receipt::AlreadyTaken);
        assert_eq!(next_late_copy, Receipt::Expected { position: 1 });
        assert_eq!(
            scheduler.receive(peer(1), &hashes(12)[1], later),
            Receipt::AlreadyTaken
        );
        assert_eq!(scheduler.oldest_in_flight(peer(1)), Some(2));
    }

    /// On a slow line every block takes long, and nothing is asked twice; nor before any block
    /// came, when nothing says how fast the line is.
    #[test]
    fn neutral_a_slow_line_asks_for_no_block_twice() {
        let start = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(4), 1_024, 2);
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        let minutes = |count: u64| start + Duration::from_secs(60 * count);

        assert_eq!(scheduler.plan_requests(minutes(1)), Vec::new());
        assert_eq!(scheduler.plan_requests(minutes(2)), Vec::new());
        deliver_oldest(&mut scheduler, peer(1), minutes(3));
        deliver_oldest(&mut scheduler, peer(1), minutes(6));

        assert_eq!(scheduler.plan_requests(minutes(6)), Vec::new());
        assert_eq!(scheduler.plan_requests(minutes(8)), Vec::new());
        assert_eq!(scheduler.in_flight_count_of(peer(1)), 0);
    }

    /// The other way round: the second peer leaves without giving them, and the first one's copies
    /// are taken after all.
    #[test]
    fn inverse_the_first_peers_late_copy_is_taken_when_the_second_peer_leaves() {
        let start = Instant::now();
        let (mut scheduler, now) = end_held_back_by_peer_0(3, start);
        requests_once_the_blocks_are_late(&mut scheduler, start);

        scheduler.remove_peer(peer(1));
        let requests = scheduler.plan_requests(now);
        give_blocks_before(&mut scheduler, peer(0), 12, now + Duration::from_secs(60));

        assert_eq!(requests, Vec::new());
        assert!(scheduler.is_complete());
    }

    /// A peer found holding the window back, then another gives its block: it holds nothing any
    /// more, and is not left for it when its time is up.
    #[test]
    fn inverse_a_peer_whose_late_block_came_from_another_is_not_left_for_it() {
        let start = Instant::now();
        let (mut scheduler, _block_hashes) = window_filled_around_block_2(start);
        while scheduler.take_deliverable().is_some() {}
        scheduler.add_peer(peer(2), start);
        let mut now = start;
        for _step in 0..100 {
            if scheduler.next_delivery_position() > 2 {
                break;
            }
            now += Duration::from_millis(100);
            scheduler.plan_requests(now);
            deliver_oldest(&mut scheduler, peer(1), now);
            deliver_oldest(&mut scheduler, peer(2), now);
            while scheduler.take_deliverable().is_some() {}
        }

        let long_after = now + 2 * STALLING_TIMEOUT_DEFAULT;
        assert!(scheduler.next_delivery_position() > 2);

        assert_eq!(scheduler.in_flight_count_of(peer(0)), 1);
        assert_eq!(scheduler.find_slow_peer(long_after, BLOCK_TIMEOUT), None);
    }

    /// What becomes of a peer that owes block 2 and gives nothing more, looked at every tenth of a
    /// second once the window is full around that block.
    struct SilentPeerFate {
        block_came_from_another_after: Option<Duration>,
        left_after: Option<Duration>,
    }

    /// The window is full `full_after` the block was waited for.
    fn fate_of_a_silent_peer(full_after: Duration) -> SilentPeerFate {
        let start = Instant::now();
        let (mut scheduler, block_hashes) = window_filled_around_block_2(start);
        while scheduler.take_deliverable().is_some() {}
        scheduler.plan_requests(start);
        let full_at = start + full_after;
        for position in [4, 5] {
            scheduler.plan_requests(full_at);
            scheduler.receive(peer(1), &block_hashes[position], full_at);
        }
        let mut fate = SilentPeerFate {
            block_came_from_another_after: None,
            left_after: None,
        };
        let mut waited = Duration::ZERO;
        while fate.left_after.is_none() && waited <= 2 * BLOCK_TIMEOUT {
            let now = full_at + waited;
            deliver_oldest(&mut scheduler, peer(1), now);
            while scheduler.take_deliverable().is_some() {}
            if scheduler.next_delivery_position() > 2 {
                fate.block_came_from_another_after.get_or_insert(waited);
            }
            scheduler.plan_requests(now);
            if let Some(slow) = scheduler.find_slow_peer(now, BLOCK_TIMEOUT) {
                assert!(matches!(
                    slow,
                    SlowPeer::Stalling { peer: left, .. } | SlowPeer::Silent { peer: left, .. }
                        if left == peer(0)
                ));
                fate.left_after = Some(waited);
            }
            waited += Duration::from_millis(100);
        }
        fate
    }

    /// The window full at once around its block: the idle peer gives it before the time after which
    /// the silent one would be left as a staller.
    #[test]
    fn breaking_a_silent_peer_does_not_hold_a_full_window_as_long_as_the_stalling_timeout() {
        let fate = fate_of_a_silent_peer(Duration::ZERO);

        assert!(
            fate.block_came_from_another_after
                .is_some_and(|waited| waited < STALLING_TIMEOUT_DEFAULT)
        );
    }

    /// Whenever the window fills, its block is soon asked of another, and it keeps its place for
    /// the block timeout at most. It costs nothing meanwhile: it is asked for nothing more.
    #[test]
    fn derived_a_silent_peer_never_holds_the_download_nor_keeps_its_place_long() {
        for full_after_ms in [100, 1_000, 1_900] {
            let fate = fate_of_a_silent_peer(Duration::from_millis(full_after_ms));

            let came_after = fate.block_came_from_another_after.unwrap();
            assert!(came_after <= 2 * STALLING_TIMEOUT_DEFAULT, "{came_after:?}");
            assert!(fate.left_after.unwrap() <= BLOCK_TIMEOUT, "{full_after_ms}");
        }
    }

    /// A peer that owes late blocks gives them before it is asked for others: fed all the same, one
    /// late on purpose had every block it was asked for asked twice.
    #[test]
    fn neutral_a_late_peer_is_asked_for_nothing_new_until_it_gave_what_it_owes() {
        let start = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(40), 8, 4);
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(1), start);
        let mut now = start;
        for _step in 0..100 {
            now += Duration::from_millis(100);
            scheduler.plan_requests(now);
            if scheduler.next_delivery_position() < 8 {
                deliver_oldest(&mut scheduler, peer(1), now);
            }
            while scheduler.take_deliverable().is_some() {}
        }
        let owed_while_late = scheduler.in_flight_count_of(peer(0));
        for _owed in 0..3 {
            deliver_oldest(&mut scheduler, peer(0), now);
            scheduler.plan_requests(now);
        }
        let still_late = scheduler.in_flight_count_of(peer(0));
        deliver_oldest(&mut scheduler, peer(0), now);
        scheduler.plan_requests(now);

        assert_eq!(scheduler.next_delivery_position(), 8);
        assert_eq!((owed_while_late, still_late), (4, 1));
        assert_eq!(scheduler.in_flight_count_of(peer(0)), 4);
    }

    /// Peer 0 owes the first four of two hundred blocks and gives one every `pace`, none when
    /// `None`; peer 1 gives one every second.
    fn asked_again_beside_a_slow_peer(pace: Option<Duration>) -> Vec<Vec<BlockHash>> {
        let start = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(200), 1_024, 4);
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(1), start);
        let first_blocks = hashes(4);
        let mut last_given = start;
        let mut asked_again = Vec::new();
        for second in 1..=20 {
            let now = start + Duration::from_secs(second);
            for (asked_peer, mut requested) in scheduler.plan_requests(now) {
                requested.retain(|block_hash| first_blocks.contains(block_hash));
                if asked_peer == peer(1) && !requested.is_empty() {
                    asked_again.push(requested);
                }
            }
            deliver_oldest(&mut scheduler, peer(1), now);
            if pace.is_some_and(|pace| now - last_given >= pace) {
                deliver_oldest(&mut scheduler, peer(0), now);
                last_given = now;
            }
            while scheduler.take_deliverable().is_some() {}
        }
        asked_again
    }

    /// While the others have blocks to give, only the block the validation waits for is asked again
    /// of a peer that gives, however slowly: one copy at a time.
    #[test]
    fn neutral_a_slow_peer_that_gives_costs_one_copy_at_a_time() {
        let asked_again = asked_again_beside_a_slow_peer(Some(Duration::from_secs(4)));

        assert_ne!(asked_again, Vec::<Vec<BlockHash>>::new());
        for request in &asked_again {
            assert_eq!(request.len(), 1, "{asked_again:?}");
        }
    }

    /// A peer that gives nothing is not waited for block after block: all it owes is asked again.
    #[test]
    fn breaking_a_peer_that_gives_nothing_has_all_its_blocks_asked_again() {
        let asked_again = asked_again_beside_a_slow_peer(None);

        assert_eq!(asked_again.concat(), hashes(4));
    }

    /// The last block, which only the slow peer has, keeps no other peer busy: the end of the
    /// download is asked again whole.
    #[test]
    fn derived_a_block_only_the_slow_peer_has_does_not_hold_the_end_back() {
        let start = Instant::now();
        let mut scheduler = BlockScheduler::new(hashes(5), 1_024, 3);
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        scheduler.add_peer(peer(1), start);
        scheduler.limit_peer(peer(1), 4);
        scheduler.plan_requests(start);
        let soon = start + Duration::from_secs(1);
        deliver_oldest(&mut scheduler, peer(1), soon);
        deliver_oldest(&mut scheduler, peer(0), soon);
        while scheduler.take_deliverable().is_some() {}

        let mut asked_of_the_other = Vec::new();
        for second in 2..=9 {
            for (asked_peer, requested) in
                scheduler.plan_requests(start + Duration::from_secs(second))
            {
                if asked_peer == peer(1) {
                    asked_of_the_other.extend(requested);
                }
            }
        }

        assert_eq!(asked_of_the_other, hashes(5)[1..3]);
    }

    /// However many peers keep a block, it is asked of three at once at most, and of the others
    /// only as some of those leave.
    #[test]
    fn derived_a_block_is_asked_of_three_peers_at_most() {
        let start = Instant::now();
        let (mut scheduler, mut now) = end_held_back_by_peer_0(1, start);
        for number in 2..8 {
            scheduler.add_peer(peer(number), now);
        }
        let mut look_for_a_while = |download: &mut BlockScheduler<'_>| {
            for _look in 0..1_000 {
                now += Duration::from_secs(1);
                download.plan_requests(now);
            }
        };

        look_for_a_while(&mut scheduler);
        let first_asked = scheduler.working_peers();
        scheduler.remove_peer(peer(0));
        look_for_a_while(&mut scheduler);
        let then_asked = scheduler.working_peers();

        assert_eq!(first_asked.len(), MOST_PEERS_ASKED_FOR_A_BLOCK);
        assert_eq!(then_asked.len(), MOST_PEERS_ASKED_FOR_A_BLOCK);
        assert!(!then_asked.contains(&peer(0)));
    }

    /// A block from the staller resets its stall: the timeout counts from the next time the window
    /// holds the others back.
    #[test]
    fn inverse_a_block_from_the_staller_resets_its_stall() {
        let block_hashes = hashes(6);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 3, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[2], start);
        scheduler.plan_requests(start);
        let before_timeout = start + STALLING_TIMEOUT_DEFAULT;

        scheduler.receive(peer(0), &block_hashes[0], before_timeout);
        let past_the_first_timeout = before_timeout + Duration::from_millis(500);

        assert_eq!(
            scheduler.find_slow_peer(past_the_first_timeout, BLOCK_TIMEOUT),
            None
        );
    }

    /// Seven peers at two blocks a second and one at a block every four seconds, with the node's
    /// own window and per-peer limit.
    #[test]
    fn neutral_a_slow_peer_that_still_delivers_is_no_staller_while_others_can_fetch() {
        let mut scheduler = BlockScheduler::new(
            many_hashes(2_000),
            BLOCK_DOWNLOAD_WINDOW.get(),
            REQUEST_GROUP_BLOCKS.get(),
        );
        let start = Instant::now();
        for number in 0..8 {
            scheduler.add_peer(peer(number), start);
        }
        let step = Duration::from_millis(500);
        let mut slow_peers = Vec::new();

        for step_number in 0..40_u32 {
            let now = start + step * step_number;
            scheduler.plan_requests(now);
            for number in 1..8 {
                deliver_oldest(&mut scheduler, peer(number), now);
            }
            if step_number % 8 == 7 {
                deliver_oldest(&mut scheduler, peer(0), now);
            }
            while scheduler.take_deliverable().is_some() {}
            slow_peers.extend(scheduler.find_slow_peer(now, BLOCK_TIMEOUT));
        }

        assert_eq!(slow_peers, Vec::new());
    }

    #[test]
    fn passing_two_peers_share_the_window_and_the_blocks_come_out_in_order() {
        let block_hashes = hashes(6);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 6, 3);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.add_peer(peer(1), now);

        let requests = scheduler.plan_requests(now);

        assert_eq!(
            requests,
            vec![
                (peer(0), block_hashes[0..3].to_vec()),
                (peer(1), block_hashes[3..6].to_vec())
            ]
        );
        assert_eq!(
            scheduler.receive(peer(1), &block_hashes[3], now),
            Receipt::Expected { position: 3 }
        );
        assert_eq!(scheduler.take_deliverable(), None);
        for block_hash in &block_hashes[0..3] {
            scheduler.receive(peer(0), block_hash, now);
        }
        let delivered: Vec<usize> = std::iter::from_fn(|| scheduler.take_deliverable()).collect();
        assert_eq!(delivered, vec![0, 1, 2, 3]);
    }

    #[test]
    fn passing_a_block_out_of_the_order_asked_is_taken() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 4);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        let receipt = scheduler.receive(peer(0), &block_hashes[1], now);

        assert_eq!(receipt, Receipt::Expected { position: 1 });
    }

    /// Whatever the order they come in, the validation has the blocks in that of the chain.
    #[test]
    fn derived_blocks_given_backwards_are_handed_over_in_the_order_of_the_chain() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 4);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        for block_hash in block_hashes[1..].iter().rev() {
            scheduler.receive(peer(0), block_hash, now);
            assert_eq!(scheduler.take_deliverable(), None);
        }
        scheduler.receive(peer(0), &block_hashes[0], now);

        let handed_over: Vec<usize> = std::iter::from_fn(|| scheduler.take_deliverable()).collect();
        assert_eq!(handed_over, [0, 1, 2, 3]);
    }

    /// A block is taken once: given again, it was not asked for.
    #[test]
    fn breaking_a_block_given_twice_is_refused_beside_the_one_still_owed() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 4);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        scheduler.receive(peer(0), &block_hashes[2], now);

        assert_eq!(
            scheduler.receive(peer(0), &block_hashes[2], now),
            Receipt::OutOfOrder {
                expected_position: Some(0)
            }
        );
    }

    /// A peer that keeps the first block for itself is late from the moment it was asked, whatever else it gives meanwhile.
    #[test]
    fn breaking_a_peer_that_keeps_the_first_block_gains_no_time_with_the_others() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 4);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        let just_before = start + BLOCK_TIMEOUT;
        for block_hash in &block_hashes[1..] {
            scheduler.receive(peer(0), block_hash, just_before);
        }

        assert_eq!(scheduler.find_slow_peer(just_before, BLOCK_TIMEOUT), None);
        assert_eq!(
            scheduler.find_slow_peer(just_before + Duration::from_millis(1), BLOCK_TIMEOUT),
            Some(SlowPeer::Silent {
                peer: peer(0),
                position: 0
            })
        );
    }

    /// The same while another peer waits at the end of the window: the one that holds it is found at the stalling timeout.
    #[test]
    fn breaking_a_staller_that_gives_other_blocks_is_still_found_at_its_timeout() {
        let block_hashes = hashes(6);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 3, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[2], start);
        scheduler.plan_requests(start);

        let halfway = start + STALLING_TIMEOUT_DEFAULT / 2;
        scheduler.receive(peer(0), &block_hashes[1], halfway);
        scheduler.plan_requests(halfway);

        let past_timeout = start + STALLING_TIMEOUT_DEFAULT + Duration::from_millis(1);
        assert_eq!(
            scheduler.find_slow_peer(past_timeout, BLOCK_TIMEOUT),
            Some(SlowPeer::Stalling {
                peer: peer(0),
                position: 0
            })
        );
    }

    /// A peer that answers from the last block to the first gives the one it owed for the longest in the end: its time starts again.
    #[test]
    fn neutral_a_peer_that_answers_backwards_is_not_late_once_the_first_block_came() {
        let block_hashes = hashes(6);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 6, 3);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        let end_of_the_first_three = start + BLOCK_TIMEOUT;
        for block_hash in block_hashes[..3].iter().rev() {
            scheduler.receive(peer(0), block_hash, end_of_the_first_three);
        }
        scheduler.plan_requests(end_of_the_first_three);

        let later = end_of_the_first_three + BLOCK_TIMEOUT;

        assert_eq!(scheduler.find_slow_peer(later, BLOCK_TIMEOUT), None);
    }

    #[test]
    fn breaking_a_block_never_asked_of_that_peer_is_out_of_order_without_expectation() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 4, 4);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);

        assert_eq!(
            scheduler.receive(peer(0), &block_hashes[0], now),
            Receipt::OutOfOrder {
                expected_position: None
            }
        );
    }

    #[test]
    fn breaking_the_peer_holding_a_full_window_is_found_stalling_past_the_timeout() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 1);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[1], start);

        scheduler.plan_requests(start);
        let at_timeout = start + STALLING_TIMEOUT_DEFAULT;
        let past_timeout = at_timeout + Duration::from_millis(1);

        assert_eq!(scheduler.find_slow_peer(at_timeout, BLOCK_TIMEOUT), None);
        assert_eq!(
            scheduler.find_slow_peer(past_timeout, BLOCK_TIMEOUT),
            Some(SlowPeer::Stalling {
                peer: peer(0),
                position: 0
            })
        );
        assert_eq!(scheduler.stalling_timeout(), 2 * STALLING_TIMEOUT_DEFAULT);
    }

    #[test]
    fn breaking_a_peer_silent_past_the_block_timeout_is_found_with_its_oldest_block() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes, 2, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);

        let late = start + BLOCK_TIMEOUT + Duration::from_millis(1);

        assert_eq!(
            scheduler.find_slow_peer(late, BLOCK_TIMEOUT),
            Some(SlowPeer::Silent {
                peer: peer(0),
                position: 0
            })
        );
    }

    #[test]
    fn breaking_a_block_every_peer_lacks_is_named_unavailable() {
        let block_hashes = hashes(3);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 3, 3);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        let unavailable = scheduler.not_found(peer(0), &[block_hashes[1]]);

        assert_eq!(unavailable, Some(1));
    }

    #[test]
    fn neutral_a_single_peer_is_never_a_staller_whatever_the_wait() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes, 2, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        scheduler.plan_requests(start);

        let much_later = start + Duration::from_secs(30);

        assert_eq!(scheduler.find_slow_peer(much_later, BLOCK_TIMEOUT), None);
    }

    #[test]
    fn inverse_a_block_not_found_at_one_peer_is_asked_of_the_other() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        scheduler.add_peer(peer(1), now);

        let unavailable = scheduler.not_found(peer(0), &block_hashes);
        let requests = scheduler.plan_requests(now);

        assert_eq!(unavailable, None);
        assert_eq!(requests, vec![(peer(1), block_hashes)]);
    }

    #[test]
    fn inverse_the_blocks_of_a_peer_that_leaves_go_to_another() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        scheduler.add_peer(peer(1), now);

        scheduler.remove_peer(peer(0));

        assert_eq!(scheduler.plan_requests(now), vec![(peer(1), block_hashes)]);
    }

    /// A copy under check is not handed over before its verdict, then is, in order.
    #[test]
    fn passing_a_copy_under_check_is_handed_over_once_confirmed() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        let receipt = scheduler.receive_for_check(peer(0), &block_hashes[0], now);

        assert_eq!(receipt, Receipt::Expected { position: 0 });
        assert_eq!(scheduler.take_deliverable(), None);
        assert!(scheduler.confirm_checked(peer(0), 0));
        assert_eq!(scheduler.take_deliverable(), Some(0));
    }

    /// The verdict of a copy whose sender left meanwhile is no longer awaited: the block went back
    /// to waiting, and the late verdict changes nothing.
    #[test]
    fn breaking_a_late_verdict_after_its_sender_left_is_refused() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        scheduler.receive_for_check(peer(0), &block_hashes[0], now);

        scheduler.remove_peer(peer(0));

        assert!(!scheduler.is_checking(peer(0), 0));
        assert!(!scheduler.confirm_checked(peer(0), 0));
        assert_eq!(scheduler.take_deliverable(), None);
    }

    /// A copy under check has arrived: it is not the window's missing block, so the peer that sent
    /// it is no staller while an idle peer waits.
    #[test]
    fn neutral_a_copy_under_check_makes_no_staller() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.plan_requests(start);
        scheduler.receive_for_check(peer(0), &block_hashes[0], start);
        scheduler.receive_for_check(peer(0), &block_hashes[1], start);
        scheduler.add_peer(peer(1), start);
        scheduler.plan_requests(start);

        let later = start + STALLING_TIMEOUT_MAX + Duration::from_secs(1);

        assert_eq!(scheduler.find_slow_peer(later, BLOCK_TIMEOUT), None);
    }

    /// The copies under check of a peer that leaves go back to waiting, and to another peer, as its
    /// blocks in flight do.
    #[test]
    fn inverse_the_copies_under_check_of_a_peer_that_leaves_go_to_another() {
        let block_hashes = hashes(2);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 2);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        scheduler.receive_for_check(peer(0), &block_hashes[0], now);
        scheduler.add_peer(peer(1), now);

        scheduler.remove_peer(peer(0));

        assert_eq!(scheduler.plan_requests(now), vec![(peer(1), block_hashes)]);
    }

    /// Receiving at once is receiving for a check, then confirming it: the same order out.
    #[test]
    fn derived_receiving_at_once_is_a_check_confirmed_at_once() {
        let block_hashes = hashes(3);
        let mut at_once = BlockScheduler::new(block_hashes.clone(), 3, 3);
        let mut in_two_steps = BlockScheduler::new(block_hashes.clone(), 3, 3);
        let now = Instant::now();
        let mut delivered_at_once = Vec::new();
        let mut delivered_in_two_steps = Vec::new();
        for scheduler in [&mut at_once, &mut in_two_steps] {
            scheduler.add_peer(peer(0), now);
            scheduler.plan_requests(now);
        }

        for (position, block_hash) in block_hashes.iter().enumerate() {
            at_once.receive(peer(0), block_hash, now);
            delivered_at_once.extend(at_once.take_deliverable());
            in_two_steps.receive_for_check(peer(0), block_hash, now);
            in_two_steps.confirm_checked(peer(0), position);
            delivered_in_two_steps.extend(in_two_steps.take_deliverable());
        }

        assert_eq!(delivered_at_once, vec![0, 1, 2]);
        assert_eq!(delivered_in_two_steps, delivered_at_once);
    }

    /// The stalling timeout doubles up to the maximum, then shrinks back to its default as blocks
    /// are handed over.
    #[test]
    fn derived_the_stalling_timeout_stays_within_the_bounds() {
        let block_hashes = hashes(200);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 200, 200);
        let start = Instant::now();
        let mut now = start;
        for _ in 0..10 {
            scheduler.stalling_timeout = (scheduler.stalling_timeout * 2).min(STALLING_TIMEOUT_MAX);
            now += Duration::from_secs(1);
        }
        assert_eq!(scheduler.stalling_timeout(), STALLING_TIMEOUT_MAX);
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);
        for block_hash in &block_hashes {
            scheduler.receive(peer(0), block_hash, now);
            scheduler.take_deliverable();
        }
        assert_eq!(scheduler.stalling_timeout(), STALLING_TIMEOUT_DEFAULT);
        assert!(scheduler.is_complete());
    }

    /// The relaxed timeout of the example: 8 s become 6 s (6.8 s cut to whole seconds).
    #[test]
    fn passing_a_relaxed_timeout_is_cut_to_whole_seconds() {
        let relaxed = super::relaxed_stalling_timeout(Duration::from_secs(8));

        assert_eq!(relaxed, Duration::from_secs(6));
    }

    /// Below the default the relaxed timeout stays at the default.
    #[test]
    fn breaking_a_relaxed_timeout_never_falls_under_the_default() {
        let relaxed = super::relaxed_stalling_timeout(Duration::from_secs(2));

        assert_eq!(relaxed, STALLING_TIMEOUT_DEFAULT);
        assert_eq!(
            super::relaxed_stalling_timeout(Duration::ZERO),
            STALLING_TIMEOUT_DEFAULT
        );
    }

    /// A timeout whose 85 % is a whole number of seconds keeps it exactly.
    #[test]
    fn neutral_a_whole_relaxed_timeout_is_not_cut() {
        let relaxed = super::relaxed_stalling_timeout(Duration::from_secs(20));

        assert_eq!(relaxed, Duration::from_secs(17));
    }

    /// From the ceiling, the relaxation goes down 64, 54, 45, 38, 32, 27, 22, 18, 15, 12, 10, 8, 6,
    /// 5, 4, 3, 2 s, each step cut to whole seconds.
    #[test]
    fn inverse_the_relaxation_from_the_ceiling_walks_the_steps_down_to_the_default() {
        let mut timeout = STALLING_TIMEOUT_MAX;
        let mut seconds = vec![timeout.as_secs()];
        while timeout > STALLING_TIMEOUT_DEFAULT {
            timeout = super::relaxed_stalling_timeout(timeout);
            seconds.push(timeout.as_secs());
        }

        assert_eq!(
            seconds,
            vec![64, 54, 45, 38, 32, 27, 22, 18, 15, 12, 10, 8, 6, 5, 4, 3, 2]
        );
    }

    /// A timeout above the ceiling, which the scheduler never holds, is relaxed from the ceiling:
    /// the product never overflows.
    #[test]
    fn derived_a_timeout_above_the_ceiling_is_relaxed_from_the_ceiling() {
        let relaxed = super::relaxed_stalling_timeout(Duration::MAX);

        assert_eq!(relaxed, Duration::from_secs(54));
    }

    /// The blocks asked of each peer are listed by peer, oldest first, as `getpeerinfo` shows them
    /// (`inflight`).
    #[test]
    fn passing_the_positions_in_flight_are_listed_per_peer_in_the_order_asked() {
        let mut scheduler = BlockScheduler::new(hashes(6), 6, 3);
        let now = Instant::now();
        scheduler.add_peer(peer(1), now);
        scheduler.add_peer(peer(0), now);

        scheduler.plan_requests(now);

        assert_eq!(
            scheduler.in_flight_by_peer(),
            vec![(peer(0), vec![0, 1, 2]), (peer(1), vec![3, 4, 5])]
        );
    }

    /// A block sent out of the order asked leaves the list, and the others stay in flight.
    #[test]
    fn inverse_a_block_taken_out_of_order_leaves_the_others_in_flight() {
        let block_hashes = hashes(3);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 3, 3);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        let receipt = scheduler.receive(peer(0), &block_hashes[1], now);

        assert_eq!(receipt, Receipt::Expected { position: 1 });
        assert_eq!(scheduler.in_flight_by_peer(), vec![(peer(0), vec![0, 2])]);
    }

    /// A peer asked for nothing yet is listed with no block in flight.
    #[test]
    fn neutral_a_peer_asked_for_nothing_has_no_position_in_flight() {
        let mut scheduler = BlockScheduler::new(hashes(3), 3, 3);
        scheduler.add_peer(peer(0), Instant::now());

        assert_eq!(scheduler.in_flight_by_peer(), vec![(peer(0), Vec::new())]);
    }

    /// Asking then receiving: the block received leaves the list, the others stay in order.
    #[test]
    fn inverse_a_block_received_leaves_the_positions_in_flight() {
        let mut scheduler = BlockScheduler::new(hashes(3), 3, 3);
        let now = Instant::now();
        scheduler.add_peer(peer(0), now);
        scheduler.plan_requests(now);

        deliver_oldest(&mut scheduler, peer(0), now);

        assert_eq!(scheduler.in_flight_by_peer(), vec![(peer(0), vec![1, 2])]);
    }

    /// `count` blocks lent to `lender_peer` for the background chainstate.
    fn lent_to(lender_peer: PeerId, count: u32) -> LentCounts {
        let loan = LentBlocks::new();
        for (height, block_hash) in
            (1..=count).zip(many_hashes(count + 1000).into_iter().skip(1000))
        {
            loan.want(height, block_hash);
        }
        let lent_count = usize::try_from(count).unwrap();
        let _lent = loan.lend_to(lender_peer, lent_count, Instant::now());
        loan.lent_counts()
    }

    /// The history's blocks a peer owes leave it less room for copies, and none when they fill it.
    #[test]
    fn derived_the_copies_share_the_room_of_a_peer_with_the_historys_blocks() {
        for (lent_count, copies) in [(0, 4), (3, 1), (4, 0)] {
            let start = Instant::now();
            let (mut scheduler, _block_hashes) = window_waiting_for_peer_0(start);
            let late = start + Duration::from_millis(700);

            let asked = scheduler.plan_requests_beside(late, &lent_to(peer(1), lent_count));

            let copied: usize = asked.iter().map(|(_peer, hashes)| hashes.len()).sum();
            assert_eq!(copied, copies, "{lent_count} lent");
        }
    }

    /// The blocks lent to a peer for the background chainstate take their room from its budget.
    #[test]
    fn neutral_lent_blocks_take_their_room_from_the_peers_budget() {
        let block_hashes = hashes(20);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 20, 16);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);

        let requests = scheduler.plan_requests_beside(start, &lent_to(peer(0), 10));

        assert_eq!(requests, vec![(peer(0), block_hashes[..6].to_vec())]);
        assert_eq!(scheduler.in_flight_count_of(peer(0)), 6);
    }

    /// A peer whose budget only lent blocks hold is not idle: it makes no staller of the peer
    /// holding the window, which holds both chainstates' blocks, is not empty.
    #[test]
    fn derived_a_peer_busy_with_lent_blocks_makes_no_staller() {
        let block_hashes = hashes(4);
        let mut scheduler = BlockScheduler::new(block_hashes.clone(), 2, 1);
        let start = Instant::now();
        scheduler.add_peer(peer(0), start);
        scheduler.add_peer(peer(1), start);
        let lent = lent_to(peer(1), 1);
        scheduler.plan_requests(start);
        scheduler.receive(peer(1), &block_hashes[1], start);

        scheduler.plan_requests_beside(start, &lent);
        let past_timeout = start + STALLING_TIMEOUT_DEFAULT + Duration::from_millis(1);

        assert_eq!(scheduler.find_slow_peer(past_timeout, BLOCK_TIMEOUT), None);
    }
}
