//! The historical blocks the background chainstate borrows from the active chainstate's peers: one
//! set of peers for both chainstates, the active one first.

pub(crate) mod ahead;
mod lending_pace;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use self::ahead::{AHEAD_DISK_BYTES, AHEAD_MEMORY_BYTES, LoanSpill, WaitingBlock, WaitingBytes};
use self::lending_pace::LendingPace;
use crate::block_download::header_hash_of;
use crate::block_patience::LatenessRule;
use crate::block_sizes::BlockSizes;
use crate::clock::Instant;
use crate::hole_patience::{
    BlockingRequest, HolePatience, MOST_PEERS_ASKED_FOR_A_BLOCK, UsualDeliveryTime,
};
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;

/// The bytes of delivered blocks in memory past which nothing more is lent.
pub const DELIVERED_BUDGET_BYTES: usize = 64 * 1024 * 1024;

/// What a peer on trial is lent. Many that call a node say they have every block and give none: each would
/// otherwise keep all the blocks its budget holds until they are asked of others, one after the other.
const BLOCKS_ON_TRIAL: usize = 1;

/// A block the borrower wants, not asked of any peer yet.
#[derive(Debug, Clone)]
struct WantedBlock {
    block_hash: BlockHash,
    /// The peers that failed it: never asked again for it.
    refused_by: Vec<PeerId>,
}

/// A block asked of a peer for the borrower.
#[derive(Debug, Clone)]
struct LentRequest {
    height: u32,
    peer: PeerId,
    sent_at: Instant,
    /// Its place among those the peer then held for the borrower, from 1: the others come before it.
    place: usize,
    refused_by: Vec<PeerId>,
}

/// A block a peer delivered, waiting for the borrower.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredBlock {
    pub height: u32,
    /// Its hash, the one asked for.
    pub block_hash: BlockHash,
    /// The bytes of the `block` message.
    pub payload: Vec<u8>,
    /// The peer that sent it.
    pub peer: PeerId,
    /// The peers that failed it before, kept should it be asked again.
    refused_by: Vec<PeerId>,
}

/// What became of a `block` message the lender offered the loan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// It answered a lent request: the loan took it.
    Taken,
    /// It answers no lent request: the bytes back, for the lender's own download.
    NotLent(Vec<u8>),
}

/// What the borrower holds in the loan: blocks wanted, asked or delivered, and the memory of those
/// delivered and not taken yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outstanding {
    /// Blocks wanted, in flight or delivered.
    pub block_count: usize,
    /// Blocks delivered and not taken, on disk included.
    pub delivered_count: usize,
    /// Bytes of the blocks delivered and not taken that are in memory.
    pub delivered_bytes: usize,
}

/// A block lent longer ago than the lender's timeout: wanted again, and its peer left by the
/// lender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverdueLoan {
    /// The late peer.
    pub peer: PeerId,
    /// The block's height.
    pub height: u32,
    /// The block's hash.
    pub block_hash: BlockHash,
}

/// A peer the lender may lend to, and the blocks its own download has in flight from it: what the
/// loan gets is what the peer's budget leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerLoad {
    pub peer: PeerId,
    /// The lender's own blocks in flight from it.
    pub active_in_flight: usize,
}

/// Which peers serve the history before the active chainstate, beyond the blocks that hold the
/// history back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryPriority {
    /// None: the active chainstate can take its blocks, and goes first everywhere.
    ActiveFirst,
    /// Every second peer: the active chainstate has more blocks than it can validate for now,
    /// because its snapshot still loads or because the validation sets the pace.
    HalfThePeers,
}

/// The blocks one lending round asks of one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoanRequest {
    pub peer: PeerId,
    /// The hashes to ask it for, lowest height first.
    pub block_hashes: Vec<BlockHash>,
}

/// The places taken among the blocks in flight from each peer by those of the borrower, read at once:
/// what the lender's own download leaves of each peer's budget takes them into account. Small blocks
/// share a place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LentCounts {
    by_peer: HashMap<PeerId, usize>,
}

impl LentCounts {
    /// The places the borrower's blocks in flight from `peer` take.
    #[must_use]
    pub fn count_of(&self, peer: PeerId) -> usize {
        self.by_peer.get(&peer).copied().unwrap_or(0)
    }
}

/// The loan's book, behind its lock.
#[derive(Debug, Default)]
struct LoanBook {
    wanted: BTreeMap<u32, WantedBlock>,
    in_flight: HashMap<BlockHash, LentRequest>,
    /// The requests kept too long, whose block was asked of another peer since: the peer may still
    /// send its copy, which is then taken if it comes first, dropped otherwise.
    late_requests: HashMap<(BlockHash, PeerId), LentRequest>,
    /// The peers of the last lending round that owed no late block.
    peers_on_time: Vec<PeerId>,
    /// The peers that have not given a block yet ([`LentBlocks::put_on_trial`]).
    on_trial: HashSet<PeerId>,
    /// How much each peer that gave a block may hold.
    paces: HashMap<PeerId, LendingPace>,
    /// The wait for the block that holds the others back.
    hole_patience: HolePatience,
    delivered: BTreeMap<u32, WaitingBlock>,
    /// The bytes of the delivered blocks that are in memory.
    delivered_bytes: usize,
    /// The bytes of the delivered blocks that are on disk.
    disk_bytes: usize,
    /// Where the delivered blocks past its budget of memory go, while a download has one.
    spill: Option<LoanSpill>,
    /// Whether the active chainstate caught up with its peers ([`ahead`]).
    has_active_caught_up: bool,
    bad_senders: Vec<(PeerId, DropCause)>,
    is_closed: bool,
    /// Whether the node stops: the borrower ends at its next wait
    /// ([`LentBlocks::ask_borrower_to_stop`]).
    is_stop_asked: bool,
    /// The lowest height still wanted: a block under it, from an earlier download of the borrower,
    /// is dropped when it arrives and never asked again.
    floor_height: u32,
    /// The sizes of the last blocks delivered, and of those the borrower found good.
    sizes: BlockSizes,
    /// The time the last blocks took to come.
    usual_delivery_time: UsualDeliveryTime,
    /// How long the borrower has waited for blocks.
    borrower_waited: Duration,
}

impl LoanBook {
    /// Whether the blocks past the budget of memory go to disk.
    fn goes_far_ahead(&self) -> bool {
        self.has_active_caught_up && self.takes_more_on_disk()
    }

    /// The blocks the budgets of bytes leave room to lend: what they hold less the blocks delivered
    /// and those in flight, counted at [`BlockSizes::expected_bytes`].
    fn lending_room(&self) -> usize {
        let memory_bytes = self.delivered_bytes.saturating_add(self.in_flight_bytes());
        let room_bytes = if self.goes_far_ahead() {
            let all_bytes = self.disk_bytes.saturating_add(memory_bytes);
            let memory_room = AHEAD_MEMORY_BYTES.saturating_sub(memory_bytes);
            memory_room.min(AHEAD_DISK_BYTES.saturating_sub(all_bytes))
        } else {
            DELIVERED_BUDGET_BYTES.saturating_sub(memory_bytes)
        };
        room_bytes / self.sizes.expected_bytes()
    }

    /// The memory the blocks in flight will take.
    fn in_flight_bytes(&self) -> usize {
        let block_bytes = self.sizes.expected_bytes();
        self.in_flight.len().saturating_mul(block_bytes)
    }

    fn lowest_delivered_height(&self) -> Option<u32> {
        self.delivered.keys().next().copied()
    }

    /// Whether the block at `height` is under every block delivered.
    fn is_under_the_delivered(&self, height: u32) -> bool {
        self.lowest_delivered_height()
            .is_none_or(|lowest_delivered| height < lowest_delivered)
    }

    /// Whether the borrower waits for the block at `height` before every other.
    fn is_the_next_awaited(&self, height: u32) -> bool {
        let lowest_wanted = self.wanted.keys().next().copied();
        let lowest_in_flight = self.in_flight.values().map(|request| request.height).min();
        let is_not_above = |other: Option<u32>| other.is_none_or(|lowest| height <= lowest);
        self.is_under_the_delivered(height)
            && is_not_above(lowest_wanted)
            && is_not_above(lowest_in_flight)
    }

    /// The request for the block that holds the others back at `now`, asked longer ago than blocks
    /// take to come.
    fn blocking_request(&self, now: Instant) -> Option<BlockingRequest> {
        let (block_hash, request) = self
            .in_flight
            .iter()
            .min_by_key(|(_block_hash, request)| request.height)?;
        let holds_the_others_back = match self.lowest_delivered_height() {
            Some(lowest_delivered) => request.height < lowest_delivered,
            // Every block of the window is on its way, or no other may be asked for.
            None => self.wanted.is_empty() || self.lending_room() == 0,
        };
        if !holds_the_others_back {
            return None;
        }
        let waited = now.saturating_duration_since(request.sent_at);
        if !self.usual_delivery_time.is_exceeded_by(waited) {
            return None;
        }
        Some(BlockingRequest {
            block_hash: *block_hash,
            peer: request.peer,
        })
    }

    /// Whether another of `peers` than `late_peer` may still be lent a block: it has better to do
    /// than to give a second copy of one on its way.
    fn others_have_to_give(&self, late_peer: PeerId, peers: &[PeerLoad]) -> bool {
        let mut others = peers.iter().filter(|load| load.peer != late_peer);
        let may_lend = |peer: PeerId| {
            let mut wanted = self.wanted.values();
            wanted.any(|block| !block.refused_by.contains(&peer))
        };
        self.lending_room() > 0 && others.any(|load| may_lend(load.peer))
    }

    /// Whether `block_hash` may be asked of one more peer: not of too many at once
    /// ([`MOST_PEERS_ASKED_FOR_A_BLOCK`]).
    fn may_be_asked_again(&self, block_hash: &BlockHash) -> bool {
        let late_count = self
            .late_requests
            .keys()
            .filter(|(late_hash, _peer)| late_hash == block_hash)
            .count();
        late_count.saturating_add(1) < MOST_PEERS_ASKED_FOR_A_BLOCK
    }

    /// Whether `peer` still owes a block that had to be asked of another.
    fn owes_late_blocks(&self, peer: PeerId) -> bool {
        let mut late = self.late_requests.keys();
        late.any(|(_block_hash, lent_to)| *lent_to == peer)
    }

    /// Takes note of who among `peers` owes no late block.
    fn note_peers_on_time(&mut self, peers: &[PeerLoad]) {
        let mut on_time = Vec::with_capacity(peers.len());
        for load in peers {
            if !self.owes_late_blocks(load.peer) {
                on_time.push(load.peer);
            }
        }
        self.peers_on_time = on_time;
    }

    /// Whether a peer that owes no late block may give `wanted`: a late one is then not lent it.
    fn is_for_one_on_time(&self, wanted: &WantedBlock) -> bool {
        let mut on_time = self.peers_on_time.iter();
        on_time.any(|peer| !wanted.refused_by.contains(peer))
    }

    /// The blocks `peer` owes under every block delivered, which may be asked of another.
    fn holes_owed_by(&self, peer: PeerId) -> Vec<BlockHash> {
        let mut holes = Vec::new();
        for (block_hash, request) in &self.in_flight {
            let is_owed_hole = request.peer == peer && self.is_under_the_delivered(request.height);
            if is_owed_hole && self.may_be_asked_again(block_hash) {
                holes.push(*block_hash);
            }
        }
        holes
    }

    /// Wants again, from another peer, the block that has held the others back for too long.
    fn ask_blocking_blocks_elsewhere(&mut self, peers: &[PeerLoad], now: Instant) {
        let blocking = self
            .blocking_request(now)
            .filter(|request| self.may_be_asked_again(&request.block_hash));
        let is_known_late = blocking.is_some_and(|request| self.owes_late_blocks(request.peer));
        if !is_known_late && !self.hole_patience.runs_out(blocking, Duration::ZERO, now) {
            return;
        }
        let Some(blocking) = blocking else {
            return;
        };
        let held_back = if self.others_have_to_give(blocking.peer, peers) {
            vec![blocking.block_hash]
        } else {
            self.holes_owed_by(blocking.peer)
        };
        crate::log_debug!(
            LogCategory::Net,
            "historical block {} and {} more held back by peer={}: asked of another peer too",
            blocking.block_hash,
            held_back.len().saturating_sub(1),
            blocking.peer.number()
        );
        for block_hash in held_back {
            let Some(request) = self.in_flight.remove(&block_hash) else {
                continue;
            };
            let refused_by = request.refused_by.clone();
            self.want_again(request.height, block_hash, refused_by, blocking.peer);
            self.late_requests
                .insert((block_hash, blocking.peer), request);
        }
    }

    /// Lends `peer` at most `budget` of the wanted blocks, the lowest first, never one it failed,
    /// within the room the budget of bytes leaves, a hole excepted.
    fn lend_to(&mut self, peer: PeerId, budget: usize, now: Instant) -> Vec<BlockHash> {
        self.lend_under(u32::MAX, peer, budget, now)
    }

    /// [`LoanBook::lend_to`], the blocks at or above `ceiling_height` left aside.
    fn lend_under(
        &mut self,
        ceiling_height: u32,
        peer: PeerId,
        budget: usize,
        now: Instant,
    ) -> Vec<BlockHash> {
        if self.is_closed || self.is_stop_asked || budget == 0 {
            return Vec::new();
        }
        let is_late = self.owes_late_blocks(peer);
        let mut room = self.lending_room();
        let mut lent_heights = Vec::new();
        for (height, wanted) in &self.wanted {
            if lent_heights.len() >= budget || *height >= ceiling_height {
                break;
            }
            if wanted.refused_by.contains(&peer) || (is_late && self.is_for_one_on_time(wanted)) {
                continue;
            }
            if room > 0 {
                room = room.saturating_sub(1);
            } else if !self.is_the_next_awaited(*height) {
                break;
            }
            lent_heights.push(*height);
        }
        let mut held_blocks = self.blocks_in_flight_from(peer);
        let mut lent_hashes = Vec::with_capacity(lent_heights.len());
        for height in lent_heights {
            let Some(wanted) = self.wanted.remove(&height) else {
                continue;
            };
            lent_hashes.push(wanted.block_hash);
            held_blocks = held_blocks.saturating_add(1);
            self.in_flight.insert(
                wanted.block_hash,
                LentRequest {
                    height,
                    peer,
                    sent_at: now,
                    place: self.sizes.places_of(held_blocks),
                    refused_by: wanted.refused_by,
                },
            );
        }
        lent_hashes
    }

    /// The places that the blocks lent to each peer take among those in flight from it.
    fn lent_counts(&self) -> LentCounts {
        let mut by_peer = self.blocks_in_flight_by_peer();
        for count in by_peer.values_mut() {
            *count = self.sizes.places_of(*count);
        }
        LentCounts { by_peer }
    }

    fn blocks_in_flight_by_peer(&self) -> HashMap<PeerId, usize> {
        let mut by_peer: HashMap<PeerId, usize> = HashMap::new();
        for request in self.in_flight.values().chain(self.late_requests.values()) {
            let count = by_peer.entry(request.peer).or_insert(0);
            *count = count.saturating_add(1);
        }
        by_peer
    }

    /// The blocks in flight from `peer`.
    fn blocks_in_flight_from(&self, peer: PeerId) -> usize {
        let requests = self.in_flight.values();
        requests.filter(|request| request.peer == peer).count()
    }

    /// The blocks `load`'s peer may still be lent: what `per_peer_limit` places leave once the
    /// lender's own blocks and those already lent have theirs. A place of small blocks takes nothing
    /// from the lender: even a peer full of its blocks is lent one. A peer on trial is lent one block.
    fn budget_of(
        &self,
        load: PeerLoad,
        per_peer_limit: usize,
        lent_blocks: &HashMap<PeerId, usize>,
    ) -> usize {
        let pace = self.paces.get(&load.peer).copied().unwrap_or_default();
        let most_places = pace.places_within(per_peer_limit);
        let places_left = most_places.saturating_sub(load.active_in_flight);
        let most_blocks = if self.sizes.blocks_per_place() > 1 {
            self.sizes.blocks_in(places_left.max(1))
        } else {
            places_left
        };
        let most_blocks = if self.on_trial.contains(&load.peer) {
            most_blocks.min(BLOCKS_ON_TRIAL)
        } else {
            most_blocks
        };
        let already_lent = lent_blocks.get(&load.peer).copied().unwrap_or(0);
        most_blocks.saturating_sub(already_lent)
    }

    /// Puts back the blocks lent to the peers `has_left` names: wanted again, from any peer.
    fn release_where(&mut self, has_left: impl Fn(PeerId) -> bool) {
        self.late_requests
            .retain(|(_block_hash, lent_to), _request| !has_left(*lent_to));
        let mut released = Vec::new();
        for (block_hash, request) in &self.in_flight {
            if has_left(request.peer) {
                released.push(*block_hash);
            }
        }
        for block_hash in released {
            let Some(request) = self.in_flight.remove(&block_hash) else {
                continue;
            };
            let is_still_wanted = !self.is_closed && request.height >= self.floor_height;
            if is_still_wanted {
                self.wanted.insert(
                    request.height,
                    WantedBlock {
                        block_hash,
                        refused_by: request.refused_by,
                    },
                );
            }
        }
    }

    /// Puts back the blocks lent to any peer not among `peers`.
    fn release_peers_other_than(&mut self, peers: &[PeerLoad]) {
        self.release_where(|lent_to| !peers.iter().any(|load| load.peer == lent_to));
    }

    /// The request `peer`'s copy of `block_hash` answers, no longer in flight; `None` when the
    /// block is not awaited from anybody, its copy to be dropped.
    fn answered_request(&mut self, block_hash: BlockHash, peer: PeerId) -> Option<LentRequest> {
        let answers_first_request = self
            .in_flight
            .get(&block_hash)
            .is_some_and(|request| request.peer == peer);
        if answers_first_request {
            return self.in_flight.remove(&block_hash);
        }
        let late_request = self.late_requests.remove(&(block_hash, peer))?;
        if self.wanted.remove(&late_request.height).is_some() {
            return Some(late_request);
        }
        let asked_since = self.in_flight.remove(&block_hash)?;
        self.late_requests
            .insert((block_hash, asked_since.peer), asked_since);
        Some(late_request)
    }

    /// Whether `block_hash` was asked of `peer`, its copy still to come.
    fn is_lent_to(&self, block_hash: &BlockHash, peer: PeerId) -> bool {
        let is_in_flight = self
            .in_flight
            .get(block_hash)
            .is_some_and(|request| request.peer == peer);
        is_in_flight || self.late_requests.contains_key(&(*block_hash, peer))
    }

    /// One round of requests to `peers`, each lent by `lend` what its budget of `per_peer_limit`
    /// places leaves ([`LoanBook::budget_of`]).
    fn requests_of_round(
        &mut self,
        peers: impl Iterator<Item = PeerLoad>,
        per_peer_limit: usize,
        lend: impl Fn(&mut LoanBook, PeerId, usize) -> Vec<BlockHash>,
    ) -> Vec<LoanRequest> {
        let lent_blocks = self.blocks_in_flight_by_peer();
        let mut requests = Vec::new();
        for load in peers {
            let budget = self.budget_of(load, per_peer_limit, &lent_blocks);
            let block_hashes = lend(self, load.peer, budget);
            if !block_hashes.is_empty() {
                requests.push(LoanRequest {
                    peer: load.peer,
                    block_hashes,
                });
            }
        }
        requests
    }

    fn holds(&self, height: u32, block_hash: &BlockHash) -> bool {
        self.wanted.contains_key(&height)
            || self.delivered.contains_key(&height)
            || self.in_flight.contains_key(block_hash)
    }

    /// Puts `block_hash` at `height` back among the wanted blocks, `failed_by` added to the peers
    /// never asked again for it.
    fn want_again(
        &mut self,
        height: u32,
        block_hash: BlockHash,
        mut refused_by: Vec<PeerId>,
        failed_by: PeerId,
    ) {
        if !refused_by.contains(&failed_by) {
            refused_by.push(failed_by);
        }
        self.want_anew(height, block_hash, refused_by);
    }

    /// Puts `block_hash` at `height` back among the wanted blocks, for any peer but those of
    /// `refused_by`.
    fn want_anew(&mut self, height: u32, block_hash: BlockHash, refused_by: Vec<PeerId>) {
        if self.is_closed || height < self.floor_height {
            return;
        }
        self.wanted.insert(
            height,
            WantedBlock {
                block_hash,
                refused_by,
            },
        );
    }
}

/// A session's part in the background chainstate's loan.
#[derive(Debug, Clone)]
pub enum LoanRole {
    /// The active chainstate's session: its peers lend what their budget leaves.
    Lender(LentBlocks),
    /// The background chainstate's session: no peer of its own, its blocks borrowed.
    Borrower(LentBlocks),
}

impl LoanRole {
    /// The loan, when the session lends.
    #[must_use]
    pub fn lent(&self) -> Option<&LentBlocks> {
        match self {
            LoanRole::Lender(loan) => Some(loan),
            LoanRole::Borrower(_) => None,
        }
    }

    /// The loan, when the session borrows.
    #[must_use]
    pub fn borrowed(&self) -> Option<&LentBlocks> {
        match self {
            LoanRole::Lender(_) => None,
            LoanRole::Borrower(loan) => Some(loan),
        }
    }
}

/// The loan, shared by the borrower and the lenders.
#[derive(Debug, Clone, Default)]
pub struct LentBlocks {
    shared: Arc<SharedLoan>,
}

#[derive(Debug, Default)]
struct SharedLoan {
    book: Mutex<LoanBook>,
    delivered_signal: Condvar,
    /// Wakes the thread that writes the blocks ahead to disk ([`ahead`]), told when blocks are
    /// delivered or asked for: both leave less memory to those that wait.
    write_signal: Condvar,
}

impl LentBlocks {
    /// A loan with nothing wanted.
    #[must_use]
    pub fn new() -> LentBlocks {
        LentBlocks::default()
    }

    fn book(&self) -> MutexGuard<'_, LoanBook> {
        // A thread that panicked with the lock held left the book as it was between two steps: each
        // step changes it whole, so it is still a book.
        self.shared
            .book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the borrower still wants blocks: once it closed the loan, the lenders lend nothing
    /// more.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.book().is_closed
    }

    /// The node stops: nothing more is lent, and the borrower ends its download, what it holds in
    /// order validated first.
    pub fn ask_borrower_to_stop(&self) {
        self.book().is_stop_asked = true;
        self.shared.delivered_signal.notify_all();
    }

    /// Whether the borrower was asked to stop.
    #[must_use]
    pub fn is_stop_asked(&self) -> bool {
        self.book().is_stop_asked
    }

    /// The height of the lowest block delivered and not taken yet.
    #[must_use]
    pub fn lowest_delivered_height(&self) -> Option<u32> {
        self.book().lowest_delivered_height()
    }

    /// The lowest block delivered and not taken yet: what a borrower that stops keeps for the next
    /// start, one at a time, those on disk never in memory together.
    #[must_use]
    pub fn take_lowest_delivered(&self) -> Option<DeliveredBlock> {
        loop {
            let mut book = self.book();
            let height = book.lowest_delivered_height()?;
            let waiting = book.take_waiting(height)?;
            drop(book);
            if let Some(delivered) = self.with_its_bytes(height, waiting) {
                return Some(delivered);
            }
        }
    }

    /// The borrower wants `block_hash` at `height`; a block already in the loan is left as it is.
    pub fn want(&self, height: u32, block_hash: BlockHash) {
        let mut book = self.book();
        if book.is_closed || height < book.floor_height || book.holds(height, &block_hash) {
            return;
        }
        book.wanted.insert(
            height,
            WantedBlock {
                block_hash,
                refused_by: Vec::new(),
            },
        );
    }

    /// What the borrower holds in the loan.
    #[must_use]
    pub fn outstanding(&self) -> Outstanding {
        let book = self.book();
        Outstanding {
            block_count: book.wanted.len() + book.in_flight.len() + book.delivered.len(),
            delivered_count: book.delivered.len(),
            delivered_bytes: book.delivered_bytes,
        }
    }

    /// The block at `height` once a peer delivered it, waiting at most `wait`.
    pub fn take_delivered(&self, height: u32, wait: Duration) -> Option<DeliveredBlock> {
        let deadline = Instant::now() + wait;
        let mut book = self.book();
        loop {
            if let Some(waiting) = book.take_waiting(height) {
                drop(book);
                if let Some(delivered) = self.with_its_bytes(height, waiting) {
                    return Some(delivered);
                }
                book = self.book();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            let waiting_since = Instant::now();
            book = self
                .shared
                .delivered_signal
                .wait_timeout(book, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            book.borrower_waited += waiting_since.elapsed();
        }
    }

    /// How long the borrower has waited for blocks since the loan began.
    #[must_use]
    pub fn borrower_waited(&self) -> Duration {
        self.book().borrower_waited
    }

    /// `peer` has just connected: it is lent one block, and what its budget holds once it gave it.
    pub fn put_on_trial(&self, peer: PeerId) {
        self.book().on_trial.insert(peer);
    }

    /// The borrower found a copy of `block_bytes` good: what the blocks in flight count for follows
    /// it.
    pub fn note_good_copy(&self, block_bytes: usize) {
        self.book().sizes.note_good(block_bytes);
    }

    /// A copy the borrower refused: the block is wanted again, never from its sender, whom the
    /// lender leaves with `cause`.
    pub fn refuse_copy(&self, delivered: DeliveredBlock, cause: DropCause) {
        let mut book = self.book();
        let DeliveredBlock {
            height,
            block_hash,
            peer,
            refused_by,
            ..
        } = delivered;
        book.bad_senders.push((peer, cause));
        book.want_again(height, block_hash, refused_by, peer);
        drop(book);
        self.drop_copies_of(peer);
    }

    /// A copy the borrower refused for a rule of its block, which no other copy can mend: its
    /// sender is left with `cause`, the block is not wanted again.
    pub fn refuse_sender(&self, peer: PeerId, cause: DropCause) {
        self.book().bad_senders.push((peer, cause));
    }

    /// The borrower is done: nothing more is lent.
    pub fn close(&self) {
        let mut book = self.book();
        book.is_closed = true;
        book.wanted.clear();
        book.delivered.clear();
        book.delivered_bytes = 0;
        book.disk_bytes = 0;
    }

    /// A new download of the borrower starts at `first_height`: what an earlier one left under it
    /// is no longer wanted, and dropped when it arrives.
    pub fn discard_below(&self, first_height: u32) {
        let mut book = self.book();
        book.floor_height = first_height;
        book.wanted
            .retain(|height, _wanted| *height >= first_height);
        let kept = book.delivered.split_off(&first_height);
        let discarded = std::mem::replace(&mut book.delivered, kept);
        for dropped in discarded.values() {
            book.leave_out(dropped);
        }
    }

    /// Lends `peer` at most `budget` of the wanted blocks, the lowest first, never one it failed:
    /// the hashes to ask it for, now in flight from it.
    #[must_use]
    pub fn lend_to(&self, peer: PeerId, budget: usize, now: Instant) -> Vec<BlockHash> {
        self.book().lend_to(peer, budget, now)
    }

    /// One lending round: each of `peers` in turn, its lender's own blocks and those already lent
    /// to it counted.
    #[must_use]
    pub fn lend_round(
        &self,
        peers: &[PeerLoad],
        per_peer_limit: usize,
        now: Instant,
    ) -> Vec<LoanRequest> {
        let mut book = self.book();
        book.release_peers_other_than(peers);
        book.ask_blocking_blocks_elsewhere(peers, now);
        book.note_peers_on_time(peers);
        let lend = |locked: &mut LoanBook, peer, budget| locked.lend_to(peer, budget, now);
        let requests = book.requests_of_round(peers.iter().copied(), per_peer_limit, lend);
        drop(book);
        self.shared.write_signal.notify_all();
        requests
    }

    /// What goes ahead of the lender's own blocks: the blocks that hold the history back, to the
    /// least busy peers with room; then, as `priority` says, all the history a peer's budget
    /// leaves.
    #[must_use]
    pub fn lend_ahead(
        &self,
        peers: &[PeerLoad],
        priority: HistoryPriority,
        per_peer_limit: usize,
        now: Instant,
    ) -> Vec<LoanRequest> {
        let mut book = self.book();
        book.release_peers_other_than(peers);
        book.ask_blocking_blocks_elsewhere(peers, now);
        book.note_peers_on_time(peers);
        let mut requests = Vec::new();
        if let Some(lowest_delivered) = book.lowest_delivered_height() {
            let mut least_busy_first = peers.to_vec();
            least_busy_first.sort_by_key(|load| (load.active_in_flight, load.peer));
            requests = book.requests_of_round(
                least_busy_first.into_iter(),
                per_peer_limit,
                |locked, peer, budget| locked.lend_under(lowest_delivered, peer, budget, now),
            );
        }
        match priority {
            HistoryPriority::ActiveFirst => {}
            HistoryPriority::HalfThePeers => {
                let mut in_order = peers.to_vec();
                in_order.sort_by_key(|load| load.peer);
                let every_second = in_order.into_iter().skip(1).step_by(2);
                let lend = |locked: &mut LoanBook, peer, budget| locked.lend_to(peer, budget, now);
                requests.extend(book.requests_of_round(every_second, per_peer_limit, lend));
            }
        }
        drop(book);
        self.shared.write_signal.notify_all();
        requests
    }

    /// The blocks in flight from each peer for the borrower.
    #[must_use]
    pub fn lent_counts(&self) -> LentCounts {
        self.book().lent_counts()
    }

    /// The blocks in flight from `peer` for the borrower.
    #[must_use]
    pub fn lent_count_of(&self, peer: PeerId) -> usize {
        let lent_blocks = self.book().blocks_in_flight_by_peer();
        lent_blocks.get(&peer).copied().unwrap_or(0)
    }

    /// Offers the loan the `block` message `payload` from `peer`: taken when it answers a block
    /// lent to that peer, given back otherwise.
    #[must_use]
    pub fn deliver(&self, peer: PeerId, payload: Vec<u8>) -> Delivery {
        let Some(block_hash) = header_hash_of(&payload) else {
            return Delivery::NotLent(payload);
        };
        let mut book = self.book();
        if !book.is_lent_to(&block_hash, peer) {
            return Delivery::NotLent(payload);
        }
        book.on_trial.remove(&peer);
        let Some(request) = book.answered_request(block_hash, peer) else {
            return Delivery::Taken;
        };
        if book.is_closed || request.height < book.floor_height {
            return Delivery::Taken;
        }
        book.delivered_bytes = book.delivered_bytes.saturating_add(payload.len());
        book.sizes.note_delivered(payload.len());
        let delivery_time = request.sent_at.elapsed();
        book.usual_delivery_time.note(delivery_time);
        book.paces
            .entry(peer)
            .or_default()
            .note_delivery(delivery_time, request.place);
        book.delivered.insert(
            request.height,
            WaitingBlock {
                block_hash,
                bytes: WaitingBytes::InMemory(Arc::new(payload)),
                peer,
                refused_by: request.refused_by,
            },
        );
        drop(book);
        self.shared.delivered_signal.notify_all();
        self.shared.write_signal.notify_all();
        Delivery::Taken
    }

    /// `peer`'s `notfound` for `block_hashes`: those lent to it are wanted again, never from it.
    /// How many were lent.
    #[must_use]
    pub fn not_found(&self, peer: PeerId, block_hashes: &[BlockHash]) -> usize {
        let mut book = self.book();
        let mut lent_count: usize = 0;
        for block_hash in block_hashes {
            if book.late_requests.remove(&(*block_hash, peer)).is_some() {
                lent_count = lent_count.saturating_add(1);
                continue;
            }
            if !book.is_lent_to(block_hash, peer) {
                continue;
            }
            if let Some(request) = book.in_flight.remove(block_hash) {
                lent_count = lent_count.saturating_add(1);
                book.want_again(request.height, *block_hash, request.refused_by, peer);
            }
        }
        lent_count
    }

    /// `peer` left: the blocks lent to it are wanted again. Its going says nothing of the blocks,
    /// so another peer is asked, and it may be asked again should it come back.
    pub fn release_peer(&self, peer: PeerId) {
        let mut book = self.book();
        book.release_where(|lent_to| lent_to == peer);
        book.on_trial.remove(&peer);
        book.paces.remove(&peer);
    }

    /// The blocks lent that `lateness` finds late at `now`: wanted again, never from the late peer,
    /// which the lender leaves.
    #[must_use]
    pub fn release_overdue(&self, now: Instant, lateness: impl LatenessRule) -> Vec<OverdueLoan> {
        let mut book = self.book();
        let mut overdue = Vec::new();
        for (block_hash, request) in &book.in_flight {
            let waited = now.saturating_duration_since(request.sent_at);
            if lateness.is_late(request.peer, waited) {
                overdue.push(OverdueLoan {
                    peer: request.peer,
                    height: request.height,
                    block_hash: *block_hash,
                });
            }
        }
        // A copy already asked of another peer changes nothing for its block: only its peer is
        // late.
        for ((block_hash, peer), request) in &book.late_requests {
            let waited = now.saturating_duration_since(request.sent_at);
            if lateness.is_late(*peer, waited) {
                overdue.push(OverdueLoan {
                    peer: *peer,
                    height: request.height,
                    block_hash: *block_hash,
                });
            }
        }
        for late in &overdue {
            if book
                .late_requests
                .remove(&(late.block_hash, late.peer))
                .is_some()
            {
                continue;
            }
            let Some(request) = book.in_flight.remove(&late.block_hash) else {
                continue;
            };
            book.want_again(
                request.height,
                late.block_hash,
                request.refused_by,
                late.peer,
            );
        }
        overdue
    }

    /// The senders of bad copies the borrower named since the last call, with why: the lender
    /// leaves them, as it leaves the senders of its own bad copies.
    #[must_use]
    pub fn take_bad_senders(&self) -> Vec<(PeerId, DropCause)> {
        std::mem::take(&mut self.book().bad_senders)
    }
}

#[cfg(test)]
mod slow_peers;
#[cfg(test)]
mod trial_tests;
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256, MerkleRoot};

    use crate::block_sizes::PLACE_BYTES;

    use super::{
        DELIVERED_BUDGET_BYTES, Delivery, HistoryPriority, LentBlocks, LoanRequest, Outstanding,
        OverdueLoan, PeerLoad,
    };
    use crate::block_download::DownloadError;
    use crate::clock::Instant;
    use crate::misbehaviour::DropCause;
    use crate::peer_pool::PeerId;

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    /// The header of a block, by its nonce, and a `block` message holding it.
    fn block(nonce: u32) -> (BlockHash, Vec<u8>) {
        let header = BlockHeader {
            version: 4,
            previous_block_hash: BlockHash::from_hash(Hash256::ZERO),
            merkle_root: MerkleRoot::from_hash(Hash256::ZERO),
            time: 1_700_000_000,
            bits: 0x207f_ffff,
            nonce,
        };
        let mut payload = header.encode();
        payload.push(0);
        (header.block_hash(), payload)
    }

    const NO_WAIT: Duration = Duration::ZERO;

    #[test]
    fn passing_a_wanted_block_lent_then_delivered_reaches_the_borrower() {
        let loan = LentBlocks::new();
        let (block_hash, payload) = block(1);
        loan.want(10, block_hash);

        let lent = loan.lend_to(peer(1), 16, Instant::now());
        let delivery = loan.deliver(peer(1), payload.clone());
        let delivered = loan.take_delivered(10, NO_WAIT).unwrap();

        assert_eq!(lent, vec![block_hash]);
        assert_eq!(delivery, Delivery::Taken);
        assert_eq!(
            (delivered.height, delivered.block_hash, delivered.peer),
            (10, block_hash, peer(1))
        );
        assert_eq!(delivered.payload, payload);
    }

    /// A loan whose last blocks were small, and two hundred more to lend, `payload_bytes` each.
    fn loan_of_blocks_of(payload_bytes: usize) -> LentBlocks {
        let loan = LentBlocks::new();
        for height in 0..32 {
            let (block_hash, mut payload) = block(height);
            payload.resize(payload_bytes, 0);
            loan.want(height, block_hash);
            let _lent = loan.lend_to(peer(9), 1, Instant::now());
            assert_eq!(loan.deliver(peer(9), payload), Delivery::Taken);
            loan.take_delivered(height, NO_WAIT).unwrap();
            loan.note_good_copy(payload_bytes);
        }
        for height in 100..5_000 {
            loan.want(height, block(height).0);
        }
        loan
    }

    fn load_of(number: u64, active_in_flight: usize) -> PeerLoad {
        PeerLoad {
            peer: peer(number),
            active_in_flight,
        }
    }

    /// The blocks lent to each of `loads` in one round, and the places they then take.
    fn lent_in_a_round(loan: &LentBlocks, loads: &[PeerLoad]) -> Vec<(usize, usize)> {
        let round = loan.lend_round(loads, 16, Instant::now());
        let counts = loan.lent_counts();
        let mut lent = Vec::new();
        for load in loads {
            let request = round.iter().find(|request| request.peer == load.peer);
            let blocks = request.map_or(0, |request| request.block_hashes.len());
            lent.push((blocks, counts.count_of(load.peer)));
        }
        lent
    }

    /// Blocks of a few hundred bytes are lent many at a time, and take the places of the bytes they
    /// are: a peer full of the lender's own blocks still has one.
    #[test]
    fn passing_small_blocks_are_lent_many_to_a_place() {
        let loan = loan_of_blocks_of(300);

        let lent = lent_in_a_round(&loan, &[load_of(1, 0), load_of(2, 14), load_of(3, 16)]);

        assert_eq!(lent, vec![(128, 2), (128, 2), (64, 1)]);
        // Nothing more until some came.
        let again = lent_in_a_round(&loan, &[load_of(1, 0), load_of(2, 14), load_of(3, 16)]);
        assert_eq!(again, vec![(0, 2), (0, 2), (0, 1)]);
    }

    /// Blocks of today's size are lent one to a place, and none to a peer full of the lender's.
    #[test]
    fn neutral_large_blocks_take_a_place_each() {
        for payload_bytes in [PLACE_BYTES, 1_000_000] {
            let loan = loan_of_blocks_of(payload_bytes);

            let lent = lent_in_a_round(&loan, &[load_of(1, 0), load_of(2, 14), load_of(3, 16)]);

            assert_eq!(
                lent,
                vec![(16, 16), (2, 2), (0, 0)],
                "{payload_bytes} bytes"
            );
        }
    }

    /// Small copies that nobody found good yet prove nothing: a peer may have made them up.
    #[test]
    fn breaking_small_copies_not_checked_yet_do_not_open_the_places() {
        let loan = LentBlocks::new();
        for height in 0..100 {
            loan.want(height, block(height).0);
        }
        let _lent = loan.lend_to(peer(9), 1, Instant::now());
        let (_block_hash, payload) = block(0);
        assert_eq!(loan.deliver(peer(9), payload), Delivery::Taken);

        let lent = lent_in_a_round(&loan, &[load_of(1, 0), load_of(3, 16)]);

        assert_eq!(lent, vec![(16, 16), (0, 0)]);
    }

    /// Between the two, as many as fit in the bytes of a place.
    #[test]
    fn derived_the_blocks_of_a_place_follow_their_size() {
        for (payload_bytes, blocks_per_place) in [(1_000, 64), (4_096, 16), (20_000, 3)] {
            let loan = loan_of_blocks_of(payload_bytes);

            let lent = lent_in_a_round(&loan, &[load_of(1, 15)]);

            assert_eq!(lent, vec![(blocks_per_place, 1)], "{payload_bytes} bytes");
        }
    }

    /// A block lent to one peer, sent by another, is not the loan's: given back, as the lender's
    /// own download judges a block nobody asked of its sender.
    #[test]
    fn breaking_a_block_from_another_peer_than_the_one_asked_is_given_back() {
        let loan = LentBlocks::new();
        let (block_hash, payload) = block(1);
        loan.want(10, block_hash);
        let _lent_1 = loan.lend_to(peer(1), 16, Instant::now());

        let delivery = loan.deliver(peer(2), payload.clone());

        assert_eq!(delivery, Delivery::NotLent(payload));
        assert_eq!(loan.lent_count_of(peer(1)), 1);
    }

    /// A peer's budget bounds what it is lent, the lowest heights first, and a peer never gets a
    /// block it failed.
    #[test]
    fn neutral_a_peer_is_lent_its_budget_lowest_first_never_what_it_failed() {
        let loan = LentBlocks::new();
        for height in 1..=5 {
            loan.want(height, block(height).0);
        }
        let first_lent = loan.lend_to(peer(1), 2, Instant::now());
        let _not_found_1 = loan.not_found(peer(1), &[block(1).0]);

        let lent_again_to_failer = loan.lend_to(peer(1), 16, Instant::now());
        let lent_to_other = loan.lend_to(peer(2), 16, Instant::now());

        assert_eq!(first_lent, vec![block(1).0, block(2).0]);
        assert_eq!(
            lent_again_to_failer,
            vec![block(3).0, block(4).0, block(5).0]
        );
        assert_eq!(lent_to_other, vec![block(1).0]);
    }

    /// Lending then releasing a peer that left: its blocks are wanted again, from any peer, itself
    /// included.
    #[test]
    fn inverse_a_peer_that_leaves_gives_its_blocks_back() {
        let loan = LentBlocks::new();
        loan.want(1, block(1).0);
        loan.want(2, block(2).0);
        let _lent_2 = loan.lend_to(peer(1), 16, Instant::now());

        loan.release_peer(peer(1));

        assert_eq!(loan.lent_count_of(peer(1)), 0);
        assert_eq!(
            loan.lend_to(peer(1), 16, Instant::now()),
            vec![block(1).0, block(2).0]
        );
    }

    /// The whole life of a block: a late request and a bad copy put it back, never to the same
    /// peer.
    #[test]
    fn derived_late_and_bad_copies_go_to_other_peers_and_a_closed_loan_absorbs_arrivals() {
        let loan = LentBlocks::new();
        let (block_hash, payload) = block(7);
        let start = Instant::now();
        loan.want(7, block_hash);
        let _lent_4 = loan.lend_to(peer(1), 16, start);
        let overdue =
            loan.release_overdue(start + Duration::from_secs(61), Duration::from_secs(60));
        let lent_to_late_peer = loan.lend_to(peer(1), 16, start);
        let _lent_5 = loan.lend_to(peer(2), 16, start);
        let _delivery_1 = loan.deliver(peer(2), payload.clone());
        let delivered = loan.take_delivered(7, NO_WAIT).unwrap();
        loan.refuse_copy(
            delivered,
            DropCause::Download(DownloadError::HeightOverflow),
        );
        let lent_after_bad_copy = loan.lend_to(peer(2), 16, start);
        let lent_to_third = loan.lend_to(peer(3), 16, start);
        loan.close();
        let late_arrival = loan.deliver(peer(3), payload);

        assert_eq!(
            overdue,
            vec![OverdueLoan {
                peer: peer(1),
                height: 7,
                block_hash
            }]
        );
        assert_eq!(lent_to_late_peer, Vec::new());
        assert_eq!(lent_after_bad_copy, Vec::new());
        assert_eq!(lent_to_third, vec![block_hash]);
        assert_eq!(
            loan.take_bad_senders(),
            vec![(peer(2), DropCause::Download(DownloadError::HeightOverflow))]
        );
        assert_eq!(late_arrival, Delivery::Taken);
        assert!(!loan.is_open());
        assert_eq!(
            loan.outstanding(),
            Outstanding {
                block_count: 0,
                delivered_count: 0,
                delivered_bytes: 0
            }
        );
    }

    /// A lending round gives each peer what its budget leaves once its lender's own blocks and
    /// those already lent to it are counted: a peer full of its lender's blocks gets none.
    #[test]
    fn neutral_a_round_lends_only_what_each_budget_leaves_after_the_active_blocks() {
        let loan = LentBlocks::new();
        for height in 1..=40 {
            loan.want(height, block(height).0);
        }
        let start = Instant::now();
        let _lent_3 = loan.lend_to(peer(3), 3, start);
        let loads = [
            PeerLoad {
                peer: peer(1),
                active_in_flight: 14,
            },
            PeerLoad {
                peer: peer(2),
                active_in_flight: 16,
            },
            PeerLoad {
                peer: peer(3),
                active_in_flight: 0,
            },
        ];

        let round = loan.lend_round(&loads, 16, start);

        let hashes = |heights: std::ops::RangeInclusive<u32>| -> Vec<BlockHash> {
            heights.map(|height| block(height).0).collect()
        };
        assert_eq!(
            round,
            vec![
                LoanRequest {
                    peer: peer(1),
                    block_hashes: hashes(4..=5)
                },
                LoanRequest {
                    peer: peer(3),
                    block_hashes: hashes(6..=18)
                },
            ]
        );
        let counts = loan.lent_counts();
        assert_eq!(
            (
                counts.count_of(peer(1)),
                counts.count_of(peer(2)),
                counts.count_of(peer(3))
            ),
            (2, 0, 16)
        );
    }

    /// A new download of the borrower, from a higher height, drops what an earlier one left under
    /// it.
    #[test]
    fn derived_a_new_download_drops_what_an_earlier_one_left_under_its_start() {
        let loan = LentBlocks::new();
        let start = Instant::now();
        for height in 1..=4 {
            loan.want(height, block(height).0);
        }
        let _lent_two = loan.lend_to(peer(1), 2, start);
        let _delivery_one = loan.deliver(peer(1), block(1).1);

        loan.discard_below(3);
        let late_arrival = loan.deliver(peer(1), block(2).1);
        loan.want(2, block(2).0);

        assert_eq!(late_arrival, Delivery::Taken);
        assert_eq!(loan.take_delivered(2, NO_WAIT), None);
        assert_eq!(
            loan.outstanding(),
            Outstanding {
                block_count: 2,
                delivered_count: 0,
                delivered_bytes: 0
            }
        );
        assert_eq!(
            loan.lend_to(peer(2), 16, start),
            vec![block(3).0, block(4).0]
        );
    }

    /// A block message of `size_bytes` bytes for the block of `nonce`.
    fn sized_block(nonce: u32, size_bytes: usize) -> (BlockHash, Vec<u8>) {
        let (block_hash, mut payload) = block(nonce);
        payload.resize(size_bytes, 0);
        (block_hash, payload)
    }

    /// Lends `peer` at most `budget` blocks, and delivers each with `size_bytes` bytes.
    fn lend_and_deliver(
        loan: &LentBlocks,
        peer_number: u64,
        budget: usize,
        size_bytes: usize,
    ) -> usize {
        let lent = loan.lend_to(peer(peer_number), budget, Instant::now());
        for block_hash in &lent {
            for nonce in 1..=40 {
                let (candidate, payload) = sized_block(nonce, size_bytes);
                if candidate == *block_hash {
                    let _delivery = loan.deliver(peer(peer_number), payload);
                }
            }
        }
        lent.len()
    }

    /// Blocks delivered that fill the budget of bytes stop the lending of the blocks above them:
    /// the borrowed blocks wait in a bounded memory, whatever the window holds.
    #[test]
    fn breaking_a_full_budget_lends_nothing_above_the_delivered_blocks() {
        let loan = LentBlocks::new();
        let half_budget_and_more = DELIVERED_BUDGET_BYTES / 2 + 1;
        for height in 1..=4 {
            loan.want(height, sized_block(height, 0).0);
        }
        let lent_first = lend_and_deliver(&loan, 1, 2, half_budget_and_more);

        let lent_then = loan.lend_to(peer(2), 16, Instant::now());

        assert_eq!(lent_first, 2);
        assert!(loan.outstanding().delivered_bytes > DELIVERED_BUDGET_BYTES);
        assert_eq!(lent_then, Vec::new());
    }

    /// A block the borrower waits for under every block delivered is lent even with the budget
    /// full: the borrower could otherwise wait for ever behind blocks it cannot take yet.
    #[test]
    fn neutral_a_hole_under_the_delivered_blocks_is_lent_with_a_full_budget() {
        let loan = LentBlocks::new();
        let half_budget_and_more = DELIVERED_BUDGET_BYTES / 2 + 1;
        loan.want(1, sized_block(1, 0).0);
        let _lent_hole = loan.lend_to(peer(1), 1, Instant::now());
        for height in 2..=3 {
            loan.want(height, sized_block(height, 0).0);
        }
        let _filled = lend_and_deliver(&loan, 2, 2, half_budget_and_more);
        let _not_found = loan.not_found(peer(1), &[sized_block(1, 0).0]);

        let lent_to_other = loan.lend_to(peer(3), 16, Instant::now());

        assert_eq!(lent_to_other, vec![sized_block(1, 0).0]);
    }

    /// Heights 1 to `count` wanted; the first lent to peer 1, the others to peer 2, which delivers
    /// them: the first one holds them all back since `start`.
    fn loan_held_back_by_peer_1(count: u32, start: Instant) -> LentBlocks {
        let loan = LentBlocks::new();
        for height in 1..=count {
            loan.want(height, block(height).0);
        }
        let _to_the_slow_peer = loan.lend_to(peer(1), 1, start);
        for block_hash in loan.lend_to(peer(2), 16, start) {
            let payload = (1..=count)
                .map(block)
                .find(|(candidate, _payload)| *candidate == block_hash)
                .unwrap()
                .1;
            let _delivery = loan.deliver(peer(2), payload);
        }
        loan
    }

    fn idle(number: u64) -> PeerLoad {
        PeerLoad {
            peer: peer(number),
            active_in_flight: 0,
        }
    }

    /// Two seconds past the moment the block is found to hold the others back.
    fn lend_until_the_wait_runs_out(
        loan: &LentBlocks,
        peers: &[PeerLoad],
        start: Instant,
    ) -> Vec<LoanRequest> {
        let first_look = start + Duration::from_secs(1);
        let before = loan.lend_ahead(peers, HistoryPriority::ActiveFirst, 16, first_look);
        assert_eq!(before, Vec::new());
        let later = first_look + Duration::from_secs(3);
        loan.lend_ahead(peers, HistoryPriority::ActiveFirst, 16, later)
    }

    /// One block kept by its peer, everything above it delivered: the history must not stand still.
    #[test]
    fn passing_a_block_that_holds_the_others_back_is_asked_of_another_peer() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let peers = [idle(1), idle(2)];

        let asked = lend_until_the_wait_runs_out(&loan, &peers, start);
        let delivery = loan.deliver(peer(2), block(1).1);

        assert_eq!(
            asked,
            vec![LoanRequest {
                peer: peer(2),
                block_hashes: vec![block(1).0]
            }]
        );
        assert_eq!(delivery, Delivery::Taken);
        for height in 1..=10 {
            assert!(loan.take_delivered(height, NO_WAIT).is_some(), "{height}");
        }
    }

    /// While the other peers have historical blocks to give, only the one that holds the others
    /// back is asked twice.
    #[test]
    fn neutral_one_copy_at_a_time_while_other_blocks_may_be_lent() {
        let start = Instant::now();
        let loan = LentBlocks::new();
        for height in 1..=6 {
            loan.want(height, block(height).0);
        }
        let _to_the_slow_peer = loan.lend_to(peer(1), 3, start);
        let _to_the_other = loan.lend_to(peer(2), 1, start);
        let _delivery = loan.deliver(peer(2), block(4).1);

        let asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);

        assert_eq!(
            asked,
            vec![LoanRequest {
                peer: peer(2),
                block_hashes: vec![block(1).0]
            }]
        );
    }

    /// A slow peer is lent nothing until it gave what it owes: lent the next blocks meanwhile, it
    /// held the history back again with each.
    #[test]
    fn breaking_a_late_peer_is_lent_nothing_until_it_gave_what_it_owes() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let _asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);
        for height in 11..=14 {
            loan.want(height, block(height).0);
        }

        // The other one has no room: the blocks wait for it all the same.
        let busy = PeerLoad {
            peer: peer(2),
            active_in_flight: 16,
        };

        let while_late = loan.lend_round(&[idle(1), busy], 16, start);
        let _late = loan.deliver(peer(1), block(1).1);
        let once_given = loan.lend_round(&[idle(1), busy], 16, start);

        let next_blocks = (11..=14).map(|height| block(height).0).collect();
        assert_eq!(while_late, Vec::new());
        assert_eq!(
            once_given,
            vec![LoanRequest {
                peer: peer(1),
                block_hashes: next_blocks
            }]
        );
    }

    /// When every peer owes a late block, or when those on time do not have a block, the late ones
    /// are lent it: the history stood until one of them left.
    #[test]
    fn inverse_a_block_only_late_peers_may_give_is_lent_to_them() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let _asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);
        let to_peer_1 = |height| {
            vec![LoanRequest {
                peer: peer(1),
                block_hashes: vec![block(height).0],
            }]
        };

        loan.want(11, block(11).0);
        let with_nobody_on_time = loan.lend_round(&[idle(1)], 16, start);
        loan.want(12, block(12).0);
        let _to_the_one_on_time = loan.lend_round(&[idle(1), idle(2)], 16, start);
        let given_back = loan.not_found(peer(2), &[block(12).0]);
        let without_it_elsewhere = loan.lend_round(&[idle(1), idle(2)], 16, start);

        assert_eq!(with_nobody_on_time, to_peer_1(11));
        assert_eq!(given_back, 1);
        assert_eq!(without_it_elsewhere, to_peer_1(12));
    }

    /// The other blocks a late peer was already asked for do not each cost a wait: the next one
    /// that holds the others back is asked again at the next round.
    #[test]
    fn derived_the_next_block_of_a_late_peer_is_asked_again_without_a_wait() {
        let start = Instant::now();
        let loan = LentBlocks::new();
        for height in 1..=6 {
            loan.want(height, block(height).0);
        }
        let _to_the_slow_peer = loan.lend_to(peer(1), 3, start);
        let _to_the_other = loan.lend_to(peer(2), 1, start);
        let _delivery = loan.deliver(peer(2), block(4).1);
        let peers = [idle(1), idle(2)];
        let first = lend_until_the_wait_runs_out(&loan, &peers, start);
        let _second_copy = loan.deliver(peer(2), block(1).1);
        let _taken = loan.take_delivered(1, NO_WAIT);

        let just_after = start + Duration::from_secs(4) + Duration::from_millis(1);
        let next = loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, 16, just_after);

        let to_peer_2 = |height| {
            vec![LoanRequest {
                peer: peer(2),
                block_hashes: vec![block(height).0],
            }]
        };
        assert_eq!(first, to_peer_2(1));
        assert_eq!(next, to_peer_2(2));
    }

    /// However many peers keep it, a historical block is asked of three at once at most.
    #[test]
    fn breaking_a_historical_block_is_asked_of_three_peers_at_most() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let peers: Vec<PeerLoad> = (1..=8).map(idle).collect();
        let mut asked_count = 1;

        for second in 1..=1_000 {
            let now = start + Duration::from_secs(second);
            for request in loan.lend_ahead(&peers, HistoryPriority::ActiveFirst, 16, now) {
                assert_eq!(request.block_hashes, vec![block(1).0]);
                asked_count += 1;
            }
        }

        assert_eq!(asked_count, 3);
    }

    /// The blocks a silent peer owes in a row are asked again together, not one wait each.
    #[test]
    fn derived_every_block_a_peer_holds_back_is_asked_again_at_once() {
        let start = Instant::now();
        let loan = LentBlocks::new();
        for height in 1..=5 {
            loan.want(height, block(height).0);
        }
        let _to_the_slow_peer = loan.lend_to(peer(1), 3, start);
        let _to_the_other = loan.lend_to(peer(2), 1, start);
        let _delivery = loan.deliver(peer(2), block(4).1);
        let _to_the_slow_peer_too = loan.lend_to(peer(1), 1, start);

        let asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);

        assert_eq!(
            asked,
            vec![LoanRequest {
                peer: peer(2),
                block_hashes: vec![block(1).0, block(2).0, block(3).0]
            }]
        );
        assert_eq!(loan.lent_count_of(peer(1)), 4);
    }

    /// The late copy of the first peer is still an answer to a request: it is taken and dropped
    /// once the block came from another, never held against its sender.
    #[test]
    fn breaking_a_late_copy_of_a_block_already_there_is_absorbed() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let _asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);
        assert_eq!(loan.lent_count_of(peer(1)), 1);
        let _from_the_second = loan.deliver(peer(2), block(1).1);
        let held_before = loan.outstanding();

        let late = loan.deliver(peer(1), block(1).1);
        let once_more = loan.deliver(peer(1), block(1).1);

        assert_eq!(late, Delivery::Taken);
        assert_eq!(loan.outstanding(), held_before);
        assert_eq!(loan.lent_count_of(peer(1)), 0);
        assert_eq!(once_more, Delivery::NotLent(block(1).1));
    }

    /// The other order: the first peer's copy comes before the second's, and serves.
    #[test]
    fn inverse_a_late_copy_that_comes_first_is_the_one_taken() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        let _asked = lend_until_the_wait_runs_out(&loan, &[idle(1), idle(2)], start);

        let _late = loan.deliver(peer(1), block(1).1);
        let taken = loan.take_delivered(1, NO_WAIT).unwrap();
        let second = loan.deliver(peer(2), block(1).1);

        assert_eq!(taken.peer, peer(1));
        assert_eq!(second, Delivery::Taken);
        assert_eq!(loan.take_delivered(1, NO_WAIT), None);
        assert_eq!(loan.lent_count_of(peer(2)), 0);
    }

    /// Nothing is asked twice while the block has not held the others back for the wait, nor when
    /// it is the last one asked: what is above it is still on its way.
    #[test]
    fn neutral_a_block_on_its_way_is_asked_of_one_peer_only() {
        let start = Instant::now();
        let loan = LentBlocks::new();
        loan.want(1, block(1).0);
        loan.want(2, block(2).0);
        let _to_1 = loan.lend_to(peer(1), 1, start);
        let _to_2 = loan.lend_to(peer(2), 1, start);
        let much_later = start + Duration::from_secs(60);

        let nothing_above = loan.lend_ahead(
            &[idle(1), idle(2)],
            HistoryPriority::ActiveFirst,
            16,
            much_later,
        );

        assert_eq!(nothing_above, Vec::new());
        assert_eq!(loan.lent_count_of(peer(1)), 1);
    }

    /// A block given back by a peer that left goes to the first peer with room, ahead of the active
    /// chainstate's: it found none for as long as those filled every budget.
    #[test]
    fn passing_a_hole_goes_ahead_of_the_active_chainstates_blocks() {
        let start = Instant::now();
        let loan = loan_held_back_by_peer_1(10, start);
        loan.want(11, block(11).0);
        loan.release_peer(peer(1));
        let nearly_full = |number, active_in_flight| PeerLoad {
            peer: peer(number),
            active_in_flight,
        };

        let asked = loan.lend_ahead(
            &[nearly_full(2, 16), nearly_full(3, 15), nearly_full(4, 14)],
            HistoryPriority::ActiveFirst,
            16,
            start,
        );

        assert_eq!(
            asked,
            vec![LoanRequest {
                peer: peer(4),
                block_hashes: vec![block(1).0]
            }]
        );
    }

    /// While the active chainstate has blocks enough, every second peer serves the history first; a
    /// peer alone stays with the active chainstate.
    #[test]
    fn derived_the_history_goes_first_for_half_of_the_peers_when_the_active_one_can_wait() {
        let start = Instant::now();
        let loan = LentBlocks::new();
        for height in 1..=20 {
            loan.want(height, block(height).0);
        }
        let priority = HistoryPriority::HalfThePeers;

        let alone = loan.lend_ahead(&[idle(1)], priority, 4, start);
        let asked = loan.lend_ahead(&[idle(4), idle(1), idle(3), idle(2)], priority, 4, start);

        let peers_asked: Vec<PeerId> = asked.iter().map(|request| request.peer).collect();
        assert_eq!(alone, Vec::new());
        assert_eq!(peers_asked, vec![peer(2), peer(4)]);
        assert!(asked.iter().all(|request| request.block_hashes.len() == 4));
    }

    /// The blocks in flight count at the mean size of those delivered: after one block of eight
    /// mebibytes, the budget of sixty-four leaves room for seven more.
    #[test]
    fn derived_blocks_in_flight_count_at_the_mean_size_of_those_delivered() {
        let loan = LentBlocks::new();
        let block_bytes = DELIVERED_BUDGET_BYTES / 8;
        for height in 1..=20 {
            loan.want(height, sized_block(height, 0).0);
        }
        let _first_lent = loan.lend_to(peer(1), 1, Instant::now());
        let (_hash, payload) = sized_block(1, block_bytes);
        let _delivery = loan.deliver(peer(1), payload);

        let lent = loan.lend_to(peer(2), 16, Instant::now());

        assert_eq!(lent.len(), 7);
    }
}
