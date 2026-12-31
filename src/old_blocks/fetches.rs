//! The old blocks being asked of the peers: which one, of whom, since when. Few at a time, one from
//! each peer, so many a minute: the peers are asked a favour.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::mpsc::Sender;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;

use crate::clock::Instant;
use crate::peer_pool::{HistoryPeer, PeerId};
use crate::receipt_check::CopyRefusal;
use crate::services::requests::RequestFailure;

/// The blocks on their way at once, from all the peers.
const MOST_ON_THEIR_WAY: usize = 4;
/// The blocks asked for in a minute.
const MOST_IN_A_MINUTE: usize = 60;
const ONE_MINUTE: Duration = Duration::from_secs(60);
/// How long a peer has a block to itself, before a second one is asked for it.
const SECOND_PEER_AFTER: Duration = Duration::from_secs(3);
/// The peers asked for the same block at the same time, those that seem mute left out.
const MOST_PEERS_FOR_A_BLOCK: usize = 2;
/// How long a peer may take before it no longer keeps another from being asked. On a slow line, its copy
/// may still be on its way: it is taken when it comes.
const SEEMS_MUTE_AFTER: Duration = Duration::from_secs(10);
/// How long whoever wants a block waits for it.
pub const CALLER_PATIENCE: Duration = Duration::from_secs(20);
/// How long a peer named by the operator has to give a block, before the node leaves it: the time
/// between two blocks.
const NAMED_PEER_PATIENCE: Duration = Duration::from_mins(10);
/// How long a copy asked for may still come once nobody waits for it: known for what it is, it is not
/// taken for a new block.
const LATE_COPY_PATIENCE: Duration = Duration::from_mins(10);

/// Who is asked for an old block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSource {
    /// Any peer that has the whole chain: the answer comes once the block is here.
    AnyPeer,
    /// The peer of this number, at once: the answer comes as soon as it is asked.
    Peer(u64),
}

/// A block wanted, and who to answer.
#[derive(Debug)]
pub struct FetchOldBlock {
    pub block_hash: BlockHash,
    pub height: u32,
    pub source: BlockSource,
    pub reply: Sender<Result<(), FetchRefusal>>,
}

/// Why an old block did not come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchRefusal {
    /// No peer with the whole chain was free.
    NoPeer,
    /// The peers asked did not give it in time.
    TooLate,
    /// More blocks were asked for than the node asks of its peers in a minute.
    TooMany,
    /// Enough calls wait for an old block already.
    EnoughWait,
    /// It came, and the disk refused it.
    NotKept(String),
    /// The peer named is not connected.
    UnknownPeer,
    /// The peer named does not give the witnesses of its blocks.
    PeerWithoutWitnesses,
    /// The node does not follow the chain yet, or no longer.
    NotFollowing(RequestFailure),
}

impl fmt::Display for FetchRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchRefusal::NoPeer => {
                formatter.write_str("no connected peer that has the whole chain is free")
            }
            FetchRefusal::TooLate => formatter.write_str("no peer gave it in time"),
            FetchRefusal::TooMany => write!(
                formatter,
                "the node asks its peers for {MOST_IN_A_MINUTE} old blocks a minute at most"
            ),
            FetchRefusal::EnoughWait => formatter
                .write_str("enough calls wait for an old block already, ask again in a moment"),
            FetchRefusal::NotKept(reason) => write!(formatter, "it could not be kept: {reason}"),
            FetchRefusal::UnknownPeer => formatter.write_str("Peer does not exist"),
            FetchRefusal::PeerWithoutWitnesses => formatter.write_str("Pre-SegWit peer"),
            FetchRefusal::NotFollowing(failure) => write!(formatter, "{failure}"),
        }
    }
}

impl std::error::Error for FetchRefusal {}

/// A block a peer gave, once looked at.
#[derive(Debug)]
pub struct CheckedOldBlock {
    pub peer: PeerId,
    pub block_hash: BlockHash,
    pub outcome: CheckOutcome,
}

/// What came of it.
#[derive(Debug)]
pub enum CheckOutcome {
    /// It is the block, and it is kept.
    Kept,
    /// It is the block, and the disk refused it.
    NotKept(String),
    /// It is not: the peer lied, or its copy is damaged.
    Refused(CopyRefusal),
}

/// A block a peer sent, to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldBlockGiven {
    pub block_hash: BlockHash,
    pub height: u32,
}

/// A request to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OldBlockRequest {
    pub peer: PeerId,
    pub block_hash: BlockHash,
}

/// A peer named by the operator that did not give the block in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LateNamedPeer {
    pub peer: PeerId,
    pub block_hash: BlockHash,
    pub height: u32,
}

#[derive(Debug)]
struct Caller {
    reply: Sender<Result<(), FetchRefusal>>,
    waits_until: Instant,
}

#[derive(Debug, Clone, Copy)]
struct SentRequest {
    peer: PeerId,
    sent_at: Instant,
}

impl SentRequest {
    fn seems_mute(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.sent_at) >= SEEMS_MUTE_AFTER
    }
}

#[derive(Debug)]
struct WantedBlock {
    block_hash: BlockHash,
    height: u32,
    callers: Vec<Caller>,
    requests: Vec<SentRequest>,
    /// The peers that did not have it, or gave another one: not asked again.
    refused_by: Vec<PeerId>,
    /// The peer named by the operator.
    named_peer: Option<PeerId>,
    /// Whether a copy of it is being looked at.
    is_being_checked: bool,
}

impl WantedBlock {
    fn new(block_hash: BlockHash, height: u32) -> WantedBlock {
        WantedBlock {
            block_hash,
            height,
            callers: Vec::new(),
            requests: Vec::new(),
            refused_by: Vec::new(),
            named_peer: None,
            is_being_checked: false,
        }
    }

    fn is_asked_of(&self, peer: PeerId) -> bool {
        self.requests.iter().any(|request| request.peer == peer)
    }

    /// The peers that may be sending it at `now`.
    fn on_its_way(&self, now: Instant) -> usize {
        let expected = self
            .requests
            .iter()
            .filter(|request| !request.seems_mute(now));
        expected.count()
    }

    /// Whether one more peer is asked for it at `now`.
    fn needs_a_peer(&self, now: Instant) -> bool {
        if self.is_being_checked || self.callers.is_empty() {
            return false;
        }
        let Some(last) = self.requests.last() else {
            return true;
        };
        let has_waited = now.saturating_duration_since(last.sent_at) >= SECOND_PEER_AFTER;
        has_waited && self.on_its_way(now) < MOST_PEERS_FOR_A_BLOCK
    }

    /// Whether nobody was asked for it yet.
    fn needs_a_first_request(&self) -> bool {
        self.requests.is_empty() && !self.is_being_checked
    }

    /// Whether nobody waits for it any more, and no peer named by the operator still has to give it.
    fn is_over(&self) -> bool {
        let is_named_pending = self
            .named_peer
            .is_some_and(|named_peer| self.is_asked_of(named_peer));
        self.callers.is_empty() && !self.is_being_checked && !is_named_pending
    }

    fn answer(&mut self, answer: &Result<(), FetchRefusal>) {
        for caller in self.callers.drain(..) {
            // A caller gone meanwhile needs no answer.
            caller.reply.send(answer.clone()).ok();
        }
    }
}

/// A copy asked for that nobody waits for any more: another peer gave the block, or it is late.
#[derive(Debug, Clone, Copy)]
struct LateCopy {
    peer: PeerId,
    block_hash: BlockHash,
    height: u32,
    /// Whether the block is here: the copy is then of no use.
    is_block_here: bool,
    expected_until: Instant,
}

/// The old blocks wanted, in the order they were asked for.
#[derive(Debug, Default)]
pub struct OldBlockFetches {
    wanted: Vec<WantedBlock>,
    late_copies: Vec<LateCopy>,
    /// When the requests of the last minute were sent.
    sent_lately: VecDeque<Instant>,
    /// When each peer was last asked: the one left alone for the longest comes first.
    last_asked: HashMap<PeerId, Instant>,
}

impl OldBlockFetches {
    /// Whether nothing is wanted nor on its way: the usual case, which costs one look.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.wanted.is_empty() && self.late_copies.is_empty()
    }

    /// Wants `block_hash` from any peer: whoever asked for the same block already shares the
    /// request. Refused at once when the limit of the minute keeps it from being asked for in time.
    pub fn want(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        reply: Sender<Result<(), FetchRefusal>>,
        now: Instant,
    ) {
        if !self.is_asked_in_time(&block_hash, now) {
            // A caller gone meanwhile needs no answer.
            reply.send(Err(FetchRefusal::TooMany)).ok();
            return;
        }
        let caller = Caller {
            reply,
            waits_until: now + CALLER_PATIENCE,
        };
        self.change_wanted(block_hash, height, |block| block.callers.push(caller));
    }

    /// Whether a request for `block_hash` leaves before its caller's patience ends, the blocks wanted
    /// before it being asked for first.
    fn is_asked_in_time(&mut self, block_hash: &BlockHash, now: Instant) -> bool {
        self.forget_old_requests(now);
        let mut ahead = 0_usize;
        for block in &self.wanted {
            if block.block_hash == *block_hash {
                break;
            }
            if block.needs_a_first_request() {
                ahead = ahead.saturating_add(1);
            }
        }
        let is_on_its_way = self
            .wanted
            .iter()
            .any(|block| block.block_hash == *block_hash && !block.needs_a_first_request());
        let free = MOST_IN_A_MINUTE.saturating_sub(self.sent_lately.len());
        let Some(place) = ahead.checked_sub(free) else {
            return true;
        };
        let frees_in_time = self
            .sent_lately
            .get(place)
            .is_some_and(|sent_at| *sent_at + ONE_MINUTE < now + CALLER_PATIENCE);
        is_on_its_way || frees_in_time
    }

    /// Forgets the requests older than a minute.
    fn forget_old_requests(&mut self, now: Instant) {
        while let Some(oldest) = self.sent_lately.front() {
            if now.saturating_duration_since(*oldest) < ONE_MINUTE {
                break;
            }
            self.sent_lately.pop_front();
        }
    }

    /// Notes that the operator had `peer` asked for `block_hash`: the answers of the peers asked
    /// before are ignored.
    pub fn note_named(&mut self, block_hash: BlockHash, height: u32, peer: PeerId, now: Instant) {
        self.change_wanted(block_hash, height, |block| {
            block.named_peer = Some(peer);
            block.requests = vec![SentRequest { peer, sent_at: now }];
        });
        self.note_sent(peer, now);
    }

    /// Changes what is known of the block `block_hash`, wanted from now on if it was not.
    fn change_wanted(
        &mut self,
        block_hash: BlockHash,
        height: u32,
        change: impl FnOnce(&mut WantedBlock),
    ) {
        let known = self
            .wanted
            .iter_mut()
            .find(|block| block.block_hash == block_hash);
        if let Some(block) = known {
            change(block);
            return;
        }
        let mut added = WantedBlock::new(block_hash, height);
        change(&mut added);
        self.wanted.push(added);
    }

    fn note_sent(&mut self, peer: PeerId, now: Instant) {
        self.sent_lately.push_back(now);
        self.last_asked.insert(peer, now);
    }

    /// The requests to send at `now`, to some of `peers`, which say they have the whole chain. Those
    /// who waited long enough are answered.
    pub fn next_requests(&mut self, peers: &[HistoryPeer], now: Instant) -> Vec<OldBlockRequest> {
        self.answer_the_late(peers, now);
        self.put_aside_the_blocks_nobody_waits_for(now);
        self.forget_old_requests(now);
        let mut next = Vec::new();
        for position in 0..self.wanted.len() {
            let is_full = self.on_their_way(now) >= MOST_ON_THEIR_WAY
                || self.sent_lately.len() >= MOST_IN_A_MINUTE;
            if is_full {
                break;
            }
            if let Some(request) = self.request_for(position, peers, now) {
                next.push(request);
            }
        }
        self.last_asked
            .retain(|asked, _asked_at| peers.iter().any(|known| known.peer == *asked));
        next
    }

    /// The copies of the blocks that nobody waits for any more may still come.
    fn put_aside_the_blocks_nobody_waits_for(&mut self, now: Instant) {
        let (over, wanted) = std::mem::take(&mut self.wanted)
            .into_iter()
            .partition(WantedBlock::is_over);
        self.wanted = wanted;
        let over: Vec<WantedBlock> = over;
        for block in &over {
            self.expect_late_copies_of(block, HereOrNot::NotHere, now);
        }
        self.late_copies.retain(|copy| now < copy.expected_until);
    }

    fn expect_late_copies_of(&mut self, block: &WantedBlock, is_here: HereOrNot, now: Instant) {
        for request in &block.requests {
            self.late_copies.push(LateCopy {
                peer: request.peer,
                block_hash: block.block_hash,
                height: block.height,
                is_block_here: is_here == HereOrNot::Here,
                expected_until: now + LATE_COPY_PATIENCE,
            });
        }
    }

    fn on_their_way(&self, now: Instant) -> usize {
        self.wanted.iter().map(|block| block.on_its_way(now)).sum()
    }

    /// Whether `peer` still has not given a block that another gave, or that nobody waits for any more.
    fn owes_a_copy(&self, peer: PeerId) -> bool {
        self.late_copies.iter().any(|copy| copy.peer == peer)
    }

    /// The request of the block at `position`, if one more peer is to be asked and one is free. Whoever
    /// comes may promise the whole chain and give nothing: those that gave blocks go first.
    fn request_for(
        &mut self,
        position: usize,
        peers: &[HistoryPeer],
        now: Instant,
    ) -> Option<OldBlockRequest> {
        let block = self.wanted.get(position)?;
        if !block.needs_a_peer(now) {
            return None;
        }
        let is_free = |known: &&HistoryPeer| {
            let is_busy = self
                .wanted
                .iter()
                .any(|other| other.is_asked_of(known.peer));
            !is_busy && !block.refused_by.contains(&known.peer)
        };
        let peer = peers
            .iter()
            .filter(is_free)
            .min_by_key(|known| {
                (
                    self.owes_a_copy(known.peer),
                    known.record,
                    self.last_asked.get(&known.peer).copied(),
                )
            })
            .map(|known| known.peer)?;
        let block_hash = block.block_hash;
        self.wanted
            .get_mut(position)?
            .requests
            .push(SentRequest { peer, sent_at: now });
        self.note_sent(peer, now);
        Some(OldBlockRequest { peer, block_hash })
    }

    /// Answers those whose patience ended, with what kept their block from coming.
    fn answer_the_late(&mut self, peers: &[HistoryPeer], now: Instant) {
        let is_over_the_limit = self.sent_lately.len() >= MOST_IN_A_MINUTE;
        for block in &mut self.wanted {
            let was_asked = !block.requests.is_empty() || !block.refused_by.is_empty();
            let refusal = if was_asked {
                FetchRefusal::TooLate
            } else if is_over_the_limit && !peers.is_empty() {
                FetchRefusal::TooMany
            } else {
                FetchRefusal::NoPeer
            };
            block.callers.retain(|caller| {
                let is_waiting = now < caller.waits_until;
                if !is_waiting {
                    // A caller gone meanwhile needs no answer.
                    caller.reply.send(Err(refusal.clone())).ok();
                }
                is_waiting
            });
        }
    }

    /// The peers named by the operator that did not give their block in time, forgotten.
    pub fn take_late_named_peers(&mut self, now: Instant) -> Vec<LateNamedPeer> {
        let mut late = Vec::new();
        for block in &mut self.wanted {
            let (block_hash, height, named_peer) =
                (block.block_hash, block.height, block.named_peer);
            block.requests.retain(|request| {
                let waited = now.saturating_duration_since(request.sent_at);
                let is_late = named_peer == Some(request.peer) && waited >= NAMED_PEER_PATIENCE;
                if is_late {
                    late.push(LateNamedPeer {
                        peer: request.peer,
                        block_hash,
                        height,
                    });
                }
                !is_late
            });
        }
        late
    }

    /// The old block `block_hash` that `peer` just sent, when it was asked for it: to look at, unless
    /// a copy is being looked at already.
    pub fn take_given(&mut self, peer: PeerId, block_hash: &BlockHash) -> GivenBlock {
        let asked = self
            .wanted
            .iter_mut()
            .find(|block| block.block_hash == *block_hash && block.is_asked_of(peer));
        let Some(block) = asked else {
            return self.take_late(peer, block_hash);
        };
        block.requests.retain(|request| request.peer != peer);
        if block.is_being_checked {
            return GivenBlock::OneMoreCopy;
        }
        block.is_being_checked = true;
        GivenBlock::ToCheck(OldBlockGiven {
            block_hash: *block_hash,
            height: block.height,
        })
    }

    /// A copy that came after everybody: looked at when the block is not here, left unread otherwise. The
    /// peer did what it was asked.
    fn take_late(&mut self, peer: PeerId, block_hash: &BlockHash) -> GivenBlock {
        let is_that_copy = |copy: &LateCopy| copy.peer == peer && copy.block_hash == *block_hash;
        let Some(position) = self.late_copies.iter().position(is_that_copy) else {
            return GivenBlock::NotAsked;
        };
        let copy = self.late_copies.remove(position);
        if copy.is_block_here {
            return GivenBlock::OneMoreCopy;
        }
        GivenBlock::ToCheck(OldBlockGiven {
            block_hash: copy.block_hash,
            height: copy.height,
        })
    }

    /// Takes the verdict on a copy: whoever waited is answered, unless the copy was refused, and
    /// another peer is then asked.
    pub fn note_checked(&mut self, checked: &CheckedOldBlock, now: Instant) {
        let position = self
            .wanted
            .iter()
            .position(|block| block.block_hash == checked.block_hash);
        let Some(position) = position else {
            return;
        };
        let answer = match &checked.outcome {
            CheckOutcome::Refused(_) => {
                if let Some(block) = self.wanted.get_mut(position) {
                    block.is_being_checked = false;
                    block.refused_by.push(checked.peer);
                }
                return;
            }
            CheckOutcome::Kept => Ok(()),
            CheckOutcome::NotKept(reason) => Err(FetchRefusal::NotKept(reason.clone())),
        };
        let mut block = self.wanted.remove(position);
        block.answer(&answer);
        self.expect_late_copies_of(&block, HereOrNot::Here, now);
    }

    /// `peer` does not have `block_hash`: another one is asked.
    pub fn note_not_found(&mut self, peer: PeerId, block_hash: &BlockHash) {
        for block in &mut self.wanted {
            if block.block_hash == *block_hash && block.is_asked_of(peer) {
                block.requests.retain(|request| request.peer != peer);
                block.refused_by.push(peer);
            }
        }
        self.late_copies
            .retain(|copy| copy.peer != peer || copy.block_hash != *block_hash);
    }

    /// `peer` is gone: what it was asked for is asked of others.
    pub fn forget_peer(&mut self, peer: PeerId) {
        for block in &mut self.wanted {
            block.requests.retain(|request| request.peer != peer);
        }
        self.late_copies.retain(|copy| copy.peer != peer);
        self.last_asked.remove(&peer);
    }
}

/// Whether a block is here, for the copies of it still to come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HereOrNot {
    Here,
    NotHere,
}

/// What a block sent by a peer is to the old blocks wanted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GivenBlock {
    /// Not one of them, or not asked of that peer.
    NotAsked,
    /// A block wanted, to look at.
    ToCheck(OldBlockGiven),
    /// A copy of a block already here, or being looked at: left unread.
    OneMoreCopy,
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, TryRecvError, channel};

    use bitcoin2050_primitives::Hash256;

    use super::*;
    use crate::block_download::DownloadError;
    use crate::peer_pool::GivingRecord;

    type Answer = Receiver<Result<(), FetchRefusal>>;

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn peer(number: u64) -> PeerId {
        PeerId::for_tests(number)
    }

    fn known(number: u64, record: GivingRecord) -> HistoryPeer {
        HistoryPeer {
            peer: peer(number),
            record,
        }
    }

    /// Peers that this node chose, and that gave nothing yet.
    fn peers(count: u64) -> Vec<HistoryPeer> {
        (1..=count)
            .map(|number| known(number, GivingRecord::ChosenByUs))
            .collect()
    }

    /// Asks for the block `number` for as long as a caller waits, nobody giving anything: who is asked,
    /// and after how many seconds.
    fn asked_while_nobody_answers(
        fetches: &mut OldBlockFetches,
        number: u8,
        connected: &[HistoryPeer],
        start: Instant,
    ) -> Vec<(u64, PeerId)> {
        let _answer = want(fetches, number, start);
        let mut asked = Vec::new();
        for seconds in 0..CALLER_PATIENCE.as_secs() {
            let now = start + Duration::from_secs(seconds);
            for request in fetches.next_requests(connected, now) {
                asked.push((seconds, request.peer));
            }
        }
        asked
    }

    /// `giver` gives the block `number` it was just asked for.
    fn give(fetches: &mut OldBlockFetches, giver: PeerId, number: u8, now: Instant) {
        fetches.take_given(giver, &block(number));
        fetches.note_checked(&verdict(giver, number, CheckOutcome::Kept), now);
    }

    fn want(fetches: &mut OldBlockFetches, number: u8, now: Instant) -> Answer {
        let (reply, answer) = channel();
        fetches.want(block(number), u32::from(number), reply, now);
        answer
    }

    fn verdict(peer: PeerId, number: u8, outcome: CheckOutcome) -> CheckedOldBlock {
        CheckedOldBlock {
            peer,
            block_hash: block(number),
            outcome,
        }
    }

    fn another_block(number: u8) -> CheckOutcome {
        CheckOutcome::Refused(CopyRefusal::NotTheBlock(DownloadError::Timeout {
            height: u32::from(number),
            block_hash: block(number),
        }))
    }

    #[test]
    fn passing_a_block_asked_and_given_answers_whoever_waits() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let answer = want(&mut fetches, 1, now);

        let requests = fetches.next_requests(&peers(3), now);
        assert_eq!(requests.len(), 1);
        let asked = requests[0].peer;
        assert_eq!(
            fetches.take_given(asked, &block(1)),
            GivenBlock::ToCheck(OldBlockGiven {
                block_hash: block(1),
                height: 1
            })
        );
        fetches.note_checked(&verdict(asked, 1, CheckOutcome::Kept), now);

        assert_eq!(answer.try_recv(), Ok(Ok(())));
        assert!(fetches.is_idle());
    }

    /// A peer that lies is not asked again; the next one gives the block to the same caller.
    #[test]
    fn breaking_a_false_block_is_asked_of_another_peer() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let answer = want(&mut fetches, 1, now);
        let liar = fetches.next_requests(&peers(2), now)[0].peer;
        fetches.take_given(liar, &block(1));

        fetches.note_checked(&verdict(liar, 1, another_block(1)), now);
        let second = fetches.next_requests(&peers(2), now);

        assert_eq!(second.len(), 1);
        assert_ne!(second[0].peer, liar);
        assert_eq!(answer.try_recv(), Err(TryRecvError::Empty));
        fetches.take_given(second[0].peer, &block(1));
        fetches.note_checked(&verdict(second[0].peer, 1, CheckOutcome::Kept), now);
        assert_eq!(answer.try_recv(), Ok(Ok(())));
    }

    #[test]
    fn breaking_whoever_waited_long_enough_is_told_why() {
        let start = Instant::now();
        let end = start + CALLER_PATIENCE;

        let mut without_peers = OldBlockFetches::default();
        let alone = want(&mut without_peers, 1, start);
        without_peers.next_requests(&[], start);
        without_peers.next_requests(&[], end);
        assert_eq!(alone.try_recv(), Ok(Err(FetchRefusal::NoPeer)));

        let mut with_a_mute_peer = OldBlockFetches::default();
        let waiting = want(&mut with_a_mute_peer, 1, start);
        with_a_mute_peer.next_requests(&peers(1), start);
        with_a_mute_peer.next_requests(&peers(1), end);
        assert_eq!(waiting.try_recv(), Ok(Err(FetchRefusal::TooLate)));
        // What the mute peer was asked for may still come, for a while.
        let much_later = start + CALLER_PATIENCE + LATE_COPY_PATIENCE;
        assert_eq!(with_a_mute_peer.next_requests(&peers(1), much_later), []);
        assert!(with_a_mute_peer.is_idle());
    }

    /// Four on their way and one from each peer, whatever is wanted.
    #[test]
    fn breaking_no_more_than_four_blocks_are_on_their_way() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let mut answers = Vec::new();
        for number in 1..=10 {
            answers.push(want(&mut fetches, number, now));
        }

        let from_two_peers = fetches.next_requests(&peers(2), now);
        assert_eq!(from_two_peers.len(), 2);
        assert_ne!(from_two_peers[0].peer, from_two_peers[1].peer);
        let from_ten_peers = fetches.next_requests(&peers(10), now);
        assert_eq!(from_ten_peers.len(), 2);
        assert_eq!(fetches.next_requests(&peers(10), now), []);
    }

    #[test]
    fn breaking_no_more_than_sixty_blocks_are_asked_in_a_minute() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let mut asked = 0;
        for number in 0..=60 {
            let _answer = want(&mut fetches, number, start);
            for request in fetches.next_requests(&peers(8), start) {
                asked += 1;
                fetches.take_given(request.peer, &request.block_hash);
                let asked_number = request.block_hash.as_hash().as_bytes()[0];
                let kept = verdict(request.peer, asked_number, CheckOutcome::Kept);
                fetches.note_checked(&kept, start);
            }
        }
        assert_eq!(asked, 60);

        let late = want(&mut fetches, 61, start);
        fetches.next_requests(&peers(8), start + CALLER_PATIENCE);
        assert_eq!(late.try_recv(), Ok(Err(FetchRefusal::TooMany)));
        let _answer = want(&mut fetches, 62, start + ONE_MINUTE);
        let a_minute_later = fetches.next_requests(&peers(8), start + ONE_MINUTE);
        assert_eq!(a_minute_later.len(), 1);
    }

    #[test]
    fn neutral_a_block_nobody_asked_for_is_left_to_the_follower() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        assert!(fetches.is_idle());
        let _answer = want(&mut fetches, 1, now);
        let asked = fetches.next_requests(&peers(1), now)[0].peer;

        assert_eq!(fetches.take_given(asked, &block(2)), GivenBlock::NotAsked);
        assert_eq!(fetches.take_given(peer(9), &block(1)), GivenBlock::NotAsked);
    }

    /// With nobody else to ask, a peer that does not have the block, or gave another one, is still left
    /// alone: whoever waits is told in the end.
    #[test]
    fn breaking_a_peer_that_failed_is_never_asked_for_the_same_block_again() {
        let now = Instant::now();
        for outcome in [None, Some(another_block(1))] {
            let mut fetches = OldBlockFetches::default();
            let answer = want(&mut fetches, 1, now);
            let only = fetches.next_requests(&peers(1), now)[0].peer;
            match outcome {
                None => fetches.note_not_found(only, &block(1)),
                Some(refused) => {
                    fetches.take_given(only, &block(1));
                    fetches.note_checked(&verdict(only, 1, refused), now);
                }
            }

            assert_eq!(fetches.next_requests(&peers(1), now), []);
            assert_eq!(fetches.next_requests(&peers(1), now + CALLER_PATIENCE), []);
            assert!(matches!(answer.try_recv(), Ok(Err(_told))));
        }
    }

    /// The other ways a request ends without a block: a peer that does not have it, or that leaves.
    #[test]
    fn inverse_a_peer_without_the_block_or_gone_gives_its_place_to_another() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let _answer = want(&mut fetches, 1, now);
        let without = fetches.next_requests(&peers(3), now)[0].peer;
        fetches.note_not_found(without, &block(1));

        let gone = fetches.next_requests(&peers(3), now)[0].peer;
        assert_ne!(gone, without);
        fetches.forget_peer(gone);
        let mut left = peers(3);
        left.retain(|left| left.peer != gone);

        let last = fetches.next_requests(&left, now)[0].peer;
        assert!(last != without && last != gone);
    }

    /// A slow peer keeps its request, and one more peer gets it after three seconds, no third one.
    #[test]
    fn derived_a_slow_peer_is_helped_by_one_other() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let answer = want(&mut fetches, 1, start);
        let slow = fetches.next_requests(&peers(5), start)[0].peer;
        assert_eq!(
            fetches.next_requests(&peers(5), start + SECOND_PEER_AFTER / 2),
            []
        );

        let helper = fetches.next_requests(&peers(5), start + SECOND_PEER_AFTER);
        assert_eq!(helper.len(), 1);
        assert_ne!(helper[0].peer, slow);
        assert_eq!(
            fetches.next_requests(&peers(5), start + 3 * SECOND_PEER_AFTER),
            []
        );

        assert!(matches!(
            fetches.take_given(slow, &block(1)),
            GivenBlock::ToCheck(_)
        ));
        assert_eq!(
            fetches.take_given(helper[0].peer, &block(1)),
            GivenBlock::OneMoreCopy
        );
        fetches.note_checked(&verdict(slow, 1, CheckOutcome::Kept), start);
        assert_eq!(answer.try_recv(), Ok(Ok(())));
    }

    /// Two peers that say nothing do not keep the caller waiting to the end: a third one is asked, and gives.
    #[test]
    fn derived_two_mute_peers_leave_the_block_to_a_third() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let answer = want(&mut fetches, 1, start);
        let mut asked = Vec::new();
        for seconds in 0..CALLER_PATIENCE.as_secs() {
            let now = start + Duration::from_secs(seconds);
            for request in fetches.next_requests(&peers(9), now) {
                asked.push((seconds, request.peer));
            }
        }

        let when: Vec<u64> = asked.iter().map(|(seconds, _)| *seconds).collect();
        assert_eq!(when, [0, 3, 10, 13]);
        let (_, third) = asked[2];
        let given = fetches.take_given(third, &block(1));
        assert!(matches!(given, GivenBlock::ToCheck(_)));
        fetches.note_checked(&verdict(third, 1, CheckOutcome::Kept), start);
        assert_eq!(answer.try_recv(), Ok(Ok(())));
    }

    /// Four blocks asked of peers that seem mute leave their places to others.
    #[test]
    fn inverse_mute_peers_do_not_hold_the_places_of_other_blocks() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let mut answers = Vec::new();
        for number in 1..=4 {
            answers.push(want(&mut fetches, number, start));
        }
        assert_eq!(fetches.next_requests(&peers(4), start).len(), 4);
        let later = start + SEEMS_MUTE_AFTER;
        answers.push(want(&mut fetches, 5, later));

        let requests = fetches.next_requests(&peers(9), later);

        assert_eq!(requests.len(), 4);
    }

    /// A peer that never gave a block is asked for the next one after all the others, even those asked since;
    /// once it gave it, it takes its turn again.
    #[test]
    fn derived_a_peer_that_owes_a_block_is_asked_last() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let _answer = want(&mut fetches, 1, start);
        let mute = fetches.next_requests(&peers(3), start)[0].peer;
        let mut now = start + SECOND_PEER_AFTER;
        let helper = fetches.next_requests(&peers(3), now)[0].peer;
        fetches.take_given(helper, &block(1));
        fetches.note_checked(&verdict(helper, 1, CheckOutcome::Kept), now);

        let mut asked = Vec::new();
        for number in 2..=5 {
            now += Duration::from_millis(1);
            if number == 5 {
                fetches.take_given(mute, &block(1));
            }
            let _next_answer = want(&mut fetches, number, now);
            let next = fetches.next_requests(&peers(3), now)[0].peer;
            fetches.take_given(next, &block(number));
            fetches.note_checked(&verdict(next, number, CheckOutcome::Kept), now);
            asked.push(next);
        }

        let third = peers(3)
            .into_iter()
            .find(|known| known.peer != mute && known.peer != helper);
        let third = third.unwrap().peer;
        assert_eq!(asked, [third, helper, third, mute]);
    }

    /// Two that gave blocks, among visitors never asked: each block is asked of one of the two, in turn.
    #[test]
    fn passing_the_peers_that_gave_blocks_are_asked_first() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let mut connected: Vec<HistoryPeer> = (1..=7)
            .map(|number| known(number, GivingRecord::CameByItself))
            .collect();
        connected.push(known(8, GivingRecord::HasGiven));
        connected.push(known(9, GivingRecord::HasGiven));

        let mut asked = Vec::new();
        for number in 1..=4 {
            let now = start + Duration::from_secs(number.into());
            let _answer = want(&mut fetches, number, now);
            let giver = fetches.next_requests(&connected, now)[0].peer;
            give(&mut fetches, giver, number, now);
            asked.push(giver);
        }

        assert_eq!(asked, [peer(8), peer(9), peer(8), peer(9)]);
    }

    /// Seven visitors that promise the whole chain and say nothing, and a peer that gave the block before. A
    /// call has the time to ask four peers: four visitors would use it up.
    #[test]
    fn breaking_mute_visitors_do_not_use_up_a_call() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let mut connected: Vec<HistoryPeer> = (1..=7)
            .map(|number| known(number, GivingRecord::CameByItself))
            .collect();
        connected.push(known(8, GivingRecord::HasGiven));
        let _answer = want(&mut fetches, 1, start);
        let giver = fetches.next_requests(&connected, start)[0].peer;
        give(&mut fetches, giver, 1, start);

        let asked = asked_while_nobody_answers(&mut fetches, 2, &connected, start);

        assert_eq!(asked[0], (0, peer(8)));
    }

    /// The node has just started, and nobody gave anything yet: those it chose go before those that came.
    #[test]
    fn derived_the_peers_the_node_chose_go_before_its_visitors() {
        let connected = [
            known(1, GivingRecord::CameByItself),
            known(2, GivingRecord::CameByItself),
            known(3, GivingRecord::ChosenByUs),
            known(4, GivingRecord::ChosenByUs),
        ];
        let mut fetches = OldBlockFetches::default();

        let asked = asked_while_nobody_answers(&mut fetches, 1, &connected, Instant::now());

        let in_turn = [(0, peer(3)), (3, peer(4)), (10, peer(1)), (13, peer(2))];
        assert_eq!(asked, in_turn);
    }

    /// A visitor may have the whole chain: with nobody else, it is asked, and gives.
    #[test]
    fn neutral_a_visitor_alone_is_asked_all_the_same() {
        let now = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let answer = want(&mut fetches, 1, now);
        let visitor = known(1, GivingRecord::CameByItself);

        let asked = fetches.next_requests(&[visitor], now)[0].peer;
        give(&mut fetches, asked, 1, now);

        assert_eq!(asked, visitor.peer);
        assert_eq!(answer.try_recv(), Ok(Ok(())));
    }

    /// A peer that gave blocks, then falls silent, leaves its turn: even a visitor goes before it.
    #[test]
    fn inverse_a_giver_that_falls_silent_loses_its_turn() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let connected = [
            known(1, GivingRecord::HasGiven),
            known(2, GivingRecord::CameByItself),
        ];
        let first = asked_while_nobody_answers(&mut fetches, 1, &connected, start);
        assert_eq!(first, [(0, peer(1)), (3, peer(2))]);
        let late = start + CALLER_PATIENCE;
        fetches.next_requests(&connected, late);
        fetches.take_given(peer(2), &block(1));

        let _answer = want(&mut fetches, 2, late);
        let next = fetches.next_requests(&connected, late)[0].peer;

        assert_eq!(next, peer(2));
    }

    /// The helper gave the block first, and it is here: the copy of the slow peer, which comes at last, is
    /// known for what it is, once.
    #[test]
    fn derived_the_copy_that_comes_after_the_block_is_left_unread() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        let _answer = want(&mut fetches, 1, start);
        let slow = fetches.next_requests(&peers(2), start)[0].peer;
        let later = start + SECOND_PEER_AFTER;
        let helper = fetches.next_requests(&peers(2), later)[0].peer;
        fetches.take_given(helper, &block(1));
        fetches.note_checked(&verdict(helper, 1, CheckOutcome::Kept), later);
        assert_eq!(fetches.next_requests(&peers(2), later), []);

        assert!(!fetches.is_idle(), "a copy is still to come");
        assert_eq!(
            fetches.take_given(helper, &block(1)),
            GivenBlock::NotAsked,
            "the helper owes nothing"
        );
        assert_eq!(fetches.take_given(slow, &block(1)), GivenBlock::OneMoreCopy);
        assert!(fetches.is_idle());
    }

    /// Nobody waits any more when the only peer asked gives the block: it is looked at and kept, for
    /// whoever asks again. Past ten minutes, or once the peer is gone, nothing is expected.
    #[test]
    fn inverse_a_block_that_comes_late_is_kept_for_the_next_caller() {
        let start = Instant::now();
        let late = start + CALLER_PATIENCE;
        for (waited, expected) in [
            (Duration::from_mins(1), true),
            (LATE_COPY_PATIENCE + CALLER_PATIENCE, false),
        ] {
            let mut fetches = OldBlockFetches::default();
            let answer = want(&mut fetches, 1, start);
            let slow = fetches.next_requests(&peers(1), start)[0].peer;
            fetches.next_requests(&peers(1), late);
            assert_eq!(answer.try_recv(), Ok(Err(FetchRefusal::TooLate)));

            fetches.next_requests(&peers(1), start + waited);
            let given = fetches.take_given(slow, &block(1));
            assert_eq!(matches!(given, GivenBlock::ToCheck(_)), expected);
        }
        let mut fetches = OldBlockFetches::default();
        let _answer = want(&mut fetches, 1, start);
        let gone = fetches.next_requests(&peers(1), start)[0].peer;
        fetches.next_requests(&peers(1), late);
        fetches.forget_peer(gone);
        assert!(fetches.is_idle());
    }

    /// The sixty requests of a minute, all sent at `start`.
    fn sixty_blocks_asked(start: Instant) -> OldBlockFetches {
        let mut fetches = OldBlockFetches::default();
        for number in 0..60 {
            let _answer = want(&mut fetches, number, start);
            for request in fetches.next_requests(&peers(1), start) {
                fetches.take_given(request.peer, &request.block_hash);
                let kept = verdict(request.peer, number, CheckOutcome::Kept);
                fetches.note_checked(&kept, start);
            }
        }
        assert_eq!(fetches.sent_lately.len(), MOST_IN_A_MINUTE);
        fetches
    }

    /// The sixty requests of the minute are spent: whoever could not be served before the end of their
    /// patience is told so at once, and the others wait.
    #[test]
    fn breaking_a_call_that_no_request_can_serve_in_time_is_refused_at_once() {
        let start = Instant::now();
        let mut fetches = sixty_blocks_asked(start);
        let too_early = start + ONE_MINUTE.saturating_sub(CALLER_PATIENCE);
        let refused = want(&mut fetches, 100, too_early);
        assert_eq!(refused.try_recv(), Ok(Err(FetchRefusal::TooMany)));
        assert!(fetches.is_idle());

        let in_time = too_early + Duration::from_secs(1);
        let served = want(&mut fetches, 101, in_time);
        assert_eq!(served.try_recv(), Err(TryRecvError::Empty), "it waits");
        assert_eq!(fetches.next_requests(&peers(1), in_time), []);
        let requests = fetches.next_requests(&peers(1), start + ONE_MINUTE);
        assert_eq!(requests.len(), 1);
    }

    /// The operator's request replaces the others, and has the time between two blocks.
    #[test]
    fn derived_a_peer_named_is_left_when_it_never_answers() {
        let start = Instant::now();
        let mut fetches = OldBlockFetches::default();
        fetches.note_named(block(1), 1, peer(4), start);

        assert_eq!(fetches.next_requests(&peers(5), start), []);
        assert_eq!(
            fetches.take_late_named_peers(start + NAMED_PEER_PATIENCE / 2),
            []
        );
        assert_eq!(
            fetches.take_late_named_peers(start + NAMED_PEER_PATIENCE),
            [LateNamedPeer {
                peer: peer(4),
                block_hash: block(1),
                height: 1
            }]
        );
        fetches.next_requests(&peers(5), start + NAMED_PEER_PATIENCE);
        assert!(fetches.is_idle());
    }
}
