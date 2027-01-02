//! The headers from the genesis block to a tip named by its height and hash, from one peer, into
//! the `p2p` crate's header chain.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::time::Duration;

use bitcoin2050_consensus::{ChainParameters, ContextError};
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES, PROTOCOL_VERSION};
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage, HeadersMessage, NetworkMessage};
use bitcoin2050_p2p::network::Network as PeerNetwork;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work_of_hashed;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};
use bitcoin2050_validation::chain::ChainTip;

use crate::chain_work::{ChainWork, LowWorkGuard, work_between, work_of_chain};
use crate::clock::Instant;
use crate::enough_work::first_height_past;
use crate::going_on_alone::GoingOnAlone;
use crate::header_presync::{LowWorkSync, PresyncError, sync_low_work_headers};
use crate::header_rules::NodeClock;
use crate::header_shares::{KnownPeers, SharedAnswer, SharedHeaders, SharedRequest};
use crate::header_sync_peers::{
    AnswerRole, DeadlineCheck, DroppedAnswers, OwedAnswers, RaceOutcome, RacePace, RequestNumber,
    SyncPeers, headers_download_deadline, headers_payload_bytes,
};
use crate::logging::LogCategory;
use crate::misbehaviour::DropCause;
use crate::peer::{PeerError, PeerLink, PeerMessage};
use crate::peer_pool::{PeerEvent, PeerId, PeerPool, PeerStanding};
use crate::services::peer_facts::InFlightHeights;
use crate::services::requests::LocalRequest;
use crate::services::sync_publication::answer_during_initial_sync;
use crate::sync::CONNECT_TIMEOUT;

/// How long the header sync waits for an event before it looks again for a connected peer.
const PEER_WAIT: Duration = Duration::from_millis(100);

/// The peers that race for a request beside the sync peers: three answers at most to a raced
/// request of 162 KB.
const RACE_EXTRA_PEERS: usize = 2;
/// How long the node keeps to peers that all lag behind, while it calls another one: as long as a connection may take. One that
/// answers the call and then says nothing does not hold the sync any longer.
const NEWCOMER_PATIENCE: Duration = CONNECT_TIMEOUT;
/// The answers between two lines on the time they take.
const ANSWERS_PER_LINE: u64 = 25;
/// A request unanswered this long is raced with the peers connected meanwhile.
const RACE_WAIT: Duration = Duration::from_secs(2);

/// The requests in flight ahead of the current one, where a first walk of the chain told where they
/// start: a sync that waits for each answer spends its time on the way to the peer and back. Their
/// answers take 1.3 MB at most.
const REQUESTS_SENT_AHEAD: usize = 8;

/// A request sent ahead to `peer` before the loop comes to it: the headers after `first_hash`, up to
/// `stop_hash`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestSentAhead {
    peer: PeerId,
    /// Its place among the requests of the sync ([`SyncPeers::reach_request`]).
    number: RequestNumber,
    first_hash: BlockHash,
    stop_hash: BlockHash,
}

impl RequestSentAhead {
    /// Whether `request` asks what this one asked.
    fn matches(&self, request: &GetHeadersMessage) -> bool {
        let first_hash = request.locator.hashes().first();
        first_hash == Some(&self.first_hash) && request.stop_hash == self.stop_hash
    }
}

/// The answer times of the requests since the last probe line.
#[derive(Debug, Clone, Copy, Default)]
struct AnswerTimes {
    total: Duration,
    count: u32,
}

/// Whether a refusal holds for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictPermanence {
    /// The header breaks a rule of the chain alone: it is invalid for good.
    Permanent,
    /// The header is too far ahead of our clock: it may become valid later, so it is never
    /// remembered as invalid and its peer is not punished.
    MayChangeWithTime,
}

/// A header the rules refuse, or could not judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderContextRefusal {
    /// The header breaks a rule.
    RuleBroken {
        /// The rule's identifier, `CONSENSUS-HEADER-NNN`.
        rule_identifier: &'static str,
        /// The reject reason (`bad-diffbits`, `time-too-old`,
        /// `time-timewarp-attack`, `time-too-new`, `bad-version(0x...)`).
        reason: String,
        /// Whether the verdict holds for good.
        permanence: VerdictPermanence,
    },
    /// The rules could not read the chain they need: a fault of ours, no verdict on the header.
    NoVerdict(ContextError),
}

impl HeaderContextRefusal {
    /// Whether the verdict holds for good; a refusal without a verdict does not.
    #[must_use]
    pub fn permanence(&self) -> VerdictPermanence {
        match self {
            HeaderContextRefusal::RuleBroken { permanence, .. } => *permanence,
            HeaderContextRefusal::NoVerdict(_) => VerdictPermanence::MayChangeWithTime,
        }
    }
}

impl fmt::Display for HeaderContextRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderContextRefusal::RuleBroken {
                rule_identifier,
                reason,
                ..
            } => write!(formatter, "{reason} ({rule_identifier})"),
            HeaderContextRefusal::NoVerdict(context_error) => {
                write!(formatter, "no verdict: {context_error}")
            }
        }
    }
}

/// The header rules that need the chain's context, which the node applies.
pub trait HeaderContextCheck {
    /// Whether `header` may follow the tip of `chain`.
    ///
    /// # Errors
    ///
    /// [`HeaderContextRefusal`] naming the rule broken.
    fn check_next_header(
        &self,
        chain: &HeaderChain,
        header: &BlockHeader,
    ) -> Result<(), HeaderContextRefusal>;
}

/// No contextual rule: every header that chains and carries its proof of work is accepted. For the
/// tests of the seam only; the node runs the `consensus` crate's rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoContextualRules;

impl HeaderContextCheck for NoContextualRules {
    fn check_next_header(
        &self,
        _chain: &HeaderChain,
        _header: &BlockHeader,
    ) -> Result<(), HeaderContextRefusal> {
        Ok(())
    }
}

/// Why the headers could not be synced up to the tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeaderSyncError {
    /// The link to the peer failed.
    Peer(PeerError),
    /// The peer sent no `headers` in time.
    Timeout {
        /// The height our chain had reached.
        chain_height: u32,
    },
    /// The whole header sync from the peer passed the deadline while another peer could serve
    /// ([`crate::header_sync_peers::DeadlineCheck`]): the "Timeout downloading headers".
    HeadersDownloadTimeout {
        /// The height our chain had reached.
        chain_height: u32,
    },
    /// A header does not extend the chain or lacks its proof of work.
    HeaderChain(HeaderChainError),
    /// A header breaks a rule that needs the chain's context.
    ContextRefused {
        /// The height it would have had.
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
        /// The rule broken.
        refusal: HeaderContextRefusal,
    },
    /// The peer has no header past `peer_height`, below the tip.
    PeerChainEndsBeforeTip {
        /// The height of the peer's last header.
        peer_height: u32,
        /// The tip asked for.
        tip: ChainTip,
    },
    /// The peer's chain holds another block at the tip's height.
    TipNotOnPeerChain {
        /// The tip asked for.
        tip: ChainTip,
        /// The hash the peer's chain holds at that height.
        found: BlockHash,
    },
    /// A header builds on a block already found invalid.
    HeaderOnInvalidChain {
        /// The height it would have had.
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
    },
    /// A header is a block that the operator refuses (`invalidateblock`), or builds on one.
    HeaderOnBlockRefusedByOrder {
        /// The height it would have had.
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
    },
    /// Every peer was left, and no other may join: the last one's failure says why.
    NoPeerLeft,
    /// The peer the headers were asked of was left meanwhile, for a fault recorded with it.
    HeaderPeerLeft,
    /// The node was asked to stop: the chain holds the headers that came.
    StopRequested,
    /// The two passes over a chain below the minimum work gave up on the peer's chain
    /// ([`crate::header_presync`]).
    Presync(PresyncError),
    /// The peer's chain is below the minimum work: past the budget of headers, or at its end
    /// ([`crate::chain_work`]).
    LowWorkChain {
        /// The height the chain reached.
        height: u32,
        /// Its work.
        chain_work: ChainWork,
        /// The minimum.
        minimum_chain_work: ChainWork,
    },
}

impl HeaderSyncError {
    /// Whether the header refused now may be right later: it is ahead of the clock of this node, the node could not judge it,
    /// or the operator alone refuses it and may take that back.
    #[must_use]
    pub fn is_for_now_only(&self) -> bool {
        match self {
            HeaderSyncError::ContextRefused { refusal, .. } => {
                refusal.permanence() == VerdictPermanence::MayChangeWithTime
            }
            HeaderSyncError::HeaderOnBlockRefusedByOrder { .. } => true,
            _ => false,
        }
    }
}

impl fmt::Display for HeaderSyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderSyncError::Peer(peer_error) => write!(formatter, "{peer_error}"),
            HeaderSyncError::Timeout { chain_height } => write!(
                formatter,
                "no headers from the peer in time, our chain at height {chain_height}"
            ),
            HeaderSyncError::HeadersDownloadTimeout { chain_height } => write!(
                formatter,
                "timeout downloading headers, our chain at height {chain_height}"
            ),
            HeaderSyncError::HeaderChain(chain_error) => write!(formatter, "{chain_error}"),
            HeaderSyncError::ContextRefused {
                height,
                block_hash,
                refusal,
            } => write!(
                formatter,
                "header {block_hash} at height {height} refused: {refusal}"
            ),
            HeaderSyncError::PeerChainEndsBeforeTip { peer_height, tip } => write!(
                formatter,
                "the peer's headers end at height {peer_height}, below the tip {} at {}",
                tip.block_hash, tip.height
            ),
            HeaderSyncError::TipNotOnPeerChain { tip, found } => write!(
                formatter,
                "the peer's chain holds {found} at height {}, not the tip {}",
                tip.height, tip.block_hash
            ),
            HeaderSyncError::HeaderOnInvalidChain { height, block_hash } => write!(
                formatter,
                "header {block_hash} at height {height} builds on an invalid block"
            ),
            HeaderSyncError::HeaderOnBlockRefusedByOrder { height, block_hash } => write!(
                formatter,
                "header {block_hash} at height {height} is on a chain that `invalidateblock` refuses, until `reconsiderblock`"
            ),
            HeaderSyncError::NoPeerLeft => {
                formatter.write_str("no peer is left to sync headers from")
            }
            HeaderSyncError::HeaderPeerLeft => {
                formatter.write_str("the peer the headers were asked of was left")
            }
            HeaderSyncError::StopRequested => formatter.write_str("the node was asked to stop"),
            HeaderSyncError::Presync(presync_error) => write!(formatter, "{presync_error}"),
            HeaderSyncError::LowWorkChain {
                height,
                chain_work,
                minimum_chain_work,
            } => write!(
                formatter,
                "the peer's chain at height {height} has work {:#x}, below the minimum {:#x}",
                chain_work.as_u128(),
                minimum_chain_work.as_u128()
            ),
        }
    }
}

impl std::error::Error for HeaderSyncError {}

impl From<PeerError> for HeaderSyncError {
    fn from(peer_error: PeerError) -> HeaderSyncError {
        HeaderSyncError::Peer(peer_error)
    }
}

/// What a header sync did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeaderSyncReport {
    /// `headers` messages received.
    pub message_count: usize,
    /// Headers appended to the chain.
    pub appended_count: usize,
}

/// The blocks found invalid during this session: a header that is one of them, or builds on one, is
/// refused, so that the node never follows their chain again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvalidBlocks {
    hashes: HashSet<BlockHash>,
    /// Those of them that no rule refuses, but the operator.
    refused_by_order: HashSet<BlockHash>,
}

impl InvalidBlocks {
    /// None yet.
    #[must_use]
    pub fn new() -> InvalidBlocks {
        InvalidBlocks::default()
    }

    /// Marks a block invalid.
    pub fn insert(&mut self, block_hash: BlockHash) {
        self.hashes.insert(block_hash);
    }

    /// The same, for a block that the operator refuses: the peers that have it are not at fault.
    pub fn insert_refused_by_order(&mut self, block_hash: BlockHash) {
        self.hashes.insert(block_hash);
        self.refused_by_order.insert(block_hash);
    }

    /// Forgets that a block was found invalid: it is judged again.
    pub fn remove(&mut self, block_hash: &BlockHash) {
        self.hashes.remove(block_hash);
        self.refused_by_order.remove(block_hash);
    }

    /// Whether a block was found invalid.
    #[must_use]
    pub fn contains(&self, block_hash: &BlockHash) -> bool {
        self.hashes.contains(block_hash)
    }

    /// Whether the operator alone refuses a block.
    fn is_refused_by_order(&self, block_hash: &BlockHash) -> bool {
        self.refused_by_order.contains(block_hash)
    }
}

/// What every new header is checked against beside its chaining and proof of work, and who is told
/// of the chain as it grows.
#[derive(Clone, Copy)]
pub struct HeaderChecks<'checks> {
    /// The rules that need the chain's context.
    pub context_rules: &'checks dyn HeaderContextCheck,
    /// The blocks found invalid.
    pub invalid_blocks: &'checks InvalidBlocks,
    /// The minimum work, and the headers kept below it.
    pub low_work: LowWorkGuard,
    /// Told of the chain each time headers join it.
    pub progress: &'checks dyn HeaderProgress,
    /// What a peer whose chain leaves the headers held below their tip makes of them.
    pub chain_left: ChainLeftByPeer,
}

/// What the pool's sync does when a peer's headers leave the chain it holds below its tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainLeftByPeer {
    /// The peer is left, as a peer on another branch is during the initial sync.
    DropPeer,
    /// The headers held were read from the node's own block index at a restart: a peer's chain that
    /// leaves them below their tip takes their place if it has more work, as at the tip.
    KeepTheOneOfMoreWork,
}

/// Told of the header chain as headers join it, and of the first pass over a chain below the
/// minimum work.
pub trait HeaderProgress {
    /// `chain`, just extended.
    fn headers_appended(&self, chain: &HeaderChain);

    /// `chain`, what is held once the headers of a peer that was left are given up; nothing by default.
    fn headers_given_up(&self, _chain: &HeaderChain) {}

    /// The first pass reached `height`, its last header of `header_time`; nothing by default.
    fn presync_reached(&self, _height: u32, _header_time: u32) {}
}

/// Where the chain stands when a request leaves: its height, and the time of its last header.
#[derive(Debug, Clone, Copy)]
pub struct ChainPosition<'chain> {
    /// The height of the last header.
    pub height: u32,
    /// The time of the last header.
    pub tip_time: u32,
    /// The headers that the node holds: a first walk of a chain goes further, and keeps none of its own.
    pub held: &'chain HeaderChain,
}

impl<'chain> ChainPosition<'chain> {
    /// Where `chain` stands.
    #[must_use]
    pub fn of_chain(chain: &'chain HeaderChain) -> ChainPosition<'chain> {
        let height = chain.tip_height();
        let tip_time = chain.header_at(height).map_or(0, |header| header.time);
        ChainPosition {
            height,
            tip_time,
            held: chain,
        }
    }

    /// The headers after this position did not come in time.
    fn timeout(&self) -> HeaderSyncError {
        HeaderSyncError::Timeout {
            chain_height: self.height,
        }
    }

    /// Whether the node holds the header of `block_hash`.
    fn holds(&self, block_hash: &BlockHash) -> bool {
        self.held.height_of(block_hash).is_some()
    }
}

/// How long a header sync waits: for one `headers` answer, for a whole sync from one peer, and for a peer to give any.
#[derive(Debug, Clone, Copy)]
pub struct HeaderTimeouts<'session> {
    /// One `headers` answer.
    pub message: Duration,
    /// The base of a whole sync from one peer.
    pub download_base: Duration,
    /// What says that the node goes on without them.
    pub alone: GoingOnAlone<'session>,
}

/// Nobody to tell.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHeaderProgress;

impl HeaderProgress for NoHeaderProgress {
    fn headers_appended(&self, _chain: &HeaderChain) {}
}

/// How far the headers go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderTarget {
    /// Up to this tip, named by its height and hash.
    Tip(ChainTip),
    /// As far as the peer's chain goes: until a `headers` message carries fewer than the 2,000,
    /// which the node sends only at the end of its chain.
    PeerBest,
    /// The same, along a chain that holds this block, which the node cannot go back from. A peer
    /// whose chain is without it is behind, or elsewhere, and another is asked.
    PeerBestThrough(ChainTip),
}

impl HeaderTarget {
    /// Whether the headers go to the end of the peer's chain, wherever that is.
    fn is_the_end_of_the_chain(self) -> bool {
        match self {
            HeaderTarget::PeerBest | HeaderTarget::PeerBestThrough(_) => true,
            HeaderTarget::Tip(_) => false,
        }
    }

    /// The block that `chain` has to hold and is still without.
    pub(crate) fn missing_from(self, chain: &HeaderChain) -> Option<ChainTip> {
        match self {
            HeaderTarget::PeerBestThrough(block) => {
                let is_held = chain.hash_at(block.height) == Some(block.block_hash);
                (!is_held).then_some(block)
            }
            HeaderTarget::PeerBest | HeaderTarget::Tip(_) => None,
        }
    }
}

/// Where the headers come from: one link, or one peer of the pool.
pub(crate) trait HeadersSource {
    /// Sends `request`, made where the chain stands at `position`, and waits for the answer.
    fn request_headers(
        &mut self,
        request: GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<HeadersMessage, HeaderSyncError>;

    /// The requests to come start after each of `first_hashes`, in order, if the peers serve the chain
    /// known before: a source may send them ahead. By default they wait for their turn.
    fn expect_requests_after(&mut self, _first_hashes: Vec<BlockHash>) {}

    /// `chain` has more work than the least the network has from the block at `height` on: a source that knows its peers asks
    /// those that show one of these blocks to announce the next ones by their headers.
    fn learn_where_enough_work_is(&mut self, _chain: &HeaderChain, _height: u32) {}
}

/// One link, read directly.
struct LinkHeaders<'link> {
    link: &'link mut PeerLink,
    message_timeout: Duration,
}

impl HeadersSource for LinkHeaders<'_> {
    fn request_headers(
        &mut self,
        request: GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<HeadersMessage, HeaderSyncError> {
        self.link.send(&NetworkMessage::GetHeaders(request))?;
        let deadline = Instant::now() + self.message_timeout;
        loop {
            let Some(message) = self.link.receive_before(deadline)? else {
                return Err(HeaderSyncError::Timeout {
                    chain_height: position.height,
                });
            };
            if let PeerMessage::Decoded(NetworkMessage::Headers(headers)) = message {
                return Ok(headers);
            }
        }
    }
}

/// Whether the messages whose ends are known are shared out among the peers.
enum Sharing {
    /// The next request says whether one of them starts there.
    NotTried,
    Shared {
        shared: Box<SharedHeaders>,
        started_at: Instant,
    },
    /// None is known, all were taken, or the peers' chain is another one.
    Over,
}

/// The peers of the pool a header sync asks ([`SyncPeers`]): the first peer, left on a timeout as
/// before, and those that joined on a block they announced. All of them together where the messages are known
/// ([`Sharing`]).
struct PoolPeerHeaders<'pool> {
    pool: &'pool mut PeerPool,
    /// The first peer: the winner of the last race it lost. Its silence fails the sync; when its link does, the others
    /// race for its place.
    peer: PeerId,
    /// How the first peer was lost, while the others race for its place: the sync fails so if none takes it.
    first_peer_lost: Option<PeerError>,
    message_timeout: Duration,
    sync_peers: SyncPeers,
    sync_deadline: Instant,
    /// The peer whose answer the loop took last.
    last_answering_peer: Option<PeerId>,
    /// When other peers race for a request.
    race_pace: RacePace,
    /// The next requests, sent ahead to the peer that answered last, in order.
    sent_ahead: VecDeque<RequestSentAhead>,
    /// Where the requests to come start, in order, known from a first walk of the chain.
    expected_first_hashes: Vec<BlockHash>,
    sharing: Sharing,
    /// What the last sharing taught of the peers.
    known_peers: KnownPeers,
    /// The answer times since the last probe line.
    answer_times: AnswerTimes,
    /// The answers dropped: what the races and the requests sent ahead cost.
    dropped_answers: DroppedAnswers,
}

impl<'pool> PoolPeerHeaders<'pool> {
    /// The sync from `peer` alone, started now from `position`, due, after one that left the answers `owed`.
    fn starting(
        pool: &'pool mut PeerPool,
        peer: PeerId,
        owed: OwedAnswers,
        timeouts: HeaderTimeouts<'_>,
        position: ChainPosition<'_>,
    ) -> PoolPeerHeaders<'pool> {
        let now_seconds = NodeClock::System.now();
        let sync_deadline = headers_download_deadline(
            Instant::now(),
            timeouts.download_base,
            position.tip_time,
            now_seconds,
        );
        PoolPeerHeaders {
            pool,
            peer,
            first_peer_lost: None,
            message_timeout: timeouts.message,
            sync_peers: SyncPeers::after(owed, peer),
            sync_deadline,
            last_answering_peer: None,
            race_pace: RacePace::default(),
            sent_ahead: VecDeque::new(),
            expected_first_hashes: Vec::new(),
            sharing: Sharing::Over,
            known_peers: KnownPeers::default(),
            answer_times: AnswerTimes::default(),
            dropped_answers: DroppedAnswers::default(),
        }
    }

    /// Whether `request` was sent ahead already: it is then the current request, in flight to the
    /// peer that answered last. Otherwise those sent ahead are for another chain, or another peer:
    /// their answers will be dropped.
    fn take_request_sent_ahead(&mut self, request: &GetHeadersMessage) -> bool {
        let next = self
            .sent_ahead
            .pop_front()
            .filter(|next| next.matches(request) && self.sync_peers.contains(next.peer));
        let Some(next) = next else {
            self.sent_ahead.clear();
            return false;
        };
        self.sync_peers.reach_request(next.number);
        true
    }

    /// Up to [`RACE_EXTRA_PEERS`] more connected peers race for `request`, sent to them at once. Those that
    /// raced for it before and stay silent take no place of theirs.
    fn race_for(&mut self, request: &GetHeadersMessage) -> Result<(), HeaderSyncError> {
        let connected = self.pool.connected_outbound_peers();
        let candidates = self.sync_peers.next_racers(&connected, RACE_EXTRA_PEERS);
        if self.sync_peers.race_with(&candidates) == 0 {
            return Ok(());
        }
        crate::log_debug!(
            LogCategory::Net,
            "headers: getheaders raced with {} more peers beside peer={}, {} racing",
            candidates.len(),
            self.peer.number(),
            self.sync_peers.racer_count()
        );
        self.send_to_idle_peers(request)
    }

    /// Waits for the answer to `request`, raced each [`RACE_WAIT`] it stays unanswered, until the
    /// message timeout.
    fn await_answer(
        &mut self,
        request: &GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<HeadersMessage, HeaderSyncError> {
        let sent_at = Instant::now();
        let deadline = sent_at + self.message_timeout;
        let mut next_race = sent_at + RACE_WAIT;
        loop {
            // The peers that leave during the headers are replaced at once: one of them may race, and the
            // blocks will want them all.
            self.pool.fill_connections();
            // Looked at after each event: a peer that keeps sending something else puts off neither of them.
            let now = Instant::now();
            if now >= deadline {
                return Err(position.timeout());
            }
            if now >= next_race {
                self.race_for(request)?;
                next_race = now + RACE_WAIT;
            }
            let wait_until = deadline.min(next_race);
            let Some(event) = self.pool.next_event(wait_until) else {
                if Instant::now() < wait_until {
                    // The pool's events ended before the wait did.
                    return Err(position.timeout());
                }
                continue;
            };
            if let Some(headers) = self.take_event(event, request, position)? {
                self.note_answer_time(sent_at.elapsed());
                return Ok(headers);
            }
        }
    }

    /// `first_answer`, or a longer one when it says that the chain ends below what other connected
    /// peers announced: a peer that lags, or hides the end of its chain, does not end it for them.
    /// They have [`RACE_WAIT`] to give more.
    fn longest_answer(
        &mut self,
        first_answer: HeadersMessage,
        request: &GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<HeadersMessage, HeaderSyncError> {
        let first_count = first_answer.headers().len();
        let last_hash = first_answer.headers().last().map(BlockHeader::block_hash);
        let is_whole =
            first_count >= MAX_HEADERS_PER_MESSAGE || last_hash == Some(request.stop_hash);
        if is_whole {
            return Ok(first_answer);
        }
        let first_sender = self.last_answering_peer;
        let count = u32::try_from(first_count).unwrap_or(u32::MAX);
        let mut awaited = self.peers_beyond(position.height.saturating_add(count));
        awaited.retain(|peer| Some(*peer) != first_sender);
        self.sync_peers.race_with(&awaited);
        for peer in self.sync_peers.idle_peers() {
            if awaited.contains(&peer) {
                self.send_request(peer, request)?;
            }
        }
        let deadline = Instant::now() + RACE_WAIT;
        while awaited.iter().any(|peer| self.sync_peers.owes(*peer)) && Instant::now() < deadline {
            let Some(event) = self.pool.next_event(deadline) else {
                break;
            };
            let answer = self.take_event(event, request, position)?;
            if let Some(longer) = answer.filter(|answer| answer.headers().len() > first_count) {
                return Ok(longer);
            }
        }
        self.last_answering_peer = first_sender;
        Ok(first_answer)
    }

    /// The connected outbound peers that said, in their `version`, that they go beyond `height`.
    fn peers_beyond(&self, height: u32) -> Vec<PeerId> {
        let mut peers = self.pool.connected_outbound_peers();
        peers.retain(|peer| announces_beyond(self.pool, *peer, height));
        peers
    }

    /// The race settled by the answer just taken: a racer that won becomes the first peer, the one
    /// before it dismissed, still connected.
    fn settle_race(&mut self) {
        let Some(winner) = self.last_answering_peer else {
            return;
        };
        let is_place_free = self.first_peer_lost.is_some();
        if !self.sync_peers.is_racing() && !is_place_free {
            return;
        }
        let takes_the_place = is_place_free || self.sync_peers.is_racer(winner);
        self.sync_peers.settle_race(winner);
        if !takes_the_place || winner == self.peer {
            return;
        }
        crate::log_debug!(
            LogCategory::Net,
            "headers: peer={} answered first, the sync goes on with it rather than peer={}",
            winner.number(),
            self.peer.number()
        );
        self.sync_peers.dismiss(self.peer);
        self.peer = winner;
        self.first_peer_lost = None;
    }

    /// The first peer is gone, for `error`: the others race for `request`, and the one that answers it takes the place. What was
    /// walked so far is kept, as when a faster peer wins a race.
    ///
    /// # Errors
    ///
    /// `error`, when no other peer may be asked.
    fn race_for_the_first_place(
        &mut self,
        error: PeerError,
        request: &GetHeadersMessage,
    ) -> Result<(), HeaderSyncError> {
        self.sync_peers.leave(self.peer);
        self.sent_ahead.clear();
        self.first_peer_lost = Some(error);
        self.race_for(request)?;
        if self.sync_peers.is_empty() {
            let connected = self.pool.connected_outbound_peers();
            self.sync_peers
                .race_with_who_owes(&connected, RACE_EXTRA_PEERS);
        }
        self.check_the_first_place_is_raced_for()
    }

    /// Fails as the first peer did once nobody races for its place any more.
    fn check_the_first_place_is_raced_for(&self) -> Result<(), HeaderSyncError> {
        match &self.first_peer_lost {
            Some(error) if self.sync_peers.is_empty() => Err(HeaderSyncError::Peer(error.clone())),
            Some(_) | None => Ok(()),
        }
    }

    /// Sends ahead the request after `headers`, the full answer to `request`, to the peer that gave
    /// it: the loop checks the headers meanwhile. The ones after it too, up to
    /// [`REQUESTS_SENT_AHEAD`], where a first walk told where they start.
    fn send_next_ahead(&mut self, headers: &HeadersMessage, request: &GetHeadersMessage) {
        let Some(peer) = self.last_answering_peer else {
            return;
        };
        let is_full = headers.headers().len() >= MAX_HEADERS_PER_MESSAGE;
        let Some(last) = headers.headers().last() else {
            return;
        };
        let last_hash = last.block_hash();
        if !is_full || last_hash == request.stop_hash {
            return;
        }
        let wanted = self.first_hashes_from(last_hash);
        if !self.is_sent_ahead_as(peer, &wanted) {
            // Another peer won the race, or the chain is not the one walked before.
            self.sent_ahead.clear();
        }
        let missing = wanted.into_iter().skip(self.sent_ahead.len());
        for first_hash in missing {
            // A closed first peer fails the loop's next request, which meets the same link: nothing
            // is lost by not sending ahead.
            if !self.send_ahead(peer, first_hash, request) {
                return;
            }
        }
    }

    /// Whether the requests sent ahead went to `peer` and start as the first of `wanted` do.
    fn is_sent_ahead_as(&self, peer: PeerId, wanted: &[BlockHash]) -> bool {
        let mut wanted = wanted.iter();
        self.sent_ahead
            .iter()
            .all(|sent| sent.peer == peer && wanted.next() == Some(&sent.first_hash))
    }

    /// Where the next requests start: after `last_hash`, then where the first walk of the chain said,
    /// if it went by `last_hash`.
    fn first_hashes_from(&self, last_hash: BlockHash) -> Vec<BlockHash> {
        let mut from_there = self
            .expected_first_hashes
            .iter()
            .skip_while(|first_hash| **first_hash != last_hash);
        from_there.next();
        let mut wanted = vec![last_hash];
        wanted.extend(from_there.take(REQUESTS_SENT_AHEAD - 1));
        if self.has_peers_to_race() {
            // The request they will race for waits for its race.
            wanted.truncate(self.race_pace.requests_before_next_race());
        }
        wanted
    }

    /// Whether another peer could race with the first one.
    fn has_peers_to_race(&self) -> bool {
        let connected = self.pool.connected_outbound_peers();
        !self.sync_peers.next_racers(&connected, 1).is_empty()
    }

    /// Sends to `peer` the request for the headers after `first_hash`, which will follow `request` and
    /// those sent ahead already; whether it left.
    fn send_ahead(
        &mut self,
        peer: PeerId,
        first_hash: BlockHash,
        request: &GetHeadersMessage,
    ) -> bool {
        let Some(next) = request_after_answer(first_hash, request) else {
            return false;
        };
        let stop_hash = next.stop_hash;
        if !self.pool.send(peer, NetworkMessage::GetHeaders(next)) {
            return false;
        }
        let number = self.sync_peers.record_sent_ahead(peer);
        self.sent_ahead.push_back(RequestSentAhead {
            peer,
            number,
            first_hash,
            stop_hash,
        });
        true
    }

    /// Adds an answer time, and writes their average each [`ANSWERS_PER_LINE`].
    fn note_answer_time(&mut self, elapsed: Duration) {
        self.answer_times.total = self.answer_times.total.saturating_add(elapsed);
        self.answer_times.count = self.answer_times.count.saturating_add(1);
        if u64::from(self.answer_times.count) < ANSWERS_PER_LINE {
            return;
        }
        let average = self.answer_times.total / self.answer_times.count;
        crate::log_debug!(
            LogCategory::Bench,
            "headers: {} answers in {:.3} s on average, peer={} first",
            self.answer_times.count,
            average.as_secs_f64(),
            self.peer.number()
        );
        self.answer_times = AnswerTimes::default();
    }

    /// The deadline of a whole sync: past it, the first peer is left when another could serve.
    fn check_sync_deadline(&self, position: ChainPosition<'_>) -> Result<(), HeaderSyncError> {
        let connected = self.pool.connected_outbound_peers();
        let has_another_peer = connected
            .iter()
            .any(|connected_peer| *connected_peer != self.peer);
        let check = DeadlineCheck {
            now: Instant::now(),
            deadline: self.sync_deadline,
            best_header_time: position.tip_time,
            now_time: NodeClock::System.now(),
            has_another_peer,
        };
        if check.leaves_the_peer() {
            return Err(HeaderSyncError::HeadersDownloadTimeout {
                chain_height: position.height,
            });
        }
        Ok(())
    }

    /// Sends `request` to `peer` and records it in flight; a sync peer that closed leaves the set,
    /// the first one fails the sync.
    fn send_request(
        &mut self,
        peer: PeerId,
        request: &GetHeadersMessage,
    ) -> Result<(), HeaderSyncError> {
        if self
            .pool
            .send(peer, NetworkMessage::GetHeaders(request.clone()))
        {
            self.sync_peers.record_sent(peer);
            return Ok(());
        }
        self.take_link_failure(peer, PeerError::PeerClosed, request)
    }

    /// Sends `request` to every sync peer with nothing in flight.
    fn send_to_idle_peers(&mut self, request: &GetHeadersMessage) -> Result<(), HeaderSyncError> {
        for peer in self.sync_peers.idle_peers() {
            self.send_request(peer, request)?;
        }
        Ok(())
    }

    /// A block announced by `peer`, not where `request` stands: `peer` joins the sync, asked the
    /// current request.
    fn take_announcement(
        &mut self,
        peer: PeerId,
        block_hash: BlockHash,
        request: &GetHeadersMessage,
    ) -> Result<(), HeaderSyncError> {
        let is_known = request.locator.hashes().contains(&block_hash);
        if is_known || !self.sync_peers.announcement(peer, block_hash) {
            return Ok(());
        }
        crate::log_debug!(
            LogCategory::Net,
            "getheaders to peer={} as well, on its announcement of {block_hash}",
            peer.number()
        );
        self.send_request(peer, request)
    }

    /// A `headers` message from `peer`: the answer to `request` when it answers the current
    /// request.
    fn take_headers(
        &mut self,
        peer: PeerId,
        headers: HeadersMessage,
        request: &GetHeadersMessage,
    ) -> Result<Option<HeadersMessage>, HeaderSyncError> {
        let role = if follows_the_request(&headers, request) {
            self.sync_peers.answer_from(peer)
        } else {
            self.sync_peers.unrelated_headers_from(peer)
        };
        self.dropped_answers
            .record(role, headers_payload_bytes(&headers));
        match role {
            // A racer behind the headers asked for answers from an older block: it won nothing, and the first peer's answer is on
            // its way.
            AnswerRole::Current if peer != self.peer && !starts_where_asked(&headers, request) => {
                self.sync_peers.leave_behind(peer);
                self.check_the_first_place_is_raced_for()?;
                Ok(None)
            }
            AnswerRole::Current => {
                self.last_answering_peer = Some(peer);
                Ok(Some(headers))
            }
            AnswerRole::Stale => {
                if self.sync_peers.is_idle(peer) {
                    self.send_request(peer, request)?;
                }
                Ok(None)
            }
            AnswerRole::Unasked => {
                if let Some(last) = headers.headers().last() {
                    self.take_announcement(peer, last.block_hash(), request)?;
                }
                Ok(None)
            }
            AnswerRole::Dismissed => Ok(None),
        }
    }

    /// A link that failed: the first peer's place is raced for, another sync peer leaves.
    fn take_link_failure(
        &mut self,
        peer: PeerId,
        error: PeerError,
        request: &GetHeadersMessage,
    ) -> Result<(), HeaderSyncError> {
        if peer == self.peer {
            // Told twice, by the request that did not leave and by the link: raced for once.
            return match self.first_peer_lost {
                Some(_) => Ok(()),
                None => self.race_for_the_first_place(error, request),
            };
        }
        self.sync_peers.leave(peer);
        self.check_the_first_place_is_raced_for()
    }

    /// Lets go of a block, since the header sync asks for none ([`crate::unrequested_block`]).
    fn refuse_unrequested_block(
        &mut self,
        peer: PeerId,
        payload: &[u8],
        position: ChainPosition<'_>,
    ) -> Result<(), HeaderSyncError> {
        let is_known = |block_hash: &BlockHash| position.holds(block_hash);
        let standing = self.pool.refuse_unrequested_block(peer, payload, is_known);
        if standing == PeerStanding::Stays {
            return Ok(());
        }
        self.sync_peers.leave(peer);
        if let Sharing::Shared { shared, .. } = &mut self.sharing {
            shared.peer_left(peer);
        }
        self.replace_first_peer(peer, HeaderSyncError::HeaderPeerLeft)
    }

    fn answer_local(&mut self, request: LocalRequest) -> Result<(), HeaderSyncError> {
        // The header sync asks for no block.
        answer_during_initial_sync(self.pool, request, InFlightHeights::none);
        check_not_stopping(self.pool)
    }

    /// The answers that the peers still owe, for the sync that follows.
    fn owed_answers(&self) -> OwedAnswers {
        match &self.sharing {
            Sharing::Shared { shared, .. } => shared.owed_answers(),
            Sharing::NotTried | Sharing::Over => self.sync_peers.owed_answers(),
        }
    }

    /// The answer to `request` where the messages to come are known: every connected peer is asked for some of them.
    /// `None` where they are not, or once no peer goes by them: the first peer is asked then.
    fn request_shared_headers(
        &mut self,
        request: &GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<Option<HeadersMessage>, HeaderSyncError> {
        let Some(first_hash) = request.locator.hashes().first().copied() else {
            return Ok(None);
        };
        self.start_sharing_from(first_hash);
        let asked_at = Instant::now();
        let deadline = asked_at + self.message_timeout;
        loop {
            // The peers that leave are replaced at once, and those that come are asked too.
            self.pool.fill_connections();
            let connected = self.pool.connected_outbound_peers();
            let Sharing::Shared { shared, .. } = &mut self.sharing else {
                return Ok(None);
            };
            let now = Instant::now();
            let is_awaited = shared.awaited_start() == Some(first_hash);
            let has_a_peer = connected.is_empty() || shared.has_a_peer(&connected);
            // Those connected lag behind the chain of the network: left alone with one of them, the node would leave it for that, and
            // wait for the others all the same.
            let is_patient = now.saturating_duration_since(asked_at) < NEWCOMER_PATIENCE;
            let is_another_to_come =
                is_patient && shared.has_a_giver() && self.pool.is_calling_a_peer();
            if !is_awaited || !(has_a_peer || is_another_to_come) {
                self.end_sharing(Some(position.height));
                return Ok(None);
            }
            if let Some((peer, headers)) = shared.take_awaited(now) {
                self.last_answering_peer = Some(peer);
                return Ok(Some(headers));
            }
            if now >= deadline {
                return Err(position.timeout());
            }
            let requests = shared.next_requests(&connected, now);
            let wait_until = deadline.min(shared.late_at());
            for shared_request in requests {
                self.send_shared_request(shared_request, request);
            }
            let Some(event) = self.pool.next_event(wait_until) else {
                if Instant::now() < wait_until {
                    // The pool's events ended before the wait did.
                    return Err(position.timeout());
                }
                continue;
            };
            self.take_event_while_sharing(event, position)?;
        }
    }

    /// Shares out the messages from the one after `first_hash` on, when they are known and were not yet.
    fn start_sharing_from(&mut self, first_hash: BlockHash) {
        if !matches!(self.sharing, Sharing::NotTried) {
            return;
        }
        let known = &self.expected_first_hashes;
        let position = known.iter().position(|hash| *hash == first_hash);
        let from_there = position.and_then(|index| known.get(index..));
        let now = Instant::now();
        let owed = self.sync_peers.owed_answers();
        let known_peers = std::mem::take(&mut self.known_peers);
        let shared = SharedHeaders::new(from_there.unwrap_or_default(), owed, known_peers, now);
        self.sharing = shared.map_or(Sharing::Over, |shared| Sharing::Shared {
            shared: Box::new(shared),
            started_at: now,
        });
    }

    /// From now on the fastest peer is asked alone, of those that say they have the block at `next_from`, the height to go on from;
    /// what the others still send is dropped. One that lags may be the fastest for the one message it has: asked for the rest, it
    /// would answer with headers from further back, and be left for it.
    fn end_sharing(&mut self, next_from: Option<u32>) {
        let sharing = std::mem::replace(&mut self.sharing, Sharing::Over);
        let Sharing::Shared { shared, started_at } = sharing else {
            return;
        };
        let fastest_ahead = next_from.and_then(|height| {
            shared.fastest_peer_where(|peer| announces_at_least(self.pool, peer, height))
        });
        if let Some(fastest) = fastest_ahead.or_else(|| shared.fastest_peer()) {
            self.peer = fastest;
        }
        self.sent_ahead.clear();
        self.known_peers = shared.known_peers();
        self.sync_peers = SyncPeers::after(shared.owed_answers(), self.peer);
        for peer in shared.peers_behind() {
            if peer != self.peer {
                self.sync_peers.leave_behind(peer);
            }
        }
        let cost = shared.cost();
        crate::log_debug!(
            LogCategory::Bench,
            "headers: {} messages from {} peers in {:.3} s, dropped {} late answers and {} of another chain",
            cost.taken_messages,
            shared.giving_peer_count(),
            started_at.elapsed().as_secs_f64(),
            cost.late_answers,
            cost.refused_answers
        );
    }

    /// Sends `shared_request`, with the locator of `request` behind its own start.
    fn send_shared_request(&mut self, shared_request: SharedRequest, request: &GetHeadersMessage) {
        let SharedRequest { peer, start } = shared_request;
        let is_sent = request_after_answer(start, request)
            .is_some_and(|message| self.pool.send(peer, NetworkMessage::GetHeaders(message)));
        if !is_sent && let Sharing::Shared { shared, .. } = &mut self.sharing {
            shared.peer_left(peer);
        }
    }

    /// One event while the messages are shared out: an answer is kept until its turn comes.
    fn take_event_while_sharing(
        &mut self,
        event: PeerEvent,
        position: ChainPosition<'_>,
    ) -> Result<(), HeaderSyncError> {
        let Sharing::Shared { shared, .. } = &mut self.sharing else {
            return Ok(());
        };
        match event {
            PeerEvent::Headers { peer, headers } => {
                if shared.take_answer(peer, headers, Instant::now()) == SharedAnswer::Refused {
                    crate::log_debug!(
                        LogCategory::Net,
                        "headers: peer={} is behind, or on another chain: the others are asked",
                        peer.number()
                    );
                }
                Ok(())
            }
            PeerEvent::LinkFailed { peer, error } => {
                shared.peer_left(peer);
                self.replace_first_peer(peer, HeaderSyncError::Peer(error))
            }
            PeerEvent::Block { peer, payload } => {
                self.refuse_unrequested_block(peer, &payload, position)
            }
            PeerEvent::Local(request) => self.answer_local(*request),
            // Every peer is asked already: an announcement changes nothing. The pool bookkeeps the rest itself.
            PeerEvent::BlocksAnnounced { .. }
            | PeerEvent::Connected { .. }
            | PeerEvent::ConnectionFailed { .. }
            | PeerEvent::BlocksNotFound { .. }
            | PeerEvent::Addresses { .. }
            | PeerEvent::PrefersHeaders { .. }
            | PeerEvent::HeadersServed { .. }
            | PeerEvent::PingInTurn { .. }
            | PeerEvent::InboundConnected { .. }
            | PeerEvent::AddressesRequested { .. }
            | PeerEvent::InboundConnection(_)
            | PeerEvent::I2p(_)
            | PeerEvent::PingAnswered { .. }
            | PeerEvent::CompactBlocksOffered { .. }
            | PeerEvent::CompactBlock { .. }
            | PeerEvent::HeaderAhead { .. }
            | PeerEvent::BlockTransactions { .. }
            | PeerEvent::CopyChecked(_)
            | PeerEvent::BatchStarted
            | PeerEvent::BlockReadBack(_)
            | PeerEvent::TransactionRelay { .. } => Ok(()),
        }
    }

    /// `left` is gone, for `failure`: when it was the first peer, the fastest of the others takes its place, and without
    /// any other the sync fails.
    fn replace_first_peer(
        &mut self,
        left: PeerId,
        failure: HeaderSyncError,
    ) -> Result<(), HeaderSyncError> {
        if left != self.peer {
            return Ok(());
        }
        let Sharing::Shared { shared, .. } = &self.sharing else {
            return Err(failure);
        };
        let Some(next) = shared.fastest_peer() else {
            return Err(failure);
        };
        self.peer = next;
        Ok(())
    }

    /// One event while `request` is the current request: its answer, if this is it.
    fn take_event(
        &mut self,
        event: PeerEvent,
        request: &GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<Option<HeadersMessage>, HeaderSyncError> {
        match event {
            PeerEvent::Headers { peer, headers } => {
                return self.take_headers(peer, headers, request);
            }
            PeerEvent::LinkFailed { peer, error } => {
                self.take_link_failure(peer, error, request)?;
            }
            PeerEvent::Block { peer, payload } => {
                self.refuse_unrequested_block(peer, &payload, position)?;
            }
            PeerEvent::BlocksAnnounced { peer, block_hashes } => {
                if let Some(last) = block_hashes.last() {
                    self.take_announcement(peer, *last, request)?;
                }
            }
            PeerEvent::Local(local_request) => self.answer_local(*local_request)?,
            // A verdict on a copy (`CopyChecked`), a batch started or a block read back comes from a
            // download already over: nobody awaits it. The pool bookkeeps the rest itself.
            PeerEvent::Connected { .. }
            | PeerEvent::ConnectionFailed { .. }
            | PeerEvent::BlocksNotFound { .. }
            | PeerEvent::Addresses { .. }
            | PeerEvent::PrefersHeaders { .. }
            | PeerEvent::HeadersServed { .. }
            | PeerEvent::PingInTurn { .. }
            | PeerEvent::InboundConnected { .. }
            | PeerEvent::AddressesRequested { .. }
            | PeerEvent::InboundConnection(_)
            | PeerEvent::I2p(_)
            | PeerEvent::PingAnswered { .. }
            | PeerEvent::CompactBlocksOffered { .. }
            | PeerEvent::CompactBlock { .. }
            | PeerEvent::HeaderAhead { .. }
            | PeerEvent::BlockTransactions { .. }
            | PeerEvent::CopyChecked(_)
            | PeerEvent::BatchStarted
            | PeerEvent::BlockReadBack(_)
            | PeerEvent::TransactionRelay { .. } => {}
        }
        Ok(None)
    }
}

impl HeadersSource for PoolPeerHeaders<'_> {
    fn request_headers(
        &mut self,
        request: GetHeadersMessage,
        position: ChainPosition<'_>,
    ) -> Result<HeadersMessage, HeaderSyncError> {
        check_not_stopping(self.pool)?;
        self.check_sync_deadline(position)?;
        if let Some(headers) = self.request_shared_headers(&request, position)? {
            return Ok(headers);
        }
        if !self.take_request_sent_ahead(&request) {
            self.sync_peers.start_request();
        }
        let first_peer = self.peer;
        let is_race = self.race_pace.start_request();
        if is_race {
            self.race_for(&request)?;
        }
        if let Some(error) = self.first_peer_lost.take() {
            // Lost since its last answer: its place is raced for with this request.
            self.race_for_the_first_place(error, &request)?;
        }
        let has_racers = self.sync_peers.is_racing();
        self.send_to_idle_peers(&request)?;
        let first_answer = self.await_answer(&request, position)?;
        let headers = self.longest_answer(first_answer, &request, position)?;
        self.settle_race();
        if is_race {
            let is_kept = has_racers && self.peer == first_peer;
            let outcome = if is_kept {
                RaceOutcome::KeptItsPlace
            } else {
                RaceOutcome::NotSettled
            };
            self.race_pace.note_outcome(outcome);
        }
        self.send_next_ahead(&headers, &request);
        Ok(headers)
    }

    fn expect_requests_after(&mut self, first_hashes: Vec<BlockHash>) {
        // The walk to come starts from blocks that every peer has.
        self.end_sharing(None);
        self.expected_first_hashes = first_hashes;
        self.sharing = Sharing::NotTried;
    }

    fn learn_where_enough_work_is(&mut self, chain: &HeaderChain, height: u32) {
        self.pool.note_enough_work_from(height);
        self.pool.ask_who_shows_enough_work(chain);
    }
}

/// Whether `headers` may answer `request`: they start after a block it named, or there are none. A
/// new block announced by its header starts elsewhere.
fn follows_the_request(headers: &HeadersMessage, request: &GetHeadersMessage) -> bool {
    headers.headers().first().is_none_or(|first| {
        let named = request.locator.hashes();
        named.contains(&first.previous_block_hash)
    })
}

/// Whether `headers` start right after the first block that `request` names, or there are none.
fn starts_where_asked(headers: &HeadersMessage, request: &GetHeadersMessage) -> bool {
    let first_header = headers.headers().first();
    first_header
        .is_none_or(|first| request.locator.hashes().first() == Some(&first.previous_block_hash))
}

/// The request for the headers after `last_hash`, the last header of the answer to `request`, with
/// `request`'s locator behind it: what the loop asks next starts from the same header.
fn request_after_answer(
    last_hash: BlockHash,
    request: &GetHeadersMessage,
) -> Option<GetHeadersMessage> {
    let mut hashes = vec![last_hash];
    for block_hash in request.locator.hashes() {
        if *block_hash != last_hash {
            hashes.push(*block_hash);
        }
    }
    hashes.truncate(MAX_LOCATOR_HASHES);
    let locator = BlockLocator::new(hashes).ok()?;
    Some(GetHeadersMessage {
        locator_version: request.locator_version,
        locator,
        stop_hash: request.stop_hash,
    })
}

/// Asks the peer for headers after our chain's tip until the chain reaches `tip`'s height, then
/// checks that `tip` stands there.
///
/// # Errors
///
/// [`HeaderSyncError`]: a header that does not chain or lacks its proof of work, a peer whose chain
/// ends below the tip or holds another block there, a peer silent past `message_timeout`, or a link
/// failure.
pub fn sync_headers_to(
    link: &mut PeerLink,
    chain: &mut HeaderChain,
    tip: ChainTip,
    message_timeout: Duration,
    context_rules: &dyn HeaderContextCheck,
) -> Result<HeaderSyncReport, HeaderSyncError> {
    let mut source = LinkHeaders {
        link,
        message_timeout,
    };
    let no_invalid_block = InvalidBlocks::new();
    let checks = HeaderChecks {
        context_rules,
        invalid_blocks: &no_invalid_block,
        low_work: LowWorkGuard::NONE,
        progress: &NoHeaderProgress,
        chain_left: ChainLeftByPeer::DropPeer,
    };
    sync_headers_with(&mut source, chain, HeaderTarget::Tip(tip), checks)
}

/// The headers to `tip` from the pool's peers, one peer at a time: the first connected peer, then,
/// should it fail, the next one, from the chain reached. `None` when the node goes on with `chain` before a peer gave it any
/// ([`HeaderTimeouts::alone`]).
///
/// # Errors
///
/// [`HeaderSyncError::NoPeerLeft`] once every peer failed and no other may join; the pool's last
/// dropped peer says why.
pub fn sync_headers_from_pool(
    pool: &mut PeerPool,
    chain: &mut HeaderChain,
    target: HeaderTarget,
    timeouts: HeaderTimeouts<'_>,
    checks: HeaderChecks<'_>,
) -> Result<Option<(HeaderSyncReport, PeerId)>, HeaderSyncError> {
    let compares_work = checks.chain_left == ChainLeftByPeer::KeepTheOneOfMoreWork;
    let mut alone = timeouts.alone;
    let mut owed = OwedAnswers::from_peers(pool.peers_owing_headers());
    loop {
        let callers = if target.missing_from(chain).is_some() {
            Callers::AreAskedToo
        } else {
            Callers::AreLeftAlone
        };
        // What a peer that failed left of the chain may be none to go on with.
        let may_go_on = alone.may_go_on_with(chain);
        let Some(peer) = wait_for_connected_peer(pool, callers, may_go_on.then_some(&alone))?
        else {
            return Ok(None);
        };
        let position = ChainPosition::of_chain(chain);
        let mut source = PoolPeerHeaders::starting(pool, peer, owed, timeouts, position);
        let extended = headers_after(&mut source, chain, target, checks);
        let synced = match extended {
            Err(failure) if compares_work && leaves_held_chain(chain, &failure) => {
                take_branch(&mut source, chain, target, &failure, checks)
            }
            extended => extended,
        };
        crate::log_debug!(
            LogCategory::Bench,
            "{}",
            source
                .dropped_answers
                .probe_line(source.race_pace.requests_made())
        );
        // The first peer may have changed: a faster one won a race ([`RACE_WAIT`]).
        let first_peer = source.peer;
        let last_answering_peer = source.last_answering_peer;
        owed = source.owed_answers();
        let failure = match synced {
            Ok(report) => {
                let end_peer = if target.is_the_end_of_the_chain() {
                    let ended = EndedSync {
                        first_peer,
                        owed,
                        target,
                    };
                    extend_from_other_peers(pool, chain, ended, timeouts, checks)
                } else {
                    first_peer
                };
                return Ok(Some((report, end_peer)));
            }
            Err(failure) => failure,
        };
        if failure == HeaderSyncError::StopRequested {
            return Err(failure);
        }
        let blamed_peer = peer_at_fault(&failure, first_peer, last_answering_peer);
        if is_chain_forgotten_after(&failure, target, chain) {
            *chain = chain.restarted();
            checks.progress.headers_given_up(chain);
        }
        pool.drop_peer(blamed_peer, DropCause::Headers(failure));
        alone = alone.after_a_peer_left();
    }
}

/// Whether `chain` goes with the peer that `failure` has the node leave, and that gave it: it is not
/// the tip's, it lacks the work, or it is without the block it had to hold. The next peer starts from
/// the genesis block.
fn is_chain_forgotten_after(
    failure: &HeaderSyncError,
    target: HeaderTarget,
    chain: &HeaderChain,
) -> bool {
    match failure {
        HeaderSyncError::LowWorkChain { .. } => true,
        HeaderSyncError::TipNotOnPeerChain { .. } if !target.is_the_end_of_the_chain() => true,
        _ => target.missing_from(chain).is_some(),
    }
}

/// Ends the header sync when the node was asked to stop.
fn check_not_stopping(pool: &PeerPool) -> Result<(), HeaderSyncError> {
    if pool.is_stop_requested() {
        return Err(HeaderSyncError::StopRequested);
    }
    Ok(())
}

/// Whether `failure` is a header following a block of `chain` below its tip: the peer's chain
/// leaves the one held, rather than breaking a rule.
fn leaves_held_chain(chain: &HeaderChain, failure: &HeaderSyncError) -> bool {
    fork_of(chain, failure).is_some_and(|height| height < chain.tip_height())
}

/// The height of the block of `chain` that the header refused by `failure` follows; `None` for a
/// block that is not there, or another failure.
fn fork_of(chain: &HeaderChain, failure: &HeaderSyncError) -> Option<u32> {
    let HeaderSyncError::HeaderChain(HeaderChainError::DoesNotExtendTip {
        previous_block_hash,
        ..
    }) = failure
    else {
        return None;
    };
    chain.height_of(previous_block_hash)
}

/// Whose fault `failure` is: the sender's for one in the headers of an answer, the first peer's for
/// one of its link or its time.
fn peer_at_fault(
    failure: &HeaderSyncError,
    first_peer: PeerId,
    last_answering_peer: Option<PeerId>,
) -> PeerId {
    if is_about_the_answer(failure) {
        return last_answering_peer.unwrap_or(first_peer);
    }
    first_peer
}

/// The height of its chain that `peer` said in its `version`: -1 when it does not know.
fn announced_height(pool: &PeerPool, peer: PeerId) -> Option<i64> {
    let handshake = pool.handshake_of(peer)?;
    Some(handshake.their_version.start_height.into())
}

/// Whether `peer` said, in its `version`, that its chain goes beyond `height`.
fn announces_beyond(pool: &PeerPool, peer: PeerId, height: u32) -> bool {
    announced_height(pool, peer).is_some_and(|announced| announced > i64::from(height))
}

/// Whether `peer` said, in its `version`, that its chain reaches `height`.
fn announces_at_least(pool: &PeerPool, peer: PeerId, height: u32) -> bool {
    announced_height(pool, peer).is_some_and(|announced| announced >= i64::from(height))
}

/// Whether `failure` is a fault of the headers an answer carried, rather than of the first peer's
/// link or time.
fn is_about_the_answer(failure: &HeaderSyncError) -> bool {
    match failure {
        HeaderSyncError::HeaderChain(_)
        | HeaderSyncError::ContextRefused { .. }
        | HeaderSyncError::PeerChainEndsBeforeTip { .. }
        | HeaderSyncError::TipNotOnPeerChain { .. }
        | HeaderSyncError::HeaderOnInvalidChain { .. }
        | HeaderSyncError::HeaderOnBlockRefusedByOrder { .. }
        | HeaderSyncError::Presync(_)
        | HeaderSyncError::LowWorkChain { .. } => true,
        HeaderSyncError::Peer(_)
        | HeaderSyncError::Timeout { .. }
        | HeaderSyncError::HeadersDownloadTimeout { .. }
        | HeaderSyncError::NoPeerLeft
        | HeaderSyncError::HeaderPeerLeft
        | HeaderSyncError::StopRequested => false,
    }
}

/// What the sync from a first peer leaves to those that follow.
struct EndedSync {
    /// The first peer at its end.
    first_peer: PeerId,
    /// The answers other peers, or that one, still owe it.
    owed: OwedAnswers,
    /// How far the others are asked to go too.
    target: HeaderTarget,
}

/// After the header peer's chain, the headers of every other connected peer that says it is further
/// ahead: a header peer that lags, or hides the end of its chain, does not hold the sync back.
fn extend_from_other_peers(
    pool: &mut PeerPool,
    chain: &mut HeaderChain,
    ended: EndedSync,
    timeouts: HeaderTimeouts<'_>,
    checks: HeaderChecks<'_>,
) -> PeerId {
    let EndedSync {
        first_peer: header_peer,
        mut owed,
        target,
    } = ended;
    let mut end_peer = header_peer;
    for peer in pool.connected_outbound_peers() {
        let tip_before = chain.tip_hash();
        // Asked again when another peer, that raced with it, was the one at fault.
        while peer != header_peer && announces_beyond(pool, peer, chain.tip_height()) {
            let position = ChainPosition::of_chain(chain);
            let mut source = PoolPeerHeaders::starting(pool, peer, owed, timeouts, position);
            let taken = take_headers_of(&mut source, chain, target, checks);
            let first_peer = source.peer;
            let last_answering_peer = source.last_answering_peer;
            owed = source.owed_answers();
            let failure = match taken {
                Ok(()) => break,
                // The headers held are kept, and the download that follows ends at once.
                Err(HeaderSyncError::StopRequested) => return end_peer,
                Err(failure) => failure,
            };
            let blamed_peer = peer_at_fault(&failure, first_peer, last_answering_peer);
            pool.drop_peer(blamed_peer, DropCause::Headers(failure));
        }
        if chain.tip_hash() != tip_before {
            end_peer = peer;
        }
    }
    end_peer
}

/// The headers of the peer behind `source` after `chain`, to its end as `to_its_end` says, or its
/// branch when it leaves the chain for one of more work.
fn take_headers_of(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    to_its_end: HeaderTarget,
    checks: HeaderChecks<'_>,
) -> Result<(), HeaderSyncError> {
    match headers_after(source, chain, to_its_end, checks) {
        Err(failure @ HeaderSyncError::HeaderChain(HeaderChainError::DoesNotExtendTip { .. })) => {
            take_branch(source, chain, to_its_end, &failure, checks).map(drop)
        }
        extended => extended.map(drop),
    }
}

/// The chain of the peer behind `source`, that left `chain` with `failure`, in the place of `chain`
/// if it has more work: of two branches of as much, the one held was seen first. A named tip has
/// the last word: the chain that leads to it is taken.
fn take_branch(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    target: HeaderTarget,
    failure: &HeaderSyncError,
    checks: HeaderChecks<'_>,
) -> Result<HeaderSyncReport, HeaderSyncError> {
    let fork_height = fork_of(chain, failure);
    let Some((fork_height, mut branch)) =
        fork_height.and_then(|height| Some((height, chain.up_to(height)?)))
    else {
        return Ok(HeaderSyncReport::default());
    };
    let report = headers_after(source, &mut branch, target, checks)?;
    let has_more_work = branch.work_above(fork_height) > chain.work_above(fork_height);
    if has_more_work || !target.is_the_end_of_the_chain() {
        crate::log_info!(
            "headers: a peer's chain, up to height {}, takes the place of the one held above height {fork_height}",
            branch.tip_height()
        );
        *chain = branch;
    }
    Ok(report)
}

/// Every header of a peer that follows `chain`, up to `target`; those of a chain of too little work
/// first checked without being kept.
fn headers_after(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    target: HeaderTarget,
    checks: HeaderChecks<'_>,
) -> Result<HeaderSyncReport, HeaderSyncError> {
    let low_work = low_work_sync_of(chain, checks.low_work);
    sync_low_work_headers(source, chain, checks, low_work)?;
    sync_headers_with(source, chain, target, checks)
}

/// Whether the peers that called the node are asked for headers, when it called none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Callers {
    /// Without the header of its own block the node can do nothing: whoever is there is asked.
    AreAskedToo,
    AreLeftAlone,
}

/// The first connected peer to ask for headers, once one is; `None` when the node goes on before that, as `alone` says.
fn wait_for_connected_peer(
    pool: &mut PeerPool,
    callers: Callers,
    alone: Option<&GoingOnAlone<'_>>,
) -> Result<Option<PeerId>, HeaderSyncError> {
    let _started_by_work = alone.and_then(GoingOnAlone::start_for_work);
    let look_interval = alone.and_then(GoingOnAlone::look_interval);
    let look_interval = look_interval.unwrap_or(PEER_WAIT);
    let waits_for_a_caller = alone.is_some_and(GoingOnAlone::waits_for_a_caller);
    loop {
        let connected = connected_peer_now(pool);
        if alone.is_some_and(|alone| alone.is_due(connected.is_some(), Instant::now())) {
            return Ok(None);
        }
        if connected.is_some() {
            return Ok(connected);
        }
        if callers == Callers::AreAskedToo
            && let Some(caller) = pool.block_source_peers().first()
        {
            return Ok(Some(*caller));
        }
        if !pool.has_prospects() && !waits_for_a_caller {
            if alone.is_some_and(GoingOnAlone::is_due_without_anybody_to_call) {
                return Ok(None);
            }
            return Err(HeaderSyncError::NoPeerLeft);
        }
        await_pool_event(pool, Instant::now() + look_interval)?;
    }
}

/// Whether a peer that the node calls is connected at some time before `deadline`; `false` as soon as
/// none is left to call.
///
/// # Errors
///
/// [`HeaderSyncError::StopRequested`] when the node is asked to stop meanwhile.
pub(crate) fn has_connected_peer_before(
    pool: &mut PeerPool,
    deadline: Instant,
) -> Result<bool, HeaderSyncError> {
    while Instant::now() < deadline {
        if connected_peer_now(pool).is_some() {
            return Ok(true);
        }
        if !pool.has_prospects() {
            return Ok(false);
        }
        await_pool_event(pool, deadline.min(Instant::now() + PEER_WAIT))?;
    }
    Ok(false)
}

/// The first outbound peer connected, if one is; the pool goes on calling others.
fn connected_peer_now(pool: &mut PeerPool) -> Option<PeerId> {
    pool.fill_connections();
    pool.connected_outbound_peers().first().copied()
}

/// Waits for the pool until `deadline`. The pool bookkeeps every event itself; the interfaces are
/// answered meanwhile: unanswered, they were told the node was shutting down.
fn await_pool_event(pool: &mut PeerPool, deadline: Instant) -> Result<(), HeaderSyncError> {
    if let Some(PeerEvent::Local(request)) = pool.next_event(deadline) {
        answer_during_initial_sync(pool, *request, InFlightHeights::none);
        check_not_stopping(pool)?;
    }
    Ok(())
}

/// The parameters by which the two passes over a low-work chain judge the headers of `network`. On a
/// network of one's own, only the default signet looked for through other seeds has these passes: any
/// other has no minimum work.
const fn parameters_of_low_work_on(network: PeerNetwork) -> &'static ChainParameters {
    match network {
        PeerNetwork::Mainnet => &ChainParameters::MAINNET,
        PeerNetwork::Testnet3 => &ChainParameters::TESTNET3,
        PeerNetwork::Testnet4 => &ChainParameters::TESTNET4,
        PeerNetwork::Signet | PeerNetwork::Own(_) => &ChainParameters::SIGNET,
        PeerNetwork::Regtest => &ChainParameters::REGTEST,
    }
}

/// What the two passes over a low-work chain read for `chain`'s network.
fn low_work_sync_of(chain: &HeaderChain, guard: LowWorkGuard) -> LowWorkSync {
    let parameters = parameters_of_low_work_on(chain.network());
    LowWorkSync {
        minimum_chain_work: guard.minimum_chain_work,
        headers_sync: parameters.headers_sync(),
        network: parameters.consensus(),
        now: NodeClock::System.now(),
        budget_headers: guard.budget_headers,
        known_message_ends: guard.known_message_ends,
    }
}

/// The header sync's loop, whatever the source.
fn sync_headers_with(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    target: HeaderTarget,
    checks: HeaderChecks<'_>,
) -> Result<HeaderSyncReport, HeaderSyncError> {
    let mut report = HeaderSyncReport::default();
    let mut chain_work = work_of_chain(chain);
    let mut enough_from = None;
    loop {
        if let HeaderTarget::Tip(tip) = target
            && chain.tip_height() >= tip.height
        {
            check_tip_on_chain(chain, tip)?;
            return check_enough_work(chain, chain_work, checks.low_work).map(|()| report);
        }
        let request = GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: chain.locator().map_err(HeaderSyncError::HeaderChain)?,
            stop_hash: stop_hash_of(target),
        };
        let headers = source.request_headers(request, ChainPosition::of_chain(chain))?;
        let height_before = chain.tip_height();
        let hashed_headers = HashedHeader::of_each(headers.headers());
        let appended = append_checked(chain, &hashed_headers, checks)?;
        let appended_count = appended.count;
        let appended_work =
            work_between(chain, height_before.saturating_add(1), chain.tip_height());
        chain_work = chain_work.saturating_add(appended_work);
        check_low_work_budget(chain, chain_work, checks.low_work)?;
        if enough_from.is_none() {
            let least_work = checks.low_work.minimum_chain_work;
            enough_from = first_height_past(chain, chain_work, least_work);
        }
        if let Some(height) = enough_from {
            source.learn_where_enough_work_is(chain, height);
        }
        report.message_count = report.message_count.saturating_add(1);
        report.appended_count = report.appended_count.saturating_add(appended_count);
        let ends_for_now = appended.refused_for_now.is_some();
        if let Some(refusal) = appended.refused_for_now {
            if let HeaderTarget::Tip(_) = target {
                // The tip asked for cannot be reached yet, and this is why.
                return Err(refusal);
            }
            tell_headers_end_for_now(&refusal);
        }
        let is_message_full = headers.headers().len() >= MAX_HEADERS_PER_MESSAGE;
        let has_more = appended_count > 0 && is_message_full && !ends_for_now;
        match target {
            HeaderTarget::Tip(tip) if appended_count == 0 && chain.tip_height() < tip.height => {
                return Err(HeaderSyncError::PeerChainEndsBeforeTip {
                    peer_height: chain.tip_height(),
                    tip,
                });
            }
            HeaderTarget::PeerBest if !has_more => {
                return check_enough_work(chain, chain_work, checks.low_work).map(|()| report);
            }
            HeaderTarget::PeerBestThrough(block) if !has_more => {
                check_enough_work(chain, chain_work, checks.low_work)?;
                return check_tip_on_chain(chain, block).map(|()| report);
            }
            HeaderTarget::Tip(_) | HeaderTarget::PeerBest | HeaderTarget::PeerBestThrough(_) => {}
        }
    }
}

/// Refuses a chain still below the minimum work once it holds more headers than the budget
/// ([`crate::chain_work`]).
fn check_low_work_budget(
    chain: &HeaderChain,
    chain_work: ChainWork,
    guard: LowWorkGuard,
) -> Result<(), HeaderSyncError> {
    let header_count = usize::try_from(chain.tip_height()).unwrap_or(usize::MAX);
    let is_over_budget = header_count > guard.budget_headers;
    if is_over_budget && chain_work < guard.minimum_chain_work {
        return Err(low_work_chain(chain, chain_work, guard));
    }
    Ok(())
}

/// Refuses a complete chain below the minimum work
fn check_enough_work(
    chain: &HeaderChain,
    chain_work: ChainWork,
    guard: LowWorkGuard,
) -> Result<(), HeaderSyncError> {
    if chain_work < guard.minimum_chain_work {
        return Err(low_work_chain(chain, chain_work, guard));
    }
    Ok(())
}

fn low_work_chain(
    chain: &HeaderChain,
    chain_work: ChainWork,
    guard: LowWorkGuard,
) -> HeaderSyncError {
    HeaderSyncError::LowWorkChain {
        height: chain.tip_height(),
        chain_work,
        minimum_chain_work: guard.minimum_chain_work,
    }
}

/// The stop hash of a `getheaders`: the tip asked for, or none.
fn stop_hash_of(target: HeaderTarget) -> BlockHash {
    match target {
        HeaderTarget::Tip(tip) => tip.block_hash,
        HeaderTarget::PeerBest | HeaderTarget::PeerBestThrough(_) => {
            BlockHash::from_hash(Hash256::from_bytes([0; 32]))
        }
    }
}

/// What [`append_checked`] took of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppendedHeaders {
    /// How many headers the chain has more.
    pub(crate) count: usize,
    /// Why the header after them is refused, when it is for now only: the chain of its sender goes no further until its time has come.
    pub(crate) refused_for_now: Option<HeaderSyncError>,
}

/// Says why the headers of a peer end before its chain does.
pub(crate) fn tell_headers_end_for_now(refusal: &HeaderSyncError) {
    let question = match refusal {
        HeaderSyncError::HeaderOnBlockRefusedByOrder { .. } => "",
        _ => " Is the clock of this computer late?",
    };
    crate::log_info!(
        "headers: {refusal}: the headers before it are kept, and so is the peer.{question}"
    );
}

/// Appends `headers` one by one: a header already known is skipped. One that is refused for now only ends them, and is no fault of its sender: the
/// clock of this node may be the late one, or its operator the one who refuses the chain of everybody, and it would lose every peer that has that
/// block.
pub(crate) fn append_checked(
    chain: &mut HeaderChain,
    headers: &[HashedHeader],
    checks: HeaderChecks<'_>,
) -> Result<AppendedHeaders, HeaderSyncError> {
    let mut appended_count: usize = 0;
    let mut refused_for_now = None;
    for hashed in headers {
        if chain.height_of(&hashed.block_hash()).is_some() {
            continue;
        }
        if let Err(refusal) = check_new_header(chain, hashed, checks) {
            if !refusal.is_for_now_only() {
                return Err(refusal);
            }
            refused_for_now = Some(refusal);
            break;
        }
        let outcome = chain
            .append_hashed(std::slice::from_ref(hashed))
            .map_err(HeaderSyncError::HeaderChain)?;
        appended_count = appended_count.saturating_add(outcome.appended_count);
    }
    if appended_count > 0 {
        checks.progress.headers_appended(chain);
    }
    Ok(AppendedHeaders {
        count: appended_count,
        refused_for_now,
    })
}

/// What a header that `chain` does not hold is checked against before it joins it.
fn check_new_header(
    chain: &HeaderChain,
    hashed: &HashedHeader,
    checks: HeaderChecks<'_>,
) -> Result<(), HeaderSyncError> {
    check_not_on_invalid_chain(chain, hashed, checks.invalid_blocks)?;
    let extends_tip = hashed.header().previous_block_hash == chain.tip_hash();
    if extends_tip {
        check_in_context(chain, hashed, checks.context_rules)?;
    }
    Ok(())
}

/// Refuses a header that is a block found invalid, or builds on one
fn check_not_on_invalid_chain(
    chain: &HeaderChain,
    hashed: &HashedHeader,
    invalid_blocks: &InvalidBlocks,
) -> Result<(), HeaderSyncError> {
    let block_hash = hashed.block_hash();
    let height = chain.tip_height().saturating_add(1);
    let own_and_parent = [block_hash, hashed.header().previous_block_hash];
    let Some(culprit) = own_and_parent
        .iter()
        .find(|hash| invalid_blocks.contains(hash))
    else {
        return Ok(());
    };
    if invalid_blocks.is_refused_by_order(culprit) {
        return Err(HeaderSyncError::HeaderOnBlockRefusedByOrder { height, block_hash });
    }
    Err(HeaderSyncError::HeaderOnInvalidChain { height, block_hash })
}

/// The proof of work of `header`, then the rules that need the chain's context.
fn check_in_context(
    chain: &HeaderChain,
    hashed: &HashedHeader,
    context_rules: &dyn HeaderContextCheck,
) -> Result<(), HeaderSyncError> {
    let height = chain.tip_height().saturating_add(1);
    check_proof_of_work_of_hashed(hashed, chain.network()).map_err(|error| {
        HeaderSyncError::HeaderChain(HeaderChainError::InvalidProofOfWork { height, error })
    })?;
    context_rules
        .check_next_header(chain, hashed.header())
        .map_err(|refusal| HeaderSyncError::ContextRefused {
            height,
            block_hash: hashed.block_hash(),
            refusal,
        })
}

/// Checks that the chain holds `tip`'s hash at its height.
fn check_tip_on_chain(chain: &HeaderChain, tip: ChainTip) -> Result<(), HeaderSyncError> {
    let Some(found) = chain.hash_at(tip.height) else {
        return Err(HeaderSyncError::PeerChainEndsBeforeTip {
            peer_height: chain.tip_height(),
            tip,
        });
    };
    if found != tip.block_hash {
        return Err(HeaderSyncError::TipNotOnPeerChain { tip, found });
    }
    Ok(())
}

/// A peer's chain leaving the headers held below their tip, as a reorganisation across a restart
/// shows it.
#[cfg(test)]
mod chain_left_tests {
    use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{HeaderSyncError, leaves_held_chain};
    use crate::test_blocks::mined_regtest_headers;

    fn chain_of(count: usize) -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain.append(&mined_regtest_headers(count, 4)).unwrap();
        chain
    }

    fn not_extending(chain: &HeaderChain, previous_block_hash: BlockHash) -> HeaderSyncError {
        HeaderSyncError::HeaderChain(HeaderChainError::DoesNotExtendTip {
            height: chain.tip_height() + 1,
            previous_block_hash,
            tip_hash: chain.tip_hash(),
        })
    }

    #[test]
    fn passing_a_header_on_a_block_below_the_tip_leaves_the_held_chain() {
        let chain = chain_of(10);
        let fork = chain.hash_at(6).unwrap();

        assert!(leaves_held_chain(&chain, &not_extending(&chain, fork)));
    }

    #[test]
    fn breaking_a_header_on_an_unknown_block_breaks_a_rule_instead() {
        let chain = chain_of(10);
        let unknown = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        assert!(!leaves_held_chain(&chain, &not_extending(&chain, unknown)));
    }

    #[test]
    fn neutral_other_failures_are_not_a_chain_left() {
        let chain = chain_of(3);

        assert!(!leaves_held_chain(&chain, &HeaderSyncError::NoPeerLeft));
        assert!(!leaves_held_chain(&chain, &HeaderSyncError::HeaderPeerLeft));
    }

    #[test]
    fn inverse_the_tip_itself_is_not_left() {
        let chain = chain_of(5);
        let tip = chain.tip_hash();

        assert!(!leaves_held_chain(&chain, &not_extending(&chain, tip)));
    }

    #[test]
    fn derived_the_genesis_block_of_a_longer_chain_is_a_fork_point() {
        let chain = chain_of(4);
        let genesis = chain.hash_at(0).unwrap();

        assert!(leaves_held_chain(&chain, &not_extending(&chain, genesis)));
    }
}

/// The request sent ahead of the loop: the headers after the last one received, the loop's next
/// request starting from that same header.
#[cfg(test)]
mod sent_ahead_tests {
    use bitcoin2050_p2p::constants::{MAX_LOCATOR_HASHES, PROTOCOL_VERSION};
    use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage};
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{RequestSentAhead, request_after_answer};
    use crate::peer_pool::PeerId;

    fn hash(seed: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([seed; 32]))
    }

    fn request_with(locator: Vec<BlockHash>, stop_hash: BlockHash) -> GetHeadersMessage {
        GetHeadersMessage {
            locator_version: PROTOCOL_VERSION,
            locator: BlockLocator::new(locator).unwrap(),
            stop_hash,
        }
    }

    #[test]
    fn passing_the_next_request_starts_from_the_last_header_received() {
        let request = request_with(vec![hash(2), hash(1)], hash(0));

        let next = request_after_answer(hash(9), &request).unwrap();

        assert_eq!(next.locator.hashes(), [hash(9), hash(2), hash(1)]);
        assert_eq!(next.stop_hash, hash(0));
    }

    /// The loop's request from another header, or to another stop, is not the one sent ahead.
    #[test]
    fn breaking_another_first_header_or_stop_is_not_the_request_sent_ahead() {
        let sent_ahead = RequestSentAhead {
            peer: PeerId::for_tests(1),
            number: 1,
            first_hash: hash(9),
            stop_hash: hash(0),
        };

        assert!(!sent_ahead.matches(&request_with(vec![hash(8), hash(9)], hash(0))));
        assert!(!sent_ahead.matches(&request_with(vec![hash(9)], hash(7))));
    }

    /// The loop's own locator behind the first header changes nothing: the peer answers from the
    /// first header it knows, the last one it sent.
    #[test]
    fn neutral_the_rest_of_the_loops_locator_changes_nothing() {
        let sent_ahead = RequestSentAhead {
            peer: PeerId::for_tests(1),
            number: 1,
            first_hash: hash(9),
            stop_hash: hash(0),
        };

        assert!(sent_ahead.matches(&request_with(vec![hash(9), hash(5), hash(1)], hash(0))));
    }

    /// The request built ahead is the one it then recognises.
    #[test]
    fn inverse_the_request_built_ahead_matches_itself() {
        let request = request_with(vec![hash(3)], hash(0));
        let next = request_after_answer(hash(4), &request).unwrap();
        let sent_ahead = RequestSentAhead {
            peer: PeerId::for_tests(2),
            number: 1,
            first_hash: hash(4),
            stop_hash: hash(0),
        };

        assert!(sent_ahead.matches(&next));
    }

    /// A full locator stays within the bound, the last header first, and the header already at its
    /// head is not repeated.
    #[test]
    fn derived_the_locator_stays_within_the_bound_without_a_repeat() {
        let full: Vec<BlockHash> = (0..u8::try_from(MAX_LOCATOR_HASHES).unwrap())
            .map(hash)
            .collect();
        let request = request_with(full, hash(255));

        let next = request_after_answer(hash(200), &request).unwrap();
        let repeated = request_after_answer(hash(0), &request).unwrap();

        assert_eq!(next.locator.hashes().len(), MAX_LOCATOR_HASHES);
        assert_eq!(next.locator.hashes().first(), Some(&hash(200)));
        assert_eq!(repeated.locator.hashes().len(), MAX_LOCATOR_HASHES);
        assert_eq!(
            repeated
                .locator
                .hashes()
                .iter()
                .filter(|block_hash| **block_hash == hash(0))
                .count(),
            1
        );
    }
}

/// Another peer's headers, once the first peer gave its chain: the chain of most work is kept.
#[cfg(test)]
mod other_peers_chain_tests {
    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
    use bitcoin2050_p2p::message::{GetHeadersMessage, HeadersMessage};
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::BlockHeader;

    use super::{
        ChainLeftByPeer, ChainPosition, HeaderChecks, HeaderSyncError, HeadersSource,
        InvalidBlocks, NoHeaderProgress, take_headers_of,
    };
    use crate::chain::ChainName;
    use crate::chain_work::LowWorkGuard;
    use crate::header_rules::{ConsensusHeaderRules, NodeClock};
    use crate::test_blocks::{GENERATED_START_TIME, mined_regtest_branch, mined_regtest_headers};

    /// The first peer's chain, and where the other peer's leaves it.
    const FIRST_BLOCKS: usize = 10;
    const FORK_HEIGHT: usize = 6;

    /// An honest peer: the headers of its chain after the first block of the locator that it knows.
    struct OtherPeer(Vec<BlockHeader>);

    impl HeadersSource for OtherPeer {
        fn request_headers(
            &mut self,
            request: GetHeadersMessage,
            _position: ChainPosition<'_>,
        ) -> Result<HeadersMessage, HeaderSyncError> {
            let height_of = |asked| self.0.iter().position(|held| held.block_hash() == asked);
            let locator = request.locator.hashes();
            let fork = locator.iter().find_map(|asked| height_of(*asked));
            let after_fork = fork.map_or(0, |position| position + 1);
            Ok(HeadersMessage::new(self.0[after_fork..].to_vec()).unwrap())
        }
    }

    fn first_chain() -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain
            .append(&mined_regtest_headers(FIRST_BLOCKS, 1))
            .unwrap();
        chain
    }

    /// The first chain up to the fork, then `count` other blocks.
    fn branch_of(count: usize) -> Vec<BlockHeader> {
        let mut headers = mined_regtest_headers(FORK_HEIGHT, 1);
        let fork = headers[FORK_HEIGHT - 1];
        headers.extend(mined_regtest_branch(&fork, FORK_HEIGHT, count, 2));
        headers
    }

    fn take(
        chain: &mut HeaderChain,
        peers_headers: Vec<BlockHeader>,
    ) -> Result<(), HeaderSyncError> {
        let now = UnixTimeSeconds::new(i64::from(GENERATED_START_TIME) + 10_000_000);
        let rules = ConsensusHeaderRules::for_chain(ChainName::Regtest, NodeClock::Fixed(now));
        let checks = HeaderChecks {
            context_rules: &rules,
            invalid_blocks: &InvalidBlocks::new(),
            low_work: LowWorkGuard::NONE,
            progress: &NoHeaderProgress,
            chain_left: ChainLeftByPeer::DropPeer,
        };
        let to_its_end = super::HeaderTarget::PeerBest;
        take_headers_of(&mut OtherPeer(peers_headers), chain, to_its_end, checks)
    }

    #[test]
    fn passing_a_branch_of_more_work_takes_the_place_of_the_chain() {
        let mut chain = first_chain();
        let branch = branch_of(5);

        take(&mut chain, branch.clone()).unwrap();

        assert_eq!(chain.tip_height(), 11);
        assert_eq!(chain.tip_hash(), branch[10].block_hash());
    }

    /// A header without its work: the peer is at fault, and the chain stays.
    #[test]
    fn breaking_a_branch_that_breaks_a_rule_leaves_the_chain_and_blames_the_peer() {
        let mut chain = first_chain();
        let tip_before = chain.tip_hash();
        let mut branch = branch_of(5);
        branch[8].bits = 0x1d00_ffff;

        let refused = take(&mut chain, branch);

        assert!(matches!(
            refused,
            Err(HeaderSyncError::HeaderChain(
                HeaderChainError::InvalidProofOfWork { height: 9, .. }
            ))
        ));
        assert_eq!(chain.tip_hash(), tip_before);
    }

    /// As much work, or less: the chain first seen stays.
    #[test]
    fn neutral_a_branch_of_no_more_work_changes_nothing() {
        let mut chain = first_chain();
        let tip_before = chain.tip_hash();

        take(&mut chain, branch_of(4)).unwrap();
        take(&mut chain, branch_of(2)).unwrap();

        assert_eq!(chain.tip_hash(), tip_before);
        assert_eq!(chain.tip_height(), 10);
    }

    #[test]
    fn inverse_headers_that_follow_the_chain_extend_it() {
        let mut chain = first_chain();
        let longer = mined_regtest_headers(FIRST_BLOCKS + 3, 1);

        take(&mut chain, longer.clone()).unwrap();

        assert_eq!(chain.tip_hash(), longer[12].block_hash());
    }

    /// Every height of the chain then reads the branch, and the blocks left are no longer found in
    /// it.
    #[test]
    fn derived_the_chain_taken_is_read_by_height_and_by_hash() {
        let mut chain = first_chain();
        let left = mined_regtest_headers(FIRST_BLOCKS, 1);
        let branch = branch_of(5);

        take(&mut chain, branch.clone()).unwrap();

        for (position, header) in branch.iter().enumerate() {
            let height = u32::try_from(position + 1).unwrap();
            assert_eq!(chain.header_at(height), Some(header));
            assert_eq!(chain.height_of(&header.block_hash()), Some(height));
        }
        for header in &left[FORK_HEIGHT..] {
            assert_eq!(chain.height_of(&header.block_hash()), None);
        }
    }
}

/// The headers of a peer whose last one is ahead of the clock.
#[cfg(test)]
mod late_clock_tests {
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::message::{GetHeadersMessage, HeadersMessage};
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::BlockHeader;

    use super::{
        ChainLeftByPeer, ChainPosition, HeaderChecks, HeaderContextCheck, HeaderContextRefusal,
        HeaderSyncError, HeaderTarget, HeadersSource, InvalidBlocks, LowWorkGuard,
        NoHeaderProgress, VerdictPermanence, sync_headers_with,
    };
    use crate::test_blocks::mined_regtest_headers;

    /// A peer that gives all its headers, again each time it is asked.
    struct WholeAnswer {
        headers: Vec<BlockHeader>,
        asked_count: usize,
    }

    impl HeadersSource for WholeAnswer {
        fn request_headers(
            &mut self,
            _request: GetHeadersMessage,
            _position: ChainPosition<'_>,
        ) -> Result<HeadersMessage, HeaderSyncError> {
            self.asked_count += 1;
            Ok(HeadersMessage::new(self.headers.clone()).unwrap())
        }
    }

    /// Refuses the header at this height, for now or for good.
    struct RefusedAt {
        height: u32,
        permanence: VerdictPermanence,
    }

    impl HeaderContextCheck for RefusedAt {
        fn check_next_header(
            &self,
            chain: &HeaderChain,
            _header: &BlockHeader,
        ) -> Result<(), HeaderContextRefusal> {
            if chain.tip_height() + 1 < self.height {
                return Ok(());
            }
            Err(HeaderContextRefusal::RuleBroken {
                rule_identifier: "CONSENSUS-HEADER-008",
                reason: "time-too-new".to_owned(),
                permanence: self.permanence,
            })
        }
    }

    /// The chain after the headers of a peer whose eighth one is refused, what the sync says, and how many times it asked.
    fn synced_with(
        permanence: VerdictPermanence,
    ) -> (HeaderChain, Result<usize, HeaderSyncError>, usize) {
        let mut chain = HeaderChain::new(Network::Regtest);
        let mut source = WholeAnswer {
            headers: mined_regtest_headers(9, 4),
            asked_count: 0,
        };
        let context_rules = RefusedAt {
            height: 8,
            permanence,
        };
        let no_invalid_block = InvalidBlocks::new();
        let checks = HeaderChecks {
            context_rules: &context_rules,
            invalid_blocks: &no_invalid_block,
            low_work: LowWorkGuard::NONE,
            progress: &NoHeaderProgress,
            chain_left: ChainLeftByPeer::DropPeer,
        };
        let synced = sync_headers_with(&mut source, &mut chain, HeaderTarget::PeerBest, checks);
        let appended = synced.map(|report| report.appended_count);
        (chain, appended, source.asked_count)
    }

    /// A node that starts with a late clock: the peer is not at fault, and what came before is kept.
    #[test]
    fn breaking_a_header_ahead_of_the_clock_ends_the_headers_without_a_fault() {
        let (chain, synced, asked_count) = synced_with(VerdictPermanence::MayChangeWithTime);

        assert_eq!(synced, Ok(7));
        assert_eq!(chain.tip_height(), 7);
        assert_eq!(asked_count, 1);
    }

    /// The operator refuses a block that every peer has: none of them is at fault.
    #[test]
    fn breaking_a_block_refused_by_order_ends_the_headers_without_a_fault() {
        let headers = mined_regtest_headers(9, 4);
        let mut invalid_blocks = InvalidBlocks::new();
        invalid_blocks.insert_refused_by_order(headers[7].block_hash());
        let refused_by_no_rule = RefusedAt {
            height: 100,
            permanence: VerdictPermanence::Permanent,
        };
        let checks = HeaderChecks {
            context_rules: &refused_by_no_rule,
            invalid_blocks: &invalid_blocks,
            low_work: LowWorkGuard::NONE,
            progress: &NoHeaderProgress,
            chain_left: ChainLeftByPeer::DropPeer,
        };
        let mut chain = HeaderChain::new(Network::Regtest);
        let mut source = WholeAnswer {
            headers,
            asked_count: 0,
        };

        let synced = sync_headers_with(&mut source, &mut chain, HeaderTarget::PeerBest, checks);

        assert_eq!(synced.map(|report| report.appended_count), Ok(7));
        assert_eq!(chain.tip_height(), 7);
        assert_eq!(source.asked_count, 1);
    }

    #[test]
    fn neutral_a_header_refused_for_good_is_still_the_fault_of_its_sender() {
        let (_, synced, _) = synced_with(VerdictPermanence::Permanent);

        let refused = matches!(
            synced,
            Err(HeaderSyncError::ContextRefused { height: 8, .. })
        );
        assert!(refused, "{synced:?}");
    }
}
