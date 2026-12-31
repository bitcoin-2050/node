//! When a node goes on with the chain it holds, though none of its peers gave it a header.
//!
//! There is one wait for the headers of a peer, and three reasons to end it without them:
//!
//! - somebody gives the node a block: a miner found it, and cannot wait for peers who are absent;
//! - on a chain for tests, somebody asks for work, or nobody has begun the chain yet;
//! - the node has its chain, and nobody has answered for too long: its operator would be refused for as long as the network is away.

use std::time::Duration;

use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::chain::ChainTip;

use crate::chain_work::{ChainWork, work_of_chain};
use crate::clock::Instant;
use crate::genesis::GENESIS_HEIGHT;
use crate::services::requests::{LocalRequests, StartedByWork};

/// How long a node waits for the peers it knows of before it begins, on its own, a chain that nobody may
/// have begun: long enough for them to answer, short enough for whoever starts the first node of all.
pub(crate) const WAIT_BEFORE_BEGINNING_A_CHAIN: Duration = Duration::from_secs(10);
/// How long a node that lacks few blocks waits for somebody to give it headers: on a network that answers, the first peer takes a
/// few seconds.
const WAIT_FOR_ANYBODY: Duration = Duration::from_secs(30);
/// The same, for a node left for long: it lacks many blocks, which its first synchronization takes several times faster than the
/// follower does. It makes sure that the network is away.
const WAIT_FOR_ANYBODY_FAR_BEHIND: Duration = Duration::from_mins(10);
/// The most blocks that the follower takes as well as the first synchronization: a week of them, 144 a day.
pub(crate) const FAR_BEHIND_BLOCKS: u32 = 7 * 144;
/// How often a wait looks at the blocks given to the node.
const GIVEN_BLOCK_LOOK_INTERVAL: Duration = Duration::from_millis(20);

/// Whether a node without a peer gives work to who asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkAlone {
    /// On a chain for tests: a block on an old one costs nobody anything.
    Given,
    /// On the main network.
    Refused,
}

/// What a node does while none of the peers that it calls answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WithoutPeers {
    /// It waits for one: others have a chain that it is to take.
    WaitForOne,
    /// The same, until somebody asks it for work: on a chain for tests, that it has nearly whole.
    WaitForOneUnlessAskedForWork,
    /// It calls nobody, and may be called: a block or a question for work says what it is for, and no peer is awaited for it.
    WaitForACaller(WorkAlone),
    /// It begins the chain itself, after a while: nobody else may have.
    BeginTheChain,
}

/// What says that a node goes on with its chain before a peer gives it headers.
#[derive(Debug, Clone, Copy)]
pub struct GoingOnAlone<'session> {
    /// Where the interfaces ask, when some are served.
    requests: Option<&'session LocalRequests>,
    /// The last block of the chain held.
    held_tip: BlockHash,
    without_peers: WithoutPeers,
    /// How long nobody may answer before the node goes on; `None` for as long as it takes.
    longest_silence: Option<Duration>,
    began_at: Instant,
    /// Whether a peer was there, and was left.
    was_a_peer_left: bool,
}

impl<'session> GoingOnAlone<'session> {
    /// From `held_tip`, the last block of the chain held, for a wait that begins now.
    #[must_use]
    pub fn from_tip(
        held_tip: BlockHash,
        requests: Option<&'session LocalRequests>,
        without_peers: WithoutPeers,
        longest_silence: Option<Duration>,
    ) -> GoingOnAlone<'session> {
        GoingOnAlone {
            requests,
            held_tip,
            without_peers,
            longest_silence,
            began_at: Instant::now(),
            was_a_peer_left: false,
        }
    }

    /// For a sync that is nothing without a peer.
    #[must_use]
    pub fn never(held_tip: BlockHash) -> GoingOnAlone<'session> {
        GoingOnAlone::from_tip(held_tip, None, WithoutPeers::WaitForOne, None)
    }

    /// Whether `chain`, which peers may have changed since, is still one to go on with.
    pub(crate) fn may_go_on_with(&self, chain: &HeaderChain) -> bool {
        chain.height_of(&self.held_tip).is_some()
    }

    /// Whether the node goes on at `now`; `is_a_peer_connected` says whether one of those that it calls is.
    pub(crate) fn is_due(&self, is_a_peer_connected: bool, now: Instant) -> bool {
        let waited = now.saturating_duration_since(self.began_at);
        if self
            .longest_silence
            .is_some_and(|longest| waited >= longest)
        {
            return true;
        }
        if is_a_peer_connected {
            return false;
        }
        self.is_given_the_next_block() || (self.is_somebody_waiting() && waited >= self.patience())
    }

    /// A block on the last one is judged at once. On one that the node does not know, a peer that is about to give it is awaited a
    /// while.
    fn is_given_the_next_block(&self) -> bool {
        let requests = self.requests;
        requests.is_some_and(|given| given.is_a_block_waiting_on(&self.held_tip))
    }

    fn is_somebody_waiting(&self) -> bool {
        let is_a_block_waiting = self.requests.is_some_and(LocalRequests::is_a_block_waiting);
        let is_work_asked =
            self.gives_work() && self.requests.is_some_and(LocalRequests::is_work_asked);
        self.begins_the_chain() || is_a_block_waiting || is_work_asked
    }

    fn gives_work(&self) -> bool {
        matches!(
            self.without_peers,
            WithoutPeers::WaitForOneUnlessAskedForWork
                | WithoutPeers::WaitForACaller(WorkAlone::Given)
        )
    }

    /// How long who waits for the node waits for its peers too.
    fn patience(&self) -> Duration {
        if self.waits_for_a_caller() {
            return Duration::ZERO;
        }
        WAIT_BEFORE_BEGINNING_A_CHAIN
    }

    fn begins_the_chain(&self) -> bool {
        self.without_peers == WithoutPeers::BeginTheChain
    }

    /// The same wait, once a peer was left.
    pub(crate) fn after_a_peer_left(self) -> GoingOnAlone<'session> {
        GoingOnAlone {
            was_a_peer_left: true,
            ..self
        }
    }

    /// Whether the node goes on because it has nobody to call. Once a peer was left, who is missing says less than why that one was.
    pub(crate) fn is_due_without_anybody_to_call(&self) -> bool {
        self.begins_the_chain() && !self.was_a_peer_left
    }

    /// Whether the node calls nobody: that no peer is left to call says nothing.
    pub(crate) fn waits_for_a_caller(&self) -> bool {
        matches!(self.without_peers, WithoutPeers::WaitForACaller(_))
    }

    /// Has whoever asks for work wait for the node, where it starts for them.
    pub(crate) fn start_for_work(&self) -> Option<StartedByWork<'session>> {
        let starts_for_work = self.without_peers == WithoutPeers::WaitForACaller(WorkAlone::Given);
        self.requests
            .filter(|_| starts_for_work)
            .map(LocalRequests::start_for_work)
    }

    /// How often to look at who waits for the node; `None` when nobody can.
    pub(crate) fn look_interval(&self) -> Option<Duration> {
        self.requests.map(|_| GIVEN_BLOCK_LOOK_INTERVAL)
    }
}

/// What tells how many blocks a node that was away may lack.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Absence {
    pub(crate) now_seconds: i64,
    /// Between two blocks.
    pub(crate) spacing_seconds: u32,
}

/// How long a node may hear nothing before it goes on with `header_chain`, whose blocks are in its state up to `state_tip`; `None` for
/// as long as it takes.
///
/// It waits so for as long as it takes without the work asked, which the follower would never get, and when it knows of more missing
/// blocks than the follower takes well: it was stopped in the middle of its first synchronization.
pub(crate) fn longest_silence_with(
    header_chain: &HeaderChain,
    state_tip: ChainTip,
    minimum_chain_work: ChainWork,
    absence: Absence,
) -> Option<Duration> {
    let is_of_this_chain = state_tip.height > GENESIS_HEIGHT
        && header_chain.hash_at(state_tip.height) == Some(state_tip.block_hash);
    let missing_blocks = header_chain.tip_height().saturating_sub(state_tip.height);
    let has_enough_work = work_of_chain(header_chain) >= minimum_chain_work;
    if !is_of_this_chain || missing_blocks > FAR_BEHIND_BLOCKS || !has_enough_work {
        return None;
    }
    let last_block_time = i64::from(header_chain.header_at(state_tip.height)?.time);
    let age_seconds = absence.now_seconds.saturating_sub(last_block_time);
    let long_absence_seconds =
        i64::from(FAR_BEHIND_BLOCKS).saturating_mul(i64::from(absence.spacing_seconds));
    if age_seconds > long_absence_seconds {
        return Some(WAIT_FOR_ANYBODY_FAR_BEHIND);
    }
    Some(WAIT_FOR_ANYBODY)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::{BlockHash, Hash256};
    use bitcoin2050_validation::chain::ChainTip;

    use super::{
        Absence, FAR_BEHIND_BLOCKS, GoingOnAlone, WAIT_FOR_ANYBODY, WAIT_FOR_ANYBODY_FAR_BEHIND,
        WithoutPeers, longest_silence_with,
    };
    use crate::chain_work::{ChainWork, work_of_chain};
    use crate::test_blocks::mined_regtest_headers;

    const SPACING_SECONDS: u32 = 600;

    fn chain_of(count: u32) -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        let headers = mined_regtest_headers(usize::try_from(count).unwrap(), 1);
        chain.append(&headers).unwrap();
        chain
    }

    fn tip_at(chain: &HeaderChain, height: u32) -> ChainTip {
        let block_hash = chain.hash_at(height).unwrap();
        ChainTip { height, block_hash }
    }

    /// How long nobody may answer a node that holds `chain`, its blocks up to `height`, `blocks_late` blocks after that one.
    fn silence_with(chain: &HeaderChain, height: u32, blocks_late: u32) -> Option<Duration> {
        let last_block_time = i64::from(chain.header_at(height).unwrap().time);
        let absence = Absence {
            now_seconds: last_block_time + i64::from(blocks_late) * i64::from(SPACING_SECONDS),
            spacing_seconds: SPACING_SECONDS,
        };
        longest_silence_with(chain, tip_at(chain, height), work_of_chain(chain), absence)
    }

    #[test]
    fn passing_a_node_that_lacks_few_blocks_goes_on_soon() {
        let chain = chain_of(10);

        assert_eq!(silence_with(&chain, 10, 1), Some(WAIT_FOR_ANYBODY));
        assert_eq!(
            silence_with(&chain, 10, FAR_BEHIND_BLOCKS),
            Some(WAIT_FOR_ANYBODY)
        );
    }

    /// It was stopped between headers and their blocks: nothing else sets it apart from a node with every block.
    #[test]
    fn inverse_headers_whose_blocks_are_missing_do_not_keep_a_node_waiting() {
        let chain = chain_of(10);

        assert_eq!(silence_with(&chain, 9, 1), Some(WAIT_FOR_ANYBODY));
    }

    #[test]
    fn neutral_a_node_left_for_long_goes_on_later() {
        let chain = chain_of(10);

        assert_eq!(
            silence_with(&chain, 10, FAR_BEHIND_BLOCKS + 1),
            Some(WAIT_FOR_ANYBODY_FAR_BEHIND)
        );
    }

    /// The follower would take the rest of the history one block after the other.
    #[test]
    fn breaking_a_node_stopped_in_its_first_synchronization_waits_for_a_peer() {
        let chain = chain_of(FAR_BEHIND_BLOCKS + 2);

        assert_eq!(silence_with(&chain, 1, 1), None);
        assert_eq!(silence_with(&chain, 2, 1), Some(WAIT_FOR_ANYBODY));
        assert_eq!(silence_with(&chain, 0, 1), None);
    }

    #[test]
    fn breaking_a_chain_that_is_not_the_one_asked_waits_for_a_peer() {
        let chain = chain_of(10);
        let absence = Absence {
            now_seconds: 0,
            spacing_seconds: SPACING_SECONDS,
        };
        let work = work_of_chain(&chain);
        let more_work = work.saturating_add(ChainWork::of_bits(0x207f_ffff));
        let elsewhere = ChainTip {
            height: 10,
            block_hash: BlockHash::from_hash(Hash256::from_bytes([7; 32])),
        };

        let with_too_little_work =
            longest_silence_with(&chain, tip_at(&chain, 10), more_work, absence);
        assert_eq!(with_too_little_work, None);
        assert_eq!(longest_silence_with(&chain, elsewhere, work, absence), None);
    }

    /// The chain that nobody has begun is begun at once when there is nobody to call, but not because the only peer was left: why it
    /// was is what its operator has to know.
    #[test]
    fn neutral_a_chain_is_not_begun_because_the_only_peer_was_left() {
        let held_tip = chain_of(1).tip_hash();
        let nobody_yet = GoingOnAlone::from_tip(held_tip, None, WithoutPeers::BeginTheChain, None);
        let somebody_left = nobody_yet.after_a_peer_left();

        assert!(nobody_yet.is_due_without_anybody_to_call());
        assert!(!somebody_left.is_due_without_anybody_to_call());
    }

    /// Peers that connect and say nothing of use are no better than none.
    #[test]
    fn derived_a_silence_ends_though_a_peer_is_connected() {
        let chain = chain_of(10);
        let held_tip = chain.tip_hash();
        let silence = Some(WAIT_FOR_ANYBODY);
        let alone = GoingOnAlone::from_tip(held_tip, None, WithoutPeers::WaitForOne, silence);
        let ends_at = alone.began_at + WAIT_FOR_ANYBODY;

        for is_a_peer_connected in [true, false] {
            assert!(!alone.is_due(is_a_peer_connected, alone.began_at));
            assert!(alone.is_due(is_a_peer_connected, ends_at));
        }
        let waits_for_ever = GoingOnAlone::never(held_tip);
        assert!(!waits_for_ever.is_due(false, ends_at + WAIT_FOR_ANYBODY_FAR_BEHIND));
    }
}
