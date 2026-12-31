//! The two passes over the headers of a chain below the minimum chain work.

pub(crate) mod by_message;

use std::collections::VecDeque;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::num::NonZeroU32;

use bitcoin2050_consensus::{
    BlockHeight, HeadersSyncParameters, MAX_FUTURE_BLOCK_TIME_SECONDS, NetworkParameters,
    UnixTimeSeconds, permitted_difficulty_transition,
};
use bitcoin2050_p2p::constants::{MAX_HEADERS_PER_MESSAGE, PROTOCOL_VERSION};
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_p2p::header_chain::{HeaderChain, HeaderChainError};
use bitcoin2050_p2p::message::{BlockLocator, GetHeadersMessage};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::proof_of_work::check_proof_of_work_of_hashed;
use bitcoin2050_primitives::{BlockHash, Hash256};

use crate::chain_work::{ChainWork, work_of_chain};
use crate::header_sync::{
    ChainPosition, HeaderChecks, HeaderProgress, HeaderSyncError, HeadersSource, append_checked,
    tell_headers_end_for_now,
};

/// The most headers a chain can gain per second of time since its start, given the median-time-past
/// rule.
const MAX_HEADERS_PER_SECOND: i64 = 6;

/// Which of the two passes a header was refused in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersSyncPhase {
    /// The first pass, which keeps no header (`State::PRESYNC`).
    Presync,
    /// The second pass, which keeps the headers that match their commitments (`State::REDOWNLOAD`).
    Redownload,
}

impl fmt::Display for HeadersSyncPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeadersSyncPhase::Presync => formatter.write_str("first pass"),
            HeadersSyncPhase::Redownload => formatter.write_str("second pass"),
        }
    }
}

/// Why the two passes gave up on a peer's chain
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresyncError {
    /// A header does not follow the previous one (`non-continuous headers`).
    NotContinuous {
        /// The pass.
        phase: HeadersSyncPhase,
        /// The height the header would have.
        height: u32,
    },
    /// A header's bits are no permitted transition from its parent's (`invalid difficulty
    /// transition`).
    DifficultyTransition {
        /// The pass.
        phase: HeadersSyncPhase,
        /// The height of the header.
        height: u32,
    },
    /// The chain is longer than the time since its start allows (`exceeded max commitments`).
    TooManyCommitments {
        /// The height reached.
        height: u32,
        /// The most commitments allowed.
        max_commitments: u64,
    },
    /// The clock stands more than two hours before the start's median time past
    ClockBehindChainStart {
        /// The start's median time past.
        chain_start_median_time_past: i64,
        /// The time now.
        now: i64,
    },
    /// The second pass met more committed heights than the first kept (`commitment overrun`).
    CommitmentOverrun {
        /// The height of the header.
        height: u32,
    },
    /// A header of the second pass does not hash to the bit the first kept (`commitment mismatch`):
    /// the peer served another chain.
    CommitmentMismatch {
        /// The height of the header.
        height: u32,
    },
    /// The peer stopped serving its chain during the second pass, before the minimum work
    /// (`incomplete headers message... (redownload phase)`).
    RedownloadIncomplete {
        /// The height reached.
        height: u32,
    },
}

impl fmt::Display for PresyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PresyncError::NotContinuous { phase, height } => write!(
                formatter,
                "the header at height {height} does not follow the previous one ({phase})"
            ),
            PresyncError::DifficultyTransition { phase, height } => write!(
                formatter,
                "the header at height {height} changes the difficulty more than permitted ({phase})"
            ),
            PresyncError::TooManyCommitments {
                height,
                max_commitments,
            } => write!(
                formatter,
                "the chain passes {max_commitments} commitments at height {height}: longer than time allows"
            ),
            PresyncError::ClockBehindChainStart {
                chain_start_median_time_past,
                now,
            } => write!(
                formatter,
                "the clock ({now}) stands more than two hours before the chain start's median time past ({chain_start_median_time_past})"
            ),
            PresyncError::CommitmentOverrun { height } => write!(
                formatter,
                "the second pass reached height {height} past every commitment of the first"
            ),
            PresyncError::CommitmentMismatch { height } => write!(
                formatter,
                "the header at height {height} does not match the first pass's commitment"
            ),
            PresyncError::RedownloadIncomplete { height } => write!(
                formatter,
                "the peer stopped serving its chain at height {height} during the second pass"
            ),
        }
    }
}

impl std::error::Error for PresyncError {}

/// What the two passes read: the work to reach, the chain's parameters, and the time.
#[derive(Debug, Clone, Copy)]
pub struct LowWorkSync {
    /// The work a chain must prove before any of its headers is kept.
    pub minimum_chain_work: ChainWork,
    /// The commitment period and buffer for the chain.
    pub headers_sync: HeadersSyncParameters,
    /// The chain's consensus parameters, for the difficulty transitions.
    pub network: &'static NetworkParameters,
    /// The time now, which bounds the length of a chain.
    pub now: UnixTimeSeconds,
    /// The most headers the first pass walks below the minimum work.
    pub budget_headers: usize,
    /// Where the messages end, as far as it is known before the first pass.
    pub known_message_ends: &'static [BlockHash],
}

/// The header both passes start from: the node's best header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChainStart {
    height: u32,
    block_hash: BlockHash,
    bits: u32,
    time: u32,
    chain_work: ChainWork,
}

/// What the first pass keeps of a chain: one salted bit every `period` headers.
#[derive(Debug, Clone)]
pub struct HeaderCommitments {
    period_blocks: NonZeroU32,
    offset_blocks: u32,
    salt: RandomState,
    bits: VecDeque<bool>,
    max_commitments: u64,
}

impl HeaderCommitments {
    /// Empty commitments, every `period_blocks` headers from a random offset, salted with a random
    /// key, at most `max_commitments`.
    #[must_use]
    pub fn new(period_blocks: NonZeroU32, max_commitments: u64) -> HeaderCommitments {
        let salt = RandomState::new();
        let random_word = salt.hash_one(period_blocks.get());
        let offset_word = random_word % u64::from(period_blocks.get());
        HeaderCommitments {
            period_blocks,
            offset_blocks: u32::try_from(offset_word).unwrap_or(0),
            salt,
            bits: VecDeque::new(),
            max_commitments,
        }
    }

    /// Bits kept and not yet checked.
    #[must_use]
    pub fn bit_count(&self) -> usize {
        self.bits.len()
    }

    fn is_committed_height(&self, height: u32) -> bool {
        height % self.period_blocks == self.offset_blocks
    }

    fn bit_of(&self, block_hash: &BlockHash) -> bool {
        let salted_hash = self.salt.hash_one(block_hash.as_hash().as_bytes());
        salted_hash & 1 == 1
    }

    /// Keeps the bit of the header at `height` when the height is a committed one.
    ///
    /// # Errors
    ///
    /// [`PresyncError::TooManyCommitments`] past the most commitments allowed.
    fn record(&mut self, height: u32, block_hash: &BlockHash) -> Result<(), PresyncError> {
        if !self.is_committed_height(height) {
            return Ok(());
        }
        let bit = self.bit_of(block_hash);
        self.bits.push_back(bit);
        let commitment_count = u64::try_from(self.bits.len()).unwrap_or(u64::MAX);
        if commitment_count > self.max_commitments {
            return Err(PresyncError::TooManyCommitments {
                height,
                max_commitments: self.max_commitments,
            });
        }
        Ok(())
    }

    /// Checks the header at `height` of the second pass against the next bit kept, when the height
    /// is a committed one.
    ///
    /// # Errors
    ///
    /// [`PresyncError::CommitmentOverrun`] when no bit is left,
    /// [`PresyncError::CommitmentMismatch`] when the bit differs.
    fn check(&mut self, height: u32, block_hash: &BlockHash) -> Result<(), PresyncError> {
        if !self.is_committed_height(height) {
            return Ok(());
        }
        let Some(expected_bit) = self.bits.pop_front() else {
            return Err(PresyncError::CommitmentOverrun { height });
        };
        if self.bit_of(block_hash) != expected_bit {
            return Err(PresyncError::CommitmentMismatch { height });
        }
        Ok(())
    }
}

/// The most commitments a chain starting at a median time past of `chain_start_median_time_past`
/// may need now.
///
/// # Errors
///
/// [`PresyncError::ClockBehindChainStart`] when even the two hours do not cover the gap.
pub fn max_commitments(
    chain_start_median_time_past: i64,
    now: UnixTimeSeconds,
    period_blocks: NonZeroU32,
) -> Result<u64, PresyncError> {
    let max_seconds_since_start = now
        .seconds()
        .saturating_sub(chain_start_median_time_past)
        .saturating_add(MAX_FUTURE_BLOCK_TIME_SECONDS);
    let behind = PresyncError::ClockBehindChainStart {
        chain_start_median_time_past,
        now: now.seconds(),
    };
    let seconds = u64::try_from(max_seconds_since_start).map_err(|_| behind)?;
    let headers_per_second = u64::try_from(MAX_HEADERS_PER_SECOND).unwrap_or(u64::MAX);
    let max_headers = seconds.saturating_mul(headers_per_second);
    Ok(max_headers / u64::from(period_blocks.get()))
}

/// Both passes over the peer's chain when the node's header chain is below the minimum work, the
/// headers released into `chain` with every rule of `checks`; nothing when it is not.
///
/// # Errors
///
/// [`HeaderSyncError::Presync`] when either pass gives up, [`HeaderSyncError::LowWorkChain`] when
/// the peer's chain ends below the minimum work, or a header refused by `checks`.
pub(crate) fn sync_low_work_headers(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    checks: HeaderChecks<'_>,
    low_work: LowWorkSync,
) -> Result<(), HeaderSyncError> {
    let start = chain_start_of(chain);
    if start.chain_work >= low_work.minimum_chain_work {
        return Ok(());
    }
    let median_time_past = median_time_past_of(chain);
    let period_blocks = low_work.headers_sync.commitment_period_blocks;
    let max_commitments = max_commitments(median_time_past, low_work.now, period_blocks)
        .map_err(HeaderSyncError::Presync)?;
    let commitments = HeaderCommitments::new(period_blocks, max_commitments);
    let empty_pass = FirstPass {
        start,
        commitments,
        message_ends: MessageEnds::default(),
    };
    let first_pass = presync(source, chain, empty_pass, low_work, checks.progress)?;
    redownload(source, chain, first_pass, checks, low_work)
}

/// Where both passes start, and the bits the first pass keeps: given to the first pass empty,
/// handed to the second filled.
struct FirstPass {
    start: ChainStart,
    commitments: HeaderCommitments,
    message_ends: MessageEnds,
}

/// The most messages whose last header the first pass keeps: a chain of two million headers. A longer
/// one is asked for one message at a time past them.
const MOST_MESSAGE_ENDS: usize = 1_000;

/// The last header of each message of the first pass, where the requests of the second start: they are
/// sent several at a time, and what comes back is checked as if they were not.
#[derive(Debug, Default)]
struct MessageEnds {
    block_hashes: Vec<BlockHash>,
}

impl MessageEnds {
    fn note(&mut self, last_hash: BlockHash) {
        if self.block_hashes.len() < MOST_MESSAGE_ENDS {
            self.block_hashes.push(last_hash);
        }
    }
}

/// The best header of `chain`, with its work.
fn chain_start_of(chain: &HeaderChain) -> ChainStart {
    let height = chain.tip_height();
    let tip_header = chain.header_at(height);
    ChainStart {
        height,
        block_hash: chain.tip_hash(),
        bits: tip_header.map_or(0, |header| header.bits),
        time: tip_header.map_or(0, |header| header.time),
        chain_work: work_of_chain(chain),
    }
}

/// The median of the times of the last eleven headers of `chain`.
fn median_time_past_of(chain: &HeaderChain) -> i64 {
    let mut times = Vec::new();
    let mut height = Some(chain.tip_height());
    while let Some(current_height) = height {
        if times.len() >= bitcoin2050_consensus::MEDIAN_TIME_SPAN_BLOCKS {
            break;
        }
        let Some(header) = chain.header_at(current_height) else {
            break;
        };
        times.push(header.time);
        height = current_height.checked_sub(1);
    }
    times.sort_unstable();
    let middle = times.len() / 2;
    times.get(middle).map_or(0, |time| i64::from(*time))
}

/// What is held of a chain that the peer gives: a bit in each period, and the headers of the second pass that wait.
#[derive(Debug)]
struct HeldForChain {
    commitments: HeaderCommitments,
    buffer: RedownloadBuffer,
}

/// Where one pass stands on the peer's chain.
#[derive(Debug)]
struct PassWalk {
    phase: HeadersSyncPhase,
    last_hash: BlockHash,
    last_bits: u32,
    last_time: u32,
    height: u32,
    chain_work: ChainWork,
}

impl PassWalk {
    /// Where the walk stands, for the request it makes while the node holds `chain`.
    fn position<'chain>(&self, chain: &'chain HeaderChain) -> ChainPosition<'chain> {
        ChainPosition {
            height: self.height,
            tip_time: self.last_time,
            held: chain,
        }
    }

    fn starting_at(start: ChainStart, phase: HeadersSyncPhase) -> PassWalk {
        PassWalk {
            phase,
            last_hash: start.block_hash,
            last_bits: start.bits,
            last_time: start.time,
            height: start.height,
            chain_work: start.chain_work,
        }
    }

    /// Takes the next header after the checks both passes make: it follows the previous one,
    /// carries its proof of work and a permitted difficulty transition.
    fn take(
        &mut self,
        hashed: &HashedHeader,
        network: Network,
        parameters: &NetworkParameters,
    ) -> Result<(u32, BlockHash), HeaderSyncError> {
        let (header, block_hash) = (hashed.header(), hashed.block_hash());
        let height = self.height.saturating_add(1);
        if header.previous_block_hash != self.last_hash {
            let phase = self.phase;
            return Err(HeaderSyncError::Presync(PresyncError::NotContinuous {
                phase,
                height,
            }));
        }
        check_proof_of_work_of_hashed(hashed, network).map_err(|error| {
            HeaderSyncError::HeaderChain(HeaderChainError::InvalidProofOfWork { height, error })
        })?;
        check_transition(parameters, self.phase, height, self.last_bits, header.bits)?;
        self.chain_work = self
            .chain_work
            .saturating_add(ChainWork::of_bits(header.bits));
        self.last_hash = block_hash;
        self.last_bits = header.bits;
        self.last_time = header.time;
        self.height = height;
        Ok((height, block_hash))
    }

    /// Takes a message of the first pass, which leaves one bit every period in `commitments`.
    fn take_in_first_pass(
        &mut self,
        received: &[HashedHeader],
        commitments: &mut HeaderCommitments,
        network: Network,
        parameters: &NetworkParameters,
    ) -> Result<(), HeaderSyncError> {
        for header in received {
            let (height, block_hash) = self.take(header, network, parameters)?;
            commitments
                .record(height, &block_hash)
                .map_err(HeaderSyncError::Presync)?;
        }
        Ok(())
    }

    /// Takes a message of the second pass: its headers wait until those after them match enough bits of the first one, or until
    /// the work asked is reached.
    fn take_in_second_pass(
        &mut self,
        received: &[HashedHeader],
        held: &mut HeldForChain,
        network: Network,
        low_work: LowWorkSync,
    ) -> Result<(), HeaderSyncError> {
        let HeldForChain {
            commitments,
            buffer,
        } = held;
        for header in received {
            let (height, block_hash) = self.take(header, network, low_work.network)?;
            if self.chain_work >= low_work.minimum_chain_work {
                buffer.release_everything();
            }
            if !buffer.is_releasing_everything() {
                commitments
                    .check(height, &block_hash)
                    .map_err(HeaderSyncError::Presync)?;
            }
            buffer.push(*header);
        }
        Ok(())
    }
}

/// Refuses a header whose bits are no permitted transition from its parent's.
fn check_transition(
    parameters: &NetworkParameters,
    phase: HeadersSyncPhase,
    height: u32,
    old_bits: u32,
    new_bits: u32,
) -> Result<(), HeaderSyncError> {
    let is_permitted =
        permitted_difficulty_transition(parameters, BlockHeight::new(height), old_bits, new_bits);
    if !is_permitted {
        return Err(HeaderSyncError::Presync(
            PresyncError::DifficultyTransition { phase, height },
        ));
    }
    Ok(())
}

/// The request for the headers after `last_hash`, with the chain's own locator behind it.
fn request_after(
    last_hash: BlockHash,
    chain: &HeaderChain,
) -> Result<GetHeadersMessage, HeaderSyncError> {
    let chain_locator = chain.locator().map_err(HeaderSyncError::HeaderChain)?;
    let mut hashes = vec![last_hash];
    for block_hash in chain_locator.hashes() {
        if *block_hash != last_hash {
            hashes.push(*block_hash);
        }
    }
    let locator = BlockLocator::new(hashes)
        .map_err(|error| HeaderSyncError::HeaderChain(HeaderChainError::Locator(error)))?;
    Ok(GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator,
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    })
}

/// Where the requests from `start` begin, of the messages the node carries the ends of. They were asked from the first block
/// on: nothing is known of those that start between two of them.
fn carried_requests_from(start: ChainStart, known_message_ends: &[BlockHash]) -> Vec<BlockHash> {
    let mut first_hashes = vec![start.block_hash];
    let start_position = known_message_ends
        .iter()
        .position(|end| *end == start.block_hash);
    match start_position {
        Some(position) => first_hashes.extend(known_message_ends.iter().skip(position + 1)),
        None if start.height == 0 => first_hashes.extend(known_message_ends),
        None => {}
    }
    first_hashes
}

/// The first pass, from `start` until the work reaches the minimum at the end of a message: no
/// header kept, one bit every period.
fn presync(
    source: &mut dyn HeadersSource,
    chain: &HeaderChain,
    empty_pass: FirstPass,
    low_work: LowWorkSync,
    progress: &dyn HeaderProgress,
) -> Result<FirstPass, HeaderSyncError> {
    let FirstPass {
        start,
        mut commitments,
        mut message_ends,
    } = empty_pass;
    source.expect_requests_after(carried_requests_from(start, low_work.known_message_ends));
    let network = chain.network();
    let mut walk = PassWalk::starting_at(start, HeadersSyncPhase::Presync);
    loop {
        let request = request_after(walk.last_hash, chain)?;
        let headers = source.request_headers(request, walk.position(chain))?;
        let received = HashedHeader::of_each(headers.headers());
        walk.take_in_first_pass(&received, &mut commitments, network, low_work.network)?;
        progress.presync_reached(walk.height, walk.last_time);
        if walk.chain_work >= low_work.minimum_chain_work {
            return Ok(FirstPass {
                start,
                commitments,
                message_ends,
            });
        }
        message_ends.note(walk.last_hash);
        let walked_headers = usize::try_from(walk.height).unwrap_or(usize::MAX);
        let is_over_budget = walked_headers > low_work.budget_headers;
        if is_over_budget || headers.headers().len() < MAX_HEADERS_PER_MESSAGE {
            return Err(HeaderSyncError::LowWorkChain {
                height: walk.height,
                chain_work: walk.chain_work,
                minimum_chain_work: low_work.minimum_chain_work,
            });
        }
    }
}

/// The second pass, from `start` again.
fn redownload(
    source: &mut dyn HeadersSource,
    chain: &mut HeaderChain,
    first_pass: FirstPass,
    checks: HeaderChecks<'_>,
    low_work: LowWorkSync,
) -> Result<(), HeaderSyncError> {
    let network = chain.network();
    let FirstPass {
        start,
        commitments,
        message_ends,
    } = first_pass;
    let mut first_hashes = vec![start.block_hash];
    first_hashes.extend(message_ends.block_hashes);
    source.expect_requests_after(first_hashes);
    let mut walk = PassWalk::starting_at(start, HeadersSyncPhase::Redownload);
    let mut held = HeldForChain {
        commitments,
        buffer: RedownloadBuffer::new(low_work.headers_sync.redownload_buffer_blocks),
    };
    loop {
        let request = request_after(walk.last_hash, chain)?;
        let headers = source.request_headers(request, walk.position(chain))?;
        let received = HashedHeader::of_each(headers.headers());
        walk.take_in_second_pass(&received, &mut held, network, low_work)?;
        let appended = append_checked(chain, &held.buffer.ready_headers(), checks)?;
        if let Some(refusal) = appended.refused_for_now {
            tell_headers_end_for_now(&refusal);
            return Ok(());
        }
        if held.buffer.is_empty() && held.buffer.is_releasing_everything() {
            return Ok(());
        }
        if headers.headers().len() < MAX_HEADERS_PER_MESSAGE {
            let height = walk.height;
            return Err(HeaderSyncError::Presync(
                PresyncError::RedownloadIncomplete { height },
            ));
        }
    }
}

/// The headers of the second pass waiting for enough commitments behind them.
#[derive(Debug)]
struct RedownloadBuffer {
    headers: VecDeque<HashedHeader>,
    capacity_blocks: u32,
    is_releasing_everything: bool,
}

impl RedownloadBuffer {
    fn new(capacity_blocks: u32) -> RedownloadBuffer {
        RedownloadBuffer {
            headers: VecDeque::new(),
            capacity_blocks,
            is_releasing_everything: false,
        }
    }

    fn push(&mut self, header: HashedHeader) {
        self.headers.push_back(header);
    }

    /// From now on every header leaves the buffer at once: the work is reached.
    fn release_everything(&mut self) {
        self.is_releasing_everything = true;
    }

    fn is_releasing_everything(&self) -> bool {
        self.is_releasing_everything
    }

    fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// The headers that may leave, oldest first: beyond the capacity, or all of them once the work
    /// is reached.
    fn ready_headers(&mut self) -> Vec<HashedHeader> {
        let capacity = usize::try_from(self.capacity_blocks).unwrap_or(usize::MAX);
        let ready_count = if self.is_releasing_everything {
            self.headers.len()
        } else {
            self.headers.len().saturating_sub(capacity)
        };
        self.headers.drain(..ready_count).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_consensus::{HeadersSyncParameters, NetworkParameters, UnixTimeSeconds};
    use bitcoin2050_p2p::constants::MAX_HEADERS_PER_MESSAGE;
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::message::{GetHeadersMessage, HeadersMessage};
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_primitives::{BlockHash, BlockHeader};

    use super::{
        HeaderCommitments, HeadersSyncPhase, LowWorkSync, PresyncError, check_transition,
        max_commitments, sync_low_work_headers,
    };
    use crate::chain_work::{ChainWork, LowWorkGuard};
    use crate::header_rules::{ConsensusHeaderRules, NodeClock};
    use crate::header_sync::{
        ChainPosition, HeaderChecks, HeaderSyncError, HeadersSource, InvalidBlocks,
    };
    use crate::test_blocks::{
        GENERATED_START_TIME as START_TIME, mined_regtest_headers as mined_headers,
    };

    /// A peer that serves `first` on its first pass of requests from the genesis block, and
    /// `second` on every later one: an honest peer when both are the same chain.
    struct ScriptedPeer {
        first: Vec<BlockHeader>,
        second: Vec<BlockHeader>,
        passes_from_genesis: usize,
        requests: usize,
    }

    impl ScriptedPeer {
        fn honest(chain: Vec<BlockHeader>) -> ScriptedPeer {
            ScriptedPeer {
                first: chain.clone(),
                second: chain,
                passes_from_genesis: 0,
                requests: 0,
            }
        }

        fn serving(&self) -> &[BlockHeader] {
            if self.passes_from_genesis <= 1 {
                &self.first
            } else {
                &self.second
            }
        }
    }

    impl HeadersSource for ScriptedPeer {
        fn request_headers(
            &mut self,
            request: GetHeadersMessage,
            _position: ChainPosition<'_>,
        ) -> Result<HeadersMessage, HeaderSyncError> {
            self.requests += 1;
            let genesis = Network::Regtest.genesis_block_hash();
            let first_known = request.locator.hashes().first().copied().unwrap();
            if first_known == genesis {
                self.passes_from_genesis += 1;
            }
            let chain = self.serving();
            let start = chain
                .iter()
                .position(|header| header.block_hash() == first_known)
                .map_or(0, |position| position + 1);
            let end = (start + MAX_HEADERS_PER_MESSAGE).min(chain.len());
            Ok(HeadersMessage::new(chain[start..end].to_vec()).unwrap())
        }
    }

    fn low_work_sync(minimum_work_headers: u128, period: u32, buffer: u32) -> LowWorkSync {
        LowWorkSync {
            minimum_chain_work: ChainWork::from_u128(minimum_work_headers * 2),
            headers_sync: HeadersSyncParameters {
                commitment_period_blocks: NonZeroU32::new(period).unwrap(),
                redownload_buffer_blocks: buffer,
            },
            network: &NetworkParameters::REGTEST,
            now: UnixTimeSeconds::new(i64::from(START_TIME) + 10_000_000),
            budget_headers: usize::MAX,
            known_message_ends: &[],
        }
    }

    fn run(
        peer: &mut ScriptedPeer,
        chain: &mut HeaderChain,
        low_work: LowWorkSync,
    ) -> Result<(), HeaderSyncError> {
        let rules = ConsensusHeaderRules::for_chain(
            crate::chain::ChainName::Regtest,
            NodeClock::Fixed(low_work.now),
        );
        let invalid_blocks = InvalidBlocks::new();
        let checks = HeaderChecks {
            context_rules: &rules,
            invalid_blocks: &invalid_blocks,
            low_work: LowWorkGuard::NONE,
            progress: &crate::header_sync::NoHeaderProgress,
            chain_left: crate::header_sync::ChainLeftByPeer::DropPeer,
        };
        sync_low_work_headers(peer, chain, checks, low_work)
    }

    #[test]
    fn passing_an_honest_chain_is_kept_once_it_proves_the_minimum_work() {
        let headers = mined_headers(4_500, 1);
        let mut peer = ScriptedPeer::honest(headers.clone());
        let mut chain = HeaderChain::new(Network::Regtest);

        run(&mut peer, &mut chain, low_work_sync(3_000, 25, 400)).unwrap();

        assert!(chain.tip_height() >= 3_000);
        assert_eq!(chain.hash_at(3_000), Some(headers[2_999].block_hash()));
    }

    /// A peer that serves another chain on the second pass is caught by a commitment, and not one
    /// of its headers reaches the header chain: they wait in the buffer.
    #[test]
    fn breaking_another_chain_on_the_second_pass_leaves_nothing_in_the_header_chain() {
        let mut peer = ScriptedPeer {
            first: mined_headers(3_000, 1),
            second: mined_headers(3_000, 2),
            passes_from_genesis: 0,
            requests: 0,
        };
        let mut chain = HeaderChain::new(Network::Regtest);

        let refused = run(&mut peer, &mut chain, low_work_sync(2_500, 10, 1_000));

        assert!(
            matches!(
                refused,
                Err(HeaderSyncError::Presync(
                    PresyncError::CommitmentMismatch { .. }
                ))
            ),
            "{refused:?}"
        );
        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn breaking_a_chain_that_ends_below_the_minimum_work_is_refused_without_a_header_kept() {
        let mut peer = ScriptedPeer::honest(mined_headers(1_200, 1));
        let mut chain = HeaderChain::new(Network::Regtest);

        let refused = run(&mut peer, &mut chain, low_work_sync(2_000, 10, 100));

        assert!(matches!(
            refused,
            Err(HeaderSyncError::LowWorkChain { height: 1_200, .. })
        ));
        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn breaking_a_chain_longer_than_time_allows_is_given_up() {
        let mut peer = ScriptedPeer::honest(mined_headers(2_100, 1));
        let mut chain = HeaderChain::new(Network::Regtest);
        let genesis_time = i64::from(Network::Regtest.genesis_header().time);
        let mut low_work = low_work_sync(2_100, 10, 100);
        // 7,000 seconds before the genesis block, within the two hours of future blocks: (7200 -
        // 7000) * 6 / 10 = 120 commitments at most, for 210 needed.
        low_work.now = UnixTimeSeconds::new(genesis_time - 7_000);

        let refused = run(&mut peer, &mut chain, low_work);

        assert!(
            matches!(
                refused,
                Err(HeaderSyncError::Presync(PresyncError::TooManyCommitments {
                    max_commitments: 120,
                    ..
                }))
            ),
            "{refused:?}"
        );
    }

    /// The node's own bound: past its budget of headers below the minimum work, the first pass
    /// stops, before the time-based bound the node relies on alone.
    #[test]
    fn breaking_a_walk_past_the_budget_stops_the_first_pass() {
        let mut peer = ScriptedPeer::honest(mined_headers(4_100, 1));
        let mut chain = HeaderChain::new(Network::Regtest);
        let mut low_work = low_work_sync(4_100, 10, 100);
        low_work.budget_headers = 2_500;

        let refused = run(&mut peer, &mut chain, low_work);

        assert!(matches!(
            refused,
            Err(HeaderSyncError::LowWorkChain { height: 4_000, .. })
        ));
        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn breaking_a_bits_change_inside_a_mainnet_period_is_no_permitted_transition() {
        let refused = check_transition(
            &NetworkParameters::MAINNET,
            HeadersSyncPhase::Presync,
            100,
            0x1d00_ffff,
            0x1c7f_ffff,
        );

        assert_eq!(
            refused,
            Err(HeaderSyncError::Presync(
                PresyncError::DifficultyTransition {
                    phase: HeadersSyncPhase::Presync,
                    height: 100
                }
            ))
        );
    }

    #[test]
    fn neutral_a_chain_with_the_minimum_work_already_asks_nothing() {
        let mut peer = ScriptedPeer::honest(mined_headers(10, 1));
        let mut chain = HeaderChain::new(Network::Regtest);

        run(&mut peer, &mut chain, low_work_sync(0, 10, 100)).unwrap();

        assert_eq!(peer.requests, 0);
        assert_eq!(chain.tip_height(), 0);
    }

    /// Below the minimum work, the second pass holds the buffer's worth of headers back: a peer
    /// that stops serving after one message leaves only the headers beyond the buffer in the chain.
    #[test]
    fn inverse_the_buffer_holds_back_its_capacity_until_the_work_is_reached() {
        let headers = mined_headers(4_100, 1);
        let mut stopping_peer = ScriptedPeer::honest(headers.clone());
        stopping_peer.second = headers[..2_000].to_vec();
        let mut stopped_chain = HeaderChain::new(Network::Regtest);

        let stopped = run(
            &mut stopping_peer,
            &mut stopped_chain,
            low_work_sync(4_050, 50, 500),
        );

        assert_eq!(
            stopped,
            Err(HeaderSyncError::Presync(
                PresyncError::RedownloadIncomplete { height: 2_000 }
            ))
        );
        assert_eq!(stopped_chain.tip_height(), 1_500);

        let mut honest_peer = ScriptedPeer::honest(headers);
        let mut chain = HeaderChain::new(Network::Regtest);
        run(&mut honest_peer, &mut chain, low_work_sync(4_050, 50, 500)).unwrap();
        assert_eq!(chain.tip_height(), 4_100);
    }

    /// The chains that nodes try the two passes on: 14,999 headers of the least work, a bit kept every 600, 12,877 held back.
    /// The first header kept leaves with the one that no longer fits, and all the others once the work is reached.
    #[test]
    fn derived_the_headers_held_back_leave_as_soon_as_one_more_comes() {
        const HEADERS_OF_THE_WORK: usize = 14_999;
        const HELD_BACK: u32 = 12_877;
        let headers = mined_headers(HEADERS_OF_THE_WORK, 1);
        let low_work = low_work_sync(15_000, 600, HELD_BACK);
        for (served, kept) in [(12_000, 0), (14_000, 1_123)] {
            let mut stopping_peer = ScriptedPeer::honest(headers.clone());
            stopping_peer.second.truncate(served);
            let mut chain = HeaderChain::new(Network::Regtest);

            let stopped = run(&mut stopping_peer, &mut chain, low_work);

            let height = u32::try_from(served).unwrap();
            let incomplete = PresyncError::RedownloadIncomplete { height };
            assert_eq!(stopped, Err(HeaderSyncError::Presync(incomplete)));
            assert_eq!(chain.tip_height(), kept);
        }

        let mut chain = HeaderChain::new(Network::Regtest);
        run(&mut ScriptedPeer::honest(headers), &mut chain, low_work).unwrap();
        assert_eq!(chain.tip_height(), 14_999);
    }

    /// One header less than the work asks for: the chain ends without an error of its own, and nothing is kept.
    #[test]
    fn breaking_a_chain_one_header_short_of_the_work_is_not_kept() {
        let mut peer = ScriptedPeer::honest(mined_headers(14_998, 2));
        let mut chain = HeaderChain::new(Network::Regtest);

        let refused = run(&mut peer, &mut chain, low_work_sync(15_000, 600, 12_877));

        assert!(
            matches!(
                refused,
                Err(HeaderSyncError::LowWorkChain { height: 14_998, .. })
            ),
            "{refused:?}"
        );
        assert_eq!(chain.tip_height(), 0);
    }

    /// A clock two hours late on the first block is the last that is good enough.
    #[test]
    fn neutral_a_clock_two_hours_behind_the_first_block_can_still_start() {
        let genesis_time = i64::from(Network::Regtest.genesis_header().time);
        let period = NonZeroU32::new(600).unwrap();
        let two_hours_before = genesis_time - 7_200;

        let limit = UnixTimeSeconds::new(two_hours_before);
        assert_eq!(max_commitments(genesis_time, limit, period), Ok(0));
        let too_late = UnixTimeSeconds::new(two_hours_before - 1);
        assert_eq!(
            max_commitments(genesis_time, too_late, period),
            Err(PresyncError::ClockBehindChainStart {
                chain_start_median_time_past: genesis_time,
                now: two_hours_before - 1,
            })
        );
    }

    /// The bound: six headers a second since the start's median time past, two hours of future
    /// blocks included, over the period.
    #[test]
    fn derived_the_most_commitments_follow_the_formula() {
        let period = NonZeroU32::new(649).unwrap();
        let start = 1_765_000_000_i64;
        let now = UnixTimeSeconds::new(start + 3_600);

        assert_eq!(
            max_commitments(start, now, period),
            Ok((3_600 + 7_200) * 6 / 649)
        );
        let far_behind = UnixTimeSeconds::new(start - 7_201);
        assert!(matches!(
            max_commitments(start, far_behind, period),
            Err(PresyncError::ClockBehindChainStart { .. })
        ));
    }

    #[test]
    fn derived_one_bit_is_kept_per_period_and_checked_back_in_order() {
        let headers = mined_headers(100, 3);
        let mut commitments = HeaderCommitments::new(NonZeroU32::new(10).unwrap(), 1_000);
        for (height, header) in (1..).zip(&headers) {
            commitments.record(height, &header.block_hash()).unwrap();
        }
        assert_eq!(commitments.bit_count(), 10);
        for (height, header) in (1..).zip(&headers) {
            commitments.check(height, &header.block_hash()).unwrap();
        }
        assert_eq!(commitments.bit_count(), 0);
        let one_more = BlockHash::default();
        let overrun = (101..=110).find_map(|height| commitments.check(height, &one_more).err());
        assert!(matches!(
            overrun,
            Some(PresyncError::CommitmentOverrun { .. })
        ));
    }
}
