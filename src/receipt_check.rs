//! The check of each received copy of a block, spread over a few threads.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::mpsc::Sender;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockView, ByteReader, DecodeError, IdentifiedBlock, TransactionIdentifiers,
};
use bitcoin2050_validation::BlockError;
use bitcoin2050_validation::chain::InvalidBlock;
use bitcoin2050_validation::check::{
    BlockPlace, CheckError, HeaderCheck, ReceiptChecks, check_block_mutation, check_decoded_block,
    check_view_mutation,
};

use crate::block_download::{DownloadError, check_copy_header};
use crate::block_rules::{
    ContextualFacts, ReceiptRefusal, check_contextual_block_rules,
    check_contextual_rules_of_decoded, check_signet_solution_on_receipt,
};
use crate::chain::ChainName;
use crate::job_threads::JobThreads;
use crate::misbehaviour::{BlockVerdict, verdict_of};
use crate::peer_pool::{PeerEvent, PeerId};
use crate::refusal_text::refusal_text;

/// Threads checking received copies, by default: the copies of one peer arrive faster than one
/// thread checks them.
pub const DEFAULT_RECEIPT_CHECK_THREADS: NonZeroUsize = match NonZeroUsize::new(4) {
    Some(thread_count) => thread_count,
    None => NonZeroUsize::MIN,
};

/// What the download expects of a copy before it arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedBlock {
    /// The chain whose rules check the copy.
    pub chain: ChainName,
    /// The block's height.
    pub height: u32,
    /// The block's hash, which the header chain holds at that height.
    pub block_hash: BlockHash,
    /// What the contextual block rules read of its chain; `None` for the genesis block, which the
    /// node loads without them.
    pub contextual: Option<ContextualFacts>,
}

/// A copy that passed its check on receipt: its bytes, and the block decoded from them once, with
/// the txid and wtxid of each transaction, which the validation takes as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedCopy {
    /// The block's bytes, anything the peer appended after them cut off.
    pub bytes: Vec<u8>,
    /// The block decoded from these bytes, with its identifiers: shared by its validation, the thread that makes the next
    /// template and those who read it once it is connected.
    pub decoded: Arc<IdentifiedBlock>,
}

impl ReceivedCopy {
    /// The block of `bytes`, which is `decoded`.
    #[must_use]
    pub fn new(bytes: Vec<u8>, decoded: IdentifiedBlock) -> ReceivedCopy {
        ReceivedCopy {
            bytes,
            decoded: Arc::new(decoded),
        }
    }
}

/// A copy that passed its check on receipt and waits for its turn, which may be far: its bytes, and
/// the identifiers of its transactions. Nothing reads the transactions before then: they are not
/// decoded into a form of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingCopy {
    /// The block's bytes, anything the peer appended after them cut off.
    pub bytes: Vec<u8>,
    /// The txid and wtxid of each transaction, in block order.
    pub identifiers: Vec<TransactionIdentifiers>,
}

impl WaitingCopy {
    /// The block decoded, its turn near; `None` for bytes that are not a block of that many
    /// transactions, which its check on receipt refuses.
    #[must_use]
    pub fn decode(&self) -> Option<IdentifiedBlock> {
        let view = BlockView::decode_exact(&self.bytes).ok()?;
        IdentifiedBlock::from_parts(view.to_owned_block(), self.identifiers.clone())
    }
}

/// Why a copy was refused on receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyRefusal {
    /// The bytes are not the block expected, or do not decode as a block: its sender is left, as
    /// for any download fault.
    NotTheBlock(DownloadError),
    /// The copy is mutated: its sender is left and discouraged, the block is never marked, and
    /// another peer is asked for it.
    Mutated(InvalidBlock),
    /// The copy breaks a rule that a mutation does not explain: its sender is left and discouraged,
    /// and the block is never marked ([`BlockVerdict::RefusedUnmarked`]).
    Unmarked(InvalidBlock),
    /// The copy is the block, and the block breaks a contextual rule (BIP113, BIP34): the block is
    /// invalid, marked so, and its sender left and discouraged.
    RuleBroken(ReceiptRefusal),
}

impl fmt::Display for CopyRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CopyRefusal::NotTheBlock(download_error) => write!(formatter, "{download_error}"),
            CopyRefusal::Mutated(mutated) => write!(
                formatter,
                "mutated copy of block {} at height {}: {}",
                mutated.block_hash,
                mutated.height,
                refusal_text(&mutated.error)
            ),
            CopyRefusal::Unmarked(refused) => write!(
                formatter,
                "block {} at height {} refused: {}",
                refused.block_hash,
                refused.height,
                refusal_text(&refused.error)
            ),
            CopyRefusal::RuleBroken(refusal) => write!(formatter, "{refusal}"),
        }
    }
}

impl std::error::Error for CopyRefusal {}

/// Checks the copy `payload` of the block `expected`: its header names the block, it decodes as a
/// block, it is no mutated copy, then the contextual rules.
///
/// # Errors
///
/// [`CopyRefusal`]: bytes that are not the block, a mutated copy, or a block that breaks a
/// contextual rule.
pub fn check_copy_on_receipt(
    mut payload: Vec<u8>,
    expected: &ExpectedBlock,
) -> Result<ReceivedCopy, CopyRefusal> {
    check_copy_header(&payload, expected.height, expected.block_hash)
        .map_err(CopyRefusal::NotTheBlock)?;
    let (decoded, block_size_bytes) = decode_and_judge(&payload, expected)?;
    payload.truncate(block_size_bytes);
    Ok(ReceivedCopy::new(payload, decoded))
}

/// Checks the copy `payload` of the block `expected` as [`check_copy_on_receipt`] does, for a block
/// that will wait for its turn: its transactions are read where they are.
///
/// # Errors
///
/// Those of [`check_copy_on_receipt`], for the same copies.
pub fn check_waiting_copy(
    mut payload: Vec<u8>,
    expected: &ExpectedBlock,
) -> Result<WaitingCopy, CopyRefusal> {
    check_copy_header(&payload, expected.height, expected.block_hash)
        .map_err(CopyRefusal::NotTheBlock)?;
    let mut reader = ByteReader::new(&payload);
    let view = decode_in_place(&mut reader, expected)?;
    let block_size_bytes = reader.consumed_bytes();
    let identifiers = view.transaction_identifiers();
    check_view_mutation(
        &view,
        &identifiers,
        expected.chain.rule_chain(),
        expected.height,
    )
    .map_err(|error| CopyRefusal::Mutated(refused_by_check(error, expected)))?;
    if let Err(refusal) = check_contextual_on_receipt(&view, expected) {
        let decoded = view.to_identified_block();
        let refused_before = refused_by_check_block(&decoded, block_size_bytes, expected);
        return Err(refused_before.map_or(refusal, CopyRefusal::Unmarked));
    }
    payload.truncate(block_size_bytes);
    Ok(WaitingCopy {
        bytes: payload,
        identifiers,
    })
}

fn decode_in_place<'payload>(
    reader: &mut ByteReader<'payload>,
    expected: &ExpectedBlock,
) -> Result<BlockView<'payload>, CopyRefusal> {
    BlockView::decode(reader).map_err(|decode_error| {
        CopyRefusal::NotTheBlock(DownloadError::UndecodableBlock {
            height: expected.height,
            block_hash: expected.block_hash,
            decode_error,
        })
    })
}

/// The block `expected`, refused for `error`.
fn refused_by_check(error: CheckError, expected: &ExpectedBlock) -> InvalidBlock {
    InvalidBlock {
        height: expected.height,
        block_hash: expected.block_hash,
        error: BlockError::Check(error),
    }
}

/// The one decoding of the copy at the start of `payload`, and the checks that read it, in the
/// order.
fn decode_and_judge(
    payload: &[u8],
    expected: &ExpectedBlock,
) -> Result<(IdentifiedBlock, usize), CopyRefusal> {
    let mut reader = ByteReader::new(payload);
    let view = decode_in_place(&mut reader, expected)?;
    let block_size_bytes = reader.consumed_bytes();
    let decoded = view.to_identified_block();
    check_mutation(
        &decoded,
        expected.chain.rule_chain(),
        expected.height,
        expected.block_hash,
    )
    .map_err(CopyRefusal::Mutated)?;
    if let Err(refusal) = check_contextual_on_receipt(&view, expected) {
        let refused_before = refused_by_check_block(&decoded, block_size_bytes, expected);
        return Err(refused_before.map_or(refusal, CopyRefusal::Unmarked));
    }
    Ok((decoded, block_size_bytes))
}

/// A block submitted to the node, once checked by itself ([`check_submitted_copy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmittedBlock {
    /// It passes every rule that reads nothing but the block: those of its place remain
    /// ([`check_rebuilt_copy`]).
    Whole(ReceivedCopy),
    /// Its witnesses or its weight are wrong, which the node looks at in the block's place, once
    /// its header is accepted and its lock times and its height are right (`ContextualCheckBlock`).
    RefusedInItsPlace {
        /// The block.
        copy: ReceivedCopy,
        /// The rule it breaks.
        refused: InvalidBlock,
    },
}

/// The block at the start of `payload`, submitted to the node: what follows it is dropped.
///
/// # Errors
///
/// [`DecodeError`] for bytes that do not start with a block.
pub fn decode_submitted_block(mut payload: Vec<u8>) -> Result<ReceivedCopy, DecodeError> {
    let mut reader = ByteReader::new(&payload);
    let decoded = BlockView::decode(&mut reader)?.to_identified_block();
    let block_size_bytes = reader.consumed_bytes();
    payload.truncate(block_size_bytes);
    Ok(ReceivedCopy::new(payload, decoded))
}

/// Checks the block `block`, submitted to the node, before anything of its place in the chain is looked at.
///
/// # Errors
///
/// [`CopyRefusal`]: the first rule the block breaks.
pub fn check_submitted_copy(
    copy: ReceivedCopy,
    block: CopiedBlock,
) -> Result<SubmittedBlock, CopyRefusal> {
    let place = BlockPlace {
        network: block.chain.rule_chain(),
        height: block.height,
        header_check: HeaderCheck::ProofOfWork,
    };
    let checked = check_decoded_block(place, ReceiptChecks::None, &copy.decoded, copy.bytes.len());
    if !matches!(checked, Err(CheckError::ProofOfWork(_))) {
        // Right after the header there, a rule of the signet alone.
        check_signet_solution_on_receipt(
            copy.decoded.block(),
            block.block_hash,
            block.height,
            block.chain,
        )
        .map_err(CopyRefusal::RuleBroken)?;
    }
    let Err(check_error) = checked else {
        return Ok(SubmittedBlock::Whole(copy));
    };
    let is_refused_alone = is_rule_of_check_block(&check_error);
    let refused = InvalidBlock {
        height: block.height,
        block_hash: block.block_hash,
        error: BlockError::Check(check_error),
    };
    if is_refused_alone {
        return Err(CopyRefusal::Unmarked(refused));
    }
    Ok(SubmittedBlock::RefusedInItsPlace { copy, refused })
}

/// Whether the node looks at the rule `check_error` names, and not in `ContextualCheckBlock`.
fn is_rule_of_check_block(check_error: &CheckError) -> bool {
    match check_error {
        CheckError::Decode(_)
        | CheckError::ProofOfWork(_)
        | CheckError::MerkleRootMismatch
        | CheckError::MutatedMerkleTree
        | CheckError::SizeLimits
        | CheckError::FirstTransactionNotCoinbase
        | CheckError::SecondCoinbase { .. }
        | CheckError::Transaction { .. }
        | CheckError::LegacySigOpsTooMany { .. } => true,
        CheckError::WitnessReservedValueSize
        | CheckError::WitnessCommitmentMismatch
        | CheckError::UnexpectedWitness
        | CheckError::SixtyFourByteTransaction { .. }
        | CheckError::WeightTooHigh { .. } => false,
    }
}

/// A block whose place is known: on its chain, by its height, and its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopiedBlock {
    /// The chain whose rules check the copy.
    pub chain: ChainName,
    /// The block's height.
    pub height: u32,
    /// The block's hash.
    pub block_hash: BlockHash,
}

/// The mutation of `payload`, a copy of `block` the node does not need, if it has one.
#[must_use]
pub fn mutation_of_copy(payload: &[u8], block: CopiedBlock) -> Option<InvalidBlock> {
    let view = BlockView::decode(&mut ByteReader::new(payload)).ok()?;
    let decoded = view.to_identified_block();
    check_mutation(
        &decoded,
        block.chain.rule_chain(),
        block.height,
        block.block_hash,
    )
    .err()
}

/// Why the copy `decoded` of `block_size_bytes` fails the checks of a block by itself, if it does:
/// such a block is never marked.
fn refused_by_check_block(
    decoded: &IdentifiedBlock,
    block_size_bytes: usize,
    expected: &ExpectedBlock,
) -> Option<InvalidBlock> {
    let place = BlockPlace {
        network: expected.chain.rule_chain(),
        height: expected.height,
        header_check: HeaderCheck::ProofOfWork,
    };
    let receipt_checks = ReceiptChecks::MerkleRootAndWitnessCommitment;
    let check_error =
        check_decoded_block(place, receipt_checks, decoded, block_size_bytes).err()?;
    let refused = refused_by_check(check_error, expected);
    (verdict_of(&refused) == BlockVerdict::RefusedUnmarked).then_some(refused)
}

/// The rules of `expected`'s chain that read the block's place: the signet solution, which is read in
/// the block's owned form, then BIP113 and BIP34.
fn check_contextual_on_receipt(
    view: &BlockView<'_>,
    expected: &ExpectedBlock,
) -> Result<(), CopyRefusal> {
    let Some(facts) = &expected.contextual else {
        return Ok(());
    };
    if expected.chain.is_signet() {
        check_signet_solution(&view.to_owned_block(), expected)?;
    }
    check_contextual_block_rules(view, expected.block_hash, expected.height, facts)
        .map_err(CopyRefusal::RuleBroken)
}

/// Checks the signet solution of `block`; every block of another chain passes.
fn check_signet_solution(block: &Block, expected: &ExpectedBlock) -> Result<(), CopyRefusal> {
    let (block_hash, height, chain) = (expected.block_hash, expected.height, expected.chain);
    check_signet_solution_on_receipt(block, block_hash, height, chain)
        .map_err(CopyRefusal::RuleBroken)
}

/// The check on receipt of `copy`, the block `expected` rebuilt from its compact block, which its
/// reconstruction already decoded, hashed and found unmutated
/// ([`crate::block_reconstruction::PartialBlock::fill_checked`]), or submitted whole and checked by
/// itself ([`check_submitted_copy`]).
///
/// # Errors
///
/// [`CopyRefusal::RuleBroken`] for a block that breaks one of those rules.
pub fn check_rebuilt_copy(
    copy: ReceivedCopy,
    expected: &ExpectedBlock,
) -> Result<ReceivedCopy, CopyRefusal> {
    check_rules_of_its_place(&copy, expected)?;
    Ok(copy)
}

/// What [`check_copy_on_receipt`] says of `copy`, the block `expected`, once it has looked at it without the facts of its
/// place: the copy is neither decoded nor hashed again.
///
/// # Errors
///
/// [`CopyRefusal::Unmarked`] or [`CopyRefusal::RuleBroken`], as [`check_copy_on_receipt`] gives with those facts.
pub fn check_copy_in_its_place(
    copy: ReceivedCopy,
    expected: &ExpectedBlock,
) -> Result<ReceivedCopy, CopyRefusal> {
    let Err(refusal) = check_rules_of_its_place(&copy, expected) else {
        return Ok(copy);
    };
    let refused_before = refused_by_check_block(&copy.decoded, copy.bytes.len(), expected);
    Err(refused_before.map_or(refusal, CopyRefusal::Unmarked))
}

/// The rules that read the place of `copy`, the block `expected`, when the facts of that place are given.
fn check_rules_of_its_place(
    copy: &ReceivedCopy,
    expected: &ExpectedBlock,
) -> Result<(), CopyRefusal> {
    let Some(facts) = &expected.contextual else {
        return Ok(());
    };
    // Its bytes are not read again: a full block takes the miners a quarter of a millisecond.
    let block = copy.decoded.block();
    check_signet_solution(block, expected)?;
    check_contextual_rules_of_decoded(block, expected.block_hash, expected.height, facts)
        .map_err(CopyRefusal::RuleBroken)
}

/// Checks a block read back from the storage, `block_bytes`, the block `block_hash` at `height` of
/// `chain`: decoded once, its owned form returned for the validation.
///
/// # Errors
///
/// The block, named, when the bytes do not decode or the copy is mutated.
pub fn check_received_copy(
    block_bytes: &[u8],
    chain: Network,
    height: u32,
    block_hash: BlockHash,
) -> Result<IdentifiedBlock, InvalidBlock> {
    let view = BlockView::decode_exact(block_bytes).map_err(|decode_error| InvalidBlock {
        height,
        block_hash,
        error: BlockError::Check(CheckError::Decode(decode_error)),
    })?;
    let decoded = view.to_identified_block();
    check_mutation(&decoded, chain, height, block_hash)?;
    Ok(decoded)
}

/// Whether `rebuilt`, the block `block_hash` at `height` of `chain` put together from transactions
/// decoded when they arrived, is a mutated copy.
///
/// # Errors
///
/// The block, named, when the copy is mutated.
pub fn check_rebuilt_block(
    rebuilt: IdentifiedBlock,
    chain: Network,
    height: u32,
    block_hash: BlockHash,
) -> Result<IdentifiedBlock, InvalidBlock> {
    check_mutation(&rebuilt, chain, height, block_hash)?;
    Ok(rebuilt)
}

/// Whether `decoded`, the block `block_hash` at `height` of `chain`, is a mutated copy.
///
/// # Errors
///
/// The copy, named as a mutated block, with the reason: what its sender is left and discouraged
/// for.
fn check_mutation(
    decoded: &IdentifiedBlock,
    chain: Network,
    height: u32,
    block_hash: BlockHash,
) -> Result<(), InvalidBlock> {
    check_block_mutation(decoded, chain, height).map_err(|error| InvalidBlock {
        height,
        block_hash,
        error: BlockError::Check(error),
    })
}

/// One copy to check: who sent it, where it stands in the download, what it should be.
#[derive(Debug)]
pub struct ReceiptJob {
    /// The peer that sent it.
    pub peer: PeerId,
    /// Its position in the download.
    pub position: usize,
    /// The block it should be.
    pub expected: ExpectedBlock,
    /// The payload of the peer's `block` message.
    pub payload: Vec<u8>,
}

/// The verdict on one copy, sent back to the download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCopy {
    /// The peer that sent it.
    pub peer: PeerId,
    /// Its position in the download.
    pub position: usize,
    /// The block it was checked as: a verdict arriving after its download ended, or for another
    /// block than the one now awaited at that position, is not taken.
    pub block_hash: BlockHash,
    /// The copy, or why it was refused.
    pub verdict: Result<WaitingCopy, CopyRefusal>,
}

/// Checks `job` on the calling thread.
#[must_use]
pub fn check_job(job: ReceiptJob) -> CheckedCopy {
    let ReceiptJob {
        peer,
        position,
        expected,
        payload,
    } = job;
    CheckedCopy {
        peer,
        position,
        block_hash: expected.block_hash,
        verdict: check_waiting_copy(payload, &expected),
    }
}

/// The verdicts on each peer's copies, applied in the order the copies came from that peer.
#[derive(Debug, Default)]
pub struct VerdictOrder {
    /// Per peer, the copies sent to the check, oldest first: position and block.
    awaited: HashMap<PeerId, VecDeque<(usize, BlockHash)>>,
    /// Verdicts that came before those of earlier copies of the same peer.
    early: HashMap<(PeerId, usize), CheckedCopy>,
}

impl VerdictOrder {
    /// No copy awaited.
    #[must_use]
    pub fn new() -> VerdictOrder {
        VerdictOrder::default()
    }

    /// Notes that `peer`'s copy of `block_hash`, at `position`, went to the check, after every copy
    /// of that peer noted before.
    pub fn await_copy(&mut self, peer: PeerId, position: usize, block_hash: BlockHash) {
        self.awaited
            .entry(peer)
            .or_default()
            .push_back((position, block_hash));
    }

    /// Takes a verdict, and returns those now due, in the order their copies came: none while an
    /// earlier copy of the same peer awaits its own.
    pub fn arrive(&mut self, checked: CheckedCopy) -> Vec<CheckedCopy> {
        let peer = checked.peer;
        let is_awaited = self
            .awaited
            .get(&peer)
            .is_some_and(|queue| queue.contains(&(checked.position, checked.block_hash)));
        if !is_awaited {
            return Vec::new();
        }
        self.early.insert((peer, checked.position), checked);
        self.release_due(peer)
    }

    /// Whether a copy still awaits its verdict.
    #[must_use]
    pub fn is_awaiting(&self) -> bool {
        self.awaited.values().any(|queue| !queue.is_empty())
    }

    /// Forgets every copy of `peer`: it left, and its verdicts no longer matter.
    pub fn forget_peer(&mut self, peer: PeerId) {
        self.awaited.remove(&peer);
        self.early.retain(|(early_peer, _), _| *early_peer != peer);
    }

    /// The verdicts of `peer` whose earlier copies all have theirs, in order.
    fn release_due(&mut self, peer: PeerId) -> Vec<CheckedCopy> {
        let mut due = Vec::new();
        let Some(queue) = self.awaited.get_mut(&peer) else {
            return due;
        };
        while let Some((position, _)) = queue.front().copied() {
            let Some(checked) = self.early.remove(&(peer, position)) else {
                break;
            };
            queue.pop_front();
            due.push(checked);
        }
        due
    }
}

/// The threads checking copies for one download ([`JobThreads`]).
#[derive(Debug)]
pub struct ReceiptCheckers(JobThreads<ReceiptJob>);

impl ReceiptCheckers {
    /// `thread_count` threads, each sending its verdicts to `verdicts` as
    /// [`PeerEvent::CopyChecked`].
    #[must_use]
    pub fn start(thread_count: NonZeroUsize, verdicts: &Sender<PeerEvent>) -> ReceiptCheckers {
        let check = |job| PeerEvent::CopyChecked(Box::new(check_job(job)));
        ReceiptCheckers(JobThreads::start(
            thread_count,
            "checking the blocks received",
            verdicts,
            check,
        ))
    }

    /// Queues `job` for the next free thread; gives it back when no thread is left to take it, for
    /// the caller to check it itself.
    ///
    /// # Errors
    ///
    /// The job itself, when every thread has ended.
    pub fn submit(&self, job: ReceiptJob) -> Result<(), Box<ReceiptJob>> {
        self.0.submit(job)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
    use std::time::Duration;

    use bitcoin2050_consensus::Network;
    use bitcoin2050_primitives::{BlockHash, Hash256};

    use bitcoin2050_consensus::UnixTimeSeconds;
    use bitcoin2050_primitives::{Block, TransactionEncoding};

    use crate::test_blocks::{genesis_bytes, genesis_hash};

    use super::{
        CheckedCopy, CopyRefusal, ExpectedBlock, ReceiptCheckers, ReceiptJob, ReceivedCopy,
        VerdictOrder, check_copy_in_its_place, check_copy_on_receipt, check_job,
        check_rebuilt_copy, check_received_copy, check_waiting_copy,
    };
    use crate::block_download::{DownloadError, header_hash_of};
    use crate::block_rules::{ContextualFacts, ReceiptRefusal};
    use crate::chain::ChainName;
    use crate::genesis::genesis_block_bytes;
    use crate::header_rules::network_parameters_of;
    use crate::peer_pool::{PeerEvent, PeerId};

    /// How long a test waits for a verdict before it fails.
    const VERDICT_WAIT: Duration = Duration::from_secs(30);

    fn expected_genesis() -> ExpectedBlock {
        ExpectedBlock {
            chain: ChainName::Regtest,
            height: 0,
            block_hash: genesis_hash(),
            contextual: None,
        }
    }

    /// The genesis block expected at height 5, with regtest's contextual rules: its coinbase does
    /// not start with that height, which BIP34 asks for.
    fn genesis_expected_at_height_five() -> ExpectedBlock {
        ExpectedBlock {
            height: 5,
            contextual: Some(ContextualFacts {
                network: network_parameters_of(ChainName::Regtest),
                parent_median_time_past: Some(UnixTimeSeconds::new(0)),
            }),
            ..expected_genesis()
        }
    }

    fn job(position: usize, payload: Vec<u8>) -> ReceiptJob {
        ReceiptJob {
            peer: PeerId::for_tests(7),
            position,
            expected: expected_genesis(),
            payload,
        }
    }

    /// The genesis block with its coinbase's last byte changed: the Merkle root no longer matches
    /// its header.
    fn mutated_genesis() -> Vec<u8> {
        let mut bytes = genesis_bytes();
        let last = bytes.len() - 5;
        bytes[last] ^= 1;
        bytes
    }

    fn next_verdict(events: &Receiver<PeerEvent>) -> CheckedCopy {
        match events.recv_timeout(VERDICT_WAIT).unwrap() {
            PeerEvent::CopyChecked(checked) => *checked,
            other => panic!("not a verdict: {other:?}"),
        }
    }

    fn verdicts_of(thread_count: usize, jobs: Vec<ReceiptJob>) -> Vec<CheckedCopy> {
        let (events_sender, events) = mpsc::channel();
        let checkers =
            ReceiptCheckers::start(NonZeroUsize::new(thread_count).unwrap(), &events_sender);
        let job_count = jobs.len();
        for queued in jobs {
            checkers.submit(queued).unwrap();
        }
        let mut verdicts = Vec::new();
        for _ in 0..job_count {
            verdicts.push(next_verdict(&events));
        }
        verdicts.sort_by_key(|checked| checked.position);
        verdicts
    }

    #[test]
    fn passing_a_copy_checked_on_a_thread_comes_back_with_its_identifiers() {
        let verdicts = verdicts_of(2, vec![job(3, genesis_bytes())]);

        let checked = &verdicts[0];
        assert_eq!(checked.position, 3);
        assert_eq!(checked.block_hash, genesis_hash());
        let copy = checked.verdict.as_ref().unwrap();
        assert_eq!(copy.bytes, genesis_bytes());
        assert_eq!(copy.identifiers.len(), 1);
    }

    /// A copy of a block that breaks BIP34 comes back refused for the block's rule, with the
    /// reason: the copy is the block, the block is invalid.
    #[test]
    fn breaking_a_block_breaking_bip34_comes_back_with_its_rule() {
        let checked = check_copy_on_receipt(genesis_bytes(), &genesis_expected_at_height_five());

        let Err(CopyRefusal::RuleBroken(refusal)) = checked else {
            panic!("not refused for a rule: {checked:?}");
        };
        assert_eq!(refusal.reason(), Some("bad-cb-height"));
    }

    /// The median time past of its parent is missing: a fault of the node, for which the block is not
    /// marked. Judged by its own time, it could pass with a payment still locked.
    #[test]
    fn breaking_a_block_whose_parent_has_no_median_time_is_neither_taken_nor_marked() {
        let expected = ExpectedBlock {
            contextual: Some(ContextualFacts {
                network: network_parameters_of(ChainName::Regtest),
                parent_median_time_past: None,
            }),
            ..genesis_expected_at_height_five()
        };

        let whole = check_copy_on_receipt(genesis_bytes(), &expected);
        let waiting = check_waiting_copy(genesis_bytes(), &expected);

        let unknown_parent = ReceiptRefusal::UnknownParent { height: 5 };
        assert_eq!(unknown_parent.marked_block_hash(), None);
        assert_eq!(
            whole.err(),
            Some(CopyRefusal::RuleBroken(unknown_parent.clone()))
        );
        assert_eq!(waiting.err(), Some(CopyRefusal::RuleBroken(unknown_parent)));
    }

    /// Without contextual facts (the genesis block), the contextual rules do not run.
    #[test]
    fn neutral_a_copy_without_contextual_facts_skips_the_contextual_rules() {
        let expected = ExpectedBlock {
            contextual: None,
            ..genesis_expected_at_height_five()
        };

        let checked = check_copy_on_receipt(genesis_bytes(), &expected);

        assert!(checked.is_ok(), "{checked:?}");
    }

    /// The one decoding of a copy gives the block the owned decoder gives from the bytes kept,
    /// which are the payload without what the peer appended.
    #[test]
    fn derived_the_one_decoding_is_the_owned_decoding_of_the_bytes_kept() {
        let mut payload = genesis_bytes();
        payload.extend_from_slice(&[0xee; 9]);

        let copy = check_copy_on_receipt(payload, &expected_genesis()).unwrap();

        assert_eq!(copy.bytes, genesis_bytes());
        let owned = Block::decode_exact_with_identifiers(&copy.bytes).unwrap();
        assert_eq!(*copy.decoded, owned);
    }

    /// A block that nobody spoke of is looked at before its place is known, then in that place: the verdict is that of one
    /// look at everything, for a good block, a mutated one, one that breaks a rule of its place, and one that breaks a rule
    /// of blocks everywhere besides.
    #[test]
    fn derived_a_copy_looked_at_before_its_place_is_known_gets_the_same_verdict() {
        let without_coinbase = {
            let mut block = Block::decode_exact(&genesis_bytes()).unwrap();
            block.transactions[0].inputs[0].previous_output.output_index = 0;
            block.header.merkle_root = block.compute_merkle_root().root();
            block.encode(TransactionEncoding::WithWitness)
        };
        let at_its_place = |payload: &[u8], expected: &ExpectedBlock| {
            let before_it_is_known = ExpectedBlock {
                contextual: None,
                ..*expected
            };
            check_copy_on_receipt(payload.to_vec(), &before_it_is_known)
                .and_then(|copy| check_copy_in_its_place(copy, expected))
        };
        let hash_of = |payload: &[u8]| header_hash_of(payload).unwrap();
        let right_height = ExpectedBlock {
            height: 0,
            ..genesis_expected_at_height_five()
        };
        let not_a_coinbase = ExpectedBlock {
            block_hash: hash_of(&without_coinbase),
            ..genesis_expected_at_height_five()
        };
        let cases = [
            (genesis_bytes(), right_height),
            (mutated_genesis(), genesis_expected_at_height_five()),
            (genesis_bytes(), genesis_expected_at_height_five()),
            (without_coinbase, not_a_coinbase),
        ];

        let verdicts = cases.map(|(payload, expected)| {
            let verdict = at_its_place(&payload, &expected);
            assert_eq!(verdict, check_copy_on_receipt(payload, &expected));
            verdict
        });

        assert!(matches!(
            verdicts,
            [
                Ok(_),
                Err(CopyRefusal::Mutated(_)),
                Err(CopyRefusal::RuleBroken(_)),
                Err(CopyRefusal::Unmarked(_)),
            ]
        ));
    }

    /// A copy that will wait gets the verdict of one decoded at once, and gives the same block when its
    /// turn comes: every kind of refusal is met.
    #[test]
    fn derived_a_waiting_copy_gets_the_verdict_of_a_copy_decoded_at_once() {
        let another = ExpectedBlock {
            block_hash: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
            ..expected_genesis()
        };
        let signet = ExpectedBlock {
            chain: ChainName::Signet,
            ..genesis_expected_at_height_five()
        };
        let mut with_more_bytes = genesis_bytes();
        with_more_bytes.extend_from_slice(&[0xee; 9]);
        let cut_short = genesis_bytes()[..100].to_vec();
        let copies = [
            (genesis_bytes(), expected_genesis()),
            (with_more_bytes, expected_genesis()),
            (mutated_genesis(), expected_genesis()),
            (cut_short, expected_genesis()),
            (genesis_bytes(), another),
            (genesis_bytes(), genesis_expected_at_height_five()),
            (genesis_bytes(), signet),
        ];
        let mut accepted_count = 0;
        for (payload, expected) in copies {
            let at_once = check_copy_on_receipt(payload.clone(), &expected);

            let waiting = check_waiting_copy(payload, &expected);

            let when_its_turn_comes = waiting.map(|copy| {
                accepted_count += 1;
                let decoded = copy.decode().unwrap();
                ReceivedCopy::new(copy.bytes, decoded)
            });
            assert_eq!(when_its_turn_comes, at_once);
        }
        assert_eq!(accepted_count, 2);
    }

    /// On a signet, the solution comes before the rules of the block's place, for both ways of checking.
    #[test]
    fn breaking_a_signet_block_without_its_solution_is_refused_for_it() {
        // Its work is enough for the signet, and it holds no solution.
        let block_bytes = genesis_block_bytes(ChainName::Mainnet);
        let expected = ExpectedBlock {
            chain: ChainName::Signet,
            block_hash: header_hash_of(&block_bytes).unwrap(),
            ..genesis_expected_at_height_five()
        };

        let at_once = check_copy_on_receipt(block_bytes.clone(), &expected).err();
        let waiting = check_waiting_copy(block_bytes, &expected).err();

        assert_eq!(waiting, at_once);
        let Some(CopyRefusal::RuleBroken(refusal)) = waiting else {
            panic!("not refused for a rule: {waiting:?}");
        };
        assert_eq!(refusal.reason(), Some("bad-signet-blksig"));
    }

    /// Identifiers of another number of transactions are of another block.
    #[test]
    fn breaking_a_waiting_copy_with_other_identifiers_has_no_decoded_form() {
        let mut copy = check_waiting_copy(genesis_bytes(), &expected_genesis()).unwrap();
        let only_transaction = copy.identifiers[0];

        copy.identifiers.push(only_transaction);

        assert_eq!(copy.decode(), None);
    }

    /// A block read back from the storage is checked as a received copy, and gives the same decoded
    /// block.
    #[test]
    fn inverse_a_stored_block_read_back_decodes_as_the_copy_received() {
        let received = check_copy_on_receipt(genesis_bytes(), &expected_genesis()).unwrap();

        let read_back =
            check_received_copy(&received.bytes, Network::Regtest, 0, genesis_hash()).unwrap();

        assert_eq!(read_back, *received.decoded);
    }

    #[test]
    fn breaking_a_mutated_copy_comes_back_refused_with_the_reason() {
        let verdicts = verdicts_of(2, vec![job(0, mutated_genesis())]);

        let Err(CopyRefusal::Mutated(mutated)) = &verdicts[0].verdict else {
            panic!("not a mutated copy: {:?}", verdicts[0].verdict);
        };
        assert_eq!(mutated.error.reject_reason(), Some("bad-txnmrklroot"));
        assert_eq!(mutated.block_hash, genesis_hash());
    }

    #[test]
    fn breaking_another_block_comes_back_as_not_the_block_expected() {
        let mut other = job(0, genesis_bytes());
        other.expected.block_hash = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        let checked = check_job(other);

        assert_eq!(
            checked.verdict,
            Err(CopyRefusal::NotTheBlock(DownloadError::UnexpectedBlock {
                height: 0,
                expected: BlockHash::from_hash(Hash256::from_bytes([9; 32])),
                received: genesis_hash(),
            }))
        );
    }

    /// The verdicts do not depend on the number of threads, nor on their order.
    #[test]
    fn neutral_the_verdicts_are_the_same_on_one_thread_and_on_four() {
        let jobs_of = || {
            let mut jobs = Vec::new();
            for position in 0..40 {
                let payload = if position % 7 == 3 {
                    mutated_genesis()
                } else {
                    genesis_bytes()
                };
                jobs.push(job(position, payload));
            }
            jobs
        };

        let on_one = verdicts_of(1, jobs_of());
        let on_four = verdicts_of(4, jobs_of());

        assert_eq!(on_four, on_one);
    }

    /// Dropping the checkers ends every thread before the drop returns.
    #[test]
    fn inverse_dropping_the_checkers_ends_every_thread() {
        let (events_sender, events) = mpsc::channel();
        let checkers = ReceiptCheckers::start(NonZeroUsize::new(3).unwrap(), &events_sender);
        for position in 0..200 {
            checkers.submit(job(position, genesis_bytes())).unwrap();
        }

        drop(checkers);
        drop(events_sender);

        let mut verdict_count = 0;
        loop {
            match events.recv_timeout(VERDICT_WAIT) {
                Ok(_) => verdict_count += 1,
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => panic!("a checking thread outlived the drop"),
            }
        }
        assert!(verdict_count <= 200, "{verdict_count} verdicts");
    }

    /// Under load (many copies at once, threads busy), every copy gets exactly one verdict: none
    /// lost, none twice.
    #[test]
    fn derived_every_copy_gets_exactly_one_verdict_under_load() {
        let mut jobs = Vec::new();
        for position in 0..2_000 {
            jobs.push(job(position, genesis_bytes()));
        }

        let verdicts = verdicts_of(4, jobs);

        let positions: Vec<usize> = verdicts.iter().map(|checked| checked.position).collect();
        assert_eq!(positions, (0..2_000).collect::<Vec<usize>>());
        assert!(verdicts.iter().all(|checked| checked.verdict.is_ok()));
    }

    fn verdict(peer_number: u64, position: usize) -> CheckedCopy {
        check_job(ReceiptJob {
            peer: PeerId::for_tests(peer_number),
            position,
            expected: expected_genesis(),
            payload: genesis_bytes(),
        })
    }

    fn positions_of(verdicts: &[CheckedCopy]) -> Vec<usize> {
        verdicts.iter().map(|checked| checked.position).collect()
    }

    /// A peer's verdicts come out in the order its copies came, whatever order they arrive in.
    #[test]
    fn passing_one_peers_verdicts_come_out_in_the_order_of_its_copies() {
        let mut order = VerdictOrder::new();
        for position in 0..3 {
            order.await_copy(PeerId::for_tests(1), position, genesis_hash());
        }

        let after_last = order.arrive(verdict(1, 2));
        let after_middle = order.arrive(verdict(1, 1));
        let after_first = order.arrive(verdict(1, 0));

        assert_eq!(after_last, Vec::new());
        assert_eq!(after_middle, Vec::new());
        assert_eq!(positions_of(&after_first), vec![0, 1, 2]);
    }

    /// A verdict on a copy nobody awaits, or on another block than the one awaited at that
    /// position, is dropped.
    #[test]
    fn breaking_a_verdict_on_no_awaited_copy_is_dropped() {
        let mut order = VerdictOrder::new();
        let other_block = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
        order.await_copy(PeerId::for_tests(1), 0, other_block);

        let unawaited_peer = order.arrive(verdict(2, 0));
        let other_block_verdict = order.arrive(verdict(1, 0));

        assert_eq!(unawaited_peer, Vec::new());
        assert_eq!(other_block_verdict, Vec::new());
    }

    /// The verdicts of one peer never wait for another peer's.
    #[test]
    fn neutral_verdicts_of_two_peers_do_not_wait_for_each_other() {
        let mut order = VerdictOrder::new();
        order.await_copy(PeerId::for_tests(1), 0, genesis_hash());
        order.await_copy(PeerId::for_tests(2), 1, genesis_hash());

        let second_peer = order.arrive(verdict(2, 1));

        assert_eq!(positions_of(&second_peer), vec![1]);
    }

    /// A peer forgotten takes its early verdicts with it: none comes out later.
    #[test]
    fn inverse_a_forgotten_peer_releases_none_of_its_verdicts() {
        let mut order = VerdictOrder::new();
        order.await_copy(PeerId::for_tests(1), 0, genesis_hash());
        order.await_copy(PeerId::for_tests(1), 1, genesis_hash());
        let early = order.arrive(verdict(1, 1));

        order.forget_peer(PeerId::for_tests(1));
        let after_forgetting = order.arrive(verdict(1, 0));

        assert_eq!(early, Vec::new());
        assert_eq!(after_forgetting, Vec::new());
    }

    /// Under load, with four threads finishing in any order, each of three peers gets its verdicts
    /// back in the order of its copies, every one exactly once.
    #[test]
    fn derived_each_peers_verdicts_keep_its_order_under_load() {
        let (events_sender, events) = mpsc::channel();
        let checkers = ReceiptCheckers::start(NonZeroUsize::new(4).unwrap(), &events_sender);
        let mut order = VerdictOrder::new();
        for position in 0..900 {
            let peer = PeerId::for_tests(u64::try_from(position % 3).unwrap());
            order.await_copy(peer, position, genesis_hash());
            let mut queued = job(position, genesis_bytes());
            queued.peer = peer;
            checkers.submit(queued).unwrap();
        }

        let mut released = Vec::new();
        for _ in 0..900 {
            released.extend(order.arrive(next_verdict(&events)));
        }

        assert_eq!(released.len(), 900);
        for peer_number in 0..3 {
            let peer_positions: Vec<usize> = released
                .iter()
                .filter(|checked| checked.peer == PeerId::for_tests(peer_number))
                .map(|checked| checked.position)
                .collect();
            let expected: Vec<usize> = (0..900)
                .filter(|position| u64::try_from(position % 3).unwrap() == peer_number)
                .collect();
            assert_eq!(peer_positions, expected, "peer {peer_number}");
        }
    }

    /// The genesis block as its reconstruction from a compact block hands it over: its bytes,
    /// decoded and found unmutated once.
    fn rebuilt_genesis() -> ReceivedCopy {
        let decoded =
            check_received_copy(&genesis_bytes(), Network::Regtest, 0, genesis_hash()).unwrap();
        ReceivedCopy::new(genesis_bytes(), decoded)
    }

    /// A rebuilt copy passes the checks that remain after its reconstruction, kept as it came, its
    /// decoding not done again.
    #[test]
    fn passing_a_rebuilt_copy_passes_the_rules_that_read_its_place() {
        let expected = ExpectedBlock {
            contextual: genesis_expected_at_height_five().contextual,
            ..expected_genesis()
        };

        let checked = check_rebuilt_copy(rebuilt_genesis(), &expected);

        assert_eq!(checked, Ok(rebuilt_genesis()));
    }

    /// A rebuilt copy of a block that breaks BIP34 is refused for the block's rule, with the
    /// reason, as a copy received whole is.
    #[test]
    fn breaking_a_rebuilt_block_breaking_bip34_is_refused_with_its_rule() {
        let checked = check_rebuilt_copy(rebuilt_genesis(), &genesis_expected_at_height_five());

        let Err(CopyRefusal::RuleBroken(refusal)) = checked else {
            panic!("not refused for a rule: {checked:?}");
        };
        assert_eq!(refusal.reason(), Some("bad-cb-height"));
    }

    /// The block was decoded when it was put together: its bytes are written and served, and not read again.
    #[test]
    fn neutral_the_bytes_of_a_rebuilt_copy_are_not_decoded_again() {
        let unreadable = ReceivedCopy {
            bytes: Vec::new(),
            ..rebuilt_genesis()
        };
        let expected = ExpectedBlock {
            contextual: genesis_expected_at_height_five().contextual,
            ..expected_genesis()
        };

        let checked = check_rebuilt_copy(unreadable.clone(), &expected);

        assert_eq!(checked, Ok(unreadable));
    }

    /// Without contextual facts (the genesis block), a rebuilt copy goes through as it came.
    #[test]
    fn neutral_a_rebuilt_copy_without_contextual_facts_is_kept_as_it_came() {
        let checked = check_rebuilt_copy(rebuilt_genesis(), &expected_genesis());

        assert_eq!(checked, Ok(rebuilt_genesis()));
    }

    /// The other path to the same verdict: a rebuilt copy and the same bytes received whole come
    /// out of their checks as the same copy, or refused for the same rule.
    #[test]
    fn inverse_a_rebuilt_copy_and_the_same_bytes_received_whole_get_the_same_verdict() {
        for expected in [expected_genesis(), genesis_expected_at_height_five()] {
            let whole = check_copy_on_receipt(genesis_bytes(), &expected);
            let rebuilt = check_rebuilt_copy(rebuilt_genesis(), &expected);

            assert_eq!(rebuilt, whole);
        }
    }

    /// The decoded block a rebuilt copy keeps is the owned decoding of its bytes, with the same
    /// identifiers: what the validation takes is the block received.
    #[test]
    fn derived_a_rebuilt_copy_keeps_the_owned_decoding_of_its_bytes() {
        let copy = check_rebuilt_copy(rebuilt_genesis(), &expected_genesis()).unwrap();

        let owned = Block::decode_exact_with_identifiers(&copy.bytes).unwrap();
        assert_eq!(*copy.decoded, owned);
    }
}
