//! `getblocktemplate` in `proposal` mode (BIP23).

use std::num::NonZeroUsize;

use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::{ScriptsLeft, TemplateBuilder, TemplateChain, ValidityError};
use bitcoin2050_consensus::{HeaderCheckError, UnixTimeSeconds};
use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use bitcoin2050_primitives::{Block, Transaction, compute_merkle_root};
use bitcoin2050_script::{InputError, SignatureVerifier};
use bitcoin2050_validation::check::CheckError;

use super::MiningError;
use super::refusal_detail::{detail_of_reason, detail_of_validity_error};
use crate::mempool::script_messages::script_error_message;

/// The reason given for a proposed block that does not build on the tip.
pub const NOT_ON_TIP_REASON: &str = "inconclusive-not-best-prevblk";

/// What `getblocktemplate` answers in `proposal` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalVerdict {
    /// The block would be valid on the tip: `null`.
    Valid,
    /// The block is known and its scripts were checked: `duplicate`.
    Duplicate,
    /// The block is known invalid: `duplicate-invalid`.
    DuplicateInvalid,
    /// The block is known, not yet fully checked: `duplicate-inconclusive`.
    DuplicateInconclusive,
    /// A rule refuses it, or it is not on the tip: the reject reason
    /// (`inconclusive-not-best-prevblk`, `bad-txnmrklroot`, `bad-cb-amount`…).
    Rejected {
        /// The reject reason.
        reason: String,
    },
    /// The node could not judge the block (a coin it could not read, a chain without the context).
    NotJudged {
        /// Why.
        reason: String,
    },
}

/// The verdict on a proposed block with the detail of a refusal, as the IPC interface's `checkBlock`
/// returns both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockCheckVerdict {
    pub verdict: ProposalVerdict,
    /// The detail: empty for a valid block, and where the node gives none.
    pub debug: String,
}

impl BlockCheckVerdict {
    /// No rule refuses the block.
    pub(super) fn valid() -> BlockCheckVerdict {
        BlockCheckVerdict {
            verdict: ProposalVerdict::Valid,
            debug: String::new(),
        }
    }

    /// The node could not judge the block, for `reason`: no detail.
    #[must_use]
    pub fn not_judged(reason: String) -> BlockCheckVerdict {
        BlockCheckVerdict {
            verdict: ProposalVerdict::NotJudged { reason },
            debug: String::new(),
        }
    }
}

/// Why a proposed block is not valid on the tip.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProposalRefusal {
    /// A rule refuses it, with the reason and detail.
    Invalid {
        /// The reject reason.
        reason: String,
        /// The detail.
        debug: String,
    },
    /// The node could not judge it.
    NotJudged(String),
}

impl From<ProposalRefusal> for BlockCheckVerdict {
    fn from(refusal: ProposalRefusal) -> BlockCheckVerdict {
        match refusal {
            ProposalRefusal::Invalid { reason, debug } => BlockCheckVerdict {
                verdict: ProposalVerdict::Rejected { reason },
                debug,
            },
            ProposalRefusal::NotJudged(reason) => BlockCheckVerdict::not_judged(reason),
        }
    }
}

/// Whether one of the optional checks is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckChoice {
    /// The check is made.
    Made,
    /// The check is skipped.
    Skipped,
}

/// The checks of a proposed block that the caller may leave out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockChecks {
    /// The header's proof of work.
    pub proof_of_work: CheckChoice,
    /// The header's Merkle root and its mutation.
    pub merkle_root: CheckChoice,
}

impl BlockChecks {
    /// `getblocktemplate`'s proposal: no proof of work, the Merkle root checked.
    pub const PROPOSAL: BlockChecks = BlockChecks {
        proof_of_work: CheckChoice::Skipped,
        merkle_root: CheckChoice::Made,
    };

    /// Every check, as on a submitted block.
    pub const ALL: BlockChecks = BlockChecks {
        proof_of_work: CheckChoice::Made,
        merkle_root: CheckChoice::Made,
    };
}

/// What the chain says of a proposed block, for whoever asked to do the rest: the chain goes on meanwhile.
#[derive(Debug)]
pub enum ChainCheck {
    /// All there is to say.
    Judged(BlockCheckVerdict),
    /// Every rule lets the block through but its scripts, which nobody ran: they need nothing more of the chain.
    ScriptsLeft {
        /// The block, given back.
        block: Block,
        /// Those not known to pass.
        scripts: ScriptsLeft,
    },
}

/// What runs the scripts of a block under test: the signature verifier, and the mempool's script
/// execution cache, whose transactions' scripts are not run again.
#[derive(Clone, Copy)]
pub struct ScriptCheckers<'checkers> {
    /// The signature verifier.
    pub verifier: &'checkers SignatureVerifier,
    /// The transactions whose scripts passed on admission, with their flags.
    pub script_cache: &'checkers ScriptExecutionCache,
    /// How many threads run the others, when they take long.
    pub thread_count: NonZeroUsize,
}

/// The verdict on `block` on the tip of `chain` at the clock's `now`, with the optional
/// checks `checks`, its scripts run by `scripts`.
#[must_use]
pub fn test_block_with<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    block: &Block,
    now: UnixTimeSeconds,
    scripts: ScriptCheckers<'_>,
    checks: BlockChecks,
) -> BlockCheckVerdict {
    match check_all_but_scripts(chain, block, now, scripts, checks) {
        Ok(left) => judge_scripts(block, &left, scripts.verifier, scripts.thread_count),
        Err(refusal) => refusal.into(),
    }
}

/// [`test_block_with`], but for the scripts: they are left to whoever asked, with the block.
pub(super) fn check_on_the_chain<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    block: Block,
    now: UnixTimeSeconds,
    scripts: ScriptCheckers<'_>,
    checks: BlockChecks,
) -> ChainCheck {
    match check_all_but_scripts(chain, &block, now, scripts, checks) {
        Ok(left) if left.is_empty() => ChainCheck::Judged(BlockCheckVerdict::valid()),
        Ok(scripts) => ChainCheck::ScriptsLeft { block, scripts },
        Err(refusal) => ChainCheck::Judged(refusal.into()),
    }
}

/// The verdict on `block`, which every rule lets through but for `left`, its scripts, run now.
pub(super) fn judge_scripts(
    block: &Block,
    left: &ScriptsLeft,
    verifier: &SignatureVerifier,
    thread_count: NonZeroUsize,
) -> BlockCheckVerdict {
    match left.run(block, verifier, thread_count) {
        Ok(()) => BlockCheckVerdict::valid(),
        Err(error) => refusal_of_block(&error, block).into(),
    }
}

fn check_all_but_scripts<Chain: TemplateChain + ?Sized>(
    chain: &Chain,
    block: &Block,
    now: UnixTimeSeconds,
    scripts: ScriptCheckers<'_>,
    checks: BlockChecks,
) -> Result<ScriptsLeft, ProposalRefusal> {
    let tip = chain.tip();
    if block.header.previous_block_hash != tip.block_hash {
        return Err(refusal_of_block(&ValidityError::NotOnTip, block));
    }
    if checks.proof_of_work == CheckChoice::Made {
        bitcoin2050_consensus::check_proof_of_work(&block.header, chain.network())
            .map_err(|violation| invalid_with_fixed_detail(violation.reject_reason()))?;
    }
    if checks.merkle_root == CheckChoice::Made {
        check_merkle_root(block)?;
    }
    check_coinbase_first(block)?;
    // The scripts of the mempool's transactions passed already, and are in the cache: the others are left.
    TemplateBuilder::new(chain, scripts.verifier, scripts.script_cache)
        .check_all_but_scripts(block, now)
        .map_err(|error| refusal_of_block(&error, block))
}

/// The first rules: the header's Merkle root is the transactions', and no two identical siblings
/// make it (CVE-2012-2459).
fn check_merkle_root(block: &Block) -> Result<(), ProposalRefusal> {
    let txids: Vec<_> = block.transactions.iter().map(Transaction::txid).collect();
    let computed = compute_merkle_root(&txids);
    if computed.root() != block.header.merkle_root {
        return Err(check_refusal(CheckError::MerkleRootMismatch));
    }
    if computed.is_mutated() {
        return Err(check_refusal(CheckError::MutatedMerkleTree));
    }
    Ok(())
}

/// The size limits then its coinbase position, for the blocks a template's form cannot hold: no
/// transaction, or no coinbase first.
fn check_coinbase_first(block: &Block) -> Result<(), ProposalRefusal> {
    let Some(first) = block.transactions.first() else {
        return Err(check_refusal(CheckError::SizeLimits));
    };
    if first.is_coinbase() {
        return Ok(());
    }
    if !is_within_size_limits(block) {
        return Err(check_refusal(CheckError::SizeLimits));
    }
    Err(check_refusal(CheckError::FirstTransactionNotCoinbase))
}

/// The transaction count and the size without witnesses, each times four, at most the block weight
/// limit.
fn is_within_size_limits(block: &Block) -> bool {
    let transaction_count = u64::try_from(block.transactions.len()).unwrap_or(u64::MAX);
    let base_size_bytes = u64::try_from(block.base_size_bytes()).unwrap_or(u64::MAX);
    let count_weight = transaction_count.saturating_mul(WITNESS_SCALE_FACTOR);
    let base_weight = base_size_bytes.saturating_mul(WITNESS_SCALE_FACTOR);
    count_weight <= MAX_BLOCK_WEIGHT_UNITS && base_weight <= MAX_BLOCK_WEIGHT_UNITS
}

/// A refusal of the checks this module makes itself.
fn check_refusal(error: CheckError) -> ProposalRefusal {
    match error.reject_reason() {
        Some(reason) => invalid_with_fixed_detail(reason.to_owned()),
        None => ProposalRefusal::NotJudged(error.to_string()),
    }
}

/// A refusal for `reason`, whose detail in the node holds no value.
fn invalid_with_fixed_detail(reason: String) -> ProposalRefusal {
    let debug = detail_of_reason(&reason);
    ProposalRefusal::Invalid { reason, debug }
}

/// The refusal of `block` on the tip for `error`, with the reason and detail.
fn refusal_of_block(error: &ValidityError, block: &Block) -> ProposalRefusal {
    let refused = error
        .position()
        .and_then(|position| block.transactions.get(position));
    refusal_of(error, refused)
}

/// The error of a template that is no valid block, in the words that name a rule everywhere: the reason, then the detail.
/// `refused` is its transaction at [`ValidityError::position`], when the refusal is that of one.
pub(super) fn invalid_template(
    error: &ValidityError,
    refused: Option<&Transaction>,
) -> MiningError {
    let words = match refusal_of(error, refused) {
        ProposalRefusal::Invalid { reason, debug } if debug.is_empty() => reason,
        ProposalRefusal::Invalid { reason, debug } => format!("{reason}, {debug}"),
        ProposalRefusal::NotJudged(why_not_judged) => why_not_judged,
    };
    MiningError::Template(format!("TestBlockValidity failed: {words}"))
}

/// A refusal of the template's checks on the tip, with the reason and detail.
fn refusal_of(error: &ValidityError, refused: Option<&Transaction>) -> ProposalRefusal {
    match reason_of(error) {
        Ok(reason) => ProposalRefusal::Invalid {
            reason,
            debug: detail_of_validity_error(error, refused),
        },
        Err(why_not_judged) => ProposalRefusal::NotJudged(why_not_judged),
    }
}

/// The reject reason for `error`, that of a script followed by the words for its error in
/// parentheses; or why the node could not judge the block.
fn reason_of(error: &ValidityError) -> Result<String, String> {
    let Some(reason) = error.reject_reason() else {
        return Err(why_not_judged(error));
    };
    let ValidityError::Scripts { rejection, .. } = error else {
        return Ok(reason);
    };
    match rejection.error {
        InputError::Script(script_error) => {
            Ok(format!("{reason} ({})", script_error_message(script_error)))
        }
        InputError::InputIndexOutOfRange { .. } | InputError::SpentOutputCount { .. } => {
            Err(format!("the scripts could not be run: {rejection}"))
        }
    }
}

fn why_not_judged(error: &ValidityError) -> String {
    if let ValidityError::Header(HeaderCheckError::Context(context_error)) = error {
        return format!("the header's context: {context_error}");
    }
    "the chain state lacks an ancestor".to_owned()
}
