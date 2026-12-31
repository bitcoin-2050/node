//! The contextual rules of a block applied on receipt.

use std::fmt;

use bitcoin2050_consensus::{
    BlockCheckError, BlockContext, BlockHeight, BlockRuleViolation, HeaderAncestry, HeaderContext,
    NetworkParameters, UnixTimeSeconds, check_contextual_block, check_contextual_decoded_block,
    median_time_past,
};
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, BlockView, DecodeError};

use crate::block_download::DownloadError;
use crate::chain::ChainName;
use crate::signet::{SignetSolutionError, check_signet_block_solution};

/// A block refused on receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptRefusal {
    /// It breaks a contextual block rule.
    RuleBroken {
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
        /// The rule and where.
        violation: BlockRuleViolation,
    },
    /// It does not decode as a block, where the node already checked it does: a fault of the node.
    Undecodable {
        height: u32,
        /// Why.
        decode_error: DecodeError,
    },
    /// Its parent is not in the header chain: the download only fetches blocks of the chain, so
    /// this is a fault of the node.
    UnknownParent { height: u32 },
    /// It is a signet block whose solution fails the challenge.
    SignetSolution {
        height: u32,
        /// Its hash.
        block_hash: BlockHash,
        /// Why.
        failure: SignetSolutionError,
    },
}

impl ReceiptRefusal {
    /// The reject reason, for a rule broken.
    #[must_use]
    pub const fn reason(&self) -> Option<&'static str> {
        match self {
            ReceiptRefusal::RuleBroken { violation, .. } => Some(violation.reject_reason()),
            ReceiptRefusal::SignetSolution { failure, .. } => Some(failure.reject_reason()),
            ReceiptRefusal::Undecodable { .. } | ReceiptRefusal::UnknownParent { .. } => None,
        }
    }

    /// The block refused, when it is refused for a rule it breaks; `None` for a fault of the node,
    /// which says nothing of it.
    #[must_use]
    pub const fn invalid_block_hash(&self) -> Option<BlockHash> {
        match self {
            ReceiptRefusal::RuleBroken { block_hash, .. }
            | ReceiptRefusal::SignetSolution { block_hash, .. } => Some(*block_hash),
            ReceiptRefusal::Undecodable { .. } | ReceiptRefusal::UnknownParent { .. } => None,
        }
    }

    /// The same, when the refusal marks the block invalid: not for a signet solution, a rule, for
    /// which the node marks none (`BlockVerdict::RefusedUnmarked`).
    #[must_use]
    pub const fn marked_block_hash(&self) -> Option<BlockHash> {
        match self {
            ReceiptRefusal::RuleBroken { block_hash, .. } => Some(*block_hash),
            ReceiptRefusal::SignetSolution { .. }
            | ReceiptRefusal::Undecodable { .. }
            | ReceiptRefusal::UnknownParent { .. } => None,
        }
    }

    /// The height of [`ReceiptRefusal::invalid_block_hash`]'s block.
    #[must_use]
    pub const fn invalid_block_height(&self) -> Option<u32> {
        match self {
            ReceiptRefusal::RuleBroken { height, .. }
            | ReceiptRefusal::SignetSolution { height, .. } => Some(*height),
            ReceiptRefusal::Undecodable { .. } | ReceiptRefusal::UnknownParent { .. } => None,
        }
    }
}

impl fmt::Display for ReceiptRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReceiptRefusal::RuleBroken {
                height,
                block_hash,
                violation,
            } => write!(
                formatter,
                "block {block_hash} at height {height} breaks {} ({})",
                violation.rule().identifier,
                violation.reject_reason()
            ),
            ReceiptRefusal::Undecodable {
                height,
                decode_error,
            } => write!(
                formatter,
                "block at height {height} does not decode: {decode_error}"
            ),
            ReceiptRefusal::UnknownParent { height } => {
                write!(
                    formatter,
                    "block at height {height} has no parent in the chain"
                )
            }
            ReceiptRefusal::SignetSolution {
                height,
                block_hash,
                failure,
            } => write!(
                formatter,
                "block {block_hash} at height {height}: {failure} ({})",
                failure.reject_reason()
            ),
        }
    }
}

impl std::error::Error for ReceiptRefusal {}

/// What the contextual block rules read of a block's chain: its network's parameters, and the
/// median time past of its parent (`None` for the genesis block, which has no parent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextualFacts {
    /// The rules' parameters.
    pub network: &'static NetworkParameters,
    /// The median time past of the block's parent.
    pub parent_median_time_past: Option<UnixTimeSeconds>,
}

impl ContextualFacts {
    /// What the rules read beside the block of `header`, at `height`.
    fn context_of(&self, header: &BlockHeader, height: u32) -> BlockContext<'static> {
        BlockContext {
            network: self.network,
            height: BlockHeight::new(height),
            block_time: UnixTimeSeconds::new(i64::from(header.time)),
            parent_median_time_past: self.parent_median_time_past,
        }
    }
}

/// The facts the contextual rules read of the block at `height` of the chain whose headers
/// `ancestry` gives.
///
/// # Errors
///
/// [`ReceiptRefusal::UnknownParent`] when the ancestry lacks the headers before it.
pub fn contextual_facts_along(
    ancestry: &dyn HeaderAncestry,
    network: &'static NetworkParameters,
    height: u32,
) -> Result<ContextualFacts, ReceiptRefusal> {
    let parent_median_time_past = parent_median_time_past(ancestry, network, height)?;
    Ok(ContextualFacts {
        network,
        parent_median_time_past,
    })
}

/// Checks the block `block`, decoded in place, whose hash is `block_hash`, at `height`, against the
/// contextual block rules, with what `facts` says of its chain.
///
/// # Errors
///
/// [`ReceiptRefusal::RuleBroken`]: the rule broken, and where. [`ReceiptRefusal::UnknownParent`]
/// when `facts` lack the median time past of its parent, which its height asks for.
pub fn check_contextual_block_rules(
    block: &BlockView<'_>,
    block_hash: BlockHash,
    height: u32,
    facts: &ContextualFacts,
) -> Result<(), ReceiptRefusal> {
    let context = facts.context_of(&block.header, height);
    check_contextual_block(block, &context).map_err(|error| refusal_of(error, block_hash, height))
}

/// [`check_contextual_block_rules`] for a block held decoded.
///
/// # Errors
///
/// [`ReceiptRefusal::RuleBroken`]: the rule broken, and where. [`ReceiptRefusal::UnknownParent`]
/// when `facts` lack the median time past of its parent, which its height asks for.
pub fn check_contextual_rules_of_decoded(
    block: &Block,
    block_hash: BlockHash,
    height: u32,
    facts: &ContextualFacts,
) -> Result<(), ReceiptRefusal> {
    let context = facts.context_of(&block.header, height);
    check_contextual_decoded_block(block, &context)
        .map_err(|error| refusal_of(error, block_hash, height))
}

/// The refusal of the block `block_hash`, at `height`: for the rule it breaks, or, when the median
/// time past of its parent is not known, for a parent that the node lacks.
fn refusal_of(error: BlockCheckError, block_hash: BlockHash, height: u32) -> ReceiptRefusal {
    match error {
        BlockCheckError::Invalid(violation) => ReceiptRefusal::RuleBroken {
            height,
            block_hash,
            violation,
        },
        BlockCheckError::Context(_missing_median) => ReceiptRefusal::UnknownParent { height },
    }
}

/// Checks the signet solution of `block`, the block `block_hash` at `height` of `chain`, when that is
/// a signet (BIP325).
///
/// # Errors
///
/// [`ReceiptRefusal::SignetSolution`]: `bad-signet-blksig`.
pub fn check_signet_solution_on_receipt(
    block: &Block,
    block_hash: BlockHash,
    height: u32,
    chain: ChainName,
) -> Result<(), ReceiptRefusal> {
    let parameters = chain.parameters();
    let Some(challenge) = parameters.signet_challenge() else {
        return Ok(());
    };
    let genesis_hash = parameters.genesis_block_hash();
    check_signet_block_solution(block, block_hash, genesis_hash, challenge).map_err(|failure| {
        ReceiptRefusal::SignetSolution {
            height,
            block_hash,
            failure,
        }
    })
}

/// The median time past of the parent of the block at `height`; `None` for the genesis block, which
/// has no parent.
fn parent_median_time_past(
    ancestry: &dyn HeaderAncestry,
    network: &NetworkParameters,
    height: u32,
) -> Result<Option<UnixTimeSeconds>, ReceiptRefusal> {
    let Some(parent_height) = height.checked_sub(1) else {
        return Ok(None);
    };
    let context = HeaderContext {
        network,
        parent_height: BlockHeight::new(parent_height),
        ancestry,
        current_time: UnixTimeSeconds::new(0),
    };
    let median =
        median_time_past(&context).map_err(|_| ReceiptRefusal::UnknownParent { height })?;
    Ok(Some(UnixTimeSeconds::new(i64::from(median))))
}

/// Why the batches of a checked download stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckedDownloadError {
    /// The download failed.
    Download(DownloadError),
    /// A block was refused on receipt.
    Refused(ReceiptRefusal),
}

impl From<DownloadError> for CheckedDownloadError {
    fn from(download_error: DownloadError) -> CheckedDownloadError {
        CheckedDownloadError::Download(download_error)
    }
}
