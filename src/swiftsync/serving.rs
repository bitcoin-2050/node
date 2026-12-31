//! The serving side of BIP-455.

use std::fmt;

use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::constants::MAX_MESSAGE_PAYLOAD_BYTES;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{
    Cutoff, GetSpentCoins, SPENT_COINS_COMMAND, SpentCoinsEncodeError, SpentCoinsMessage,
};

use crate::archive::served_history::HistoryValidity;
use crate::services::chain_view::{ChainPlace, PublishedChain, ReadFailure};
use crate::storage::undo::BlockUndo;
use crate::swiftsync::too_large_answers::TooLargeAnswers;

/// Where the served spent coins are read.
#[derive(Debug, Clone)]
pub struct UndoSource {
    active_chain: PublishedChain,
}

impl UndoSource {
    /// The spent coins of the blocks of `active_chain`.
    #[must_use]
    pub fn of_active_chain(active_chain: PublishedChain) -> UndoSource {
        UndoSource { active_chain }
    }

    /// The undo data of the active block `block_hash`, checked against its checksum.
    fn active_undo(&self, block_hash: &BlockHash) -> Result<BlockUndo, SpentCoinsSilence> {
        let not_on_chain = SpentCoinsSilence::NotOnActiveChain {
            block_hash: *block_hash,
        };
        let Some(entry) = self.active_chain.entry_of(block_hash) else {
            return Err(not_on_chain);
        };
        if entry.place != ChainPlace::Active {
            return Err(not_on_chain);
        }
        self.active_chain
            .read_undo(&entry)
            .map_err(|failure| silence_of_read_failure(*block_hash, failure))
    }
}

/// What the served chain tells of a request's block, gathered under its lock
/// ([`crate::served_chain::ServedChain::answer_getbspent`]).
#[derive(Debug, Clone)]
pub struct SpentCoinsContext {
    /// Where the spent coins are read, when the node serves them.
    pub source: Option<UndoSource>,
    /// Whether the block is on the active chain served to the peers.
    pub is_on_served_chain: bool,
    /// Whether the node's history is validated.
    pub history_validity: HistoryValidity,
    /// The validated history kept in `archive/` under a snapshot, with the block's height and
    /// parent there.
    pub history: Option<HistoryUndo>,
    /// The blocks found too large to answer for, so that none is read twice in vain.
    pub too_large: TooLargeAnswers,
}

/// Where a block's undo data stands in the archived history.
#[derive(Debug, Clone)]
pub struct HistoryUndo {
    /// The archived history's blocks and positions.
    pub blocks: std::sync::Arc<crate::archive::history_blocks::HistoryBlocks>,
    /// The block's height.
    pub height: u32,
    /// The block's parent, which checks the undo data.
    pub previous_block_hash: BlockHash,
}

impl HistoryUndo {
    /// The undo data of the block, read from the archived history.
    fn read(&self, block_hash: BlockHash) -> Result<BlockUndo, SpentCoinsSilence> {
        let Some(position) = self.blocks.positions().undo_position_at(self.height) else {
            return Err(SpentCoinsSilence::UndoNotHeld { block_hash });
        };
        self.blocks
            .reader()
            .read_undo(position, &self.previous_block_hash)
            .map_err(|error| SpentCoinsSilence::UndoUnreadable {
                block_hash,
                reason: error.to_string(),
            })
    }
}

/// The answer to a `getbspent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpentCoinsAnswer {
    /// This `bspent`.
    Send(NetworkMessage),
    /// No answer, for this reason.
    Silent(SpentCoinsSilence),
}

/// Why a `getbspent` gets no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpentCoinsSilence {
    /// The node serves no spent coins: it keeps no blocks, or its session publishes no chain to
    /// read their undo data from.
    NoSource,
    /// The node stands on a snapshot whose history is not validated yet.
    HistoryNotValidated,
    /// The block is unknown, or off the active chain.
    NotOnActiveChain {
        /// The block.
        block_hash: BlockHash,
    },
    /// The block is active but its undo data is not held: pruned, or never written (the genesis
    /// block).
    UndoNotHeld {
        /// The block.
        block_hash: BlockHash,
    },
    /// The undo data could not be read back, or failed its checksum: the node's disk.
    UndoUnreadable {
        /// The block.
        block_hash: BlockHash,
        /// What the block store said.
        reason: String,
    },
    /// A coin the message cannot carry (its height, its amount or its script): never on a real
    /// chain.
    CoinRefused(SpentCoinsEncodeError),
    /// The answer would pass the largest payload the protocol carries.
    AboveMessageLimit {
        /// The block.
        block_hash: BlockHash,
        /// The answer's payload.
        payload_size_bytes: usize,
    },
    /// The same, known from an earlier request: nothing was read.
    KnownAboveMessageLimit {
        /// The block.
        block_hash: BlockHash,
    },
    /// The `bspent` type name is refused: a fault of the node.
    OwnCommand(CommandNameError),
}

impl fmt::Display for SpentCoinsSilence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpentCoinsSilence::NoSource => formatter.write_str("no spent coins are served"),
            SpentCoinsSilence::HistoryNotValidated => {
                formatter.write_str("the history under the snapshot is not validated yet")
            }
            SpentCoinsSilence::NotOnActiveChain { block_hash } => {
                write!(formatter, "block {block_hash} is not on the active chain")
            }
            SpentCoinsSilence::UndoNotHeld { block_hash } => {
                write!(formatter, "the undo data of {block_hash} is not held")
            }
            SpentCoinsSilence::UndoUnreadable { block_hash, reason } => write!(
                formatter,
                "the undo data of {block_hash} cannot be read: {reason}"
            ),
            SpentCoinsSilence::CoinRefused(error) => write!(formatter, "{error}"),
            SpentCoinsSilence::AboveMessageLimit {
                block_hash,
                payload_size_bytes,
            } => write!(
                formatter,
                "the spent coins of {block_hash} take {payload_size_bytes} bytes, above the {MAX_MESSAGE_PAYLOAD_BYTES} a message carries"
            ),
            SpentCoinsSilence::KnownAboveMessageLimit { block_hash } => write!(
                formatter,
                "the spent coins of {block_hash} are known to take more than a message carries"
            ),
            SpentCoinsSilence::OwnCommand(command_error) => {
                write!(
                    formatter,
                    "the bspent type name is refused: {command_error}"
                )
            }
        }
    }
}

impl std::error::Error for SpentCoinsSilence {}

/// The answer to `request`, from what the served chain told of its block.
#[must_use]
pub fn answer_spent_coins(
    context: &SpentCoinsContext,
    request: &GetSpentCoins,
) -> SpentCoinsAnswer {
    match spent_coins_message_for(context, request) {
        Ok(message) => SpentCoinsAnswer::Send(message),
        Err(silence) => SpentCoinsAnswer::Silent(silence),
    }
}

fn spent_coins_message_for(
    context: &SpentCoinsContext,
    request: &GetSpentCoins,
) -> Result<NetworkMessage, SpentCoinsSilence> {
    let Some(source) = &context.source else {
        return Err(SpentCoinsSilence::NoSource);
    };
    if context.history_validity != HistoryValidity::Validated {
        return Err(SpentCoinsSilence::HistoryNotValidated);
    }
    if !context.is_on_served_chain {
        return Err(SpentCoinsSilence::NotOnActiveChain {
            block_hash: request.block_hash,
        });
    }
    if context.too_large.holds(request) {
        return Err(SpentCoinsSilence::KnownAboveMessageLimit {
            block_hash: request.block_hash,
        });
    }
    let undo = match source.active_undo(&request.block_hash) {
        Ok(undo) => undo,
        Err(SpentCoinsSilence::UndoNotHeld { block_hash }) => match &context.history {
            Some(history) => history.read(block_hash)?,
            None => return Err(SpentCoinsSilence::UndoNotHeld { block_hash }),
        },
        Err(silence) => return Err(silence),
    };
    let answer = spent_coins_message(request.block_hash, &undo, request.cutoff);
    if let Err(SpentCoinsSilence::AboveMessageLimit { .. }) = &answer {
        context.too_large.note(request.block_hash, &undo);
    }
    answer
}

/// The `bspent` of the block `block_hash` whose undo data is `undo`, as `cutoff` filters its coins.
///
/// # Errors
///
/// [`SpentCoinsSilence`]: a height the code cannot hold, an answer above the protocol's largest
/// payload, or the type name refused.
pub fn spent_coins_message(
    block_hash: BlockHash,
    undo: &BlockUndo,
    cutoff: Cutoff,
) -> Result<NetworkMessage, SpentCoinsSilence> {
    let answer = SpentCoinsMessage::of_spent_coins(block_hash, &undo.spent_coins, cutoff);
    let payload = answer.encode().map_err(SpentCoinsSilence::CoinRefused)?;
    if payload.len() > MAX_MESSAGE_PAYLOAD_BYTES {
        return Err(SpentCoinsSilence::AboveMessageLimit {
            block_hash,
            payload_size_bytes: payload.len(),
        });
    }
    let command =
        CommandName::from_text(SPENT_COINS_COMMAND).map_err(SpentCoinsSilence::OwnCommand)?;
    Ok(NetworkMessage::Unknown(MessageFrame { command, payload }))
}

fn silence_of_read_failure(block_hash: BlockHash, failure: ReadFailure) -> SpentCoinsSilence {
    match failure {
        ReadFailure::NoStorage => SpentCoinsSilence::NoSource,
        ReadFailure::NotHeld => SpentCoinsSilence::UndoNotHeld { block_hash },
        ReadFailure::Files(reason) | ReadFailure::RefusedBySystem(reason) => {
            SpentCoinsSilence::UndoUnreadable { block_hash, reason }
        }
    }
}
