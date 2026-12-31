//! What the interfaces find with the address index: the block of a transaction, brought back if the node
//! deleted it, and the outputs a transaction took.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;

use bitcoin2050_primitives::{Block, OutPoint, Transaction, Txid};
use bitcoin2050_utxo_store::Coin;

use super::{bring_block_back, require_tip, shutting_down};
use crate::address_index::{
    ADDRESS_INDEX_NAME, AddressIndex, BlockAt, TableFileError, TransactionPlace,
};
use crate::clock::Instant;
use crate::rpc::context::RpcContext;
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::services::chain_view::ChainEntry;
use crate::transaction_in_block::find_transaction_in_block;
use crate::transaction_index::IndexedTransaction;

/// How many times the index is read again when the chain leaves its tip meanwhile.
const MOST_READINGS: usize = 5;
/// How long a call waits for the node to take another branch: each block of it is checked.
const LONGEST_BRANCH_CHANGE: Duration = Duration::from_secs(30);
const BETWEEN_TWO_LOOKS: Duration = Duration::from_millis(50);
/// The transactions whose outputs are looked for at most to show what one transaction spent: each one
/// may have its block asked of a peer.
const MOST_PARENTS_READ: usize = 16;

/// The address index of the node.
///
/// # Errors
///
/// [`RpcErrorCode::MiscError`]: the node does not keep it.
pub(super) fn address_index_of(context: &RpcContext) -> Result<Arc<AddressIndex>, RpcError> {
    context.chain.address_index().ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::MiscError,
            "This node keeps no address index. Start it with -addressindex=1.",
        )
    })
}

/// Where the index is, beside the last block that the node shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IndexStanding {
    /// It has that block, and all those before.
    Whole,
    /// It is being built, on the same chain.
    Behind { whole_up_to: u32 },
    /// It follows the node from one branch to another, block by block, while the node shows the tip it leaves.
    ChangingBranch,
}

fn standing_of(context: &RpcContext, index: &AddressIndex, tip: &ChainEntry) -> IndexStanding {
    // Nobody can spend what the first block made: the index begins after it.
    let is_first_block = tip.height == 0;
    let place = BlockAt {
        height: tip.height,
        block_hash: tip.block_hash,
    };
    // It may have the last blocks, and still be reading the old ones.
    let is_whole = index.has_every_block_under(tip.height) && index.has(place);
    if is_first_block || is_whole {
        return IndexStanding::Whole;
    }
    if context.chain.is_changing_branch() {
        return IndexStanding::ChangingBranch;
    }
    let Some(last) = index.whole_up_to() else {
        return IndexStanding::Behind { whole_up_to: 0 };
    };
    let shown = context.chain.active_at(last.height);
    if shown.is_some_and(|entry| entry.block_hash == last.block_hash) {
        return IndexStanding::Behind {
            whole_up_to: last.height,
        };
    }
    IndexStanding::ChangingBranch
}

/// The last block that the node shows and where the index is beside it, once both are of one branch: a branch being
/// taken is waited for.
///
/// # Errors
///
/// The warm-up; [`RpcErrorCode::MiscError`] when the change of branch takes too long.
fn settled_tip(
    context: &RpcContext,
    index: &AddressIndex,
) -> Result<(ChainEntry, IndexStanding), RpcError> {
    let gives_up_at = Instant::now() + LONGEST_BRANCH_CHANGE;
    loop {
        let tip = require_tip(context)?;
        let standing = standing_of(context, index, &tip);
        if standing != IndexStanding::ChangingBranch {
            return Ok((tip, standing));
        }
        if context.chain.is_shutting_down() {
            return Err(shutting_down());
        }
        if Instant::now() >= gives_up_at {
            return Err(changing_branch());
        }
        // The change may end on the tip it left, of which nobody is told.
        let _moved = context
            .chain
            .wait_tip_changed(&tip.block_hash, Some(BETWEEN_TWO_LOOKS));
    }
}

/// What `read` finds in the index while it and the node stay on one branch, and the tip. Read again when either
/// has left it meanwhile.
///
/// # Errors
///
/// As [`settled_tip`]; the index does not read.
pub(super) fn read_on_one_branch<Answer>(
    context: &RpcContext,
    index: &AddressIndex,
    read: impl Fn(&ChainEntry, IndexStanding) -> Result<Answer, TableFileError>,
) -> Result<(ChainEntry, Answer), RpcError> {
    for _ in 0..MOST_READINGS {
        let (tip, standing) = settled_tip(context, index)?;
        let answer = read(&tip, standing).map_err(|error| index_unreadable(&error))?;
        let same_height = context.chain.active_at(tip.height);
        let is_still_shown = same_height.is_some_and(|entry| entry.block_hash == tip.block_hash);
        let standing_after = standing_of(context, index, &tip);
        if is_still_shown && standing_after != IndexStanding::ChangingBranch {
            return Ok((tip, answer));
        }
    }
    Err(changing_branch())
}

fn changing_branch() -> RpcError {
    RpcError::new(
        RpcErrorCode::MiscError,
        "The chain is leaving one branch for another: call again in a moment.",
    )
}

/// The error of a file of the index that does not read.
pub(super) fn index_unreadable(error: &TableFileError) -> RpcError {
    crate::log_error!("{error}");
    RpcError::new(
        RpcErrorCode::InternalError,
        &format!("{ADDRESS_INDEX_NAME}: {error}"),
    )
}

/// The block of `entry`, brought back from a peer if need be.
///
/// # Errors
///
/// [`RpcErrorCode::MiscError`]: no one has it to give.
pub(super) fn block_of(context: &RpcContext, entry: &ChainEntry) -> Result<Block, RpcError> {
    let block_bytes = block_bytes_of(context, entry)?;
    Block::decode_exact(&block_bytes).map_err(|_damaged| block_not_available(entry))
}

/// The bytes of [`block_of`].
fn block_bytes_of(context: &RpcContext, entry: &ChainEntry) -> Result<Vec<u8>, RpcError> {
    bring_block_back(context, entry)?;
    context
        .chain
        .read_block(entry)
        .map_err(|_not_held| block_not_available(entry))
}

fn block_not_available(entry: &ChainEntry) -> RpcError {
    let message = format!("Block not available: height {}", entry.height);
    RpcError::new(RpcErrorCode::MiscError, &message)
}

/// The transaction `txid` of the active chain, found by the address index; `None` when the node has no
/// such index, or the index no such transaction.
///
/// # Errors
///
/// [`RpcError`]: its block cannot be had, or the index does not read.
pub(crate) fn find_by_address_index(
    context: &RpcContext,
    txid: &Txid,
) -> Result<Option<IndexedTransaction>, RpcError> {
    let Some(index) = context.chain.address_index() else {
        return Ok(None);
    };
    for _ in 0..MOST_READINGS {
        let (tip, places) = read_on_one_branch(context, &index, |_tip, _standing| {
            index.places_of_transaction(txid)
        })?;
        let found = find_in_places(context, txid, &places)?;
        // Another branch may have it elsewhere.
        if found.is_some() || context.chain.tip() == Some(tip) {
            return Ok(found);
        }
    }
    Ok(None)
}

/// The transaction `txid` in the first block of `places` that has it.
fn find_in_places(
    context: &RpcContext,
    txid: &Txid,
    places: &[TransactionPlace],
) -> Result<Option<IndexedTransaction>, RpcError> {
    for place in places {
        let Some(entry) = context.chain.active_at(place.height) else {
            continue;
        };
        let block_bytes = block_bytes_of(context, &entry)?;
        // The index knows the transaction by a part of its identifier: another one may share it.
        let found = find_transaction_in_block(&block_bytes, |_, view| view.txid() == *txid);
        if let Some(found) = found {
            return Ok(Some(IndexedTransaction {
                transaction: found.transaction,
                entry,
                coins_taken: found.coins_taken,
            }));
        }
    }
    Ok(None)
}

/// Whether the address index, if the node keeps one, has every block up to the tip.
pub(super) fn has_every_block(context: &RpcContext) -> Option<bool> {
    let index = context.chain.address_index()?;
    let tip_height = context.chain.tip().map_or(0, |tip| tip.height);
    let whole_up_to = index.whole_up_to().map_or(0, |best| best.height);
    Some(whole_up_to >= tip_height)
}

/// The coins that `transaction` took, from the transactions that made them, when they are few enough and
/// all found.
pub(super) fn coins_of_parents(
    context: &RpcContext,
    transaction: &Transaction,
) -> Option<Vec<Coin>> {
    // By txid: hashed again for each input, a parent of many outputs would cost the square of their number.
    let mut parents: HashMap<Txid, IndexedTransaction> = HashMap::new();
    let mut coins = Vec::with_capacity(transaction.inputs.len());
    for input in &transaction.inputs {
        let outpoint = input.previous_output;
        let is_full = parents.len() >= MOST_PARENTS_READ;
        let parent = match parents.entry(outpoint.txid) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(_) if is_full => return None,
            Entry::Vacant(place) => {
                place.insert(find_by_address_index(context, &outpoint.txid).ok()??)
            }
        };
        coins.push(coin_of(parent, &outpoint)?);
    }
    Some(coins)
}

/// The output `outpoint` of `parent`.
pub(super) fn coin_of(parent: &IndexedTransaction, outpoint: &OutPoint) -> Option<Coin> {
    let output_index = usize::try_from(outpoint.output_index).ok()?;
    let output = parent.transaction.outputs.get(output_index)?;
    Some(Coin {
        height: parent.entry.height,
        is_coinbase: parent.transaction.is_coinbase(),
        amount_sats: u64::try_from(output.value.0).ok()?,
        script_pubkey: output.script_pubkey.as_slice().into(),
    })
}
