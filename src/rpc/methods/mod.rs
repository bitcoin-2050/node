//! The node's RPC methods, by the categories, and the helpers they share.

pub mod address_history;
pub(crate) mod address_lookups;
pub mod address_tables;
pub mod block_stats;
pub mod blockchain;
pub mod chain_commands;
pub mod chain_tx_stats;
pub mod chainstates;
pub mod clock;
pub mod coin_set;
pub mod control;
pub mod decode_script;
pub mod deployments;
pub mod description;
pub mod descriptor_activity;
pub mod descriptors;
pub mod dump_coins;
pub mod fees;
pub mod filters;
mod found_block;
pub mod generate;
pub mod generate_block;
pub mod hash_rate;
pub mod load_coins;
pub mod log_categories;
pub mod mempool;
pub mod mempool_file;
pub mod mempool_relatives;
pub mod mempool_views;
pub mod messages;
pub mod mining;
pub mod mining_tip;
pub mod mining_work;
pub mod multisig;
pub mod network;
pub mod old_blocks;
pub mod peer_control;
pub mod private_payments;
pub mod pruning;
pub mod psbt;
pub mod psbt_descriptors;
pub mod psbt_making;
pub mod raw_signing;
pub mod rawtransaction;
pub mod scan_blocks;
pub mod scan_coins;
pub mod signers;
pub mod submit_package;
pub mod testing;
pub mod transaction_proofs;
pub mod util;
pub mod waits;
pub mod zmq;

use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::protocol::{RpcError, RpcErrorCode};
use super::table::CallScope;
use crate::logging::LogCategory;
use crate::old_blocks::bring_back;
use crate::rpc::context::{INITIAL_SYNC_STATUS, RpcContext};
use crate::rpc::deprecated;
use crate::rpc::json::Json;
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::services::requests::{FollowerQuestion, LocalRequest, RequestFailure};

/// The active tip, or the warm-up error before the follower published it.
pub(crate) fn require_tip(context: &RpcContext) -> Result<ChainEntry, RpcError> {
    context.chain.tip().ok_or_else(no_tip_yet)
}

/// The warm-up error of a node whose chain has no block yet.
pub(crate) fn no_tip_yet() -> RpcError {
    RpcError::new(RpcErrorCode::InWarmup, INITIAL_SYNC_STATUS)
}

/// `warnings` of a call that describes the node: every sentence, or the last one alone for
/// `-deprecatedrpc=warnings`.
pub(crate) fn warnings_of(context: &RpcContext) -> Json {
    let sentences = context.chain.warnings();
    let is_one_asked = deprecated::is_kept(context, deprecated::ONE_WARNING);
    if is_one_asked {
        return Json::String(sentences.last().cloned().unwrap_or_default());
    }
    Json::Array(sentences.into_iter().map(Json::String).collect())
}

/// How long the headers that the node is about to tell are waited for: more than a block takes.
const LONGEST_WAIT_FOR_FRESH_HEADERS: Duration = Duration::from_secs(10);

/// Has the node tell of the headers off its chain as they are now: it does so by itself at times only. Without a follower, or
/// with one that is busy for long, what was told last is all there is.
pub(super) fn refresh_off_chain_headers(context: &RpcContext) {
    let _is_fresh = context
        .requests
        .ask_within(LONGEST_WAIT_FOR_FRESH_HEADERS, |reply| {
            LocalRequest::Question(FollowerQuestion::HeadersPublished { reply })
        })
        .is_some();
}

/// The block `position` names by its hash, with the errors. One off the chain, or unknown, may have come a moment ago: whoever
/// sent it, and was answered since, finds it.
pub(crate) fn chain_entry_of(
    scope: &CallScope<'_>,
    position: usize,
    name: &str,
) -> Result<ChainEntry, RpcError> {
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(scope.params.hash(position, name)?));
    let chain = &scope.context.chain;
    let told = chain.entry_of(&block_hash);
    if let Some(active) = told.filter(|entry| entry.place == ChainPlace::Active) {
        return Ok(active);
    }
    refresh_off_chain_headers(scope.context);
    chain
        .entry_of(&block_hash)
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found"))
}

/// Brings the block of `entry` back from a peer when the node deleted it, and may ask for it
/// ([`crate::old_blocks::bring_back`]).
///
/// # Errors
///
/// [`RpcErrorCode::MiscError`]: no peer gave it.
pub(crate) fn bring_block_back(context: &RpcContext, entry: &ChainEntry) -> Result<(), RpcError> {
    bring_back(
        &context.chain,
        &context.requests,
        &context.old_block_asking,
        entry,
    )
    .map_err(|refusal| {
        RpcError::new(
            RpcErrorCode::MiscError,
            &format!("Block not available (pruned data): {refusal}"),
        )
    })
}

/// What is looked for: the block, or its undo data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoredData {
    /// The block's bytes.
    Block,
    /// Its undo data.
    Undo,
}

/// The answer for a block while the node leaves them out of its files.
const BLOCK_LEFT_OUT: &str = "Block not available (pruned data): this node prunes, and keeps no block until its synchronization nears the tip";

/// The data is held, or the error that says whether it was pruned or never downloaded.
pub(crate) fn check_block_data_availability(
    chain: &PublishedChain,
    entry: &ChainEntry,
    wanted: StoredData,
) -> Result<(), RpcError> {
    let is_held = match wanted {
        StoredData::Block => chain.holds_block(entry),
        StoredData::Undo => chain.holds_undo(entry),
    };
    if is_held {
        return Ok(());
    }
    let is_left_out = chain.are_blocks_left_out() && chain.is_block_pruned(entry);
    if is_left_out && wanted == StoredData::Block {
        return Err(RpcError::new(RpcErrorCode::MiscError, BLOCK_LEFT_OUT));
    }
    let message = match (chain.is_block_pruned(entry), wanted) {
        (true, StoredData::Block) => "Block not available (pruned data)",
        (true, StoredData::Undo) => "Undo data not available (pruned data)",
        (false, StoredData::Undo) => "Undo data not available",
        (false, StoredData::Block) => "Block not available (not fully downloaded)",
    };
    Err(RpcError::new(RpcErrorCode::MiscError, message))
}

/// Waits until the subscribers, the wallets among them, were told of all that happened before.
///
/// # Errors
///
/// That of a node that starts or stops.
pub(crate) fn wait_for_the_subscribers(context: &RpcContext) -> Result<(), RpcError> {
    let deliveries = context
        .requests
        .ask(|reply| LocalRequest::Question(FollowerQuestion::Deliveries { reply }))
        .map_err(warmup_of)?;
    if let Some(deliveries) = deliveries {
        deliveries.wait_until_done();
    }
    Ok(())
}

/// Has the wallets know of a payment just taken before its sender is answered: asked at once, they would give the balance of
/// before.
pub(crate) fn tell_the_wallets_of_a_payment(context: &RpcContext) {
    if let Err(refusal) = wait_for_the_subscribers(context) {
        // The payment is in the mempool all the same: its sender is told so.
        crate::log_debug!(
            LogCategory::Rpc,
            "a payment was taken, and the wallets not waited for: {}",
            refusal.message
        );
    }
}

/// The error of a request the follower did not answer.
pub(crate) fn warmup_of(failure: RequestFailure) -> RpcError {
    match failure {
        RequestFailure::WarmingUp => RpcError::new(RpcErrorCode::InWarmup, INITIAL_SYNC_STATUS),
        RequestFailure::ShutDown => shutting_down(),
    }
}

/// The answer to a call that a shutdown ends: a long poll, a walk of the coins.
pub(crate) fn shutting_down() -> RpcError {
    RpcError::new(RpcErrorCode::ClientNotConnected, "Shutting down")
}

/// The error of a walk of the coins that the node ended for a snapshot ([`RpcContext::has_to_leave_the_coins`]).
pub(crate) fn coins_change_places() -> RpcError {
    RpcError::new(
        RpcErrorCode::InWarmup,
        "The coins of a snapshot are taking the place of those of the node: ask again in a moment",
    )
}

/// The error when the node has no mempool.
pub(crate) fn no_mempool() -> RpcError {
    RpcError::new(
        RpcErrorCode::ClientMempoolDisabled,
        "Mempool disabled or instance not found",
    )
}

/// The clock, in seconds since 1970.
pub(crate) fn now_seconds() -> i64 {
    crate::clock::signed_unix_seconds()
}
