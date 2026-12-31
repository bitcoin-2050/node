//! `gettxoutsetinfo`: from a walk of the set of coins, or at once from the index that keeps its statistics after each
//! block.

use super::block_stats::block_of_hash_or_height;
use super::blockchain::{CoinSetWalkFailure, display_hash, unable_to_read_coin_set, walk_coin_set};
use super::{coins_change_places, require_tip, shutting_down, warmup_of};
use crate::coin_stats_index::{BlockAmounts, BlockRecord, COIN_STATS_INDEX_NAME, CoinStatsIndex};
use crate::rpc::json::{Json, JsonObject, reversed_hex_string};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::CallScope;
use crate::services::chain_view::ChainEntry;
use crate::services::requests::{
    CoinSetDigest, CoinSetHashType, CoinSetSource, CoinSetStatistics, CoinSetUnavailable,
    LocalRequest,
};

pub(super) fn gettxoutsetinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let hash_type = match scope.params.get(0) {
        None => CoinSetHashType::Serialized,
        Some(_) => parse_hash_type(scope.params.string(0)?)?,
    };
    let index = scope.context.coin_stats_index.as_deref();
    let wants_index = scope.params.bool_or(2, true)?;
    let named_block = match scope.params.get(1) {
        None => None,
        Some(block) => {
            check_block_can_be_named(index, hash_type, wants_index)?;
            Some(block_of_hash_or_height(scope, block)?)
        }
    };
    match index {
        Some(index) if wants_index && hash_type != CoinSetHashType::Serialized => {
            indexed_statistics(scope, index, hash_type, named_block)
        }
        Some(_) | None => walked_statistics(scope, hash_type),
    }
}

/// The hash asked.
pub(super) fn parse_hash_type(text: &str) -> Result<CoinSetHashType, RpcError> {
    match text {
        "hash_serialized_3" => Ok(CoinSetHashType::Serialized),
        "muhash" => Ok(CoinSetHashType::MuHash),
        "none" => Ok(CoinSetHashType::None),
        other => Err(invalid_parameter(&format!(
            "'{other}' is not a valid hash_type"
        ))),
    }
}

fn invalid_parameter(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

/// Another block than the last one has its statistics in the index only.
fn check_block_can_be_named(
    index: Option<&CoinStatsIndex>,
    hash_type: CoinSetHashType,
    wants_index: bool,
) -> Result<(), RpcError> {
    if index.is_none() {
        return Err(invalid_parameter(
            "Querying specific block heights requires coinstatsindex",
        ));
    }
    if hash_type == CoinSetHashType::Serialized {
        return Err(invalid_parameter(
            "hash_serialized_3 hash type cannot be queried for a specific block",
        ));
    }
    if !wants_index {
        return Err(invalid_parameter(
            "Cannot set use_index to false when querying for a specific block",
        ));
    }
    Ok(())
}

/// The statistics that `index` keeps of `named_block`, of the last block otherwise.
fn indexed_statistics(
    scope: &CallScope<'_>,
    index: &CoinStatsIndex,
    hash_type: CoinSetHashType,
    named_block: Option<ChainEntry>,
) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    let is_synced = index.wait_until_synced_to(&tip);
    let entry = named_block.unwrap_or(tip);
    let unreadable = |reason: String| unable_to_read_coin_set(&CoinSetUnavailable { reason });
    let record = index
        .lookup(&entry)
        .map_err(|error| unreadable(error.to_string()))?;
    match record {
        Some(record) => Ok(json_of_record(&record, hash_type)),
        None if is_synced => Err(unreadable(format!(
            "{COIN_STATS_INDEX_NAME}: block {} was never on the chain",
            entry.block_hash
        ))),
        None => Err(RpcError::new(
            RpcErrorCode::InternalError,
            &format!(
                "Unable to get data because coinstatsindex is still syncing. Current height: {}",
                index.summary().best_block_height
            ),
        )),
    }
}

fn json_of_record(record: &BlockRecord, hash_type: CoinSetHashType) -> Json {
    let digest = match hash_type {
        CoinSetHashType::MuHash => CoinSetDigest::MuHash(record.digest),
        CoinSetHashType::Serialized | CoinSetHashType::None => CoinSetDigest::None,
    };
    let mut object = JsonObject::new();
    object.push("height", Json::unsigned(u64::from(record.height)));
    object.push("bestblock", display_hash(&record.block_hash));
    object.push("txouts", Json::unsigned(record.output_count));
    object.push("bogosize", Json::unsigned(record.bogo_size));
    push_digest(&mut object, &digest);
    object.push("total_amount", amount(record.total_amount_sats));
    object.push(
        "total_unspendable_amount",
        amount(record.total_unspendable_sats),
    );
    object.push("block_info", json_of_amounts(&record.amounts));
    Json::Object(object)
}

/// What the block did, amount by amount.
fn json_of_amounts(amounts: &BlockAmounts) -> Json {
    let reasons = &amounts.unspendables;
    let mut unspendables = JsonObject::new();
    unspendables.push("genesis_block", amount(reasons.genesis_block));
    unspendables.push("bip30", amount(reasons.replaced_coinbase));
    unspendables.push("scripts", amount(reasons.scripts));
    unspendables.push("unclaimed_rewards", amount(reasons.unclaimed_rewards));

    let mut object = JsonObject::new();
    object.push("prevout_spent", amount(amounts.prevouts_spent));
    object.push("coinbase", amount(amounts.coinbase));
    object.push("new_outputs_ex_coinbase", amount(amounts.new_outputs));
    object.push("unspendable", amount(reasons.total().unwrap_or(u64::MAX)));
    object.push("unspendables", Json::Object(unspendables));
    Json::Object(object)
}

fn amount(sats: u64) -> Json {
    Json::amount(i64::try_from(sats).unwrap_or(i64::MAX))
}

/// The statistics of the set as it is now, every coin read.
fn walked_statistics(scope: &CallScope<'_>, hash_type: CoinSetHashType) -> Result<Json, RpcError> {
    let statistics = match coin_set_source(scope, hash_type)? {
        CoinSetSource::Statistics(statistics) => statistics,
        CoinSetSource::Snapshot(snapshot) => {
            let context = scope.context;
            let is_stopping =
                || context.chain.is_shutting_down() || context.has_to_leave_the_coins();
            walk_coin_set(&snapshot, hash_type, &is_stopping).map_err(|failure| match failure {
                CoinSetWalkFailure::Unavailable(unavailable) => {
                    unable_to_read_coin_set(&unavailable)
                }
                CoinSetWalkFailure::Stopping if context.has_to_leave_the_coins() => {
                    coins_change_places()
                }
                CoinSetWalkFailure::Stopping => shutting_down(),
            })?
        }
    };
    Ok(json_of_walk(scope, &statistics))
}

/// The set of coins at the tip, to walk here, or its statistics when the follower holds it in memory.
fn coin_set_source(
    scope: &CallScope<'_>,
    hash_type: CoinSetHashType,
) -> Result<CoinSetSource, RpcError> {
    scope
        .context
        .requests
        .ask(|reply| LocalRequest::CoinSetStatistics { hash_type, reply })
        .map_err(warmup_of)?
        .map_err(|unavailable| unable_to_read_coin_set(&unavailable))
}

fn json_of_walk(scope: &CallScope<'_>, statistics: &CoinSetStatistics) -> Json {
    let mut object = JsonObject::new();
    object.push("height", Json::unsigned(u64::from(statistics.height)));
    object.push("bestblock", display_hash(&statistics.best_block));
    object.push("txouts", Json::unsigned(statistics.output_count));
    object.push("bogosize", Json::unsigned(statistics.bogo_size));
    push_digest(&mut object, &statistics.digest);
    object.push("total_amount", amount(statistics.total_amount_sats));
    object.push("transactions", Json::unsigned(statistics.transaction_count));
    object.push(
        "disk_size",
        Json::unsigned(scope.context.chain.state_size_on_disk_bytes()),
    );
    Json::Object(object)
}

/// The hash of the set, under its name, when one was asked.
fn push_digest(object: &mut JsonObject, digest: &CoinSetDigest) {
    let (name, hash) = match digest {
        CoinSetDigest::Serialized(hash) => ("hash_serialized_3", hash),
        CoinSetDigest::MuHash(hash) => ("muhash", hash),
        CoinSetDigest::None => return,
    };
    object.push(name, Json::String(reversed_hex_string(hash)));
}
