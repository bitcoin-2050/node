//! `getblockstats`: the block and its undo data; a pruned block gets the "Block not available
//! (pruned data)" error.

use bitcoin2050_primitives::constants::{
    MAX_MONEY_SATS, MAX_SCRIPT_SIZE_BYTES, WITNESS_SCALE_FACTOR,
};
use std::collections::BTreeSet;

use bitcoin2050_consensus::{BlockHeight, block_subsidy_sats, is_bip30_repeat};
use bitcoin2050_primitives::{Block, Transaction, TransactionEncoding, TransactionOutput};
use bitcoin2050_utxo_store::Coin;
use serde_json::Value;

use super::{StoredData, check_block_data_availability, require_tip};
use crate::header_rules::network_parameters_of;
use crate::rpc::answers::{Answer, fixed, hex, number, object};
use crate::rpc::json::{Json, JsonObject, reversed_hex_string};
use crate::rpc::methods::blockchain::read_block_bytes;
use crate::rpc::params::{ParamSpec, ParamType, integer_of, parse_hash, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::{spent_coins_by_transaction, transaction_weight};
use crate::services::chain_view::ChainEntry;
use crate::storage::undo::BlockUndo;

/// Bytes a coin costs in the set beyond its output: its outpoint (36) and its height and coinbase
/// flag (4).
const PER_UTXO_OVERHEAD_BYTES: i64 = 36 + 4;
/// `OP_RETURN`: an output whose script starts with it is unspendable.
const OP_RETURN: u8 = 0x6a;
/// The percentiles of `feerate_percentiles`.
const PERCENTILE_COUNT: usize = 5;

const GETBLOCKSTATS_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "hash_or_height",
        ParamType::NumberOrText,
        "A block, by its hash or its height.",
    ),
    ParamSpec::optional(
        "stats",
        ParamType::List(shared_params::TEXTS),
        "Values to plot (default: all)",
    )
    .or_else_told("all values"),
];

const GETBLOCKSTATS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("avgfee", "The mean fee, in satoshis.").if_any(),
        number(
            "avgfeerate",
            "The mean fee rate, in satoshis per virtual byte.",
        )
        .if_any(),
        number("avgtxsize", "The mean size of a transaction.").if_any(),
        hex("blockhash", "The block.").if_any(),
        fixed(
            "feerate_percentiles",
            &[
                number("", ""),
                number("", ""),
                number("", ""),
                number("", ""),
                number("", ""),
            ],
            "The fee rates under which 10, 25, 50, 75 and 90 % of the weight is.",
        )
        .if_any(),
        number("height", "Its height in the chain.").if_any(),
        number("ins", "How many inputs, without the coinbase.").if_any(),
        number("maxfee", "The highest fee, in satoshis.").if_any(),
        number(
            "maxfeerate",
            "The highest fee rate, in satoshis per virtual byte.",
        )
        .if_any(),
        number("maxtxsize", "The size of the largest transaction.").if_any(),
        number("medianfee", "The fee in the middle, in satoshis.").if_any(),
        number(
            "mediantime",
            "The time in the middle of those of the last eleven blocks.",
        )
        .if_any(),
        number("mediantxsize", "The size of the transaction in the middle.").if_any(),
        number("minfee", "The lowest fee, in satoshis.").if_any(),
        number(
            "minfeerate",
            "The lowest fee rate, in satoshis per virtual byte.",
        )
        .if_any(),
        number("mintxsize", "The size of the smallest transaction.").if_any(),
        number("outs", "How many outputs.").if_any(),
        number("subsidy", "The new coins of the block, in satoshis.").if_any(),
        number(
            "swtotal_size",
            "The size of the segwit transactions together.",
        )
        .if_any(),
        number(
            "swtotal_weight",
            "The weight of the segwit transactions together.",
        )
        .if_any(),
        number("swtxs", "How many segwit transactions.").if_any(),
        number("time", "The time of the block.").if_any(),
        number(
            "total_out",
            "What the outputs give together, without the coinbase, in satoshis.",
        )
        .if_any(),
        number(
            "total_size",
            "The size of the transactions together, without the coinbase.",
        )
        .if_any(),
        number(
            "total_weight",
            "The weight of the transactions together, without the coinbase.",
        )
        .if_any(),
        number("totalfee", "The fees together, in satoshis.").if_any(),
        number("txs", "How many transactions, with the coinbase.").if_any(),
        number(
            "utxo_increase",
            "How many coins more there are after the block.",
        )
        .if_any(),
        number("utxo_size_inc", "How many bytes more the coins take.").if_any(),
        number(
            "utxo_increase_actual",
            "The same, without those that nobody can spend.",
        )
        .if_any(),
        number(
            "utxo_size_inc_actual",
            "The same, without those that nobody can spend.",
        )
        .if_any(),
    ]],
    "",
)];

/// The block statistics methods.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getblockstats",
    category: Category::Blockchain,
    params: &GETBLOCKSTATS_PARAMS,
    answers: GETBLOCKSTATS_ANSWERS,
    summary: "Counts what a block holds, and what it pays. Amounts are in satoshis.",
    handler: getblockstats,
}];

fn getblockstats(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let entry = block_of_hash_or_height(scope, scope.params.get(0).unwrap_or(&Value::Null))?;
    let selected = selected_stats(scope)?;
    let block_bytes = read_block_bytes(scope, &entry)?;
    let block = Block::decode_exact(&block_bytes)
        .map_err(|_damaged| RpcError::new(RpcErrorCode::MiscError, "Block not found on disk"))?;
    let undo = read_undo_checked(scope, &entry)?;
    let spent_by_transaction = spent_coins_per_transaction(&block, &undo)?;
    let tally = tally_block(&block, &spent_by_transaction, &entry, scope)?;
    let all = all_stats(&block, &entry, &tally, scope);
    if selected.is_empty() {
        return Ok(Json::Object(all));
    }
    let mut chosen = JsonObject::new();
    for name in &selected {
        let value = all.get(name).ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                &format!("Invalid selected statistic '{name}'"),
            )
        })?;
        chosen.push(name, value.clone());
    }
    Ok(Json::Object(chosen))
}

/// A height on the active chain, or a block's hash.
pub(super) fn block_of_hash_or_height(
    scope: &CallScope<'_>,
    parameter: &Value,
) -> Result<ChainEntry, RpcError> {
    let tip = require_tip(scope.context)?;
    if let Value::Number(_) = parameter {
        let height = i32::try_from(integer_of(parameter)?).map_err(|_range| {
            RpcError::new(RpcErrorCode::MiscError, "JSON integer out of range")
        })?;
        let invalid = |message: String| RpcError::new(RpcErrorCode::InvalidParameter, &message);
        let Ok(height) = u32::try_from(height) else {
            return Err(invalid(format!("Target block height {height} is negative")));
        };
        if height > tip.height {
            return Err(invalid(format!(
                "Target block height {height} after current tip {}",
                tip.height
            )));
        }
        return scope
            .context
            .chain
            .active_at(height)
            .ok_or_else(|| RpcError::new(RpcErrorCode::MiscError, "Block not found"));
    }
    let Value::String(text) = parameter else {
        return Err(type_error(parameter, "string"));
    };
    let hash_bytes = parse_hash(text, "hash_or_height")?;
    let block_hash = bitcoin2050_primitives::BlockHash::from_hash(
        bitcoin2050_primitives::Hash256::from_bytes(hash_bytes),
    );
    scope
        .context
        .chain
        .entry_of(&block_hash)
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found"))
}

/// The statistics asked, as a set
fn selected_stats(scope: &CallScope<'_>) -> Result<BTreeSet<String>, RpcError> {
    let mut selected = BTreeSet::new();
    let Some(Value::Array(names)) = scope.params.get(1) else {
        return Ok(selected);
    };
    for name in names {
        let Value::String(text) = name else {
            return Err(type_error(name, "string"));
        };
        selected.insert(text.clone());
    }
    Ok(selected)
}

/// None for the genesis block, otherwise the undo data, or the error that says whether it was
/// pruned.
fn read_undo_checked(scope: &CallScope<'_>, entry: &ChainEntry) -> Result<BlockUndo, RpcError> {
    if entry.height == 0 {
        return Ok(BlockUndo::default());
    }
    let chain = &scope.context.chain;
    check_block_data_availability(chain, entry, StoredData::Undo)?;
    chain.read_undo(entry).map_err(|_unreadable| {
        RpcError::new(RpcErrorCode::MiscError, "Can't read undo data from disk")
    })
}

/// The coins each transaction after the coinbase spent, in block order.
fn spent_coins_per_transaction(
    block: &Block,
    undo: &BlockUndo,
) -> Result<Vec<Vec<Coin>>, RpcError> {
    if block.transactions.len() <= 1 && undo.spent_coins.is_empty() {
        return Ok(Vec::new());
    }
    spent_coins_by_transaction(block, &undo.spent_coins)
        .ok_or_else(|| RpcError::new(RpcErrorCode::MiscError, "Can't read undo data from disk"))
}

/// What the walk of the block's transactions sums.
#[derive(Debug, Default)]
struct BlockTally {
    inputs: i64,
    outputs: i64,
    spendable_outputs: i64,
    total_out_sats: i64,
    total_fee_sats: i64,
    max_fee_sats: i64,
    min_fee_sats: Option<i64>,
    max_fee_rate: i64,
    min_fee_rate: Option<i64>,
    total_size_bytes: i64,
    max_size_bytes: i64,
    min_size_bytes: Option<i64>,
    total_weight_units: i64,
    segwit_count: i64,
    segwit_size_bytes: i64,
    segwit_weight_units: i64,
    set_size_change_bytes: i64,
    spendable_set_size_change_bytes: i64,
    fees_sats: Vec<i64>,
    sizes_bytes: Vec<i64>,
    fee_rates_by_weight: Vec<(i64, i64)>,
}

/// The loop over the block's transactions, every statistic computed.
fn tally_block(
    block: &Block,
    spent_by_transaction: &[Vec<Coin>],
    entry: &ChainEntry,
    scope: &CallScope<'_>,
) -> Result<BlockTally, RpcError> {
    let mut tally = BlockTally::default();
    let is_unchanged_set = entry.height == 0
        || is_bip30_repeat(
            BlockHeight::new(entry.height),
            &entry.block_hash,
            network_parameters_of(scope.context.chain_name()),
        );
    for (position, transaction) in block.transactions.iter().enumerate() {
        let is_coinbase = position == 0;
        let output_sats = tally_outputs(&mut tally, transaction, is_coinbase && is_unchanged_set);
        if is_coinbase {
            continue;
        }
        let spent = position
            .checked_sub(1)
            .and_then(|index| spent_by_transaction.get(index))
            .ok_or_else(|| {
                RpcError::new(RpcErrorCode::MiscError, "Can't read undo data from disk")
            })?;
        tally_spending_transaction(&mut tally, transaction, spent, output_sats)?;
    }
    Ok(tally)
}

/// The outputs of one transaction: their count, their sum, and what they add to the set; those of
/// the genesis block and of a repeated BIP30 coinbase do not enter the set.
fn tally_outputs(tally: &mut BlockTally, transaction: &Transaction, is_outside_set: bool) -> i64 {
    let mut output_sats: i64 = 0;
    for output in &transaction.outputs {
        tally.outputs = tally.outputs.saturating_add(1);
        output_sats = output_sats.saturating_add(output.value.0);
        let output_size = serialized_output_size(output);
        tally.set_size_change_bytes = tally.set_size_change_bytes.saturating_add(output_size);
        if is_outside_set || is_unspendable(&output.script_pubkey) {
            continue;
        }
        tally.spendable_outputs = tally.spendable_outputs.saturating_add(1);
        tally.spendable_set_size_change_bytes = tally
            .spendable_set_size_change_bytes
            .saturating_add(output_size);
    }
    output_sats
}

/// A transaction after the coinbase: its inputs, size, weight and fee.
fn tally_spending_transaction(
    tally: &mut BlockTally,
    transaction: &Transaction,
    spent: &[Coin],
    output_sats: i64,
) -> Result<(), RpcError> {
    tally.inputs = tally
        .inputs
        .saturating_add(count_of(transaction.inputs.len()));
    tally.total_out_sats = tally.total_out_sats.saturating_add(output_sats);
    let size_bytes = count_of(transaction.encoded_size_bytes(TransactionEncoding::WithWitness));
    tally.sizes_bytes.push(size_bytes);
    tally.max_size_bytes = tally.max_size_bytes.max(size_bytes);
    tally.min_size_bytes = Some(
        tally
            .min_size_bytes
            .map_or(size_bytes, |least| least.min(size_bytes)),
    );
    tally.total_size_bytes = tally.total_size_bytes.saturating_add(size_bytes);
    let weight_units = count_of(transaction_weight(transaction));
    tally.total_weight_units = tally.total_weight_units.saturating_add(weight_units);
    if transaction.has_witness() {
        tally.segwit_count = tally.segwit_count.saturating_add(1);
        tally.segwit_size_bytes = tally.segwit_size_bytes.saturating_add(size_bytes);
        tally.segwit_weight_units = tally.segwit_weight_units.saturating_add(weight_units);
    }
    let input_sats = tally_spent_coins(tally, spent);
    let fee_sats = input_sats
        .checked_sub(output_sats)
        .filter(|fee| (0..=MAX_MONEY_SATS).contains(fee))
        .ok_or_else(|| RpcError::new(RpcErrorCode::MiscError, "Fee out of range"))?;
    tally_fee(tally, fee_sats, weight_units);
    Ok(())
}

/// The coins a transaction spent: their sum, and what they take out of the set.
fn tally_spent_coins(tally: &mut BlockTally, spent: &[Coin]) -> i64 {
    let mut input_sats: i64 = 0;
    for coin in spent {
        let amount_sats = i64::try_from(coin.amount_sats).unwrap_or(i64::MAX);
        input_sats = input_sats.saturating_add(amount_sats);
        let coin_size = output_size_of(&coin.script_pubkey);
        tally.set_size_change_bytes = tally.set_size_change_bytes.saturating_sub(coin_size);
        tally.spendable_set_size_change_bytes = tally
            .spendable_set_size_change_bytes
            .saturating_sub(coin_size);
    }
    input_sats
}

/// One fee, and its rate in satoshis per virtual byte, truncated.
fn tally_fee(tally: &mut BlockTally, fee_sats: i64, weight_units: i64) {
    tally.fees_sats.push(fee_sats);
    tally.max_fee_sats = tally.max_fee_sats.max(fee_sats);
    tally.min_fee_sats = Some(
        tally
            .min_fee_sats
            .map_or(fee_sats, |least| least.min(fee_sats)),
    );
    tally.total_fee_sats = tally.total_fee_sats.saturating_add(fee_sats);
    let fee_rate = fee_sats
        .saturating_mul(WITNESS_SCALE_FACTOR.cast_signed())
        .checked_div(weight_units)
        .unwrap_or(0);
    tally.fee_rates_by_weight.push((fee_rate, weight_units));
    tally.max_fee_rate = tally.max_fee_rate.max(fee_rate);
    tally.min_fee_rate = Some(
        tally
            .min_fee_rate
            .map_or(fee_rate, |least| least.min(fee_rate)),
    );
}

/// Every statistic, in alphabetical order.
fn all_stats(
    block: &Block,
    entry: &ChainEntry,
    tally: &BlockTally,
    scope: &CallScope<'_>,
) -> JsonObject {
    let transaction_count = count_of(block.transactions.len());
    let spending_count = transaction_count.saturating_sub(1);
    let chain = &scope.context.chain;
    let parameters = network_parameters_of(scope.context.chain_name());
    let subsidy_sats = block_subsidy_sats(BlockHeight::new(entry.height), parameters);
    let mut stats = JsonObject::new();
    stats.push(
        "avgfee",
        Json::signed(
            tally
                .total_fee_sats
                .checked_div(spending_count)
                .unwrap_or(0),
        ),
    );
    let average_fee_rate = tally
        .total_fee_sats
        .saturating_mul(WITNESS_SCALE_FACTOR.cast_signed())
        .checked_div(tally.total_weight_units)
        .unwrap_or(0);
    stats.push("avgfeerate", Json::signed(average_fee_rate));
    stats.push(
        "avgtxsize",
        Json::signed(
            tally
                .total_size_bytes
                .checked_div(spending_count)
                .unwrap_or(0),
        ),
    );
    stats.push(
        "blockhash",
        Json::String(reversed_hex_string(entry.block_hash.as_hash().as_bytes())),
    );
    stats.push("feerate_percentiles", percentiles_json(tally));
    stats.push("height", Json::unsigned(u64::from(entry.height)));
    stats.push("ins", Json::signed(tally.inputs));
    stats.push("maxfee", Json::signed(tally.max_fee_sats));
    stats.push("maxfeerate", Json::signed(tally.max_fee_rate));
    stats.push("maxtxsize", Json::signed(tally.max_size_bytes));
    stats.push(
        "medianfee",
        Json::signed(truncated_median(tally.fees_sats.clone())),
    );
    stats.push(
        "mediantime",
        Json::unsigned(u64::from(chain.median_time_past(entry))),
    );
    stats.push(
        "mediantxsize",
        Json::signed(truncated_median(tally.sizes_bytes.clone())),
    );
    stats.push("minfee", Json::signed(tally.min_fee_sats.unwrap_or(0)));
    stats.push("minfeerate", Json::signed(tally.min_fee_rate.unwrap_or(0)));
    stats.push("mintxsize", Json::signed(tally.min_size_bytes.unwrap_or(0)));
    push_counts_and_set_changes(&mut stats, block, entry, tally, subsidy_sats);
    stats
}

/// The statistics from `outs` on.
fn push_counts_and_set_changes(
    stats: &mut JsonObject,
    block: &Block,
    entry: &ChainEntry,
    tally: &BlockTally,
    subsidy_sats: u64,
) {
    let transaction_count = count_of(block.transactions.len());
    stats.push("outs", Json::signed(tally.outputs));
    stats.push("subsidy", Json::unsigned(subsidy_sats));
    stats.push("swtotal_size", Json::signed(tally.segwit_size_bytes));
    stats.push("swtotal_weight", Json::signed(tally.segwit_weight_units));
    stats.push("swtxs", Json::signed(tally.segwit_count));
    stats.push("time", Json::unsigned(u64::from(entry.header.time)));
    stats.push("total_out", Json::signed(tally.total_out_sats));
    stats.push("total_size", Json::signed(tally.total_size_bytes));
    stats.push("total_weight", Json::signed(tally.total_weight_units));
    stats.push("totalfee", Json::signed(tally.total_fee_sats));
    stats.push("txs", Json::signed(transaction_count));
    stats.push(
        "utxo_increase",
        Json::signed(tally.outputs.saturating_sub(tally.inputs)),
    );
    stats.push("utxo_size_inc", Json::signed(tally.set_size_change_bytes));
    let actual_increase = tally.spendable_outputs.saturating_sub(tally.inputs);
    stats.push("utxo_increase_actual", Json::signed(actual_increase));
    stats.push(
        "utxo_size_inc_actual",
        Json::signed(tally.spendable_set_size_change_bytes),
    );
}

/// The weights of the 10th, 25th, 50th, 75th and 90th percentiles: `total_weight / 10.0` is not
/// `total_weight * 0.1`.
fn percentile_weights(total_weight_units: i64) -> [f64; PERCENTILE_COUNT] {
    #[expect(clippy::cast_precision_loss, reason = "a weight stays far below 2^53")]
    let total = total_weight_units as f64;
    [
        total / 10.0,
        total / 4.0,
        total / 2.0,
        (total * 3.0) / 4.0,
        (total * 9.0) / 10.0,
    ]
}

/// The fee rate reached at each percentile of the block's weight, the rates sorted by rate then
/// weight.
fn percentiles_json(tally: &BlockTally) -> Json {
    let mut by_rate = tally.fee_rates_by_weight.clone();
    by_rate.sort_unstable();
    let thresholds = percentile_weights(tally.total_weight_units);
    let mut percentiles = [0_i64; PERCENTILE_COUNT];
    let mut next_percentile = 0_usize;
    let mut cumulative_weight: i64 = 0;
    for (fee_rate, weight_units) in &by_rate {
        cumulative_weight = cumulative_weight.saturating_add(*weight_units);
        #[expect(clippy::cast_precision_loss, reason = "a comparison between doubles")]
        let reached = cumulative_weight as f64;
        while let Some(threshold) = thresholds.get(next_percentile) {
            if reached < *threshold {
                break;
            }
            if let Some(slot) = percentiles.get_mut(next_percentile) {
                *slot = *fee_rate;
            }
            next_percentile = next_percentile.saturating_add(1);
        }
    }
    if let Some((last_rate, _)) = by_rate.last() {
        for slot in percentiles.iter_mut().skip(next_percentile) {
            *slot = *last_rate;
        }
    }
    Json::Array(percentiles.iter().map(|rate| Json::signed(*rate)).collect())
}

/// The middle value, or the integer mean of the two middle ones; 0 for none.
fn truncated_median(mut values: Vec<i64>) -> i64 {
    values.sort_unstable();
    let middle = values.len() / 2;
    let Some(upper) = values.get(middle).copied() else {
        return 0;
    };
    if values.len() % 2 == 1 {
        return upper;
    }
    let lower = middle
        .checked_sub(1)
        .and_then(|index| values.get(index))
        .copied()
        .unwrap_or(upper);
    lower.saturating_add(upper) / 2
}

/// `OP_RETURN` first, or longer than a script may be.
fn is_unspendable(script: &[u8]) -> bool {
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_SIZE_BYTES
}

/// The size of an output, and of what the set of coins keeps beside it.
fn serialized_output_size(output: &TransactionOutput) -> i64 {
    output_size_of(&output.script_pubkey)
}

/// The amount (8 bytes), the script's `CompactSize` length and the script, plus the per-coin
/// overhead.
fn output_size_of(script: &[u8]) -> i64 {
    const AMOUNT_BYTES: i64 = 8;
    let length_prefix_bytes = compact_size_length(script.len());
    AMOUNT_BYTES
        .saturating_add(length_prefix_bytes)
        .saturating_add(count_of(script.len()))
        .saturating_add(PER_UTXO_OVERHEAD_BYTES)
}

/// Bytes of the `CompactSize` encoding of `value`, as the `primitives` crate's writer counts them.
fn compact_size_length(value: usize) -> i64 {
    let value = u64::try_from(value).unwrap_or(u64::MAX);
    count_of(bitcoin2050_primitives::compact_size_length_bytes(value))
}

/// A count.
fn count_of(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;

    fn call(context: &RpcContext, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: "getblockstats".to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    /// The fee rate and the weight of each transaction.
    type RatesAndWeights = [(i64, i64)];

    fn tally_of_rates(rates_and_weights: &RatesAndWeights) -> BlockTally {
        let mut tally = BlockTally::default();
        for (rate, weight) in rates_and_weights {
            tally.fee_rates_by_weight.push((*rate, *weight));
            tally.total_weight_units += weight;
        }
        tally
    }

    /// The median and the weighted percentiles of a known set.
    #[test]
    fn passing_medians_and_weighted_percentiles_match_the_arithmetic() {
        assert_eq!(truncated_median(vec![5, 1, 3]), 3);
        assert_eq!(truncated_median(vec![4, 1, 3, 10]), 3);
        let tally = tally_of_rates(&[(10, 400), (2, 400), (5, 200)]);
        assert_eq!(
            percentiles_json(&tally),
            Json::Array(vec![
                Json::signed(2),
                Json::signed(2),
                Json::signed(5),
                Json::signed(10),
                Json::signed(10),
            ])
        );
    }

    /// The percentiles that nodes check their own command with: two at once in one transaction, the same transaction cut in two, and one
    /// transaction that holds nearly the whole block.
    #[test]
    fn derived_the_known_percentiles_are_those_of_the_weight() {
        let mut two_halves = vec![(1, 1); 100];
        two_halves.extend([(2, 1); 100]);
        let known: [(&RatesAndWeights, [i64; PERCENTILE_COUNT]); 4] = [
            (&two_halves, [1, 1, 1, 2, 2]),
            (
                &[(1, 9), (2, 16), (4, 50), (5, 10), (9, 15)],
                [2, 2, 4, 4, 9],
            ),
            (
                &[(1, 9), (2, 11), (2, 5), (4, 50), (5, 10), (9, 15)],
                [2, 2, 4, 4, 9],
            ),
            (
                &[(1, 100), (2, 1), (3, 1), (3, 1), (999_999, 1)],
                [1, 1, 1, 1, 1],
            ),
        ];
        for (rates_and_weights, expected) in known {
            let expected_json = expected.map(Json::signed).to_vec();
            assert_eq!(
                percentiles_json(&tally_of_rates(rates_and_weights)),
                Json::Array(expected_json),
                "{expected:?}"
            );
        }
    }

    /// Heights before the genesis block or after the tip get the messages, and a pruned block the
    /// pruned-data error.
    #[test]
    fn breaking_heights_out_of_the_chain_are_refused() {
        let context = RpcContext::for_tests();
        assert_eq!(
            call(&context, json!([-1])).unwrap_err(),
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Target block height -1 is negative"
            )
        );
        assert_eq!(
            call(&context, json!([5])).unwrap_err(),
            RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Target block height 5 after current tip 0"
            )
        );
        let unknown_hash = "00".repeat(32);
        assert_eq!(
            call(&context, json!([unknown_hash])).unwrap_err(),
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found")
        );
    }

    /// Without spending transactions: medians and percentiles are zero.
    #[test]
    fn neutral_a_block_without_spends_has_zero_medians_and_percentiles() {
        assert_eq!(truncated_median(Vec::new()), 0);
        let zeros = Json::Array(vec![Json::signed(0); PERCENTILE_COUNT]);
        assert_eq!(percentiles_json(&BlockTally::default()), zeros);
    }

    /// An output's size in the set: amount, length prefix, script, and the overhead; `OP_RETURN`
    /// and oversized scripts are left out of the set.
    #[test]
    fn inverse_set_size_and_unspendability_follow_the_script() {
        let p2wpkh_script = [0_u8; 22];
        assert_eq!(output_size_of(&p2wpkh_script), 8 + 1 + 22 + 40);
        assert_eq!(compact_size_length(0xfc), 1);
        assert_eq!(compact_size_length(0xfd), 3);
        assert_eq!(compact_size_length(0x1_0000), 5);
        assert!(is_unspendable(&[OP_RETURN, 0x01, 0xff]));
        assert!(is_unspendable(&vec![0x51; MAX_SCRIPT_SIZE_BYTES + 1]));
        assert!(!is_unspendable(&p2wpkh_script));
    }

    /// A cumulative weight landing exactly on a percentile reaches it, the percentiles' weights
    /// being the divisions of the total.
    #[test]
    fn derived_a_weight_exactly_on_a_percentile_reaches_it() {
        let tally = tally_of_rates(&[(1, 3), (7, 27)]);
        let percentiles = percentiles_json(&tally);
        assert_eq!(
            percentiles,
            Json::Array(vec![
                Json::signed(1),
                Json::signed(7),
                Json::signed(7),
                Json::signed(7),
                Json::signed(7),
            ])
        );
        assert_eq!(percentile_weights(30), [3.0, 7.5, 15.0, 22.5, 27.0]);
    }
}
