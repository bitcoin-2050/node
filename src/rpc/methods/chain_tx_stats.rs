//! `getchaintxstats`: the transactions of the chain up to a block, and their rate over a window of
//! blocks before it.

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::require_tip;
use crate::rpc::answers::{Answer, hex, number, object, time};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::services::chainstates::ChainstatesPublication;
use crate::snapshot_load::pinned_chain_transaction_count;

/// The window by default: a month of blocks at the chain's ten-minute spacing.
const DEFAULT_WINDOW_BLOCK_COUNT: i64 = 30 * 24 * 60 * 60 / TARGET_SPACING_SECONDS;
/// The chain's spacing between blocks (ten minutes on every chain the node follows).
const TARGET_SPACING_SECONDS: i64 = 600;

const GETCHAINTXSTATS_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "nblocks",
        ParamType::Number,
        "Over how many blocks the rate is measured.",
    )
    .or_else_told("as many as a month has"),
    ParamSpec::optional(
        "blockhash",
        ParamType::String,
        "The last block of those measured.",
    )
    .or_else_told("the last block"),
];

const GETCHAINTXSTATS_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        time("time", "The time of the last of them."),
        number(
            "txcount",
            "How many transactions the chain has up to there.",
        )
        .if_any(),
        hex("window_final_block_hash", "The last of them."),
        number(
            "window_final_block_height",
            "The height of the last of them.",
        ),
        number("window_block_count", "How many blocks were counted."),
        number(
            "window_interval",
            "How many seconds passed between the first and the last.",
        )
        .if_any(),
        number("window_tx_count", "How many transactions they have.").if_any(),
        number("txrate", "How many transactions there are each second.").if_any(),
    ]],
    "",
)];

/// The method of this module.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getchaintxstats",
    category: Category::Blockchain,
    params: &GETCHAINTXSTATS_PARAMS,
    answers: GETCHAINTXSTATS_ANSWERS,
    summary: "Counts the transactions of the chain, and how fast they come.",
    handler: getchaintxstats,
}];

/// The last block of the window: the tip, or the active block the caller names.
fn final_block(scope: &CallScope<'_>) -> Result<ChainEntry, RpcError> {
    if scope.params.get(1).is_none_or(serde_json::Value::is_null) {
        return require_tip(scope.context);
    }
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(scope.params.hash(1, "blockhash")?));
    let entry = scope
        .context
        .chain
        .entry_of(&block_hash)
        .ok_or_else(|| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Block not found"))?;
    if entry.place != ChainPlace::Active {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Block is not in main chain",
        ));
    }
    Ok(entry)
}

/// The window's size in blocks: a month by default, cut to the block's height less one; a size
/// given must lie between 0 and the block's height less one.
fn window_block_count(scope: &CallScope<'_>, final_height: u32) -> Result<u32, RpcError> {
    let height = i64::from(final_height);
    let is_given = scope.params.get(0).is_some_and(|value| !value.is_null());
    if !is_given {
        return window_count_of(DEFAULT_WINDOW_BLOCK_COUNT.min(height - 1).max(0));
    }
    let block_count = scope.params.integer_or(0, 0)?;
    if block_count < 0 || (block_count > 0 && block_count >= height) {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid block count: should be between 0 and the block's height - 1",
        ));
    }
    window_count_of(block_count)
}

/// A window's size checked to lie between 0 and the chain's height, which fits 32 bits.
fn window_count_of(block_count: i64) -> Result<u32, RpcError> {
    u32::try_from(block_count)
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidParameter, "Invalid block count"))
}

/// The transactions of the chain up to the active block of `entry`; 0 when they are not known. The chainstate that validates the history under a
/// snapshot knows those of its own blocks.
fn transactions_up_to(chain: &PublishedChain, entry: &ChainEntry) -> u64 {
    let chain_name = chain.chain();
    let pinned = |block_hash: &BlockHash| pinned_chain_transaction_count(chain_name, block_hash);
    let count = chain.chain_transaction_count_at(entry.height, pinned);
    if count != 0 {
        return count;
    }
    let chainstates = chain.chainstates();
    let Some(historical) = chainstates
        .as_ref()
        .and_then(ChainstatesPublication::historical)
    else {
        return 0;
    };
    let history = &historical.background_chain;
    let validated = history.active_at(entry.height);
    if validated.is_none_or(|validated| validated.block_hash != entry.block_hash) {
        return 0;
    }
    history.chain_transaction_count_at(entry.height, pinned)
}

fn getchaintxstats(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let chain = &scope.context.chain;
    let final_entry = final_block(scope)?;
    let block_count = window_block_count(scope, final_entry.height)?;
    let past_height = final_entry.height.saturating_sub(block_count);
    let past_entry = chain
        .active_at(past_height)
        .ok_or_else(|| RpcError::new(RpcErrorCode::MiscError, "Block not found"))?;
    let time_difference_seconds = i64::from(chain.median_time_past(&final_entry))
        - i64::from(chain.median_time_past(&past_entry));
    let final_count = transactions_up_to(chain, &final_entry);
    let past_count = transactions_up_to(chain, &past_entry);

    let mut object = JsonObject::new();
    object.push("time", Json::unsigned(u64::from(final_entry.header.time)));
    if final_count != 0 {
        object.push("txcount", Json::unsigned(final_count));
    }
    object.push(
        "window_final_block_hash",
        Json::String(final_entry.block_hash.as_hash().to_display_hex()),
    );
    object.push(
        "window_final_block_height",
        Json::unsigned(u64::from(final_entry.height)),
    );
    object.push("window_block_count", Json::unsigned(u64::from(block_count)));
    if block_count > 0 {
        push_window_rates(
            &mut object,
            time_difference_seconds,
            final_count,
            past_count,
        );
    }
    Ok(Json::Object(object))
}

/// The window's interval, then its transactions and their rate when both counts are known and time
/// went by.
fn push_window_rates(
    object: &mut JsonObject,
    time_difference_seconds: i64,
    final_count: u64,
    past_count: u64,
) {
    object.push("window_interval", Json::signed(time_difference_seconds));
    if final_count == 0 || past_count == 0 {
        return;
    }
    let window_transaction_count = final_count.saturating_sub(past_count);
    object.push("window_tx_count", Json::unsigned(window_transaction_count));
    if time_difference_seconds > 0 {
        #[expect(
            clippy::cast_precision_loss,
            reason = "a count above 2^53 transactions is out of reach"
        )]
        let rate = window_transaction_count as f64 / time_difference_seconds as f64;
        object.push("txrate", Json::real(rate));
    }
}

#[cfg(test)]
mod tests {
    use super::{ChainEntry, transactions_up_to};
    use crate::rpc::context::RpcContext;
    use crate::services::chain_view::PublishedChain;

    /// The first block of the chain, with as many transactions as said.
    fn first_block_with(chain: &PublishedChain, transaction_count: u32) -> ChainEntry {
        ChainEntry {
            transaction_count,
            ..chain.active_at(0).unwrap()
        }
    }

    /// A node on a snapshot has the header of an old block, and its history has the block.
    #[test]
    fn passing_the_transactions_under_a_snapshot_are_those_of_its_history() {
        let (context, publication) = RpcContext::for_tests_on_snapshot(0);
        let chain = &context.chain;
        let without_its_block = first_block_with(chain, 0);
        chain.publish_all(std::slice::from_ref(&without_its_block), Vec::new());
        let count_before = transactions_up_to(chain, &without_its_block);

        let history = &publication.historical().unwrap().background_chain;
        history.publish_all(&[first_block_with(chain, 7)], Vec::new());

        assert_eq!(count_before, 0, "nobody has the block yet");
        assert_eq!(transactions_up_to(chain, &without_its_block), 7);
    }
}
