//! `waitforminingtip`, for a mining pool: the block to work on, told as soon as its header is known, and what an empty
//! block on it needs, in one answer.

use crate::clock::Instant;
use crate::rpc::answers::{Answer, boolean, hex, number, object, time};

use bitcoin2050_block_template::minimum_time_after;
use bitcoin2050_consensus::{BlockHeight, block_subsidy_sats};
use bitcoin2050_primitives::{BlockHash, Hash256};

use super::blockchain::display_hash;
use super::chainstates::background_validation;
use super::mining::{PublishedAncestry, next_bits};
use super::waits::{TIMEOUT_PARAM, patience_of};
use super::{now_seconds, require_tip, shutting_down};
use crate::header_rules::network_parameters_of;
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{
    KnownMiningTip, MiningTip, PublishedChain, TipReference, WorkAheadUse,
};

const WAITFORMININGTIP_PARAMS: [ParamSpec; 3] = [
    TIMEOUT_PARAM,
    ParamSpec::optional(
        "current",
        ParamType::Hex,
        "The block the caller works on: the method waits for another one.",
    ),
    ParamSpec::optional(
        "checked",
        ParamType::Bool,
        "Whether the caller was told that this block is checked: if not, the method answers once it is, too.",
    ),
];

const WAITFORMININGTIP_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("previousblockhash", "The block to build on."),
        boolean("checked", "Whether the node has validated it."),
        number("height", "The height of the block to make."),
        hex("bits", "The target in its short form."),
        time("mintime", "The least time that the block may give."),
        time("curtime", "The time now."),
        number(
            "coinbasevalue",
            "What the miner may pay itself for a block without transactions, in satoshis.",
        ),
        hex(
            "signet_challenge",
            "The script that a signed block satisfies, on a signet.",
        )
        .if_any(),
    ]],
    "",
)];

/// The method of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "waitforminingtip",
    category: Category::Mining,
    params: &WAITFORMININGTIP_PARAMS,
    answers: WAITFORMININGTIP_ANSWERS,
    summary: "Waits for another block to mine on, and returns what an empty block on it needs. The block may still be being checked, its header alone being known to be good (\"checked\": false): if it is refused, or not checked within seconds, the method returns the block to go back to. The current one on timeout.",
    handler: waitforminingtip,
}];

/// What the next header must hold, and the block under it.
struct NextHeader {
    under: TipReference,
    minimum_time: u32,
    bits: u32,
    is_checked: bool,
}

fn waitforminingtip(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let patience = patience_of(scope, 0)?;
    let known = known_of(scope)?;
    // The history under a snapshot is not checked yet: the miners are not taken further than that.
    let work_ahead = if background_validation(scope.context).is_some() {
        WorkAheadUse::Refused
    } else {
        WorkAheadUse::Allowed
    };
    require_tip(scope.context)?;
    let deadline = patience.map(|patience| Instant::now() + patience);
    let mining = scope.context.mining.as_ref();
    let _waiting = mining.map(|mining| mining.note_waiting_miner());
    let mining_tip = scope
        .context
        .chain
        .wait_for_mining_tip(known, deadline, work_ahead)
        .ok_or_else(shutting_down)?;
    let next_header = match mining_tip {
        MiningTip::Checked(_) => next_header_on_the_tip(scope)?,
        MiningTip::BeingChecked(being_checked) => NextHeader {
            under: being_checked.block,
            minimum_time: being_checked.minimum_time,
            bits: being_checked.next_bits,
            is_checked: false,
        },
    };
    Ok(empty_template_json(scope, &next_header))
}

/// What the caller works on, by its parameters.
fn known_of(scope: &CallScope<'_>) -> Result<Option<KnownMiningTip>, RpcError> {
    if scope.params.get(1).is_none() {
        return Ok(None);
    }
    let block_hash = Hash256::from_bytes(scope.params.hash(1, "current")?);
    Ok(Some(KnownMiningTip {
        block_hash: BlockHash::from_hash(block_hash),
        is_checked: scope.params.bool_or(2, true)?,
    }))
}

/// The header after the last block checked: the one there is now, all its facts read of the same.
fn next_header_on_the_tip(scope: &CallScope<'_>) -> Result<NextHeader, RpcError> {
    let tip = require_tip(scope.context)?;
    let network = network_parameters_of(scope.context.chain_name());
    let chain: &PublishedChain = &scope.context.chain;
    let ancestry = PublishedAncestry { chain };
    let minimum_time = minimum_time_after(network, BlockHeight::new(tip.height), &ancestry)
        .map_err(|error| {
            let reason = format!("next minimum time: {error}");
            RpcError::new(RpcErrorCode::InternalError, &reason)
        })?;
    Ok(NextHeader {
        under: TipReference {
            block_hash: tip.block_hash,
            height: tip.height,
        },
        minimum_time: u32::try_from(minimum_time.seconds()).unwrap_or(u32::MAX),
        bits: next_bits(scope, &tip)?,
        is_checked: true,
    })
}

/// The fields of a block template, named as `getblocktemplate` names them, for a block of its coinbase alone.
fn empty_template_json(scope: &CallScope<'_>, next: &NextHeader) -> Json {
    let height = next.under.height.saturating_add(1);
    let network = network_parameters_of(scope.context.chain_name());
    let clock = u32::try_from(now_seconds()).unwrap_or(u32::MAX);
    let mut object = JsonObject::new();
    object.push("previousblockhash", display_hash(&next.under.block_hash));
    object.push("checked", Json::Bool(next.is_checked));
    object.push("height", Json::unsigned(u64::from(height)));
    object.push("bits", Json::String(format!("{:08x}", next.bits)));
    object.push("mintime", Json::unsigned(u64::from(next.minimum_time)));
    let time = clock.max(next.minimum_time);
    object.push("curtime", Json::unsigned(u64::from(time)));
    let subsidy_sats = block_subsidy_sats(BlockHeight::new(height), network);
    object.push("coinbasevalue", Json::unsigned(subsidy_sats));
    if let Some(challenge) = scope.context.chain_name().parameters().signet_challenge() {
        object.push("signet_challenge", Json::String(hex_string(challenge)));
    }
    Json::Object(object)
}
