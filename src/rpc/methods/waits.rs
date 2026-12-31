//! The calls that wait for the chain's tip: any new one, a given block, a given height.

use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::blockchain::display_hash;
use super::require_tip;
use crate::clock::Instant;
use crate::rpc::answers::{Answer, hex, number, object};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, TipReference};

pub(super) const TIMEOUT_PARAM: ParamSpec = ParamSpec::optional(
    "timeout",
    ParamType::Number,
    "How long to wait at most, in milliseconds; 0 for as long as it takes.",
)
.or_value("0");
const WAITFORNEWBLOCK_PARAMS: [ParamSpec; 2] = [
    TIMEOUT_PARAM,
    ParamSpec::optional(
        "current_tip",
        ParamType::Hex,
        "The last block that the caller knows: the wait ends once it is another.",
    ),
];
const WAITFORBLOCK_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("blockhash", ParamType::Hex, "The block to wait for."),
    TIMEOUT_PARAM,
];
const WAITFORBLOCKHEIGHT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("height", ParamType::Number, "The height to wait for."),
    TIMEOUT_PARAM,
];

const LAST_BLOCK: &[Answer] = &[object(
    "",
    &[&[
        hex("hash", "The last block."),
        number("height", "Its height."),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "waitfornewblock",
        category: Category::Blockchain,
        params: &WAITFORNEWBLOCK_PARAMS,
        answers: LAST_BLOCK,
        summary: "Waits until there is another block, and gives the last one; also when the time is over.",
        handler: waitfornewblock,
    },
    MethodSpec {
        name: "waitforblock",
        category: Category::Blockchain,
        params: &WAITFORBLOCK_PARAMS,
        answers: LAST_BLOCK,
        summary: "Waits until a block is the last one, and gives the last one; also when the time is over.",
        handler: waitforblock,
    },
    MethodSpec {
        name: "waitforblockheight",
        category: Category::Blockchain,
        params: &WAITFORBLOCKHEIGHT_PARAMS,
        answers: LAST_BLOCK,
        summary: "Waits until the chain has this height, and gives the last block; also when the time is over.",
        handler: waitforblockheight,
    },
];

/// How long the caller waits: the parameter at `position`, in milliseconds; `None` for ever.
pub(super) fn patience_of(
    scope: &CallScope<'_>,
    position: usize,
) -> Result<Option<Duration>, RpcError> {
    let timeout_ms = scope.params.integer_or(position, 0)?;
    let timeout_ms = u64::try_from(timeout_ms)
        .map_err(|_negative| RpcError::new(RpcErrorCode::MiscError, "Negative timeout"))?;
    Ok((timeout_ms > 0).then(|| Duration::from_millis(timeout_ms)))
}

fn reference_of(tip: &ChainEntry) -> TipReference {
    TipReference {
        block_hash: tip.block_hash,
        height: tip.height,
    }
}

fn tip_json(tip: &TipReference) -> Json {
    let mut object = JsonObject::new();
    object.push("hash", display_hash(&tip.block_hash));
    object.push("height", Json::unsigned(u64::from(tip.height)));
    Json::Object(object)
}

fn waitfornewblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let patience = patience_of(scope, 0)?;
    let tip = require_tip(scope.context)?;
    let watched = match scope.params.get(1) {
        Some(_) => BlockHash::from_hash(Hash256::from_bytes(scope.params.hash(1, "current_tip")?)),
        None => tip.block_hash,
    };
    let mining = scope.context.mining.as_ref();
    let _waiting = mining.map(|mining| mining.note_waiting_miner());
    let reached = scope.context.chain.wait_tip_changed(&watched, patience);
    Ok(tip_json(&reached.unwrap_or_else(|| reference_of(&tip))))
}

fn waitforblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let wanted = BlockHash::from_hash(Hash256::from_bytes(scope.params.hash(0, "blockhash")?));
    let patience = patience_of(scope, 1)?;
    wait_for_tip(scope, patience, |tip| tip.block_hash == wanted)
}

fn waitforblockheight(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let wanted_height = scope.params.integer_or(0, 0)?;
    let patience = patience_of(scope, 1)?;
    wait_for_tip(scope, patience, |tip| {
        i64::from(tip.height) >= wanted_height
    })
}

/// Waits for a tip that `is_wanted`: the tip then, or the last one seen when `patience` ends or the
/// node stops.
fn wait_for_tip(
    scope: &CallScope<'_>,
    patience: Option<Duration>,
    is_wanted: impl Fn(&TipReference) -> bool,
) -> Result<Json, RpcError> {
    let deadline = patience.map(|wait| Instant::now() + wait);
    let mut tip = reference_of(&require_tip(scope.context)?);
    while !is_wanted(&tip) {
        let remaining = deadline.map(|end| end.saturating_duration_since(Instant::now()));
        if remaining.is_some_and(|left| left.is_zero()) {
            break;
        }
        let chain = &scope.context.chain;
        let Some(reached) = chain.wait_tip_changed(&tip.block_hash, remaining) else {
            break;
        };
        tip = reached;
    }
    Ok(tip_json(&tip))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::chain::ChainName;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;

    const NO_SUCH_BLOCK: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    fn genesis_tip() -> Json {
        tip_json(&TipReference {
            block_hash: ChainName::Regtest.p2p_network().genesis_block_hash(),
            height: 0,
        })
    }

    #[test]
    fn passing_a_block_already_at_the_tip_is_answered_at_once() {
        let context = RpcContext::for_tests();
        let genesis_hash = ChainName::Regtest.p2p_network().genesis_block_hash();
        let genesis_hash = genesis_hash.as_hash().to_display_hex();

        assert_eq!(
            call(&context, "waitforblock", json!([genesis_hash])),
            Ok(genesis_tip())
        );
        assert_eq!(
            call(&context, "waitforblockheight", json!([0])),
            Ok(genesis_tip())
        );
    }

    #[test]
    fn breaking_a_negative_wait_and_a_short_hash_are_refused() {
        let context = RpcContext::for_tests();
        let negative = Err(RpcError::new(RpcErrorCode::MiscError, "Negative timeout"));

        assert_eq!(
            call(&context, "waitforblock", json!([NO_SUCH_BLOCK, -1])),
            negative
        );
        assert_eq!(
            call(&context, "waitforblockheight", json!([1, -1])),
            negative
        );
        assert_eq!(
            call(&context, "waitforblock", json!(["ab"])),
            Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "blockhash must be of length 64 (not 2, for 'ab')"
            ))
        );
    }

    #[test]
    fn neutral_a_wait_that_ends_gives_the_tip_unchanged() {
        let context = RpcContext::for_tests();

        assert_eq!(
            call(&context, "waitforblock", json!([NO_SUCH_BLOCK, 10])),
            Ok(genesis_tip())
        );
        assert_eq!(
            call(&context, "waitforblockheight", json!([5, 10])),
            Ok(genesis_tip())
        );
    }

    /// The other way out: a node that stops frees whoever waits for ever.
    #[test]
    fn inverse_a_node_that_stops_frees_a_wait_without_end() {
        let context = RpcContext::for_tests();
        context.chain.announce_shutdown();

        assert_eq!(
            call(&context, "waitforblockheight", json!([5])),
            Ok(genesis_tip())
        );
    }

    #[test]
    fn derived_a_height_below_zero_is_already_reached() {
        let context = RpcContext::for_tests();

        assert_eq!(
            call(&context, "waitforblockheight", json!([-3])),
            Ok(genesis_tip())
        );
    }
}
