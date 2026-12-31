//! `getblockfrompeer`: a block the node does not have, asked of a peer.

use super::{chain_entry_of, require_tip, warmup_of};
use crate::old_blocks::fetches::{BlockSource, FetchOldBlock, FetchRefusal};
use crate::rpc::answers::{Answer, number, object, text};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{LocalRequest, OldBlockRequest};

const GETBLOCKFROMPEER_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("blockhash", ParamType::Hex, "The block to ask for."),
    ParamSpec::required(
        "peer_id",
        ParamType::Number,
        "The number of the peer to ask, which getpeerinfo gives.",
    ),
];

const GETBLOCKPLACE_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "blockhash",
    ParamType::Hex,
    "The block hash",
)];

const GETBLOCKPLACE_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("height", "Its height in the chain."),
        text("place", "kept, asked_again or absent."),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getblockfrompeer",
        category: Category::Blockchain,
        params: &GETBLOCKFROMPEER_PARAMS,
        answers: &[object("", &[], "")],
        summary: "Asks a peer for a block. An empty answer says that it was asked, not that it came.",
        handler: getblockfrompeer,
    },
    MethodSpec {
        name: "getblockplace",
        category: Category::Blockchain,
        params: &GETBLOCKPLACE_PARAMS,
        answers: GETBLOCKPLACE_ANSWERS,
        summary: "Returns where a block is, without asking anyone for it: \"kept\" with those of the chain, \"asked_again\" for one the node deleted and got back from a peer, \"absent\" otherwise.",
        handler: getblockplace,
    },
];

fn getblockplace(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let entry = chain_entry_of(scope, 0, "blockhash")?;
    let chain = &scope.context.chain;
    let is_asked_again = chain
        .old_blocks()
        .is_some_and(|old_blocks| old_blocks.contains(&entry.block_hash));
    let place = if is_asked_again {
        "asked_again"
    } else if chain.holds_block(&entry) {
        "kept"
    } else {
        "absent"
    };
    let mut answer = JsonObject::new();
    answer.push("height", Json::unsigned(u64::from(entry.height)));
    answer.push("place", Json::string(place));
    Ok(Json::Object(answer))
}

fn getblockfrompeer(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let refused = |message: &str| RpcError::new(RpcErrorCode::MiscError, message);
    let peer_number = scope.params.wide_integer_or(1, 0)?;
    let entry = chain_entry_of(scope, 0, "blockhash").map_err(|refusal| {
        // A hash that does not read keeps its own error.
        if refusal.code == RpcErrorCode::InvalidParameter {
            return refusal;
        }
        refused("Block header missing")
    })?;
    let chain = &scope.context.chain;
    let tip = require_tip(scope.context)?;
    if chain.prune_mode().is_some() && entry.height > tip.height {
        return Err(refused(
            "In prune mode, only blocks that the node has already synced previously can be fetched from a peer",
        ));
    }
    if chain.holds_block(&entry) {
        return Err(refused("Block already downloaded"));
    }
    // No peer has a number below zero.
    let peer_number = u64::try_from(peer_number)
        .map_err(|_negative| refused(&FetchRefusal::UnknownPeer.to_string()))?;
    let asked = scope.context.requests.ask(|reply| {
        LocalRequest::OldBlock(OldBlockRequest::Wanted(FetchOldBlock {
            block_hash: entry.block_hash,
            height: entry.height,
            source: BlockSource::Peer(peer_number),
            reply,
        }))
    });
    asked
        .map_err(warmup_of)?
        .map_err(|refusal| refused(&refusal.to_string()))?;
    Ok(Json::Object(JsonObject::new()))
}
