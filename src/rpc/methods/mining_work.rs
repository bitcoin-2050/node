//! The work a node gives without its transactions: what it keeps of it, told on demand, and the block given back by its
//! header and its coinbase (BIP22's `workid`, BIP23's `submit/coinbase`).

use std::sync::Arc;

use serde_json::Value;

use super::found_block::give_block;
use crate::clock::Instant;
use crate::mining::given_work::{GivenWork, WorkId};
use crate::mining::solution::Solution;
use crate::rpc::answers::hex;
use crate::rpc::json::{Json, decode_hex, hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::solution_relay::FoundHere;

/// What a client names in `capabilities` to be given the branch of the coinbase instead of the transactions.
pub(super) const MERKLE_BRANCH_CAPABILITY: &str = "merklebranch";
/// BIP22's reason for a block of a template that the server does not know.
const UNKNOWN_WORK_REASON: &str = "unknown-work";

const GETWORKTRANSACTIONS_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "workid",
    ParamType::String,
    "The workid of a template given without its transactions",
)];

/// The method of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getworktransactions",
    category: Category::Mining,
    params: &GETWORKTRANSACTIONS_PARAMS,
    answers: &[hex(
        "",
        "The transactions, one after the other, in hexadecimal.",
    )],
    summary: "Returns the transactions of a template that getblocktemplate gave without them (capability \"merklebranch\"), as a block holds them after its coinbase, in hexadecimal. The node keeps the last thirty-two.",
    handler: getworktransactions,
}];

/// The work named `text`, if the node still has it.
fn work_named(scope: &CallScope<'_>, text: &str) -> Option<Arc<GivenWork>> {
    let mining = scope.context.mining.as_ref()?;
    mining.given_work(WorkId::from_text(text)?)
}

fn getworktransactions(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let work = work_named(scope, scope.params.string(0)?).ok_or_else(|| {
        let reason = "The node keeps no work of this workid";
        RpcError::new(RpcErrorCode::InvalidParameter, reason)
    })?;
    Ok(Json::String(hex_string(&work.transaction_bytes())))
}

/// The `workid` in the second parameter of `submitblock`, if there is one: anything else there is ignored, as it always was.
pub(super) fn named_work_id<'call>(scope: &CallScope<'call>) -> Option<&'call str> {
    let Some(Value::Object(members)) = scope.params.get(1) else {
        return None;
    };
    members.get("workid")?.as_str()
}

/// `submitblock` of a header, a number of transactions and a coinbase, for the work named `work_id`.
pub(super) fn submit_solution(
    scope: &CallScope<'_>,
    solution_hex: &str,
    work_id: &str,
) -> Result<Json, RpcError> {
    let came_at = Instant::now();
    let Some(work) = work_named(scope, work_id) else {
        return Ok(Json::string(UNKNOWN_WORK_REASON));
    };
    let decode_failed = |reason: &str| {
        let message = format!("Block decode failed: {reason}");
        RpcError::new(RpcErrorCode::DeserializationError, &message)
    };
    let bytes = decode_hex(solution_hex).ok_or_else(|| decode_failed("it is not hexadecimal"))?;
    let solution =
        Solution::decode(work, &bytes).map_err(|fault| decode_failed(&fault.to_string()))?;
    give_block(scope, came_at, FoundHere::OnAWork(Box::new(solution)))
}
