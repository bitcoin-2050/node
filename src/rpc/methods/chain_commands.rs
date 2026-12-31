//! What the operator asks of the chain itself: `submitheader`, `preciousblock`, `invalidateblock`,
//! `reconsiderblock` and `verifychain`.

use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};

use super::warmup_of;
use crate::last_blocks_check::{CheckLevel, LastBlocksCheck};
use crate::rpc::answers::{NOTHING, boolean};
use crate::rpc::json::{Json, decode_hex};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{
    ChainCommand, ChainOrder, ChainRefusal, FollowerQuestion, LocalRequest,
};

const HEADER_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "hexdata",
    ParamType::Hex,
    "The header, in hexadecimal.",
)];
const PRECIOUS_PARAMS: [ParamSpec; 1] = [block_param("The block to prefer.")];
const INVALID_PARAMS: [ParamSpec; 1] = [block_param("The block to refuse.")];
const RECONSIDER_PARAMS: [ParamSpec; 1] = [block_param("The block to look at again.")];

const VERIFY_PARAMS: [ParamSpec; 2] = [
    ParamSpec::optional(
        "checklevel",
        ParamType::Number,
        "How much is checked, each level with those before it:\n- 0 reads the blocks\n- 1 checks each by itself\n- 2 reads what undoes them\n- 3 undoes the last ones\n- 4 puts them back",
    ).or_else_told("what -checklevel says"),
    ParamSpec::optional(
        "nblocks",
        ParamType::Number,
        "How many blocks, from the last one; 0 for all.",
    ).or_else_told("what -checkblocks says"),
];

const fn block_param(description: &'static str) -> ParamSpec {
    ParamSpec::required("blockhash", ParamType::Hex, description)
}

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "submitheader",
        category: Category::Mining,
        params: &HEADER_PARAMS,
        answers: &[NOTHING],
        summary: "Gives the node a header, as a peer would.\nOne that breaks a rule is refused.",
        handler: submitheader,
    },
    MethodSpec {
        name: "preciousblock",
        category: Category::Blockchain,
        params: &PRECIOUS_PARAMS,
        answers: &[NOTHING],
        summary: "Makes the node prefer a block to others with as much work, as if it had come first.\n\nThe last call wins, and a restart forgets it.",
        handler: preciousblock,
    },
    MethodSpec {
        name: "invalidateblock",
        category: Category::Hidden,
        params: &INVALID_PARAMS,
        answers: &[NOTHING],
        summary: "Makes the node refuse a block and all that follow it, whatever they hold.",
        handler: invalidateblock,
    },
    MethodSpec {
        name: "reconsiderblock",
        category: Category::Hidden,
        params: &RECONSIDER_PARAMS,
        answers: &[NOTHING],
        summary: "Takes back what invalidateblock did: the block, those before it and those after it are looked at again.",
        handler: reconsiderblock,
    },
    MethodSpec {
        name: "verifychain",
        category: Category::Blockchain,
        params: &VERIFY_PARAMS,
        answers: &[boolean("", "Whether nothing wrong was found.")],
        summary: "Verifies blockchain database.",
        handler: verifychain,
    },
];

fn submitheader(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let undecodable = || {
        RpcError::new(
            RpcErrorCode::DeserializationError,
            "Block header decode failed",
        )
    };
    let bytes = decode_hex(scope.params.string(0)?).ok_or_else(undecodable)?;
    let header =
        BlockHeader::decode(&mut ByteReader::new(&bytes)).map_err(|_error| undecodable())?;
    give(scope, ChainOrder::SubmitHeader(header))
}

fn preciousblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    give(scope, ChainOrder::Prefer(named_block(scope)?))
}

fn invalidateblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    give(scope, ChainOrder::Invalidate(named_block(scope)?))
}

fn reconsiderblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    give(scope, ChainOrder::Reconsider(named_block(scope)?))
}

fn verifychain(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let default = LastBlocksCheck::default();
    let level = match scope.params.get(0) {
        Some(_) => CheckLevel::of_number(scope.params.integer_or(0, 0)?),
        None => default.level,
    };
    let block_count = scope.params.integer_or(1, i64::from(default.block_count))?;
    let check = LastBlocksCheck {
        level,
        // Below zero as at zero: every block.
        block_count: u32::try_from(block_count).unwrap_or(0),
    };
    let holds = scope
        .context
        .requests
        .ask(|reply| LocalRequest::Question(FollowerQuestion::VerifyChain { check, reply }))
        .map_err(warmup_of)?;
    Ok(Json::Bool(holds))
}

fn named_block(scope: &CallScope<'_>) -> Result<BlockHash, RpcError> {
    let bytes = scope.params.hash(0, "blockhash")?;
    Ok(BlockHash::from_hash(Hash256::from_bytes(bytes)))
}

/// Gives `order` to the node, and waits until its chain follows it.
fn give(scope: &CallScope<'_>, order: ChainOrder) -> Result<Json, RpcError> {
    let outcome = scope
        .context
        .requests
        .ask(|reply| LocalRequest::Chain(ChainCommand { order, reply }))
        .map_err(warmup_of)?;
    outcome.map_err(refusal_error)?;
    Ok(Json::Null)
}

fn refusal_error(refusal: ChainRefusal) -> RpcError {
    let (code, message) = match refusal {
        ChainRefusal::UnknownBlock => {
            let message = "Block not found".to_owned();
            (RpcErrorCode::InvalidAddressOrKey, message)
        }
        ChainRefusal::UnknownParent { parent_hash } => {
            let parent = parent_hash.as_hash().to_display_hex();
            let message = format!("Must submit previous header ({parent}) first");
            (RpcErrorCode::VerifyError, message)
        }
        ChainRefusal::Header { reason } => (RpcErrorCode::VerifyError, reason),
        ChainRefusal::NotOnTheDisk { height } => {
            let message = format!(
                "The block at height {height} is no longer on the disk with its undo data: the chain cannot go back past it"
            );
            (RpcErrorCode::DatabaseError, message)
        }
        ChainRefusal::NotKept(reason) => {
            let message = format!("The refused blocks cannot be written: {reason}");
            (RpcErrorCode::DatabaseError, message)
        }
    };
    RpcError::new(code, &message)
}
