//! `generatetoaddress`: blocks mined by the node itself, one nonce after another. Made for regtest,
//! where a block takes two tries.

use std::sync::Arc;

use bitcoin2050_block_template::{AssemblerOptions, BlockTemplate};
use bitcoin2050_consensus::{NetworkParameters, check_proof_of_work};
use bitcoin2050_primitives::{Block, BlockHash, Transaction, TransactionEncoding};

use super::{shutting_down, warmup_of};
use crate::header_rules::network_parameters_of;
use crate::mining::{MiningService, clock_now};
use crate::rpc::addresses::decode_destination;
use crate::rpc::answers::{hex, list};
use crate::rpc::json::{Json, reversed_hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::{LocalRequest, SubmitVerdict};
use crate::wallet::rpc::send_what_waits_since_the_start;

/// The nonces tried when the call does not say.
pub(super) const DEFAULT_MAX_TRIES: i64 = 1_000_000;
/// How many nonces are tried between two looks at whether the node stops.
const NONCES_BETWEEN_LOOKS: u32 = 4_096;

const GENERATE_TO_ADDRESS_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("nblocks", ParamType::Number, "How many blocks to make."),
    ParamSpec::required(
        "address",
        ParamType::String,
        "The address that takes the rewards.",
    ),
    ParamSpec::optional(
        "maxtries",
        ParamType::Number,
        "How many hashes to try before giving up.",
    )
    .or_value("1000000"),
];

/// `generatetoaddress`.
pub const GENERATE_TO_ADDRESS: MethodSpec = MethodSpec {
    name: "generatetoaddress",
    category: Category::Hidden,
    params: &GENERATE_TO_ADDRESS_PARAMS,
    answers: &[list("", &[hex("", "")], "")],
    summary: "Makes blocks that pay an address, and gives their hashes.",
    handler: generatetoaddress,
};

fn generatetoaddress(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let block_count = scope.params.wide_integer_or(0, 0)?;
    let tries = scope.params.wide_integer_or(2, DEFAULT_MAX_TRIES)?;
    let chain_name = scope.context.chain_name();
    let destination = decode_destination(scope.params.string(1)?, chain_name)
        .map_err(|_| RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Error: Invalid address"))?;
    mine_to_script(scope, &destination.script_pubkey(), block_count, tries)
}

/// Mines `block_count` blocks that pay `script`, trying `tries` nonces in all; the hashes of those
/// mined.
/// The limits of the blocks this node makes.
pub(super) fn block_limits(scope: &CallScope<'_>) -> AssemblerOptions {
    let mining = scope.context.mining.as_deref();
    mining.map_or(AssemblerOptions::DEFAULT, MiningService::limits)
}

pub(super) fn mine_to_script(
    scope: &CallScope<'_>,
    script: &[u8],
    block_count: i64,
    tries: i64,
) -> Result<Json, RpcError> {
    send_what_waits_since_the_start(scope);
    let parameters = network_parameters_of(scope.context.chain_name());
    let mut tries_left = tries;
    let mut block_hashes = Vec::new();
    while i64::try_from(block_hashes.len()).unwrap_or(i64::MAX) < block_count && tries_left > 0 {
        let mut block = block_paying(&next_template(scope, block_limits(scope))?, script);
        if !find_nonce(scope, &mut block, parameters, &mut tries_left)? {
            continue;
        }
        let block_hash = submit(scope, &block)?;
        block_hashes.push(Json::String(reversed_hex_string(
            block_hash.as_hash().as_bytes(),
        )));
    }
    Ok(Json::Array(block_hashes))
}

pub(super) fn next_template(
    scope: &CallScope<'_>,
    options: AssemblerOptions,
) -> Result<BlockTemplate, RpcError> {
    let now = clock_now();
    scope
        .context
        .requests
        .ask(|reply| LocalRequest::IpcBlockTemplate {
            now,
            options,
            reply,
        })
        .map_err(warmup_of)?
        .map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))
}

/// The block of `template`, its reward to `script`.
fn block_paying(template: &BlockTemplate, script: &[u8]) -> Block {
    let mut coinbase = template.coinbase.clone();
    if let Some(reward) = coinbase.outputs.first_mut() {
        reward.script_pubkey = script.into();
    }
    let mut transactions = vec![coinbase];
    for entry in &template.transactions {
        transactions.push(Transaction::clone(Arc::as_ref(&entry.transaction)));
    }
    let mut block = Block {
        header: template.header,
        transactions,
    };
    block.header.merkle_root = block.compute_merkle_root().root();
    block
}

/// Tries the nonces of `block` from the first one on; whether one met the target before the tries or
/// the nonces ran out.
pub(super) fn find_nonce(
    scope: &CallScope<'_>,
    block: &mut Block,
    parameters: &NetworkParameters,
    tries_left: &mut i64,
) -> Result<bool, RpcError> {
    for nonce in 0..u32::MAX {
        if *tries_left == 0 {
            return Ok(false);
        }
        if nonce % NONCES_BETWEEN_LOOKS == 0 && scope.context.chain.is_shutting_down() {
            return Err(shutting_down());
        }
        block.header.nonce = nonce;
        if check_proof_of_work(&block.header, parameters).is_ok() {
            return Ok(true);
        }
        *tries_left = tries_left.saturating_sub(1);
    }
    Ok(false)
}

pub(super) fn submit(scope: &CallScope<'_>, block: &Block) -> Result<BlockHash, RpcError> {
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let verdict = scope.context.requests.submit_block(block_bytes);
    match verdict.map_err(warmup_of)? {
        // Of two calls at once, the second finds the very block of the first, or another beside it: both are good.
        SubmitVerdict::Accepted
        | SubmitVerdict::GoodBesideTheChain
        | SubmitVerdict::Duplicate
        | SubmitVerdict::Inconclusive => Ok(block.header.block_hash()),
        refused => Err(RpcError::new(
            RpcErrorCode::InternalError,
            &format!("ProcessNewBlock, block not accepted: {refused}"),
        )),
    }
}
