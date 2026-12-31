//! `generatetodescriptor` and `generateblock`: blocks mined by the node itself, for tests. The second
//! takes the transactions it is told, in the order it is told.

use bitcoin2050_block_template::AssemblerOptions;
use bitcoin2050_block_template::coinbase::{WITNESS_RESERVED_VALUE, commit_to_witnesses};
use bitcoin2050_block_template::template::TemplateContents;
use bitcoin2050_primitives::{
    Block, Hash256, Transaction, TransactionEncoding, TransactionIdentifiers, Txid, Witness, Wtxid,
};
use bitcoin2050_validation::check::{WITNESS_COMMITMENT_HEADER, witness_commitment_of};
use serde_json::Value;

use super::generate::{
    DEFAULT_MAX_TRIES, block_limits, find_nonce, mine_to_script, next_template, submit,
};
use super::{no_mempool, warmup_of};
use crate::header_rules::network_parameters_of;
use crate::hex_transaction::{TriedWritings, decode_hex_transaction};
use crate::mining::clock_now;
use crate::mining::proposal::{BlockChecks, CheckChoice, NOT_ON_TIP_REASON, ProposalVerdict};
use crate::rpc::addresses::decode_destination;
use crate::rpc::answers::{Answer, hex, list, object};
use crate::rpc::json::{Json, JsonObject, decode_hex, hex_string, reversed_hex_string};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_params;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::requests::LocalRequest;
use crate::wallet::descriptor::{ChecksumRequirement, parse};
use crate::wallet::rpc::send_what_waits_since_the_start;

const TO_DESCRIPTOR_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required("num_blocks", ParamType::Number, "How many blocks to make."),
    ParamSpec::required(
        "descriptor",
        ParamType::String,
        "The descriptor that takes the rewards.",
    ),
    ParamSpec::optional(
        "maxtries",
        ParamType::Number,
        "How many hashes to try before giving up.",
    )
    .or_value("1000000"),
];
const BLOCK_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "output",
        ParamType::String,
        "The address or the descriptor that takes the reward.",
    ),
    ParamSpec::required(
        "transactions",
        ParamType::List(shared_params::HEXES),
        "What the block holds, in this order: each by its txid when it waits in the mempool, or whole in hexadecimal.\nOne that breaks a rule, or that comes before another it needs, has the block refused.",
    ),
    ParamSpec::optional(
        "submit",
        ParamType::Bool,
        "Whether the node takes the block at once; false to have it in hexadecimal instead.",
    )
    .or_value("true"),
];

const GENERATEBLOCK_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("hash", "The block made."),
        hex(
            "hex",
            "The block, in hexadecimal, when it was not submitted.",
        )
        .if_any(),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "generatetodescriptor",
        category: Category::Hidden,
        params: &TO_DESCRIPTOR_PARAMS,
        answers: &[list("", &[hex("", "")], "")],
        summary: "Makes blocks that pay a descriptor, and gives their hashes.",
        handler: generatetodescriptor,
    },
    MethodSpec {
        name: "generateblock",
        category: Category::Hidden,
        params: &BLOCK_PARAMS,
        answers: GENERATEBLOCK_ANSWERS,
        summary: "Makes a block of the transactions given, and gives its hash.\nThe reward does not take their fees.",
        handler: generateblock,
    },
];

fn invalid_address(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

fn generatetodescriptor(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let block_count = scope.params.wide_integer_or(0, 0)?;
    let tries = scope.params.wide_integer_or(2, DEFAULT_MAX_TRIES)?;
    let script = script_of_descriptor(scope, scope.params.string(1)?)?;
    let script = script.map_err(|message| invalid_address(&message))?;
    mine_to_script(scope, &script, block_count, tries)
}

/// The script that a descriptor gives, or why it does not read as one.
fn script_of_descriptor(
    scope: &CallScope<'_>,
    text: &str,
) -> Result<Result<Vec<u8>, String>, RpcError> {
    let refused = |message: &str| RpcError::new(RpcErrorCode::InvalidParameter, message);
    let parsed = match parse(
        text,
        scope.context.chain_name(),
        ChecksumRequirement::Optional,
    ) {
        Ok(parsed) => parsed,
        Err(error) => return Ok(Err(error.message)),
    };
    let [descriptor] = parsed.descriptors.as_slice() else {
        return Err(refused("Multipath descriptor not accepted"));
    };
    if descriptor.is_range() {
        return Err(refused(
            "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?",
        ));
    }
    let underivable = || invalid_address("Cannot derive script without private keys");
    let (expanded, _cache) = descriptor
        .expand(0, Some(&parsed.keys), None)
        .map_err(|_| underivable())?;
    // `combo()` gives two scripts for an uncompressed key, and four for another: the coins go to the
    // address of the key's hash, in a witness when there is one.
    let position = match expanded.script_pubkeys.len() {
        1 => 0,
        4 => 2,
        _ => 1,
    };
    let script = expanded.script_pubkeys.into_iter().nth(position);
    script.map(Ok).ok_or_else(underivable)
}

fn generateblock(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let output = scope.params.string(0)?;
    let script = match script_of_descriptor(scope, output)? {
        Ok(script) => script,
        Err(_) => decode_destination(output, scope.context.chain_name())
            .map_err(|_| invalid_address("Error: Invalid address or descriptor"))?
            .script_pubkey(),
    };
    send_what_waits_since_the_start(scope);
    let transactions = given_transactions(scope)?;
    let is_submitted = scope.params.bool_or(2, true)?;
    let mut block = valid_block_on_the_tip(scope, &script, &transactions)?;
    let parameters = network_parameters_of(scope.context.chain_name());
    let mut tries_left = DEFAULT_MAX_TRIES;
    if !find_nonce(scope, &mut block, parameters, &mut tries_left)? {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Failed to make block.",
        ));
    }
    let block_hash = block.header.block_hash();
    let mut answer = JsonObject::new();
    answer.push(
        "hash",
        Json::String(reversed_hex_string(block_hash.as_hash().as_bytes())),
    );
    if is_submitted {
        submit(scope, &block)?;
    } else {
        let bytes = block.encode(TransactionEncoding::WithWitness);
        answer.push("hex", Json::String(hex_string(&bytes)));
    }
    Ok(Json::Object(answer))
}

/// The transactions of the call: those of the mempool that it names, and those it gives whole.
fn given_transactions(scope: &CallScope<'_>) -> Result<Vec<Transaction>, RpcError> {
    const TXID_LETTERS: usize = 64;
    let mempool = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let Some(Value::Array(given)) = scope.params.get(1) else {
        let value = scope.params.get(1).unwrap_or(&Value::Null);
        return Err(type_error(value, "array"));
    };
    let mut transactions = Vec::with_capacity(given.len());
    for value in given {
        let text = value.as_str().ok_or_else(|| type_error(value, "string"))?;
        let is_txid = text.len() == TXID_LETTERS && decode_hex(text).is_some();
        if is_txid {
            let held = text.parse::<Hash256>().ok().and_then(|hash| {
                mempool
                    .shared()
                    .read()
                    .entry(&Txid::from_hash(hash))
                    .cloned()
            });
            let held = held
                .ok_or_else(|| invalid_address(&format!("Transaction {text} not in mempool.")))?;
            transactions.push(Transaction::clone(&held.transaction));
            continue;
        }
        let decoded = decode_hex_transaction(text, TriedWritings::WithWitness);
        let (transaction, _bytes) = decoded.ok_or_else(|| {
            RpcError::new(
                RpcErrorCode::DeserializationError,
                &format!(
                    "Transaction decode failed for {text}. Make sure the tx has at least one input."
                ),
            )
        })?;
        transactions.push(transaction);
    }
    Ok(transactions)
}

/// Whether a block just made still stands on the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MadeBlock {
    Valid,
    /// Another block came between the making and the judgement: neither right nor wrong.
    TipMoved,
}

/// [`block_of`], judged; made again as long as the tip moves before it is.
fn valid_block_on_the_tip(
    scope: &CallScope<'_>,
    script: &[u8],
    transactions: &[Transaction],
) -> Result<Block, RpcError> {
    loop {
        let block = block_of(scope, script, transactions.to_vec())?;
        if check_block(scope, &block)? == MadeBlock::Valid {
            return Ok(block);
        }
    }
}

/// The block after the tip with `transactions` alone, its reward, without their fees, to `script`.
fn block_of(
    scope: &CallScope<'_>,
    script: &[u8],
    transactions: Vec<Transaction>,
) -> Result<Block, RpcError> {
    let empty = AssemblerOptions {
        contents: TemplateContents::CoinbaseOnly,
        ..block_limits(scope)
    };
    let template = next_template(scope, empty)?;
    let mut coinbase = template.coinbase.clone();
    let takes_witnesses = coinbase
        .inputs
        .first()
        .is_some_and(|input| input.witness.items().next().is_some());
    coinbase
        .outputs
        .retain(|output| !output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER));
    if let Some(reward) = coinbase.outputs.first_mut() {
        reward.script_pubkey = script.into();
    }
    // The coinbase counts as zero in what it commits to.
    let mut identifiers = vec![TransactionIdentifiers {
        txid: Txid::default(),
        wtxid: Wtxid::default(),
    }];
    identifiers.extend(transactions.iter().map(Transaction::identifiers));
    let commitment = witness_commitment_of(&identifiers, &WITNESS_RESERVED_VALUE);
    let mut commitment_script = WITNESS_COMMITMENT_HEADER.to_vec();
    commitment_script.extend_from_slice(commitment.as_bytes());
    commit_to_witnesses(&mut coinbase, commitment_script);
    if let (false, Some(input)) = (takes_witnesses, coinbase.inputs.first_mut()) {
        // Before the height from which the chain allows witnesses, the coinbase commits to them and has none.
        input.witness = Witness::default();
    }
    let mut block = Block {
        header: template.header,
        transactions: vec![coinbase],
    };
    block.transactions.extend(transactions);
    block.header.merkle_root = block.compute_merkle_root().root();
    Ok(block)
}

/// Judges `block` on the tip, but for its proof of work, which comes after.
fn check_block(scope: &CallScope<'_>, block: &Block) -> Result<MadeBlock, RpcError> {
    let checks = BlockChecks {
        proof_of_work: CheckChoice::Skipped,
        merkle_root: CheckChoice::Skipped,
    };
    let judged = scope
        .context
        .requests
        .judge_block(scope.context.mining.as_deref(), |reply| {
            LocalRequest::IpcBlockCheck {
                block: block.clone(),
                checks,
                now: clock_now(),
                reply,
            }
        })
        .map_err(warmup_of)?;
    let reason = match judged.verdict {
        ProposalVerdict::Valid => return Ok(MadeBlock::Valid),
        ProposalVerdict::Rejected { reason } | ProposalVerdict::NotJudged { reason }
            if reason == NOT_ON_TIP_REASON =>
        {
            return Ok(MadeBlock::TipMoved);
        }
        ProposalVerdict::Rejected { reason } | ProposalVerdict::NotJudged { reason } => reason,
        ProposalVerdict::Duplicate => "duplicate".to_owned(),
        ProposalVerdict::DuplicateInvalid => "duplicate-invalid".to_owned(),
        ProposalVerdict::DuplicateInconclusive => "duplicate-inconclusive".to_owned(),
    };
    let detail = if judged.debug.is_empty() {
        String::new()
    } else {
        format!(", {}", judged.debug)
    };
    Err(RpcError::new(
        RpcErrorCode::VerifyError,
        &format!("TestBlockValidity failed: {reason}{detail}"),
    ))
}
