//! What a transaction of the mempool hangs on: its ancestors, its descendants, its cluster, and who
//! spends an output.

use bitcoin2050_primitives::{BlockHash, Hash256, OutPoint, TransactionEncoding, Txid};
use serde_json::{Map, Value};

use super::mempool::{EntryMembers, display_txid, entry_json, not_in_mempool, sort_by_identifier};
use super::no_mempool;
use crate::mempool::MiningChunk;
use crate::mempool::picture::Member;
use crate::rpc::answers::{Answer, hex, list, map, number, object};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::params::{ParamSpec, ParamType, int_of, parse_hash, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::shared_answers::{CLUSTER, MEMPOOL_ENTRY};
use crate::rpc::shared_params;
use crate::rpc::strict_object::{Nulls, check_members, json_of};
use crate::rpc::table::{CallScope, Category, MethodSpec};

const RELATIVES_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "txid",
        ParamType::Hex,
        "A transaction that waits in the mempool.",
    ),
    ParamSpec::optional(
        "verbose",
        ParamType::Bool,
        "true to have what is known of each, false for the identifiers alone.",
    )
    .or_value("false"),
];
const GETMEMPOOLCLUSTER_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "txid",
    ParamType::Hex,
    "A transaction of the group.",
)];
const MEMPOOL_ONLY_KEY: &str = "mempool_only";
const RETURN_SPENDING_TX_KEY: &str = "return_spending_tx";
const GETTXSPENDINGPREVOUT_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required(
        "outputs",
        ParamType::List(shared_params::OUTPOINTS),
        "The outputs to look for, each with its txid and its vout.",
    ),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[
            ParamSpec::optional(
                MEMPOOL_ONLY_KEY,
                ParamType::Bool,
                "Look among the payments that wait only, even when the node keeps -txospenderindex.",
            ).or_else_told("true without -txospenderindex, false with it"),
            ParamSpec::optional(
                RETURN_SPENDING_TX_KEY,
                ParamType::Bool,
                "Give the whole spending transaction too.",
            ).or_value("false"),
        ]),
        "mempool_only, true unless the node keeps -txospenderindex, and return_spending_tx",
    ),
];

const GETMEMPOOLANCESTORS_ANSWERS: &[Answer] = &[
    list("", &[hex("", "")], "").when("verbose is false"),
    map("", &object("", &[&MEMPOOL_ENTRY], ""), "").when("verbose is true"),
];

const GETTXSPENDINGPREVOUT_ANSWERS: &[Answer] = &[list(
    "",
    &[object(
        "",
        &[&[
            hex("txid", "The identifier of the transaction."),
            number("vout", "The place of the output in it."),
            hex("spendingtxid", "The transaction that spends it, if any.").if_any(),
            hex(
                "spendingtx",
                "The whole transaction that spends it, when asked for.",
            )
            .if_any(),
            hex("blockhash", "The block.").if_any(),
        ]],
        "",
    )],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getmempoolancestors",
        category: Category::Blockchain,
        params: &RELATIVES_PARAMS,
        answers: GETMEMPOOLANCESTORS_ANSWERS,
        summary: "Gives all that a transaction of the mempool needs, one after the other.",
        handler: getmempoolancestors,
    },
    MethodSpec {
        name: "getmempooldescendants",
        category: Category::Blockchain,
        params: &RELATIVES_PARAMS,
        answers: GETMEMPOOLANCESTORS_ANSWERS,
        summary: "Gives all that need a transaction of the mempool, one after the other.",
        handler: getmempooldescendants,
    },
    MethodSpec {
        name: "getmempoolcluster",
        category: Category::Blockchain,
        params: &GETMEMPOOLCLUSTER_PARAMS,
        answers: &[object("", &[&CLUSTER], "")],
        summary: "Tells of the transactions of the mempool that depend on one another.",
        handler: getmempoolcluster,
    },
    MethodSpec {
        name: "gettxspendingprevout",
        category: Category::Blockchain,
        params: &GETTXSPENDINGPREVOUT_PARAMS,
        answers: GETTXSPENDINGPREVOUT_ANSWERS,
        summary: "Finds which transactions spend some outputs, among those that wait, and in the chain with -txospenderindex.",
        handler: gettxspendingprevout,
    },
];

fn getmempoolancestors(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    relatives(scope, |named| named.with_ancestors())
}

fn getmempooldescendants(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    relatives(scope, |named| named.with_descendants())
}

/// The transactions that `with_relatives_of` finds with the one named, which is left out, by their
/// identifiers' bytes: their identifiers, or each with what the mempool knows of it.
fn relatives(
    scope: &CallScope<'_>,
    with_relatives_of: for<'picture> fn(Member<'picture>) -> Vec<Member<'picture>>,
) -> Result<Json, RpcError> {
    let is_verbose = scope.params.bool_or(1, false)?;
    let txid = named_txid(scope)?;
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let picture = client.shared().picture_of_cluster(&txid).with_relatives();
    let named = picture.member(&txid).ok_or_else(not_in_mempool)?;
    let mut found = with_relatives_of(named);
    found.retain(|member| *member.txid() != txid);
    sort_by_identifier(&mut found);
    if !is_verbose {
        let txids = found.iter().map(|member| display_txid(member.txid()));
        return Ok(Json::Array(txids.collect()));
    }
    let members = EntryMembers::asked_of(scope);
    let mut object = JsonObject::new();
    for relative in found {
        let name = relative.txid().as_hash().to_display_hex();
        object.push(&name, entry_json(relative, members));
    }
    Ok(Json::Object(object))
}

fn named_txid(scope: &CallScope<'_>) -> Result<Txid, RpcError> {
    let hash_bytes = scope.params.hash(0, "txid")?;
    Ok(Txid::from_hash(Hash256::from_bytes(hash_bytes)))
}

fn getmempoolcluster(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let txid = named_txid(scope)?;
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let chunks = client.shared().read().cluster_chunks(&txid);
    if chunks.is_empty() {
        return Err(not_in_mempool());
    }
    let mut cluster_weight_units: i64 = 0;
    let mut transaction_count: u64 = 0;
    let mut shown = Vec::with_capacity(chunks.len());
    for chunk in &chunks {
        cluster_weight_units = cluster_weight_units.saturating_add(chunk.adjusted_weight_units);
        let chunk_count = u64::try_from(chunk.entries.len()).unwrap_or(u64::MAX);
        transaction_count = transaction_count.saturating_add(chunk_count);
        shown.push(chunk_json(chunk));
    }
    let mut object = JsonObject::new();
    object.push("clusterweight", Json::signed(cluster_weight_units));
    object.push("txcount", Json::unsigned(transaction_count));
    object.push("chunks", Json::Array(shown));
    Ok(Json::Object(object))
}

fn chunk_json(chunk: &MiningChunk) -> Json {
    let mut object = JsonObject::new();
    object.push("chunkfee", Json::amount(chunk.fee_sats));
    object.push("chunkweight", Json::signed(chunk.adjusted_weight_units));
    let txids = chunk
        .entries
        .iter()
        .map(|entry| display_txid(&entry.txid))
        .collect();
    object.push("txs", Json::Array(txids));
    Json::Object(object)
}

/// What `gettxspendingprevout`'s caller asks beside the outputs.
#[derive(Debug, Clone, Copy)]
struct SpenderOptions {
    is_mempool_only: bool,
    shows_transaction: bool,
}

fn spender_options(scope: &CallScope<'_>) -> Result<SpenderOptions, RpcError> {
    let nothing_asked = Map::new();
    let options = match scope.params.get(1) {
        Some(Value::Object(options)) => options,
        Some(_) | None => &nothing_asked,
    };
    let known = [(MEMPOOL_ONLY_KEY, "bool"), (RETURN_SPENDING_TX_KEY, "bool")];
    check_members(options, &known, Nulls::Allowed)?;
    let flag_or = |key: &str, default: bool| match options.get(key) {
        None => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(other) => Err(type_error(other, "bool")),
    };
    Ok(SpenderOptions {
        is_mempool_only: flag_or(MEMPOOL_ONLY_KEY, scope.context.spender_index.is_none())?,
        shows_transaction: flag_or(RETURN_SPENDING_TX_KEY, false)?,
    })
}

fn gettxspendingprevout(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let Some(Value::Array(outputs)) = scope.params.get(0) else {
        return Err(type_error(&Value::Null, "array"));
    };
    if outputs.is_empty() {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, outputs are missing",
        ));
    }
    let options = spender_options(scope)?;
    let mut asked = Vec::with_capacity(outputs.len());
    for output in outputs {
        asked.push((output, outpoint_of(output)?));
    }
    let in_the_mempool = spenders_in_the_mempool(scope, &asked)?;
    let mut answers = Vec::with_capacity(asked.len());
    for ((output, outpoint), waiting) in asked.iter().zip(in_the_mempool) {
        let spender = match waiting {
            None if !options.is_mempool_only => spender_in_a_block(scope, outpoint)?,
            waiting => waiting,
        };
        answers.push(spent_output_json(output, spender.as_ref(), options));
    }
    Ok(Json::Array(answers))
}

/// A transaction that spends an output.
struct Spender {
    txid: Txid,
    raw_bytes: Vec<u8>,
    /// Its block, once it is in one.
    block_hash: Option<BlockHash>,
}

/// Who spends each of the outputs `asked` in the mempool, in one state of it.
fn spenders_in_the_mempool(
    scope: &CallScope<'_>,
    asked: &[(&Value, OutPoint)],
) -> Result<Vec<Option<Spender>>, RpcError> {
    let client = scope.context.mempool.as_ref().ok_or_else(no_mempool)?;
    let mempool = client.shared().read();
    let spender_of = |outpoint: &OutPoint| {
        let entry = mempool.entry(&mempool.spender_of(outpoint)?)?;
        Some(Spender {
            txid: entry.txid,
            raw_bytes: entry.raw_bytes.to_vec(),
            block_hash: None,
        })
    };
    Ok(asked
        .iter()
        .map(|(_, outpoint)| spender_of(outpoint))
        .collect())
}

/// Who spends `outpoint` in a block, as the index of the spenders says.
///
/// # Errors
///
/// [`RpcError`]: the node keeps no such index, or it does not have the whole chain yet, or it does not read.
fn spender_in_a_block(
    scope: &CallScope<'_>,
    outpoint: &OutPoint,
) -> Result<Option<Spender>, RpcError> {
    let chain = &scope.context.chain;
    let index = scope.context.spender_index.as_deref();
    let Some(index) = index.filter(|index| index.has_the_whole_of(chain)) else {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Mempool lacks a relevant spend, and txospenderindex is unavailable.",
        ));
    };
    let found = index
        .find_spender(outpoint, chain)
        .map_err(|error| RpcError::new(RpcErrorCode::MiscError, &error.to_string()))?;
    Ok(found.map(|found| Spender {
        txid: found.transaction.txid(),
        raw_bytes: found.transaction.encode(TransactionEncoding::WithWitness),
        block_hash: Some(found.entry.block_hash),
    }))
}

/// The output `{"txid": …, "vout": …}` names.
fn outpoint_of(output: &Value) -> Result<OutPoint, RpcError> {
    let Value::Object(members) = output else {
        return Err(type_error(output, "object"));
    };
    let known = [("txid", "string"), ("vout", "number")];
    check_members(members, &known, Nulls::Refused)?;
    let txid_text = members
        .get("txid")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let txid_bytes = parse_hash(txid_text, "txid")?;
    let output_index = int_of(members.get("vout").unwrap_or(&Value::Null))?;
    let output_index = u32::try_from(output_index).map_err(|_negative| {
        RpcError::new(
            RpcErrorCode::InvalidParameter,
            "Invalid parameter, vout cannot be negative",
        )
    })?;
    Ok(OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
        output_index,
    })
}

/// `output` as the caller wrote it, then the transaction that spends it, if any.
fn spent_output_json(output: &Value, spender: Option<&Spender>, options: SpenderOptions) -> Json {
    let mut object = JsonObject::new();
    if let Value::Object(members) = output {
        for (name, value) in members {
            object.push(name, json_of(value));
        }
    }
    if let Some(spender) = spender {
        object.push("spendingtxid", display_txid(&spender.txid));
        if options.shows_transaction {
            object.push("spendingtx", Json::String(hex_string(&spender.raw_bytes)));
        }
        if let Some(block_hash) = &spender.block_hash {
            object.push("blockhash", Json::String(block_hash.to_string()));
        }
    }
    Json::Object(object)
}
