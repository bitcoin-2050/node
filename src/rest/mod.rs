//! The REST interface: no authentication, the format named by the path's extension (`.bin`, `.hex`,
//! `.json`), the paths, limits, error texts (`RESTERR`: `text/plain`, the message and CRLF) and
//! cache headers.

use bitcoin2050_primitives::{
    Block, BlockHash, Hash256, OutPoint, TransactionEncoding, Txid, write_compact_size,
};
use serde_json::{Value, json};

mod block_data;
mod filters;

use crate::mempool::Mempool;
use crate::old_blocks::bring_back;
use crate::rpc::coin_lookups::confirmed_coins_at_tip;
use crate::rpc::context::RpcContext;
use crate::rpc::http::{HttpReply, HttpRequest, HttpStatus, url_decode};
use crate::rpc::json::{Json, JsonObject, decode_hex, hex_string};
use crate::rpc::methods::address_lookups::find_by_address_index;
use crate::rpc::methods::require_tip;
use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError, RpcErrorCode};
use crate::rpc::table::MethodTable;
use crate::rpc::transaction_json::{
    BlockTransactions, TransactionDetail, block_json, header_json, push_transaction_hex,
    script_pubkey_json, spent_coins_by_transaction, transaction_json,
};
use crate::services::chain_view::{ChainEntry, ChainPlace};
use crate::services::requests::{AtTip, CoinRecord};
use crate::whole_number::read_whole_number;

/// The outpoints one request may ask about.
const MAX_GETUTXOS_OUTPOINTS: usize = 15;
/// How many times the coins are looked for again when a block connects before the mempool is read.
const MOST_READINGS: usize = 5;
/// The headers one request may ask for.
const MAX_REST_HEADERS_RESULTS: usize = 2_000;
/// The headers given when `count` is absent.
const DEFAULT_HEADER_COUNT: &str = "5";
const CACHE_IMMUTABLE: &str = "public, immutable, max-age=86400";
const CACHE_NO_STORE: &str = "no-store";
/// The height the node gives a coin created in the mempool.
const MEMPOOL_HEIGHT: u32 = 0x7fff_ffff;
/// Bytes of a serialized outpoint: txid and index.
const OUTPOINT_BYTES: usize = 36;
/// The formats.
const AVAILABLE_FORMATS: &str = ".bin, .hex, .json";
/// Hexadecimal digits of a displayed hash.
const HASH_HEX_DIGITS: usize = 64;

/// A handler of one REST path, given what follows the path's prefix.
type RestHandler = fn(&RpcContext, &HttpRequest, &str) -> HttpReply;

/// The paths, matched in this order; `/rest/` alone catches the others.
const REST_ROUTES: [(&str, RestHandler); 15] = [
    ("/rest/tx/", rest_transaction),
    ("/rest/block/notxdetails/", rest_block_without_details),
    ("/rest/block/", rest_block_with_details),
    ("/rest/blockpart/", block_data::rest_block_part),
    ("/rest/spenttxouts/", block_data::rest_spent_outputs),
    ("/rest/chaininfo", rest_chain_info),
    ("/rest/mempool/", rest_mempool),
    ("/rest/headers/", rest_headers),
    ("/rest/getutxos", rest_utxos),
    ("/rest/deploymentinfo/", block_data::rest_deployment_info),
    ("/rest/deploymentinfo", block_data::rest_deployment_info),
    ("/rest/blockhashbyheight/", rest_block_hash_by_height),
    ("/rest/blockfilterheaders/", filters::rest_filter_headers),
    ("/rest/blockfilter/", filters::rest_block_filter),
    ("/rest/", rest_not_served),
];

/// The format a path asks for (`RESTResponseFormat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    Undefined,
    Binary,
    Hex,
    Json,
}

/// The path without its query and extension, and the format.
pub(crate) fn parse_format(uri_part: &str) -> (String, Format) {
    let without_query = match uri_part.rfind('?') {
        Some(position) => uri_part.get(..position).unwrap_or(uri_part),
        None => uri_part,
    };
    let Some(point) = without_query.rfind('.') else {
        return (without_query.to_owned(), Format::Undefined);
    };
    let suffix = without_query
        .get(point.saturating_add(1)..)
        .unwrap_or_default();
    let format = match suffix {
        "bin" => Format::Binary,
        "hex" => Format::Hex,
        "json" => Format::Json,
        _ => return (without_query.to_owned(), Format::Undefined),
    };
    (
        without_query.get(..point).unwrap_or_default().to_owned(),
        format,
    )
}

/// The decoded value of `key` in the query.
pub(crate) fn query_parameter(target: &str, key: &str) -> Option<String> {
    let start = target.find('?')?;
    let end = target.find('#').unwrap_or(target.len());
    let query = target.get(start.saturating_add(1)..end)?;
    for parameter in query.split('&') {
        let (name, value) = parameter.split_once('=').unwrap_or((parameter, ""));
        if url_decode(name) == key {
            return Some(url_decode(value));
        }
    }
    None
}

/// `RESTERR`: the message and CRLF, as plain text, not to be stored.
fn rest_error(status: HttpStatus, message: &str) -> HttpReply {
    HttpReply::new(status, format!("{message}\r\n").into_bytes())
        .with_header("Cache-Control", CACHE_NO_STORE)
        .with_header("Content-Type", "text/plain")
}

/// The node cannot answer yet, or any more: `reason` says why.
fn unavailable(reason: &str) -> HttpReply {
    rest_error(
        HttpStatus::ServiceUnavailable,
        &format!("Service temporarily unavailable: {reason}"),
    )
}

fn format_not_found() -> HttpReply {
    rest_error(
        HttpStatus::NotFound,
        &format!("output format not found (available: {AVAILABLE_FORMATS})"),
    )
}

/// A successful reply with its content type and cache policy.
fn rest_reply(body: Vec<u8>, content_type: &str, cache: &str) -> HttpReply {
    HttpReply::new(HttpStatus::Success, body)
        .with_header("Cache-Control", cache)
        .with_header("Content-Type", content_type)
}

/// The same bytes in the format asked: raw, hex with a line feed, or JSON with one.
fn in_format(
    format: Format,
    bytes: Vec<u8>,
    json: impl FnOnce() -> Json,
    cache: &str,
) -> HttpReply {
    match format {
        Format::Binary => rest_reply(bytes, "application/octet-stream", cache),
        Format::Hex => rest_reply(
            format!("{}\n", hex_string(&bytes)).into_bytes(),
            "text/plain",
            cache,
        ),
        Format::Json => rest_reply(
            format!("{}\n", json().to_compact_string()).into_bytes(),
            "application/json",
            CACHE_NO_STORE,
        ),
        Format::Undefined => format_not_found(),
    }
}

/// Answers a `/rest/` request.
#[must_use]
pub fn answer(context: &RpcContext, request: &HttpRequest) -> HttpReply {
    if let Some(status) = context.warmup_status() {
        return unavailable(&status);
    }
    let target = request.target.as_str();
    for (prefix, handler) in REST_ROUTES {
        if let Some(uri_part) = target.strip_prefix(prefix) {
            return handler(context, request, uri_part);
        }
    }
    rest_error(HttpStatus::NotFound, "")
}

fn rest_not_served(_context: &RpcContext, _request: &HttpRequest, _uri_part: &str) -> HttpReply {
    HttpReply::no_store_error(HttpStatus::NotFound, "")
}

fn display_hash_of(text: &str) -> Option<[u8; 32]> {
    if text.len() != HASH_HEX_DIGITS {
        return None;
    }
    let mut bytes: [u8; 32] = decode_hex(text)?.try_into().ok()?;
    bytes.reverse();
    Some(bytes)
}

fn rest_transaction(context: &RpcContext, _request: &HttpRequest, uri_part: &str) -> HttpReply {
    let (hash_text, format) = parse_format(uri_part);
    let Some(bytes) = display_hash_of(&hash_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        );
    };
    let txid = Txid::from_hash(Hash256::from_bytes(bytes));
    let (transaction, block_hash) = match transaction_for_rest(context, &txid) {
        Ok(Some(found)) => found,
        Ok(None) => return rest_error(HttpStatus::NotFound, &format!("{hash_text} not found")),
        Err(reason) => return rest_error(HttpStatus::InternalServerError, &reason),
    };
    let encoded = transaction.encode(TransactionEncoding::WithWitness);
    in_format(
        format,
        encoded,
        || {
            let mut object = transaction_json(
                &transaction,
                None,
                TransactionDetail::Details,
                context.chain_name(),
            );
            // The block is named before the hex, when the index found it.
            if let Some(block_hash) = block_hash {
                object.push(
                    "blockhash",
                    Json::String(block_hash.as_hash().to_display_hex()),
                );
            }
            push_transaction_hex(&mut object, &transaction);
            Json::Object(object)
        },
        CACHE_NO_STORE,
    )
}

/// A transaction, and its block's hash when confirmed.
type TransactionForRest = (bitcoin2050_primitives::Transaction, Option<BlockHash>);

/// Finds a transaction: the mempool, then the transaction index when kept, or the address index; the
/// block's hash when confirmed.
///
/// # Errors
///
/// Why the index that places the transactions cannot be read, or what the disk changed in it: this is not a transaction
/// that was not found.
fn transaction_for_rest(
    context: &RpcContext,
    txid: &Txid,
) -> Result<Option<TransactionForRest>, String> {
    let index = context.transaction_index.as_deref();
    if let (Some(index), Some(tip)) = (index, context.chain.tip()) {
        // The node waits, then looks whatever the answer: the wait only lets the index catch up.
        let _is_synced = index.wait_until_synced_to(&tip);
    }
    let in_mempool = context.mempool.as_ref().and_then(|client| {
        client
            .shared()
            .read()
            .entry(txid)
            .map(|entry| bitcoin2050_primitives::Transaction::clone(&entry.transaction))
    });
    if let Some(transaction) = in_mempool {
        return Ok(Some((transaction, None)));
    }
    let Some(index) = index else {
        let found = find_by_address_index(context, txid).map_err(|error| error.message)?;
        return Ok(found.map(|found| (found.transaction, Some(found.entry.block_hash))));
    };
    let found = index
        .find(txid, &context.chain)
        .map_err(|error| error.to_string())?;
    Ok(found.map(|indexed| (indexed.transaction, Some(indexed.entry.block_hash))))
}

fn rest_block_with_details(
    context: &RpcContext,
    request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    rest_block(
        context,
        request,
        uri_part,
        BlockTransactions::Whole(TransactionDetail::DetailsAndPrevout),
    )
}

fn rest_block_without_details(
    context: &RpcContext,
    request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    rest_block(context, request, uri_part, BlockTransactions::Txids)
}

fn rest_block(
    context: &RpcContext,
    _request: &HttpRequest,
    uri_part: &str,
    shown: BlockTransactions,
) -> HttpReply {
    let (hash_text, format) = parse_format(uri_part);
    let Some(bytes) = display_hash_of(&hash_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        );
    };
    let Some(entry) = context
        .chain
        .entry_of(&BlockHash::from_hash(Hash256::from_bytes(bytes)))
    else {
        return rest_error(HttpStatus::NotFound, &format!("{hash_text} not found"));
    };
    bring_back_or_tell(context, &entry);
    if context.chain.is_block_pruned(&entry) {
        return rest_error(
            HttpStatus::NotFound,
            &format!("{hash_text} not available (pruned data)"),
        );
    }
    if !context.chain.holds_block(&entry) {
        return rest_error(
            HttpStatus::NotFound,
            &format!("{hash_text} not available (not fully downloaded)"),
        );
    }
    let Ok(block_bytes) = context.chain.read_block(&entry) else {
        return rest_error(
            HttpStatus::InternalServerError,
            &format!("I/O error reading {hash_text}"),
        );
    };
    match format {
        Format::Binary | Format::Hex => {
            in_format(format, block_bytes, || Json::Null, CACHE_IMMUTABLE)
        }
        Format::Json => match block_json_of(context, &entry, &block_bytes, shown) {
            Some(json) => rest_reply(
                format!("{}\n", json.to_compact_string()).into_bytes(),
                "application/json",
                CACHE_NO_STORE,
            ),
            None => rest_error(
                HttpStatus::InternalServerError,
                &format!("I/O error reading {hash_text}"),
            ),
        },
        Format::Undefined => format_not_found(),
    }
}

/// Brings the block of `entry` back from a peer when the node deleted it and may ask for it. The
/// answer is the one of a pruned block when no peer gives it, and the log says why.
fn bring_back_or_tell(context: &RpcContext, entry: &ChainEntry) {
    let brought_back = bring_back(
        &context.chain,
        &context.requests,
        &context.old_block_asking,
        entry,
    );
    if let Err(refusal) = brought_back {
        crate::log_info!("old block {} not brought back: {refusal}", entry.block_hash);
    }
}

fn block_json_of(
    context: &RpcContext,
    entry: &ChainEntry,
    block_bytes: &[u8],
    shown: BlockTransactions,
) -> Option<Json> {
    let block = Block::decode_exact(block_bytes).ok()?;
    let spent = match (shown, context.chain.holds_undo(entry)) {
        (BlockTransactions::Whole(_), true) => {
            let undo = context.chain.read_undo(entry).ok()?;
            spent_coins_by_transaction(&block, &undo.spent_coins)
        }
        (BlockTransactions::Whole(_) | BlockTransactions::Txids, _) => None,
    };
    Some(Json::Object(block_json(
        entry,
        &block,
        &context.chain,
        shown,
        spent.as_deref(),
    )))
}

/// Runs one RPC method for the REST paths that answer as it does.
fn method_json(context: &RpcContext, method: &str, params: Value) -> Option<Json> {
    let call = RpcCall {
        call_id: None,
        method: method.to_owned(),
        params,
        version: JsonRpcVersion::Legacy,
    };
    MethodTable::standard().execute(context, &call).ok()
}

fn rest_chain_info(context: &RpcContext, _request: &HttpRequest, uri_part: &str) -> HttpReply {
    let (_path, format) = parse_format(uri_part);
    if format != Format::Json {
        return rest_error(
            HttpStatus::NotFound,
            "output format not found (available: json)",
        );
    }
    let Some(info) = method_json(context, "getblockchaininfo", json!([])) else {
        return rest_error(HttpStatus::InternalServerError, "getblockchaininfo failed");
    };
    rest_reply(
        format!("{}\n", info.to_compact_string()).into_bytes(),
        "application/json",
        CACHE_NO_STORE,
    )
}

fn rest_mempool(context: &RpcContext, request: &HttpRequest, uri_part: &str) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    if path != "contents" && path != "info" {
        return rest_error(
            HttpStatus::BadRequest,
            "Invalid URI format. Expected /rest/mempool/<info|contents>.json",
        );
    }
    if context.mempool.is_none() {
        return rest_error(
            HttpStatus::NotFound,
            "Mempool disabled or instance not found",
        );
    }
    if format != Format::Json {
        return rest_error(
            HttpStatus::NotFound,
            "output format not found (available: json)",
        );
    }
    let answer = if path == "info" {
        method_json(context, "getmempoolinfo", json!([]))
    } else {
        match mempool_contents_params(&request.target) {
            Ok(params) => method_json(context, "getrawmempool", params),
            Err(reply) => return reply,
        }
    };
    let Some(answer) = answer else {
        return rest_error(HttpStatus::InternalServerError, "mempool unavailable");
    };
    rest_reply(
        format!("{}\n", answer.to_compact_string()).into_bytes(),
        "application/json",
        CACHE_NO_STORE,
    )
}

/// The `verbose` and `mempool_sequence` query parameters, checked.
fn mempool_contents_params(target: &str) -> Result<Value, HttpReply> {
    let verbose = query_parameter(target, "verbose").unwrap_or_else(|| "true".to_owned());
    if verbose != "true" && verbose != "false" {
        return Err(rest_error(
            HttpStatus::BadRequest,
            "The \"verbose\" query parameter must be either \"true\" or \"false\".",
        ));
    }
    let sequence =
        query_parameter(target, "mempool_sequence").unwrap_or_else(|| "false".to_owned());
    if sequence != "true" && sequence != "false" {
        return Err(rest_error(
            HttpStatus::BadRequest,
            "The \"mempool_sequence\" query parameter must be either \"true\" or \"false\".",
        ));
    }
    let is_verbose = verbose == "true";
    let includes_sequence = sequence == "true";
    if is_verbose && includes_sequence {
        return Err(rest_error(
            HttpStatus::BadRequest,
            "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
        ));
    }
    Ok(json!([is_verbose, includes_sequence]))
}

fn rest_headers(context: &RpcContext, request: &HttpRequest, uri_part: &str) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    let parts: Vec<&str> = path.split('/').collect();
    let (count_text, hash_text) = match parts.as_slice() {
        [count, hash] => ((*count).to_owned(), (*hash).to_owned()),
        [hash] => (
            query_parameter(&request.target, "count")
                .unwrap_or_else(|| DEFAULT_HEADER_COUNT.to_owned()),
            (*hash).to_owned(),
        ),
        _ => {
            return rest_error(
                HttpStatus::BadRequest,
                "Invalid URI format. Expected /rest/headers/<hash>.<ext>?count=<count>",
            );
        }
    };
    let count = read_whole_number::<usize>(&count_text)
        .filter(|count| (1..=MAX_REST_HEADERS_RESULTS).contains(count));
    let Some(count) = count else {
        let message = format!(
            "Header count is invalid or out of acceptable range (1-{MAX_REST_HEADERS_RESULTS}): {count_text}"
        );
        return rest_error(HttpStatus::BadRequest, &message);
    };
    let Some(bytes) = display_hash_of(&hash_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        );
    };
    let headers = active_headers_from(
        context,
        &BlockHash::from_hash(Hash256::from_bytes(bytes)),
        count,
    );
    let mut serialized = Vec::with_capacity(headers.len().saturating_mul(80));
    for entry in &headers {
        serialized.extend_from_slice(&entry.header.encode());
    }
    in_format(
        format,
        serialized,
        || {
            Json::Array(
                headers
                    .iter()
                    .map(|entry| Json::Object(header_json(entry, &context.chain)))
                    .collect(),
            )
        },
        CACHE_NO_STORE,
    )
}

/// Up to `count` active blocks from `start` on, as long as they are on the active chain.
fn active_headers_from(context: &RpcContext, start: &BlockHash, count: usize) -> Vec<ChainEntry> {
    let mut headers = Vec::new();
    let mut current = context.chain.entry_of(start);
    while let Some(entry) = current {
        if entry.place != ChainPlace::Active || headers.len() >= count {
            break;
        }
        headers.push(entry);
        current = context.chain.next_active(&entry);
    }
    headers
}

fn rest_block_hash_by_height(
    context: &RpcContext,
    _request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let (height_text, format) = parse_format(uri_part);
    let height =
        read_whole_number::<i32>(&height_text).and_then(|height| u32::try_from(height).ok());
    let Some(height) = height else {
        let safe: String = height_text
            .chars()
            .filter(|character| {
                character.is_ascii_alphanumeric() || "!*'();:@&=+$,/?#[]-_.~%".contains(*character)
            })
            .collect();
        return rest_error(HttpStatus::BadRequest, &format!("Invalid height: {safe}"));
    };
    let Some(entry) = context.chain.active_at(height) else {
        return rest_error(HttpStatus::NotFound, "Block height out of range");
    };
    let hash_text = entry.block_hash.as_hash().to_display_hex();
    match format {
        Format::Binary => rest_reply(
            entry.block_hash.as_hash().as_bytes().to_vec(),
            "application/octet-stream",
            CACHE_NO_STORE,
        ),
        Format::Hex => rest_reply(
            format!("{hash_text}\n").into_bytes(),
            "text/plain",
            CACHE_NO_STORE,
        ),
        Format::Json => {
            let mut object = JsonObject::new();
            object.push("blockhash", Json::String(hash_text));
            rest_reply(
                format!("{}\n", Json::Object(object).to_compact_string()).into_bytes(),
                "application/json",
                CACHE_NO_STORE,
            )
        }
        Format::Undefined => format_not_found(),
    }
}

/// What `/rest/getutxos` asks: the outpoints, and whether the mempool counts.
struct UtxoQuery {
    outpoints: Vec<OutPoint>,
    checks_mempool: bool,
}

fn rest_utxos(context: &RpcContext, request: &HttpRequest, uri_part: &str) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    let query = match utxo_query(&path, format, &request.body) {
        Ok(query) => query,
        Err(reply) => return reply,
    };
    if query.outpoints.len() > MAX_GETUTXOS_OUTPOINTS {
        let message = format!(
            "Error: max outpoints exceeded (max: {MAX_GETUTXOS_OUTPOINTS}, tried: {})",
            query.outpoints.len()
        );
        return rest_error(HttpStatus::BadRequest, &message);
    }
    if query.checks_mempool && context.mempool.is_none() {
        return rest_error(
            HttpStatus::NotFound,
            "Mempool disabled or instance not found",
        );
    }
    match look_up_coins(context, &query) {
        Ok(coins) => utxo_reply(context, format, &coins),
        Err(refusal) => unavailable(&refusal.message),
    }
}

/// The query from the path (`checkmempool/txid-n/…`) or, for `.bin` and `.hex`, from the body.
fn utxo_query(path: &str, format: Format, body: &[u8]) -> Result<UtxoQuery, HttpReply> {
    let mut query = UtxoQuery {
        outpoints: Vec::new(),
        checks_mempool: false,
    };
    let parts: Vec<&str> = path
        .get(1..)
        .filter(|rest| !rest.is_empty())
        .map_or_else(Vec::new, |rest| rest.split('/').collect());
    let is_uri_query = !parts.is_empty();
    if body.is_empty() && !is_uri_query {
        return Err(rest_error(HttpStatus::BadRequest, "Error: empty request"));
    }
    if is_uri_query {
        query.checks_mempool = parts.first() == Some(&"checkmempool");
        let skip = usize::from(query.checks_mempool);
        for part in parts.iter().skip(skip) {
            query.outpoints.push(
                parse_uri_outpoint(part)
                    .ok_or_else(|| rest_error(HttpStatus::BadRequest, "Parse error"))?,
            );
        }
        if query.outpoints.is_empty() {
            return Err(rest_error(HttpStatus::BadRequest, "Error: empty request"));
        }
    }
    match format {
        Format::Json if !is_uri_query => {
            Err(rest_error(HttpStatus::BadRequest, "Error: empty request"))
        }
        Format::Json => Ok(query),
        Format::Hex | Format::Binary if body.is_empty() => Ok(query),
        Format::Hex | Format::Binary if is_uri_query => Err(rest_error(
            HttpStatus::BadRequest,
            "Combination of URI scheme inputs and raw post data is not allowed",
        )),
        Format::Hex | Format::Binary => {
            let raw = if format == Format::Hex {
                hex_prefix_bytes(body)
            } else {
                body.to_vec()
            };
            parse_binary_query(&raw)
                .ok_or_else(|| rest_error(HttpStatus::BadRequest, "Parse error"))
        }
        Format::Undefined => Err(format_not_found()),
    }
}

/// The hexadecimal digit pairs from the start, up to the first other byte.
fn hex_prefix_bytes(body: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(body);
    let digits: String = text.chars().take_while(char::is_ascii_hexdigit).collect();
    let even = digits.len() - digits.len() % 2;
    decode_hex(digits.get(..even).unwrap_or_default()).unwrap_or_default()
}

fn parse_uri_outpoint(part: &str) -> Option<OutPoint> {
    let (txid_text, index_text) = part.split_once('-')?;
    if index_text.contains('-') {
        return None;
    }
    let txid = Txid::from_hash(Hash256::from_bytes(display_hash_of(txid_text)?));
    let output_index = read_whole_number(index_text)?;
    Some(OutPoint { txid, output_index })
}

/// Reads the stream: the body's length as a `CompactSize`, then the body.
fn parse_binary_query(raw: &[u8]) -> Option<UtxoQuery> {
    let mut stream = Vec::with_capacity(raw.len().saturating_add(9));
    write_compact_size(&mut stream, u64::try_from(raw.len()).ok()?);
    stream.extend_from_slice(raw);
    let (flag, rest) = stream.split_first()?;
    let mut reader = bitcoin2050_primitives::ByteReader::new(rest);
    let count = reader.read_compact_size().ok()?;
    let count = usize::try_from(count).ok()?;
    if count.checked_mul(OUTPOINT_BYTES)? > rest.len() {
        return None;
    }
    let mut outpoints = Vec::with_capacity(count);
    for _ in 0..count {
        let txid_bytes: [u8; 32] = reader.read_bytes(32).ok()?.try_into().ok()?;
        let output_index = reader.read_u32_le().ok()?;
        outpoints.push(OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes(txid_bytes)),
            output_index,
        });
    }
    Some(UtxoQuery {
        outpoints,
        checks_mempool: *flag != 0,
    })
}

/// A coin found: its height and output.
struct FoundUtxo {
    height: u32,
    amount_sats: i64,
    script_pubkey: Vec<u8>,
}

/// The coins of a query, each in its place, and the block they were looked for at.
///
/// # Errors
///
/// The warm-up: a coin that cannot be looked for is not said to be spent.
fn look_up_coins(
    context: &RpcContext,
    query: &UtxoQuery,
) -> Result<AtTip<Vec<Option<FoundUtxo>>>, RpcError> {
    let waiting = context.mempool.as_ref().filter(|_| query.checks_mempool);
    for _ in 0..MOST_READINGS {
        let mut coins = confirmed_coins_at_tip(context, &query.outpoints)?.map(|confirmed| {
            let in_chain = |record: Option<CoinRecord>| record.map(FoundUtxo::of_the_chain);
            confirmed.into_iter().map(in_chain).collect::<Vec<_>>()
        });
        let Some(client) = waiting else {
            return Ok(coins);
        };
        let mempool = client.shared().read();
        // Read under the mempool, which is closed while the tip moves: both are of the same block.
        if require_tip(context)?.block_hash != coins.block_hash {
            continue;
        }
        for (outpoint, coin) in query.outpoints.iter().zip(&mut coins.found) {
            count_the_mempool(&mempool, outpoint, coin);
        }
        return Ok(coins);
    }
    Err(RpcError::new(
        RpcErrorCode::MiscError,
        "blocks come one after the other, ask again in a moment",
    ))
}

/// Changes `coin`, as the chain has it, into what the transactions of `mempool` leave of it.
fn count_the_mempool(mempool: &Mempool, outpoint: &OutPoint, coin: &mut Option<FoundUtxo>) {
    if mempool.spender_of(outpoint).is_some() {
        *coin = None;
        return;
    }
    let Some(maker) = mempool.entry(&outpoint.txid) else {
        return;
    };
    let index = usize::try_from(outpoint.output_index).unwrap_or(usize::MAX);
    let output = maker.transaction.outputs.get(index);
    *coin = output.map(|output| FoundUtxo {
        height: MEMPOOL_HEIGHT,
        amount_sats: output.value.0,
        script_pubkey: output.script_pubkey.to_vec(),
    });
}

impl FoundUtxo {
    fn of_the_chain(record: CoinRecord) -> FoundUtxo {
        FoundUtxo {
            height: record.height,
            amount_sats: i64::try_from(record.amount_sats).unwrap_or(i64::MAX),
            script_pubkey: record.script_pubkey,
        }
    }
}

/// BIP64's answer: the tip's height and hash, the hit bitmap, then each coin.
fn utxo_reply(
    context: &RpcContext,
    format: Format,
    looked_up: &AtTip<Vec<Option<FoundUtxo>>>,
) -> HttpReply {
    let coins = &looked_up.found;
    let mut bitmap = vec![0_u8; coins.len().div_ceil(8)];
    let mut bitmap_text = String::with_capacity(coins.len());
    for (index, coin) in coins.iter().enumerate() {
        bitmap_text.push(if coin.is_some() { '1' } else { '0' });
        if coin.is_some()
            && let Some(byte) = bitmap.get_mut(index / 8)
        {
            *byte |= 1 << (index % 8);
        }
    }
    let hits: Vec<&FoundUtxo> = coins.iter().flatten().collect();
    let mut serialized = Vec::new();
    serialized.extend_from_slice(&looked_up.height.to_le_bytes());
    serialized.extend_from_slice(looked_up.block_hash.as_hash().as_bytes());
    write_compact_size(&mut serialized, u64::try_from(bitmap.len()).unwrap_or(0));
    serialized.extend_from_slice(&bitmap);
    write_compact_size(&mut serialized, u64::try_from(hits.len()).unwrap_or(0));
    for coin in &hits {
        serialized.extend_from_slice(&0_u32.to_le_bytes());
        serialized.extend_from_slice(&coin.height.to_le_bytes());
        serialized.extend_from_slice(&coin.amount_sats.to_le_bytes());
        write_compact_size(
            &mut serialized,
            u64::try_from(coin.script_pubkey.len()).unwrap_or(0),
        );
        serialized.extend_from_slice(&coin.script_pubkey);
    }
    in_format(
        format,
        serialized,
        || utxo_json(context, looked_up, &bitmap_text, &hits),
        CACHE_NO_STORE,
    )
}

fn utxo_json(
    context: &RpcContext,
    looked_up: &AtTip<Vec<Option<FoundUtxo>>>,
    bitmap_text: &str,
    hits: &[&FoundUtxo],
) -> Json {
    let mut object = JsonObject::new();
    object.push("chainHeight", Json::unsigned(u64::from(looked_up.height)));
    object.push(
        "chaintipHash",
        Json::String(looked_up.block_hash.as_hash().to_display_hex()),
    );
    object.push("bitmap", Json::string(bitmap_text));
    let mut utxos = Vec::with_capacity(hits.len());
    for coin in hits {
        let mut utxo = JsonObject::new();
        utxo.push("height", Json::unsigned(u64::from(coin.height)));
        utxo.push("value", Json::amount(coin.amount_sats));
        utxo.push(
            "scriptPubKey",
            script_pubkey_json(&coin.script_pubkey, context.chain_name()),
        );
        utxos.push(Json::Object(utxo));
    }
    object.push("utxos", Json::Array(utxos));
    Json::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::options::MempoolOptions;
    use crate::mempool::service::{MempoolClient, SharedMempool, mempool_channel};
    use crate::peer_pool::PeerEvent;
    use crate::rpc::context::{INITIAL_SYNC_STATUS, regtest_chain_at_genesis};
    use crate::rpc::http::{HttpMethod, HttpVersion};
    use crate::services::requests::{CoinLookup, LocalRequest, LocalRequests};

    fn get(target: &str) -> HttpRequest {
        HttpRequest {
            method: HttpMethod::Get,
            target: target.to_owned(),
            version: HttpVersion::ONE_ONE,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn passing_the_block_hash_at_height_zero_is_served_in_every_format() {
        let context = RpcContext::for_tests();
        let genesis = crate::chain::ChainName::Regtest
            .p2p_network()
            .genesis_block_hash()
            .as_hash()
            .to_display_hex();
        let hex = answer(&context, &get("/rest/blockhashbyheight/0.hex"));
        assert_eq!(hex.body, format!("{genesis}\n").into_bytes());
        let json = answer(&context, &get("/rest/blockhashbyheight/0.json"));
        assert_eq!(
            json.body,
            format!("{{\"blockhash\":\"{genesis}\"}}\n").into_bytes()
        );
        assert_eq!(
            answer(&context, &get("/rest/blockhashbyheight/0.bin"))
                .body
                .len(),
            32
        );
    }

    #[test]
    fn breaking_bad_paths_get_the_texts() {
        let context = RpcContext::for_tests();
        assert_eq!(
            answer(&context, &get("/rest/blockhashbyheight/-1.json")).body,
            b"Invalid height: -1\r\n"
        );
        assert_eq!(
            answer(&context, &get("/rest/blockhashbyheight/+1.json")).body,
            b"Invalid height: +1\r\n"
        );
        assert_eq!(
            answer(&context, &get("/rest/blockhashbyheight/9.json")).body,
            b"Block height out of range\r\n"
        );
        assert_eq!(
            answer(&context, &get("/rest/tx/zz.json")).body,
            b"Invalid hash: zz\r\n"
        );
        assert_eq!(
            answer(&context, &get("/rest/headers/1/2/3.json")).status,
            HttpStatus::BadRequest
        );
        assert_eq!(
            answer(&context, &get("/rest/getutxos.json")).body,
            b"Error: empty request\r\n"
        );
        assert_eq!(
            answer(&context, &get("/rest/blockhashbyheight/0")).body,
            b"output format not found (available: .bin, .hex, .json)\r\n"
        );
    }

    /// The chain is shown, and the node still takes its blocks from the peers: nobody looks for coins yet.
    #[test]
    fn breaking_a_coin_nobody_can_look_for_yet_is_not_said_to_be_absent() {
        let requests = LocalRequests::new();
        let (events, _receiver) = std::sync::mpsc::channel();
        requests.attach_during_initial_sync(events);
        let context = RpcContext::new(regtest_chain_at_genesis(), requests, None, None);
        let coin = format!("/rest/getutxos/{}-0.json", "22".repeat(32));

        let reply = answer(&context, &get(&coin));

        assert_eq!(reply.status, HttpStatus::ServiceUnavailable);
        assert_eq!(
            String::from_utf8_lossy(&reply.body),
            format!("Service temporarily unavailable: {INITIAL_SYNC_STATUS}\r\n")
        );
    }

    /// A coin of the last block, and the coins asked for with it.
    fn coins_at(height: u32, block_hash: BlockHash) -> AtTip<Vec<Option<CoinRecord>>> {
        let coin = CoinRecord {
            amount_sats: 7,
            script_pubkey: vec![0x51],
            height,
            is_coinbase: false,
        };
        AtTip {
            height,
            block_hash,
            found: vec![Some(coin), None],
        }
    }

    /// What `/rest/getutxos` says of two coins, the follower giving one of `answers` at each question.
    fn told_of_two_coins(
        path: &str,
        answers: Vec<AtTip<Vec<Option<CoinRecord>>>>,
        mempool: Option<MempoolClient>,
    ) -> Value {
        let (events_sender, events) = std::sync::mpsc::channel();
        let mut context = RpcContext::for_tests_on(regtest_chain_at_genesis(), events_sender);
        context.mempool = mempool;
        let follower = std::thread::spawn(move || {
            for answer in answers {
                let Ok(PeerEvent::Local(request)) = events.recv() else {
                    panic!("the coins were not asked for again");
                };
                let LocalRequest::CoinLookup(CoinLookup::SeveralAtTip { reply, .. }) = *request
                else {
                    panic!("the coins were not asked for together");
                };
                reply.send(Some(answer)).unwrap();
            }
        });
        let coin = "22".repeat(32);
        let reply = answer(&context, &get(&format!("{path}{coin}-0/{coin}-1.json")));
        // Nothing more can be asked: a follower that waits for another question ends there.
        drop(context);
        follower.join().unwrap();
        serde_json::from_slice(&reply.body).unwrap()
    }

    /// A block connects while the question waits for the follower: the answer is that of the new block, and names it.
    #[test]
    fn derived_the_coins_are_told_with_the_block_they_were_found_at() {
        let new_block = BlockHash::from_hash(Hash256::from_bytes([9; 32]));

        let told = told_of_two_coins("/rest/getutxos/", vec![coins_at(1, new_block)], None);

        assert_eq!(told["chainHeight"], 1);
        assert_eq!(told["chaintipHash"], new_block.as_hash().to_display_hex());
        assert_eq!(
            (&told["bitmap"], &told["utxos"][0]["height"]),
            (&json!("10"), &json!(1))
        );
    }

    /// The mempool is that of the published tip: coins found at another block are looked for again.
    #[test]
    fn inverse_the_coins_and_the_mempool_are_of_the_same_block() {
        let another_block = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
        let tip = regtest_chain_at_genesis().tip().unwrap();
        let answers = vec![
            coins_at(1, another_block),
            coins_at(tip.height, tip.block_hash),
        ];
        let empty = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let (mempool, _requests) = mempool_channel(empty);

        let told = told_of_two_coins("/rest/getutxos/checkmempool/", answers, Some(mempool));

        assert_eq!(
            told["chaintipHash"],
            tip.block_hash.as_hash().to_display_hex()
        );
    }

    #[test]
    fn neutral_a_query_string_does_not_change_the_format() {
        assert_eq!(
            parse_format("abc.json?count=3"),
            ("abc".to_owned(), Format::Json)
        );
        assert_eq!(parse_format("abc"), ("abc".to_owned(), Format::Undefined));
        assert_eq!(
            query_parameter("/rest/headers/x.json?count=7&a=b", "count"),
            Some("7".to_owned())
        );
        assert_eq!(url_decode("a%20b%zz"), "a b%zz");
    }

    #[test]
    fn inverse_headers_from_the_genesis_block_read_back_as_its_header() {
        let context = RpcContext::for_tests();
        let genesis = crate::chain::ChainName::Regtest
            .p2p_network()
            .genesis_header();
        let target = format!(
            "/rest/headers/{}.hex?count=3",
            genesis.block_hash().as_hash().to_display_hex()
        );
        let reply = answer(&context, &get(&target));
        assert_eq!(
            reply.body,
            format!("{}\n", hex_string(&genesis.encode())).into_bytes()
        );
    }

    #[test]
    fn derived_the_binary_query_reads_the_length_prefixed_stream() {
        let mut body = vec![1_u8];
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&3_u32.to_le_bytes());
        let query = parse_binary_query(&body).unwrap();
        assert!(query.checks_mempool);
        assert_eq!(query.outpoints.len(), 1);
        assert_eq!(
            query
                .outpoints
                .first()
                .map(|outpoint| outpoint.output_index),
            Some(3)
        );
    }
}
