//! The REST paths of a block's stored data: a part of it, its spent outputs, its deployments.

use bitcoin2050_primitives::{Block, BlockHash, Hash256, write_compact_size};
use bitcoin2050_utxo_store::Coin;

use super::{
    CACHE_IMMUTABLE, CACHE_NO_STORE, Format, bring_back_or_tell, display_hash_of, format_not_found,
    parse_format, query_parameter, rest_error, rest_reply,
};
use crate::rpc::context::RpcContext;
use crate::rpc::http::{HttpReply, HttpRequest, HttpStatus};
use crate::rpc::json::{Json, JsonObject, hex_string};
use crate::rpc::methods::deployments::deployment_info_json;
use crate::rpc::transaction_json::{script_pubkey_json, spent_coins_by_transaction};
use crate::services::chain_view::ChainEntry;

/// Bytes of an amount in a serialized output.
const AMOUNT_BYTES: usize = 8;

/// `/rest/blockpart/`: the offset and the size read first.
pub(super) fn rest_block_part(
    context: &RpcContext,
    request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let target = request.target.as_str();
    let Some(offset_bytes) = size_parameter(target, "offset") else {
        return rest_error(
            HttpStatus::BadRequest,
            "Block part offset missing or invalid",
        );
    };
    let Some(part_size_bytes) = size_parameter(target, "size") else {
        return rest_error(HttpStatus::BadRequest, "Block part size missing or invalid");
    };
    let (hash_text, format) = parse_format(uri_part);
    let entry = match stored_block_entry(context, &hash_text) {
        Ok(entry) => entry,
        Err(refusal) => return refusal,
    };
    let Ok(block_bytes) = context.chain.read_block(&entry) else {
        return rest_error(
            HttpStatus::InternalServerError,
            &format!("I/O error reading {hash_text}"),
        );
    };
    let Some(part) = part_of_block(&block_bytes, offset_bytes, part_size_bytes) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Bad block part offset/size {offset_bytes}/{part_size_bytes} for {hash_text}"),
        );
    };
    match format {
        Format::Binary => rest_reply(part.to_vec(), "application/octet-stream", CACHE_IMMUTABLE),
        Format::Hex => rest_reply(
            format!("{}\n", hex_string(part)).into_bytes(),
            "text/plain",
            CACHE_IMMUTABLE,
        ),
        Format::Json => rest_error(
            HttpStatus::BadRequest,
            "JSON output is not supported for this request type",
        ),
        Format::Undefined => format_not_found(),
    }
}

/// `size_bytes` bytes of the block from `offset_bytes` on, one at least; `None` when the block does not have them all.
fn part_of_block(block_bytes: &[u8], offset_bytes: usize, size_bytes: usize) -> Option<&[u8]> {
    if size_bytes == 0 {
        return None;
    }
    let end = offset_bytes.checked_add(size_bytes)?;
    block_bytes.get(offset_bytes..end)
}

/// A query parameter read: decimal digits only.
fn size_parameter(target: &str, key: &str) -> Option<usize> {
    let text = query_parameter(target, key)?;
    let is_decimal = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !is_decimal {
        return None;
    }
    text.parse().ok()
}

/// The entry of the block `hash_text` names, held on disk; or the refusal.
fn stored_block_entry(context: &RpcContext, hash_text: &str) -> Result<ChainEntry, HttpReply> {
    let entry = known_entry(context, hash_text)?;
    bring_back_or_tell(context, &entry);
    if context.chain.is_block_pruned(&entry) {
        return Err(rest_error(
            HttpStatus::NotFound,
            &format!("{hash_text} not available (pruned data)"),
        ));
    }
    if !context.chain.holds_block(&entry) {
        return Err(rest_error(
            HttpStatus::NotFound,
            &format!("{hash_text} not available (not fully downloaded)"),
        ));
    }
    Ok(entry)
}

/// The entry of the block `hash_text` names; or the refusal of the hash.
fn known_entry(context: &RpcContext, hash_text: &str) -> Result<ChainEntry, HttpReply> {
    let Some(bytes) = display_hash_of(hash_text) else {
        return Err(rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        ));
    };
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(bytes));
    context
        .chain
        .entry_of(&block_hash)
        .ok_or_else(|| rest_error(HttpStatus::NotFound, &format!("{hash_text} not found")))
}

/// `/rest/spenttxouts/`: one path part, the hash; the undo data, none for the genesis block; the
/// spent outputs per transaction, the coinbase's list empty.
pub(super) fn rest_spent_outputs(
    context: &RpcContext,
    _request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    if path.contains('/') {
        return rest_error(
            HttpStatus::BadRequest,
            "Invalid URI format. Expected /rest/spenttxouts/<hash>.<ext>",
        );
    }
    let entry = match known_entry(context, &path) {
        Ok(entry) => entry,
        Err(refusal) => return refusal,
    };
    let Some(spent_by_transaction) = spent_outputs_of(context, &entry) else {
        return rest_error(HttpStatus::NotFound, &format!("{path} undo not available"));
    };
    match format {
        Format::Binary => rest_reply(
            serialized_spent_outputs(&spent_by_transaction),
            "application/octet-stream",
            CACHE_IMMUTABLE,
        ),
        Format::Hex => {
            let hex = hex_string(&serialized_spent_outputs(&spent_by_transaction));
            rest_reply(
                format!("{hex}\n").into_bytes(),
                "text/plain",
                CACHE_IMMUTABLE,
            )
        }
        Format::Json => {
            let json = spent_outputs_json(context, &spent_by_transaction);
            rest_reply(
                format!("{}\n", json.to_compact_string()).into_bytes(),
                "application/json",
                CACHE_IMMUTABLE,
            )
        }
        Format::Undefined => format_not_found(),
    }
}

/// The coins each transaction after the coinbase spent: none for the genesis block, nothing when
/// the undo data cannot be read.
fn spent_outputs_of(context: &RpcContext, entry: &ChainEntry) -> Option<Vec<Vec<Coin>>> {
    if entry.height == 0 {
        return Some(Vec::new());
    }
    let undo = context.chain.read_undo(entry).ok()?;
    let block_bytes = context.chain.read_block(entry).ok()?;
    let block = Block::decode_exact(&block_bytes).ok()?;
    spent_coins_by_transaction(&block, &undo.spent_coins)
}

/// The transaction count with the coinbase, an empty list for it, then each transaction's spent
/// outputs.
fn serialized_spent_outputs(spent_by_transaction: &[Vec<Coin>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let transaction_count = spent_by_transaction.len().saturating_add(1);
    write_compact_size(
        &mut bytes,
        u64::try_from(transaction_count).unwrap_or(u64::MAX),
    );
    write_compact_size(&mut bytes, 0);
    for spent in spent_by_transaction {
        write_compact_size(&mut bytes, u64::try_from(spent.len()).unwrap_or(u64::MAX));
        for coin in spent {
            let mut output =
                Vec::with_capacity(AMOUNT_BYTES.saturating_add(coin.script_pubkey.len()));
            output.extend_from_slice(&coin.amount_sats.to_le_bytes());
            write_compact_size(
                &mut output,
                u64::try_from(coin.script_pubkey.len()).unwrap_or(u64::MAX),
            );
            output.extend_from_slice(&coin.script_pubkey);
            bytes.extend_from_slice(&output);
        }
    }
    bytes
}

/// An empty list for the coinbase, then for each transaction its spent outputs, `value` and
/// `scriptPubKey` with its hex and address.
fn spent_outputs_json(context: &RpcContext, spent_by_transaction: &[Vec<Coin>]) -> Json {
    let mut transactions = vec![Json::Array(Vec::new())];
    for spent in spent_by_transaction {
        let mut outputs = Vec::with_capacity(spent.len());
        for coin in spent {
            let amount_sats = i64::try_from(coin.amount_sats).unwrap_or(i64::MAX);
            let mut output = JsonObject::new();
            output.push("value", Json::amount(amount_sats));
            output.push(
                "scriptPubKey",
                script_pubkey_json(&coin.script_pubkey, context.chain_name()),
            );
            outputs.push(Json::Object(output));
        }
        transactions.push(Json::Array(outputs));
    }
    Json::Array(transactions)
}

/// `/rest/deploymentinfo` and `/rest/deploymentinfo/<hash>`: `getdeploymentinfo` at the tip or at
/// the block named, JSON only.
pub(super) fn rest_deployment_info(
    context: &RpcContext,
    _request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let (hash_text, format) = parse_format(uri_part);
    if format != Format::Json {
        return rest_error(
            HttpStatus::NotFound,
            "output format not found (available: json)",
        );
    }
    let hash_text = hash_text.trim_start_matches('/');
    let (entry, cache) = if hash_text.is_empty() {
        let Some(tip) = context.chain.tip() else {
            return rest_error(HttpStatus::NotFound, "Block not found");
        };
        (tip, CACHE_NO_STORE)
    } else {
        let Some(bytes) = display_hash_of(hash_text) else {
            return rest_error(
                HttpStatus::BadRequest,
                &format!("Invalid hash: {hash_text}"),
            );
        };
        let block_hash = BlockHash::from_hash(Hash256::from_bytes(bytes));
        let Some(entry) = context.chain.entry_of(&block_hash) else {
            return rest_error(HttpStatus::BadRequest, "Block not found");
        };
        (entry, CACHE_IMMUTABLE)
    };
    let json = deployment_info_json(&context.chain, &entry);
    rest_reply(
        format!("{}\n", json.to_compact_string()).into_bytes(),
        "application/json",
        cache,
    )
}

#[cfg(test)]
mod tests {
    use super::part_of_block;

    /// The parts that nodes ask of a block in their own tests, and those that no block has. Where they come from is in the `NOTICE`
    /// file at the root.
    #[test]
    fn breaking_every_known_part_past_the_end_or_empty_is_refused() {
        let block: Vec<u8> = (0..=255).collect();
        let size = block.len();
        let known = [
            (0, 20),
            (0, size - 1),
            (0, size - 10),
            (0, size),
            (1, size - 1),
            (10, 20),
            (size - 1, 1),
        ];
        for (offset, part_size) in known {
            let part = part_of_block(&block, offset, part_size);
            assert_eq!(part, Some(&block[offset..offset + part_size]));
        }
        let refused = [
            (0, 0),
            (0, size + 1),
            (0, usize::MAX),
            (1, size),
            (2, size - 1),
            (size - 1, 2),
            (size - 2, 3),
            (size + 1, 0),
            (size + 1, 1),
            (size + 2, 2),
            (size, 0),
            (size, 1),
            (usize::MAX, 1),
            (usize::MAX, usize::MAX),
        ];
        for (offset, part_size) in refused {
            let part = part_of_block(&block, offset, part_size);
            assert_eq!(part, None, "{offset}, {part_size}");
        }
    }
}
