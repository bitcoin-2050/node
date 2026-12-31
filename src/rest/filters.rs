//! The REST paths of the block filters and of their headers.

use bitcoin2050_primitives::{BlockHash, Hash256, write_compact_size};

use super::{
    CACHE_NO_STORE, Format, display_hash_of, format_not_found, parse_format, query_parameter,
    rest_error, rest_reply,
};
use crate::rpc::context::RpcContext;
use crate::rpc::http::{HttpReply, HttpRequest, HttpStatus};
use crate::rpc::json::{Json, JsonObject, hex_string, reversed_hex_string};
use crate::rpc::methods::filters::{BASIC_FILTER_TYPE, FilterRefusal, filter_of};
use crate::services::chain_view::ChainEntry;

/// The first byte of a serialized filter.
const BASIC_FILTER_TYPE_BYTE: u8 = 0;
/// `MAX_REST_HEADERS_RESULTS`.
const MAX_HEADERS_RESULTS: usize = 2_000;
/// The headers asked when no count is given.
const DEFAULT_HEADER_COUNT: &str = "5";

/// `/rest/blockfilter/`.
pub(super) fn rest_block_filter(
    context: &RpcContext,
    _request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    let parts: Vec<&str> = path.split('/').collect();
    let [filter_type, hash_text] = parts.as_slice() else {
        return rest_error(
            HttpStatus::BadRequest,
            "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>",
        );
    };
    let Some(bytes) = display_hash_of(hash_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        );
    };
    if let Some(refusal) = refused_type_or_index(context, filter_type) {
        return refusal;
    }
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(bytes));
    let index = context.block_filter_index.as_deref();
    let filter = match filter_of(index, &context.chain, filter_type, &block_hash) {
        Ok((filter, _header)) => filter,
        Err(FilterRefusal::BlockNotFound) => {
            return rest_error(HttpStatus::NotFound, &format!("{hash_text} not found"));
        }
        Err(refusal) => return rest_error(HttpStatus::NotFound, &not_found_message(&refusal)),
    };
    match format {
        Format::Binary | Format::Hex => {
            let serialized = serialized_filter(&block_hash, &filter);
            in_bytes_format(format, serialized)
        }
        Format::Json => {
            let mut answer = JsonObject::new();
            answer.push("filter", Json::String(hex_string(&filter)));
            json_reply(&Json::Object(answer))
        }
        Format::Undefined => format_not_found(),
    }
}

/// The unknown type and the disabled index, refused as REST refuses them (400).
fn refused_type_or_index(context: &RpcContext, filter_type: &str) -> Option<HttpReply> {
    if filter_type != BASIC_FILTER_TYPE {
        return Some(rest_error(
            HttpStatus::BadRequest,
            &format!("Unknown filtertype {filter_type}"),
        ));
    }
    if context.block_filter_index.is_none() {
        return Some(rest_error(
            HttpStatus::BadRequest,
            &format!("Index is not enabled for filtertype {filter_type}"),
        ));
    }
    None
}

/// The "Filter not found." messages of REST.
fn not_found_message(refusal: &FilterRefusal) -> String {
    let reason = match refusal {
        FilterRefusal::NotConnected => " Block was not connected to active chain.",
        FilterRefusal::StillIndexing => " Block filters are still in the process of being indexed.",
        FilterRefusal::UnknownType
        | FilterRefusal::IndexNotEnabled
        | FilterRefusal::BlockNotFound
        | FilterRefusal::Corrupted => " This error is unexpected and indicates index corruption.",
    };
    format!("Filter not found.{reason}")
}

/// A filter serialized: its type, the block hash, the encoded filter with its length.
fn serialized_filter(block_hash: &BlockHash, filter: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(filter.len().saturating_add(40));
    bytes.push(BASIC_FILTER_TYPE_BYTE);
    bytes.extend_from_slice(block_hash.as_hash().as_bytes());
    write_compact_size(&mut bytes, u64::try_from(filter.len()).unwrap_or(u64::MAX));
    bytes.extend_from_slice(filter);
    bytes
}

fn in_bytes_format(format: Format, bytes: Vec<u8>) -> HttpReply {
    match format {
        Format::Hex => rest_reply(
            format!("{}\n", hex_string(&bytes)).into_bytes(),
            "text/plain",
            CACHE_NO_STORE,
        ),
        Format::Binary | Format::Json | Format::Undefined => {
            rest_reply(bytes, "application/octet-stream", CACHE_NO_STORE)
        }
    }
}

fn json_reply(json: &Json) -> HttpReply {
    rest_reply(
        format!("{}\n", json.to_compact_string()).into_bytes(),
        "application/json",
        CACHE_NO_STORE,
    )
}

/// `/rest/blockfilterheaders/`.
pub(super) fn rest_filter_headers(
    context: &RpcContext,
    request: &HttpRequest,
    uri_part: &str,
) -> HttpReply {
    let (path, format) = parse_format(uri_part);
    let parts: Vec<&str> = path.split('/').collect();
    let (filter_type, count_text, hash_text) = match parts.as_slice() {
        [filter_type, count, hash] => (*filter_type, (*count).to_owned(), *hash),
        [filter_type, hash] => {
            let count = query_parameter(&request.target, "count")
                .unwrap_or_else(|| DEFAULT_HEADER_COUNT.to_owned());
            (*filter_type, count, *hash)
        }
        _ => {
            return rest_error(
                HttpStatus::BadRequest,
                "Invalid URI format. Expected /rest/blockfilterheaders/<filtertype>/<blockhash>.<ext>?count=<count>",
            );
        }
    };
    let Some(count) = header_count(&count_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!(
                "Header count is invalid or out of acceptable range (1-{MAX_HEADERS_RESULTS}): {count_text}"
            ),
        );
    };
    let Some(bytes) = display_hash_of(hash_text) else {
        return rest_error(
            HttpStatus::BadRequest,
            &format!("Invalid hash: {hash_text}"),
        );
    };
    if let Some(refusal) = refused_type_or_index(context, filter_type) {
        return refusal;
    }
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(bytes));
    let entries = active_entries_from(context, &block_hash, count);
    let headers = match headers_of(context, filter_type, &entries) {
        Ok(headers) => headers,
        Err(refusal) => return rest_error(HttpStatus::NotFound, &not_found_message(&refusal)),
    };
    headers_in_format(format, &headers)
}

/// A count.
fn header_count(text: &str) -> Option<usize> {
    let is_decimal = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !is_decimal {
        return None;
    }
    let count: usize = text.parse().ok()?;
    (1..=MAX_HEADERS_RESULTS).contains(&count).then_some(count)
}

/// Up to `count` active blocks from `block_hash` on; none when it is off the active chain or
/// unknown.
fn active_entries_from(
    context: &RpcContext,
    block_hash: &BlockHash,
    count: usize,
) -> Vec<ChainEntry> {
    let mut entries = Vec::new();
    let mut current = context
        .chain
        .entry_of(block_hash)
        .filter(|entry| entry.place == crate::services::chain_view::ChainPlace::Active);
    while let Some(entry) = current {
        entries.push(entry);
        if entries.len() == count {
            break;
        }
        current = context.chain.next_active(&entry);
    }
    entries
}

/// The filter header of each entry, or the refusal of the first missing. The headers are in memory:
/// one filter alone is read, the first, whose answer says why when there is none.
fn headers_of(
    context: &RpcContext,
    filter_type: &str,
    entries: &[ChainEntry],
) -> Result<Vec<Hash256>, FilterRefusal> {
    let index = context.block_filter_index.as_deref();
    let mut headers = Vec::with_capacity(entries.len());
    for entry in entries {
        let known = index
            .filter(|_| !headers.is_empty())
            .and_then(|kept| kept.header_of(&entry.block_hash));
        let header = match known {
            Some(header) => header,
            None => filter_of(index, &context.chain, filter_type, &entry.block_hash)?.1,
        };
        headers.push(header);
    }
    Ok(headers)
}

/// The headers in the format asked: their bytes one after another, or JSON's list of reversed
/// hexadecimal.
fn headers_in_format(format: Format, headers: &[Hash256]) -> HttpReply {
    match format {
        Format::Binary | Format::Hex => {
            let mut bytes = Vec::with_capacity(headers.len().saturating_mul(32));
            for header in headers {
                bytes.extend_from_slice(header.as_bytes());
            }
            in_bytes_format(format, bytes)
        }
        Format::Json => {
            let list = headers
                .iter()
                .map(|header| Json::String(reversed_hex_string(header.as_bytes())))
                .collect();
            json_reply(&Json::Array(list))
        }
        Format::Undefined => format_not_found(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use bitcoin2050_primitives::BlockHeader;

    use super::*;
    use crate::block_filter_index::{
        BlockFilterIndex, INDEX_FILE_NAME, IndexRecord, encode_index_record,
    };
    use crate::chain::ChainName;
    use crate::chain_work::ChainWork;
    use crate::services::chain_view::{ChainPlace, PublishedChain};
    use crate::test_blocks::{genesis_header, mined_regtest_headers};

    fn entry(height: u32, header: BlockHeader) -> ChainEntry {
        ChainEntry {
            block_hash: header.block_hash(),
            header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 1,
            block_position: None,
            undo_position: None,
            place: ChainPlace::Active,
        }
    }

    /// The filter of a block without any script: zero elements.
    const EMPTY_FILTER: [u8; 1] = [0];

    fn record_of(entry: &ChainEntry) -> IndexRecord {
        IndexRecord {
            block_hash: entry.block_hash,
            height: entry.height,
            header: Hash256::double_sha256(&entry.height.to_le_bytes()),
            filter: EMPTY_FILTER.to_vec(),
        }
    }

    /// Two thousand headers of 32 bytes must not have two thousand filters read: past the first, the
    /// file is gone.
    #[test]
    fn derived_filter_headers_over_rest_read_one_filter() {
        let mut headers = vec![genesis_header()];
        headers.extend(mined_regtest_headers(2, 1));
        let entries: Vec<ChainEntry> = (0..)
            .zip(headers)
            .map(|(height, header)| entry(height, header))
            .collect();
        let chain = PublishedChain::new(ChainName::Regtest, None);
        chain.publish_all(&entries, Vec::new());
        let directory: PathBuf = crate::test_folders::own_folder()
            .join(format!("node-rest-filters-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(INDEX_FILE_NAME);
        let first_record = encode_index_record(&record_of(&entries[0]));
        let mut bytes = Vec::new();
        for entry in &entries {
            bytes.extend(encode_index_record(&record_of(entry)));
        }
        std::fs::write(&path, &bytes).unwrap();
        let index = BlockFilterIndex::open(&directory).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(u64::try_from(first_record.len()).unwrap())
            .unwrap();
        let (events, _receiver) = std::sync::mpsc::channel();
        let mut context = RpcContext::for_tests_on(chain, events);
        context.block_filter_index = Some(Arc::new(index));

        let given = headers_of(&context, "basic", &entries).unwrap();

        let expected: Vec<Hash256> = entries
            .iter()
            .map(|entry| record_of(entry).header)
            .collect();
        assert_eq!(given, expected);
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
