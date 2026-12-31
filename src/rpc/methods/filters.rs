//! `getblockfilter` and `getindexinfo`.1 answers them, on the node's basic block filter index
//! ([`crate::block_filter_index`]).

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::address_lookups::has_every_block;
use crate::address_index::ADDRESS_INDEX_NAME;
use crate::block_filter::BasicFilter;
use crate::block_filter_index::{BASIC_FILTER_INDEX_NAME, BlockFilterIndex};
use crate::coin_stats_index::COIN_STATS_INDEX_NAME;
use crate::index_progress::IndexSummary;
use crate::rpc::answers::{Answer, boolean, hex, map, number, object, text};
use crate::rpc::json::{Json, JsonObject, hex_string, reversed_hex_string};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus, PublishedChain};
use crate::transaction_index::{SPENDER_INDEX_NAME, TRANSACTION_INDEX_NAME};

/// The one filter type the node knows.
pub const BASIC_FILTER_TYPE: &str = "basic";

const GETBLOCKFILTER_PARAMS: [ParamSpec; 2] = [
    ParamSpec::required("blockhash", ParamType::Hex, "The block."),
    ParamSpec::optional(
        "filtertype",
        ParamType::String,
        "Which filter: basic is the only one.",
    )
    .or_value("\"basic\""),
];

const GETINDEXINFO_PARAMS: [ParamSpec; 1] = [ParamSpec::optional(
    "index_name",
    ParamType::String,
    "The only index to tell of.",
)];

const GETBLOCKFILTER_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        hex("filter", "The filter, in hexadecimal."),
        hex("header", "The header of the filter, in hexadecimal."),
    ]],
    "",
)];

const GETINDEXINFO_ANSWERS: &[Answer] = &[map(
    "",
    &object(
        "",
        &[&[
            boolean("synced", "Whether it has reached the end of the chain."),
            number(
                "best_block_height",
                "The height that the index has reached.",
            ),
            text(
                "stopped_by",
                "Why it goes no further, when something is wrong.",
            )
            .if_any(),
        ]],
        "",
    ),
    "",
)];

/// The filter methods.
pub const METHODS: &[MethodSpec] = &[
    MethodSpec {
        name: "getblockfilter",
        category: Category::Blockchain,
        params: &GETBLOCKFILTER_PARAMS,
        answers: GETBLOCKFILTER_ANSWERS,
        summary: "Gives the filter of a block (BIP157), which needs -blockfilterindex.",
        handler: getblockfilter,
    },
    MethodSpec {
        name: "getindexinfo",
        category: Category::Util,
        params: &GETINDEXINFO_PARAMS,
        answers: GETINDEXINFO_ANSWERS,
        summary: "Tells how far each index of the node is.",
        handler: getindexinfo,
    },
];

/// Why a filter could not be given: the code and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterRefusal {
    /// The filter type is not `basic`.
    UnknownType,
    /// `-blockfilterindex` is off.
    IndexNotEnabled,
    /// The block is unknown.
    BlockNotFound,
    /// The block was never connected to the active chain.
    NotConnected,
    /// The index has not reached it yet.
    StillIndexing,
    /// It should be there and is not.
    Corrupted,
}

/// The filter and header of the block `block_hash` names, with the refusals in the order
/// (`getblockfilter`, `rest_block_filter`).
///
/// # Errors
///
/// [`FilterRefusal`].
pub fn filter_of(
    index: Option<&BlockFilterIndex>,
    chain: &PublishedChain,
    filter_type: &str,
    block_hash: &BlockHash,
) -> Result<(Vec<u8>, Hash256), FilterRefusal> {
    if filter_type != BASIC_FILTER_TYPE {
        return Err(FilterRefusal::UnknownType);
    }
    let index = index.ok_or(FilterRefusal::IndexNotEnabled)?;
    let entry = chain
        .entry_of(block_hash)
        .ok_or(FilterRefusal::BlockNotFound)?;
    let (filter, header) = filter_of_entry(index, chain, &entry)?;
    Ok((filter.encoded().to_vec(), header))
}

/// The filter and header of a block of the chain, awaited when the index is about to have it.
///
/// # Errors
///
/// [`FilterRefusal::NotConnected`], [`FilterRefusal::StillIndexing`] or [`FilterRefusal::Corrupted`].
pub(super) fn filter_of_entry(
    index: &BlockFilterIndex,
    chain: &PublishedChain,
    entry: &ChainEntry,
) -> Result<(BasicFilter, Hash256), FilterRefusal> {
    if let Some(found) = index.lookup(&entry.block_hash) {
        return Ok(found);
    }
    let is_index_ready = chain
        .tip()
        .is_some_and(|tip| index.wait_until_synced_to(&tip));
    if let Some(found) = index.lookup(&entry.block_hash) {
        return Ok(found);
    }
    if !was_connected(entry) {
        return Err(FilterRefusal::NotConnected);
    }
    if !is_index_ready {
        return Err(FilterRefusal::StillIndexing);
    }
    Err(FilterRefusal::Corrupted)
}

/// On the active chain, or a valid fork.
fn was_connected(entry: &ChainEntry) -> bool {
    match entry.place {
        ChainPlace::Active | ChainPlace::OffChain(OffChainStatus::ValidFork) => true,
        ChainPlace::OffChain(
            OffChainStatus::Invalid | OffChainStatus::HeadersOnly | OffChainStatus::ValidHeaders,
        ) => false,
    }
}

/// The message for a refusal; `getblockfilter`'s code with it.
#[must_use]
pub fn refusal_message(refusal: &FilterRefusal, filter_type: &str) -> (RpcErrorCode, String) {
    let not_found = "Filter not found.";
    match refusal {
        FilterRefusal::UnknownType => (
            RpcErrorCode::InvalidAddressOrKey,
            "Unknown filtertype".to_owned(),
        ),
        FilterRefusal::IndexNotEnabled => (
            RpcErrorCode::MiscError,
            format!("Index is not enabled for filtertype {filter_type}"),
        ),
        FilterRefusal::BlockNotFound => (
            RpcErrorCode::InvalidAddressOrKey,
            "Block not found".to_owned(),
        ),
        FilterRefusal::NotConnected => (
            RpcErrorCode::InvalidAddressOrKey,
            format!("{not_found} Block was not connected to active chain."),
        ),
        FilterRefusal::StillIndexing => (
            RpcErrorCode::MiscError,
            format!("{not_found} Block filters are still in the process of being indexed."),
        ),
        FilterRefusal::Corrupted => (
            RpcErrorCode::InternalError,
            format!("{not_found} This error is unexpected and indicates index corruption."),
        ),
    }
}

/// The error of a call that `refusal` ends.
pub(super) fn refused(refusal: &FilterRefusal, filter_type: &str) -> RpcError {
    let (code, message) = refusal_message(refusal, filter_type);
    RpcError::new(code, &message)
}

fn getblockfilter(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let hash_bytes = scope.params.hash(0, "blockhash")?;
    let block_hash = BlockHash::from_hash(Hash256::from_bytes(hash_bytes));
    let filter_type = match scope.params.get(1) {
        None | Some(serde_json::Value::Null) => BASIC_FILTER_TYPE,
        Some(_) => scope.params.string(1)?,
    };
    let index = scope.context.block_filter_index.as_deref();
    let (filter, header) = filter_of(index, &scope.context.chain, filter_type, &block_hash)
        .map_err(|refusal| refused(&refusal, filter_type))?;
    let mut answer = JsonObject::new();
    answer.push("filter", Json::String(hex_string(&filter)));
    answer.push(
        "header",
        Json::String(reversed_hex_string(header.as_bytes())),
    );
    Ok(Json::Object(answer))
}

fn getindexinfo(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let wanted_name = match scope.params.get(0) {
        None | Some(serde_json::Value::Null) => "",
        Some(_) => scope.params.string(0)?,
    };
    let tip_height = scope.context.chain.tip().map_or(0, |tip| tip.height);
    // In the order in which programs expect them: the transactions first, the block filters last.
    let mut told = Vec::new();
    if let Some(index) = scope.context.transaction_index.as_deref() {
        told.push(IndexTold {
            name: TRANSACTION_INDEX_NAME,
            summary: index.summary().beside_a_tip_at(tip_height),
            stopped_by: index.why_it_stays(),
        });
    }
    if let Some(index) = scope.context.coin_stats_index.as_deref() {
        told.push(IndexTold {
            name: COIN_STATS_INDEX_NAME,
            summary: index.summary().beside_a_tip_at(tip_height),
            stopped_by: index.why_it_stays(),
        });
    }
    if let Some(index) = scope.context.spender_index.as_deref() {
        told.push(IndexTold {
            name: SPENDER_INDEX_NAME,
            summary: index.summary().beside_a_tip_at(tip_height),
            stopped_by: index.why_it_stays(),
        });
    }
    if let Some(index) = scope.context.chain.address_index() {
        let whole_up_to = index.whole_up_to().map_or(0, |best| best.height);
        told.push(IndexTold {
            name: ADDRESS_INDEX_NAME,
            summary: IndexSummary {
                is_synced: has_every_block(scope.context) == Some(true),
                best_block_height: whole_up_to,
            },
            stopped_by: index
                .why_it_stopped()
                .or_else(|| index.why_old_blocks_stay_out()),
        });
    }
    if let Some(index) = scope.context.block_filter_index.as_deref() {
        told.push(IndexTold {
            name: BASIC_FILTER_INDEX_NAME,
            summary: index.summary().beside_a_tip_at(tip_height),
            stopped_by: index.why_it_stays(),
        });
    }
    let mut answer = JsonObject::new();
    for index in told {
        if wanted_name.is_empty() || wanted_name == index.name {
            answer.push(index.name, index.to_json());
        }
    }
    Ok(Json::Object(answer))
}

/// What `getindexinfo` says of one index.
struct IndexTold {
    name: &'static str,
    summary: IndexSummary,
    /// Why it goes no further, when something stops it: the caller would wait for an index that never comes.
    stopped_by: Option<String>,
}

impl IndexTold {
    fn to_json(&self) -> Json {
        let mut entry = JsonObject::new();
        entry.push("synced", Json::Bool(self.summary.is_synced));
        entry.push(
            "best_block_height",
            Json::unsigned(u64::from(self.summary.best_block_height)),
        );
        if let Some(reason) = &self.stopped_by {
            entry.push("stopped_by", Json::String(reason.clone()));
        }
        Json::Object(entry)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use super::*;
    use crate::rpc::context::RpcContext;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
    use crate::rpc::table::MethodTable;

    fn call(context: &RpcContext, method: &str, params: Value) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params,
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    /// A context on the regtest genesis block whose filter index is opened, empty, in a fresh
    /// directory.
    fn context_with_index(name: &str) -> (RpcContext, std::path::PathBuf) {
        let directory = crate::test_folders::own_folder().join(format!(
            "bitcoin2050-filters-rpc-{name}-{}",
            std::process::id()
        ));
        drop(std::fs::remove_dir_all(&directory));
        let index = BlockFilterIndex::open(&directory).unwrap();
        let mut context = RpcContext::for_tests();
        context.block_filter_index = Some(Arc::new(index));
        (context, directory)
    }

    fn genesis_hash_text(context: &RpcContext) -> String {
        let tip = context.chain.tip().unwrap();
        reversed_hex_string(tip.block_hash.as_hash().as_bytes())
    }

    /// With the index kept, `getindexinfo` lists it under the name with its progress.
    #[test]
    fn passing_getindexinfo_lists_the_basic_filter_index_when_kept() {
        let (context, directory) = context_with_index("info");

        let answer = call(&context, "getindexinfo", json!([])).unwrap();

        let Json::Object(object) = answer else {
            panic!("an object");
        };
        let Some(Json::Object(entry)) = object.get(BASIC_FILTER_INDEX_NAME) else {
            panic!("the index's entry");
        };
        assert_eq!(entry.get("synced"), Some(&Json::Bool(false)));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// Without `-blockfilterindex`, `getblockfilter` is refused with the code and text.
    #[test]
    fn breaking_getblockfilter_without_the_index_is_refused() {
        let context = RpcContext::for_tests();
        let hash_text = genesis_hash_text(&context);

        let refused = call(&context, "getblockfilter", json!([hash_text])).unwrap_err();

        assert_eq!(
            refused,
            RpcError::new(
                RpcErrorCode::MiscError,
                "Index is not enabled for filtertype basic"
            )
        );
    }

    /// Without an index, `getindexinfo` answers an empty object, as before.
    #[test]
    fn neutral_getindexinfo_without_an_index_is_an_empty_object() {
        let context = RpcContext::for_tests();

        let answer = call(&context, "getindexinfo", json!([])).unwrap();

        assert_eq!(answer, Json::Object(JsonObject::new()));
    }

    /// Naming another index lists nothing, the basic filter index left out.
    #[test]
    fn inverse_getindexinfo_naming_another_index_is_empty() {
        let (context, directory) = context_with_index("other");

        let answer = call(&context, "getindexinfo", json!(["txindex"])).unwrap();

        assert_eq!(answer, Json::Object(JsonObject::new()));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A filter type the node does not know is refused before the index is even looked at.
    #[test]
    fn derived_an_unknown_filter_type_is_refused_first() {
        let context = RpcContext::for_tests();
        let hash_text = genesis_hash_text(&context);

        let refused = call(&context, "getblockfilter", json!([hash_text, "extended"])).unwrap_err();

        assert_eq!(
            refused,
            RpcError::new(RpcErrorCode::InvalidAddressOrKey, "Unknown filtertype")
        );
    }
}
