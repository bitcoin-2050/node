//! `scanblocks`: the blocks some scripts may appear in, looked for in the block filters.

use std::collections::BTreeSet;

use bitcoin2050_primitives::Block;
use serde_json::{Map, Value};

use super::blockchain::{display_hash, read_block_bytes, read_spent_coins};
use super::filters::{BASIC_FILTER_TYPE, filter_of_entry, refused};
use super::scan_coins::scan_objects_of;
use super::{require_tip, shutting_down};
use crate::block_filter_index::BlockFilterIndex;
use crate::rpc::answers::{Answer, NOTHING, boolean, hex, list, number, object};
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType, type_error};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::running_scan::{ACTION_PARAM, SCAN_OBJECTS_PARAM, ScanAction, ScanGuard};
use crate::rpc::scan_objects::WatchedScripts;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::ChainEntry;

/// The blocks whose filters are read before the scan looks at whether it goes on.
const BLOCKS_PER_STEP: u32 = 10_000;
const FALSE_POSITIVES_KEY: &str = "filter_false_positives";

const SCANBLOCKS_PARAMS: [ParamSpec; 6] = [
    ACTION_PARAM,
    SCAN_OBJECTS_PARAM,
    ParamSpec::optional(
        "start_height",
        ParamType::Number,
        "The first height to look at.",
    )
    .or_value("0"),
    ParamSpec::optional(
        "stop_height",
        ParamType::Number,
        "The last height to look at.",
    )
    .or_else_told("the last block"),
    ParamSpec::optional(
        "filtertype",
        ParamType::String,
        "Which filter: basic is the only one.",
    )
    .or_value("\"basic\""),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[ParamSpec::optional(
            FALSE_POSITIVES_KEY,
            ParamType::Bool,
            "Read each block found, and leave out those that hold none of the scripts.",
        )
        .or_value("false")]),
        "filter_false_positives: read each block found, and leave out those that hold none of the scripts",
    ),
];

const SCANBLOCKS_ANSWERS: &[Answer] = &[
    NOTHING.when("action is \"status\", and nothing runs"),
    object(
        "",
        &[&[
            number("from_height", "Where the scan began."),
            number("to_height", "Where the scan ended."),
            list(
                "relevant_blocks",
                &[hex("", "")],
                "The blocks that may hold one of the scripts.",
            ),
            boolean("completed", "Whether the scan went to its end."),
        ]],
        "",
    )
    .when("action is \"start\""),
    object(
        "",
        &[&[
            number("progress", "How far the scan is, out of 100."),
            number("current_height", "The height being read."),
        ]],
        "",
    )
    .when("action is \"status\", and a scan runs"),
    boolean("", "Whether a scan was stopped.").when("action is \"abort\""),
];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "scanblocks",
    category: Category::Blockchain,
    params: &SCANBLOCKS_PARAMS,
    answers: SCANBLOCKS_ANSWERS,
    summary: "Finds which blocks may pay some descriptors, or spend from them (it needs -blockfilterindex).\nA descriptor of several paths makes one descriptor for each of them: ten at least, and as many as take 4194304 characters together.",
    handler: scanblocks,
}];

fn scanblocks(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let scan = &scope.context.filter_scan;
    match ScanAction::of_call(scope)? {
        ScanAction::Abort => Ok(scan.abort()),
        ScanAction::Status => {
            let Some((progress_percent, height)) = scan.status() else {
                return Ok(Json::Null);
            };
            let mut object = JsonObject::new();
            object.push("progress", Json::unsigned(u64::from(progress_percent)));
            object.push("current_height", Json::unsigned(u64::from(height)));
            Ok(Json::Object(object))
        }
        ScanAction::Start => {
            let guard = scan.start()?;
            start_scan(scope, &guard)
        }
    }
}

/// Whether the blocks a filter names are read to leave out the false finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FalseFinds {
    Kept,
    LeftOut,
}

fn false_finds_of(scope: &CallScope<'_>) -> Result<FalseFinds, RpcError> {
    let nothing_asked = Map::new();
    let options = match scope.params.get(5) {
        Some(Value::Object(options)) => options,
        Some(_) | None => &nothing_asked,
    };
    match options.get(FALSE_POSITIVES_KEY) {
        None | Some(Value::Bool(false)) => Ok(FalseFinds::Kept),
        Some(Value::Bool(true)) => Ok(FalseFinds::LeftOut),
        Some(other) => Err(type_error(other, "bool")),
    }
}

/// Refuses any filter but the basic one, the only one there is.
fn check_filter_type(scope: &CallScope<'_>) -> Result<(), RpcError> {
    let filter_type = match scope.params.get(4) {
        Some(_) => scope.params.string(4)?,
        None => BASIC_FILTER_TYPE,
    };
    if filter_type == BASIC_FILTER_TYPE {
        return Ok(());
    }
    Err(RpcError::new(
        RpcErrorCode::InvalidAddressOrKey,
        "Unknown filtertype",
    ))
}

fn filter_index_of<'node>(scope: &CallScope<'node>) -> Result<&'node BlockFilterIndex, RpcError> {
    scope.context.block_filter_index.as_deref().ok_or_else(|| {
        RpcError::new(
            RpcErrorCode::MiscError,
            &format!("Index is not enabled for filtertype {BASIC_FILTER_TYPE}"),
        )
    })
}

/// The first and the last block to look at.
fn scanned_heights(scope: &CallScope<'_>) -> Result<(u32, u32), RpcError> {
    let tip = require_tip(scope.context)?;
    let height_at = |position: usize, default: u32, refusal: &str| {
        let height = scope.params.integer_or(position, i64::from(default))?;
        u32::try_from(height)
            .ok()
            .filter(|height| *height <= tip.height)
            .ok_or_else(|| RpcError::new(RpcErrorCode::MiscError, refusal))
    };
    let start_height = height_at(2, 0, "Invalid start_height")?;
    let stop_height = height_at(3, tip.height, "Invalid stop_height")?;
    if stop_height < start_height {
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Invalid stop_height",
        ));
    }
    Ok((start_height, stop_height))
}

fn start_scan(scope: &CallScope<'_>, guard: &ScanGuard<'_>) -> Result<Json, RpcError> {
    let scan_objects = scan_objects_of(scope)?;
    check_filter_type(scope)?;
    let false_finds = false_finds_of(scope)?;
    let index = filter_index_of(scope)?;
    let (start_height, stop_height) = scanned_heights(scope)?;
    let scan = FilterScan {
        scope,
        index,
        watched: WatchedScripts::of_objects(scan_objects, scope.context.chain_name())?,
        false_finds,
    };
    guard.note_height(start_height);
    let mut relevant_blocks = Vec::new();
    let mut is_complete = true;
    let mut scanned_height = start_height;
    let mut next_height = start_height;
    while next_height <= stop_height {
        if scope.context.chain.is_shutting_down() {
            return Err(shutting_down());
        }
        if guard.is_abort_asked() {
            is_complete = false;
            break;
        }
        let step_end = next_height.saturating_add(BLOCKS_PER_STEP).min(stop_height);
        for entry in scan.blocks_found(next_height, step_end)? {
            relevant_blocks.push(display_hash(&entry.block_hash));
        }
        scanned_height = step_end;
        guard.note_height(scanned_height);
        guard.note_progress(progress_at(start_height, scanned_height, stop_height));
        next_height = step_end.saturating_add(1);
    }
    let mut object = JsonObject::new();
    object.push("from_height", Json::unsigned(u64::from(start_height)));
    object.push("to_height", Json::unsigned(u64::from(scanned_height)));
    object.push("relevant_blocks", Json::Array(relevant_blocks));
    object.push("completed", Json::Bool(is_complete));
    Ok(Json::Object(object))
}

fn progress_at(start_height: u32, scanned_height: u32, stop_height: u32) -> u32 {
    let total = u64::from(stop_height.saturating_sub(start_height));
    let done = u64::from(scanned_height.saturating_sub(start_height));
    let percent = done.saturating_mul(100).checked_div(total).unwrap_or(100);
    u32::try_from(percent).unwrap_or(100)
}

/// A branch of fewer blocks and more work took the place of the one that the scan began on.
fn gone_from_the_chain(height: u32) -> RpcError {
    let reason = format!("The chain has no block at height {height} any more: scan again");
    RpcError::new(RpcErrorCode::MiscError, &reason)
}

/// What a scan looks for, and where.
struct FilterScan<'scan> {
    scope: &'scan CallScope<'scan>,
    index: &'scan BlockFilterIndex,
    watched: WatchedScripts,
    false_finds: FalseFinds,
}

impl FilterScan<'_> {
    /// The blocks from `first_height` to `last_height` that may hold a script looked for. A filter that the index lacks
    /// ends the scan: a block left out without a word is a payment that its owner never hears of.
    fn blocks_found(
        &self,
        first_height: u32,
        last_height: u32,
    ) -> Result<Vec<ChainEntry>, RpcError> {
        let queries: Vec<&[u8]> = self.watched.scripts().collect();
        let mut matching = Vec::new();
        for height in first_height..=last_height {
            let chain = &self.scope.context.chain;
            let entry = chain
                .active_at(height)
                .ok_or_else(|| gone_from_the_chain(height))?;
            let (filter, _header) = filter_of_entry(self.index, chain, &entry)
                .map_err(|refusal| refused(&refusal, BASIC_FILTER_TYPE))?;
            if filter.matches_any(&queries) {
                matching.push(entry);
            }
        }
        if self.false_finds == FalseFinds::Kept {
            return Ok(matching);
        }
        let mut found = Vec::with_capacity(matching.len());
        for entry in matching {
            if self.holds_a_script(&entry)? {
                found.push(entry);
            }
        }
        Ok(found)
    }

    /// Whether the block of `entry` pays to a script looked for, or spends from one.
    fn holds_a_script(&self, entry: &ChainEntry) -> Result<bool, RpcError> {
        let block_bytes = read_block_bytes(self.scope, entry)?;
        let block = Block::decode_exact(&block_bytes).map_err(|_damaged| {
            RpcError::new(RpcErrorCode::MiscError, "Block not found on disk")
        })?;
        let mut scripts: BTreeSet<&[u8]> = BTreeSet::new();
        for transaction in &block.transactions {
            for output in &transaction.outputs {
                scripts.insert(&output.script_pubkey);
            }
        }
        let spent_coins = read_spent_coins(self.scope, entry)?;
        for coin in &spent_coins {
            scripts.insert(&coin.script_pubkey);
        }
        Ok(scripts.iter().any(|script| self.watched.contains(script)))
    }
}
