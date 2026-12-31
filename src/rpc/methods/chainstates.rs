//! `getchainstates` and `getblockchaininfo`'s `backgroundvalidation`.

use bitcoin2050_block_template::template_json::target_hex;
use bitcoin2050_primitives::BlockHash;

use super::blockchain::{best_header_height, display_hash, guess_verification_progress};
use super::require_tip;
use crate::chainstate_share::ChainstateRole;
use crate::rpc::answers::{Answer, list, number, object};
use crate::rpc::context::RpcContext;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::ParamSpec;
use crate::rpc::protocol::RpcError;
use crate::rpc::shared_answers::CHAINSTATE;
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::rpc::transaction_json::difficulty_of;
use crate::services::chain_view::{ChainEntry, PublishedChain};
use crate::services::chainstates::{ChainstatesPublication, SnapshotChainstates};
use crate::snapshot_load::pinned_chain_transaction_count;

/// The genesis block holds one transaction, its coinbase: the count of a background chainstate
/// standing on it before its session published anything.
const GENESIS_TRANSACTION_COUNT: u64 = 1;

const NO_PARAMS: [ParamSpec; 0] = [];

const GETCHAINSTATES_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("headers", "How many headers are known."),
        list(
            "chainstates",
            &[object("", &[&CHAINSTATE], "")],
            "The chains held, that of most work last.",
        ),
    ]],
    "",
)];

/// The methods of this module.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "getchainstates",
    category: Category::Blockchain,
    params: &NO_PARAMS,
    answers: GETCHAINSTATES_ANSWERS,
    summary: "Tells of each chain that the node validates: one, or two while it checks a snapshot.",
    handler: getchainstates,
}];

/// Where a chainstate stands: its tip, and its chain's transactions up to it.
struct ChainstateTip {
    entry: ChainEntry,
    median_time_past: u32,
    chain_transaction_count: u64,
}

fn getchainstates(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let tip = require_tip(scope.context)?;
    let header_height = best_header_height(scope.context, &tip);
    let publication = scope.context.chain.chainstates();
    let mut chainstates = Vec::new();
    let historical = publication
        .as_ref()
        .and_then(ChainstatesPublication::historical);
    let resumed_count = publication
        .as_ref()
        .and_then(ChainstatesPublication::resumed_transaction_count);
    let background_tip =
        historical.and_then(|snapshot| background_tip_of(scope.context, snapshot, resumed_count));
    if let Some(background_tip) = background_tip {
        let caches = cache_bytes(publication.as_ref(), ChainstateRole::Background);
        let mut object = chainstate_json(scope, &background_tip, header_height, caches);
        object.push("validated", Json::Bool(true));
        chainstates.push(Json::Object(object));
    }
    chainstates.push(Json::Object(active_chainstate_json(
        scope,
        &tip,
        header_height,
        publication.as_ref(),
    )));
    let mut object = JsonObject::new();
    object.push("headers", Json::unsigned(u64::from(header_height)));
    object.push("chainstates", Json::Array(chainstates));
    Ok(Json::Object(object))
}

/// The active chainstate, the most-work one, shown last.
fn active_chainstate_json(
    scope: &CallScope<'_>,
    tip: &ChainEntry,
    best_header_height: u32,
    publication: Option<&ChainstatesPublication>,
) -> JsonObject {
    let chain = &scope.context.chain;
    let chain_name = scope.context.chain_name();
    let pinned = |block_hash: &BlockHash| pinned_chain_transaction_count(chain_name, block_hash);
    let active_tip = ChainstateTip {
        entry: *tip,
        median_time_past: chain.median_time_past(tip),
        chain_transaction_count: chain.chain_transaction_count_at(tip.height, pinned),
    };
    let caches = cache_bytes(publication, ChainstateRole::Active);
    let mut object = chainstate_json(scope, &active_tip, best_header_height, caches);
    if let Some(snapshot) = publication.and_then(ChainstatesPublication::snapshot) {
        object.push(
            "snapshot_blockhash",
            display_hash(&snapshot.base.block_hash),
        );
    }
    let is_validated = publication.is_none_or(ChainstatesPublication::is_active_validated);
    object.push("validated", Json::Bool(is_validated));
    object
}

/// What is said of a chainstate before `snapshot_blockhash` and `validated`, in this order.
fn chainstate_json(
    scope: &CallScope<'_>,
    chainstate_tip: &ChainstateTip,
    best_header_height: u32,
    (coins_db_cache_bytes, coins_tip_cache_bytes): (u64, u64),
) -> JsonObject {
    let entry = &chainstate_tip.entry;
    let progress = guess_verification_progress(
        scope.context.chain_name(),
        chainstate_tip.chain_transaction_count,
        entry,
        best_header_height,
    );
    let mut object = JsonObject::new();
    object.push("blocks", Json::unsigned(u64::from(entry.height)));
    object.push("bestblockhash", display_hash(&entry.block_hash));
    object.push("bits", Json::String(format!("{:08x}", entry.header.bits)));
    object.push("target", Json::String(target_hex(entry.header.bits)));
    object.push("difficulty", Json::real(difficulty_of(entry.header.bits)));
    object.push("verificationprogress", Json::real(progress));
    object.push("coins_db_cache_bytes", Json::unsigned(coins_db_cache_bytes));
    object.push(
        "coins_tip_cache_bytes",
        Json::unsigned(coins_tip_cache_bytes),
    );
    object
}

/// The caches the node shows for `role`; the whole split when nothing is published.
fn cache_bytes(publication: Option<&ChainstatesPublication>, role: ChainstateRole) -> (u64, u64) {
    publication.map_or((0, 0), |published| published.cache_bytes_of(role))
}

/// The validation of the blocks under a snapshot, while it goes on.
pub(crate) struct BackgroundValidation {
    snapshot_height: u32,
    tip: ChainstateTip,
    progress: f64,
}

impl BackgroundValidation {
    pub(crate) fn snapshot_height(&self) -> u32 {
        self.snapshot_height
    }

    pub(crate) fn height(&self) -> u32 {
        self.tip.entry.height
    }
}

pub(crate) fn background_validation(context: &RpcContext) -> Option<BackgroundValidation> {
    let publication = context.chain.chainstates()?;
    let historical = publication.historical()?;
    let resumed_count = publication.resumed_transaction_count();
    let tip = background_tip_of(context, historical, resumed_count)?;
    let progress = background_progress(
        tip.chain_transaction_count,
        historical.base_chain_transaction_count,
    );
    Some(BackgroundValidation {
        snapshot_height: historical.base.height,
        tip,
        progress,
    })
}

/// `getblockchaininfo`'s `backgroundvalidation`, while a historical chainstate exists.
pub(crate) fn background_validation_json(context: &RpcContext) -> Option<Json> {
    let background = background_validation(context)?;
    let entry = &background.tip.entry;
    let mut object = JsonObject::new();
    object.push(
        "snapshotheight",
        Json::unsigned(u64::from(background.snapshot_height)),
    );
    object.push("blocks", Json::unsigned(u64::from(entry.height)));
    object.push("bestblockhash", display_hash(&entry.block_hash));
    object.push(
        "mediantime",
        Json::unsigned(u64::from(background.tip.median_time_past)),
    );
    object.push(
        "chainwork",
        Json::String(format!("{:064x}", entry.chain_work.as_u128())),
    );
    object.push("verificationprogress", Json::real(background.progress));
    Some(Json::Object(object))
}

/// The background tip's transactions over the base block's, 0 when either is unknown.
fn background_progress(background_count: u64, base_count: Option<u64>) -> f64 {
    let Some(base_count) = base_count.filter(|count| *count > 0) else {
        return 0.0;
    };
    if background_count == 0 {
        return 0.0;
    }
    #[expect(clippy::cast_precision_loss, reason = "a ratio of two counts")]
    let progress = background_count as f64 / base_count as f64;
    progress
}

/// The background chainstate's tip: its session's published chain once it published, else the block
/// it resumed from, read from the active chain's headers, which start at the genesis block, and whose chain has `resumed_count` transactions.
fn background_tip_of(
    context: &RpcContext,
    historical: &SnapshotChainstates,
    resumed_count: Option<u64>,
) -> Option<ChainstateTip> {
    let background_chain: &PublishedChain = &historical.background_chain;
    if let Some(entry) = background_chain.tip() {
        return Some(ChainstateTip {
            entry,
            median_time_past: background_chain.median_time_past(&entry),
            chain_transaction_count: background_chain
                .chain_transaction_count_at(entry.height, |_| None),
        });
    }
    let active_chain = &context.chain;
    let entry = active_chain.active_at(historical.resumed_height)?;
    let known_without_an_index = if entry.height == 0 {
        GENESIS_TRANSACTION_COUNT
    } else {
        0
    };
    Some(ChainstateTip {
        entry,
        median_time_past: active_chain.median_time_past(&entry),
        chain_transaction_count: resumed_count.unwrap_or(known_without_an_index),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::background_progress;
    use crate::coins_cache::DbCache;
    use crate::rpc::context::RpcContext;
    use crate::rpc::json::Json;
    use crate::rpc::protocol::{JsonRpcVersion, RpcCall, RpcError};
    use crate::rpc::table::MethodTable;
    use crate::services::chainstates::{ChainstatesPublication, HistoryValidation};

    fn call(context: &RpcContext, method: &str) -> Result<Json, RpcError> {
        let call = RpcCall {
            call_id: None,
            method: method.to_owned(),
            params: json!([]),
            version: JsonRpcVersion::Legacy,
        };
        MethodTable::standard().execute(context, &call)
    }

    fn rendered(context: &RpcContext, method: &str) -> serde_json::Value {
        let text = call(context, method).unwrap().to_compact_string();
        serde_json::from_str(&text).unwrap()
    }

    /// A context whose active chainstate stands on a snapshot at the genesis block.
    fn context_with_snapshot() -> (RpcContext, ChainstatesPublication) {
        RpcContext::for_tests_on_snapshot(0)
    }

    /// Two chainstates: the historical one first, validated, then
    /// the snapshot's, not validated, naming its base block.
    #[test]
    fn passing_two_chainstates_are_shown() {
        let (context, _publication) = context_with_snapshot();
        let genesis = context.chain.active_at(0).unwrap();
        let genesis_hash = genesis.block_hash.as_hash().to_display_hex();

        let answer = rendered(&context, "getchainstates");

        assert_eq!(answer["headers"], json!(0));
        let chainstates = answer["chainstates"].as_array().unwrap();
        assert_eq!(chainstates.len(), 2);
        let historical = chainstates[0].as_object().unwrap();
        let keys: Vec<&str> = historical.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "blocks",
                "bestblockhash",
                "bits",
                "target",
                "difficulty",
                "verificationprogress",
                "coins_db_cache_bytes",
                "coins_tip_cache_bytes",
                "validated"
            ]
        );
        assert_eq!(historical["validated"], json!(true));
        assert_eq!(historical["coins_tip_cache_bytes"], json!(23_068_672));
        let active = chainstates[1].as_object().unwrap();
        assert_eq!(active["snapshot_blockhash"], json!(genesis_hash));
        assert_eq!(active["validated"], json!(false));
        assert_eq!(active["coins_tip_cache_bytes"], json!(438_304_768));
    }

    /// `getblockchaininfo` carries `backgroundvalidation` while the history is validated.
    #[test]
    fn passing_getblockchaininfo_shows_the_background_validation() {
        let (context, _publication) = context_with_snapshot();

        let answer = rendered(&context, "getblockchaininfo");

        let background = answer["backgroundvalidation"].as_object().unwrap();
        let keys: Vec<&str> = background.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "snapshotheight",
                "blocks",
                "bestblockhash",
                "mediantime",
                "chainwork",
                "verificationprogress"
            ]
        );
        assert_eq!(background["snapshotheight"], json!(0));
        assert_eq!(background["verificationprogress"], json!(0.5));
    }

    /// The session of the history has not published its chain yet: whoever asks sees how far it came before, and not a history that starts again.
    #[test]
    fn breaking_a_history_that_goes_on_is_never_said_to_start_again() {
        let (context, publication) = context_with_snapshot();
        publication.tell_resumed_transactions(2);

        let answer = rendered(&context, "getblockchaininfo");

        // The snapshot has two transactions under it.
        let background = &answer["backgroundvalidation"];
        assert_eq!(background["verificationprogress"].as_f64(), Some(1.0));
    }

    /// A node without a snapshot shows one validated chainstate, no snapshot block, and no
    /// `backgroundvalidation`.
    #[test]
    fn neutral_a_single_chainstate_shows_no_background() {
        let context = RpcContext::for_tests();
        let sizes = DbCache::from_mebibytes(450).sizes();
        context
            .chain
            .publish_chainstates(ChainstatesPublication::single(sizes));

        let chainstates = rendered(&context, "getchainstates");
        let information = rendered(&context, "getblockchaininfo");

        let list = chainstates["chainstates"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["validated"], json!(true));
        assert!(list[0].get("snapshot_blockhash").is_none());
        assert_eq!(list[0]["coins_tip_cache_bytes"], json!(sizes.coins_bytes));
        assert!(information.get("backgroundvalidation").is_none());
    }

    /// Once the snapshot is validated, the node shows its chainstate alone, validated, still naming
    /// its base block until the next start.
    #[test]
    fn inverse_a_validated_snapshot_shows_one_validated_chainstate() {
        let (context, publication) = context_with_snapshot();

        publication.set_validation(HistoryValidation::Validated);
        let chainstates = rendered(&context, "getchainstates");
        let information = rendered(&context, "getblockchaininfo");

        let list = chainstates["chainstates"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["validated"], json!(true));
        assert!(list[0].get("snapshot_blockhash").is_some());
        assert!(information.get("backgroundvalidation").is_none());
    }

    /// The progress is the background tip's transactions over the base block's.
    #[test]
    fn derived_the_progress_is_the_share_of_the_base_blocks_transactions() {
        assert!((background_progress(167, Some(334)) - 0.5).abs() < f64::EPSILON);
        assert!((background_progress(334, Some(334)) - 1.0).abs() < f64::EPSILON);
    }

    /// An unknown base count gives no progress.
    #[test]
    fn breaking_an_unknown_count_gives_no_progress() {
        assert!(background_progress(167, None).abs() < f64::EPSILON);
        assert!(background_progress(167, Some(0)).abs() < f64::EPSILON);
        assert!(background_progress(0, Some(334)).abs() < f64::EPSILON);
    }
}
