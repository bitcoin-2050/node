//! `loadtxoutset`: a snapshot of the unspent outputs takes the place of those of the node, which validates the history under it afterwards.

use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin2050_snapshot::{
    MetadataError, ReadError, SnapshotAnchor, SnapshotMetadata, SnapshotReader, pinned_anchors,
};
use bitcoin2050_utxo_store::held_files;
use bitcoin2050_validation::chain::ChainTip;

use super::blockchain::display_hash;
use super::dump_coins::written_network;
use super::network::node_to_dial;
use super::{shutting_down, warmup_of};
use crate::address_index;
use crate::clock::Instant;
use crate::rpc::answers::{Answer, hex, number, object, text};
use crate::rpc::context::RpcContext;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::{ChainEntry, ChainPlace, OffChainStatus};
use crate::services::requests::{AddNodeCommand, LocalRequest};
use crate::snapshot_load::{LoadedSnapshot, chain_name_of};
use crate::snapshot_switch::{AskedSwitch, SnapshotLoading, load_beside_until_stop};
use crate::sync::NetworkActivity;

/// How often who waits for the node on its new chain looks whether it stops.
const LOOK_INTERVAL: Duration = Duration::from_millis(200);

const MORE_THAN_ONCE: &str = "Can't activate a snapshot-based chainstate more than once";
const FORKED_HEADERS: &str = "A forked headers-chain with more work than the chain with the snapshot base block header exists. Please proceed to sync without AssumeUtxo.";
const MEMPOOL_NOT_EMPTY: &str = "Can't activate a snapshot when mempool not empty";
const NOT_ENOUGH_WORK: &str = "Population failed: Work does not exceed active chainstate";
const NOT_WHILE_IT_RUNS: &str =
    "This node takes a snapshot at its first start alone, with -snapshot";

const LOAD_PARAMS: [ParamSpec; 1] = [ParamSpec::required(
    "path",
    ParamType::String,
    "Where the file of the snapshot is; a path that is not whole starts in the data directory.",
)];

const LOADTXOUTSET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("coins_loaded", "How many coins the snapshot gave."),
        hex("tip_hash", "The block that the snapshot was taken after."),
        number("base_height", "The height of that block."),
        text("path", "Where the file is."),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "loadtxoutset",
    category: Category::Blockchain,
    params: &LOAD_PARAMS,
    answers: LOADTXOUTSET_ANSWERS,
    summary: "Takes the coins of a snapshot, a file that dumptxoutset wrote.\nIts coins are checked against the hash that this node knows for its block, then take the place of those of the node, which goes on from there to the tip of the network. Meanwhile, it downloads and validates the history before that block in the background.\nThe node goes on while the file is read. It then leaves its peers for a moment, and calls them again.",
    handler: loadtxoutset,
}];

/// Why the snapshot is not loaded.
enum NotLoaded {
    /// Told with the path of the file.
    Refused(String),
    /// Something else than the snapshot.
    Failed(RpcError),
}

impl From<RpcError> for NotLoaded {
    fn from(error: RpcError) -> NotLoaded {
        NotLoaded::Failed(error)
    }
}

impl NotLoaded {
    fn told_with(self, path: &Path) -> RpcError {
        match self {
            NotLoaded::Refused(reason) => RpcError::new(
                RpcErrorCode::InternalError,
                &format!(
                    "Unable to load UTXO snapshot: {reason}. ({})",
                    path.display()
                ),
            ),
            NotLoaded::Failed(error) => error,
        }
    }
}

fn refused(reason: &str) -> NotLoaded {
    NotLoaded::Refused(reason.to_owned())
}

fn loadtxoutset(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let directory = scope.context.data_directory.as_deref();
    let path: PathBuf = directory
        .unwrap_or_else(|| Path::new("."))
        .join(scope.params.string(0)?);
    // Before the file is read, which may take minutes: the node could not open its chain on the snapshot.
    address_index::refuse_a_snapshot(&scope.context.chain)
        .map_err(|refusal| NotLoaded::Refused(refusal.to_string()).told_with(&path))?;
    let metadata = metadata_of(scope, &path)?;
    let loaded = load(scope, &path, &metadata).map_err(|why| why.told_with(&path))?;
    let mut answer = JsonObject::new();
    answer.push("coins_loaded", Json::unsigned(loaded.coin_count));
    answer.push("tip_hash", display_hash(&loaded.base.block_hash));
    answer.push("base_height", Json::unsigned(u64::from(loaded.base.height)));
    answer.push("path", Json::String(path.display().to_string()));
    Ok(Json::Object(answer))
}

/// The start of the file at `path`, once it is a snapshot of the network of this node.
fn metadata_of(scope: &CallScope<'_>, path: &Path) -> Result<SnapshotMetadata, RpcError> {
    let file = held_files::open(path).map_err(|error| {
        crate::log_warning!("{} is not opened: {error}", path.display());
        let told = format!("Couldn't open file {} for reading.", path.display());
        RpcError::new(RpcErrorCode::InvalidParameter, &told)
    })?;
    let unparsed = |reason: &str| {
        let told = format!("Unable to parse metadata: {reason}");
        RpcError::new(RpcErrorCode::DeserializationError, &told)
    };
    let reader =
        SnapshotReader::open(file).map_err(|error| unparsed(&why_not_a_snapshot(&error)))?;
    let metadata = *reader.metadata();
    let network = written_network(scope.context.chain_name())?;
    if metadata.network != network {
        return Err(unparsed(&format!(
            "The network of the snapshot ({}) does not match the network of this node ({}).",
            chain_name_of(metadata.network),
            chain_name_of(network)
        )));
    }
    Ok(metadata)
}

fn why_not_a_snapshot(error: &ReadError) -> String {
    match error {
        ReadError::Metadata(MetadataError::BadMagic { .. }) => {
            "Invalid UTXO set snapshot magic bytes. Please check if this is indeed a snapshot file or if you are using an outdated snapshot format.".to_owned()
        }
        ReadError::Metadata(MetadataError::UnsupportedVersion { found }) => {
            format!("Version of snapshot {found} does not match any of the supported versions.")
        }
        ReadError::Metadata(MetadataError::UnknownNetwork { .. }) => {
            "This snapshot has been created for an unrecognized network. This could be a custom signet, a new testnet or possibly caused by data corruption.".to_owned()
        }
        other => other.to_string(),
    }
}

/// Loads the snapshot, has the node start again on it, and waits until it is there.
fn load(
    scope: &CallScope<'_>,
    path: &Path,
    metadata: &SnapshotMetadata,
) -> Result<LoadedSnapshot, NotLoaded> {
    let requests = &scope.context.requests;
    let switch = requests.snapshot_switch();
    let loading = switch
        .start_loading()
        .ok_or_else(|| refused(MORE_THAN_ONCE))?;
    let place = switch.place().ok_or_else(|| refused(NOT_WHILE_IT_RUNS))?;
    let anchor = anchor_to_load(scope, metadata, place.trusted)?;
    let chain = scope.context.chain_name();
    let is_stopping = || is_stopping(scope.context);
    let loaded = load_beside_until_stop(path, &place.persistence, chain, anchor, &is_stopping)
        .ok_or_else(shutting_down)?
        .map_err(|refusal| NotLoaded::Refused(refusal.to_string()))?;
    // The node went on meanwhile.
    anchor_to_load(scope, metadata, place.trusted)?;
    let added_nodes = added_nodes_of(scope)?;
    start_again_on(scope, &loading, loaded.base)?;
    call_again(scope, added_nodes)?;
    Ok(loaded)
}

/// What the node knows of the base block of the snapshot, once nothing prevents from loading it.
fn anchor_to_load(
    scope: &CallScope<'_>,
    metadata: &SnapshotMetadata,
    trusted: Option<SnapshotAnchor>,
) -> Result<SnapshotAnchor, NotLoaded> {
    let chain = &scope.context.chain;
    let chainstates = chain.chainstates();
    if chainstates.is_some_and(|chainstates| chainstates.snapshot().is_some()) {
        return Err(refused(MORE_THAN_ONCE));
    }
    let anchor = known_anchor(metadata, trusted)?;
    let base_hash = metadata.base_block_hash;
    let base = chain.entry_of(&base_hash).ok_or_else(|| {
        NotLoaded::Refused(format!(
            "The base block header ({base_hash}) must appear in the headers chain. Make sure all headers are syncing, and call loadtxoutset again"
        ))
    })?;
    if base.place == ChainPlace::OffChain(OffChainStatus::Invalid) {
        return Err(NotLoaded::Refused(format!(
            "The base block header ({base_hash}) is part of an invalid chain"
        )));
    }
    let best = best_header(scope).and_then(|best| chain.ancestor_at(&best, base.height));
    if best.is_none_or(|ancestor| ancestor.block_hash != base_hash) {
        return Err(refused(FORKED_HEADERS));
    }
    let mempool = scope.context.mempool.as_ref();
    if mempool.is_some_and(|client| !client.shared().read().is_empty()) {
        return Err(refused(MEMPOOL_NOT_EMPTY));
    }
    let tip = chain.tip();
    if tip.is_none_or(|tip| tip.chain_work >= base.chain_work) {
        return Err(refused(NOT_ENOUGH_WORK));
    }
    Ok(anchor)
}

fn known_anchor(
    metadata: &SnapshotMetadata,
    trusted: Option<SnapshotAnchor>,
) -> Result<SnapshotAnchor, NotLoaded> {
    let anchors = pinned_anchors(metadata.network);
    let mut known = anchors.iter().copied().chain(trusted);
    if let Some(anchor) = known.find(|anchor| anchor.base_block_hash() == metadata.base_block_hash)
    {
        return Ok(anchor);
    }
    let heights: Vec<String> = anchors
        .iter()
        .map(|anchor| anchor.base_height().to_string())
        .collect();
    Err(NotLoaded::Refused(format!(
        "assumeutxo block hash in snapshot metadata not recognized (hash: {}). The following snapshot heights are available: {}",
        metadata.base_block_hash,
        heights.join(", ")
    )))
}

/// The header of most work that nothing is held against.
fn best_header(scope: &CallScope<'_>) -> Option<ChainEntry> {
    let chain = &scope.context.chain;
    let mut best = chain.tip()?;
    for entry in chain.off_chain_entries() {
        let is_valid = entry.place != ChainPlace::OffChain(OffChainStatus::Invalid);
        if is_valid && entry.chain_work > best.chain_work {
            best = entry;
        }
    }
    Some(best)
}

fn is_stopping(context: &RpcContext) -> bool {
    context.is_stop_requested() || context.chain.is_shutting_down()
}

/// Has the node leave its chain for the snapshot on `base`, and waits until it is there.
fn start_again_on(
    scope: &CallScope<'_>,
    loading: &SnapshotLoading<'_>,
    base: ChainTip,
) -> Result<(), NotLoaded> {
    let context = scope.context;
    let reach = context
        .requests
        .ask(|reply| LocalRequest::NetworkReach { reply })
        .map_err(warmup_of)?;
    let activity = if reach.is_active {
        NetworkActivity::Active
    } else {
        NetworkActivity::Off
    };
    loading.ask(AskedSwitch { base, activity });
    context
        .requests
        .send(LocalRequest::LeaveForASnapshot)
        .map_err(warmup_of)?;
    let is_stopping = || is_stopping(context);
    let changed = loading
        .wait_for_the_end(&is_stopping)
        .ok_or_else(shutting_down)?;
    changed.map_err(NotLoaded::Refused)?;
    loop {
        let reached = context.chain.active_at(base.height);
        if reached.is_some_and(|entry| entry.block_hash == base.block_hash) {
            return Ok(());
        }
        if is_stopping() {
            return Err(NotLoaded::Failed(shutting_down()));
        }
        let tip = context.chain.tip().map(|tip| tip.block_hash);
        let look_again_at = Instant::now() + LOOK_INTERVAL;
        // Whatever ended the wait, the chain is looked at again. It cannot be asked anything from within the wait.
        let _waited = context
            .chain
            .wait_for_tip_unless(tip.as_ref(), Some(look_again_at), &|| {
                context.is_stop_requested()
            });
    }
}

/// The nodes that `addnode` named: the next session does not know them.
fn added_nodes_of(scope: &CallScope<'_>) -> Result<Vec<String>, RpcError> {
    let requests = &scope.context.requests;
    let added = requests
        .ask(|reply| LocalRequest::AddedNodes { reply })
        .map_err(warmup_of)?;
    Ok(added.into_iter().map(|node| node.text).collect())
}

fn call_again(scope: &CallScope<'_>, added_nodes: Vec<String>) -> Result<(), RpcError> {
    for text in added_nodes {
        let node = node_to_dial(scope, &text);
        let added = scope.context.requests.ask(|reply| LocalRequest::AddNode {
            text,
            node,
            command: AddNodeCommand::Add,
            transport: None,
            reply,
        });
        // Those of the options are there already.
        let _is_new = added.map_err(warmup_of)?.is_ok();
    }
    Ok(())
}

#[cfg(test)]
#[path = "load_coins_tests.rs"]
mod tests;
