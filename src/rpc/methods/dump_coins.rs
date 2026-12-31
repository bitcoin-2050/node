//! `dumptxoutset`: the unspent outputs written in a snapshot, those of today or of an earlier block.

use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_snapshot::{
    Network, SetHasher, SnapshotAnchor, SnapshotCoin, SnapshotMetadata, SnapshotWriter,
    UtxoSetHash, compare_in_database_order, pinned_anchors,
};
use bitcoin2050_utxo_store::{Coin, EngineError, OutPoint, held_files};
use bitcoin2050_validation::check::{BlockPlace, HeaderCheck, check_block_at};
use serde_json::Value;

use super::block_stats::block_of_hash_or_height;
use super::blockchain::{display_hash, unable_to_read_coin_set};
use super::{coins_change_places, warmup_of};
use crate::chain::ChainName;
use crate::coin_walk::WalkUntilStop;
use crate::rolled_back_coins::{HeldThen, MOST_CHANGES_IN_MEMORY, RolledBackCoins};
use crate::rpc::answers::{Answer, hex, number, object, text};
use crate::rpc::call_options::CallOptions;
use crate::rpc::json::{Json, JsonObject};
use crate::rpc::params::{ParamSpec, ParamType};
use crate::rpc::protocol::{RpcError, RpcErrorCode};
use crate::rpc::table::{CallScope, Category, MethodSpec};
use crate::services::chain_view::ChainEntry;
use crate::services::requests::{CoinsAtTip, FollowerQuestion, LocalRequest};
use crate::snapshot_load::{pinned_chain_transaction_count, snapshot_network_of};
use crate::system_files::sync_name_of;

const DUMP_PARAMS: [ParamSpec; 3] = [
    ParamSpec::required(
        "path",
        ParamType::String,
        "Where the file goes; a path that is not whole starts in the data directory.",
    ),
    ParamSpec::optional(
        "type",
        ParamType::String,
        "Which coins: \"latest\" for those of now, \"rollback\" for those after an earlier block, the one that the parameter \"rollback\" names or else the last that loadtxoutset takes. It may be left out when \"rollback\" names a block.",
    ).or_value("\"\""),
    ParamSpec::optional(
        "options",
        ParamType::Options(&[
            ParamSpec::optional(
                "rollback",
                ParamType::NumberOrText,
                "The height or the hash of the block to go back to before the snapshot is written.",
            ),
            ParamSpec::optional(
                "in_memory",
                ParamType::Bool,
                "Keep all that changed since then in memory: faster, and it takes much of it far back.",
            ).or_value("false"),
        ]),
        "\"rollback\": height or hash of the block to roll back to before creating the snapshot; \"in_memory\": whether to keep all that changed since then in memory, which is faster and takes much of it far back.",
    ),
];

const DUMPTXOUTSET_ANSWERS: &[Answer] = &[object(
    "",
    &[&[
        number("coins_written", "How many coins were written."),
        hex("base_hash", "The block that the snapshot is taken after."),
        number("base_height", "The height of that block."),
        text("path", "Where the file is."),
        hex("txoutset_hash", "The hash of the coins."),
        number(
            "nchaintx",
            "How many transactions the chain has up to there.",
        ),
    ]],
    "",
)];

/// The methods of this file.
pub const METHODS: &[MethodSpec] = &[MethodSpec {
    name: "dumptxoutset",
    category: Category::Blockchain,
    params: &DUMP_PARAMS,
    answers: DUMPTXOUTSET_ANSWERS,
    summary: "Writes the coins to a file, which loadtxoutset reads when the node knows its hash beforehand.\nThe coins of an earlier block are made beside those of the node, which goes on meanwhile. The further back, the longer it takes.",
    handler: dumptxoutset,
}];

fn invalid(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, message)
}

fn misc(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::MiscError, message)
}

fn dumptxoutset(scope: &CallScope<'_>) -> Result<Json, RpcError> {
    let options = CallOptions::from_param(scope, 2)?;
    let wanted = wanted_block(scope, &options)?;
    let output = OutputFile::named(scope, scope.params.string(0)?)?;
    let coins_today = coins_of_today(scope)?;
    let today = entry_of(scope, best_block_of(&coins_today))?;
    let base = wanted.unwrap_or(today);
    let most_in_memory = if base.block_hash == today.block_hash {
        // Nothing is undone: the option is not read, whatever it holds.
        MOST_CHANGES_IN_MEMORY
    } else {
        most_changes_in_memory(&options)?
    };
    let mut changes = RolledBackCoins::new(output.beside("changes"), most_in_memory);
    undo_down_to(scope, today, &base, &mut changes)?;
    let coins = CoinsThen {
        today: &coins_today,
        changes: &changes,
        is_stopping: &|| {
            scope.context.is_stop_requested() || scope.context.has_to_leave_the_coins()
        },
    };
    let written = write_snapshot(scope, &coins, &base, &output).map_err(|error| {
        if scope.context.has_to_leave_the_coins() {
            return coins_change_places();
        }
        error
    })?;
    output.take_its_name()?;
    Ok(answer_of(scope, &base, &output, &written))
}

fn most_changes_in_memory(options: &CallOptions) -> Result<usize, RpcError> {
    let is_all_in_memory = options.bool("in_memory")?.unwrap_or(false);
    Ok(if is_all_in_memory {
        usize::MAX
    } else {
        MOST_CHANGES_IN_MEMORY
    })
}

/// The block whose coins are asked for, `None` for the last one.
fn wanted_block(
    scope: &CallScope<'_>,
    options: &CallOptions,
) -> Result<Option<ChainEntry>, RpcError> {
    let kind = match scope.params.get(1) {
        Some(_) => scope.params.string(1)?,
        None => "",
    };
    if options.has("rollback") {
        if !matches!(kind, "" | "rollback") {
            return Err(invalid(&format!(
                "Invalid snapshot type \"{kind}\" specified with rollback option"
            )));
        }
        let block = options.get("rollback").unwrap_or(&Value::Null);
        return block_of_hash_or_height(scope, block).map(Some);
    }
    match kind {
        "latest" => Ok(None),
        "rollback" => {
            let network = written_network(scope.context.chain_name())?;
            let anchors = pinned_anchors(network);
            let last = anchors.iter().map(SnapshotAnchor::base_height).max();
            let last = last.ok_or_else(|| misc("This chain has no snapshot to load"))?;
            block_of_hash_or_height(scope, &Value::from(last)).map(Some)
        }
        other => Err(invalid(&format!(
            "Invalid snapshot type \"{other}\" specified. Please specify \"rollback\" or \"latest\""
        ))),
    }
}

/// The network a snapshot of `chain` names.
pub(super) fn written_network(chain: ChainName) -> Result<Network, RpcError> {
    let known = match chain {
        ChainName::Signet => Some(Network::Signet),
        ChainName::Mainnet
        | ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => snapshot_network_of(chain),
    };
    known.ok_or_else(|| misc("A snapshot has no name for a chain of one's own"))
}

/// The coins at the tip.
fn coins_of_today(scope: &CallScope<'_>) -> Result<CoinsAtTip, RpcError> {
    let requests = &scope.context.requests;
    let asked = requests.ask(|reply| LocalRequest::Question(FollowerQuestion::Coins { reply }));
    let mut coins_today = asked
        .map_err(warmup_of)?
        .map_err(|unavailable| unable_to_read_coin_set(&unavailable))?;
    if let CoinsAtTip::Copied { coins, .. } = &mut coins_today {
        coins.sort_unstable_by(|(first, _), (second, _)| compare_in_database_order(first, second));
    }
    Ok(coins_today)
}

const fn best_block_of(coins_today: &CoinsAtTip) -> &BlockHash {
    match coins_today {
        CoinsAtTip::Written(snapshot) => &snapshot.best_block,
        CoinsAtTip::Copied { best_block, .. } => best_block,
    }
}

fn entry_of(scope: &CallScope<'_>, block_hash: &BlockHash) -> Result<ChainEntry, RpcError> {
    let entry = scope.context.chain.entry_of(block_hash);
    entry.ok_or_else(|| misc("Block not found"))
}

/// Undoes in `changes` the blocks from `today` down to `base`, which stays.
fn undo_down_to(
    scope: &CallScope<'_>,
    today: ChainEntry,
    base: &ChainEntry,
    changes: &mut RolledBackCoins,
) -> Result<(), RpcError> {
    let mut last = today;
    while last.height > base.height {
        if scope.context.is_stop_requested() {
            return Err(misc("Shutting down"));
        }
        if scope.context.has_to_leave_the_coins() {
            return Err(coins_change_places());
        }
        undo_block(scope, &last, changes)?;
        last = entry_of(scope, &last.header.previous_block_hash)?;
    }
    if last.block_hash != base.block_hash {
        return Err(misc("The block to roll back to is not on the active chain"));
    }
    Ok(())
}

fn undo_block(
    scope: &CallScope<'_>,
    block: &ChainEntry,
    changes: &mut RolledBackCoins,
) -> Result<(), RpcError> {
    let chain = &scope.context.chain;
    let pruned = || {
        misc(
            "Could not roll back to requested height since necessary block data is already pruned.",
        )
    };
    let block_bytes = chain.read_block(block).map_err(|_unreadable| pruned())?;
    let undo = chain.read_undo(block).map_err(|_unreadable| pruned())?;
    let place = BlockPlace {
        network: chain.chain().rule_chain(),
        height: block.height,
        header_check: HeaderCheck::AlreadyValidated,
    };
    let damaged = |reason: &dyn std::fmt::Display| {
        misc(&format!("Block {} is damaged: {reason}", block.block_hash))
    };
    let checked = check_block_at(place, &block_bytes, None).map_err(|error| damaged(&error))?;
    let spent = undo
        .into_spent_coins(checked.changes())
        .map_err(|mismatch| damaged(&mismatch))?;
    changes
        .undo_block(checked.changes(), &spent)
        .map_err(|error| misc(&format!("The changes cannot be written: {error}")))
}

/// The coins after the block wanted: those of today, and what changed since.
struct CoinsThen<'call> {
    today: &'call CoinsAtTip,
    changes: &'call RolledBackCoins,
    is_stopping: &'call dyn Fn() -> bool,
}

impl CoinsThen<'_> {
    /// Gives every coin to `visit`, in the order of a snapshot.
    fn for_each(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> io::Result<()>,
    ) -> Result<(), RpcError> {
        let failed = |error: &dyn std::fmt::Display| {
            misc(&format!("The coins cannot be read or written: {error}"))
        };
        let mut sorted = self.changes.sorted().map_err(|error| failed(&error))?;
        let mut until_stop = WalkUntilStop::new(self.is_stopping);
        let ended = |reason: String| EngineError::WalkStopped { reason };
        let walked = walk(self.today, &mut |outpoint, coin| {
            if until_stop.next_coin().is_break() {
                return Err(ended("the node stops".to_owned()));
            }
            let held = sorted.up_to(outpoint, visit);
            let given = match held.map_err(|error| ended(error.to_string()))? {
                HeldThen::AsToday => visit(outpoint, coin),
                HeldThen::Nothing => Ok(()),
                HeldThen::Coin(earlier) => visit(outpoint, &earlier),
            };
            given.map_err(|error| ended(error.to_string()))
        });
        walked.map_err(|error| failed(&error))?;
        sorted.rest(visit).map_err(|error| failed(&error))
    }
}

/// Gives every coin to `visit`, in the order of a snapshot.
fn walk(
    coins_today: &CoinsAtTip,
    visit: &mut dyn FnMut(&OutPoint, &Coin) -> Result<(), EngineError>,
) -> Result<(), EngineError> {
    match coins_today {
        CoinsAtTip::Written(snapshot) => snapshot
            .coins
            .for_each_coin_in_key_order(visit)
            .map(|_coin_count| ()),
        CoinsAtTip::Copied { coins, .. } => coins
            .iter()
            .try_for_each(|(outpoint, coin)| visit(outpoint, coin)),
    }
}

/// What was written.
struct Written {
    coin_count: u64,
    set_hash: UtxoSetHash,
}

/// Counts and hashes the coins, which the start of the file tells, then writes them.
fn write_snapshot(
    scope: &CallScope<'_>,
    coins: &CoinsThen<'_>,
    base: &ChainEntry,
    output: &OutputFile,
) -> Result<Written, RpcError> {
    let mut hasher = SetHasher::new();
    let mut coin_count = 0_u64;
    coins.for_each(&mut |outpoint, coin| {
        coin_count = coin_count.saturating_add(1);
        let snapshot_coin = SnapshotCoin {
            outpoint: *outpoint,
            coin: coin.clone(),
        };
        hasher.add(&snapshot_coin).map_err(io::Error::other)
    })?;
    let unwritten = |error: &dyn std::fmt::Display| {
        misc(&format!(
            "{} cannot be written: {error}",
            output.path.display()
        ))
    };
    let set_hash = hasher.finish().map_err(|error| unwritten(&error))?;
    let metadata = SnapshotMetadata {
        network: written_network(scope.context.chain_name())?,
        base_block_hash: base.block_hash,
        coin_count,
    };
    let mut writer =
        SnapshotWriter::new(&output.file, &metadata).map_err(|error| unwritten(&error))?;
    coins.for_each(&mut |outpoint, coin| {
        writer.write_coin(outpoint, coin).map_err(io::Error::other)
    })?;
    let file = writer.finish().map_err(|error| unwritten(&error))?;
    output
        .make_durable(file)
        .map_err(|error| unwritten(&error))?;
    Ok(Written {
        coin_count,
        set_hash,
    })
}

fn answer_of(
    scope: &CallScope<'_>,
    base: &ChainEntry,
    output: &OutputFile,
    written: &Written,
) -> Json {
    let chain = &scope.context.chain;
    let pinned = |hash: &BlockHash| pinned_chain_transaction_count(chain.chain(), hash);
    let transaction_count = chain.chain_transaction_count_at(base.height, pinned);
    let mut answer = JsonObject::new();
    answer.push("coins_written", Json::unsigned(written.coin_count));
    answer.push("base_hash", display_hash(&base.block_hash));
    answer.push("base_height", Json::unsigned(u64::from(base.height)));
    answer.push("path", Json::String(output.path.display().to_string()));
    let set_hash = written.set_hash.to_display_hex();
    answer.push("txoutset_hash", Json::String(set_hash));
    answer.push("nchaintx", Json::unsigned(transaction_count));
    Json::Object(answer)
}

/// What stands at the path given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Destination {
    /// Nothing yet: the file takes its name once it is whole.
    New,
    /// A pipe that another program reads: written as it comes.
    Pipe,
}

/// The file being written.
struct OutputFile {
    path: PathBuf,
    /// Where it is until it is whole.
    written_at: PathBuf,
    destination: Destination,
    file: File,
    is_whole: Cell<bool>,
}

impl OutputFile {
    fn named(scope: &CallScope<'_>, given: &str) -> Result<OutputFile, RpcError> {
        let directory = scope.context.data_directory.as_deref();
        let path = directory.unwrap_or_else(|| Path::new(".")).join(given);
        let destination = destination_at(&path)?;
        let written_at = match destination {
            Destination::New => with_suffix(&path, "incomplete"),
            Destination::Pipe => path.clone(),
        };
        let opened = match destination {
            Destination::New => held_files::create(&written_at),
            Destination::Pipe => held_files::open_with(OpenOptions::new().write(true), &path),
        };
        let file = opened.map_err(|error| {
            crate::log_warning!("{} is not opened: {error}", written_at.display());
            invalid(&format!(
                "Couldn't open file {} for writing.",
                written_at.display()
            ))
        })?;
        Ok(OutputFile {
            path,
            written_at,
            destination,
            file,
            is_whole: Cell::new(false),
        })
    }

    /// The path of a file of no use once this one is written.
    fn beside(&self, suffix: &str) -> PathBuf {
        with_suffix(&self.path, suffix)
    }

    fn make_durable(&self, mut file: &File) -> io::Result<()> {
        file.flush()?;
        match self.destination {
            Destination::New => file.sync_all(),
            Destination::Pipe => Ok(()),
        }
    }

    fn take_its_name(&self) -> Result<(), RpcError> {
        if self.destination == Destination::New {
            let moved = held_files::rename(&self.written_at, &self.path)
                .and_then(|()| sync_name_of(&self.path));
            moved.map_err(|error| {
                misc(&format!("{} cannot be named: {error}", self.path.display()))
            })?;
        }
        self.is_whole.set(true);
        Ok(())
    }
}

impl Drop for OutputFile {
    /// What was not finished is of no use to anybody.
    fn drop(&mut self) {
        if self.is_whole.get() || self.destination == Destination::Pipe {
            return;
        }
        if let Err(error) = held_files::remove_file(&self.written_at) {
            crate::log_warning!("{} stays: {error}", self.written_at.display());
        }
    }
}

fn destination_at(path: &Path) -> Result<Destination, RpcError> {
    let Ok(metadata) = std::fs::metadata(path) else {
        return Ok(Destination::New);
    };
    if is_a_pipe(&metadata) {
        return Ok(Destination::Pipe);
    }
    Err(invalid(&format!(
        "{} already exists. If you are sure this is what you want, move it out of the way first",
        path.display()
    )))
}

#[cfg(unix)]
fn is_a_pipe(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    metadata.file_type().is_fifo()
}

/// Windows has no pipe with a name in a folder.
#[cfg(not(unix))]
fn is_a_pipe(_metadata: &std::fs::Metadata) -> bool {
    false
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{suffix}"));
    PathBuf::from(name)
}
