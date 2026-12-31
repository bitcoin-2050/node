//! Starting from a snapshot of the UTXO set: the file `dumptxoutset` writes, loaded into the node's
//! state on disk.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::thread;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_snapshot::{
    Network, SetHasher, SnapshotAnchor, SnapshotCoin, SnapshotFile, SnapshotFileError,
    SnapshotMetadata, SnapshotReader, StoredSetError, UtxoSetHash, VerifyError,
    compare_in_database_order, hash_of_store, hash_of_walk, pinned_anchor,
};
use bitcoin2050_utxo_store::{
    BulkLoad, CENSUS_SPILL_CHUNK_KEYS, Coin, EngineError, OutPoint, PageStore, PageStoreOptions,
    ScriptTable, SharedCensus, held_files,
};
use bitcoin2050_validation::chain::ChainTip;

use crate::chain::ChainName;
use crate::coin_walk::WalkUntilStop;
use crate::paged_state::{PagedUtxoState, node_engine_options, tag_of};
use crate::snapshot_chainstates::write_snapshot_marker;
use crate::state::{UtxoState, write_chain_marker};
use crate::sync::Persistence;
use crate::system_files::{self, Refusal};
use crate::unfinished_state::{end_state_creation, remove_unfinished_state, start_state_creation};

/// Bytes of the buffer each read of the snapshot goes through.
const READ_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// The directory, beside the chainstate, where the census of a snapshot's scripts spills its keys
/// while it counts them.
const CENSUS_DIRECTORY_NAME: &str = "snapshot-census";
/// The age below which a load keeps a coin in the engine's memory: none, every coin goes to the
/// pages (`snapshot_load_options`).
const LOAD_YOUNG_AGE_BLOCKS: u32 = 0;

/// Why a snapshot could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotLoadError {
    /// The node pins no snapshot of this chain (signet's network magic depends on its challenge,
    /// and the `snapshot` crate reads none).
    NoPinnedSnapshotOn {
        /// The chain asked.
        chain: ChainName,
    },
    /// The snapshot was written for another chain than the node's: the refusal.
    OtherNetwork {
        /// The snapshot's chain.
        snapshot_chain: &'static str,
        /// The node's chain.
        node_chain: ChainName,
    },
    /// The snapshot marker could not be written or removed ([`crate::snapshot_chainstates`]).
    Marker(String),
    /// The snapshot file could not be opened or read.
    Unreadable {
        /// The file.
        path: PathBuf,
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The snapshot's base block is not one the node pins.
    NotPinned {
        /// The base block the snapshot names.
        base_block_hash: String,
    },
    /// The file is not the pinned set, or does not decode (the `snapshot` crate's verdict).
    Refused(VerifyError),
    /// The state directory already holds a state: a snapshot is loaded once, at the first start.
    StateExists,
    /// The engine could not be built or synced.
    Engine(String),
    /// The set the engine holds after the load does not hash to the pinned set.
    StoredSetMismatch {
        /// The pinned hash.
        expected: String,
        /// The hash of the engine's walk.
        computed: String,
    },
}

impl fmt::Display for SnapshotLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotLoadError::NoPinnedSnapshotOn { chain } => {
                write!(formatter, "no snapshot is pinned on `{chain}`")
            }
            SnapshotLoadError::OtherNetwork {
                snapshot_chain,
                node_chain,
            } => write!(
                formatter,
                "The network of the snapshot ({snapshot_chain}) does not match the network of this node ({node_chain})."
            ),
            SnapshotLoadError::Unreadable { path, kind } => {
                write!(
                    formatter,
                    "{}: {reason}",
                    path.display(),
                    reason = Refusal(*kind)
                )
            }
            SnapshotLoadError::NotPinned { base_block_hash } => write!(
                formatter,
                "the snapshot's base block {base_block_hash} is not a known one"
            ),
            SnapshotLoadError::Refused(load_error) => write!(formatter, "{load_error}"),
            SnapshotLoadError::StateExists => {
                formatter.write_str("the data directory already holds a state")
            }
            SnapshotLoadError::Engine(description) => write!(formatter, "engine: {description}"),
            SnapshotLoadError::StoredSetMismatch { expected, computed } => write!(
                formatter,
                "the loaded set hashes to {computed}, not to the pinned {expected}"
            ),
            SnapshotLoadError::Marker(description) => write!(formatter, "{description}"),
        }
    }
}

impl std::error::Error for SnapshotLoadError {}

/// What a load gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedSnapshot {
    /// The base block: the state stands after it.
    pub base: ChainTip,
    /// Coins loaded.
    pub coin_count: u64,
    /// `hash_serialized_3` of the set `state` holds, walked in key order, and its coin count.
    pub hash_serialized: UtxoSetHash,
}

/// Loads the snapshot at `snapshot`, on every chain the node pins snapshots of (the mainnet,
/// testnet4, regtest).
///
/// # Errors
///
/// Those of [`load_snapshot_anchored`], [`SnapshotLoadError::NoPinnedSnapshotOn`] on the signet,
/// [`SnapshotLoadError::OtherNetwork`] and [`SnapshotLoadError::NotPinned`].
pub fn load_pinned_snapshot(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
) -> Result<LoadedSnapshot, SnapshotLoadError> {
    let anchor = pinned_anchor_of(snapshot, chain)?;
    load_snapshot_anchored(snapshot, persistence, chain, &anchor)
}

/// The network the `snapshot` crate reads `chain`'s snapshots for; `None` for the signet, whose
/// network magic depends on its challenge.
#[must_use]
pub fn snapshot_network_of(chain: ChainName) -> Option<Network> {
    match chain {
        ChainName::Mainnet => Some(Network::Mainnet),
        ChainName::Testnet3 => Some(Network::Testnet3),
        ChainName::Testnet4 => Some(Network::Testnet4),
        ChainName::Regtest | ChainName::TunedRegtest(_) => Some(Network::Regtest),
        ChainName::Signet | ChainName::OwnSignet(_) | ChainName::Own(_) => None,
    }
}

/// The chain's name.
pub(crate) const fn chain_name_of(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "main",
        Network::Testnet3 => "test",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        Network::Own(_) => "a chain of one's own",
    }
}

/// Loads the snapshot at `snapshot` into the state on disk of `persistence`, for `chain`, as the
/// module documentation says, against `anchor`, an anchor the caller vouches for.
///
/// # Errors
///
/// [`SnapshotLoadError`]: the first step that failed; after the engine's creation, its directory is
/// deleted.
pub fn load_snapshot_anchored(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: &SnapshotAnchor,
) -> Result<LoadedSnapshot, SnapshotLoadError> {
    let (loaded, engine) = load_engine_anchored(snapshot, persistence, chain, anchor)?;
    drop(engine);
    Ok(loaded)
}

/// [`load_snapshot_anchored`], the state it opened kept open and handed over, the age of its young
/// coins the node's.
///
/// # Errors
///
/// Those of [`load_snapshot_anchored`].
pub fn load_snapshot_keeping_state(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: &SnapshotAnchor,
) -> Result<(LoadedSnapshot, PagedUtxoState), SnapshotLoadError> {
    let (loaded, mut engine) = load_engine_anchored(snapshot, persistence, chain, anchor)?;
    engine.set_young_age_blocks(node_engine_options().young_age_blocks);
    Ok((loaded, PagedUtxoState::over(engine)))
}

/// The load of [`load_snapshot_anchored`], its engine still open.
fn load_engine_anchored(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: &SnapshotAnchor,
) -> Result<(LoadedSnapshot, PageStore), SnapshotLoadError> {
    let directory = persistence.chainstate_directory();
    if has_entries(&directory)? {
        return Err(SnapshotLoadError::StateExists);
    }
    crate::log_info!(
        "[snapshot] loading UTXO snapshot {} at height {}",
        snapshot.display(),
        anchor.base_height()
    );
    let census_directory = census_directory_of(persistence);
    let checked = check_and_count_scripts(snapshot, anchor, &census_directory);
    // The keys counted went with the census; an empty directory left behind costs nothing.
    let _was_removed = held_files::remove_dir_all(&census_directory).is_ok();
    let (file, table) = checked?;
    start_state_creation(persistence)
        .map_err(|error| SnapshotLoadError::Marker(error.to_string()))?;
    write_chain_marker(persistence, chain)
        .map_err(|error| SnapshotLoadError::Marker(error.to_string()))?;
    // Before the engine exists: a snapshot's chainstate never stands without its marker, whatever a
    // kill interrupts.
    write_snapshot_marker(persistence, &anchor.base_block_hash())
        .map_err(|error| SnapshotLoadError::Marker(error.to_string()))?;
    crate::log_info!("[snapshot] writing the coins into {}", directory.display());
    match load_and_check(file, &directory, table, anchor) {
        Ok((done, engine)) => {
            end_state_creation(persistence)
                .map_err(|error| SnapshotLoadError::Marker(error.to_string()))?;
            crate::log_info!(
                "[snapshot] {} coins loaded, the state's walk hashed again to the anchor's hash_serialized_3",
                done.coin_count
            );
            Ok((done, engine))
        }
        Err(error) => {
            crate::log_error!("[snapshot] refused: {error}");
            // The node deletes a refused snapshot's chainstate; the error said why.
            if let Err(removal_error) = remove_unfinished_state(persistence) {
                crate::log_error!("[snapshot] {removal_error}");
            }
            Err(error)
        }
    }
}

/// Where the census of a snapshot's scripts spills its keys: beside the chainstate, which must stay
/// empty until the load writes it.
fn census_directory_of(persistence: &Persistence) -> PathBuf {
    let chainstate = persistence.chainstate_directory();
    let parent = chainstate
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    parent.join(CENSUS_DIRECTORY_NAME)
}

/// Whether `directory` exists and holds an entry. Coins that cannot be looked at are not taken for absent: a snapshot that is refused is removed with all that is
/// there.
fn has_entries(directory: &Path) -> Result<bool, SnapshotLoadError> {
    system_files::holds_anything(directory).map_err(|error| SnapshotLoadError::Unreadable {
        path: directory.to_path_buf(),
        kind: error.kind(),
    })
}

fn open_buffered(snapshot: &Path) -> Result<BufReader<File>, SnapshotLoadError> {
    let file = held_files::open(snapshot).map_err(|error| SnapshotLoadError::Unreadable {
        path: snapshot.to_path_buf(),
        kind: error.kind(),
    })?;
    Ok(BufReader::with_capacity(READ_BUFFER_BYTES, file))
}

/// The pinned anchor of the snapshot's base block, read from its metadata, once the snapshot's
/// network is found to be `chain`'s.
///
/// # Errors
///
/// [`SnapshotLoadError::NoPinnedSnapshotOn`] on the signet, a file that does not read,
/// [`SnapshotLoadError::OtherNetwork`] and [`SnapshotLoadError::NotPinned`].
pub fn pinned_anchor_of(
    snapshot: &Path,
    chain: ChainName,
) -> Result<SnapshotAnchor, SnapshotLoadError> {
    let network =
        snapshot_network_of(chain).ok_or(SnapshotLoadError::NoPinnedSnapshotOn { chain })?;
    let metadata = snapshot_metadata(snapshot)?;
    if metadata.network != network {
        return Err(SnapshotLoadError::OtherNetwork {
            snapshot_chain: chain_name_of(metadata.network),
            node_chain: chain,
        });
    }
    pinned_anchor(metadata.network, &metadata.base_block_hash).ok_or_else(|| not_pinned(&metadata))
}

/// The snapshot's metadata, its first bytes.
fn snapshot_metadata(snapshot: &Path) -> Result<SnapshotMetadata, SnapshotLoadError> {
    let reader = SnapshotReader::open(open_buffered(snapshot)?)
        .map_err(|error| SnapshotLoadError::Refused(VerifyError::Read(error)))?;
    Ok(*reader.metadata())
}

fn not_pinned(metadata: &SnapshotMetadata) -> SnapshotLoadError {
    SnapshotLoadError::NotPinned {
        base_block_hash: metadata.base_block_hash.as_hash().to_display_hex(),
    }
}

/// The threads that go through a snapshot or a state at once: past these, the disk and what must be
/// done in one order leave the others waiting.
const MOST_READING_THREADS: NonZeroUsize = NonZeroUsize::new(8).unwrap();

pub(crate) fn reading_threads() -> NonZeroUsize {
    let available_threads = thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    available_threads.min(MOST_READING_THREADS)
}

/// The snapshot's file, its coins found to be the anchor's, and the engine's table of shared
/// scripts, from two reads of the file (the `utxo-store` crate's census, then its ranking).
fn check_and_count_scripts(
    snapshot: &Path,
    anchor: &SnapshotAnchor,
    census_directory: &Path,
) -> Result<(SnapshotFile, ScriptTable), SnapshotLoadError> {
    let threads = reading_threads();
    let census = SharedCensus::spilling_into(census_directory, CENSUS_SPILL_CHUNK_KEYS / threads);
    let count_scripts = || {
        let mut counted = census.borrow();
        move |coin: &SnapshotCoin| counted.add(&coin.coin.script_pubkey)
    };
    let file = SnapshotFile::verify(snapshot, anchor, threads, &count_scripts)
        .map_err(SnapshotLoadError::Refused)?;
    crate::log_info!(
        "[snapshot] the file's hash_serialized_3 is the anchor's ({})",
        anchor.hash_serialized().to_display_hex()
    );
    let mut ranking = census
        .into_ranking(threads)
        .map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
    ranking
        .offer_in_parts(&file, threads)
        .map_err(|error| file_error(&error))?;
    let table = ranking
        .into_table()
        .map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
    Ok((file, table))
}

/// Loads every coin into a new engine in `directory`, then hashes the engine's walk and checks it
/// against the anchor, and syncs the engine.
fn load_and_check(
    file: SnapshotFile,
    directory: &Path,
    table: ScriptTable,
    anchor: &SnapshotAnchor,
) -> Result<(LoadedSnapshot, PageStore), SnapshotLoadError> {
    let base = ChainTip {
        height: anchor.base_height(),
        block_hash: anchor.base_block_hash(),
    };
    let options = snapshot_load_options();
    // Each part makes a segment.
    let parts = file.in_parts_of(options.segment_target_bytes);
    let mut load = BulkLoad::create(directory, table, tag_of(base), options)
        .map_err(|error| engine_error(&error))?;
    load.push_in_parts(&parts, reading_threads())
        .map_err(|error| file_error(&error))?;
    // The pages are not read back at the opening: the walk to the anchor's hash below reads every
    // one.
    let (mut engine, _) = load
        .finish_adopting_written()
        .map_err(|error| engine_error(&error))?;
    let (hash_serialized, coin_count) = stored_set_hash(&engine)?;
    if hash_serialized != anchor.hash_serialized() {
        return Err(SnapshotLoadError::StoredSetMismatch {
            expected: anchor.hash_serialized().to_display_hex(),
            computed: hash_serialized.to_display_hex(),
        });
    }
    engine.flush().map_err(|error| engine_error(&error))?;
    let loaded = LoadedSnapshot {
        base,
        coin_count,
        hash_serialized,
    };
    Ok((loaded, engine))
}

/// The engine's options for loading a snapshot: the node's, every coin to the pages.
fn snapshot_load_options() -> PageStoreOptions {
    PageStoreOptions {
        young_age_blocks: LOAD_YOUNG_AGE_BLOCKS,
        ..node_engine_options()
    }
}

fn engine_error(error: &EngineError) -> SnapshotLoadError {
    SnapshotLoadError::Engine(error.to_string())
}

fn file_error(error: &SnapshotFileError) -> SnapshotLoadError {
    match error {
        SnapshotFileError::Read(read_error) => {
            SnapshotLoadError::Refused(VerifyError::Read(read_error.clone()))
        }
        SnapshotFileError::Store(store_error) => engine_error(store_error),
    }
}

/// `hash_serialized_3` of the set `engine` holds, on its own walk, and its coin count.
///
/// # Errors
///
/// [`SnapshotLoadError::Engine`] when the walk or the hasher fails.
pub fn stored_set_hash(engine: &PageStore) -> Result<(UtxoSetHash, u64), SnapshotLoadError> {
    let stored = hash_of_store(engine, reading_threads()).map_err(|error| stored_error(&error))?;
    Ok((stored.hash_serialized, stored.coin_count))
}

fn stored_error(error: &StoredSetError) -> SnapshotLoadError {
    SnapshotLoadError::Engine(error.to_string())
}

/// `hash_serialized_3` of the set `state` holds, walked in key order, and its coin count.
///
/// # Errors
///
/// [`SnapshotLoadError::Engine`] when the walk or the hasher fails.
pub fn utxo_state_hash<Set: UtxoState>(
    state: &Set,
) -> Result<(UtxoSetHash, u64), SnapshotLoadError> {
    let mut accumulator = SetHashAccumulator::new();
    state
        .for_each_coin(&mut |outpoint, coin| accumulator.add(outpoint, coin))
        .map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
    accumulator.finish()
}

/// [`utxo_state_hash`], ended once `is_stopping` says that the node stops: `None` then.
///
/// # Errors
///
/// Those of [`utxo_state_hash`].
pub fn utxo_state_hash_until_stop<Set: UtxoState>(
    state: &Set,
    is_stopping: &dyn Fn() -> bool,
) -> Result<Option<UtxoSetHash>, SnapshotLoadError> {
    if let Some(written) = state.walk_of_the_whole_set() {
        let walk = written.map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
        let hashed = hash_of_walk(&walk, reading_threads(), is_stopping)
            .map_err(|error| stored_error(&error))?;
        return Ok(hashed.map(|stored| stored.hash_serialized));
    }
    let mut accumulator = SetHashAccumulator::new();
    let mut walk = WalkUntilStop::new(is_stopping);
    let walked = state
        .walk_coins(&mut |outpoint, coin| {
            walk.next_coin()?;
            accumulator.add(outpoint, coin);
            ControlFlow::Continue(())
        })
        .map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
    if walked.is_break() {
        return Ok(None);
    }
    let (hash_serialized, _coin_count) = accumulator.finish()?;
    Ok(Some(hash_serialized))
}

/// The coins of a walk in key order, hashed: each transaction's outputs gathered, put in the
/// database order, then given to the hasher.
struct SetHashAccumulator {
    hasher: SetHasher,
    transaction: Vec<SnapshotCoin>,
    coin_count: u64,
    /// The first refusal of the hasher: the walk cannot stop, so it is kept for the end.
    refusal: Option<EngineError>,
}

impl SetHashAccumulator {
    fn new() -> SetHashAccumulator {
        SetHashAccumulator {
            hasher: SetHasher::new(),
            transaction: Vec::new(),
            coin_count: 0,
            refusal: None,
        }
    }

    fn add(&mut self, outpoint: &OutPoint, coin: &Coin) {
        let starts_another = self
            .transaction
            .first()
            .is_some_and(|first| first.outpoint.txid != outpoint.txid);
        if starts_another {
            self.hash_transaction();
        }
        self.transaction.push(SnapshotCoin {
            outpoint: *outpoint,
            coin: coin.clone(),
        });
        self.coin_count = self.coin_count.saturating_add(1);
    }

    fn hash_transaction(&mut self) {
        let hashed = hash_transaction(&mut self.hasher, &mut self.transaction);
        if let Err(refusal) = hashed {
            self.refusal.get_or_insert(refusal);
        }
    }

    fn finish(mut self) -> Result<(UtxoSetHash, u64), SnapshotLoadError> {
        self.hash_transaction();
        if let Some(refusal) = self.refusal {
            return Err(engine_error(&refusal));
        }
        let hash = self
            .hasher
            .finish()
            .map_err(|error| SnapshotLoadError::Engine(error.to_string()))?;
        Ok((hash, self.coin_count))
    }
}

fn hash_transaction(
    hasher: &mut SetHasher,
    transaction: &mut Vec<SnapshotCoin>,
) -> Result<(), EngineError> {
    transaction
        .sort_by(|first, second| compare_in_database_order(&first.outpoint, &second.outpoint));
    for coin in transaction.drain(..) {
        hasher
            .add(&coin)
            .map_err(|error| EngineError::WalkStopped {
                reason: format!("the set hasher refused a coin: {error}"),
            })?;
    }
    Ok(())
}

/// The chain transaction count pinned with the snapshot whose base block is `block_hash` on
/// `chain`: what `getchaintxstats` counts from at the base of a node started from that snapshot.
#[must_use]
pub fn pinned_chain_transaction_count(chain: ChainName, block_hash: &BlockHash) -> Option<u64> {
    let network = snapshot_network_of(chain)?;
    pinned_anchor(network, block_hash)?.chain_transaction_count()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use bitcoin2050_consensus::ChainParameters;
    use bitcoin2050_primitives::BlockHash;
    use bitcoin2050_snapshot::{
        Network, SnapshotAnchor, SnapshotCoin, SnapshotFile, UtxoSetHash, pinned_anchors,
    };
    use bitcoin2050_utxo_store::ScriptTable;

    use super::{
        SnapshotLoadError, load_and_check, reading_threads, snapshot_load_options,
        snapshot_metadata,
    };
    use crate::storage::prune::MIN_BLOCKS_TO_KEEP;

    const HASH_OF_THE_FILE: &str =
        "8745328347f9286e0ae0267cd38503a34115d2c325d5754bd111a6d3453a84ed";
    const HASH_CHECKED_BEFORE: &str =
        "7b45fa6d51cb511b6d4c9af3669cff03154aff21d99fcb696a4a059cc092821b";

    /// The file, checked against the hash it has.
    fn file_checked_as_it_was(snapshot: &Path) -> SnapshotFile {
        let set_hash = UtxoSetHash::from_display_hex(HASH_OF_THE_FILE).unwrap();
        let metadata = snapshot_metadata(snapshot).unwrap();
        let base_hash = metadata.base_block_hash;
        let anchor =
            SnapshotAnchor::from_trusted_values(Network::Regtest, 114, base_hash, set_hash);
        let ignore = || |_coin: &SnapshotCoin| {};
        SnapshotFile::verify(snapshot, &anchor, reading_threads(), &ignore).unwrap()
    }

    /// The coins cannot go back under the block of a snapshot. A chain that the node follows has the work of the one up to the
    /// block that everyone has verified: a branch that leaves under the snapshot is then longer than a pruned node goes back.
    #[test]
    fn derived_a_snapshot_is_further_down_than_a_pruned_node_goes_back() {
        let public_networks = [
            (Network::Mainnet, ChainParameters::MAINNET),
            (Network::Testnet4, ChainParameters::TESTNET4),
            (Network::Signet, ChainParameters::SIGNET),
        ];
        for (network, parameters) in public_networks {
            let verified_height = parameters.assumed_valid_block().unwrap().height.value();
            let snapshot_height = pinned_anchors(network).last().unwrap().base_height();

            assert!(
                snapshot_height + MIN_BLOCKS_TO_KEEP < verified_height,
                "{network:?}: the last of `pinned_anchors`, at height {snapshot_height}, is not {MIN_BLOCKS_TO_KEEP} blocks under `assumed_valid_block`, at height {verified_height}"
            );
        }
    }

    /// The engine that takes a snapshot goes on as the node's own: it keeps no page either.
    #[test]
    fn neutral_the_engine_of_a_snapshot_keeps_no_pages_in_memory() {
        assert_eq!(snapshot_load_options().page_cache_bytes, 0);
    }

    /// The file is read again after its check: the coins stored are hashed too.
    #[test]
    fn breaking_a_snapshot_changed_after_its_check_is_refused_by_the_hash_of_its_coins() {
        let snapshot =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/snapshots/regtest-114.dat");
        let directory = crate::test_folders::own_folder()
            .join(format!("node-snapshot-changed-{}", std::process::id()));
        let checked_hash = UtxoSetHash::from_display_hex(HASH_CHECKED_BEFORE).unwrap();
        let base_hash = BlockHash::default();
        let anchor =
            SnapshotAnchor::from_trusted_values(Network::Regtest, 114, base_hash, checked_hash);

        let file = file_checked_as_it_was(&snapshot);
        let refused = load_and_check(file, &directory, ScriptTable::new(), &anchor).err();
        std::fs::remove_dir_all(&directory).ok();

        let expected = SnapshotLoadError::StoredSetMismatch {
            expected: HASH_CHECKED_BEFORE.to_owned(),
            computed: HASH_OF_THE_FILE.to_owned(),
        };
        assert_eq!(refused, Some(expected));
    }
}
