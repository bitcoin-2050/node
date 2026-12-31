//! The coins of a snapshot made in a folder of their own while the node goes on, and why some are refused: in the words of other nodes, which the
//! programs that load snapshots read.

use std::fmt;
use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;

use bitcoin2050_primitives::constants::MAX_MONEY_SATS;
use bitcoin2050_snapshot::{
    ReadError, ReadProgress, SetHasher, SnapshotAnchor, SnapshotCoin, SnapshotReader, UtxoSetHash,
    VerifyError, compare_in_database_order,
};
use bitcoin2050_utxo_store::held_files;

use super::LOOK_INTERVAL;
use crate::chain::ChainName;
use crate::snapshot_chainstates::{forget_loading, loading_persistence};
use crate::snapshot_load::{LoadedSnapshot, SnapshotLoadError, load_snapshot_anchored};
use crate::sync::Persistence;

/// The coins that are put in order to hash those of a file that gives them in another one: past them, they would take too much memory.
const MOST_COINS_SORTED: usize = 1_000_000;

/// Why no snapshot was loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadingRefusal {
    /// The file does not hold the coins that it should: what is wrong with it.
    WrongCoins(String),
    /// The disk, or something else of this computer.
    Failed(String),
}

impl fmt::Display for LoadingRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadingRefusal::WrongCoins(reason) | LoadingRefusal::Failed(reason) => {
                write!(formatter, "Population failed: {reason}")
            }
        }
    }
}

fn failed(reason: &dyn fmt::Display) -> LoadingRefusal {
    LoadingRefusal::Failed(reason.to_string())
}

/// [`load_beside`], for a node that may be asked to stop meanwhile: `None` then. The coins of a whole chain take minutes to load, and nobody waits for them any
/// more: the thread that loads them ends with the program, and the next start removes what it made.
///
/// # Errors
///
/// Those of [`load_beside`].
#[must_use]
pub fn load_beside_until_stop(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: SnapshotAnchor,
    is_stopping: &dyn Fn() -> bool,
) -> Option<Result<LoadedSnapshot, LoadingRefusal>> {
    let (snapshot, persistence) = (snapshot.to_path_buf(), persistence.clone());
    let load = move || load_beside(&snapshot, &persistence, chain, &anchor);
    match done_apart(load, is_stopping) {
        Ok(loaded) => loaded,
        Err(error) => Some(Err(failed(&error))),
    }
}

/// What `work` gives, on a thread of its own; `None` once `is_stopping`: the thread is left to itself.
fn done_apart<Done: Send + 'static>(
    work: impl FnOnce() -> Done + Send + 'static,
    is_stopping: &dyn Fn() -> bool,
) -> io::Result<Option<Done>> {
    let (done_sender, done) = mpsc::channel();
    let tell_once_done = move || {
        // Nobody listens any more once the node stops.
        done_sender.send(work()).ok();
    };
    thread::Builder::new()
        .name("snapshot-loading".to_owned())
        .spawn(tell_once_done)?;
    loop {
        match done.recv_timeout(LOOK_INTERVAL) {
            Ok(done) => return Ok(Some(done)),
            Err(RecvTimeoutError::Timeout) if is_stopping() => return Ok(None),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("the thread that loaded it has fallen"));
            }
        }
    }
}

/// Loads `snapshot`, that of `anchor`, beside the chainstate of `persistence`, once all its coins are checked.
///
/// # Errors
///
/// [`LoadingRefusal`]: nothing of the file stays.
pub fn load_beside(
    snapshot: &Path,
    persistence: &Persistence,
    chain: ChainName,
    anchor: &SnapshotAnchor,
) -> Result<LoadedSnapshot, LoadingRefusal> {
    // What a loading refused, or cut, may have left.
    forget_loading(persistence).map_err(|error| failed(&error))?;
    let beside = loading_persistence(persistence);
    for directory in [beside.state_directory(), beside.root_of_the_blocks()] {
        std::fs::create_dir_all(directory)
            .map_err(|error| failed(&format!("{}: {error}", directory.display())))?;
    }
    let loaded = load_snapshot_anchored(snapshot, &beside, chain, anchor);
    loaded.map_err(|error| {
        if let Err(left) = forget_loading(persistence) {
            crate::log_warning!("{left}");
        }
        match error {
            SnapshotLoadError::Refused(refusal) => why_refused(snapshot, anchor, &refusal),
            other => failed(&other),
        }
    })
}

/// What is wrong with the coins of `snapshot`, that `refusal` turned away: the file is read again from its first coin to its last, since the threads
/// that checked it do not know how many coins come before the wrong one.
fn why_refused(snapshot: &Path, anchor: &SnapshotAnchor, refusal: &VerifyError) -> LoadingRefusal {
    match read_again(snapshot, anchor, refusal) {
        Ok(reason) => LoadingRefusal::WrongCoins(reason),
        Err(error) => failed(&error),
    }
}

fn read_again(
    snapshot: &Path,
    anchor: &SnapshotAnchor,
    refusal: &VerifyError,
) -> io::Result<String> {
    let file: BufReader<File> = BufReader::new(held_files::open(snapshot)?);
    let mut reader = SnapshotReader::open(file).map_err(io::Error::other)?;
    let mut coin = SnapshotCoin::empty();
    let mut coins = CoinsRead::default();
    loop {
        match reader.read_coin(&mut coin) {
            Ok(ReadProgress::AllCoinsRead) => break,
            Ok(ReadProgress::CoinRead) => {}
            Err(error) => return Ok(coins.why_unreadable(&error)),
        }
        if let Some(reason) = coins.why_impossible(&coin, anchor.base_height()) {
            return Ok(reason);
        }
        coins.take(&coin);
    }
    let computed = coins.hash().or(match refusal {
        VerifyError::HashMismatch { computed, .. } => Some(*computed),
        _other => None,
    });
    if computed == Some(anchor.hash_serialized()) {
        // The right coins, in an order that no node writes them in.
        return Ok(refusal.to_string());
    }
    let expected = anchor.hash_serialized().to_display_hex();
    let got = computed.map_or_else(|| refusal.to_string(), |hash| hash.to_display_hex());
    Ok(format!(
        "Bad snapshot content hash: expected {expected}, got {got}"
    ))
}

/// The coins of a file up to where it was read.
#[derive(Debug, Default)]
struct CoinsRead {
    count: u64,
    /// All of them, as long as they are few.
    kept: Vec<SnapshotCoin>,
}

impl CoinsRead {
    fn take(&mut self, coin: &SnapshotCoin) {
        self.count = self.count.saturating_add(1);
        if self.kept.len() < MOST_COINS_SORTED {
            self.kept.push(coin.clone());
        }
    }

    /// What `error` says of the coin after those.
    fn why_unreadable(&self, error: &ReadError) -> String {
        let count = self.count;
        match error {
            ReadError::GroupLargerThanRemaining { .. } => {
                "Mismatch in coins count in snapshot metadata and actual snapshot data".to_owned()
            }
            ReadError::AmountOutOfRange { .. } => {
                format!("Bad snapshot data after deserializing {count} coins - bad tx out value")
            }
            ReadError::TrailingBytes { .. } => {
                format!("Bad snapshot - coins left over after deserializing {count} coins")
            }
            _unreadable => format!(
                "Bad snapshot format or truncated snapshot after deserializing {count} coins"
            ),
        }
    }

    /// Why `coin`, the one after those, can be no coin at `base_height`.
    fn why_impossible(&self, coin: &SnapshotCoin, base_height: u32) -> Option<String> {
        let count = self.count;
        if coin.coin.height > base_height || coin.outpoint.output_index == u32::MAX {
            return Some(format!(
                "Bad snapshot data after deserializing {count} coins"
            ));
        }
        (coin.coin.amount_sats > MAX_MONEY_SATS.cast_unsigned()).then(|| {
            format!("Bad snapshot data after deserializing {count} coins - bad tx out value")
        })
    }

    /// The hash of the set that they make, whatever their order in the file; `None` when they are too many to be put in order.
    fn hash(mut self) -> Option<UtxoSetHash> {
        if u64::try_from(self.kept.len()) != Ok(self.count) {
            return None;
        }
        // Of two coins of one output, the first stays.
        self.kept
            .sort_by(|first, second| compare_in_database_order(&first.outpoint, &second.outpoint));
        self.kept.dedup_by_key(|coin| coin.outpoint);
        let mut hasher = SetHasher::new();
        for coin in &self.kept {
            hasher.add(coin).ok()?;
        }
        hasher.finish().ok()
    }
}

#[cfg(test)]
#[path = "loading_tests.rs"]
mod tests;
