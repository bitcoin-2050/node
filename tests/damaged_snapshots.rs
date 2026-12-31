//! A damaged or hostile snapshot is refused, leaves nothing on the disk, and costs no more memory
//! than its bytes.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use bitcoin2050::snapshot_load::{SnapshotLoadError, load_snapshot_anchored};
use bitcoin2050::sync::Persistence;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotAnchor, UtxoSetHash};

const HEIGHT: u32 = 114;
/// A file of some kilobytes is judged well within this, on a loaded machine too, unless it has the
/// node reserve or read what it only announces.
const LONGEST_REFUSAL: Duration = Duration::from_secs(10);
/// The start of the file, where every kind of field is met, looked at closely; the rest is one long
/// script and more of the same coins.
const CLOSE_BYTES: usize = 2_000;
const CLOSE_STEP: usize = 3;
const FAR_STEP: usize = 1_009;
/// The metadata: magic 5, version 2, network 4, base block hash 32, then the count.
const COIN_COUNT_POSITION: usize = 43;
/// After the count: a transaction's txid, then how many of its coins follow.
const FIRST_TRANSACTION_POSITION: usize = COIN_COUNT_POSITION + 8;
const FIRST_COIN_COUNT_POSITION: usize = FIRST_TRANSACTION_POSITION + 32;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/snapshots")
}

/// The snapshot, as its `dumptxoutset` wrote it.
fn known_snapshot() -> Vec<u8> {
    std::fs::read(fixtures().join(format!("regtest-{HEIGHT}.dat"))).unwrap()
}

/// The positions of a file of `length` bytes that a test looks at.
fn positions(length: usize) -> impl Iterator<Item = usize> {
    let close = (0..CLOSE_BYTES).step_by(CLOSE_STEP);
    close.chain((CLOSE_BYTES..length).step_by(FAR_STEP))
}

/// The hash the node displays as `display_hex`: its bytes reversed.
fn hash_of_display_hex(display_hex: &str) -> Hash256 {
    let mut bytes = [0_u8; 32];
    for (byte, pair) in bytes.iter_mut().zip(display_hex.as_bytes().chunks(2).rev()) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    Hash256::from_bytes(bytes)
}

/// The set it holds.
fn anchor() -> SnapshotAnchor {
    let text = std::fs::read_to_string(fixtures().join(format!("regtest-{HEIGHT}.json"))).unwrap();
    let answer: serde_json::Value = serde_json::from_str(&text).unwrap();
    let base_block = hash_of_display_hex(answer["base_hash"].as_str().unwrap());
    let hash = UtxoSetHash::from_display_hex(answer["txoutset_hash"].as_str().unwrap()).unwrap();
    let base_hash = BlockHash::from_hash(base_block);
    SnapshotAnchor::from_trusted_values(Network::Regtest, HEIGHT, base_hash, hash)
}

/// A directory of its own for each file judged, deleted at the end.
struct Loading {
    directory: PathBuf,
    persistence: Persistence,
}

impl Loading {
    fn new(name: &str) -> Loading {
        let directory =
            test_folders::own_folder().join(format!("snapshot-{}-{name}", std::process::id()));
        std::fs::remove_dir_all(&directory).ok();
        std::fs::create_dir_all(&directory).unwrap();
        let persistence = Persistence {
            blocks_root: None,
            state_file: directory.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(100).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        Loading {
            directory,
            persistence,
        }
    }

    /// What the loader says of `bytes`; the coins it loaded.
    fn judge(&self, bytes: &[u8]) -> Result<u64, SnapshotLoadError> {
        let file = self.directory.join("utxos.dat");
        std::fs::write(&file, bytes).unwrap();
        let chain = ChainName::Regtest;
        let loaded = load_snapshot_anchored(&file, &self.persistence, chain, &anchor())?;
        Ok(loaded.coin_count)
    }

    /// `bytes` are refused, quickly, and leave no state behind.
    fn assert_refused(&self, bytes: &[u8], what: &str) {
        let started = Instant::now();
        let outcome = self.judge(bytes);
        assert!(started.elapsed() < LONGEST_REFUSAL, "{what}: too long");
        assert!(outcome.is_err(), "{what}: loaded, {outcome:?}");
        let state = self.persistence.chainstate_directory();
        assert!(!state.exists(), "{what}: a state is left");
    }
}

impl Drop for Loading {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).ok();
    }
}

/// The control: the file.
#[test]
fn passing_the_whole_file_loads() {
    let loading = Loading::new("control");

    let coin_count = loading.judge(&known_snapshot()).unwrap();

    assert!(coin_count > 100, "{coin_count}");
}

/// Every field met by a changed byte: a bit of it, or all of them.
#[test]
fn breaking_a_changed_byte_is_refused_wherever_it_stands() {
    let loading = Loading::new("changed");
    let snapshot = known_snapshot();
    for (position, mask) in positions(snapshot.len()).zip([0x01, 0x80, 0xff].into_iter().cycle()) {
        let mut changed = snapshot.clone();
        changed[position] ^= mask;
        loading.assert_refused(&changed, &format!("byte {position} by {mask:#04x}"));
    }
}

#[test]
fn breaking_a_file_cut_or_followed_by_more_is_refused() {
    let loading = Loading::new("cut");
    let snapshot = known_snapshot();
    for length in positions(snapshot.len()) {
        loading.assert_refused(&snapshot[..length], &format!("cut at {length}"));
    }
    for more in [
        vec![0],
        vec![0xff; 100],
        snapshot[FIRST_TRANSACTION_POSITION..].to_vec(),
    ] {
        let longer = [snapshot.as_slice(), &more].concat();
        loading.assert_refused(&longer, &format!("{} bytes more", more.len()));
    }
}

/// Counts and sizes the file does not hold: refused for what is missing, not reserved.
#[test]
fn breaking_a_count_past_the_file_is_refused_without_reserving_it() {
    let loading = Loading::new("counts");
    let snapshot = known_snapshot();
    for coin_count in [0, 1, u64::from(u32::MAX), u64::MAX] {
        let mut announced = snapshot.clone();
        announced[COIN_COUNT_POSITION..FIRST_TRANSACTION_POSITION]
            .copy_from_slice(&coin_count.to_le_bytes());
        loading.assert_refused(&announced, &format!("{coin_count} coins announced"));
    }
    for wide_count in [
        [&[0xfd][..], &u16::MAX.to_le_bytes()].concat(),
        [&[0xfe][..], &u32::MAX.to_le_bytes()].concat(),
        [&[0xff][..], &u64::MAX.to_le_bytes()].concat(),
    ] {
        let mut announced = snapshot[..FIRST_COIN_COUNT_POSITION].to_vec();
        announced.extend_from_slice(&wide_count);
        announced.extend_from_slice(&snapshot[FIRST_COIN_COUNT_POSITION + 1..]);
        loading.assert_refused(&announced, "coins of one transaction announced");
    }
}

/// The first refusal leaves nothing that spoils the next load of the true file.
#[test]
fn inverse_the_true_file_loads_after_a_refused_one() {
    let loading = Loading::new("after");
    let snapshot = known_snapshot();
    let mut changed = snapshot.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    loading.assert_refused(&changed, "last byte");

    let coin_count = loading.judge(&snapshot).unwrap();

    assert!(coin_count > 100, "{coin_count}");
}
