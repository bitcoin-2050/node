use std::path::PathBuf;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotMetadata, SnapshotWriter};
use bitcoin2050_utxo_store::{Coin, OutPoint};

use super::*;
use crate::test_folders::own_folder;

const BASE_HEIGHT: u32 = 30;
/// The bytes before the first coin: the metadata.
const METADATA_BYTES: usize = 51;
/// Where the count of the coins starts there.
const COUNT_OFFSET: usize = 43;
/// A transaction and how many of its outputs are left, before the first of them.
const GROUP_BYTES: usize = 33;

fn base_block() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([9; 32]))
}

/// One coin for each of three transactions, in the order of a snapshot.
fn coins() -> Vec<SnapshotCoin> {
    (1..=3_u8)
        .map(|number| SnapshotCoin {
            outpoint: OutPoint {
                txid: [number; 32],
                output_index: 0,
            },
            coin: Coin {
                height: u32::from(number),
                is_coinbase: true,
                amount_sats: 5_000,
                script_pubkey: vec![0x51].into(),
            },
        })
        .collect()
}

fn bytes_of(coins: &[SnapshotCoin]) -> Vec<u8> {
    let metadata = SnapshotMetadata {
        network: Network::Regtest,
        base_block_hash: base_block(),
        coin_count: u64::try_from(coins.len()).unwrap(),
    };
    let mut writer = SnapshotWriter::new(Vec::new(), &metadata).unwrap();
    for coin in coins {
        writer.write_coin(&coin.outpoint, &coin.coin).unwrap();
    }
    writer.finish().unwrap()
}

fn anchor() -> SnapshotAnchor {
    let mut hasher = SetHasher::new();
    for coin in coins() {
        hasher.add(&coin).unwrap();
    }
    let hash = hasher.finish().unwrap();
    SnapshotAnchor::from_trusted_values(Network::Regtest, BASE_HEIGHT, base_block(), hash)
}

/// A node that keeps nothing yet, in a folder of its own, and `bytes` in a file beside it.
fn node_and_file(name: &str, bytes: &[u8]) -> (Persistence, PathBuf) {
    let directory = own_folder().join(format!("loading-{name}"));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    let snapshot = directory.join("coins.dat");
    std::fs::write(&snapshot, bytes).unwrap();
    let persistence = Persistence {
        state_file: directory.join("node/utxo-set.bin"),
        blocks_root: None,
        checkpoint_interval_blocks: std::num::NonZeroUsize::MAX,
        checkpoint_heavy_bytes: 0,
    };
    (persistence, snapshot)
}

fn load(name: &str, bytes: &[u8]) -> (Persistence, Result<LoadedSnapshot, LoadingRefusal>) {
    let (persistence, snapshot) = node_and_file(name, bytes);
    let loaded = load_beside(&snapshot, &persistence, ChainName::Regtest, &anchor());
    (persistence, loaded)
}

fn told(name: &str, bytes: &[u8]) -> String {
    load(name, bytes).1.unwrap_err().to_string()
}

#[test]
fn passing_the_coins_are_made_beside_those_of_the_node() {
    let (persistence, loaded) = load("whole", &bytes_of(&coins()));

    let loaded = loaded.unwrap();
    assert_eq!(loaded.coin_count, 3);
    assert_eq!(loaded.base.block_hash, base_block());
    let beside = loading_persistence(&persistence);
    assert!(beside.chainstate_directory().join("MANIFEST").exists());
    assert!(!persistence.chainstate_directory().exists());
}

/// Each fault of the file in the words of other nodes, with the coins that come before it.
#[test]
fn breaking_each_fault_of_the_file_has_its_sentence() {
    let whole = bytes_of(&coins());
    let with_count = |count: u8| {
        let mut bytes = whole.clone();
        bytes[COUNT_OFFSET] = count;
        bytes
    };
    let mut too_many_in_a_group = whole.clone();
    too_many_in_a_group[METADATA_BYTES + GROUP_BYTES - 1] = 9;
    let mut above_the_base = coins();
    above_the_base[1].coin.height = BASE_HEIGHT + 1;

    let cases = [
        (
            with_count(2),
            "Bad snapshot - coins left over after deserializing 2 coins",
        ),
        (
            with_count(4),
            "Bad snapshot format or truncated snapshot after deserializing 3 coins",
        ),
        (
            too_many_in_a_group,
            "Mismatch in coins count in snapshot metadata and actual snapshot data",
        ),
        (
            bytes_of(&above_the_base),
            "Bad snapshot data after deserializing 1 coins",
        ),
    ];
    for (bytes, sentence) in cases {
        assert_eq!(
            told("fault", &bytes),
            format!("Population failed: {sentence}")
        );
    }
}

/// An amount that no coin has, which our own writer of snapshots refuses.
#[test]
fn breaking_a_coin_above_all_the_money_has_its_sentence() {
    let mut coins_read = CoinsRead::default();
    coins_read.take(&coins()[0]);
    let mut impossible = coins().swap_remove(1);
    impossible.coin.amount_sats = MAX_MONEY_SATS.cast_unsigned() + 1;

    assert_eq!(
        coins_read.why_impossible(&impossible, BASE_HEIGHT),
        Some("Bad snapshot data after deserializing 1 coins - bad tx out value".to_owned())
    );
}

/// Another set of coins: both hashes are told.
#[test]
fn derived_other_coins_are_told_by_their_hash() {
    let mut others = coins();
    others[2].coin.amount_sats = 5_001;
    let mut hasher = SetHasher::new();
    for coin in &others {
        hasher.add(coin).unwrap();
    }

    let sentence = told("others", &bytes_of(&others));

    let expected = anchor().hash_serialized().to_display_hex();
    let got = hasher.finish().unwrap().to_display_hex();
    assert_eq!(
        sentence,
        format!("Population failed: Bad snapshot content hash: expected {expected}, got {got}")
    );
}

/// A coin moved to the end of the file: the hash told is that of the set, as if they were in order.
#[test]
fn inverse_coins_out_of_order_are_hashed_in_order() {
    let mut coins_read = CoinsRead::default();
    for position in [2, 0, 1] {
        coins_read.take(&coins()[position]);
    }

    assert_eq!(coins_read.hash(), Some(anchor().hash_serialized()));
}

/// A file refused leaves the folder of the node as it was.
#[test]
fn neutral_nothing_of_a_refused_file_stays() {
    let (persistence, snapshot) = node_and_file("refused", b"utxo");
    std::fs::create_dir_all(persistence.state_directory()).unwrap();
    std::fs::write(&persistence.state_file, "coins of the node").unwrap();

    let refused = load_beside(&snapshot, &persistence, ChainName::Regtest, &anchor());

    assert!(refused.is_err());
    let beside: Vec<_> = std::fs::read_dir(persistence.state_directory())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(beside, [persistence.state_file]);
}

/// The coins of the whole chain take minutes: a node asked to stop does not wait for them.
#[test]
fn breaking_a_node_asked_to_stop_does_not_wait_for_a_long_loading() {
    const MOST: Duration = Duration::from_secs(20);
    let (never_sent, forever) = mpsc::channel::<()>();
    let (answer_sender, answer) = mpsc::channel();

    thread::spawn(move || {
        let done = done_apart(move || forever.recv().is_ok(), &|| true);
        answer_sender.send(done.unwrap()).unwrap();
    });

    assert_eq!(answer.recv_timeout(MOST), Ok(None));
    drop(never_sent);
}

/// A loading that is over when the node is asked to stop is told all the same; one whose thread falls is refused, and not waited for.
#[test]
fn neutral_a_loading_that_ends_is_told_whatever_the_node_does() {
    assert_eq!(done_apart(|| 7, &|| false).unwrap(), Some(7));

    let fallen = done_apart::<()>(|| panic!("on purpose"), &|| false);

    assert!(fallen.is_err());
}
