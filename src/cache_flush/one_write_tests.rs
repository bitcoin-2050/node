//! The coins cache reaches its bound while the state is being written: one write is enough.

use std::num::NonZeroUsize;
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::Duration;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges, UtxoStore,
};

use super::duties_tests::{directory_of, tip_at};
use super::{BoundedStore, CacheBound, WriteUnderWay};
use crate::blocks_to_store::{BlocksToStore, StoringRule};
use crate::chain::ChainName;
use crate::coins_cache::{CacheAfterWrite, CacheWatch, CoinsCacheBudget, WriteCause};
use crate::paged_state::PagedUtxoState;
use crate::state::UtxoState;
use crate::storage::NodeStorage;
use crate::storage_thread::{BlocksDurable, start_storage_thread};
use crate::sync::Persistence;

/// The coins of the first block, being written, and of the second, which come meanwhile.
const COINS_WRITTEN: u16 = 8_000;
const COINS_SINCE: u16 = 4_000;
/// How long the write under way still takes once the cache is at its bound.
const REST_OF_THE_WRITE: Duration = Duration::from_millis(200);

/// A block that makes `coin_count` coins of its own.
fn block_of(height: u32, coin_count: u16) -> BlockChanges {
    let mut created = Vec::new();
    for number in 0..coin_count {
        let mut txid = [0; 32];
        txid[..2].copy_from_slice(&number.to_be_bytes());
        txid[2..6].copy_from_slice(&height.to_be_bytes());
        created.push(CoinCreation {
            outpoint: OutPoint {
                txid,
                output_index: 0,
            },
            coin: Coin {
                height,
                is_coinbase: false,
                amount_sats: 1,
                script_pubkey: vec![0x51; 30].into(),
            },
            rule: CreationRule::MustBeNew,
        });
    }
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created,
        }],
    }
}

fn held_bytes(state: &PagedUtxoState) -> u64 {
    UtxoState::cache_usage(state).unwrap().total_bytes()
}

/// The bound is reached while a write is under way: its end is waited for, and leaves the room asked for. No
/// second write starts, which the next blocks would wait for in turn.
#[test]
fn breaking_the_cache_is_not_written_twice_for_one_bound() {
    let mut state = PagedUtxoState::create_empty(&directory_of("one-write"), tip_at(0)).unwrap();
    state.apply_block(&block_of(1, COINS_WRITTEN)).unwrap();
    let (word, answered) = sync_channel(1);
    let blocks = BlocksDurable::told_by(answered);
    state
        .start_write(tip_at(1), CacheAfterWrite::Emptied, Some(blocks))
        .unwrap();
    state.apply_block(&block_of(2, COINS_SINCE)).unwrap();
    let held_during_the_write = held_bytes(&state);
    let engine_bytes = state.engine_resident_bytes();
    // The watch expects the next batch to bring as much again.
    let just_under = held_during_the_write * 2 + engine_bytes - 1;
    let mut watch = CacheWatch::new(CoinsCacheBudget::of_bytes(just_under));
    let directory = directory_of("one-write-blocks");
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.join("state"),
        checkpoint_interval_blocks: NonZeroUsize::MAX,
        checkpoint_heavy_bytes: 0,
    };
    let storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();

    thread::scope(|scope| {
        let (store, storage_thread) = start_storage_thread(scope, storage);
        let bound = CacheBound {
            watch: &mut watch,
            persistence: &persistence,
            chain: ChainName::Regtest,
        };
        let rule = StoringRule::alone(BlocksToStore::Every);
        let mut bounded = BoundedStore::new(store, Some(bound), None, rule);
        bounded.last_stored_tip = Some(tip_at(2));
        bounded.under_way = Some(WriteUnderWay {
            tip: tip_at(1),
            cause: WriteCause::CacheBound,
        });
        scope.spawn(move || {
            thread::sleep(REST_OF_THE_WRITE);
            word.send(Ok(())).unwrap();
        });

        bounded.write_when_called_for(&mut state).unwrap();

        assert!(bounded.under_way.is_none(), "a second write started");
        drop(bounded);
        storage_thread.join().unwrap().1.unwrap();
    });
    assert_eq!(state.written_tip(), tip_at(1));
    assert!(held_bytes(&state) < held_during_the_write);
    std::fs::remove_dir_all(&directory).unwrap();
}
