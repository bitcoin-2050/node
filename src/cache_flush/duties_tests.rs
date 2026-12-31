//! What follows a checkpoint, on its own thread: never before the state is on the disk.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::thread;
use std::time::Duration;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::chain::ChainTip;

use super::{AfterCheckpoint, CacheFlushError, CheckpointOrder, do_duties_until_hung_up};
use crate::clock::Instant;
use crate::coins_cache::CacheAfterWrite;
use crate::paged_state::PagedUtxoState;
use crate::state::StateDurable;
use crate::storage::NodeStorage;
use crate::storage_sink::SinkError;
use crate::storage_thread::{BlocksDurable, ThreadedStore, start_storage_thread};

/// How long nothing must happen before the test says that nothing does.
const A_WHILE: Duration = Duration::from_millis(200);
const PATIENCE: Duration = Duration::from_secs(60);
const REFUSED_HEIGHT: u32 = 13;

/// Tells the height of each checkpoint its duties are done for; refuses one of them.
struct ToldDuties {
    done: Sender<u32>,
}

impl AfterCheckpoint for ToldDuties {
    fn after_checkpoint(
        &mut self,
        _store: &mut ThreadedStore,
        tip: ChainTip,
        _writing_start: Instant,
    ) -> Result<(), CacheFlushError> {
        if tip.height == REFUSED_HEIGHT {
            return Err(CacheFlushError::Sink(SinkError::StorageThreadStopped));
        }
        self.done.send(tip.height).unwrap();
        Ok(())
    }
}

pub(super) fn tip_at(height: u32) -> ChainTip {
    let hash_bytes = [u8::try_from(height).unwrap(); 32];
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
    }
}

fn order_of(height: u32, state: StateDurable) -> CheckpointOrder {
    CheckpointOrder {
        tip: tip_at(height),
        writing_start: Instant::now(),
        state,
    }
}

pub(super) fn directory_of(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-duties-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    directory
}

/// Runs the duties' thread beside `play`, which orders them and hears of those done; how they ended.
fn duties_beside(
    name: &str,
    play: impl FnOnce(SyncSender<CheckpointOrder>, &Receiver<u32>),
) -> Result<(), CacheFlushError> {
    let directory = directory_of(name);
    let storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
    let ended = thread::scope(|scope| {
        let (store, storage_thread) = start_storage_thread(scope, storage);
        let (orders, received_orders) = sync_channel(1);
        let (done_sender, done) = channel();
        let running = scope.spawn(move || {
            let mut duties = ToldDuties { done: done_sender };
            do_duties_until_hung_up(&received_orders, &mut duties, store)
        });
        play(orders, &done);
        let ended = running.join().unwrap();
        storage_thread.join().unwrap().1.unwrap();
        ended
    });
    std::fs::remove_dir_all(&directory).ok();
    ended
}

/// A state whose write of the block at `height` waits for the word given back.
fn state_being_written(
    name: &str,
    height: u32,
) -> (
    PagedUtxoState,
    StateDurable,
    SyncSender<Result<(), SinkError>>,
) {
    let mut state = PagedUtxoState::create_empty(&directory_of(name), tip_at(0)).unwrap();
    let (word, answered) = sync_channel(1);
    let blocks = BlocksDurable::told_by(answered);
    let named = state
        .start_write(tip_at(height), CacheAfterWrite::Kept, Some(blocks))
        .unwrap();
    (state, StateDurable::Once(named), word)
}

/// A state killed before it is named must find its blocks again: nothing is pruned until then.
#[test]
fn breaking_nothing_is_pruned_before_the_state_is_on_the_disk() {
    let (mut state, durable, word) = state_being_written("before-state", 7);

    let ended = duties_beside("before", |orders, done| {
        orders.send(order_of(7, durable)).unwrap();
        assert_eq!(done.recv_timeout(A_WHILE), Err(RecvTimeoutError::Timeout));
        word.send(Ok(())).unwrap();
        assert_eq!(done.recv_timeout(PATIENCE), Ok(7));
    });

    assert_eq!(ended, Ok(()));
    state.finish_write().unwrap();
    assert_eq!(state.written_tip(), tip_at(7));
}

/// The blocks could not be stored: the state is not written, and nothing is pruned for it.
#[test]
fn inverse_a_state_never_written_ends_the_duties_without_one() {
    let (mut state, durable, word) = state_being_written("never-state", 7);

    let ended = duties_beside("never", |orders, done| {
        orders.send(order_of(7, durable)).unwrap();
        word.send(Err(SinkError::StorageThreadStopped)).unwrap();
        assert!(done.recv_timeout(PATIENCE).is_err());
    });

    assert_eq!(ended, Ok(()));
    assert!(state.finish_write().is_err());
    assert_eq!(state.written_tip(), tip_at(0));
}

/// A duty that fails ends them: whoever orders another finds nobody, and the failure is told.
#[test]
fn derived_a_failed_duty_is_told_and_no_other_is_done() {
    let ended = duties_beside("failed", |orders, done| {
        orders.send(order_of(5, StateDurable::Already)).unwrap();
        orders
            .send(order_of(REFUSED_HEIGHT, StateDurable::Already))
            .unwrap();
        while orders.send(order_of(20, StateDurable::Already)).is_ok() {
            thread::yield_now();
        }
        assert_eq!(done.iter().collect::<Vec<u32>>(), vec![5]);
    });

    let failure = CacheFlushError::Sink(SinkError::StorageThreadStopped);
    assert_eq!(ended, Err(failure));
}
