//! Transactions undone by a reorganisation, then confirmed again at another height.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::path::PathBuf;

use bitcoin2050::coins_cache::CacheAfterWrite;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::chain::ChainTip;

/// The height of the block that first confirms the transaction.
const FIRST_CONFIRMATION_HEIGHT: u32 = 700_002;
/// The height of the block that confirms it again on the other branch.
const SECOND_CONFIRMATION_HEIGHT: u32 = FIRST_CONFIRMATION_HEIGHT + 1;

fn scratch_directory(name: &str) -> PathBuf {
    let directory = test_folders::own_folder().join(format!("full-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    directory
}

/// The tip at `height` of the branch `branch`.
fn tip(height: u32, branch: u8) -> ChainTip {
    let mut hash_bytes = [branch; 32];
    hash_bytes[..4].copy_from_slice(&height.to_le_bytes());
    ChainTip {
        height,
        block_hash: BlockHash::from_hash(Hash256::from_bytes(hash_bytes)),
    }
}

fn outpoint(seed: u8) -> OutPoint {
    OutPoint {
        txid: [seed; 32],
        output_index: 0,
    }
}

fn coin(height: u32) -> Coin {
    Coin {
        height,
        is_coinbase: false,
        amount_sats: 50_000,
        script_pubkey: vec![0x51].into(),
    }
}

/// A block of one transaction that spends `spent` and creates one coin at `created`.
fn block(spent: &[OutPoint], created: OutPoint, height: u32) -> BlockChanges {
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: spent.to_vec(),
            created: vec![CoinCreation {
                outpoint: created,
                coin: coin(height),
                rule: CreationRule::MustBeNew,
            }],
        }],
    }
}

/// A reorganisation as the follower runs it.
fn confirmation_height_after_reorganisation(name: &str, cache: CacheAfterWrite) -> u32 {
    let funding = outpoint(1);
    let transaction_output = outpoint(2);
    let directory = scratch_directory(name);
    let mut state = PagedUtxoState::create_empty(&directory, tip(0, 0)).unwrap();
    let funding_height = FIRST_CONFIRMATION_HEIGHT - 1;
    state
        .apply_block(&block(&[], funding, funding_height))
        .unwrap();
    let confirming = block(&[funding], transaction_output, FIRST_CONFIRMATION_HEIGHT);
    let spent = state.apply_block(&confirming).unwrap();
    state
        .write_with(tip(FIRST_CONFIRMATION_HEIGHT, 0), cache)
        .unwrap();

    state.undo_block(&confirming, &spent).unwrap();
    let other_branch_block = block(&[], outpoint(3), FIRST_CONFIRMATION_HEIGHT);
    state.apply_block(&other_branch_block).unwrap();
    let confirming_again = block(&[funding], transaction_output, SECOND_CONFIRMATION_HEIGHT);
    state.apply_block(&confirming_again).unwrap();
    state
        .write_with(tip(SECOND_CONFIRMATION_HEIGHT, 1), cache)
        .unwrap();
    drop(state);

    let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
    let height = reopened.coin(&transaction_output).unwrap().unwrap().height;
    drop(reopened);
    std::fs::remove_dir_all(&directory).unwrap();
    height
}

/// The write that empties the cache.
#[test]
fn inverse_a_transaction_confirmed_again_higher_after_a_reorganisation_is_written_at_its_new_height()
 {
    let height =
        confirmation_height_after_reorganisation("reorg-emptied", CacheAfterWrite::Emptied);

    assert_eq!(height, SECOND_CONFIRMATION_HEIGHT);
}

/// Which keeps the cache.
#[test]
fn inverse_a_transaction_confirmed_again_higher_is_written_at_its_new_height_by_a_checkpoint() {
    let height = confirmation_height_after_reorganisation("reorg-kept", CacheAfterWrite::Kept);

    assert_eq!(height, SECOND_CONFIRMATION_HEIGHT);
}

/// A transaction confirmed again lower than the state on disk has it is written at its new height.
#[test]
fn inverse_a_transaction_confirmed_again_lower_is_written_at_its_new_height() {
    let transaction_output = outpoint(2);
    let directory = scratch_directory("reorg-lower");
    let mut state = PagedUtxoState::create_empty(&directory, tip(0, 0)).unwrap();
    let first_block = block(&[], outpoint(3), FIRST_CONFIRMATION_HEIGHT);
    let first_spent = state.apply_block(&first_block).unwrap();
    let confirming = block(&[], transaction_output, SECOND_CONFIRMATION_HEIGHT);
    let spent = state.apply_block(&confirming).unwrap();
    state
        .write_with(tip(SECOND_CONFIRMATION_HEIGHT, 0), CacheAfterWrite::Kept)
        .unwrap();

    state.undo_block(&confirming, &spent).unwrap();
    state.undo_block(&first_block, &first_spent).unwrap();
    let confirming_lower = block(&[], transaction_output, FIRST_CONFIRMATION_HEIGHT);
    state.apply_block(&confirming_lower).unwrap();
    state
        .write_with(tip(FIRST_CONFIRMATION_HEIGHT, 1), CacheAfterWrite::Kept)
        .unwrap();
    drop(state);

    let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
    let written = reopened.coin(&transaction_output).unwrap().unwrap();
    assert_eq!(written.height, FIRST_CONFIRMATION_HEIGHT);
    assert_eq!(reopened.coin(&outpoint(3)).unwrap(), None);
    assert_eq!(reopened.coin_count(), 1);
    drop(reopened);
    std::fs::remove_dir_all(&directory).unwrap();
}

/// A transaction confirmed again then spent before the write: the engine's coin goes, and none
/// takes its place.
#[test]
fn neutral_a_transaction_confirmed_again_and_spent_leaves_no_coin() {
    let transaction_output = outpoint(2);
    let directory = scratch_directory("reorg-spent");
    let mut state = PagedUtxoState::create_empty(&directory, tip(0, 0)).unwrap();
    let confirming = block(&[], transaction_output, FIRST_CONFIRMATION_HEIGHT);
    let spent = state.apply_block(&confirming).unwrap();
    state
        .write_with(tip(FIRST_CONFIRMATION_HEIGHT, 0), CacheAfterWrite::Kept)
        .unwrap();

    state.undo_block(&confirming, &spent).unwrap();
    let confirming_again = block(&[], transaction_output, SECOND_CONFIRMATION_HEIGHT);
    state.apply_block(&confirming_again).unwrap();
    let spending = block(
        &[transaction_output],
        outpoint(4),
        SECOND_CONFIRMATION_HEIGHT + 1,
    );
    let spent_coins = state.apply_block(&spending).unwrap();
    assert_eq!(state.coin(&transaction_output).unwrap(), None);
    state.undo_block(&spending, &spent_coins).unwrap();
    let restored = state.coin(&transaction_output).unwrap().unwrap();
    assert_eq!(restored.height, SECOND_CONFIRMATION_HEIGHT);
    state.apply_block(&spending).unwrap();
    state
        .write_with(
            tip(SECOND_CONFIRMATION_HEIGHT + 1, 1),
            CacheAfterWrite::Emptied,
        )
        .unwrap();
    drop(state);

    let reopened = PagedUtxoState::open(&directory).unwrap().unwrap();
    assert_eq!(reopened.coin(&transaction_output).unwrap(), None);
    assert!(reopened.coin(&outpoint(4)).unwrap().is_some());
    assert_eq!(reopened.coin_count(), 1);
    drop(reopened);
    std::fs::remove_dir_all(&directory).unwrap();
}
