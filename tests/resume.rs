//! The node's state on disk: written at each checkpoint, read back when the node starts again,
//! refused when it does not belong to the chain synced.

mod support;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use bitcoin2050::block_download::DownloadError;
use bitcoin2050::final_state::{FinalStateError, read_final_state, write_final_state};
use bitcoin2050::snapshot_chainstates::write_state_base;
use bitcoin2050::state::StateError;
use bitcoin2050::sync::{Persistence, SyncError, SyncOptions, SyncedChain, sync_from_peer};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    CoinEntry, CoinbaseClaim, PeerBehaviour, PeerRecord, RegtestChain, TestDirectory,
    expected_coins, regtest_request, serve, test_options,
};

/// A checkpoint every `interval_blocks` blocks, into `state_file`.
fn persistence(state_file: &Path, interval_blocks: usize) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: state_file.to_path_buf(),
        checkpoint_interval_blocks: NonZeroUsize::new(interval_blocks).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// Syncs `chain` up to `tip` from a peer behaving as `behaviour`, keeping the state as
/// `persistence` says.
fn sync_keeping_state(
    chain: &RegtestChain,
    tip: ChainTip,
    behaviour: PeerBehaviour,
    persistence: &Persistence,
    options: &SyncOptions,
) -> (Result<SyncedChain, SyncError>, PeerRecord) {
    let (peer_address, peer) = serve(chain, behaviour);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, tip);
    let synced = sync_from_peer(&request, Some(persistence), &verifier, *options);
    (synced, peer.join())
}

/// The coins of a set, in outpoint order.
fn coins_of(set: &PreparedSet) -> Vec<CoinEntry> {
    let mut coins = Vec::new();
    for (outpoint, coin) in set.coins() {
        coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    }
    coins.sort();
    coins
}

/// The coins and the tip of the state file at `path`.
fn state_on_disk(path: &Path) -> (Vec<CoinEntry>, ChainTip) {
    let mut coins = Vec::new();
    let header = read_final_state(path, |outpoint, coin| {
        coins.push((
            (outpoint.txid, outpoint.output_index),
            (
                coin.height,
                coin.is_coinbase,
                coin.amount_sats,
                coin.script_pubkey.to_vec(),
            ),
        ));
    })
    .unwrap();
    coins.sort();
    (coins, header.tip)
}

fn state_file_in(directory: &TestDirectory) -> PathBuf {
    directory.path.join("utxo-set.bin")
}

#[test]
fn passing_a_sync_keeping_its_state_leaves_the_set_at_the_tip_on_disk() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("state-at-tip");
    let state_file = state_file_in(&directory);

    let (synced, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file, 25),
        &test_options(2),
    );

    let synced = synced.unwrap();
    assert_eq!(synced.resumed_from, None);
    assert_eq!(synced.checkpoint_count, 5);
    assert_eq!(
        state_on_disk(&state_file),
        (expected_coins(&chain.blocks), chain.tip())
    );
}

/// One download across the whole target: the state is written at each checkpoint while the download
/// goes on.
#[test]
fn passing_one_download_survives_every_checkpoint() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("one-download");
    let state_file = state_file_in(&directory);

    let (synced, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file, 25),
        &test_options(2),
    );

    let synced = synced.unwrap();
    assert_eq!(synced.checkpoint_count, 5);
    assert_eq!(synced.downloads_started, 1);
}

/// The checkpoints land where the segments of the interval used to end, and at the tip.
#[test]
fn neutral_the_checkpoints_land_at_the_same_heights() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("checkpoint-heights");
    let state_file = state_file_in(&directory);
    let tip_height = chain.tip().height;
    let mut expected_heights: Vec<u32> = (25..tip_height).step_by(25).collect();
    expected_heights.push(tip_height);

    let (synced, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file, 25),
        &test_options(2),
    );

    assert_eq!(synced.unwrap().checkpoint_heights, expected_heights);
}

/// A sync that stops midway (here the peer loses block 65) leaves its last checkpoint, at 60.
#[test]
fn inverse_a_sync_cut_short_resumes_from_its_last_checkpoint_to_the_set_of_a_whole_sync() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("cut-short");
    let state_file = state_file_in(&directory);
    let kept = persistence(&state_file, 20);

    let (cut_short, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::NotFoundAt(65),
        &kept,
        &test_options(2),
    );
    assert_eq!(
        cut_short.unwrap_err(),
        SyncError::Download(DownloadError::BlockNotFound {
            block_hash: chain.tip_at(65).block_hash,
        })
    );
    assert_eq!(state_on_disk(&state_file).1, chain.tip_at(60));

    let (resumed, record) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    let resumed = resumed.unwrap();
    assert_eq!(resumed.resumed_from, Some(chain.tip_at(60)));
    assert_eq!(coins_of(&resumed.set), expected_coins(&chain.blocks));
    let blocks_after_checkpoint = usize::try_from(chain.tip_height() - 60).unwrap();
    assert_eq!(record.sent_block_count, blocks_after_checkpoint);
    assert_eq!(state_on_disk(&state_file).1, chain.tip());
}

#[test]
fn breaking_a_state_of_another_chain_is_refused_with_both_magics() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("other-chain");
    let state_file = state_file_in(&directory);
    write_final_state(
        &state_file,
        &PreparedSet::new(),
        NetworkMagic::TESTNET4,
        chain.tip_at(10),
    )
    .unwrap();

    let (refusal, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file, 20),
        &test_options(2),
    );

    assert_eq!(
        refusal.unwrap_err(),
        SyncError::State(StateError::OtherChain {
            expected: NetworkMagic::REGTEST,
            found: NetworkMagic::TESTNET4,
        })
    );
}

/// A damaged state is refused, never taken for an empty one: starting again from the genesis block
/// would hide the damage.
#[test]
fn breaking_a_damaged_state_file_is_refused_by_its_checksum() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("damaged");
    let state_file = state_file_in(&directory);
    let kept = persistence(&state_file, 20);
    sync_keeping_state(
        &chain,
        chain.tip_at(40),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    )
    .0
    .unwrap();
    let mut state_bytes = std::fs::read(&state_file).unwrap();
    let middle = state_bytes.len() / 2;
    state_bytes[middle] ^= 0x01;
    std::fs::write(&state_file, state_bytes).unwrap();

    let (refusal, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    assert_eq!(
        refusal.unwrap_err(),
        SyncError::State(StateError::Read(FinalStateError::ChecksumMismatch))
    );
}

#[test]
fn breaking_a_state_on_a_block_the_peers_chain_does_not_hold_is_refused() {
    let chain = RegtestChain::with_spends();
    let mut other_chain = RegtestChain::new();
    other_chain.mine_empty_blocks(9);
    other_chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let foreign_tip = other_chain.tip_at(10);
    let directory = TestDirectory::new("off-chain");
    let state_file = state_file_in(&directory);
    write_final_state(
        &state_file,
        &PreparedSet::new(),
        NetworkMagic::REGTEST,
        foreign_tip,
    )
    .unwrap();
    let kept = persistence(&state_file, 20);
    // The state alone, without its blocks, as one rebuilt from other files.
    write_state_base(&kept, &foreign_tip.block_hash).unwrap();

    let (refusal, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    assert_eq!(
        refusal.unwrap_err(),
        SyncError::CheckpointOffChain {
            checkpoint: foreign_tip,
            found: Some(chain.tip_at(10).block_hash),
        }
    );
}

#[test]
fn breaking_a_state_past_the_tip_asked_for_is_refused() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("past-tip");
    let state_file = state_file_in(&directory);
    let kept = persistence(&state_file, 20);
    sync_keeping_state(
        &chain,
        chain.tip_at(90),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    )
    .0
    .unwrap();

    let (refusal, _) = sync_keeping_state(
        &chain,
        chain.tip_at(50),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    assert_eq!(
        refusal.unwrap_err(),
        SyncError::CheckpointAboveTip {
            checkpoint: chain.tip_at(90),
            tip: chain.tip_at(50),
        }
    );
}

/// A checkpoint after every block or a single one at the tip: the same set.
#[test]
fn neutral_the_checkpoint_interval_does_not_change_the_set() {
    let chain = RegtestChain::with_spends();
    let every_block_directory = TestDirectory::new("every-block");
    let once_directory = TestDirectory::new("once");

    let every_block = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file_in(&every_block_directory), 1),
        &test_options(2),
    )
    .0
    .unwrap();
    let once = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence(&state_file_in(&once_directory), 1_000),
        &test_options(2),
    )
    .0
    .unwrap();

    assert_eq!(coins_of(&every_block.set), coins_of(&once.set));
    assert_eq!(every_block.checkpoint_count, chain.blocks.len() - 1);
    assert_eq!(once.checkpoint_count, 1);
}

/// A state already at the tip: the node asks for no block and writes nothing.
#[test]
fn derived_a_state_already_at_the_tip_downloads_no_block() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("at-tip");
    let state_file = state_file_in(&directory);
    let kept = persistence(&state_file, 20);
    sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    )
    .0
    .unwrap();

    let (again, record) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    let again = again.unwrap();
    assert_eq!(again.resumed_from, Some(chain.tip()));
    assert_eq!(again.checkpoint_count, 0);
    assert_eq!(record.sent_block_count, 0);
    assert_eq!(coins_of(&again.set), expected_coins(&chain.blocks));
}

/// A write killed midway leaves its partial file beside the state: the state still reads back, and
/// the next checkpoint replaces the partial file.
#[test]
fn derived_a_partial_file_left_by_a_killed_write_is_ignored_and_replaced() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("partial");
    let state_file = state_file_in(&directory);
    let kept = persistence(&state_file, 20);
    sync_keeping_state(
        &chain,
        chain.tip_at(40),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    )
    .0
    .unwrap();
    let partial_file = state_file.with_extension("partial");
    std::fs::write(&partial_file, b"a write killed after a few bytes").unwrap();

    let (resumed, _) = sync_keeping_state(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &kept,
        &test_options(2),
    );

    assert_eq!(resumed.unwrap().resumed_from, Some(chain.tip_at(40)));
    assert_eq!(
        state_on_disk(&state_file),
        (expected_coins(&chain.blocks), chain.tip())
    );
    assert!(!partial_file.exists());
}
