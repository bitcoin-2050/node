//! The UTXO state on disk: the `utxo-store` crate's page engine behind the node's state interface,
//! with the changes since its last write in memory in front of it.

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin::OutPoint;
use bitcoin2050::block_download::DownloadError;
use bitcoin2050::chain::ChainName;
use bitcoin2050::follow::{
    FollowOptions, FollowReport, FollowUntil, Following, sync_and_follow_with_state,
};
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::state::{StateError, UtxoState, write_chain_marker};
use bitcoin2050::sync::{
    PeerSource, Persistence, SyncError, SyncRequest, SyncTarget, SyncedChain, sync_from_peer,
    sync_with_state,
};
use bitcoin2050_utxo_store::RoundStart;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::ChainTip;
use support::{
    CoinbaseClaim, FEE_SATS, PeerBehaviour, PeerRecord, RegtestChain, SUBSIDY_SATS, TestDirectory,
    anyone_can_spend, coins_on_disk, expected_coins, regtest_request, serve, serve_switching,
    spend, synced_coins, test_options,
};

/// How long a test waits for the tip it expects: far more than a loaded machine needs.
const FOLLOW_WITHIN: Duration = Duration::from_secs(120);
/// The state is written at shutdown only while following.
const NO_PERIODIC_STATE_WRITE: Duration = Duration::from_secs(3_600);

fn persistence_in(directory: &TestDirectory, interval_blocks: usize) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(interval_blocks).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// Syncs `chain` up to `tip` from a peer behaving as `behaviour`, the state on disk in
/// `persistence`.
fn sync_on_disk(
    chain: &RegtestChain,
    tip: ChainTip,
    behaviour: PeerBehaviour,
    persistence: &Persistence,
) -> (Result<SyncedChain<PagedUtxoState>, SyncError>, PeerRecord) {
    let (peer_address, peer) = serve(chain, behaviour);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, tip);
    let synced =
        sync_with_state::<PagedUtxoState>(&request, Some(persistence), &verifier, test_options(2));
    (synced, peer.join())
}

/// The state written in `persistence`, read back as the node reads it at start.
fn state_read_back(persistence: &Persistence) -> PagedUtxoState {
    PagedUtxoState::open(&persistence.chainstate_directory())
        .unwrap()
        .unwrap()
}

#[test]
fn passing_a_sync_on_disk_leaves_the_set_at_the_tip_in_the_engine() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("paged-state-at-tip");
    let persistence = persistence_in(&directory, 25);

    let (synced, _) = sync_on_disk(&chain, chain.tip(), PeerBehaviour::Honest, &persistence);

    let synced = synced.unwrap();
    assert_eq!(synced.checkpoint_count, 5);
    assert_eq!(synced.set.written_tip(), chain.tip());
    drop(synced);
    let on_disk = state_read_back(&persistence);
    assert_eq!(on_disk.written_tip(), chain.tip());
    assert_eq!(coins_on_disk(&on_disk), expected_coins(&chain.blocks));
}

/// A state on disk of another chain is refused, never synced over.
#[test]
fn breaking_a_state_on_disk_of_another_chain_is_refused() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("paged-other-chain");
    let persistence = persistence_in(&directory, 25);
    let (first, _) = sync_on_disk(
        &chain,
        chain.tip_at(10),
        PeerBehaviour::Honest,
        &persistence,
    );
    drop(first.unwrap());
    write_chain_marker(&persistence, ChainName::Testnet4).unwrap();

    let (refused, record) = sync_on_disk(&chain, chain.tip(), PeerBehaviour::Honest, &persistence);

    assert_eq!(
        refused.unwrap_err(),
        SyncError::State(StateError::OtherChainOnDisk {
            expected: ChainName::Regtest,
            found: "testnet4".to_owned(),
            marker: persistence.chain_marker_file(),
        })
    );
    assert_eq!(record.sent_block_count, 0);
}

/// The small file that names the chain left out of a copy, emptied, or full of the zeros of a disk that never had it: the coins are whole, and the refusal
/// says what to write. With that word, the node goes on.
#[test]
fn breaking_a_state_whose_chain_is_not_said_tells_what_to_write() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("paged-chain-not-said");
    let persistence = persistence_in(&directory, 25);
    let (first, _) = sync_on_disk(
        &chain,
        chain.tip_at(10),
        PeerBehaviour::Honest,
        &persistence,
    );
    drop(first.unwrap());
    let marker = persistence.chain_marker_file();

    std::fs::remove_file(&marker).unwrap();
    let missing = PagedUtxoState::read_checkpoint(&persistence, ChainName::Regtest).unwrap_err();
    std::fs::write(&marker, [0; 7]).unwrap();
    let zeros = PagedUtxoState::read_checkpoint(&persistence, ChainName::Regtest).unwrap_err();

    let not_said = StateError::ChainNotSaid {
        marker: marker.clone(),
        expected: ChainName::Regtest,
    };
    assert_eq!([&missing, &zeros], [&not_said, &not_said]);
    assert!(missing.to_string().contains("write this word alone in it"));
    std::fs::write(&marker, "regtest").unwrap();
    let (synced, _) = sync_on_disk(&chain, chain.tip(), PeerBehaviour::Honest, &persistence);
    assert_eq!(synced.unwrap().set.written_tip(), chain.tip());
}

/// Keeping the state on disk changes nothing to the set reached: the same as the set in memory, for
/// the same chain.
#[test]
fn neutral_the_state_on_disk_reaches_the_set_in_memory_reaches() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("paged-versus-memory");

    let (on_disk, _) = sync_on_disk(
        &chain,
        chain.tip(),
        PeerBehaviour::Honest,
        &persistence_in(&directory, 30),
    );
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let in_memory = sync_from_peer(
        &regtest_request(peer_address, chain.tip()),
        None,
        &verifier,
        test_options(2),
    )
    .unwrap();
    peer.join();

    assert_eq!(
        coins_on_disk(&on_disk.unwrap().set),
        synced_coins(&in_memory)
    );
}

/// A sync that stops midway (the peer loses block 65) leaves the engine at its last write, 60.
#[test]
fn inverse_a_sync_on_disk_cut_short_resumes_from_the_engines_last_unit() {
    let chain = RegtestChain::with_spends();
    let directory = TestDirectory::new("paged-cut-short");
    let persistence = persistence_in(&directory, 20);

    let (cut_short, _) = sync_on_disk(
        &chain,
        chain.tip(),
        PeerBehaviour::NotFoundAt(65),
        &persistence,
    );
    assert_eq!(
        cut_short.unwrap_err(),
        SyncError::Download(DownloadError::BlockNotFound {
            block_hash: chain.tip_at(65).block_hash,
        })
    );
    assert_eq!(
        state_read_back(&persistence).written_tip(),
        chain.tip_at(60)
    );

    let (resumed, record) = sync_on_disk(&chain, chain.tip(), PeerBehaviour::Honest, &persistence);

    let resumed = resumed.unwrap();
    assert_eq!(resumed.resumed_from, Some(chain.tip_at(60)));
    let blocks_after_checkpoint = usize::try_from(chain.tip_height() - 60).unwrap();
    assert_eq!(record.sent_block_count, blocks_after_checkpoint);
    drop(resumed);
    let on_disk = state_read_back(&persistence);
    assert_eq!(coins_on_disk(&on_disk), expected_coins(&chain.blocks));
}

/// The coinbase both branches spend, each its own way: mature after the common part.
const DOUBLE_SPENT_COINBASE_HEIGHT: u32 = 2;

/// A transaction spending `coin` into `output_count` equal outputs.
fn spend_into(coin: OutPoint, output_count: u64) -> bitcoin::Transaction {
    let each_sats = (SUBSIDY_SATS - FEE_SATS) / output_count;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        outputs.push(anyone_can_spend(each_sats));
    }
    spend(&[coin], outputs)
}

/// Follows from two peers, the second switching from `old_branch` to `new_branch`, until the tip is
/// `new_branch`'s.
fn follow_on_disk(
    old_branch: &RegtestChain,
    new_branch: &RegtestChain,
    persistence: &Persistence,
) -> FollowReport<PagedUtxoState> {
    let (first_address, first_peer) = serve(old_branch, PeerBehaviour::Honest);
    let (second_address, second_peer) = serve_switching(old_branch, new_branch);
    let addresses: Vec<SocketAddr> = vec![first_address, second_address];
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(addresses.iter().map(Into::into).collect()),
        target: SyncTarget::BestChain,
    };
    let follow = FollowOptions {
        until: FollowUntil::TipReached {
            tip: new_branch.tip(),
            refused_at_least: 0,
            within: FOLLOW_WITHIN,
        },
        state_write_interval: NO_PERIODIC_STATE_WRITE,
    };
    let verifier = ScriptVerifier::new();
    let following = Following {
        follow,
        mempool: None,
        binds: Vec::new(),
        interfaces: None,
    };
    let report = sync_and_follow_with_state::<PagedUtxoState>(
        &request,
        persistence,
        &verifier,
        test_options(2),
        following,
    );
    first_peer.join();
    second_peer.join();
    report.unwrap()
}

/// A reorganisation of two blocks whose old branch was written into the engine before the follower
/// started.
#[test]
fn derived_a_reorganisation_across_a_write_leaves_the_winning_branchs_set_on_disk() {
    let common = RegtestChain::with_spends();
    let coinbase = common.coinbase_outpoint(DOUBLE_SPENT_COINBASE_HEIGHT);
    let mut old_branch = common.clone();
    old_branch.mine(vec![spend_into(coinbase, 1)], CoinbaseClaim::Subsidy);
    old_branch.mine_empty_blocks(1);
    let mut new_branch = common.clone();
    new_branch.mine(vec![spend_into(coinbase, 2)], CoinbaseClaim::Subsidy);
    new_branch.mine_empty_blocks(2);
    let directory = TestDirectory::new("paged-reorganisation");
    let persistence = persistence_in(&directory, 40);

    let report = follow_on_disk(&old_branch, &new_branch, &persistence);

    assert_eq!(report.initial_tip, old_branch.tip());
    assert_eq!(report.tip, new_branch.tip());
    assert_eq!(report.reorganisations.len(), 1);
    assert_eq!(report.reorganisations[0].fork_height, common.tip_height());
    drop(report);
    let on_disk = state_read_back(&persistence);
    assert_eq!(on_disk.written_tip(), new_branch.tip());
    assert_eq!(coins_on_disk(&on_disk), expected_coins(&new_branch.blocks));
}

/// On the way to the tip the engine rewrites the set seldom; once the node follows the tip, as often
/// as a set that is kept asks.
#[test]
fn derived_the_engine_takes_its_runs_in_sooner_once_the_node_follows_the_tip() {
    let chain = RegtestChain::with_spends();
    let mut longer_chain = chain.clone();
    longer_chain.mine_empty_blocks(1);
    let directory = TestDirectory::new("paged-round-start");
    let persistence = persistence_in(&directory, 40);

    let (synced, _record) = sync_on_disk(&chain, chain.tip(), PeerBehaviour::Honest, &persistence);
    let on_the_way = synced.unwrap().set.engine().round_start();
    let followed = follow_on_disk(&chain, &longer_chain, &persistence);

    assert_eq!(on_the_way, RoundStart::AtAQuarter);
    assert_eq!(followed.set.engine().round_start(), RoundStart::AtATenth);
}
