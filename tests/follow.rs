//! The node follows the tip once synced, and reorganises onto a branch of more work.

mod support;

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin::OutPoint;
use bitcoin2050::final_state::read_final_state;
use bitcoin2050::follow::{FollowOptions, FollowReport, FollowUntil, sync_and_follow};
use bitcoin2050::misbehaviour::{BlockVerdict, DropCause};
use bitcoin2050::snapshot_chainstates::write_state_base;
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_index::BlockValidity;
use bitcoin2050::sync::{
    PeerSource, Persistence, SyncError, SyncRequest, SyncTarget, SyncedChain, sync_from_peer,
};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::ChainTip;
use support::{
    AskedFor, CoinbaseClaim, ConnectedInOrder, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS,
    TestDirectory, anyone_can_spend, expected_coins, serve, serve_switching, serve_switching_as,
    spend, synced_coins, test_options,
};

/// How long a test waits for the tip it expects: far more than a loaded machine needs.
const FOLLOW_WITHIN: Duration = Duration::from_secs(120);
/// The state is written at shutdown only in these tests.
const NO_PERIODIC_STATE_WRITE: Duration = Duration::from_secs(3_600);
/// The coinbase both branches spend, each its own way: mature after the common part.
const DOUBLE_SPENT_COINBASE_HEIGHT: u32 = 2;

/// The common chain, then two branches on it.
fn competing_branches(depth: u32) -> (RegtestChain, RegtestChain, RegtestChain) {
    let common = RegtestChain::with_spends();
    let coinbase = common.coinbase_outpoint(DOUBLE_SPENT_COINBASE_HEIGHT);
    let mut old_branch = common.clone();
    old_branch.mine(vec![spend_into(coinbase, 1)], CoinbaseClaim::Subsidy);
    old_branch.mine_empty_blocks(depth - 1);
    let mut new_branch = common.clone();
    new_branch.mine(vec![spend_into(coinbase, 2)], CoinbaseClaim::Subsidy);
    new_branch.mine_empty_blocks(depth);
    (common, old_branch, new_branch)
}

/// A transaction spending `coin` into `output_count` equal outputs.
fn spend_into(coin: OutPoint, output_count: u64) -> bitcoin::Transaction {
    let each_sats = (SUBSIDY_SATS - FEE_SATS) / output_count;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        outputs.push(anyone_can_spend(each_sats));
    }
    spend(&[coin], outputs)
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// Follows from `peers`, each serving its first chain, or switching to its second, until the tip is
/// `tip` with `refused_at_least` blocks refused.
fn follow_until(
    peers: &[(&RegtestChain, Option<&RegtestChain>)],
    persistence: &Persistence,
    tip: ChainTip,
    refused_at_least: usize,
) -> (FollowReport, Vec<SocketAddr>) {
    let mut addresses = Vec::new();
    let mut served = Vec::new();
    for (first, second) in peers {
        let (address, peer) = match second {
            Some(second) => serve_switching(first, second),
            None => serve(first, PeerBehaviour::Honest),
        };
        addresses.push(address);
        served.push(peer);
    }
    let tip_reached = FollowUntil::TipReached {
        tip,
        refused_at_least,
        within: FOLLOW_WITHIN,
    };
    let report = follow_among(&addresses, persistence, tip_reached);
    for peer in served {
        peer.join();
    }
    (report, addresses)
}

/// Follows from the peers at `addresses`.
fn follow_among(
    addresses: &[SocketAddr],
    persistence: &Persistence,
    until: FollowUntil,
) -> FollowReport {
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(addresses.iter().map(Into::into).collect()),
        target: SyncTarget::BestChain,
    };
    let follow = FollowOptions {
        until,
        state_write_interval: NO_PERIODIC_STATE_WRITE,
    };
    let verifier = ScriptVerifier::new();
    sync_and_follow(&request, persistence, &verifier, test_options(2), follow).unwrap()
}

/// A fresh sync of `chain`, from scratch, without any state.
fn fresh_sync(chain: &RegtestChain) -> SyncedChain {
    let (address, peer) = serve(chain, PeerBehaviour::Honest);
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![address.into()]),
        target: SyncTarget::Tip(chain.tip()),
    };
    let verifier = ScriptVerifier::new();
    let synced = sync_from_peer(&request, None, &verifier, test_options(2)).unwrap();
    peer.join();
    synced
}

/// A reorganisation of `depth` blocks across two test peers: the set reached is the set of a fresh
/// sync of the winning branch, and the reorganisation is recorded.
fn check_reorganisation_of_depth(depth: u32) {
    let (common, old_branch, new_branch) = competing_branches(depth);
    let directory = TestDirectory::new(&format!("follow-reorg-{depth}"));

    let (report, _) = follow_until(
        &[(&old_branch, None), (&old_branch, Some(&new_branch))],
        &persistence_in(&directory),
        new_branch.tip(),
        0,
    );

    assert_eq!(report.initial_tip, old_branch.tip());
    assert_eq!(report.tip, new_branch.tip());
    let followed_coins = synced_coins_of_set(&report);
    assert_eq!(followed_coins, expected_coins(&new_branch.blocks));
    assert_eq!(followed_coins, synced_coins(&fresh_sync(&new_branch)));
    assert_eq!(report.reorganisations.len(), 1);
    let reorganisation = &report.reorganisations[0];
    assert_eq!(reorganisation.fork_height, common.tip_height());
    assert_eq!(
        reorganisation.disconnected.len(),
        usize::try_from(depth).unwrap()
    );
}

/// The coins of the report's set, as `synced_coins` lists a sync's.
fn synced_coins_of_set(report: &FollowReport) -> Vec<support::CoinEntry> {
    support::coins_of_set(&report.set)
}

#[test]
fn passing_a_reorganisation_of_depth_one_reaches_the_set_of_the_winning_branch() {
    check_reorganisation_of_depth(1);
}

#[test]
fn passing_a_reorganisation_of_depth_two_reaches_the_set_of_the_winning_branch() {
    check_reorganisation_of_depth(2);
}

#[test]
fn passing_a_reorganisation_of_depth_ten_reaches_the_set_of_the_winning_branch() {
    check_reorganisation_of_depth(10);
}

/// A competing branch of more work whose first block pays its coinbase one satoshi too much.
#[test]
fn breaking_an_invalid_block_on_the_competing_branch_brings_the_node_back_to_its_chain() {
    let common = RegtestChain::with_spends();
    let mut old_branch = common.clone();
    old_branch.mine_empty_blocks(2);
    let mut invalid_branch = common.clone();
    invalid_branch.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    invalid_branch.mine_empty_blocks(3);
    let directory = TestDirectory::new("follow-invalid-branch");

    let (report, addresses) = follow_until(
        &[(&old_branch, Some(&invalid_branch))],
        &persistence_in(&directory),
        old_branch.tip(),
        1,
    );

    assert_eq!(report.tip, old_branch.tip());
    assert_eq!(
        synced_coins_of_set(&report),
        expected_coins(&old_branch.blocks)
    );
    let refused = &report.refused_blocks[0];
    assert_eq!(refused.verdict, BlockVerdict::Invalid);
    assert_eq!(refused.block.height, common.tip_height() + 1);
    assert_eq!(refused.block.error.reject_reason(), Some("bad-cb-amount"));
    assert_eq!(refused.sender, Some(addresses[0].into()));
    let dropped = report
        .dropped_peers
        .iter()
        .find(|dropped| dropped.address == addresses[0])
        .unwrap();
    assert!(matches!(dropped.cause, DropCause::InvalidBlock(_)));
}

/// The most work lies behind the invalid block: a restart that did not know it would go on from
/// there.
#[test]
fn derived_an_invalid_block_is_still_known_as_such_after_a_restart() {
    let common = RegtestChain::with_spends();
    let mut old_branch = common.clone();
    old_branch.mine_empty_blocks(2);
    let mut invalid_branch = common.clone();
    invalid_branch.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    invalid_branch.mine_empty_blocks(3);
    let directory = TestDirectory::new("follow-invalid-remembered");
    let persistence = persistence_in(&directory);
    let peers = [(&old_branch, Some(&invalid_branch))];
    follow_until(&peers, &persistence, old_branch.tip(), 1);

    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();

    let invalid_block = invalid_branch.tip_at(common.tip_height() + 1).block_hash;
    let common_block = common.tip().block_hash;
    let validity_of = |block_hash| storage.index().entry(&block_hash).unwrap().validity;
    assert_eq!(validity_of(invalid_block), BlockValidity::Failed);
    assert_eq!(validity_of(common_block), BlockValidity::Scripts);
}

/// A regtest node whose operator names no peer (`-connect=0`, or nothing at all) starts on its own,
/// at the genesis block then at the height it stopped at, where it waited for a peer that no seed
/// gives.
#[test]
fn passing_a_regtest_node_without_a_peer_starts_where_it_stands() {
    let chain = RegtestChain::with_spends();
    let empty_directory = TestDirectory::new("follow-alone-empty");
    let synced_directory = TestDirectory::new("follow-alone-synced");
    let genesis = RegtestChain::new().tip();
    follow_until(
        &[(&chain, None)],
        &persistence_in(&synced_directory),
        chain.tip(),
        0,
    );

    let (at_genesis, _) = follow_until(&[], &persistence_in(&empty_directory), genesis, 0);
    let (resumed, _) = follow_until(&[], &persistence_in(&synced_directory), chain.tip(), 0);

    assert_eq!(at_genesis.tip, genesis);
    assert_eq!(resumed.initial_tip, chain.tip());
    assert_eq!(synced_coins_of_set(&resumed), expected_coins(&chain.blocks));
}

/// Two branches of equal work: the node stands on the first it saw, a block on the second makes it
/// leave, and that block is invalid.
#[test]
fn inverse_of_two_equal_branches_the_first_seen_is_the_one_kept() {
    let common = RegtestChain::with_spends();
    let mut first_seen = common.clone();
    first_seen.mine_empty_blocks(1);
    let mut second_seen = common.clone();
    let split = spend_into(common.coinbase_outpoint(DOUBLE_SPENT_COINBASE_HEIGHT), 2);
    second_seen.mine(vec![split], CoinbaseClaim::Subsidy);
    second_seen.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let directory = TestDirectory::new("follow-equal-branches");

    let (report, _) = follow_until(
        &[(&first_seen, Some(&second_seen))],
        &persistence_in(&directory),
        first_seen.tip(),
        1,
    );

    assert_eq!(report.tip, first_seen.tip());
    assert_eq!(
        synced_coins_of_set(&report),
        expected_coins(&first_seen.blocks)
    );
    assert_eq!(
        report.refused_blocks[0].block.height,
        common.tip_height() + 2
    );
}

/// The blocks of the branch left stay stored, readable.
#[test]
fn neutral_the_blocks_of_the_branch_left_stay_stored() {
    let (_, old_branch, new_branch) = competing_branches(2);
    let directory = TestDirectory::new("follow-old-branch-kept");
    let persistence = persistence_in(&directory);

    follow_until(
        &[(&old_branch, Some(&new_branch))],
        &persistence,
        new_branch.tip(),
        0,
    );

    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    let old_tip_hash = old_branch.tip().block_hash;
    let stored = storage.read_block(&old_tip_hash).unwrap();
    assert_eq!(
        stored,
        old_branch.block_bytes()[old_branch.blocks.len() - 1]
    );
    assert!(storage.read_undo(&old_tip_hash).is_ok());
}

/// A reorganisation across a restart: the state written at the old chain's tip, the node stopped,
/// then peers that offer only the new branch.
#[test]
fn inverse_a_reorganisation_across_a_checkpoint_and_a_restart_rewinds_with_the_stored_undo() {
    let (_, old_branch, new_branch) = competing_branches(3);
    let directory = TestDirectory::new("follow-restart");
    let persistence = persistence_in(&directory);
    let verifier = ScriptVerifier::new();
    let (first_address, first_peer) = serve(&old_branch, PeerBehaviour::Honest);
    let first_run = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![first_address.into()]),
        target: SyncTarget::BestChain,
    };
    let stopped = sync_from_peer(&first_run, Some(&persistence), &verifier, test_options(2));
    first_peer.join();
    assert_eq!(stopped.unwrap().tip, old_branch.tip());

    let (second_address, second_peer) = serve(&new_branch, PeerBehaviour::Honest);
    let second_run = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![second_address.into()]),
        target: SyncTarget::BestChain,
    };
    let restarted = sync_from_peer(&second_run, Some(&persistence), &verifier, test_options(2));
    second_peer.join();

    let restarted = restarted.unwrap();
    assert_eq!(restarted.resumed_from, Some(old_branch.tip()));
    assert_eq!(restarted.tip, new_branch.tip());
    assert_eq!(synced_coins(&restarted), expected_coins(&new_branch.blocks));
}

/// A node stopped at the tip of `followed`, then started again with one peer, which has `chain`.
fn started_again_with(name: &str, followed: &RegtestChain, chain: &RegtestChain) -> SyncedChain {
    let directory = TestDirectory::new(name);
    let persistence = persistence_in(&directory);
    let verifier = ScriptVerifier::new();
    let sync_with = |chain_of_the_peer: &RegtestChain| {
        let (address, peer) = serve(chain_of_the_peer, PeerBehaviour::Honest);
        let request = SyncRequest {
            chain: bitcoin2050::chain::ChainName::Regtest,
            peers: PeerSource::Operator(vec![address.into()]),
            target: SyncTarget::BestChain,
        };
        let synced = sync_from_peer(&request, Some(&persistence), &verifier, test_options(2));
        peer.join();
        synced.unwrap()
    };
    assert_eq!(sync_with(followed).tip, followed.tip());
    sync_with(chain)
}

/// Two branches of three blocks after `common`, that spend the same coin.
fn equal_branches() -> (RegtestChain, RegtestChain, RegtestChain) {
    let (common, followed, longer) = competing_branches(3);
    let other = longer.first_blocks(followed.blocks.len());
    (common, followed, other)
}

/// Its peers saw the other one first: that is no reason to leave a branch already checked.
#[test]
fn neutral_a_branch_of_as_much_work_does_not_move_a_node_that_starts_again() {
    let (_, followed, other) = equal_branches();

    let started = started_again_with("follow-restart-equal", &followed, &other);

    assert_eq!(started.tip, followed.tip());
    assert_eq!(synced_coins(&started), expected_coins(&followed.blocks));
}

/// Its only peer is on a branch that somebody may have made in a moment.
#[test]
fn breaking_a_branch_of_less_work_does_not_move_a_node_that_starts_again() {
    let (common, followed, other) = equal_branches();
    let shorter = other.first_blocks(common.blocks.len() + 1);

    let started = started_again_with("follow-restart-shorter", &followed, &shorter);

    assert_eq!(started.tip, followed.tip());
    assert_eq!(synced_coins(&started), expected_coins(&followed.blocks));
}

/// How long a node that has no reason to move follows its peers: far more than the second one takes
/// to connect and to announce its tip.
const NOTHING_MOVES_FOR: Duration = Duration::from_secs(3);

/// Peers on both branches, whichever is heard first: the node stays, until one of the branches has
/// one block more.
#[test]
fn derived_among_peers_on_both_branches_only_more_work_moves_a_node_that_starts_again() {
    let (_, followed, other) = equal_branches();
    let mut followed_longer = followed.clone();
    followed_longer.mine_empty_blocks(1);
    let mut other_longer = other.clone();
    other_longer.mine_empty_blocks(1);

    for (name, chains, best) in [
        ("other-first", [&other, &followed], &followed),
        ("followed-first", [&followed, &other], &followed),
        (
            "followed-longer",
            [&other, &followed_longer],
            &followed_longer,
        ),
        ("other-longer", [&followed, &other_longer], &other_longer),
    ] {
        let directory = TestDirectory::new(&format!("follow-both-{name}"));
        let persistence = persistence_in(&directory);
        follow_until(&[(&followed, None)], &persistence, followed.tip(), 0);
        let [heard_first, heard_second] = chains;
        let late = PeerBehaviour::LateHandshake {
            announces_tip: true,
        };
        let (first_address, _first_peer) = serve(heard_first, PeerBehaviour::Honest);
        let (second_address, _second_peer) = serve(heard_second, late);
        let until = if best.tip() == followed.tip() {
            FollowUntil::Elapsed(NOTHING_MOVES_FOR)
        } else {
            FollowUntil::TipReached {
                tip: best.tip(),
                refused_at_least: 0,
                within: FOLLOW_WITHIN,
            }
        };

        let started = follow_among(&[first_address, second_address], &persistence, until);

        assert_eq!(started.tip, best.tip(), "{name}");
        assert_eq!(
            synced_coins_of_set(&started),
            expected_coins(&best.blocks),
            "{name}"
        );
        if best.tip() == followed.tip() {
            assert_eq!(started.initial_tip, followed.tip(), "{name}");
        }
    }
}

/// A state that came without its blocks, off the peers' chain, is still refused, as before the
/// rewind: the rewind needs the undo data.
#[test]
fn breaking_without_storage_a_state_off_the_chain_is_not_rewound() {
    let (common, old_branch, new_branch) = competing_branches(3);
    let directory = TestDirectory::new("follow-restart-no-storage");
    let persistence = persistence_in(&directory);
    let verifier = ScriptVerifier::new();
    let (first_address, first_peer) = serve(&old_branch, PeerBehaviour::Honest);
    let first_run = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![first_address.into()]),
        target: SyncTarget::BestChain,
    };
    sync_from_peer(&first_run, Some(&persistence), &verifier, test_options(2)).unwrap();
    first_peer.join();
    std::fs::remove_dir_all(persistence.storage_directory()).unwrap();
    write_state_base(&persistence, &old_branch.tip().block_hash).unwrap();

    let (second_address, second_peer) = serve(&new_branch, PeerBehaviour::Honest);
    let second_run = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![second_address.into()]),
        target: SyncTarget::BestChain,
    };
    let refused = sync_from_peer(&second_run, Some(&persistence), &verifier, test_options(2));
    second_peer.join();

    let old_tip = old_branch.tip();
    let found = new_branch.tip_at(old_tip.height).block_hash;
    assert_eq!(
        refused.unwrap_err(),
        SyncError::CheckpointOffChain {
            checkpoint: old_tip,
            found: Some(found),
        }
    );
    assert!(common.tip_height() < old_tip.height);
}

/// The state written at shutdown stands on the new branch's tip: the reorganisation reached the
/// disk.
#[test]
fn derived_the_state_written_at_shutdown_stands_on_the_new_tip() {
    let (_, old_branch, new_branch) = competing_branches(1);
    let directory = TestDirectory::new("follow-state-at-shutdown");
    let persistence = persistence_in(&directory);

    let (report, _) = follow_until(
        &[(&old_branch, Some(&new_branch))],
        &persistence,
        new_branch.tip(),
        0,
    );

    let header = read_final_state(&persistence.state_file, |_, _| {}).unwrap();
    assert_eq!(header.tip, new_branch.tip());
    assert_eq!(report.state_write_count, 1);
}

/// The tip log tells the reorganisation: after the old tip's line, one line per block disconnected,
/// down to the fork, then the new branch's.
#[test]
fn derived_the_tip_log_shows_the_disconnection_down_to_the_fork() {
    let (common, old_branch, new_branch) = competing_branches(2);
    let directory = TestDirectory::new("follow-tip-log");
    let persistence = persistence_in(&directory);

    follow_until(
        &[(&old_branch, Some(&new_branch))],
        &persistence,
        new_branch.tip(),
        0,
    );

    let tip_log = std::fs::read_to_string(
        persistence
            .storage_directory()
            .join(bitcoin2050::storage_sink::TIP_LOG_FILE_NAME),
    )
    .unwrap();
    let lines: Vec<&str> = tip_log.lines().collect();
    let old_tip_text = format!("new best={}", old_branch.tip().block_hash);
    let old_tip_line = lines
        .iter()
        .position(|line| line.contains(&old_tip_text))
        .unwrap();
    let heights_after: Vec<u32> = lines[old_tip_line + 1..]
        .iter()
        .map(|line| line.split("height=").nth(1).unwrap())
        .map(|rest| rest.split_whitespace().next().unwrap().parse().unwrap())
        .collect();
    let fork = common.tip_height();
    assert_eq!(
        heights_after,
        [fork + 1, fork, fork + 1, fork + 2, fork + 3]
    );
}

/// The peer first to announce a header of more work than our tip is noted with the time it did: the
/// peer that switches to the heavier branch, not the one that stays on ours.
#[test]
fn derived_the_peer_first_with_a_heavier_header_is_noted_as_announcing_it() {
    let (_, old_branch, new_branch) = competing_branches(1);
    let directory = TestDirectory::new("follow-announcement-time");

    // The one that stays is connected too when the other one switches.
    let order = ConnectedInOrder::once_the_first_is_asked_for(AskedFor::ItsLastHeaders);
    let stays = PeerBehaviour::Honest.first_of(order);
    let switches = PeerBehaviour::Honest.second_of(order);
    let (staying, staying_peer) = serve(&old_branch, stays);
    let (switching, switching_peer) = serve_switching_as(switches, &old_branch, &new_branch);
    let addresses = [staying, switching];
    let tip_reached = FollowUntil::TipReached {
        tip: new_branch.tip(),
        refused_at_least: 0,
        within: FOLLOW_WITHIN,
    };
    let report = follow_among(&addresses, &persistence_in(&directory), tip_reached);
    staying_peer.join();
    switching_peer.join();

    let announcement_of = |address: SocketAddr| {
        report
            .peers
            .iter()
            .find(|peer| peer.address == address)
            .map(|peer| peer.last_block_announcement_seconds)
    };
    assert_eq!(announcement_of(addresses[0]), Some(0));
    assert!(announcement_of(addresses[1]).unwrap() > 0);
}

/// Every block of the winning branch was checked when it came, before its relay, and its connection
/// takes those checks instead of running the rules again.
#[test]
fn derived_blocks_checked_on_arrival_are_connected_without_checking_their_rules_again() {
    let depth = 2;
    let (_common, old_branch, new_branch) = competing_branches(depth);
    let directory = TestDirectory::new("follow-checked-rules");

    let (report, _) = follow_until(
        &[(&old_branch, None), (&old_branch, Some(&new_branch))],
        &persistence_in(&directory),
        new_branch.tip(),
        0,
    );

    assert_eq!(report.tip, new_branch.tip());
    assert!(
        report.blocks_connected_with_checked_rules > usize::try_from(depth).unwrap(),
        "{} blocks took their checked rules",
        report.blocks_connected_with_checked_rules
    );
    assert_eq!(
        synced_coins_of_set(&report),
        synced_coins(&fresh_sync(&new_branch))
    );
}

/// Another node finds a block at the height of the tip: it is asked for at once and kept, though the node stays where it
/// is. Its next block then finds the node ready.
#[test]
fn derived_a_rival_of_the_tip_is_asked_for_and_kept_at_hand() {
    let (_, tip_seen_first, rival) = equal_branches();
    let directory = TestDirectory::new("follow-rival");
    let persistence = persistence_in(&directory);
    let (first_address, first_peer) = serve(&tip_seen_first, PeerBehaviour::Honest);
    let (second_address, second_peer) = serve(&rival, PeerBehaviour::Honest);
    let long_enough = FollowUntil::Elapsed(NOTHING_MOVES_FOR);

    let report = follow_among(&[first_address, second_address], &persistence, long_enough);
    first_peer.join();
    second_peer.join();

    let other = if report.tip == rival.tip() {
        tip_seen_first.tip()
    } else {
        rival.tip()
    };
    let blocks = persistence.storage_directory();
    let storage = NodeStorage::open(&blocks, NetworkMagic::REGTEST).unwrap();
    assert!(storage.read_block(&other.block_hash).is_ok());
}
