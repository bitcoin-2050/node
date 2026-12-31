//! A sync that keeps what the node keeps (`node/src/parity.rs`).

mod support;

use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin::hashes::Hash;
use bitcoin::{Sequence, absolute};
use bitcoin2050::address::GossipedAddress;
use bitcoin2050::block_rules::ReceiptRefusal;
use bitcoin2050::chain_work::{ChainWork, LowWorkGuard};
use bitcoin2050::handshake::REQUIRED_PEER_SERVICES;
use bitcoin2050::peers_file::{
    PeersFileError, encode_peers_file, read_peers_file, write_peers_file,
};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_index::BlockValidity;
use bitcoin2050::storage_sink::TIP_LOG_FILE_NAME;
use bitcoin2050::sync::{Persistence, SyncError, SyncedChain, sync_from_peer};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::{BlockRuleViolation, Network};
use bitcoin2050_p2p::message::ServiceFlags;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    CoinEntry, CoinbaseClaim, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS, TestDirectory,
    anyone_can_spend, expected_coins, regtest_request, serve, spend, test_options,
};

/// A checkpoint every ten blocks: several flushes of the storage during the sync.
const CHECKPOINT_INTERVAL_BLOCKS: usize = 10;

fn persistence_in(directory: &Path) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(CHECKPOINT_INTERVAL_BLOCKS).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

/// Syncs all of `chain` from an honest peer, keeping state and blocks as `persistence` says.
fn sync_all(chain: &RegtestChain, persistence: &Persistence) -> Result<SyncedChain, SyncError> {
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, chain.tip());
    let synced = sync_from_peer(&request, Some(persistence), &verifier, test_options(2));
    peer.join();
    synced
}

fn our_hash(block: &bitcoin::Block) -> BlockHash {
    let bytes = block.block_hash().to_raw_hash().to_byte_array();
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

/// The coins that the block at `height` spends, read in the blocks before it.
fn coins_spent_by(chain: &RegtestChain, height: usize) -> Vec<Coin> {
    let mut spent = Vec::new();
    for transaction in chain.blocks[height].txdata.iter().skip(1) {
        for input in &transaction.input {
            let outpoint = input.previous_output;
            let is_its_transaction =
                |created: &bitcoin::Transaction| created.compute_txid() == outpoint.txid;
            let made_at = chain
                .blocks
                .iter()
                .position(|block| block.txdata.iter().any(is_its_transaction))
                .unwrap();
            let transactions = &chain.blocks[made_at].txdata;
            let position = transactions.iter().position(is_its_transaction).unwrap();
            let output = &transactions[position].output[outpoint.vout as usize];
            spent.push(Coin {
                height: u32::try_from(made_at).unwrap(),
                is_coinbase: position == 0,
                amount_sats: output.value.to_sat(),
                script_pubkey: output.script_pubkey.to_bytes().into(),
            });
        }
    }
    spent
}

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

#[test]
fn passing_a_synced_chain_leaves_every_block_and_its_undo_data_on_disk() {
    let directory = TestDirectory::new("stored-sync-every-block");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);

    sync_all(&chain, &persistence).unwrap();

    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    for (height, (block, bytes)) in chain.blocks.iter().zip(chain.block_bytes()).enumerate() {
        let block_hash = our_hash(block);
        assert_eq!(
            storage.read_block(&block_hash).unwrap(),
            bytes,
            "block {height}"
        );
        if height > 0 {
            let undo = storage.read_undo(&block_hash).unwrap();
            assert_eq!(undo.spent_coins, coins_spent_by(&chain, height), "{height}");
            assert_eq!(undo.replaced_coins, []);
        }
    }
}

/// After a real sync, the tip disconnected with the undo data the sync wrote leaves the set of the
/// block before it.
#[test]
fn inverse_the_synced_tip_disconnected_with_its_stored_undo_gives_the_previous_set() {
    let directory = TestDirectory::new("stored-sync-disconnect");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);
    let mut synced = sync_all(&chain, &persistence).unwrap();
    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    let tip_hash = our_hash(chain.blocks.last().unwrap());

    storage
        .disconnect_block(&tip_hash, Network::Regtest, &mut synced.set)
        .unwrap();

    let blocks_before_tip = &chain.blocks[..chain.blocks.len() - 1];
    assert_eq!(coins_of(&synced.set), expected_coins(blocks_before_tip));
}

#[test]
fn breaking_a_block_whose_coinbase_claims_another_height_is_refused_on_receipt() {
    let directory = TestDirectory::new("stored-sync-bip34");
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(20);
    chain.mine_claiming_height(7);
    let persistence = persistence_in(&directory.path);

    let refusal = sync_all(&chain, &persistence).unwrap_err();

    let SyncError::RefusedOnReceipt(receipt_refusal) = refusal else {
        panic!("expected a refusal on receipt, got {refusal:?}");
    };
    assert_eq!(
        receipt_refusal,
        ReceiptRefusal::RuleBroken {
            height: 21,
            block_hash: our_hash(&chain.blocks[21]),
            violation: BlockRuleViolation::CoinbaseHeightMismatch,
        }
    );
    assert_eq!(receipt_refusal.reason(), Some("bad-cb-height"));
}

/// BIP113: a transaction locked to its own block's height is not final there.
#[test]
fn breaking_a_transaction_locked_to_its_blocks_height_is_refused_on_receipt() {
    let directory = TestDirectory::new("stored-sync-bip113");
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(101);
    let mut locked = spend(
        &[chain.coinbase_outpoint(1)],
        vec![anyone_can_spend(SUBSIDY_SATS - FEE_SATS)],
    );
    let locked_height = chain.tip_height() + 1;
    locked.lock_time = absolute::LockTime::from_consensus(locked_height);
    locked.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
    chain.mine(vec![locked], CoinbaseClaim::Subsidy);
    let persistence = persistence_in(&directory.path);

    let refusal = sync_all(&chain, &persistence).unwrap_err();

    let SyncError::RefusedOnReceipt(receipt_refusal) = refusal else {
        panic!("expected a refusal on receipt, got {refusal:?}");
    };
    assert_eq!(receipt_refusal.reason(), Some("bad-txns-nonfinal"));
}

/// BIP113: a time is past for a block once it is before the median of the eleven blocks under it, not of those under its parent. A
/// transaction locked to the second before that median is final, and one locked to it is not.
#[test]
fn derived_a_transaction_locked_to_a_time_waits_for_the_median_of_the_blocks_under_it() {
    const MEDIAN_BLOCKS: usize = 11;
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(101);
    let mut last_times: Vec<u32> = chain
        .blocks
        .iter()
        .rev()
        .take(MEDIAN_BLOCKS)
        .map(|block| block.header.time)
        .collect();
    last_times.sort_unstable();
    let median = last_times[MEDIAN_BLOCKS / 2];
    let chain_with_a_lock_at = |time: u32| {
        let mut locked = spend(
            &[chain.coinbase_outpoint(1)],
            vec![anyone_can_spend(SUBSIDY_SATS - FEE_SATS)],
        );
        locked.lock_time = absolute::LockTime::from_consensus(time);
        locked.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        let mut longer = chain.clone();
        longer.mine(vec![locked], CoinbaseClaim::Subsidy);
        longer
    };

    let for_the_final_one = TestDirectory::new("stored-sync-before-the-median");
    let final_one = chain_with_a_lock_at(median - 1);
    let synced = sync_all(&final_one, &persistence_in(&for_the_final_one.path)).unwrap();
    let for_the_early_one = TestDirectory::new("stored-sync-at-the-median");
    let too_early = chain_with_a_lock_at(median);
    let refusal = sync_all(&too_early, &persistence_in(&for_the_early_one.path)).unwrap_err();

    assert_eq!(synced.tip, final_one.tip());
    let SyncError::RefusedOnReceipt(receipt_refusal) = refusal else {
        panic!("expected a refusal on receipt, got {refusal:?}");
    };
    assert_eq!(receipt_refusal.reason(), Some("bad-txns-nonfinal"));
}

/// The blocks before a refused one were validated, stored and made durable at the last checkpoint;
/// the refused block itself was never stored.
#[test]
fn neutral_a_block_refused_on_receipt_is_never_stored() {
    let directory = TestDirectory::new("stored-sync-refused-not-stored");
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(20);
    chain.mine_claiming_height(7);
    let persistence = persistence_in(&directory.path);

    sync_all(&chain, &persistence).unwrap_err();

    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    let refused = storage.index().entry(&our_hash(&chain.blocks[21])).unwrap();
    assert_eq!(refused.block_position, None);
    let last_checkpointed = storage.index().entry(&our_hash(&chain.blocks[20])).unwrap();
    assert_eq!(last_checkpointed.validity, BlockValidity::Scripts);
}

/// Each block validated leaves one tip line, in height order; the index on disk raises every block
/// but the genesis to `Scripts`.
#[test]
fn derived_one_tip_line_per_block_and_every_block_valid_in_the_index() {
    let directory = TestDirectory::new("stored-sync-tip-log");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);

    sync_all(&chain, &persistence).unwrap();

    let tip_log =
        std::fs::read_to_string(persistence.storage_directory().join(TIP_LOG_FILE_NAME)).unwrap();
    let lines: Vec<&str> = tip_log.lines().collect();
    assert_eq!(lines.len(), chain.blocks.len() - 1);
    let last_line_end = format!("height={} tx=2", chain.tip_height());
    assert!(
        lines.last().unwrap().ends_with(&last_line_end),
        "{}",
        lines.last().unwrap()
    );
    let storage =
        NodeStorage::open(&persistence.storage_directory(), NetworkMagic::REGTEST).unwrap();
    for (height, block) in chain.blocks.iter().enumerate() {
        let entry = storage.index().entry(&our_hash(block)).unwrap();
        let expected = if height == 0 {
            BlockValidity::Transactions
        } else {
            BlockValidity::Scripts
        };
        assert_eq!(entry.validity, expected, "block {height}");
    }
}

/// The two passes below the minimum work.
#[test]
fn passing_a_chain_from_below_the_minimum_work_is_walked_twice_then_synced() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(120);
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, chain.tip());
    let mut options = test_options(2);
    // Every regtest header proves a work of 2: the floor is reached at height 60.
    options.low_work = Some(LowWorkGuard {
        minimum_chain_work: ChainWork::from_u128(120),
        budget_headers: 1_000,
        known_message_ends: &[],
    });

    let synced = sync_from_peer(&request, None, &verifier, options);
    let record = peer.join();

    assert_eq!(synced.unwrap().tip, chain.tip());
    assert_eq!(record.sent_header_count, 2 * 120);
}

/// Two routable regtest addresses, as a peers file of an earlier run would hold them.
fn remembered_addresses() -> Vec<std::net::SocketAddr> {
    vec![
        std::net::SocketAddr::from(([203, 0, 114, 1], 18_444)),
        std::net::SocketAddr::from(([203, 0, 114, 2], 18_444)),
    ]
}

/// At shutdown the node writes its peers file, and it reads back.
#[test]
fn passing_the_sync_writes_a_peers_file_that_reads_back() {
    let directory = TestDirectory::new("stored-sync-peers-file");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);

    sync_all(&chain, &persistence).unwrap();

    let read = read_peers_file(&persistence.peers_file(), NetworkMagic::REGTEST);
    assert_eq!(read, Ok(Vec::new()));
}

/// An address keeps the time it was last seen and its services from one run to the next. Were all
/// given the time of the stop, the same second told over two networks would show one node.
#[test]
fn derived_an_address_keeps_its_time_and_services_from_one_run_to_the_next() {
    let directory = TestDirectory::new("stored-sync-times-kept");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);
    let written = vec![GossipedAddress {
        time_seconds: 1_766_000_123,
        services: REQUIRED_PEER_SERVICES.union(ServiceFlags::P2P_V2),
        address: bitcoin2050::address::NetworkAddress::Ipv4([203, 0, 114, 1].into()),
        port: 18_444,
    }];
    write_peers_file(&persistence.peers_file(), NetworkMagic::REGTEST, &written).unwrap();

    sync_all(&chain, &persistence).unwrap();

    let read = read_peers_file(&persistence.peers_file(), NetworkMagic::REGTEST);
    assert_eq!(read, Ok(written));
}

/// A damaged peers file stops the node at start, before any connection.
#[test]
fn breaking_a_damaged_peers_file_stops_the_node_at_start() {
    let directory = TestDirectory::new("stored-sync-damaged-peers-file");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);
    let mut contents = encode_peers_file(
        NetworkMagic::REGTEST,
        &remembered_addresses(),
        1_766_000_000,
    );
    contents[10] ^= 1;
    std::fs::write(persistence.peers_file(), contents).unwrap();

    let refusal = sync_all(&chain, &persistence).unwrap_err();

    assert_eq!(
        refusal,
        SyncError::PeersFile(PeersFileError::ChecksumMismatch)
    );
}

/// With the operator's peers, the addresses of the peers file are never dialled, yet kept: the next
/// peers file holds them again.
#[test]
fn neutral_the_peers_file_survives_a_sync_to_the_operators_peers() {
    let directory = TestDirectory::new("stored-sync-kept-peers-file");
    let chain = RegtestChain::with_spends();
    let persistence = persistence_in(&directory.path);
    let remembered: Vec<_> = remembered_addresses().into_iter().take(1).collect();
    write_peers_file(
        &persistence.peers_file(),
        NetworkMagic::REGTEST,
        &remembered,
    )
    .unwrap();

    let synced = sync_all(&chain, &persistence).unwrap();

    assert!(
        synced.dropped_peers.is_empty(),
        "{:?}",
        synced.dropped_peers
    );
    let read = read_peers_file(&persistence.peers_file(), NetworkMagic::REGTEST).unwrap();
    let mut read_back = Vec::new();
    for gossiped in read {
        let bitcoin2050::address::NetworkAddress::Ipv4(ip_address) = gossiped.address else {
            continue;
        };
        read_back.push(std::net::SocketAddr::from((ip_address, gossiped.port)));
    }
    assert_eq!(read_back, remembered);
}
