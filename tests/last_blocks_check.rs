//! The last blocks verified at start: block files, undo files, index or key lost, the node says so
//! before its first connection and writes nothing.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use bitcoin2050::chain::ChainName;
use bitcoin2050::coins_cache::CoinsCacheBudget;
use bitcoin2050::last_blocks_check::{
    BlockFault, CheckLevel, CheckMeans, CheckReach, CorruptedBlock, LastBlocks, LastBlocksCheck,
    reach_of_the_check, verify_last_blocks,
};
use bitcoin2050::snapshot_chainstates::{read_state_base, write_state_base};
use bitcoin2050::state::{Checkpoint, UtxoState};
use bitcoin2050::storage::{NodeStorage, StorageError};
use bitcoin2050::sync::{
    PeerSource, Persistence, SyncError, SyncOptions, SyncRequest, SyncTarget, sync_from_peer,
};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_utxo_store::ApplyError;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    CoinbaseClaim, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS, TestDirectory,
    anyone_can_spend, serve, spend, test_options,
};

const EVERY_LEVEL: [CheckLevel; 5] = [
    CheckLevel::Read,
    CheckLevel::Block,
    CheckLevel::Undo,
    CheckLevel::Disconnect,
    CheckLevel::Connect,
];
const AMPLE_MEMORY_BYTES: usize = 64 << 20;

/// A node's directory after a sync to the tip of a chain whose last blocks spend coins, of one
/// another too.
struct SyncedNode {
    chain: RegtestChain,
    persistence: Persistence,
    directory: TestDirectory,
}

impl SyncedNode {
    fn new(name: &str) -> SyncedNode {
        let mut chain = RegtestChain::with_spends();
        let coinbase = chain.coinbase_outpoint(3);
        let first = spend(&[coinbase], vec![anyone_can_spend(SUBSIDY_SATS - FEE_SATS)]);
        let created = bitcoin::OutPoint::new(first.compute_txid(), 0);
        let second = spend(
            &[created],
            vec![anyone_can_spend(SUBSIDY_SATS - 2 * FEE_SATS)],
        );
        chain.mine(vec![first], CoinbaseClaim::Subsidy);
        chain.mine_empty_blocks(1);
        chain.mine(vec![second], CoinbaseClaim::Subsidy);
        let directory = TestDirectory::new(name);
        let persistence = Persistence {
            blocks_root: None,
            state_file: directory.path.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(1_000).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        let node = SyncedNode {
            chain,
            persistence,
            directory,
        };
        node.start().unwrap();
        node
    }

    /// Starts on the directory, beside a peer that holds the chain.
    fn start(&self) -> Result<ChainTip, SyncError> {
        let (address, peer) = serve(&self.chain, PeerBehaviour::Honest);
        let request = SyncRequest {
            chain: ChainName::Regtest,
            peers: PeerSource::Operator(vec![address.into()]),
            target: SyncTarget::BestChain,
        };
        let verifier = ScriptVerifier::new();
        let synced = sync_from_peer(
            &request,
            Some(&self.persistence),
            &verifier,
            test_options(2),
        );
        peer.join();
        synced.map(|synced| synced.tip)
    }

    /// The fault the start is refused for, and its block.
    fn refusal(&self) -> CorruptedBlock {
        match self.start() {
            Err(SyncError::CorruptedBlocks { block, .. }) => *block,
            other => panic!("not refused for its blocks: {other:?}"),
        }
    }

    /// The first file of the storage whose name starts with `prefix`.
    fn stored_file(&self, prefix: &str) -> PathBuf {
        let entries = fs::read_dir(self.persistence.storage_directory()).unwrap();
        let mut paths = entries.map(|entry| entry.unwrap().path());
        paths
            .find(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with(prefix)
            })
            .unwrap()
    }

    fn checkpoint(&self) -> Checkpoint<PreparedSet> {
        PreparedSet::read_checkpoint(&self.persistence, ChainName::Regtest)
            .unwrap()
            .unwrap()
    }

    fn storage(&self) -> NodeStorage {
        NodeStorage::open(&self.persistence.storage_directory(), NetworkMagic::REGTEST).unwrap()
    }

    /// Verifies the directory's last blocks on the coins of `checkpoint`.
    fn verify(
        &self,
        checkpoint: &Checkpoint<PreparedSet>,
        check: LastBlocksCheck,
    ) -> Result<(), Box<CorruptedBlock>> {
        let storage = self.storage();
        let last_blocks = LastBlocks {
            chain: ChainName::Regtest,
            tip: checkpoint.tip,
            set: &checkpoint.set,
            storage: &storage,
            history: None,
            state_base: read_state_base(&self.persistence).unwrap(),
        };
        let verifier = ScriptVerifier::new();
        let means = CheckMeans {
            memory_bytes: AMPLE_MEMORY_BYTES,
            verifier: &verifier,
            assembly: test_options(2).assembly,
        };
        verify_last_blocks(&last_blocks, check, &means)
    }
}

/// Every file under `directory`, with its bytes.
fn files_of(directory: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut to_visit = vec![directory.to_path_buf()];
    while let Some(visited) = to_visit.pop() {
        for entry in fs::read_dir(visited).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                to_visit.push(path);
            } else {
                files.insert(path.clone(), fs::read(path).unwrap());
            }
        }
    }
    files
}

#[test]
fn passing_blocks_that_are_whole_verify_at_every_level_to_the_genesis_block() {
    let node = SyncedNode::new("last-blocks-whole");
    let checkpoint = node.checkpoint();

    for level in EVERY_LEVEL {
        for block_count in [6, 0] {
            let check = LastBlocksCheck { level, block_count };
            assert_eq!(node.verify(&checkpoint, check), Ok(()), "{check:?}");
        }
    }
    assert_eq!(node.start(), Ok(node.chain.tip()));
}

#[test]
fn breaking_a_block_file_emptied_or_removed_stops_the_start() {
    let node = SyncedNode::new("last-blocks-no-block");
    let block_file = node.stored_file("blocks-");
    let whole = fs::read(&block_file).unwrap();
    let refused_at_the_tip = |refusal: &CorruptedBlock| {
        refusal.block_hash == node.chain.tip().block_hash
            && matches!(
                refusal.fault,
                BlockFault::Unreadable(StorageError::Files(_))
            )
    };

    fs::write(&block_file, []).unwrap();
    let emptied = node.refusal();
    fs::remove_file(&block_file).unwrap();
    let removed = node.refusal();

    assert!(refused_at_the_tip(&emptied), "{emptied}");
    assert!(refused_at_the_tip(&removed), "{removed}");
    // The other way round: the file put back, the node starts again.
    fs::write(&block_file, whole).unwrap();
    assert_eq!(node.start(), Ok(node.chain.tip()));
}

#[test]
fn breaking_an_undo_file_emptied_stops_the_start() {
    let node = SyncedNode::new("last-blocks-no-undo");
    fs::write(node.stored_file("undo-"), []).unwrap();

    let refusal = node.refusal();

    assert_eq!(refusal.height, node.chain.tip_height());
    assert!(
        matches!(
            refusal.fault,
            BlockFault::UndoUnreadable(StorageError::Files(_))
        ),
        "{refusal}"
    );
}

/// The index gone, the storage starts over and would write on the block files: refused first, every
/// file left as it was, so that the index put back is enough.
#[test]
fn breaking_an_index_removed_stops_the_start_before_anything_is_written() {
    let node = SyncedNode::new("last-blocks-no-index");
    let index_file = node.stored_file("block-index");
    let index = fs::read(&index_file).unwrap();
    fs::remove_file(&index_file).unwrap();
    let block_file = node.stored_file("blocks-");
    let blocks_before = fs::read(&block_file).unwrap();

    let refusal = node.refusal();

    assert!(
        matches!(
            refusal.fault,
            BlockFault::Unreadable(StorageError::UnknownBlock { .. })
        ),
        "{refusal}"
    );
    assert_eq!(fs::read(&block_file).unwrap(), blocks_before);
    fs::write(&index_file, index).unwrap();
    assert_eq!(node.start(), Ok(node.chain.tip()));
}

#[test]
fn breaking_another_masking_key_stops_the_start() {
    let node = SyncedNode::new("last-blocks-other-key");
    let key_file = node.stored_file("obfuscation");
    let mut key = fs::read(&key_file).unwrap();
    for byte in &mut key {
        *byte ^= 0x5a;
    }
    fs::write(&key_file, key).unwrap();

    let refusal = node.refusal();

    assert!(
        matches!(
            refusal.fault,
            BlockFault::Unreadable(StorageError::Files(_))
        ),
        "{refusal}"
    );
}

/// Coins that are not those the blocks left: one spent and still there, seen from level 3 on, never
/// below.
#[test]
fn breaking_coins_that_are_not_those_the_blocks_left_are_seen_from_level_three() {
    let node = SyncedNode::new("last-blocks-other-coins");
    let checkpoint = node.checkpoint();
    let mut other = node.checkpoint();
    // The coins of the chain without its last block: what that block created is missing.
    node.storage()
        .disconnect_block(
            &checkpoint.tip.block_hash,
            ChainName::Regtest.rule_chain(),
            &mut other.set,
        )
        .unwrap();
    let verdict_at = |level| {
        let check = LastBlocksCheck {
            level,
            block_count: 6,
        };
        node.verify(&other, check).map_err(|refusal| refusal.fault)
    };

    assert_eq!(verdict_at(CheckLevel::Undo), Ok(()));
    assert!(matches!(
        verdict_at(CheckLevel::Disconnect),
        Err(BlockFault::CoinsInconsistent(
            ApplyError::UndoMismatch { .. }
        ))
    ));
}

/// The check reads: the coins and every file are as they were.
#[test]
fn neutral_the_check_changes_nothing() {
    let node = SyncedNode::new("last-blocks-unchanged");
    let checkpoint = node.checkpoint();
    // Opening a storage may write; the check is what is measured.
    drop(node.storage());
    let files_before = files_of(&node.directory.path);
    let check = LastBlocksCheck {
        level: CheckLevel::Connect,
        block_count: 0,
    };

    node.verify(&checkpoint, check).unwrap();

    assert_eq!(files_of(&node.directory.path), files_before);
    assert_eq!(node.verify(&checkpoint, check), Ok(()));
}

/// The state may have come without its blocks, when the directory says so: from a snapshot or from
/// another node's files.
#[test]
fn inverse_a_state_that_came_without_its_blocks_starts() {
    let node = SyncedNode::new("last-blocks-state-alone");
    fs::remove_dir_all(node.persistence.storage_directory()).unwrap();
    let refusal = node.refusal();

    write_state_base(&node.persistence, &node.chain.tip().block_hash).unwrap();

    assert_eq!(refusal.height, node.chain.tip_height());
    assert_eq!(node.start(), Ok(node.chain.tip()));
}

/// The message names the block, says what is wrong and what to do.
#[test]
fn derived_the_refusal_says_what_is_wrong_and_what_to_do() {
    let node = SyncedNode::new("last-blocks-message");
    fs::write(node.stored_file("blocks-"), []).unwrap();

    let message = node.start().unwrap_err().to_string();

    let tip = node.chain.tip();
    let expected_start = format!(
        "Corrupted block database detected: block {} at height {}: it does not read: ",
        tip.block_hash, tip.height
    );
    assert!(message.starts_with(&expected_start), "{message}");
    assert!(message.contains("To recover, remove the blocks and the chainstate"));
    assert!(message.contains(&node.directory.path.display().to_string()));
}

impl SyncedNode {
    /// How far a check of every block goes at `level`, with `memory_bytes` for the coins; and
    /// whether the same check lets the node start.
    fn reach(&self, level: CheckLevel, memory_bytes: usize) -> (CheckReach, bool) {
        let checkpoint = self.checkpoint();
        let storage = self.storage();
        let last_blocks = LastBlocks {
            chain: ChainName::Regtest,
            tip: checkpoint.tip,
            set: &checkpoint.set,
            storage: &storage,
            history: None,
            state_base: read_state_base(&self.persistence).unwrap(),
        };
        let verifier = ScriptVerifier::new();
        let means = CheckMeans {
            memory_bytes,
            verifier: &verifier,
            assembly: test_options(2).assembly,
        };
        let check = LastBlocksCheck {
            level,
            block_count: 0,
        };
        let reach = reach_of_the_check(&last_blocks, check, &means).unwrap();
        let does_start = verify_last_blocks(&last_blocks, check, &means).is_ok();
        (reach, does_start)
    }
}

#[test]
fn passing_a_check_that_saw_every_block_says_the_whole() {
    let node = SyncedNode::new("last-blocks-reach-whole");

    for level in EVERY_LEVEL {
        let reach = node.reach(level, AMPLE_MEMORY_BYTES);
        assert_eq!(reach, (CheckReach::Whole, true), "{level:?}");
    }
    assert_eq!(CheckReach::Whole.left_out(), None);
}

/// From level three the coins of a block are held in memory: without room, some are not looked at,
/// which is said and does not stop a start.
#[test]
fn breaking_a_check_without_room_for_the_coins_is_not_whole() {
    let node = SyncedNode::new("last-blocks-reach-memory");
    let no_room_bytes = 1;

    for level in [CheckLevel::Disconnect, CheckLevel::Connect] {
        let reach = node.reach(level, no_room_bytes);
        assert_eq!(reach, (CheckReach::CoinsPastMemory, true), "{level:?}");
    }
    assert_eq!(
        node.reach(CheckLevel::Undo, no_room_bytes),
        (CheckReach::Whole, true)
    );
}

/// A node starts without the usual check of its last blocks when the coins cache has no room for it,
/// and does not when that check was asked for.
#[test]
fn breaking_a_check_that_was_asked_for_and_has_no_room_stops_the_start() {
    let node = SyncedNode::new("last-blocks-asked");
    let start = |is_check_asked: bool| {
        let (address, peer) = serve(&node.chain, PeerBehaviour::Honest);
        let request = SyncRequest {
            chain: ChainName::Regtest,
            peers: PeerSource::Operator(vec![address.into()]),
            target: SyncTarget::BestChain,
        };
        let options = SyncOptions {
            coins_cache: CoinsCacheBudget::of_bytes(1),
            is_check_asked,
            ..test_options(2)
        };
        let verifier = ScriptVerifier::new();
        let synced = sync_from_peer(&request, Some(&node.persistence), &verifier, options);
        peer.join();
        synced.map(|synced| synced.tip)
    };

    let refusal = start(true).unwrap_err();

    assert_eq!(refusal, SyncError::NoRoomToVerify);
    assert!(
        refusal
            .to_string()
            .contains("Insufficient dbcache for block verification")
    );
    assert_eq!(start(false), Ok(node.chain.tip()));
}

/// A state that came without its blocks: none was looked at.
#[test]
fn inverse_a_check_without_the_blocks_is_not_whole() {
    let node = SyncedNode::new("last-blocks-reach-state-alone");
    fs::remove_dir_all(node.persistence.storage_directory()).unwrap();
    write_state_base(&node.persistence, &node.chain.tip().block_hash).unwrap();
    let height = node.chain.tip_height();

    let reach = node.reach(CheckLevel::Read, AMPLE_MEMORY_BYTES);

    assert_eq!(reach, (CheckReach::NoBlockAt { height }, true));
}
