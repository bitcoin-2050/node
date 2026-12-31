//! What the served chain answers a peer asking for history when the node keeps an archive
//! ([`crate::archive::served_history`]).

use std::num::NonZeroU32;
use std::path::PathBuf;

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::message::{InventoryEntry, NetworkMessage};
use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};
use bitcoin2050_primitives::{BlockHash, BlockHeader};

use crate::archive::history_blocks::{HistoryBlocks, HistoryPositions};
use crate::archive::ledger::ArchiveLedger;
use crate::archive::plan::PartialArchivePlan;
use crate::archive::served_history::{ArchiveMode, HistoryAccess, HistoryValidity, ServedHistory};
use crate::chain_work::ChainWork;
use crate::compact_block::BlockTransactionsRequest;
use crate::handshake::{NODE_SERVICES, PRUNED_NODE_SERVICES};
use crate::served_chain::{ActiveChainView, BlockTransactionsAnswer, ServeRefusal, ServedChain};
use crate::storage::NodeStorage;
use crate::storage::block_index::BlockPosition;
use crate::test_blocks::{genesis_bytes, genesis_hash, genesis_header};

/// Headers on the chain: the genesis block lies 399 below the tip, past BIP159's 290.
const CHAIN_LENGTH: usize = 400;
/// Its depth below the tip.
const GENESIS_DEPTH: u32 = 399;
/// A height of the unit 1, which the plan `4:0` does not keep.
const UNKEPT_HEIGHT: u32 = 10;

fn scratch(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder().join(format!(
        "node-archive-serving-{}-{name}",
        std::process::id()
    ));
    // A directory left by an earlier run of the same process number is stale.
    let _stale = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

/// `count` headers, each on the one before it, from regtest's genesis block.
fn chain_of(count: usize) -> Vec<BlockHeader> {
    let mut headers = vec![genesis_header()];
    while headers.len() < count {
        let mut next = genesis_header();
        next.previous_block_hash = headers.last().unwrap().block_hash();
        next.nonce = u32::try_from(headers.len()).unwrap();
        headers.push(next);
    }
    headers
}

/// The genesis block stored in `directory`: its reader and position.
fn store_genesis(directory: &std::path::Path) -> (NodeStorage, BlockPosition) {
    let mut storage = NodeStorage::open(directory, NetworkMagic::REGTEST).unwrap();
    storage.add_header(0, genesis_header());
    let position = storage
        .store_block(&genesis_hash(), &genesis_bytes(), 1)
        .unwrap();
    storage.flush().unwrap();
    (storage, position)
}

fn partial_mode(directory: &std::path::Path) -> ArchiveMode {
    let plan = PartialArchivePlan {
        classes: ArchiveClasses::parse("4:0").unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(10).unwrap()),
        budget_bytes: 1 << 30,
    };
    ArchiveMode::Partial(ArchiveLedger::open(&directory.join("archive.limit"), plan).unwrap())
}

/// A pruned served chain of [`CHAIN_LENGTH`] headers whose genesis block is stored in the active
/// storage, serving its history as `history` says.
fn pruned_chain_keeping(
    directory: &std::path::Path,
    history: ServedHistory,
) -> (ServedChain, Vec<BlockHeader>) {
    let (storage, genesis_position) = store_genesis(&directory.join("blocks"));
    let headers = chain_of(CHAIN_LENGTH);
    let mut positions = vec![None; CHAIN_LENGTH];
    positions[0] = Some(genesis_position);
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &headers.clone().into(),
        ),
        headers: headers.clone().into(),
        positions,
        active_tip_work: ChainWork::from_u128(1),
    });
    served.mark_pruned();
    served.share_history(history);
    (served, headers)
}

fn genesis_request() -> [InventoryEntry; 1] {
    [InventoryEntry::witness_block(genesis_hash())]
}

fn served_block(answers: &[NetworkMessage]) -> Vec<u8> {
    let [NetworkMessage::Unknown(frame)] = answers else {
        panic!("not one block: {answers:?}");
    };
    frame.payload.clone()
}

/// A peer that negotiated the archive gets a kept block 399 below the tip, which BIP159 would
/// refuse; a deep `getblocktxn` of it gets the whole block, by the `getdata` the node turns it
/// into.
#[test]
fn passing_a_negotiated_peer_is_served_a_kept_block_below_the_threshold() {
    let directory = scratch("negotiated");
    let history = ServedHistory::new(partial_mode(&directory), HistoryValidity::Validated);
    let (served, _) = pruned_chain_keeping(&directory, history);

    let answers = served
        .answer_getdata_with_access(&genesis_request(), true, HistoryAccess::NegotiatedArchive)
        .unwrap();
    let request = BlockTransactionsRequest {
        block_hash: genesis_hash(),
        indexes: vec![0],
    };
    let whole_block = served
        .answer_getblocktxn_with_access(&request.encode(), HistoryAccess::NegotiatedArchive)
        .unwrap();

    assert_eq!(served_block(&answers), genesis_bytes());
    let BlockTransactionsAnswer::QueuedAsGetData(queued) = whole_block else {
        panic!("not the whole block: {whole_block:?}");
    };
    let queued_answers = served
        .answer_getdata_with_access(&[queued], true, HistoryAccess::NegotiatedArchive)
        .unwrap();
    assert_eq!(served_block(&queued_answers), genesis_bytes());
    assert_eq!(served.offered_services(), PRUNED_NODE_SERVICES);
}

/// Outside its kept units, a partial archive refuses a negotiated peer: the connection ends,
/// without discouragement.
#[test]
fn breaking_a_block_outside_the_kept_units_is_refused_as_by_a_pruned_node() {
    let directory = scratch("outside");
    let history = ServedHistory::new(partial_mode(&directory), HistoryValidity::Validated);
    let (served, headers) = pruned_chain_keeping(&directory, history);
    let unkept_hash = headers[usize::try_from(UNKEPT_HEIGHT).unwrap()].block_hash();

    let refusal = served
        .answer_getdata_with_access(
            &[InventoryEntry::witness_block(unkept_hash)],
            true,
            HistoryAccess::NegotiatedArchive,
        )
        .unwrap_err();

    assert_eq!(
        refusal,
        ServeRefusal::BelowNetworkLimitedThreshold {
            block_hash: unkept_hash,
            depth: GENESIS_DEPTH - UNKEPT_HEIGHT,
        }
    );
    assert!(!refusal.is_misbehaviour());
}

/// A peer that negotiated nothing gets BIP159's refusal for the very block a negotiated peer is
/// served.
#[test]
fn neutral_another_peer_gets_bip159s_refusal_for_a_kept_block() {
    let directory = scratch("ordinary-peer");
    let validated = ServedHistory::new(partial_mode(&directory), HistoryValidity::Validated);
    let (served, _) = pruned_chain_keeping(&directory, validated);
    let awaiting_directory = scratch("awaiting");
    let awaiting = ServedHistory::new(
        partial_mode(&awaiting_directory),
        HistoryValidity::AwaitingBackgroundValidation,
    );
    let (served_awaiting, _) = pruned_chain_keeping(&awaiting_directory, awaiting);
    let expected = ServeRefusal::BelowNetworkLimitedThreshold {
        block_hash: genesis_hash(),
        depth: GENESIS_DEPTH,
    };

    let to_ordinary_peer = served.answer_getdata(&genesis_request(), true);
    let before_validation = served_awaiting.answer_getdata_with_access(
        &genesis_request(),
        true,
        HistoryAccess::NegotiatedArchive,
    );

    assert_eq!(to_ordinary_peer, Err(expected.clone()));
    assert_eq!(before_validation, Err(expected));
}

/// A full archive under a snapshot: limited until its history is validated, then `NODE_NETWORK` and
/// every block, the history's read from its own directory.
#[test]
fn inverse_a_full_archive_offers_its_history_once_validated() {
    let directory = scratch("full");
    let history = ServedHistory::new(
        ArchiveMode::Full,
        HistoryValidity::AwaitingBackgroundValidation,
    );
    let headers = chain_of(CHAIN_LENGTH);
    let (active_storage, _) = store_genesis(&directory.join("blocks"));
    let (history_storage, history_position) = store_genesis(&directory.join("archive"));
    let served = ServedChain::new(ChainWork::ZERO, Some(active_storage.block_reader()));
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &headers.clone().into(),
        ),
        headers: headers.into(),
        positions: vec![None; CHAIN_LENGTH],
        active_tip_work: ChainWork::from_u128(1),
    });
    served.mark_pruned();
    served.share_history(history.clone());
    let before = served.answer_getdata(&genesis_request(), true);
    let services_before = served.offered_services();

    let positions = HistoryPositions::from_unsorted(vec![(0, history_position)]);
    history.attach_validated(Some(HistoryBlocks::new(
        history_storage.block_reader(),
        positions,
    )));
    let after = served.answer_getdata(&genesis_request(), true).unwrap();

    assert_eq!(
        before,
        Err(ServeRefusal::BelowNetworkLimitedThreshold {
            block_hash: genesis_hash(),
            depth: GENESIS_DEPTH,
        })
    );
    assert_eq!(services_before, PRUNED_NODE_SERVICES);
    assert_eq!(served_block(&after), genesis_bytes());
    assert_eq!(served.offered_services(), NODE_SERVICES);
}

/// A kept unit missing a block (not stored, or not yet): silence.
#[test]
fn derived_a_kept_block_not_stored_gets_silence() {
    let directory = scratch("silence");
    let history = ServedHistory::new(partial_mode(&directory), HistoryValidity::Validated);
    let (served, headers) = pruned_chain_keeping(&directory, history);
    let kept_but_missing: BlockHash = headers[1].block_hash();

    let answers = served
        .answer_getdata_with_access(
            &[InventoryEntry::witness_block(kept_but_missing)],
            true,
            HistoryAccess::NegotiatedArchive,
        )
        .unwrap();

    assert_eq!(answers, Vec::new());
}
