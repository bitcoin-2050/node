//! What the node says of its files, of a chain it refuses and of the requests it does not answer: words, for the person
//! who reads its log.

use std::fmt::Display;
use std::io::ErrorKind;
use std::path::PathBuf;

use bitcoin2050::block_download::{DownloadError, SpillFaultCause};
use bitcoin2050::chain::ChainName;
use bitcoin2050::final_state::FinalStateError;
use bitcoin2050::handshake::HandshakeError;
use bitcoin2050::header_presync::{HeadersSyncPhase, PresyncError};
use bitcoin2050::peers_file::PeersFileError;
use bitcoin2050::served_chain::ServeRefusal;
use bitcoin2050::snapshot_chainstates::ChainstatesError;
use bitcoin2050::snapshot_load::SnapshotLoadError;
use bitcoin2050::storage::block_files::{BlockFilesError, RecordPlace};
use bitcoin2050::storage::flat_files::{FileError, FileKind, FileOperation};
use bitcoin2050::storage::index_log::{CorruptionReason, IndexLogError};
use bitcoin2050::sync::SyncError;
use bitcoin2050::wallet::crypter::CryptoError;
use bitcoin2050::wallet::descriptor::expand::ExpandError;
use bitcoin2050::wallet::model::WalletError;
use bitcoin2050::wallet::model::catch_up::{BEYOND_PRUNED_DATA, CatchUpError};
use bitcoin2050::wallet::model::descriptor_manager::DescriptorManagerError;
use bitcoin2050_p2p::message::ServiceFlags;
use bitcoin2050_primitives::{BlockHash, Hash256};

const HASH: &str = "0707070707070707070707070707070707070707070707070707070707070707";

fn block_hash() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

/// Each error says exactly what is written beside it, where `HASH` stands for [`block_hash`].
fn check(cases: &[(&dyn Display, &str)]) {
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected.replace("HASH", HASH));
    }
}

#[test]
fn passing_each_operation_on_a_file_has_its_verb() {
    let failed = |operation| FileError {
        path: PathBuf::from("/node/blocks"),
        operation,
        kind: ErrorKind::StorageFull,
    };

    for (operation, verb) in [
        (FileOperation::CreateDirectory, "create the directory"),
        (FileOperation::Open, "open"),
        (FileOperation::Measure, "measure"),
        (FileOperation::Preallocate, "grow"),
        (FileOperation::Write, "write"),
        (FileOperation::Truncate, "shorten"),
        (FileOperation::Sync, "sync"),
        (FileOperation::SyncDirectory, "sync the directory of"),
        (FileOperation::Read, "read"),
        (FileOperation::Rename, "rename"),
        (FileOperation::Remove, "remove"),
    ] {
        let expected = format!("cannot {verb} /node/blocks: no storage space");
        assert_eq!(failed(operation).to_string(), expected);
    }
}

#[test]
fn breaking_a_damaged_record_is_named_by_its_file_and_its_place() {
    let place = RecordPlace {
        kind: FileKind::Blocks,
        file_number: 12,
        data_offset_bytes: 80,
    };
    let undo_place = RecordPlace {
        kind: FileKind::Undo,
        ..place
    };

    check(&[
        (
            &BlockFilesError::PositionBeforeRecordHeader(place),
            "the record at byte 80 of blocks-00012.dat stands before any record",
        ),
        (
            &BlockFilesError::WrongMagic {
                place,
                found: [0, 1, 2, 0xff],
            },
            "the record at byte 80 of blocks-00012.dat starts with [00, 01, 02, ff], not the magic of the chain",
        ),
        (
            &BlockFilesError::UndoChecksumMismatch(undo_place),
            "the record at byte 80 of undo-00012.dat fails its checksum",
        ),
        (
            &BlockFilesError::UndecodableBlockHeader(place),
            "the record at byte 80 of blocks-00012.dat holds no block header",
        ),
        (
            &BlockFilesError::BlockTooLarge {
                length_bytes: 4_000_001,
            },
            "a block of 4000001 bytes, above 4000000",
        ),
        (
            &BlockFilesError::UnknownBlockFile { file_number: 3 },
            "no block was written to block file 3",
        ),
        (
            &BlockFilesError::FileNumberOverflow,
            "no block file number left",
        ),
    ]);
}

#[test]
fn breaking_a_damaged_index_says_what_is_wrong_and_where() {
    let reasons: [(CorruptionReason, &str); 8] = [
        (
            CorruptionReason::WrongMagic { found: [0; 4] },
            "a batch starts with [00, 00, 00, 00]",
        ),
        (
            CorruptionReason::ChecksumMismatch,
            "a batch fails its checksum",
        ),
        (
            CorruptionReason::LengthPastAWholeBatch,
            "the length of a batch goes past the one that follows it",
        ),
        (
            CorruptionReason::UnknownRecordTag { tag: 9 },
            "the kind 9 of a record is unknown",
        ),
        (
            CorruptionReason::UnknownValidity { value: 8 },
            "the validity 8 of a block is unknown",
        ),
        (
            CorruptionReason::UnknownHeldData { value: 7 },
            "the marker 7 of the data held is unknown",
        ),
        (
            CorruptionReason::RecordsDoNotFillPayload,
            "the count of records is not that of the batch",
        ),
        (
            CorruptionReason::UndecodableHeader,
            "a block header does not decode",
        ),
    ];

    for (reason, words) in reasons {
        let error = IndexLogError::Corrupted {
            offset_bytes: 48,
            reason,
        };
        let expected = format!("block index damaged at offset 48: {words}");
        assert_eq!(error.to_string(), expected);
    }
}

/// The list of the peers is worth nothing: whoever reads that it is damaged learns that the node does without it.
#[test]
fn breaking_a_damaged_list_of_peers_says_what_to_do() {
    let remedy = ". Delete peers.dat, or move it out of the data directory, and start again: it holds nothing but the addresses of other nodes, and the node finds others";
    for (error, fault) in [
        (
            PeersFileError::Truncated { length_bytes: 4 },
            "only 4 bytes",
        ),
        (
            PeersFileError::UnknownVersion { found: 2 },
            "unknown version 2",
        ),
        (
            PeersFileError::ChecksumMismatch,
            "the checksum does not match",
        ),
    ] {
        let refusal = SyncError::PeersFile(error).to_string();
        assert_eq!(refusal, format!("peers file: {fault}{remedy}"));
    }
}

#[test]
fn breaking_a_state_or_a_snapshot_refused_says_why() {
    let path = PathBuf::from("/node/state");

    check(&[
        (&FinalStateError::NotAStateFile, "not a state file"),
        (
            &FinalStateError::UnknownFormatVersion { version: 9 },
            "state format version 9 unknown",
        ),
        (
            &FinalStateError::EnumerationMismatch { held: 5, given: 4 },
            "the set holds 5 coins and gave 4: internal fault",
        ),
        (
            &SnapshotLoadError::NoPinnedSnapshotOn {
                chain: ChainName::Signet,
            },
            "no snapshot is pinned on `signet`",
        ),
        (
            &SnapshotLoadError::StoredSetMismatch {
                expected: "aa".to_owned(),
                computed: "bb".to_owned(),
            },
            "the loaded set hashes to bb, not to the pinned aa",
        ),
        (
            &SnapshotLoadError::StateExists,
            "the data directory already holds a state",
        ),
        (
            &ChainstatesError::MarkerMalformed { path },
            "[snapshot] snapshot chainstate marker is malformed: /node/state",
        ),
    ]);
}

/// Whoever finds the node stopped by one of these reads that nothing is lost, and what to do.
#[test]
fn breaking_a_folder_that_keeps_its_name_says_what_to_do() {
    let path = PathBuf::from("/node/state");
    let old = PathBuf::from("/node/old");

    check(&[
        (
            &ChainstatesError::CleanupFailed {
                from: path.clone(),
                destination: Some(old.clone()),
                kind: ErrorKind::ResourceBusy,
            },
            "Rename of '/node/state' -> '/node/old' failed (another program holds it). Cannot clean up the background chainstate directory. Nothing is lost. Close the program that has one of its files open, which debug.log names. Then start the node again, or give the command again if it still runs.",
        ),
        (
            &ChainstatesError::CleanupFailed {
                from: path.clone(),
                destination: Some(old.clone()),
                kind: ErrorKind::DirectoryNotEmpty,
            },
            "Rename of '/node/state' -> '/node/old' failed (directory not empty). Cannot clean up the background chainstate directory. Nothing is lost. Move what is in '/node/old' to another place: the node did not expect it there. Then start the node again, or give the command again if it still runs.",
        ),
        (
            &ChainstatesError::CleanupFailed {
                from: path.clone(),
                destination: Some(old),
                kind: ErrorKind::PermissionDenied,
            },
            "Rename of '/node/state' -> '/node/old' failed (permission denied). Cannot clean up the background chainstate directory. Nothing is lost. Look at the rights on this folder, and whether a program has it open. Then start the node again, or give the command again if it still runs.",
        ),
        (
            &ChainstatesError::CleanupFailed {
                from: path,
                destination: None,
                kind: ErrorKind::PermissionDenied,
            },
            "Deletion of /node/state failed (permission denied). Please remove it manually.",
        ),
    ]);
}

#[test]
fn passing_a_chain_refused_before_its_work_is_proven_says_where() {
    check(&[
        (
            &PresyncError::NotContinuous {
                phase: HeadersSyncPhase::Presync,
                height: 5,
            },
            "the header at height 5 does not follow the previous one (first pass)",
        ),
        (
            &PresyncError::DifficultyTransition {
                phase: HeadersSyncPhase::Redownload,
                height: 6,
            },
            "the header at height 6 changes the difficulty more than permitted (second pass)",
        ),
        (
            &PresyncError::CommitmentMismatch { height: 7 },
            "the header at height 7 does not match the first pass's commitment",
        ),
        (
            &PresyncError::CommitmentOverrun { height: 8 },
            "the second pass reached height 8 past every commitment of the first",
        ),
        (
            &PresyncError::RedownloadIncomplete { height: 9 },
            "the peer stopped serving its chain at height 9 during the second pass",
        ),
    ]);
}

#[test]
fn neutral_a_peer_left_early_says_what_it_was() {
    check(&[
        (
            &HandshakeError::Timeout,
            "the peer did not complete the handshake in time",
        ),
        (
            &HandshakeError::PeerTooOld {
                protocol_version: 209,
                minimum: 31_800,
            },
            "the peer speaks protocol 209, older than 31800",
        ),
        (
            &HandshakeError::PeerServesNoBlocks {
                services: ServiceFlags::NONE,
            },
            "the peer's services 0x0 lack every block with witnesses",
        ),
        (&HandshakeError::ConnectedToSelf, "connected to ourselves"),
        (
            &DownloadError::LaggingRate {
                rate_bytes_per_second: 10,
                mean_bytes_per_second: 1_000,
            },
            "the peer gave 10 B/s, far below the mean of 1000 B/s",
        ),
        (
            &DownloadError::LostBlock { height: 4 },
            "the block at height 4 was lost after its check",
        ),
        (
            &DownloadError::SpillFault {
                height: 4,
                block_hash: block_hash(),
                cause: SpillFaultCause::OtherBytes,
            },
            "the copy of block HASH at height 4 spilled to disk did not come back: the bytes read back are not the block written; a fault of the local storage, not of the block nor of a peer",
        ),
    ]);
}

#[test]
fn inverse_a_request_not_answered_says_why() {
    let block_hash = block_hash();
    let filtered = ServeRefusal::FilteredBlockWithoutBloom;
    let too_far = ServeRefusal::BlockTransactionIndexOutOfRange {
        block_hash,
        index: 9,
        transaction_count: 2,
    };

    check(&[
        (
            &filtered,
            "a filtered block was asked of a node without NODE_BLOOM",
        ),
        (
            &ServeRefusal::UnreadableBlock { block_hash },
            "block HASH could not be read back to be served",
        ),
        (
            &ServeRefusal::BelowNetworkLimitedThreshold {
                block_hash,
                depth: 300,
            },
            "block HASH, 300 below the tip, is below the NODE_NETWORK_LIMITED threshold",
        ),
        (
            &ServeRefusal::EmptyBlockTransactionsRequest { block_hash },
            "getblocktxn for HASH names no transaction",
        ),
        (
            &too_far,
            "getblocktxn asks for transaction 9 of block HASH, which holds 2",
        ),
    ]);
    assert!(too_far.is_misbehaviour());
    assert!(!filtered.is_misbehaviour());
}

/// An error of a wallet keeps the words of what caused it, down to the key.
#[test]
fn derived_a_wallet_tells_the_cause_under_the_cause() {
    let wrong_key = DescriptorManagerError::Decryption(CryptoError::DecryptionFailed);
    let hardened = DescriptorManagerError::CannotExpand(ExpandError::PrivateKeyNeeded);
    let pruned = CatchUpError::BeyondPrunedData { height: 12 };

    check(&[
        (
            &WalletError::Descriptor(wrong_key),
            "the private keys: the decryption failed: a wrong key, or damaged data",
        ),
        (
            &CatchUpError::Wallet(WalletError::Descriptor(hardened)),
            "the descriptor gives no address: a hardened step needs a private key the wallet does not hold",
        ),
        (&pruned, &format!("{BEYOND_PRUNED_DATA} (block 12)")),
        (
            &CatchUpError::Unreadable {
                height: 3,
                reason: "cut".to_owned(),
            },
            "the block at height 3 was not read: cut",
        ),
        (
            &WalletError::Corrupt("a key".to_owned()),
            "the wallet's records are damaged: a key",
        ),
    ]);
}
