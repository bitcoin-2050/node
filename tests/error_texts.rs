//! What the node says when it stops, or when it leaves a peer: words, for the person who reads its log.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin2050::block_download::DownloadError;
use bitcoin2050::block_reconstruction::InvalidCompactBlock;
use bitcoin2050::follow::FollowError;
use bitcoin2050::header_sync::{HeaderContextRefusal, HeaderSyncError, VerdictPermanence};
use bitcoin2050::mempool::MempoolFault;
use bitcoin2050::mempool::persistence::PersistenceError;
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer::{PeerError, SocketOperation};
use bitcoin2050::storage::flat_files::{FileError, FileOperation};
use bitcoin2050::sync::SyncError;
use bitcoin2050::tx_relay::{BloomFilterCommand, RelayDisconnection};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::chain::ChainTip;

fn block_hash(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

fn tip(byte: u8, height: u32) -> ChainTip {
    ChainTip {
        block_hash: block_hash(byte),
        height,
    }
}

/// `block_hash(byte)`, as it is shown.
fn shown(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn check(cases: Vec<(String, String)>) {
    for (text, expected) in cases {
        assert_eq!(text, expected);
    }
}

#[test]
fn passing_a_sync_that_stops_says_where_and_why() {
    let socket = PeerError::Socket {
        operation: SocketOperation::Connect,
        kind: ErrorKind::ConnectionRefused,
    };
    let file = FileError {
        path: PathBuf::from("/node/blocks"),
        operation: FileOperation::Open,
        kind: ErrorKind::PermissionDenied,
    };

    check(vec![
        (
            SyncError::NoPeerAddress.to_string(),
            "no peer address to connect to".to_owned(),
        ),
        (
            SyncError::Connection(socket).to_string(),
            "connection: the socket cannot connect: connection refused".to_owned(),
        ),
        (
            file.to_string(),
            "cannot open /node/blocks: permission denied".to_owned(),
        ),
        (
            SyncError::CheckpointAboveTip {
                checkpoint: tip(1, 9),
                tip: tip(2, 7),
            }
            .to_string(),
            format!(
                "the state stands at height 9, past the tip {} at 7",
                shown(2)
            ),
        ),
        (
            SyncError::Headers(HeaderSyncError::Timeout { chain_height: 12 }).to_string(),
            "headers: no headers from the peer in time, our chain at height 12".to_owned(),
        ),
        (
            SyncError::Download(DownloadError::NoPeerLeft).to_string(),
            "download: no peer is left to download from".to_owned(),
        ),
        (
            SyncError::StopRequested.to_string(),
            "stopped before the tip, what the sync held written".to_owned(),
        ),
    ]);
}

/// A chain that holds another block, or none: told in words, never as an option of the program.
#[test]
fn breaking_a_block_that_is_not_there_is_told_in_words() {
    let checkpoint = tip(1, 9);

    check(vec![
        (
            SyncError::CheckpointOffChain {
                checkpoint,
                found: Some(block_hash(3)),
            }
            .to_string(),
            format!(
                "the state stands on {} at height 9, where {} stands in the chain of the peer",
                shown(1),
                shown(3)
            ),
        ),
        (
            SyncError::CheckpointOffChain {
                checkpoint,
                found: None,
            }
            .to_string(),
            format!(
                "the state stands on {} at height 9, past the end of the chain of the peer",
                shown(1)
            ),
        ),
        (
            SyncError::SharedHeadersShort {
                target: checkpoint,
                found: None,
            }
            .to_string(),
            format!(
                "the target is {} at height 9, past the end of the chain of the active chainstate",
                shown(1)
            ),
        ),
        (
            DownloadError::UnrequestedBlock {
                received: Some(block_hash(3)),
            }
            .to_string(),
            format!("the peer sent block {}, never asked of it", shown(3)),
        ),
        (
            DownloadError::UnrequestedBlock { received: None }.to_string(),
            "the peer sent a block without a header, never asked of it".to_owned(),
        ),
        (
            FollowError::TipNotReached {
                awaited: tip(2, 7),
                reached: Some(checkpoint),
            }
            .to_string(),
            format!(
                "tip {} at 7 not reached in time, at {} at 9",
                shown(2),
                shown(1)
            ),
        ),
    ]);
}

#[test]
fn neutral_the_cause_inside_an_error_keeps_its_own_words() {
    let refusal = HeaderContextRefusal::RuleBroken {
        rule_identifier: "CONSENSUS-HEADER-007",
        reason: "time-too-old".to_owned(),
        permanence: VerdictPermanence::Permanent,
    };
    let refused = HeaderSyncError::ContextRefused {
        height: 21,
        block_hash: block_hash(4),
        refusal,
    };
    let words = format!(
        "header {} at height 21 refused: time-too-old (CONSENSUS-HEADER-007)",
        shown(4)
    );

    check(vec![
        (refused.to_string(), words.clone()),
        (
            SyncError::Headers(refused.clone()).to_string(),
            format!("headers: {words}"),
        ),
        (
            FollowError::Sync(SyncError::Headers(refused)).to_string(),
            format!("initial sync: headers: {words}"),
        ),
    ]);
}

#[test]
fn inverse_a_peer_left_has_its_reason_in_words() {
    let compact = InvalidCompactBlock::TooManyMissingTransactions {
        received: 2,
        missing: 1,
    };
    let filter = RelayDisconnection::BloomFilterWithoutBloom(BloomFilterCommand::Load);

    check(vec![
        (
            DropCause::InvalidCompactBlock(compact).to_string(),
            "invalid compact block: 2 transactions received, 1 asked".to_owned(),
        ),
        (
            DropCause::TransactionRelay(filter).to_string(),
            "transaction relay: filterload for a node without the filters of light wallets"
                .to_owned(),
        ),
        (
            DropCause::TransactionRelay(RelayDisconnection::MempoolRequestWithoutBloom).to_string(),
            "transaction relay: the list of what waits asked of a node that does not give it"
                .to_owned(),
        ),
        (
            DropCause::PingTimeout.to_string(),
            "ping timeout".to_owned(),
        ),
    ]);
}

#[test]
fn passing_a_node_that_stops_following_says_why() {
    let unknown = PersistenceError::UnknownVersion { version: 9 };

    check(vec![
        (
            FollowError::Mempool(MempoolFault::EmptyPackage).to_string(),
            "mempool: a package without any transaction".to_owned(),
        ),
        (
            FollowError::MempoolFile(unknown).to_string(),
            "mempool file: version 9 is unknown".to_owned(),
        ),
        (
            FollowError::StopNotRequested {
                within: Duration::from_secs(5),
            }
            .to_string(),
            "no stop was requested within 5s".to_owned(),
        ),
        (
            FollowError::NotTheBestChain.to_string(),
            "following the tip goes to the best chain, not a named tip".to_owned(),
        ),
    ]);
}

/// The names under which the code holds an error: shown with `{name:?}`, it would be a value of the program.
const NAMES_OF_ERRORS: [&str; 8] = [
    "error",
    "refusal",
    "fault",
    "rejection",
    "failure",
    "reason",
    "invalid",
    "unreadable",
];

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let is_source = path.extension().is_some_and(|extension| extension == "rs");
        if path.is_dir() {
            source_files(&path, files);
        } else if is_source && !path.to_string_lossy().ends_with("tests.rs") {
            files.push(path);
        }
    }
}

#[test]
fn derived_no_message_shows_an_error_as_a_value_of_the_program() {
    let mut files = Vec::new();
    source_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );

    let mut found = Vec::new();
    for file in files {
        let source = std::fs::read_to_string(&file).unwrap();
        let starts_tests = |line: &&str| line.starts_with("mod ") && line.ends_with("tests {");
        let program = source.lines().take_while(|line| !starts_tests(line));
        for (position, line) in program.enumerate() {
            let shows_a_value = NAMES_OF_ERRORS
                .iter()
                .any(|name| line.contains(&format!("{name}:?}}")));
            if shows_a_value {
                found.push(format!("{}:{}: {line}", file.display(), position + 1));
            }
        }
    }

    assert_eq!(found, Vec::<String>::new());
}
