use std::path::PathBuf;

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_snapshot::{Network, SnapshotWriter};
use serde_json::json;

use super::*;
use crate::rpc::context::RpcContext;
use crate::rpc::protocol::{JsonRpcVersion, RpcCall};
use crate::rpc::table::MethodTable;
use crate::snapshot_switch::SwitchPlace;
use crate::sync::Persistence;
use crate::test_folders::own_folder;

const VERSION_OFFSET: usize = 5;
const NETWORK_OFFSET: usize = 7;

/// The start of a snapshot of `network` on the block `base`, without a coin.
fn metadata_bytes(network: Network, base: BlockHash) -> Vec<u8> {
    let metadata = SnapshotMetadata {
        network,
        base_block_hash: base,
        coin_count: 0,
    };
    let writer = SnapshotWriter::new(Vec::new(), &metadata).unwrap();
    writer.finish().unwrap()
}

fn unknown_block() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

fn file_with(name: &str, bytes: &[u8]) -> PathBuf {
    let path = own_folder().join(format!("load-coins-{name}.dat"));
    std::fs::write(&path, bytes).unwrap();
    path
}

fn call(context: &RpcContext, path: &Path) -> Result<Json, RpcError> {
    let call = RpcCall {
        call_id: None,
        method: "loadtxoutset".to_owned(),
        params: json!([path]),
        version: JsonRpcVersion::Legacy,
    };
    MethodTable::standard().execute(context, &call)
}

/// A node on the first block of regtest that can start again on a snapshot.
fn node_that_can_start_again() -> RpcContext {
    let context = RpcContext::for_tests();
    let chain = context.chain_name();
    context.requests.snapshot_switch().serve(SwitchPlace {
        persistence: Persistence {
            state_file: own_folder().join("load-coins-node/utxo-set.bin"),
            blocks_root: None,
            checkpoint_interval_blocks: std::num::NonZeroUsize::MAX,
            checkpoint_heavy_bytes: 0,
        },
        blocks: crate::archive::layout::HistoryStorageFormat {
            magic: chain.block_file_magic(),
            max_block_file_size_bytes: 1 << 20,
            encoding: crate::storage::block_encoding::BlockEncoding::Raw,
        },
        trusted: None,
    });
    context
}

fn error(code: RpcErrorCode, message: &str) -> RpcError {
    RpcError::new(code, message)
}

#[test]
fn passing_a_snapshot_of_this_network_is_read_to_its_first_coin() {
    let context = node_that_can_start_again();
    let first = context.chain.active_at(0).unwrap().block_hash;
    let path = file_with("first-block", &metadata_bytes(Network::Regtest, first));

    // The first block has no snapshot: what is told is of the block, and no longer of the file.
    let told = call(&context, &path).unwrap_err().message;

    assert!(
        told.contains(&format!("not recognized (hash: {first})")),
        "{told}"
    );
}

/// What is wrong with the start of the file, in the words of other nodes.
#[test]
fn breaking_a_file_that_starts_otherwise_is_refused_with_its_reason() {
    let context = node_that_can_start_again();
    let whole = metadata_bytes(Network::Regtest, unknown_block());
    let changed = |offset: usize, bytes: &[u8]| {
        let mut file = whole.clone();
        file[offset..offset + bytes.len()].copy_from_slice(bytes);
        file
    };
    let cases = [
        (
            changed(0, &[0xf0, 0x0f, 0, 0xf0, 0]),
            "Invalid UTXO set snapshot magic bytes. Please check if this is indeed a snapshot file or if you are using an outdated snapshot format.",
        ),
        (
            changed(VERSION_OFFSET, &[3, 0]),
            "Version of snapshot 3 does not match any of the supported versions.",
        ),
        (
            changed(NETWORK_OFFSET, &[0; 4]),
            "This snapshot has been created for an unrecognized network. This could be a custom signet, a new testnet or possibly caused by data corruption.",
        ),
        (
            metadata_bytes(Network::Mainnet, unknown_block()),
            "The network of the snapshot (main) does not match the network of this node (regtest).",
        ),
    ];
    for (bytes, reason) in cases {
        let path = file_with("start", &bytes);
        let expected = format!("Unable to parse metadata: {reason}");
        assert_eq!(
            call(&context, &path),
            Err(error(RpcErrorCode::DeserializationError, &expected))
        );
    }
}

/// The path is told as it was looked for: from the folder of the network when it is not whole.
#[test]
fn inverse_a_file_that_is_not_there_is_named() {
    let mut context = node_that_can_start_again();
    let folder = own_folder();
    context.data_directory = Some(folder.clone());

    let refused = call(&context, Path::new("absent.dat"));

    let path = folder.join("absent.dat");
    let expected = format!("Couldn't open file {} for reading.", path.display());
    assert_eq!(
        refused,
        Err(error(RpcErrorCode::InvalidParameter, &expected))
    );
}

/// The heights are those that the node knows, in their order.
#[test]
fn derived_a_block_without_a_known_snapshot_is_told_with_those_that_have_one() {
    let context = node_that_can_start_again();
    let bytes = metadata_bytes(Network::Regtest, unknown_block());
    let path = file_with("unknown", &bytes);

    let refused = call(&context, &path);

    let expected = format!(
        "Unable to load UTXO snapshot: assumeutxo block hash in snapshot metadata not recognized (hash: {}). The following snapshot heights are available: 110, 200, 299. ({})",
        unknown_block(),
        path.display()
    );
    assert_eq!(refused, Err(error(RpcErrorCode::InternalError, &expected)));
}

/// A program that cannot start again says so, and leaves the way free.
#[test]
fn neutral_a_program_that_cannot_start_again_loads_nothing() {
    let context = RpcContext::for_tests();
    let bytes = metadata_bytes(Network::Regtest, unknown_block());
    let path = file_with("nowhere", &bytes);

    let refused = call(&context, &path);

    let expected = format!(
        "Unable to load UTXO snapshot: {NOT_WHILE_IT_RUNS}. ({})",
        path.display()
    );
    assert_eq!(refused, Err(error(RpcErrorCode::InternalError, &expected)));
    assert!(context.requests.snapshot_switch().start_loading().is_some());
}
