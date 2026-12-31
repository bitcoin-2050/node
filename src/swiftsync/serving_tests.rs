//! What the served chain answers a `getbspent` (BIP-455, [`crate::swiftsync::serving`]).

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::constants::MAX_MESSAGE_PAYLOAD_BYTES;
use bitcoin2050_p2p::message::{InventoryEntry, NetworkMessage};
use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_primitives::{BlockHash, BlockHeader, Hash256};
use bitcoin2050_swiftsync::{
    CoinEncodeError, Cutoff, GetSpentCoins, HeightBeyondCode, SpentCoinsEncodeError,
    SpentCoinsMessage,
};
use bitcoin2050_utxo_store::Coin;

use crate::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use crate::chain::ChainName;
use crate::chain_work::ChainWork;
use crate::served_chain::{ActiveChainView, ServedChain};
use crate::services::chain_view::{ChainEntry, ChainPlace, PublishedChain};
use crate::storage::NodeStorage;
use crate::storage::block_encoding::BlockEncoding;
use crate::storage::block_files::MAX_BLOCK_FILE_SIZE_BYTES;
use crate::storage::undo::BlockUndo;
use crate::swiftsync::serving::{
    SpentCoinsAnswer, SpentCoinsSilence, UndoSource, spent_coins_message,
};
use crate::test_blocks::{genesis_bytes, genesis_header};

/// Blocks on the test chain, the genesis block included.
const CHAIN_LENGTH: usize = 12;
/// A block whose undo data is written, with coins of several heights.
const SERVED_HEIGHT: u32 = 7;
/// A pay-to-key-hash script (BIP-455's prefix `0x01`).
const PAY_TO_KEY_HASH_SCRIPT: [u8; 25] = [
    0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88,
    0xac,
];
/// A pay-to-witness-key-hash script (prefix `0x07`).
const PAY_TO_WITNESS_KEY_HASH_SCRIPT: [u8; 22] = [
    0x00, 0x14, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
];
/// An anyone-can-spend script no template covers (prefix `0x00`).
const UNKNOWN_SCRIPT: [u8; 1] = [0x51];

fn scratch(name: &str) -> PathBuf {
    let directory = crate::test_folders::own_folder()
        .join(format!("node-bip455-serving-{}-{name}", std::process::id()));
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

fn coin(height: u32, is_coinbase: bool, amount_sats: u64, script: &[u8]) -> Coin {
    Coin {
        height,
        is_coinbase,
        amount_sats,
        script_pubkey: script.to_vec().into(),
    }
}

/// The coins the block at `height` spends: none for the genesis block, which is never connected;
/// three of three templates and heights for the others.
fn undo_at(height: u32) -> BlockUndo {
    let older = height.saturating_sub(5);
    let newer = height.saturating_sub(1);
    BlockUndo {
        spent_coins: vec![
            coin(older, true, 5_000_000_000, &PAY_TO_KEY_HASH_SCRIPT),
            coin(newer, false, 12_345, &PAY_TO_WITNESS_KEY_HASH_SCRIPT),
            coin(older, false, 1, &UNKNOWN_SCRIPT),
        ],
        replaced_coins: Vec::new(),
    }
}

/// The chain stored in `directory` with `encoding`, each block (the genesis block's bytes stand for
/// every block: the server never reads them) with its undo data, but the genesis block and those at
/// `pruned_heights`.
fn stored_chain(
    directory: &Path,
    encoding: BlockEncoding,
    pruned_heights: &[u32],
) -> (NodeStorage, Vec<ChainEntry>) {
    let mut storage = NodeStorage::open_with_encoding(
        directory,
        NetworkMagic::REGTEST,
        MAX_BLOCK_FILE_SIZE_BYTES,
        encoding,
    )
    .unwrap();
    let headers = chain_of(CHAIN_LENGTH);
    for (index, header) in headers.iter().enumerate() {
        let height = u32::try_from(index).unwrap();
        storage.add_header(height, *header);
        storage
            .store_block(&header.block_hash(), &genesis_bytes(), 1)
            .unwrap();
        if height > 0 {
            storage
                .store_undo(&header.block_hash(), &undo_at(height))
                .unwrap();
        }
    }
    storage.flush().unwrap();
    let mut entries = Vec::new();
    for (index, header) in headers.iter().enumerate() {
        let height = u32::try_from(index).unwrap();
        let stored = storage.index().entry(&header.block_hash()).unwrap();
        let is_pruned = pruned_heights.contains(&height);
        entries.push(ChainEntry {
            block_hash: header.block_hash(),
            header: *header,
            height,
            chain_work: ChainWork::from_u128(u128::from(height) + 1),
            transaction_count: 1,
            block_position: stored.block_position.filter(|_| !is_pruned),
            undo_position: stored.undo_position.filter(|_| !is_pruned),
            place: ChainPlace::Active,
        });
    }
    (storage, entries)
}

/// A served chain over `storage`, its active chain `entries`, its history as `validity` says,
/// serving spent coins when `source` is given.
fn served_chain_of(
    storage: &NodeStorage,
    entries: &[ChainEntry],
    validity: HistoryValidity,
    source: Option<UndoSource>,
) -> ServedChain {
    let headers: Vec<BlockHeader> = entries.iter().map(|entry| entry.header).collect();
    let positions = entries.iter().map(|entry| entry.block_position).collect();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &headers.clone().into(),
        ),
        headers: headers.into(),
        positions,
        active_tip_work: ChainWork::from_u128(1),
    });
    served.share_history(ServedHistory::new(ArchiveMode::NoArchive, validity));
    if let Some(source) = source {
        served.share_spent_coins(source);
    }
    served
}

/// The published chain of `entries`, read through `storage`'s reader.
fn published_source(storage: &NodeStorage, entries: &[ChainEntry]) -> UndoSource {
    let published = PublishedChain::new(ChainName::Regtest, Some(storage.block_reader()));
    published.publish_all(entries, Vec::new());
    UndoSource::of_active_chain(published)
}

/// A node serving the chain stored with `encoding`, its history validated.
fn serving_node(name: &str, encoding: BlockEncoding) -> (ServedChain, Vec<ChainEntry>) {
    let directory = scratch(name);
    let (storage, entries) = stored_chain(&directory, encoding, &[]);
    let source = published_source(&storage, &entries);
    let served = served_chain_of(&storage, &entries, HistoryValidity::Validated, Some(source));
    (served, entries)
}

fn request_for(entry: &ChainEntry, cutoff: Cutoff) -> GetSpentCoins {
    GetSpentCoins {
        block_hash: entry.block_hash,
        cutoff,
    }
}

fn entry_at(entries: &[ChainEntry], height: u32) -> &ChainEntry {
    &entries[usize::try_from(height).unwrap()]
}

/// The `bspent` of an answer, read back by the `swiftsync` crate's strict decoder, as a client
/// reads it.
fn decoded_answer(answer: &SpentCoinsAnswer) -> SpentCoinsMessage {
    let SpentCoinsAnswer::Send(NetworkMessage::Unknown(frame)) = answer else {
        panic!("not a bspent: {answer:?}");
    };
    assert_eq!(frame.command.as_text(), "bspent");
    SpentCoinsMessage::decode(&frame.payload).unwrap()
}

fn block_hash(first_byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([first_byte; 32]))
}

/// A negotiated peer asking for every coin of a block gets them, read back from a raw and from a
/// compact block store, each with its position among the block's spent coins.
#[test]
fn passing_a_block_with_undo_data_is_answered_with_every_spent_coin() {
    for (name, encoding) in [
        ("raw", BlockEncoding::Raw),
        ("compact", BlockEncoding::Compact),
    ] {
        let (served, entries) = serving_node(&format!("passing-{name}"), encoding);
        let entry = entry_at(&entries, SERVED_HEIGHT);

        let answer = served.answer_getbspent(&request_for(entry, Cutoff::AllCoins));

        let decoded = decoded_answer(&answer);
        let expected = SpentCoinsMessage::of_spent_coins(
            entry.block_hash,
            &undo_at(SERVED_HEIGHT).spent_coins,
            Cutoff::AllCoins,
        );
        assert_eq!(decoded, expected, "{name}");
        let indices: Vec<u32> = decoded
            .coins
            .iter()
            .map(|spent| spent.input_index)
            .collect();
        assert_eq!(indices, vec![0, 1, 2], "{name}");
    }
}

/// A cutoff leaves out the coins created at or after it, the others keeping their index.
#[test]
fn passing_a_cutoff_answers_only_the_older_coins() {
    let (served, entries) = serving_node("cutoff", BlockEncoding::Compact);
    let entry = entry_at(&entries, SERVED_HEIGHT);
    let cutoff = Cutoff::CreatedBefore(NonZeroU32::new(SERVED_HEIGHT - 1).unwrap());

    let decoded = decoded_answer(&served.answer_getbspent(&request_for(entry, cutoff)));

    let indices: Vec<u32> = decoded
        .coins
        .iter()
        .map(|spent| spent.input_index)
        .collect();
    assert_eq!(indices, vec![0, 2]);
}

/// An unknown block, a block whose undo data is pruned, and the genesis block (never connected, no
/// undo data) get no answer, each for its reason.
#[test]
fn breaking_an_unknown_block_a_pruned_one_and_the_genesis_block_get_silence() {
    let directory = scratch("breaking-silence");
    let pruned_height = 3;
    let (storage, entries) = stored_chain(&directory, BlockEncoding::Compact, &[pruned_height]);
    let source = published_source(&storage, &entries);
    let served = served_chain_of(&storage, &entries, HistoryValidity::Validated, Some(source));
    let unknown = GetSpentCoins {
        block_hash: block_hash(0xab),
        cutoff: Cutoff::AllCoins,
    };
    let pruned = entry_at(&entries, pruned_height);
    let genesis = entry_at(&entries, 0);

    assert_eq!(
        served.answer_getbspent(&unknown),
        SpentCoinsAnswer::Silent(SpentCoinsSilence::NotOnActiveChain {
            block_hash: block_hash(0xab)
        })
    );
    assert_eq!(
        served.answer_getbspent(&request_for(pruned, Cutoff::AllCoins)),
        SpentCoinsAnswer::Silent(SpentCoinsSilence::UndoNotHeld {
            block_hash: pruned.block_hash
        })
    );
    assert_eq!(
        served.answer_getbspent(&request_for(genesis, Cutoff::AllCoins)),
        SpentCoinsAnswer::Silent(SpentCoinsSilence::UndoNotHeld {
            block_hash: genesis.block_hash
        })
    );
}

/// A node standing on a snapshot whose history is not validated serves nothing and does not
/// announce the feature: its undo data was computed on a set not validated.
#[test]
fn breaking_an_unvalidated_history_serves_no_spent_coins() {
    let directory = scratch("breaking-unvalidated");
    let (storage, entries) = stored_chain(&directory, BlockEncoding::Compact, &[]);
    let source = published_source(&storage, &entries);
    let served = served_chain_of(
        &storage,
        &entries,
        HistoryValidity::AwaitingBackgroundValidation,
        Some(source),
    );
    let entry = entry_at(&entries, SERVED_HEIGHT);

    assert!(!served.serves_spent_coins());
    assert_eq!(
        served.answer_getbspent(&request_for(entry, Cutoff::AllCoins)),
        SpentCoinsAnswer::Silent(SpentCoinsSilence::HistoryNotValidated)
    );
}

/// A block off the chain served to the peers gets no answer, even when the interfaces' chain still
/// names it active: the peers are served one chain.
#[test]
fn breaking_a_block_beyond_the_served_chain_gets_silence() {
    let directory = scratch("breaking-beyond-served");
    let (storage, entries) = stored_chain(&directory, BlockEncoding::Raw, &[]);
    let source = published_source(&storage, &entries);
    let served_part = &entries[..usize::try_from(SERVED_HEIGHT).unwrap()];
    let served = served_chain_of(
        &storage,
        served_part,
        HistoryValidity::Validated,
        Some(source),
    );
    let entry = entry_at(&entries, SERVED_HEIGHT);

    assert_eq!(
        served.answer_getbspent(&request_for(entry, Cutoff::AllCoins)),
        SpentCoinsAnswer::Silent(SpentCoinsSilence::NotOnActiveChain {
            block_hash: entry.block_hash
        })
    );
}

/// An answer above the protocol's largest payload is never sent: 401 coins of the longest script a
/// coin holds take more than 4,000,000 bytes.
#[test]
fn breaking_an_answer_above_the_message_limit_is_not_sent() {
    let longest_script = vec![0x6a_u8; MAX_SCRIPT_SIZE_BYTES];
    let undo = BlockUndo {
        spent_coins: vec![coin(1, false, 1, &longest_script); 401],
        replaced_coins: Vec::new(),
    };

    let refused = spent_coins_message(block_hash(1), &undo, Cutoff::AllCoins);

    let Err(SpentCoinsSilence::AboveMessageLimit {
        block_hash: refused_block,
        payload_size_bytes,
    }) = refused
    else {
        panic!("not refused for its size: {refused:?}");
    };
    assert_eq!(refused_block, block_hash(1));
    assert!(payload_size_bytes > MAX_MESSAGE_PAYLOAD_BYTES);
}

/// A coin whose height BIP-455's code cannot hold is refused with its height, never truncated.
#[test]
fn breaking_a_height_beyond_the_code_is_refused_with_it() {
    // A coin's code is its height twice, and one more for a coinbase, in 32 bits.
    const MAX_CODE_HEIGHT: u32 = u32::MAX >> 1;
    let undo = BlockUndo {
        spent_coins: vec![coin(MAX_CODE_HEIGHT + 1, false, 1, &UNKNOWN_SCRIPT)],
        replaced_coins: Vec::new(),
    };

    let refused = spent_coins_message(block_hash(1), &undo, Cutoff::AllCoins);

    assert_eq!(
        refused,
        Err(SpentCoinsSilence::CoinRefused(SpentCoinsEncodeError::Coin(
            CoinEncodeError::HeightBeyondCode(HeightBeyondCode {
                height: MAX_CODE_HEIGHT + 1
            })
        )))
    );
}

/// A served chain given no source of spent coins announces nothing and answers nothing; its blocks
/// are served as before.
#[test]
fn neutral_without_a_source_nothing_is_served_and_blocks_are_unchanged() {
    let directory = scratch("neutral-no-source");
    let (storage, entries) = stored_chain(&directory, BlockEncoding::Raw, &[]);
    let served = served_chain_of(&storage, &entries, HistoryValidity::Validated, None);
    let entry = entry_at(&entries, SERVED_HEIGHT);
    // The genesis block is the one whose stored bytes are its own.
    let genesis = entry_at(&entries, 0);
    let block_request = [InventoryEntry::witness_block(genesis.block_hash)];

    let answer = served.answer_getbspent(&request_for(entry, Cutoff::AllCoins));
    let blocks = served.answer_getdata(&block_request, false).unwrap();

    assert!(!served.serves_spent_coins());
    assert_eq!(
        answer,
        SpentCoinsAnswer::Silent(SpentCoinsSilence::NoSource)
    );
    assert_eq!(blocks.len(), 1, "the block is served as before");
}

/// The coins answered are the coins written: the undo data put back by a disconnection is what a
/// client reassembles from the answer, in the same order.
#[test]
fn inverse_the_coins_answered_are_the_undo_data_written() {
    let (served, entries) = serving_node("inverse", BlockEncoding::Compact);

    for height in 1..u32::try_from(CHAIN_LENGTH).unwrap() {
        let entry = entry_at(&entries, height);
        let decoded =
            decoded_answer(&served.answer_getbspent(&request_for(entry, Cutoff::AllCoins)));

        let answered_coins: Vec<Coin> = decoded.coins.into_iter().map(|spent| spent.coin).collect();
        assert_eq!(
            answered_coins,
            undo_at(height).spent_coins,
            "height {height}"
        );
    }
}

/// The node announces the feature exactly when it serves: a reader, a source, a validated history;
/// the answer's bytes are the `swiftsync` crate's encoding of the same coins.
#[test]
fn derived_the_feature_is_announced_exactly_when_spent_coins_are_served() {
    let (served, entries) = serving_node("derived", BlockEncoding::Raw);
    let entry = entry_at(&entries, SERVED_HEIGHT);
    let SpentCoinsAnswer::Send(NetworkMessage::Unknown(frame)) =
        served.answer_getbspent(&request_for(entry, Cutoff::AllCoins))
    else {
        panic!("not a bspent");
    };
    let encoded = SpentCoinsMessage::of_spent_coins(
        entry.block_hash,
        &undo_at(SERVED_HEIGHT).spent_coins,
        Cutoff::AllCoins,
    )
    .encode()
    .unwrap();

    assert!(served.serves_spent_coins());
    assert_eq!(frame.payload, encoded);
    assert!(!ServedChain::default().serves_spent_coins());
}
