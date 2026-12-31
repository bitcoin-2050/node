//! The heap a write of the state takes beyond the coins it writes.

mod support;

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use bitcoin2050::active_chain::ActiveChain;
use bitcoin2050::block_scheduler::BlockScheduler;
use bitcoin2050::block_spill::BlockSpill;
use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::coins_cache::{CacheAfterWrite, CoinsCacheBudget, DbCache};
use bitcoin2050::paged_state::{PagedUtxoState, node_engine_options};
use bitcoin2050::services::chain_view::{
    ActivePublication, ActiveRecord, ChainEntry, ChainPlace, FoldedBlocks, PublishedChain,
};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_index::{BlockIndex, BlockPosition, UndoPosition};
use bitcoin2050::tools::wallet_tool::database::open_database;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::shared_block_heights::SharedBlockHeights;
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, PageStore, TransactionChanges,
    UtxoStore,
};
use bitcoin2050_validation::chain::{BatchLimits, ChainTip};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::TestDirectory;

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// The profiler counts the allocations of every thread.
static EXCLUSIVE_HEAP: Mutex<()> = Mutex::new(());

/// Taken first by every test, and held until its end.
fn exclusive_heap() -> MutexGuard<'static, ()> {
    EXCLUSIVE_HEAP
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Coins in memory when the measured write starts: enough that a copy of them stands out from the
/// write's own buffers.
const COINS_WRITTEN: u32 = 100_000;
/// Coins of the state before it: twelve times more, so that the measured write's run stays under a
/// tenth of the segments and starts no merge while it is measured (the runs' share of the segments
/// in the `utxo-store` crate's maintenance).
const COINS_BEFORE: u32 = 1_200_000;
/// A P2WPKH script: version 0 and a push of 20 bytes, the most common output of today.
const P2WPKH_PREFIX: [u8; 2] = [0x00, 0x14];
const WITNESS_PROGRAM_BYTES: usize = 20;
/// The share of the coins' bytes the write may take beyond them, at most: half. A second copy of
/// the coins, or a young zone built from them, takes all of it.
const WRITE_SHARE_DIVISOR: usize = 2;

fn tip(height: u32) -> ChainTip {
    ChainTip {
        height,
        block_hash: bitcoin2050_primitives::BlockHash::from_hash(
            bitcoin2050_primitives::Hash256::from_bytes([u8::try_from(height % 256).unwrap(); 32]),
        ),
    }
}

/// A block of one transaction creating `count` coins, their txids made from `seed`.
fn block_creating(seed: u32, count: u32, height: u32) -> BlockChanges {
    let mut created = Vec::new();
    for position in 0..count {
        let mut txid = [0_u8; 32];
        let (position_part, rest) = txid.split_at_mut(4);
        position_part.copy_from_slice(&position.to_le_bytes());
        let (seed_part, _) = rest.split_at_mut(4);
        seed_part.copy_from_slice(&seed.to_le_bytes());
        let mut script_pubkey = P2WPKH_PREFIX.to_vec();
        script_pubkey
            .extend_from_slice(&[u8::try_from(position % 251).unwrap(); WITNESS_PROGRAM_BYTES]);
        created.push(CoinCreation {
            outpoint: OutPoint {
                txid,
                output_index: 0,
            },
            coin: Coin {
                height,
                is_coinbase: false,
                amount_sats: 1_000 + u64::from(position),
                script_pubkey: script_pubkey.into(),
            },
            rule: CreationRule::MustBeNew,
        });
    }
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created,
        }],
    }
}

/// A state of `COINS_BEFORE` coins written in `directory`, reopened once its engine's maintenance
/// is done, so that no merge runs while the next write is measured.
fn settled_state(directory: &Path) -> PagedUtxoState {
    let mut state = PagedUtxoState::create_empty(directory, tip(0)).unwrap();
    state
        .apply_block(&block_creating(1, COINS_BEFORE, 1))
        .unwrap();
    state.write_at(tip(1)).unwrap();
    drop(state);
    let (mut engine, _) = PageStore::open(directory, node_engine_options()).unwrap();
    engine.wait_for_maintenance().unwrap();
    PagedUtxoState::over(engine)
}

/// A write takes its coins whole into one run, chunk by chunk: it holds no second copy of them,
/// only the references of one chunk and the run's buffers.
#[test]
fn derived_a_write_holds_no_second_copy_of_its_coins() {
    let _exclusive = exclusive_heap();
    let directory = TestDirectory::new("write-memory");
    let mut state = settled_state(&directory.path);
    state
        .apply_block(&block_creating(2, COINS_WRITTEN, 2))
        .unwrap();
    let coins_bytes = usize::try_from(state.cache_usage().total_bytes()).unwrap();

    let profiler = dhat::Profiler::builder().testing().build();
    state.write_at(tip(2)).unwrap();
    let write_peak_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    eprintln!(
        "coins in memory {coins_bytes} bytes estimated, write's peak {write_peak_bytes} bytes"
    );
    assert!(
        write_peak_bytes < coins_bytes / WRITE_SHARE_DIVISOR,
        "the write took {write_peak_bytes} bytes beyond its coins' {coins_bytes}"
    );
    assert_eq!(state.cache_usage().total_bytes(), 0);
}

/// The heap a block, then a write that keeps its coins, hold at their peak beyond the coins the
/// block left in memory, measured from before the block.
struct KeptWritePeak {
    coins_held_bytes: usize,
    peak_bytes: usize,
}

/// A settled state, a block of `COINS_WRITTEN` coins applied, then written with `after`.
fn block_then_write_measured(
    label: &str,
    after: CacheAfterWrite,
) -> (TestDirectory, KeptWritePeak, PagedUtxoState) {
    let directory = TestDirectory::new(label);
    let mut state = settled_state(&directory.path);
    let block = block_creating(2, COINS_WRITTEN, 2);

    let profiler = dhat::Profiler::builder().testing().build();
    state.apply_block(&block).unwrap();
    let coins_held_bytes = dhat::HeapStats::get().curr_bytes;
    state.write_with(tip(2), after).unwrap();
    let peak_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    let measured = KeptWritePeak {
        coins_held_bytes,
        peak_bytes,
    };
    (directory, measured, state)
}

/// A write that keeps its coins moves them into the kept coins one table of 256 at a time, each
/// freed once moved: the heap never holds the coins twice.
#[test]
fn derived_a_write_that_keeps_its_coins_never_holds_them_twice() {
    let _exclusive = exclusive_heap();

    let (_directory, measured, state) =
        block_then_write_measured("write-kept-memory", CacheAfterWrite::Kept);

    let allowed_bytes = measured.coins_held_bytes + measured.coins_held_bytes / WRITE_SHARE_DIVISOR;
    eprintln!(
        "coins held after the block {} bytes, peak of the block and the write {} bytes",
        measured.coins_held_bytes, measured.peak_bytes
    );
    assert!(
        measured.peak_bytes < allowed_bytes,
        "the block and the write held {} bytes at their peak, for {} bytes of coins",
        measured.peak_bytes,
        measured.coins_held_bytes
    );
    assert!(state.cache_usage().kept_bytes > 0, "the write kept no coin");
    assert_eq!(state.cache_usage().since_last_write_bytes, 0);
}

/// Headers the block index test indexes: just past a power of two, where a table that doubles holds
/// the most slack.
const INDEXED_HEADERS: u32 = (1 << 18) + 1;
/// The most heap bytes the block index may take per header: its entry (116 bytes), and a table from
/// hash to entry at most half empty (37 bytes per bucket).
const BLOCK_INDEX_BYTES_PER_HEADER: usize = 200;

/// The block index of a chain of headers takes its entries once, in a list sized for them, and a
/// table from hash to place: no entry is held in a table half empty.
#[test]
fn derived_the_block_index_takes_at_most_200_bytes_per_header() {
    let _exclusive = exclusive_heap();
    let profiler = dhat::Profiler::builder().testing().build();
    let mut index = BlockIndex::default();
    index.reserve(usize::try_from(INDEXED_HEADERS).unwrap());
    for height in 0..INDEXED_HEADERS {
        index.add_header(height, header_at(height));
    }
    index.take_dirty_entries();
    let index_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_header = index_bytes / usize::try_from(INDEXED_HEADERS).unwrap();
    eprintln!("block index: {index_bytes} bytes, {per_header} per header");
    assert_eq!(index.len(), usize::try_from(INDEXED_HEADERS).unwrap());
    assert!(
        per_header <= BLOCK_INDEX_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// After a restart, the index already holds the chain's headers read back from its log.
#[test]
fn breaking_making_room_for_headers_already_indexed_does_not_double_the_index() {
    let _exclusive = exclusive_heap();
    let profiler = dhat::Profiler::builder().testing().build();
    let mut index = BlockIndex::default();
    index.reserve(usize::try_from(INDEXED_HEADERS).unwrap());
    for height in 0..INDEXED_HEADERS {
        index.add_header(height, header_at(height));
    }
    index.take_dirty_entries();

    index.reserve_for(usize::try_from(INDEXED_HEADERS + 1).unwrap());
    let index_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_header = index_bytes / usize::try_from(INDEXED_HEADERS).unwrap();
    eprintln!("block index after room for the whole chain: {per_header} bytes per header");
    assert!(
        per_header <= BLOCK_INDEX_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// The share of the log the opening of the storage may hold beyond what it keeps, at most: a tenth
/// above the log's one batch.
const OPENING_BEYOND_BATCH_DIVISOR: usize = 10;

/// Opening the storage reads its block index's log a batch at a time, each entry put straight into
/// the index.
#[test]
fn derived_opening_the_storage_holds_its_log_once_and_no_table_of_entries() {
    let _exclusive = exclusive_heap();
    let directory = TestDirectory::new("storage-opening-memory");
    let storage_directory = directory.path.join("blocks");
    let mut storage = NodeStorage::open(&storage_directory, NetworkMagic::MAINNET).unwrap();
    storage.reserve_headers(usize::try_from(INDEXED_HEADERS).unwrap());
    for height in 0..INDEXED_HEADERS {
        storage.add_header(height, header_at(height));
    }
    storage.flush().unwrap();
    drop(storage);
    let log_bytes = log_file_bytes(&storage_directory);

    let profiler = dhat::Profiler::builder().testing().build();
    let reopened = NodeStorage::open(&storage_directory, NetworkMagic::MAINNET).unwrap();
    let stats = dhat::HeapStats::get();
    drop(profiler);

    let transient_bytes = stats.max_bytes - stats.curr_bytes;
    eprintln!(
        "log of {log_bytes} bytes: the opening kept {} bytes, held {transient_bytes} more",
        stats.curr_bytes
    );
    assert_eq!(
        reopened.index().len(),
        usize::try_from(INDEXED_HEADERS).unwrap()
    );
    assert!(
        transient_bytes < log_bytes + log_bytes / OPENING_BEYOND_BATCH_DIVISOR,
        "{transient_bytes} bytes beyond what it kept, for a log of {log_bytes}"
    );
}

/// The storage reopened keeps its index within the bytes per header of an index built header by
/// header.
#[test]
fn derived_the_reopened_storage_keeps_at_most_200_bytes_per_header() {
    let _exclusive = exclusive_heap();
    let directory = TestDirectory::new("storage-reopened-memory");
    let storage_directory = directory.path.join("blocks");
    let mut storage = NodeStorage::open(&storage_directory, NetworkMagic::MAINNET).unwrap();
    storage.reserve_headers(usize::try_from(INDEXED_HEADERS).unwrap());
    for height in 0..INDEXED_HEADERS {
        storage.add_header(height, header_at(height));
    }
    storage.flush().unwrap();
    drop(storage);

    let profiler = dhat::Profiler::builder().testing().build();
    let reopened = NodeStorage::open(&storage_directory, NetworkMagic::MAINNET).unwrap();
    let kept_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_header = kept_bytes / usize::try_from(INDEXED_HEADERS).unwrap();
    eprintln!("reopened storage: {kept_bytes} bytes kept, {per_header} per header");
    assert_eq!(
        reopened.index().len(),
        usize::try_from(INDEXED_HEADERS).unwrap()
    );
    assert!(
        per_header <= BLOCK_INDEX_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// The bytes of the block index's log in `storage_directory`.
fn log_file_bytes(storage_directory: &Path) -> usize {
    let log_path = storage_directory.join("block-index.log");
    let size_bytes = std::fs::metadata(log_path).unwrap().len();
    usize::try_from(size_bytes).unwrap()
}

/// A header told apart by its height.
fn header_at(height: u32) -> bitcoin2050_primitives::BlockHeader {
    bitcoin2050_primitives::BlockHeader {
        version: 4,
        previous_block_hash: bitcoin2050_primitives::BlockHash::from_hash(
            bitcoin2050_primitives::Hash256::from_bytes([0; 32]),
        ),
        merkle_root: bitcoin2050_primitives::MerkleRoot::from_hash(
            bitcoin2050_primitives::Hash256::from_bytes([1; 32]),
        ),
        time: 1_600_000_000,
        bits: 0x1d00_ffff,
        nonce: height,
    }
}

/// Transactions of the block the waiting-block test decodes: about a recent mainnet block's count.
const TRANSACTIONS_IN_BLOCK: u32 = 2_000;
/// A signature and a public key: the witness of a P2WPKH input.
const SIGNATURE_BYTES: usize = 72;
const PUBLIC_KEY_BYTES: usize = 33;

/// A block of `count` transactions, each spending two P2WPKH coins into two P2WPKH outputs, encoded
/// with its witnesses.
fn encoded_block(count: u32) -> Vec<u8> {
    use bitcoin2050_primitives::{
        Block, OutPoint as BlockOutPoint, SerializedAmount, Transaction, TransactionEncoding,
        TransactionInput, TransactionOutput, Txid, Witness,
    };
    let mut transactions = Vec::new();
    for index in 0..count {
        let seed = u8::try_from(index % 251).unwrap();
        let mut inputs = Vec::new();
        for output_index in 0..2 {
            inputs.push(TransactionInput {
                previous_output: BlockOutPoint {
                    txid: Txid::from_hash(bitcoin2050_primitives::Hash256::from_bytes([seed; 32])),
                    output_index,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: Witness::from_items(vec![
                    vec![seed; SIGNATURE_BYTES],
                    vec![seed; PUBLIC_KEY_BYTES],
                ]),
            });
        }
        let mut script_pubkey = P2WPKH_PREFIX.to_vec();
        script_pubkey.extend_from_slice(&[seed; WITNESS_PROGRAM_BYTES]);
        let outputs = vec![
            TransactionOutput {
                value: SerializedAmount(1_000),
                script_pubkey: script_pubkey.clone().into(),
            },
            TransactionOutput {
                value: SerializedAmount(2_000),
                script_pubkey: script_pubkey.into(),
            },
        ];
        transactions.push(Transaction {
            version: 2,
            inputs,
            outputs,
            lock_time: 0,
        });
    }
    let block = Block {
        header: header_at(0),
        transactions,
    };
    block.encode(TransactionEncoding::WithWitness)
}

/// A block waiting in the download is counted with its decoded form, as the heap really holds it:
/// within a quarter above what the decoding allocates, never below.
#[test]
fn derived_a_waiting_block_counts_its_decoded_form_within_a_quarter() {
    let _exclusive = exclusive_heap();
    let bytes = encoded_block(TRANSACTIONS_IN_BLOCK);
    let profiler = dhat::Profiler::builder().testing().build();
    let decoded = bitcoin2050_primitives::BlockView::decode_exact(&bytes)
        .unwrap()
        .to_identified_block();
    let decoded_heap = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let counted_decoded = bitcoin2050::block_memory::decoded_heap_bytes(&decoded);
    let counted_waiting =
        bitcoin2050::block_memory::waiting_block_bytes(bytes.capacity(), &decoded);
    eprintln!(
        "decoded heap {decoded_heap} bytes, counted {counted_decoded}; bytes {}",
        bytes.len()
    );
    assert!(
        counted_decoded >= decoded_heap,
        "{counted_decoded} < {decoded_heap}"
    );
    assert!(
        counted_decoded <= decoded_heap + decoded_heap / 4,
        "{counted_decoded} above {decoded_heap} by more than a quarter"
    );
    assert!(counted_waiting >= bytes.len() + decoded_heap);
}

/// The batch limits the node's binary starts from: 128 MiB, 50,000 blocks
/// (`src/bin/bitcoin2050d.rs`).
const BINARY_BATCH_TARGET_BYTES: usize = 128 * 1024 * 1024;
const BINARY_BATCH_MAX_BLOCKS: usize = 50_000;
/// The machine of the large default: 4 GiB of memory or more.
const LARGE_MACHINE_RAM_BYTES: u64 = 36 * 1024 * 1024 * 1024;
/// Batches of waiting blocks the budget may hold, at most: two. The node keeps none in memory: it
/// writes every block it receives.
const MOST_WAITING_BATCHES: usize = 2;

/// The memory budget of the blocks waiting in the download holds one batch of the validation at the
/// default bound, counted as the download counts a waiting block (its bytes and its decoded form),
/// and not more than two.
#[test]
fn derived_the_waiting_budget_holds_one_batch_at_the_default_bound() {
    let _exclusive = exclusive_heap();
    let mut bytes = encoded_block(TRANSACTIONS_IN_BLOCK);
    // A received block's bytes come in a buffer of their own length.
    bytes.shrink_to_fit();
    let decoded = bitcoin2050_primitives::BlockView::decode_exact(&bytes)
        .unwrap()
        .to_identified_block();
    let counted_waiting =
        bitcoin2050::block_memory::waiting_block_bytes(bytes.capacity(), &decoded);
    let default_dbcache = DbCache::by_ram(Some(LARGE_MACHINE_RAM_BYTES));
    let binary_limits = BatchLimits {
        target_bytes: BINARY_BATCH_TARGET_BYTES,
        max_blocks: BINARY_BATCH_MAX_BLOCKS,
    };
    let batch_limits =
        CoinsCacheBudget::of_dbcache(default_dbcache).batch_limits_within(binary_limits);

    let batch_waiting_bytes = batch_limits.target_bytes * counted_waiting / bytes.len();
    let budget_bytes = bitcoin2050::block_spill::SPILL_MEMORY_BUDGET_BYTES;
    eprintln!(
        "one batch of {} block bytes waits as {batch_waiting_bytes} bytes; budget {budget_bytes}",
        batch_limits.target_bytes
    );
    assert!(
        budget_bytes >= batch_waiting_bytes,
        "{budget_bytes} < {batch_waiting_bytes}"
    );
    assert!(
        budget_bytes <= MOST_WAITING_BATCHES * batch_waiting_bytes,
        "{budget_bytes} holds more than {MOST_WAITING_BATCHES} batches of {batch_waiting_bytes}"
    );
}

/// Blocks of the active chain the published-chain test publishes.
const PUBLISHED_BLOCKS: u32 = 60_000;
/// What the published chain may hold per active block beside the headers and the index of heights
/// it shares.
const PUBLISHED_BYTES_PER_BLOCK: usize = 56;

/// The headers of an active chain of `block_count` blocks, in chunks the header chain and the
/// served chain share.
fn shared_headers(block_count: u32) -> ChunkedHeaders {
    let mut headers = ChunkedHeaders::new();
    for height in 0..block_count {
        headers.push(header_at(height));
    }
    headers
}

/// Publishes the active chain of `headers` on `chain`, every block stored, as the sync and the
/// follower publish it: the headers and their index `heights` shared, a record per block.
fn publish_active_chain(
    chain: &PublishedChain,
    headers: &ChunkedHeaders,
    heights: &SharedBlockHeights,
) {
    let mut records = Vec::with_capacity(headers.len());
    let mut chain_work = ChainWork::from_u128(0);
    for index in 0..headers.len() {
        let header = headers.get(index).unwrap();
        let height = u32::try_from(index).unwrap();
        chain_work = chain_work.saturating_add(ChainWork::of_bits(header.bits));
        records.push(ActiveRecord {
            chain_work,
            transaction_count: 1,
            block_position: Some(BlockPosition {
                file_number: 0,
                data_offset_bytes: height,
            }),
            undo_position: Some(UndoPosition {
                file_number: 0,
                data_offset_bytes: u64::from(height),
            }),
        });
    }
    let active = ActivePublication {
        headers: headers.clone(),
        heights: heights.clone(),
        records,
        folded: FoldedBlocks::default(),
    };
    chain.publish_active(active, Vec::new());
}

/// The published chain holds no header of its own.
#[test]
fn derived_the_published_chain_shares_the_headers_of_the_chain_it_publishes() {
    let _exclusive = exclusive_heap();
    let headers = shared_headers(PUBLISHED_BLOCKS);
    let heights = SharedBlockHeights::recording(&headers);
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let profiler = dhat::Profiler::builder().testing().build();

    publish_active_chain(&chain, &headers, &heights);
    let published_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_block = published_bytes / usize::try_from(PUBLISHED_BLOCKS).unwrap();
    eprintln!("published chain: {published_bytes} bytes, {per_block} per block");
    let tip = chain.tip().unwrap();
    assert_eq!(tip.height, PUBLISHED_BLOCKS - 1);
    assert_eq!(tip.header, header_at(PUBLISHED_BLOCKS - 1));
    assert!(
        per_block <= PUBLISHED_BYTES_PER_BLOCK,
        "{per_block} bytes per block"
    );
}

/// Headers after the genesis block in the header chain tests: with the genesis block, a power of
/// two, so that the lists grown by doubling are full.
const CHAINED_HEADERS: usize = (1 << 16) - 1;
/// What the header chain may take per header: the header in its chunk (80 bytes), its hash (32) and
/// its slot in the compact hash index (16 here).
const HEADER_CHAIN_BYTES_PER_HEADER: usize = 136;
/// What the follower's active chain may take per block, alone: its hash, header and chain work (144
/// bytes) and its slot in the hash index (16).
const ACTIVE_CHAIN_BYTES_PER_BLOCK: usize = 176;

/// The header chain indexes its hashes in the compact exact index the node's other chains use
/// (`p2p`, `block_hash_index.rs`), not in a `HashMap`.
#[test]
fn derived_the_header_chain_takes_at_most_136_bytes_per_header() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let profiler = dhat::Profiler::builder().testing().build();

    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(&headers).unwrap();
    let chain_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let header_count = CHAINED_HEADERS + 1;
    let per_header = chain_bytes / header_count;
    eprintln!("header chain: {chain_bytes} bytes, {per_header} per header");
    let tip_hash = headers.last().unwrap().block_hash();
    assert_eq!(
        header_chain.height_of(&tip_hash),
        Some(u32::try_from(CHAINED_HEADERS).unwrap())
    );
    assert!(
        per_header <= HEADER_CHAIN_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// What the header chain may take per header without a list of hashes beside its headers.
const HEADER_CHAIN_WITHOUT_HASHES_BYTES_PER_HEADER: usize = 100;

/// The header chain keeps no list of hashes beside its headers.
#[test]
fn derived_the_header_chain_keeps_no_list_of_hashes_beside_its_headers() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let profiler = dhat::Profiler::builder().testing().build();

    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(&headers).unwrap();
    let chain_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let header_count = CHAINED_HEADERS + 1;
    let per_header = chain_bytes / header_count;
    eprintln!("header chain without hashes: {chain_bytes} bytes, {per_header} per header");
    let tip_hash = headers.last().unwrap().block_hash();
    let tip_height = u32::try_from(CHAINED_HEADERS).unwrap();
    assert_eq!(header_chain.height_of(&tip_hash), Some(tip_height));
    assert_eq!(header_chain.hash_at(tip_height), Some(tip_hash));
    assert!(
        per_header <= HEADER_CHAIN_WITHOUT_HASHES_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// The follower's active chain is built from the sync's header chain, which it then no longer
/// needs.
#[test]
fn derived_the_active_chain_built_from_the_header_chain_leaves_it_behind() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let profiler = dhat::Profiler::builder().testing().build();

    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(&headers).unwrap();
    let tip_height = header_chain.tip_height();
    let active = ActiveChain::from_header_chain(header_chain, tip_height);
    let retained_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_block = retained_bytes / (CHAINED_HEADERS + 1);
    eprintln!("active chain built: {retained_bytes} bytes retained, {per_block} per block");
    assert_eq!(active.tip_height(), tip_height);
    assert!(
        per_block <= ACTIVE_CHAIN_BYTES_PER_BLOCK,
        "{per_block} bytes per block"
    );
}

/// What the follower's active chain may take per block of its own when it shares the header chunks
/// the served chain holds.
const SHARED_ACTIVE_CHAIN_BYTES_PER_BLOCK: usize = 72;

/// The follower's active chain shares the header chunks of the chain it is built from, which the
/// served chain holds too, instead of a copy of each header.
#[test]
fn derived_the_active_chain_shares_the_header_chunks_the_served_chain_holds() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(&headers).unwrap();
    let served_headers = header_chain.headers().clone();
    let tip_height = header_chain.tip_height();
    let profiler = dhat::Profiler::builder().testing().build();

    let active = ActiveChain::from_header_chain(header_chain, tip_height);
    let active_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_block = active_bytes / (CHAINED_HEADERS + 1);
    eprintln!(
        "active chain beside the served headers: {active_bytes} bytes, {per_block} per block"
    );
    assert_eq!(active.tip_height(), tip_height);
    assert_eq!(served_headers.len(), CHAINED_HEADERS + 1);
    assert!(
        per_block <= SHARED_ACTIVE_CHAIN_BYTES_PER_BLOCK,
        "{per_block} bytes per block"
    );
}

/// Coins the kept set holds before the measured growth: just under what a table of 2^20 buckets
/// holds at its load of seven eighths (917,504).
const KEPT_COINS_BEFORE_GROWTH: u32 = 900_000;
/// Coins a write moves into the kept set: enough to carry it past its room.
const COINS_MOVED_IN: u32 = 100_000;
/// The most the growth of the kept set may hold above the set it ends with: an eighth of it.
const GROWTH_TRANSIENT_DIVISOR: usize = 8;

/// A block of one transaction creating `count` coins with empty scripts, which take no heap of
/// their own: only the tables are measured.
fn block_creating_bare_coins(seed: u32, count: u32) -> BlockChanges {
    let mut changes = block_creating(seed, count, 1);
    for transaction in &mut changes.transactions {
        for creation in &mut transaction.created {
            creation.coin.script_pubkey = Vec::new().into();
        }
    }
    changes
}

/// The coins a write keeps move into the kept set without the set holding its old and new tables at
/// once: in shards, it grows a 256th at a time.
#[test]
fn derived_kept_coins_grow_without_their_old_and_new_tables_at_once() {
    let _exclusive = exclusive_heap();
    let kept_changes = block_creating_bare_coins(1, KEPT_COINS_BEFORE_GROWTH);
    let moved_changes = block_creating_bare_coins(2, COINS_MOVED_IN);
    let moved_count = usize::try_from(COINS_MOVED_IN).unwrap();
    let profiler = dhat::Profiler::builder().testing().build();

    let mut kept = PreparedSet::new().empty_with_same_salt_in_shards();
    kept.apply_block(&kept_changes).unwrap();
    let mut written = PreparedSet::with_capacity(moved_count);
    written.apply_block(&moved_changes).unwrap();
    written.move_all_into(&mut kept);
    let after_growth = dhat::HeapStats::get();
    drop(profiler);

    let transient_bytes = after_growth.max_bytes - after_growth.curr_bytes;
    eprintln!(
        "kept set after growth {} bytes, at most {} bytes during it, {transient_bytes} above",
        after_growth.curr_bytes, after_growth.max_bytes
    );
    let all_coins = usize::try_from(KEPT_COINS_BEFORE_GROWTH + COINS_MOVED_IN).unwrap();
    assert_eq!(kept.coin_count(), all_coins);
    assert!(
        transient_bytes <= after_growth.curr_bytes / GROWTH_TRANSIENT_DIVISOR,
        "the growth held {transient_bytes} bytes above the {} it ends with",
        after_growth.curr_bytes
    );
}

/// Coins the churned set holds, some 260 in each of its 256 tables, whose 512 buckets have room for
/// 448.
const CHURNED_SET_COINS: u32 = 66_560;
/// Coins each churning block spends and creates.
const CHURN_BLOCK_COINS: u32 = 4_096;
/// Churning blocks: each coin of the set is replaced some six times.
const CHURN_BLOCKS: u32 = 100;
/// What the heap may rise above the filled set, at most, as a share of it: a quarter. The doubled
/// tables took it 1.6 times higher.
const CHURN_RISE_DIVISOR: usize = 4;

/// Coins spent and created in turn, their count unchanged, leave the cache's tables at their size,
/// as the sync does block after block.
#[test]
fn breaking_coins_spent_and_created_in_turn_do_not_double_the_cache_tables() {
    let _exclusive = exclusive_heap();
    // Sized before the measure: its growth would count with the set's tables.
    let most_outpoints = usize::try_from(CHURNED_SET_COINS + CHURN_BLOCK_COINS).unwrap();
    let mut outpoints = std::collections::VecDeque::with_capacity(most_outpoints);
    let mut set = PreparedSet::new().empty_with_same_salt_in_shards();
    let filling = block_creating_bare_coins(1, CHURNED_SET_COINS);
    let profiler = dhat::Profiler::builder().testing().build();
    set.apply_block(&filling).unwrap();
    let filled_bytes = dhat::HeapStats::get().curr_bytes;
    for creation in &filling.transactions[0].created {
        outpoints.push_back(creation.outpoint);
    }

    let mut largest_bytes = filled_bytes;
    for block_number in 0..CHURN_BLOCKS {
        let mut changes = block_creating_bare_coins(2 + block_number, CHURN_BLOCK_COINS);
        for creation in &changes.transactions[0].created {
            outpoints.push_back(creation.outpoint);
        }
        let spent = outpoints.drain(..usize::try_from(CHURN_BLOCK_COINS).unwrap());
        changes.transactions[0].spent = spent.collect();
        set.apply_block(&changes).unwrap();
        drop(changes);
        largest_bytes = largest_bytes.max(dhat::HeapStats::get().curr_bytes);
    }
    drop(profiler);

    eprintln!("filled set {filled_bytes} bytes, at most {largest_bytes} between two blocks");
    assert_eq!(
        set.coin_count(),
        usize::try_from(CHURNED_SET_COINS).unwrap()
    );
    assert!(
        largest_bytes <= filled_bytes + filled_bytes / CHURN_RISE_DIVISOR,
        "the same count of coins took {largest_bytes} bytes, from {filled_bytes}"
    );
}

/// What a download's bookkeeping may take per block, at most, once its hashes are read in the
/// header chain: the state of each block (16 bytes here) and a little room.
const SCHEDULER_BYTES_PER_BLOCK: usize = 24;
/// The download's window and blocks per peer, those of the sync (the `validation` crate's defaults
/// are alike): they size nothing per block.
const DOWNLOAD_WINDOW_BLOCKS: usize = 1024;
const BLOCKS_PER_PEER: usize = 16;

/// A download along the header chain holds no copy of its hashes nor a table of their positions: it
/// reads both in the header chain, which holds them already.
#[test]
fn derived_a_download_along_the_header_chain_holds_no_copy_of_its_hashes() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(&headers).unwrap();
    let first_height = 1;

    let profiler = dhat::Profiler::builder().testing().build();
    let scheduler = BlockScheduler::along_header_chain(
        &header_chain,
        first_height,
        CHAINED_HEADERS,
        DOWNLOAD_WINDOW_BLOCKS,
        BLOCKS_PER_PEER,
    );
    let scheduler_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    let per_block = scheduler_bytes / CHAINED_HEADERS;
    eprintln!(
        "download of {CHAINED_HEADERS} blocks: {scheduler_bytes} bytes at most, {per_block} per block"
    );
    let last_hash = headers.last().unwrap().block_hash();
    assert_eq!(scheduler.position_of(&last_hash), Some(CHAINED_HEADERS - 1));
    assert_eq!(scheduler.hash_at(CHAINED_HEADERS - 1), Some(last_hash));
    assert!(
        per_block <= SCHEDULER_BYTES_PER_BLOCK,
        "{per_block} bytes per block"
    );
}

/// The share of a per-block list a new block may add to it, at most: an eighth.
const NEW_BLOCK_GROWTH_DIVISOR: usize = 8;

/// The follower's active chain takes a new block without doubling its lists: it grows by a chunk at
/// most.
#[test]
fn derived_the_active_chain_takes_a_new_block_without_doubling_its_lists() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS + 1);
    let (chained, next) = headers.split_at(CHAINED_HEADERS);
    let profiler = dhat::Profiler::builder().testing().build();
    let mut header_chain = HeaderChain::new(Network::Regtest);
    header_chain.append(chained).unwrap();
    let tip_height = header_chain.tip_height();
    let mut active = ActiveChain::from_header_chain(header_chain, tip_height);
    let built_bytes = dhat::HeapStats::get().curr_bytes;

    active.push(next[0]);
    let grown_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let growth_bytes = grown_bytes - built_bytes;
    eprintln!("active chain: {built_bytes} bytes built, {growth_bytes} more for one new block");
    assert_eq!(active.tip_height(), tip_height + 1);
    assert!(
        growth_bytes <= built_bytes / NEW_BLOCK_GROWTH_DIVISOR,
        "{growth_bytes} bytes more for one block, on {built_bytes}"
    );
}

/// Blocks of the published chain that takes a new block.
const GROWN_PUBLISHED_BLOCKS: u32 = 200_000;

/// The published chain takes a new block without doubling its records: it grows by a step at most.
#[test]
fn derived_the_published_chain_takes_a_new_block_without_doubling_its_records() {
    let _exclusive = exclusive_heap();
    let headers = shared_headers(GROWN_PUBLISHED_BLOCKS);
    let heights = SharedBlockHeights::recording(&headers);
    let chain = PublishedChain::new(ChainName::Regtest, None);
    let profiler = dhat::Profiler::builder().testing().build();
    publish_active_chain(&chain, &headers, &heights);
    let published_bytes = dhat::HeapStats::get().curr_bytes;
    let tip = chain.tip().unwrap();
    let next_header = header_at(GROWN_PUBLISHED_BLOCKS);

    chain.push_active(ChainEntry {
        block_hash: next_header.block_hash(),
        header: next_header,
        height: GROWN_PUBLISHED_BLOCKS,
        chain_work: tip
            .chain_work
            .saturating_add(ChainWork::of_bits(next_header.bits)),
        transaction_count: 1,
        block_position: None,
        undo_position: None,
        place: ChainPlace::Active,
    });
    let grown_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let growth_bytes = grown_bytes - published_bytes;
    eprintln!("published chain: {published_bytes} bytes, {growth_bytes} more for one new block");
    assert_eq!(chain.tip().unwrap().height, GROWN_PUBLISHED_BLOCKS);
    assert!(
        growth_bytes <= published_bytes / NEW_BLOCK_GROWTH_DIVISOR,
        "{growth_bytes} bytes more for one block, on {published_bytes}"
    );
}

/// What a header chain synced on its own may keep per header once it took the chunks the active
/// chain holds the same: its slot in the compact hash index (16 bytes here) and a little room.
const SHARING_HEADER_CHAIN_BYTES_PER_HEADER: usize = 24;

/// The background chainstate's header chain, synced from its peers, takes the chunks of headers the
/// active chain holds the same.
#[test]
fn derived_a_header_chain_sharing_the_active_chunks_keeps_no_copy_of_its_headers() {
    let _exclusive = exclusive_heap();
    let headers = support::mined_regtest_headers(CHAINED_HEADERS);
    let mut active_chain = HeaderChain::new(Network::Regtest);
    active_chain.append(&headers).unwrap();
    let active_headers = active_chain.headers().clone();
    let profiler = dhat::Profiler::builder().testing().build();

    let mut background_chain = HeaderChain::new(Network::Regtest);
    background_chain.append(&headers).unwrap();
    let taken_count = background_chain.share_header_chunks_of(&active_headers);
    let kept_bytes = dhat::HeapStats::get().curr_bytes;
    drop(profiler);

    let per_header = kept_bytes / (CHAINED_HEADERS + 1);
    eprintln!(
        "header chain sharing {taken_count} chunks: {kept_bytes} bytes, {per_header} per header"
    );
    assert_eq!(background_chain.headers(), &active_headers);
    assert!(
        per_header <= SHARING_HEADER_CHAIN_BYTES_PER_HEADER,
        "{per_header} bytes per header"
    );
}

/// The most heap that knowing a wallet file's format may take, whatever the file's size.
const FORMAT_LOOK_BYTES: usize = 64 * 1024;

/// A file's format is in its first bytes.
#[test]
fn breaking_a_large_file_that_is_no_wallet_is_refused_without_being_read_whole() {
    const FILE_BYTES: usize = 16 << 20;
    let _exclusive = exclusive_heap();
    let directory = TestDirectory::new("wallet-format");
    std::fs::write(directory.path.join("wallet.dat"), vec![0_u8; FILE_BYTES]).unwrap();

    let profiler = dhat::Profiler::builder().testing().build();
    let refusal = open_database(&directory.path, ChainName::Regtest).map(drop);
    let peak_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);

    let expected = format!(
        "Failed to load database path '{}'. Data is not in recognized format.",
        directory.path.display()
    );
    assert_eq!(refusal, Err(expected));
    assert!(peak_bytes < FORMAT_LOOK_BYTES, "{peak_bytes} bytes");
}

/// Tens of thousands of blocks wait on the disk during a first sync: the memory that masks one
/// serves the next.
#[test]
fn derived_a_second_block_spilled_takes_no_new_buffer() {
    const BLOCK_BYTES: usize = 1 << 20;
    let _exclusive = exclusive_heap();
    let directory = TestDirectory::new("spill-buffer");
    let mut spill = BlockSpill::in_directory(&directory.path).unwrap();
    let block_bytes = vec![7; BLOCK_BYTES];
    spill.write(&block_bytes).unwrap();

    let profiler = dhat::Profiler::builder().testing().build();
    spill.write(&block_bytes).unwrap();
    let taken_bytes = dhat::HeapStats::get().total_bytes;
    drop(profiler);

    assert!(
        taken_bytes < u64::try_from(BLOCK_BYTES / 10).unwrap(),
        "{taken_bytes} bytes taken"
    );
}
