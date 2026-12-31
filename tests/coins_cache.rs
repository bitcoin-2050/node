//! The coins cache of the state on disk, bounded in bytes: written whenever it nears its bound, not
//! only at the checkpoints.

mod support;

use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::script::Builder;
use bitcoin::{Amount, OutPoint, TxOut, opcodes};
use bitcoin2050::chain::ChainName;
use bitcoin2050::chainstate_share::ChainstateRole;
use bitcoin2050::coins_cache::{CacheReport, CoinsCacheBudget, DbCache};
use bitcoin2050::follow::{FollowOptions, FollowUntil, Following, sync_and_follow_with_state};
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::sync::{
    Listening, PeerSource, Persistence, SyncOptions, SyncRequest, SyncTarget, SyncedChain,
    sync_with_state, sync_with_state_listening,
};
use bitcoin2050::validation_waits::{WaitedFor, waited};
use bitcoin2050_utxo_store::test_support::MERGE_SPAN_BYTES;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    COINBASE_MATURITY_BLOCKS, CoinbaseClaim, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS,
    TestDirectory, coins_on_disk, expected_coins, regtest_request, serve, serve_switching, spend,
    synced_coins, test_options,
};

/// Far more blocks than the test chains hold: the only writes before the tip are those the bound
/// calls for.
const NO_CHECKPOINT_BEFORE_THE_TIP: usize = 100_000;
/// A bound the in-process syncs pass every few blocks of [`OUTPUTS_PER_SPLIT`] coins.
const SMALL_BOUND_BYTES: u64 = 256 * 1024;
/// Coins each splitting transaction creates.
const OUTPUTS_PER_SPLIT: u64 = 200;
/// Blocks of splitting transactions in the in-process chain.
const SPLIT_BLOCKS: u32 = 30;
/// Outputs of the split two blocks back that each block spends, so that coins written into the
/// engine are spent after a write.
const SPENT_PER_BLOCK: u32 = 20;
/// The bytes of the push each output's script drops: the script is as long as a common output's (35
/// bytes), so that a block of outputs weighs as a real one.
const SCRIPT_PADDING_BYTES: usize = 32;
/// The most bytes the engine may write per block of the fixed chain under the small bound: runs,
/// merges of runs and compactions.
const WRITTEN_BYTES_PER_BLOCK_BOUND: u64 = 10_000;
/// The most bytes the merges may read per block of the fixed chain: measured 6,744.
const MERGE_READ_BYTES_PER_BLOCK_BOUND: u64 = 8_000;
/// The most bytes the lookups of the coins blocks spend may read per block of the fixed chain:
/// measured 6,087 to 6,100, as the merges move the coins between runs and segments.
const LOOKUP_READ_BYTES_PER_BLOCK_BOUND: u64 = 8_000;
/// The most bytes the engine writes for each byte of its runs: the run itself, and the rounds'
/// target of ten (`utxo-store`, `runs_maintenance.rs`, `ROUND_WRITE_AMPLIFICATION_TARGET`).
const WRITE_AMPLIFICATION_BOUND: u64 = 11;

/// An output of `amount_sats` anyone can spend, as long as a common one: a push of 32 bytes
/// dropped, then `OP_TRUE`.
fn padded_anyone_can_spend(amount_sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(amount_sats),
        script_pubkey: Builder::new()
            .push_slice([0x51_u8; SCRIPT_PADDING_BYTES])
            .push_opcode(opcodes::all::OP_DROP)
            .push_opcode(opcodes::OP_TRUE)
            .into_script(),
    }
}

/// A chain of empty blocks until the first coinbase matures, then `split_blocks` blocks each
/// splitting the next mature coinbase into `outputs_per_split` coins and spending the first coins
/// of the split two blocks back.
fn chain_of_many_coins(split_blocks: u32, outputs_per_split: u64) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(COINBASE_MATURITY_BLOCKS);
    let each_sats = (SUBSIDY_SATS - FEE_SATS) / outputs_per_split;
    let mut split_txids = Vec::new();
    for coinbase_height in 1..=split_blocks {
        let mut outputs = Vec::new();
        for _ in 0..outputs_per_split {
            outputs.push(padded_anyone_can_spend(each_sats));
        }
        let split = spend(&[chain.coinbase_outpoint(coinbase_height)], outputs);
        split_txids.push(split.compute_txid());
        let mut transactions = vec![split];
        if let Some(two_back) = split_txids.len().checked_sub(3) {
            let gathered: Vec<OutPoint> = (0..SPENT_PER_BLOCK)
                .map(|vout| OutPoint {
                    txid: split_txids[two_back],
                    vout,
                })
                .collect();
            let gathered_sats = each_sats * u64::from(SPENT_PER_BLOCK) - FEE_SATS;
            transactions.push(spend(
                &gathered,
                vec![padded_anyone_can_spend(gathered_sats)],
            ));
        }
        chain.mine(transactions, CoinbaseClaim::Subsidy);
    }
    chain
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(NO_CHECKPOINT_BEFORE_THE_TIP).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn options_bound_to(bound: CoinsCacheBudget) -> SyncOptions {
    let mut options = test_options(2);
    options.coins_cache = bound;
    options
}

/// Syncs `chain` to its tip, the state on disk in `directory`, its cache bound to `bound`.
fn sync_on_disk(
    chain: &RegtestChain,
    directory: &TestDirectory,
    bound: CoinsCacheBudget,
) -> SyncedChain<PagedUtxoState> {
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, chain.tip());
    let persistence = persistence_in(directory);
    let synced = sync_with_state::<PagedUtxoState>(
        &request,
        Some(&persistence),
        &verifier,
        options_bound_to(bound),
    );
    peer.join();
    synced.unwrap()
}

/// The state written in `directory`, read back as the node reads it at start.
fn state_read_back(directory: &TestDirectory) -> PagedUtxoState {
    PagedUtxoState::open(&persistence_in(directory).chainstate_directory())
        .unwrap()
        .unwrap()
}

/// A sync whose cache passes its small bound every few blocks writes the state each time, not only
/// at the tip, each write one run the engine names, and the engine holds the tip's set.
#[test]
fn passing_a_small_bound_writes_the_state_whenever_the_cache_nears_it() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("cache-small-bound");

    let synced = sync_on_disk(
        &chain,
        &directory,
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    );

    assert!(
        synced.cache.writes_on_bound >= 3,
        "writes on the bound: {}",
        synced.cache.writes_on_bound
    );
    assert_eq!(synced.checkpoint_count, 1);
    let flushes_installed = synced.set.engine_report().statistics.flushes_installed;
    let writes = synced.cache.writes_on_bound + 1;
    assert_eq!(flushes_installed, writes);
    drop(synced);
    assert_eq!(
        coins_on_disk(&state_read_back(&directory)),
        expected_coins(&chain.blocks)
    );
}

/// The engine's bytes per block of the fixed chain.
#[derive(Debug)]
struct BytesPerBlock {
    runs_written: u64,
    merges_written: u64,
    compactions_written: u64,
    lookups_read: u64,
    merges_read: u64,
    largest_merge_read_bytes: u64,
}

/// The bytes the state's engine wrote and read for `synced`, per block of `chain`.
fn bytes_per_block(synced: &SyncedChain<PagedUtxoState>, chain: &RegtestChain) -> BytesPerBlock {
    let report = synced.set.engine_report();
    let blocks = u64::from(chain.tip().height);
    let statistics = report.statistics;
    BytesPerBlock {
        runs_written: statistics.run_written_bytes / blocks,
        merges_written: statistics.run_merge_written_bytes / blocks,
        compactions_written: statistics.compaction_written_bytes / blocks,
        lookups_read: report.read.lookup_bytes / blocks,
        merges_read: report.read.maintenance_bytes / blocks,
        largest_merge_read_bytes: report.read.largest_maintenance_read_bytes,
    }
}

/// The bytes the engine writes and reads per block on the fixed chain under the small bound: what a
/// write as a run costs, and what its merges cost after it.
#[test]
fn derived_the_engine_writes_and_reads_a_bounded_number_of_bytes_per_block() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("cache-bytes-per-block");

    let synced = sync_on_disk(
        &chain,
        &directory,
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    );
    let per_block = bytes_per_block(&synced, &chain);

    eprintln!("engine bytes per block: {per_block:?}");
    let written = per_block.runs_written + per_block.merges_written + per_block.compactions_written;
    assert!(written <= WRITTEN_BYTES_PER_BLOCK_BOUND, "{per_block:?}");
    assert!(
        written <= per_block.runs_written * WRITE_AMPLIFICATION_BOUND,
        "{per_block:?}"
    );
    assert!(
        per_block.merges_read <= MERGE_READ_BYTES_PER_BLOCK_BOUND,
        "{per_block:?}"
    );
    assert!(
        per_block.lookups_read <= LOOKUP_READ_BYTES_PER_BLOCK_BOUND,
        "{per_block:?}"
    );
    assert!(
        per_block.largest_merge_read_bytes <= MERGE_SPAN_BYTES,
        "{per_block:?}"
    );
}

/// The bound changes when the state is written, never which coins it holds.
#[test]
fn neutral_the_bound_changes_no_coin() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let default_directory = TestDirectory::new("cache-default-bound");
    let small_directory = TestDirectory::new("cache-small-bound-again");

    let with_default = sync_on_disk(&chain, &default_directory, CoinsCacheBudget::default());
    let with_small = sync_on_disk(
        &chain,
        &small_directory,
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    );
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let in_memory = sync_with_state::<PreparedSet>(
        &regtest_request(peer_address, chain.tip()),
        None,
        &verifier,
        options_bound_to(CoinsCacheBudget::of_bytes(1)),
    )
    .unwrap();
    peer.join();

    assert_eq!(with_default.cache.writes_on_bound, 0);
    assert!(with_small.cache.writes_on_bound > 0);
    assert_eq!(in_memory.cache.writes_on_bound, 0);
    drop((with_default, with_small));
    let expected = expected_coins(&chain.blocks);
    assert_eq!(
        coins_on_disk(&state_read_back(&default_directory)),
        expected
    );
    assert_eq!(coins_on_disk(&state_read_back(&small_directory)), expected);
    assert_eq!(synced_coins(&in_memory), expected);
}

/// How long the follow test waits for the tip it expects: far more than a loaded machine needs.
const FOLLOW_WITHIN: Duration = Duration::from_secs(120);
/// The state is written on its bound only, never on an interval, while following.
const NO_PERIODIC_STATE_WRITE: Duration = Duration::from_secs(3_600);
/// Splits the peer serves before the node follows: too few coins to near the bound.
const SPLITS_BEFORE_FOLLOWING: usize = 1;

/// While following the tip, the cache is checked after the blocks connected.
#[test]
fn passing_while_following_the_tip_the_bound_writes_the_state() {
    let whole = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let mature_part = usize::try_from(COINBASE_MATURITY_BLOCKS).unwrap() + 1;
    let first_part = whole.first_blocks(mature_part + SPLITS_BEFORE_FOLLOWING);
    let directory = TestDirectory::new("cache-follow");
    let (peer_address, peer) = serve_switching(&first_part, &whole);
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer_address.into()]),
        target: SyncTarget::BestChain,
    };
    let following = Following {
        follow: FollowOptions {
            until: FollowUntil::TipReached {
                tip: whole.tip(),
                refused_at_least: 0,
                within: FOLLOW_WITHIN,
            },
            state_write_interval: NO_PERIODIC_STATE_WRITE,
        },
        mempool: None,
        binds: Vec::new(),
        interfaces: None,
    };
    let verifier = ScriptVerifier::new();

    let followed = sync_and_follow_with_state::<PagedUtxoState>(
        &request,
        &persistence_in(&directory),
        &verifier,
        options_bound_to(CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES)),
        following,
    )
    .unwrap();
    peer.join();

    assert_eq!(followed.initial_tip, first_part.tip());
    assert_eq!(followed.tip, whole.tip());
    assert!(
        followed.cache.writes_on_bound >= 2,
        "writes on the bound: {}",
        followed.cache.writes_on_bound
    );
    drop(followed);
    assert_eq!(
        coins_on_disk(&state_read_back(&directory)),
        expected_coins(&whole.blocks)
    );
}

/// The bound holds: the cache is checked after each batch, and written once the largest growth of
/// one batch would carry it past its bound, so that it never passes the bound by more than one
/// batch's growth, at the end included.
#[test]
fn derived_the_cache_never_passes_its_bound_by_more_than_one_batch() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("cache-bound-holds");

    let synced = sync_on_disk(
        &chain,
        &directory,
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    );

    let cache = synced.cache;
    assert_eq!(cache.bound_bytes, SMALL_BOUND_BYTES);
    assert!(cache.largest_batch_growth_bytes > 0);
    assert!(
        cache.peak_usage_bytes <= cache.bound_bytes + cache.largest_batch_growth_bytes,
        "{cache:?}"
    );
    let usage_at_the_end = synced.set.cache_usage();
    assert!(
        usage_at_the_end.total_bytes() <= cache.bound_bytes + cache.largest_batch_growth_bytes,
        "{usage_at_the_end:?}"
    );
}

/// The environment variables that make this test's own binary, started again by the test, the node
/// to kill: the peer's address, and the data directory.
const CHILD_PEER_VARIABLE: &str = "NODE_CACHE_KILL_CHILD_PEER";
const CHILD_DIRECTORY_VARIABLE: &str = "NODE_CACHE_KILL_CHILD_DIRECTORY";
/// The test the child runs, by its exact name.
const KILL_TEST_NAME: &str =
    "inverse_a_write_on_the_bound_survives_a_kill_and_the_next_start_resumes_from_it";
/// Splits of the chain the child syncs: 40,000 coins, below regtest's first halving.
const KILL_CHAIN_SPLITS: u32 = 40;
const KILL_CHAIN_OUTPUTS_PER_SPLIT: u64 = 1_000;

/// A process of this test binary syncs a chain of 40,000 coins from a peer that withholds the last
/// blocks, its cache bound by the smallest `-dbcache` (4 MiB, 1.75 MiB of coins).
#[test]
fn inverse_a_write_on_the_bound_survives_a_kill_and_the_next_start_resumes_from_it() {
    if let (Ok(peer), Ok(directory)) = (
        std::env::var(CHILD_PEER_VARIABLE),
        std::env::var(CHILD_DIRECTORY_VARIABLE),
    ) {
        sync_until_killed(&peer, Path::new(&directory));
        return;
    }
    let chain = chain_of_many_coins(KILL_CHAIN_SPLITS, KILL_CHAIN_OUTPUTS_PER_SPLIT);
    let withheld_from = chain.tip_height() - 2;
    let directory = TestDirectory::new("cache-kill");
    let (peer_address, _withholding_peer) = serve(&chain, PeerBehaviour::StopsAt(withheld_from));

    let mut child = start_child(peer_address, &directory);
    wait_until_storage_settles(&directory.path.join("blocks").join("tip.log"));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the child stopped by itself"
    );
    child.kill().unwrap();
    child.wait().unwrap();

    let written = state_read_back(&directory);
    let written_tip = written.written_tip();
    assert!(
        written_tip.height > 0,
        "no write on the bound before the kill"
    );
    assert!(written_tip.height < withheld_from);
    assert_eq!(written_tip, chain.tip_at(written_tip.height));
    let written_blocks = &chain.blocks[..=usize::try_from(written_tip.height).unwrap()];
    assert_eq!(coins_on_disk(&written), expected_coins(written_blocks));
    drop(written);

    let resumed = sync_on_disk(&chain, &directory, CoinsCacheBudget::default());
    assert_eq!(resumed.resumed_from, Some(written_tip));
    drop(resumed);
    assert_eq!(
        coins_on_disk(&state_read_back(&directory)),
        expected_coins(&chain.blocks)
    );
}

/// This test binary, started again to run the kill test as the child: the node to kill.
fn start_child(peer_address: std::net::SocketAddr, directory: &TestDirectory) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .arg(KILL_TEST_NAME)
        .arg("--exact")
        .arg("--test-threads")
        .arg("1")
        .env(CHILD_PEER_VARIABLE, peer_address.to_string())
        .env(CHILD_DIRECTORY_VARIABLE, &directory.path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// The child's part: the node's sync of the kill test's chain from `peer`, its state on disk in
/// `directory`, its cache bound by the smallest `-dbcache`, until it is killed (the peer withholds
/// the last blocks).
fn sync_until_killed(peer: &str, directory: &Path) {
    let chain = chain_of_many_coins(KILL_CHAIN_SPLITS, KILL_CHAIN_OUTPUTS_PER_SPLIT);
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(NO_CHECKPOINT_BEFORE_THE_TIP).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let request = regtest_request(peer.parse().unwrap(), chain.tip());
    let verifier = ScriptVerifier::new();
    let smallest = CoinsCacheBudget::of_dbcache(DbCache::from_mebibytes(MIN_DBCACHE_MEBIBYTES));
    let outcome = sync_with_state::<PagedUtxoState>(
        &request,
        Some(&persistence),
        &verifier,
        options_bound_to(smallest),
    );
    panic!("the child was to be killed, and its sync ended: {outcome:?}");
}

/// The smallest `-dbcache`, in mebibytes (`MIN_DBCACHE_BYTES`).
const MIN_DBCACHE_MEBIBYTES: i64 = 4;

/// How long the tip log must stay unchanged for the storage to have stored all it can.
const SETTLED_AFTER: Duration = Duration::from_secs(2);
/// How long the node may take to get there: far more than a loaded machine needs.
const SETTLING_WITHIN: Duration = Duration::from_secs(60);
/// Between two looks at the tip log.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Waits until the tip log at `tip_log` exists and has not grown for [`SETTLED_AFTER`]: the node
/// has stored every whole batch the peer let it have.
fn wait_until_storage_settles(tip_log: &Path) {
    let deadline = Instant::now() + SETTLING_WITHIN;
    let mut last_length = 0_u64;
    let mut unchanged_since = Instant::now();
    while Instant::now() < deadline {
        let length = std::fs::metadata(tip_log).map_or(0, |metadata| metadata.len());
        if length != last_length {
            last_length = length;
            unchanged_since = Instant::now();
        } else if length > 0 && unchanged_since.elapsed() >= SETTLED_AFTER {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
    panic!("the node stored nothing within {SETTLING_WITHIN:?}");
}

/// The mempool limit the lending syncs lend: as large as the small bound, so that the cache holds
/// twice the bound before a write when the mempool is empty.
const LENT_MEMPOOL_LIMIT_BYTES: u64 = SMALL_BOUND_BYTES;
/// A limit no cache of this chain ever reaches with the small bound.
const UNREACHED_MEMPOOL_LIMIT_BYTES: u64 = 1 << 40;

/// Syncs `chain` to its tip and stops, as the node's sync without following, the state on disk in
/// `directory`, its cache bound to `bound` and lent `lent_mempool_limit_bytes` of an empty mempool.
fn sync_on_disk_lending(
    chain: &RegtestChain,
    directory: &TestDirectory,
    bound: CoinsCacheBudget,
    lent_mempool_limit_bytes: u64,
) -> SyncedChain<PagedUtxoState> {
    let (peer_address, peer) = serve(chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let request = regtest_request(peer_address, chain.tip());
    let persistence = persistence_in(directory);
    let listening = Listening {
        binds: &[],
        local_addresses: LocalAddressPolicy::default(),
        lent_mempool_limit_bytes,
    };
    let synced = sync_with_state_listening::<PagedUtxoState>(
        &request,
        Some(&persistence),
        &verifier,
        options_bound_to(bound),
        &listening,
    );
    peer.join();
    synced.unwrap()
}

/// A sync without following lends its empty mempool's limit to the coins cache: the state is
/// written on the bound fewer times than without the loan.
#[test]
fn passing_a_sync_without_following_lends_its_mempool_and_writes_less_often() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let lending_directory = TestDirectory::new("cache-lending-sync");
    let plain_directory = TestDirectory::new("cache-lending-none");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let lending = sync_on_disk_lending(&chain, &lending_directory, bound, LENT_MEMPOOL_LIMIT_BYTES);
    let plain = sync_on_disk(&chain, &plain_directory, bound);

    assert_eq!(
        lending.cache.lent_mempool_limit_bytes,
        LENT_MEMPOOL_LIMIT_BYTES
    );
    assert!(
        lending.cache.writes_on_bound < plain.cache.writes_on_bound,
        "{} writes lending, {} without",
        lending.cache.writes_on_bound,
        plain.cache.writes_on_bound
    );
}

/// Whatever is lent, the coins and the engine never pass the bound and the loan together.
#[test]
fn breaking_a_lending_sync_never_passes_the_bound_and_the_loan() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("cache-lending-total");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let synced = sync_on_disk_lending(&chain, &directory, bound, LENT_MEMPOOL_LIMIT_BYTES);

    let total_space = SMALL_BOUND_BYTES + LENT_MEMPOOL_LIMIT_BYTES;
    assert!(
        synced.cache.peak_with_engine_bytes <= total_space,
        "{:?}",
        synced.cache
    );
}

/// A sync that lends nothing decides its writes as the plain sync does, within the same space. Their
/// number is not compared: it is the disk's too, for the coins of a write under way still count, and a
/// slow write brings the next one forward. The tests of the watch follow its decisions one by one.
#[test]
fn neutral_a_sync_lending_nothing_writes_as_the_plain_sync() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let lending_directory = TestDirectory::new("cache-lending-zero");
    let plain_directory = TestDirectory::new("cache-lending-plain");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let lending_nothing = sync_on_disk_lending(&chain, &lending_directory, bound, 0);
    let plain = sync_on_disk(&chain, &plain_directory, bound);

    let space_of = |cache: &CacheReport| (cache.bound_bytes, cache.lent_mempool_limit_bytes);
    assert_eq!(space_of(&lending_nothing.cache), (SMALL_BOUND_BYTES, 0));
    assert_eq!(space_of(&plain.cache), (SMALL_BOUND_BYTES, 0));
    assert!(lending_nothing.cache.writes_on_bound > 0);
    assert!(plain.cache.writes_on_bound > 0);
}

/// A loan larger than anything the chain holds leaves no write on the bound at all: the other end
/// of the loan.
#[test]
fn inverse_an_unreached_loan_leaves_no_write_on_the_bound() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("cache-lending-unreached");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let synced = sync_on_disk_lending(&chain, &directory, bound, UNREACHED_MEMPOOL_LIMIT_BYTES);

    assert_eq!(synced.cache.writes_on_bound, 0);
}

/// Lending changes when the state is written, never which coins it holds.
#[test]
fn derived_a_lending_sync_holds_the_same_coins() {
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let lending_directory = TestDirectory::new("cache-lending-coins");
    let plain_directory = TestDirectory::new("cache-lending-coins-plain");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let lending = sync_on_disk_lending(&chain, &lending_directory, bound, LENT_MEMPOOL_LIMIT_BYTES);
    let plain = sync_on_disk(&chain, &plain_directory, bound);

    assert_eq!(lending.tip, plain.tip);
    assert_eq!(coins_on_disk(&lending.set), coins_on_disk(&plain.set));
}

/// The waits the node counts are those the sync itself measures, cause by cause: none is lost, whatever
/// else this program synchronizes meanwhile.
#[test]
fn derived_the_waits_counted_are_at_least_those_the_sync_measures() {
    const WRITING_THE_STATE: [WaitedFor; 7] = [
        WaitedFor::CoinsBeingWritten,
        WaitedFor::CoinsToMerge,
        WaitedFor::CoinsToTakeIn,
        WaitedFor::EngineJobs,
        WaitedFor::ScriptTable,
        WaitedFor::Pruning,
        WaitedFor::CoinsCache,
    ];
    let waited_for = |causes: &[WaitedFor]| -> Duration {
        let waits = causes
            .iter()
            .map(|cause| waited(ChainstateRole::Active, *cause));
        waits.sum()
    };
    let chain = chain_of_many_coins(SPLIT_BLOCKS, OUTPUTS_PER_SPLIT);
    let directory = TestDirectory::new("waits-counted");
    let blocks_before = waited_for(&[WaitedFor::Blocks]);
    let writes_before = waited_for(&WRITING_THE_STATE);

    let synced = sync_on_disk(
        &chain,
        &directory,
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    );

    let blocks_counted = waited_for(&[WaitedFor::Blocks]).saturating_sub(blocks_before);
    assert!(blocks_counted >= synced.wall_times.waiting_for_blocks);
    let written_on_its_bound = synced.cache.writes_on_bound;
    assert!(written_on_its_bound > 0, "the state was never written");
    assert!(waited_for(&WRITING_THE_STATE) > writes_before);
}
