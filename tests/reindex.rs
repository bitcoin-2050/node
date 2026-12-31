//! The node's `-reindex-chainstate` ([`bitcoin2050::reindex`]): the state rebuilt from the block
//! files, kept on the disk within its coins-cache bound.

mod support;

use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::OutPoint;
use bitcoin2050::chain::ChainName;
use bitcoin2050::coin_writes::CoinWrites;
use bitcoin2050::coins_cache::CoinsCacheBudget;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::reindex::{
    ReindexError, ReindexOptions, ReindexRequest, ReindexedChain, reindex_chainstate,
};
use bitcoin2050::sync::{Persistence, sync_with_state};
use bitcoin2050_block_files::{NetworkMagic, encode_record};
use bitcoin2050_utxo_store::{Coin, OutPoint as CoinOutPoint};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{BatchLimits, ChainError, ChainTip};
use bitcoin2050_validation::from_files::BlockFilesError;
use bitcoin2050_validation::verify::{
    InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier, TransactionToVerify,
};
use support::{
    COINBASE_MATURITY_BLOCKS, CoinbaseClaim, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS,
    TestDirectory, anyone_can_spend, coins_on_disk, expected_coins, regtest_request, serve, spend,
    test_options,
};

/// Coins created by each split block of the test chains.
const OUTPUTS_PER_SPLIT: u64 = 400;
/// Split blocks of the test chains, each spending a mature coinbase: 12,000 coins, the tip below
/// regtest's first halving (150).
const SPLIT_BLOCKS: u32 = 30;
/// A bound far below what the chain's coins take (about 1 MiB), so that the state is written on it
/// several times during the rebuild.
const SMALL_BOUND_BYTES: u64 = 256 * 1024;
/// The amount of the coin whose spend the stalling judge never answers for.
const STALL_AMOUNT_SATS: u64 = 42_424;
/// The name of the state file in a test's state directory.
const STATE_FILE_NAME: &str = "utxo-set.bin";
/// The block file the tests write, the first.
const BLOCK_FILE_NAME: &str = "blk00000.dat";

/// A regtest chain of many coins: mature coinbases split into [`OUTPUTS_PER_SPLIT`] coins, block
/// after block, each split also spending the first coin of the one before, so that coins written on
/// the bound are spent afterwards.
fn chain_of_many_coins() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(COINBASE_MATURITY_BLOCKS);
    let each_sats = (SUBSIDY_SATS - FEE_SATS) / OUTPUTS_PER_SPLIT;
    let mut previous_split: Option<OutPoint> = None;
    for coinbase_height in 1..=SPLIT_BLOCKS {
        let mut outputs = Vec::new();
        for _ in 0..OUTPUTS_PER_SPLIT {
            outputs.push(anyone_can_spend(each_sats));
        }
        let split = spend(&[chain.coinbase_outpoint(coinbase_height)], outputs);
        let split_first_coin = OutPoint {
            txid: split.compute_txid(),
            vout: 0,
        };
        let mut transactions = vec![split];
        if let Some(previous_first_coin) = previous_split {
            let gathering = spend(
                &[previous_first_coin],
                vec![anyone_can_spend(each_sats - FEE_SATS)],
            );
            transactions.push(gathering);
        }
        previous_split = Some(split_first_coin);
        chain.mine(transactions, CoinbaseClaim::Subsidy);
    }
    chain
}

/// Writes `chain`'s blocks into [`BLOCK_FILE_NAME`] of a new directory.
fn block_files_of(chain: &RegtestChain, name: &str) -> TestDirectory {
    let directory = TestDirectory::new(name);
    let mut file_bytes = Vec::new();
    for block_bytes in chain.block_bytes() {
        file_bytes.extend(encode_record(NetworkMagic::REGTEST, &block_bytes).unwrap());
    }
    std::fs::write(directory.path.join(BLOCK_FILE_NAME), file_bytes).unwrap();
    directory
}

fn persistence_in(state_directory: &Path) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: state_directory.join(STATE_FILE_NAME),
        checkpoint_interval_blocks: NonZeroUsize::MAX,
        checkpoint_heavy_bytes: 0,
    }
}

fn reindex_options(coins_cache: CoinsCacheBudget) -> ReindexOptions {
    ReindexOptions {
        assembly: test_options(2).assembly,
        coins_cache,
        coin_writes: CoinWrites::default(),
    }
}

fn request_for(blocks_directory: &Path, tip: ChainTip) -> ReindexRequest {
    ReindexRequest {
        chain: ChainName::Regtest,
        blocks_directory: blocks_directory.to_path_buf(),
        tip,
    }
}

/// Rebuilds the state up to `tip` from `blocks_directory` into `state_directory`, every input
/// accepted, the coins cache bound to `coins_cache`.
fn reindex(
    blocks_directory: &Path,
    state_directory: &Path,
    tip: ChainTip,
    coins_cache: CoinsCacheBudget,
) -> Result<ReindexedChain<PagedUtxoState>, ReindexError> {
    let verifier = ScriptVerifier::new();
    reindex_chainstate::<PagedUtxoState>(
        &request_for(blocks_directory, tip),
        &persistence_in(state_directory),
        &verifier,
        reindex_options(coins_cache),
    )
}

/// The state written in `state_directory`, read back as the node reads it at start.
fn state_read_back(state_directory: &Path) -> PagedUtxoState {
    PagedUtxoState::open(&persistence_in(state_directory).chainstate_directory())
        .unwrap()
        .unwrap()
}

#[test]
fn passing_a_reindex_from_block_files_writes_the_chains_coins_at_the_tip() {
    let chain = RegtestChain::with_spends();
    let blocks = block_files_of(&chain, "reindex-blocks");
    let state = TestDirectory::new("reindex-state");

    let rebuilt = reindex(
        &blocks.path,
        &state.path,
        chain.tip(),
        CoinsCacheBudget::default(),
    )
    .unwrap();
    assert_eq!(rebuilt.tip, chain.tip());
    drop(rebuilt);

    let written = state_read_back(&state.path);
    assert_eq!(written.written_tip(), chain.tip());
    assert_eq!(coins_on_disk(&written), expected_coins(&chain.blocks));
}

#[test]
fn passing_a_small_bound_writes_the_state_on_it_during_the_reindex() {
    let chain = chain_of_many_coins();
    let blocks = block_files_of(&chain, "reindex-bound-blocks");
    let state = TestDirectory::new("reindex-bound-state");

    let rebuilt = reindex(
        &blocks.path,
        &state.path,
        chain.tip(),
        CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES),
    )
    .unwrap();
    let writes_on_bound = rebuilt.cache.writes_on_bound;
    drop(rebuilt);

    assert!(
        writes_on_bound >= 2,
        "writes on the bound: {writes_on_bound}"
    );
    let written = state_read_back(&state.path);
    assert_eq!(coins_on_disk(&written), expected_coins(&chain.blocks));
}

#[test]
fn breaking_a_block_in_the_files_that_claims_too_much_is_refused_with_the_reason() {
    let mut chain = RegtestChain::with_spends();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let blocks = block_files_of(&chain, "reindex-invalid-blocks");
    let state = TestDirectory::new("reindex-invalid-state");

    let refusal = reindex(
        &blocks.path,
        &state.path,
        chain.tip(),
        CoinsCacheBudget::default(),
    )
    .unwrap_err();

    let ReindexError::Validation(ChainError::InvalidBlock(invalid)) = refusal else {
        panic!("not an invalid block: {refusal}");
    };
    assert_eq!(invalid.height, chain.tip_height());
    assert_eq!(invalid.error.reject_reason(), Some("bad-cb-amount"));
}

#[test]
fn breaking_a_tip_absent_from_the_files_is_refused_before_any_block_is_validated() {
    let chain = RegtestChain::with_spends();
    let shorter_chain = chain.first_blocks(chain.blocks.len() - 1);
    let blocks = block_files_of(&shorter_chain, "reindex-short-blocks");
    let state = TestDirectory::new("reindex-short-state");

    let refusal = reindex(
        &blocks.path,
        &state.path,
        chain.tip(),
        CoinsCacheBudget::default(),
    )
    .unwrap_err();

    let ReindexError::ChainSource(BlockFilesError::TipNotFound { tip }) = refusal else {
        panic!("not a missing tip: {refusal}");
    };
    assert_eq!(tip, chain.tip());
}

#[test]
fn neutral_the_bound_changes_no_coin_of_the_rebuilt_state() {
    let chain = chain_of_many_coins();
    let blocks = block_files_of(&chain, "reindex-neutral-blocks");
    let small_bound_state = TestDirectory::new("reindex-neutral-small");
    let default_bound_state = TestDirectory::new("reindex-neutral-default");

    let small_bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);
    drop(
        reindex(
            &blocks.path,
            &small_bound_state.path,
            chain.tip(),
            small_bound,
        )
        .unwrap(),
    );
    let default_bound = CoinsCacheBudget::default();
    drop(
        reindex(
            &blocks.path,
            &default_bound_state.path,
            chain.tip(),
            default_bound,
        )
        .unwrap(),
    );

    let small_bound_coins = coins_on_disk(&state_read_back(&small_bound_state.path));
    let default_bound_coins = coins_on_disk(&state_read_back(&default_bound_state.path));
    assert_eq!(small_bound_coins, default_bound_coins);
}

/// The state of a previous rebuild leaks nothing into the next one: rebuilt to the tip, then to a
/// lower block of the same files, the state holds the lower block's coins only.
#[test]
fn neutral_a_second_reindex_wipes_the_first_state_down_to_its_own_tip() {
    let chain = RegtestChain::with_spends();
    let blocks = block_files_of(&chain, "reindex-twice-blocks");
    let state = TestDirectory::new("reindex-twice-state");
    let bound = CoinsCacheBudget::default();
    let lower_height = chain.tip_height() - 1;

    drop(reindex(&blocks.path, &state.path, chain.tip(), bound).unwrap());
    let lower_tip = chain.tip_at(lower_height);
    drop(reindex(&blocks.path, &state.path, lower_tip, bound).unwrap());

    let written = state_read_back(&state.path);
    assert_eq!(written.written_tip(), lower_tip);
    let blocks_up_to_lower_tip = &chain.blocks[..=usize::try_from(lower_height).unwrap()];
    assert_eq!(
        coins_on_disk(&written),
        expected_coins(blocks_up_to_lower_tip)
    );
}

#[test]
fn inverse_the_state_rebuilt_from_files_is_the_state_synced_from_a_peer() {
    let chain = RegtestChain::with_spends();
    let blocks = block_files_of(&chain, "reindex-versus-sync-blocks");
    let rebuilt_state = TestDirectory::new("reindex-versus-sync-rebuilt");
    let synced_state = TestDirectory::new("reindex-versus-sync-synced");

    let bound = CoinsCacheBudget::default();
    drop(reindex(&blocks.path, &rebuilt_state.path, chain.tip(), bound).unwrap());
    let (peer_address, peer) = serve(&chain, PeerBehaviour::Honest);
    let verifier = ScriptVerifier::new();
    let synced = sync_with_state::<PagedUtxoState>(
        &regtest_request(peer_address, chain.tip()),
        Some(&persistence_in(&synced_state.path)),
        &verifier,
        test_options(2),
    );
    peer.join();
    drop(synced.unwrap());

    let rebuilt_coins = coins_on_disk(&state_read_back(&rebuilt_state.path));
    let synced_coins = coins_on_disk(&state_read_back(&synced_state.path));
    assert_eq!(rebuilt_coins, synced_coins);
}

/// `-reindex-chainstate` reads its block files and writes no undo file: the index already knows
/// them.
#[test]
fn derived_the_reindex_leaves_the_block_files_as_they_were() {
    let chain = RegtestChain::with_spends();
    let blocks = block_files_of(&chain, "reindex-read-only-blocks");
    let state = TestDirectory::new("reindex-read-only-state");
    let block_file = blocks.path.join(BLOCK_FILE_NAME);
    let block_file_before = std::fs::read(&block_file).unwrap();

    let bound = CoinsCacheBudget::default();
    drop(reindex(&blocks.path, &state.path, chain.tip(), bound).unwrap());

    assert_eq!(std::fs::read(&block_file).unwrap(), block_file_before);
    let mut file_names = Vec::new();
    for entry in std::fs::read_dir(&blocks.path).unwrap() {
        file_names.push(entry.unwrap().file_name().to_string_lossy().into_owned());
    }
    assert_eq!(file_names, [BLOCK_FILE_NAME]);
}

/// What the rebuild reports matches its files: every block of the chain, no header off it, the
/// bound it was given.
#[test]
fn derived_the_report_counts_every_block_of_the_files_and_names_its_bound() {
    let chain = chain_of_many_coins();
    let blocks = block_files_of(&chain, "reindex-report-blocks");
    let state = TestDirectory::new("reindex-report-state");
    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);

    let rebuilt = reindex(&blocks.path, &state.path, chain.tip(), bound).unwrap();

    assert_eq!(rebuilt.chain_block_count, chain.blocks.len());
    assert_eq!(rebuilt.off_chain_header_count, 0);
    assert_eq!(rebuilt.cache.bound_bytes, SMALL_BOUND_BYTES);
    assert!(rebuilt.cache.peak_usage_bytes > 0);
}

/// A bound that one split block of [`chain_of_many_coins`] fills to about a ninth at most (400
/// coins, each at most about 843 estimated bytes), and that the whole chain's coins pass about
/// twice.
const BOUND_ABOVE_ONE_BLOCK_BYTES: u64 = 3 * 1024 * 1024;

/// Rebuilds `chain` with the batches its bound alone allows, as the node's binary gives a state on
/// disk ([`CoinsCacheBudget::batch_limits_within`]): no other limit on a batch's bytes or blocks.
fn reindex_with_batches_the_bound_allows(
    chain: &RegtestChain,
    name: &str,
    coins_cache: CoinsCacheBudget,
) -> ReindexedChain<PagedUtxoState> {
    let blocks = block_files_of(chain, &format!("{name}-blocks"));
    let state = TestDirectory::new(&format!("{name}-state"));
    let unlimited = BatchLimits {
        target_bytes: usize::MAX,
        max_blocks: usize::MAX,
    };
    let mut options = reindex_options(coins_cache);
    options.assembly.batch_limits = coins_cache.batch_limits_within(unlimited);
    let verifier = ScriptVerifier::new();
    reindex_chainstate::<PagedUtxoState>(
        &request_for(&blocks.path, chain.tip()),
        &persistence_in(&state.path),
        &verifier,
        options,
    )
    .unwrap()
}

/// The coins cache stays within its bound through the rebuild, when its batches are the ones the
/// bound allows.
#[test]
fn derived_the_coins_cache_stays_within_its_bound_with_the_batches_it_allows() {
    let chain = chain_of_many_coins();
    let bound = CoinsCacheBudget::of_bytes(BOUND_ABOVE_ONE_BLOCK_BYTES);

    let rebuilt = reindex_with_batches_the_bound_allows(&chain, "reindex-held-bound", bound);

    let report = rebuilt.cache;
    assert!(
        report.peak_usage_bytes <= report.bound_bytes,
        "the cache rose to {} estimated bytes for a bound of {} ({} batches, largest growth of one batch {} bytes, {} writes on the bound)",
        report.peak_usage_bytes,
        report.bound_bytes,
        rebuilt.batch_count,
        report.largest_batch_growth_bytes,
        report.writes_on_bound
    );
}

// --------------------------------------------------------------------------------------- A reindex
// killed mid-way (`kill -9`), then run again
// ---------------------------------------------------------------------------------------

/// Set in the environment of the child process of the kill test: the blocks directory and the state
/// directory of the reindex to kill.
const CHILD_BLOCKS_VARIABLE: &str = "NODE_REINDEX_KILL_CHILD_BLOCKS";
const CHILD_STATE_VARIABLE: &str = "NODE_REINDEX_KILL_CHILD_STATE";
/// The test the child runs, by its exact name.
const KILL_TEST_NAME: &str = "inverse_a_reindex_killed_mid_way_then_run_again_reaches_the_same_set";
/// The index record log, beside the state file: one record per write, before its coins.
const INDEX_LOG_NAME: &str = "shutdown-index.log";
/// How long the index record log must stay unchanged for the child to be stalled.
const SETTLED_AFTER: Duration = Duration::from_secs(2);
/// How long the child may take to get there: far more than a loaded machine needs.
const SETTLING_WITHIN: Duration = Duration::from_secs(120);
/// Between two looks at the index record log.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The scripts judged as the node judges them, but for the spend of the coin of
/// [`STALL_AMOUNT_SATS`], which never gets an answer.
struct StallingVerifier {
    scripts: ScriptVerifier,
}

impl InputVerifier for StallingVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        stall_on_the_stall_coin(input.spent);
        self.scripts.verify_input(input)
    }

    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        stall_on_the_stall_coin(transaction.spent);
        self.scripts.verify_inputs(transaction)
    }
}

/// Never returns when `spent` holds the coin of [`STALL_AMOUNT_SATS`].
fn stall_on_the_stall_coin(spent: &[(CoinOutPoint, Coin)]) {
    let holds_the_stall_coin = spent
        .iter()
        .any(|(_, coin)| coin.amount_sats == STALL_AMOUNT_SATS);
    if holds_the_stall_coin {
        loop {
            thread::park();
        }
    }
}

/// [`chain_of_many_coins`], then a block creating a coin of [`STALL_AMOUNT_SATS`], then a block
/// spending it.
fn chain_ending_on_the_stall_coin() -> RegtestChain {
    let mut chain = chain_of_many_coins();
    let next_mature_coinbase_height = SPLIT_BLOCKS + 1;
    let funding = spend(
        &[chain.coinbase_outpoint(next_mature_coinbase_height)],
        vec![anyone_can_spend(STALL_AMOUNT_SATS)],
    );
    let stall_coin = OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    chain.mine(vec![funding], CoinbaseClaim::Subsidy);
    let stall_spend = spend(
        &[stall_coin],
        vec![anyone_can_spend(STALL_AMOUNT_SATS - FEE_SATS)],
    );
    chain.mine(vec![stall_spend], CoinbaseClaim::Subsidy);
    chain
}

/// A process of this test binary rebuilds a chain of 12,000 coins from its block files, its cache
/// bound far below them, and stalls at its last block (its judge never answers there).
#[test]
fn inverse_a_reindex_killed_mid_way_then_run_again_reaches_the_same_set() {
    if let (Ok(blocks), Ok(state)) = (
        std::env::var(CHILD_BLOCKS_VARIABLE),
        std::env::var(CHILD_STATE_VARIABLE),
    ) {
        reindex_until_killed(Path::new(&blocks), Path::new(&state));
        return;
    }
    let chain = chain_ending_on_the_stall_coin();
    let blocks = block_files_of(&chain, "reindex-kill-blocks");
    let state = TestDirectory::new("reindex-kill-state");

    let mut child = start_child(&blocks.path, &state.path);
    wait_until_writes_settle(&state.path.join(INDEX_LOG_NAME));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the child stopped by itself"
    );
    child.kill().unwrap();
    child.wait().unwrap();

    let left_behind = state_read_back(&state.path);
    let left_tip = left_behind.written_tip();
    assert!(left_tip.height > 0, "no write on the bound before the kill");
    assert!(left_tip.height < chain.tip_height());
    let blocks_up_to_left_tip = &chain.blocks[..=usize::try_from(left_tip.height).unwrap()];
    assert_eq!(
        coins_on_disk(&left_behind),
        expected_coins(blocks_up_to_left_tip)
    );
    drop(left_behind);

    let bound = CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES);
    drop(reindex(&blocks.path, &state.path, chain.tip(), bound).unwrap());

    let restarted_coins = coins_on_disk(&state_read_back(&state.path));
    assert_eq!(restarted_coins, expected_coins(&chain.blocks));
}

fn start_child(blocks_directory: &Path, state_directory: &Path) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .arg(KILL_TEST_NAME)
        .arg("--exact")
        .arg("--test-threads")
        .arg("1")
        .env(CHILD_BLOCKS_VARIABLE, blocks_directory)
        .env(CHILD_STATE_VARIABLE, state_directory)
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

/// The child's part: the reindex under the stalling verifier, its cache bound far below the chain's
/// coins, until it is killed.
fn reindex_until_killed(blocks_directory: &Path, state_directory: &Path) {
    let chain = chain_ending_on_the_stall_coin();
    let verifier = StallingVerifier {
        scripts: ScriptVerifier::new(),
    };
    let outcome = reindex_chainstate::<PagedUtxoState>(
        &request_for(blocks_directory, chain.tip()),
        &persistence_in(state_directory),
        &verifier,
        reindex_options(CoinsCacheBudget::of_bytes(SMALL_BOUND_BYTES)),
    );
    let reached_tip = outcome.map(|rebuilt| rebuilt.tip);
    panic!("the child was to be killed, and its reindex ended: {reached_tip:?}");
}

/// Waits until the index record log at `index_log` exists and has not grown for [`SETTLED_AFTER`]:
/// every write on the bound before the stall is done.
fn wait_until_writes_settle(index_log: &Path) {
    let deadline = Instant::now() + SETTLING_WITHIN;
    let mut last_length = 0_u64;
    let mut unchanged_since = Instant::now();
    while Instant::now() < deadline {
        let length = std::fs::metadata(index_log).map_or(0, |metadata| metadata.len());
        if length != last_length {
            last_length = length;
            unchanged_since = Instant::now();
        } else if length > 0 && unchanged_since.elapsed() >= SETTLED_AFTER {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
    panic!("the child's writes did not settle within {SETTLING_WITHIN:?}");
}

/// The program asked by its own options: it rebuilds the state, and ends.
#[test]
fn passing_the_program_rebuilds_the_state_from_the_block_files() {
    let chain = chain_of_many_coins();
    let blocks = block_files_of(&chain, "program-blocks");
    let state = TestDirectory::new("program-state");
    let tip = chain.tip();

    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .args(["-regtest", "-utxo-state=disk"])
        .arg(format!("-datadir={}", state.path.display()))
        .arg(format!(
            "-state-file={}",
            state.path.join(STATE_FILE_NAME).display()
        ))
        .arg(format!("-reindex-chainstate={}", blocks.path.display()))
        .arg(format!("-tip-height={}", tip.height))
        .arg(format!("-tip-hash={}", tip.block_hash))
        .output()
        .unwrap();

    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert_eq!(
        coins_on_disk(&state_read_back(&state.path)),
        expected_coins(&chain.blocks)
    );
}

/// The refusal names the options as they are given.
#[test]
fn breaking_the_program_asked_to_rebuild_without_a_tip_says_what_it_needs() {
    let state = TestDirectory::new("program-without-tip");

    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
        .arg("-natpmp=0")
        .args(["-regtest", "-reindex-chainstate=/blocks"])
        .arg(format!("-datadir={}", state.path.display()))
        .output()
        .unwrap();

    let said = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        said.contains("-reindex-chainstate `/blocks`: needs -tip-height and -tip-hash"),
        "{said}"
    );
}
