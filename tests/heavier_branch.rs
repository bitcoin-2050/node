//! Another branch becomes the best chain while a node that prunes is far from the tip, among blocks it did not write: it
//! goes back by itself, to the very coins of that branch.

mod support;

use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::Block;
use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::arguments::PruneTarget;
use bitcoin2050::chain::ChainName;
use bitcoin2050::coins_cache::CoinsCacheBudget;
use bitcoin2050::follow::{
    FollowError, FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces, StopRequest,
    sync_and_follow_with_local_addresses,
};
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::requests::{LocalRequest, LocalRequests};
use bitcoin2050::sync::{
    BlockFileSize, NamedPeers, PeerSource, Persistence, SyncError, SyncOptions, SyncRequest,
    SyncTarget,
};
use bitcoin2050_utxo_store::held_files;
use bitcoin2050_validation::ScriptVerifier;
use support::{
    CoinbaseClaim, PeerBehaviour, RegtestChain, TestDirectory, anyone_can_spend, coins_on_disk,
    copy_directory, copy_once_at_rest, expected_coins, serve, spend, test_options,
};

/// Generous on purpose: no assertion depends on it. Built without optimisation for x86-64, the node takes 10 ms
/// to pack a block, thirty times what it takes once optimised, and the tests of this file share the processor.
const PATIENCE: Duration = Duration::from_mins(5);
const POLL: Duration = Duration::from_millis(20);
const TEST_THREADS: usize = 2;
/// The last block connected before the other branch comes: far under the last blocks, which are all written, and shortly
/// after the start of a second log of spent coins.
const LAST_CONNECTED: u32 = 2_100;
const FIRST_BRANCH_TIP: u32 = 4_600;
const HEAVIER_BRANCH_TIP: u32 = 4_650;
/// Blocks between a coinbase and the block that spends it: enough for it to be mature.
const FIRST_BRANCH_SPEND_AGE: u32 = 100;
/// The same on the other branch, which so spends other coins.
const HEAVIER_BRANCH_SPEND_AGE: u32 = 150;
/// The value of the new coins: the subsidy halves every 150 blocks on this chain, down to nothing.
const NEW_COIN_SATS: u64 = 0;
const LARGE_CACHE_BYTES: u64 = 64 << 20;
/// A branch from above the start of the second log, which the node goes back to.
const DEPTH_WITHIN_THE_LAST_LOG: u32 = 50;
/// The block of a state written before the last one: above the fork of the deepest branch, and in the last log.
const EARLIER_STATE: u32 = 2_050;

/// Mines blocks on `chain` up to `tip_height`, each spending the coinbase `spend_age` blocks under it.
fn mine_spending_blocks(chain: &mut RegtestChain, tip_height: u32, spend_age: u32) {
    while chain.tip_height() < tip_height {
        let height = chain.tip_height() + 1;
        let transactions = match height.checked_sub(spend_age) {
            Some(spent_height) if spent_height > 0 && is_unspent(chain, spent_height) => {
                vec![spend(
                    &[chain.coinbase_outpoint(spent_height)],
                    vec![anyone_can_spend(NEW_COIN_SATS)],
                )]
            }
            _ => Vec::new(),
        };
        chain.mine(transactions, CoinbaseClaim::Subsidy);
    }
}

/// Whether no block of the end of `chain` spends the coinbase of `spent_height`.
fn is_unspent(chain: &RegtestChain, spent_height: u32) -> bool {
    let spent = chain.coinbase_outpoint(spent_height);
    let first = usize::try_from(spent_height).unwrap();
    !chain.blocks[first..].iter().any(|block| {
        let inputs = block
            .txdata
            .iter()
            .flat_map(|transaction| &transaction.input);
        inputs
            .into_iter()
            .any(|input| input.previous_output == spent)
    })
}

/// The chain the node starts on, and the one that takes its place from `depth` blocks under [`LAST_CONNECTED`].
struct TwoBranches {
    first: RegtestChain,
    heavier: RegtestChain,
}

impl TwoBranches {
    fn forking_under(depth: u32) -> TwoBranches {
        let mut first = RegtestChain::new();
        mine_spending_blocks(&mut first, FIRST_BRANCH_TIP, FIRST_BRANCH_SPEND_AGE);
        let shared_blocks = usize::try_from(LAST_CONNECTED - depth + 1).unwrap();
        let mut heavier = first.first_blocks(shared_blocks);
        mine_spending_blocks(&mut heavier, HEAVIER_BRANCH_TIP, HEAVIER_BRANCH_SPEND_AGE);
        TwoBranches { first, heavier }
    }
}

struct RunningNode {
    chain: PublishedChain,
    requests: LocalRequests,
    thread: JoinHandle<Result<(), FollowError>>,
}

impl RunningNode {
    /// Its coins cache takes `cache_bytes`: the state is written after each batch with none.
    fn start(directory: &Path, peers: Vec<SocketAddr>, cache_bytes: u64) -> RunningNode {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let requests = LocalRequests::new();
        let interfaces = NodeInterfaces {
            chain: chain.clone(),
            requests: requests.clone(),
            mining: None,
            notifications: Vec::new(),
        };
        let persistence = persistence_in(directory);
        let cache = CoinsCacheBudget::of_bytes(cache_bytes);
        let thread = thread::spawn(move || run_node(&persistence, peers, cache, interfaces));
        RunningNode {
            chain,
            requests,
            thread,
        }
    }

    /// Waits until the node stands at `height` or above.
    fn wait_for(&self, height: u32) {
        let deadline = Instant::now() + PATIENCE;
        while self.chain.tip().is_none_or(|tip| tip.height < height) {
            assert!(!self.thread.is_finished(), "the node ended by itself");
            assert!(Instant::now() < deadline, "block {height} never came");
            thread::sleep(POLL);
        }
    }

    /// Stopped in the middle of its sync, it says so.
    fn stop(self) {
        self.requests.send(LocalRequest::Stop).unwrap();
        match self.thread.join().unwrap() {
            Ok(()) | Err(FollowError::Sync(SyncError::StopRequested)) => {}
            Err(error) => panic!("{error}"),
        }
    }
}

fn run_node(
    persistence: &Persistence,
    peers: Vec<SocketAddr>,
    coins_cache: CoinsCacheBudget,
    interfaces: NodeInterfaces,
) -> Result<(), FollowError> {
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(peers.into_iter().map(Into::into).collect()),
        target: SyncTarget::BestChain,
    };
    let setup = FollowSetup {
        following: Following {
            follow: FollowOptions {
                until: FollowUntil::StopRequested {
                    stop: StopRequest::new(),
                    within: PATIENCE,
                },
                state_write_interval: PATIENCE,
            },
            mempool: None,
            binds: Vec::new(),
            interfaces: Some(interfaces),
        },
        local_addresses: LocalAddressPolicy::default(),
        chainstate_share: None,
        served_history: ServedHistory::default(),
        pending_state: None,
    };
    let mut options = SyncOptions {
        // Filled by fewer blocks than those after the last one connected, counted at half their size.
        prune: Some(PruneTarget::of_bytes(150_000)),
        block_file_size: BlockFileSize::FastPrune,
        coins_cache,
        ..test_options(TEST_THREADS)
    };
    options.named_peers = NamedPeers::DialledForEver;
    let verifier = ScriptVerifier::new();
    sync_and_follow_with_local_addresses::<PagedUtxoState>(
        &request,
        persistence,
        &verifier,
        options,
        setup,
    )
    .map(drop)
}

fn persistence_in(directory: &Path) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(250).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn state_in(directory: &Path) -> Option<PagedUtxoState> {
    PagedUtxoState::open(&persistence_in(directory).chainstate_directory()).ok()?
}

fn height_of_state(directory: &Path) -> Option<u32> {
    state_in(directory).map(|state| state.written_tip().height)
}

/// Copies the files of a node that still runs once their state stands where `is_awaited` says: those of a killed node.
fn copy_once(source: &Path, killed: &Path, is_awaited: impl Fn(u32) -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !height_of_state(killed).is_some_and(&is_awaited) {
        assert!(Instant::now() < deadline, "the state is not written");
        thread::sleep(POLL);
        fs::remove_dir_all(killed).ok();
        // A copy cut short by a write of the state is made again.
        copy_directory(source, killed).ok();
    }
    // Opening the state may have changed it, and a file of before a write may be beside one of after it: the copy is made
    // again, once the node is done with what follows that write.
    copy_once_at_rest(source, killed, PATIENCE);
}

/// A node of its own directory, left waiting for ever for a block of the only peer it has.
fn leave_waiting(directory: TestDirectory, peer: SocketAddr, cache_bytes: u64) -> PathBuf {
    let path = directory.path.clone();
    let _never_stopped = RunningNode::start(&path, vec![peer], cache_bytes);
    // The node still runs there when the test ends.
    std::mem::forget(directory);
    path
}

/// The files of a node killed after it connected [`LAST_CONNECTED`] blocks of `chain`, its state written after each batch.
fn killed_on(name: &str, chain: &RegtestChain) -> TestDirectory {
    let (address, _peer) = serve(chain, PeerBehaviour::StopsAt(LAST_CONNECTED + 1));
    let alive = leave_waiting(TestDirectory::new(&format!("{name}-alive")), address, 0);
    let killed = TestDirectory::new(name);
    copy_once(&alive, &killed.path, |height| height == LAST_CONNECTED);
    killed
}

fn check_coins_of(directory: &Path, blocks: &[Block]) {
    let state = state_in(directory).unwrap();
    assert_eq!(coins_on_disk(&state), expected_coins(blocks));
}

/// Starts the node of `directory` among peers that follow `chain` alone, to its tip: its coins are those of that chain.
fn check_it_reaches_the_tip_of(chain: &RegtestChain, directory: &Path) {
    let (address, _peer) = serve(chain, PeerBehaviour::Honest);
    let node = RunningNode::start(directory, vec![address], LARGE_CACHE_BYTES);
    node.wait_for(chain.tip_height());
    node.stop();
    check_coins_of(directory, &chain.blocks);
}

/// The files of a node stopped after it connected [`LAST_CONNECTED`] blocks of `chain`: its only state, and the few blocks
/// before it.
fn stopped_on(name: &str, chain: &RegtestChain) -> TestDirectory {
    let directory = TestDirectory::new(name);
    let (address, _peer) = serve(chain, PeerBehaviour::StopsAt(LAST_CONNECTED + 1));
    let node = RunningNode::start(&directory.path, vec![address], LARGE_CACHE_BYTES);
    node.wait_for(LAST_CONNECTED);
    node.stop();
    directory
}

/// A node stopped on the first branch, then one killed there with a state after each batch, start again among peers that
/// follow the heavier one.
fn check_restart_on_a_branch_from(depth: u32) {
    let branches = TwoBranches::forking_under(depth);
    let stopped = stopped_on(&format!("stopped-{depth}"), &branches.first);
    let killed = killed_on(&format!("killed-{depth}"), &branches.first);
    for directory in [&stopped.path, &killed.path] {
        let connected = usize::try_from(LAST_CONNECTED).unwrap();
        check_coins_of(directory, &branches.first.blocks[..=connected]);
        check_it_reaches_the_tip_of(&branches.heavier, directory);
    }
}

#[test]
fn passing_a_branch_from_the_block_before_the_last_takes_its_place() {
    check_restart_on_a_branch_from(1);
}

/// One block more than those written before each state: back to the start of the last log.
#[test]
fn inverse_a_branch_from_seven_blocks_under_takes_its_place() {
    check_restart_on_a_branch_from(7);
}

/// Under the start of the last log: back through two of them.
#[test]
fn derived_a_branch_from_three_hundred_blocks_under_takes_its_place() {
    check_restart_on_a_branch_from(300);
}

/// Killed while it wrote its state: the blocks and the coins they spent are on the disk, and the state is still the one
/// before.
#[test]
fn derived_a_node_killed_before_a_write_of_its_state_goes_back_from_the_one_before() {
    let branches = TwoBranches::forking_under(300);
    let earlier = TestDirectory::new("one-write-earlier");
    let (address, _peer) = serve(&branches.first, PeerBehaviour::StopsAt(EARLIER_STATE + 1));
    let alive = leave_waiting(TestDirectory::new("one-write-earlier-alive"), address, 0);
    copy_once(&alive, &earlier.path, |height| height == EARLIER_STATE);
    let continued = TestDirectory::new("one-write-later-alive");
    copy_directory(&earlier.path, &continued.path).unwrap();
    let (later_address, _later_peer) =
        serve(&branches.first, PeerBehaviour::StopsAt(LAST_CONNECTED + 1));
    let continuing = leave_waiting(continued, later_address, 0);
    let killed = TestDirectory::new("one-write-later");
    copy_once(&continuing, &killed.path, |height| height == LAST_CONNECTED);

    let state_directory = persistence_in(&killed.path).chainstate_directory();
    fs::remove_dir_all(&state_directory).unwrap();
    let earlier_state = persistence_in(&earlier.path).chainstate_directory();
    copy_directory(&earlier_state, &state_directory).unwrap();
    assert_eq!(height_of_state(&killed.path), Some(EARLIER_STATE));

    check_it_reaches_the_tip_of(&branches.heavier, &killed.path);
}

/// Killed on its way back: its state is written at the start of a log, on the genesis block or on a block that is not
/// stored, and the logs are still whole beside it.
#[test]
fn breaking_a_node_killed_while_it_goes_back_ends_on_the_same_coins() {
    for depth in [300, DEPTH_WITHIN_THE_LAST_LOG] {
        check_killed_on_its_way_back_from(depth);
    }
}

fn check_killed_on_its_way_back_from(depth: u32) {
    let branches = TwoBranches::forking_under(depth);
    let stopped = stopped_on("on-its-way", &branches.first);
    let going_back = TestDirectory::new("on-its-way-alive");
    copy_directory(&stopped.path, &going_back.path).unwrap();
    let (address, _peer) = serve(&branches.heavier, PeerBehaviour::SilentOnBlocks);
    let alive = leave_waiting(going_back, address, LARGE_CACHE_BYTES);
    let back = TestDirectory::new("on-its-way-back");
    copy_once(&alive, &back.path, |height| height < LAST_CONNECTED);

    // The state of after, the logs of before.
    let logs_after = persistence_in(&back.path).storage_directory();
    let logs_before = persistence_in(&stopped.path).storage_directory();
    fs::remove_dir_all(&logs_after).unwrap();
    copy_directory(&logs_before, &logs_after).unwrap();

    check_it_reaches_the_tip_of(&branches.heavier, &back.path);
}

/// The disk changed a byte of the coins kept: the node says so, and never writes a coin that may be false.
#[test]
fn breaking_coins_kept_that_no_longer_read_are_refused() {
    let branches = TwoBranches::forking_under(7);
    let stopped = stopped_on("damaged", &branches.first);
    let storage_directory = persistence_in(&stopped.path).storage_directory();
    let mut logs: Vec<PathBuf> = fs::read_dir(&storage_directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("spent-since-")
        })
        .collect();
    logs.sort_unstable();
    let last_log = logs.last().unwrap();
    let mut bytes = fs::read(last_log).unwrap();
    let last_position = bytes.len() - 1;
    bytes[last_position] ^= 1;
    fs::write(last_log, bytes).unwrap();

    let (address, _peer) = serve(&branches.heavier, PeerBehaviour::Honest);
    let node = RunningNode::start(&stopped.path, vec![address], LARGE_CACHE_BYTES);
    let refusal = node.thread.join().unwrap().unwrap_err();

    assert!(
        refusal
            .to_string()
            .contains("the coins spent by the block at height 2100"),
        "{refusal}"
    );
    assert_eq!(height_of_state(&stopped.path), Some(LAST_CONNECTED));
}

/// Deeper than the coins kept: the node says how to start over, and starting over so works.
#[test]
fn breaking_a_branch_from_too_far_under_says_how_to_start_over() {
    /// After the first state that lets go of the first log.
    const FAR_CONNECTED: u32 = 3_400;
    const FAR_TIP: u32 = 6_000;
    let mut first = RegtestChain::new();
    mine_spending_blocks(&mut first, FAR_TIP, FIRST_BRANCH_SPEND_AGE);
    let mut heavier = first.first_blocks(1_000);
    mine_spending_blocks(&mut heavier, FAR_TIP + 50, HEAVIER_BRANCH_SPEND_AGE);
    let (address, _peer) = serve(&first, PeerBehaviour::StopsAt(FAR_CONNECTED + 1));
    let directory = TestDirectory::new("too-far-under");
    let node = RunningNode::start(&directory.path, vec![address], 0);
    node.wait_for(FAR_CONNECTED);
    node.stop();

    let (heavier_address, _heavier_peer) = serve(&heavier, PeerBehaviour::Honest);
    let node_refused =
        RunningNode::start(&directory.path, vec![heavier_address], LARGE_CACHE_BYTES);
    let refusal = node_refused.thread.join().unwrap().unwrap_err().to_string();
    let advice = format!(
        "another branch has become the best chain, from a block under height 2016: this node prunes, and keeps nothing to go back that far.\nTo follow it, stop the node, remove the folders blocks and chainstate of {}, leave the wallets, and start again: the node downloads and validates the chain anew.",
        directory.path.display()
    );
    assert!(refusal.ends_with(&advice), "{refusal}");
    assert_eq!(height_of_state(&directory.path), Some(FAR_CONNECTED));

    for folder in ["blocks", "chainstate"] {
        fs::remove_dir_all(directory.path.join(folder)).unwrap();
    }
    check_it_reaches_the_tip_of(&heavier, &directory.path);
}

/// The first branch, the heavier one here, holds a block that breaks a rule: the node leaves it for the other, without
/// being started again.
#[test]
fn passing_a_chain_that_turns_out_invalid_is_left_for_the_other_one() {
    let mut branches = TwoBranches::forking_under(300);
    let connected = usize::try_from(LAST_CONNECTED).unwrap();
    let mut invalid = branches.first.first_blocks(connected + 1);
    invalid.mine_claiming_height(1);
    invalid.mine_empty_blocks(HEAVIER_BRANCH_TIP + 50 - LAST_CONNECTED);
    branches.first = invalid;
    let (first_address, _first_peer) = serve(&branches.first, PeerBehaviour::Honest);
    let (second_address, _second_peer) = serve(&branches.heavier, PeerBehaviour::Honest);

    let directory = TestDirectory::new("invalid-branch");
    let node = RunningNode::start(&directory.path, vec![first_address, second_address], 0);
    node.wait_for(HEAVIER_BRANCH_TIP);
    node.stop();

    check_coins_of(&directory.path, &branches.heavier.blocks);
}

/// Without another branch, a node stopped among the blocks it leaves out goes on from its state, and keeps no coin of its
/// way once at the tip.
#[test]
fn neutral_a_node_that_starts_again_on_the_same_chain_goes_on() {
    let branches = TwoBranches::forking_under(1);
    let killed = killed_on("same-chain", &branches.first);

    check_it_reaches_the_tip_of(&branches.first, &killed.path);

    let storage_directory = persistence_in(&killed.path).storage_directory();
    let kept = fs::read_dir(storage_directory).unwrap().any(|entry| {
        let name = entry.unwrap().file_name();
        name.to_string_lossy().starts_with("spent-since-")
    });
    assert!(!kept);
}

/// What these tests stand on: files copied while they change are those of one instant, never one of before a write beside
/// one of after it.
#[test]
fn derived_files_copied_while_they_change_are_those_of_one_instant() {
    const WRITES: u32 = 300;
    let source = TestDirectory::new("changing");
    let [blocks, state, being_written] =
        ["blocks", "state", "being-written"].map(|name| source.path.join(name));
    // As the node does: on Windows, a file that is being copied is not removed at once.
    let append = |path: &Path| {
        let mut file =
            held_files::open_with(File::options().create(true).append(true), path).unwrap();
        file.write_all(b"1").unwrap();
    };
    append(&blocks);
    append(&state);
    let copy = TestDirectory::new("of-one-instant");
    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..WRITES {
                append(&being_written);
                append(&blocks);
                thread::sleep(Duration::from_millis(1));
                append(&state);
                held_files::remove_file(&being_written).unwrap();
            }
        });
        copy_once_at_rest(&source.path, &copy.path, PATIENCE);
    });

    let size_of = |name: &str| fs::metadata(copy.path.join(name)).unwrap().len();
    let is_between_writes = !copy.path.join("being-written").exists();
    assert!(size_of("blocks") >= size_of("state"));
    assert!(!is_between_writes || size_of("blocks") == size_of("state"));
}
