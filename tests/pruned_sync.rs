//! What a node that prunes writes of the blocks it connects on its way to the tip: those somebody reads, and no other.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin::{Amount, ScriptBuf, TxOut};
use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::arguments::PruneTarget;
use bitcoin2050::chain::ChainName;
use bitcoin2050::coins_cache::CoinsCacheBudget;
use bitcoin2050::follow::{
    FollowError, FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces, StopRequest,
    sync_and_follow_with_local_addresses,
};
use bitcoin2050::last_blocks_check::DEFAULT_CHECK_BLOCKS;
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::{PruneLockHolder, PublishedChain};
use bitcoin2050::services::requests::{AddNodeCommand, LocalRequest, LocalRequests};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::prune::MIN_BLOCKS_TO_KEEP;
use bitcoin2050::sync::{
    BlockFileSize, NamedPeers, PeerSource, Persistence, SyncError, SyncOptions, SyncRequest,
    SyncTarget,
};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_validation::ScriptVerifier;
use support::{
    CoinbaseClaim, PeerBehaviour, RegtestChain, TestDirectory, copy_directory, copy_once_at_rest,
    serve, spend, test_options,
};

/// Generous on purpose: no assertion depends on it. Built without optimisation for x86-64, the node takes 10 ms
/// to pack a block, thirty times what it takes once optimised, and the tests of this file share the processor.
const PATIENCE: Duration = Duration::from_mins(5);
const POLL: Duration = Duration::from_millis(20);
const TEST_THREADS: usize = 2;
const TIP_HEIGHT: u32 = 4_000;
/// A target that some 2,000 blocks of a coinbase alone fill, counted at half their size.
const SMALL_TARGET_BYTES: u64 = 150_000;
/// Blocks heavy enough for a target larger than what pruning leaves free in its files.
const HEAVY_BLOCK_BYTES: usize = 16_000;
const HEAVY_TARGET_BYTES: u64 = 24 * 1024 * 1024;
/// A chunk of a block file and one of an undo file.
const ROOM_FOR_THE_NEXT_CHUNKS_BYTES: u64 = 17 * 1024 * 1024;
/// Blocks between a coinbase and the block that spends it: enough for it to be mature.
const SPEND_AGE: u32 = 100;
/// Under it, nothing of a regtest chain of small files is pruned.
const PRUNE_AFTER_HEIGHT: u32 = 100;
/// The last block that the peer of some tests gives: among those left out.
const STOP_HEIGHT: u32 = 1_400;

/// A node that syncs, then follows, on a thread of its own.
struct RunningNode {
    chain: PublishedChain,
    requests: LocalRequests,
    thread: JoinHandle<Result<(), FollowError>>,
}

impl RunningNode {
    fn start(directory: &TestDirectory, peer: SocketAddr, options: &SyncOptions) -> RunningNode {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        RunningNode::start_publishing_on(chain, directory, peer, options)
    }

    fn start_publishing_on(
        chain: PublishedChain,
        directory: &TestDirectory,
        peer: SocketAddr,
        options: &SyncOptions,
    ) -> RunningNode {
        let requests = LocalRequests::new();
        let interfaces = NodeInterfaces {
            chain: chain.clone(),
            requests: requests.clone(),
            mining: None,
            notifications: Vec::new(),
        };
        let persistence = persistence_in(&directory.path);
        let options = *options;
        let thread = thread::spawn(move || run_node(&persistence, peer, &options, interfaces));
        RunningNode {
            chain,
            requests,
            thread,
        }
    }

    fn wait_for(&self, height: u32) {
        let deadline = Instant::now() + PATIENCE;
        while self.chain.tip().is_none_or(|tip| tip.height < height) {
            assert!(!self.thread.is_finished(), "the node ended by itself");
            assert!(Instant::now() < deadline, "block {height} never came");
            thread::sleep(POLL);
        }
    }

    fn add_peer(&self, address: SocketAddr) {
        let added = self.requests.ask(|reply| LocalRequest::AddNode {
            text: address.to_string(),
            node: address.into(),
            command: AddNodeCommand::Add,
            transport: None,
            reply,
        });
        added.unwrap().unwrap();
    }

    /// Stopped in the middle of its sync, it says so.
    fn stop(self) {
        self.requests.send(LocalRequest::Stop).unwrap();
        self.end_of_its_sync();
    }

    /// Waits for the end of a node asked to stop: it met no error.
    fn end_of_its_sync(self) {
        match self.thread.join().unwrap() {
            Ok(()) | Err(FollowError::Sync(SyncError::StopRequested)) => {}
            Err(error) => panic!("{error}"),
        }
    }
}

fn run_node(
    persistence: &Persistence,
    peer: SocketAddr,
    options: &SyncOptions,
    interfaces: NodeInterfaces,
) -> Result<(), FollowError> {
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer.into()]),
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
    let verifier = ScriptVerifier::new();
    sync_and_follow_with_local_addresses::<PagedUtxoState>(
        &request,
        persistence,
        &verifier,
        *options,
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

fn pruning_options() -> SyncOptions {
    let mut options = SyncOptions {
        prune: Some(PruneTarget::of_bytes(SMALL_TARGET_BYTES)),
        block_file_size: BlockFileSize::FastPrune,
        ..test_options(TEST_THREADS)
    };
    options.named_peers = NamedPeers::DialledForEver;
    options
}

fn chain_to_the_tip() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(TIP_HEIGHT);
    chain
}

/// The stretches of blocks that the node of `directory` holds, each block with its undo data.
fn heights_written(chain: &RegtestChain, directory: &Path) -> Vec<RangeInclusive<u32>> {
    let storage_directory = persistence_in(directory).storage_directory();
    let storage = NodeStorage::open(&storage_directory, NetworkMagic::REGTEST).unwrap();
    let mut stretches: Vec<RangeInclusive<u32>> = Vec::new();
    for height in 1..=TIP_HEIGHT {
        let block_hash = chain.tip_at(height).block_hash;
        let entry = storage.index().entry(&block_hash);
        if entry.is_some_and(|known| known.block_position.is_some()) {
            storage.read_undo(&block_hash).unwrap();
            match stretches.last_mut() {
                Some(last) if *last.end() + 1 == height => *last = *last.start()..=height,
                _ => stretches.push(height..=height),
            }
        }
    }
    stretches
}

/// A node of `options` that a peer took to [`STOP_HEIGHT`], stopped there; what its chain said meanwhile.
fn stop_in_the_middle(
    chain: &RegtestChain,
    directory: &TestDirectory,
    publication: PublishedChain,
    options: &SyncOptions,
) -> PublishedChain {
    let (address, _peer) = serve(chain, PeerBehaviour::StopsAt(STOP_HEIGHT + 1));
    let node = RunningNode::start_publishing_on(publication, directory, address, options);
    node.wait_for(STOP_HEIGHT);
    let published = node.chain.clone();
    node.stop();
    published
}

#[test]
fn passing_far_from_the_tip_only_the_blocks_that_the_next_start_reads_are_written() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("pruned-sync");
    let unread = PublishedChain::new(ChainName::Regtest, None);

    let published = stop_in_the_middle(&chain, &directory, unread, &pruning_options());

    let first_written = STOP_HEIGHT + 1 - DEFAULT_CHECK_BLOCKS;
    assert_eq!(
        heights_written(&chain, &directory.path),
        [1..=PRUNE_AFTER_HEIGHT, first_written..=STOP_HEIGHT]
    );
    // Each block has one transaction, its coinbase: those left out are counted too.
    let counted = published.chain_transaction_count_at(STOP_HEIGHT, |_| None);
    assert_eq!(counted, u64::from(STOP_HEIGHT) + 1);
    assert!(published.are_blocks_left_out());
}

/// It says the height of its last state alone, which a cut never takes back.
#[test]
fn neutral_a_node_that_does_not_prune_writes_every_block() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("whole-sync");
    let (address, _peer) = serve(&chain, PeerBehaviour::Honest);
    let options = SyncOptions {
        prune: None,
        ..pruning_options()
    };

    let node = RunningNode::start(&directory, address, &options);
    node.wait_for(TIP_HEIGHT);
    let are_blocks_left_out = node.chain.are_blocks_left_out();
    node.stop();

    let every_height = 1..=TIP_HEIGHT;
    assert_eq!(heights_written(&chain, &directory.path), [every_height]);
    assert!(!are_blocks_left_out);
}

/// An index asks before the first block: every block is written, and pruned as ever.
#[test]
fn inverse_a_reader_of_every_block_has_every_block_written() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("indexed-sync");
    let indexed = PublishedChain::new(ChainName::Regtest, None);
    indexed.blocks_wanted().want_every_block();

    stop_in_the_middle(&chain, &directory, indexed, &pruning_options());

    let written = heights_written(&chain, &directory.path);
    let last_written = written.last().unwrap();
    assert!(
        *last_written.start() <= STOP_HEIGHT - MIN_BLOCKS_TO_KEEP,
        "{written:?}"
    );
    assert_eq!(*last_written.end(), STOP_HEIGHT);
}

/// A wallet given old keys in the middle of the sync: it reads every block after the tip it was shown, and the tip shown
/// is the last block connected, though no state is written yet.
#[test]
fn derived_a_reader_that_comes_in_the_middle_finds_every_block_above_the_tip_it_sees() {
    /// Few enough blocks later for none of them to be pruned.
    const LATER_HEIGHT: u32 = STOP_HEIGHT + 200;
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("sync-with-a-late-reader");
    let (first_address, _first_peer) = serve(&chain, PeerBehaviour::StopsAt(STOP_HEIGHT + 1));
    let shorter = chain.first_blocks(usize::try_from(LATER_HEIGHT + 1).unwrap());
    let (second_address, _second_peer) = serve(&shorter, PeerBehaviour::Honest);

    let node = RunningNode::start(&directory, first_address, &pruning_options());
    node.wait_for(STOP_HEIGHT);
    let tip = node.chain.tip().unwrap();
    node.chain
        .blocks_wanted()
        .want_from(i64::from(tip.header.time));
    node.add_peer(second_address);
    node.wait_for(LATER_HEIGHT);
    node.stop();

    assert_eq!(tip.height, STOP_HEIGHT);
    let written = heights_written(&chain, &directory.path);
    let last_written = written.last().unwrap();
    assert!(*last_written.start() <= tip.height + 1, "{written:?}");
    assert_eq!(*last_written.end(), LATER_HEIGHT);
}

/// Mines blocks of [`HEAVY_BLOCK_BYTES`] or so, each spending an old coinbase.
fn chain_of_heavy_blocks() -> RegtestChain {
    let mut chain = RegtestChain::new();
    while chain.tip_height() < TIP_HEIGHT {
        let height = chain.tip_height() + 1;
        let spends = match height.checked_sub(SPEND_AGE) {
            Some(spent_height) if spent_height > 0 => {
                let padding = TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(padding_script(height)),
                };
                let spent = [chain.coinbase_outpoint(spent_height)];
                vec![spend(&spent, vec![padding])]
            }
            _ => Vec::new(),
        };
        chain.mine(spends, CoinbaseClaim::Subsidy);
    }
    chain
}

/// An `OP_RETURN` and bytes that do not compress.
fn padding_script(height: u32) -> Vec<u8> {
    let mut state = u64::from(height) << 32 | 0x9e37_79b9;
    let mut script = vec![0x6a];
    while script.len() < HEAVY_BLOCK_BYTES {
        // Xorshift, of 64 bits.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        script.extend_from_slice(&state.to_le_bytes());
    }
    script
}

/// What the node tells its peers it has, it has: at the tip, its last 288 blocks and its whole target, with the undo data.
#[test]
fn derived_at_the_tip_the_last_blocks_and_the_whole_target_are_there() {
    let chain = chain_of_heavy_blocks();
    let directory = TestDirectory::new("target-at-the-tip");
    let (address, _peer) = serve(&chain, PeerBehaviour::Honest);
    let options = SyncOptions {
        prune: Some(PruneTarget::of_bytes(HEAVY_TARGET_BYTES)),
        ..pruning_options()
    };

    let node = RunningNode::start(&directory, address, &options);
    node.wait_for(TIP_HEIGHT);
    let are_blocks_left_out = node.chain.are_blocks_left_out();
    node.stop();

    assert!(!are_blocks_left_out);
    let written = heights_written(&chain, &directory.path);
    let last_written = written.last().unwrap();
    assert_eq!(*last_written.end(), TIP_HEIGHT);
    assert!(
        *last_written.start() <= TIP_HEIGHT - MIN_BLOCKS_TO_KEEP,
        "{written:?}"
    );
    let storage_directory = persistence_in(&directory.path).storage_directory();
    let storage = NodeStorage::open(&storage_directory, NetworkMagic::REGTEST).unwrap();
    let held_bytes = storage.current_usage_bytes();
    // Pruning leaves room for the next chunks of its files.
    let least_held_bytes = HEAVY_TARGET_BYTES - ROOM_FOR_THE_NEXT_CHUNKS_BYTES;
    assert!(
        held_bytes >= least_held_bytes - 2 * 64 * 1024,
        "{held_bytes} bytes"
    );
}

/// What a file of blocks, or of undo data, holds at most.
const SMALL_FILE_BYTES: u64 = 64 * 1024;
/// The files may pass their target while a state is written, not by a quarter of it.
const MOST_FILES_BYTES: u64 = HEAVY_TARGET_BYTES / 4 * 5;

/// The most that the files of `directory` take until `node` has the block at `height`. Each has room for the next records at its end, which is not
/// counted.
fn most_bytes_of_the_files_until(
    height: u32,
    node: &RunningNode,
    directory: &TestDirectory,
) -> u64 {
    let storage_directory = persistence_in(&directory.path).storage_directory();
    let mut most_bytes = 0;
    while node.chain.tip().is_none_or(|tip| tip.height < height) {
        assert!(!node.thread.is_finished(), "the node ended by itself");
        let mut files_bytes = 0;
        for file in fs::read_dir(&storage_directory).into_iter().flatten() {
            let file = file.unwrap();
            let is_numbered = file.file_name().to_string_lossy().ends_with(".dat");
            // One that is pruned meanwhile takes nothing.
            let length_bytes = file.metadata().map_or(0, |found| found.len());
            if is_numbered {
                files_bytes += length_bytes.min(SMALL_FILE_BYTES);
            }
        }
        most_bytes = most_bytes.max(files_bytes);
        thread::sleep(POLL);
    }
    most_bytes
}

fn options_of_a_heavy_target() -> SyncOptions {
    SyncOptions {
        prune: Some(PruneTarget::of_bytes(HEAVY_TARGET_BYTES)),
        ..pruning_options()
    }
}

/// No file goes before the state is written, and the blocks of the end of a sync are not heavy enough to have it written on their account.
#[test]
fn breaking_the_files_stay_near_their_target_while_the_blocks_come() {
    let chain = chain_of_heavy_blocks();
    let directory = TestDirectory::new("target-on-the-way");
    let (address, _peer) = serve(&chain, PeerBehaviour::Honest);

    let node = RunningNode::start(&directory, address, &options_of_a_heavy_target());
    let most_bytes = most_bytes_of_the_files_until(TIP_HEIGHT, &node, &directory);
    node.stop();

    assert!(most_bytes <= MOST_FILES_BYTES, "{most_bytes} bytes");
}

/// The same for a node at the tip, that takes two thousand blocks at once as its network comes back, more than a target of them: the next write of its state is minutes
/// away.
#[test]
fn inverse_the_files_stay_near_their_target_when_a_network_comes_back() {
    const HEIGHT_WHEN_IT_WENT: u32 = TIP_HEIGHT - 2_000;
    let chain = chain_of_heavy_blocks();
    let shorter = chain.first_blocks(usize::try_from(HEIGHT_WHEN_IT_WENT + 1).unwrap());
    let directory = TestDirectory::new("target-after-an-outage");
    let (first_address, _first_peer) = serve(&shorter, PeerBehaviour::Honest);
    let (second_address, _second_peer) = serve(&chain, PeerBehaviour::Honest);
    let node = RunningNode::start(&directory, first_address, &options_of_a_heavy_target());
    node.wait_for(HEIGHT_WHEN_IT_WENT);

    node.add_peer(second_address);
    let most_bytes = most_bytes_of_the_files_until(TIP_HEIGHT, &node, &directory);
    node.stop();

    assert!(most_bytes <= MOST_FILES_BYTES, "{most_bytes} bytes");
}

/// A backup copies the files of a node that starts, writes its state after each batch, prunes and stops: Windows keeps
/// each file from the node while it is copied.
#[cfg(windows)]
#[test]
fn passing_a_node_reaches_the_tip_while_a_backup_copies_its_files() {
    const BLOCKS_BETWEEN_STARTS: usize = 400;
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("backed-up");
    let backup = TestDirectory::new("backup");
    let options = SyncOptions {
        coins_cache: CoinsCacheBudget::of_bytes(0),
        ..pruning_options()
    };
    fs::create_dir_all(&directory.path).unwrap();
    let copies = BackupLoop::start(&directory.path, &backup.path);

    for height in (0..=TIP_HEIGHT).step_by(BLOCKS_BETWEEN_STARTS).skip(1) {
        let (address, _peer) = serve(&chain, PeerBehaviour::Honest);
        let node = RunningNode::start(&directory, address, &options);
        node.wait_for(height);
        node.stop();
    }

    assert!(copies.stop() > 0);
    assert_eq!(height_of_state(&directory.path), Some(TIP_HEIGHT));
}

/// `robocopy`, which Windows has, copying a directory again and again.
#[cfg(windows)]
struct BackupLoop {
    is_over: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: JoinHandle<usize>,
}

#[cfg(windows)]
impl BackupLoop {
    fn start(source: &Path, destination: &Path) -> BackupLoop {
        let is_over = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is_asked = std::sync::Arc::clone(&is_over);
        let mut copy = std::process::Command::new("robocopy");
        // Everything below, a file refused left for the next copy.
        copy.arg(source)
            .arg(destination)
            .args(["/E", "/R:0", "/W:0"]);
        copy.stdout(std::process::Stdio::null());
        let thread = thread::spawn(move || {
            let mut copy_count = 0;
            while !is_asked.load(std::sync::atomic::Ordering::Relaxed) {
                copy.status().unwrap();
                copy_count += 1;
            }
            copy_count
        });
        BackupLoop { is_over, thread }
    }

    /// How many copies were made.
    fn stop(self) -> usize {
        self.is_over
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

/// The height of the state in `directory`; `None` while it is written.
fn height_of_state(directory: &Path) -> Option<u32> {
    let state = PagedUtxoState::open(&persistence_in(directory).chainstate_directory()).ok()??;
    Some(state.written_tip().height)
}

/// Killed among the blocks it does not write, the node finds beside its state those it verifies at its start, and asks
/// for the blocks after them alone.
#[test]
fn breaking_a_node_killed_in_the_middle_goes_on_from_its_last_state() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("killed-sync");
    let (address, _peer) = serve(&chain, PeerBehaviour::StopsAt(STOP_HEIGHT + 1));
    let options = SyncOptions {
        // The state is written after each batch.
        coins_cache: CoinsCacheBudget::of_bytes(0),
        ..pruning_options()
    };
    // Left waiting for its peer for ever: once at rest, its files are those of a killed node.
    let _never_stopped = RunningNode::start(&directory, address, &options);
    let killed = TestDirectory::new("killed-sync-files");
    let deadline = Instant::now() + PATIENCE;
    while height_of_state(&killed.path) != Some(STOP_HEIGHT) {
        assert!(Instant::now() < deadline, "the state is not written");
        thread::sleep(POLL);
        fs::remove_dir_all(&killed.path).ok();
        // A copy cut short by a write of the state is made again.
        copy_directory(&directory.path, &killed.path).ok();
    }
    // That copy may hold a file from before the last writes beside one from after them, which no kill leaves: it is made
    // again, once the node is done with what follows them.
    copy_once_at_rest(&directory.path, &killed.path, PATIENCE);
    let last_written = heights_written(&chain, &killed.path);
    let first_verified = STOP_HEIGHT + 1 - DEFAULT_CHECK_BLOCKS;
    let last_stretch = last_written.last().unwrap();
    assert!(*last_stretch.start() <= first_verified, "{last_stretch:?}");
    assert_eq!(*last_stretch.end(), STOP_HEIGHT);

    let (honest_address, honest_peer) = serve(&chain, PeerBehaviour::Honest);
    let node = RunningNode::start(&killed, honest_address, &pruning_options());
    node.wait_for(TIP_HEIGHT);
    node.stop();

    let blocks_left = usize::try_from(TIP_HEIGHT - STOP_HEIGHT).unwrap();
    assert_eq!(honest_peer.join().sent_block_count, blocks_left);
    assert_eq!(height_of_state(&killed.path), Some(TIP_HEIGHT));
}

/// The last block a wallet has read, far under the others.
const WALLET_HEIGHT: u32 = 200;
/// Longer than the node takes for the rest of the chain.
const STANDS_STILL: Duration = Duration::from_secs(2);

/// A node that prunes, whose wallet has read up to [`WALLET_HEIGHT`] and wants every block.
fn start_with_a_late_wallet(
    directory: &TestDirectory,
    chain: &RegtestChain,
    options: &SyncOptions,
) -> RunningNode {
    let (address, _peer) = serve(chain, PeerBehaviour::Honest);
    let published = PublishedChain::new(ChainName::Regtest, None);
    published.blocks_wanted().want_every_block();
    published.publish_prune_lock(PruneLockHolder::Wallets, Some(WALLET_HEIGHT));
    RunningNode::start_publishing_on(published, directory, address, options)
}

fn waiting_at_once() -> SyncOptions {
    SyncOptions {
        most_unread_bytes: 0,
        ..pruning_options()
    }
}

impl RunningNode {
    /// The height where the node stands still.
    fn height_of_its_wait(&self) -> u32 {
        let deadline = Instant::now() + PATIENCE;
        let mut last_move = (0, Instant::now());
        while last_move.0 == 0 || last_move.1.elapsed() < STANDS_STILL {
            assert!(Instant::now() < deadline, "the node never stands still");
            thread::sleep(POLL);
            let height = self.chain.tip().map_or(0, |tip| tip.height);
            if height != last_move.0 {
                last_move = (height, Instant::now());
            }
        }
        last_move.0
    }
}

/// The disk is not filled for a wallet that reads less fast than the blocks come: they wait for it, and none that it has
/// not read goes.
#[test]
fn breaking_the_sync_waits_for_a_wallet_too_far_behind_then_goes_on() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("late-wallet");
    let node = start_with_a_late_wallet(&directory, &chain, &waiting_at_once());

    let waiting_at = node.height_of_its_wait();
    assert!(waiting_at < TIP_HEIGHT, "{waiting_at}");
    assert!(
        node.chain
            .prune_height()
            .is_none_or(|height| height <= WALLET_HEIGHT)
    );

    node.chain
        .publish_prune_lock(PruneLockHolder::Wallets, Some(TIP_HEIGHT));
    node.wait_for(TIP_HEIGHT);
    assert!(
        node.chain
            .prune_height()
            .is_some_and(|height| height > WALLET_HEIGHT)
    );
    node.stop();
}

/// Its file is refused, or a block does not read: the wallet holds nothing any more.
#[test]
fn derived_the_sync_goes_on_once_the_wallet_it_waits_for_gives_up() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("late-wallet-given-up");
    let node = start_with_a_late_wallet(&directory, &chain, &waiting_at_once());
    assert!(node.height_of_its_wait() < TIP_HEIGHT);

    node.chain
        .publish_prune_lock(PruneLockHolder::Wallets, None);
    node.wait_for(TIP_HEIGHT);
    node.stop();
}

#[test]
fn neutral_under_a_gibibyte_the_blocks_do_not_wait_for_a_wallet() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("late-wallet-with-room");
    let node = start_with_a_late_wallet(&directory, &chain, &pruning_options());
    node.wait_for(TIP_HEIGHT);
    assert!(
        node.chain
            .prune_height()
            .is_none_or(|height| height <= WALLET_HEIGHT)
    );
    node.stop();
}

#[test]
fn inverse_a_node_that_waits_for_a_wallet_stops_when_asked() {
    let chain = chain_to_the_tip();
    let directory = TestDirectory::new("late-wallet-stopped");
    let node = start_with_a_late_wallet(&directory, &chain, &waiting_at_once());
    node.height_of_its_wait();

    node.requests.send(LocalRequest::Stop).unwrap();
    let deadline = Instant::now() + PATIENCE;
    while !node.thread.is_finished() {
        assert!(Instant::now() < deadline, "the node still waits");
        thread::sleep(POLL);
    }
    node.end_of_its_sync();
}
