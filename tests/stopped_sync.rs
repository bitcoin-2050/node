//! A node stopped before its first synchronisation is over keeps what it was given: the blocks in
//! order validated, those ahead of their turn, the headers.
mod support;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::archive::served_history::ServedHistory;
use bitcoin2050::chain::ChainName;
use bitcoin2050::follow::{
    FollowError, FollowOptions, FollowSetup, FollowUntil, Following, NodeInterfaces, StopRequest,
    sync_and_follow_with_local_addresses,
};
use bitcoin2050::kept_blocks::KeptBlocks;
use bitcoin2050::local_address::LocalAddressPolicy;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::requests::{LocalRequest, LocalRequests, PeerSummary};
use bitcoin2050::state::UtxoState;
use bitcoin2050::sync::{
    NamedPeers, PeerSource, Persistence, REQUEST_GROUP_BLOCKS, SyncError, SyncRequest, SyncTarget,
};
use bitcoin2050_validation::ScriptVerifier;
use support::{
    PeerBehaviour, RegtestChain, TestDirectory, coins_on_disk, expected_coins, serve,
    serve_counting_blocks_once_told, serve_first_headers, test_options,
};

/// Generous on purpose: a loaded machine is slow, and no assertion depends on it.
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(5);
const TEST_THREADS: usize = 2;
const TIP_HEIGHT: u32 = 100;

/// A node that syncs, then follows, on a thread of its own.
struct RunningNode {
    chain: PublishedChain,
    requests: LocalRequests,
    thread: JoinHandle<Result<(), FollowError>>,
}

impl RunningNode {
    fn start(persistence: &Persistence, peers: Vec<SocketAddr>) -> RunningNode {
        let chain = PublishedChain::new(ChainName::Regtest, None);
        let requests = LocalRequests::new();
        let interfaces = NodeInterfaces {
            chain: chain.clone(),
            requests: requests.clone(),
            mining: None,
            notifications: Vec::new(),
        };
        let persistence = persistence.clone();
        let thread = thread::spawn(move || run_node(&persistence, peers, interfaces));
        RunningNode {
            chain,
            requests,
            thread,
        }
    }

    /// The peers as `getpeerinfo` shows them; none before the sync takes requests.
    fn peers(&self) -> Vec<PeerSummary> {
        self.requests
            .ask(|reply| LocalRequest::Peers { reply })
            .unwrap_or_default()
    }

    /// Asks the node to stop, as the RPC's `stop` or a signal, and waits for its end.
    fn stop(self) -> Result<(), FollowError> {
        self.requests.send(LocalRequest::Stop).unwrap();
        self.thread.join().unwrap()
    }

    /// Waits for the node to stand at `height`, then stops it.
    fn stop_at(self, height: u32) {
        wait_until("the tip", || {
            self.chain.tip().is_some_and(|tip| tip.height == height)
        });
        self.stop().unwrap();
    }
}

fn run_node(
    persistence: &Persistence,
    peers: Vec<SocketAddr>,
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
    let mut options = test_options(TEST_THREADS);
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

fn wait_until(awaited: &str, mut is_met: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !is_met() {
        assert!(Instant::now() < deadline, "{awaited} never came");
        thread::sleep(POLL);
    }
}

fn persistence_in(directory: &TestDirectory) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: std::num::NonZeroUsize::new(1_000).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

fn chain_of(tip_height: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(tip_height);
    chain
}

/// The state on disk: its height, and whether its coins are exactly `chain`'s up to there. The
/// genesis block's, which has none, when no state was written yet.
fn state_of(persistence: &Persistence, chain: &RegtestChain) -> (u32, bool) {
    let checkpoint = PagedUtxoState::read_checkpoint(persistence, ChainName::Regtest).unwrap();
    let Some(checkpoint) = checkpoint else {
        return (0, true);
    };
    let block_count = usize::try_from(checkpoint.tip.height).unwrap() + 1;
    let is_exact = coins_on_disk(&checkpoint.set) == expected_coins(&chain.blocks[..block_count]);
    (checkpoint.tip.height, is_exact)
}

/// Syncs `persistence` to `chain`'s tip from an honest peer; the blocks it asked for.
fn blocks_asked_to_finish(persistence: &Persistence, chain: &RegtestChain) -> usize {
    let (address, peer) = serve(chain, PeerBehaviour::Honest);
    RunningNode::start(persistence, vec![address]).stop_at(chain.tip_height());
    peer.join().sent_block_count
}

fn is_stopped_before_the_tip(outcome: &Result<(), FollowError>) -> bool {
    matches!(outcome, Err(FollowError::Sync(SyncError::StopRequested)))
}

/// Whether the state on disk stands at `last_height` or below, on `chain`'s very coins.
fn stands_exactly_at_most_at(
    persistence: &Persistence,
    chain: &RegtestChain,
    last_height: u32,
) -> bool {
    let (height, is_exact) = state_of(persistence, chain);
    height <= last_height && is_exact
}

/// Every block received before the stop is kept, validated or not: the next start asks for the
/// others alone.
#[test]
fn passing_a_sync_stopped_halfway_keeps_the_blocks_it_received() {
    const FIRST_MISSING_HEIGHT: u32 = 60;
    let chain = chain_of(TIP_HEIGHT);
    let directory = TestDirectory::new("stopped-halfway");
    let persistence = persistence_in(&directory);
    let (address, peer) = serve(&chain, PeerBehaviour::StopsAt(FIRST_MISSING_HEIGHT));
    let node = RunningNode::start(&persistence, vec![address]);
    wait_until("the blocks before the missing one", || {
        let peers = node.peers();
        let in_flight = peers.first().map(|summary| &summary.in_flight_heights);
        in_flight.is_some_and(|heights| heights.first() == Some(&FIRST_MISSING_HEIGHT))
    });

    let outcome = node.stop();

    assert!(is_stopped_before_the_tip(&outcome), "{outcome:?}");
    drop(peer);
    let last_received_height = FIRST_MISSING_HEIGHT - 1;
    assert!(stands_exactly_at_most_at(
        &persistence,
        &chain,
        last_received_height
    ));
    let missing_count = usize::try_from(TIP_HEIGHT - FIRST_MISSING_HEIGHT + 1).unwrap();
    assert_eq!(blocks_asked_to_finish(&persistence, &chain), missing_count);
    assert_eq!(state_of(&persistence, &chain), (TIP_HEIGHT, true));
}

/// Two peers share the line, and the one asked for the first blocks sends none: every block of the
/// other waits for them. Kept over the stop, none is asked again. The other peer does not give the
/// first ones either once they are late and asked of it: they are all that is missing, for as long
/// as the stop takes to come.
#[test]
fn breaking_the_blocks_ahead_of_a_silent_peer_are_not_asked_again() {
    // What two peers are asked for at first: nothing is left to ask of the silent one later.
    let tip_height = 2 * u32::try_from(REQUEST_GROUP_BLOCKS.get()).unwrap();
    let chain = chain_of(tip_height);
    let directory = TestDirectory::new("stopped-ahead");
    let persistence = persistence_in(&directory);
    let (silent_address, silent_peer) = serve(&chain, PeerBehaviour::StopsAt(1));
    let (first_blocks_asked, may_answer) = channel();
    let (late_address, late_peer, sent_count) =
        serve_counting_blocks_once_told(&chain, PeerBehaviour::Honest, may_answer);
    let node = RunningNode::start(&persistence, vec![silent_address, late_address]);
    let mut kept_heights = Vec::new();
    wait_until("the silent peer asked for the first blocks", || {
        let peers = node.peers();
        kept_heights = peers
            .first()
            .map_or_else(Vec::new, |silent| silent.in_flight_heights.clone());
        kept_heights.first() == Some(&1)
    });
    first_blocks_asked.send(kept_heights.clone()).unwrap();
    let ahead_count = usize::try_from(tip_height).unwrap() - kept_heights.len();
    wait_until("every block but those", || {
        let peers = node.peers();
        // What the late peer sent has come: it owes none that it gives.
        let has_all_come = peers.get(1).is_some_and(|late| {
            let mut owed = late.in_flight_heights.iter();
            owed.all(|height| kept_heights.contains(height))
        });
        has_all_come && sent_count.load(Ordering::SeqCst) == ahead_count
    });

    let outcome = node.stop();

    assert!(is_stopped_before_the_tip(&outcome), "{outcome:?}");
    drop((silent_peer, late_peer));
    assert!(ahead_count > 0);
    let asked_again = blocks_asked_to_finish(&persistence, &chain);
    assert_eq!(asked_again, kept_heights.len());
    assert_eq!(state_of(&persistence, &chain), (tip_height, true));
}

/// A file of kept blocks that holds something else costs nothing: every block is asked of the
/// peers, and the file goes.
#[test]
fn neutral_a_damaged_file_of_kept_blocks_changes_nothing() {
    let chain = chain_of(20);
    let directory = TestDirectory::new("stopped-damaged");
    let persistence = persistence_in(&directory);
    let kept = KeptBlocks::in_directory(&directory.path);
    let mut writer = kept.start().unwrap();
    writer.add(b"not a block").unwrap();
    let mut altered = chain.block_bytes()[5].clone();
    let last_byte = altered.last_mut().unwrap();
    *last_byte ^= 1;
    writer.add(&altered).unwrap();
    writer.finish().unwrap();

    assert_eq!(blocks_asked_to_finish(&persistence, &chain), 20);

    assert!(!kept.path().exists());
    assert_eq!(state_of(&persistence, &chain), (20, true));
}

/// The headers that came before the stop are in the block index: the next start asks for those
/// after them.
#[test]
fn inverse_the_headers_received_are_not_asked_again() {
    const FIRST_ANSWER_HEADERS: usize = 2_000;
    const TIP_HEADERS: u32 = 2_500;
    let chain = chain_of(TIP_HEADERS);
    let directory = TestDirectory::new("stopped-headers");
    let persistence = persistence_in(&directory);
    let (address, peer, unanswered_count) = serve_first_headers(&chain, FIRST_ANSWER_HEADERS);
    let node = RunningNode::start(&persistence, vec![address]);
    wait_until("the request for the headers after the first ones", || {
        unanswered_count.load(Ordering::SeqCst) > 0
    });
    // Answered by the loop that waits for the next headers: the first ones are in the chain.
    assert_eq!(node.peers().len(), 1);

    let outcome = node.stop();

    assert!(is_stopped_before_the_tip(&outcome), "{outcome:?}");
    drop(peer);
    let (next_address, next_peer) = serve(&chain, PeerBehaviour::Honest);
    RunningNode::start(&persistence, vec![next_address]).stop_at(TIP_HEADERS);
    let sent_headers = next_peer.join().sent_header_count;
    assert!(
        sent_headers < FIRST_ANSWER_HEADERS,
        "{sent_headers} headers sent, though {FIRST_ANSWER_HEADERS} were held"
    );
}

/// Stopped again and again, each time after a few blocks more, the node advances at each start, and
/// ends with the very coins of a sync never stopped.
#[test]
fn derived_a_node_stopped_at_every_start_still_reaches_the_tip() {
    const BLOCKS_A_START: u32 = 7;
    let chain = chain_of(30);
    let directory = TestDirectory::new("stopped-often");
    let persistence = persistence_in(&directory);
    let mut first_missing_height = 1 + BLOCKS_A_START;
    while first_missing_height <= chain.tip_height() {
        let (address, peer) = serve(&chain, PeerBehaviour::StopsAt(first_missing_height));
        let node = RunningNode::start(&persistence, vec![address]);
        wait_until("the blocks of this start", || {
            let peers = node.peers();
            let in_flight = peers.first().map(|summary| &summary.in_flight_heights);
            in_flight.is_some_and(|heights| heights.first() == Some(&first_missing_height))
        });
        let outcome = node.stop();
        assert!(is_stopped_before_the_tip(&outcome), "{outcome:?}");
        assert_eq!(peer.join().sent_block_count, 7);
        let last_received_height = first_missing_height - 1;
        assert!(stands_exactly_at_most_at(
            &persistence,
            &chain,
            last_received_height
        ));
        first_missing_height += BLOCKS_A_START;
    }

    assert_eq!(blocks_asked_to_finish(&persistence, &chain), 2);

    assert_eq!(state_of(&persistence, &chain), (30, true));
}

/// A node stopped with all the headers of `chain`, and its blocks up to `last_height`.
fn stop_with_every_header(persistence: &Persistence, chain: &RegtestChain, last_height: u32) {
    let first_missing_height = last_height + 1;
    let (address, peer) = serve(chain, PeerBehaviour::StopsAt(first_missing_height));
    let node = RunningNode::start(persistence, vec![address]);
    wait_until("the blocks before the missing one", || {
        let peers = node.peers();
        let in_flight = peers.first().map(|summary| &summary.in_flight_heights);
        in_flight.is_some_and(|heights| heights.first() == Some(&first_missing_height))
    });
    let outcome = node.stop();
    assert!(is_stopped_before_the_tip(&outcome), "{outcome:?}");
    drop(peer);
}

/// The headers kept go past the chain of the only peer there is: the node takes the blocks it has,
/// and keeps it, instead of asking it for one it lacks.
#[test]
fn breaking_a_peer_below_the_headers_kept_gives_its_blocks_and_is_not_left() {
    const PEER_HEIGHT: u32 = 29;
    let chain = chain_of(32);
    let directory = TestDirectory::new("stopped-behind");
    let persistence = persistence_in(&directory);
    stop_with_every_header(&persistence, &chain, 20);
    let peers_chain = chain.first_blocks(usize::try_from(PEER_HEIGHT).unwrap() + 1);
    let (address, peer) = serve(&peers_chain, PeerBehaviour::Honest);

    let node = RunningNode::start(&persistence, vec![address]);
    wait_until("the peer's tip", || {
        node.chain
            .tip()
            .is_some_and(|tip| tip.height == PEER_HEIGHT)
    });
    let is_peer_kept = node.peers().len() == 1;
    let outcome = node.stop();

    assert!(is_peer_kept);
    drop((outcome, peer));
    assert_eq!(state_of(&persistence, &chain), (PEER_HEIGHT, true));
}

/// The only peer follows another chain, of more work than the state and less than the headers kept:
/// the node goes to it, which downloads any chain of more work than its own.
#[test]
fn inverse_a_peer_on_another_chain_than_the_headers_kept_is_followed() {
    let common = chain_of(20);
    let mut first = common.clone();
    first.mine_empty_blocks(12);
    let mut other = common.clone();
    let later_time = common.blocks[20].header.time + 1;
    other.mine_at_time(later_time);
    other.mine_empty_blocks(5);
    let directory = TestDirectory::new("stopped-other-chain");
    let persistence = persistence_in(&directory);
    stop_with_every_header(&persistence, &first, 22);

    assert!(blocks_asked_to_finish(&persistence, &other) >= 6);

    assert_eq!(state_of(&persistence, &other), (26, true));
}
