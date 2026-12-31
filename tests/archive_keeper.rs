//! The archive's keeper: the node samples other nodes of ours over its sampling connections, counts
//! the verified holders of each class, adopts a class at risk, fetches its units from a full
//! archive with resume after an interruption, and serves them.

mod support;

use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener};
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::archive::fetching::{FetchError, FetchReport, FetchSettings};
use bitcoin2050::archive::keeper::{
    ArchiveKeeper, KeeperError, KeeperSettings, KeeperSetup, apply_recorded_extra_class,
};
use bitcoin2050::archive::layout::{HistoryStorageFormat, history_at_start};
use bitcoin2050::archive::ledger::ArchiveLedger;
use bitcoin2050::archive::negotiated::feature_message_of;
use bitcoin2050::archive::plan::PartialArchivePlan;
use bitcoin2050::archive::replication::read_choice;
use bitcoin2050::archive::sampling::{HolderSample, SamplingSettings, TrustedChain, sample_holder};
use bitcoin2050::archive::served_history::{ArchiveMode, HistoryValidity, ServedHistory};
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{HandshakeOffer, VersionRecipient, node_version_message_to};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::random::NodeRandom;
use bitcoin2050::served_chain::{ActiveChainView, ServedChain};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::storage::block_encoding::BlockEncoding;
use bitcoin2050::sync::Persistence;
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_consensus::Network;
use bitcoin2050_p2p::message::{NetworkMessage, ServiceFlags};
use bitcoin2050_p2p::network::Network as PeerNetwork;
use bitcoin2050_partial_archives::{
    ArchiveAnnouncement, ArchiveClasses, ChoiceRules, ExtraDecision, UnitSize,
};
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use support::{PeerBehaviour, RegtestChain, TestDirectory, serve_connections};

/// Blocks mined on the regtest chain: the heights below 130 lie deeper than BIP159's window, where
/// only an archive serves.
const BLOCKS: u32 = 419;
/// The tests' units.
const UNIT_BLOCKS: u32 = 10;
/// The classes the chain is cut into.
const CLASS_COUNT: u16 = 4;
/// The class the node's plan keeps.
const PLAN_CLASS: u16 = 1;
/// The deep heights of class 1 (units 1, 5, 9) and class 2 (units 2, 6, 10).
const CLASS_ONE_HEIGHTS: [std::ops::RangeInclusive<u32>; 3] = [10..=19, 50..=59, 90..=99];
const CLASS_TWO_HEIGHTS: [std::ops::RangeInclusive<u32>; 3] = [20..=29, 60..=69, 100..=109];
/// How long a test connection or batch may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// A budget no test chain reaches.
const LARGE_BUDGET_BYTES: u64 = 1 << 30;

/// The node's own chain, as headers.
struct Headers(Vec<BlockHeader>);

impl TrustedChain for Headers {
    fn tip_height(&self) -> Option<u32> {
        self.0.as_slice().tip_height()
    }

    fn header_at(&self, height: u32) -> Option<BlockHeader> {
        self.0.as_slice().header_at(height)
    }

    fn holds_block(&self, _height: u32) -> bool {
        false
    }
}

struct TestChain {
    chain: RegtestChain,
    bytes: Vec<Vec<u8>>,
    headers: Vec<BlockHeader>,
}

fn test_chain() -> TestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BLOCKS);
    let bytes = chain.block_bytes();
    let mut headers = Vec::new();
    for block_bytes in &bytes {
        headers.push(BlockHeader::decode(&mut ByteReader::new(block_bytes)).unwrap());
    }
    TestChain {
        chain,
        bytes,
        headers,
    }
}

fn plan() -> PartialArchivePlan {
    plan_within(LARGE_BUDGET_BYTES)
}

fn plan_within(budget_bytes: u64) -> PartialArchivePlan {
    PartialArchivePlan {
        classes: ArchiveClasses::new(
            CLASS_COUNT.try_into().unwrap(),
            BTreeSet::from([PLAN_CLASS]),
        )
        .unwrap(),
        unit_size: UnitSize::of_blocks(NonZeroU32::new(UNIT_BLOCKS).unwrap()),
        budget_bytes,
    }
}

fn class_of(height: u32) -> u16 {
    u16::try_from((height / UNIT_BLOCKS) % u32::from(CLASS_COUNT)).unwrap()
}

fn heights(ranges: &[std::ops::RangeInclusive<u32>]) -> Vec<u32> {
    ranges.iter().flat_map(Clone::clone).collect()
}

/// A peer of ours announcing `served` classes of the plan's unit and class count, which serves the
/// blocks of `stored` classes, for `connections` connections.
fn spawn_archive_peer(
    test: &TestChain,
    directory: &Path,
    served: &[u16],
    stored: &[u16],
    connections: usize,
) -> (SocketAddr, JoinHandle<()>) {
    let served_chain = served_chain_storing(test, directory, stored);
    let announcement = ArchiveAnnouncement {
        unit_blocks: UNIT_BLOCKS,
        class_count: CLASS_COUNT,
        served_classes: served.iter().copied().collect(),
    };
    let feature = feature_message_of(&announcement).unwrap();
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..connections {
            let Ok((stream, peer_address)) = listener.accept() else {
                return;
            };
            let mut link = PeerLink::accept(
                stream,
                peer_address,
                PeerNetwork::Regtest,
                TransportChoice::V1Plaintext,
            )
            .unwrap();
            link.serve_from(served_chain.clone());
            answer_until_closed(&mut link, peer_address, &feature);
        }
    });
    (address, handle)
}

/// A served chain of the test chain's headers, whose storage holds the blocks of `stored` classes
/// only.
fn served_chain_storing(test: &TestChain, directory: &Path, stored: &[u16]) -> ServedChain {
    let mut storage = NodeStorage::open(directory, NetworkMagic::REGTEST).unwrap();
    let mut positions = Vec::new();
    for ((height, header), block_bytes) in (0_u32..).zip(&test.headers).zip(&test.bytes) {
        storage.add_header(height, *header);
        if stored.contains(&class_of(height)) {
            let position = storage
                .store_block(&header.block_hash(), block_bytes, 1)
                .unwrap();
            positions.push(Some(position));
        } else {
            positions.push(None);
        }
    }
    storage.flush().unwrap();
    let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
    served.publish(ActiveChainView {
        heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
            &test.headers.clone().into(),
        ),
        headers: test.headers.clone().into(),
        positions,
        active_tip_work: ChainWork::from_u128(1),
    });
    served
}

/// The peer's side of the handshake, then its link answering requests from its served chain until
/// the connection closes.
fn answer_until_closed(link: &mut PeerLink, address: SocketAddr, feature: &NetworkMessage) {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let Ok(Some(message)) = link.receive_before(deadline) else {
            return;
        };
        if let PeerMessage::Decoded(NetworkMessage::Version(_)) = message {
            answer_version(link, address, feature);
        }
    }
}

/// The handshake alone, up to the peer's `verack`.
fn answer_handshake(link: &mut PeerLink, address: SocketAddr, feature: &NetworkMessage) {
    let deadline = Instant::now() + TIMEOUT;
    while let Ok(Some(message)) = link.receive_before(deadline) {
        match message {
            PeerMessage::Decoded(NetworkMessage::Version(_)) => {
                answer_version(link, address, feature);
            }
            PeerMessage::Decoded(NetworkMessage::Verack) => return,
            _ => {}
        }
    }
}

/// What a node of ours sends after a peer's `version`.
fn answer_version(link: &mut PeerLink, address: SocketAddr, feature: &NetworkMessage) {
    let recipient = VersionRecipient {
        address,
        known_services: ServiceFlags::NONE,
    };
    let offer = HandshakeOffer {
        services: ServiceFlags::NONE,
        transaction_relay: TransactionRelayMode::Disabled,
        user_agent: OwnUserAgent::default(),
    };
    let version = node_version_message_to(recipient, 0, offer).unwrap();
    for outgoing in [
        NetworkMessage::Version(version),
        NetworkMessage::WtxidRelay,
        NetworkMessage::SendAddrV2,
        feature.clone(),
        NetworkMessage::Verack,
    ] {
        link.send(&outgoing).unwrap();
    }
}

/// How a peer that holds every class answers the blocks asked of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answers {
    Never,
    /// The first connection hears nothing for this long, then everything it asked for.
    LateOnce(Duration),
}

/// A peer of ours announcing every class, whose connections each have a thread.
fn spawn_slow_archive(test: &TestChain, directory: &Path, answers: Answers) -> SocketAddr {
    let every_class: Vec<u16> = (0..CLASS_COUNT).collect();
    let served_chain = served_chain_storing(test, directory, &every_class);
    let feature = feature_message_of(&ArchiveAnnouncement {
        unit_blocks: UNIT_BLOCKS,
        class_count: CLASS_COUNT,
        served_classes: every_class.into_iter().collect(),
    })
    .unwrap();
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for connection in 0.. {
            let Ok((stream, peer_address)) = listener.accept() else {
                return;
            };
            let transport = TransportChoice::V1Plaintext;
            let mut link =
                PeerLink::accept(stream, peer_address, PeerNetwork::Regtest, transport).unwrap();
            let (served_chain, feature) = (served_chain.clone(), feature.clone());
            thread::spawn(move || {
                if let Answers::LateOnce(delay) = answers {
                    if connection == 0 {
                        answer_handshake(&mut link, peer_address, &feature);
                        thread::sleep(delay);
                    }
                    link.serve_from(served_chain);
                }
                answer_until_closed(&mut link, peer_address, &feature);
            });
        }
    });
    address
}

/// The nodes a keeper talks to: nodes of ours to sample, full archives to fetch from.
struct KeeperPeers {
    samplers: Vec<SocketAddr>,
    sources: Vec<SocketAddr>,
}

fn sampling_only(samplers: Vec<SocketAddr>) -> KeeperPeers {
    KeeperPeers {
        samplers,
        sources: Vec::new(),
    }
}

fn fetching_only(source: SocketAddr) -> KeeperPeers {
    KeeperPeers {
        samplers: Vec::new(),
        sources: vec![source],
    }
}

fn sampling_and_fetching(samplers: Vec<SocketAddr>, source: SocketAddr) -> KeeperPeers {
    KeeperPeers {
        samplers,
        sources: vec![source],
    }
}

fn keeper_settings(max_blocks_per_round: usize) -> KeeperSettings {
    KeeperSettings {
        round_interval: Duration::from_secs(1),
        sampling: SamplingSettings {
            network: PeerNetwork::Regtest,
            chain: Network::Regtest,
            timeout: TIMEOUT,
            block_timeout: Duration::from_secs(2),
            samples_per_class: 3,
        },
        rules: ChoiceRules::default(),
        fetch: FetchSettings {
            network: PeerNetwork::Regtest,
            chain: Network::Regtest,
            timeout: TIMEOUT,
            batch_blocks: 5,
            max_blocks_per_round,
        },
    }
}

/// A keeper of the plan in `directory`, sampling `samplers`, fetching from `sources`.
fn open_keeper(
    test: &TestChain,
    directory: &TestDirectory,
    peers: KeeperPeers,
    max_blocks_per_round: usize,
) -> (ArchiveKeeper, ServedHistory) {
    open_keeper_within(
        test,
        directory,
        LARGE_BUDGET_BYTES,
        peers,
        max_blocks_per_round,
    )
}

/// [`open_keeper`] with a plan of `budget_bytes`.
fn open_keeper_within(
    test: &TestChain,
    directory: &TestDirectory,
    budget_bytes: u64,
    peers: KeeperPeers,
    max_blocks_per_round: usize,
) -> (ArchiveKeeper, ServedHistory) {
    let limit_file = directory.path.join("archive.limit");
    let ledger = ArchiveLedger::open(&limit_file, plan_within(budget_bytes)).unwrap();
    let history = ServedHistory::new(ArchiveMode::Partial(ledger), HistoryValidity::Validated);
    open_keeper_serving(test, directory, history, peers, max_blocks_per_round)
}

/// [`open_keeper`] on `history`, as the node starts it.
fn open_keeper_serving(
    test: &TestChain,
    directory: &TestDirectory,
    history: ServedHistory,
    peers: KeeperPeers,
    max_blocks_per_round: usize,
) -> (ArchiveKeeper, ServedHistory) {
    let setup = keeper_setup(
        test,
        directory,
        history.clone(),
        peers,
        max_blocks_per_round,
    );
    (
        ArchiveKeeper::open(setup, NodeRandom::seeded(30)).unwrap(),
        history,
    )
}

/// What the node starts its keeper with.
fn keeper_setup(
    test: &TestChain,
    directory: &TestDirectory,
    history: ServedHistory,
    peers: KeeperPeers,
    max_blocks_per_round: usize,
) -> KeeperSetup {
    KeeperSetup {
        history,
        trusted: Arc::new(Headers(test.headers.clone())),
        archive_directory: directory.path.join("archive"),
        format: archive_format(),
        choice_file: directory.path.join("archive.choice"),
        extra_class_draw: 0,
        samplers: peers.samplers,
        sources: peers.sources,
        settings: keeper_settings(max_blocks_per_round),
    }
}

fn archive_format() -> HistoryStorageFormat {
    HistoryStorageFormat {
        magic: NetworkMagic::REGTEST,
        max_block_file_size_bytes: 1 << 20,
        encoding: BlockEncoding::Compact,
    }
}

/// The heights `history` serves from `archive/`.
fn served_heights(history: &ServedHistory) -> Vec<u32> {
    let Some(blocks) = history.blocks() else {
        return Vec::new();
    };
    blocks.positions().heights().collect()
}

/// Three peers of ours hold and serve classes 0, 1 and 3, verified.
#[test]
fn passing_an_under_replicated_class_is_adopted_and_fetched_from_a_full_archive() {
    let test = test_chain();
    let directory = TestDirectory::new("keeper-adopt");
    let mut samplers = Vec::new();
    for peer in 0..3 {
        let peer_directory = directory.path.join(format!("peer-{peer}"));
        let (address, _peer) =
            spawn_archive_peer(&test, &peer_directory, &[0, 1, 3], &[0, 1, 3], 2);
        samplers.push(address);
    }
    let (source, source_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let (mut keeper, history) = open_keeper(
        &test,
        &directory,
        sampling_and_fetching(samplers, source),
        1_000,
    );

    let report = keeper.run_round(1_000).unwrap();
    source_peer.join();

    assert_eq!(report.sampled, 3);
    assert_eq!(report.decision, ExtraDecision::Adopt { class: 2 });
    let mut expected = heights(&CLASS_ONE_HEIGHTS);
    expected.extend(heights(&CLASS_TWO_HEIGHTS));
    expected.sort_unstable();
    assert_eq!(report.fetch.fetched, expected.len());
    assert_eq!(served_heights(&history), expected);
    let choice = read_choice(&directory.path.join("archive.choice"))
        .unwrap()
        .unwrap();
    assert_eq!(choice.class, 2);
}

/// Every class but the plan's is as rare as the others: nodes do not all add the same, and each adds the same again
/// when it decides again.
#[test]
fn breaking_equally_rare_classes_are_not_all_taken_by_every_node_in_the_same_order() {
    const NODES: u64 = 4;
    const ROUNDS_OF_A_NODE: usize = 2;
    const CALLS_TO_THE_PEER: usize = 16;
    let test = test_chain();
    let directory = TestDirectory::new("keeper-ties");
    let (sampler, _peer) = spawn_archive_peer(
        &test,
        &directory.path.join("peer"),
        &[PLAN_CLASS],
        &[PLAN_CLASS],
        CALLS_TO_THE_PEER,
    );

    let mut added = BTreeSet::new();
    for extra_class_draw in 0..NODES {
        let limit_file = directory.path.join("archive.limit");
        let ledger = ArchiveLedger::open(&limit_file, plan_within(LARGE_BUDGET_BYTES)).unwrap();
        let history = ServedHistory::new(ArchiveMode::Partial(ledger), HistoryValidity::Validated);
        let peers = sampling_only(vec![sampler]);
        let setup = KeeperSetup {
            extra_class_draw,
            ..keeper_setup(&test, &directory, history, peers, 1_000)
        };
        let mut keeper = ArchiveKeeper::open(setup, NodeRandom::seeded(30)).unwrap();
        let mut of_this_node = BTreeSet::new();
        for _ in 0..ROUNDS_OF_A_NODE {
            let report = keeper.run_round(1_000).unwrap();
            let ExtraDecision::Adopt { class } = report.decision else {
                panic!("no class added: {:?}", report.decision);
            };
            of_this_node.insert(class);
            // The next round decides as the first one, without a class already chosen.
            std::fs::remove_file(directory.path.join("archive.choice")).unwrap();
        }
        assert_eq!(of_this_node.len(), 1, "{of_this_node:?}");
        added.extend(of_this_node);
    }

    assert!(added.len() > 1, "{added:?}");
}

/// A full archive that sends a mutated block: the round stops with the exact refusal, and nothing
/// of the bad batch is served.
#[test]
fn breaking_a_source_serving_a_mutated_block_is_refused_with_the_exact_error() {
    let test = test_chain();
    let directory = TestDirectory::new("keeper-mutated");
    let (source, source_peer) =
        serve_connections(&test.chain, PeerBehaviour::MutatedBlockAt(12), 1);
    let (mut keeper, history) = open_keeper(&test, &directory, fetching_only(source), 1_000);

    let refused = keeper.run_round(1_000).unwrap_err();
    source_peer.join();

    let expected_hash = test.headers[12].block_hash();
    assert!(
        matches!(
            refused,
            KeeperError::Fetch(FetchError::Refuted { height: 12, block_hash }) if block_hash == expected_hash
        ),
        "{refused:?}"
    );
    assert_eq!(served_heights(&history), Vec::<u32>::new());
}

/// Without peers to sample, the node adds no class: it fetches only its plan's units, and writes no
/// choice.
#[test]
fn neutral_without_peers_to_sample_no_class_is_added() {
    let test = test_chain();
    let directory = TestDirectory::new("keeper-no-peer");
    let (source, source_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let (mut keeper, history) = open_keeper(&test, &directory, fetching_only(source), 1_000);

    let report = keeper.run_round(1_000).unwrap();
    source_peer.join();

    assert_eq!(report.decision, ExtraDecision::Keep);
    assert_eq!(served_heights(&history), heights(&CLASS_ONE_HEIGHTS));
    assert!(!directory.path.join("archive.choice").exists());
}

/// A round cut short after 15 blocks (the node stopped), then the node's start on the same
/// directories (the plan with the recorded extra class, `archive/` opened and pruned to it, as the
/// binary does) and its keeper.
#[test]
fn inverse_an_interrupted_fetch_resumes_without_loss() {
    let test = test_chain();
    let directory = TestDirectory::new("keeper-resume");
    let mut samplers = Vec::new();
    for peer in 0..3 {
        let peer_directory = directory.path.join(format!("peer-{peer}"));
        let (address, _peer) =
            spawn_archive_peer(&test, &peer_directory, &[0, 1, 3], &[0, 1, 3], 2);
        samplers.push(address);
    }
    let (first_source, first_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let (mut first, _) = open_keeper(
        &test,
        &directory,
        sampling_and_fetching(samplers, first_source),
        15,
    );
    let interrupted = first.run_round(1_000).unwrap();
    first_peer.join();
    drop(first);

    let restarted_ledger =
        ArchiveLedger::open(&directory.path.join("archive.limit"), plan()).unwrap();
    apply_recorded_extra_class(&restarted_ledger, &directory.path.join("archive.choice")).unwrap();
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: std::num::NonZeroUsize::new(25).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let started = history_at_start(
        &persistence,
        archive_format(),
        &ArchiveMode::Partial(restarted_ledger),
        HistoryValidity::Validated,
    )
    .unwrap();
    let held_at_start = served_heights(&started);
    let (second_source, second_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let (mut reopened, history) = open_keeper_serving(
        &test,
        &directory,
        started,
        fetching_only(second_source),
        1_000,
    );
    let resumed = reopened.run_round(2_000).unwrap();
    second_peer.join();

    let mut expected = heights(&CLASS_ONE_HEIGHTS);
    expected.extend(heights(&CLASS_TWO_HEIGHTS));
    expected.sort_unstable();
    assert_eq!(interrupted.fetch.fetched, 15);
    assert_eq!(interrupted.fetch.remaining, 45);
    assert_eq!(held_at_start.len(), 15);
    assert_eq!(resumed.fetch.fetched, 45);
    assert_eq!(resumed.fetch.remaining, 0);
    assert_eq!(served_heights(&history), expected);
}

/// A peer that announces every class and serves none is not counted: class 2 stays without holder,
/// the classes the two honest peers serve count two each.
#[test]
fn derived_a_peer_announcing_without_serving_is_not_counted() {
    let test = test_chain();
    let directory = TestDirectory::new("keeper-liar");
    let mut samplers = Vec::new();
    for peer in 0..2 {
        let peer_directory = directory.path.join(format!("honest-{peer}"));
        let (address, _peer) =
            spawn_archive_peer(&test, &peer_directory, &[0, 1, 3], &[0, 1, 3], 2);
        samplers.push(address);
    }
    let (liar, _liar_peer) =
        spawn_archive_peer(&test, &directory.path.join("liar"), &[0, 1, 2, 3], &[], 2);
    samplers.push(liar);
    let (mut keeper, _) = open_keeper(&test, &directory, sampling_only(samplers), 1_000);

    let report = keeper.run_round(1_000).unwrap();

    let holders = report.holders.unwrap();
    assert_eq!(holders.holders_of(0), 2);
    assert_eq!(holders.holders_of(2), 0);
    assert_eq!(report.decision, ExtraDecision::Adopt { class: 2 });
}

/// The bytes the plan's first unit takes in `archive/`, as the ledger counts them: one round of a
/// keeper that fetches that unit alone.
fn bytes_of_the_first_unit(test: &TestChain) -> u64 {
    let directory = TestDirectory::new("keeper-unit-bytes");
    let (source, source_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let unit_blocks = usize::try_from(UNIT_BLOCKS).unwrap();
    let (mut keeper, history) = open_keeper(test, &directory, fetching_only(source), unit_blocks);
    keeper.run_round(1_000).unwrap();
    source_peer.join();
    history.archive_ledger().unwrap().kept_bytes()
}

/// A budget of two and a half units, for a plan of three deep units.
#[test]
fn derived_the_budget_bounds_what_the_keeper_keeps_and_fetches_again() {
    let test = test_chain();
    let budget_bytes = bytes_of_the_first_unit(&test) * 5 / 2;
    let directory = TestDirectory::new("keeper-budget");
    let (source, source_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let (mut keeper, history) = open_keeper_within(
        &test,
        &directory,
        budget_bytes,
        fetching_only(source),
        1_000,
    );

    let first = keeper.run_round(1_000).unwrap();
    source_peer.join();
    let second = keeper.run_round(2_000).unwrap();

    assert_eq!(first.fetch.fetched, heights(&CLASS_ONE_HEIGHTS).len());
    assert_eq!(served_heights(&history), heights(&CLASS_ONE_HEIGHTS[..2]));
    let kept_bytes = history.archive_ledger().unwrap().kept_bytes();
    assert!(
        kept_bytes <= budget_bytes,
        "{kept_bytes} bytes kept for a budget of {budget_bytes}"
    );
    assert_eq!(
        second.fetch,
        FetchReport {
            fetched: 0,
            remaining: 0
        }
    );
}

/// A class is about to be lost, and the budget is spent: the keeper adds nothing, since its own last units
/// would go to make room.
#[test]
fn breaking_a_spent_budget_takes_no_class_more() {
    let test = test_chain();
    let budget_bytes = bytes_of_the_first_unit(&test) * 5 / 2;
    let directory = TestDirectory::new("keeper-spent");
    let (source, source_peer) = serve_connections(&test.chain, PeerBehaviour::Honest, 1);
    let first_peers = fetching_only(source);
    let (mut filling, _) = open_keeper_within(&test, &directory, budget_bytes, first_peers, 1_000);
    filling.run_round(1_000).unwrap();
    source_peer.join();
    drop(filling);
    let (sampler, _peer) = spawn_archive_peer(
        &test,
        &directory.path.join("peer"),
        &[PLAN_CLASS],
        &[PLAN_CLASS],
        2,
    );
    let samplers = sampling_only(vec![sampler]);
    let (mut keeper, _) = open_keeper_within(&test, &directory, budget_bytes, samplers, 1_000);

    let report = keeper.run_round(2_000).unwrap();

    assert_eq!(report.sampled, 1);
    assert_eq!(report.decision, ExtraDecision::Keep);
    assert_eq!(
        read_choice(&directory.path.join("archive.choice")).unwrap(),
        None
    );
}

/// A block that comes after its time is no lie: the peer is asked the next one on a connection where
/// it cannot be taken for the answer.
#[test]
fn breaking_a_block_that_comes_late_is_no_lie() {
    let test = test_chain();
    let directory = TestDirectory::new("sampling-late");
    let timeout = Duration::from_millis(500);
    let late = Answers::LateOnce(timeout + timeout / 2);
    let address = spawn_slow_archive(&test, &directory.path, late);
    let settings = SamplingSettings {
        block_timeout: timeout,
        ..keeper_settings(1).sampling
    };

    let sample = sample_whole_archive(&test, address, &settings);

    let refuted: usize = sample.classes.iter().map(|class| class.refuted).sum();
    let silent: usize = sample.classes.iter().map(|class| class.silent).sum();
    assert_eq!((refuted, silent), (0, 1));
    assert_eq!(sample.verified_classes().len(), 3);
}

/// Thousands of classes announced and nothing given: the node does not wait for each.
#[test]
fn breaking_an_archive_that_never_answers_is_asked_a_few_blocks() {
    let test = test_chain();
    let directory = TestDirectory::new("sampling-mute");
    let address = spawn_slow_archive(&test, &directory.path, Answers::Never);
    let settings = SamplingSettings {
        block_timeout: Duration::from_millis(100),
        ..keeper_settings(1).sampling
    };

    let sample = sample_whole_archive(&test, address, &settings);

    let asked: usize = sample.classes.iter().map(|class| class.asked).sum();
    assert_eq!(asked, 8);
    assert_eq!(sample.verified_classes(), BTreeSet::new());
}

fn sample_whole_archive(
    test: &TestChain,
    address: SocketAddr,
    settings: &SamplingSettings,
) -> HolderSample {
    let feature = feature_message_of(&ArchiveAnnouncement {
        unit_blocks: UNIT_BLOCKS,
        class_count: CLASS_COUNT,
        served_classes: BTreeSet::from([PLAN_CLASS]),
    })
    .unwrap();
    let trusted = Headers(test.headers.clone());
    let mut random = NodeRandom::seeded(31);
    sample_holder(address, &feature, &trusted, settings, &mut random).unwrap()
}
