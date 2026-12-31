//! Compact blocks (BIP152) both ways, end to end. The node syncs a recent regtest chain from a test
//! peer, follows the tip and listens on 127.0.0.1; two peers connect to it.

mod support;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::clock::Instant;
use bitcoin2050::compact_block::{BlockTransactions, BlockTransactionsRequest, HeaderAndShortIds};
use bitcoin2050::compact_relay::{BandwidthMode, bip152_message, compact_block_from};
use bitcoin2050::follow::{
    FollowOptions, FollowReport, FollowUntil, Following, StopRequest, sync_and_follow_with,
};
use bitcoin2050::handshake::{
    AddressRelayRole, HandshakeOffer, HandshakeSettings, LocalNonces, NODE_SERVICES,
    complete_handshake, complete_handshake_offering, complete_inbound_handshake,
};
use bitcoin2050::mempool::options::MempoolOptions;
use bitcoin2050::mempool_runtime::MempoolRuntime;
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::served_chain::{ActiveChainView, ServedChain};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::constants::PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, HeadersMessage, InventoryEntry, InventoryList, NetworkMessage,
    PingNonce, ServiceFlags,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::{Block, BlockHash, BlockHeader, ByteReader, Hash256};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::verify::{
    InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier, TransactionToVerify,
};
use support::local_ports::unused_local_port;
use support::recent_chain::{decoded_blocks, extended, recent_base_chain};
use support::{
    COINBASE_MATURITY_BLOCKS, CoinbaseClaim, FEE_SATS, PeerBehaviour, RegtestChain, SUBSIDY_SATS,
    TestDirectory, anyone_can_spend, serve, spend, test_options,
};

/// How long the test waits for the node to reach the last block.
const FOLLOW_WITHIN: Duration = Duration::from_secs(120);
/// How long a test peer waits for one message.
const MESSAGE_WAIT: Duration = Duration::from_secs(60);

/// Opens a link to the node once it listens.
fn connect_when_listening(node: SocketAddr) -> PeerLink {
    let started = Instant::now();
    let mut attempt = PeerLink::connect_with(
        node,
        Network::Regtest,
        Duration::from_secs(5),
        TransportChoice::V1Plaintext,
    );
    while attempt.is_err() && started.elapsed() < FOLLOW_WITHIN {
        thread::sleep(Duration::from_millis(100));
        attempt = PeerLink::connect_with(
            node,
            Network::Regtest,
            Duration::from_secs(5),
            TransportChoice::V1Plaintext,
        );
    }
    attempt.unwrap()
}

/// The next message of `link` that `wanted` keeps, sent within [`MESSAGE_WAIT`]; `None` once the
/// link fails or the wait ends.
fn next_matching<T>(link: &mut PeerLink, wanted: impl Fn(PeerMessage) -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + MESSAGE_WAIT;
    loop {
        let message = link.receive_before(deadline).ok()??;
        if let Some(kept) = wanted(message) {
            return Some(kept);
        }
    }
}

/// Sends a `ping` and waits for its `pong`: the node's reading thread then handed over everything
/// sent before it, in order.
fn round_trip(link: &mut PeerLink, nonce: u64) {
    link.send(&NetworkMessage::Ping(PingNonce(nonce))).unwrap();
    let answered = next_matching(link, |message| match message {
        PeerMessage::Decoded(NetworkMessage::Pong(PingNonce(echoed))) if echoed == nonce => {
            Some(())
        }
        _ => None,
    });
    assert!(answered.is_some(), "no pong to {nonce}");
}

/// Sends a `ping` after what may be the last block the node waits for, and waits until it answers, or leaves because
/// its chain is complete.
fn round_trip_unless_done(link: &mut PeerLink, nonce: u64) {
    if link.send(&NetworkMessage::Ping(PingNonce(nonce))).is_err() {
        return;
    }
    let deadline = Instant::now() + MESSAGE_WAIT;
    while let Ok(received) = link.receive_before(deadline) {
        let message = received.expect("the node neither answers nor leaves");
        if matches!(message, PeerMessage::Decoded(NetworkMessage::Pong(PingNonce(echoed))) if echoed == nonce)
        {
            return;
        }
    }
}

/// What the feeder saw.
#[derive(Debug, Default)]
struct FeederRecord {
    was_asked_high_bandwidth: bool,
    pushed_unasked: usize,
    compact_blocks_sent_back: usize,
}

/// The feeder's chain, served from a storage of its own: the base chain, extended one block at a
/// time.
struct FeederChain {
    storage: NodeStorage,
    served: ServedChain,
    tip_work: u128,
}

impl FeederChain {
    fn new(directory: &TestDirectory, base: &[Block]) -> FeederChain {
        let storage =
            NodeStorage::open(&directory.path.join("feeder-blocks"), NetworkMagic::REGTEST)
                .unwrap();
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        let headers: Vec<BlockHeader> = base.iter().map(|block| block.header).collect();
        let tip_work = u128::try_from(base.len()).unwrap();
        served.publish(ActiveChainView {
            positions: vec![None; headers.len()],
            heights: bitcoin2050_p2p::shared_block_heights::SharedBlockHeights::recording(
                &headers.clone().into(),
            ),
            headers: headers.into(),
            active_tip_work: ChainWork::from_u128(tip_work),
        });
        FeederChain {
            storage,
            served,
            tip_work,
        }
    }

    /// A chain serving `base` whole, genesis included, every block stored: a peer the node can sync
    /// from.
    fn storing_every_block(directory: &TestDirectory, base: &[Block]) -> FeederChain {
        let storage =
            NodeStorage::open(&directory.path.join("feeder-blocks"), NetworkMagic::REGTEST)
                .unwrap();
        let served = ServedChain::new(ChainWork::ZERO, Some(storage.block_reader()));
        let mut chain = FeederChain {
            storage,
            served,
            tip_work: 0,
        };
        for (height, block) in base.iter().enumerate() {
            chain.extend(block, u32::try_from(height).unwrap());
        }
        chain
    }

    /// Stores `block` at `height` and serves it as the new tip.
    fn extend(&mut self, block: &Block, height: u32) {
        let bytes = block.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
        let block_hash = block.header.block_hash();
        self.storage.add_header(height, block.header);
        let transaction_count = u32::try_from(block.transactions.len()).unwrap();
        let position = self
            .storage
            .store_block(&block_hash, &bytes, transaction_count)
            .unwrap();
        self.tip_work += 1;
        self.served.push_active_block(
            block.header,
            Some(position),
            ChainWork::from_u128(self.tip_work),
        );
    }
}

/// How the two peers take turns: the feeder tells the other peer when the node follows the tip,
/// which tells the feeder when it is ready for compact blocks.
struct Turns {
    following: Sender<()>,
    ready: Receiver<()>,
}

/// The feeder (module documentation).
fn spawn_feeder(
    node: SocketAddr,
    mut chain: FeederChain,
    next: Vec<Block>,
    turns: Turns,
) -> JoinHandle<FeederRecord> {
    thread::spawn(move || {
        let mut link = connect_when_listening(node);
        link.serve_from(chain.served.clone());
        complete_handshake_offering(&mut link, 102, MESSAGE_WAIT, NODE_SERVICES).unwrap();
        // The feeder asks for compact blocks too: a block it pushed must never come back.
        link.send(&BandwidthMode::High.send_compact_message())
            .unwrap();
        let asked = next_matching(&mut link, |message| match message {
            PeerMessage::HeadersServed(_) => Some(()),
            _ => None,
        });
        assert!(
            asked.is_some(),
            "the node never asked the feeder for headers"
        );
        turns.following.send(()).unwrap();
        turns.ready.recv().unwrap();
        chain.extend(&next[0], 103);
        let announcement = HeadersMessage::new(vec![next[0].header]).unwrap();
        link.send(&NetworkMessage::Headers(announcement)).unwrap();
        let mut record = FeederRecord::default();
        let asked_high = next_matching(&mut link, |message| match message {
            PeerMessage::Decoded(NetworkMessage::SendCompact(sent))
                if sent.high_bandwidth_byte == 1 =>
            {
                Some(())
            }
            _ => None,
        });
        record.was_asked_high_bandwidth = asked_high.is_some();
        chain.extend(&next[1], 104);
        let compact = compact_block_from(&next[1], 0x5eed).unwrap();
        link.send(&bip152_message("cmpctblock", compact.encode()).unwrap())
            .unwrap();
        record.pushed_unasked = 1;
        // Serve the node's `getblocktxn` until it closes; count any compact block it sends back.
        loop {
            match link.receive_before(Instant::now() + MESSAGE_WAIT) {
                Ok(Some(PeerMessage::Decoded(NetworkMessage::Unknown(frame))))
                    if frame.command.as_text() == "cmpctblock" =>
                {
                    record.compact_blocks_sent_back += 1;
                }
                Ok(_) => {}
                Err(_) => return record,
            }
        }
    })
}

/// What the high-bandwidth peer received.
#[derive(Debug, Default)]
struct HighBandwidthRecord {
    compact_blocks: Vec<HeaderAndShortIds>,
    block_transactions: Vec<BlockTransactions>,
}

/// The high-bandwidth peer (module documentation).
fn spawn_high_bandwidth_peer(
    node: SocketAddr,
    genesis_hash: BlockHash,
    expected: usize,
    turns: WatcherTurns,
    stop: StopRequest,
) -> JoinHandle<HighBandwidthRecord> {
    thread::spawn(move || {
        let Some(mut link) = high_bandwidth_link(node, genesis_hash, &turns) else {
            stop.request();
            return HighBandwidthRecord::default();
        };
        let record = take_compact_blocks(&mut link, expected);
        stop.request();
        record
    })
}

/// The next `expected` compact blocks, and a transaction asked of each: the second block may come before the answer about the
/// first.
fn take_compact_blocks(link: &mut PeerLink, expected: usize) -> HighBandwidthRecord {
    let mut record = HighBandwidthRecord::default();
    while record.block_transactions.len() < expected {
        let next = next_matching(link, |message| match message {
            PeerMessage::Decoded(NetworkMessage::Unknown(frame)) => Some(frame),
            _ => None,
        });
        let Some(frame) = next else {
            break;
        };
        let mut payload = ByteReader::new(&frame.payload);
        match frame.command.as_text() {
            "cmpctblock" => {
                let compact = HeaderAndShortIds::decode(&mut payload).unwrap();
                let missing = BlockTransactionsRequest {
                    block_hash: compact.header.block_hash(),
                    indexes: vec![1],
                };
                link.send(&bip152_message("getblocktxn", missing.encode()).unwrap())
                    .unwrap();
                record.compact_blocks.push(compact);
            }
            "blocktxn" => {
                let answer = BlockTransactions::decode(&mut payload).unwrap();
                record.block_transactions.push(answer);
            }
            _ => {}
        }
    }
    record
}

/// The payload of the next message of type `command`.
fn next_frame(link: &mut PeerLink, command: &'static str) -> Option<Vec<u8>> {
    next_matching(link, |message| match message {
        PeerMessage::Decoded(NetworkMessage::Unknown(frame))
            if frame.command.as_text() == command =>
        {
            Some(frame.payload)
        }
        _ => None,
    })
}

/// Where the node under test syncs from and listens, and the mempool it keeps.
struct NodeSetup {
    /// Its one operator peer, which it syncs from.
    operator: SocketAddr,
    /// Where it listens.
    listening: SocketAddr,
    /// Its mempool, when it keeps one.
    mempool: Option<MempoolRuntime>,
}

/// The node of `setup`, following until `until`, its inputs judged by `verifier`.
fn follow_from_operator(
    directory: &TestDirectory,
    setup: NodeSetup,
    until: FollowUntil,
    verifier: &dyn InputVerifier,
) -> FollowReport {
    let persistence = Persistence {
        blocks_root: None,
        state_file: directory.path.join("utxo-set.bin"),
        checkpoint_interval_blocks: NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    };
    let request = SyncRequest {
        chain: bitcoin2050::chain::ChainName::Regtest,
        peers: PeerSource::Operator(vec![setup.operator.into()]),
        target: SyncTarget::BestChain,
    };
    let follow = FollowOptions {
        until,
        state_write_interval: Duration::from_secs(3_600),
    };
    let following = Following {
        follow,
        mempool: setup.mempool,
        binds: vec![setup.listening],
        interfaces: None,
    };
    sync_and_follow_with(&request, &persistence, verifier, test_options(2), following).unwrap()
}

#[test]
fn passing_compact_blocks_are_received_rebuilt_and_pushed_both_ways() {
    let directory = TestDirectory::new("compact-blocks-both-ways");
    let base = recent_base_chain();
    let full = extended(&base);
    let blocks = decoded_blocks(&full);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, peer_turns) = relay_turns();
    let feeder = spawn_feeder(node, feeder_chain, blocks[103..].to_vec(), feeder_turns);
    let genesis_hash = blocks[0].header.block_hash();
    // The node reaches its tip before the peer has the last transaction it asked for.
    let stop = StopRequest::new();
    let high_bandwidth = spawn_high_bandwidth_peer(node, genesis_hash, 2, peer_turns, stop.clone());
    let until = FollowUntil::StopRequested {
        stop,
        within: FOLLOW_WITHIN,
    };

    let report = follow_listening_until(&directory, &base, until, node, &ScriptVerifier::new());
    let feeder_record = feeder.join().unwrap();
    let pushed = high_bandwidth.join().unwrap();

    assert_eq!(report.tip, full.tip());
    assert_eq!(report.compact.received, 2);
    assert_eq!(report.compact.rebuilt_after_request, 2);
    assert_eq!(report.compact.transactions_requested, 2);
    assert_eq!(report.compact.fell_back_to_whole_block, 0);
    assert!(feeder_record.was_asked_high_bandwidth);
    assert_eq!(feeder_record.pushed_unasked, 1);
    assert_eq!(
        feeder_record.compact_blocks_sent_back, 0,
        "a block never goes back"
    );
    assert_eq!(report.compact_blocks_sent, 2);
    assert_eq!(report.inbound.accepted, 2);
    let pushed_hashes: Vec<BlockHash> = pushed
        .compact_blocks
        .iter()
        .map(|compact| compact.header.block_hash())
        .collect();
    let expected_hashes = vec![
        blocks[103].header.block_hash(),
        blocks[104].header.block_hash(),
    ];
    assert_eq!(pushed_hashes, expected_hashes);
    for (answer, block) in pushed.block_transactions.iter().zip(&blocks[103..]) {
        assert_eq!(answer.transactions.len(), 1);
        assert_eq!(answer.transactions[0].transaction, block.transactions[1]);
    }
}

// Relay before connection: a block that passed the checks without the coins and extends the tip,
// out of the initial download.

/// How long the gated validation waits for a test peer to open its gate: far more than the peer
/// needs on a loaded machine.
const GATE_WAIT: Duration = Duration::from_secs(30);

/// A gate the connection of a block waits at, opened by a test peer once it got what it expects
/// before the connection.
#[derive(Debug, Clone, Default)]
struct Gate {
    shared: Arc<(Mutex<GateState>, Condvar)>,
}

#[derive(Debug, Default)]
struct GateState {
    is_open: bool,
    timed_out: bool,
}

impl Gate {
    fn open(&self) {
        let (state, opened) = &*self.shared;
        state.lock().unwrap().is_open = true;
        opened.notify_all();
    }

    /// Waits until the gate is open, at most [`GATE_WAIT`]; past it the gate stays open for good
    /// and records that it timed out.
    fn wait_open(&self) {
        let (state, opened) = &*self.shared;
        let held = state.lock().unwrap();
        let (mut held, waited) = opened
            .wait_timeout_while(held, GATE_WAIT, |gate_state| !gate_state.is_open)
            .unwrap();
        if waited.timed_out() {
            held.timed_out = true;
            held.is_open = true;
        }
    }

    fn timed_out(&self) -> bool {
        self.shared.0.lock().unwrap().timed_out
    }
}

/// The scripts judged as the node judges them, the first spend asked about held at the gate.
struct GatedVerifier {
    gate: Gate,
    scripts: ScriptVerifier,
}

impl GatedVerifier {
    fn behind(gate: Gate) -> GatedVerifier {
        GatedVerifier {
            gate,
            scripts: ScriptVerifier::new(),
        }
    }
}

impl InputVerifier for GatedVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        self.gate.wait_open();
        self.scripts.verify_input(input)
    }

    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        self.gate.wait_open();
        self.scripts.verify_inputs(transaction)
    }
}

/// What the watching peer saw of the new block.
#[derive(Debug, Default)]
struct WatcherRecord {
    compact_blocks: Vec<HeaderAndShortIds>,
    block_transactions: Option<BlockTransactions>,
    block_bytes: Option<Vec<u8>>,
    /// Compact blocks, headers or `inv` of the new block that came after its first compact block.
    later_announcements: usize,
}

/// The high-bandwidth peer of the relay tests: once the node follows the tip, it learns the node's
/// chain and asks for compact blocks.
fn spawn_watcher(
    node: SocketAddr,
    genesis_hash: BlockHash,
    turns: WatcherTurns,
    gate: Gate,
    stop: StopRequest,
) -> JoinHandle<WatcherRecord> {
    thread::spawn(move || {
        let Some(mut link) = high_bandwidth_link(node, genesis_hash, &turns) else {
            gate.open();
            stop.request();
            return WatcherRecord::default();
        };
        let record = watch_one_block(&mut link, &gate);
        stop.request();
        // The link stays open for as long as the node does: its report counts the peers it has.
        while link.receive_before(Instant::now() + MESSAGE_WAIT).is_ok() {}
        record
    })
}

/// What the watcher receives of one block, from its compact form to the whole of it.
fn watch_one_block(link: &mut PeerLink, gate: &Gate) -> WatcherRecord {
    let mut record = WatcherRecord::default();
    let compact = next_frame(link, "cmpctblock")
        .map(|payload| HeaderAndShortIds::decode(&mut ByteReader::new(&payload)).unwrap());
    let Some(compact) = compact else {
        gate.open();
        return record;
    };
    let block_hash = compact.header.block_hash();
    record.compact_blocks.push(compact);
    let missing = BlockTransactionsRequest {
        block_hash,
        indexes: vec![1],
    };
    link.send(&bip152_message("getblocktxn", missing.encode()).unwrap())
        .unwrap();
    record.block_transactions = next_frame(link, "blocktxn")
        .map(|answer| BlockTransactions::decode(&mut ByteReader::new(&answer)).unwrap());
    let whole = InventoryList::new(vec![InventoryEntry::witness_block(block_hash)]).unwrap();
    link.send(&NetworkMessage::GetData(whole)).unwrap();
    gate.open();
    record.block_bytes = next_matching(link, |message| match message {
        PeerMessage::Block(payload) => Some(payload),
        _ => None,
    });
    record.later_announcements = announcements_until_pong(link, block_hash, 9);
    record
}

/// How the watcher and the feeder take turns: the feeder says when the node follows the tip; the
/// watcher says when it is ready for compact blocks.
struct WatcherTurns {
    following: Receiver<()>,
    ready: Sender<()>,
}

/// A link to the node, out of its sync, that has the node's chain and asked for high-bandwidth
/// compact blocks; `None` when the node closed first.
fn high_bandwidth_link(
    node: SocketAddr,
    genesis_hash: BlockHash,
    turns: &WatcherTurns,
) -> Option<PeerLink> {
    let mut link = connect_when_listening(node);
    complete_handshake(&mut link, 0, MESSAGE_WAIT).unwrap();
    while turns.following.try_recv().is_err() {
        if link
            .receive_before(Instant::now() + Duration::from_millis(50))
            .is_err()
        {
            return None;
        }
    }
    let request = GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![genesis_hash]).unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    };
    link.send(&NetworkMessage::GetHeaders(request)).unwrap();
    round_trip(&mut link, 1);
    link.send(&BandwidthMode::High.send_compact_message())
        .unwrap();
    round_trip(&mut link, 2);
    turns.ready.send(()).unwrap();
    Some(link)
}

/// Sends a `ping` and counts, until its `pong`, the compact blocks, headers and `inv` naming
/// `block_hash`.
fn announcements_until_pong(link: &mut PeerLink, block_hash: BlockHash, nonce: u64) -> usize {
    link.send(&NetworkMessage::Ping(PingNonce(nonce))).unwrap();
    let mut announcement_count = 0;
    let deadline = Instant::now() + MESSAGE_WAIT;
    loop {
        // A node that left, or answered nothing, would have announced nothing either.
        let message = link.receive_before(deadline).unwrap().unwrap();
        match message {
            PeerMessage::Decoded(NetworkMessage::Pong(PingNonce(echoed))) if echoed == nonce => {
                return announcement_count;
            }
            PeerMessage::Decoded(NetworkMessage::Headers(headers)) => {
                let names_block = headers
                    .headers()
                    .iter()
                    .any(|header| header.block_hash() == block_hash);
                announcement_count += usize::from(names_block);
            }
            PeerMessage::Decoded(NetworkMessage::Inventory(list)) => {
                let names_block = list
                    .entries()
                    .iter()
                    .any(|entry| entry.hash == *block_hash.as_hash());
                announcement_count += usize::from(names_block);
            }
            PeerMessage::Decoded(NetworkMessage::Unknown(frame))
                if frame.command.as_text() == "cmpctblock" =>
            {
                announcement_count += 1;
            }
            _ => {}
        }
    }
}

/// A peer that only takes the node's compact blocks until the node closes: the payloads.
fn spawn_compact_collector(
    node: SocketAddr,
    genesis_hash: BlockHash,
    turns: WatcherTurns,
) -> JoinHandle<Vec<HeaderAndShortIds>> {
    thread::spawn(move || {
        let mut compact_blocks = Vec::new();
        let Some(mut link) = high_bandwidth_link(node, genesis_hash, &turns) else {
            return compact_blocks;
        };
        while let Some(payload) = next_frame(&mut link, "cmpctblock") {
            compact_blocks.push(HeaderAndShortIds::decode(&mut ByteReader::new(&payload)).unwrap());
        }
        compact_blocks
    })
}

/// How the feeder of the relay tests sends its new blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeederDelivery {
    /// Announces the first one alone by its header: the node asks it in compact form.
    SingleOnRequest,
    /// Announces them all at once by their headers: the node asks each whole.
    AllWholeOnRequest,
    /// The first one as [`FeederDelivery::SingleOnRequest`]; once asked for high bandwidth, pushes
    /// the next ones as compact blocks.
    CompactOnceAnnouncer,
}

/// The feeder of the relay tests: connects, serves `chain`, says when the node follows the tip
/// (`following`), waits for `ready`, then sends `next` as `delivery` says, and serves the node's
/// requests until the node closes the connection.
fn spawn_relay_feeder(
    node: SocketAddr,
    mut chain: FeederChain,
    next: Vec<Block>,
    delivery: FeederDelivery,
    turns: Turns,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut link = connect_when_listening(node);
        link.serve_from(chain.served.clone());
        complete_handshake_offering(&mut link, 102, MESSAGE_WAIT, NODE_SERVICES).unwrap();
        if delivery == FeederDelivery::CompactOnceAnnouncer {
            link.send(&BandwidthMode::Low.send_compact_message())
                .unwrap();
        }
        let asked = next_matching(&mut link, |message| match message {
            PeerMessage::HeadersServed(_) => Some(()),
            _ => None,
        });
        assert!(
            asked.is_some(),
            "the node never asked the feeder for headers"
        );
        turns.following.send(()).unwrap();
        turns.ready.recv().unwrap();
        match delivery {
            FeederDelivery::AllWholeOnRequest => announce_all_at_once(&mut link, &mut chain, &next),
            FeederDelivery::SingleOnRequest | FeederDelivery::CompactOnceAnnouncer => {
                send_one_by_one(&mut link, &mut chain, &next, delivery);
            }
        }
        while link.receive_before(Instant::now() + MESSAGE_WAIT).is_ok() {}
    })
}

/// The height of the first new block of the relay tests.
const FIRST_NEW_HEIGHT: u32 = 103;

/// Extends `chain` with `next` and announces them all in one `headers` message.
fn announce_all_at_once(link: &mut PeerLink, chain: &mut FeederChain, next: &[Block]) {
    let mut headers = Vec::new();
    for (offset, block) in next.iter().enumerate() {
        chain.extend(block, FIRST_NEW_HEIGHT + u32::try_from(offset).unwrap());
        headers.push(block.header);
    }
    let announcement = HeadersMessage::new(headers).unwrap();
    link.send(&NetworkMessage::Headers(announcement)).unwrap();
}

/// Extends `chain` with `next` one block at a time: the first announced by its header.
fn send_one_by_one(
    link: &mut PeerLink,
    chain: &mut FeederChain,
    next: &[Block],
    delivery: FeederDelivery,
) {
    for (offset, block) in next.iter().enumerate() {
        chain.extend(block, FIRST_NEW_HEIGHT + u32::try_from(offset).unwrap());
        let pushes_compact = delivery == FeederDelivery::CompactOnceAnnouncer && offset > 0;
        if pushes_compact {
            let compact = compact_block_from(block, 0x5eed).unwrap();
            link.send(&bip152_message("cmpctblock", compact.encode()).unwrap())
                .unwrap();
            continue;
        }
        let announcement = HeadersMessage::new(vec![block.header]).unwrap();
        link.send(&NetworkMessage::Headers(announcement)).unwrap();
        if delivery == FeederDelivery::CompactOnceAnnouncer {
            let asked_high = next_matching(link, |message| match message {
                PeerMessage::Decoded(NetworkMessage::SendCompact(sent))
                    if sent.high_bandwidth_byte == 1 =>
                {
                    Some(())
                }
                _ => None,
            });
            assert!(
                asked_high.is_some(),
                "the feeder was never made an announcer"
            );
        }
    }
}

/// The node, synced from a test peer serving `base`, following until `until`, listening on `node`,
/// its inputs judged by `verifier`.
fn follow_listening_until(
    directory: &TestDirectory,
    base: &RegtestChain,
    until: FollowUntil,
    node: SocketAddr,
    verifier: &dyn InputVerifier,
) -> FollowReport {
    let (source, source_peer) = serve(base, PeerBehaviour::Honest);
    let setup = NodeSetup {
        operator: source,
        listening: node,
        mempool: None,
    };
    let report = follow_from_operator(directory, setup, until, verifier);
    source_peer.join();
    report
}

/// The two channels of one relay test, both ends.
fn relay_turns() -> (Turns, WatcherTurns) {
    let (ready_sender, ready_receiver) = mpsc::channel();
    let (following_sender, following_receiver) = mpsc::channel();
    let feeder_turns = Turns {
        following: following_sender,
        ready: ready_receiver,
    };
    let watcher_turns = WatcherTurns {
        following: following_receiver,
        ready: ready_sender,
    };
    (feeder_turns, watcher_turns)
}

/// The tip followed to `tip`, with at least `refused_at_least` blocks refused.
fn until_tip(tip: bitcoin2050_validation::chain::ChainTip, refused_at_least: usize) -> FollowUntil {
    FollowUntil::TipReached {
        tip,
        refused_at_least,
        within: FOLLOW_WITHIN,
    }
}

/// While block 103 is being connected (its validation held at a gate), the high-bandwidth peer
/// already has its compact block, gets its missing transaction from memory, and its `getdata` waits
/// for the connection and is answered after it.
#[test]
fn passing_a_new_block_is_relayed_and_served_from_memory_before_its_connection() {
    let directory = TestDirectory::new("relay-before-connection");
    let base = recent_base_chain();
    let full = extended(&base).first_blocks(104);
    let blocks = decoded_blocks(&full);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, watcher_turns) = relay_turns();
    let gate = Gate::default();
    // The node goes on until the watcher has its last answer: one that stops at its tip closes the
    // links while the answer may still be on its way.
    let stop = StopRequest::new();
    let feeder = spawn_relay_feeder(
        node,
        feeder_chain,
        blocks[103..].to_vec(),
        FeederDelivery::SingleOnRequest,
        feeder_turns,
    );
    let watcher = spawn_watcher(
        node,
        blocks[0].header.block_hash(),
        watcher_turns,
        gate.clone(),
        stop.clone(),
    );

    let verifier = GatedVerifier::behind(gate.clone());
    let until = FollowUntil::StopRequested {
        stop,
        within: FOLLOW_WITHIN,
    };
    let report = follow_listening_until(&directory, &base, until, node, &verifier);
    let record = watcher.join().unwrap();
    feeder.join().unwrap();

    assert!(
        !gate.timed_out(),
        "the compact block came only after the connection"
    );
    let new_block = &blocks[103];
    assert_eq!(report.tip, full.tip());
    assert_eq!(record.compact_blocks.len(), 1);
    assert_eq!(record.compact_blocks[0].header, new_block.header);
    let served = record
        .block_transactions
        .expect("getblocktxn answered from memory");
    assert_eq!(
        served.transactions[0].transaction,
        new_block.transactions[1]
    );
    let whole = new_block.encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
    assert_eq!(
        record.block_bytes,
        Some(whole),
        "getdata answered once connected"
    );
    assert_eq!(record.later_announcements, 0, "the block is announced once");
    assert_eq!(report.compact_blocks_pushed_early, 1);
    assert_eq!(report.compact_blocks_sent, 1);
    assert_high_bandwidth_roles(&report);
}

/// A block rebuilt from a compact block its sender served on request, refused at its connection.
#[test]
fn derived_a_block_refused_at_connection_still_counts_as_new_from_its_sender() {
    let directory = TestDirectory::new("novel-then-refused");
    let base = recent_base_chain();
    let mut invalid = base.clone();
    invalid.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let blocks = decoded_blocks(&invalid);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, watcher_turns) = relay_turns();
    let feeder = spawn_relay_feeder(
        node,
        feeder_chain,
        blocks[103..].to_vec(),
        FeederDelivery::SingleOnRequest,
        feeder_turns,
    );
    let collector = spawn_compact_collector(node, blocks[0].header.block_hash(), watcher_turns);

    let until = until_tip(base.tip(), 1);
    let report = follow_listening_until(&directory, &base, until, node, &ScriptVerifier::new());
    feeder.join().unwrap();
    collector.join().unwrap();

    let feeder_summary = report
        .peers
        .iter()
        .find(|peer| {
            let is_inbound = peer.kind == bitcoin2050::peer_pool::ConnectionKind::Inbound;
            is_inbound && peer.handshake.their_version.start_height == 102
        })
        .expect("the feeder, inbound, stays connected");
    assert!(feeder_summary.last_block_seconds > 0);
    assert_eq!(report.dropped_peers.len(), 0, "{:?}", report.dropped_peers);
}

/// The roles of the relay test: the watcher has the node as its high-bandwidth relay, and the node
/// has the feeder, which delivered block 103, as its own.
fn assert_high_bandwidth_roles(report: &FollowReport) {
    let chose_us: Vec<_> = report
        .peers
        .iter()
        .filter(|peer| peer.chose_us_since_seconds.is_some())
        .collect();
    assert_eq!(
        chose_us.len(),
        1,
        "the watcher has us as its high-bandwidth relay"
    );
    assert!(chose_us[0].compact.wants_high_bandwidth);
    let we_chose = report
        .peers
        .iter()
        .filter(|peer| peer.we_chose_since_seconds.is_some())
        .count();
    assert_eq!(
        we_chose, 1,
        "the feeder, which delivered block 103, is ours"
    );
}

/// In the initial download (a chain whose tip is years old), nothing is relayed before its
/// connection, nor announced after it.
#[test]
fn neutral_in_the_initial_download_nothing_is_relayed_before_connection() {
    let directory = TestDirectory::new("relay-in-initial-download");
    let mut base = RegtestChain::new();
    base.mine_empty_blocks(COINBASE_MATURITY_BLOCKS + 2);
    let full = extended(&base).first_blocks(104);
    let blocks = decoded_blocks(&full);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, watcher_turns) = relay_turns();
    let feeder = spawn_relay_feeder(
        node,
        feeder_chain,
        blocks[103..].to_vec(),
        FeederDelivery::SingleOnRequest,
        feeder_turns,
    );
    let collector = spawn_compact_collector(node, blocks[0].header.block_hash(), watcher_turns);

    let report = follow_listening_until(
        &directory,
        &base,
        until_tip(full.tip(), 0),
        node,
        &ScriptVerifier::new(),
    );
    feeder.join().unwrap();
    let relayed = collector.join().unwrap();

    assert_eq!(report.tip, full.tip());
    assert_eq!(relayed, Vec::new());
    assert_eq!(report.compact_blocks_pushed_early, 0);
    assert_eq!(report.compact_blocks_sent, 0);
}

/// A block that passes the checks without the UTXO set but claims one satoshi too many is relayed
/// before its connection.
#[test]
fn breaking_a_block_refused_at_its_connection_was_relayed_and_its_whole_sender_punished() {
    let directory = TestDirectory::new("relay-then-refuse-whole");
    let base = recent_base_chain();
    let mut chain = extended(&base).first_blocks(104);
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let blocks = decoded_blocks(&chain);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, watcher_turns) = relay_turns();
    let feeder = spawn_relay_feeder(
        node,
        feeder_chain,
        blocks[103..].to_vec(),
        FeederDelivery::AllWholeOnRequest,
        feeder_turns,
    );
    let collector = spawn_compact_collector(node, blocks[0].header.block_hash(), watcher_turns);

    let until = until_tip(chain.tip_at(103), 1);
    let report = follow_listening_until(&directory, &base, until, node, &ScriptVerifier::new());
    feeder.join().unwrap();
    let relayed = collector.join().unwrap();

    assert_eq!(report.tip, chain.tip_at(103));
    let refused_hash = blocks[104].header.block_hash();
    let relayed_hashes: Vec<BlockHash> = relayed
        .iter()
        .map(|compact| compact.header.block_hash())
        .collect();
    assert!(
        relayed_hashes.contains(&refused_hash),
        "relayed before its connection"
    );
    assert!(
        report
            .refused_blocks
            .iter()
            .any(|refused| refused.block.block_hash == refused_hash)
    );
    let punished = report.dropped_peers.iter().any(|dropped| {
        matches!(
            dropped.cause,
            bitcoin2050::misbehaviour::DropCause::InvalidBlock(_)
        )
    });
    assert!(punished, "a block sent whole is its sender's fault");
}

/// The same refusal for a block rebuilt from a compact block a high-bandwidth announcer pushed.
#[test]
fn breaking_a_compact_block_refused_at_its_connection_leaves_its_sender_unpunished() {
    let directory = TestDirectory::new("relay-then-refuse-compact");
    let base = recent_base_chain();
    let mut chain = extended(&base).first_blocks(104);
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let blocks = decoded_blocks(&chain);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let feeder_chain = FeederChain::new(&directory, &blocks[..103]);
    let (feeder_turns, watcher_turns) = relay_turns();
    let feeder = spawn_relay_feeder(
        node,
        feeder_chain,
        blocks[103..].to_vec(),
        FeederDelivery::CompactOnceAnnouncer,
        feeder_turns,
    );
    let collector = spawn_compact_collector(node, blocks[0].header.block_hash(), watcher_turns);

    let until = until_tip(chain.tip_at(103), 1);
    let report = follow_listening_until(&directory, &base, until, node, &ScriptVerifier::new());
    feeder.join().unwrap();
    let relayed = collector.join().unwrap();

    assert_eq!(report.tip, chain.tip_at(103));
    let refused_hash = blocks[104].header.block_hash();
    assert!(
        report
            .refused_blocks
            .iter()
            .any(|refused| refused.block.block_hash == refused_hash)
    );
    let relayed_hashes: Vec<BlockHash> = relayed
        .iter()
        .map(|compact| compact.header.block_hash())
        .collect();
    assert!(
        relayed_hashes.contains(&refused_hash),
        "relayed before its connection"
    );
    let punished = report.dropped_peers.iter().any(|dropped| {
        matches!(
            dropped.cause,
            bitcoin2050::misbehaviour::DropCause::InvalidBlock(_)
        )
    });
    assert!(!punished, "a compact block is never its sender's fault");
}

// Parallel compact downloads

/// How long the race test waits for the node.
const RACE_WITHIN: Duration = Duration::from_secs(30);

/// What one announcer of the race sends.
struct RacerBlocks {
    delivered: Vec<(Block, u32)>,
    raced: (Block, u32),
    answers_race: bool,
    sent_before_race: Option<Vec<u8>>,
}

/// The `ping` nonce answered once the node has a transaction a racer sent in hand.
const TRANSACTION_HANDED_NONCE: u64 = 0x7e57;

/// The channels of the race: each announcer tells the other when its turn is over.
struct RaceTurns {
    following: Option<Sender<()>>,
    my_turn: Receiver<()>,
    next_turn: Sender<()>,
}

/// An announcer of the race test.
fn spawn_racer(
    node: SocketAddr,
    mut chain: FeederChain,
    blocks: RacerBlocks,
    turns: RaceTurns,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut link = connect_when_listening(node);
        link.serve_from(chain.served.clone());
        complete_handshake_offering(&mut link, 102, MESSAGE_WAIT, NODE_SERVICES).unwrap();
        let asked = next_matching(&mut link, |message| match message {
            PeerMessage::HeadersServed(_) => Some(()),
            _ => None,
        });
        assert!(
            asked.is_some(),
            "the node never asked the racer for headers"
        );
        if let Some(following) = turns.following {
            following.send(()).unwrap();
        }
        turns.my_turn.recv().unwrap();
        for (block, height) in &blocks.delivered {
            chain.extend(block, *height);
        }
        let (last_delivered, _) = blocks.delivered.last().unwrap();
        let announcement = HeadersMessage::new(vec![last_delivered.header]).unwrap();
        link.send(&NetworkMessage::Headers(announcement)).unwrap();
        let made_announcer = next_matching(&mut link, |message| match message {
            PeerMessage::Decoded(NetworkMessage::SendCompact(sent))
                if sent.high_bandwidth_byte == 1 =>
            {
                Some(())
            }
            _ => None,
        });
        assert!(
            made_announcer.is_some(),
            "the racer was never made an announcer"
        );
        turns.next_turn.send(()).unwrap();
        turns.my_turn.recv().unwrap();
        push_raced_block(&mut link, &mut chain, &blocks);
        // The last block given ends the node, and the peers with it: this turn may be nobody's any more.
        turns.next_turn.send(()).ok();
        while link.receive_before(Instant::now() + MESSAGE_WAIT).is_ok() {}
    })
}

/// A racer's second turn: `sent_before_race` sent first when given, then `raced` pushed as a
/// compact block, which the link's serving code completes with `blocktxn` only when `answers_race`
/// (the racer then holds the block).
fn push_raced_block(link: &mut PeerLink, chain: &mut FeederChain, blocks: &RacerBlocks) {
    if let Some(transaction_bytes) = &blocks.sent_before_race {
        let transaction_message = bip152_message("tx", transaction_bytes.clone()).unwrap();
        link.send(&transaction_message).unwrap();
        round_trip(link, TRANSACTION_HANDED_NONCE);
    }
    let (raced, raced_height) = &blocks.raced;
    if blocks.answers_race {
        chain.extend(raced, *raced_height);
    }
    let compact = compact_block_from(raced, 0x7ace).unwrap();
    link.send(&bip152_message("cmpctblock", compact.encode()).unwrap())
        .unwrap();
    round_trip_unless_done(link, u64::from(*raced_height));
}

/// [`extended`]'s chain and block 105, which spends the third mature coinbase: a transaction no
/// mempool of the node holds.
fn race_chain(base: &RegtestChain) -> RegtestChain {
    let mut chain = extended(base);
    let paid = anyone_can_spend(SUBSIDY_SATS - FEE_SATS);
    chain.mine(
        vec![spend(&[base.coinbase_outpoint(3)], vec![paid])],
        CoinbaseClaim::Subsidy,
    );
    chain
}

/// Block 105 is pushed by a first announcer that never sends the missing transaction, then by a
/// second that does.
#[test]
fn passing_a_second_announcer_completes_a_block_the_first_withholds() {
    let directory = TestDirectory::new("compact-race");
    let base = recent_base_chain();
    let chain = race_chain(&base);
    let blocks = decoded_blocks(&chain);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let second_directory = TestDirectory::new("compact-race-second");
    let first_chain = FeederChain::new(&directory, &blocks[..103]);
    let second_chain = FeederChain::new(&second_directory, &blocks[..103]);
    let (first_turn_sender, first_turn) = mpsc::channel();
    let (second_turn_sender, second_turn) = mpsc::channel();
    let (following_sender, following) = mpsc::channel();
    let first = spawn_racer(
        node,
        first_chain,
        RacerBlocks {
            delivered: vec![(blocks[103].clone(), 103)],
            raced: (blocks[105].clone(), 105),
            answers_race: false,
            sent_before_race: None,
        },
        RaceTurns {
            following: Some(following_sender),
            my_turn: first_turn,
            next_turn: second_turn_sender.clone(),
        },
    );
    let second = spawn_racer(
        node,
        second_chain,
        RacerBlocks {
            delivered: vec![(blocks[103].clone(), 103), (blocks[104].clone(), 104)],
            raced: (blocks[105].clone(), 105),
            answers_race: true,
            sent_before_race: None,
        },
        RaceTurns {
            following: None,
            my_turn: second_turn,
            next_turn: first_turn_sender.clone(),
        },
    );
    let starter = thread::spawn(move || {
        following.recv().unwrap();
        first_turn_sender.send(()).unwrap();
    });

    let until = FollowUntil::TipReached {
        tip: chain.tip(),
        refused_at_least: 0,
        within: RACE_WITHIN,
    };
    let report = follow_listening_until(&directory, &base, until, node, &ScriptVerifier::new());
    starter.join().unwrap();
    first.join().unwrap();
    second.join().unwrap();

    assert_eq!(report.tip, chain.tip());
    assert_eq!(report.compact.received, 4);
    assert_eq!(report.compact.transactions_requested, 4);
    assert_eq!(report.compact.rebuilt_after_request, 3);
    assert_eq!(report.compact.given_up, 0);
    assert_eq!(report.dropped_peers.len(), 0, "{:?}", report.dropped_peers);
}

// Optimistic reconstruction: a compact block of a block already in flight from three peers is
// rebuilt from the mempool alone, without a request.

/// The redeem script `OP_TRUE` behind a P2SH output: a standard output that a standard input spends
/// with no signature and no witness, its scriptSig pushing the script.
const TRUE_REDEEM_SCRIPT: [u8; 1] = [0x51];
/// The height of the block the optimistic test races.
const OPTIMISTIC_HEIGHT: u32 = 106;
/// The `ping` nonce answered once the node has the outbound peer's announcement in hand.
const ANNOUNCEMENT_HANDED_NONCE: u64 = 0xa11;

/// The P2SH output of [`TRUE_REDEEM_SCRIPT`] worth `amount_sats`.
fn pay_to_true_script_hash(amount_sats: u64) -> bitcoin::TxOut {
    let redeem_script = bitcoin::ScriptBuf::from_bytes(TRUE_REDEEM_SCRIPT.to_vec());
    bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(amount_sats),
        script_pubkey: bitcoin::ScriptBuf::new_p2sh(&redeem_script.script_hash()),
    }
}

/// The scriptSig spending a [`pay_to_true_script_hash`] output: the push of the script.
fn true_script_hash_input() -> bitcoin::ScriptBuf {
    let pushed = <&bitcoin::script::PushBytes>::try_from(TRUE_REDEEM_SCRIPT.as_slice()).unwrap();
    bitcoin::script::Builder::new()
        .push_slice(pushed)
        .into_script()
}

/// The optimistic test's chain and the transaction its last block holds.
fn optimistic_chain(base: &RegtestChain) -> (RegtestChain, bitcoin::Transaction) {
    let mut chain = base.clone();
    let funding_output = pay_to_true_script_hash(SUBSIDY_SATS - FEE_SATS);
    let funding = spend(&[base.coinbase_outpoint(1)], vec![funding_output]);
    let funded = bitcoin::OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    chain.mine(vec![funding], CoinbaseClaim::Subsidy);
    for spent_height in [2, 3] {
        let paid = anyone_can_spend(SUBSIDY_SATS - FEE_SATS);
        let coinbase_spend = spend(&[base.coinbase_outpoint(spent_height)], vec![paid]);
        chain.mine(vec![coinbase_spend], CoinbaseClaim::Subsidy);
    }
    let paid = pay_to_true_script_hash(SUBSIDY_SATS - 2 * FEE_SATS);
    let mut standard_spend = spend(&[funded], vec![paid]);
    standard_spend.input[0].script_sig = true_script_hash_input();
    chain.mine(vec![standard_spend.clone()], CoinbaseClaim::Subsidy);
    (chain, standard_spend)
}

/// The outbound peer of the optimistic test.
fn spawn_outbound_announcer(
    listener: TcpListener,
    chain: FeederChain,
    announced: BlockHeader,
    turns: RaceTurns,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let feeder = chain;
        let (stream, peer_address) = listener.accept().unwrap();
        let mut link = PeerLink::accept(
            stream,
            peer_address,
            Network::Regtest,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        link.serve_from(feeder.served.clone());
        let local_nonces = LocalNonces::new();
        let settings = HandshakeSettings {
            start_height: 102,
            timeout: MESSAGE_WAIT,
            offer: HandshakeOffer {
                services: NODE_SERVICES,
                transaction_relay: TransactionRelayMode::Disabled,
                user_agent: OwnUserAgent::default(),
            },
            address_relay: AddressRelayRole::Participates,
            local_nonces: &local_nonces,
            peer_services: ServiceFlags::NONE,
        };
        complete_inbound_handshake(&mut link, &settings).unwrap();
        while turns.my_turn.try_recv().is_err() {
            // The base chain is served while the link is read.
            let read = link.receive_before(Instant::now() + Duration::from_millis(50));
            assert!(
                read.is_ok(),
                "the node left its outbound peer before its turn"
            );
        }
        let announcement = HeadersMessage::new(vec![announced]).unwrap();
        link.send(&NetworkMessage::Headers(announcement)).unwrap();
        round_trip(&mut link, ANNOUNCEMENT_HANDED_NONCE);
        turns.next_turn.send(()).unwrap();
        while link.receive_before(Instant::now() + MESSAGE_WAIT).is_ok() {}
    })
}

/// The blocks of an announcer of the optimistic test: from 103 to `last_delivered` on its first
/// turn, then 106 raced and never completed, after `sent_before_race` when given.
fn optimistic_announcer_blocks(
    blocks: &[Block],
    last_delivered: u32,
    sent_before_race: Option<Vec<u8>>,
) -> RacerBlocks {
    let mut delivered = Vec::new();
    for height in FIRST_NEW_HEIGHT..=last_delivered {
        let block = blocks[usize::try_from(height).unwrap()].clone();
        delivered.push((block, height));
    }
    let raced_block = blocks[usize::try_from(OPTIMISTIC_HEIGHT).unwrap()].clone();
    RacerBlocks {
        delivered,
        raced: (raced_block, OPTIMISTIC_HEIGHT),
        answers_race: false,
        sent_before_race,
    }
}

/// The peers of the optimistic test, in the order of their turns.
fn spawn_optimistic_peers(
    node: SocketAddr,
    outbound: TcpListener,
    blocks: &[Block],
    missed_transaction: Vec<u8>,
    directories: &[TestDirectory; 4],
) -> Vec<JoinHandle<()>> {
    let (senders, receivers): (Vec<_>, Vec<_>) = (0..4).map(|_| mpsc::channel()).unzip();
    let mut receivers = receivers.into_iter();
    let (following_sender, following) = mpsc::channel();
    let mut following_sender = Some(following_sender);
    let announcer_blocks = [
        optimistic_announcer_blocks(blocks, 103, None),
        optimistic_announcer_blocks(blocks, 104, None),
        optimistic_announcer_blocks(blocks, 105, Some(missed_transaction)),
    ];
    let mut peers = Vec::new();
    for (announcer, racer_blocks) in announcer_blocks.into_iter().enumerate() {
        let turns = RaceTurns {
            following: following_sender.take(),
            my_turn: receivers.next().unwrap(),
            next_turn: senders[announcer + 1].clone(),
        };
        let chain = FeederChain::new(&directories[announcer], &blocks[..103]);
        peers.push(spawn_racer(node, chain, racer_blocks, turns));
    }
    let outbound_turns = RaceTurns {
        following: None,
        my_turn: receivers.next().unwrap(),
        next_turn: senders[0].clone(),
    };
    let outbound_chain = FeederChain::storing_every_block(&directories[3], &blocks[..103]);
    let announced = blocks[usize::try_from(OPTIMISTIC_HEIGHT).unwrap()].header;
    peers.push(spawn_outbound_announcer(
        outbound,
        outbound_chain,
        announced,
        outbound_turns,
    ));
    let first_turn = senders[0].clone();
    peers.push(thread::spawn(move || {
        following.recv().unwrap();
        first_turn.send(()).unwrap();
    }));
    peers
}

/// Block 106 is in flight from three peers already (the outbound peer that announced it and never
/// serves it, and two announcers that withhold the transaction it misses) when a third announcer
/// hands the node that transaction and pushes the block.
#[test]
fn passing_a_block_in_flight_from_three_peers_is_rebuilt_from_the_mempool_alone() {
    let base = recent_base_chain();
    let (chain, missed_transaction) = optimistic_chain(&base);
    let blocks = decoded_blocks(&chain);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let outbound = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let outbound_address = outbound.local_addr().unwrap();
    let directories = ["first", "second", "third", "outbound"]
        .map(|name| TestDirectory::new(&format!("compact-optimistic-{name}")));
    let missed_bytes = bitcoin::consensus::serialize(&missed_transaction);
    let peers = spawn_optimistic_peers(node, outbound, &blocks, missed_bytes, &directories);

    let node_directory = TestDirectory::new("compact-optimistic-node");
    let setup = NodeSetup {
        operator: outbound_address,
        listening: node,
        mempool: Some(MempoolRuntime::with_options(MempoolOptions::default())),
    };
    let until = until_tip(chain.tip(), 0);
    let report = follow_from_operator(&node_directory, setup, until, &ScriptVerifier::new());
    for peer in peers {
        peer.join().unwrap();
    }

    assert_eq!(report.tip, chain.tip());
    assert_eq!(report.compact.rebuilt_optimistically, 1);
    // One for each of 103, 104 and 105, then 106's from the first two announcers: none from the
    // third.
    assert_eq!(report.compact.transactions_requested, 5);
    assert_eq!(report.compact.given_up, 0);
    assert_eq!(report.dropped_peers.len(), 0, "{:?}", report.dropped_peers);
}

// The transactions kept for compact blocks: a transaction the node refused is kept, and a block
// holding it is rebuilt without asking for it.

/// Block 103 pays a standard output anyone can spend, block 104 spends it with no fee: a
/// transaction the node refuses (below the minimum relay fee) and keeps for compact blocks.
fn refused_spend_chain(base: &RegtestChain) -> (RegtestChain, bitcoin::Transaction) {
    let mut chain = base.clone();
    let funded_sats = SUBSIDY_SATS - FEE_SATS;
    let funding = spend(
        &[base.coinbase_outpoint(1)],
        vec![pay_to_true_script_hash(funded_sats)],
    );
    let funded = bitcoin::OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    chain.mine(vec![funding], CoinbaseClaim::Subsidy);
    let mut free_spend = spend(&[funded], vec![pay_to_true_script_hash(funded_sats)]);
    free_spend.input[0].script_sig = true_script_hash_input();
    chain.mine(vec![free_spend.clone()], CoinbaseClaim::Subsidy);
    (chain, free_spend)
}

/// An announcer hands the node a transaction it refuses (no fee), then pushes block 104, which
/// holds it, and never completes the block.
#[test]
fn derived_a_refused_transaction_kept_for_compact_blocks_fills_its_block() {
    let base = recent_base_chain();
    let (chain, free_spend) = refused_spend_chain(&base);
    let blocks = decoded_blocks(&chain);
    let node = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let racer_directory = TestDirectory::new("compact-extra-pool-racer");
    let (turn_sender, my_turn) = mpsc::channel();
    let (following_sender, following) = mpsc::channel();
    let racer_blocks = RacerBlocks {
        delivered: vec![(blocks[103].clone(), FIRST_NEW_HEIGHT)],
        raced: (blocks[104].clone(), FIRST_NEW_HEIGHT + 1),
        answers_race: false,
        sent_before_race: Some(bitcoin::consensus::serialize(&free_spend)),
    };
    let turns = RaceTurns {
        following: Some(following_sender),
        my_turn,
        next_turn: turn_sender.clone(),
    };
    let racer_chain = FeederChain::new(&racer_directory, &blocks[..103]);
    let racer = spawn_racer(node, racer_chain, racer_blocks, turns);
    let starter = thread::spawn(move || {
        following.recv().unwrap();
        turn_sender.send(()).unwrap();
    });

    let directory = TestDirectory::new("compact-extra-pool");
    let (source, source_peer) = serve(&base, PeerBehaviour::Honest);
    let setup = NodeSetup {
        operator: source,
        listening: node,
        mempool: Some(MempoolRuntime::with_options(MempoolOptions::default())),
    };
    let report = follow_from_operator(
        &directory,
        setup,
        until_tip(chain.tip(), 0),
        &ScriptVerifier::new(),
    );
    source_peer.join();
    starter.join().unwrap();
    racer.join().unwrap();

    assert_eq!(report.tip, chain.tip());
    assert_eq!(report.compact.transactions_requested, 1);
    assert_eq!(report.dropped_peers.len(), 0, "{:?}", report.dropped_peers);
}
