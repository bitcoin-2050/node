//! Bricks 4 and 5: the node's RPC, REST and ZMQ interfaces and its mining service, end to end.

mod support;

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::follow::{
    FollowOptions, FollowReport, FollowUntil, Following, sync_and_follow_with,
    sync_and_follow_with_state,
};
use bitcoin2050::interface_options::InterfaceOptions;
use bitcoin2050::mempool::service::SharedMempool;
use bitcoin2050::paged_state::PagedUtxoState;
use bitcoin2050::ready_peers::FirstPush;
use bitcoin2050::rpc::methods::blockchain::{CoinSetWalkFailure, walk_coin_set};
use bitcoin2050::services::chain_view::PublishedChain;
use bitcoin2050::services::launch::{RunningInterfaces, launch_interfaces};
use bitcoin2050::services::notifications::{BlockEvent, ChainNotifications, DownloadState};
use bitcoin2050::services::requests::{
    CoinSetDigest, CoinSetHashType, CoinSetSnapshot, CoinSetSource, FollowerQuestion, LocalRequest,
    LocalRequests,
};
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050::zmq::{DEFAULT_HIGH_WATER_MARK, PublisherSetting, Topic};
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness, compute_merkle_root,
};
use bitcoin2050_validation::ScriptVerifier;
use serde_json::{Value, json};
use support::rpc_client::{RpcClient, RpcCookie, with_plain_numbers};
use support::{PeerBehaviour, PeerRecord, RegtestChain, TestDirectory, serve, test_options};

/// Far more than a loaded machine needs.
const PATIENCE: Duration = Duration::from_secs(120);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a test reads the mempool while a block waits for it: a hundred times what the block takes.
const READING_TIME: Duration = Duration::from_millis(500);
/// How long a template is made in the tests where a block comes meanwhile: much longer than any.
const TEMPLATE_TIME: Duration = Duration::from_secs(2);
/// Time enough for the loop of an idle node to make many turns.
const MANY_TURNS: Duration = Duration::from_millis(500);
/// The follower runs until `stop`.
const FOLLOW_UNTIL_STOPPED: Duration = Duration::from_secs(3_600);
/// The BIP34 height push of a coinbase at a height below 17: `OP_n`.
const OP_1: u8 = 0x51;
/// The `testmempoolaccept` calls timed in a row.
const MEMPOOL_CALLS: usize = 20;
/// What "at once" allows for a mempool request on a loaded machine: well below the loop's wait for
/// events (`EVENT_WAIT`, 100 ms), which each such request waited before.
const MEMPOOL_ANSWER_AT_ONCE: Duration = Duration::from_millis(30);

/// The requests about the peers queued on the follower's events channel ahead of a template
/// request: far more than the follower serves while the test queues them, one per turn of its loop.
const QUEUED_PEER_REQUESTS: usize = 2_000;

/// Where the node keeps its UTXO state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateForm {
    /// The whole set in memory, written to a file.
    InMemory,
    /// The page engine on disk, its coins cache in front.
    OnDisk,
}

/// Syncs then follows with the state kept as `form` says; the report, for a state in memory only.
fn sync_and_follow_as(
    form: StateForm,
    request: &SyncRequest,
    persistence: &Persistence,
    following: Following,
) -> Result<Option<FollowReport>, String> {
    let verifier = ScriptVerifier::new();
    match form {
        StateForm::InMemory => {
            sync_and_follow_with(request, persistence, &verifier, test_options(2), following)
                .map(Some)
                .map_err(|error| error.to_string())
        }
        StateForm::OnDisk => sync_and_follow_with_state::<PagedUtxoState>(
            request,
            persistence,
            &verifier,
            test_options(2),
            following,
        )
        .map(|_| None)
        .map_err(|error| error.to_string()),
    }
}

/// How a test node is set up.
struct NodeSetup {
    publisher: HashBlockPublisher,
    form: StateForm,
    /// A subscriber to the chain's events, beside the node's own.
    subscriber: Option<Arc<dyn ChainNotifications>>,
    /// How the one peer it syncs from behaves.
    peer: PeerBehaviour,
}

/// A node serving its interfaces, and how to reach and stop it.
struct ServingNode {
    rpc: RpcClient,
    rpc_address: SocketAddr,
    zmq_address: Option<SocketAddr>,
    /// The follower's report, for a state in memory; none for a state on disk.
    follower: JoinHandle<Result<Option<FollowReport>, String>>,
    running: RunningInterfaces,
    /// The way of the requests to the follower.
    requests: LocalRequests,
    mempool: SharedMempool,
    /// The chain as the interfaces read it.
    chain: PublishedChain,
    directory: TestDirectory,
    /// The test peer the node synced from.
    served_peer: support::ServedPeer,
}

/// Whether the node publishes ZMQ's `hashblock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashBlockPublisher {
    Published,
    /// `hashblock`, `rawblock` and `sequence`, each on its own port.
    WithEveryBlockTopic,
    Absent,
}

/// RPC and REST on a free loopback port, and ZMQ `hashblock` when `publisher` says so.
fn interface_options(publisher: HashBlockPublisher) -> InterfaceOptions {
    let mut options = InterfaceOptions {
        rpc_port: Some(0),
        serves_rest: true,
        ..InterfaceOptions::default()
    };
    let topics: &[Topic] = match publisher {
        HashBlockPublisher::Published => &[Topic::HashBlock],
        HashBlockPublisher::WithEveryBlockTopic => {
            &[Topic::HashBlock, Topic::RawBlock, Topic::Sequence]
        }
        HashBlockPublisher::Absent => &[],
    };
    for topic in topics {
        options.zmq_publishers.push(PublisherSetting {
            topic: *topic,
            address: "tcp://127.0.0.1:0".parse().unwrap(),
            high_water_mark: DEFAULT_HIGH_WATER_MARK,
        });
    }
    options
}

/// The state written to `state_file` each forty blocks.
fn state_kept_in(state_file: PathBuf) -> Persistence {
    Persistence {
        blocks_root: None,
        state_file,
        checkpoint_interval_blocks: std::num::NonZeroUsize::new(40).unwrap(),
        checkpoint_heavy_bytes: 0,
    }
}

impl ServingNode {
    /// Syncs `chain` from a test peer and serves RPC, REST, and ZMQ `hashblock` when `publisher`
    /// says so, until `stop`.
    fn start(chain: &RegtestChain, name: &str, publisher: HashBlockPublisher) -> ServingNode {
        let setup = NodeSetup {
            publisher,
            form: StateForm::InMemory,
            subscriber: None,
            peer: PeerBehaviour::Honest,
        };
        ServingNode::start_with(chain, name, setup)
    }

    /// [`ServingNode::start`], set up as `setup` says.
    fn start_with(chain: &RegtestChain, name: &str, setup: NodeSetup) -> ServingNode {
        let NodeSetup {
            publisher,
            form,
            subscriber,
            peer,
        } = setup;
        let directory = TestDirectory::new(name);
        let state_file = directory.path.join("utxo-set.bin");
        let options = interface_options(publisher);
        let mut launched =
            launch_interfaces(&options, ChainName::Regtest, ChainWork::ZERO, &state_file).unwrap();
        launched.interfaces.notifications.extend(subscriber);
        let running = launched.running;
        let requests = launched.interfaces.requests.clone();
        let mempool = launched.mempool.shared().clone();
        let published_chain = launched.interfaces.chain.clone();
        let rpc_address = running.rpc_address.unwrap();
        let zmq_address = running
            .zmq
            .as_ref()
            .and_then(|publishers| publishers.local_address_of(Topic::HashBlock));
        let cookie = RpcCookie::read_from_file(&options.cookie_path(&state_file)).unwrap();
        let (peer_address, served_peer) = serve(chain, peer);
        let follower = thread::spawn(move || {
            let request = SyncRequest {
                chain: ChainName::Regtest,
                peers: PeerSource::Operator(vec![peer_address.into()]),
                target: SyncTarget::BestChain,
            };
            let persistence = state_kept_in(state_file);
            let follow = FollowOptions {
                until: FollowUntil::Elapsed(FOLLOW_UNTIL_STOPPED),
                state_write_interval: FOLLOW_UNTIL_STOPPED,
            };
            let following = Following {
                follow,
                mempool: Some(launched.mempool),
                binds: Vec::new(),
                interfaces: Some(launched.interfaces),
            };
            sync_and_follow_as(form, &request, &persistence, following)
        });
        let node = ServingNode {
            rpc: RpcClient::new(rpc_address, cookie),
            rpc_address,
            zmq_address,
            follower,
            running,
            requests,
            mempool,
            chain: published_chain,
            directory,
            served_peer,
        };
        node.wait_for_height(chain.tip_height());
        node.wait_for_the_follower();
        node
    }

    /// The address the ZMQ publisher of `topic` listens on.
    fn zmq_address_of(&self, topic: Topic) -> SocketAddr {
        self.running
            .zmq
            .as_ref()
            .and_then(|publishers| publishers.local_address_of(topic))
            .unwrap()
    }

    fn call(&mut self, method: &str, params: &Value) -> Value {
        self.rpc.call(method, params, CALL_TIMEOUT).unwrap()
    }

    /// Waits until the node answers and its tip is at `height`.
    fn wait_for_height(&self, height: u32) {
        let started = Instant::now();
        loop {
            let body = json!({"method": "getblockcount", "params": [], "id": 1}).to_string();
            if let Some((status, reply)) = self.raw_post(&body)
                && status == 200
                && serde_json::from_str::<Value>(&reply).unwrap()["result"] == json!(height)
            {
                return;
            }
            assert!(
                started.elapsed() < PATIENCE,
                "the node never reached height {height}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits until the follower takes the requests. The sync before it answers about the coins too, and a node stopped there has no report to give.
    fn wait_for_the_follower(&self) {
        let started = Instant::now();
        let asked_of_the_follower =
            |reply| LocalRequest::Question(FollowerQuestion::HeadersPublished { reply });
        while self.requests.ask(asked_of_the_follower).is_err() {
            assert!(
                started.elapsed() < PATIENCE,
                "the follower never took the requests"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// A POST with the cookie, its status and body; `None` when the node is unreachable.
    fn raw_post(&self, body: &str) -> Option<(u16, String)> {
        let cookie = std::fs::read_to_string(self.directory.path.join(".cookie")).ok()?;
        let authorization = support::rpc_client::encode_base64(cookie.as_bytes());
        let request = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {authorization}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        http_exchange(self.rpc_address, request.as_bytes())
    }

    /// `stop`, then the follower's end and the servers' stop.
    fn stop(mut self) -> FollowReport {
        assert_eq!(
            self.call("stop", &json!([])),
            json!("Bitcoin 2050 stopping")
        );
        let report = self.follower.join().unwrap().unwrap();
        self.running.stop();
        report.unwrap()
    }

    /// `stop`, for a node whose state is on disk: no report to give.
    fn stop_on_disk(mut self) {
        assert_eq!(
            self.call("stop", &json!([])),
            json!("Bitcoin 2050 stopping")
        );
        let report = self.follower.join().unwrap().unwrap();
        self.running.stop();
        assert!(report.is_none());
    }
}

/// One HTTP exchange on a fresh connection closed by the reply: status and body.
fn http_exchange(address: SocketAddr, request: &[u8]) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(address).ok()?;
    stream.set_read_timeout(Some(CALL_TIMEOUT)).ok()?;
    stream.write_all(request).ok()?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).ok()?;
    let text = String::from_utf8_lossy(&reply).into_owned();
    let status = text.get(9..12)?.parse().ok()?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_owned());
    Some((status, body))
}

/// A block mined on the template `template`: its coinbase pays `OP_TRUE` the template's value and
/// commits to the witnesses as the template says.
fn mine_template(template: &Value) -> Block {
    let height = u8::try_from(template["height"].as_u64().unwrap()).unwrap();
    let mut outputs = vec![TransactionOutput {
        value: SerializedAmount(
            i64::try_from(template["coinbasevalue"].as_u64().unwrap()).unwrap(),
        ),
        script_pubkey: vec![OP_1].into(),
    }];
    if let Some(commitment) = template["default_witness_commitment"].as_str() {
        outputs.push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: decode_hex(commitment).into(),
        });
    }
    let coinbase = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: u32::MAX,
            },
            script_sig: vec![1, height, 0],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs,
        lock_time: 0,
    };
    let mut transactions = vec![coinbase];
    for entry in template["transactions"].as_array().unwrap() {
        transactions
            .push(Transaction::decode_exact(&decode_hex(entry["data"].as_str().unwrap())).unwrap());
    }
    let txids: Vec<Txid> = transactions.iter().map(Transaction::txid).collect();
    let merkle_root = compute_merkle_root(&txids).root();
    let mut previous = decode_hex(template["previousblockhash"].as_str().unwrap());
    previous.reverse();
    let mut header = BlockHeader {
        version: i32::try_from(template["version"].as_i64().unwrap()).unwrap(),
        previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(
            previous.try_into().unwrap(),
        )),
        merkle_root,
        time: u32::try_from(template["curtime"].as_u64().unwrap()).unwrap(),
        bits: u32::from_str_radix(template["bits"].as_str().unwrap(), 16).unwrap(),
        nonce: 0,
    };
    find_nonce(&mut header);
    Block {
        header,
        transactions,
    }
}

/// Raises the nonce of `header` up to one that proves its work.
fn find_nonce(header: &mut BlockHeader) {
    while !meets_regtest_target(header) {
        header.nonce += 1;
    }
}

/// Regtest's target, `0x7fffff << 232`: the hash's top byte under `0x80` is enough in practice
/// (half the hashes), checked exactly on the top three bytes.
fn meets_regtest_target(header: &BlockHeader) -> bool {
    let hash = header.block_hash();
    let bytes = hash.as_hash().as_bytes();
    let top = u32::from(bytes[31]) << 16 | u32::from(bytes[30]) << 8 | u32::from(bytes[29]);
    top <= 0x7f_ffff
}

fn decode_hex(text: &str) -> Vec<u8> {
    bitcoin2050::rpc::json::decode_hex(text).unwrap()
}

fn encode_hex(bytes: &[u8]) -> String {
    bitcoin2050::rpc::json::hex_string(bytes)
}

#[test]
fn passing_the_node_answers_rpc_on_the_chain_it_synced_and_stops_on_request() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-passing", HashBlockPublisher::Absent);
    let tip = chain.tip();
    assert_eq!(
        node.call("getbestblockhash", &json!([])),
        json!(tip.block_hash.as_hash().to_display_hex())
    );
    let info = node.call("getblockchaininfo", &json!([]));
    assert_eq!(info["chain"], "regtest");
    assert_eq!(info["blocks"], json!(chain.tip_height()));
    let block = node.call(
        "getblock",
        &json!([tip.block_hash.as_hash().to_display_hex(), 2]),
    );
    assert_eq!(block["tx"][1]["fee"], json!(0.0001));
    let statistics = node.call("gettxoutsetinfo", &json!(["muhash"]));
    assert_eq!(statistics["height"], json!(chain.tip_height()));
    assert_eq!(statistics["muhash"].as_str().map(str::len), Some(64));
    let report = node.stop();
    assert_eq!(report.tip.block_hash, tip.block_hash);
}

#[test]
fn breaking_submitted_blocks_get_the_bip22_answers() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-breaking", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let mut block = mine_template(&template);
    block.header.merkle_root = MerkleRoot::from_hash(Hash256::ZERO);
    while !meets_regtest_target(&block.header) {
        block.header.nonce += 1;
    }
    let mutated = node.call(
        "submitblock",
        &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))]),
    );
    assert_eq!(mutated, json!("bad-txnmrklroot"));
    let mut orphan = mine_template(&template);
    orphan.header.previous_block_hash = BlockHash::from_hash(Hash256::from_bytes([9; 32]));
    // The block is checked by itself, its proof of work first, before its parent is looked for: the
    // two answers.
    while meets_regtest_target(&orphan.header) {
        orphan.header.nonce += 1;
    }
    let without_work = submit(&mut node, &orphan);
    assert_eq!(without_work, json!("high-hash"));
    while !meets_regtest_target(&orphan.header) {
        orphan.header.nonce += 1;
    }
    let unknown_parent = submit(&mut node, &orphan);
    assert_eq!(unknown_parent, json!("prev-blk-not-found"));

    // Judged by itself before its place.
    orphan.header.merkle_root = MerkleRoot::from_hash(Hash256::ZERO);
    while !meets_regtest_target(&orphan.header) {
        orphan.header.nonce += 1;
    }
    let faulty_orphan = submit(&mut node, &orphan);
    assert_eq!(faulty_orphan, json!("bad-txnmrklroot"));
    let no_block = node.rpc.call("submitblock", &json!(["00"]), CALL_TIMEOUT);
    assert!(
        no_block
            .unwrap_err()
            .to_string()
            .contains("Block decode failed")
    );
    node.stop();
}

/// A block found invalid as it is connected is not written.
#[test]
fn breaking_a_block_found_invalid_is_known_by_its_header_alone() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-invalid", HashBlockPublisher::Absent);
    let mut template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let allowed_sats = template["coinbasevalue"].as_u64().unwrap();
    template["coinbasevalue"] = json!(allowed_sats + 1);
    let block = mine_template(&template);
    let block_hash = json!([display_hash_of(&block)]);

    let verdict = submit(&mut node, &block);

    assert_eq!(verdict, json!("bad-cb-amount"));
    let header = node.call("getblockheader", &block_hash);
    assert_eq!(header["confirmations"], json!(-1));
    let refused = node.rpc.call("getblock", &block_hash, CALL_TIMEOUT);
    let message = refused.unwrap_err().to_string();
    assert!(
        message.contains("Block not available (not fully downloaded)"),
        "{message}"
    );
    node.stop();
}

#[test]
fn neutral_a_mined_template_is_accepted_then_a_duplicate_and_the_tip_moves_once() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-neutral", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    assert_eq!(template["height"], json!(chain.tip_height() + 1));
    let block = mine_template(&template);
    let hex = encode_hex(&block.encode(TransactionEncoding::WithWitness));
    assert_eq!(node.call("submitblock", &json!([hex])), Value::Null);
    assert_eq!(node.call("submitblock", &json!([hex])), json!("duplicate"));
    assert_eq!(
        node.call("getblockcount", &json!([])),
        json!(chain.tip_height() + 1)
    );
    let waited = node.call(
        "waitfornewblock",
        &json!([1, chain.tip().block_hash.as_hash().to_display_hex()]),
    );
    assert_eq!(
        waited["hash"],
        json!(block.header.block_hash().as_hash().to_display_hex())
    );
    node.stop();
}

/// The template on a block may take long to make, and holds the mempool meanwhile: the block is the tip for everyone all the same,
/// and a pool that asks how far the node is has its answer.
#[test]
fn passing_a_new_tip_is_told_while_a_template_is_being_made() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(
        &chain,
        "rpc-tip-beside-template",
        HashBlockPublisher::Absent,
    );
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let hex = encode_hex(&mine_template(&template).encode(TransactionEncoding::WithWitness));
    let submission = json!({"method": "submitblock", "params": [hex], "id": 1}).to_string();
    let question = json!({"method": "getmininginfo", "params": [], "id": 2}).to_string();
    let next_height = chain.tip_height() + 1;

    let mempool = node.mempool.clone();
    let template_being_made = mempool.read_for_a_template();
    let accepted = thread::scope(|scope| {
        let submitting = scope.spawn(|| node.raw_post(&submission));
        node.wait_for_height(next_height);
        let (_status, told) = node.raw_post(&question).unwrap();
        let told: Value = serde_json::from_str(&told).unwrap();
        assert_eq!(told["result"]["blocks"], json!(next_height));
        assert!(!submitting.is_finished(), "the template was not in the way");
        drop(template_being_made);
        submitting.join().unwrap().unwrap()
    });

    let verdict: Value = serde_json::from_str(&accepted.1).unwrap();
    assert_eq!(verdict["result"], Value::Null);
    assert_eq!(verdict["error"], Value::Null);
    node.stop();
}

/// A payment comes while a template is being made, then a block. The loop judges both, in turn: it must have the block
/// before the template is done.
#[test]
fn breaking_a_payment_that_comes_during_a_template_does_not_hold_the_next_block_back() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(
        &chain,
        "rpc-payment-beside-template",
        HashBlockPublisher::Absent,
    );
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let hex = encode_hex(&mine_template(&template).encode(TransactionEncoding::WithWitness));
    let submission = json!({"method": "submitblock", "params": [hex], "id": 1}).to_string();
    let payment =
        json!({"method": "testmempoolaccept", "params": [[spend_of_nothing_hex()]], "id": 2})
            .to_string();
    let next_height = chain.tip_height() + 1;

    let mempool = node.mempool.clone();
    let waited = thread::scope(|scope| {
        let template_being_made = mempool.read_for_a_template();
        let paying = scope.spawn(|| node.raw_post(&payment));
        thread::sleep(MANY_TURNS);
        let given_at = Instant::now();
        let submitting = scope.spawn(|| node.raw_post(&submission));
        let telling = scope.spawn(|| {
            node.wait_for_height(next_height);
            Instant::now()
        });
        thread::sleep(TEMPLATE_TIME);
        drop(template_being_made);
        paying.join().unwrap().unwrap();
        submitting.join().unwrap().unwrap();
        telling.join().unwrap().duration_since(given_at)
    });
    node.stop();

    assert!(
        waited < TEMPLATE_TIME,
        "the block waited {waited:?}, for a template of {TEMPLATE_TIME:?}"
    );
}

/// Whatever a command asks of the mempool while a template is being made, and nothing at all: the loop still answers for
/// the peers, and each command has its answer in the end.
#[test]
fn derived_the_loop_turns_whatever_is_asked_of_the_mempool_during_a_template() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start(
        &chain,
        "rpc-loop-beside-template",
        HashBlockPublisher::Absent,
    );
    let payment = spend_of_nothing_hex();
    let unknown_txid = "11".repeat(32);
    let calls = [
        ("testmempoolaccept", json!([[payment]])),
        ("sendrawtransaction", json!([payment])),
        ("submitpackage", json!([[payment, payment]])),
        ("prioritisetransaction", json!([unknown_txid, 0, 1_000])),
        ("uptime", json!([])),
    ];
    // Only the loop knows them.
    let peers = json!({"method": "getpeerinfo", "params": [], "id": 2}).to_string();
    let mempool = node.mempool.clone();
    let mut waits = Vec::new();
    for (method, params) in calls {
        let call = json!({"method": method, "params": params, "id": 1}).to_string();
        let template_being_made = mempool.read_for_a_template();
        thread::scope(|scope| {
            let calling = scope.spawn(|| node.raw_post(&call));
            thread::sleep(MANY_TURNS);
            let asked_at = Instant::now();
            let asking = scope.spawn(|| {
                let answer = node.raw_post(&peers);
                (answer, Instant::now())
            });
            thread::sleep(MANY_TURNS);
            drop(template_being_made);
            let (answer, answered_at) = asking.join().unwrap();
            assert_eq!(answer.unwrap().0, 200, "{method}");
            waits.push((method, answered_at.duration_since(asked_at)));
            assert!(calling.join().unwrap().is_some(), "{method}");
        });
    }
    node.stop();

    for (method, waited) in waits {
        assert!(waited < MANY_TURNS, "{method}: {waited:?}");
    }
}

/// A pool is told of a block, and one of its miners finds the next at that very moment. The node is stopped just after it
/// told the tip, by whoever reads the mempool: it knows whom to tell of the next block already.
#[test]
fn derived_the_peers_of_the_next_block_are_known_when_the_tip_is_told() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-next-push", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let hex = encode_hex(&mine_template(&template).encode(TransactionEncoding::WithWitness));
    let submission = json!({"method": "submitblock", "params": [hex], "id": 1}).to_string();

    let mempool = node.mempool.clone();
    let reading = mempool.read_for_a_template();
    let found_next = thread::scope(|scope| {
        let submitting = scope.spawn(|| node.raw_post(&submission));
        node.wait_for_height(chain.tip_height() + 1);
        let tip_hash = node.chain.tip().unwrap().block_hash;
        let any_other = BlockHash::default();
        let push = node.chain.ready_peers().claim(&tip_hash, &any_other);
        assert!(!submitting.is_finished(), "the node was not stopped");
        drop(reading);
        submitting.join().unwrap().unwrap();
        push
    });

    assert!(
        matches!(found_next, FirstPush::ToPeers(_)),
        "{found_next:?}"
    );
    node.stop();
}

/// `block` with the reserved value its commitment counts (BIP141) in its coinbase, which a proposal
/// must carry; `submitblock` adds it.
fn with_reserved_value(mut block: Block) -> Block {
    block.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![0; 32]]);
    block
}

/// A miner's software may add bytes after the block. The node reads the block and ignores them: the
/// block is not lost.
#[test]
fn passing_a_block_followed_by_other_bytes_is_taken_without_them() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-bytes-after", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = with_reserved_value(mine_template(&template));
    let hex = encode_hex(&block.encode(TransactionEncoding::WithWitness));
    let followed = json!([format!("{hex}00ff")]);
    let proposal = json!([{"mode": "proposal", "data": format!("{hex}00ff"), "rules": ["segwit"]}]);

    let proposed = node.call("getblocktemplate", &proposal);
    let submitted = node.call("submitblock", &followed);

    assert_eq!(proposed, Value::Null);
    assert_eq!(submitted, Value::Null);
    let block_hash = block.header.block_hash().as_hash().to_display_hex();
    assert_eq!(node.call("getbestblockhash", &json!([])), json!(block_hash));
    assert_eq!(node.call("getblock", &json!([block_hash, 0])), json!(hex));
    node.stop();
}

/// A block that fails its own checks is refused before its header is looked at: the right block of
/// the same header is judged as if nothing had come.
#[test]
fn breaking_a_block_refused_by_itself_leaves_no_header_behind() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-refused-alone", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = with_reserved_value(mine_template(&template));
    let mut altered = block.clone();
    let script = &mut altered.transactions[0].outputs[0].script_pubkey;
    *script = [&script[..], &[0x51]].concat().into();
    let right = encode_hex(&block.encode(TransactionEncoding::WithWitness));
    let wrong = encode_hex(&altered.encode(TransactionEncoding::WithWitness));
    let block_hash = json!([block.header.block_hash().as_hash().to_display_hex()]);
    let tips_before = node.call("getchaintips", &json!([]));

    let first = node.call("submitblock", &json!([wrong]));
    let second = node.call("submitblock", &json!([wrong]));

    assert_eq!(first, json!("bad-txnmrklroot"));
    assert_eq!(second, first, "nothing is remembered of it");
    assert_eq!(node.call("getchaintips", &json!([])), tips_before);
    let header = node.rpc.call("getblockheader", &block_hash, CALL_TIMEOUT);
    assert!(header.unwrap_err().to_string().contains("Block not found"));
    let proposal = json!([{"mode": "proposal", "data": right, "rules": ["segwit"]}]);
    assert_eq!(node.call("getblocktemplate", &proposal), Value::Null);
    assert_eq!(node.call("submitblock", &json!([right])), Value::Null);
    node.stop();
}

/// In the block's place, the node looks at the height the coinbase writes before the witnesses
/// (`ContextualCheckBlock`).
#[test]
fn breaking_a_wrong_height_is_named_before_wrong_witnesses_and_marks_the_block() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-two-faults", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let mut block = mine_template(&template);
    block.transactions[0].inputs[0].script_sig = vec![1, 7, 0];
    block.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![7; 32]]);
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    while !meets_regtest_target(&block.header) {
        block.header.nonce += 1;
    }

    let first = submit(&mut node, &block);
    let second = submit(&mut node, &block);

    assert_eq!(first, json!("bad-cb-height"));
    assert_eq!(second, json!("duplicate-invalid"));
    node.stop();
}

/// The other way: a witness that is not the one committed to is looked at in the block's place,
/// once its header is accepted.
#[test]
fn inverse_a_block_refused_in_its_place_leaves_its_header() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-refused-placed", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = mine_template(&template);
    let mut altered = block.clone();
    altered.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![7; 32]]);
    let right = encode_hex(&block.encode(TransactionEncoding::WithWitness));
    let wrong = encode_hex(&altered.encode(TransactionEncoding::WithWitness));
    let block_hash = json!([block.header.block_hash().as_hash().to_display_hex()]);

    let refused = node.call("submitblock", &json!([wrong]));

    assert_eq!(refused, json!("bad-witness-merkle-match"));
    let header = node.call("getblockheader", &block_hash);
    assert_eq!(header["height"], json!(chain.tip_height() + 1));
    assert_eq!(node.call("submitblock", &json!([right])), Value::Null);
    node.stop();
}

/// However soon it is asked for: each block refused has its header published before its answer.
#[test]
fn derived_the_header_of_every_block_refused_in_its_place_is_there_with_the_answer() {
    const BLOCKS_REFUSED: u32 = 200;
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-refused-often", HashBlockPublisher::Absent);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let mut altered = mine_template(&template);
    altered.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![7; 32]]);
    for _ in 0..BLOCKS_REFUSED {
        altered.header.nonce += 1;
        find_nonce(&mut altered.header);
        let block_hash = altered.header.block_hash().as_hash().to_display_hex();
        let bytes = encode_hex(&altered.encode(TransactionEncoding::WithWitness));

        let refused = node.call("submitblock", &json!([bytes]));

        assert_eq!(refused, json!("bad-witness-merkle-match"));
        let header = node.call("getblockheader", &json!([block_hash]));
        assert_eq!(header["height"], json!(chain.tip_height() + 1));
    }
    node.stop();
}

#[test]
fn inverse_waitfornewblock_returns_when_the_submitted_block_connects() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-inverse", HashBlockPublisher::Published);
    let mut subscriber = zmq_subscriber(node.zmq_address.unwrap(), b"hashblock");
    let tip_hex = chain.tip().block_hash.as_hash().to_display_hex();
    let mut waiter_client = RpcClient::new(
        node.rpc_address,
        RpcCookie::from_cookie_text(
            &std::fs::read_to_string(node.directory.path.join(".cookie")).unwrap(),
        )
        .unwrap(),
    );
    // A miner woken by the new tip asks for its next template at once: the template must already be
    // built on that tip.
    let waiter = thread::spawn(move || {
        let wait_answer = waiter_client
            .call("waitfornewblock", &json!([0, tip_hex]), PATIENCE)
            .unwrap();
        let next_template = waiter_client
            .call(
                "getblocktemplate",
                &json!([{"rules": ["segwit"]}]),
                PATIENCE,
            )
            .unwrap();
        (wait_answer, next_template)
    });
    thread::sleep(Duration::from_millis(200));
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = mine_template(&template);
    let block_hash = block.header.block_hash().as_hash().to_display_hex();
    assert_eq!(
        node.call(
            "submitblock",
            &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))])
        ),
        Value::Null
    );
    let (wait_answer, next_template) = waiter.join().unwrap();
    assert_eq!(wait_answer["hash"], json!(block_hash));
    assert_eq!(next_template["previousblockhash"], json!(block_hash));
    let frames = read_zmq_message(&mut subscriber);
    let mut announced = frames[1].clone();
    announced.reverse();
    assert_eq!(frames[0], b"hashblock");
    assert_eq!(
        encode_hex(&announced),
        encode_hex(block.header.block_hash().as_hash().as_bytes())
    );
    node.stop();
}

#[test]
fn derived_rest_and_rpc_give_the_same_block_hash_at_each_height() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-derived", HashBlockPublisher::Absent);
    for height in [0, 1, chain.tip_height()] {
        let rpc_hash = node.call("getblockhash", &json!([height]));
        let request = format!(
            "GET /rest/blockhashbyheight/{height}.json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        );
        let (status, body) = http_exchange(node.rpc_address, request.as_bytes()).unwrap();
        assert_eq!(status, 200);
        let rest: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(rest["blockhash"], rpc_hash);
    }
    node.stop();
}

/// A ZMTP 3.1 subscriber built from the specification's bytes.
fn zmq_subscriber(address: SocketAddr, topic: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut greeting = vec![0xff, 0, 0, 0, 0, 0, 0, 0, 1, 0x7f, 3, 1];
    greeting.extend_from_slice(b"NULL");
    greeting.resize(64, 0);
    stream.write_all(&greeting).unwrap();
    let mut their_greeting = [0_u8; 64];
    stream.read_exact(&mut their_greeting).unwrap();
    let mut ready = vec![5];
    ready.extend_from_slice(b"READY\x0bSocket-Type\x00\x00\x00\x03SUB");
    let mut frames = vec![0x04, u8::try_from(ready.len()).unwrap()];
    frames.extend_from_slice(&ready);
    let mut subscription = vec![9];
    subscription.extend_from_slice(b"SUBSCRIBE");
    subscription.extend_from_slice(topic);
    frames.extend_from_slice(&[0x04, u8::try_from(subscription.len()).unwrap()]);
    frames.extend_from_slice(&subscription);
    stream.write_all(&frames).unwrap();
    let mut their_ready_head = [0_u8; 2];
    stream.read_exact(&mut their_ready_head).unwrap();
    let mut their_ready = vec![0_u8; usize::from(their_ready_head[1])];
    stream.read_exact(&mut their_ready).unwrap();
    thread::sleep(Duration::from_millis(200));
    stream
}

/// ZMTP 3.1's frame flags: more frames follow, and an eight-byte size.
const ZMTP_MORE_FLAG: u8 = 0x01;
const ZMTP_LONG_FLAG: u8 = 0x02;

fn read_zmq_message(stream: &mut TcpStream) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    loop {
        let mut flags = [0_u8; 1];
        stream.read_exact(&mut flags).unwrap();
        let size = if flags[0] & ZMTP_LONG_FLAG == 0 {
            let mut short_size = [0_u8; 1];
            stream.read_exact(&mut short_size).unwrap();
            usize::from(short_size[0])
        } else {
            let mut long_size = [0_u8; 8];
            stream.read_exact(&mut long_size).unwrap();
            usize::try_from(u64::from_be_bytes(long_size)).unwrap()
        };
        let mut body = vec![0_u8; size];
        stream.read_exact(&mut body).unwrap();
        frames.push(body);
        if flags[0] & ZMTP_MORE_FLAG == 0 {
            return frames;
        }
    }
}

/// `getblockstats` on the stored chain: the same statistics by height and by hash, the spend and
/// its fee counted from the undo data, and the selection in the sorted order.
#[test]
fn inverse_getblockstats_by_height_and_by_hash_agree_and_count_the_spend() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-blockstats", HashBlockPublisher::Absent);
    let tip_hash = chain.tip().block_hash.as_hash().to_display_hex();
    let by_height = node.call("getblockstats", &json!([chain.tip_height()]));
    let by_hash = node.call("getblockstats", &json!([tip_hash]));
    assert_eq!(by_height, by_hash);
    assert_eq!(by_height["txs"], json!(2));
    assert_eq!(by_height["ins"], json!(1));
    assert_eq!(by_height["totalfee"], json!(10_000));
    assert_eq!(by_height["blockhash"], json!(tip_hash));
    let selection_call = json!({
        "method": "getblockstats",
        "params": [chain.tip_height(), ["txs", "avgfee"]],
        "id": 1
    });
    let (_, selected) = node.raw_post(&selection_call.to_string()).unwrap();
    assert!(
        selected.contains(r#""result":{"avgfee":10000,"txs":2}"#),
        "{selected}"
    );
    let reply = node
        .raw_post(
            &json!({"method": "getblockstats", "params": [1, ["nosuch"]], "id": 1}).to_string(),
        )
        .unwrap();
    assert!(
        reply
            .1
            .contains(r#""code":-8,"message":"Invalid selected statistic 'nosuch'""#),
        "{reply:?}"
    );
    node.stop();
}

/// A REST GET on the node, its status and body.
fn rest_get(node: &ServingNode, target: &str) -> (u16, String) {
    let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    http_exchange(node.rpc_address, request.as_bytes()).unwrap()
}

/// `/rest/blockpart/`, `/rest/spenttxouts/` and `/rest/deploymentinfo`: a part of the block is its
/// bytes in that range.
#[test]
fn passing_block_parts_spent_outputs_and_deployments_are_served() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rest-block-data", HashBlockPublisher::Absent);
    let tip_hash = chain.tip().block_hash.as_hash().to_display_hex();
    let (_, whole_hex) = rest_get(&node, &format!("/rest/block/{tip_hash}.hex"));
    let (part_status, part_hex) = rest_get(
        &node,
        &format!("/rest/blockpart/{tip_hash}.hex?offset=4&size=32"),
    );
    assert_eq!(part_status, 200);
    assert_eq!(part_hex.trim_end(), &whole_hex[8..8 + 64]);
    let (spent_status, spent_json) = rest_get(&node, &format!("/rest/spenttxouts/{tip_hash}.json"));
    assert_eq!(spent_status, 200);
    let spent: Value = serde_json::from_str(&spent_json).unwrap();
    assert_eq!(spent[0], json!([]));
    assert_eq!(spent[1][0]["scriptPubKey"]["hex"], json!("51"));
    let (deployments_status, rest_tip) = rest_get(&node, "/rest/deploymentinfo.json");
    assert_eq!(deployments_status, 200);
    let rpc_tip = node.call("getdeploymentinfo", &json!([]));
    let rest_tip = with_plain_numbers(serde_json::from_str(&rest_tip).unwrap());
    assert_eq!(rest_tip, rpc_tip);
    let (_, rest_named) = rest_get(&node, &format!("/rest/deploymentinfo/{tip_hash}.json"));
    let rest_named = with_plain_numbers(serde_json::from_str(&rest_named).unwrap());
    assert_eq!(rest_named, rpc_tip);
    node.stop();
}

/// The refusals: a part out of the block, a missing offset, JSON asked of a part, a path of two
/// parts, an unknown block for the deployments, a format they do not serve.
#[test]
fn breaking_block_data_paths_refuse() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start(
        &chain,
        "rest-block-data-refused",
        HashBlockPublisher::Absent,
    );
    let tip_hash = chain.tip().block_hash.as_hash().to_display_hex();
    let refusals = [
        (
            format!("/rest/blockpart/{tip_hash}.hex?offset=0&size=100000"),
            400,
            format!("Bad block part offset/size 0/100000 for {tip_hash}"),
        ),
        (
            format!("/rest/blockpart/{tip_hash}.hex?size=4"),
            400,
            "Block part offset missing or invalid".to_owned(),
        ),
        (
            format!("/rest/blockpart/{tip_hash}.json?offset=0&size=4"),
            400,
            "JSON output is not supported for this request type".to_owned(),
        ),
        (
            format!("/rest/spenttxouts/{tip_hash}/1.json"),
            400,
            "Invalid URI format. Expected /rest/spenttxouts/<hash>.<ext>".to_owned(),
        ),
        (
            format!("/rest/deploymentinfo/{}.json", "00".repeat(32)),
            400,
            "Block not found".to_owned(),
        ),
        (
            "/rest/deploymentinfo.bin".to_owned(),
            404,
            "output format not found (available: json)".to_owned(),
        ),
    ];
    for (target, expected_status, expected_body) in refusals {
        let (status, body) = rest_get(&node, &target);
        assert_eq!(
            (status, body.trim_end()),
            (expected_status, expected_body.as_str()),
            "{target}"
        );
    }
    node.stop();
}

/// The genesis block spent nothing: the coinbase's empty list alone, `0100` in hex.
#[test]
fn neutral_the_genesis_block_spends_nothing() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start(&chain, "rest-genesis-spent", HashBlockPublisher::Absent);
    let genesis_hash = chain.tip_at(0).block_hash.as_hash().to_display_hex();
    assert_eq!(
        rest_get(&node, &format!("/rest/spenttxouts/{genesis_hash}.json")),
        (200, "[[]]\n".to_owned())
    );
    assert_eq!(
        rest_get(&node, &format!("/rest/spenttxouts/{genesis_hash}.hex")),
        (200, "0100\n".to_owned())
    );
    node.stop();
}

/// Two parts end to end make the whole block; the hex of the spent outputs reads back as the JSON's
/// single output.
#[test]
fn inverse_parts_rebuild_the_block_and_spent_hex_matches_its_json() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start(&chain, "rest-parts-rebuild", HashBlockPublisher::Absent);
    let tip_hash = chain.tip().block_hash.as_hash().to_display_hex();
    let (_, whole_hex) = rest_get(&node, &format!("/rest/block/{tip_hash}.hex"));
    let whole_bytes = whole_hex.trim_end().len() / 2;
    let first_size = 80;
    let (_, first) = rest_get(
        &node,
        &format!("/rest/blockpart/{tip_hash}.hex?offset=0&size={first_size}"),
    );
    let rest_size = whole_bytes - first_size;
    let (_, second) = rest_get(
        &node,
        &format!("/rest/blockpart/{tip_hash}.hex?offset={first_size}&size={rest_size}"),
    );
    assert_eq!(
        format!("{}{}", first.trim_end(), second.trim_end()),
        whole_hex.trim_end()
    );
    let (_, spent_hex) = rest_get(&node, &format!("/rest/spenttxouts/{tip_hash}.hex"));
    let half_sats: u64 = (5_000_000_000 - 10_000) / 2;
    let expected = format!("020001{}0151\n", hex_of_amount(half_sats));
    assert_eq!(spent_hex, expected);
    node.stop();
}

fn hex_of_amount(amount_sats: u64) -> String {
    encode_hex(&amount_sats.to_le_bytes())
}

/// `getdeploymentinfo` names the script flags in sorted order, and its buried deployments, at the
/// tip.
#[test]
fn derived_deployment_info_lists_the_flags_and_buried_deployments() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-deployments", HashBlockPublisher::Absent);
    let info = node.call("getdeploymentinfo", &json!([]));
    assert_eq!(
        info["script_flags"],
        json!([
            "CHECKLOCKTIMEVERIFY",
            "CHECKSEQUENCEVERIFY",
            "DERSIG",
            "NULLDUMMY",
            "P2SH",
            "TAPROOT",
            "WITNESS"
        ])
    );
    assert_eq!(
        info["deployments"]["segwit"],
        json!({"type": "buried", "active": true, "height": 0})
    );
    assert_eq!(
        info["deployments"]["testdummy"]["bip9"]["status"],
        json!("defined")
    );
    node.stop();
}

/// A node whose state is on disk, with no publisher and no other subscriber.
fn on_disk() -> NodeSetup {
    NodeSetup {
        publisher: HashBlockPublisher::Absent,
        form: StateForm::OnDisk,
        subscriber: None,
        peer: PeerBehaviour::Honest,
    }
}

/// The snapshot of the state that `gettxoutsetinfo` asks the follower for, at its tip.
fn snapshot_of_the_tip(node: &ServingNode) -> CoinSetSnapshot {
    let source = node
        .requests
        .ask(|reply| LocalRequest::CoinSetStatistics {
            hash_type: CoinSetHashType::Serialized,
            reply,
        })
        .unwrap()
        .unwrap();
    let CoinSetSource::Snapshot(snapshot) = source else {
        panic!("a state on disk hands a snapshot: {source:?}");
    };
    snapshot
}

/// `gettxoutsetinfo` holds up no block: the follower writes the state at its tip, hands a snapshot
/// of it and goes on.
#[test]
fn passing_a_block_submitted_during_a_coin_set_walk_connects_before_the_walk_ends() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start_with(&chain, "rpc-coin-set-walk", on_disk());
    let height = chain.tip_height();
    let at_tip = node.call("gettxoutsetinfo", &json!([]));
    let snapshot = snapshot_of_the_tip(&node);

    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = mine_template(&template);
    let submitted = node.call(
        "submitblock",
        &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))]),
    );
    node.wait_for_height(height + 1);
    let walked = walk_coin_set(&snapshot, CoinSetHashType::Serialized, &|| false).unwrap();
    let after_block = node.call("gettxoutsetinfo", &json!([]));

    assert_eq!(submitted, Value::Null);
    assert_eq!(at_tip["height"], json!(height));
    assert_eq!(walked.height, height);
    let CoinSetDigest::Serialized(walked_hash) = walked.digest else {
        panic!("{:?}", walked.digest);
    };
    let mut walked_hash_in_display_order = walked_hash;
    walked_hash_in_display_order.reverse();
    assert_eq!(
        json!(encode_hex(&walked_hash_in_display_order)),
        at_tip["hash_serialized_3"]
    );
    assert_eq!(after_block["height"], json!(height + 1));
    assert_ne!(
        after_block["hash_serialized_3"],
        at_tip["hash_serialized_3"]
    );
    node.stop_on_disk();
}

/// A walk of every coin takes a minute: a node told to stop does not wait for its end.
#[test]
fn breaking_a_coin_set_walk_ends_when_the_node_stops() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start_with(&chain, "rpc-coin-set-stop", on_disk());
    let snapshot = snapshot_of_the_tip(&node);

    let walked = walk_coin_set(&snapshot, CoinSetHashType::Serialized, &|| true);

    assert_eq!(walked, Err(CoinSetWalkFailure::Stopping));
    node.stop_on_disk();
}

/// Takes the directory `from` away from the node that uses it. Windows refuses to move a directory whose
/// files are open, and moves these files: they then go one by one, those written meanwhile included.
fn take_away(from: &Path, destination: &Path) {
    let started = Instant::now();
    while std::fs::rename(from, destination).is_err() && std::fs::remove_dir(from).is_err() {
        assert!(started.elapsed() < PATIENCE, "{} stays", from.display());
        std::fs::create_dir_all(destination).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            // One the node removed meanwhile is gone already.
            std::fs::rename(entry.path(), destination.join(entry.file_name())).ok();
        }
    }
}

/// The disk refuses the state that a request has the node write: the asker is told, and the node
/// stops with the reason, as it does when it writes on its own.
#[test]
fn breaking_a_request_whose_write_is_refused_stops_the_node() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start_with(&chain, "rpc-write-refused", on_disk());
    mine_and_submit(&mut node);
    let chainstate = node.directory.path.join("chainstate");
    take_away(&chainstate, &node.directory.path.join("taken-away"));

    let asked = node.requests.ask(|reply| LocalRequest::CoinSetStatistics {
        hash_type: CoinSetHashType::Serialized,
        reply,
    });

    // The first write to meet the missing directory is that of the request, or that of the store
    // merging its files meanwhile: each names the directory.
    let refusal = asked.unwrap().map(|_| ()).unwrap_err();
    let refused_place = chainstate.display().to_string();
    assert!(refusal.reason.contains(&refused_place), "{refusal:?}");
    let started = Instant::now();
    while !node.follower.is_finished() {
        assert!(started.elapsed() < PATIENCE, "the node goes on");
        thread::sleep(Duration::from_millis(20));
    }
    let ended_by = node.follower.join().unwrap().map(|_| ()).unwrap_err();
    assert!(ended_by.contains("the store stopped"), "{ended_by}");
    node.running.stop();
}

/// The room left on the disk goes to the state, which the node cannot do without, before the
/// mempool, which it can.
#[test]
fn breaking_a_mempool_that_cannot_be_written_still_leaves_the_state() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start_with(&chain, "rpc-mempool-refused", on_disk());
    mine_and_submit(&mut node);
    // A directory where the file is to be made.
    std::fs::create_dir(node.directory.path.join("mempool.dat.new")).unwrap();

    node.call("stop", &json!([]));
    let ended = node.follower.join().unwrap();
    node.running.stop();

    assert_eq!(ended.map(|_| ()), Ok(()));
    let chainstate = node.directory.path.join("chainstate");
    let state = PagedUtxoState::open(&chainstate).unwrap().unwrap();
    assert_eq!(state.written_tip().height, chain.tip_height() + 1);
}

/// Several `gettxoutsetinfo` at once are allowed, not serialised, as each RPC thread of the node
/// opens its own coins cursor.
#[test]
fn derived_two_coin_set_walks_at_once_give_the_same_statistics() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start_with(&chain, "rpc-coin-set-walks", on_disk());
    let first_snapshot = snapshot_of_the_tip(&node);
    let second_snapshot = snapshot_of_the_tip(&node);

    let first_walk = thread::spawn(move || {
        walk_coin_set(&first_snapshot, CoinSetHashType::Serialized, &|| false).unwrap()
    });
    let second_walk = thread::spawn(move || {
        walk_coin_set(&second_snapshot, CoinSetHashType::Serialized, &|| false).unwrap()
    });
    let first_statistics = first_walk.join().unwrap();
    let second_statistics = second_walk.join().unwrap();

    assert_eq!(first_statistics, second_statistics);
    assert_eq!(first_statistics.height, chain.tip_height());
    node.stop_on_disk();
}

/// A subscriber that holds the block at `held_height` until the test lets it go, as a wallet whose
/// lock a long rescan holds would hold the follower's call.
struct HeldSubscriber {
    held_height: u32,
    told: Mutex<mpsc::Sender<u32>>,
    is_released: Mutex<bool>,
    released: Condvar,
}

impl HeldSubscriber {
    fn new(held_height: u32, told: mpsc::Sender<u32>) -> HeldSubscriber {
        HeldSubscriber {
            held_height,
            told: Mutex::new(told),
            is_released: Mutex::new(false),
            released: Condvar::new(),
        }
    }

    fn release(&self) {
        *self.is_released.lock().unwrap() = true;
        self.released.notify_all();
    }
}

impl ChainNotifications for HeldSubscriber {
    fn block_connected(&self, block: &BlockEvent<'_>) {
        self.told.lock().unwrap().send(block.height).ok();
        if block.height != self.held_height {
            return;
        }
        let mut is_released = self.is_released.lock().unwrap();
        while !*is_released {
            is_released = self.released.wait(is_released).unwrap();
        }
    }

    fn block_disconnected(&self, _block: &BlockEvent<'_>) {}

    fn tip_updated(&self, _block: &BlockEvent<'_>, _state: DownloadState) {}

    fn transaction_added(&self, _txid: Txid, _bytes: &[u8], _mempool_sequence: u64) {}

    fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {}
}

/// Lets the held subscriber go when the test ends, passed or failed, so that the follower can end.
struct ReleasedAtTheEnd(Arc<HeldSubscriber>);

impl Drop for ReleasedAtTheEnd {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Mines the node's template and submits it; the answer of `submitblock`.
fn mine_and_submit(node: &mut ServingNode) -> Value {
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = mine_template(&template);
    node.call(
        "submitblock",
        &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))]),
    )
}

/// A subscriber slow to take a block holds up no other block, as a wallet's lock held by a long
/// rescan held up the follower: the follower queues its events for a thread of their own.
#[test]
fn passing_a_block_connects_while_a_subscriber_holds_the_previous_one() {
    let chain = RegtestChain::with_spends();
    let height = chain.tip_height();
    let (told, heights_told) = mpsc::channel();
    let held = Arc::new(HeldSubscriber::new(height + 1, told));
    let released_at_the_end = ReleasedAtTheEnd(Arc::clone(&held));
    let setup = NodeSetup {
        publisher: HashBlockPublisher::Absent,
        form: StateForm::InMemory,
        subscriber: Some(held),
        peer: PeerBehaviour::Honest,
    };
    let mut node = ServingNode::start_with(&chain, "rpc-held-subscriber", setup);

    let first_submission = mine_and_submit(&mut node);
    let first_told = heights_told.recv_timeout(PATIENCE).unwrap();
    let second_submission = mine_and_submit(&mut node);
    node.wait_for_height(height + 2);
    drop(released_at_the_end);
    let report = node.stop();

    assert_eq!(first_submission, Value::Null);
    assert_eq!(first_told, height + 1);
    assert_eq!(second_submission, Value::Null);
    assert_eq!(report.tip.height, height + 2);
}

/// One chain callback, as a subscriber is told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainCallback {
    Connected,
    TipUpdated,
    Disconnected,
}

/// A subscriber that sends the test each chain callback, with its block, as it comes.
struct RecordingSubscriber {
    told: Mutex<mpsc::Sender<(ChainCallback, BlockHash)>>,
}

impl RecordingSubscriber {
    fn tell(&self, callback: ChainCallback, block: &BlockEvent<'_>) {
        self.told
            .lock()
            .unwrap()
            .send((callback, block.block_hash))
            .ok();
    }
}

impl ChainNotifications for RecordingSubscriber {
    fn block_connected(&self, block: &BlockEvent<'_>) {
        self.tell(ChainCallback::Connected, block);
    }

    fn block_disconnected(&self, block: &BlockEvent<'_>) {
        self.tell(ChainCallback::Disconnected, block);
    }

    fn tip_updated(&self, block: &BlockEvent<'_>, _state: DownloadState) {
        self.tell(ChainCallback::TipUpdated, block);
    }

    fn transaction_added(&self, _txid: Txid, _bytes: &[u8], _mempool_sequence: u64) {}

    fn transaction_removed(&self, _txid: Txid, _mempool_sequence: u64) {}
}

/// `template` `seconds_later`: the same place, another block.
fn template_later(template: &Value, seconds_later: u64) -> Value {
    let mut later = template.clone();
    later["curtime"] = json!(template["curtime"].as_u64().unwrap() + seconds_later);
    later
}

/// `template` moved onto `parent` at `height`, `seconds_later`: a block of a branch the node does
/// not follow yet.
fn template_on(template: &Value, parent: &Block, height: u32, seconds_later: u64) -> Value {
    let mut moved = template_later(template, seconds_later);
    let mut parent_hash = parent.header.block_hash().as_hash().as_bytes().to_vec();
    parent_hash.reverse();
    moved["previousblockhash"] = json!(encode_hex(&parent_hash));
    moved["height"] = json!(height);
    moved
}

fn submit(node: &mut ServingNode, block: &Block) -> Value {
    node.call(
        "submitblock",
        &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))]),
    )
}

/// The callbacks reach the subscribers in the order the validation made them, across a
/// reorganisation.
#[test]
fn derived_callbacks_arrive_in_the_order_of_the_validation_across_a_reorganisation() {
    let chain = RegtestChain::with_spends();
    let height = chain.tip_height();
    let (told, callbacks_told) = mpsc::channel();
    let recording = Arc::new(RecordingSubscriber {
        told: Mutex::new(told),
    });
    let setup = NodeSetup {
        publisher: HashBlockPublisher::Absent,
        form: StateForm::InMemory,
        subscriber: Some(recording),
        peer: PeerBehaviour::Honest,
    };
    let mut node = ServingNode::start_with(&chain, "rpc-callback-order", setup);
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block_a = mine_template(&template);
    let block_b1 = mine_template(&template_later(&template, 1));
    let block_b2 = mine_template(&template_on(&template, &block_b1, height + 2, 2));

    submit(&mut node, &block_a);
    node.wait_for_height(height + 1);
    submit(&mut node, &block_b1);
    let reorganising = submit(&mut node, &block_b2);
    node.wait_for_height(height + 2);
    let mut callbacks = Vec::new();
    for _ in 0..6 {
        callbacks.push(callbacks_told.recv_timeout(PATIENCE).unwrap());
    }
    node.stop();

    let hash_a = block_a.header.block_hash();
    let hash_b1 = block_b1.header.block_hash();
    let hash_b2 = block_b2.header.block_hash();
    assert_eq!(reorganising, Value::Null);
    assert_eq!(
        callbacks,
        vec![
            (ChainCallback::Connected, hash_a),
            (ChainCallback::TipUpdated, hash_a),
            (ChainCallback::Disconnected, hash_a),
            (ChainCallback::Connected, hash_b1),
            (ChainCallback::Connected, hash_b2),
            (ChainCallback::TipUpdated, hash_b2),
        ]
    );
}

/// The hash of the next `hashblock` the subscriber reads, sent in the display order.
fn next_announced_hash(subscriber: &mut TcpStream) -> String {
    let frames = read_zmq_message(subscriber);
    encode_hex(&frames[1])
}

fn display_hash_of(block: &Block) -> String {
    block.header.block_hash().as_hash().to_display_hex()
}

/// The node publishes `hashblock` and `rawblock` once per step, for the tip the step reached, and a
/// step ends at the first block that outdoes the old tip.
#[test]
fn derived_a_reorganisation_publishes_hashblock_for_its_new_tip_only() {
    let chain = RegtestChain::with_spends();
    let height = chain.tip_height();
    let mut node = ServingNode::start(
        &chain,
        "rpc-hashblock-steps",
        HashBlockPublisher::WithEveryBlockTopic,
    );
    let mut subscriber = zmq_subscriber(node.zmq_address.unwrap(), b"hashblock");
    let mut raw_subscriber = zmq_subscriber(node.zmq_address_of(Topic::RawBlock), b"rawblock");
    let mut sequence_subscriber = zmq_subscriber(node.zmq_address_of(Topic::Sequence), b"sequence");
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block_a = mine_template(&template);
    let block_b1 = mine_template(&template_later(&template, 1));
    let block_b2 = mine_template(&template_on(&template, &block_b1, height + 2, 2));

    submit(&mut node, &block_a);
    let announced_first = next_announced_hash(&mut subscriber);
    submit(&mut node, &block_b1);
    submit(&mut node, &block_b2);
    node.wait_for_height(height + 2);
    let next_template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block_c = mine_template(&next_template);
    submit(&mut node, &block_c);
    let announced_after_the_reorganisation = [
        next_announced_hash(&mut subscriber),
        next_announced_hash(&mut subscriber),
    ];
    let mut raw_blocks = Vec::new();
    for _ in 0..3 {
        raw_blocks.push(read_zmq_message(&mut raw_subscriber)[1].clone());
    }
    let mut sequence = Vec::new();
    for _ in 0..5 {
        sequence.push(read_zmq_message(&mut sequence_subscriber)[1].clone());
    }
    let mut stored_blocks = Vec::new();
    for block in [&block_a, &block_b2, &block_c] {
        stored_blocks.push(stored_bytes_of(&mut node, block));
    }
    node.stop();

    assert_eq!(announced_first, display_hash_of(&block_a));
    assert_eq!(
        announced_after_the_reorganisation,
        [display_hash_of(&block_b2), display_hash_of(&block_c)]
    );
    assert_eq!(raw_blocks, stored_blocks);
    assert_eq!(
        sequence,
        [
            sequence_body(&block_a, b'C'),
            sequence_body(&block_a, b'D'),
            sequence_body(&block_b1, b'C'),
            sequence_body(&block_b2, b'C'),
            sequence_body(&block_c, b'C'),
        ]
    );
}

/// The bytes the node stored for `block`, as `getblock` serves them.
fn stored_bytes_of(node: &mut ServingNode, block: &Block) -> Vec<u8> {
    let stored_hex = node.call("getblock", &json!([display_hash_of(block), 0]));
    decode_hex(stored_hex.as_str().unwrap())
}

/// A `sequence` message of a block: its hash in display order, then `label`, `C` for a block
/// connected and `D` for one disconnected, every block of every step.
fn sequence_body(block: &Block, label: u8) -> Vec<u8> {
    let mut body = block.header.block_hash().as_hash().as_bytes().to_vec();
    body.reverse();
    body.push(label);
    body
}

/// The keys of `getnettotals`, in its order.
const NET_TOTALS_KEYS: [&str; 4] = [
    "totalbytesrecv",
    "totalbytessent",
    "timemillis",
    "uploadtarget",
];
const UPLOAD_TARGET_KEYS: [&str; 6] = [
    "timeframe",
    "target",
    "target_reached",
    "serve_historical_blocks",
    "bytes_left_in_cycle",
    "time_left_in_cycle",
];

fn keys_of(object: &Value) -> Vec<String> {
    object.as_object().unwrap().keys().cloned().collect()
}

fn sum_of(per_message: &Value) -> u64 {
    per_message
        .as_object()
        .unwrap()
        .values()
        .map(|bytes| bytes.as_u64().unwrap())
        .sum()
}

/// Waits until the node has read all that its one peer has written: asked for a pong now, the peer answers what came before first.
fn read_all_that_the_peer_wrote(node: &mut ServingNode) {
    let pong_bytes = |asked: &mut ServingNode| {
        let peers = asked.call("getpeerinfo", &json!([]));
        peers[0]["bytesrecv_per_msg"]["pong"].as_u64().unwrap_or(0)
    };
    let before = pong_bytes(node);
    node.call("ping", &json!([]));
    let started = Instant::now();
    while pong_bytes(node) == before {
        assert!(started.elapsed() < PATIENCE, "no pong came");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The node stopped once it has read what its one peer wrote, with what it counted of that peer at the end and the peer's own
/// record of its socket.
fn stop_and_count(mut node: ServingNode) -> (bitcoin2050::traffic::PeerTrafficCounts, PeerRecord) {
    // A peer's last answer may still be on its way.
    read_all_that_the_peer_wrote(&mut node);
    let served_peer = node.served_peer;
    let mut rpc = node.rpc;
    rpc.call("stop", &json!([]), CALL_TIMEOUT).unwrap();
    let report = node.follower.join().unwrap().unwrap().unwrap();
    node.running.stop();
    let counted = report.peers.first().unwrap().traffic.clone();
    (counted, served_peer.join())
}

/// `getnettotals` and the byte counters of `getpeerinfo`.
#[test]
fn derived_the_bytes_counted_per_message_and_per_peer_are_every_byte_on_the_wire() {
    let chain = RegtestChain::with_spends();
    let setup = NodeSetup {
        publisher: HashBlockPublisher::Absent,
        form: StateForm::InMemory,
        subscriber: None,
        peer: PeerBehaviour::AnswersPings,
    };
    let mut node = ServingNode::start_with(&chain, "rpc-net-totals", setup);
    let totals = node.call("getnettotals", &json!([]));
    let peer_info = node.call("getpeerinfo", &json!([]))[0].clone();

    let (counted_at_the_end, peer_record) = stop_and_count(node);

    assert_eq!(keys_of(&totals), NET_TOTALS_KEYS);
    assert_eq!(keys_of(&totals["uploadtarget"]), UPLOAD_TARGET_KEYS);
    assert_eq!(totals["uploadtarget"]["timeframe"], json!(86_400));
    assert_eq!(
        totals["uploadtarget"]["serve_historical_blocks"],
        json!(true)
    );
    assert!(totals["totalbytesrecv"].as_u64().unwrap() > 0);
    assert_eq!(
        sum_of(&peer_info["bytesrecv_per_msg"]),
        peer_info["bytesrecv"].as_u64().unwrap()
    );
    assert_eq!(
        sum_of(&peer_info["bytessent_per_msg"]),
        peer_info["bytessent"].as_u64().unwrap()
    );
    assert!(peer_info["bytesrecv_per_msg"]["block"].as_u64().unwrap() > 0);
    assert_eq!(counted_at_the_end.received_bytes, peer_record.written_bytes);
    assert_eq!(counted_at_the_end.sent_bytes, peer_record.read_bytes);
}

/// The keys of `getchaintxstats` over a window whose time went by, in its order.
const CHAIN_TX_STATS_KEYS: [&str; 8] = [
    "time",
    "txcount",
    "window_final_block_hash",
    "window_final_block_height",
    "window_block_count",
    "window_interval",
    "window_tx_count",
    "txrate",
];

/// `getchaintxstats`: the chain's transactions up to the tip, counted from every block's own, and
/// over a window of ten blocks their count.
#[test]
fn passing_getchaintxstats_counts_the_chains_transactions() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-chain-tx-stats", HashBlockPublisher::Absent);
    let height = chain.tip_height();
    let transaction_counts: Vec<u64> = chain
        .blocks
        .iter()
        .map(|block| u64::try_from(block.txdata.len()).unwrap())
        .collect();
    let chain_count: u64 = transaction_counts.iter().sum();
    let last_ten_count: u64 = transaction_counts.iter().rev().take(10).sum();

    let by_default = node.call("getchaintxstats", &json!([]));
    let last_ten = node.call("getchaintxstats", &json!([10]));
    let too_long = node
        .rpc
        .call("getchaintxstats", &json!([height]), CALL_TIMEOUT);
    let unknown = node.rpc.call(
        "getchaintxstats",
        &json!([1, "00".repeat(32)]),
        CALL_TIMEOUT,
    );
    node.stop();

    assert_eq!(keys_of(&by_default), CHAIN_TX_STATS_KEYS);
    assert_eq!(by_default["txcount"], json!(chain_count));
    assert_eq!(by_default["window_final_block_height"], json!(height));
    assert_eq!(by_default["window_block_count"], json!(height - 1));
    assert_eq!(last_ten["window_block_count"], json!(10));
    assert_eq!(last_ten["window_tx_count"], json!(last_ten_count));
    assert_eq!(
        too_long.unwrap_err().to_string(),
        "error -8: Invalid block count: should be between 0 and the block's height - 1"
    );
    assert_eq!(
        unknown.unwrap_err().to_string(),
        "error -5: Block not found"
    );
}

/// `getindexinfo`, `listbanned`, `getrpcinfo` and `getaddednodeinfo` with the keys: no index kept,
/// no ban, this call among the running ones with the log's path, and an added node not connected.
#[test]
fn passing_the_index_ban_rpc_and_added_node_methods_answer_with_the_keys() {
    let chain = RegtestChain::new();
    let mut node = ServingNode::start(&chain, "rpc-info-methods", HashBlockPublisher::Absent);
    let unreachable = "127.0.0.1:1";

    let index_info = node.call("getindexinfo", &json!([]));
    let named_index_info = node.call("getindexinfo", &json!(["txindex"]));
    let banned = node.call("listbanned", &json!([]));
    let rpc_info = node.call("getrpcinfo", &json!([]));
    let added_before = node.call("getaddednodeinfo", &json!([]));
    node.call("addnode", &json!([unreachable, "add"]));
    let added_after = node.call("getaddednodeinfo", &json!([]));
    let never_added = node
        .rpc
        .call("getaddednodeinfo", &json!(["127.0.0.1:2"]), CALL_TIMEOUT);
    let log_directory = node.directory.path.clone();
    node.stop();

    assert_eq!(index_info, json!({}));
    assert_eq!(named_index_info, json!({}));
    assert_eq!(banned, json!([]));
    assert_eq!(keys_of(&rpc_info), ["active_commands", "logpath"]);
    let running = rpc_info["active_commands"].as_array().unwrap();
    assert_eq!(running.len(), 1);
    assert_eq!(keys_of(&running[0]), ["method", "duration"]);
    assert_eq!(running[0]["method"], json!("getrpcinfo"));
    assert_eq!(
        rpc_info["logpath"],
        json!(log_directory.join("debug.log").display().to_string())
    );
    assert_eq!(added_before, json!([]));
    assert_eq!(
        added_after,
        json!([{"addednode": unreachable, "connected": false, "addresses": []}])
    );
    assert_eq!(
        never_added.unwrap_err().to_string(),
        "error -24: Error: Node has not been added."
    );
}

/// The keys of `getnetworkinfo`, in its order, without an asmap.
const NETWORK_INFO_KEYS: [&str; 18] = [
    "version",
    "subversion",
    "protocolversion",
    "localservices",
    "localservicesnames",
    "localrelay",
    "timeoffset",
    "tx_send_rate",
    "inv_buckets",
    "networkactive",
    "connections",
    "connections_in",
    "connections_out",
    "networks",
    "relayfee",
    "incrementalfee",
    "localaddresses",
    "warnings",
];

/// `getnetworkinfo` with the keys: the announcement pacing of the relay, the rate of 14
/// transactions a second and both buckets, the outbound one refilled two and a half times faster,
/// nothing waiting on a quiet regtest chain.
#[test]
fn passing_getnetworkinfo_shows_the_relays_pacing_with_the_keys() {
    let chain = RegtestChain::new();
    let mut node = ServingNode::start(&chain, "rpc-network-info", HashBlockPublisher::Absent);

    let info = node.call("getnetworkinfo", &json!([]));
    node.stop();

    assert_eq!(keys_of(&info), NETWORK_INFO_KEYS);
    assert_eq!(info["tx_send_rate"], json!(14));
    assert_eq!(keys_of(&info["inv_buckets"]), ["inbound", "outbound"]);
    for side in ["inbound", "outbound"] {
        let bucket = &info["inv_buckets"][side];
        assert_eq!(keys_of(bucket), ["backlog", "count_tok", "size_tok"]);
        assert_eq!(bucket["backlog"], json!(0));
        assert!(bucket["count_tok"].as_f64().unwrap() > 0.0);
    }
}

/// `getnetworkinfo`'s `version`, which clients read to know the server's functions.
#[test]
fn passing_getnetworkinfo_gives_the_followed_version_and_the_node_s_own_user_agent() {
    let chain = RegtestChain::new();
    let mut node = ServingNode::start(&chain, "rpc-network-version", HashBlockPublisher::Absent);

    let info = node.call("getnetworkinfo", &json!([]));
    node.stop();

    assert_eq!(
        info["version"],
        json!(bitcoin2050::interfaces_version::INTERFACES_VERSION)
    );
    assert_eq!(
        info["subversion"],
        json!(format!("/Bitcoin2050:{}/", env!("CARGO_PKG_VERSION")))
    );
}

/// The bytes of every file under `directory`, its subdirectories included.
fn bytes_under(directory: &Path) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        total += if metadata.is_dir() {
            bytes_under(&entry.path())
        } else {
            metadata.len()
        };
    }
    total
}

/// `gettxoutsetinfo`'s `disk_size`: what the state takes on the disk: for a state on disk, its
/// engine's files in `chainstate`, written by the call itself, where the node said 0.
#[test]
fn passing_disk_size_is_the_size_of_the_state_on_disk() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start_with(&chain, "rpc-disk-size", on_disk());

    let statistics = node.call("gettxoutsetinfo", &json!([]));
    let chainstate_bytes = bytes_under(&node.directory.path.join("chainstate"));
    node.stop_on_disk();

    assert!(chainstate_bytes > 0);
    assert_eq!(statistics["disk_size"], json!(chainstate_bytes));
}

/// An added node keeps the text the caller gave: shown as given, found by it, removed by it, though
/// it is resolved to dial.
#[test]
fn inverse_an_added_node_shows_the_text_given_and_is_removed_by_it() {
    let chain = RegtestChain::new();
    let mut node = ServingNode::start(&chain, "rpc-added-text", HashBlockPublisher::Absent);
    let text_given = "127.0.0.1";

    node.call("addnode", &json!([text_given, "add"]));
    let shown = node.call("getaddednodeinfo", &json!([]));
    let found = node.call("getaddednodeinfo", &json!([text_given]));
    node.call("addnode", &json!([text_given, "remove"]));
    let after_removal = node.call("getaddednodeinfo", &json!([]));
    node.stop();

    assert_eq!(shown[0]["addednode"], json!(text_given));
    assert_eq!(found, shown);
    assert_eq!(after_removal, json!([]));
}

/// The keys of a `getpeerinfo` entry, in order.
const PEER_INFO_KEYS: [&str; 40] = [
    "id",
    "addr",
    "addrbind",
    "addrlocal",
    "network",
    "services",
    "servicesnames",
    "relaytxes",
    "last_inv_sequence",
    "inv_to_send",
    "lastsend",
    "lastrecv",
    "last_transaction",
    "last_block",
    "bytessent",
    "bytesrecv",
    "conntime",
    "timeoffset",
    "pingtime",
    "minping",
    "pingwait",
    "version",
    "subver",
    "inbound",
    "bip152_hb_to",
    "bip152_hb_from",
    "presynced_headers",
    "synced_headers",
    "synced_blocks",
    "inflight",
    "addr_relay_enabled",
    "addr_processed",
    "addr_rate_limited",
    "permissions",
    "minfeefilter",
    "bytessent_per_msg",
    "bytesrecv_per_msg",
    "connection_type",
    "transport_protocol_type",
    "session_id",
];

/// The keys the node gives only when it knows their value.
const OPTIONAL_PEER_INFO_KEYS: [&str; 4] = ["addrlocal", "pingtime", "minping", "pingwait"];

/// A `getpeerinfo` entry with the keys, `startingheight` gone: times in seconds since 1970, the
/// peer's chain synced to our tip.
#[test]
fn passing_getpeerinfo_has_the_keys_and_values() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-peer-info", HashBlockPublisher::Absent);
    let started_seconds = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let peer = node.call("getpeerinfo", &json!([]))[0].clone();
    node.stop();

    let expected_keys: Vec<&str> = PEER_INFO_KEYS
        .iter()
        .copied()
        .filter(|key| !OPTIONAL_PEER_INFO_KEYS.contains(key) || peer.get(*key).is_some())
        .collect();
    assert_eq!(keys_of(&peer), expected_keys);
    assert_eq!(peer.get("startingheight"), None);
    assert!((peer["conntime"].as_i64().unwrap() - started_seconds).abs() < 120);
    assert!(peer["lastrecv"].as_i64().unwrap() >= peer["conntime"].as_i64().unwrap());
    assert_eq!(peer["synced_headers"], json!(chain.tip_height()));
    assert_eq!(peer["synced_blocks"], json!(chain.tip_height()));
    assert_eq!(peer["presynced_headers"], json!(-1));
    assert_eq!(peer["permissions"], json!([]));
    assert_eq!(peer.get("pingtime"), None);
    assert!(peer["pingwait"].as_f64().unwrap() < 60.0);
}

/// `getmininginfo` gives the tip's hash beside its height and `bits`, read at once: after `blocks`,
/// and the tip's own.
#[test]
fn passing_getmininginfo_gives_the_tips_hash_after_its_height() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-mining-tip-hash", HashBlockPublisher::Absent);

    let info = node.call("getmininginfo", &json!([]));
    let best = node.call("getbestblockhash", &json!([]));
    node.stop();

    let keys = keys_of(&info);
    assert_eq!(
        keys.get(..2),
        Some(&["blocks".to_owned(), "bestblockhash".to_owned()][..])
    );
    assert_eq!(info["bestblockhash"], best);
    assert_eq!(info["blocks"], json!(chain.tip_height()));
}

/// Whether somebody who asks to read the mempool now still waits after a while.
fn is_kept_from_reading(mempool: &SharedMempool) -> bool {
    let (told, answer) = mpsc::channel();
    let mempool = mempool.clone();
    thread::spawn(move || {
        drop(mempool.read());
        told.send(())
    });
    answer.recv_timeout(READING_TIME).is_err()
}

/// Whoever reads the mempool reads that of the tip told. The node is stopped twice on its way to a new tip: by a reader of
/// the mempool, and then the tip is still the one before; by whoever waits for the tip, just as it is told, and then nobody
/// can read the mempool.
#[test]
fn derived_nobody_reads_the_mempool_of_a_tip_with_another_one() {
    let mut chain = RegtestChain::with_spends();
    let node = ServingNode::start(&chain, "rpc-mempool-of-the-tip", HashBlockPublisher::Absent);
    let tip_before = chain.tip().block_hash;
    chain.mine_empty_blocks(1);
    let new_tip = chain.tip().block_hash;
    let block_hex = encode_hex(chain.block_bytes().last().unwrap());
    let cookie_file = node.directory.path.join(".cookie");
    let cookie = RpcCookie::read_from_file(&cookie_file).unwrap();
    let mut giver = RpcClient::new(node.rpc_address, cookie);
    let (mempool, published) = (node.mempool.clone(), node.chain.clone());
    let tip_told = || published.tip().map(|tip| tip.block_hash);

    let reading = mempool.read();
    let giving =
        thread::spawn(move || giver.call("submitblock", &json!([block_hex]), CALL_TIMEOUT));
    let started = Instant::now();
    while !is_kept_from_reading(&mempool) {
        assert!(
            started.elapsed() < PATIENCE,
            "the node never came to the mempool"
        );
    }
    let tip_while_reading = tip_told();
    let is_held_when_told = Cell::new(None);
    let reading = Cell::new(Some(reading));
    let hold_the_word_of_the_tip = || {
        drop(reading.take());
        while tip_told() != Some(new_tip) {
            assert!(started.elapsed() < PATIENCE, "the tip was never told");
            thread::yield_now();
        }
        is_held_when_told.set(Some(is_kept_from_reading(&mempool)));
        true
    };
    let _waited = published.wait_for_tip_unless(Some(&tip_before), None, &hold_the_word_of_the_tip);
    let verdict = giving.join().unwrap().unwrap();
    node.stop();

    assert_eq!(tip_while_reading, Some(tip_before));
    assert_eq!(is_held_when_told.get(), Some(true));
    assert_eq!(verdict, Value::Null);
}

/// A transaction spending an outpoint no block made: `testmempoolaccept` refuses it, after the
/// mempool's own channel.
fn spend_of_nothing_hex() -> String {
    let transaction = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([0x11; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(10_000),
            script_pubkey: vec![OP_1].into(),
        }],
        lock_time: 0,
    };
    encode_hex(&transaction.encode(TransactionEncoding::WithWitness))
}

/// `testmempoolaccept` is answered at once: the request wakes the follower's loop instead of
/// waiting for the end of its wait for events, up to 100 ms.
#[test]
fn passing_mempool_requests_are_answered_without_waiting_for_the_loops_turn() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-mempool-at-once", HashBlockPublisher::Absent);
    let params = json!([[spend_of_nothing_hex()]]);
    let mut durations = Vec::new();
    for _ in 0..MEMPOOL_CALLS {
        let started = Instant::now();
        let answer = node.call("testmempoolaccept", &params);
        durations.push(started.elapsed());
        assert_eq!(answer[0]["allowed"], json!(false));
    }
    node.stop();

    durations.sort_unstable();
    let median = durations[MEMPOOL_CALLS / 2];
    assert!(
        median < MEMPOOL_ANSWER_AT_ONCE,
        "median {median:?}: {durations:?}"
    );
}

/// A template request does not wait behind the requests queued before it on the follower's events
/// channel: the follower serves its template lane before it takes its next event.
#[test]
fn derived_a_template_request_overtakes_the_requests_queued_before_it() {
    let chain = RegtestChain::with_spends();
    let node = ServingNode::start(&chain, "rpc-template-lane", HashBlockPublisher::Absent);
    let mut peer_answers = Vec::with_capacity(QUEUED_PEER_REQUESTS);
    for _ in 0..QUEUED_PEER_REQUESTS {
        let (reply, answer) = mpsc::channel();
        node.requests.send(LocalRequest::Peers { reply }).unwrap();
        peer_answers.push(answer);
    }

    let template = node
        .requests
        .ask(|reply| LocalRequest::BlockTemplate {
            now: bitcoin2050::mining::clock_now(),
            reply,
        })
        .unwrap();
    let answered_before_the_template = peer_answers
        .iter()
        .filter(|answer| answer.try_recv().is_ok())
        .count();
    node.stop();

    assert_eq!(template, Ok(()));
    assert!(
        answered_before_the_template < QUEUED_PEER_REQUESTS,
        "every one of the {QUEUED_PEER_REQUESTS} requests ahead was answered first"
    );
}

/// The lines of the tip log of a directory, wherever the storage put it.
fn tip_log_lines(directory: &Path) -> Vec<String> {
    let mut pending = vec![directory.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name() == Some(std::ffi::OsStr::new("tip.log")) {
                let text = std::fs::read_to_string(&path).unwrap();
                return text.lines().map(str::to_owned).collect();
            }
        }
    }
    Vec::new()
}

/// A block connected at the tip still gets exactly one line in the node's tip log, now written once
/// the peers are told rather than with the block's storage.
#[test]
fn derived_a_block_connected_at_the_tip_gets_one_tip_log_line() {
    let chain = RegtestChain::with_spends();
    let mut node = ServingNode::start(&chain, "rpc-tip-log-line", HashBlockPublisher::Absent);
    let lines_before = tip_log_lines(&node.directory.path).len();
    let template = node.call("getblocktemplate", &json!([{"rules": ["segwit"]}]));
    let block = mine_template(&template);
    let block_hash = block.header.block_hash().as_hash().to_display_hex();
    assert_eq!(
        node.call(
            "submitblock",
            &json!([encode_hex(&block.encode(TransactionEncoding::WithWitness))])
        ),
        Value::Null
    );
    // `submitblock` answers once the connection is over, the tip log line written.
    let lines = tip_log_lines(&node.directory.path);
    node.stop();

    assert_eq!(lines.len(), lines_before + 1, "{lines:?}");
    let new_height = chain.tip_height() + 1;
    let last = lines.last().unwrap();
    assert!(
        last.contains(&format!("new best={block_hash} height={new_height} ")),
        "{last}"
    );
}
