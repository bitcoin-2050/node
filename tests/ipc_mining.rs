//! The IPC mining interface served by the node, end to end. It goes over a Unix socket.

#![cfg(unix)]

mod support;

use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::follow::{FollowOptions, FollowUntil, Following, sync_and_follow_with};
use bitcoin2050::interface_options::InterfaceOptions;
use bitcoin2050::services::launch::{RunningInterfaces, launch_interfaces};
use bitcoin2050::services::requests::{FollowerQuestion, LocalRequest, LocalRequests};
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_ipc::node_client::{
    BlockTemplateClient, CheckOptions, CoinbaseFields, ConnectStyle, CreateOptions, MiningClient,
    NodeConnection, Solution, WaitOptions,
};
use bitcoin2050_ipc::rpc::ExceptionKind;
use bitcoin2050_ipc::rpc::client::ClientError;
use bitcoin2050_primitives::{
    Block, BlockHeader, ByteReader, Hash256, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness, compute_merkle_root,
};
use bitcoin2050_validation::ScriptVerifier;
use support::{PeerBehaviour, RegtestChain, TestDirectory, serve, test_options};

/// Far more than a loaded machine needs.
const PATIENCE: Duration = Duration::from_secs(120);
/// The follower runs until the test ends.
const FOLLOW_UNTIL_STOPPED: Duration = Duration::from_secs(3_600);
/// `OP_TRUE`, the output script of the test coinbases.
const OP_TRUE: u8 = 0x51;
/// What a call that must keep waiting is watched for.
const STILL_WAITING: Duration = Duration::from_millis(300);
/// A short `waitNext` timeout, in milliseconds.
const SHORT_TIMEOUT_MS: f64 = 50.0;
/// A long timeout, in milliseconds: never reached by a test that passes.
const LONG_TIMEOUT_MS: f64 = 600_000.0;

/// A node serving IPC, the way to stop it, and its socket.
struct IpcNode {
    socket: PathBuf,
    running: RunningInterfaces,
    follower: JoinHandle<Result<(), String>>,
    requests: LocalRequests,
    _directory: TestDirectory,
    _socket_directory: SocketDirectory,
}

/// A short directory for the socket: a Unix socket path must fit in 104 bytes.
struct SocketDirectory {
    path: PathBuf,
}

impl SocketDirectory {
    fn new(name: &str) -> SocketDirectory {
        let path =
            support::test_folders::own_folder().join(format!("ipc{}{name}", std::process::id()));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        SocketDirectory { path }
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        // A temporary directory that cannot be removed fails no test.
        let _left_behind = std::fs::remove_dir_all(&self.path);
    }
}

impl IpcNode {
    /// Syncs `chain` from a test peer and serves IPC (and no RPC port) until dropped.
    fn start(chain: &RegtestChain, name: &str) -> IpcNode {
        let directory = TestDirectory::new(name);
        let socket_directory = SocketDirectory::new(name);
        let socket = socket_directory.path.join("n.sock");
        let state_file = directory.path.join("utxo-set.bin");
        let options = InterfaceOptions {
            ipc_binds: vec![format!("unix:{}", socket.display())],
            ..InterfaceOptions::default()
        };
        let launched =
            launch_interfaces(&options, ChainName::Regtest, ChainWork::ZERO, &state_file).unwrap();
        assert_eq!(launched.running.ipc_sockets, vec![socket.clone()]);
        let running = launched.running;
        let (peer_address, _served) = serve(chain, PeerBehaviour::Honest);
        let requests = launched.interfaces.requests.clone();
        let follower = thread::spawn(move || {
            let request = SyncRequest {
                chain: ChainName::Regtest,
                peers: PeerSource::Operator(vec![peer_address.into()]),
                target: SyncTarget::BestChain,
            };
            let persistence = Persistence {
                blocks_root: None,
                state_file,
                checkpoint_interval_blocks: std::num::NonZeroUsize::new(40).unwrap(),
                checkpoint_heavy_bytes: 0,
            };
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
            let verifier = ScriptVerifier::new();
            sync_and_follow_with(
                &request,
                &persistence,
                &verifier,
                test_options(2),
                following,
            )
            .map(|_| ())
            .map_err(|error| error.to_string())
        });
        let node = IpcNode {
            socket,
            running,
            follower,
            requests,
            _directory: directory,
            _socket_directory: socket_directory,
        };
        node.wait_for_the_follower(chain.tip_height());
        node
    }

    /// Waits until the tip is at `height` and the follower takes requests.
    fn wait_for_the_follower(&self, height: u32) {
        let connection = self.connect(ConnectStyle::AwaitingThreads);
        let mining = connection.make_mining().unwrap();
        let asked_of_the_follower =
            |reply| LocalRequest::Question(FollowerQuestion::HeadersPublished { reply });
        let started = Instant::now();
        loop {
            let tip = mining.get_tip().unwrap();
            let is_at_height = tip.is_some_and(|tip| tip.height == i32::try_from(height).unwrap());
            // The sync before the follower takes requests too: this one is for the follower alone.
            if is_at_height && self.requests.ask(asked_of_the_follower).is_ok() {
                return;
            }
            assert!(
                started.elapsed() < PATIENCE,
                "the node never reached height {height}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn connect(&self, style: ConnectStyle) -> NodeConnection {
        NodeConnection::connect_in_style(&self.socket, "test", style).unwrap()
    }

    /// Stops the follower, as `stop` does, then the servers.
    fn stop(self) {
        self.requests.send(LocalRequest::Stop).unwrap();
        self.follower.join().unwrap().unwrap();
        self.running.stop();
        let refused = UnixStream::connect(&self.socket).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }
}

/// A template made with cooldown off: the test chain's tip is old, so the node is in its initial
/// download.
fn new_template(mining: &MiningClient) -> BlockTemplateClient {
    mining
        .create_new_block(CreateOptions::default(), Some(false))
        .unwrap()
        .unwrap()
}

/// The coinbase a client builds from `getCoinbaseTx`, as the functional test does.
fn coinbase_of(fields: &CoinbaseFields, extra_nonce: &[u8]) -> Transaction {
    let mut script_sig = fields.script_sig_prefix.clone();
    script_sig.extend_from_slice(extra_nonce);
    let witness = Witness::from_items(&fields.witness);
    let mut outputs = vec![TransactionOutput {
        value: SerializedAmount(fields.block_reward_remaining_sats),
        script_pubkey: vec![OP_TRUE].into(),
    }];
    for serialized in &fields.required_outputs {
        outputs.push(decode_output(serialized));
    }
    Transaction {
        version: i32::from_ne_bytes(fields.version.to_ne_bytes()),
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::ZERO),
                output_index: u32::MAX,
            },
            script_sig,
            sequence: fields.sequence,
            witness,
        }],
        outputs,
        lock_time: fields.lock_time,
    }
}

/// A serialized transaction output of a short script: the value, a one-byte length, the script.
fn decode_output(serialized: &[u8]) -> TransactionOutput {
    let value = i64::from_le_bytes(serialized[..8].try_into().unwrap());
    let length = usize::from(serialized[8]);
    assert!(length < 0xfd, "a script short enough for a one-byte length");
    TransactionOutput {
        value: SerializedAmount(value),
        script_pubkey: serialized[9..9 + length].to_vec().into(),
    }
}

/// A regtest chain of `height` empty blocks after the genesis.
fn chain_of(height: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(height);
    chain
}

/// Regtest's target, `0x7fffff << 232`, checked on the hash's top three bytes.
fn meets_regtest_target(header: &BlockHeader) -> bool {
    let hash = header.block_hash();
    let bytes = hash.as_hash().as_bytes();
    let top = u32::from(bytes[31]) << 16 | u32::from(bytes[30]) << 8 | u32::from(bytes[29]);
    top <= 0x7f_ffff
}

/// A solved block on `template`: its coinbase built from the fields with `extra_nonce`, its nonce
/// ground until regtest's target is met.
fn solve(template: &BlockTemplateClient, extra_nonce: &[u8]) -> (Block, Transaction) {
    let mut block = Block::decode_exact(&template.get_block().unwrap()).unwrap();
    let coinbase = coinbase_of(&template.get_coinbase_tx().unwrap(), extra_nonce);
    block.transactions[0] = coinbase.clone();
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    while !meets_regtest_target(&block.header) {
        block.header.nonce += 1;
    }
    (block, coinbase)
}

/// Submits `block`'s solution through `template`.
fn submit_solution(
    template: &BlockTemplateClient,
    block: &Block,
    coinbase: &Transaction,
) -> bitcoin2050_ipc::node_client::Verdict {
    let coinbase_bytes = coinbase.encode(TransactionEncoding::WithWitness);
    let solution = Solution {
        version: u32::from_ne_bytes(block.header.version.to_ne_bytes()),
        timestamp: block.header.time,
        nonce: block.header.nonce,
        coinbase: &coinbase_bytes,
    };
    template.submit_solution(&solution).unwrap()
}

/// Mines one block through IPC: its tip is then fresh, out of the initial download.
fn mine_one(mining: &MiningClient) -> Block {
    let template = new_template(mining);
    let (block, coinbase) = solve(&template, b"\xaa\xbb");
    let verdict = submit_solution(&template, &block, &coinbase);
    assert!(verdict.result, "{verdict:?}");
    block
}

fn remote_reason(outcome: Result<impl std::fmt::Debug, ClientError>) -> (ExceptionKind, String) {
    match outcome {
        Err(ClientError::Remote(exception)) => (exception.kind, exception.reason),
        other => panic!("expected a remote exception, got {other:?}"),
    }
}

#[test]
fn passing_a_template_mined_and_submitted_through_ipc_becomes_the_tip() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "pass");
    let connection = node.connect(ConnectStyle::Libmultiprocess);
    let mining = connection.make_mining().unwrap();
    assert!(mining.is_test_chain().unwrap());
    let tip = mining.get_tip().unwrap().unwrap();
    assert_eq!(tip.height, 3);
    let template = new_template(&mining);
    let header =
        BlockHeader::decode(&mut ByteReader::new(&template.get_block_header().unwrap())).unwrap();
    assert_eq!(
        header.previous_block_hash.as_hash().as_bytes().to_vec(),
        tip.hash
    );
    let (block, coinbase) = solve(&template, b"\x01\x02");
    let verdict = submit_solution(&template, &block, &coinbase);
    assert_eq!(
        (
            verdict.result,
            verdict.reason.as_str(),
            verdict.debug.as_str()
        ),
        (true, "", "")
    );
    let new_tip = mining.get_tip().unwrap().unwrap();
    assert_eq!(new_tip.height, 4);
    assert_eq!(
        new_tip.hash,
        block.header.block_hash().as_hash().as_bytes().to_vec()
    );
    assert!(!mining.is_initial_block_download().unwrap());
    node.stop();
}

#[test]
fn breaking_an_invalid_solution_is_refused_with_the_reason_and_detail() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "invalid");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    let template = new_template(&mining);
    let (mut block, coinbase) = solve(&template, b"\x01\x02");
    block.header.version = 0;
    while !meets_regtest_target(&block.header) {
        block.header.nonce += 1;
    }
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let checked = mining
        .check_block(&block_bytes, CheckOptions::default())
        .unwrap();
    assert_eq!(checked.reason, "bad-version(0x00000000)");
    assert_eq!(checked.debug, "rejected nVersion=0x00000000 block");
    let verdict = submit_solution(&template, &block, &coinbase);
    assert_eq!(
        (
            verdict.result,
            verdict.reason.as_str(),
            verdict.debug.as_str()
        ),
        (
            false,
            "bad-version(0x00000000)",
            "rejected nVersion=0x00000000 block"
        )
    );
    let empty = Solution {
        version: 0,
        timestamp: 0,
        nonce: 0,
        coinbase: &[],
    };
    let refused = template.submit_solution(&empty).unwrap();
    assert_eq!((refused.result, refused.reason.as_str()), (false, ""));
    let cut = Solution {
        coinbase: &[0],
        ..empty
    };
    let (kind, reason) = remote_reason(template.submit_solution(&cut));
    assert_eq!(kind, ExceptionKind::Failed);
    assert!(
        reason.starts_with("std::exception: SpanReader::read(): end of data"),
        "{reason}"
    );
    node.stop();
}

/// A block refused through `submitBlock` carries the detail with its values.
#[test]
fn breaking_a_greedy_block_submitted_through_ipc_gets_the_detail_with_its_amounts() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "greedy");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    let template = new_template(&mining);
    let mut block = Block::decode_exact(&template.get_block().unwrap()).unwrap();
    let mut coinbase = coinbase_of(&template.get_coinbase_tx().unwrap(), b"\x03");
    let limit_sats = coinbase.outputs[0].value.0;
    coinbase.outputs[0].value = SerializedAmount(limit_sats + 1);
    block.transactions[0] = coinbase;
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    while !meets_regtest_target(&block.header) {
        block.header.nonce += 1;
    }

    let verdict = mining
        .submit_block(&block.encode(TransactionEncoding::WithWitness))
        .unwrap();
    node.stop();

    assert_eq!(
        (verdict.result, verdict.reason.as_str(), verdict.debug),
        (
            false,
            "bad-cb-amount",
            format!(
                "coinbase pays too much (actual={} vs limit={limit_sats})",
                limit_sats + 1
            )
        )
    );
}

#[test]
fn breaking_options_beyond_the_bounds_are_refused_with_its_messages() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "options");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    let cases = [
        (
            CreateOptions {
                block_reserved_weight: Some(0),
                ..CreateOptions::default()
            },
            "std::exception: block_reserved_weight (0) is lower than minimum safety value of (2000)",
        ),
        (
            CreateOptions {
                block_reserved_weight: Some(4_000_001),
                ..CreateOptions::default()
            },
            "std::exception: block_reserved_weight (4000001) exceeds consensus maximum block weight (4000000)",
        ),
        (
            CreateOptions {
                coinbase_output_max_additional_sigops: Some(80_001),
                ..CreateOptions::default()
            },
            "std::exception: coinbase_output_max_additional_sigops (80001) exceeds consensus maximum block sigops cost (80000)",
        ),
    ];
    for (options, expected) in cases {
        let outcome = mining.create_new_block(options, Some(false));
        assert_eq!(
            remote_reason(outcome),
            (ExceptionKind::Failed, expected.to_owned())
        );
    }
    node.stop();
}

#[test]
fn neutral_a_template_without_the_mempool_and_unknown_transactions_change_nothing() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "neutral");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    let options = CreateOptions {
        use_mempool: Some(false),
        ..CreateOptions::default()
    };
    let template = mining
        .create_new_block(options, Some(false))
        .unwrap()
        .unwrap();
    let block = Block::decode_exact(&template.get_block().unwrap()).unwrap();
    assert_eq!(block.transactions.len(), 1);
    assert_eq!(template.get_tx_fees().unwrap(), Vec::<i64>::new());
    assert_eq!(
        template.get_coinbase_merkle_path().unwrap(),
        Vec::<Vec<u8>>::new()
    );
    let unknown = vec![vec![7_u8; 32]];
    assert_eq!(
        mining.get_transactions_by_txid(&unknown).unwrap(),
        vec![Vec::<u8>::new()]
    );
    assert_eq!(
        mining.get_transactions_by_witness_id(&unknown).unwrap(),
        vec![Vec::<u8>::new()]
    );
    assert_eq!(mining.get_tip().unwrap().unwrap().height, 3);
    node.stop();
}

#[test]
fn inverse_wait_tip_changed_wakes_on_a_new_tip_and_interrupt_ends_it_with_nothing() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "waittip");
    let connection = node.connect(ConnectStyle::Libmultiprocess);
    let mining = connection.make_mining().unwrap();
    let tip = mining.get_tip().unwrap().unwrap();
    let watcher = mining.on_thread(connection.new_thread("watcher").unwrap());
    let mut waiting = watcher
        .send_wait_tip_changed(&tip.hash, Some(LONG_TIMEOUT_MS))
        .unwrap();
    assert!(waiting.poll_for(STILL_WAITING).unwrap().is_none());
    let mined = mine_one(&mining);
    let woken = MiningClient::read_wait_tip_changed(&waiting.wait_for(PATIENCE).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        woken.hash,
        mined.header.block_hash().as_hash().as_bytes().to_vec()
    );
    assert_eq!(woken.height, 4);
    let timed_out = watcher
        .wait_tip_changed(&woken.hash, Some(SHORT_TIMEOUT_MS))
        .unwrap()
        .unwrap();
    assert_eq!(timed_out, woken);
    let interrupted = watcher
        .send_wait_tip_changed(&woken.hash, Some(LONG_TIMEOUT_MS))
        .unwrap();
    thread::sleep(STILL_WAITING);
    mining.interrupt().unwrap();
    let response = interrupted.wait_for(PATIENCE).unwrap();
    assert_eq!(
        MiningClient::read_wait_tip_changed(&response).unwrap(),
        None
    );
    node.stop();
}

/// The miner's program stops while no call is under way: the next one gives nothing, although a template is there, and the one after gives it.
#[test]
fn breaking_an_interrupt_raised_before_a_call_ends_it_all_the_same() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "interrupted-before");
    let connection = node.connect(ConnectStyle::Libmultiprocess);
    let mining = connection.make_mining().unwrap();
    mine_one(&mining);

    mining.interrupt().unwrap();

    let ended = mining.create_new_block(CreateOptions::default(), Some(false));
    assert!(ended.unwrap().is_none());
    new_template(&mining);
    node.stop();
}

#[test]
fn inverse_wait_next_gives_the_new_tip_s_template_and_interrupt_wait_ends_it() {
    let chain = chain_of(3);
    let node = IpcNode::start(&chain, "waitnext");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    mine_one(&mining);
    let template = new_template(&mining);
    let short = WaitOptions {
        timeout_ms: Some(SHORT_TIMEOUT_MS),
        fee_threshold_sats: None,
    };
    assert!(template.wait_next(short).unwrap().is_none());
    let long = WaitOptions {
        timeout_ms: Some(LONG_TIMEOUT_MS),
        fee_threshold_sats: Some(1),
    };
    let waiting_template = BlockTemplateClient::clone(&template);
    let interrupted = waiting_template.send_wait_next(long).unwrap();
    thread::sleep(STILL_WAITING);
    template.interrupt_wait().unwrap();
    assert!(
        template
            .read_next(&interrupted.wait_for(PATIENCE).unwrap())
            .unwrap()
            .is_none()
    );
    let mut next = template.send_wait_next(long).unwrap();
    assert!(next.poll_for(STILL_WAITING).unwrap().is_none());
    let other_miner = mining.on_thread(connection.new_thread("miner").unwrap());
    let mined = mine_one(&other_miner);
    let next = template
        .read_next(&next.wait_for(PATIENCE).unwrap())
        .unwrap()
        .unwrap();
    let header =
        BlockHeader::decode(&mut ByteReader::new(&next.get_block_header().unwrap())).unwrap();
    assert_eq!(header.previous_block_hash, mined.header.block_hash());
    node.stop();
}

#[test]
fn derived_the_coinbase_fields_rebuild_the_template_s_coinbase_and_its_merkle_root() {
    let chain = chain_of(20);
    let node = IpcNode::start(&chain, "derived");
    let connection = node.connect(ConnectStyle::AwaitingThreads);
    let mining = connection.make_mining().unwrap();
    let template = new_template(&mining);
    let fields = template.get_coinbase_tx().unwrap();
    // Height 21: the BIP34 push is two bytes, no padding, so the prefix is the whole scriptSig of
    // the template's own coinbase, and the fields rebuild it exactly.
    assert_eq!(fields.script_sig_prefix, vec![1, 21]);
    assert_eq!(fields.lock_time, 20);
    assert_eq!(fields.sequence, 0xffff_fffe);
    let block = Block::decode_exact(&template.get_block().unwrap()).unwrap();
    assert_eq!(coinbase_of(&fields, &[]), block.transactions[0]);
    let echo = connection.make_echo().unwrap();
    assert_eq!(echo.echo("pythread").unwrap(), "pythread");
    let name = connection.thread_name(connection.thread()).unwrap();
    assert!(name.starts_with("bitcoin2050d-"), "{name}");
    assert!(name.ends_with("(from test)"), "{name}");
    let rpc = connection.make_rpc().unwrap();
    let reply = rpc
        .execute(
            r#"{"jsonrpc":"2.0","id":0,"method":"getblockcount","params":[]}"#,
            "/",
            "",
        )
        .unwrap();
    assert_eq!(reply, r#"{"jsonrpc":"2.0","result":20,"id":0}"#);
    let (kind, reason) = remote_reason(connection.make_mining_old_2());
    assert_eq!(kind, ExceptionKind::Failed);
    assert_eq!(
        reason,
        "std::exception: Old mining interface (@2) not supported. Please update your client!"
    );
    node.stop();
}
