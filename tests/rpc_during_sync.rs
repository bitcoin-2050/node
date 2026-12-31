//! The RPC during the initial sync.

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::follow::{FollowOptions, FollowUntil, Following, sync_and_follow_with};
use bitcoin2050::interface_options::InterfaceOptions;
use bitcoin2050::services::launch::launch_interfaces;
use bitcoin2050::sync::{PeerSource, Persistence, SyncRequest, SyncTarget};
use bitcoin2050_validation::ScriptVerifier;
use serde_json::{Value, json};
use support::rpc_client::{RpcClient, RpcCookie, RpcError};
use support::{PeerBehaviour, RegtestChain, TestDirectory, serve, test_options};

const CHILD_PEER_VARIABLE: &str = "NODE_RPC_DURING_SYNC_CHILD_PEER";
const CHILD_DIRECTORY_VARIABLE: &str = "NODE_RPC_DURING_SYNC_CHILD_DIRECTORY";
/// The file, in the child's directory, where it writes the port its RPC bound.
const CHILD_PORT_FILE_NAME: &str = "rpc-port";
/// Where the child's standard error goes, in its directory, for a parent that sees it end.
const CHILD_STDERR_FILE_NAME: &str = "child-stderr.log";
/// The port the child asks for: any free one, which the system chooses.
const ANY_FREE_PORT: u16 = 0;
/// The test the child runs, by its exact name.
const CHILD_TEST_NAME: &str = "derived_rest_and_rpc_agree_during_the_initial_sync";
/// The peer sends the blocks below this height only.
const FIRST_WITHHELD_HEIGHT: u32 = 90;
/// The sync stores its blocks by segments of this many.
const CHECKPOINT_INTERVAL_BLOCKS: usize = 40;
/// The file, in the child's directory, that says another number of blocks between two writes of its state.
const CHILD_INTERVAL_FILE_NAME: &str = "blocks-between-writes";
/// The last block of the last complete segment below the withheld blocks: segments of 40 blocks
/// after the genesis block end at 40 and 80.
const LAST_STORED_HEIGHT: u32 = 80;
/// How long the child may take to store its segments.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long the child may take to answer during its header sync: well within its wait of 60 s for a
/// peer's headers (`HEADERS_MESSAGE_TIMEOUT`).
const HEADER_SYNC_PATIENCE: Duration = Duration::from_secs(20);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a node is started again and asked its height as soon as it answers.
const RESTART_COUNT: usize = 8;
/// The code of a node that is still starting.
const RPC_IN_WARMUP: i64 = -28;
/// The most headers of one message.
const HEADERS_OF_A_MESSAGE: u32 = 2_000;
/// How long the child's sync would follow, were it ever synced.
const FOLLOW_DURATION: Duration = Duration::from_secs(3_600);

/// A node syncing in a child process from a peer that withholds the last blocks, its RPC reached
/// once it stored its first segments.
struct SyncingNode {
    child: Child,
    rpc: RpcClient,
    port: u16,
    /// The node's directory, when the node owns it.
    _directory: Option<TestDirectory>,
}

impl SyncingNode {
    fn start(name: &str) -> SyncingNode {
        let mut node = SyncingNode::spawn(name, PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT));
        node.wait_for_height(LAST_STORED_HEIGHT);
        node
    }

    /// The child syncing from a peer that behaves as `behaviour`, in a directory of its own, once
    /// its cookie is written.
    fn spawn(name: &str, behaviour: PeerBehaviour) -> SyncingNode {
        let directory = TestDirectory::new(name);
        let path = directory.path.clone();
        SyncingNode::launch(&path, behaviour, Some(directory))
    }

    /// The child syncing in `directory`, which may hold a state left by an earlier child, from a
    /// peer that behaves as `behaviour`, once its new cookie is written.
    fn spawn_in(directory: &Path, behaviour: PeerBehaviour) -> SyncingNode {
        SyncingNode::launch(directory, behaviour, None)
    }

    /// The child in `directory`, which it owns when `owned` is given.
    fn launch(
        directory: &Path,
        behaviour: PeerBehaviour,
        owned: Option<TestDirectory>,
    ) -> SyncingNode {
        SyncingNode::launch_before(&RegtestChain::with_spends(), directory, behaviour, owned)
    }

    /// The same, the peer having `chain`.
    fn launch_before(
        chain: &RegtestChain,
        directory: &Path,
        behaviour: PeerBehaviour,
        owned: Option<TestDirectory>,
    ) -> SyncingNode {
        let (peer_address, _peer) = serve(chain, behaviour);
        // An earlier child's cookie or port would name what the new child does not use.
        let _absent_cookie = std::fs::remove_file(directory.join(".cookie"));
        let _absent_port = std::fs::remove_file(directory.join(CHILD_PORT_FILE_NAME));
        std::fs::create_dir_all(directory).unwrap();
        let stderr_file = std::fs::File::create(directory.join(CHILD_STDERR_FILE_NAME)).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg(CHILD_TEST_NAME)
            .arg("--exact")
            .arg("--test-threads")
            .arg("1")
            .env(CHILD_PEER_VARIABLE, peer_address.to_string())
            .env(CHILD_DIRECTORY_VARIABLE, directory)
            .stdout(Stdio::null())
            .stderr(stderr_file)
            .spawn()
            .unwrap();
        let (rpc, port) = rpc_client_once_written(directory, &mut child);
        SyncingNode {
            child,
            rpc,
            port,
            _directory: owned,
        }
    }

    fn call(&mut self, method: &str, params: &Value) -> Result<Value, RpcError> {
        self.rpc.call(method, params, CALL_TIMEOUT)
    }

    /// The first answer to `method` that is not the warm-up code, within `HEADER_SYNC_PATIENCE`:
    /// shorter than the node's wait for a silent peer's headers.
    fn answer_after_warmup(&mut self, method: &str) -> Value {
        let started = Instant::now();
        loop {
            match self.call(method, &json!([])) {
                Ok(answer) => return answer,
                Err(RpcError::Remote {
                    code: RPC_IN_WARMUP,
                    ..
                }) => {}
                Err(other) => panic!("{method} failed: {other}"),
            }
            assert!(
                started.elapsed() < HEADER_SYNC_PATIENCE,
                "{method} still answered the warm-up code after {HEADER_SYNC_PATIENCE:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for_height(&mut self, height: u32) {
        let started = Instant::now();
        loop {
            let answer = self.call("getblockcount", &json!([]));
            if answer.as_ref().ok() == Some(&json!(height)) {
                return;
            }
            assert!(
                started.elapsed() < PATIENCE,
                "the syncing node never answered height {height}: last answer {answer:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for SyncingNode {
    fn drop(&mut self) {
        // The child may already be gone; either way it must not outlive the test.
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// The client of the child's RPC and its port, once the child wrote its cookie and the port its RPC
/// bound.
fn rpc_client_once_written(directory: &Path, child: &mut Child) -> (RpcClient, u16) {
    let started = Instant::now();
    let cookie_path = directory.join(".cookie");
    let port_path = directory.join(CHILD_PORT_FILE_NAME);
    loop {
        let cookie = RpcCookie::read_from_file(&cookie_path).ok();
        let port = std::fs::read_to_string(&port_path)
            .ok()
            .and_then(|text| text.trim().parse::<u16>().ok());
        if let (Some(cookie), Some(port)) = (cookie, port) {
            let address = SocketAddr::from(([127, 0, 0, 1], port));
            return (RpcClient::new(address, cookie), port);
        }
        if let Some(status) = child.try_wait().unwrap() {
            let stderr =
                std::fs::read_to_string(directory.join(CHILD_STDERR_FILE_NAME)).unwrap_or_default();
            panic!("the child ended ({status}) before writing its cookie and port:\n{stderr}");
        }
        assert!(
            started.elapsed() < PATIENCE,
            "the child never wrote its cookie and port"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// During the sync, the chain stored so far is served: its height, its blocks by height, and
/// `getblockchaininfo` with `initialblockdownload` true and the best header ahead.
#[test]
fn passing_the_rpc_answers_the_stored_chain_during_the_initial_sync() {
    let mut node = SyncingNode::start("rpc-during-sync-chain");
    let info = node.call("getblockchaininfo", &json!([])).unwrap();
    assert_eq!(info["blocks"], json!(LAST_STORED_HEIGHT));
    assert_eq!(info["initialblockdownload"], json!(true));
    let header_height = info["headers"].as_u64().unwrap();
    assert!(header_height > u64::from(LAST_STORED_HEIGHT), "{info}");
    let hash = node.call("getblockhash", &json!([10])).unwrap();
    let block = node.call("getblock", &json!([hash, 1])).unwrap();
    assert_eq!(block["height"], json!(10));
}

/// The RPC answers during the header sync too: the genesis block, no header yet,
/// `initialblockdownload` true, while the peer withholds its headers.
#[test]
fn passing_the_rpc_answers_during_the_header_sync() {
    let mut node = SyncingNode::spawn("rpc-during-headers", PeerBehaviour::SilentOnHeaders);
    let info = node.answer_after_warmup("getblockchaininfo");

    assert_eq!(info["blocks"], json!(0));
    assert_eq!(info["headers"], json!(0));
    assert_eq!(info["initialblockdownload"], json!(true));
}

/// The peer has given one full message of headers, and takes its time for the next one: the node says how far it is.
#[test]
fn passing_the_headers_that_came_are_told_while_the_others_are_waited_for() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(HEADERS_OF_A_MESSAGE + 10);
    let directory = TestDirectory::new("rpc-headers-coming");
    let behaviour = PeerBehaviour::StopsAfterHeaders(HEADERS_OF_A_MESSAGE as usize);
    let mut node = SyncingNode::launch_before(&chain, &directory.path, behaviour, None);

    let started = Instant::now();
    loop {
        let info = node.answer_after_warmup("getblockchaininfo");
        if info["headers"] == json!(HEADERS_OF_A_MESSAGE) {
            assert_eq!(info["blocks"], json!(0));
            break;
        }
        assert!(started.elapsed() < HEADER_SYNC_PATIENCE, "{info}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The blocks that came are told, even when the next one never does.
#[test]
fn breaking_a_block_that_nobody_gives_hides_none_of_those_before_it() {
    let mut node = SyncingNode::spawn(
        "rpc-ungiven-block",
        PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT),
    );

    node.wait_for_height(FIRST_WITHHELD_HEIGHT - 1);
}

/// After a restart, the RPC answers the tip the node resumed from.
#[test]
fn inverse_after_a_restart_the_rpc_answers_the_resumed_tip() {
    let directory = TestDirectory::new("rpc-after-restart");
    let mut first = SyncingNode::spawn_in(
        &directory.path,
        PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT),
    );
    first.wait_for_height(LAST_STORED_HEIGHT);
    drop(first);

    let mut resumed = SyncingNode::spawn_in(&directory.path, PeerBehaviour::StopsAt(1));
    resumed.wait_for_height(LAST_STORED_HEIGHT);
    let info = resumed.call("getblockchaininfo", &json!([])).unwrap();

    assert_eq!(info["blocks"], json!(LAST_STORED_HEIGHT));
    assert_eq!(info["initialblockdownload"], json!(true));
}

/// A node that restarts says it is starting, then the height it stopped at: never the genesis block
/// in between, which its callers would take for a reorganisation.
#[test]
fn breaking_after_a_restart_no_answer_names_a_lower_height() {
    let directory = TestDirectory::new("rpc-heights-after-restart");
    let mut first = SyncingNode::spawn_in(
        &directory.path,
        PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT),
    );
    first.wait_for_height(LAST_STORED_HEIGHT);
    drop(first);

    for _ in 0..RESTART_COUNT {
        let mut resumed = SyncingNode::spawn_in(&directory.path, PeerBehaviour::StopsAt(1));
        let started = Instant::now();
        let first_height = loop {
            match resumed.call("getblockcount", &json!([])) {
                Ok(height) => break height,
                Err(RpcError::Remote {
                    code: RPC_IN_WARMUP,
                    ..
                }) => assert!(started.elapsed() < HEADER_SYNC_PATIENCE),
                Err(other) => panic!("getblockcount failed: {other}"),
            }
        };
        assert_eq!(first_height, json!(LAST_STORED_HEIGHT));
    }
}

/// A request only the follower serves gets the warm-up code during the sync.
#[test]
fn breaking_a_request_for_the_state_waits_for_the_end_of_the_sync() {
    let mut node = SyncingNode::start("rpc-during-sync-state");
    let refusal = node.call("verifychain", &json!([])).unwrap_err();
    assert!(
        matches!(
            refusal,
            RpcError::Remote {
                code: RPC_IN_WARMUP,
                ..
            }
        ),
        "{refusal}"
    );
}

/// The coins are told as they stand at the last block validated, with its height and its hash,
/// while the sync goes on: one that is there, one that nobody made, and all of them together.
#[test]
fn passing_the_coins_are_told_at_the_block_that_the_sync_has_reached() {
    const COIN_HEIGHT: u32 = 10;
    let mut node = SyncingNode::start("rpc-coins-during-sync");
    let hash = node.call("getblockhash", &json!([COIN_HEIGHT])).unwrap();
    let block = node.call("getblock", &json!([hash, 1])).unwrap();
    let coinbase = block["tx"][0].as_str().unwrap();

    let coin = node.call("gettxout", &json!([coinbase, 0])).unwrap();
    let absent = node.call("gettxout", &json!([coinbase, 9])).unwrap();
    let told = http_get(node.port, &format!("/rest/getutxos/{coinbase}-0.json"));
    let every_coin = node.call("gettxoutsetinfo", &json!(["none"])).unwrap();
    let proof = node.call("gettxoutproof", &json!([[coinbase]])).unwrap();
    let is_syncing = node.call("verifychain", &json!([])).is_err();

    assert!(is_syncing, "the sync was over");
    assert_eq!(absent, Value::Null);
    let told: Value = serde_json::from_str(&told).unwrap();
    assert_eq!(told["bitmap"], json!("1"));
    let depth = coin["confirmations"].as_u64().unwrap();
    let reached = u64::from(COIN_HEIGHT) + depth - 1;
    for (height, named) in [
        (reached, &coin["bestblock"]),
        (told["chainHeight"].as_u64().unwrap(), &told["chaintipHash"]),
        (
            every_coin["height"].as_u64().unwrap(),
            &every_coin["bestblock"],
        ),
    ] {
        let last_validated = u64::from(FIRST_WITHHELD_HEIGHT) - 1;
        assert!((u64::from(LAST_STORED_HEIGHT)..=last_validated).contains(&height));
        let header = node.call("getblockheader", &json!([named])).unwrap();
        assert_eq!(header["height"], json!(height));
    }
    let proved = node.call("verifytxoutproof", &json!([proof])).unwrap();
    assert_eq!(proved, json!([coinbase]));
}

/// The coins never stand after a block that the chain does not show, however seldom the node writes its state.
#[test]
fn breaking_coins_ahead_of_the_state_on_disk_name_a_block_of_the_chain() {
    let directory = TestDirectory::new("rpc-coins-ahead");
    std::fs::create_dir_all(&directory.path).unwrap();
    std::fs::write(directory.path.join(CHILD_INTERVAL_FILE_NAME), "1000").unwrap();
    let stops = PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT);
    let mut node = SyncingNode::spawn_in(&directory.path, stops);
    let started = Instant::now();
    let every_coin = loop {
        let told = node.call("gettxoutsetinfo", &json!(["none"]));
        if let Some(coins) = told.ok().filter(|coins| coins["height"] != json!(0)) {
            break coins;
        }
        assert!(started.elapsed() < PATIENCE, "no block was ever validated");
        thread::sleep(Duration::from_millis(5));
    };

    let named = &every_coin["bestblock"];
    let header = node.call("getblockheader", &json!([named])).unwrap();
    let block = node.call("getblock", &json!([named, 1])).unwrap();
    let proof = node.call("gettxoutproof", &json!([[block["tx"][0]]]));

    assert!(header["confirmations"].as_i64().unwrap() >= 1, "{header}");
    let proved = node.call("verifytxoutproof", &json!([proof.unwrap()]));
    assert_eq!(proved.unwrap(), json!([block["tx"][0]]));
}

/// Before any block came, the coins are those of the genesis block, none, and no payment waits for
/// its parents.
#[test]
fn neutral_a_node_without_a_block_has_no_coin() {
    let mut node = SyncingNode::spawn("rpc-coins-at-genesis", PeerBehaviour::SilentOnHeaders);
    let genesis = node.answer_after_warmup("getbestblockhash");

    let absent = node.call("gettxout", &json!(["11".repeat(32), 0]));
    let every_coin = node.call("gettxoutsetinfo", &json!(["none"])).unwrap();
    let orphans = node.call("getorphantxs", &json!([])).unwrap();

    assert_eq!(absent.unwrap(), Value::Null);
    let told = (&every_coin["height"], &every_coin["bestblock"]);
    assert_eq!(told, (&json!(0), &genesis));
    assert_eq!(every_coin["txouts"], json!(0));
    assert_eq!(orphans, json!([]));
}

/// A node started again tells the coins that it had before its peer gives it a header.
#[test]
fn inverse_after_a_restart_the_coins_are_told_while_the_headers_come() {
    let directory = TestDirectory::new("rpc-coins-after-restart");
    let mut first = SyncingNode::spawn_in(
        &directory.path,
        PeerBehaviour::StopsAt(FIRST_WITHHELD_HEIGHT),
    );
    first.wait_for_height(LAST_STORED_HEIGHT);
    let hash = first.call("getblockhash", &json!([LAST_STORED_HEIGHT]));
    let block = first.call("getblock", &json!([hash.unwrap(), 1])).unwrap();
    drop(first);

    let mut resumed = SyncingNode::spawn_in(&directory.path, PeerBehaviour::SilentOnHeaders);
    resumed.wait_for_height(LAST_STORED_HEIGHT);
    let coin = resumed
        .call("gettxout", &json!([block["tx"][0], 0]))
        .unwrap();

    assert_eq!(coin["bestblock"], block["hash"]);
    assert_eq!(coin["confirmations"], json!(1));
}

/// A node behind its peer would make a block beside the chain that everybody follows: it makes none, however long the
/// caller waits.
#[test]
fn breaking_a_node_behind_its_peer_makes_no_block_beside_it() {
    let mut node = SyncingNode::start("rpc-during-sync-generate");

    let one_block = json!([1, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]);
    let refusal = node.call("generatetoaddress", &one_block);

    assert!(
        matches!(
            refusal,
            Err(RpcError::Remote {
                code: RPC_IN_WARMUP,
                ..
            })
        ),
        "{refusal:?}"
    );
    let height = node.call("getblockcount", &json!([])).unwrap();
    assert_eq!(height, json!(LAST_STORED_HEIGHT));
}

/// The peers are served during the sync: the one peer the node syncs from.
#[test]
fn inverse_the_peers_are_listed_during_the_initial_sync() {
    let mut node = SyncingNode::start("rpc-during-sync-peers");
    let peers = node.call("getpeerinfo", &json!([])).unwrap();
    assert_eq!(peers.as_array().unwrap().len(), 1, "{peers}");
    assert_eq!(
        node.call("getconnectioncount", &json!([])).unwrap(),
        json!(1)
    );
}

/// REST answers during the sync too, with the hash the RPC gives at each stored height.
#[test]
fn derived_rest_and_rpc_agree_during_the_initial_sync() {
    if let (Ok(peer), Ok(directory)) = (
        std::env::var(CHILD_PEER_VARIABLE),
        std::env::var(CHILD_DIRECTORY_VARIABLE),
    ) {
        run_child_node(&peer, Path::new(&directory));
        return;
    }
    let mut node = SyncingNode::start("rpc-during-sync-rest");
    for height in [0, 1, 40, LAST_STORED_HEIGHT] {
        let rpc_hash = node.call("getblockhash", &json!([height])).unwrap();
        let rest_body = http_get(node.port, &format!("/rest/blockhashbyheight/{height}.hex"));
        assert_eq!(rest_body.trim_end(), rpc_hash.as_str().unwrap(), "{height}");
    }
}

/// A GET on the child's port, its body.
fn http_get(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    let body_start = reply.find("\r\n\r\n").unwrap() + 4;
    reply[body_start..].to_owned()
}

/// How many blocks go by between two writes of the state of the child in `directory`.
fn blocks_between_writes(directory: &Path) -> NonZeroUsize {
    let asked = std::fs::read_to_string(directory.join(CHILD_INTERVAL_FILE_NAME));
    let block_count = asked.map_or(CHECKPOINT_INTERVAL_BLOCKS, |text| text.parse().unwrap());
    NonZeroUsize::new(block_count).unwrap()
}

/// The child: a node syncing the test chain from `peer`, RPC and REST on a port the system gives
/// it, written to `CHILD_PORT_FILE_NAME` once bound.
fn run_child_node(peer: &str, directory: &Path) {
    let state_file = directory.join("utxo-set.bin");
    let options = InterfaceOptions {
        rpc_port: Some(ANY_FREE_PORT),
        serves_rest: true,
        ..InterfaceOptions::default()
    };
    let launched =
        launch_interfaces(&options, ChainName::Regtest, ChainWork::ZERO, &state_file).unwrap();
    let bound_port = launched.running.rpc_address.unwrap().port();
    write_port_file(directory, bound_port);
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer.parse().unwrap()]),
        target: SyncTarget::BestChain,
    };
    let persistence = Persistence {
        blocks_root: None,
        state_file,
        checkpoint_interval_blocks: blocks_between_writes(directory),
        checkpoint_heavy_bytes: 0,
    };
    let following = Following {
        follow: FollowOptions {
            until: FollowUntil::Elapsed(FOLLOW_DURATION),
            state_write_interval: FOLLOW_DURATION,
        },
        mempool: Some(launched.mempool),
        binds: Vec::new(),
        interfaces: Some(launched.interfaces),
    };
    let verifier = ScriptVerifier::new();
    // The stalled sync ends only when killed; an early end fails the parent's waits.
    sync_and_follow_with(
        &request,
        &persistence,
        &verifier,
        test_options(2),
        following,
    )
    .ok();
    launched.running.stop();
}

/// The genesis block is stored when the node starts.
#[test]
fn passing_the_genesis_block_is_served_before_any_header() {
    let mut node = SyncingNode::spawn("rpc-genesis-stored", PeerBehaviour::SilentOnHeaders);
    let genesis_hash = node.answer_after_warmup("getbestblockhash");

    let header = node.call("getblockheader", &json!([genesis_hash])).unwrap();
    let stats = node.call("getblockstats", &json!([0])).unwrap();

    assert_eq!(header["nTx"], json!(1));
    assert_eq!(stats["height"], json!(0));
    assert_eq!(stats["blockhash"], genesis_hash);
    assert_eq!(stats["txs"], json!(1));
}

/// Writes `port` to the child's port file, whole: written beside, then renamed, so that the parent
/// never reads half of it.
fn write_port_file(directory: &Path, port: u16) {
    let partial_path = directory.join(format!("{CHILD_PORT_FILE_NAME}.partial"));
    std::fs::write(&partial_path, port.to_string()).unwrap();
    std::fs::rename(&partial_path, directory.join(CHILD_PORT_FILE_NAME)).unwrap();
}
