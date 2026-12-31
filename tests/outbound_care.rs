//! The node's care of its own connections, end to end on regtest.

mod support;

use std::net::SocketAddr;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin2050::chain::ChainName;
use bitcoin2050::chain_work::ChainWork;
use bitcoin2050::follow::{
    FollowOptions, FollowReport, FollowUntil, Following, sync_and_follow_with,
};
use bitcoin2050::interface_options::InterfaceOptions;
use bitcoin2050::outbound_upkeep::OutboundTimings;
use bitcoin2050::services::launch::{RunningInterfaces, launch_interfaces};
use bitcoin2050::sync::{PeerSource, Persistence, SyncOptions, SyncRequest, SyncTarget};
use bitcoin2050_validation::ScriptVerifier;
use serde_json::{Value, json};
use support::rpc_client::{RpcClient, RpcCookie};
use support::{PeerBehaviour, RegtestChain, ServedPeer, TestDirectory, serve, test_options};

/// Far more than a loaded machine needs.
const PATIENCE: Duration = Duration::from_secs(120);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
const FOLLOW_UNTIL_STOPPED: Duration = Duration::from_secs(3_600);
/// The blocks of the node's chain, and of the chain of a peer left behind.
const CHAIN_BLOCKS: u32 = 6;
const OLD_CHAIN_BLOCKS: usize = 3;

/// What a peer behind has to catch up, then to answer, in these tests.
const SHORT_DELAYS: OutboundTimings = OutboundTimings {
    chain_sync: Duration::from_millis(400),
    headers_response: Duration::from_millis(400),
    ..OutboundTimings::EXPECTED
};

/// A node that follows its chain and serves its RPC.
struct FollowingNode {
    rpc: RpcClient,
    follower: JoinHandle<Result<FollowReport, String>>,
    running: RunningInterfaces,
    _synced_from: ServedPeer,
    _directory: TestDirectory,
}

impl FollowingNode {
    fn start(chain: &RegtestChain, name: &str) -> FollowingNode {
        let directory = TestDirectory::new(name);
        let state_file = directory.path.join("utxo-set.bin");
        let options = InterfaceOptions {
            rpc_port: Some(0),
            ..InterfaceOptions::default()
        };
        let launched =
            launch_interfaces(&options, ChainName::Regtest, ChainWork::ZERO, &state_file).unwrap();
        let rpc_address = launched.running.rpc_address.unwrap();
        let cookie = RpcCookie::read_from_file(&options.cookie_path(&state_file)).unwrap();
        let (peer_address, synced_from) = serve(chain, PeerBehaviour::Honest);
        let following = Following {
            follow: FollowOptions {
                until: FollowUntil::Elapsed(FOLLOW_UNTIL_STOPPED),
                state_write_interval: FOLLOW_UNTIL_STOPPED,
            },
            mempool: Some(launched.mempool),
            binds: Vec::new(),
            interfaces: Some(launched.interfaces),
        };
        let persistence = Persistence {
            blocks_root: None,
            state_file,
            checkpoint_interval_blocks: std::num::NonZeroUsize::new(40).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        let follower = thread::spawn(move || follow(peer_address, &persistence, following));
        let mut node = FollowingNode {
            rpc: RpcClient::new(rpc_address, cookie),
            follower,
            running: launched.running,
            _synced_from: synced_from,
            _directory: directory,
        };
        node.wait_until("the node follows its chain", |node| {
            let unmade_txid = "00".repeat(32);
            let is_following = node.try_call("gettxout", &json!([unmade_txid, 0])).is_ok();
            is_following && node.try_call("getblockcount", &json!([])) == Ok(json!(CHAIN_BLOCKS))
        });
        node
    }

    fn try_call(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        self.rpc
            .call(method, params, CALL_TIMEOUT)
            .map_err(|error| error.to_string())
    }

    fn wait_until(&mut self, what: &str, mut is_met: impl FnMut(&mut FollowingNode) -> bool) {
        let started = Instant::now();
        while !is_met(self) {
            assert!(started.elapsed() < PATIENCE, "never came: {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The connected peers of `connection_type`, by their number.
    fn peers_of(&mut self, connection_type: &str) -> Vec<u64> {
        let peers = self.try_call("getpeerinfo", &json!([])).unwrap();
        let mut numbers = Vec::new();
        for peer in peers.as_array().unwrap() {
            if peer["connection_type"] == connection_type {
                numbers.push(peer["id"].as_u64().unwrap());
            }
        }
        numbers
    }

    /// Opens a connection of `connection_type` to a peer that serves `chain`.
    fn connect_to(&mut self, chain: &RegtestChain, connection_type: &str) -> ServedPeer {
        let (address, peer) = serve(chain, PeerBehaviour::Honest);
        let params = json!([address.to_string(), connection_type, false]);
        let opened = self.try_call("addconnection", &params).unwrap();
        assert_eq!(opened["connection_type"], connection_type);
        peer
    }

    fn stop(mut self) {
        self.try_call("stop", &json!([])).unwrap();
        self.follower.join().unwrap().unwrap();
        self.running.stop();
    }
}

fn follow(
    peer_address: SocketAddr,
    persistence: &Persistence,
    following: Following,
) -> Result<FollowReport, String> {
    let request = SyncRequest {
        chain: ChainName::Regtest,
        peers: PeerSource::Operator(vec![peer_address.into()]),
        target: SyncTarget::BestChain,
    };
    let options = SyncOptions {
        outbound_timings: SHORT_DELAYS,
        ..test_options(2)
    };
    let verifier = ScriptVerifier::new();
    sync_and_follow_with(&request, persistence, &verifier, options, following)
        .map_err(|error| error.to_string())
}

fn chain_of(block_count: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(block_count);
    chain
}

/// A peer whose chain stops below the node's is asked once more, then left.
#[test]
fn breaking_a_peer_that_stays_on_an_old_chain_is_left() {
    let chain = chain_of(CHAIN_BLOCKS);
    let mut node = FollowingNode::start(&chain, "outbound-old-chain");
    let old_chain = chain.first_blocks(OLD_CHAIN_BLOCKS);

    let _left_behind = node.connect_to(&old_chain, "block-relay-only");

    node.wait_until("the peer connected", |node| {
        node.peers_of("block-relay-only").len() == 1
    });
    node.wait_until("the peer was left", |node| {
        node.peers_of("block-relay-only").is_empty()
    });
    assert_eq!(node.peers_of("manual").len(), 1);
    node.stop();
}

/// A peer on the node's chain stays, whatever the delays, while the one behind leaves.
#[test]
fn neutral_a_peer_on_the_nodes_chain_stays() {
    let chain = chain_of(CHAIN_BLOCKS);
    let mut node = FollowingNode::start(&chain, "outbound-same-chain");
    let _up_to_date = node.connect_to(&chain, "block-relay-only");
    node.wait_until("the peer connected", |node| {
        node.peers_of("block-relay-only").len() == 1
    });
    let up_to_date = node.peers_of("block-relay-only");
    let old_chain = chain.first_blocks(OLD_CHAIN_BLOCKS);
    let _left_behind = node.connect_to(&old_chain, "block-relay-only");
    node.wait_until("the second peer connected", |node| {
        node.peers_of("block-relay-only").len() == 2
    });

    node.wait_until("the second peer was left", |node| {
        node.peers_of("block-relay-only").len() == 1
    });

    assert_eq!(node.peers_of("block-relay-only"), up_to_date);
    node.stop();
}

/// Two block-relay-only places: a third connection of the kind is refused with the error, and a
/// kind the node does not open is named.
#[test]
fn derived_a_kind_whose_places_are_taken_takes_no_other() {
    let chain = chain_of(CHAIN_BLOCKS);
    let mut node = FollowingNode::start(&chain, "outbound-capacity");
    let _first = node.connect_to(&chain, "block-relay-only");
    let _second = node.connect_to(&chain, "block-relay-only");

    let third = node.try_call(
        "addconnection",
        &json!(["127.0.0.1:1", "block-relay-only", false]),
    );
    let unknown = node.try_call("addconnection", &json!(["127.0.0.1:1", "inbound", false]));

    let refusal = third.unwrap_err();
    assert!(
        refusal.contains("Error: Already at capacity for specified connection type."),
        "{refusal}"
    );
    let unknown = unknown.unwrap_err();
    assert!(
        unknown.contains("connection type inbound is not opened by this node"),
        "{unknown}"
    );
    node.stop();
}
