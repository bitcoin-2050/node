//! A node that syncs from peers the test drives, then follows the tip until it is stopped.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::follow::{
    FollowOptions, FollowReport, FollowUntil, Following, StopRequest, sync_and_follow_with,
};
use bitcoin2050::storage::NodeStorage;
use bitcoin2050::sync::{PeerSource, Persistence, STORAGE_DIRECTORY_NAME, SyncRequest, SyncTarget};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::MessageFrame;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::ScriptVerifier;

use super::local_ports::unused_local_port;
use super::scripted_peer::{Meeting, ScriptedPeer};
use super::{RegtestChain, TestDirectory, test_options};

/// The longest a node of the tests runs, were its test to fail before stopping it.
const RUNNING_LIMIT: Duration = Duration::from_secs(240);

/// How long a peer that calls waits to be known: far more than a loaded machine needs.
const KNOWN_WITHIN: Duration = Duration::from_secs(60);

/// A node that syncs from the peers at `addresses`, then follows the tip until `stop`.
pub(crate) struct RunningNode {
    stop: StopRequest,
    handle: JoinHandle<FollowReport>,
    directory: TestDirectory,
}

impl RunningNode {
    pub(crate) fn start(name: &str, addresses: Vec<SocketAddr>) -> RunningNode {
        RunningNode::start_listening(name, addresses, Vec::new())
    }

    /// The same, listening on `binds`.
    fn start_listening(
        name: &str,
        addresses: Vec<SocketAddr>,
        binds: Vec<SocketAddr>,
    ) -> RunningNode {
        let directory = TestDirectory::new(name);
        let persistence = Persistence {
            blocks_root: None,
            state_file: directory.path.join("utxo-set.bin"),
            checkpoint_interval_blocks: NonZeroUsize::new(1_000).unwrap(),
            checkpoint_heavy_bytes: 0,
        };
        let stop = StopRequest::new();
        let follow = FollowOptions {
            until: FollowUntil::StopRequested {
                stop: stop.clone(),
                within: RUNNING_LIMIT,
            },
            state_write_interval: Duration::from_secs(3_600),
        };
        let following = Following {
            follow,
            mempool: None,
            binds,
            interfaces: None,
        };
        let handle = thread::spawn(move || {
            let request = SyncRequest {
                chain: bitcoin2050::chain::ChainName::Regtest,
                peers: PeerSource::Operator(addresses.into_iter().map(Into::into).collect()),
                target: SyncTarget::BestChain,
            };
            let verifier = ScriptVerifier::new();
            let options = test_options(2);
            sync_and_follow_with(&request, &persistence, &verifier, options, following).unwrap()
        });
        RunningNode {
            stop,
            handle,
            directory,
        }
    }

    pub(crate) fn stopped(self) -> FollowReport {
        self.stop.request();
        self.handle.join().unwrap()
    }

    /// Its report, and the bytes of `block_hash` in the files it leaves.
    pub(crate) fn stopped_reading(self, block_hash: &BlockHash) -> (FollowReport, Vec<u8>) {
        self.stop.request();
        let report = self.handle.join().unwrap();
        let blocks_directory = self.directory.path.join(STORAGE_DIRECTORY_NAME);
        let storage = NodeStorage::open(&blocks_directory, NetworkMagic::REGTEST).unwrap();
        (report, storage.read_block(block_hash).unwrap())
    }
}

/// A listener for a peer the node is told to connect to.
pub(crate) fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// A node at the tip of `chain`, whose one peer, named by its operator, serves that chain.
pub(crate) fn node_following(name: &str, chain: &RegtestChain) -> (RunningNode, ScriptedPeer) {
    let (listener, address) = listener();
    let node = RunningNode::start(name, vec![address]);
    let mut peer = ScriptedPeer::accept(&listener, chain);
    peer.serve_until_followed();
    (node, peer)
}

/// A node at the tip of `chain`, the peer named by its operator that gave the chain, and one that called the node: a peer like any
/// other, which nothing keeps after a fault.
pub(crate) fn node_following_and_a_caller(
    name: &str,
    chain: &RegtestChain,
) -> (RunningNode, ScriptedPeer, ScriptedPeer) {
    let (listener, address) = listener();
    let place = SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()));
    let node = RunningNode::start_listening(name, vec![address], vec![place]);
    let mut named = ScriptedPeer::accept(&listener, chain);
    named.serve_until_followed();
    let mut caller = ScriptedPeer::call(place, chain);
    assert!(caller.serve_until(KNOWN_WITHIN, |peer| !peer.asked_headers_from.is_empty()));
    (node, named, caller)
}

/// Two peers named by the operator, at the tip of `chain`, the node following it.
pub(crate) fn node_following_two_peers(
    name: &str,
    chain: &RegtestChain,
) -> (RunningNode, ScriptedPeer, ScriptedPeer) {
    let (first_listener, first_address) = listener();
    let (second_listener, second_address) = listener();
    let node = RunningNode::start(name, vec![first_address, second_address]);
    let meeting = Meeting::default();
    let first = thread::spawn({
        let (chain, meeting) = (chain.clone(), meeting.clone());
        move || {
            let mut first = ScriptedPeer::accept_beside(&first_listener, &chain, &meeting);
            first.serve_until_followed();
            first
        }
    });
    let mut second = ScriptedPeer::accept_beside(&second_listener, chain, &meeting);
    second.serve_until_followed();
    (node, first.join().unwrap(), second)
}

pub(crate) fn empty_chain(block_count: u32) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(block_count);
    chain
}

/// The `block` message of the last block of `chain`, which nobody asked for.
pub(crate) fn last_block_of(chain: &RegtestChain) -> MessageFrame {
    MessageFrame {
        command: CommandName::from_text("block").unwrap(),
        payload: chain.block_bytes().pop().unwrap(),
    }
}
