//! What the node asks of a peer that names a block it does not know: over the wire, on the node itself.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/rpc_client.rs"]
mod rpc_client;

use std::net::{Ipv4Addr, SocketAddr};
use std::thread;
use std::time::Duration;

use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{NODE_SERVICES, complete_handshake_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050_p2p::message::{
    InventoryEntry, InventoryKind, InventoryList, NetworkMessage, PingNonce, ServiceFlags,
};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::{BlockHash, Hash256};
use daemon::{Daemon, local_ports::unused_local_port};

const WITHIN: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(20);
const PING: PingNonce = PingNonce(0x2050);
const ANNOUNCEMENTS: u8 = 4;
const REQUEST_FOR_HEADERS: &str = "getheaders";
/// The header of a message, then the version, the count and the only hash of a node without a block, and the hash to
/// stop at.
const REQUEST_BYTES: u64 = 24 + 4 + 1 + 32 + 32;

fn unknown_block(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

/// A node without a block, that others call.
struct Listener {
    _node: Daemon,
    address: SocketAddr,
}

impl Listener {
    fn new(name: &str) -> Listener {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        Listener {
            _node: Daemon::start_with(name, &["-listen=1", &bind]),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        }
    }

    fn called_by_a_peer_with(&self, services: ServiceFlags) -> Caller {
        let choice = TransportChoice::V1Plaintext;
        let mut link =
            PeerLink::connect_with(self.address, Network::Regtest, WITHIN, choice).unwrap();
        complete_handshake_offering(&mut link, 0, WITHIN, services).unwrap();
        Caller { link }
    }

    /// A peer that serves blocks, once the node has asked it for its headers a first time.
    fn called_by_a_peer_that_serves(&self) -> Caller {
        let mut caller = self.called_by_a_peer_with(NODE_SERVICES);
        caller.wait_for_requests(1);
        caller
    }
}

/// A peer that calls the node, and has no header to give: its link says so by itself to each request.
struct Caller {
    link: PeerLink,
}

impl Caller {
    fn announce(&mut self, block_hash: BlockHash) {
        let entry = InventoryEntry {
            kind: InventoryKind::BLOCK,
            hash: *block_hash.as_hash(),
        };
        let inventory = InventoryList::new(vec![entry]).unwrap();
        self.link
            .send(&NetworkMessage::Inventory(inventory))
            .unwrap();
    }

    /// How many requests for headers have come, all those that the node sent up to now included.
    fn requests_for_headers(&mut self) -> u64 {
        self.link.send(&NetworkMessage::Ping(PING)).unwrap();
        let deadline = Instant::now() + WITHIN;
        loop {
            assert!(Instant::now() < deadline, "the node says nothing more");
            let heard = self.link.receive_before(deadline).unwrap();
            if let Some(PeerMessage::Decoded(NetworkMessage::Pong(PING))) = heard {
                break;
            }
        }
        let traffic = self.link.traffic().counts();
        let received = traffic.by_message_type.received.get(REQUEST_FOR_HEADERS);
        received.copied().unwrap_or(0) / REQUEST_BYTES
    }

    /// Waits until the node has read all that this peer said: each peer has a reader of its own, and what one peer says
    /// may be handed over after what another says later.
    fn wait_until_read(&mut self) {
        self.requests_for_headers();
    }

    fn wait_for_requests(&mut self, count: u64) {
        let started = Instant::now();
        while self.requests_for_headers() < count {
            assert!(started.elapsed() < WITHIN, "no request for headers came");
            thread::sleep(POLL);
        }
    }
}

/// Once the node has asked `serving` for its headers, it is done with all that its readers had handed over before.
fn wait_until_heard(serving: &mut Caller, marker: BlockHash) {
    let count = serving.requests_for_headers();
    serving.announce(marker);
    serving.wait_for_requests(count + 1);
}

/// A name for each turn, other than those of the announcements.
fn marker_of(turn: u8) -> BlockHash {
    unknown_block(0x80 | turn)
}

#[test]
fn passing_a_peer_that_serves_no_block_is_asked_once_for_all_it_names() {
    let listener = Listener::new("announced-quiet");
    let mut serving = listener.called_by_a_peer_that_serves();
    let mut quiet = listener.called_by_a_peer_with(ServiceFlags::NONE);
    for turn in 0..ANNOUNCEMENTS {
        quiet.announce(unknown_block(turn));
        quiet.wait_until_read();
        wait_until_heard(&mut serving, marker_of(turn));
        assert_eq!(quiet.requests_for_headers(), 1);
    }
}

#[test]
fn neutral_a_peer_that_serves_blocks_is_asked_each_time() {
    let listener = Listener::new("announced-serving");
    let mut serving = listener.called_by_a_peer_that_serves();
    let at_first = serving.requests_for_headers();
    for turn in 0..ANNOUNCEMENTS {
        wait_until_heard(&mut serving, unknown_block(turn));
    }
    let asked_count = serving.requests_for_headers() - at_first;
    assert_eq!(asked_count, u64::from(ANNOUNCEMENTS));
}

#[test]
fn derived_one_peer_alone_is_asked_for_a_block_that_a_crowd_names() {
    let listener = Listener::new("announced-crowd");
    let mut serving = listener.called_by_a_peer_that_serves();
    let mut crowd: Vec<Caller> = (0..ANNOUNCEMENTS)
        .map(|_| listener.called_by_a_peer_with(ServiceFlags::NONE))
        .collect();
    for quiet in &mut crowd {
        quiet.announce(unknown_block(1));
        quiet.wait_until_read();
    }
    wait_until_heard(&mut serving, marker_of(1));
    let asked_count: u64 = crowd.iter_mut().map(Caller::requests_for_headers).sum();
    assert_eq!(asked_count, 1);
}
