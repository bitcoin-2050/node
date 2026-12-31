//! A node, and a peer driven by the test that calls it: what is sent, then a ping, is judged once the ping is answered.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{NODE_SERVICES, complete_handshake_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce};
use bitcoin2050_p2p::network::Network;
use serde_json::{Value, json};

use super::daemon::{Daemon, local_ports::unused_local_port};

/// How long a step waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
const PING: PingNonce = PingNonce(0x2050);

/// A node, and a peer that called it.
pub(crate) struct Pair {
    pub(crate) node: Daemon,
    pub(crate) link: PeerLink,
}

impl Pair {
    pub(crate) fn new(name: &str, options: &[&str]) -> Pair {
        let port = unused_local_port();
        let bind = format!("-bind=127.0.0.1:{port}");
        let mut all = vec!["-listen=1", bind.as_str()];
        all.extend(options);
        let node = Daemon::start_with(name, &all);
        Pair::with(node, port)
    }

    /// The peer calls `node`, which listens on `port`.
    pub(crate) fn with(node: Daemon, port: u16) -> Pair {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let choice = TransportChoice::V1Plaintext;
        let mut link = PeerLink::connect_with(address, Network::Regtest, WITHIN, choice).unwrap();
        complete_handshake_offering(&mut link, 0, WITHIN, NODE_SERVICES).unwrap();
        Pair { node, link }
    }

    pub(crate) fn send(&mut self, command: &str, payload: Vec<u8>) {
        let frame = MessageFrame {
            command: CommandName::from_text(command).unwrap(),
            payload,
        };
        self.link.send(&NetworkMessage::Unknown(frame)).unwrap();
    }

    /// The messages of the type `command` that come before the answer to a ping sent now.
    pub(crate) fn heard_before_the_answer(&mut self, command: &str) -> Vec<Vec<u8>> {
        self.link.send(&NetworkMessage::Ping(PING)).unwrap();
        let deadline = Instant::now() + WITHIN;
        let mut heard = Vec::new();
        loop {
            assert!(Instant::now() < deadline, "the node says nothing more");
            match self.link.receive_before(deadline).unwrap() {
                Some(PeerMessage::Decoded(NetworkMessage::Pong(PING))) => return heard,
                Some(PeerMessage::Decoded(NetworkMessage::Unknown(frame)))
                    if frame.command.as_text() == command =>
                {
                    heard.push(frame.payload);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn height(&mut self) -> Value {
        self.node.expect("getblockcount", &json!([]))
    }
}
