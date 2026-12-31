//! A node of the tests that tells who asks the addresses it was given.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use bitcoin2050::address::{AddressEncoding, AddressMessage, GossipedAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{REQUIRED_PEER_SERVICES, node_version_message_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, VersionMessage};

/// How long it waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a test watches for what must not happen.
const WATCH: Duration = Duration::from_millis(500);

/// A node on 127.0.0.1 that shakes hands with everyone, tells the addresses it was given to who
/// asks, and hands over each `version` it receives.
pub(crate) struct TellingNode {
    pub(crate) address: SocketAddr,
    versions: Receiver<VersionMessage>,
}

impl TellingNode {
    pub(crate) fn serving(chain: ChainName) -> TellingNode {
        TellingNode::telling(chain, &[])
    }

    pub(crate) fn telling(chain: ChainName, told: &[GossipedAddress]) -> TellingNode {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, versions) = mpsc::channel();
        let told = Arc::new(told.to_vec());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let peer_address = stream.peer_addr().unwrap();
                let choice = TransportChoice::V1Plaintext;
                let link = PeerLink::accept(stream, peer_address, chain.p2p_network(), choice);
                let (seen, told) = (seen.clone(), Arc::clone(&told));
                thread::spawn(move || answer_as_a_node(link.unwrap(), &seen, &told));
            }
        });
        TellingNode { address, versions }
    }

    /// The next `version` the node under test sent it.
    pub(crate) fn next_version(&self) -> VersionMessage {
        self.versions.recv_timeout(WITHIN).unwrap()
    }

    /// Whether nobody connected to it while the test watches.
    pub(crate) fn is_left_alone(&self) -> bool {
        self.versions.recv_timeout(WATCH).is_err()
    }
}

fn answer_as_a_node(
    mut link: PeerLink,
    seen: &mpsc::Sender<VersionMessage>,
    told: &[GossipedAddress],
) {
    let deadline = Instant::now() + WITHIN;
    while let Ok(Some(message)) = link.receive_before(deadline) {
        match message {
            PeerMessage::Decoded(NetworkMessage::Version(version)) => {
                let nobody = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
                let ours = node_version_message_offering(nobody, 0, REQUIRED_PEER_SERVICES);
                link.send(&NetworkMessage::Version(ours.unwrap())).ok();
                link.send(&NetworkMessage::SendAddrV2).ok();
                link.send(&NetworkMessage::Verack).ok();
                seen.send(version).ok();
            }
            PeerMessage::Decoded(NetworkMessage::Unknown(frame))
                if frame.command.as_text() == "getaddr" =>
            {
                let answer = AddressMessage::new(AddressEncoding::AddrV2, told.to_vec()).unwrap();
                let command = CommandName::from_text("addrv2").unwrap();
                let payload = answer.encode();
                link.send(&NetworkMessage::Unknown(MessageFrame { command, payload }))
                    .ok();
            }
            _ => {}
        }
    }
}
