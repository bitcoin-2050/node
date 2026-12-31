//! The archive's `feature` (BIP434) in the handshake: sent between `version` and `verack` to our
//! own nodes only, read from a peer that sends it, and refused; over loopback connections in v1.

use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::archive::negotiated::feature_message_of;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    NODE_SERVICES, PeerHandshake, VersionRecipient, complete_inbound_handshake_announcing,
    complete_outbound_handshake_announcing, node_version_message_to,
};
use bitcoin2050::negotiation::{FeaturePayloadError, FeatureRefusal};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, ServiceFlags, UserAgent};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_partial_archives::ArchiveAnnouncement;

/// How long a test handshake may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The user agent, as another node peer sends it.
const OTHER_USER_AGENT: &[u8] = b"/Satoshi:32.1.0/";

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn classes_three_and_seventeen() -> ArchiveAnnouncement {
    ArchiveAnnouncement {
        unit_blocks: 2016,
        class_count: 40,
        served_classes: BTreeSet::from([3, 17]),
    }
}

fn offer() -> HandshakeOffer {
    HandshakeOffer {
        services: NODE_SERVICES,
        transaction_relay: TransactionRelayMode::Disabled,
        user_agent: OwnUserAgent::default(),
    }
}

/// Our node's side of a test connection: the handshake's outcome, and its link, open.
struct NodeSide {
    outcome: Result<PeerHandshake, HandshakeError>,
    _link: PeerLink,
}

/// A client's side of a test connection: the `feature` frames it received before the node's
/// `verack`, and its link, open.
struct ClientSide {
    features: Vec<MessageFrame>,
    _link: PeerLink,
}

/// Our node's inbound side, announcing `announcement`.
fn spawn_announcing_node(announcement: ArchiveAnnouncement) -> (SocketAddr, JoinHandle<NodeSide>) {
    let listener = TcpListener::bind(loopback()).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, peer_address) = listener.accept().unwrap();
        let mut link = PeerLink::accept(
            stream,
            peer_address,
            Network::Regtest,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        let local_nonces = LocalNonces::new();
        let settings = HandshakeSettings {
            start_height: 0,
            timeout: HANDSHAKE_TIMEOUT,
            offer: offer(),
            address_relay: AddressRelayRole::Participates,
            local_nonces: &local_nonces,
            peer_services: ServiceFlags::NONE,
        };
        let feature = feature_message_of(&announcement).unwrap();
        let outcome = complete_inbound_handshake_announcing(&mut link, &settings, Some(&feature));
        NodeSide {
            outcome,
            _link: link,
        }
    });
    (address, handle)
}

/// A client's `version` with `user_agent`.
fn client_version(address: SocketAddr, user_agent: &[u8]) -> NetworkMessage {
    let recipient = VersionRecipient {
        address,
        known_services: ServiceFlags::NONE,
    };
    let mut version = node_version_message_to(recipient, 0, offer()).unwrap();
    version.user_agent = UserAgent::new(user_agent.to_vec()).unwrap();
    NetworkMessage::Version(version)
}

/// A client of `user_agent` handshaking with the node at `address`, sending `feature` before its
/// `verack`, reading until the node's `verack`.
fn handshake_as_client(
    address: SocketAddr,
    user_agent: &[u8],
    feature: Option<&NetworkMessage>,
) -> ClientSide {
    let mut link = PeerLink::connect_with(
        address,
        Network::Regtest,
        HANDSHAKE_TIMEOUT,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    link.send(&client_version(address, user_agent)).unwrap();
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut features = Vec::new();
    loop {
        let Ok(Some(message)) = link.receive_before(deadline) else {
            return ClientSide {
                features,
                _link: link,
            };
        };
        match message {
            PeerMessage::Decoded(NetworkMessage::Version(_)) => {
                link.send(&NetworkMessage::WtxidRelay).unwrap();
                link.send(&NetworkMessage::SendAddrV2).unwrap();
                if let Some(ours) = feature {
                    link.send(ours).unwrap();
                }
                link.send(&NetworkMessage::Verack).unwrap();
            }
            PeerMessage::Decoded(NetworkMessage::Verack) => {
                return ClientSide {
                    features,
                    _link: link,
                };
            }
            PeerMessage::Decoded(NetworkMessage::Unknown(frame))
                if frame.command.as_text() == "feature" =>
            {
                features.push(frame);
            }
            _ => {}
        }
    }
}

/// Our node sends its archive's feature to one of our nodes, and reads the one it sends.
#[test]
fn passing_our_nodes_exchange_the_archive_feature() {
    let (address, node) = spawn_announcing_node(classes_three_and_seventeen());
    let client_announcement = ArchiveAnnouncement {
        unit_blocks: 2016,
        class_count: 40,
        served_classes: BTreeSet::from([9]),
    };
    let client_feature = feature_message_of(&client_announcement).unwrap();

    let client = handshake_as_client(address, b"/Bitcoin2050:1.0.0/", Some(&client_feature));
    let handshake = node.join().unwrap().outcome.unwrap();

    assert_eq!(client.features.len(), 1);
    let expected = feature_message_of(&classes_three_and_seventeen()).unwrap();
    let NetworkMessage::Unknown(expected_frame) = expected else {
        panic!("not a frame");
    };
    assert_eq!(client.features[0], expected_frame);
    assert_eq!(handshake.peer_archive, Some(client_announcement));
}

/// A malformed `feature` (an identifier of three bytes) ends the handshake with the refusal,
/// exactly.
#[test]
fn breaking_a_malformed_feature_is_refused() {
    let (address, node) = spawn_announcing_node(classes_three_and_seventeen());
    let malformed = NetworkMessage::Unknown(MessageFrame {
        command: CommandName::from_text("feature").unwrap(),
        payload: vec![3, b'a', b'b', b'c', 0],
    });

    let client = handshake_as_client(address, b"/Bitcoin2050:1.0.0/", Some(&malformed));
    let refused = node.join().unwrap().outcome.unwrap_err();
    drop(client);

    assert_eq!(
        refused,
        HandshakeError::FeatureRefused(FeatureRefusal::InvalidPayload(
            FeaturePayloadError::IdentifierTooShort { length_bytes: 3 }
        ))
    );
}

/// A peer of another kind gets no feature, and the handshake completes.
#[test]
fn neutral_another_peer_receives_no_feature() {
    let (address, node) = spawn_announcing_node(classes_three_and_seventeen());

    let client = handshake_as_client(address, OTHER_USER_AGENT, None);
    let handshake = node.join().unwrap().outcome.unwrap();

    assert_eq!(client.features, Vec::new());
    assert_eq!(handshake.peer_archive, None);
}

/// The other side: our node's outbound handshake reads the feature a peer of ours sends.
#[test]
fn inverse_an_outbound_handshake_reads_the_peers_feature() {
    let listener = TcpListener::bind(loopback()).unwrap();
    let address = listener.local_addr().unwrap();
    let peer_announcement = classes_three_and_seventeen();
    let peer_feature = feature_message_of(&peer_announcement).unwrap();
    let peer = thread::spawn(move || {
        let (stream, peer_address) = listener.accept().unwrap();
        let mut link = PeerLink::accept(
            stream,
            peer_address,
            Network::Regtest,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        serve_handshake_announcing(&mut link, peer_address, &peer_feature);
        link
    });
    let mut link = PeerLink::connect_with(
        address,
        Network::Regtest,
        HANDSHAKE_TIMEOUT,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let local_nonces = LocalNonces::new();
    let settings = HandshakeSettings {
        start_height: 0,
        timeout: HANDSHAKE_TIMEOUT,
        offer: offer(),
        address_relay: AddressRelayRole::Abstains,
        local_nonces: &local_nonces,
        peer_services: ServiceFlags::NONE,
    };

    let handshake = complete_outbound_handshake_announcing(&mut link, &settings, None).unwrap();
    // The peer's link closes only now, our side done writing (module documentation).
    let peer_link = peer.join().unwrap();
    drop(peer_link);

    assert_eq!(handshake.peer_archive, Some(peer_announcement));
}

/// A peer of ours answering an outbound handshake: its `version` with full services, then its
/// feature and `verack` once ours came; the caller keeps the link open.
fn serve_handshake_announcing(link: &mut PeerLink, address: SocketAddr, feature: &NetworkMessage) {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        let Ok(Some(message)) = link.receive_before(deadline) else {
            return;
        };
        if let PeerMessage::Decoded(NetworkMessage::Version(_)) = message {
            link.send(&client_version(address, b"/Bitcoin2050:1.0.0/"))
                .unwrap();
            link.send(feature).unwrap();
            link.send(&NetworkMessage::Verack).unwrap();
            return;
        }
    }
}

/// What a peer announces is what it encoded: the announcement crosses the wire whole, none to a
/// node of ours that keeps no archive.
#[test]
fn derived_the_announcement_crosses_the_wire_whole() {
    let every_tenth: BTreeSet<u16> = (0..4_040).step_by(10).collect();
    let large = ArchiveAnnouncement {
        unit_blocks: 2016,
        class_count: 4_040,
        served_classes: every_tenth,
    };
    let (address, node) = spawn_announcing_node(classes_three_and_seventeen());

    let client = handshake_as_client(
        address,
        b"/Bitcoin2050:1.0.0/",
        feature_message_of(&large).as_ref(),
    );
    let handshake = node.join().unwrap().outcome.unwrap();
    drop(client);

    assert_eq!(handshake.peer_archive, Some(large));
}
