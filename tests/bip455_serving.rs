//! The serving side of BIP-455: the feature (BIP-434) negotiated between our nodes in the
//! handshake, and one of our nodes answering `getbspent` with the spent coins of its blocks, over
//! loopback connections in v1.

mod support;

use std::net::{SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    NODE_SERVICES, OurFeatures, PRUNED_NODE_SERVICES, PeerHandshake, VersionRecipient,
    complete_inbound_handshake_with_features, complete_outbound_handshake_with_features,
    complete_spent_coins_client_handshake, node_version_message_to,
};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::swiftsync::feature::{SpentCoinsAccess, spent_coins_feature_message};
use bitcoin2050::swiftsync::peer_source::{PeerSpentCoins, SpentCoinsSource};
use bitcoin2050::tx_relay::TransactionRelayMode;
use bitcoin2050::user_agent::OwnUserAgent;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, PingNonce, ServiceFlags, UserAgent};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{Cutoff, GetSpentCoins, SpentCoinsMessage};
use support::{OurServingNode, RegtestChain, our_block_hash, spent_coins_of_block};

/// How long a test handshake or answer may take: a bound against hanging only.
const PATIENCE: Duration = Duration::from_secs(30);
/// The user agent, as another node peer sends it.
const OTHER_USER_AGENT: &[u8] = b"/Satoshi:32.1.0/";
/// The nonce of the `ping` a test client sends after its requests: the `pong` comes after every
/// answer to them.
const AFTER_REQUESTS_NONCE: u64 = 0x0455_0455;

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn offer() -> HandshakeOffer {
    HandshakeOffer {
        services: NODE_SERVICES,
        transaction_relay: TransactionRelayMode::Disabled,
        user_agent: OwnUserAgent::default(),
    }
}

fn settings(local_nonces: &LocalNonces) -> HandshakeSettings<'_> {
    settings_offering(local_nonces, NODE_SERVICES)
}

fn settings_offering(local_nonces: &LocalNonces, services: ServiceFlags) -> HandshakeSettings<'_> {
    HandshakeSettings {
        start_height: 0,
        timeout: PATIENCE,
        offer: HandshakeOffer {
            services,
            transaction_relay: TransactionRelayMode::Disabled,
            user_agent: OwnUserAgent::default(),
        },
        address_relay: AddressRelayRole::Abstains,
        local_nonces,
        peer_services: ServiceFlags::NONE,
    }
}

/// Our node's inbound side, announcing BIP-455's feature: the handshake's outcome.
fn spawn_announcing_node() -> (
    SocketAddr,
    JoinHandle<Result<PeerHandshake, HandshakeError>>,
) {
    spawn_announcing_node_offering(NODE_SERVICES)
}

/// [`spawn_announcing_node`], offering `services` in its `version`.
fn spawn_announcing_node_offering(
    services: ServiceFlags,
) -> (
    SocketAddr,
    JoinHandle<Result<PeerHandshake, HandshakeError>>,
) {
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
        let feature = spent_coins_feature_message().unwrap();
        let features = OurFeatures {
            archive: None,
            spent_coins: Some(&feature),
        };
        let node_settings = settings_offering(&local_nonces, services);
        let outcome = complete_inbound_handshake_with_features(&mut link, &node_settings, features);
        // Kept open until the client read what it wanted.
        thread::sleep(Duration::from_millis(200));
        outcome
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

/// A client of `user_agent` handshaking by hand with the node at `address`, sending `feature`
/// before its `verack` if given.
fn handshake_by_hand(
    address: SocketAddr,
    user_agent: &[u8],
    feature: Option<&NetworkMessage>,
) -> (PeerLink, Vec<MessageFrame>) {
    let mut link = PeerLink::connect_with(
        address,
        Network::Regtest,
        PATIENCE,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    link.send(&client_version(address, user_agent)).unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut features = Vec::new();
    loop {
        let message = link.receive_before(deadline).unwrap().unwrap();
        match message {
            PeerMessage::Decoded(NetworkMessage::Version(_)) => {
                link.send(&NetworkMessage::WtxidRelay).unwrap();
                link.send(&NetworkMessage::SendAddrV2).unwrap();
                if let Some(ours) = feature {
                    link.send(ours).unwrap();
                }
                link.send(&NetworkMessage::Verack).unwrap();
            }
            PeerMessage::Decoded(NetworkMessage::Verack) => return (link, features),
            PeerMessage::Decoded(NetworkMessage::Unknown(frame))
                if frame.command.as_text() == "feature" =>
            {
                features.push(frame);
            }
            _ => {}
        }
    }
}

fn getbspent_of(block_hash: BlockHash) -> NetworkMessage {
    let request = GetSpentCoins {
        block_hash,
        cutoff: Cutoff::AllCoins,
    };
    NetworkMessage::Unknown(MessageFrame {
        command: CommandName::from_text("getbspent").unwrap(),
        payload: request.encode(),
    })
}

/// Sends `requests`, then a `ping`: the `bspent` payloads received before its `pong`.
fn answers_before_pong(link: &mut PeerLink, requests: &[NetworkMessage]) -> Vec<Vec<u8>> {
    for request in requests {
        link.send(request).unwrap();
    }
    link.send(&NetworkMessage::Ping(PingNonce(AFTER_REQUESTS_NONCE)))
        .unwrap();
    let deadline = Instant::now() + PATIENCE;
    let mut answers = Vec::new();
    loop {
        let message = link.receive_before(deadline).unwrap().unwrap();
        match message {
            PeerMessage::Decoded(NetworkMessage::Pong(nonce))
                if nonce == PingNonce(AFTER_REQUESTS_NONCE) =>
            {
                return answers;
            }
            PeerMessage::Decoded(NetworkMessage::Unknown(frame))
                if frame.command.as_text() == "bspent" =>
            {
                answers.push(frame.payload);
            }
            _ => {}
        }
    }
}

/// The hash of the block at `height` of `chain`, in the node's type.
fn block_hash_at(chain: &RegtestChain, height: u32) -> BlockHash {
    let index = usize::try_from(height).unwrap();
    our_block_hash(chain.blocks.get(index).unwrap().block_hash())
}

/// What an honest server answers for the block at `height` of `chain`, every coin asked.
fn expected_answer(chain: &RegtestChain, height: u32) -> SpentCoinsMessage {
    let blocks = chain.block_bytes();
    let undo = spent_coins_of_block(&blocks, usize::try_from(height).unwrap());
    SpentCoinsMessage::of_block_undo(block_hash_at(chain, height), &undo, Cutoff::AllCoins)
}

/// Two of our nodes negotiate BIP-455: each sends the feature to the other, and each handshake
/// records the other's.
#[test]
fn passing_our_nodes_negotiate_bip455_in_the_handshake() {
    let (address, node) = spawn_announcing_node();
    let mut link = PeerLink::connect_with(
        address,
        Network::Regtest,
        PATIENCE,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let local_nonces = LocalNonces::new();
    let feature = spent_coins_feature_message().unwrap();
    let features = OurFeatures {
        archive: None,
        spent_coins: Some(&feature),
    };

    let client_side =
        complete_outbound_handshake_with_features(&mut link, &settings(&local_nonces), features)
            .unwrap();
    let node_side = node.join().unwrap().unwrap();

    assert_eq!(client_side.peer_spent_coins, SpentCoinsAccess::Negotiated);
    assert_eq!(node_side.peer_spent_coins, SpentCoinsAccess::Negotiated);
}

/// A peer of another kind is sent no feature, and negotiates nothing.
#[test]
fn breaking_another_peer_is_sent_no_feature_and_negotiates_nothing() {
    let (address, node) = spawn_announcing_node();

    let (_link, features) = handshake_by_hand(address, OTHER_USER_AGENT, None);
    let node_side = node.join().unwrap().unwrap();

    assert_eq!(features, Vec::<MessageFrame>::new());
    assert_eq!(node_side.peer_spent_coins, SpentCoinsAccess::NotNegotiated);
}

/// Our node serves every block of its chain: each answer is what another library replays from the
/// chain, asked through the node's own `SwiftSync` client, which negotiates the feature.
#[test]
fn passing_our_node_serves_the_spent_coins_another_library_replays() {
    let chain = RegtestChain::with_spends();
    let server = OurServingNode::start(&chain, "bip455-every-block");
    let base = chain.tip();
    let mut client = PeerSpentCoins::new(ChainName::Regtest, base, 0, &[server.address]).unwrap();

    for height in 1..=chain.tip_height() {
        let block_hash = block_hash_at(&chain, height);

        let answer = client
            .spent_coins(height, &block_hash, Cutoff::AllCoins)
            .unwrap();

        assert_eq!(answer, expected_answer(&chain, height), "height {height}");
    }
    server.stop();
}

/// A peer that did not negotiate the feature gets no `bspent`: its `getbspent` is an unknown
/// message; the node keeps answering it (`pong`).
#[test]
fn neutral_a_peer_without_the_feature_gets_no_spent_coins() {
    let chain = RegtestChain::with_spends();
    let server = OurServingNode::start(&chain, "bip455-not-negotiated");
    let (mut link, features) = handshake_by_hand(server.address, OTHER_USER_AGENT, None);
    let tip_hash = block_hash_at(&chain, chain.tip_height());

    let answers = answers_before_pong(&mut link, &[getbspent_of(tip_hash)]);

    assert_eq!(features, Vec::<MessageFrame>::new());
    assert_eq!(answers, Vec::<Vec<u8>>::new());
    server.stop();
}

/// Requests sent all at once are answered one by one, in their order, within the send buffer; each
/// answer reads back byte for byte under the `swiftsync` crate's strict decoder.
#[test]
fn derived_requests_in_flight_are_answered_in_order_byte_for_byte() {
    let chain = RegtestChain::with_spends();
    let server = OurServingNode::start(&chain, "bip455-in-flight");
    let feature = spent_coins_feature_message().unwrap();
    let our_user_agent = bitcoin2050::handshake::NODE_USER_AGENT;
    let (mut link, features) = handshake_by_hand(server.address, our_user_agent, Some(&feature));
    let heights: Vec<u32> = (1..=chain.tip_height()).rev().collect();
    let mut requests = Vec::new();
    for height in &heights {
        requests.push(getbspent_of(block_hash_at(&chain, *height)));
    }

    let answers = answers_before_pong(&mut link, &requests);

    assert_eq!(features.len(), 1, "the node announced the feature");
    assert_eq!(answers.len(), heights.len());
    for (payload, height) in answers.iter().zip(&heights) {
        let decoded = SpentCoinsMessage::decode(payload).unwrap();
        assert_eq!(decoded, expected_answer(&chain, *height), "height {height}");
        assert_eq!(&decoded.encode().unwrap(), payload, "height {height}");
    }
    server.stop();
}

/// The archive's announcement alone, through the archive's own entry, sends no BIP-455 feature: the
/// two features are apart.
#[test]
fn inverse_the_archive_entry_announces_no_spent_coins() {
    let listener = TcpListener::bind(loopback()).unwrap();
    let address = listener.local_addr().unwrap();
    let node = thread::spawn(move || {
        let (stream, peer_address) = listener.accept().unwrap();
        let mut link = PeerLink::accept(
            stream,
            peer_address,
            Network::Regtest,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        let local_nonces = LocalNonces::new();
        let outcome = bitcoin2050::handshake::complete_inbound_handshake_announcing(
            &mut link,
            &settings(&local_nonces),
            None,
        );
        thread::sleep(Duration::from_millis(200));
        outcome
    });
    let feature = spent_coins_feature_message().unwrap();

    let (_link, features) = handshake_by_hand(
        address,
        bitcoin2050::handshake::NODE_USER_AGENT,
        Some(&feature),
    );
    let node_side = node.join().unwrap().unwrap();

    assert_eq!(features, Vec::<MessageFrame>::new());
    assert_eq!(node_side.peer_spent_coins, SpentCoinsAccess::Negotiated);
}

/// `SwiftSync`'s client never asks a server for a block.
#[test]
fn passing_the_client_takes_a_pruned_server_the_ordinary_handshake_refuses() {
    let (client_address, client_node) = spawn_announcing_node_offering(PRUNED_NODE_SERVICES);
    let (ordinary_address, ordinary_node) = spawn_announcing_node_offering(PRUNED_NODE_SERVICES);
    let local_nonces = LocalNonces::new();
    let feature = spent_coins_feature_message().unwrap();
    let connect = |address| {
        PeerLink::connect_with(
            address,
            Network::Regtest,
            PATIENCE,
            TransportChoice::V1Plaintext,
        )
        .unwrap()
    };
    let mut client_link = connect(client_address);
    let mut ordinary_link = connect(ordinary_address);
    let ordinary_features = OurFeatures {
        archive: None,
        spent_coins: Some(&feature),
    };

    let as_client =
        complete_spent_coins_client_handshake(&mut client_link, &settings(&local_nonces), &feature);
    let as_ordinary = complete_outbound_handshake_with_features(
        &mut ordinary_link,
        &settings(&local_nonces),
        ordinary_features,
    );
    // The node of the refused handshake waits for a `verack` until the link closes.
    drop((client_link, ordinary_link));
    drop((client_node.join(), ordinary_node.join()));

    assert_eq!(
        as_client.unwrap().peer_spent_coins,
        SpentCoinsAccess::Negotiated
    );
    assert_eq!(
        as_ordinary.unwrap_err(),
        HandshakeError::PeerServesNoBlocks {
            services: PRUNED_NODE_SERVICES
        }
    );
}
