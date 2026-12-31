//! When a connection the node opened counts as reaching its address.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::num::NonZeroUsize;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::address_book::AddressBook;
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::connection_limits::ConnectionLimits;
use bitcoin2050::handshake::{
    HandshakeError, REQUIRED_PEER_SERVICES, node_version_message_offering,
};
use bitcoin2050::misbehaviour::DropCause;
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::peer_pool::{
    CandidateOrder, ConnectionError, NetworkSettings, PeerPool, PoolOptions, TransportPolicy,
};
use bitcoin2050_p2p::constants::MIN_PEER_PROTOCOL_VERSION;
use bitcoin2050_p2p::message::{NetworkMessage, ServiceFlags};
use bitcoin2050_p2p::network::Network;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a peer that stays connected keeps reading.
const LINGER: Duration = Duration::from_secs(10);
/// The slots for 8 connections; the pool's options open one full-relay connection.
const MAX_CONNECTIONS: u32 = 8;
/// A protocol one below the node's minimum.
const TOO_OLD_PROTOCOL_VERSION: i32 = MIN_PEER_PROTOCOL_VERSION - 1;

/// What a test peer does with the one connection the node opens to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerScript {
    /// Its `version` and `verack` on the node's `version`, then reads until closed.
    StaysConnected,
    /// Its `version` and `verack` on the node's `version`, then closes at once.
    LeavesAfterItsVerack,
    /// Its `version` on the node's `version`, then closes at once: no `verack` ever.
    LeavesAfterItsVersion,
    /// Closes on the node's `version`, without a `version` of its own.
    LeavesBeforeItsVersion,
    /// Its `version` without `NODE_NETWORK`, its `verack`, then reads until closed.
    OffersNoBlocks,
    /// Its `version` at a protocol below the node's minimum, its `verack`, then reads until closed.
    SpeaksTooOldProtocol,
}

impl PeerScript {
    /// The services its `version` offers.
    fn services(self) -> ServiceFlags {
        match self {
            PeerScript::OffersNoBlocks => ServiceFlags::NONE,
            PeerScript::SpeaksTooOldProtocol
            | PeerScript::StaysConnected
            | PeerScript::LeavesAfterItsVerack
            | PeerScript::LeavesAfterItsVersion
            | PeerScript::LeavesBeforeItsVersion => REQUIRED_PEER_SERVICES,
        }
    }

    /// Whether it sends its `verack` after its `version`.
    fn sends_verack(self) -> bool {
        match self {
            PeerScript::StaysConnected
            | PeerScript::LeavesAfterItsVerack
            | PeerScript::OffersNoBlocks
            | PeerScript::SpeaksTooOldProtocol => true,
            PeerScript::LeavesAfterItsVersion | PeerScript::LeavesBeforeItsVersion => false,
        }
    }

    /// Whether it keeps the connection once its answer is sent.
    fn stays(self) -> bool {
        match self {
            PeerScript::StaysConnected
            | PeerScript::OffersNoBlocks
            | PeerScript::SpeaksTooOldProtocol => true,
            PeerScript::LeavesAfterItsVerack
            | PeerScript::LeavesAfterItsVersion
            | PeerScript::LeavesBeforeItsVersion => false,
        }
    }
}

/// A peer on 127.0.0.1 answering one connection as `script` says.
fn spawn_peer(script: PeerScript) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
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
        wait_for_the_nodes_version(&mut link);
        if script == PeerScript::LeavesBeforeItsVersion {
            return;
        }
        let mut ours = node_version_message_offering(peer_address, 0, script.services()).unwrap();
        if script == PeerScript::SpeaksTooOldProtocol {
            ours.protocol_version = TOO_OLD_PROTOCOL_VERSION;
        }
        link.send(&NetworkMessage::Version(ours)).unwrap();
        if script.sends_verack() {
            link.send(&NetworkMessage::Verack).unwrap();
        }
        if script.stays() {
            read_until_closed(&mut link);
        }
    });
    (address, handle)
}

fn wait_for_the_nodes_version(link: &mut PeerLink) {
    let deadline = Instant::now() + WITHIN;
    loop {
        let received = link.receive_before(deadline).unwrap();
        if let Some(PeerMessage::Decoded(NetworkMessage::Version(_))) = received {
            return;
        }
        assert!(Instant::now() < deadline, "the node's version came in time");
    }
}

fn read_until_closed(link: &mut PeerLink) {
    let deadline = Instant::now() + LINGER;
    while Instant::now() < deadline {
        if link.receive_before(deadline).is_err() {
            return;
        }
    }
}

fn pool_options() -> PoolOptions {
    PoolOptions {
        chain: ChainName::Regtest,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(30),
        start_height: 0,
    }
}

/// A pool drawing its connections from `book` in `order`: at random, they are the outbound
/// full-relay connections; the operator's first, its manual ones.
fn pool_drawing(book: AddressBook, order: CandidateOrder) -> PeerPool {
    let mut pool = PeerPool::new(pool_options(), book, order);
    pool.configure_network(NetworkSettings {
        limits: ConnectionLimits::from_max_connections(MAX_CONNECTIONS).0,
        transport: TransportPolicy::V1Only,
        ..NetworkSettings::default()
    });
    pool
}

/// A pool that opens one connection to `address`, in `order`.
fn pool_dialling(address: SocketAddr, order: CandidateOrder) -> PeerPool {
    let mut book = AddressBook::new();
    book.add_operator_address(address);
    let mut pool = pool_drawing(book, order);
    pool.fill_connections();
    pool
}

/// Takes the pool's events until `is_done` holds; `false` past [`WITHIN`].
fn pump_until(pool: &mut PeerPool, is_done: impl Fn(&PeerPool) -> bool) -> bool {
    let started = Instant::now();
    while started.elapsed() < WITHIN {
        if is_done(pool) {
            return true;
        }
        pool.next_event(Instant::now() + Duration::from_millis(100));
    }
    is_done(pool)
}

/// Why the pool left its first peer, once it left it.
fn first_drop_cause(pool: &mut PeerPool) -> DropCause {
    assert!(pump_until(pool, |pool| !pool.dropped_peers().is_empty()));
    pool.dropped_peers()[0].cause.clone()
}

/// A full-relay peer gone right after the `verack`s: a connection the node counts as a success, its
/// address tried, whether the node's last handshake writes failed or not.
#[test]
fn passing_an_outbound_peer_gone_right_after_the_veracks_counts_as_reached() {
    let (address, peer) = spawn_peer(PeerScript::LeavesAfterItsVerack);
    let mut pool = pool_dialling(address, CandidateOrder::Random);

    let cause = first_drop_cause(&mut pool);
    peer.join().unwrap();

    assert!(pool.address_book().is_tried(address), "{cause:?}");
}

/// A full-relay peer without the blocks the node needs: refused at its `version`, so never reached.
#[test]
fn breaking_an_outbound_peer_without_blocks_is_refused_at_its_version_and_not_reached() {
    let (address, peer) = spawn_peer(PeerScript::OffersNoBlocks);
    let mut pool = pool_dialling(address, CandidateOrder::Random);

    let cause = first_drop_cause(&mut pool);
    peer.join().unwrap();

    assert_eq!(
        cause,
        DropCause::Connection(ConnectionError::Handshake(
            HandshakeError::PeerServesNoBlocks {
                services: ServiceFlags::NONE
            }
        ))
    );
    assert!(!pool.address_book().is_tried(address));
}

/// A peer gone before its `version`: nothing was taken, the address stays new, as before.
#[test]
fn neutral_a_peer_gone_before_its_version_leaves_the_address_new() {
    let (address, peer) = spawn_peer(PeerScript::LeavesBeforeItsVersion);
    let mut pool = pool_dialling(address, CandidateOrder::Random);

    let cause = first_drop_cause(&mut pool);
    peer.join().unwrap();

    assert!(matches!(
        cause,
        DropCause::Connection(ConnectionError::Handshake(_))
    ));
    assert!(!pool.address_book().is_tried(address));
}

/// The other kind of connection the node opens to its operator's peers, a manual one, and the other
/// end of the handshake.
#[test]
fn inverse_a_manual_peer_gone_before_its_verack_counts_as_reached() {
    let (address, peer) = spawn_peer(PeerScript::LeavesAfterItsVersion);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    let cause = first_drop_cause(&mut pool);
    peer.join().unwrap();

    assert!(matches!(
        cause,
        DropCause::Connection(ConnectionError::Handshake(_))
    ));
    assert_eq!(
        pool.connected_outbound_peers().len(),
        0,
        "the handshake never ended"
    );
    assert!(pool.address_book().is_tried(address));
}

/// A feeler, which the node disconnects right after the peer's `version`, counts a peer gone before
/// reading the feeler's `verack` as reached too.
#[test]
fn derived_a_feeler_whose_peer_leaves_after_its_version_counts_as_reached() {
    let (slot_address, slot_peer) = spawn_peer(PeerScript::StaysConnected);
    let mut pool = pool_dialling(slot_address, CandidateOrder::Random);
    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));
    let (felt_address, felt_peer) = spawn_peer(PeerScript::LeavesAfterItsVersion);
    pool.address_book_mut().add_operator_address(felt_address);

    pool.schedule_next_feeler_at(Instant::now());
    assert!(pump_until(&mut pool, |pool| {
        let counts = pool.feeler_counts();
        counts.reached + counts.failed == 1
    }));
    felt_peer.join().unwrap();

    assert_eq!(pool.feeler_counts().reached, 1);
    assert!(pool.address_book().is_tried(felt_address));
    drop(pool);
    slot_peer.join().unwrap();
}

/// A manual peer without `NODE_NETWORK`: kept.
#[test]
fn passing_a_manual_peer_without_blocks_is_kept() {
    let (address, peer) = spawn_peer(PeerScript::OffersNoBlocks);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    drop(pool);
    peer.join().unwrap();
}

/// A manual peer still speaks a protocol the node knows: services are not asked of it, its protocol
/// is.
#[test]
fn breaking_a_manual_peer_speaking_a_too_old_protocol_is_still_refused() {
    let (address, peer) = spawn_peer(PeerScript::SpeaksTooOldProtocol);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    let cause = first_drop_cause(&mut pool);
    peer.join().unwrap();

    assert_eq!(
        cause,
        DropCause::Connection(ConnectionError::Handshake(HandshakeError::PeerTooOld {
            protocol_version: TOO_OLD_PROTOCOL_VERSION,
            minimum: MIN_PEER_PROTOCOL_VERSION,
        }))
    );
    assert!(!pool.address_book().is_tried(address));
}

/// A manual peer offering every block stays a connected block source, as before.
#[test]
fn neutral_a_manual_peer_with_every_service_is_a_block_source_as_before() {
    let (address, peer) = spawn_peer(PeerScript::StaysConnected);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    assert_eq!(pool.outbound_block_source_peers().len(), 1);
    assert_eq!(pool.block_source_peers().len(), 1);
    drop(pool);
    peer.join().unwrap();
}

/// The other side of keeping it: a manual peer without blocks is never asked for one, as the node
/// asks only a peer that can serve the block.
#[test]
fn inverse_a_manual_peer_without_blocks_is_no_block_source() {
    let (address, peer) = spawn_peer(PeerScript::OffersNoBlocks);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    assert_eq!(pool.outbound_block_source_peers(), Vec::new());
    assert_eq!(pool.block_source_peers(), Vec::new());
    drop(pool);
    peer.join().unwrap();
}

/// A manual peer kept without `NODE_NETWORK` has been reached: its address is tried.
#[test]
fn derived_a_manual_peer_kept_without_blocks_counts_its_address_reached() {
    let (address, peer) = spawn_peer(PeerScript::OffersNoBlocks);
    let mut pool = pool_dialling(address, CandidateOrder::OperatorFirst);

    assert!(pump_until(&mut pool, |pool| pool
        .connected_outbound_peers()
        .len()
        == 1));

    assert!(pool.address_book().is_tried(address));
    drop(pool);
    peer.join().unwrap();
}
