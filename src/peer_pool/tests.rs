//! The pool keeps trying its automatic addresses, and logs each address it dials in the words.

#![allow(
    clippy::unwrap_used,
    reason = "tests: a failure is the test failure, with its location"
)]

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_p2p::constants::{PROTOCOL_VERSION, V1_HEADER_SIZE_BYTES};
use bitcoin2050_p2p::message::{
    BlockLocator, GetHeadersMessage, MessageFrame, MessageKind, NetworkMessage, PingNonce,
    SendCompactMessage, ServiceFlags,
};
use bitcoin2050_p2p::network::Network as PeerNetwork;
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation::test_support::generate_chain;

use super::pings::PingState;
use super::{
    CandidateOrder, ConnectionError, ConnectionKind, Discouragement, DroppedPeer, ExtraFullRelay,
    FULL_SEND_BUFFER_TIMEOUT, HEADERS_RESPONSE_TIME, LAST_MESSAGES_LIMIT, LAST_MESSAGES_PATIENCE,
    MOST_UNFINISHED_BYTES, NetworkSettings, PING_INTERVAL, PING_TIMEOUT, PeerEvent, PeerId,
    PeerPool, PeerStanding, PoolOptions, RequestedConnection, SEED_REQUERY_DELAY, dial_log_line,
};
use crate::address::{AddressMessage, AddressMessageError, GossipedAddress, NetworkAddress};
use crate::address_book::{AddressBook, AdmissionOutcome};
use crate::block_download::{DownloadError, header_hash_of};
use crate::chain::ChainName;
use crate::clock::{Instant, seconds_now};
use crate::connection_limits::ConnectionLimits;
use crate::connection_threads::ThreadSource;
use crate::dns_seeds::HostResolver;
use crate::flow_control::{BufferBounds, MAX_RECEIVE_BUFFER_BYTES, MAX_SEND_BUFFER_BYTES};
use crate::genesis::genesis_block_bytes;
use crate::handshake::{
    AddressRelayRole, HandshakeError, HandshakeOffer, HandshakeSettings, LocalNonces,
    NODE_SERVICES, PeerHandshake, complete_inbound_handshake,
};
use crate::logging::{LogCategory, LogLevel};
use crate::misbehaviour::DropCause;
use crate::peer::{PeerError, PeerLink, PeerMessage, TransportChoice, UNREADABLE_PONG};
use crate::receipt_check::CopiedBlock;
use crate::services::peer_facts::disconnect_peer;
use crate::services::requests::{
    AddNodeCommand, DisconnectTarget, LocalRequest, PeerCommandRefusal,
};
use crate::siphash::SipHashKey;
use crate::sync::HANDSHAKE_TIMEOUT;
use crate::test_ports::unused_local_port;
use crate::traffic::LastMessage;
use crate::tx_relay::{TransactionRelayMessage, TransactionRelayMode};
use crate::user_agent::OwnUserAgent;

/// How long a test waits for a refused connection to be reported.
const FAILURE_WAIT_LIMIT: Duration = Duration::from_secs(10);
/// How long one look at the pool's events lasts.
const EVENT_LOOK: Duration = Duration::from_millis(50);

fn pool_options(chain: ChainName) -> PoolOptions {
    PoolOptions {
        chain,
        outbound_peers: NonZeroUsize::MIN,
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: HANDSHAKE_TIMEOUT,
        start_height: 0,
    }
}

pub(super) fn automatic_pool(chain: ChainName) -> PeerPool {
    PeerPool::new(
        pool_options(chain),
        AddressBook::new().with_place_key(KNOWN_PLACES_KEY),
        CandidateOrder::Random,
    )
}

/// The addresses of a test have the same places at every run: under a secret key, two of one group drew
/// the same place once in sixty-four, and the second was not kept.
const KNOWN_PLACES_KEY: SipHashKey = SipHashKey {
    first_half: 1,
    second_half: 2,
};

/// A local address nothing listens on: a connection to it is refused at once.
fn closed_local_address() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, unused_local_port()))
}

fn public_node(last_octet: u8) -> SocketAddr {
    SocketAddr::from(([203, 0, 114, last_octet], 8_333))
}

/// Looks at the pool's events until `peer` has left it.
fn wait_until_gone(pool: &mut PeerPool, peer: PeerId) {
    let started = Instant::now();
    while pool.is_running(peer) && started.elapsed() < FAILURE_WAIT_LIMIT {
        pool.next_event(Instant::now() + EVENT_LOOK);
    }
    assert!(
        !pool.is_running(peer),
        "the refused connection was never reported"
    );
}

/// A resolver that answers every seed with the same node.
struct FixedResolver(IpAddr);

impl HostResolver for FixedResolver {
    fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
        Ok(vec![SocketAddr::new(self.0, port)])
    }
}

fn some_hash() -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([7; 32]))
}

/// Every address of the run timed out under the tunnel, and the node exited for lack of a peer.
#[test]
fn passing_an_automatic_connection_that_fails_gives_its_address_back() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let address = closed_local_address();

    pool.spawn_peer(address, ConnectionKind::OutboundFullRelay);
    wait_until_gone(&mut pool, PeerId::for_tests(0));

    assert_eq!(pool.book.candidate_count(), 1);
    assert!(pool.has_prospects());
}

/// A peer connected already is told a tip as it comes: nothing is kept for it, and nobody waits for it.
#[test]
fn neutral_a_connected_peer_is_owed_no_tip() {
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.register_connected_peer(closed_local_address(), ConnectionKind::Manual);

    pool.owe_tip_to_who_is_connecting(some_hash());

    assert!(!pool.owes_a_tip());
}

/// A peer that never finishes its introduction is owed nothing any more: nobody waits for it.
#[test]
fn breaking_a_peer_that_never_connects_is_told_no_tip() {
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.spawn_peer(closed_local_address(), ConnectionKind::Manual);
    pool.owe_tip_to_who_is_connecting(some_hash());

    pool.tell_owed_tips_within(HANDSHAKE_TIMEOUT);

    assert!(!pool.owes_a_tip());
    assert_eq!(pool.owed_tips_told(), 0);
}

/// The operator's peers stay single-pass: the regtest harnesses end a sync with the named peer's
/// failure.
#[test]
fn neutral_a_named_peer_that_fails_is_not_tried_again() {
    let mut pool = PeerPool::new(
        pool_options(ChainName::Regtest),
        AddressBook::new(),
        CandidateOrder::OperatorFirst,
    );

    pool.spawn_peer(closed_local_address(), ConnectionKind::Manual);
    wait_until_gone(&mut pool, PeerId::for_tests(0));

    assert_eq!(pool.book.candidate_count(), 0);
    assert!(!pool.has_prospects());
}

/// A peer left for stalling did not misbehave
#[test]
fn inverse_a_peer_left_for_stalling_comes_back_to_the_book() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, _channels) = pool.register_peer(
        public_node(9),
        ConnectionKind::OutboundFullRelay,
        None,
        false,
    );

    pool.drop_peer(
        peer,
        DropCause::Download(DownloadError::Stalling {
            height: 936_266,
            block_hash: some_hash(),
        }),
    );

    assert_eq!(pool.book.candidate_count(), 1);
}

/// A peer that misbehaved is discouraged and never comes back.
#[test]
fn breaking_a_misbehaving_peer_never_comes_back_to_the_book() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, _channels) = pool.register_peer(
        public_node(10),
        ConnectionKind::OutboundFullRelay,
        None,
        false,
    );
    let flood = AddressMessageError::TooManyAddresses {
        count: 1_001,
        limit: 1_000,
    };

    pool.drop_peer(
        peer,
        DropCause::Download(DownloadError::Peer(PeerError::AddressMisbehaviour(flood))),
    );

    assert_eq!(pool.book.candidate_count(), 0);
    assert!(pool.book.is_discouraged(public_node(10)));
}

/// The block at the start of a chain: nobody knows the one before it.
fn block_without_a_parent() -> Vec<u8> {
    genesis_block_bytes(ChainName::Regtest)
}

#[test]
fn breaking_a_peer_that_nobody_named_is_left_for_a_block_without_its_parent() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, _channels) = pool.register_peer(
        public_node(11),
        ConnectionKind::OutboundFullRelay,
        None,
        false,
    );

    let standing = pool.refuse_unrequested_block(peer, &block_without_a_parent(), |_| false);

    assert_eq!(standing, PeerStanding::Left);
    assert!(!pool.is_running(peer));
}

#[test]
fn neutral_a_named_peer_stays_with_a_block_without_its_parent() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, _channels) =
        pool.register_peer(public_node(12), ConnectionKind::Manual, None, false);

    let standing = pool.refuse_unrequested_block(peer, &block_without_a_parent(), |_| false);

    assert_eq!(standing, PeerStanding::Stays);
    assert!(pool.is_running(peer));
}

/// What shows that a peer still gives what it owes is what else it sends.
#[test]
fn derived_the_bytes_of_a_block_never_asked_for_are_not_counted() {
    const OTHER_BYTES: usize = 1_000;
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, _channels) =
        pool.register_peer(public_node(13), ConnectionKind::Manual, None, false);
    let block = block_without_a_parent();
    let message_bytes = V1_HEADER_SIZE_BYTES + block.len();
    pool.peers[&peer]
        .traffic
        .count_received(message_bytes + OTHER_BYTES);

    let _standing = pool.refuse_unrequested_block(peer, &block, |_| true);

    let counted = pool.received_bytes_of(peer);
    assert_eq!(counted, Some(u64::try_from(OTHER_BYTES).unwrap()));
}

/// With nothing left in its book and no automatic peer for a minute, the pool asks its DNS seeds
/// again, where the node falls back to its fixed seeds after the same minute.
#[test]
fn passing_the_dns_seeds_are_asked_again_once_the_book_stays_empty_a_minute() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let started = Instant::now();
    let seed_node = IpAddr::V4(Ipv4Addr::new(203, 0, 114, 11));
    pool.ask_dns_seeds_again_when_stuck(Box::new(FixedResolver(seed_node)), started);
    let past_the_minute = started + SEED_REQUERY_DELAY + Duration::from_secs(1);

    pool.ask_seeds_if_stuck(past_the_minute);
    take_turns_until_a_seed_answered(&mut pool, past_the_minute);

    assert_eq!(pool.book.candidate_count(), 1);
}

/// How long the threads that ask the seeds may take to hand over an answer they have at once, on a
/// computer busy with something else.
const LONGEST_HAND_OVER: Duration = Duration::from_secs(10);

/// The next turns of the pool, all at `now`: an answer that was not there at the turn that asked
/// for it is taken at one of these. The seeds are not due again at `now`, and are asked nothing more.
fn take_turns_until_a_seed_answered(pool: &mut PeerPool, now: Instant) {
    let give_up_at = Instant::now() + LONGEST_HAND_OVER;
    while pool.book.candidate_count() == 0 && Instant::now() < give_up_at {
        thread::sleep(Duration::from_millis(20));
        pool.ask_seeds_if_stuck(now);
    }
}

/// How long the seeds of [`SlowResolver`] take to answer.
const SLOW_ANSWER: Duration = Duration::from_secs(1);

/// Every name answered after [`SLOW_ANSWER`], the names of the later seeds at once.
struct SlowResolver {
    node: IpAddr,
    is_first: AtomicBool,
}

impl HostResolver for SlowResolver {
    fn resolve(&self, _host: &str, port: u16) -> Result<Vec<SocketAddr>, io::ErrorKind> {
        if self.is_first.swap(false, Ordering::SeqCst) {
            thread::sleep(SLOW_ANSWER);
        }
        Ok(vec![SocketAddr::new(self.node, port)])
    }
}

/// The node goes on while a name gets no answer; what the seeds say later enters the book all the
/// same.
#[test]
fn breaking_seeds_slow_to_answer_do_not_hold_the_pool() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let started = Instant::now();
    let resolver = SlowResolver {
        node: IpAddr::V4(Ipv4Addr::new(203, 0, 114, 14)),
        is_first: AtomicBool::new(true),
    };
    pool.ask_dns_seeds_again_when_stuck(Box::new(resolver), started);
    let past_the_minute = started + SEED_REQUERY_DELAY + Duration::from_secs(1);

    let asked_at = Instant::now();
    pool.ask_seeds_if_stuck(past_the_minute);
    let held_for = asked_at.elapsed();
    let round_at = Instant::now();
    pool.ask_seeds_if_stuck(past_the_minute);
    let next_round = round_at.elapsed();
    let give_up_at = Instant::now() + SLOW_ANSWER * 10;
    while pool.book.candidate_count() == 0 && Instant::now() < give_up_at {
        thread::sleep(Duration::from_millis(20));
        pool.ask_seeds_if_stuck(past_the_minute);
    }

    assert!(held_for < SLOW_ANSWER, "{held_for:?}");
    assert!(next_round < SLOW_ANSWER / 10, "{next_round:?}");
    assert_eq!(pool.book.candidate_count(), 1);
}

/// Before the minute is out, the seeds are not asked again.
#[test]
fn neutral_the_seeds_are_not_asked_again_before_a_minute() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let started = Instant::now();
    let seed_node = IpAddr::V4(Ipv4Addr::new(203, 0, 114, 12));
    pool.ask_dns_seeds_again_when_stuck(Box::new(FixedResolver(seed_node)), started);

    pool.ask_seeds_if_stuck(started + SEED_REQUERY_DELAY / 2);

    assert_eq!(pool.book.candidate_count(), 0);
}

/// A pool that may ask its seeds again never runs out of prospects: the header sync and the
/// download wait for a peer instead of ending the run.
#[test]
fn derived_a_pool_that_may_ask_its_seeds_again_always_has_prospects() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    assert!(!pool.has_prospects());
    let seed_node = IpAddr::V4(Ipv4Addr::new(203, 0, 114, 13));

    pool.ask_dns_seeds_again_when_stuck(Box::new(FixedResolver(seed_node)), Instant::now());

    assert!(pool.has_prospects());
}

/// The line `-debug=net` writes for each address dialled, in the words: the transport, the
/// connection type, the address, and how long ago it was last seen.
#[test]
fn derived_the_dial_line_is_as_expected() {
    let seventy_two_hours_seconds = 72 * 3_600;
    let ipv6_node = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2a01, 0, 0, 0, 0, 0, 0, 1)),
        8_333,
    );

    assert_eq!(
        dial_log_line(
            TransportChoice::V2Encrypted,
            ConnectionKind::OutboundFullRelay.name(),
            public_node(7),
            Some(seventy_two_hours_seconds)
        ),
        "trying v2 connection (outbound-full-relay) to 203.0.114.7:8333, lastseen=72.0hrs"
    );
    assert_eq!(
        dial_log_line(
            TransportChoice::V1Plaintext,
            ConnectionKind::BlockRelayOnly.name(),
            ipv6_node,
            Some(5_400)
        ),
        "trying v1 connection (block-relay-only) to [2a01::1]:8333, lastseen=1.5hrs"
    );
    assert_eq!(
        dial_log_line(
            TransportChoice::V1Plaintext,
            ConnectionKind::Manual.name(),
            SocketAddr::from(([127, 0, 0, 1], 18_444)),
            None
        ),
        "trying v1 connection (manual) to 127.0.0.1:18444, lastseen=0.0hrs"
    );
}

/// The payload of each unrequested `block` a flooding peer sends: a megabyte.
const FLOOD_MESSAGE_BYTES: usize = 1_000_000;
/// The messages a flooding peer sends: the receive buffer twelve times over.
const FLOOD_MESSAGE_COUNT: usize = 64;
/// How long the test watches the receive buffer of a flooding peer nobody reads, at most: a flood
/// the node does not pause is over long before.
const FLOOD_WATCH: Duration = Duration::from_secs(5);
/// How often the test looks at the receive buffer.
const FLOOD_LOOK: Duration = Duration::from_millis(5);
/// How long the coordinator may wait for what it has asked, or for the next message of the flood once it reads.
const FLOOD_DELIVERY_WAIT: Duration = Duration::from_secs(60);

/// The peer's side of the connection the pool dials to `listener`, once the handshake is done.
fn answer_the_pool(listener: &TcpListener) -> PeerLink {
    try_to_answer_the_pool(listener).unwrap()
}

/// The same, where the node may leave as soon as its own side of the handshake is done.
fn try_to_answer_the_pool(listener: &TcpListener) -> Result<PeerLink, HandshakeError> {
    let (stream, address) = listener.accept().unwrap();
    let mut link = PeerLink::accept(
        stream,
        address,
        PeerNetwork::Regtest,
        TransportChoice::V1Plaintext,
    )
    .unwrap();
    let nonces = LocalNonces::new();
    let settings = HandshakeSettings {
        start_height: 0,
        timeout: HANDSHAKE_TIMEOUT,
        offer: HandshakeOffer {
            services: NODE_SERVICES,
            transaction_relay: TransactionRelayMode::Disabled,
            user_agent: OwnUserAgent::default(),
        },
        address_relay: AddressRelayRole::Participates,
        local_nonces: &nonces,
        peer_services: NODE_SERVICES,
    };
    complete_inbound_handshake(&mut link, &settings)?;
    Ok(link)
}

/// A `block` message no node asked for, as large as a flood's.
fn large_block_message() -> NetworkMessage {
    block_message(FLOOD_MESSAGE_BYTES)
}

/// A `block` message of `payload_bytes` no node asked for.
fn block_message(payload_bytes: usize) -> NetworkMessage {
    NetworkMessage::Unknown(MessageFrame {
        command: MessageKind::Block.command(),
        payload: vec![0; payload_bytes],
    })
}

/// A peer listening on `listener` that, once the pool dialled it and the handshake is done, sends
/// [`FLOOD_MESSAGE_COUNT`] unrequested blocks as fast as the node reads them.
fn spawn_flooding_peer(listener: TcpListener) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut link = answer_the_pool(&listener);
        let block = large_block_message();
        for _ in 0..FLOOD_MESSAGE_COUNT {
            if link.send(&block).is_err() {
                return;
            }
        }
        // Reads until the node closes: a socket closed with bytes unread resets the connection, and
        // the node would lose the blocks it has not read yet (seen in one run of three, 59 blocks
        // of 64, when the flood ended while the node was paused).
        while link.receive_before(Instant::now() + EVENT_LOOK).is_ok() {}
    })
}

/// A pool that dialled a flooding peer, the peer, and the thread of the flood.
fn pool_dialling_a_flooding_peer() -> (PeerPool, PeerId, JoinHandle<()>) {
    pool_dialling_a_flooding_peer_with(BufferBounds::default())
}

fn pool_dialling_a_flooding_peer_with(buffers: BufferBounds) -> (PeerPool, PeerId, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let flooding = spawn_flooding_peer(listener);
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.configure_network(NetworkSettings {
        buffers,
        ..pool.network
    });
    pool.dial(address);
    let peer = *pool.peers.keys().next().unwrap();
    (pool, peer, flooding)
}

/// The most a peer's receive buffer may hold: the bound, passed by the one message read last, since
/// a thread reads only while the buffer is within it.
fn receive_buffer_bound_bytes(buffer_bytes: usize) -> usize {
    buffer_bytes + size_of::<PeerEvent>() + FLOOD_MESSAGE_BYTES
}

/// A peer flooding messages while the coordinator takes none is paused at the receive buffer
/// (`-maxreceivebuffer`, 5,000 KB).
#[test]
fn breaking_a_peer_flooding_messages_is_paused_at_the_receive_buffer() {
    let (pool, peer, flooding) = pool_dialling_a_flooding_peer();

    let most_waiting_bytes = most_bytes_waiting(&pool, peer, &flooding);

    let bound_bytes = receive_buffer_bound_bytes(MAX_RECEIVE_BUFFER_BYTES);
    assert!(
        most_waiting_bytes <= bound_bytes,
        "{most_waiting_bytes} bytes waited for the coordinator, past {bound_bytes}"
    );
}

/// The most bytes seen waiting for the coordinator, which takes none, while `peer` floods the pool.
fn most_bytes_waiting(pool: &PeerPool, peer: PeerId, flooding: &JoinHandle<()>) -> usize {
    let mut most_waiting_bytes = 0;
    let watch_end = Instant::now() + FLOOD_WATCH;
    while Instant::now() < watch_end && !flooding.is_finished() {
        let waiting_bytes = pool.received_bytes_waiting(peer).unwrap_or(0);
        most_waiting_bytes = most_waiting_bytes.max(waiting_bytes);
        thread::sleep(FLOOD_LOOK);
    }
    most_waiting_bytes.max(pool.received_bytes_waiting(peer).unwrap_or(0))
}

/// `-maxreceivebuffer`: with none at all, a message is read once the one before is taken.
#[test]
fn passing_the_receive_buffer_is_as_large_as_the_operator_says() {
    for receive_bytes in [0, 1_000_000] {
        let (pool, peer, flooding) = pool_dialling_a_flooding_peer_with(BufferBounds {
            receive_bytes,
            ..BufferBounds::default()
        });

        let most_waiting_bytes = most_bytes_waiting(&pool, peer, &flooding);

        assert!(most_waiting_bytes > receive_bytes);
        assert!(most_waiting_bytes <= receive_buffer_bound_bytes(receive_bytes));
    }
}

/// `-maxsendbuffer`: a peer that reads nothing is not answered any more past it.
#[test]
fn inverse_the_send_buffer_is_as_large_as_the_operator_says() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let usual = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    pool.configure_network(NetworkSettings {
        buffers: BufferBounds {
            send_bytes: 7_000,
            ..BufferBounds::default()
        },
        ..pool.network
    });
    let smaller = connected_peer(&mut pool, 2, ConnectionKind::Inbound);
    let is_paused = |peer: PeerId| pool.peers[&peer].outgoing.is_paused();
    for peer in [usual, smaller] {
        pool.peers[&peer].outgoing.gauge().add(7_000);
    }
    assert!(!is_paused(smaller));

    for peer in [usual, smaller] {
        pool.peers[&peer].outgoing.gauge().add(1);
    }

    assert!(is_paused(smaller));
    assert_eq!(pool.peers[&smaller].outgoing.room_bytes(), None);
    assert!(!is_paused(usual));
}

/// Once the coordinator takes the events, the paused peer is read again, and every message of the
/// flood arrives, none lost.
#[test]
fn inverse_a_paused_peer_is_read_again_once_its_events_are_taken() {
    let (mut pool, peer, flooding) = pool_dialling_a_flooding_peer();

    let mut block_count = 0;
    let mut give_up_at = Instant::now() + FLOOD_DELIVERY_WAIT;
    while block_count < FLOOD_MESSAGE_COUNT && Instant::now() < give_up_at {
        if let Some(PeerEvent::Block { .. }) = pool.next_event(Instant::now() + EVENT_LOOK) {
            block_count += 1;
            // A busy machine takes its time over the whole: only a flood that no longer comes is given up.
            give_up_at = Instant::now() + FLOOD_DELIVERY_WAIT;
        }
    }

    // The peer answered the pool's `ping` meanwhile: its `pong` is taken too.
    while pool.next_event(Instant::now() + EVENT_LOOK).is_some() {}
    let waiting_bytes = pool.received_bytes_waiting(peer);
    drop(pool);
    flooding.join().unwrap();
    assert_eq!(block_count, FLOOD_MESSAGE_COUNT);
    assert_eq!(waiting_bytes, Some(0));
}

/// A `getheaders` from the genesis block of regtest's chain of hashes `[1; 32]`. Waits until the
/// pool has a connected peer.
fn wait_until_connected(pool: &mut PeerPool) -> PeerId {
    let deadline = Instant::now() + FLOOD_DELIVERY_WAIT;
    loop {
        if let Some(peer) = pool.all_connected_peers().first() {
            return *peer;
        }
        assert!(Instant::now() < deadline, "the peer never connected");
        pool.next_event(Instant::now() + EVENT_LOOK);
    }
}

/// The blocks a peer gets that starts reading when `may_read` says so, up to the end of the
/// connection.
fn spawn_late_reader(listener: TcpListener, may_read: Receiver<()>) -> JoinHandle<usize> {
    thread::spawn(move || {
        let mut link = answer_the_pool(&listener);
        may_read.recv().unwrap();
        let mut block_count = 0;
        while let Ok(received) = link.receive_before(Instant::now() + FLOOD_DELIVERY_WAIT) {
            if let Some(PeerMessage::Block(_)) = received {
                block_count += 1;
            }
        }
        block_count
    })
}

/// Large blocks queued for a peer that reads nothing: past what the socket holds, so that some
/// still wait for the writer thread when the pool leaves it.
const LAST_BLOCK_COUNT: usize = 8;

/// What was queued for a peer before the pool leaves it still reaches it, which writes into the
/// socket at once.
#[test]
fn passing_the_messages_queued_for_a_peer_reach_it_though_the_pool_leaves_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (allow_reading, may_read) = mpsc::channel();
    let reading = spawn_late_reader(listener, may_read);
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.dial(address);
    let peer = wait_until_connected(&mut pool);
    assert!(pool.send(peer, large_block_message()));
    assert!(pool.send(peer, block_message(1)));

    let leaving = thread::spawn(move || drop(pool));
    allow_reading.send(()).unwrap();

    leaving.join().unwrap();
    assert_eq!(reading.join().unwrap(), 2);
}

/// A peer that takes nothing holds the stop no longer than it is given.
#[test]
fn breaking_a_peer_that_reads_nothing_does_not_hold_the_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (allow_reading, may_read) = mpsc::channel();
    let reading = spawn_late_reader(listener, may_read);
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.dial(address);
    let peer = wait_until_connected(&mut pool);
    for _ in 0..LAST_BLOCK_COUNT {
        assert!(pool.send(peer, large_block_message()));
    }

    let asked_at = Instant::now();
    drop(pool);
    let waited = asked_at.elapsed();

    allow_reading.send(()).unwrap();
    assert!(reading.join().unwrap() < LAST_BLOCK_COUNT);
    assert!(waited >= LAST_MESSAGES_PATIENCE, "{waited:?}");
    assert!(waited < FLOOD_WATCH, "{waited:?}");
}

/// Several peers that take nothing hold the stop no longer than one: their second is the same.
#[test]
fn neutral_silent_peers_hold_the_stop_together_and_not_in_turn() {
    const PEERS: usize = 4;
    let mut pool = automatic_pool(ChainName::Regtest);
    let mut readers = Vec::new();
    for _ in 0..PEERS {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (allow_reading, may_read) = mpsc::channel();
        readers.push((allow_reading, spawn_late_reader(listener, may_read)));
        pool.dial(address);
    }
    let deadline = Instant::now() + FLOOD_DELIVERY_WAIT;
    while pool.all_connected_peers().len() < PEERS && Instant::now() < deadline {
        pool.next_event(Instant::now() + EVENT_LOOK);
    }
    let connected = pool.all_connected_peers();
    assert_eq!(connected.len(), PEERS);
    for peer in &connected {
        for _ in 0..LAST_BLOCK_COUNT {
            assert!(pool.send(*peer, large_block_message()));
        }
    }
    // Each has a write that waits for it: the time the node takes to make the messages is over.
    for peer in connected {
        let queued = pool.peers[&peer].outgoing.gauge();
        while !queued.awaits_the_peer_since(FLOOD_LOOK) {
            assert!(Instant::now() < deadline, "no write waits for the peer");
            thread::sleep(EVENT_LOOK);
        }
    }

    let asked_at = Instant::now();
    drop(pool);
    let waited = asked_at.elapsed();

    for (allow_reading, reading) in readers {
        allow_reading.send(()).unwrap();
        reading.join().unwrap();
    }
    assert!(waited >= LAST_MESSAGES_PATIENCE, "{waited:?}");
    // In turn, they would hold it as long as it may last.
    assert!(waited < LAST_MESSAGES_LIMIT, "{waited:?}");
}

/// What a peer that reads by drops takes at a time.
const DROP_BYTES: usize = 1024;
/// How long it waits between two drops.
const DROP_PAUSE: Duration = Duration::from_millis(5);
/// How long the threads of a peer the pool left may take to end.
const THREADS_END_LIMIT: Duration = Duration::from_secs(10);

/// A peer that reads what it is sent by drops, until the node closes or the other end of `may_stop`
/// goes.
fn spawn_reader_by_drops(listener: TcpListener, may_stop: Receiver<()>) -> JoinHandle<()> {
    thread::spawn(move || {
        let link = answer_the_pool(&listener);
        let socket = link.socket();
        let mut taken = [0_u8; DROP_BYTES];
        while may_stop.recv_timeout(DROP_PAUSE) == Err(RecvTimeoutError::Timeout) {
            // A read that timed out takes its drop at the next turn.
            if matches!((&*socket).read(&mut taken), Ok(0)) {
                return;
            }
        }
    })
}

/// A write to a peer that takes a drop now and then never reaches its own time limit, since each
/// drop is progress.
#[test]
fn breaking_a_peer_reading_by_drops_gives_its_threads_back_once_left() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (stop_reading, may_stop) = mpsc::channel();
    let reading = spawn_reader_by_drops(listener, may_stop);
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.dial(address);
    let peer = wait_until_connected(&mut pool);
    for _ in 0..LAST_BLOCK_COUNT {
        assert!(pool.send(peer, large_block_message()));
    }
    let send_buffer = pool.peers[&peer].outgoing.gauge();
    thread::sleep(EVENT_LOOK);
    assert!(send_buffer.held_bytes() > MAX_SEND_BUFFER_BYTES);

    pool.drop_peer(peer, DropCause::SendBufferFull);

    // Each of the peer's threads holds the send buffer until it is over.
    let deadline = Instant::now() + THREADS_END_LIMIT;
    while Arc::strong_count(&send_buffer) > 1 && Instant::now() < deadline {
        thread::sleep(FLOOD_LOOK);
    }
    assert_eq!(Arc::strong_count(&send_buffer), 1);
    drop(stop_reading);
    reading.join().unwrap();
}

fn some_getheaders() -> GetHeadersMessage {
    GetHeadersMessage {
        locator_version: PROTOCOL_VERSION,
        locator: BlockLocator::new(vec![some_hash()]).unwrap(),
        stop_hash: BlockHash::from_hash(Hash256::ZERO),
    }
}

/// How many `getheaders` wait in a peer's writer queue.
fn getheaders_queued(outgoing: &Receiver<crate::peer::OutgoingMessage>) -> usize {
    outgoing
        .try_iter()
        .filter(|queued| matches!(queued.message, NetworkMessage::GetHeaders(_)))
        .count()
}

/// A request unanswered holds back the next until `HEADERS_RESPONSE_TIME` has passed, and no
/// longer.
#[test]
fn derived_an_unanswered_getheaders_holds_the_next_back_for_two_minutes_exactly() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, channels) = pool.register_peer(public_node(9), ConnectionKind::Manual, None, false);
    let start = Instant::now();

    let first = pool.send_getheaders_when_due(peer, some_getheaders(), start);
    let at_two_minutes =
        pool.send_getheaders_when_due(peer, some_getheaders(), start + HEADERS_RESPONSE_TIME);
    let past_two_minutes = pool.send_getheaders_when_due(
        peer,
        some_getheaders(),
        start + HEADERS_RESPONSE_TIME + Duration::from_millis(1),
    );

    assert_eq!(
        (first, at_two_minutes, past_two_minutes),
        (true, false, true)
    );
    assert_eq!(getheaders_queued(&channels.outgoing), 2);
}

/// Once `headers` answer the request, the next leaves at once.
#[test]
fn neutral_an_answered_getheaders_holds_nothing_back() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let (peer, channels) = pool.register_peer(public_node(10), ConnectionKind::Manual, None, false);
    let start = Instant::now();

    let first = pool.send_getheaders_when_due(peer, some_getheaders(), start);
    pool.note_headers_answered(peer);
    let after_answer = pool.send_getheaders_when_due(peer, some_getheaders(), start);

    assert!(first);
    assert!(after_answer);
    assert_eq!(getheaders_queued(&channels.outgoing), 2);
}

/// The height a snapshot loaded beside the headers gives replaces the start height of the
/// connections opened from then on; a height past `i32` is announced as its largest value.
#[test]
fn inverse_an_announced_height_replaces_the_start_height() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let height_before = pool.options.start_height;

    pool.announce_start_height(935_000);
    let announced = pool.options.start_height;
    pool.announce_start_height(u32::MAX);

    assert_eq!((height_before, announced), (0, 935_000));
    assert_eq!(pool.options.start_height, i32::MAX);
}

/// The daemon's `-connect` peers are never given up, whatever ended their connection: a node
/// started while its only peer is away waits for it.
#[test]
fn passing_a_named_peer_away_keeps_its_pool_waiting_and_is_dialled_again() {
    let mut pool = PeerPool::new(
        pool_options(ChainName::Regtest),
        AddressBook::new(),
        CandidateOrder::OperatorFirst,
    );
    pool.redial_named_peers_for_ever();
    pool.spawn_peer(closed_local_address(), ConnectionKind::Manual);
    wait_until_gone(&mut pool, PeerId::for_tests(0));

    assert!(pool.has_prospects());
    let deadline = Instant::now() + Duration::from_secs(20);
    while !pool.is_running(PeerId::for_tests(1)) {
        assert!(Instant::now() < deadline, "the peer was not dialled again");
        pool.fill_connections();
        thread::sleep(Duration::from_millis(20));
    }
}

/// The ends of the peers that left stay bounded: a stranger that connects and leaves without end
/// would otherwise grow the node for ever.
#[test]
fn derived_the_peers_that_left_take_a_bounded_room() {
    let mut pool = automatic_pool(ChainName::Regtest);

    for port in 1_024..6_024_u16 {
        let address = SocketAddr::from(([203, 0, 113, 7], port));
        pool.record_drop(address, DropCause::Evicted);
    }

    assert!(pool.dropped_peers().len() <= 1_000);
    assert!(pool.last_dropped_peer().is_some());
}

/// A pool of one outbound peer, on a system that gives it `thread_count` threads.
fn pool_given_threads(thread_count: usize) -> PeerPool {
    let mut pool = PeerPool::new(
        pool_options(ChainName::Regtest),
        AddressBook::new(),
        CandidateOrder::OperatorFirst,
    );
    pool.threads = ThreadSource::giving(thread_count);
    pool
}

fn no_thread() -> DropCause {
    DropCause::Connection(ConnectionError::Connect(PeerError::NoThread {
        kind: io::ErrorKind::WouldBlock,
    }))
}

/// The system has no thread left when a stranger connects. That connection alone is closed, and the
/// pool goes on; `thread::spawn` panicked, and took the node with it.
#[test]
fn breaking_an_inbound_connection_without_a_thread_is_closed_and_the_pool_goes_on() {
    let mut pool = pool_given_threads(0);
    let bound = pool
        .listen(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 0))])
        .unwrap();
    let mut stranger = TcpStream::connect(bound.first().unwrap()).unwrap();
    stranger.set_read_timeout(Some(FAILURE_WAIT_LIMIT)).unwrap();

    let event = pool.next_event(Instant::now() + FAILURE_WAIT_LIMIT);

    let Some(PeerEvent::ConnectionFailed { error, .. }) = event else {
        panic!("the refused connection is told: {event:?}");
    };
    assert_eq!(DropCause::Connection(error), no_thread());
    assert_eq!(pool.peers.len(), 0);
    let mut byte = [0_u8; 1];
    assert_eq!(stranger.read(&mut byte).unwrap(), 0);
}

/// The same outbound: the failure is told as any other, no peer stays, and no other address is
/// tried for a moment.
#[test]
fn inverse_an_outbound_connection_without_a_thread_fails_and_pauses_the_dialling() {
    let mut pool = pool_given_threads(0);
    // Both before the call: finding one may take longer than the pool waits after a refusal.
    let (first, second) = (closed_local_address(), closed_local_address());
    pool.dial(first);

    let event = pool.next_event(Instant::now() + FAILURE_WAIT_LIMIT);
    pool.book.add_operator_address(second);
    pool.fill_connections();

    assert!(matches!(event, Some(PeerEvent::ConnectionFailed { .. })));
    let dropped = pool.dropped_peers().first().unwrap();
    assert_eq!(dropped.cause, no_thread());
    assert_eq!(dropped.discouragement, Discouragement::DisconnectOnly);
    assert_eq!(pool.peers.len(), 0);
    let later = Instant::now() + Duration::from_secs(2);
    assert!(pool.is_short_of_threads(Instant::now()));
    assert!(!pool.is_short_of_threads(later));
}

/// A peer counts as reached once its handshake is done, even when the system then refuses the thread
/// that would write to it.
#[test]
fn breaking_a_peer_left_for_want_of_a_writer_counts_as_reached() {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let address = listener.local_addr().unwrap();
    let answering = thread::spawn(move || drop(try_to_answer_the_pool(&listener)));
    // The reader takes the only thread: none is left for the writer.
    let mut pool = pool_given_threads(1);
    pool.book.add_operator_address(address);
    pool.fill_connections();

    let deadline = Instant::now() + FAILURE_WAIT_LIMIT;
    while pool.dropped_peers().is_empty() && Instant::now() < deadline {
        pool.next_event(Instant::now() + EVENT_LOOK);
    }
    answering.join().unwrap();

    assert_eq!(pool.dropped_peers().len(), 1);
    assert!(pool.address_book().is_tried(address));
}

/// The peers left since a count, where the pool keeps the last ones only: those it still has, never
/// another's.
#[test]
fn derived_the_peers_left_since_a_count_are_the_last_ones() {
    let mut pool = automatic_pool(ChainName::Regtest);
    for number in 0..1_200_u16 {
        pool.record_drop(
            SocketAddr::from(([127, 0, 0, 1], number)),
            DropCause::Evicted,
        );
    }
    let count_before = pool.dropped_count();
    pool.record_drop(public_node(1), DropCause::Evicted);
    pool.record_drop(public_node(2), DropCause::Evicted);

    let left_since: Vec<SocketAddr> = pool
        .dropped_since(count_before)
        .iter()
        .filter_map(|dropped| dropped.address.socket_address())
        .collect();

    assert_eq!(left_since, [public_node(1), public_node(2)]);
    assert_eq!(count_before, 1_200);
    assert!(pool.dropped_since(0).len() < 1_200);
    assert_eq!(pool.dropped_since(pool.dropped_count()), []);
}

/// `addnode add`: refused twice, forgotten by its text, and dialled again a minute after a round
/// that dialled it; `onetry` is dialled once and never listed.
#[test]
fn passing_an_added_node_away_is_dialled_again_a_minute_later() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let address = closed_local_address();
    let text = "node.example:18444".to_owned();
    let start = Instant::now();

    let added = pool.command_added_node(text.clone(), address, AddNodeCommand::Add);
    let again = pool.command_added_node(text.clone(), address, AddNodeCommand::Add);
    wait_until_gone(&mut pool, PeerId::for_tests(0));
    pool.dial_added_nodes_when_due(start + Duration::from_secs(30));
    let dialled_too_early = pool.peers.len();
    pool.dial_added_nodes_when_due(start + Duration::from_secs(70));
    let dialled_again = pool.peers.len();

    assert_eq!(added, Ok(()));
    assert_eq!(again, Err(PeerCommandRefusal::AlreadyAdded));
    assert_eq!((dialled_too_early, dialled_again), (0, 1));
    let listed = pool.added_node_infos();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed.first().unwrap().connection, None);
    assert_eq!(
        pool.command_added_node(text.clone(), address, AddNodeCommand::Remove),
        Ok(())
    );
    assert_eq!(
        pool.command_added_node(text, address, AddNodeCommand::Remove),
        Err(PeerCommandRefusal::NotAdded)
    );
    assert_eq!(pool.added_node_infos(), []);
}

/// A node tried once on request (`addnode onetry`) is not one of `-connect`'s, dialled for ever:
/// its connection ended, it is forgotten.
#[test]
fn neutral_a_node_tried_once_is_not_dialled_for_ever() {
    let mut pool = PeerPool::new(
        pool_options(ChainName::Regtest),
        AddressBook::new(),
        CandidateOrder::OperatorFirst,
    );
    pool.redial_named_peers_for_ever();
    pool.dial(closed_local_address());
    wait_until_gone(&mut pool, PeerId::for_tests(0));

    assert_eq!(
        pool.named_peer_due(Instant::now() + Duration::from_mins(5)),
        None
    );
}

/// Whoever opens and leaves connections writes nothing to the log, whose file would fill the disk;
/// the connections the node opens are told as before.
#[test]
fn derived_an_inbound_connection_is_told_in_the_debug_lines_only() {
    let inbound = ConnectionKind::Inbound.log_place();
    assert_eq!(inbound, (Some(LogCategory::Net), LogLevel::Debug));
    for opened in [
        ConnectionKind::OutboundFullRelay,
        ConnectionKind::BlockRelayOnly,
        ConnectionKind::Manual,
    ] {
        assert_eq!(opened.log_place(), (None, LogLevel::Info));
    }
}

/// A connected peer of `kind`, without a connection behind it.
fn connected_peer(pool: &mut PeerPool, number: u8, kind: ConnectionKind) -> PeerId {
    let (peer, _channels) = pool.register_peer(public_node(number), kind, None, false);
    pool.peers.get_mut(&peer).unwrap().is_connected = true;
    peer
}

/// A stop before the end of a handshake does not lose the anchor: the next start calls none that offers nothing.
#[test]
fn derived_an_anchor_whose_handshake_is_not_over_offers_what_the_book_heard() {
    let network_address = |last_octet| NetworkAddress::Ipv4(Ipv4Addr::new(203, 0, 114, last_octet));
    let mut pool = automatic_pool(ChainName::Mainnet);
    let told = GossipedAddress {
        time_seconds: seconds_now(),
        services: NODE_SERVICES,
        address: network_address(1),
        port: public_node(1).port(),
    };
    assert_eq!(
        pool.address_book_mut().add_gossiped_address(&told),
        AdmissionOutcome::Added
    );
    connected_peer(&mut pool, 1, ConnectionKind::BlockRelayOnly);
    connected_peer(&mut pool, 2, ConnectionKind::BlockRelayOnly);

    let anchors = pool.anchors_to_keep().unwrap();

    let services_at = |last_octet: u8| {
        let address = network_address(last_octet);
        let anchor = anchors.iter().find(|anchor| anchor.address == address);
        anchor.unwrap().services
    };
    assert_eq!(services_at(1), NODE_SERVICES);
    assert_eq!(services_at(2), ServiceFlags::NONE, "nobody told of it");
}

/// An inbound peer is sent away as any other, by its address or its number.
#[test]
fn passing_an_inbound_peer_is_sent_away_at_the_operators_request() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let first = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    let second = connected_peer(&mut pool, 2, ConnectionKind::Inbound);

    let by_address = disconnect_peer(&mut pool, &DisconnectTarget::Address(public_node(1).into()));
    let by_number = disconnect_peer(&mut pool, &DisconnectTarget::PeerNumber(second.number()));
    let again = disconnect_peer(&mut pool, &DisconnectTarget::PeerNumber(first.number()));

    assert_eq!((by_address, by_number), (Ok(()), Ok(())));
    assert_eq!(again, Err(PeerCommandRefusal::NotConnected));
    assert_eq!(pool.peers.len(), 0);
}

/// A peer that never answers our ping is left past twenty minutes, not before; one that answered
/// stays.
#[test]
fn breaking_a_peer_that_never_answers_a_ping_is_left_after_twenty_minutes() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let silent = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    let answering = connected_peer(&mut pool, 2, ConnectionKind::Inbound);
    let sent_at = Instant::now();
    for peer in [silent, answering] {
        pool.peers[&peer].traffic.note_ping_sent(sent_at);
    }
    pool.peers[&answering].traffic.note_ping_answered();

    pool.leave_silent_peers(sent_at + PING_TIMEOUT);
    assert_eq!(pool.peers.len(), 2);
    pool.leave_silent_peers(sent_at + PING_TIMEOUT + Duration::from_secs(2));

    assert_eq!(pool.all_connected_peers(), [answering]);
    let left = pool.dropped_peers().first().unwrap();
    assert_eq!(left.cause, DropCause::PingTimeout);
    assert_eq!(left.discouragement, Discouragement::DisconnectOnly);
}

/// After a night the machine slept, the intervals' clock tells of no silence and the clock of the
/// day does: a peer with whom nothing was exchanged since is left at once.
#[test]
fn breaking_a_peer_silent_by_the_clock_of_the_day_is_left_at_once() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let since_yesterday = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let lately = connected_peer(&mut pool, 2, ConnectionKind::OutboundFullRelay);
    let last_exchanges = [
        (since_yesterday, Duration::from_hours(8)),
        (lately, Duration::from_mins(19)),
    ];
    for (peer, ago) in last_exchanges {
        pool.peers[&peer].traffic.exchanged_last(ago);
    }

    pool.leave_silent_peers(Instant::now());

    assert_eq!(pool.all_connected_peers(), [lately]);
    assert_eq!(pool.dropped_peers()[0].cause, DropCause::Inactive);
}

/// A peer that reads by drops keeps its send buffer full while it goes on exchanging: it is left
/// past twenty minutes without a break.
#[test]
fn breaking_a_peer_whose_send_buffer_stays_full_is_left_after_twenty_minutes() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let by_drops = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    let downloading = connected_peer(&mut pool, 2, ConnectionKind::Inbound);
    for peer in [by_drops, downloading] {
        let buffer = pool.peers[&peer].outgoing.gauge();
        buffer.add(MAX_SEND_BUFFER_BYTES + 1);
    }
    pool.peers[&downloading].outgoing.gauge().remove(1);
    let filled_at = pool.peers[&by_drops].outgoing.paused_since().unwrap();

    pool.leave_silent_peers(filled_at + FULL_SEND_BUFFER_TIMEOUT);
    assert_eq!(pool.peers.len(), 2);
    pool.leave_silent_peers(filled_at + FULL_SEND_BUFFER_TIMEOUT + Duration::from_secs(2));

    assert_eq!(pool.all_connected_peers(), [downloading]);
    let left = pool.dropped_peers().first().unwrap();
    assert_eq!(left.cause, DropCause::SendBufferFull);
    assert_eq!(left.discouragement, Discouragement::DisconnectOnly);
}

/// Each keeps back the end of a block of four megabytes: past what the node gives them all, the oldest leave their places, and those who began
/// last keep theirs. A peer that the node called is not counted: it was asked for what it sends.
#[test]
fn breaking_messages_that_never_end_hold_a_bounded_memory() {
    const BLOCK_BYTES: usize = 4_000_000;
    let mut pool = automatic_pool(ChainName::Regtest);
    let called = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let callers: Vec<PeerId> = (2..42)
        .map(|number| connected_peer(&mut pool, number, ConnectionKind::Inbound))
        .collect();
    for peer in callers.iter().chain([&called]) {
        let traffic = &pool.peers[peer].traffic;
        traffic.note_unfinished(BLOCK_BYTES / 2, LastMessage::Ended);
        traffic.note_unfinished(BLOCK_BYTES, LastMessage::GoesOn);
    }

    pool.leave_silent_peers(Instant::now());

    let kept_count = MOST_UNFINISHED_BYTES / BLOCK_BYTES;
    let mut kept: Vec<PeerId> = callers[callers.len() - kept_count..].to_vec();
    kept.push(called);
    let mut connected = pool.all_connected_peers();
    kept.sort_unstable();
    connected.sort_unstable();
    assert_eq!(connected, kept);
    let is_told = |left: &DroppedPeer| left.cause == DropCause::UnfinishedMessage;
    assert!(pool.dropped_peers().iter().all(is_told));
}

/// Below that memory, a slow peer has all its time; and one whose message ended holds nothing.
#[test]
fn neutral_messages_under_way_that_fit_disturb_nobody() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let callers: Vec<PeerId> = (1..40)
        .map(|number| connected_peer(&mut pool, number, ConnectionKind::Inbound))
        .collect();
    for (position, peer) in callers.iter().enumerate() {
        let traffic = &pool.peers[peer].traffic;
        traffic.note_unfinished(4_000_000, LastMessage::Ended);
        if position >= 32 {
            traffic.note_unfinished(0, LastMessage::Ended);
        }
    }

    pool.leave_silent_peers(Instant::now());

    assert_eq!(pool.all_connected_peers().len(), callers.len());
}

/// No ping leaves while one awaits its answer: sent again, it would hide how long the peer has said
/// nothing.
#[test]
fn neutral_no_second_ping_leaves_while_one_awaits_its_answer() {
    let now = Instant::now();
    let nonce = PingNonce(7);
    let mut pings = PingState {
        next_at: now + PING_INTERVAL,
        outstanding: Some((nonce, now.into())),
    };
    let past_the_interval = now + PING_INTERVAL * 2;

    assert!(pings.due_at(past_the_interval) > past_the_interval);
    assert_eq!(pings.judge_pong(PingNonce(8)).ok(), None);
    assert!(pings.outstanding.is_some());
    assert!(pings.judge_pong(nonce).is_ok());
    assert_eq!(pings.due_at(past_the_interval), now + PING_INTERVAL);
}

/// A `pong` that does not read ends the wait without a round trip.
#[test]
fn inverse_an_unreadable_pong_ends_the_wait_without_a_round_trip() {
    let now = Instant::now();
    let mut pings = PingState {
        next_at: now,
        outstanding: Some((PingNonce(7), now.into())),
    };

    assert_eq!(pings.judge_pong(UNREADABLE_PONG).ok(), None);

    assert!(pings.outstanding.is_none());
}

/// The peer that gave the last transaction is told apart by the eviction, and in what the node says
/// of its peers.
#[test]
fn derived_a_peer_that_gave_a_transaction_is_known_to_the_eviction() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let giver = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    let silent = connected_peer(&mut pool, 2, ConnectionKind::Inbound);

    pool.record_novel_transaction(giver);

    let time_of = |peer: PeerId| {
        let candidate = pool.candidate_of(peer, &pool.peers[&peer]);
        candidate.last_transaction_time_seconds
    };
    assert!(time_of(giver) > 0);
    assert_eq!(time_of(silent), 0);
}

/// Block `position` of a small generated chain, as a download asks for it, and its bytes.
fn generated_block(position: usize) -> (CopiedBlock, Vec<u8>) {
    let chain = generate_chain(131, 20, 4, &[]);
    let payload = chain.blocks[position].clone();
    let block = CopiedBlock {
        chain: ChainName::Regtest,
        height: chain.first_height + u32::try_from(position).unwrap(),
        block_hash: header_hash_of(&payload).unwrap(),
    };
    (block, payload)
}

/// `peer` sends `payload` as a block, as its thread would hand it over.
fn send_block(pool: &PeerPool, peer: PeerId, payload: Vec<u8>) {
    let event = PeerEvent::Block { peer, payload };
    pool.events_sender.send(event).unwrap();
}

/// A slow peer's block was asked of another, which gave it: once the download is over, the slow
/// one's copy comes, and costs it nothing.
#[test]
fn neutral_a_copy_owed_to_a_download_that_is_over_is_dropped_and_its_sender_kept() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let slow = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let (owed, payload) = generated_block(1);
    pool.expect_late_copy(slow, owed);

    send_block(&pool, slow, payload);

    assert!(pool.next_event(Instant::now() + EVENT_LOOK).is_none());
    assert!(pool.is_running(slow));
}

/// The late copy is a mutated one: its sender is left, as if it came in time.
#[test]
fn inverse_a_mutated_copy_owed_to_a_download_that_is_over_leaves_its_sender() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let hostile = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let (owed, mut payload) = generated_block(1);
    pool.expect_late_copy(hostile, owed);
    *payload.last_mut().unwrap() ^= 1;

    send_block(&pool, hostile, payload);

    assert!(pool.next_event(Instant::now() + EVENT_LOOK).is_none());
    assert!(!pool.is_running(hostile));
    let cause = &pool.dropped_peers().last().unwrap().cause;
    assert!(matches!(cause, DropCause::MutatedBlock(_)), "{cause:?}");
}

/// The loop has been away for long, and its next work is due: what the pool settles by itself takes one event of it, not
/// all those that wait.
#[test]
fn breaking_what_the_pool_settles_by_itself_does_not_hold_the_loop_past_its_time() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let busy = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let (owed, payload) = generated_block(1);
    pool.expect_late_copy(busy, owed);
    send_block(&pool, busy, payload);
    for nonce in 1..=3 {
        let event = PeerEvent::PingInTurn {
            peer: busy,
            nonce: PingNonce(nonce),
        };
        pool.events_sender.send(event).unwrap();
    }

    let mut left_after_each_look = Vec::new();
    for _ in 0..2 {
        assert!(pool.next_event(Instant::now()).is_none());
        left_after_each_look.push(pool.event_turns.len());
    }

    assert_eq!(left_after_each_look, [3, 2]);
}

/// A peer sends a payment, then a ping at once: both wait when the payment is put off. The pong says that the payment was
/// judged, and leaves after that alone; the other peers have theirs meanwhile.
#[test]
fn breaking_a_ping_behind_a_payment_put_off_is_answered_once_it_is_judged() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let [(giver, to_giver), (other, to_other)] = [1, 2].map(|number| {
        let kind = ConnectionKind::OutboundFullRelay;
        let (peer, channels) = pool.register_peer(public_node(number), kind, None, false);
        pool.peers.get_mut(&peer).unwrap().is_connected = true;
        (peer, channels)
    });
    let pong_count = |channels: &super::PeerChannels| {
        let sent = channels.outgoing.try_iter();
        let pongs = sent.filter(|sent| matches!(sent.message, NetworkMessage::Pong(_)));
        pongs.count()
    };
    let payment = TransactionRelayMessage::Transaction(vec![0; 100]);
    let charge_bytes = pool.put_message_off(giver, &payment);
    for peer in [giver, other] {
        let nonce = PingNonce(7);
        let ping = PeerEvent::PingInTurn { peer, nonce };
        pool.events_sender.send(ping).unwrap();
    }

    assert!(pool.next_event(Instant::now() + EVENT_LOOK).is_none());
    let before = (pong_count(&to_giver), pong_count(&to_other));
    pool.take_message_put_off(giver, charge_bytes);
    assert!(pool.next_event(Instant::now() + EVENT_LOOK).is_none());
    let after = (pong_count(&to_giver), pong_count(&to_other));

    assert_eq!((before, after), ((0, 1), (1, 0)));
}

/// Only that block, from that peer, once: any other is handed over as before.
#[test]
fn breaking_a_block_never_owed_is_still_handed_over() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let slow = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let other = connected_peer(&mut pool, 2, ConnectionKind::OutboundFullRelay);
    let (owed, owed_payload) = generated_block(1);
    let (_another, another_payload) = generated_block(2);
    pool.expect_late_copy(slow, owed);
    let mut handed_over = Vec::new();

    send_block(&pool, other, owed_payload.clone());
    send_block(&pool, slow, another_payload.clone());
    send_block(&pool, slow, owed_payload.clone());
    send_block(&pool, slow, owed_payload.clone());
    while let Some(event) = pool.next_event(Instant::now() + EVENT_LOOK) {
        if let PeerEvent::Block { peer, payload } = event {
            handed_over.push((peer, payload));
        }
    }

    let expected = [
        (other, owed_payload.clone()),
        (slow, another_payload),
        (slow, owed_payload),
    ];
    assert_eq!(handed_over, expected);
}

/// With the network off, nothing is dialled: neither what the node draws for itself nor what it is told.
#[test]
fn breaking_a_node_whose_network_is_off_dials_no_one() {
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.set_network_active(false);
    for requested in [
        RequestedConnection::FullRelay,
        RequestedConnection::BlockRelayOnly,
        RequestedConnection::Feeler,
    ] {
        let told =
            pool.open_requested_connection(public_node(1), requested, TransportChoice::V1Plaintext);
        assert_eq!(told, Ok(()));
    }
    assert_eq!(pool.peers.len(), 0);
    assert_eq!(pool.feelers.in_progress, None);

    // Its peers all there, a node tries the addresses it knows.
    connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    connected_peer(&mut pool, 2, ConnectionKind::BlockRelayOnly);
    connected_peer(&mut pool, 3, ConnectionKind::BlockRelayOnly);
    let long_after = Instant::now() + Duration::from_hours(24);
    assert!(!pool.is_feeler_due(long_after));
    pool.is_network_off = false;
    assert!(pool.is_feeler_due(long_after));
}

/// `-maxconnections=0`, or a total that the lasting connections fill: nobody is called to see whether he is there.
#[test]
fn breaking_a_total_without_room_for_it_calls_no_feeler() {
    let mut pool = automatic_pool(ChainName::Regtest);
    connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    connected_peer(&mut pool, 2, ConnectionKind::BlockRelayOnly);
    connected_peer(&mut pool, 3, ConnectionKind::BlockRelayOnly);
    let long_after = Instant::now() + Duration::from_hours(24);

    for (max_connections, is_due) in [(0, false), (3, false), (4, true), (200, true)] {
        pool.network.limits = ConnectionLimits::from_max_connections(max_connections).0;

        assert_eq!(pool.is_feeler_due(long_after), is_due, "{max_connections}");
    }
}

/// Past its count of peers, the pool tries one more at a time: a full-relay one while the tip may
/// be stale, a block-relay-only one when its round comes; none beside a feeler.
#[test]
fn derived_one_more_connection_at_a_time_is_tried_past_the_count() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let now = Instant::now();
    let long_after = now + Duration::from_hours(24);
    connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    connected_peer(&mut pool, 2, ConnectionKind::BlockRelayOnly);
    connected_peer(&mut pool, 3, ConnectionKind::BlockRelayOnly);
    assert_eq!(pool.take_extra_outbound_kind(long_after), None);

    pool.try_extra_full_relay_peer(ExtraFullRelay::Wanted);
    pool.feelers.in_progress = Some(public_node(9).into());
    assert_eq!(pool.take_extra_outbound_kind(now), None);
    pool.feelers.in_progress = None;
    let extra = pool.take_extra_outbound_kind(now);
    assert_eq!(extra, Some(ConnectionKind::OutboundFullRelay));
    connected_peer(&mut pool, 4, ConnectionKind::OutboundFullRelay);
    assert_eq!(pool.take_extra_outbound_kind(now), None);
    let too_many = pool.peers_past_the_target(ConnectionKind::OutboundFullRelay);
    assert_eq!(too_many.len(), 2);

    pool.drop_peer(too_many[1].peer, DropCause::OneTooMany);
    pool.try_extra_full_relay_peer(ExtraFullRelay::NotWanted);
    pool.start_extra_block_relay_peers(Duration::from_mins(5), now);
    let in_its_round = pool.take_extra_outbound_kind(long_after);
    assert_eq!(in_its_round, Some(ConnectionKind::BlockRelayOnly));
    assert_eq!(pool.take_extra_outbound_kind(long_after), None);
}

/// The peer tried past the count, and the one of a network without any, are of the total too: none is called when the lasting
/// connections fill it.
#[test]
fn breaking_a_total_without_room_for_it_calls_no_peer_past_the_count() {
    for (max_connections, is_called) in [(0, false), (10, false), (11, true), (200, true)] {
        let mut pool = pool_with_its_usual_peers(max_connections, 8);
        let now = Instant::now();
        let long_after = now + Duration::from_hours(24);
        let ipv6_node: SocketAddr = "[2a01:4f8::1]:8333".parse().unwrap();
        pool.book.add_seed_address(ipv6_node);

        pool.schedule_next_network_round_at(now);
        let on_a_network_without_any = pool.next_connection(long_after);
        pool.start_extra_block_relay_peers(Duration::from_mins(5), now);
        let for_blocks_alone = pool.take_extra_outbound_kind(long_after);
        pool.try_extra_full_relay_peer(ExtraFullRelay::Wanted);
        let on_a_stale_tip = pool.take_extra_outbound_kind(long_after);

        let called = [
            on_a_network_without_any.is_some(),
            for_blocks_alone.is_some(),
            on_a_stale_tip.is_some(),
        ];
        assert_eq!(called, [is_called; 3], "{max_connections}");
    }
}

/// With its eight peers on one network, the pool looks for one more on a network it reaches and has
/// no peer on, when its round comes, and none once it has one there.
#[test]
fn passing_a_network_without_a_peer_gets_one_past_the_count() {
    let mut options = pool_options(ChainName::Regtest);
    options.outbound_peers = super::DEFAULT_OUTBOUND_PEERS;
    let mut pool = PeerPool::new(options, AddressBook::new(), CandidateOrder::Random);
    let now = Instant::now();
    let long_after = now + Duration::from_hours(24);
    for number in 1..=8 {
        connected_peer(&mut pool, number, ConnectionKind::OutboundFullRelay);
    }
    connected_peer(&mut pool, 9, ConnectionKind::BlockRelayOnly);
    connected_peer(&mut pool, 10, ConnectionKind::BlockRelayOnly);
    let ipv6_node: SocketAddr = "[2a01:4f8::1]:8333".parse().unwrap();
    pool.book.add_seed_address(public_node(11));

    pool.schedule_next_network_round_at(now);
    assert_eq!(pool.next_connection(long_after), None);
    pool.book.add_seed_address(ipv6_node);
    assert_eq!(pool.next_connection(now), None);
    let wanted = pool.next_connection(long_after).unwrap();

    assert_eq!(wanted.kind, ConnectionKind::OutboundFullRelay);
    assert_eq!(
        wanted.network,
        Some(crate::peer_endpoint::PeerNetwork::Ipv6)
    );
    pool.register_silent_peer(ipv6_node, wanted.kind);
    pool.schedule_next_network_round_at(now);
    assert_eq!(pool.next_connection(long_after), None);
}

/// A pool that picks its peers as a node does, of whose total of `max_connections` the operator wants `outbound_peers`; the usual
/// peers are there, as many as fit.
fn pool_with_its_usual_peers(max_connections: u32, outbound_peers: u32) -> PeerPool {
    let mut options = pool_options(ChainName::Regtest);
    options.outbound_peers = super::DEFAULT_OUTBOUND_PEERS;
    let mut pool = PeerPool::new(options, AddressBook::new(), CandidateOrder::Random);
    let (limits, _) = ConnectionLimits::from_max_connections(max_connections);
    pool.network.limits = limits.with_outbound_full_relay(outbound_peers);
    let usual_count = limits.outbound_full_relay().try_into().unwrap();
    for number in 1..=usual_count {
        connected_peer(&mut pool, number, ConnectionKind::OutboundFullRelay);
    }
    let blocks_only_count: u8 = limits.block_relay_only().try_into().unwrap();
    for number in 1..=blocks_only_count {
        connected_peer(
            &mut pool,
            usual_count + number,
            ConnectionKind::BlockRelayOnly,
        );
    }
    pool
}

/// The node picks as many peers as it would alone: those it is told to add are chosen by one person, and protect it less.
#[test]
fn neutral_a_node_that_the_operator_adds_takes_the_place_of_none() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let now = Instant::now();
    connected_peer(&mut pool, 1, ConnectionKind::Manual);

    for number in 2..=4 {
        let missing = pool.next_connection(now).unwrap();
        connected_peer(&mut pool, number, missing.kind);
    }

    assert_eq!(pool.next_connection(now), None);
    let full_relay = pool.automatic_peers(ConnectionKind::OutboundFullRelay);
    let blocks_alone = pool.automatic_peers(ConnectionKind::BlockRelayOnly);
    assert_eq!((full_relay.len(), blocks_alone.len()), (1, 2));
}

/// The peers past the usual count wait for the word of the follower, then are kept as the others are.
#[test]
fn passing_the_outbound_peers_asked_for_are_called_once_the_node_is_at_the_tip() {
    let mut pool = pool_with_its_usual_peers(200, 10);
    let now = Instant::now();
    assert_eq!(pool.next_connection(now), None);

    pool.call_more_peers();

    for number in [21, 22] {
        let wanted = pool.next_connection(now).unwrap();
        assert_eq!(wanted.kind, ConnectionKind::OutboundFullRelay);
        connected_peer(&mut pool, number, wanted.kind);
    }
    assert_eq!(pool.next_connection(now), None);
    let too_many_of = |held: &PeerPool| {
        let past_the_target = held.peers_past_the_target(ConnectionKind::OutboundFullRelay);
        past_the_target.len()
    };
    assert_eq!(too_many_of(&pool), 0);
    connected_peer(&mut pool, 23, ConnectionKind::OutboundFullRelay);
    assert_eq!(too_many_of(&pool), 11);
}

#[test]
fn neutral_without_more_peers_asked_for_the_tip_calls_none() {
    let mut pool = pool_with_its_usual_peers(200, 8);

    pool.call_more_peers();

    assert_eq!(pool.next_connection(Instant::now()), None);
    let too_many = pool.peers_past_the_target(ConnectionKind::OutboundFullRelay);
    assert_eq!(too_many, []);
}

/// The operator's total comes first: the node calls no more than it, whatever the tip.
#[test]
fn breaking_no_peer_is_called_past_the_connections_allowed() {
    let mut pool = pool_with_its_usual_peers(3, 18);
    assert_eq!(pool.peers.len(), 3);
    assert_eq!(pool.next_connection(Instant::now()), None);

    pool.call_more_peers();

    assert_eq!(pool.next_connection(Instant::now()), None);
}

/// A network without a peer still gets one past the count, and no sooner than the count is reached.
#[test]
fn derived_with_more_peers_a_network_without_any_still_gets_one() {
    let mut pool = pool_with_its_usual_peers(200, 9);
    let now = Instant::now();
    let long_after = now + Duration::from_hours(24);
    let ipv6_node: SocketAddr = "[2a01:4f8::1]:8333".parse().unwrap();
    pool.book.add_seed_address(ipv6_node);
    pool.schedule_next_network_round_at(now);
    pool.call_more_peers();
    let missing = pool.next_connection(long_after).unwrap();
    assert_eq!(missing.network, None);
    connected_peer(&mut pool, 21, missing.kind);

    let wanted = pool.next_connection(long_after).unwrap();

    let ipv6 = crate::peer_endpoint::PeerNetwork::Ipv6;
    assert_eq!(wanted.network, Some(ipv6));
}

/// A node anyone can reach, seen `age_seconds` ago.
fn gossiped_node(last_octet: u8, age_seconds: u32) -> GossipedAddress {
    GossipedAddress {
        time_seconds: seconds_now() - age_seconds,
        services: NODE_SERVICES,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(8, 8, 4, last_octet)),
        port: 8_333,
    }
}

/// The addresses that wait for `peer`, taken as its next message.
fn addresses_waiting_for(pool: &mut PeerPool, peer: PeerId) -> Vec<GossipedAddress> {
    let relay = &mut pool.peers.get_mut(&peer).unwrap().address_relay;
    let long_after = Instant::now() + Duration::from_hours(1);
    relay
        .take_due_message(long_after, || Duration::ZERO)
        .map_or_else(Vec::new, AddressMessage::into_addresses)
}

/// Addresses told by a peer are learnt, and the recent ones go on to the others: never back to
/// who told them, nor to a peer that only relays blocks.
#[test]
fn passing_addresses_told_by_a_peer_are_learnt_and_passed_on() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let teller = connected_peer(&mut pool, 1, ConnectionKind::OutboundFullRelay);
    let others = [
        connected_peer(&mut pool, 2, ConnectionKind::OutboundFullRelay),
        connected_peer(&mut pool, 3, ConnectionKind::Manual),
    ];
    let blocks_only = connected_peer(&mut pool, 4, ConnectionKind::BlockRelayOnly);
    let (recent, old) = (gossiped_node(1, 60), gossiped_node(2, 3_600));
    let told = vec![recent.clone(), old];

    pool.take_addresses(teller, &told, &told);

    assert_eq!(pool.book.candidate_count(), 2);
    for other in others {
        let waiting = addresses_waiting_for(&mut pool, other);
        assert_eq!((waiting.len(), &waiting[0]), (1, &recent), "{other}");
    }
    for silent in [teller, blocks_only] {
        assert_eq!(addresses_waiting_for(&mut pool, silent), []);
    }
}

/// A peer that only relays blocks tells no address, and neither does one that left.
#[test]
fn breaking_addresses_told_by_a_peer_that_relays_blocks_only_are_ignored() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let blocks_only = connected_peer(&mut pool, 1, ConnectionKind::BlockRelayOnly);
    let other = connected_peer(&mut pool, 2, ConnectionKind::OutboundFullRelay);
    let told = [gossiped_node(1, 60)];

    pool.take_addresses(blocks_only, &told, &told);
    assert_eq!(pool.book.candidate_count(), 0);
    pool.drop_peer(blocks_only, DropCause::OperatorRequest);
    pool.take_addresses(blocks_only, &told, &told);

    // The peer's own address goes back to the book, and nothing else.
    assert_eq!(pool.book.candidate_count(), 1);
    assert_eq!(addresses_waiting_for(&mut pool, other), []);
}

/// Asked for addresses, the node answers a peer that came to it, once; never one it went to.
#[test]
fn inverse_addresses_are_given_once_to_an_inbound_peer_that_asks() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let source = IpAddr::from([203, 0, 114, 9]);
    for last_octet in 1..=50 {
        let known = gossiped_node(last_octet, 60);
        pool.book.add_address_heard_from(&known, source);
    }
    let inbound = connected_peer(&mut pool, 1, ConnectionKind::Inbound);
    let outbound = connected_peer(&mut pool, 2, ConnectionKind::OutboundFullRelay);

    pool.answer_getaddr(outbound);
    pool.answer_getaddr(inbound);
    let first_answer = addresses_waiting_for(&mut pool, inbound);
    pool.answer_getaddr(inbound);

    assert!(
        (1..50).contains(&first_answer.len()),
        "a part of what it knows"
    );
    assert_eq!(addresses_waiting_for(&mut pool, inbound), []);
    assert_eq!(addresses_waiting_for(&mut pool, outbound), []);
}

fn send_compact(high_bandwidth_byte: u8) -> SendCompactMessage {
    SendCompactMessage {
        high_bandwidth_byte,
        version: 2,
    }
}

/// A peer asks for blocks at once, then not any more; any other word than these two ends its
/// connection.
#[test]
fn breaking_an_unknown_way_to_send_blocks_ends_the_connection() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let peer = connected_peer(&mut pool, 1, ConnectionKind::Inbound);

    pool.take_send_compact(peer, &send_compact(1));
    let at_once = pool.compact_state_of(peer).unwrap().wants_high_bandwidth;
    pool.take_send_compact(peer, &send_compact(0));
    let not_any_more = pool.compact_state_of(peer).unwrap().wants_high_bandwidth;
    pool.take_send_compact(peer, &send_compact(2));

    assert!(at_once);
    assert!(!not_any_more);
    assert_eq!(pool.compact_state_of(peer), None);
    let last_cause = &pool.dropped_peers.last().unwrap().cause;
    assert_eq!(
        *last_cause,
        DropCause::InvalidSendCompact {
            high_bandwidth_byte: 2
        }
    );
}

/// Four peers in turn give the node its newest block: the three last ones are asked for the next
/// at once, the first is not any more; a peer without compact blocks is never asked.
#[test]
fn derived_the_three_last_to_give_a_block_are_asked_for_the_next_at_once() {
    let mut pool = automatic_pool(ChainName::Regtest);
    // Held to the end: a peer whose channels are gone has left.
    let registered = [1, 2, 3, 4, 5].map(|number| {
        let kind = ConnectionKind::OutboundFullRelay;
        pool.register_peer(public_node(number), kind, None, false)
    });
    let [peers @ .., without] = registered.each_ref().map(|(peer, _channels)| *peer);
    for peer in peers {
        pool.take_send_compact(peer, &send_compact(0));
    }

    for peer in peers.into_iter().chain([without]) {
        pool.select_high_bandwidth_announcer(peer);
    }

    let is_asked = |peer| pool.compact_state_of(peer).unwrap().is_our_announcer;
    assert_eq!(peers.map(is_asked), [false, true, true, true]);
    assert!(!is_asked(without));
}

/// The handshake of a peer is over, and the event that says so waits behind others: the peer counts from the moment the pool is asked
/// to look, and its event is handed over all the same, once.
#[test]
fn inverse_a_peer_noted_before_its_turn_is_handed_over_once_in_its_turn() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let peer = pool.register_silent_peer(public_node(1), ConnectionKind::OutboundFullRelay);
    pool.end_handshake_of(peer, PeerHandshake::for_tests(public_node(1)));
    assert_eq!(pool.all_connected_peers(), []);

    for _ in 0..2 {
        pool.note_who_just_connected();
        assert_eq!(pool.all_connected_peers(), [peer]);
    }

    let mut handed_over = Vec::new();
    while let Some(event) = pool.next_event(Instant::now() + EVENT_LOOK) {
        handed_over.push(event);
    }
    assert!(
        matches!(&handed_over[..], [PeerEvent::Connected { peer: connected, .. }] if *connected == peer),
        "{handed_over:?}"
    );
}

/// Three peers an hour ahead say nothing yet of the clock of the node, which waits for five: each counts once, though it was noted
/// before its turn and handed over in it.
#[test]
fn neutral_the_clock_of_a_peer_noted_before_its_turn_counts_once() {
    const AHEAD_SECONDS: i64 = 3_600;
    let mut pool = automatic_pool(ChainName::Regtest);
    for number in 1..=3 {
        let address = public_node(number);
        let peer = pool.register_silent_peer(address, ConnectionKind::OutboundFullRelay);
        let mut handshake = PeerHandshake::for_tests(address);
        handshake.their_version.timestamp_seconds += AHEAD_SECONDS;
        pool.end_handshake_of(peer, handshake);
    }

    pool.note_who_just_connected();
    while pool.next_event(Instant::now() + EVENT_LOOK).is_some() {}

    assert_eq!(pool.all_connected_peers().len(), 3);
    assert_eq!(pool.peer_clocks.median_seconds(), 0);
}

/// An operator who saw the node answer a new peer asks for the peers: his request comes before the event of the peer, and the peer
/// is there all the same.
#[test]
fn breaking_a_request_handed_over_before_a_new_peer_finds_it_connected() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let peer = pool.register_silent_peer(public_node(1), ConnectionKind::OutboundFullRelay);
    pool.end_handshake_of(peer, PeerHandshake::for_tests(public_node(1)));
    let request = PeerEvent::Local(Box::new(LocalRequest::ClockMoved));
    pool.events_sender.send(request).unwrap();

    let first = pool.next_event(Instant::now() + FAILURE_WAIT_LIMIT);

    assert!(matches!(first, Some(PeerEvent::Local(_))), "{first:?}");
    assert!(pool.handshake_of(peer).is_some());
    assert_eq!(pool.all_connected_peers(), [peer]);
}

/// A peer still saying who it is is not one to tell anything to.
#[test]
fn neutral_a_peer_whose_handshake_goes_on_is_not_noted() {
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.register_silent_peer(public_node(1), ConnectionKind::OutboundFullRelay);

    pool.note_who_just_connected();

    assert_eq!(pool.all_connected_peers(), []);
}
