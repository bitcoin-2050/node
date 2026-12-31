//! Which peer leaves when there is one too many: the scene that nodes check it on. Where it comes from is in the `NOTICE` file at the
//! root.

use std::net::SocketAddr;
use std::time::Duration;

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::onion_address::OnionAddress;
use crate::outbound_upkeep::{
    OutboundCandidate, OutboundTimings, block_relay_peer_to_leave, full_relay_peer_to_leave,
};
use crate::peer_endpoint::{OnionEndpoint, PeerEndpoint};
use crate::peer_pool::tests::automatic_pool;
use crate::peer_pool::{ConnectionKind, DEFAULT_OUTBOUND_PEERS, PeerId, PeerPool};

const TIMINGS: OutboundTimings = OutboundTimings::EXPECTED;
const FULL_RELAY: ConnectionKind = ConnectionKind::OutboundFullRelay;
const BLOCK_RELAY: ConnectionKind = ConnectionKind::BlockRelayOnly;
/// Three blocks late, and a second: every peer has had its time by then.
const STALE_AFTER: Duration = Duration::from_secs(3 * 600 + 1);

fn internet_peer(pool: &mut PeerPool, number: u8, kind: ConnectionKind) -> PeerId {
    pool.register_connected_peer(SocketAddr::from(([8, 8, number, 1], 8333)), kind)
}

fn onion_service(number: u8) -> PeerEndpoint {
    PeerEndpoint::Onion(OnionEndpoint {
        address: OnionAddress::from_public_key([number; 32]),
        port: 8333,
    })
}

/// The peer that leaves at `now`, of those of `kind`; none is asked for a block, and none has shown a chain as good as the node's.
fn peer_to_leave(pool: &PeerPool, kind: ConnectionKind, now: Instant) -> Option<PeerId> {
    let mut candidates = Vec::new();
    for found in pool.peers_past_the_target(kind) {
        candidates.push(OutboundCandidate {
            peer: found.peer,
            connected_at: found.connected_at,
            last_block_seconds: found.last_block_seconds,
            last_announcement_seconds: found.last_announcement_seconds,
            is_spared: found.is_alone_on_its_network,
            has_blocks_in_flight: false,
        });
    }
    if kind == BLOCK_RELAY {
        block_relay_peer_to_leave(&candidates, now, &TIMINGS)
    } else {
        full_relay_peer_to_leave(&candidates, now, &TIMINGS)
    }
}

/// Eight peers stay; the ninth leaves, unless it brought a block since: then the one before it. A peer alone behind Tor stays, and a second one
/// there does not.
#[test]
fn breaking_the_last_of_too_many_peers_leaves_unless_it_brought_a_block() {
    let mut pool = automatic_pool(ChainName::Regtest);
    pool.options.outbound_peers = DEFAULT_OUTBOUND_PEERS;
    let mut peers = Vec::new();
    for number in 1..=8 {
        peers.push(internet_peer(&mut pool, number, FULL_RELAY));
    }
    let late = Instant::now() + STALE_AFTER;
    assert_eq!(peer_to_leave(&pool, FULL_RELAY, late), None);

    peers.push(internet_peer(&mut pool, 9, FULL_RELAY));
    assert_eq!(peer_to_leave(&pool, FULL_RELAY, late), Some(peers[8]));
    pool.note_block_announcement(peers[8]);
    assert_eq!(peer_to_leave(&pool, FULL_RELAY, late), Some(peers[7]));

    pool.register_connected_peer(onion_service(1), FULL_RELAY);
    assert_eq!(peer_to_leave(&pool, FULL_RELAY, late), Some(peers[7]));
    let second_service = pool.register_connected_peer(onion_service(2), FULL_RELAY);
    assert_eq!(peer_to_leave(&pool, FULL_RELAY, late), Some(second_service));
}

/// Of the peers that give blocks alone, the third leaves once it has had thirty seconds, unless it brought a block since.
#[test]
fn breaking_a_third_peer_of_blocks_alone_leaves_after_thirty_seconds() {
    let mut pool = automatic_pool(ChainName::Regtest);
    let _first = internet_peer(&mut pool, 1, BLOCK_RELAY);
    let second = internet_peer(&mut pool, 2, BLOCK_RELAY);
    let late = Instant::now() + STALE_AFTER;
    assert_eq!(peer_to_leave(&pool, BLOCK_RELAY, late), None);

    let before = Instant::now();
    let third = internet_peer(&mut pool, 3, BLOCK_RELAY);
    let after = Instant::now();

    assert_eq!(peer_to_leave(&pool, BLOCK_RELAY, before), None);
    let in_its_time = after + Duration::from_secs(30);
    assert_eq!(peer_to_leave(&pool, BLOCK_RELAY, in_its_time), Some(third));
    let running = pool.peers.get_mut(&third).unwrap();
    running.facts.last_block_time_seconds = 1;
    assert_eq!(peer_to_leave(&pool, BLOCK_RELAY, in_its_time), Some(second));
}
