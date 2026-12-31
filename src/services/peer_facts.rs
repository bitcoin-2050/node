//! What the interfaces read of the peers, from the pool, whoever holds it: the sync during the
//! initial download, the follower after it.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050_p2p::message::ServiceFlags;
use bitcoin2050_p2p::transport::TransportKind;

use crate::clock::Instant;
use crate::handshake::shown_user_agent;
use crate::misbehaviour::DropCause;
use crate::peer_pool::{ConnectionKind, OpeningPeer, PeerId, PeerOnErrand, PeerPool};
use crate::services::requests::{
    DisconnectTarget, PeerCommandRefusal, PeerRelayRoles, PeerSummary, RelayPeerFacts,
};
use crate::tx_relay::TransactionRelay;

/// The transport of a connection whose peer has not shown yet which one it speaks.
const TRANSPORT_NOT_SHOWN_YET: &str = "detecting";

/// The heights of the blocks in flight from each peer, in the order they were asked, and those of the headers whose work is
/// counted before any is kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InFlightHeights {
    by_peer: HashMap<PeerId, Vec<u32>>,
    counted_by_peer: HashMap<PeerId, u32>,
}

impl InFlightHeights {
    /// No block in flight from any peer: the header sync's, which asks for none.
    #[must_use]
    pub fn none() -> InFlightHeights {
        InFlightHeights::default()
    }

    /// Records that the block at `height` is in flight from `peer`, after the blocks recorded for
    /// it before.
    pub fn push(&mut self, peer: PeerId, height: u32) {
        self.by_peer.entry(peer).or_default().push(height);
    }

    /// Records that the work of the headers of `peer` is counted up to `height`.
    pub fn note_counted(&mut self, peer: PeerId, height: u32) {
        self.counted_by_peer.insert(peer, height);
    }

    /// The height up to which the work of the headers of `peer` is counted, when it is.
    #[must_use]
    pub fn counted_height_of(&self, peer: PeerId) -> Option<u32> {
        self.counted_by_peer.get(&peer).copied()
    }

    /// The heights in flight from `peer`, in the order they were asked.
    #[must_use]
    pub fn heights_of(&self, peer: PeerId) -> &[u32] {
        self.by_peer.get(&peer).map_or(&[], Vec::as_slice)
    }
}

/// Every peer whose connection is open, as `getpeerinfo` shows it, in the order of its connection, with what `relay`
/// keeps of it when the transaction relay runs, and the heights `in_flight` says it is asked for.
#[must_use]
pub fn peer_summaries_of(
    pool: &PeerPool,
    relay: Option<&TransactionRelay>,
    in_flight: &InFlightHeights,
) -> Vec<PeerSummary> {
    let mut summaries = Vec::new();
    for pool_summary in pool.peer_summaries() {
        let handshake = &pool_summary.handshake;
        let version = &handshake.their_version;
        let announcements = pool.announcements_of(pool_summary.peer).unwrap_or_default();
        summaries.push(PeerSummary {
            peer_number: pool_summary.peer.number(),
            address: pool_summary.address,
            dialled_name: pool_summary.dialled_name.clone(),
            protocol_version: version.protocol_version,
            user_agent: shown_user_agent(&version.user_agent),
            services: version.services.bits(),
            relays_transactions: pool_summary.relays_transactions,
            last_announced_block: announcements.last_announced_block,
            last_header_sent: announcements.last_header_sent,
            is_inbound: !pool_summary.kind.is_outbound(),
            connection_type: connection_type_name(pool_summary.kind),
            transport_protocol_type: transport_name(handshake.transport),
            session_id: handshake
                .session_id
                .map_or_else(String::new, |session| session.to_hex()),
            traffic: pool_summary.traffic.clone(),
            seen_as: pool_summary.seen_as,
            connected_at_seconds: unix_seconds_at(pool_summary.connected_at),
            time_offset_seconds: pool_summary.time_offset_seconds,
            last_block_seconds: pool_summary.last_block_seconds,
            last_transaction_seconds: pool_summary.last_transaction_seconds,
            last_ping: pool_summary.last_ping,
            min_ping: pool_summary.min_ping,
            roles: PeerRelayRoles {
                is_high_bandwidth_to: pool_summary.compact.is_our_announcer,
                is_high_bandwidth_from: pool_summary.compact.wants_high_bandwidth,
                is_address_relay_enabled: pool_summary.is_address_relay_enabled,
                high_bandwidth_from_since_seconds: pool_summary.chose_us_since_seconds,
                high_bandwidth_to_since_seconds: pool_summary.we_chose_since_seconds,
            },
            relay: relay
                .and_then(|relay| relay.peer_facts(pool_summary.peer))
                .unwrap_or_default(),
            in_flight_heights: in_flight.heights_of(pool_summary.peer).to_vec(),
            counted_headers_height: in_flight.counted_height_of(pool_summary.peer),
            announced_by: None,
        });
    }
    for opening in pool.opening_peers() {
        summaries.push(opening_peer_summary(opening));
    }
    for called in pool.peers_on_errands() {
        summaries.push(summary_of_a_peer_on_errand(called));
    }
    for summary in &mut summaries {
        let host = summary.address.host();
        summary.announced_by = pool.address_book().announcing_network_of(host);
    }
    summaries.sort_by_key(|summary| summary.peer_number);
    summaries
}

/// A peer that has not said who it is: what the connection tells by itself, and nothing in the place of the rest.
fn opening_peer_summary(opening: OpeningPeer) -> PeerSummary {
    let session = opening.transport.and_then(|spoken| spoken.session_id);
    PeerSummary {
        peer_number: opening.peer.number(),
        address: opening.address,
        dialled_name: opening.dialled_name,
        protocol_version: 0,
        user_agent: String::new(),
        services: ServiceFlags::NONE.bits(),
        relays_transactions: false,
        last_announced_block: None,
        last_header_sent: None,
        is_inbound: !opening.kind.is_outbound(),
        connection_type: connection_type_name(opening.kind),
        transport_protocol_type: opening.transport.map_or(TRANSPORT_NOT_SHOWN_YET, |spoken| {
            transport_name(spoken.kind)
        }),
        session_id: session.map_or_else(String::new, |session| session.to_hex()),
        traffic: opening.traffic,
        seen_as: None,
        connected_at_seconds: unix_seconds_at(opening.connected_at),
        time_offset_seconds: 0,
        last_block_seconds: 0,
        last_transaction_seconds: 0,
        last_ping: None,
        min_ping: None,
        roles: PeerRelayRoles::default(),
        relay: RelayPeerFacts::default(),
        in_flight_heights: Vec::new(),
        counted_headers_height: None,
        announced_by: None,
    }
}

/// A peer called for one thing: what it said of itself, if it did, and nothing of what the node never asks it.
fn summary_of_a_peer_on_errand(called: PeerOnErrand) -> PeerSummary {
    let opening = OpeningPeer {
        peer: called.peer,
        address: called.address,
        dialled_name: called.dialled_name,
        kind: ConnectionKind::OutboundFullRelay,
        transport: called.transport,
        traffic: called.traffic,
        connected_at: called.connected_at,
    };
    let unknown = PeerSummary {
        connection_type: called.errand.name(),
        ..opening_peer_summary(opening)
    };
    let Some(version) = called.their_version else {
        return unknown;
    };
    PeerSummary {
        protocol_version: version.protocol_version,
        user_agent: shown_user_agent(&version.user_agent),
        services: version.services.bits(),
        ..unknown
    }
}

/// The peer `target` names among those whose connection is open, inbound or not, the last one found when several match.
#[must_use]
pub fn find_peer(pool: &PeerPool, target: &DisconnectTarget) -> Option<PeerId> {
    let mut found: Option<PeerId> = None;
    for peer in pool.peers_with_an_open_connection() {
        let matches = match target {
            // A peer dialled by its name is known by it, as `getpeerinfo` shows it.
            DisconnectTarget::Address(address) => {
                pool.address_of(peer) == Some(*address) && pool.dialled_name_of(peer).is_none()
            }
            DisconnectTarget::Name(name) => pool.dialled_name_of(peer) == Some(name),
            DisconnectTarget::PeerNumber(number) => peer.number() == *number,
        };
        if matches {
            found = Some(peer);
        }
    }
    found
}

/// `disconnectnode` on `pool` alone: the peer found and dropped at the operator's request.
///
/// # Errors
///
/// [`PeerCommandRefusal::NotConnected`]: no connected peer matches.
pub fn disconnect_peer(
    pool: &mut PeerPool,
    target: &DisconnectTarget,
) -> Result<(), PeerCommandRefusal> {
    let peer = find_peer(pool, target).ok_or(PeerCommandRefusal::NotConnected)?;
    pool.drop_peer(peer, DropCause::OperatorRequest);
    Ok(())
}

fn connection_type_name(kind: ConnectionKind) -> &'static str {
    match kind {
        ConnectionKind::OutboundFullRelay => "outbound-full-relay",
        ConnectionKind::BlockRelayOnly => "block-relay-only",
        ConnectionKind::Manual => "manual",
        ConnectionKind::Inbound => "inbound",
    }
}

fn transport_name(transport: TransportKind) -> &'static str {
    match transport {
        TransportKind::V1Plaintext => "v1",
        TransportKind::V2Encrypted => "v2",
    }
}

/// `instant` in seconds since 1970, by the clock now and the time gone since.
fn unix_seconds_at(instant: Instant) -> u64 {
    seconds_of_wall_time_before(crate::clock::now(), instant.elapsed())
}

/// The second, since 1970, of the wall time `elapsed` before `now`.
fn seconds_of_wall_time_before(now: SystemTime, elapsed: Duration) -> u64 {
    let wall_time = now.checked_sub(elapsed).unwrap_or(UNIX_EPOCH);
    wall_time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod wall_time_tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::seconds_of_wall_time_before;

    /// A time `whole_seconds` and `milliseconds` after 1970.
    fn time_after_1970(whole_seconds: u64, milliseconds: u64) -> std::time::SystemTime {
        UNIX_EPOCH + Duration::from_secs(whole_seconds) + Duration::from_millis(milliseconds)
    }

    #[test]
    fn passing_a_whole_number_of_seconds_before_gives_that_second() {
        let second = seconds_of_wall_time_before(time_after_1970(1_000, 0), Duration::from_secs(3));

        assert_eq!(second, 997);
    }

    /// Connected at 998.950, asked at 1,000.900: 1.950 s gone. The seconds of each taken apart gave
    /// 1,000 - 1 = 999, a second after the connection's own.
    #[test]
    fn breaking_fractions_that_cross_a_second_do_not_round_into_the_next_one() {
        let second =
            seconds_of_wall_time_before(time_after_1970(1_000, 900), Duration::from_millis(1_950));

        assert_eq!(second, 998);
    }

    #[test]
    fn neutral_no_time_gone_gives_the_second_of_now() {
        let second = seconds_of_wall_time_before(time_after_1970(1_000, 999), Duration::ZERO);

        assert_eq!(second, 1_000);
    }

    /// A time before 1970, which a clock set back could give, reads as 1970 itself.
    #[test]
    fn inverse_more_time_gone_than_since_1970_reads_as_1970() {
        let second = seconds_of_wall_time_before(time_after_1970(5, 0), Duration::from_secs(10));

        assert_eq!(second, 0);
    }

    /// Whatever the fractions, the second of the connection is never after the second of a receive
    /// that came after it: `conntime` never passes `lastrecv`.
    #[test]
    fn derived_the_connection_second_never_passes_a_later_receive_second() {
        for connected_milliseconds in (0..1_000).step_by(37) {
            for gone_milliseconds in (0..3_000).step_by(53) {
                let connected = time_after_1970(998, connected_milliseconds);
                let received = connected + Duration::from_millis(1);
                let now = connected + Duration::from_millis(gone_milliseconds + 1);
                let elapsed = now.duration_since(connected).unwrap();
                let received_second = received.duration_since(UNIX_EPOCH).unwrap().as_secs();

                let connected_second = seconds_of_wall_time_before(now, elapsed);

                assert!(
                    connected_second <= received_second,
                    "{connected_milliseconds} {gone_milliseconds}"
                );
            }
        }
    }
}

#[cfg(test)]
mod in_flight_tests {
    use super::InFlightHeights;
    use crate::peer_pool::PeerId;

    /// The heights pushed for a peer come back in the order they were pushed, apart from another
    /// peer's.
    #[test]
    fn passing_heights_in_flight_are_kept_per_peer_in_the_order_pushed() {
        let mut heights = InFlightHeights::none();
        heights.push(PeerId::for_tests(1), 935_002);
        heights.push(PeerId::for_tests(2), 935_001);
        heights.push(PeerId::for_tests(1), 935_000);

        assert_eq!(
            heights.heights_of(PeerId::for_tests(1)),
            &[935_002, 935_000]
        );
        assert_eq!(heights.heights_of(PeerId::for_tests(2)), &[935_001]);
    }

    /// A peer never recorded, the header sync's every peer included, has no block in flight.
    #[test]
    fn neutral_a_peer_never_recorded_has_no_height_in_flight() {
        let heights = InFlightHeights::none();

        assert_eq!(heights.heights_of(PeerId::for_tests(7)), &[] as &[u32]);
    }
}
