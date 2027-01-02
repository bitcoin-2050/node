//! When the operator's seed nodes are asked, and asked again.

use std::time::Duration;

use super::{FetchOutcome, SEED_NODE_INTERVAL, SEED_NODE_RETRY_INTERVAL};
use crate::address::GossipedAddress;
use crate::address_book::sources::AddressSource;
use crate::chain::ChainName;
use crate::clock::{Instant, seconds_now};
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::peer::PeerError;
use crate::peer_directions::NodeToDial;
use crate::peer_endpoint::{PeerEndpoint, PeerHost};
use crate::peer_pool::tests::automatic_pool;
use crate::peer_pool::{ConnectionError, ConnectionKind, PeerPool};

const FIRST: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
const SECOND: &str = "8.8.8.8";
/// Longer than a test takes between two of its lines.
const MARGIN: Duration = Duration::from_secs(30);

fn seed_node(text: &str) -> NodeToDial {
    NodeToDial::parse(text, 8_333).unwrap()
}

/// The seed node the pool asks at `now`, if it asks one.
fn asked_at(pool: &mut PeerPool, now: Instant) -> Option<NodeToDial> {
    pool.ask_next_seed_node_when_due(now);
    pool.address_fetches.waiting.pop_front()
}

fn answer(
    pool: &mut PeerPool,
    target: &NodeToDial,
    told: Result<Vec<GossipedAddress>, ConnectionError>,
) {
    let target = target.clone();
    pool.take_fetch_outcome(&FetchOutcome { target, told });
}

fn nothing() -> Result<Vec<GossipedAddress>, ConnectionError> {
    Err(ConnectionError::Connect(PeerError::NoWayToOnions))
}

/// The only seed node of a node, asked while the proxy was starting, is not lost.
#[test]
fn passing_a_seed_node_that_told_nothing_is_asked_again_later() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let only = seed_node(FIRST);
    pool.ask_seed_nodes(vec![only.clone()]);
    let start = Instant::now();
    assert_eq!(asked_at(&mut pool, start), Some(only.clone()));

    answer(&mut pool, &only, nothing());

    assert_eq!(asked_at(&mut pool, start + SEED_NODE_INTERVAL), None);
    let later = start + SEED_NODE_RETRY_INTERVAL + MARGIN;
    assert_eq!(asked_at(&mut pool, later), Some(only));
}

/// Those never asked come before one that told nothing, even when its time has come.
#[test]
fn inverse_a_seed_node_never_asked_comes_before_one_asked_again() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    pool.ask_seed_nodes(vec![seed_node(FIRST), seed_node(SECOND)]);
    let start = Instant::now();
    let first_asked = asked_at(&mut pool, start).unwrap();
    answer(&mut pool, &first_asked, nothing());

    let later = start + SEED_NODE_RETRY_INTERVAL + MARGIN;
    let second_asked = asked_at(&mut pool, later).unwrap();
    let third_asked = asked_at(&mut pool, later + SEED_NODE_INTERVAL).unwrap();

    assert_ne!(second_asked, first_asked);
    assert_eq!(third_asked, first_asked);
}

/// One that told its addresses is asked once, as a DNS seed is by this path.
#[test]
fn neutral_a_seed_node_that_answered_is_left_alone() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let only = seed_node(FIRST);
    pool.ask_seed_nodes(vec![only.clone()]);
    let start = Instant::now();
    assert_eq!(asked_at(&mut pool, start), Some(only.clone()));

    answer(&mut pool, &only, Ok(Vec::new()));
    answer(&mut pool, &seed_node("seed.example"), nothing());

    let later = start + SEED_NODE_RETRY_INTERVAL + MARGIN;
    assert_eq!(asked_at(&mut pool, later), None);
}

/// A node cut from the others by its operator asks nobody, and asks once it is let back.
#[test]
fn breaking_a_node_whose_network_is_off_asks_no_seed_node() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let only = seed_node(FIRST);
    pool.ask_seed_nodes(vec![only.clone()]);
    let start = Instant::now();

    pool.set_network_active(false);
    assert_eq!(asked_at(&mut pool, start), None);

    pool.set_network_active(true);
    assert_eq!(asked_at(&mut pool, start), Some(only));
}

/// A book whose every address is being called has nothing left to give, and is not empty for that: the seed node waits its turn.
#[test]
fn derived_addresses_being_called_have_the_seed_node_wait() {
    let mut pool = automatic_pool(ChainName::Mainnet);
    let only = seed_node(SECOND);
    pool.ask_seed_nodes(vec![only.clone()]);
    // The addresses of the last run come after the options of the node.
    let called = std::net::SocketAddr::from(([9, 9, 9, 9], 8_333));
    pool.register_silent_peer(called, ConnectionKind::OutboundFullRelay);

    let start = Instant::now();
    assert_eq!(asked_at(&mut pool, start), None);
    let later = start + SEED_NODE_INTERVAL + MARGIN;
    assert_eq!(asked_at(&mut pool, later), Some(only));
}

/// What a node asked for addresses tells is noted as told by it: by its address, or by its name where it is known by that alone.
#[test]
fn passing_an_address_is_noted_as_told_by_the_node_that_was_asked() {
    const NAME: &str = "seed.example";
    let by_its_address = AddressSource::Host(PeerHost::of_text(SECOND).unwrap());
    for (asked, expected) in [
        (SECOND, by_its_address),
        (NAME, AddressSource::of_name(NAME)),
    ] {
        let mut pool = automatic_pool(ChainName::Mainnet);
        let told: PeerEndpoint = "9.9.9.9:8333".parse().unwrap();
        let gossiped = GossipedAddress {
            time_seconds: seconds_now(),
            services: REQUIRED_PEER_SERVICES,
            address: told.network_address(),
            port: told.port(),
        };

        answer(&mut pool, &seed_node(asked), Ok(vec![gossiped]));

        assert_eq!(pool.book.source_of(&told), expected, "{asked}");
    }
}
