//! The line of the node falls and comes back: who is called again, and when a silence is only a silence.

use std::net::SocketAddr;

use super::*;
use crate::chain::ChainName;
use crate::peer_pool::tests::automatic_pool;

const REACHED: AddressReach = AddressReach::Reached;
const NOT_REACHED: AddressReach = AddressReach::NotReached;
const LONG: Option<Duration> = Some(Duration::from_secs(60));
const SPEAKS: Option<Duration> = Some(Duration::from_secs(1));

fn seconds(count: u64) -> Duration {
    Duration::from_secs(count)
}

/// A line whose peers are silent from `start` on, and the calls that follow at each turn.
#[test]
fn passing_two_calls_that_fail_then_one_that_is_answered_have_the_silent_called_again() {
    let start = Instant::now();
    let mut line = FallenLine::default();

    assert_eq!(line.look(LONG, start), LineStep::CallOne(0));
    assert_eq!(line.note_call(NOT_REACHED), LineStep::Nothing);
    assert_eq!(line.look(LONG, start + seconds(1)), LineStep::Nothing);
    assert_eq!(line.look(LONG, start + seconds(2)), LineStep::CallOne(1));
    assert_eq!(line.note_call(NOT_REACHED), LineStep::Nothing);
    assert_eq!(line.look(LONG, start + seconds(4)), LineStep::CallOne(2));

    assert_eq!(line.note_call(REACHED), LineStep::CallThemAgain);
}

/// The peers have nothing to say on a quiet chain: nobody is left, and the node calls more and more rarely.
#[test]
fn breaking_a_silence_on_a_line_that_is_well_leaves_nobody_and_is_waited_for_longer() {
    let mut now = Instant::now();
    let mut line = FallenLine::default();
    let mut waits = Vec::new();
    for _ in 0..10 {
        let patience = line.patience;
        let just_before = patience.saturating_sub(seconds(1));
        assert_eq!(line.look(Some(just_before), now), LineStep::Nothing);
        assert_eq!(line.look(Some(patience), now), LineStep::CallOne(0));
        assert_eq!(line.note_call(REACHED), LineStep::Nothing);
        waits.push(patience.as_secs());
        now += patience;
    }

    assert_eq!(waits, [10, 20, 40, 80, 160, 320, 640, 1_200, 1_200, 1_200]);
}

/// One peer that takes no second call is no line that fell.
#[test]
fn breaking_one_call_refused_does_not_condemn_the_line() {
    let start = Instant::now();
    let mut line = FallenLine::default();
    line.look(LONG, start);
    line.note_call(NOT_REACHED);
    line.look(LONG, start + seconds(2));

    assert_eq!(line.note_call(REACHED), LineStep::Nothing);
}

/// A peer that speaks by itself says that the line is back as well as a call does; and that it never fell, when no call failed.
#[test]
fn inverse_a_peer_that_speaks_first_ends_the_doubt() {
    let start = Instant::now();
    let mut fallen = FallenLine::default();
    for turn in 0..3 {
        fallen.look(LONG, start + seconds(2 * turn));
        fallen.note_call(NOT_REACHED);
    }
    let mut quiet = FallenLine::default();
    quiet.look(LONG, start);

    let once_back = fallen.look(SPEAKS, start + seconds(6));
    let never_fallen = quiet.look(SPEAKS, start + seconds(1));

    assert_eq!(once_back, LineStep::CallThemAgain);
    assert_eq!(never_fallen, LineStep::Nothing);
    // A call that ends after the doubt says nothing any more.
    assert_eq!(quiet.note_call(NOT_REACHED), LineStep::Nothing);
}

/// The clock of the peers is of whole seconds, and a look is made once in each.
#[test]
fn derived_the_peers_are_looked_at_once_a_second() {
    let start = Instant::now();
    let mut line = FallenLine::default();
    let mut look_count = 0;
    for tenth in 0..50 {
        if line.is_look_due(start + Duration::from_millis(100 * tenth)) {
            look_count += 1;
        }
    }

    assert_eq!(look_count, 5);
}

/// Nothing listens there: a call is refused at once, and leaves this computer never.
fn closed_local_address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn pool_with_silent_peers(silent_count: u16, speaking_count: u16) -> PeerPool {
    let mut pool = automatic_pool(ChainName::Regtest);
    for number in 1..=silent_count + speaking_count {
        let kind = if number <= 2 {
            ConnectionKind::BlockRelayOnly
        } else {
            ConnectionKind::OutboundFullRelay
        };
        let peer = pool.register_connected_peer(closed_local_address(number), kind);
        let ago = if number <= silent_count {
            seconds(60)
        } else {
            Duration::ZERO
        };
        pool.peers[&peer].traffic.exchanged_last(ago);
    }
    pool
}

fn kinds_and_places(pool: &PeerPool) -> Vec<(ConnectionKind, PeerEndpoint)> {
    let mut held: Vec<_> = pool
        .peers
        .values()
        .map(|running| (running.kind, running.address))
        .collect();
    held.sort_by_key(|(_, address)| address.port());
    held
}

/// Those that still say nothing are left, and called again where they were and as they were; whoever speaks already stays.
#[test]
fn passing_the_silent_are_called_again_at_the_same_places_and_the_others_stay() {
    let mut pool = pool_with_silent_peers(3, 2);
    let before = kinds_and_places(&pool);
    let called = pool.called_peers();
    let speaking: Vec<PeerId> = called
        .iter()
        .filter(|one| one.silence < LEAST_SILENCE)
        .map(|one| one.peer)
        .collect();

    pool.call_the_silent_again(&called);

    assert_eq!(kinds_and_places(&pool), before);
    assert_eq!(speaking.len(), 2);
    assert!(speaking.iter().all(|peer| pool.peers.contains_key(peer)));
    let left = pool.dropped_peers();
    assert_eq!(left.len(), 3);
    assert!(left.iter().all(|one| one.cause == DropCause::LineFell));
}

/// Three peers silent together may all have nothing to say, and one that speaks is enough: nobody is called.
#[test]
fn neutral_too_few_peers_or_one_that_speaks_call_nobody() {
    for (silent_count, speaking_count) in [(3, 0), (5, 1)] {
        let mut pool = pool_with_silent_peers(silent_count, speaking_count);

        pool.tend_the_line(Instant::now());

        assert!(pool.fallen_line.doubt.is_none());
        assert!(pool.feelers.in_progress.is_none());
    }
}

/// From the silence to the call, by the pool itself: the call takes the place of a feeler, and is no feeler of the book.
#[test]
fn derived_a_call_to_try_the_line_is_not_counted_among_the_feelers() {
    let mut pool = pool_with_silent_peers(5, 0);

    pool.tend_the_line(Instant::now());

    assert!(pool.feelers.in_progress.is_some());
    let give_up_at = Instant::now() + seconds(30);
    while pool.feelers.in_progress.is_some() && Instant::now() < give_up_at {
        pool.take_feeler_outcomes();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(pool.feeler_counts().failed, 0);
    let doubt = pool.fallen_line.doubt.unwrap();
    assert_eq!((doubt.call_count, doubt.failure_count), (1, 1));
}

/// A node that keeps to the peers of its operator calls nobody by itself, not even to try its line.
#[test]
fn neutral_a_node_told_whom_to_call_does_not_try_its_line() {
    let mut pool = pool_with_silent_peers(5, 0);
    pool.candidate_order = CandidateOrder::OperatorFirst;

    pool.tend_the_line(Instant::now());

    assert!(pool.fallen_line.doubt.is_none());
    assert!(pool.feelers.in_progress.is_none());
}
