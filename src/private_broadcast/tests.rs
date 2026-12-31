//! What is planned for each payment, whom it is given to, and when one more is asked.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050_primitives::Transaction;

use super::{Addition, FIRST_PEERS, MOST_PAYMENTS, MOST_PEERS, PrivateBroadcast, PrivatePayment};
use crate::mempool::package::PackageTransaction;
use crate::peer_endpoint::PeerEndpoint;
use crate::peer_pool::PeerId;

const SECOND: Duration = Duration::from_secs(1);
const DAY: Duration = Duration::from_hours(24);

fn start() -> SystemTime {
    UNIX_EPOCH + 20_000 * DAY
}

/// Payments told apart by their lock time.
fn payment(lock_time: u32) -> PrivatePayment {
    let transaction = Transaction {
        version: 2,
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time,
    };
    PrivatePayment::new(PackageTransaction {
        transaction,
        raw_bytes: Vec::new(),
    })
}

/// Sends a payment that the node did not have.
fn send(broadcast: &PrivateBroadcast, payment: PrivatePayment) {
    assert_eq!(broadcast.add(payment, start()), Addition::Added);
}

fn address() -> PeerEndpoint {
    SocketAddr::from(([8, 8, 8, 8], 8_333)).into()
}

/// Gives a payment to the peer `number` at `now`; its lock time.
fn give(broadcast: &PrivateBroadcast, number: u64, now: SystemTime) -> Option<u32> {
    let picked = broadcast.pick_for(PeerId::for_tests(number), address(), now)?;
    Some(picked.payment.transaction.lock_time)
}

fn give_to_the_first_peers(broadcast: &PrivateBroadcast, first_number: u64) {
    for number in first_number..first_number + FIRST_PEERS as u64 {
        broadcast.note_connection_open();
        assert!(give(broadcast, number, start()).is_some());
    }
}

#[test]
fn passing_a_payment_is_given_to_three_peers_then_to_nobody() {
    let broadcast = PrivateBroadcast::default();
    assert_eq!(broadcast.add(payment(1), start()), Addition::Added);
    assert_eq!(broadcast.wanted_connections(), FIRST_PEERS);

    give_to_the_first_peers(&broadcast, 1);

    assert_eq!(broadcast.wanted_connections(), 0);
    assert_eq!(give(&broadcast, 9, start()), None);
    let progress = broadcast.progress().remove(0);
    assert_eq!(progress.recipients.len(), FIRST_PEERS);
    assert_eq!(progress.attempts_left(), MOST_PEERS - FIRST_PEERS);
}

#[test]
fn passing_a_payment_that_does_not_come_back_is_given_to_one_more() {
    let broadcast = PrivateBroadcast::default();
    let wtxid = payment(1).wtxid;
    send(&broadcast, payment(1));
    give_to_the_first_peers(&broadcast, 1);
    let taken_at = start() + 10 * SECOND;
    broadcast.note_taken_by(PeerId::for_tests(2), taken_at);

    assert!(broadcast.late_payments(taken_at + 60 * SECOND).is_empty());
    assert_eq!(broadcast.late_payments(taken_at + 61 * SECOND).len(), 1);
    assert!(broadcast.plan_one_more_peer(&wtxid));

    assert_eq!(broadcast.wanted_connections(), 1);
    assert_eq!(give(&broadcast, 9, taken_at), Some(1));
}

/// Nobody took it: the peers may be slow, and are given longer.
#[test]
fn neutral_a_payment_that_no_peer_took_waits_longer() {
    let broadcast = PrivateBroadcast::default();
    send(&broadcast, payment(1));
    give_to_the_first_peers(&broadcast, 1);

    assert!(broadcast.late_payments(start() + 300 * SECOND).is_empty());
    assert_eq!(broadcast.late_payments(start() + 301 * SECOND).len(), 1);
}

#[test]
fn breaking_past_the_most_payments_one_more_is_refused_and_none_is_forgotten() {
    let broadcast = PrivateBroadcast::default();
    let most = u32::try_from(MOST_PAYMENTS).unwrap();
    for lock_time in 0..most {
        assert_eq!(broadcast.add(payment(lock_time), start()), Addition::Added);
    }

    assert_eq!(broadcast.add(payment(most), start()), Addition::NoRoom);
    assert_eq!(broadcast.add(payment(0), start()), Addition::AlreadyThere);
    assert_eq!(broadcast.progress().len(), MOST_PAYMENTS);

    assert_eq!(broadcast.abort(payment(1).txid.as_hash()).len(), 1);
    assert_eq!(broadcast.add(payment(most), start()), Addition::Added);
}

/// It came back after the first peer: the two others are told all the same, or their connections would say that somebody
/// learnt that it had.
#[test]
fn neutral_a_payment_that_came_back_is_still_given_to_the_peers_planned() {
    let broadcast = PrivateBroadcast::default();
    let wtxid = payment(1).wtxid;
    send(&broadcast, payment(1));
    assert!(give(&broadcast, 1, start()).is_some());

    assert!(broadcast.settle(&wtxid));

    assert!(broadcast.progress().is_empty());
    assert!(broadcast.late_payments(start() + 1_000 * SECOND).is_empty());
    assert_eq!(give(&broadcast, 2, start()), Some(1));
    assert_eq!(give(&broadcast, 3, start()), Some(1));
    assert_eq!(give(&broadcast, 4, start()), None);
    assert!(!broadcast.plan_one_more_peer(&wtxid));
}

#[test]
fn inverse_a_payment_aborted_is_given_to_nobody_and_its_connections_are_spared() {
    let broadcast = PrivateBroadcast::default();
    send(&broadcast, payment(1));
    send(&broadcast, payment(2));
    broadcast.note_connection_open();
    assert!(give(&broadcast, 1, start()).is_some());

    let stopped = broadcast.abort(payment(1).wtxid.as_hash());

    assert_eq!(stopped.len(), 1);
    assert_eq!(broadcast.wanted_connections(), FIRST_PEERS);
    assert_eq!(give(&broadcast, 2, start()), Some(2));
    assert!(broadcast.abort(payment(1).wtxid.as_hash()).is_empty());
}

/// Settled and over, it makes room, and may be sent again as a new one.
#[test]
fn inverse_a_payment_that_is_over_can_be_sent_again() {
    let broadcast = PrivateBroadcast::default();
    let wtxid = payment(1).wtxid;
    send(&broadcast, payment(1));
    give_to_the_first_peers(&broadcast, 1);
    broadcast.settle(&wtxid);
    broadcast.note_left(PeerId::for_tests(1));
    broadcast.note_left(PeerId::for_tests(2));
    assert_eq!(broadcast.add(payment(1), start()), Addition::AlreadyThere);

    broadcast.note_left(PeerId::for_tests(3));

    assert_eq!(broadcast.add(payment(1), start()), Addition::Added);
    assert_eq!(broadcast.wanted_connections(), FIRST_PEERS);
}

/// The payment that the fewest peers have goes first, so that a late one does not wait for those before it.
#[test]
fn derived_the_payment_given_to_the_fewest_peers_goes_first() {
    let broadcast = PrivateBroadcast::default();
    send(&broadcast, payment(1));
    assert!(give(&broadcast, 1, start()).is_some());
    send(&broadcast, payment(2));

    assert_eq!(give(&broadcast, 2, start()), Some(2));
    // One peer each: the one told the longest ago.
    broadcast.note_taken_by(PeerId::for_tests(2), start());
    assert_eq!(give(&broadcast, 3, start() + SECOND), Some(1));
}

/// Two connections for the same payment never go past what is planned, and a peer that leaves too early is replaced only
/// while a payment waits.
#[test]
fn derived_a_connection_is_replaced_only_while_a_payment_waits() {
    let broadcast = PrivateBroadcast::default();
    broadcast.replace_connection();
    assert_eq!(broadcast.wanted_connections(), 0);

    send(&broadcast, payment(1));
    broadcast.note_connection_open();
    broadcast.replace_connection();
    assert_eq!(broadcast.wanted_connections(), FIRST_PEERS);
}
