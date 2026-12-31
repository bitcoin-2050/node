//! When the node offers to reconcile payments, what it makes of an offer, and what it forgets.

use super::*;

const PROTOCOL_VERSION: i32 = 70_017;
const SALT: u64 = 2;

fn terms() -> ConnectionTerms {
    ConnectionTerms {
        opened_by: OpenedBy::ThePeer,
        common_version: PROTOCOL_VERSION,
        our_relay: TransactionRelayMode::Enabled,
        their_relay: RelayField::Present(1),
    }
}

fn allowed() -> Reconciliation {
    let mut reconciliation = Reconciliation::default();
    reconciliation.allow();
    reconciliation
}

/// A connection where the node made its offer.
fn offered() -> Reconciliation {
    let mut reconciliation = allowed();
    assert!(reconciliation.is_to_offer(terms()));
    reconciliation
}

#[test]
fn passing_two_sides_that_offer_it_agree() {
    let mut reconciliation = offered();

    let later_version = offer_payload(RECONCILIATION_VERSION + 1, SALT);

    assert_eq!(reconciliation.take_offer(&later_version), Ok(true));
    assert!(!reconciliation.is_to_forget(true));
}

/// Nothing is offered by a node that was not asked to, nor where no payment goes, nor to a peer too old.
#[test]
fn neutral_the_node_offers_it_only_where_payments_go_both_ways() {
    let too_old = ConnectionTerms {
        common_version: LEAST_PROTOCOL_VERSION - 1,
        ..terms()
    };
    let blocks_alone = ConnectionTerms {
        our_relay: TransactionRelayMode::Disabled,
        ..terms()
    };
    let our_payments_alone = ConnectionTerms {
        our_relay: TransactionRelayMode::OursAlone,
        ..terms()
    };
    let unwanted = ConnectionTerms {
        their_relay: RelayField::Present(0),
        ..terms()
    };

    assert!(!Reconciliation::default().is_to_offer(terms()));
    for terms in [too_old, blocks_alone, our_payments_alone, unwanted] {
        assert!(!allowed().is_to_offer(terms), "{terms:?}");
    }
}

/// Each fault has its own words: the same as those of the other nodes, which programs look for.
#[test]
fn breaking_an_offer_out_of_the_rules_says_why_the_peer_is_left() {
    let offer = offer_payload(RECONCILIATION_VERSION, SALT);
    let mut twice = offered();
    twice.take_offer(&offer).unwrap();
    let mut blocks_alone = allowed();
    blocks_alone.is_to_offer(ConnectionTerms {
        our_relay: TransactionRelayMode::Disabled,
        ..terms()
    });
    let mut unwanted = allowed();
    unwanted.is_to_offer(ConnectionTerms {
        their_relay: RelayField::Present(0),
        ..terms()
    });

    assert_eq!(
        twice.take_offer(&offer),
        Err(ReconciliationRefusal::SaidTwice)
    );
    assert_eq!(
        offered().take_offer(&offer_payload(0, SALT)),
        Err(ReconciliationRefusal::NoSuchVersion)
    );
    assert_eq!(
        blocks_alone.take_offer(&offer),
        Err(ReconciliationRefusal::WeTakeNoPayment)
    );
    assert_eq!(
        unwanted.take_offer(&offer),
        Err(ReconciliationRefusal::TheyTakeNoPayment)
    );
}

/// What was agreed goes when the peer does not name payments by `wtxid`, or made no offer.
#[test]
fn inverse_what_is_not_agreed_on_both_sides_is_forgotten() {
    let mut without_wtxid = offered();
    without_wtxid
        .take_offer(&offer_payload(RECONCILIATION_VERSION, SALT))
        .unwrap();

    assert!(without_wtxid.is_to_forget(false));
    assert!(offered().is_to_forget(true));
    assert!(!allowed().is_to_forget(true));
}

/// An offer is a version of four bytes and a salt of eight; a shorter one is passed over, and the peer kept.
#[test]
fn derived_an_offer_is_twelve_bytes_and_a_shorter_one_is_passed_over() {
    let offer = offer_payload(RECONCILIATION_VERSION, SALT);

    assert_eq!(offer, [1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(offered().take_offer(&offer[..11]), Ok(false));
}
