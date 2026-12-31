//! Tests of whom the relay asks for a transaction, when, and what it remembers of a refusal, in
//! the five families.

use std::time::Duration;

use bitcoin2050_p2p::message::{InventoryEntry, NetworkMessage, ServiceFlags};
use bitcoin2050_primitives::{Hash256, Transaction, Witness};

use super::download::{
    GETDATA_TX_INTERVAL, MAX_PEER_TX_ANNOUNCEMENTS, MAX_PEER_TX_REQUEST_IN_FLIGHT,
    OVERLOADED_PEER_TX_DELAY, TXID_RELAY_DELAY,
};
use super::incoming::RelayContext;
use super::tests::{peer_info, relay_with_two_peers, sent_to, wtxid_entry};
use super::{
    BloomFilterCommand, MSG_TX, MSG_WITNESS_TX, MSG_WTX, RelayAction, RelayDisconnection,
    RelayPeerInfo, TransactionRelay, TransactionRelayMessage,
};
use crate::clock::Instant;
use crate::mempool::Mempool;
use crate::mempool::options::MempoolOptions;
use crate::peer_permissions::{PeerPermissions, UsualRelaying};
use crate::peer_pool::PeerId;
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, bytes_of, confirmed_outpoint, context_on, output_of,
    spending,
};

const AT_ONCE: Duration = Duration::ZERO;
/// Later than the longest wait before a request.
const PAST_EVERY_WAIT: Duration = Duration::from_secs(10);
const ONE_SECOND: Duration = Duration::from_secs(1);

/// The relay with two peers, over a chain of three coins, and a clock the test moves.
struct Scene {
    chain: TestChain,
    mempool: Mempool,
    relay: TransactionRelay,
    first: PeerId,
    second: PeerId,
    start: Instant,
}

impl Scene {
    fn new() -> Scene {
        let (relay, first, second) = relay_with_two_peers();
        Scene {
            chain: TestChain::with_coins(3),
            mempool: Mempool::new(MempoolOptions::default()),
            relay,
            first,
            second,
            start: Instant::now(),
        }
    }

    /// `message` of `peer`, `after` the start.
    fn take(
        &mut self,
        peer: PeerId,
        message: TransactionRelayMessage,
        after: Duration,
    ) -> Vec<RelayAction> {
        let mut context = RelayContext {
            mempool: &mut self.mempool,
            accept: context_on(&self.chain),
            now: self.start + after,
        };
        self.relay.take_message(peer, message, &mut context)
    }

    fn give(&mut self, peer: PeerId, transaction: &Transaction, after: Duration) {
        let message = TransactionRelayMessage::Transaction(bytes_of(transaction));
        self.take(peer, message, after);
    }

    fn announce(&mut self, peer: PeerId, entries: Vec<InventoryEntry>, after: Duration) {
        self.take(peer, TransactionRelayMessage::Inventory(entries), after);
    }

    /// The turn of the relay `after` the start: what it asks of each peer.
    fn asked(&mut self, after: Duration) -> [Vec<InventoryEntry>; 2] {
        let mut context = RelayContext {
            mempool: &mut self.mempool,
            accept: context_on(&self.chain),
            now: self.start + after,
        };
        let actions = self.relay.tick(&mut context);
        [self.first, self.second].map(|peer| entries_asked(&sent_to(&actions, peer)))
    }

    fn holds(&self, transaction: &Transaction) -> bool {
        self.mempool.contains_txid(&transaction.identifiers().txid)
    }
}

fn entries_asked(messages: &[NetworkMessage]) -> Vec<InventoryEntry> {
    let mut entries = Vec::new();
    for message in messages {
        if let NetworkMessage::GetData(list) = message {
            entries.extend_from_slice(list.entries());
        }
    }
    entries
}

/// The coin `index` spent to one output, less `fee_sats`.
fn payment(index: u8, fee_sats: u64) -> Transaction {
    spending(
        &[confirmed_outpoint(index)],
        &[TEST_COIN_VALUE_SATS - fee_sats],
    )
}

/// The first output of `parent`, of `value_sats`, spent to one output, less `fee_sats`.
fn child_of(parent: &Transaction, value_sats: u64, fee_sats: u64) -> Transaction {
    spending(&[output_of(parent, 0)], &[value_sats - fee_sats])
}

/// `transaction` without its witnesses: its two identifiers are the same, so its refusal is remembered under the one its
/// children name.
fn without_witness(mut transaction: Transaction) -> Transaction {
    for input in &mut transaction.inputs {
        input.witness = Witness::default();
    }
    transaction
}

/// How the parent of a transaction kept without it is asked for.
fn by_txid(transaction: &Transaction) -> InventoryEntry {
    InventoryEntry {
        kind: MSG_WITNESS_TX,
        hash: *transaction.identifiers().txid.as_hash(),
    }
}

/// `count` transactions nobody has seen, by wtxid.
fn invented_entries(marker: u8, count: usize) -> Vec<InventoryEntry> {
    let hash_of = |position: usize| {
        let mut bytes = [marker; 32];
        bytes[..8].copy_from_slice(&position.to_le_bytes());
        Hash256::from_bytes(bytes)
    };
    let entry_of = |position| InventoryEntry {
        kind: MSG_WTX,
        hash: hash_of(position),
    };
    (0..count).map(entry_of).collect()
}

/// Two peers announce it: one is asked, and the other as soon as the first says it has it not.
#[test]
fn passing_a_transaction_not_found_is_asked_of_the_other_peer_at_once() {
    let mut scene = Scene::new();
    let entry = wtxid_entry(&payment(0, FEE_SATS));
    scene.announce(scene.first, vec![entry], AT_ONCE);
    scene.announce(scene.second, vec![entry], AT_ONCE);
    let [of_first, of_second] = scene.asked(AT_ONCE);
    let (asked, other) = if of_first.is_empty() {
        (scene.second, 0)
    } else {
        (scene.first, 1)
    };
    let before = scene.asked(ONE_SECOND);

    scene.take(
        asked,
        TransactionRelayMessage::NotFound(vec![entry]),
        ONE_SECOND,
    );
    let after = scene.asked(ONE_SECOND);

    assert_eq!(of_first.len() + of_second.len(), 1);
    assert_eq!(before, [vec![], vec![]]);
    assert_eq!(after[other], [entry]);
    assert_eq!(after[1 - other], []);
}

/// A peer that never answers has a minute, then the other one is asked.
#[test]
fn breaking_a_peer_that_does_not_answer_is_left_for_the_other() {
    let mut scene = Scene::new();
    let entry = wtxid_entry(&payment(0, FEE_SATS));
    scene.announce(scene.first, vec![entry], AT_ONCE);
    scene.asked(AT_ONCE);
    scene.announce(scene.second, vec![entry], ONE_SECOND);

    let before = scene.asked(GETDATA_TX_INTERVAL.checked_sub(ONE_SECOND).unwrap());
    let after = scene.asked(GETDATA_TX_INTERVAL + ONE_SECOND);

    assert_eq!(before, [vec![], vec![]]);
    assert_eq!(after, [vec![], vec![entry]]);
}

/// The child of a transaction refused for good is refused too, and never asked for again.
#[test]
fn breaking_the_child_of_a_refused_parent_is_not_kept() {
    let mut scene = Scene::new();
    let parent = without_witness(spending(
        &[confirmed_outpoint(0)],
        &[TEST_COIN_VALUE_SATS + 1],
    ));
    let child = child_of(&parent, TEST_COIN_VALUE_SATS, FEE_SATS);

    scene.give(scene.first, &parent, AT_ONCE);
    scene.give(scene.first, &child, AT_ONCE);
    let orphan_count = scene.relay.orphan_count();
    scene.announce(
        scene.second,
        vec![wtxid_entry(&parent), wtxid_entry(&child)],
        ONE_SECOND,
    );

    assert_eq!(orphan_count, 0);
    assert_eq!(scene.asked(ONE_SECOND), [vec![], vec![]]);
    assert_eq!(scene.mempool.len(), 0);
}

/// One parent without a fee may be paid for by its child; two cannot, so the child is refused.
#[test]
fn breaking_a_child_cannot_pay_for_two_parents_without_a_fee() {
    let mut scene = Scene::new();
    let parents = [payment(0, 0), payment(1, 0)].map(without_witness);
    let spent = parents.each_ref().map(|parent| output_of(parent, 0));
    let child = spending(&spent, &[2 * TEST_COIN_VALUE_SATS - 10 * FEE_SATS]);
    let only_child = child_of(&parents[0], TEST_COIN_VALUE_SATS, 10 * FEE_SATS);
    for parent in &parents {
        scene.give(scene.first, parent, AT_ONCE);
    }

    scene.give(scene.first, &child, AT_ONCE);
    let orphans_of_two = scene.relay.orphan_count();
    scene.give(scene.first, &only_child, AT_ONCE);
    let orphans_of_one = scene.relay.orphan_count();

    assert_eq!((orphans_of_two, orphans_of_one), (0, 1));
    assert_eq!(scene.mempool.len(), 0);
}

/// Filters are not offered: a peer that sends one is left, whichever it is.
#[test]
fn breaking_each_filter_message_leaves_the_peer() {
    let mut scene = Scene::new();

    for command in [
        BloomFilterCommand::Load,
        BloomFilterCommand::Add,
        BloomFilterCommand::Clear,
    ] {
        let message = TransactionRelayMessage::BloomFilter(command);
        let actions = scene.take(scene.first, message, AT_ONCE);

        let expected = RelayAction::Disconnect {
            peer: scene.first,
            reason: RelayDisconnection::BloomFilterWithoutBloom(command),
        };
        assert_eq!(actions, [expected]);
    }
}

/// What does not decode, what is announced by the wrong name or twice, and a peer already gone.
#[test]
fn neutral_messages_of_no_use_change_nothing() {
    let mut scene = Scene::new();
    let transaction = payment(0, FEE_SATS);
    let by_old_name = InventoryEntry {
        kind: MSG_TX,
        hash: *transaction.identifiers().txid.as_hash(),
    };
    let stranger = PeerId::for_tests(9);

    let undecodable = TransactionRelayMessage::Transaction(vec![1, 2, 3]);
    let of_undecodable = scene.take(scene.first, undecodable, AT_ONCE);
    scene.announce(scene.first, vec![by_old_name], AT_ONCE);
    scene.give(stranger, &transaction, AT_ONCE);
    let nothing_asked = scene.asked(ONE_SECOND);
    let entry = wtxid_entry(&transaction);
    scene.announce(scene.first, vec![entry, entry], ONE_SECOND);
    let asked_once = scene.asked(ONE_SECOND);

    assert_eq!(of_undecodable, []);
    assert_eq!(nothing_asked, [vec![], vec![]]);
    assert_eq!(asked_once, [vec![entry], vec![]]);
    assert_eq!(scene.mempool.len(), 0);
}

/// A second peer announces the child kept without its parent: were the first one to leave, the
/// parent is asked of the second.
#[test]
fn inverse_the_parent_of_a_kept_child_is_asked_of_whoever_announces_the_child() {
    let mut scene = Scene::new();
    let parent = payment(0, FEE_SATS);
    let child = child_of(&parent, TEST_COIN_VALUE_SATS - FEE_SATS, FEE_SATS);
    scene.give(scene.first, &child, AT_ONCE);

    scene.announce(scene.second, vec![wtxid_entry(&child)], AT_ONCE);
    scene.relay.peer_disconnected(scene.first);
    let orphans_after_the_leave = scene.relay.orphan_count();
    let later = Duration::from_secs(10);
    let asked = scene.asked(later);
    scene.give(scene.second, &parent, later);
    scene.asked(later + ONE_SECOND);

    assert_eq!(orphans_after_the_leave, 1);
    assert_eq!(asked, [vec![], vec![by_txid(&parent)]]);
    assert!(scene.holds(&parent) && scene.holds(&child));
}

/// Asked of one peer, a child comes from another that was not: the one asked has it too, and so may give its parent. The other
/// alone could say nothing more, and nobody would be asked.
#[test]
fn breaking_whoever_sends_a_child_unasked_is_not_the_only_one_asked_for_its_parent() {
    let mut scene = Scene::new();
    let parent = payment(0, FEE_SATS);
    let child = child_of(&parent, TEST_COIN_VALUE_SATS - FEE_SATS, FEE_SATS);
    scene.announce(scene.second, vec![wtxid_entry(&child)], AT_ONCE);
    let asked_first = scene.asked(AT_ONCE);

    scene.give(scene.first, &child, AT_ONCE);
    scene.relay.peer_disconnected(scene.first);

    assert_eq!(asked_first, [vec![], vec![wtxid_entry(&child)]]);
    assert_eq!(scene.relay.orphan_count(), 1);
    assert_eq!(
        scene.asked(TXID_RELAY_DELAY),
        [vec![], vec![by_txid(&parent)]]
    );
}

/// Whoever sends payments without their parents makes nobody else be asked: the others announced none of them.
#[test]
fn neutral_a_peer_that_announced_no_child_is_asked_for_no_parent() {
    const CHILD_COUNT: u8 = 100;
    let mut scene = Scene::new();

    for index in 0..CHILD_COUNT {
        let parent = payment(index, FEE_SATS);
        let child = child_of(&parent, TEST_COIN_VALUE_SATS - FEE_SATS, FEE_SATS);
        scene.give(scene.first, &child, AT_ONCE);
    }

    let [of_the_sender, of_the_other] = scene.asked(PAST_EVERY_WAIT);
    assert_eq!(of_the_sender.len(), usize::from(CHILD_COUNT));
    assert_eq!(of_the_other, []);
}

/// Refused with a child that pays too little, a parent enters with one that pays enough.
#[test]
fn inverse_a_parent_refused_with_one_child_enters_with_a_better_one() {
    let mut scene = Scene::new();
    let parent = payment(0, 0);
    let poor_child = child_of(&parent, TEST_COIN_VALUE_SATS, 1);
    let good_child = child_of(&parent, TEST_COIN_VALUE_SATS, 10 * FEE_SATS);
    scene.give(scene.first, &poor_child, AT_ONCE);
    scene.give(scene.first, &parent, AT_ONCE);
    let count_with_the_poor_one = scene.mempool.len();

    scene.give(scene.first, &good_child, ONE_SECOND);
    scene.give(scene.first, &parent, ONE_SECOND);

    assert_eq!(count_with_the_poor_one, 0);
    assert!(scene.holds(&parent) && scene.holds(&good_child));
    assert!(!scene.holds(&poor_child));
}

/// The waits before a request: none for a peer we chose, two seconds for one that dialled us, two
/// more for one that owes a hundred answers.
#[test]
fn derived_each_wait_before_a_request_is_the_one_of_its_peer() {
    let mut scene = Scene::new();
    let inbound = PeerId::for_tests(3);
    let info = RelayPeerInfo {
        is_inbound: true,
        ..peer_info()
    };
    scene.relay.peer_connected(inbound, info);
    scene.second = inbound;
    let of_first = invented_entries(1, MAX_PEER_TX_REQUEST_IN_FLIGHT);
    let of_inbound = invented_entries(2, 1);
    let one_more = invented_entries(3, 1);

    scene.announce(scene.first, of_first.clone(), AT_ONCE);
    scene.announce(inbound, of_inbound.clone(), AT_ONCE);
    let [at_once, too_early] = scene.asked(AT_ONCE);
    scene.announce(scene.first, one_more.clone(), AT_ONCE);
    let still_waiting = scene.asked(Duration::from_millis(1_999));
    let due = scene.asked(OVERLOADED_PEER_TX_DELAY);

    assert_eq!(at_once.len(), of_first.len());
    assert_eq!(too_early, []);
    assert_eq!(still_waiting, [vec![], vec![]]);
    assert_eq!(due, [one_more, of_inbound]);
}

/// A peer that dialled us and that the operator never bans is asked at once, as one we chose.
#[test]
fn passing_a_trusted_peer_that_dialled_us_is_asked_at_once() {
    let mut scene = Scene::new();
    let trusted = PeerId::for_tests(3);
    let info = RelayPeerInfo {
        is_inbound: true,
        ..peer_info()
    };
    scene.relay.peer_connected(trusted, info);
    let permissions = PeerPermissions::usual(UsualRelaying {
        is_relaying: false,
        is_relaying_again: false,
    });
    assert!(permissions.is_never_banned());
    scene.relay.grant(trusted, permissions);
    scene.second = trusted;
    let announced = invented_entries(2, 1);

    scene.announce(trusted, announced.clone(), AT_ONCE);

    assert_eq!(scene.asked(AT_ONCE), [vec![], announced]);
}

/// What a peer says next is answered once all that its payment frees is judged: the child, then what it frees in turn.
#[test]
fn passing_a_payment_frees_its_orphans_and_theirs_before_anything_else() {
    let mut scene = Scene::new();
    let grandparent = payment(0, FEE_SATS);
    let parent = child_of(&grandparent, TEST_COIN_VALUE_SATS - FEE_SATS, FEE_SATS);
    let child = child_of(&parent, TEST_COIN_VALUE_SATS - 2 * FEE_SATS, FEE_SATS);
    scene.give(scene.first, &child, AT_ONCE);
    scene.give(scene.first, &parent, AT_ONCE);
    assert_eq!(scene.mempool.len(), 0);

    scene.give(scene.first, &grandparent, AT_ONCE);

    assert!(scene.holds(&grandparent) && scene.holds(&parent) && scene.holds(&child));
}

/// A peer may announce without end: five thousand of its transactions are kept in mind, no more.
#[test]
fn derived_the_announcements_kept_of_one_peer_are_bounded() {
    let mut scene = Scene::new();
    let announced = invented_entries(1, MAX_PEER_TX_ANNOUNCEMENTS + 10);

    scene.announce(scene.first, announced, AT_ONCE);
    let [of_first, _] = scene.asked(AT_ONCE);

    assert_eq!(of_first.len(), MAX_PEER_TX_ANNOUNCEMENTS);
}

/// A peer that the operator lets relay has no such bound, for the parent of a payment either: with five thousand answers
/// to come from it, that parent is asked of it as early as of any other.
#[test]
fn passing_a_peer_allowed_to_relay_is_asked_for_a_parent_however_much_it_owes() {
    let mut scene = Scene::new();
    let permissions = PeerPermissions::usual(UsualRelaying {
        is_relaying: true,
        is_relaying_again: false,
    });
    assert!(permissions.may_relay());
    scene.relay.grant(scene.first, permissions);
    let parent = payment(0, FEE_SATS);
    let child = child_of(&parent, TEST_COIN_VALUE_SATS - FEE_SATS, FEE_SATS);

    scene.announce(
        scene.first,
        invented_entries(1, MAX_PEER_TX_ANNOUNCEMENTS),
        AT_ONCE,
    );
    let [owed, _] = scene.asked(AT_ONCE);
    scene.give(scene.first, &child, AT_ONCE);

    assert_eq!(owed.len(), MAX_PEER_TX_ANNOUNCEMENTS);
    assert_eq!(scene.relay.orphan_count(), 1);
    assert_eq!(
        scene.asked(TXID_RELAY_DELAY),
        [vec![by_txid(&parent)], vec![]]
    );
}

/// A peer from before the witnesses has none to give: asked for them, it would not know what is meant.
#[test]
fn neutral_a_peer_without_witnesses_is_asked_for_the_transaction_as_it_has_it() {
    let mut scene = Scene::new();
    let old_peer = PeerId::for_tests(3);
    let info = RelayPeerInfo {
        relays_by_wtxid: false,
        services: ServiceFlags::NONE,
        ..peer_info()
    };
    scene.relay.peer_connected(old_peer, info);
    scene.second = old_peer;
    let known_by_txid = |kind| InventoryEntry {
        kind,
        hash: Hash256::from_bytes([7; 32]),
    };

    scene.announce(old_peer, vec![known_by_txid(MSG_TX)], AT_ONCE);

    let [_, asked] = scene.asked(PAST_EVERY_WAIT);
    assert_eq!(asked, [known_by_txid(MSG_TX)]);
}
