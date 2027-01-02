//! The turns of the loop while somebody reads the mempool: the loop goes on, and nothing that came meanwhile is lost.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use super::*;
use crate::address_book::AddressBook;
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::mempool::package::PackageTransaction;
use crate::mempool::room::{READERS_AWAITED_AFTER, ROOM_ASKED_AFTER};
use crate::mempool::service::{
    Announcement, BroadcastOutcome, MempoolClient, PendingSubmission, mempool_channel,
};
use crate::peer_pool::{CandidateOrder, PoolOptions};
use crate::test_mempool::{
    FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, bytes_of, confirmed_outpoint, spending,
};
use bitcoin2050_primitives::Transaction;

/// The coins confirmed: enough for more payments than one turn takes.
const COIN_COUNT: u8 = 250;
/// The payments of a family, each spending the one before.
const FAMILY_SIZE: usize = 20;
/// The lowest rate that the peer says it takes, in satoshis for a thousand virtual bytes.
const PEER_FILTER_SATS: i64 = 2_000;
/// How long each of the readings that follow one another without a break lasts: a template on a full mempool.
const READING_TIME: Duration = Duration::from_millis(40);

/// A loop with one peer, out of its initial download.
struct Loop {
    runtime: MempoolRuntime,
    /// The way of the commands to it.
    client: MempoolClient,
    pool: PeerPool,
    peer: PeerId,
    chain: TestChain,
}

impl Loop {
    fn new() -> Loop {
        let options = PoolOptions {
            chain: ChainName::Regtest,
            outbound_peers: NonZeroUsize::MIN,
            connect_timeout: READERS_AWAITED_AFTER,
            handshake_timeout: READERS_AWAITED_AFTER,
            start_height: 0,
        };
        let mut pool = PeerPool::new(options, AddressBook::new(), CandidateOrder::Random);
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 18_444));
        let peer = pool.register_connected_peer(address, ConnectionKind::Manual);
        let shared = SharedMempool::new(Mempool::new(MempoolOptions::default()));
        let (client, requests) = mempool_channel(shared.clone());
        let mut runtime = MempoolRuntime::new(shared, Some(requests));
        runtime.set_initial_download(false);
        let info = RelayPeerInfo {
            purpose: LinkPurpose::BlocksAndTransactions,
            wants_transactions: true,
            relays_by_wtxid: true,
            is_inbound: false,
            services: REQUIRED_PEER_SERVICES,
            common_version: crate::handshake::NODE_PROTOCOL_VERSION,
            network_key: 0,
        };
        runtime.registered_peers.insert(peer);
        runtime.relay.peer_connected(peer, info);
        Loop {
            runtime,
            client,
            pool,
            peer,
            chain: TestChain::with_coins(COIN_COUNT),
        }
    }

    fn receive(&mut self, payment: &Transaction) {
        let message = TransactionRelayMessage::Transaction(bytes_of(payment));
        let mut state = NodeState {
            chain: &self.chain,
            pool: &mut self.pool,
        };
        self.runtime.take_message(self.peer, message, &mut state);
    }

    fn turn(&mut self) {
        let mut state = NodeState {
            chain: &self.chain,
            pool: &mut self.pool,
        };
        self.runtime.tick(&mut state);
    }

    /// The part of a turn that changes the mempool. The rest sends to the peer, whose link leads nowhere: the pool would
    /// leave it.
    fn make_changes(&mut self) {
        let mut state = NodeState {
            chain: &self.chain,
            pool: &mut self.pool,
        };
        self.runtime.make_changes(&mut state);
    }

    /// A peer at `place` whose handshake is over, which the loop has still to learn.
    fn newcomer(&mut self, place: u8) -> PeerId {
        let address = std::net::SocketAddr::from(([127, 0, 0, place], 18_444));
        let kind = ConnectionKind::OutboundFullRelay;
        let peer = self.pool.register_silent_peer(address, kind);
        let handshake = PeerHandshake::for_tests(address);
        self.pool.end_handshake_of(peer, handshake);
        peer
    }

    /// `payment`, given by a command.
    fn give(&self, payment: &Transaction, announcement: Announcement) -> PendingSubmission {
        let package = PackageTransaction {
            transaction: payment.clone(),
            raw_bytes: bytes_of(payment),
        };
        let given = self.client.start_submission(package, None, announcement);
        given.unwrap()
    }

    /// The payments that `peer` is told of at its next announcement.
    fn waiting_for(&self, peer: PeerId) -> &[Wtxid] {
        let known = self.runtime.relay().peers.get(&peer);
        known.map_or(&[], |known| known.to_announce.as_slice())
    }

    fn held_count(&self) -> usize {
        self.runtime.shared().read_in_a_turn().len()
    }

    fn bytes_waiting(&self) -> usize {
        self.pool.received_bytes_waiting(self.peer).unwrap()
    }
}

/// Payments that each spend the one before.
fn family() -> Vec<Transaction> {
    let mut spent = confirmed_outpoint(0);
    let mut value_sats = TEST_COIN_VALUE_SATS;
    let mut payments = Vec::new();
    for _ in 0..FAMILY_SIZE {
        value_sats -= FEE_SATS;
        let payment = spending(&[spent], &[value_sats]);
        spent = OutPoint {
            txid: payment.identifiers().txid,
            output_index: 0,
        };
        payments.push(payment);
    }
    payments
}

#[test]
fn passing_a_payment_that_comes_during_a_template_is_taken_once_it_is_made() {
    let mut node = Loop::new();
    let payment = family().remove(0);
    let shared = node.runtime.shared().clone();

    let template = shared.read_for_a_template();
    node.receive(&payment);
    node.turn();
    assert_eq!(node.held_count(), 0);
    assert!(node.runtime.next_turn_at().is_some());

    drop(template);
    node.turn();
    assert_eq!(node.held_count(), 1);
    assert_eq!(node.runtime.next_turn_at(), None);
}

/// What is put off counts against the peer that sent it, as if it had not been read: one that fills its buffer is not read
/// any more, whatever the loop does.
#[test]
fn breaking_a_peer_whose_payments_are_put_off_fills_its_own_buffer() {
    let mut node = Loop::new();
    let shared = node.runtime.shared().clone();
    let payments = family();

    let template = shared.read_for_a_template();
    let mut waiting = node.bytes_waiting();
    for payment in &payments {
        node.receive(payment);
        let with_it = node.bytes_waiting();
        assert!(with_it >= waiting + bytes_of(payment).len());
        waiting = with_it;
    }

    drop(template);
    while !node.runtime.put_off.is_empty() {
        node.make_changes();
    }
    assert_eq!(node.held_count(), payments.len());
    assert_eq!(node.bytes_waiting(), 0);
}

/// Announcements, requests and filters are sent all the same, and the loop has no reason to come back sooner.
#[test]
fn neutral_a_turn_with_nothing_to_change_asks_for_nothing() {
    let mut node = Loop::new();
    let shared = node.runtime.shared().clone();
    let _template = shared.read_for_a_template();

    node.turn();

    assert_eq!(node.runtime.next_turn_at(), None);
    assert_eq!(node.runtime.kept_out_since, None);
}

/// Each spends the one before: any other order would leave orphans. A last word of the peer, not a payment, stays behind
/// them.
#[test]
fn inverse_what_was_put_off_is_taken_in_the_order_it_came() {
    let mut node = Loop::new();
    let shared = node.runtime.shared().clone();
    let payments = family();

    let template = shared.read_for_a_template();
    for payment in &payments {
        node.receive(payment);
    }
    drop(template);
    let filter = TransactionRelayMessage::FeeFilter(PEER_FILTER_SATS);
    let mut state = NodeState {
        chain: &node.chain,
        pool: &mut node.pool,
    };
    node.runtime.take_message(node.peer, filter, &mut state);
    assert_eq!(node.held_count(), 0);

    while node.runtime.next_turn_at().is_some() {
        node.turn();
    }
    assert_eq!(node.held_count(), payments.len());
    let orphans = node
        .runtime
        .relay()
        .download
        .orphanage()
        .announced_orphans();
    assert!(orphans.is_empty());
    let facts = node.runtime.relay().peer_facts(node.peer).unwrap();
    assert_eq!(facts.fee_filter_sats_per_kilo_vbyte, PEER_FILTER_SATS);
}

/// A payment given by a command spends one that a peer gave before it, still behind many others: it waits for its turn too, or
/// it would be refused for want of a coin that the node has.
#[test]
fn breaking_a_command_does_not_pass_the_payments_that_came_before_it() {
    let mut node = Loop::new();
    // Each turn takes the fewest it may: how many it has time for is the speed of the computer.
    node.runtime.put_off_time_per_turn = Duration::ZERO;
    let shared = node.runtime.shared().clone();
    let family = family();
    let [parent, child] = [&family[0], &family[1]];

    let template = shared.read_for_a_template();
    for index in 1..COIN_COUNT {
        let coin = confirmed_outpoint(index);
        node.receive(&spending(&[coin], &[TEST_COIN_VALUE_SATS - FEE_SATS]));
    }
    node.receive(parent);
    let given = node.give(child, Announcement::ToNobody);
    drop(template);
    // More than one turn takes: the parent is still in line after the first.
    node.make_changes();
    assert!(node.held_count() < usize::from(COIN_COUNT));
    while !node.runtime.put_off.is_empty() || node.runtime.next_request.is_some() {
        node.make_changes();
    }

    let outcome = given.wait(READERS_AWAITED_AFTER).unwrap().unwrap();
    assert!(
        matches!(outcome, BroadcastOutcome::Accepted { .. }),
        "{outcome:?}"
    );
}

/// The peer leaves while its payment waits: the payment counts all the same.
#[test]
fn derived_a_payment_outlives_the_peer_that_left_meanwhile() {
    let mut node = Loop::new();
    let shared = node.runtime.shared().clone();
    let payment = family().remove(0);
    let template = shared.read_for_a_template();
    node.receive(&payment);

    node.pool.drop_peer(node.peer, DropCause::OperatorRequest);
    node.turn();
    drop(template);
    node.turn();
    assert_eq!(node.held_count(), 1);

    node.turn();
    assert!(!node.runtime.relay().has_peer(node.peer));
}

/// How long a payment is put off when `read` follows `read` without a break, two at a time.
fn time_put_off(read: impl Fn(&SharedMempool) + Send + Sync) -> Duration {
    let mut node = Loop::new();
    let shared = node.runtime.shared().clone();
    let is_over = AtomicBool::new(false);
    let payment = family().remove(0);
    thread::scope(|scope| {
        for reader in 0..2_u32 {
            let (shared, is_over, read) = (shared.clone(), &is_over, &read);
            scope.spawn(move || {
                thread::sleep(READING_TIME / 2 * reader);
                while !is_over.load(Ordering::Acquire) {
                    read(&shared);
                }
            });
        }
        thread::sleep(READING_TIME);
        let came_at = std::time::Instant::now();
        node.receive(&payment);
        while node.held_count() == 0 {
            node.turn();
            thread::sleep(LOOK_AGAIN_AFTER);
        }
        let put_off_for = came_at.elapsed();
        is_over.store(true, Ordering::Release);
        put_off_for
    })
}

#[test]
fn derived_templates_without_a_break_let_a_payment_through() {
    let put_off_for = time_put_off(|shared| {
        let lent = shared.lend();
        thread::sleep(READING_TIME);
        drop(lent);
    });
    println!("put off for {put_off_for:?} by templates without a break");
    assert!(put_off_for < ROOM_ASKED_AFTER * 5, "{put_off_for:?}");
}

#[test]
fn derived_commands_without_a_break_let_a_payment_through() {
    let put_off_for = time_put_off(|shared| {
        let reading = shared.read();
        thread::sleep(READING_TIME);
        drop(reading);
    });
    println!("put off for {put_off_for:?} by commands without a break");
    assert!(put_off_for < READERS_AWAITED_AFTER * 3, "{put_off_for:?}");
}

/// The handshake of a peer ends while the loop is at something else, and its thread answers it from then on. The operator gives a
/// payment before the loop comes to the peer: it is told of it all the same.
#[test]
fn breaking_a_payment_given_before_the_loop_has_met_a_new_peer_is_told_to_it() {
    let mut node = Loop::new();
    let newcomer = node.newcomer(2);
    let payment = family().remove(0);
    let wtxid = payment.identifiers().wtxid;

    let given = node.give(&payment, Announcement::ToEveryPeer);
    node.turn();

    given.wait(READERS_AWAITED_AFTER).unwrap().unwrap();
    assert_eq!(node.waiting_for(newcomer), [wtxid]);
}

/// The same for the payments announced again because nobody asked for them: the next time is ten minutes later.
#[test]
fn derived_a_payment_told_again_is_told_to_a_peer_that_the_loop_has_still_to_meet() {
    let mut node = Loop::new();
    let payment = family().remove(0);
    let wtxid = payment.identifiers().wtxid;
    let given = node.give(&payment, Announcement::ToEveryPeer);
    node.turn();
    given.wait(READERS_AWAITED_AFTER).unwrap().unwrap();

    let newcomer = node.newcomer(2);
    node.runtime.next_repeat_at = Instant::now();
    node.turn();

    assert_eq!(node.waiting_for(newcomer), [wtxid]);
}

/// A payment that the operator keeps for himself is told to nobody, newcomers included.
#[test]
fn neutral_a_payment_to_tell_nobody_of_is_not_told_to_a_new_peer() {
    let mut node = Loop::new();
    let newcomer = node.newcomer(2);

    let given = node.give(&family().remove(0), Announcement::ToNobody);
    node.turn();

    given.wait(READERS_AWAITED_AFTER).unwrap().unwrap();
    assert!(!node.runtime.relay().has_peer(newcomer));
    assert_eq!(node.held_count(), 1);
}
