//! Whom nodes ask for a payment that several peers announce, when, and what happens when nobody answers: the scenes that they check it on, in
//! every variant. Where they come from is in the `NOTICE` file at the root.

use std::time::Duration;

use bitcoin2050_primitives::{Hash256, Txid, Wtxid};

use super::{AnnouncementState, GenTxid, RequestTracker};
use crate::clock::Instant;
use crate::peer_pool::PeerId;
use crate::random::NodeRandom;

const MICROSECOND: Duration = Duration::from_micros(1);
/// The longest wait drawn: about eight seconds.
const LONGEST_WAIT_MICROS: u64 = 1 << 23;
/// Later than any time of a scene.
const NEVER: Duration = Duration::from_hours(100_000);
const NOTHING: &[GenTxid] = &[];
/// What a second request adds to the time of the first.
const LONGER: Duration = Duration::from_secs(5);

/// One tracker for all the scenes, one after the other, and a clock.
struct Scene {
    tracker: RequestTracker,
    random: NodeRandom,
    start: Instant,
    now: Instant,
    expired: Vec<(PeerId, GenTxid)>,
    peer_count: u64,
}

impl Scene {
    fn new() -> Scene {
        let start = Instant::now();
        Scene {
            tracker: RequestTracker::new(),
            random: NodeRandom::seeded(2_050),
            start,
            now: start,
            expired: Vec::new(),
            peer_count: 0,
        }
    }

    fn peer(&mut self) -> PeerId {
        self.peer_count += 1;
        PeerId::for_tests(self.peer_count)
    }

    fn wait(&mut self) -> Duration {
        Duration::from_micros(1 + self.random.random_range(LONGEST_WAIT_MICROS))
    }

    fn is_heads(&mut self) -> bool {
        self.random.random_bool()
    }

    fn pass(&mut self, duration: Duration) {
        self.now += duration;
    }

    fn pass_to(&mut self, time: Instant) {
        self.now = self.now.max(time);
    }

    fn pass_some_time_or_none(&mut self) {
        if self.is_heads() {
            let wait = self.wait();
            self.pass(wait);
        }
    }

    /// An identifier that, among peers of the same kind, is asked of each of these `orders` from the first to the last.
    fn hash(&mut self, orders: &[&[PeerId]]) -> Hash256 {
        loop {
            let mut bytes = [0; 32];
            for part in bytes.chunks_mut(8) {
                part.copy_from_slice(&self.random.next_u64().to_le_bytes());
            }
            let hash = Hash256::from_bytes(bytes);
            let is_in_order = orders.iter().all(|order| {
                let priority = |peer: &PeerId| self.tracker.priority(&hash, *peer, true);
                order.is_sorted_by(|before, after| priority(before) > priority(after))
            });
            if is_in_order {
                return hash;
            }
        }
    }

    fn payment(&mut self, orders: &[&[PeerId]]) -> GenTxid {
        let hash = self.hash(orders);
        if self.is_heads() {
            GenTxid::Wtxid(Wtxid::from_hash(hash))
        } else {
            GenTxid::Txid(Txid::from_hash(hash))
        }
    }

    fn announce(&mut self, peer: PeerId, payment: GenTxid, is_preferred: bool, from: Instant) {
        self.tracker
            .received_inventory(peer, payment, is_preferred, from);
    }

    fn ask(&mut self, peer: PeerId, payment: GenTxid, until: Instant) {
        self.tracker.requested(peer, &payment.hash(), until);
    }

    fn answer(&mut self, peer: PeerId, payment: GenTxid) {
        self.tracker.received_response(peer, &payment.hash());
    }

    /// What is to be asked of `peer`, then how many of its announcements wait, are asked for, and are used up.
    fn check(&mut self, peer: PeerId, asked: &[GenTxid], counts: [usize; 3], place: &str) {
        let requestable = self.tracker.requestable(peer, self.now, &mut self.expired);
        assert_eq!(requestable, asked, "{place}");
        let states = |wanted: &[AnnouncementState]| {
            let every_one = self.tracker.by_hash.values().flatten();
            every_one
                .filter(|known| known.peer == peer && wanted.contains(&known.state))
                .count()
        };
        let waiting = [
            AnnouncementState::Delayed,
            AnnouncementState::Ready,
            AnnouncementState::Best,
        ];
        let found = [
            states(&waiting),
            states(&[AnnouncementState::Requested]),
            states(&[AnnouncementState::Completed]),
        ];
        assert_eq!(found, counts, "{place}");
        assert_eq!(
            self.tracker.count(peer),
            counts.iter().sum::<usize>(),
            "{place}"
        );
        assert_eq!(self.tracker.count_in_flight(peer), counts[1], "{place}");
    }

    /// The same, by a clock that has gone back by a microsecond.
    fn check_a_moment_ago(
        &mut self,
        peer: PeerId,
        asked: &[GenTxid],
        counts: [usize; 3],
        place: &str,
    ) {
        let now = self.now;
        self.now = just_before(now);
        self.check(peer, asked, counts, place);
        self.now = now;
    }

    /// The request to `peer` ran out, once.
    fn check_expired(&mut self, peer: PeerId, payment: GenTxid) {
        assert_eq!(self.expired, [(peer, payment)]);
        self.expired.clear();
    }
}

fn just_before(time: Instant) -> Instant {
    time.checked_sub(MICROSECOND).unwrap()
}

fn is_set(config: u8, bit: u8) -> bool {
    (config >> bit) & 1 == 1
}

/// One payment of one peer: at once or later, preferred or not; never asked for, or asked for and left without an answer, given up, or
/// answered; then the peer leaves, or the payment is no longer needed.
#[test]
fn passing_a_payment_of_one_peer_is_asked_for_in_its_time() {
    let mut scene = Scene::new();
    for config in 0..32 {
        let peer = scene.peer();
        let payment = scene.payment(&[]);
        if is_set(config, 0) {
            scene.announce(peer, payment, is_set(config, 1), scene.start);
        } else {
            let from = scene.now + scene.wait();
            scene.announce(peer, payment, is_set(config, 1), from);
            scene.check(peer, NOTHING, [1, 0, 0], "s2");
            scene.pass_to(just_before(from));
            scene.check(peer, NOTHING, [1, 0, 0], "s3");
            scene.pass_to(from);
        }
        scene.check(peer, &[payment], [1, 0, 0], "s1, s4");
        if is_over_once_asked(&mut scene, peer, payment, config >> 3) {
            continue;
        }
        if is_set(config, 2) {
            scene.tracker.disconnected_peer(peer);
        } else {
            scene.tracker.forget(&payment.hash());
        }
        scene.check(peer, NOTHING, [0, 0, 0], "s11");
    }
}

/// Asks `peer` for `payment` unless `ending` is zero. Whether nothing is left of it: its time ran out (1), or it was answered (3).
fn is_over_once_asked(scene: &mut Scene, peer: PeerId, payment: GenTxid, ending: u8) -> bool {
    if ending == 0 {
        return false;
    }
    let wait = scene.wait();
    scene.pass(wait);
    scene.check(peer, &[payment], [1, 0, 0], "s5");
    let until = scene.now + scene.wait();
    scene.ask(peer, payment, until);
    scene.check(peer, NOTHING, [0, 1, 0], "s6");
    if ending == 1 {
        scene.pass_to(just_before(until));
        scene.check(peer, NOTHING, [0, 1, 0], "s7");
        scene.pass_to(until);
        scene.check(peer, NOTHING, [0, 0, 0], "s8");
        scene.check_expired(peer, payment);
        return true;
    }
    let left_micros = u64::try_from((until - scene.now).as_micros()).unwrap();
    let some = Duration::from_micros(scene.random.random_range(left_micros));
    scene.pass(some);
    scene.check(peer, NOTHING, [0, 1, 0], "s9");
    if ending == 3 {
        scene.answer(peer, payment);
        scene.check(peer, NOTHING, [0, 0, 0], "s10");
        return true;
    }
    false
}

/// Two peers announce a payment: the preferred one is asked, or the one that chance says; then the other, once the first has left or does not
/// have it.
#[test]
fn derived_the_preferred_of_two_peers_is_asked_first() {
    let mut scene = Scene::new();
    for config in 0..32 {
        let [first, second] = [scene.peer(), scene.peer()];
        let is_first_ahead = is_set(config, 0);
        let order = if is_first_ahead {
            [first, second]
        } else {
            [second, first]
        };
        let payment = scene.payment(&[&order]);
        let [is_first_preferred, is_second_preferred] = [is_set(config, 1), is_set(config, 2)];
        scene.announce(first, payment, is_first_preferred, scene.start);
        scene.check(first, &[payment], [1, 0, 0], "p1");
        scene.pass_some_time_or_none();
        scene.check(first, &[payment], [1, 0, 0], "p2");

        scene.announce(second, payment, is_second_preferred, scene.start);
        let is_second_asked = if is_first_preferred == is_second_preferred {
            !is_first_ahead
        } else {
            is_second_preferred
        };
        let [asked, other] = if is_second_asked {
            [second, first]
        } else {
            [first, second]
        };
        for _ in 0..2 {
            scene.check(other, NOTHING, [1, 0, 0], "p3, p5");
            scene.check(asked, &[payment], [1, 0, 0], "p4, p6");
            scene.pass_some_time_or_none();
        }
        if is_set(config, 3) {
            scene.ask(asked, payment, scene.start + NEVER);
            scene.check(asked, NOTHING, [0, 1, 0], "p7");
            scene.check(other, NOTHING, [1, 0, 0], "p8");
            scene.pass_some_time_or_none();
        }
        let has_left = is_set(config, 4);
        if has_left {
            scene.tracker.disconnected_peer(asked);
        } else {
            scene.answer(asked, payment);
        }
        scene.pass_some_time_or_none();
        scene.check(asked, NOTHING, [0, 0, usize::from(!has_left)], "p8");
        scene.check(other, &[payment], [1, 0, 0], "p9");
        scene.tracker.disconnected_peer(other);
        for peer in [first, second] {
            scene.check(peer, NOTHING, [0, 0, 0], "p10, p11");
        }
    }
}

/// Up to eight peers announce a payment, the best the latest: at each moment the best of those whose time has come is asked, and once one of
/// them has gone, the best of those that are left.
#[test]
fn passing_the_best_peer_left_is_asked_whoever_leaves() {
    let mut scene = Scene::new();
    for variant in 0..64 {
        let peer_count = usize::from(variant % 8_u8) + 1;
        let mut order: Vec<PeerId> = (0..peer_count).map(|_| scene.peer()).collect();
        let preferred_count = scene.random.index_below(peer_count + 1);
        let (preferred, others) = order.split_at(preferred_count);
        let payment = scene.payment(&[preferred, others]);
        let mut from = scene.now;
        let mut times = Vec::new();
        for peer in order.iter().rev() {
            from += scene.wait();
            times.push((*peer, from));
        }
        let mut announcing = times.clone();
        scene.random.shuffle(&mut announcing);
        for (peer, time) in &announcing {
            let is_preferred = order[..preferred_count].contains(peer);
            scene.announce(*peer, payment, is_preferred, *time);
        }
        for (peer, _) in &announcing {
            scene.check(*peer, NOTHING, [1, 0, 0], "b1");
        }
        for (peer, time) in times {
            scene.pass_to(just_before(time));
            scene.check(peer, NOTHING, [1, 0, 0], "b2");
            scene.pass_to(time);
            scene.check(peer, &[payment], [1, 0, 0], "b3");
        }
        while !order.is_empty() {
            scene.pass_some_time_or_none();
            let leaving = order.remove(scene.random.index_below(order.len()));
            if scene.is_heads() {
                scene.tracker.disconnected_peer(leaving);
                scene.check(leaving, NOTHING, [0, 0, 0], "b4");
            } else {
                scene.answer(leaving, payment);
                let is_known = usize::from(!order.is_empty());
                scene.check(leaving, NOTHING, [0, 0, is_known], "b5");
            }
            if let Some(best) = order.first() {
                scene.check(*best, &[payment], [1, 0, 0], "b6");
            }
        }
        for (peer, _) in announcing {
            scene.check(peer, NOTHING, [0, 0, 0], "b7");
        }
    }
}

/// Two payments of one peer are asked for in the order that it announced them, even when the time of the second one came first.
#[test]
fn neutral_payments_are_asked_for_in_the_order_of_their_announcements() {
    let mut scene = Scene::new();
    for config in 0..4 {
        let peer = scene.peer();
        let [first, second] = [scene.payment(&[]), scene.payment(&[])];
        let second_from = scene.now + scene.wait();
        let first_from = second_from + scene.wait();
        scene.announce(peer, first, is_set(config, 0), first_from);
        scene.announce(peer, second, is_set(config, 1), second_from);
        scene.pass_to(just_before(second_from));
        scene.check(peer, NOTHING, [2, 0, 0], "o1");
        scene.pass_to(second_from);
        scene.check(peer, &[second], [2, 0, 0], "o2");
        scene.pass_to(just_before(first_from));
        scene.check(peer, &[second], [2, 0, 0], "o3");
        scene.pass_to(first_from);
        scene.check(peer, &[first, second], [2, 0, 0], "o4");
        scene.tracker.disconnected_peer(peer);
        scene.check(peer, NOTHING, [0, 0, 0], "o5");
    }
}

/// The same bytes announced by one peer as a txid and by another as a wtxid are one payment, asked for as each one named it.
#[test]
fn inverse_a_txid_and_a_wtxid_of_the_same_bytes_are_one_payment() {
    let mut scene = Scene::new();
    for variant in 0..64 {
        let [first_kind, second_kind] = [scene.peer(), scene.peer()];
        let hash = scene.hash(&[]);
        let plain_name = GenTxid::Txid(Txid::from_hash(hash));
        let witness_name = GenTxid::Wtxid(Wtxid::from_hash(hash));
        let is_txid_preferred = is_set(variant, 1);
        let mut announced = [
            (second_kind, witness_name, !is_txid_preferred),
            (first_kind, plain_name, is_txid_preferred),
        ];
        if is_set(variant, 0) {
            announced.reverse();
        }
        for (peer, payment, is_preferred) in announced {
            let from = if scene.is_heads() {
                scene.start
            } else {
                scene.now + scene.wait()
            };
            scene.announce(peer, payment, is_preferred, from);
            scene.pass_some_time_or_none();
        }
        scene.pass(Duration::from_micros(LONGEST_WAIT_MICROS));

        let [(asked, wanted), (other, second)] = if is_txid_preferred {
            [(first_kind, plain_name), (second_kind, witness_name)]
        } else {
            [(second_kind, witness_name), (first_kind, plain_name)]
        };
        scene.check(asked, &[wanted], [1, 0, 0], "w1, w4");
        scene.check(other, NOTHING, [1, 0, 0], "w2, w3");
        let until = scene.now + scene.wait();
        scene.ask(asked, wanted, until);
        scene.check(asked, NOTHING, [0, 1, 0], "w5, w8");
        scene.check(other, NOTHING, [1, 0, 0], "w6, w7");
        scene.pass_to(until);
        scene.check(asked, NOTHING, [0, 0, 1], "w9, w12");
        scene.check(other, &[second], [1, 0, 0], "w10, w11");
        scene.check_expired(asked, wanted);
        scene.pass_some_time_or_none();
        scene.tracker.forget(&hash);
        for peer in [first_kind, second_kind] {
            scene.check(peer, NOTHING, [0, 0, 0], "w13, w14");
        }
    }
}

/// A clock that goes back by a microsecond takes back what was to be asked, and not what has run out.
#[test]
fn breaking_a_clock_that_goes_back_does_not_bring_a_request_back() {
    let mut scene = Scene::new();
    for _ in 0..64 {
        let [first, second] = [scene.peer(), scene.peer()];
        let payment = scene.payment(&[&[first, second]]);
        let from = scene.now + scene.wait();
        scene.announce(second, payment, true, from);
        scene.check(second, NOTHING, [1, 0, 0], "r1");
        scene.pass_to(from);
        scene.check(second, &[payment], [1, 0, 0], "r2");
        scene.check_a_moment_ago(second, NOTHING, [1, 0, 0], "r3");
        scene.check(second, &[payment], [1, 0, 0], "r4");

        scene.pass_some_time_or_none();
        scene.announce(first, payment, true, scene.start + NEVER);
        scene.check(second, &[payment], [1, 0, 0], "r5");
        scene.check(first, NOTHING, [1, 0, 0], "r6");
        scene.pass_some_time_or_none();
        let until = scene.now + scene.wait();
        scene.ask(first, payment, until);
        scene.check(first, NOTHING, [0, 1, 0], "r7");
        scene.check(second, NOTHING, [1, 0, 0], "r8");
        scene.pass_to(until);
        scene.check(first, NOTHING, [0, 0, 1], "r9");
        scene.check(second, &[payment], [1, 0, 0], "r10");
        scene.check_expired(first, payment);
        scene.check_a_moment_ago(first, NOTHING, [0, 0, 1], "r11");
        scene.check_a_moment_ago(second, &[payment], [1, 0, 0], "r12");
        scene.pass_some_time_or_none();
        scene.tracker.disconnected_peer(second);
        for peer in [first, second] {
            scene.check(peer, NOTHING, [0, 0, 0], "r13, r14");
        }
    }
}

/// Requests that nobody was told to make: to a peer that did not announce the payment, twice to the same one, after its answer, or to two peers
/// at once, of which only the last counts.
#[test]
fn breaking_requests_out_of_turn_leave_one_request_for_each_payment() {
    let mut scene = Scene::new();
    for _ in 0..64 {
        let [first, second] = [scene.peer(), scene.peer()];
        let one = scene.payment(&[&[first, second]]);
        let two = scene.payment(&[&[second, first]]);
        scene.announce(first, one, true, scene.start);
        scene.announce(second, two, true, scene.start);
        scene.pass_some_time_or_none();
        scene.ask(first, two, scene.start + NEVER);
        scene.check(first, &[one], [1, 0, 0], "q2, q4");
        scene.check(second, &[two], [1, 0, 0], "q3, q5");

        let until = scene.now + scene.wait();
        scene.ask(first, one, until);
        scene.check(first, NOTHING, [0, 1, 0], "q6");
        scene.ask(first, one, until + LONGER);
        scene.check(first, NOTHING, [0, 1, 0], "q8");
        scene.check(second, &[two], [1, 0, 0], "q7, q9");
        scene.announce(second, one, true, scene.start);
        scene.check(second, &[two], [2, 0, 0], "q11");
        scene.pass_to(until);
        scene.check(first, NOTHING, [0, 0, 1], "q12");
        scene.check(second, &[two, one], [2, 0, 0], "q13");
        scene.check_expired(first, one);
        scene.ask(first, one, scene.start + NEVER);
        scene.check(first, NOTHING, [0, 0, 1], "q14");

        scene.announce(first, two, true, scene.start);
        scene.check(first, NOTHING, [1, 0, 1], "q16");
        scene.check(second, &[two, one], [2, 0, 0], "q15, q17");
        scene.ask(first, two, scene.start + NEVER);
        scene.check(first, NOTHING, [0, 1, 1], "q18");
        scene.check(second, &[one], [2, 0, 0], "q19");
        scene.ask(second, two, scene.start + NEVER);
        scene.check(first, NOTHING, [0, 0, 2], "q20");
        scene.check(second, &[one], [1, 1, 0], "q21");
        scene.tracker.disconnected_peer(second);
        for peer in [first, second] {
            scene.check(peer, NOTHING, [0, 0, 0], "q22, q23");
        }
    }
}
