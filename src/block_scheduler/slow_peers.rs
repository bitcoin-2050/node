//! The block the validation waits for asked of a second peer: a download played step by step among
//! honest peers and one or more that are not, on a clock of its own.

use std::collections::BTreeMap;
use std::time::Duration;

use bitcoin2050_primitives::{BlockHash, Hash256};

use super::{BlockScheduler, STALLING_TIMEOUT_DEFAULT, SlowPeer};
use crate::clock::Instant;
use crate::peer_pool::PeerId;

const STEP: Duration = Duration::from_millis(20);
/// The block timeout: past it a silent peer is left.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(600);
const WINDOW_BLOCKS: usize = 1_024;
const PER_PEER_BLOCKS: usize = 16;
/// The honest peers of a line slower than the validation: five blocks a second each.
const SLOWER_THAN_THE_VALIDATION: Duration = Duration::from_millis(200);
/// Those of a line faster than it: the window is full most of the time.
const FASTER_THAN_THE_VALIDATION: Duration = Duration::from_millis(60);
const HONEST_PEERS: u64 = 7;
/// The validation of today's blocks: about sixty a second.
const VALIDATION_PACE: Duration = Duration::from_millis(16);

fn peer(number: u64) -> PeerId {
    PeerId::for_tests(number)
}

fn hashes(count: u32) -> Vec<BlockHash> {
    let mut block_hashes = Vec::new();
    for number in 0..count {
        let mut hash_bytes = [0_u8; 32];
        hash_bytes[..4].copy_from_slice(&number.to_le_bytes());
        block_hashes.push(BlockHash::from_hash(Hash256::from_bytes(hash_bytes)));
    }
    block_hashes
}

/// How a peer gives the blocks it owes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Manner {
    /// One block every so often, as long as it owes some.
    Steady(Duration),
    /// Nothing at all.
    Silent,
    /// Nothing until another peer was asked for its blocks too, then all of them at once.
    LateOnPurpose,
}

/// A peer of the scene, and when it gave its last block or was first asked while idle.
#[derive(Debug)]
struct ScenePeer {
    manner: Manner,
    last_given: Instant,
    was_idle: bool,
}

/// A download played on its own clock.
struct Scene {
    scheduler: BlockScheduler<'static>,
    block_hashes: Vec<BlockHash>,
    peers: BTreeMap<PeerId, ScenePeer>,
    start: Instant,
    now: Instant,
    next_validation: Instant,
    /// Who was left, and when.
    left: Vec<(PeerId, Duration)>,
    /// How long the validation stood with nothing to take.
    stood: Duration,
    given_twice: usize,
    asked: usize,
}

impl Scene {
    fn among(block_count: u32, manners: &[(u64, Manner)]) -> Scene {
        let start = Instant::now();
        let block_hashes = hashes(block_count);
        let mut scheduler =
            BlockScheduler::new(block_hashes.clone(), WINDOW_BLOCKS, PER_PEER_BLOCKS);
        let mut peers = BTreeMap::new();
        for (number, manner) in manners {
            scheduler.add_peer(peer(*number), start);
            let scene_peer = ScenePeer {
                manner: *manner,
                last_given: start,
                was_idle: true,
            };
            peers.insert(peer(*number), scene_peer);
        }
        Scene {
            scheduler,
            block_hashes,
            peers,
            start,
            now: start,
            next_validation: start,
            left: Vec::new(),
            stood: Duration::ZERO,
            given_twice: 0,
            asked: 0,
        }
    }

    /// Plays until the download is over, or `limit` has passed.
    fn play(&mut self, limit: Duration) {
        while !self.scheduler.is_complete() && self.now - self.start < limit {
            self.now += STEP;
            for (_peer, requested) in self.scheduler.plan_requests(self.now) {
                self.asked += requested.len();
            }
            if let Some(slow) = self.scheduler.find_slow_peer(self.now, BLOCK_TIMEOUT) {
                let (SlowPeer::Stalling { peer, .. } | SlowPeer::Silent { peer, .. }) = slow;
                self.scheduler.remove_peer(peer);
                self.peers.remove(&peer);
                self.left.push((peer, self.now - self.start));
            }
            self.give_blocks();
            self.validate();
        }
        self.given_twice = self.asked.saturating_sub(self.block_hashes.len());
    }

    fn give_blocks(&mut self) {
        let owed_by_peer = self.scheduler.in_flight_by_peer();
        for (peer, owed) in &owed_by_peer {
            let Some(scene_peer) = self.peers.get_mut(peer) else {
                continue;
            };
            if owed.is_empty() {
                scene_peer.was_idle = true;
                continue;
            }
            if scene_peer.was_idle {
                scene_peer.was_idle = false;
                scene_peer.last_given = self.now;
            }
            let given_count = match scene_peer.manner {
                Manner::Silent => 0,
                Manner::Steady(pace) => usize::from(self.now - scene_peer.last_given >= pace),
                Manner::LateOnPurpose => {
                    let is_asked_elsewhere = owed_by_peer
                        .iter()
                        .any(|(other, also_owed)| other != peer && also_owed.contains(&owed[0]));
                    if is_asked_elsewhere { owed.len() } else { 0 }
                }
            };
            for position in &owed[..given_count] {
                scene_peer.last_given = self.now;
                let block_hash = self.block_hashes[*position];
                self.scheduler.receive(*peer, &block_hash, self.now);
            }
        }
    }

    fn validate(&mut self) {
        if self.now < self.next_validation {
            return;
        }
        if self.scheduler.take_deliverable().is_some() {
            self.next_validation = self.now + VALIDATION_PACE;
        } else {
            self.stood += STEP;
        }
    }
}

fn honest_and(others: &[(u64, Manner)], honest_pace: Duration) -> Vec<(u64, Manner)> {
    let mut manners = others.to_vec();
    let first_honest = u64::try_from(others.len()).unwrap();
    for number in first_honest..first_honest + HONEST_PEERS {
        manners.push((number, Manner::Steady(honest_pace)));
    }
    manners
}

fn report(name: &str, scene: &Scene) {
    println!(
        "{name}: over at {:.1} s ({}), validation stood {:.1} s, {} of {} blocks asked twice, left {:?}",
        (scene.now - scene.start).as_secs_f64(),
        if scene.scheduler.is_complete() {
            "complete"
        } else {
            "NOT complete"
        },
        scene.stood.as_secs_f64(),
        scene.given_twice,
        scene.block_hashes.len(),
        scene.left
    );
}

const LONG_ENOUGH: Duration = Duration::from_mins(30);

const PACES: [(&str, Duration); 2] = [
    ("slow line", SLOWER_THAN_THE_VALIDATION),
    ("fast line", FASTER_THAN_THE_VALIDATION),
];

fn left_beside(scene: &Scene, expected: u64) -> Vec<(PeerId, Duration)> {
    let mut left = scene.left.clone();
    left.retain(|(who, _when)| *who != peer(expected));
    left
}

/// The honest peers alone: nobody is left, nothing comes twice.
#[test]
fn neutral_honest_peers_of_one_pace_are_all_kept() {
    for (line, pace) in PACES {
        let mut scene = Scene::among(6_000, &honest_and(&[], pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, honest"), &scene);

        assert!(scene.scheduler.is_complete());
        assert_eq!(scene.left, Vec::new());
        assert_eq!(scene.given_twice, 0);
    }
}

/// A peer that gives nothing is the only one left.
#[test]
fn breaking_a_silent_peer_costs_no_honest_peer_its_place() {
    for (line, pace) in PACES {
        let mut scene = Scene::among(6_000, &honest_and(&[(0, Manner::Silent)], pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, one silent"), &scene);

        assert!(scene.scheduler.is_complete());
        assert_eq!(left_beside(&scene, 0), Vec::new());
    }
}

/// The same among honest peers of uneven lines.
#[test]
fn breaking_a_silent_peer_costs_no_slower_peer_its_place() {
    for (line, scale) in [("slow line", 2), ("fast line", 1)] {
        let mut manners = vec![(0, Manner::Silent)];
        for (number, pace_ms) in (1..).zip([25, 50, 80, 100, 200, 350, 500]) {
            let pace = Duration::from_millis(scale * pace_ms);
            manners.push((number, Manner::Steady(pace)));
        }
        let mut alone = Scene::among(6_000, &manners[1..]);
        alone.play(LONG_ENOUGH);
        report(&format!("{line}, uneven, honest alone"), &alone);
        let mut scene = Scene::among(6_000, &manners);
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, uneven, one silent"), &scene);

        assert!(scene.scheduler.is_complete());
        assert!(left_beside(&scene, 0).len() <= alone.left.len(), "{line}");
    }
}

/// A peer that gives its blocks only once others were asked for them does not hold the validation
/// back for ever: it is left, or costs less than a few waits.
#[test]
fn breaking_a_peer_late_on_purpose_does_not_hold_the_validation_back_for_ever() {
    for (line, pace) in PACES {
        let mut alone = Scene::among(20_000, &honest_and(&[], pace));
        alone.play(LONG_ENOUGH);
        report(&format!("{line}, long, honest"), &alone);
        let late = [(0, Manner::LateOnPurpose)];
        let mut scene = Scene::among(20_000, &honest_and(&late, pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, long, one late on purpose"), &scene);

        let longest_stand = alone.stood + 5 * STALLING_TIMEOUT_DEFAULT;
        assert!(scene.scheduler.is_complete());
        assert_eq!(left_beside(&scene, 0), Vec::new());
        assert!(
            scene.stood <= longest_stand,
            "{line}: {:?} stood",
            scene.stood
        );
    }
}

/// One slow honest peer more, 600 kB of blocks a second where the others give five times that: it
/// brings its share, or nothing, but never makes the download longer.
#[test]
fn neutral_a_slow_honest_peer_more_never_makes_the_download_longer() {
    let steady = |pace_ms: u64| Manner::Steady(Duration::from_millis(pace_ms));
    let mut manners = vec![(0, steady(2_500))];
    for (number, pace_ms) in (1..).zip([350, 700, 700, 700, 850]) {
        manners.push((number, steady(pace_ms)));
    }
    let mut without = Scene::among(6_000, &manners[1..]);
    without.play(LONG_ENOUGH);
    report("without the slow peer", &without);
    let mut with = Scene::among(6_000, &manners);
    with.play(LONG_ENOUGH);
    report("with the slow peer", &with);

    assert_eq!(with.left, Vec::new());
    assert!(with.now - with.start <= without.now - without.start);
    // One percent is allowed over a whole sync; here the slow peer is one of six all along.
    assert!(with.given_twice <= with.block_hashes.len() / 50);
}

/// Three silent peers at the end of the chain, with nothing past the window: the block they were
/// all asked for comes from an honest one before the block timeout.
#[test]
fn breaking_three_silent_peers_do_not_hold_the_last_blocks_for_ten_minutes() {
    let silent = [0, 1, 2].map(|number| (number, Manner::Silent));
    for (line, pace) in PACES {
        let mut scene = Scene::among(300, &honest_and(&silent, pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, end of the chain, three silent"), &scene);

        assert!(scene.scheduler.is_complete());
        assert!(scene.now - scene.start < BLOCK_TIMEOUT / 4);
    }
}

/// Once: 1,100 blocks, one peer that gives a block every nineteen seconds and owes some of the last
/// ones.
#[test]
fn passing_the_end_does_not_wait_for_a_peer_of_nineteen_seconds_a_block() {
    let very_slow = [(0, Manner::Steady(Duration::from_secs(19)))];
    for (line, pace) in PACES {
        let mut alone = Scene::among(1_100, &honest_and(&[], pace));
        alone.play(LONG_ENOUGH);
        report(&format!("{line}, replay, without it"), &alone);
        let mut scene = Scene::among(1_100, &honest_and(&very_slow, pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, replay, with it"), &scene);

        let alone_lasted = alone.now - alone.start;
        assert!(scene.scheduler.is_complete());
        assert!(scene.now - scene.start <= alone_lasted + 5 * STALLING_TIMEOUT_DEFAULT);
    }
}

/// The other replay: the validation has the blocks of several seconds before it, and the first peer
/// asked never answers. It stands a few seconds, once.
#[test]
fn breaking_a_peer_silent_from_the_start_holds_the_validation_back_a_few_seconds() {
    for (line, pace) in PACES {
        let mut alone = Scene::among(2_000, &honest_and(&[], pace));
        alone.play(LONG_ENOUGH);
        let mut scene = Scene::among(2_000, &honest_and(&[(0, Manner::Silent)], pace));
        scene.play(LONG_ENOUGH);
        report(&format!("{line}, silent from the start"), &scene);

        assert!(scene.scheduler.is_complete());
        assert!(scene.stood <= alone.stood + 4 * STALLING_TIMEOUT_DEFAULT);
        assert!(scene.now - scene.start <= alone.now - alone.start + 4 * STALLING_TIMEOUT_DEFAULT);
    }
}

/// The last block, which only the slow peer has, waits to be asked of it: that does not keep the
/// blocks it owes, and holds everything back with, from an idle peer that has them.
#[test]
fn breaking_a_block_nobody_else_has_does_not_keep_late_ones_from_idle_peers() {
    let start = Instant::now();
    let block_hashes = hashes(12);
    let mut scheduler = BlockScheduler::new(block_hashes.clone(), WINDOW_BLOCKS, 3);
    scheduler.add_peer(peer(0), start);
    scheduler.plan_requests(start);
    scheduler.add_peer(peer(1), start);
    scheduler.limit_peer(peer(1), 11);
    let mut asked_of_the_idle_one = Vec::new();
    for second in 1..100 {
        let now = start + Duration::from_secs(second);
        for (asked, requested) in scheduler.plan_requests(now) {
            if asked == peer(1) {
                asked_of_the_idle_one.extend(requested);
            }
        }
        while let Some(position) = scheduler.oldest_in_flight(peer(1)) {
            scheduler.receive(peer(1), &block_hashes[position], now);
        }
    }

    assert_eq!(scheduler.in_flight_count_of(peer(0)), 3);
    assert!(
        asked_of_the_idle_one.contains(&block_hashes[0]),
        "asked of the idle peer: {} blocks, never the first",
        asked_of_the_idle_one.len()
    );
}

/// Blocks of a window of eight: peer 0 owes block 0, gives nothing, and holds the window back one
/// second after the validation began to wait for it.
fn window_held_back_by_peer_0(start: Instant) -> (BlockScheduler<'static>, Vec<BlockHash>) {
    let block_hashes = hashes(40);
    let mut scheduler = BlockScheduler::new(block_hashes.clone(), 8, 1);
    for number in 0..3 {
        scheduler.add_peer(peer(number), start);
    }
    let mut now = start;
    for _round in 0..5 {
        scheduler.plan_requests(now);
        now += Duration::from_millis(200);
        for number in [1, 2] {
            if let Some(position) = scheduler.oldest_in_flight(peer(number)) {
                scheduler.receive(peer(number), &block_hashes[position], now);
            }
        }
    }
    (scheduler, block_hashes)
}

/// A peer marked as holding the window back is no longer so once another peer gave the block: it is
/// not left for it afterwards.
#[test]
fn inverse_a_peer_whose_late_block_came_from_another_is_not_left_for_it() {
    let start = Instant::now();
    let (mut scheduler, block_hashes) = window_held_back_by_peer_0(start);
    let mut now = start + Duration::from_secs(1);
    while scheduler.next_delivery_position() == 0 {
        now += STEP;
        scheduler.plan_requests(now);
        assert_eq!(scheduler.find_slow_peer(now, BLOCK_TIMEOUT), None);
        for number in [1, 2] {
            if let Some(position) = scheduler.oldest_in_flight(peer(number)) {
                scheduler.receive(peer(number), &block_hashes[position], now);
            }
        }
        while scheduler.take_deliverable().is_some() {}
    }
    let block_0_came_at = now;

    let mut left = None;
    while left.is_none() && now < block_0_came_at + 2 * STALLING_TIMEOUT_DEFAULT {
        now += STEP;
        left = scheduler.find_slow_peer(now, BLOCK_TIMEOUT);
    }

    assert_eq!(scheduler.in_flight_count_of(peer(0)), 1);
    assert_eq!(left, None);
}
