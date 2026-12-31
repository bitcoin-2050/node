//! The history goes on whatever its peers do, with the bounds full: simulated seconds, honest peers
//! that stay, and others that are silent, lack blocks, lie or leave.

use std::collections::HashSet;
use std::time::Duration;

use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::test_support::SeededRandom;

use super::{NO_WAIT, PER_PEER_BLOCKS, TestDirectory, hash_of, header_of, height_of, peer};
use crate::block_download::DownloadError;
use crate::clock::Instant;
use crate::lent_blocks::ahead::{AHEAD_MEMORY_BYTES, AheadWriter};
use crate::lent_blocks::{DELIVERED_BUDGET_BYTES, HistoryPriority, LentBlocks, PeerLoad};
use crate::misbehaviour::DropCause;
use crate::peer_pool::PeerId;

/// `TEST_LIVENESS_SEEDS` plays more of them: forty were.
const SEEDS_BY_DEFAULT: u64 = 2;
/// The size of a full block in 2026. Its bytes are zeros the system never has to give a page to.
const BLOCK_BYTES: usize = 1_700_000;
const HISTORY_BLOCKS: u32 = 1_500;
/// The blocks named to the loan ahead of the validation, as many.
const WINDOW_BLOCKS: u32 = 1_024;
const LOOK_EVERY: Duration = Duration::from_millis(100);
/// The simulated time runs ahead of the clock the loan measures the usual time of a block with:
/// every block came in no time, and the rest of the patience alone decides.
const AHEAD_OF_THE_CLOCK: Duration = Duration::from_hours(24);
/// A peer that owes a block for that long, and sends nothing, is left (`crate::block_patience`).
const LATE_AFTER: Duration = Duration::from_mins(1);
/// A block is asked of three peers at once at most: as many silent ones, one after the other, are
/// left at their minute. Only the first block of all ever waits that long.
const LONGEST_STANDSTILL: Duration = Duration::from_mins(3);
/// The block that holds the others back is asked for past the bound, and it alone.
const MOST_BLOCKS_PAST_THE_BOUND: usize = 1;
/// Past it the history is said to stand for ever.
const PATIENCE: Duration = Duration::from_mins(30);
const LONGEST_DELAY_MS: usize = 3_000;
const LONGEST_LIFE_SECONDS: usize = 300;

/// Who the node is connected to.
#[derive(Clone, Copy)]
struct Company {
    /// Honest peers that stay. They come after the first of the others, and before those that take
    /// their places: the longest connected are asked first.
    faithful: u64,
    others: u64,
    /// What the others are drawn among.
    behaviours: &'static [Behaviour],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behaviour {
    Honest,
    Silent,
    /// Answers that it lacks one block out of four.
    Lacking,
    /// Answers at once with the header alone.
    Lying,
}

struct SimulatedPeer {
    peer_id: PeerId,
    behaviour: Behaviour,
    leaves_at: Option<Duration>,
    owes: Vec<(Duration, BlockHash)>,
}

struct Simulation {
    loan: LentBlocks,
    random: SeededRandom,
    peers: Vec<SimulatedPeer>,
    company: Company,
    next_peer_number: u64,
    next_height: u32,
    /// The first height not named to the loan yet.
    first_unnamed: u32,
    asked: HashSet<BlockHash>,
    asked_again_count: usize,
    start: Instant,
    elapsed: Duration,
    last_taken_at: Duration,
    longest_standstill: Duration,
}

impl Simulation {
    fn new(loan: LentBlocks, company: Company, seed: u64) -> Simulation {
        loan.note_good_copy(BLOCK_BYTES);
        let mut simulation = Simulation {
            loan,
            random: SeededRandom::new(seed + 1),
            peers: Vec::new(),
            company,
            next_peer_number: 0,
            next_height: 1,
            first_unnamed: 1,
            asked: HashSet::new(),
            asked_again_count: 0,
            start: Instant::now() + AHEAD_OF_THE_CLOCK,
            elapsed: Duration::ZERO,
            last_taken_at: Duration::ZERO,
            longest_standstill: Duration::ZERO,
        };
        for _other in 0..company.others {
            simulation.welcome_another();
        }
        for _faithful in 0..company.faithful {
            let peer_id = simulation.next_id();
            simulation.peers.push(SimulatedPeer {
                peer_id,
                behaviour: Behaviour::Honest,
                leaves_at: None,
                owes: Vec::new(),
            });
        }
        simulation
    }

    fn now(&self) -> Instant {
        self.start + self.elapsed
    }

    fn next_id(&mut self) -> PeerId {
        self.next_peer_number += 1;
        peer(self.next_peer_number)
    }

    fn welcome_another(&mut self) {
        let behaviours = self.company.behaviours;
        let drawn = self.random.below(behaviours.len());
        let life_seconds = u64::try_from(self.random.between_one_and(LONGEST_LIFE_SECONDS));
        let life = Duration::from_secs(life_seconds.unwrap());
        let peer_id = self.next_id();
        self.peers.push(SimulatedPeer {
            peer_id,
            behaviour: *behaviours.get(drawn).unwrap(),
            leaves_at: Some(self.elapsed + life),
            owes: Vec::new(),
        });
    }

    /// The peer goes, and another takes its place; those that stay are never left.
    fn leave(&mut self, leaving: PeerId) {
        let before = self.peers.len();
        self.peers
            .retain(|one| one.peer_id != leaving || one.leaves_at.is_none());
        if self.peers.len() < before {
            self.loan.release_peer(leaving);
            self.welcome_another();
        }
    }

    fn part_with_those_that_leave(&mut self) {
        let mut leaving = Vec::new();
        for one in &self.peers {
            if one
                .leaves_at
                .is_some_and(|leaves_at| leaves_at <= self.elapsed)
            {
                leaving.push(one.peer_id);
            }
        }
        for overdue in self.loan.release_overdue(self.now(), LATE_AFTER) {
            leaving.push(overdue.peer);
        }
        leaving.sort();
        for one in leaving {
            self.leave(one);
        }
    }

    fn ask(&mut self) {
        let loads: Vec<PeerLoad> = self
            .peers
            .iter()
            .map(|one| PeerLoad {
                peer: one.peer_id,
                active_in_flight: 0,
            })
            .collect();
        let now = self.now();
        let priority = HistoryPriority::HalfThePeers;
        let mut requests = self.loan.lend_ahead(&loads, priority, PER_PEER_BLOCKS, now);
        requests.extend(self.loan.lend_round(&loads, PER_PEER_BLOCKS, now));
        for request in requests {
            let asked = self
                .peers
                .iter_mut()
                .find(|one| one.peer_id == request.peer);
            let asked = asked.unwrap();
            for block_hash in request.block_hashes {
                self.asked_again_count += usize::from(!self.asked.insert(block_hash));
                let delay_ms = u64::try_from(self.random.below(LONGEST_DELAY_MS)).unwrap();
                let due_at = self.elapsed + Duration::from_millis(delay_ms);
                asked.owes.push((due_at, block_hash));
            }
        }
    }

    fn answer(&mut self) {
        for one in &mut self.peers {
            if one.behaviour == Behaviour::Silent {
                continue;
            }
            let elapsed = self.elapsed;
            let due: Vec<BlockHash> = one
                .owes
                .extract_if(.., |(due_at, _block_hash)| *due_at <= elapsed)
                .map(|(_due_at, block_hash)| block_hash)
                .collect();
            for block_hash in due {
                if one.behaviour == Behaviour::Lacking && self.random.one_in(4) {
                    let _lent_count = self.loan.not_found(one.peer_id, &[block_hash]);
                    continue;
                }
                let height = height_of(block_hash);
                let mut payload = header_of(height).encode();
                if one.behaviour != Behaviour::Lying {
                    payload = large_payload(&payload);
                }
                let _delivery = self.loan.deliver(one.peer_id, payload);
            }
        }
    }

    fn take(&mut self) {
        while let Some(delivered) = self.loan.take_delivered(self.next_height, NO_WAIT) {
            if delivered.payload.len() < BLOCK_BYTES {
                let liar = delivered.peer;
                let cause = DropCause::Download(DownloadError::HeightOverflow);
                self.loan.refuse_copy(delivered, cause);
                self.leave(liar);
                continue;
            }
            self.loan.note_good_copy(delivered.payload.len());
            let standstill = self.elapsed.saturating_sub(self.last_taken_at);
            self.longest_standstill = self.longest_standstill.max(standstill);
            self.last_taken_at = self.elapsed;
            self.next_height += 1;
        }
    }

    /// The blocks in memory or on their way past those `bound_bytes` holds.
    fn blocks_past(&self, bound_bytes: usize) -> usize {
        let book = self.loan.book();
        let on_their_way = book.in_flight.len() * BLOCK_BYTES;
        let past_bytes = (book.delivered_bytes + on_their_way).saturating_sub(bound_bytes);
        past_bytes.div_ceil(BLOCK_BYTES)
    }

    fn name_the_window(&mut self) {
        let window_end = (self.next_height + WINDOW_BLOCKS).min(HISTORY_BLOCKS);
        for height in self.first_unnamed..=window_end {
            self.loan.want(height, hash_of(height));
        }
        self.first_unnamed = window_end + 1;
    }

    /// Until the last block is taken, or none for too long; the most blocks past the bound.
    fn run(&mut self, bound_bytes: usize) -> usize {
        let mut most_past_the_bound = 0;
        while self.next_height <= HISTORY_BLOCKS {
            self.name_the_window();
            self.part_with_those_that_leave();
            self.ask();
            most_past_the_bound = most_past_the_bound.max(self.blocks_past(bound_bytes));
            self.answer();
            self.take();
            self.elapsed += LOOK_EVERY;
            if self.elapsed.saturating_sub(self.last_taken_at) > PATIENCE {
                break;
            }
        }
        most_past_the_bound
    }
}

/// `header`, then zeros: a block of [`BLOCK_BYTES`] that takes one page.
fn large_payload(header: &[u8]) -> Vec<u8> {
    let mut payload = vec![0; BLOCK_BYTES];
    let (start, _zeros) = payload.split_at_mut(header.len());
    start.copy_from_slice(header);
    payload
}

/// What the simulations of a scene gave.
#[derive(Default)]
struct Summary {
    seeds: u64,
    simulated: Duration,
    longest_standstill: Duration,
    most_past_the_bound: usize,
    asked_again_count: usize,
}

impl Summary {
    fn add(&mut self, simulation: &Simulation, past_the_bound: usize, seed: u64) {
        assert!(
            simulation.next_height > HISTORY_BLOCKS,
            "seed {seed}: the history stands at {} since {:?}",
            simulation.next_height,
            simulation.last_taken_at
        );
        self.seeds += 1;
        self.simulated += simulation.elapsed;
        self.longest_standstill = self.longest_standstill.max(simulation.longest_standstill);
        self.asked_again_count += simulation.asked_again_count;
        self.most_past_the_bound = self.most_past_the_bound.max(past_the_bound);
    }

    fn check(&self, scene: &str) {
        println!(
            "{scene}: {:?} simulated, {:?} at most without a block, {} blocks past the bound at most, {} of {} asked for again",
            self.simulated,
            self.longest_standstill,
            self.most_past_the_bound,
            self.asked_again_count,
            self.seeds * u64::from(HISTORY_BLOCKS)
        );
        assert!(self.longest_standstill <= LONGEST_STANDSTILL);
        assert!(self.most_past_the_bound <= MOST_BLOCKS_PAST_THE_BOUND);
    }
}

fn seed_count() -> u64 {
    std::env::var("TEST_LIVENESS_SEEDS").map_or(SEEDS_BY_DEFAULT, |count| count.parse().unwrap())
}

const ANY_BEHAVIOUR: &[Behaviour] = &[
    Behaviour::Honest,
    Behaviour::Silent,
    Behaviour::Lacking,
    Behaviour::Lying,
];
/// The peers the node chose: three honest ones that stay, seven it knows nothing of.
const CHOSEN_PEERS: Company = Company {
    faithful: 3,
    others: 7,
    behaviours: ANY_BEHAVIOUR,
};
/// The same node, which one attacker connects to thirty times, to answer nothing.
const SILENT_CROWD: Company = Company {
    faithful: 10,
    others: 30,
    behaviours: &[Behaviour::Silent],
};

fn play_in_memory_alone(company: Company) -> Summary {
    let mut summary = Summary::default();
    for seed in 0..seed_count() {
        let mut simulation = Simulation::new(LentBlocks::new(), company, seed);
        let past_the_bound = simulation.run(DELIVERED_BUDGET_BYTES);
        summary.add(&simulation, past_the_bound, seed);
    }
    summary
}

fn play_behind_a_still_disk(company: Company) -> Summary {
    let mut summary = Summary::default();
    for seed in 0..seed_count() {
        let directory = TestDirectory::new(&format!("liveness-{}-{seed}", company.others));
        let loan = LentBlocks::new();
        loan.note_active_caught_up();
        let writer = AheadWriter::start(&loan, directory.spill(DELIVERED_BUDGET_BYTES / 2));
        let still_disk = writer.spill().lock();
        let mut simulation = Simulation::new(loan, company, seed);
        let past_the_bound = simulation.run(AHEAD_MEMORY_BYTES);
        summary.add(&simulation, past_the_bound, seed);
        drop(still_disk);
        drop(writer);
    }
    summary
}

/// On the way to the tip, within the 64 MiB of the memory alone.
#[test]
fn breaking_the_history_goes_on_within_a_full_memory_whatever_the_peers_do() {
    play_in_memory_alone(CHOSEN_PEERS).check("in memory alone");
}

/// Once at the tip, the disk standing still, within the 320 MiB of the memory.
#[test]
fn breaking_the_history_goes_on_behind_a_still_disk_whatever_the_peers_do() {
    play_behind_a_still_disk(CHOSEN_PEERS).check("behind a still disk");
}

/// Silent peers enough to be asked for every block the memory holds: once they are left, the honest
/// ones are asked.
#[test]
fn breaking_a_silent_crowd_does_not_hold_the_history() {
    play_behind_a_still_disk(SILENT_CROWD).check("among a silent crowd");
}
