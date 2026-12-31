//! When a node that knows some peers asks the DNS seeds: a few at a time, and only as long as those peers do not answer. Each question tells who runs a
//! seed that this node starts, and a seed that is asked often has much to say about the network. Other nodes wait as long.
//!
//! The nodes that the operator gave to be asked first (`-seednode`) have their own time before.

use std::time::Duration;

use super::address_fetches::ENOUGH_OUTBOUND_PEERS;
use crate::address_book::random_below;
use crate::clock::Instant;

/// How long the operator's seed nodes have to bring peers.
const TIME_OF_THE_SEED_NODES: Duration = Duration::from_secs(30);
/// How long the known peers have to answer before each turn.
const WAIT_WITH_FEW_ADDRESSES: Duration = Duration::from_secs(11);
/// The same with so many addresses that some of them must answer.
const WAIT_WITH_MANY_ADDRESSES: Duration = Duration::from_mins(5);
const MANY_ADDRESSES: usize = 1_000;
/// The seeds asked in one turn.
const SEEDS_IN_A_TURN: usize = 3;
/// Between two looks at the peers of a node whose seed nodes are asked.
const LOOK_INTERVAL: Duration = Duration::from_millis(500);

/// What the node knows when it looks at whom to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KnownPeers {
    /// Its outbound peers that give addresses and payments.
    pub(super) outbound_count: usize,
    /// The addresses in its book.
    pub(super) address_count: usize,
}

impl KnownPeers {
    const fn are_enough(self) -> bool {
        self.outbound_count >= ENOUGH_OUTBOUND_PEERS
    }
}

/// What is to be done at one look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SeedTurn {
    Wait,
    Ask(Vec<&'static str>),
    /// No seed is asked any more by turns.
    Over,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The operator's seed nodes are asked until then.
    SeedNodes { until: Instant },
    /// The next turn has not begun.
    BetweenTurns,
    /// The known peers have until then.
    KnownPeers { until: Instant },
}

/// The seeds that were not asked yet, and what is awaited before the next ones are.
#[derive(Debug)]
pub(super) struct SeedTurns {
    /// In the order drawn, the next one last.
    left: Vec<&'static str>,
    stage: Stage,
    next_look_at: Instant,
    has_asked: bool,
}

impl SeedTurns {
    /// The turns of `seeds`, in an order drawn, for a node that asks its operator's seed nodes first when it `has_seed_nodes`.
    pub(super) fn starting_at(
        now: Instant,
        seeds: &[&'static str],
        seed_nodes: usize,
    ) -> SeedTurns {
        let mut in_order = seeds.to_vec();
        let mut left = Vec::with_capacity(in_order.len());
        while !in_order.is_empty() {
            left.push(in_order.swap_remove(random_below(in_order.len())));
        }
        let stage = if seed_nodes == 0 {
            Stage::BetweenTurns
        } else {
            crate::log_info!(
                "-seednode: these nodes have {} seconds to give enough peers; the DNS seeds are asked after that.",
                TIME_OF_THE_SEED_NODES.as_secs()
            );
            Stage::SeedNodes {
                until: now + TIME_OF_THE_SEED_NODES,
            }
        };
        SeedTurns {
            left,
            stage,
            next_look_at: now,
            has_asked: false,
        }
    }

    /// What is to be done at `now` with the peers `known`.
    pub(super) fn look(&mut self, now: Instant, known: KnownPeers) -> SeedTurn {
        if now < self.next_look_at {
            return SeedTurn::Wait;
        }
        match self.stage {
            Stage::SeedNodes { until } => self.look_at_the_seed_nodes(now, until, known),
            Stage::BetweenTurns => self.begin_a_turn(now, known),
            Stage::KnownPeers { until } => self.look_at_the_known_peers(now, until, known),
        }
    }

    fn look_at_the_seed_nodes(
        &mut self,
        now: Instant,
        until: Instant,
        known: KnownPeers,
    ) -> SeedTurn {
        if now >= until {
            crate::log_info!("The nodes of -seednode gave too few peers: the DNS seeds are asked.");
            return self.begin_a_turn(now, known);
        }
        if known.are_enough() {
            crate::log_info!("P2P peers available. The nodes of -seednode gave enough of them.");
            return SeedTurn::Over;
        }
        self.next_look_at = now + LOOK_INTERVAL;
        SeedTurn::Wait
    }

    /// A node that knows nobody asks all the seeds at once; any other gives the peers it knows their time.
    fn begin_a_turn(&mut self, now: Instant, known: KnownPeers) -> SeedTurn {
        if self.left.is_empty() {
            return SeedTurn::Over;
        }
        if known.address_count == 0 {
            return self.ask(self.left.len());
        }
        let wait = if known.address_count >= MANY_ADDRESSES {
            WAIT_WITH_MANY_ADDRESSES
        } else {
            WAIT_WITH_FEW_ADDRESSES
        };
        crate::log_info!(
            "Waiting {} seconds before querying DNS seeds.",
            wait.as_secs()
        );
        self.stage = Stage::KnownPeers { until: now + wait };
        self.next_look_at = now + WAIT_WITH_FEW_ADDRESSES;
        SeedTurn::Wait
    }

    fn look_at_the_known_peers(
        &mut self,
        now: Instant,
        until: Instant,
        known: KnownPeers,
    ) -> SeedTurn {
        if known.are_enough() {
            let ending = if self.has_asked {
                "Finished DNS seeding."
            } else {
                "Skipped DNS seeding."
            };
            crate::log_info!("P2P peers available. {ending}");
            return SeedTurn::Over;
        }
        if now < until {
            self.next_look_at = until.min(now + WAIT_WITH_FEW_ADDRESSES);
            return SeedTurn::Wait;
        }
        self.ask(SEEDS_IN_A_TURN)
    }

    fn ask(&mut self, count: usize) -> SeedTurn {
        let first = self.left.len().saturating_sub(count);
        self.stage = Stage::BetweenTurns;
        self.has_asked = true;
        SeedTurn::Ask(self.left.split_off(first))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEEDS: [&str; 5] = [
        "a.invalid",
        "b.invalid",
        "c.invalid",
        "d.invalid",
        "e.invalid",
    ];
    /// Written here and not taken from the code: a test that reads the time that it guards sees no change of it.
    const SEED_NODES_TIME_OF_OTHER_NODES: Duration = Duration::from_secs(30);
    const NOBODY: KnownPeers = KnownPeers {
        outbound_count: 0,
        address_count: 0,
    };
    const A_FEW_ADDRESSES: KnownPeers = KnownPeers {
        outbound_count: 1,
        address_count: 40,
    };
    const ENOUGH_PEERS: KnownPeers = KnownPeers {
        outbound_count: ENOUGH_OUTBOUND_PEERS,
        address_count: 40,
    };

    /// The names asked at one look, in their order; none when it was no turn to ask.
    fn asked(turn: SeedTurn) -> Vec<&'static str> {
        let SeedTurn::Ask(mut names) = turn else {
            panic!("no seed is asked: {turn:?}");
        };
        names.sort_unstable();
        names
    }

    #[test]
    fn passing_a_node_that_knows_nobody_asks_every_seed_at_once() {
        let now = Instant::now();
        let mut turns = SeedTurns::starting_at(now, &SEEDS, 0);

        assert_eq!(asked(turns.look(now, NOBODY)), SEEDS);

        assert_eq!(turns.look(now, NOBODY), SeedTurn::Over);
    }

    /// Three after eleven seconds, the two others eleven seconds later: each once.
    #[test]
    fn derived_known_peers_that_do_not_answer_have_the_seeds_asked_three_by_three() {
        let start = Instant::now();
        let mut turns = SeedTurns::starting_at(start, &SEEDS, 0);
        let just_before = Duration::from_millis(1);
        let mut names = Vec::new();
        let mut now = start;

        for count in [3, 2] {
            assert_eq!(turns.look(now, A_FEW_ADDRESSES), SeedTurn::Wait);
            now += WAIT_WITH_FEW_ADDRESSES;
            let too_early = now.checked_sub(just_before).unwrap();
            assert_eq!(turns.look(too_early, A_FEW_ADDRESSES), SeedTurn::Wait);
            let turn = asked(turns.look(now, A_FEW_ADDRESSES));
            assert_eq!(turn.len(), count);
            names.extend(turn);
        }

        names.sort_unstable();
        assert_eq!(names, SEEDS);
        assert_eq!(turns.look(now, A_FEW_ADDRESSES), SeedTurn::Over);
    }

    #[test]
    fn neutral_known_peers_that_answer_leave_the_seeds_in_peace() {
        let start = Instant::now();
        let mut turns = SeedTurns::starting_at(start, &SEEDS, 0);
        assert_eq!(turns.look(start, A_FEW_ADDRESSES), SeedTurn::Wait);

        let later = turns.look(start + WAIT_WITH_FEW_ADDRESSES, ENOUGH_PEERS);

        assert_eq!(later, SeedTurn::Over);
    }

    /// Among a thousand addresses, some must answer: they have five minutes, and are looked at meanwhile.
    #[test]
    fn inverse_with_many_addresses_the_wait_is_longer() {
        let start = Instant::now();
        let many = KnownPeers {
            outbound_count: 0,
            address_count: MANY_ADDRESSES,
        };
        let mut turns = SeedTurns::starting_at(start, &SEEDS, 0);
        assert_eq!(turns.look(start, many), SeedTurn::Wait);

        assert_eq!(
            turns.look(start + WAIT_WITH_FEW_ADDRESSES, many),
            SeedTurn::Wait
        );

        assert_eq!(
            asked(turns.look(start + WAIT_WITH_MANY_ADDRESSES, many)).len(),
            SEEDS_IN_A_TURN
        );
    }

    /// The operator's own seed nodes come first; those that bring nobody hand over to the DNS seeds.
    #[test]
    fn breaking_seed_nodes_that_bring_nobody_hand_over_after_their_time() {
        let start = Instant::now();
        let their_end = start + SEED_NODES_TIME_OF_OTHER_NODES;
        let mut turns = SeedTurns::starting_at(start, &SEEDS, 1);
        let last_wait = their_end - LOOK_INTERVAL;
        assert_eq!(turns.look(start, NOBODY), SeedTurn::Wait);
        assert_eq!(turns.look(last_wait, NOBODY), SeedTurn::Wait);

        let handed_over = turns.look(their_end, NOBODY);

        assert_eq!(asked(handed_over), SEEDS);
        let mut answered = SeedTurns::starting_at(start, &SEEDS, 1);
        assert_eq!(answered.look(start, ENOUGH_PEERS), SeedTurn::Over);
    }
}
