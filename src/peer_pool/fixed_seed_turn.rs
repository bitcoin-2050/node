//! The addresses written in the program, taken once when nobody else gives any.

use std::time::Duration;

use super::PeerPool;
use crate::address::GossipedAddress;
use crate::address_book::sources::AddressSource;
use crate::address_book::{AdmissionOutcome, random_below};
use crate::clock::Instant;
use crate::clock::seconds_now;
use crate::fixed_seeds::fixed_seeds_of;
use crate::handshake::REQUIRED_PEER_SERVICES;
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork};

/// How long the DNS seeds, the nodes of `-seednode` and those of `-addnode` have to give addresses first.
const WAIT_FOR_THE_OTHERS: Duration = Duration::from_mins(1);
/// How often the book is looked at.
const LOOK_INTERVAL: Duration = Duration::from_millis(500);
/// How long ago they are said to have been seen: at least this, and at most twice as much. An address that a peer tells of is newer.
const SEEN_AT_LEAST_SECONDS_AGO: u32 = 7 * 24 * 60 * 60;
/// Who told of them, by the name that other nodes give.
const NAME_AS_A_SOURCE: &str = "fixedseeds";

/// Who else may give addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtherSources {
    /// The DNS seeds, or nodes that the operator named.
    Some,
    None,
}

/// The wait before they are taken.
#[derive(Debug)]
pub(super) struct FixedSeedTurn {
    others: OtherSources,
    started_at: Instant,
    next_look_at: Instant,
}

impl PeerPool {
    /// Takes the addresses written in the program for the networks that the node reaches and has no address of, a minute after `now`, or at
    /// once when there are no `others` to give any.
    pub fn fall_back_on_fixed_seeds(&mut self, others: OtherSources, now: Instant) {
        self.from_outside.fixed_seed_turn = Some(FixedSeedTurn {
            others,
            started_at: now,
            next_look_at: now,
        });
    }

    /// Takes them once their turn has come; there is one turn.
    pub(crate) fn take_fixed_seeds_when_due(&mut self, now: Instant) {
        let Some(turn) = self.from_outside.fixed_seed_turn.as_mut() else {
            return;
        };
        if now < turn.next_look_at {
            return;
        }
        turn.next_look_at = now + LOOK_INTERVAL;
        let has_waited = now.saturating_duration_since(turn.started_at) > WAIT_FOR_THE_OTHERS;
        if !has_waited && turn.others == OtherSources::Some {
            return;
        }
        let networks = self.networks_without_an_address();
        if networks.is_empty() {
            return;
        }
        if has_waited {
            crate::log_info!(
                "Adding fixed seeds as 60 seconds have passed and addrman is empty for at least one reachable network"
            );
        } else {
            crate::log_info!(
                "Adding fixed seeds as -dnsseed=0 (or IPv4/IPv6 connections are disabled via -onlynet) and neither -addnode nor -seednode are provided"
            );
        }
        self.from_outside.fixed_seed_turn = None;
        self.add_fixed_seeds_of(&networks);
    }

    fn networks_without_an_address(&self) -> Vec<PeerNetwork> {
        let sizes = self.book.table_sizes();
        let reached = PeerNetwork::ALL.into_iter();
        reached
            .filter(|network| {
                self.reachable.contains(*network) && sizes.of_network(*network).total() == 0
            })
            .collect()
    }

    fn add_fixed_seeds_of(&mut self, networks: &[PeerNetwork]) {
        let source = AddressSource::of_name(NAME_AS_A_SOURCE);
        let mut added_count = 0_usize;
        for seed in fixed_seeds_of(self.options.chain) {
            if !networks.contains(&seed.network()) {
                continue;
            }
            let outcome = self.book.add_gossiped_address(&as_seen_long_ago(seed));
            if outcome == AdmissionOutcome::Added {
                self.book.note_source(seed, source);
                added_count = added_count.saturating_add(1);
            }
        }
        crate::log_info!("Added {added_count} fixed seeds from reachable networks.");
    }
}

/// `seed` as a peer would tell of it that saw it one to two weeks ago.
fn as_seen_long_ago(seed: PeerEndpoint) -> GossipedAddress {
    let spread = usize::try_from(SEEN_AT_LEAST_SECONDS_AGO).unwrap_or(usize::MAX);
    let more_seconds = u32::try_from(random_below(spread)).unwrap_or(0);
    let age_seconds = SEEN_AT_LEAST_SECONDS_AGO.saturating_add(more_seconds);
    GossipedAddress {
        time_seconds: seconds_now().saturating_sub(age_seconds),
        services: REQUIRED_PEER_SERVICES,
        address: seed.network_address(),
        port: seed.port(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::automatic_pool;
    use super::*;
    use crate::chain::ChainName;

    const PAST_THE_MINUTE: Duration = Duration::from_secs(61);

    fn addresses_of(pool: &PeerPool) -> Vec<PeerNetwork> {
        let remembered = pool.book.addresses_to_remember();
        remembered.iter().map(PeerEndpoint::network).collect()
    }

    /// The seeds did not answer: a minute later, the node has somebody to call.
    #[test]
    fn passing_a_node_that_nobody_helped_takes_the_addresses_of_the_program() {
        let mut pool = automatic_pool(ChainName::Mainnet);
        let started = Instant::now();
        pool.fall_back_on_fixed_seeds(OtherSources::Some, started);
        pool.take_fixed_seeds_when_due(started);
        assert_eq!(addresses_of(&pool), []);

        pool.take_fixed_seeds_when_due(started + PAST_THE_MINUTE);

        // Two of them may draw the same place of the book: the second is not kept.
        let seed_count = fixed_seeds_of(ChainName::Mainnet).len();
        let kept_count = addresses_of(&pool).len();
        assert!(kept_count + 5 >= seed_count, "{kept_count}");
        assert_eq!(pool.book.candidate_count(), kept_count);
    }

    #[test]
    fn inverse_with_nobody_else_to_ask_they_are_taken_at_once() {
        let mut pool = automatic_pool(ChainName::Mainnet);
        let started = Instant::now();
        pool.fall_back_on_fixed_seeds(OtherSources::None, started);

        pool.take_fixed_seeds_when_due(started);

        assert_ne!(addresses_of(&pool), []);
    }

    /// `-fixedseeds=0`: nobody gave the pool a turn to take.
    #[test]
    fn breaking_a_node_told_not_to_takes_none() {
        let mut pool = automatic_pool(ChainName::Mainnet);
        pool.take_fixed_seeds_when_due(Instant::now() + PAST_THE_MINUTE);
        assert_eq!(addresses_of(&pool), []);
    }

    /// A network that has an address already takes none of the program's, and the others take theirs.
    #[test]
    fn neutral_a_network_that_has_an_address_keeps_to_its_own() {
        let mut pool = automatic_pool(ChainName::Mainnet);
        let started = Instant::now();
        pool.fall_back_on_fixed_seeds(OtherSources::Some, started);
        let known = PeerEndpoint::from(std::net::SocketAddr::from(([203, 0, 114, 11], 8_333)));
        pool.book.add_gossiped_address(&as_seen_long_ago(known));

        pool.take_fixed_seeds_when_due(started + PAST_THE_MINUTE);

        let networks = addresses_of(&pool);
        let of_ipv4 = networks.iter().filter(|one| **one == PeerNetwork::Ipv4);
        assert_eq!(of_ipv4.count(), 1);
        assert!(networks.contains(&PeerNetwork::Ipv6));
    }

    /// Nobody told of them but the program, under the name that other nodes give.
    #[test]
    fn derived_the_program_is_the_source_of_its_addresses() {
        let mut pool = automatic_pool(ChainName::Mainnet);

        pool.add_fixed_seeds_of(&PeerNetwork::ALL);

        let kept = pool.book.addresses_to_remember();
        assert_ne!(kept.len(), 0);
        for address in kept {
            let source = pool.book.source_of(address);
            assert_eq!(source, AddressSource::of_name("fixedseeds"), "{address}");
        }
    }

    /// An address that a peer tells of is newer than any of the program's.
    #[test]
    fn derived_they_are_said_to_be_a_week_old_at_least_and_two_at_most() {
        const WEEK_SECONDS: u32 = 7 * 24 * 60 * 60;
        for seed in fixed_seeds_of(ChainName::Mainnet) {
            let age_seconds = seconds_now() - as_seen_long_ago(seed).time_seconds;
            assert!((WEEK_SECONDS..=2 * WEEK_SECONDS + 1).contains(&age_seconds));
        }
    }
}
