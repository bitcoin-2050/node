//! The addresses an automatic connection may be opened to, drawn: half the time among those that
//! answered once, whatever the count of the others, and the less often the more they failed.

use std::time::Duration;

use super::random_below;
use crate::clock::Instant;
use crate::peer_endpoint::{PeerEndpoint, PeerNetwork, ReachableNetworks};

/// What the chance is multiplied by for an address tried within the last ten minutes.
const RECENT_TRY_CHANCE: f64 = 0.01;
/// What each failure leaves of the chance (`0.66`).
const FAILURE_CHANCE: f64 = 0.66;
/// The failures past which the chance falls no further (`8`).
const MOST_FAILURES_COUNTED: u32 = 8;
/// What each address passed over raises the chance of the next by (`1.2`).
const CHANCE_GROWTH: f64 = 1.2;
/// How long a try counts as recent.
const RECENT_TRY: Duration = Duration::from_mins(10);
/// A try more recent than this keeps an address in its place, whatever else is known of it
/// (`1min`).
const TRY_UNDER_WAY: Duration = Duration::from_mins(1);
/// The failures, without a single success, that make an address of no use.
const MOST_FAILURES_WITHOUT_SUCCESS: u32 = 3;
/// The steps of a random chance.
const CHANCE_STEPS: usize = 1 << 30;

/// The connections tried to one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Tries {
    pub(super) last: Instant,
    /// The failures counted since the last success.
    pub(super) failures: u32,
    /// When the last of them was counted.
    pub(super) last_counted: Option<Instant>,
}

impl Tries {
    /// How readily the address is drawn, one at most.
    fn chance(self, now: Instant) -> f64 {
        let is_recent = now.saturating_duration_since(self.last) < RECENT_TRY;
        let of_recency = if is_recent { RECENT_TRY_CHANCE } else { 1.0 };
        let failures = self.failures.min(MOST_FAILURES_COUNTED);
        let mut of_failures = 1.0;
        for _ in 0..failures {
            of_failures *= FAILURE_CHANCE;
        }
        of_recency * of_failures
    }

    /// Whether a connection to the address is being tried.
    pub(super) fn is_under_way(self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) <= TRY_UNDER_WAY
    }

    /// Whether it failed too often for an address that never answered.
    pub(super) fn has_failed_for_good(self) -> bool {
        self.failures >= MOST_FAILURES_WITHOUT_SUCCESS
    }
}

/// Which of the two tables an address is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AddressTable {
    /// Heard of, never answered.
    New,
    /// Answered a connection once.
    Tried,
}

/// Which networks a draw takes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DrawNetworks {
    /// Every one the node reaches.
    Reachable,
    /// This one alone, when the node reaches it.
    Only(PeerNetwork),
}

/// The candidates of both tables, and the networks they may be drawn from.
#[derive(Debug, Default)]
pub(super) struct Candidates {
    new: CandidateTable,
    tried: CandidateTable,
    reachable: ReachableNetworks,
    /// How many candidates were added so far: the rank of the next.
    added_count: u64,
}

/// A candidate, and its rank among all those added.
#[derive(Debug, Clone, Copy)]
struct Held {
    address: PeerEndpoint,
    rank: u64,
}

/// The candidates of one table, by network: a draw among a few onion services does not go through
/// the thousands of others.
#[derive(Debug, Default)]
struct CandidateTable {
    ipv4: Vec<Held>,
    ipv6: Vec<Held>,
    onion: Vec<Held>,
    i2p: Vec<Held>,
    cjdns: Vec<Held>,
}

impl CandidateTable {
    fn list(&self, network: PeerNetwork) -> &[Held] {
        match network {
            PeerNetwork::Ipv4 => &self.ipv4,
            PeerNetwork::Ipv6 => &self.ipv6,
            PeerNetwork::Onion => &self.onion,
            PeerNetwork::I2p => &self.i2p,
            PeerNetwork::Cjdns => &self.cjdns,
        }
    }

    fn list_mut(&mut self, network: PeerNetwork) -> &mut Vec<Held> {
        match network {
            PeerNetwork::Ipv4 => &mut self.ipv4,
            PeerNetwork::Ipv6 => &mut self.ipv6,
            PeerNetwork::Onion => &mut self.onion,
            PeerNetwork::I2p => &mut self.i2p,
            PeerNetwork::Cjdns => &mut self.cjdns,
        }
    }

    fn count_among(&self, networks: ReachableNetworks) -> usize {
        let mut count = 0_usize;
        for network in PeerNetwork::ALL {
            if networks.contains(network) {
                count = count.saturating_add(self.list(network).len());
            }
        }
        count
    }

    /// The candidate at `position` of those of `networks`, one network after the other, and its
    /// place in its own.
    fn candidate_at(
        &self,
        networks: ReachableNetworks,
        position: usize,
    ) -> Option<(PeerEndpoint, usize)> {
        let mut position = position;
        for network in PeerNetwork::ALL {
            if !networks.contains(network) {
                continue;
            }
            let addresses = self.list(network);
            if let Some(held) = addresses.get(position) {
                return Some((held.address, position));
            }
            position = position.saturating_sub(addresses.len());
        }
        None
    }

    /// Every candidate, with the network it is listed under.
    fn each(&self) -> impl Iterator<Item = (PeerNetwork, &PeerEndpoint)> {
        PeerNetwork::ALL.into_iter().flat_map(|network| {
            let held = self.list(network).iter();
            held.map(move |held| (network, &held.address))
        })
    }

    /// Where `address` is among the candidates of its network.
    fn position_of(&self, address: &PeerEndpoint) -> Option<usize> {
        let addresses = self.list(address.network());
        addresses.iter().position(|held| held.address == *address)
    }

    /// The network whose first candidate was added before those of the others.
    fn network_of_the_oldest(&self) -> Option<PeerNetwork> {
        let mut oldest: Option<(u64, PeerNetwork)> = None;
        for network in PeerNetwork::ALL {
            let Some(first) = self.list(network).first() else {
                continue;
            };
            if oldest.is_none_or(|(rank, _)| first.rank < rank) {
                oldest = Some((first.rank, network));
            }
        }
        oldest.map(|(_, network)| network)
    }
}

/// Where a candidate drawn is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Draw {
    pub(super) address: PeerEndpoint,
    table: AddressTable,
    /// Its place among its table's candidates of its network.
    position: usize,
}

impl Candidates {
    /// Every candidate, with its table and the network it is listed under.
    pub(super) fn each(&self) -> impl Iterator<Item = (AddressTable, PeerNetwork, &PeerEndpoint)> {
        let new = self.new.each();
        let tried = self.tried.each();
        new.map(|(network, address)| (AddressTable::New, network, address))
            .chain(tried.map(|(network, address)| (AddressTable::Tried, network, address)))
    }

    /// Draws from `networks` alone from now on; the candidates of the others stay.
    pub(super) fn reach(&mut self, networks: ReachableNetworks) {
        self.reachable = networks;
    }

    pub(super) fn reachable(&self) -> ReachableNetworks {
        self.reachable
    }

    /// Every candidate, of the networks out of reach too.
    pub(super) fn count(&self) -> usize {
        self.count_among(ReachableNetworks::all())
    }

    /// The candidates of `networks`, whether the node reaches them or not.
    pub(super) fn count_among(&self, networks: ReachableNetworks) -> usize {
        let new_count = self.new.count_among(networks);
        new_count.saturating_add(self.tried.count_among(networks))
    }

    pub(super) fn contains(&self, address: &PeerEndpoint) -> bool {
        self.new.position_of(address).is_some() || self.tried.position_of(address).is_some()
    }

    pub(super) fn push(&mut self, address: PeerEndpoint, table: AddressTable) {
        let held = Held {
            address,
            rank: self.added_count,
        };
        self.added_count = self.added_count.saturating_add(1);
        self.table_mut(table).list_mut(address.network()).push(held);
    }

    /// Removes `address`; whether it was a candidate.
    pub(super) fn remove(&mut self, address: &PeerEndpoint) -> bool {
        for table in [AddressTable::New, AddressTable::Tried] {
            let candidates = self.table_mut(table);
            if let Some(position) = candidates.position_of(address) {
                candidates.list_mut(address.network()).swap_remove(position);
                return true;
            }
        }
        false
    }

    /// The candidate added first, removed, whatever its network: those that never answered come
    /// first.
    pub(super) fn take_oldest(&mut self) -> Option<PeerEndpoint> {
        for table in [AddressTable::New, AddressTable::Tried] {
            let candidates = self.table_mut(table);
            if let Some(network) = candidates.network_of_the_oldest() {
                return Some(candidates.list_mut(network).remove(0).address);
            }
        }
        None
    }

    /// The draw among the reachable networks: from `only`, or from either table with even odds when
    /// both have some.
    #[cfg(test)]
    pub(super) fn draw(
        &self,
        only: Option<AddressTable>,
        tries_of: impl Fn(&PeerEndpoint) -> Option<Tries>,
        now: Instant,
    ) -> Option<Draw> {
        self.draw_among(DrawNetworks::Reachable, only, tries_of, now)
    }

    /// The draw among `networks`: from `only`, or from either table with even odds when both have
    /// some.
    pub(super) fn draw_among(
        &self,
        networks: DrawNetworks,
        only: Option<AddressTable>,
        tries_of: impl Fn(&PeerEndpoint) -> Option<Tries>,
        now: Instant,
    ) -> Option<Draw> {
        let networks = self.networks_of(networks);
        let table = only.unwrap_or_else(|| self.either_table(networks));
        let addresses = self.table(table);
        let count = addresses.count_among(networks);
        if count == 0 {
            return None;
        }
        let mut chance_factor = 1.0;
        loop {
            let (address, position) = addresses.candidate_at(networks, random_below(count))?;
            let chance = tries_of(&address).map_or(1.0, |tries| tries.chance(now));
            if is_drawn(chance * chance_factor) {
                return Some(Draw {
                    address,
                    table,
                    position,
                });
            }
            chance_factor *= CHANCE_GROWTH;
        }
    }

    /// Removes the candidate `draw` gave, before any other change.
    pub(super) fn take(&mut self, draw: Draw) -> PeerEndpoint {
        let network = draw.address.network();
        self.table_mut(draw.table)
            .list_mut(network)
            .swap_remove(draw.position)
            .address
    }

    fn networks_of(&self, networks: DrawNetworks) -> ReachableNetworks {
        match networks {
            DrawNetworks::Reachable => self.reachable,
            DrawNetworks::Only(network) if self.reachable.contains(network) => {
                ReachableNetworks::none().with(network)
            }
            DrawNetworks::Only(_) => ReachableNetworks::none(),
        }
    }

    fn either_table(&self, networks: ReachableNetworks) -> AddressTable {
        if self.tried.count_among(networks) == 0 {
            return AddressTable::New;
        }
        if self.new.count_among(networks) == 0 || random_below(2) == 0 {
            return AddressTable::Tried;
        }
        AddressTable::New
    }

    fn table(&self, table: AddressTable) -> &CandidateTable {
        match table {
            AddressTable::New => &self.new,
            AddressTable::Tried => &self.tried,
        }
    }

    fn table_mut(&mut self, table: AddressTable) -> &mut CandidateTable {
        match table {
            AddressTable::New => &mut self.new,
            AddressTable::Tried => &mut self.tried,
        }
    }
}

/// Whether a draw of `chance` succeeds.
fn is_drawn(chance: f64) -> bool {
    #[expect(
        clippy::cast_precision_loss,
        reason = "both are at most 2^30, exact in a double"
    )]
    let drawn = random_below(CHANCE_STEPS) as f64 / CHANCE_STEPS as f64;
    drawn < chance
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use super::{AddressTable, Candidates, Tries};
    use crate::clock::Instant;
    use crate::peer_endpoint::PeerEndpoint;

    const DRAWS: usize = 4_000;

    fn address(number: u16) -> PeerEndpoint {
        SocketAddr::from(([203, 0, 114, 7], number)).into()
    }

    fn failed(failures: u32, last: Instant) -> Tries {
        Tries {
            last,
            failures,
            last_counted: Some(last),
        }
    }

    /// The draws that gave `wanted`, of [`DRAWS`].
    fn draws_of(
        candidates: &Candidates,
        wanted: PeerEndpoint,
        tries_of: impl Fn(&PeerEndpoint) -> Option<Tries>,
        now: Instant,
    ) -> usize {
        let mut count = 0;
        for _ in 0..DRAWS {
            let draw = candidates.draw(None, &tries_of, now).unwrap();
            count += usize::from(draw.address == wanted);
        }
        count
    }

    #[test]
    fn passing_a_draw_gives_a_candidate_and_taking_it_removes_it() {
        let mut candidates = Candidates::default();
        candidates.push(address(1), AddressTable::New);

        let draw = candidates.draw(None, |_| None, Instant::now()).unwrap();

        assert_eq!(candidates.take(draw), address(1));
        assert_eq!(candidates.count(), 0);
        assert_eq!(candidates.draw(None, |_| None, Instant::now()), None);
    }

    /// The table of new addresses, filled by a stranger, never takes more than half the draws from
    /// the one address that answered.
    #[test]
    fn breaking_a_flood_of_new_addresses_leaves_half_the_draws_to_those_that_answered() {
        let mut candidates = Candidates::default();
        for number in 1..=5_000 {
            candidates.push(address(number), AddressTable::New);
        }
        candidates.push(address(9_000), AddressTable::Tried);

        let drawn = draws_of(&candidates, address(9_000), |_| None, Instant::now());

        assert!((DRAWS * 4 / 10..DRAWS * 6 / 10).contains(&drawn), "{drawn}");
    }

    #[test]
    fn neutral_addresses_never_tried_are_drawn_evenly() {
        let mut candidates = Candidates::default();
        candidates.push(address(1), AddressTable::New);
        candidates.push(address(2), AddressTable::New);

        let drawn = draws_of(&candidates, address(1), |_| None, Instant::now());

        assert!((DRAWS * 4 / 10..DRAWS * 6 / 10).contains(&drawn), "{drawn}");
    }

    #[test]
    fn inverse_an_address_removed_is_no_candidate_any_more() {
        let mut candidates = Candidates::default();
        candidates.push(address(1), AddressTable::Tried);

        assert!(candidates.remove(&address(1)));
        assert!(!candidates.remove(&address(1)));
        assert!(!candidates.contains(&address(1)));
    }

    /// An address that failed eight times is drawn a few times in a hundred beside one that never
    /// did, and still is when it is alone.
    #[test]
    fn derived_the_more_an_address_failed_the_less_it_is_drawn() {
        let now = Instant::now() + Duration::from_hours(1);
        let long_ago = Instant::now();
        let mut candidates = Candidates::default();
        candidates.push(address(1), AddressTable::New);
        let tries_of = |tried: &PeerEndpoint| (*tried == address(1)).then(|| failed(8, long_ago));
        assert_eq!(draws_of(&candidates, address(1), tries_of, now), DRAWS);

        candidates.push(address(2), AddressTable::New);
        let drawn = draws_of(&candidates, address(1), tries_of, now);

        assert!(drawn < DRAWS / 10, "{drawn}");
    }
}
