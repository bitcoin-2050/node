//! Which inbound peer to disconnect when a new one arrives and every inbound slot is taken.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::time::Duration;

use crate::peer_pool::PeerId;

/// Peers protected by keyed network group.
const PROTECTED_BY_NET_GROUP: usize = 4;
/// Peers protected by lowest minimum ping.
const PROTECTED_BY_PING: usize = 8;
/// Peers protected for the transactions they relayed lately.
const PROTECTED_BY_TRANSACTION_TIME: usize = 4;
/// Peers that relay no transaction protected for the blocks they relayed lately.
const PROTECTED_BLOCK_RELAY_ONLY: usize = 8;
/// Peers protected for the blocks they relayed lately.
const PROTECTED_BY_BLOCK_TIME: usize = 4;

/// The network a peer connected through, as the eviction reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateNetwork {
    Ipv4,
    Ipv6,
    /// Tor.
    Onion,
    I2p,
    Cjdns,
}

/// Whether a candidate is an inbound peer, the only kind the node evicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateDirection {
    /// The peer connected to us.
    Inbound,
    /// We connected to the peer.
    Outbound,
}

/// One connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one criterion of one comparator, never a state"
)]
pub struct EvictionCandidate {
    pub peer: PeerId,
    /// When it connected, in microseconds since an origin common to every candidate.
    pub connected_at_micros: u64,
    /// Its lowest ping round trip; `None` before any, which the node counts as the longest.
    pub min_ping: Option<Duration>,
    /// When it last sent a new block, in seconds since the Unix epoch; 0 for never.
    pub last_block_time_seconds: u64,
    /// When it last sent a transaction accepted into the mempool; 0 for never.
    pub last_transaction_time_seconds: u64,
    /// Whether it offers every service the node wants of a peer.
    pub has_wanted_services: bool,
    /// Whether it asked for transaction relay.
    pub relays_transactions: bool,
    /// Whether it loaded a BIP37 filter.
    pub has_bloom_filter: bool,
    /// Its network group, hashed with a key of this process.
    pub keyed_net_group: u64,
    /// Whether it is marked for eviction first (a discouraged address).
    pub is_preferred_for_eviction: bool,
    /// Whether its address is local.
    pub is_local: bool,
    /// The network it connected through.
    pub network: CandidateNetwork,
    /// Whether it holds the `noban` permission.
    pub has_noban_permission: bool,
    /// Inbound or outbound.
    pub direction: CandidateDirection,
}

/// The peer the node would disconnect among `candidates`, if any is left once the protected ones
/// are set aside (module documentation).
#[must_use]
pub fn select_peer_to_evict(candidates: Vec<EvictionCandidate>) -> Option<PeerId> {
    let mut remaining = protect_by_characteristics(candidates);
    protect_by_ratio(&mut remaining);
    if remaining.is_empty() {
        return None;
    }
    let has_preferred = remaining
        .iter()
        .any(|candidate| candidate.is_preferred_for_eviction);
    if has_preferred {
        remaining.retain(|candidate| candidate.is_preferred_for_eviction);
    }
    youngest_of_largest_net_group(&remaining)
}

/// Steps 1 to 6 of the module documentation.
fn protect_by_characteristics(mut candidates: Vec<EvictionCandidate>) -> Vec<EvictionCandidate> {
    candidates.retain(|candidate| {
        !candidate.has_noban_permission && candidate.direction == CandidateDirection::Inbound
    });
    let everyone = |_: &EvictionCandidate| true;
    erase_last(
        &mut candidates,
        compare_net_group_keyed,
        PROTECTED_BY_NET_GROUP,
        everyone,
    );
    erase_last(
        &mut candidates,
        reverse_compare_min_ping,
        PROTECTED_BY_PING,
        everyone,
    );
    erase_last(
        &mut candidates,
        compare_transaction_time,
        PROTECTED_BY_TRANSACTION_TIME,
        everyone,
    );
    let relays_blocks_only = |candidate: &EvictionCandidate| {
        !candidate.relays_transactions && candidate.has_wanted_services
    };
    erase_last(
        &mut candidates,
        compare_block_relay_only_time,
        PROTECTED_BLOCK_RELAY_ONLY,
        relays_blocks_only,
    );
    erase_last(
        &mut candidates,
        compare_block_time,
        PROTECTED_BY_BLOCK_TIME,
        everyone,
    );
    candidates
}

/// Sorts by `compare`, then removes, among the last `count`, those `is_protected` accepts.
fn erase_last(
    candidates: &mut Vec<EvictionCandidate>,
    compare: impl Fn(&EvictionCandidate, &EvictionCandidate) -> Ordering,
    count: usize,
    is_protected: impl Fn(&EvictionCandidate) -> bool,
) {
    candidates.sort_by(|first, second| compare(first, second));
    let erased_count = count.min(candidates.len());
    let tail_start = candidates.len().saturating_sub(erased_count);
    let tail = candidates.split_off(tail_start);
    for candidate in tail {
        if !is_protected(&candidate) {
            candidates.push(candidate);
        }
    }
}

/// By keyed group, increasing.
fn compare_net_group_keyed(first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
    first.keyed_net_group.cmp(&second.keyed_net_group)
}

/// The longest ping first, a peer never pinged first of all.
fn reverse_compare_min_ping(first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
    let longest = Duration::MAX;
    let first_ping = first.min_ping.unwrap_or(longest);
    let second_ping = second.min_ping.unwrap_or(longest);
    second_ping.cmp(&first_ping)
}

/// The most recent connection first: the tie-break.
fn latest_connection_first(first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
    second.connected_at_micros.cmp(&first.connected_at_micros)
}

/// Oldest transaction first, then peers that relay none, then those with a filter, then the latest
/// connection.
fn compare_transaction_time(first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
    let by_time = first
        .last_transaction_time_seconds
        .cmp(&second.last_transaction_time_seconds);
    let by_relay = first.relays_transactions.cmp(&second.relays_transactions);
    let by_filter = second.has_bloom_filter.cmp(&first.has_bloom_filter);
    by_time
        .then(by_relay)
        .then(by_filter)
        .then_with(|| latest_connection_first(first, second))
}

/// Peers that relay transactions first, then the oldest block, then peers without the wanted
/// services, then the latest connection.
fn compare_block_relay_only_time(
    first: &EvictionCandidate,
    second: &EvictionCandidate,
) -> Ordering {
    let by_relay = second.relays_transactions.cmp(&first.relays_transactions);
    let by_time = first
        .last_block_time_seconds
        .cmp(&second.last_block_time_seconds);
    let by_services = first.has_wanted_services.cmp(&second.has_wanted_services);
    by_relay
        .then(by_time)
        .then(by_services)
        .then_with(|| latest_connection_first(first, second))
}

/// The oldest block first, then peers without the wanted services, then the latest connection.
fn compare_block_time(first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
    let by_time = first
        .last_block_time_seconds
        .cmp(&second.last_block_time_seconds);
    let by_services = first.has_wanted_services.cmp(&second.has_wanted_services);
    by_time
        .then(by_services)
        .then_with(|| latest_connection_first(first, second))
}

/// The peers the node keeps a share of the protected slots for: they tend to lose on ping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisadvantagedKind {
    Cjdns,
    I2p,
    Localhost,
    Onion,
}

impl DisadvantagedKind {
    /// The order, which breaks ties between kinds of equal count.
    const IN_ORDER: [DisadvantagedKind; 4] = [
        DisadvantagedKind::Cjdns,
        DisadvantagedKind::I2p,
        DisadvantagedKind::Localhost,
        DisadvantagedKind::Onion,
    ];

    fn includes(self, candidate: &EvictionCandidate) -> bool {
        match self {
            DisadvantagedKind::Cjdns => candidate.network == CandidateNetwork::Cjdns,
            DisadvantagedKind::I2p => candidate.network == CandidateNetwork::I2p,
            DisadvantagedKind::Localhost => candidate.is_local,
            DisadvantagedKind::Onion => candidate.network == CandidateNetwork::Onion,
        }
    }

    /// Peers of another kind first, then the latest connection.
    fn compare(self, first: &EvictionCandidate, second: &EvictionCandidate) -> Ordering {
        let by_kind = self.includes(first).cmp(&self.includes(second));
        by_kind.then_with(|| latest_connection_first(first, second))
    }
}

/// One disadvantaged kind and how many of its peers are still candidates.
#[derive(Debug, Clone, Copy)]
struct KindCount {
    kind: DisadvantagedKind,
    count: usize,
}

fn protect_by_ratio(candidates: &mut Vec<EvictionCandidate>) {
    let initial_size = candidates.len();
    let total_to_protect = initial_size / 2;
    let most_by_kind = total_to_protect / 2;
    let mut kinds = count_disadvantaged(candidates);
    let protected_by_kind = protect_disadvantaged(candidates, &mut kinds, most_by_kind);
    let left_to_protect = total_to_protect.saturating_sub(protected_by_kind);
    let everyone = |_: &EvictionCandidate| true;
    erase_last(
        candidates,
        latest_connection_first,
        left_to_protect,
        everyone,
    );
}

/// The disadvantaged kinds and their counts, fewest first, the order breaking ties.
fn count_disadvantaged(candidates: &[EvictionCandidate]) -> Vec<KindCount> {
    let mut kinds = Vec::new();
    for kind in DisadvantagedKind::IN_ORDER {
        let count = candidates
            .iter()
            .filter(|candidate| kind.includes(candidate))
            .count();
        kinds.push(KindCount { kind, count });
    }
    kinds.sort_by_key(|kind_count| kind_count.count);
    kinds
}

/// Protects up to `most_by_kind` disadvantaged peers, shared between their kinds, each kind's
/// longest connected first; returns how many were protected.
fn protect_disadvantaged(
    candidates: &mut Vec<EvictionCandidate>,
    kinds: &mut [KindCount],
    most_by_kind: usize,
) -> usize {
    let mut protected_count = 0;
    while protected_count < most_by_kind {
        let kinds_with_peers = kinds.iter().filter(|kind| kind.count > 0).count();
        if kinds_with_peers == 0 {
            break;
        }
        let left = most_by_kind.saturating_sub(protected_count);
        let per_kind = (left / kinds_with_peers).max(1);
        let protected_this_round =
            protect_one_round(candidates, kinds, per_kind, most_by_kind, protected_count);
        if protected_this_round == 0 {
            break;
        }
        protected_count = protected_count.saturating_add(protected_this_round);
    }
    protected_count
}

/// One pass over the kinds, protecting up to `per_kind` of each, stopping once `most_by_kind` are
/// protected in all; returns how many this pass protected.
fn protect_one_round(
    candidates: &mut Vec<EvictionCandidate>,
    kinds: &mut [KindCount],
    per_kind: usize,
    most_by_kind: usize,
    already_protected: usize,
) -> usize {
    let mut protected_this_round = 0;
    for kind_count in kinds.iter_mut() {
        if kind_count.count == 0 {
            continue;
        }
        let kind = kind_count.kind;
        let before = candidates.len();
        erase_last(
            candidates,
            |first, second| kind.compare(first, second),
            per_kind,
            |candidate| kind.includes(candidate),
        );
        let protected_now = before.saturating_sub(candidates.len());
        if protected_now == 0 {
            continue;
        }
        protected_this_round += protected_now;
        let protected_so_far = already_protected.saturating_add(protected_this_round);
        if protected_so_far >= most_by_kind {
            break;
        }
        kind_count.count = kind_count.count.saturating_sub(protected_now);
    }
    protected_this_round
}

/// The youngest member of the network group with the most candidates; on a tie, the group whose
/// youngest member connected last.
fn youngest_of_largest_net_group(candidates: &[EvictionCandidate]) -> Option<PeerId> {
    let mut groups: HashMap<u64, Vec<&EvictionCandidate>> = HashMap::new();
    let mut chosen_group = None;
    let mut chosen_size = 0;
    let mut chosen_youngest_micros = 0;
    for candidate in candidates {
        let group = groups.entry(candidate.keyed_net_group).or_default();
        group.push(candidate);
        let youngest_micros = group.first().map_or(0, |member| member.connected_at_micros);
        let is_larger = group.len() > chosen_size;
        let is_younger_tie = group.len() == chosen_size && youngest_micros > chosen_youngest_micros;
        if is_larger || is_younger_tie {
            chosen_size = group.len();
            chosen_youngest_micros = youngest_micros;
            chosen_group = Some(candidate.keyed_net_group);
        }
    }
    let group = groups.get(&chosen_group?)?;
    group.first().map(|member| member.peer)
}

#[cfg(test)]
#[path = "known_evictions_tests.rs"]
mod known_evictions_tests;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        CandidateDirection, CandidateNetwork, EvictionCandidate, protect_by_ratio,
        select_peer_to_evict,
    };
    use crate::peer_pool::PeerId;

    /// An inbound IPv4 peer that did nothing worth protecting, in its own group, connected at
    /// `number` seconds.
    fn plain_candidate(number: u64) -> EvictionCandidate {
        EvictionCandidate {
            peer: PeerId::for_tests(number),
            connected_at_micros: number * 1_000_000,
            min_ping: Some(Duration::from_millis(100)),
            last_block_time_seconds: 0,
            last_transaction_time_seconds: 0,
            has_wanted_services: true,
            relays_transactions: true,
            has_bloom_filter: false,
            keyed_net_group: number,
            is_preferred_for_eviction: false,
            is_local: false,
            network: CandidateNetwork::Ipv4,
            has_noban_permission: false,
            direction: CandidateDirection::Inbound,
        }
    }

    fn candidates(count: u64) -> Vec<EvictionCandidate> {
        (0..count).map(plain_candidate).collect()
    }

    /// Too few candidates: each is protected by one criterion or another (4 + 8 + 4 + 4 slots), and
    /// nobody is evicted.
    #[test]
    fn breaking_a_small_set_of_inbound_peers_is_all_protected() {
        assert_eq!(select_peer_to_evict(candidates(20)), None);
        assert_eq!(select_peer_to_evict(Vec::new()), None);
        assert!(select_peer_to_evict(candidates(21)).is_some());
    }

    /// Enough peers: one is evicted, the youngest of those no criterion protects.
    #[test]
    fn passing_with_many_peers_one_unprotected_young_peer_is_evicted() {
        let mut many = candidates(40);
        for candidate in &mut many {
            let ping_ms = 100 + candidate.connected_at_micros / 1_000_000;
            candidate.min_ping = Some(Duration::from_millis(ping_ms));
        }

        assert_eq!(select_peer_to_evict(many), Some(PeerId::for_tests(35)));
    }

    /// Outbound peers and `noban` peers are never evicted, however many there are.
    #[test]
    fn neutral_outbound_and_noban_peers_are_never_candidates() {
        let mut many = candidates(60);
        for candidate in &mut many {
            candidate.direction = CandidateDirection::Outbound;
        }
        assert_eq!(select_peer_to_evict(many.clone()), None);
        for candidate in &mut many {
            candidate.direction = CandidateDirection::Inbound;
            candidate.has_noban_permission = true;
        }
        assert_eq!(select_peer_to_evict(many), None);
    }

    /// A peer marked for eviction (a discouraged address) goes before the others once no criterion
    /// protects it; the same peer, made the fastest to answer pings, stays.
    #[test]
    fn inverse_a_discouraged_peer_goes_first_unless_a_criterion_protects_it() {
        let mut many = candidates(40);
        // With equal pings, 18 to 27 are left unprotected and 27 would go.
        assert_eq!(
            select_peer_to_evict(many.clone()),
            Some(PeerId::for_tests(27))
        );
        if let Some(young_peer) = many.get_mut(20) {
            young_peer.is_preferred_for_eviction = true;
        }
        assert_eq!(
            select_peer_to_evict(many.clone()),
            Some(PeerId::for_tests(20))
        );
        if let Some(young_peer) = many.get_mut(20) {
            young_peer.min_ping = Some(Duration::from_micros(1));
        }
        let evicted = select_peer_to_evict(many).unwrap();
        assert_ne!(evicted, PeerId::for_tests(20));
    }

    /// The group with the most peers left loses its youngest member, even when a peer of another
    /// group is younger: what keeps one operator of many addresses from holding every slot.
    #[test]
    fn derived_the_largest_network_group_loses_its_youngest_member() {
        let mut many = candidates(40);
        for candidate in many.iter_mut().skip(24) {
            candidate.min_ping = Some(Duration::from_millis(300));
            if candidate.connected_at_micros < 34 * 1_000_000 {
                candidate.keyed_net_group = 1_000;
            }
        }

        // 39 to 34 (one each) and 29 to 26 (one group) remain: the group of four loses 29.
        assert_eq!(select_peer_to_evict(many), Some(PeerId::for_tests(29)));
    }

    /// The four peers that sent new blocks most recently keep their slot: without blocks, 27 goes;
    /// with 24 to 27 sending blocks, they are protected and 23 goes.
    #[test]
    fn derived_recent_block_senders_are_protected() {
        let mut many = candidates(40);
        assert_eq!(
            select_peer_to_evict(many.clone()),
            Some(PeerId::for_tests(27))
        );
        for candidate in many.iter_mut().skip(24).take(4) {
            let connected_seconds = candidate.connected_at_micros / 1_000_000;
            candidate.last_block_time_seconds = 1_700_000_000 + connected_seconds;
        }

        assert_eq!(select_peer_to_evict(many), Some(PeerId::for_tests(23)));
    }

    /// Localhost peers keep a quarter of the slots protected by age, even when they are the
    /// youngest.
    #[test]
    fn derived_localhost_peers_keep_a_share_of_the_slots_protected_by_age() {
        let mut sixteen = candidates(16);
        let mut without_local = sixteen.clone();
        protect_by_ratio(&mut without_local);
        let left_without_local: Vec<PeerId> = without_local.iter().map(|peer| peer.peer).collect();
        let oldest_half_gone: Vec<PeerId> = (8..16).rev().map(PeerId::for_tests).collect();
        assert_eq!(left_without_local, oldest_half_gone);

        for candidate in sixteen.iter_mut().skip(12) {
            candidate.is_local = true;
        }
        protect_by_ratio(&mut sixteen);
        let left: Vec<PeerId> = sixteen.iter().map(|peer| peer.peer).collect();

        // The four local peers, 12 to 15, are protected first; then the four oldest.
        let expected: Vec<PeerId> = (4..12).rev().map(PeerId::for_tests).collect();
        assert_eq!(left, expected);
    }
}
