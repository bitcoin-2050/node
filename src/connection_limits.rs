//! How many connections of each kind the node keeps.

use std::fmt;

/// The default `-maxconnections`.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 200;
/// The highest `-maxconnections` the node keeps.
pub const HIGHEST_MAX_CONNECTIONS: u32 = 2_000;
/// Outbound full-relay connections, unless the operator asks for more (`-outboundpeers`), and the fewest it may ask for.
pub const MAX_OUTBOUND_FULL_RELAY_CONNECTIONS: u32 = 8;
/// The most that `-outboundpeers` may ask for: each one is a place that another node lends.
pub const MOST_OUTBOUND_PEERS_ASKED: u32 = 40;
/// Outbound block-relay-only connections.
pub const MAX_BLOCK_RELAY_ONLY_CONNECTIONS: u32 = 2;
/// Feeler connections.
pub const MAX_FEELER_CONNECTIONS: u32 = 1;
/// The share of inbound slots that transaction-relaying peers may take, in percent.
pub const FULL_RELAY_INBOUND_PERCENT: u32 = 50;
/// A hundred percent.
const WHOLE_PERCENT: u32 = 100;

/// The slots of each kind, from one `-maxconnections`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    max_connections: u32,
    wishes: Wishes,
    outbound_full_relay: u32,
    block_relay_only: u32,
    feeler: u32,
    inbound: u32,
    inbound_full_relay: u32,
}

/// What the operator asks of the slots, besides their total.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Wishes {
    /// What [`ConnectionLimits::outbound_full_relay`] is once the total leaves room for it.
    outbound_full_relay: u32,
    /// The share of the inbound slots that the peers relaying transactions may take.
    inbound_relay_percent: u32,
}

impl Default for Wishes {
    fn default() -> Wishes {
        Wishes {
            outbound_full_relay: MAX_OUTBOUND_FULL_RELAY_CONNECTIONS,
            inbound_relay_percent: FULL_RELAY_INBOUND_PERCENT,
        }
    }
}

/// What became of a `-maxconnections` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxConnectionsSetting {
    /// Taken as given.
    AsGiven,
    /// Above [`HIGHEST_MAX_CONNECTIONS`]: lowered to it.
    Lowered {
        /// The value given.
        given: u32,
    },
}

impl ConnectionLimits {
    /// The slots for a `-maxconnections` of `max_connections`, lowered to
    /// [`HIGHEST_MAX_CONNECTIONS`] past it, and whether it was.
    #[must_use]
    pub fn from_max_connections(max_connections: u32) -> (ConnectionLimits, MaxConnectionsSetting) {
        let setting = if max_connections > HIGHEST_MAX_CONNECTIONS {
            MaxConnectionsSetting::Lowered {
                given: max_connections,
            }
        } else {
            MaxConnectionsSetting::AsGiven
        };
        let kept = max_connections.min(HIGHEST_MAX_CONNECTIONS);
        let limits = ConnectionLimits::share(kept, Wishes::default());
        (limits, setting)
    }

    /// The same total, `wanted` of it for the outbound full-relay connections (`-outboundpeers`).
    #[must_use]
    pub fn with_outbound_full_relay(self, wanted: u32) -> ConnectionLimits {
        let wishes = Wishes {
            outbound_full_relay: wanted,
            ..self.wishes
        };
        ConnectionLimits::share(self.max_connections, wishes)
    }

    /// The same total, `percent` of the inbound slots at most for the peers that relay transactions
    /// (`-inboundrelaypercent`).
    #[must_use]
    pub fn with_inbound_relay_percent(self, percent: u32) -> ConnectionLimits {
        let wishes = Wishes {
            inbound_relay_percent: percent.min(WHOLE_PERCENT),
            ..self.wishes
        };
        ConnectionLimits::share(self.max_connections, wishes)
    }

    /// The same wishes in a total of `max_connections`.
    #[must_use]
    pub fn within(self, max_connections: u32) -> ConnectionLimits {
        ConnectionLimits::share(max_connections, self.wishes)
    }

    /// The arithmetic: each outbound kind takes what is left, and the inbound slots are the
    /// remainder.
    fn share(max_connections: u32, wishes: Wishes) -> ConnectionLimits {
        let outbound_full_relay = wishes.outbound_full_relay.min(max_connections);
        let left_after_full_relay = max_connections.saturating_sub(outbound_full_relay);
        let block_relay_only = MAX_BLOCK_RELAY_ONLY_CONNECTIONS.min(left_after_full_relay);
        let left_after_both = left_after_full_relay.saturating_sub(block_relay_only);
        // A total that the lasting connections fill leaves none for a feeler: a node told to connect to nobody calls nobody.
        let feeler = MAX_FEELER_CONNECTIONS.min(left_after_both);
        let inbound = left_after_both.saturating_sub(feeler);
        let inbound_full_relay =
            inbound.saturating_mul(wishes.inbound_relay_percent) / WHOLE_PERCENT;
        ConnectionLimits {
            max_connections,
            wishes,
            outbound_full_relay,
            block_relay_only,
            feeler,
            inbound,
            inbound_full_relay,
        }
    }

    /// The total of automatic connections.
    #[must_use]
    pub fn max_connections(&self) -> u32 {
        self.max_connections
    }

    /// Outbound full-relay connections.
    #[must_use]
    pub fn outbound_full_relay(&self) -> u32 {
        self.outbound_full_relay
    }

    /// How many of them the operator asked for, or the usual count.
    #[must_use]
    pub fn outbound_full_relay_wanted(&self) -> u32 {
        self.wishes.outbound_full_relay
    }

    /// Those past the usual count.
    #[must_use]
    pub fn outbound_full_relay_past_the_usual(&self) -> u32 {
        self.outbound_full_relay
            .saturating_sub(MAX_OUTBOUND_FULL_RELAY_CONNECTIONS)
    }

    /// Outbound block-relay-only connections.
    #[must_use]
    pub fn block_relay_only(&self) -> u32 {
        self.block_relay_only
    }

    /// Feeler connections.
    #[must_use]
    pub fn feeler(&self) -> u32 {
        self.feeler
    }

    /// The most connections that the node opens by itself at once, whatever their kinds.
    #[must_use]
    pub fn automatic_outbound(&self) -> u32 {
        let lasting = self
            .outbound_full_relay
            .saturating_add(self.block_relay_only);
        lasting.saturating_add(self.feeler)
    }

    /// Inbound connections.
    #[must_use]
    pub fn inbound(&self) -> u32 {
        self.inbound
    }

    /// Inbound connections that may relay transactions.
    #[must_use]
    pub fn inbound_full_relay(&self) -> u32 {
        self.inbound_full_relay
    }
}

impl Default for ConnectionLimits {
    /// The default slots.
    fn default() -> ConnectionLimits {
        ConnectionLimits::share(DEFAULT_MAX_CONNECTIONS, Wishes::default())
    }
}

impl fmt::Display for ConnectionLimits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} connections: {} outbound full-relay, {} block-relay-only, {} feeler, {} inbound ({} relaying transactions)",
            self.max_connections,
            self.outbound_full_relay,
            self.block_relay_only,
            self.feeler,
            self.inbound,
            self.inbound_full_relay
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ConnectionLimits, DEFAULT_MAX_CONNECTIONS, HIGHEST_MAX_CONNECTIONS,
        MAX_BLOCK_RELAY_ONLY_CONNECTIONS, MAX_FEELER_CONNECTIONS,
        MAX_OUTBOUND_FULL_RELAY_CONNECTIONS, MOST_OUTBOUND_PEERS_ASKED, MaxConnectionsSetting,
    };

    fn limits_within(max_connections: u32) -> ConnectionLimits {
        ConnectionLimits::from_max_connections(max_connections).0
    }

    #[test]
    fn passing_the_default_leaves_189_inbound_slots_of_which_94_relay_transactions() {
        let limits = ConnectionLimits::default();

        assert_eq!(limits.max_connections(), 200);
        assert_eq!(limits.outbound_full_relay(), 8);
        assert_eq!(limits.block_relay_only(), 2);
        assert_eq!(limits.feeler(), 1);
        assert_eq!(limits.inbound(), 189);
        assert_eq!(limits.inbound_full_relay(), 94);
    }

    /// The more the node calls, the fewer may call it: the total stays what the operator gave.
    #[test]
    fn passing_more_outbound_peers_take_the_places_of_inbound_ones() {
        let limits = ConnectionLimits::default().with_outbound_full_relay(18);

        assert_eq!(limits.max_connections(), 200);
        assert_eq!(limits.outbound_full_relay(), 18);
        assert_eq!(limits.outbound_full_relay_past_the_usual(), 10);
        assert_eq!(limits.block_relay_only(), 2);
        assert_eq!(limits.inbound(), 179);
    }

    #[test]
    fn neutral_the_usual_count_asked_for_changes_nothing() {
        let usual = ConnectionLimits::default();

        let asked = usual.with_outbound_full_relay(MAX_OUTBOUND_FULL_RELAY_CONNECTIONS);

        assert_eq!(asked, usual);
        assert_eq!(asked.outbound_full_relay_past_the_usual(), 0);
    }

    /// A total too small for what was asked takes from it, and gives it back once it is larger.
    #[test]
    fn inverse_a_small_total_lowers_the_outbound_peers_asked_for() {
        let limits = limits_within(12).with_outbound_full_relay(18);

        assert_eq!(limits.outbound_full_relay(), 12);
        assert_eq!(limits.outbound_full_relay_wanted(), 18);
        assert_eq!(limits.outbound_full_relay_past_the_usual(), 4);
        assert_eq!((limits.block_relay_only(), limits.inbound()), (0, 0));
        assert_eq!(limits.within(50).outbound_full_relay(), 18);
        assert_eq!(limits.within(5).outbound_full_relay_past_the_usual(), 0);
    }

    #[test]
    fn breaking_a_value_above_the_highest_is_lowered_and_said_so() {
        let (limits, setting) = ConnectionLimits::from_max_connections(5_000);

        assert_eq!(limits.max_connections(), HIGHEST_MAX_CONNECTIONS);
        assert_eq!(setting, MaxConnectionsSetting::Lowered { given: 5_000 });
    }

    #[test]
    fn neutral_the_operators_value_at_most_the_highest_is_kept() {
        let (limits, setting) = ConnectionLimits::from_max_connections(125);

        assert_eq!(setting, MaxConnectionsSetting::AsGiven);
        assert_eq!(limits.max_connections(), 125);
        assert_eq!(limits.inbound(), 114);
        assert_eq!(limits.inbound_full_relay(), 57);
    }

    /// Too few slots for every outbound kind: each kind takes what is left, the inbound count stays
    /// at zero.
    #[test]
    fn inverse_a_tiny_total_leaves_no_inbound_slot() {
        let (limits, _) = ConnectionLimits::from_max_connections(9);

        assert_eq!(limits.outbound_full_relay(), 8);
        assert_eq!(limits.block_relay_only(), 1);
        assert_eq!(limits.inbound(), 0);
        let (zero, _) = ConnectionLimits::from_max_connections(0);
        assert_eq!(zero.outbound_full_relay(), 0);
        assert_eq!(zero.inbound(), 0);
    }

    /// The slots always add up to the total, once it leaves room for every outbound kind.
    #[test]
    fn derived_the_slots_add_up_to_the_total() {
        let outbound = MAX_OUTBOUND_FULL_RELAY_CONNECTIONS
            + MAX_BLOCK_RELAY_ONLY_CONNECTIONS
            + MAX_FEELER_CONNECTIONS;
        let mut every_limits = Vec::new();
        for max_connections in [outbound, 12, 64, 125, DEFAULT_MAX_CONNECTIONS, 2_000] {
            every_limits.push((max_connections, limits_within(max_connections)));
        }
        for wanted in MAX_OUTBOUND_FULL_RELAY_CONNECTIONS..=MOST_OUTBOUND_PEERS_ASKED {
            let limits = limits_within(64).with_outbound_full_relay(wanted);
            every_limits.push((64, limits));
        }
        for (max_connections, limits) in every_limits {
            let sum = limits.outbound_full_relay()
                + limits.block_relay_only()
                + limits.feeler()
                + limits.inbound();

            assert_eq!(sum, max_connections);
            assert!(limits.inbound_full_relay() * 2 <= limits.inbound());
        }
    }

    /// The calls that only tell whether a node is there are of the total too: none in one that the others fill, or in none.
    #[test]
    fn breaking_a_total_without_room_leaves_no_feeler() {
        let lasting = MAX_OUTBOUND_FULL_RELAY_CONNECTIONS + MAX_BLOCK_RELAY_ONLY_CONNECTIONS;

        for max_connections in [0, 1, lasting] {
            assert_eq!(
                limits_within(max_connections).feeler(),
                0,
                "{max_connections}"
            );
        }
        let one_more = limits_within(lasting + 1);
        assert_eq!((one_more.feeler(), one_more.inbound()), (1, 0));
    }

    /// Half of the callers by default; what the operator says otherwise holds when the system allows fewer connections.
    #[test]
    fn inverse_the_share_of_the_peers_that_relay_is_the_one_asked() {
        let (limits, _) = ConnectionLimits::from_max_connections(111);
        assert_eq!((limits.inbound(), limits.inbound_full_relay()), (100, 50));
        let limits = limits.with_inbound_relay_percent(20);
        assert_eq!((limits.inbound(), limits.inbound_full_relay()), (100, 20));
        let fewer = limits.within(61);
        assert_eq!((fewer.inbound(), fewer.inbound_full_relay()), (50, 10));
        let every = limits.with_inbound_relay_percent(400);
        assert_eq!(every.inbound_full_relay(), 100);
    }
}
