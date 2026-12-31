//! Who holds whom as a high-bandwidth compact-block relay, and since when: the network's own
//! verdict on how fast the node relays.

/// Which way a high-bandwidth role goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleDirection {
    /// The peer chose the node (`sendcmpct` 1 received, `bip152_hb_from`).
    PeerChoseUs,
    /// The node chose the peer (`sendcmpct` 1 sent, `bip152_hb_to`).
    WeChosePeer,
}

/// What an observation of a role changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleChange {
    /// The role was taken now.
    Chosen,
    /// The role was given up, after it was held this long.
    Dropped {
        /// How long it was held, in seconds.
        held_seconds: u64,
    },
}

/// When one direction's role was taken, if it is held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoleClock {
    since_seconds: Option<u64>,
}

impl RoleClock {
    /// A role not held.
    #[must_use]
    pub const fn new() -> RoleClock {
        RoleClock {
            since_seconds: None,
        }
    }

    /// When the role was taken, in seconds since 1970, if it is held.
    #[must_use]
    pub const fn since_seconds(&self) -> Option<u64> {
        self.since_seconds
    }

    /// Notes whether the role is held at `now_seconds`: the change, if any. A role held again, or
    /// given up again, changes nothing.
    pub fn observe(&mut self, is_held: bool, now_seconds: u64) -> Option<RoleChange> {
        match (self.since_seconds, is_held) {
            (None, true) => {
                self.since_seconds = Some(now_seconds);
                Some(RoleChange::Chosen)
            }
            (Some(since_seconds), false) => {
                self.since_seconds = None;
                Some(RoleChange::Dropped {
                    held_seconds: now_seconds.saturating_sub(since_seconds),
                })
            }
            (None, false) | (Some(_), true) => None,
        }
    }

    /// How long the role has been held at `now_seconds`, if it is held.
    #[must_use]
    pub fn held_seconds(&self, now_seconds: u64) -> Option<u64> {
        let since_seconds = self.since_seconds?;
        Some(now_seconds.saturating_sub(since_seconds))
    }
}

/// The `cmpctblock` line of `change` for peer `peer_number` in `direction`; `held_count` is how
/// many peers hold that direction's role after it.
#[must_use]
pub fn role_change_line(
    peer_number: u64,
    direction: RoleDirection,
    change: RoleChange,
    held_count: usize,
) -> String {
    match (direction, change) {
        (RoleDirection::PeerChoseUs, RoleChange::Chosen) => format!(
            "peer={peer_number} chose us as a high-bandwidth compact block relay (bip152_hb_from); peers that have us now: {held_count}"
        ),
        (RoleDirection::PeerChoseUs, RoleChange::Dropped { held_seconds }) => format!(
            "peer={peer_number} dropped us as a high-bandwidth compact block relay after {held_seconds} s; peers that have us now: {held_count}"
        ),
        (RoleDirection::WeChosePeer, RoleChange::Chosen) => format!(
            "we chose peer={peer_number} as a high-bandwidth compact block relay (bip152_hb_to); peers we have now: {held_count}"
        ),
        (RoleDirection::WeChosePeer, RoleChange::Dropped { held_seconds }) => format!(
            "we dropped peer={peer_number} as a high-bandwidth compact block relay after {held_seconds} s; peers we have now: {held_count}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{RoleChange, RoleClock, RoleDirection, role_change_line};

    /// A role taken is noted with its time, and how long it is held follows the clock.
    #[test]
    fn passing_a_role_taken_is_timed_from_then() {
        let mut clock = RoleClock::new();

        let change = clock.observe(true, 1_000);

        assert_eq!(change, Some(RoleChange::Chosen));
        assert_eq!(clock.since_seconds(), Some(1_000));
        assert_eq!(clock.held_seconds(1_090), Some(90));
    }

    /// A role given up reports how long it was held, and is no longer held.
    #[test]
    fn breaking_a_role_given_up_reports_its_length_and_ends() {
        let mut clock = RoleClock::new();
        clock.observe(true, 1_000);

        let change = clock.observe(false, 1_250);

        assert_eq!(change, Some(RoleChange::Dropped { held_seconds: 250 }));
        assert_eq!(clock.since_seconds(), None);
        assert_eq!(clock.held_seconds(1_300), None);
    }

    /// Saying the same thing again (a second `sendcmpct` 1, a peer selected again) changes nothing:
    /// the role keeps its first time.
    #[test]
    fn neutral_the_same_state_again_changes_nothing() {
        let mut clock = RoleClock::new();
        assert_eq!(clock.observe(false, 10), None);
        clock.observe(true, 20);

        assert_eq!(clock.observe(true, 30), None);
        assert_eq!(clock.since_seconds(), Some(20));
    }

    /// Taken, given up, taken again: the second time is timed from its own start.
    #[test]
    fn inverse_a_role_taken_again_starts_a_new_time() {
        let mut clock = RoleClock::new();
        clock.observe(true, 100);
        clock.observe(false, 200);

        assert_eq!(clock.observe(true, 300), Some(RoleChange::Chosen));
        assert_eq!(clock.held_seconds(310), Some(10));
    }

    /// Each line names the peer, the direction by `getpeerinfo` key, the change and the count after
    /// it.
    #[test]
    fn derived_change_lines_name_the_peer_the_direction_and_the_count() {
        let chosen = role_change_line(7, RoleDirection::PeerChoseUs, RoleChange::Chosen, 2);
        let dropped = role_change_line(
            7,
            RoleDirection::WeChosePeer,
            RoleChange::Dropped { held_seconds: 42 },
            1,
        );

        assert_eq!(
            chosen,
            "peer=7 chose us as a high-bandwidth compact block relay (bip152_hb_from); peers that have us now: 2"
        );
        assert_eq!(
            dropped,
            "we dropped peer=7 as a high-bandwidth compact block relay after 42 s; peers we have now: 1"
        );
    }
}
