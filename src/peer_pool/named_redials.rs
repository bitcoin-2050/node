//! The peers the operator named, dialled again for ever: between two rounds, half a second more
//! after each, up to five seconds.

use std::collections::HashMap;
use std::time::Duration;

use crate::clock::Instant;
use crate::peer_endpoint::PeerEndpoint;

/// The step of the wait before a named peer is dialled again.
const REDIAL_STEP: Duration = Duration::from_millis(500);
/// The most steps the wait takes.
const MOST_REDIAL_STEPS: u32 = 10;

/// One named peer, away.
#[derive(Debug, Clone, Copy)]
struct Redial {
    due: Instant,
    is_dialling: bool,
}

/// The named peers whose connection ended, and how often each did.
#[derive(Debug, Default)]
pub(super) struct NamedRedials {
    ended_count: HashMap<PeerEndpoint, u32>,
    away: HashMap<PeerEndpoint, Redial>,
}

impl NamedRedials {
    /// The connection to `address` ended, or failed, at `now`.
    pub(super) fn note_ended(&mut self, address: impl Into<PeerEndpoint>, now: Instant) {
        let address = address.into();
        let ended_count = self.ended_count.entry(address).or_insert(0);
        *ended_count = ended_count.saturating_add(1);
        let steps = (*ended_count).min(MOST_REDIAL_STEPS);
        let redial = Redial {
            due: now + REDIAL_STEP.saturating_mul(steps),
            is_dialling: false,
        };
        self.away.insert(address, redial);
    }

    /// The peer away for the longest among those due at `now`: it is being dialled from now on,
    /// until its connection ends again.
    pub(super) fn take_due(&mut self, now: Instant) -> Option<PeerEndpoint> {
        let mut oldest: Option<(PeerEndpoint, Instant)> = None;
        for (address, redial) in &self.away {
            if redial.is_dialling || redial.due > now {
                continue;
            }
            if oldest.is_none_or(|(_, oldest_due)| redial.due < oldest_due) {
                oldest = Some((*address, redial.due));
            }
        }
        let (address, _) = oldest?;
        if let Some(redial) = self.away.get_mut(&address) {
            redial.is_dialling = true;
        }
        Some(address)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use super::NamedRedials;
    use crate::clock::Instant;
    use crate::peer_endpoint::PeerEndpoint;

    fn peer(port: u16) -> PeerEndpoint {
        SocketAddr::from(([127, 0, 0, 1], port)).into()
    }

    #[test]
    fn passing_a_named_peer_away_is_dialled_again_and_again() {
        let mut redials = NamedRedials::default();
        let mut now = Instant::now();

        for _ in 0..50 {
            redials.note_ended(peer(1), now);
            now += Duration::from_secs(5);
            assert_eq!(redials.take_due(now), Some(peer(1)));
        }
    }

    #[test]
    fn breaking_a_named_peer_is_not_dialled_before_its_wait() {
        let mut redials = NamedRedials::default();
        let now = Instant::now();
        redials.note_ended(peer(1), now);

        assert_eq!(redials.take_due(now + Duration::from_millis(499)), None);
        assert_eq!(
            redials.take_due(now + Duration::from_millis(500)),
            Some(peer(1))
        );
    }

    #[test]
    fn neutral_a_peer_being_dialled_is_not_dialled_twice() {
        let mut redials = NamedRedials::default();
        let now = Instant::now();
        redials.note_ended(peer(1), now);
        let later = now + Duration::from_secs(60);

        assert_eq!(redials.take_due(later), Some(peer(1)));
        assert_eq!(redials.take_due(later), None);
    }

    #[test]
    fn inverse_the_peer_away_for_the_longest_comes_first() {
        let mut redials = NamedRedials::default();
        let now = Instant::now();
        redials.note_ended(peer(2), now + Duration::from_millis(1));
        redials.note_ended(peer(1), now);
        let later = now + Duration::from_secs(60);

        assert_eq!(redials.take_due(later), Some(peer(1)));
        assert_eq!(redials.take_due(later), Some(peer(2)));
    }

    #[test]
    fn derived_the_wait_grows_by_half_a_second_up_to_five() {
        let mut redials = NamedRedials::default();
        let now = Instant::now();
        for ended_count in 1..=12_u32 {
            redials.note_ended(peer(1), now);
            let wait = Duration::from_millis(500) * ended_count.min(10);
            let just_before = wait.saturating_sub(Duration::from_millis(1));

            assert_eq!(redials.take_due(now + just_before), None);
            assert_eq!(redials.take_due(now + wait), Some(peer(1)));
        }
    }
}
