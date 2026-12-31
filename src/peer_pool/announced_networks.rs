//! What the map of the networks of the Internet makes of the addresses that the node knows, told in the log once a day: a map grown old knows
//! fewer and fewer of them.

use std::collections::HashSet;
use std::time::Duration;

use super::PeerPool;
use crate::clock::Instant;
use crate::peer_endpoint::PeerHost;

const ONCE_A_DAY: Duration = Duration::from_hours(24);

/// When the map is looked at next: not before the addresses of the last run are there.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct MapCheck {
    next_at: Option<Instant>,
}

impl MapCheck {
    fn is_due(&mut self, now: Instant) -> bool {
        let is_due = self.next_at.is_some_and(|next| now >= next);
        if is_due {
            self.next_at = Some(now + ONCE_A_DAY);
        }
        is_due
    }
}

impl PeerPool {
    /// The addresses of the last run are in the book: the map is told of from now on.
    pub(crate) fn begin_to_tell_of_the_map(&mut self) {
        self.map_check.next_at = Some(Instant::now());
    }

    /// Counts the networks that announce the addresses of the book, and those that none is known for.
    pub(super) fn tell_of_the_map_once_a_day(&mut self, now: Instant) {
        if self.book.map().is_none() || !self.map_check.is_due(now) {
            return;
        }
        let mut address_count = 0_usize;
        let mut unknown_count = 0_usize;
        let mut networks = HashSet::new();
        for address in self.book.addresses_to_remember() {
            let host = address.host();
            if !matches!(host, PeerHost::Internet(_)) {
                continue;
            }
            address_count = address_count.saturating_add(1);
            match self.book.announcing_network_of(host) {
                Some(network) => {
                    networks.insert(network);
                }
                None => unknown_count = unknown_count.saturating_add(1),
            }
        }
        crate::log_info!(
            "ASMap Health Check: {address_count} clearnet peers are mapped to {} ASNs with {unknown_count} peers being unmapped",
            networks.len()
        );
    }
}
