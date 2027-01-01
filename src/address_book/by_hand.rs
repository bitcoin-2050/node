//! The book filled and shown by hand, for tests: `addpeeraddress`, `getrawaddrman`.

use bitcoin2050_p2p::message::ServiceFlags;

use super::new_places::PLACES_PER_BUCKET;
use super::sources::AddressSource;
use super::{AddressBook, AdmissionOutcome};
use crate::address::GossipedAddress;
use crate::as_map::NetworkNumber;
use crate::clock::seconds_now;
use crate::peer_endpoint::PeerEndpoint;

/// The table an address is wanted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WantedTable {
    /// That of the addresses heard of.
    New,
    /// That of those that answered once.
    Tried,
}

/// What became of an address given by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandAdmission {
    Added,
    /// The book has it already, or no place for it, or it leads nowhere.
    NotAdded,
}

/// An address of the book, and where it stands in its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedAddress {
    pub table: WantedTable,
    pub bucket: u64,
    pub position: u64,
    pub address: PeerEndpoint,
    pub services: ServiceFlags,
    pub last_seen_seconds: u32,
    /// The network of the Internet that announces it, when the operator gave a map of them.
    pub announced_by: Option<NetworkNumber>,
    /// Who told of it.
    pub source: AddressSource,
    /// The network of the Internet that announces who told of it, known as its own is.
    pub source_announced_by: Option<NetworkNumber>,
}

impl AddressBook {
    /// Adds `address` as if it had just told of itself, as a node that serves every block; in the table
    /// of those that answered when `table` says so.
    pub fn add_by_hand(&mut self, address: PeerEndpoint, table: WantedTable) -> HandAdmission {
        let told = GossipedAddress {
            time_seconds: seconds_now(),
            services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
            address: address.network_address(),
            port: address.port(),
        };
        // One of a network out of reach is kept too, as those of the peers file are.
        if self.add_remembered_address(&told) != AdmissionOutcome::Added {
            return HandAdmission::NotAdded;
        }
        if table == WantedTable::Tried {
            self.mark_tried(address);
        }
        HandAdmission::Added
    }

    /// Every address of a stranger, in the order they came. The table of those that answered has no
    /// places: they are numbered.
    #[must_use]
    pub fn placed_addresses(&self) -> Vec<PlacedAddress> {
        let mut placed = Vec::with_capacity(self.remembered.len());
        let mut tried_count = 0_u64;
        for address in &self.remembered {
            let Some(record) = self.records.get(address) else {
                continue;
            };
            let (table, bucket, position) = if self.tried.contains(address) {
                let number = tried_count;
                tried_count = tried_count.saturating_add(1);
                let bucket = number / PLACES_PER_BUCKET;
                (WantedTable::Tried, bucket, number % PLACES_PER_BUCKET)
            } else {
                let Some((bucket, position)) = self.new_places.numbers_of(address) else {
                    continue;
                };
                (WantedTable::New, bucket, position)
            };
            let source = self.source_of(address);
            let source_host = source.host();
            placed.push(PlacedAddress {
                table,
                bucket,
                position,
                address: *address,
                services: record.services,
                last_seen_seconds: record.last_seen_seconds,
                announced_by: self.announcing_network_of(address.host()),
                source,
                source_announced_by: source_host.and_then(|host| self.announcing_network_of(host)),
            });
        }
        placed
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{HandAdmission, WantedTable};
    use crate::address_book::AddressBook;
    use crate::peer_endpoint::PeerEndpoint;

    fn endpoint(text: &str) -> PeerEndpoint {
        text.parse().unwrap()
    }

    #[test]
    fn passing_an_address_given_stands_in_the_table_wanted() {
        let mut book = AddressBook::new();
        let (heard, answered) = (endpoint("8.8.8.8:8333"), endpoint("[2a01:4f8::1]:8333"));

        assert_eq!(
            book.add_by_hand(heard, WantedTable::New),
            HandAdmission::Added
        );
        assert_eq!(
            book.add_by_hand(answered, WantedTable::Tried),
            HandAdmission::Added
        );

        let placed = book.placed_addresses();
        let shown: Vec<_> = placed.iter().map(|one| (one.address, one.table)).collect();
        assert_eq!(
            shown,
            [(heard, WantedTable::New), (answered, WantedTable::Tried)]
        );
        assert!(!book.is_tried(heard));
        assert!(book.is_tried(answered));
    }

    #[test]
    fn breaking_an_address_that_leads_nowhere_or_is_known_is_not_added() {
        let mut book = AddressBook::new();
        let known = endpoint("8.8.8.8:8333");
        book.add_by_hand(known, WantedTable::New);

        for refused in [known, endpoint("127.0.0.1:8333"), endpoint("10.0.0.1:8333")] {
            let outcome = book.add_by_hand(refused, WantedTable::New);
            assert_eq!(outcome, HandAdmission::NotAdded, "{refused}");
        }
        assert_eq!(book.placed_addresses().len(), 1);
    }

    /// No two addresses of a table are shown at the same place.
    #[test]
    fn derived_each_address_has_a_place_of_its_own() {
        let mut book = AddressBook::new();
        for number in 1..=200_u8 {
            let table = if number % 2 == 0 {
                WantedTable::Tried
            } else {
                WantedTable::New
            };
            book.add_by_hand(endpoint(&format!("8.{number}.8.8:8333")), table);
        }

        let placed = book.placed_addresses();
        let distinct: HashSet<_> = placed
            .iter()
            .map(|one| (one.table == WantedTable::Tried, one.bucket, one.position))
            .collect();

        assert_eq!(distinct.len(), placed.len());
        let sizes = book.table_sizes();
        let count = u64::try_from(placed.len()).unwrap();
        assert_eq!(sizes.ipv4.total(), count);
    }
}
