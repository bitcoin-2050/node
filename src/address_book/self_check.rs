//! The addresses of the peers compared with their tables (`-checkaddrman`): each address of a stranger has its record, and its place unless it
//! answered; no two have the same; and the candidates are in the table that is theirs.

use std::collections::HashSet;
use std::fmt;

use super::AddressBook;
use super::candidates::{AddressTable, Candidates};
use super::new_places::NewPlaces;
use crate::peer_endpoint::{PeerEndpoint, PeerHost};
use crate::self_check::stop_if_broken;

/// The first thing found that does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokenBook {
    /// An address of a stranger that is kept twice.
    KeptTwice(PeerEndpoint),
    /// One that is kept, and that the book says it does not know.
    Unknown(PeerEndpoint),
    /// One of which nothing is recorded.
    WithoutRecord(PeerEndpoint),
    /// One that never answered, and that has no place in the table of those.
    WithoutPlace(PeerEndpoint),
    /// One whose place is not where the table says, or not one of the table.
    Misplaced(PeerEndpoint),
    /// A candidate that is there twice, or not in the table of its answers.
    CandidateMisplaced(PeerEndpoint),
    /// A host that is discouraged and will never be let go of, or the other way round.
    Discouraged { hosts: usize, in_order: usize },
}

impl fmt::Display for BrokenBook {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrokenBook::KeptTwice(address) => write!(formatter, "{address} is kept twice"),
            BrokenBook::Unknown(address) => {
                write!(formatter, "{address} is kept and not known")
            }
            BrokenBook::WithoutRecord(address) => {
                write!(formatter, "nothing is recorded of {address}")
            }
            BrokenBook::WithoutPlace(address) => {
                write!(formatter, "{address} never answered and has no place")
            }
            BrokenBook::Misplaced(address) => {
                write!(
                    formatter,
                    "{address} is not at the place it is said to have"
                )
            }
            BrokenBook::CandidateMisplaced(address) => {
                write!(formatter, "the candidate {address} is in the wrong table")
            }
            BrokenBook::Discouraged { hosts, in_order } => write!(
                formatter,
                "{hosts} hosts are discouraged, {in_order} in the order they were"
            ),
        }
    }
}

impl std::error::Error for BrokenBook {}

impl AddressBook {
    /// Compares the book with itself, as often as `-checkaddrman` asks; the node stops when it is broken.
    pub(super) fn check_when_due(&self) {
        if self.check_pace.is_due() {
            stop_if_broken("ADDRMAN", self.check());
        }
    }

    /// Compares the book with itself.
    ///
    /// # Errors
    ///
    /// The first thing that does not hold.
    pub fn check(&self) -> Result<(), BrokenBook> {
        self.check_strangers()?;
        self.new_places
            .check(|holder| self.records.contains_key(holder))?;
        self.candidates
            .check(|candidate| self.tried.contains(candidate))?;
        self.check_the_discouraged()
    }

    fn check_strangers(&self) -> Result<(), BrokenBook> {
        let mut seen = HashSet::with_capacity(self.remembered.len());
        for address in &self.remembered {
            if !seen.insert(*address) {
                return Err(BrokenBook::KeptTwice(*address));
            }
            if !self.records.contains_key(address) {
                return Err(BrokenBook::WithoutRecord(*address));
            }
        }
        for address in self.records.keys() {
            if !self.known.contains(address) {
                return Err(BrokenBook::Unknown(*address));
            }
            let has_a_place = self.new_places.numbers_of(address).is_some();
            if !has_a_place && !self.tried.contains(address) {
                return Err(BrokenBook::WithoutPlace(*address));
            }
        }
        Ok(())
    }

    fn check_the_discouraged(&self) -> Result<(), BrokenBook> {
        let in_order: HashSet<&PeerHost> = self.discouraged_order.iter().collect();
        let hosts = self.discouraged.len();
        let is_each_once = in_order.len() == self.discouraged_order.len();
        let is_the_same =
            hosts == in_order.len() && in_order.iter().all(|host| self.discouraged.contains(*host));
        if is_each_once && is_the_same {
            return Ok(());
        }
        Err(BrokenBook::Discouraged {
            hosts,
            in_order: self.discouraged_order.len(),
        })
    }
}

impl NewPlaces {
    /// Whether each place has one holder, which `is_recorded`, and each holder one place of the table.
    fn check(&self, is_recorded: impl Fn(&PeerEndpoint) -> bool) -> Result<(), BrokenBook> {
        for (place, holder) in self.holders() {
            let is_its_own = self.numbers_of(holder) == Some(place.numbers());
            if !is_its_own || !place.is_of_the_table() || !is_recorded(holder) {
                return Err(BrokenBook::Misplaced(*holder));
            }
        }
        for address in self.placed() {
            let place = self.place_held_by(address);
            if place.and_then(|place| self.holder_of(place)) != Some(*address) {
                return Err(BrokenBook::Misplaced(*address));
            }
        }
        Ok(())
    }
}

impl Candidates {
    /// Whether each candidate is there once, on its own network, those of the table of the tried being the ones that `has_answered`.
    fn check(&self, has_answered: impl Fn(&PeerEndpoint) -> bool) -> Result<(), BrokenBook> {
        let mut seen = HashSet::new();
        for (table, network, address) in self.each() {
            let is_in_its_table = table == AddressTable::New || has_answered(address);
            if !seen.insert(*address) || address.network() != network || !is_in_its_table {
                return Err(BrokenBook::CandidateMisplaced(*address));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::ServiceFlags;

    use super::*;
    use crate::address::GossipedAddress;
    use crate::address_book::seconds_now;
    use crate::self_check::CheckPace;

    fn endpoint(number: u8) -> PeerEndpoint {
        let address = std::net::SocketAddr::from(([80 + number, 1, 1, 1], 8_333));
        address.into()
    }

    fn book_of_four() -> AddressBook {
        let mut book = AddressBook::new().checked(CheckPace::AT_EACH_CHANGE);
        for number in 0..4 {
            let address = endpoint(number);
            let _outcome = book.add_gossiped_address(&GossipedAddress {
                time_seconds: seconds_now(),
                services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
                address: address.network_address(),
                port: address.port(),
            });
        }
        book.mark_tried(endpoint(3));
        assert_eq!(book.remembered.len(), 4);
        book
    }

    fn found_after(damage: impl FnOnce(&mut AddressBook)) -> BrokenBook {
        let mut book = book_of_four();
        damage(&mut book);
        book.check().unwrap_err()
    }

    #[test]
    fn passing_a_book_that_holds_together_is_whole() {
        assert_eq!(book_of_four().check(), Ok(()));
    }

    #[test]
    fn breaking_what_does_not_hold_is_named() {
        let (new, tried) = (endpoint(0), endpoint(3));
        let twice = found_after(|book| book.remembered.push(new));
        assert_eq!(twice, BrokenBook::KeptTwice(new));
        let unknown = found_after(|book| {
            book.known.remove(&new);
        });
        assert_eq!(unknown, BrokenBook::Unknown(new));
        let without_record = found_after(|book| {
            book.records.remove(&new);
        });
        assert_eq!(without_record, BrokenBook::WithoutRecord(new));
        let without_place = found_after(|book| book.new_places.free(&new));
        assert_eq!(without_place, BrokenBook::WithoutPlace(new));
        let misplaced = found_after(|book| {
            let place = book.new_places.place_held_by(&endpoint(1)).unwrap();
            book.new_places.give(place, new);
        });
        assert!(matches!(misplaced, BrokenBook::Misplaced(_)), "{misplaced}");
        let in_the_wrong_table = found_after(|book| {
            book.tried.remove(&tried);
            let place =
                book.new_places
                    .place_of(tried, tried.host().net_group(), tried.host().net_group());
            book.new_places.give(place, tried);
        });
        assert_eq!(in_the_wrong_table, BrokenBook::CandidateMisplaced(tried));
        let discouraged = found_after(|book| {
            book.discouraged.insert(new.host());
        });
        let expected = BrokenBook::Discouraged {
            hosts: 1,
            in_order: 0,
        };
        assert_eq!(discouraged, expected);
    }

    #[test]
    fn neutral_a_book_nobody_asks_to_check_is_the_same() {
        assert_eq!(AddressBook::new().check_pace, CheckPace::NEVER);
        assert_eq!(AddressBook::new().check(), Ok(()));
    }

    /// Drawn, put back, discouraged and let go of: the book holds together at each step, which it checks itself.
    #[test]
    fn inverse_an_address_drawn_and_put_back_leaves_a_whole_book() {
        let mut book = book_of_four();
        let drawn = book.take_oldest_candidate().unwrap();
        assert_eq!(book.check(), Ok(()));
        book.return_candidate(drawn);
        let _outcome = book.discourage(endpoint(2));
        assert_eq!(book.check(), Ok(()));
    }

    #[test]
    fn derived_what_is_broken_is_told_with_its_address() {
        let broken = BrokenBook::WithoutPlace(endpoint(0));
        assert_eq!(
            broken.to_string(),
            "80.1.1.1:8333 never answered and has no place"
        );
    }
}
