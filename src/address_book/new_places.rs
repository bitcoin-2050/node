//! The places of the addresses heard of and not tried yet.

use std::collections::HashMap;
use std::net::IpAddr;

use super::NetGroup;
use crate::peer_endpoint::{PeerEndpoint, PeerHost};
use crate::siphash::{SipHashKey, siphash_2_4};

/// Bucket count.
pub(super) const BUCKET_COUNT: u64 = 1_024;
/// Places per bucket.
pub(super) const PLACES_PER_BUCKET: u64 = 64;
/// Buckets per source group.
pub(super) const BUCKETS_PER_SOURCE_GROUP: u64 = 64;

/// What each hash is for, so that none can be read as another.
const BUCKET_OF_GROUPS: u8 = 1;
const BUCKET_OF_SOURCE: u8 = 2;
const PLACE_IN_BUCKET: u8 = 3;

/// A place of the table: its bucket, and its position there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct NewPlace {
    bucket: u64,
    position: u64,
}

impl NewPlace {
    /// Its bucket, and its position there.
    pub(super) const fn numbers(self) -> (u64, u64) {
        (self.bucket, self.position)
    }

    pub(super) const fn is_of_the_table(self) -> bool {
        self.bucket < BUCKET_COUNT && self.position < PLACES_PER_BUCKET
    }
}

/// Which address holds each place.
#[derive(Debug)]
pub(super) struct NewPlaces {
    key: SipHashKey,
    holders: HashMap<NewPlace, PeerEndpoint>,
    places: HashMap<PeerEndpoint, NewPlace>,
}

impl Default for NewPlaces {
    /// An empty table, under a key of its own.
    fn default() -> Self {
        NewPlaces::with_key(SipHashKey {
            first_half: random_half(),
            second_half: random_half(),
        })
    }
}

impl NewPlaces {
    pub(super) fn with_key(key: SipHashKey) -> NewPlaces {
        NewPlaces {
            key,
            holders: HashMap::new(),
            places: HashMap::new(),
        }
    }

    /// The place of `address`, of group `group`, when a peer of `source` tells of it.
    pub(super) fn place_of(
        &self,
        address: PeerEndpoint,
        group: NetGroup,
        source: NetGroup,
    ) -> NewPlace {
        let mut groups = vec![BUCKET_OF_GROUPS];
        push_group(&mut groups, group);
        push_group(&mut groups, source);
        let bucket_of_source = self.hash(&groups) % BUCKETS_PER_SOURCE_GROUP;
        let mut of_source = vec![BUCKET_OF_SOURCE];
        push_group(&mut of_source, source);
        of_source.extend_from_slice(&bucket_of_source.to_le_bytes());
        let bucket = self.hash(&of_source) % BUCKET_COUNT;
        let mut in_bucket = vec![PLACE_IN_BUCKET];
        in_bucket.extend_from_slice(&bucket.to_le_bytes());
        push_address(&mut in_bucket, address);
        NewPlace {
            bucket,
            position: self.hash(&in_bucket) % PLACES_PER_BUCKET,
        }
    }

    /// The address that holds `place`.
    pub(super) fn holder_of(&self, place: NewPlace) -> Option<PeerEndpoint> {
        self.holders.get(&place).copied()
    }

    /// The numbers of the bucket and of the position of `address`, if it holds a place.
    pub(super) fn numbers_of(&self, address: &PeerEndpoint) -> Option<(u64, u64)> {
        self.place_held_by(address).map(NewPlace::numbers)
    }

    pub(super) fn place_held_by(&self, address: &PeerEndpoint) -> Option<NewPlace> {
        self.places.get(address).copied()
    }

    /// Each place taken, with its holder.
    pub(super) fn holders(&self) -> impl Iterator<Item = (NewPlace, &PeerEndpoint)> {
        self.holders.iter().map(|(place, holder)| (*place, holder))
    }

    /// Each address that has a place.
    pub(super) fn placed(&self) -> impl Iterator<Item = &PeerEndpoint> {
        self.places.keys()
    }

    /// Gives `place`, free, to `address`.
    pub(super) fn give(&mut self, place: NewPlace, address: PeerEndpoint) {
        self.holders.insert(place, address);
        self.places.insert(address, place);
    }

    /// Frees the place of `address`, if it holds one.
    pub(super) fn free(&mut self, address: &PeerEndpoint) {
        if let Some(place) = self.places.remove(address) {
            self.holders.remove(&place);
        }
    }

    fn hash(&self, message: &[u8]) -> u64 {
        siphash_2_4(self.key, message)
    }
}

fn push_group(message: &mut Vec<u8>, group: NetGroup) {
    message.extend_from_slice(&group.key_bytes());
}

fn push_address(message: &mut Vec<u8>, address: PeerEndpoint) {
    match address.host() {
        PeerHost::Internet(IpAddr::V4(ipv4_address)) => {
            message.extend_from_slice(&ipv4_address.octets());
        }
        PeerHost::Internet(IpAddr::V6(ipv6_address)) => {
            message.extend_from_slice(&ipv6_address.octets());
        }
        PeerHost::Onion(onion_address) => message.extend_from_slice(onion_address.public_key()),
        PeerHost::I2p(i2p_address) => message.extend_from_slice(i2p_address.hash()),
        PeerHost::Cjdns(cjdns_address) => {
            message.extend_from_slice(&cjdns_address.ipv6().octets());
        }
    }
    message.extend_from_slice(&address.port().to_le_bytes());
}

/// Half a key from the operating system's source. Should the source fail, the key is known and the
/// places can be aimed at: the bound on what one source reaches still stands.
fn random_half() -> u64 {
    let mut random_bytes = [0_u8; 8];
    if getrandom::fill(&mut random_bytes).is_err() {
        return 0;
    }
    u64::from_le_bytes(random_bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::SocketAddr;

    use super::{BUCKETS_PER_SOURCE_GROUP, NewPlace, NewPlaces, PLACES_PER_BUCKET};
    use crate::address_book::NetGroup;
    use crate::peer_endpoint::PeerEndpoint;
    use crate::siphash::SipHashKey;

    const SOURCE: NetGroup = NetGroup::Ipv4([9, 9]);

    fn table(first_half: u64) -> NewPlaces {
        NewPlaces::with_key(SipHashKey {
            first_half,
            second_half: 7,
        })
    }

    /// The `number`-th of addresses spread over every /16.
    fn address(number: u32) -> PeerEndpoint {
        let [first, second, third, fourth] = number.wrapping_mul(2_654_435_761).to_be_bytes();
        SocketAddr::from(([first, second, third, fourth], 8_333)).into()
    }

    fn place_from(table: &NewPlaces, number: u32, source: NetGroup) -> NewPlace {
        let address = address(number);
        table.place_of(address, address.host().net_group(), source)
    }

    #[test]
    fn passing_a_place_given_is_held_until_freed() {
        let mut table = table(1);
        let place = place_from(&table, 5, SOURCE);

        table.give(place, address(5));

        assert_eq!(table.holder_of(place), Some(address(5)));
    }

    /// Whatever the groups of the addresses it tells of, one source reaches 64 buckets.
    #[test]
    fn breaking_one_source_reaches_a_sixteenth_of_the_buckets() {
        let table = table(1);
        let mut buckets = HashSet::new();
        for number in 0..100_000 {
            buckets.insert(place_from(&table, number, SOURCE).bucket);
        }

        let most = usize::try_from(BUCKETS_PER_SOURCE_GROUP).unwrap();
        assert!(buckets.len() <= most, "{} buckets", buckets.len());
        assert!(buckets.len() > most / 2, "{} buckets", buckets.len());
    }

    #[test]
    fn neutral_the_place_of_an_address_from_a_source_never_changes() {
        let table = table(1);

        assert_eq!(place_from(&table, 5, SOURCE), place_from(&table, 5, SOURCE));
        assert!(place_from(&table, 5, SOURCE).position < PLACES_PER_BUCKET);
    }

    #[test]
    fn inverse_a_place_freed_is_held_by_nobody() {
        let mut table = table(1);
        let place = place_from(&table, 5, SOURCE);
        table.give(place, address(5));

        table.free(&address(5));
        table.free(&address(5));

        assert_eq!(table.holder_of(place), None);
    }

    /// Another key gives other places: nobody outside can tell which address holds which.
    #[test]
    fn derived_the_places_depend_on_the_key() {
        let (one, other) = (table(1), table(2));
        let same_count = (0..1_000)
            .filter(|number| {
                place_from(&one, *number, SOURCE) == place_from(&other, *number, SOURCE)
            })
            .count();

        assert!(same_count < 10, "{same_count} of 1,000");
    }
}
