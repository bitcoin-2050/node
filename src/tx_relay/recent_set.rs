//! The recent hashes the relay remembers: in a rolling Bloom filter at one false positive in a
//! million, through the node's [`crate::rolling_bloom`].

use bitcoin2050_primitives::Hash256;

use crate::rolling_bloom::RollingBloomFilter;

/// The false positive rate for the relay's filters: one in a million.
const FALSE_POSITIVE_RATE: f64 = 0.000_001;

/// The hashes inserted lately: at least the last `capacity`.
#[derive(Debug, Clone)]
pub struct RecentHashes {
    filter: RollingBloomFilter,
}

impl RecentHashes {
    /// An empty filter remembering at least the last `capacity` hashes.
    #[must_use]
    pub fn new(capacity: u32) -> RecentHashes {
        RecentHashes {
            filter: RollingBloomFilter::new(capacity, FALSE_POSITIVE_RATE),
        }
    }

    /// Remembers `hash`.
    pub fn insert(&mut self, hash: Hash256) {
        self.filter.insert(hash.as_bytes());
    }

    /// Whether `hash` was inserted lately (or, once in a million, a false positive).
    #[must_use]
    pub fn contains(&self, hash: &Hash256) -> bool {
        self.filter.contains(hash.as_bytes())
    }

    /// Forgets every hash.
    pub fn clear(&mut self) {
        self.filter.reset();
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::Hash256;

    use super::RecentHashes;

    fn hash_of(index: u32) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        Hash256::from_bytes(bytes)
    }

    /// A hash inserted is remembered.
    #[test]
    fn passing_a_hash_inserted_is_remembered() {
        let mut recent = RecentHashes::new(100);

        recent.insert(hash_of(1));

        assert!(recent.contains(&hash_of(1)));
    }

    /// Far past the capacity, the oldest hashes are forgotten, as the rolling filter wipes its
    /// oldest generation.
    #[test]
    fn breaking_far_past_the_capacity_the_oldest_are_forgotten() {
        let mut recent = RecentHashes::new(100);
        for index in 0..1_000 {
            recent.insert(hash_of(index));
        }

        let remembered_oldest = (0..50)
            .filter(|index| recent.contains(&hash_of(*index)))
            .count();

        assert_eq!(remembered_oldest, 0);
    }

    /// The last `capacity` hashes are all remembered.
    #[test]
    fn neutral_the_last_capacity_hashes_are_all_remembered() {
        let mut recent = RecentHashes::new(1_000);
        for index in 0..5_000 {
            recent.insert(hash_of(index));
        }

        assert!((4_000..5_000).all(|index| recent.contains(&hash_of(index))));
    }

    /// Clearing forgets every hash.
    #[test]
    fn inverse_clearing_forgets_every_hash() {
        let mut recent = RecentHashes::new(100);
        recent.insert(hash_of(7));

        recent.clear();

        assert!(!recent.contains(&hash_of(7)));
    }

    /// At the rate, hashes never inserted are almost never taken for seen: none of 20,000 here,
    /// beside 50,000 inserted.
    #[test]
    fn derived_hashes_never_inserted_are_not_seen_at_the_rate() {
        let mut recent = RecentHashes::new(50_000);
        for index in 0..50_000 {
            recent.insert(hash_of(index));
        }

        let false_positives = (1_000_000..1_020_000)
            .filter(|index| recent.contains(&hash_of(*index)))
            .count();

        assert_eq!(false_positives, 0);
    }
}
