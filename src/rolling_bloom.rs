//! The rolling Bloom filter, written from its description: what the node keeps of the addresses a
//! peer knows, so that the node skips the same addresses the node would, false positives included.

/// The seed multiplier of each hash function.
const HASH_SEED_MULTIPLIER: u32 = 0xFBA4_C795;
/// The most hash functions the node uses.
const MAX_HASH_FUNCTIONS: u32 = 50;
/// Generations in turn: 1, 2, 3, then 1 again.
const GENERATION_COUNT: u32 = 3;
/// Bits in one word of the table.
const WORD_BITS: u32 = 64;

/// A rolling Bloom filter of the design (module documentation).
#[derive(Debug, Clone)]
pub struct RollingBloomFilter {
    entries_per_generation: u32,
    entries_this_generation: u32,
    generation: u32,
    hash_function_count: u32,
    tweak: u32,
    /// The size of the table, in words.
    word_count: usize,
    /// Two words per 64 positions: the low and high bit of each position's generation.
    words: Vec<u64>,
}

impl RollingBloomFilter {
    /// A filter remembering at least the last `capacity` entries, with a false positive rate of
    /// about `false_positive_rate`.
    #[must_use]
    pub fn new(capacity: u32, false_positive_rate: f64) -> RollingBloomFilter {
        let log_rate = false_positive_rate.ln();
        let hash_function_count = hash_function_count_for(log_rate);
        let entries_per_generation = capacity.div_ceil(2);
        let max_entries = entries_per_generation.saturating_mul(GENERATION_COUNT);
        let filter_bits = filter_bits_for(hash_function_count, max_entries, log_rate);
        let word_count = filter_bits.div_ceil(WORD_BITS).saturating_mul(2);
        let mut filter = RollingBloomFilter {
            entries_per_generation,
            entries_this_generation: 0,
            generation: 1,
            hash_function_count,
            tweak: 0,
            word_count: usize::try_from(word_count).unwrap_or(0),
            words: Vec::new(),
        };
        filter.reset();
        filter
    }

    /// Forgets every entry, under a new tweak. A filter without any stays as it is: a reorganisation asks it at each block.
    pub fn reset(&mut self) {
        if self.generation == 1 && self.entries_this_generation == 0 {
            return;
        }
        self.tweak = random_tweak();
        self.entries_this_generation = 0;
        self.generation = 1;
        self.words.fill(0);
    }

    /// Adds `key`, starting a new generation first when this one is full.
    pub fn insert(&mut self, key: &[u8]) {
        if self.words.is_empty() {
            self.words = vec![0; self.word_count];
        }
        if self.entries_this_generation == self.entries_per_generation {
            self.start_next_generation();
        }
        self.entries_this_generation = self.entries_this_generation.saturating_add(1);
        let low_bit = u64::from(self.generation & 1);
        let high_bit = u64::from(self.generation >> 1);
        for hash_number in 0..self.hash_function_count {
            let (pair_start, bit) = self.position_of(hash_number, key);
            let mask = !(1_u64 << bit);
            if let Some(low_word) = self.words.get_mut(pair_start) {
                *low_word = (*low_word & mask) | (low_bit << bit);
            }
            if let Some(high_word) = self.words.get_mut(pair_start | 1) {
                *high_word = (*high_word & mask) | (high_bit << bit);
            }
        }
    }

    /// Whether `key` may have been added: never a false negative for the last entries, a false
    /// positive at about the rate asked.
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        if self.words.is_empty() {
            return false;
        }
        for hash_number in 0..self.hash_function_count {
            let (pair_start, bit) = self.position_of(hash_number, key);
            let low_word = self.words.get(pair_start).copied().unwrap_or(0);
            let high_word = self.words.get(pair_start | 1).copied().unwrap_or(0);
            if (low_word | high_word) >> bit & 1 == 0 {
                return false;
            }
        }
        true
    }

    /// The next generation number, and the bits of its previous entries wiped.
    fn start_next_generation(&mut self) {
        self.entries_this_generation = 0;
        self.generation = self.generation % GENERATION_COUNT + 1;
        let low_mask = 0_u64.wrapping_sub(u64::from(self.generation & 1));
        let high_mask = 0_u64.wrapping_sub(u64::from(self.generation >> 1));
        let (pairs, _) = self.words.as_chunks_mut::<2>();
        for [low_word, high_word] in pairs {
            let keep = (*low_word ^ low_mask) | (*high_word ^ high_mask);
            *low_word &= keep;
            *high_word &= keep;
        }
    }

    /// The pair of words and the bit of `key` under hash function `hash_number`.
    fn position_of(&self, hash_number: u32, key: &[u8]) -> (usize, u32) {
        let seed = hash_number
            .wrapping_mul(HASH_SEED_MULTIPLIER)
            .wrapping_add(self.tweak);
        let hash = murmur_hash3(seed, key);
        let bit = hash & (WORD_BITS - 1);
        let word_count = u64::try_from(self.word_count).unwrap_or(u64::MAX);
        let reduced = (u64::from(hash).wrapping_mul(word_count)) >> 32;
        let position = usize::try_from(reduced).unwrap_or(0);
        (position & !1, bit)
    }
}

/// The count of hash functions: the rate's logarithm over that of one half, rounded, between 1 and
/// 50.
fn hash_function_count_for(log_rate: f64) -> u32 {
    let ideal = (log_rate / 0.5_f64.ln()).round();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to [1, 50] first"
    )]
    let count = ideal.clamp(1.0, f64::from(MAX_HASH_FUNCTIONS)) as u32;
    count
}

/// The table size in bits for `max_entries` at the rate whose logarithm is `log_rate`, with
/// `hash_function_count` functions.
fn filter_bits_for(hash_function_count: u32, max_entries: u32, log_rate: f64) -> u32 {
    let per_function = (log_rate / f64::from(hash_function_count)).exp();
    let bits = (-f64::from(hash_function_count) * f64::from(max_entries)
        / (1.0 - per_function).ln())
    .ceil();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "positive and far below u32::MAX for any capacity the node asks"
    )]
    let filter_bits = bits.clamp(0.0, f64::from(u32::MAX)) as u32;
    filter_bits
}

/// A tweak from the operating system's source; zero should it fail, which only makes the false
/// positives predictable, never wrong.
fn random_tweak() -> u32 {
    let mut tweak_bytes = [0_u8; 4];
    if getrandom::fill(&mut tweak_bytes).is_err() {
        return 0;
    }
    u32::from_le_bytes(tweak_bytes)
}

/// The constants of the 32-bit Murmur hash (version 3).
const MURMUR_C1: u32 = 0xcc9e_2d51;
const MURMUR_C2: u32 = 0x1b87_3593;
const MURMUR_BLOCK_ADD: u32 = 0xe654_6b64;
const MURMUR_FINAL_1: u32 = 0x85eb_ca6b;
const MURMUR_FINAL_2: u32 = 0xc2b2_ae35;

/// The 32-bit Murmur hash (version 3) of `data` under `seed`.
#[must_use]
pub fn murmur_hash3(seed: u32, data: &[u8]) -> u32 {
    let mut hash = seed;
    let (blocks, tail) = data.as_chunks::<4>();
    for block in blocks {
        hash ^= scramble(u32::from_le_bytes(*block));
        hash = hash
            .rotate_left(13)
            .wrapping_mul(5)
            .wrapping_add(MURMUR_BLOCK_ADD);
    }
    if !tail.is_empty() {
        let mut tail_bytes = [0_u8; 4];
        for (slot, byte) in tail_bytes.iter_mut().zip(tail) {
            *slot = *byte;
        }
        hash ^= scramble(u32::from_le_bytes(tail_bytes));
    }
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    finalize(hash ^ length)
}

fn scramble(block: u32) -> u32 {
    block
        .wrapping_mul(MURMUR_C1)
        .rotate_left(15)
        .wrapping_mul(MURMUR_C2)
}

fn finalize(mut hash: u32) -> u32 {
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(MURMUR_FINAL_1);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(MURMUR_FINAL_2);
    hash ^ (hash >> 16)
}

#[cfg(test)]
mod tests {
    use super::{RollingBloomFilter, murmur_hash3};

    const ADDRESS_FILTER_CAPACITY: u32 = 5_000;
    const ADDRESS_FILTER_RATE: f64 = 0.001;

    fn key_of(number: u32) -> [u8; 4] {
        number.to_le_bytes()
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn passing_the_last_entries_are_always_found() {
        let mut filter = RollingBloomFilter::new(ADDRESS_FILTER_CAPACITY, ADDRESS_FILTER_RATE);
        for number in 0..20_000 {
            filter.insert(&key_of(number));
        }

        for number in 15_000..20_000 {
            assert!(filter.contains(&key_of(number)), "entry {number}");
        }
    }

    /// Entries far older than the window are forgotten, and strangers mostly unknown: false
    /// positives stay near the rate asked.
    #[test]
    fn breaking_old_and_unknown_entries_are_mostly_not_found() {
        let mut filter = RollingBloomFilter::new(ADDRESS_FILTER_CAPACITY, ADDRESS_FILTER_RATE);
        for number in 0..10_000 {
            filter.insert(&key_of(number));
        }

        let mut false_positives = 0;
        for number in 1_000_000..1_100_000 {
            if filter.contains(&key_of(number)) {
                false_positives += 1;
            }
        }
        let forgotten = (0..2_500)
            .filter(|number| !filter.contains(&key_of(*number)))
            .count();
        assert!(false_positives < 1_500, "{false_positives} false positives");
        assert!(forgotten > 2_400, "{forgotten} of the oldest forgotten");
    }

    #[test]
    fn neutral_a_reset_forgets_everything() {
        let mut filter = RollingBloomFilter::new(ADDRESS_FILTER_CAPACITY, ADDRESS_FILTER_RATE);
        filter.insert(b"an address");

        filter.reset();

        assert!(!filter.contains(b"an address"));
    }

    /// A peer that says nothing costs no table: 110 of them held 60 MB.
    #[test]
    fn neutral_a_filter_without_an_entry_finds_nothing_and_holds_no_table() {
        let mut filter = RollingBloomFilter::new(ADDRESS_FILTER_CAPACITY, ADDRESS_FILTER_RATE);

        assert!(!filter.contains(b"an address"));
        filter.reset();
        assert!(!filter.contains(b"an address"));
        assert_eq!(filter.words.capacity(), 0);
    }

    /// Inserted entries are found, then forgotten once three generations passed over them.
    #[test]
    fn inverse_an_entry_is_found_then_rolled_out() {
        let mut filter = RollingBloomFilter::new(10, 0.001);
        filter.insert(b"first");
        assert!(filter.contains(b"first"));

        for number in 0..15 {
            filter.insert(&key_of(number));
        }

        assert!(!filter.contains(b"first"));
    }

    /// Known hashes, and the sizing: ten hash functions, 1,685 pairs of words.
    #[test]
    fn derived_murmur_hash3_and_the_sizing_are_as_expected() {
        let vectors: [(u32, u32, &str); 8] = [
            (0x0000_0000, 0x0000_0000, ""),
            (0x6a39_6f08, 0xFBA4_C795, ""),
            (0x81f1_6f39, 0xffff_ffff, ""),
            (0x514e_28b7, 0x0000_0000, "00"),
            (0xea3f_0b17, 0xFBA4_C795, "00"),
            (0x16c6_b7ab, 0x0000_0000, "0011"),
            (0xe230_1fa8, 0x0000_0000, "0011223344"),
            (0xb469_8def, 0x0000_0000, "001122334455667788"),
        ];
        for (expected, seed, data) in vectors {
            assert_eq!(murmur_hash3(seed, &hex_bytes(data)), expected, "{data}");
        }
        let mut filter = RollingBloomFilter::new(ADDRESS_FILTER_CAPACITY, ADDRESS_FILTER_RATE);
        filter.insert(b"the first entry makes the table");
        assert_eq!(filter.hash_function_count, 10);
        assert_eq!(filter.entries_per_generation, 2_500);
        assert_eq!(filter.words.len(), 2 * 1_685);
    }
}
