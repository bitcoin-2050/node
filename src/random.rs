//! The node's random draws that nobody else may foresee, from a `ChaCha20` stream keyed from the
//! system's randomness.

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

/// `ChaCha20`'s key, in bytes.
const KEY_BYTES: usize = 32;
/// The stream's nonce: one key gives one stream, so a fixed nonce is enough.
const STREAM_NONCE: [u8; 12] = [0; 12];

/// Why the generator could not be keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoSystemRandomness;

impl std::fmt::Display for NoSystemRandomness {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the system gives no randomness")
    }
}

impl std::error::Error for NoSystemRandomness {}

/// A `ChaCha20` stream of random values.
pub struct NodeRandom {
    stream: ChaCha20,
    booleans: DrawnBits,
}

/// Bits of a draw not given yet: a boolean takes one of them, and a payment out of thousands of coins
/// draws millions of booleans.
#[derive(Default)]
struct DrawnBits {
    bits: u64,
    left: u32,
}

impl std::fmt::Debug for NodeRandom {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key is never printed.
        formatter.debug_struct("NodeRandom").finish_non_exhaustive()
    }
}

impl NodeRandom {
    /// A generator keyed from the system's randomness.
    ///
    /// # Errors
    ///
    /// [`NoSystemRandomness`] when the system gives none: the caller then stops, rather than draw
    /// predictable values.
    pub fn from_system() -> Result<NodeRandom, NoSystemRandomness> {
        // It foretells every draw: the stream alone keeps it, and wipes it.
        let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
        getrandom::fill(&mut *key).map_err(|_| NoSystemRandomness)?;
        Ok(NodeRandom::keyed(&key))
    }

    /// A generator replaying the stream of `seed`, for the tests.
    #[must_use]
    pub fn seeded(seed: u64) -> NodeRandom {
        let mut key = [0_u8; KEY_BYTES];
        key[..8].copy_from_slice(&seed.to_le_bytes());
        NodeRandom::keyed(&key)
    }

    fn keyed(key: &[u8; KEY_BYTES]) -> NodeRandom {
        NodeRandom {
            stream: ChaCha20::new(key.into(), &STREAM_NONCE.into()),
            booleans: DrawnBits::default(),
        }
    }

    /// The next 64 random bits (`rand64`).
    pub fn next_u64(&mut self) -> u64 {
        let mut bytes = [0_u8; 8];
        self.stream.apply_keystream(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    /// 32 random bytes, those of a secret or of a signature.
    pub fn next_32_bytes(&mut self) -> [u8; 32] {
        let mut drawn = [0_u8; 32];
        for chunk in drawn.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
        drawn
    }

    /// `bits` random bits, 0 to 64 (`randbits`).
    pub fn random_bits(&mut self, bits: u32) -> u64 {
        if bits == 0 {
            return 0;
        }
        let value = self.next_u64();
        if bits >= u64::BITS {
            return value;
        }
        value >> (u64::BITS - bits)
    }

    /// A value in `0..range`, by drawing just enough bits and drawing again above the range
    /// (`randrange`); 0 for an empty range.
    pub fn random_range(&mut self, range: u64) -> u64 {
        let Some(largest) = range.checked_sub(1) else {
            return 0;
        };
        let bits = largest.bit_width();
        loop {
            let candidate = self.random_bits(bits);
            if candidate <= largest {
                return candidate;
            }
        }
    }

    /// A uniform index below `length`; 0 for an empty list.
    pub fn index_below(&mut self, length: usize) -> usize {
        let range = u64::try_from(length).unwrap_or(u64::MAX);
        usize::try_from(self.random_range(range)).unwrap_or(0)
    }

    /// A random boolean (`randbool`): one bit of a draw, and each bit once.
    pub fn random_bool(&mut self) -> bool {
        if self.booleans.left == 0 {
            self.booleans = DrawnBits {
                bits: self.next_u64(),
                left: u64::BITS,
            };
        }
        let is_set = self.booleans.bits & 1 == 1;
        self.booleans.bits >>= 1;
        self.booleans.left = self.booleans.left.saturating_sub(1);
        is_set
    }

    /// Shuffles `items` uniformly (Fisher and Yates).
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let bound = u64::try_from(last).unwrap_or(u64::MAX).saturating_add(1);
            let drawn = usize::try_from(self.random_range(bound)).unwrap_or(last);
            items.swap(last, drawn);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_range_draw_stays_within_its_range() {
        let mut random = NodeRandom::seeded(1);
        for _ in 0..1_000 {
            assert!(random.random_range(7) < 7);
        }
    }

    #[test]
    fn breaking_an_empty_range_draws_zero_instead_of_looping() {
        let mut random = NodeRandom::seeded(2);

        assert_eq!(random.random_range(0), 0);
        assert_eq!(random.random_bits(0), 0);
    }

    #[test]
    fn neutral_a_shuffle_keeps_every_item() {
        let mut random = NodeRandom::seeded(3);
        let mut items: Vec<u32> = (0..50).collect();

        random.shuffle(&mut items);
        items.sort_unstable();

        assert_eq!(items, (0..50).collect::<Vec<u32>>());
    }

    #[test]
    fn inverse_one_seed_replays_one_stream_and_another_seed_differs() {
        let first: Vec<u64> = {
            let mut random = NodeRandom::seeded(4);
            (0..4).map(|_| random.next_u64()).collect()
        };
        let again: Vec<u64> = {
            let mut random = NodeRandom::seeded(4);
            (0..4).map(|_| random.next_u64()).collect()
        };
        let other: Vec<u64> = {
            let mut random = NodeRandom::seeded(5);
            (0..4).map(|_| random.next_u64()).collect()
        };

        assert_eq!(first, again);
        assert_ne!(first, other);
    }

    #[test]
    fn derived_every_value_of_a_small_range_comes_up() {
        let mut random = NodeRandom::seeded(6);
        let mut seen = [false; 5];
        for _ in 0..500 {
            let drawn = usize::try_from(random.random_range(5)).unwrap();
            seen[drawn] = true;
        }

        assert_eq!(seen, [true; 5]);
    }

    /// The booleans are the bits of the stream in their order, none given twice; a stream of its own is not
    /// drawn for each of them.
    #[test]
    fn derived_a_draw_gives_sixty_four_booleans() {
        let mut random = NodeRandom::seeded(7);
        let mut same_stream = NodeRandom::seeded(7);

        for _draw in 0..3 {
            let mut drawn = 0_u64;
            for bit in 0..u64::BITS {
                drawn |= u64::from(random.random_bool()) << bit;
            }
            assert_eq!(drawn, same_stream.next_u64());
        }
        assert_eq!(random.next_u64(), same_stream.next_u64());
    }

    /// The keystream of an all-zero key and nonce (RFC 8439, appendix A.1), its first bytes.
    const RFC_8439_KEYSTREAM: [u8; 8] = [0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90];

    /// Few other generators keep their next draws from whoever saw some.
    #[test]
    fn derived_the_stream_is_the_one_of_chacha20() {
        let mut random = NodeRandom::seeded(0);

        assert_eq!(random.next_u64().to_le_bytes(), RFC_8439_KEYSTREAM);
    }
}
