//! SipHash-2-4, the keyed hash of BIP152's short transaction ids, written from its specification:
//! Aumasson and Bernstein, "`SipHash`: a fast short-input PRF" (2012), sections 2 and 3.

/// The key: two 64-bit halves, `k0` and `k1` (section 2 of the paper).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SipHashKey {
    /// The first half, read little-endian.
    pub first_half: u64,
    /// The second half, read little-endian.
    pub second_half: u64,
}

/// The initialization constants: "somepseudorandomlygeneratedbytes" in ASCII, as four big-endian
/// words (section 2 of the paper).
const INITIAL_STATE: [u64; 4] = [
    0x736f_6d65_7073_6575,
    0x646f_7261_6e64_6f6d,
    0x6c79_6765_6e65_7261,
    0x7465_6462_7974_6573,
];
/// Compression rounds per message word: the "2" of SipHash-2-4.
const COMPRESSION_ROUNDS: usize = 2;
/// Finalization rounds: the "4" of SipHash-2-4.
const FINALIZATION_ROUNDS: usize = 4;
/// Bytes per message word.
const WORD_SIZE_BYTES: usize = 8;
/// The byte xored into the third state word before finalization (section 2, step 3).
const FINALIZATION_MARKER: u64 = 0xff;
/// The message length's place in the last word: its top byte.
const LENGTH_SHIFT_BITS: u32 = 56;

/// The four state words.
struct SipState {
    words: [u64; 4],
}

impl SipState {
    fn new(key: SipHashKey) -> SipState {
        let [first, second, third, fourth] = INITIAL_STATE;
        SipState {
            words: [
                key.first_half ^ first,
                key.second_half ^ second,
                key.first_half ^ third,
                key.second_half ^ fourth,
            ],
        }
    }

    /// One round (section 2 of the paper): additions modulo 2^64, rotations, xors.
    fn round(&mut self) {
        let [mut state0, mut state1, mut state2, mut state3] = self.words;
        state0 = state0.wrapping_add(state1);
        state1 = state1.rotate_left(13) ^ state0;
        state0 = state0.rotate_left(32);
        state2 = state2.wrapping_add(state3);
        state3 = state3.rotate_left(16) ^ state2;
        state0 = state0.wrapping_add(state3);
        state3 = state3.rotate_left(21) ^ state0;
        state2 = state2.wrapping_add(state1);
        state1 = state1.rotate_left(17) ^ state2;
        state2 = state2.rotate_left(32);
        self.words = [state0, state1, state2, state3];
    }

    fn compress(&mut self, message_word: u64) {
        self.words[3] ^= message_word;
        for _ in 0..COMPRESSION_ROUNDS {
            self.round();
        }
        self.words[0] ^= message_word;
    }

    fn finalize(mut self) -> u64 {
        self.words[2] ^= FINALIZATION_MARKER;
        for _ in 0..FINALIZATION_ROUNDS {
            self.round();
        }
        let [state0, state1, state2, state3] = self.words;
        state0 ^ state1 ^ state2 ^ state3
    }
}

/// SipHash-2-4 of `message` under `key`.
#[must_use]
pub fn siphash_2_4(key: SipHashKey, message: &[u8]) -> u64 {
    let mut state = SipState::new(key);
    let (words, remainder) = message.as_chunks::<WORD_SIZE_BYTES>();
    for word_bytes in words {
        state.compress(u64::from_le_bytes(*word_bytes));
    }
    state.compress(last_word(remainder, message.len()));
    state.finalize()
}

/// How many hashes [`siphash_2_4_each`] computes side by side: one waits for the result of its last addition at each step, and
/// a processor has room for others meanwhile. Measured on the names of 7,200 transactions: 72 microseconds four at a time, 92
/// one at a time, 114 sixteen at a time.
const LANES: usize = 4;
/// The bytes of a transaction's identifier.
const IDENTIFIER_BYTES: usize = 32;
/// The words of an identifier.
const IDENTIFIER_WORDS: usize = IDENTIFIER_BYTES / WORD_SIZE_BYTES;

/// One word of each hash computed side by side.
type LaneWords = [u64; LANES];

/// The state of [`LANES`] hashes under one key.
struct SipLanes {
    words: [LaneWords; 4],
}

impl SipLanes {
    fn new(key: SipHashKey) -> SipLanes {
        SipLanes {
            words: SipState::new(key).words.map(|word| [word; LANES]),
        }
    }

    /// The round of [`SipState::round`], in each lane.
    #[inline]
    fn round(&mut self) {
        let [mut state0, mut state1, mut state2, mut state3] = self.words;
        state0 = added(state0, state1);
        state1 = rotated_xor::<13>(state1, state0);
        state0 = state0.map(|word| word.rotate_left(32));
        state2 = added(state2, state3);
        state3 = rotated_xor::<16>(state3, state2);
        state0 = added(state0, state3);
        state3 = rotated_xor::<21>(state3, state0);
        state2 = added(state2, state1);
        state1 = rotated_xor::<17>(state1, state2);
        state2 = state2.map(|word| word.rotate_left(32));
        self.words = [state0, state1, state2, state3];
    }

    #[inline]
    fn compress(&mut self, message_words: LaneWords) {
        self.words[3] = xored(self.words[3], message_words);
        for _ in 0..COMPRESSION_ROUNDS {
            self.round();
        }
        self.words[0] = xored(self.words[0], message_words);
    }

    #[inline]
    fn finalize(mut self) -> LaneWords {
        self.words[2] = self.words[2].map(|word| word ^ FINALIZATION_MARKER);
        for _ in 0..FINALIZATION_ROUNDS {
            self.round();
        }
        let [state0, state1, state2, state3] = self.words;
        xored(xored(state0, state1), xored(state2, state3))
    }
}

#[inline]
fn added(mut left: LaneWords, right: LaneWords) -> LaneWords {
    for (word, other) in left.iter_mut().zip(right) {
        *word = word.wrapping_add(other);
    }
    left
}

#[inline]
fn xored(mut left: LaneWords, right: LaneWords) -> LaneWords {
    for (word, other) in left.iter_mut().zip(right) {
        *word ^= other;
    }
    left
}

#[inline]
fn rotated_xor<const BITS: u32>(mut turned: LaneWords, other: LaneWords) -> LaneWords {
    for (word, other_word) in turned.iter_mut().zip(other) {
        *word = word.rotate_left(BITS) ^ other_word;
    }
    turned
}

/// SipHash-2-4 of each of `identifiers` under `key`, given to `take` in their order: what [`siphash_2_4`] gives, several at a
/// time.
#[inline]
pub fn siphash_2_4_each(
    key: SipHashKey,
    identifiers: &[[u8; IDENTIFIER_BYTES]],
    mut take: impl FnMut(u64),
) {
    let (groups, rest) = identifiers.as_chunks::<LANES>();
    for group in groups {
        hash_group(key, group).into_iter().for_each(&mut take);
    }
    for identifier in rest {
        take(siphash_2_4(key, identifier));
    }
}

fn hash_group(key: SipHashKey, group: &[[u8; IDENTIFIER_BYTES]; LANES]) -> LaneWords {
    let words_of_each = group.map(|identifier| words_of(&identifier));
    let mut lanes = SipLanes::new(key);
    for position in 0..IDENTIFIER_WORDS {
        let message_words =
            words_of_each.map(|words| words.get(position).copied().unwrap_or_default());
        lanes.compress(message_words);
    }
    lanes.compress([last_word(&[], IDENTIFIER_BYTES); LANES]);
    lanes.finalize()
}

fn words_of(identifier: &[u8; IDENTIFIER_BYTES]) -> [u64; IDENTIFIER_WORDS] {
    let mut words = [0; IDENTIFIER_WORDS];
    let (chunks, _none_left) = identifier.as_chunks::<WORD_SIZE_BYTES>();
    for (word, chunk) in words.iter_mut().zip(chunks) {
        *word = u64::from_le_bytes(*chunk);
    }
    words
}

/// The last word: the bytes left over, little-endian, under the message length modulo 256 in the
/// top byte (section 2 of the paper).
fn last_word(remainder: &[u8], message_length_bytes: usize) -> u64 {
    let mut word = [0_u8; WORD_SIZE_BYTES];
    for (slot, byte) in word.iter_mut().zip(remainder) {
        *slot = *byte;
    }
    let length_low_byte = u64::from(message_length_bytes.to_le_bytes()[0]);
    u64::from_le_bytes(word) | (length_low_byte << LENGTH_SHIFT_BITS)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of the paper's appendix A: bytes 0 to 15.
    const PAPER_KEY: SipHashKey = SipHashKey {
        first_half: 0x0706_0504_0302_0100,
        second_half: 0x0f0e_0d0c_0b0a_0908,
    };

    fn identifiers(count: u8) -> Vec<[u8; IDENTIFIER_BYTES]> {
        (0..count)
            .map(|number| {
                let mut identifier = [number; IDENTIFIER_BYTES];
                identifier[0] = 0xff;
                identifier[31] = number.wrapping_mul(7);
                identifier
            })
            .collect()
    }

    fn each(key: SipHashKey, identifiers: &[[u8; IDENTIFIER_BYTES]]) -> Vec<u64> {
        let mut hashes = Vec::new();
        siphash_2_4_each(key, identifiers, |hash| hashes.push(hash));
        hashes
    }

    #[test]
    fn passing_several_hashes_at_a_time_are_those_of_one_at_a_time() {
        for count in 0..=13 {
            let identifiers = identifiers(count);
            let alone: Vec<u64> = identifiers
                .iter()
                .map(|identifier| siphash_2_4(PAPER_KEY, identifier))
                .collect();
            assert_eq!(each(PAPER_KEY, &identifiers), alone, "{count}");
        }
    }

    #[test]
    fn breaking_another_key_gives_other_hashes_in_every_lane() {
        let other_key = SipHashKey {
            first_half: PAPER_KEY.first_half ^ 1,
            ..PAPER_KEY
        };
        let identifiers = identifiers(8);
        let pairs = each(PAPER_KEY, &identifiers)
            .into_iter()
            .zip(each(other_key, &identifiers));
        for (hash, other) in pairs {
            assert_ne!(hash, other);
        }
    }

    #[test]
    fn neutral_a_lane_does_not_depend_on_its_neighbours() {
        let mut identifiers = identifiers(LANES.try_into().unwrap());
        let before = each(PAPER_KEY, &identifiers);
        identifiers[2][5] ^= 1;
        let after = each(PAPER_KEY, &identifiers);
        assert_eq!(before[..2], after[..2]);
        assert_ne!(before[2], after[2]);
        assert_eq!(before[3], after[3]);
    }

    #[test]
    fn inverse_the_identifiers_reversed_give_the_hashes_reversed() {
        let mut identifiers = identifiers(8);
        let mut forward = each(PAPER_KEY, &identifiers);
        identifiers.reverse();
        forward.reverse();
        assert_eq!(each(PAPER_KEY, &identifiers), forward);
    }

    /// The paper's own vector, of a message of fifteen bytes, for the hash both are held to.
    #[test]
    fn derived_the_hash_alone_is_that_of_the_paper() {
        let message: Vec<u8> = (0..15).collect();
        assert_eq!(siphash_2_4(PAPER_KEY, &message), 0xa129_ca61_49be_45e5);
    }
}
