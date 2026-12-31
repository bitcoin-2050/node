//! SHA3-256 (FIPS 202), for the checksum of the onion addresses: short messages, read whole.

/// The lanes of the state, five by five.
const LANE_COUNT: usize = 25;
const SIDE: usize = 5;
const LANE_BYTES: usize = 8;
/// The bytes of a message each round of the sponge takes: 200, less twice the digest.
const RATE_BYTES: usize = 136;
/// The bytes of the digest.
pub const DIGEST_BYTES: usize = 32;
/// What follows a message: the two bits of SHA-3's domain, then the first bit of the padding.
const PADDING_START: u8 = 0x06;
/// The last bit of the padding, at the end of the block.
const PADDING_END: u8 = 0x80;

/// The constant each round adds to the first lane (FIPS 202, 3.2.5).
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// How far each lane turns, by its position (FIPS 202, 3.2.2).
const ROTATIONS: [u32; LANE_COUNT] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

type State = [u64; LANE_COUNT];

/// The SHA3-256 digest of `message`.
#[must_use]
pub fn sha3_256(message: &[u8]) -> [u8; DIGEST_BYTES] {
    let mut state: State = [0; LANE_COUNT];
    let (blocks, rest) = message.as_chunks::<RATE_BYTES>();
    for block in blocks {
        absorb(&mut state, block);
    }
    let mut last_block = [0_u8; RATE_BYTES];
    for (padded, byte) in last_block.iter_mut().zip(rest) {
        *padded = *byte;
    }
    // The two marks fall on the same byte when one alone is left.
    if let Some(after_the_message) = last_block.get_mut(rest.len()) {
        *after_the_message ^= PADDING_START;
    }
    if let Some(end) = last_block.last_mut() {
        *end ^= PADDING_END;
    }
    absorb(&mut state, &last_block);
    digest_of(&state)
}

/// Adds `block` to the state, lane by lane, then mixes the state.
fn absorb(state: &mut State, block: &[u8; RATE_BYTES]) {
    let (lanes, _none_left) = block.as_chunks::<LANE_BYTES>();
    for (lane, bytes) in state.iter_mut().zip(lanes) {
        *lane ^= u64::from_le_bytes(*bytes);
    }
    for round_constant in ROUND_CONSTANTS {
        mix_columns(state);
        let turned = turn_and_move(state);
        combine_rows(state, &turned);
        if let Some(first) = state.first_mut() {
            *first ^= round_constant;
        }
    }
}

/// The lane of `state` at `column` and `row`, both taken modulo five.
fn lane_at(state: &State, column: usize, row: usize) -> u64 {
    let position = (row % SIDE) * SIDE + column % SIDE;
    state.get(position).copied().unwrap_or_default()
}

/// The step theta: each lane takes the parity of two columns beside its own.
fn mix_columns(state: &mut State) {
    let mut parities = [0_u64; SIDE];
    for (column, parity) in parities.iter_mut().enumerate() {
        for row in 0..SIDE {
            *parity ^= lane_at(state, column, row);
        }
    }
    let parity_of = |column: usize| parities.get(column % SIDE).copied().unwrap_or_default();
    for (position, lane) in state.iter_mut().enumerate() {
        let column = position % SIDE;
        *lane ^= parity_of(column + SIDE - 1) ^ parity_of(column + 1).rotate_left(1);
    }
}

/// The steps rho and pi: each lane turned, then moved.
fn turn_and_move(state: &State) -> State {
    let mut moved: State = [0; LANE_COUNT];
    for (position, (lane, rotation)) in state.iter().zip(ROTATIONS).enumerate() {
        let (column, row) = (position % SIDE, position / SIDE);
        let destination = ((2 * column + 3 * row) % SIDE) * SIDE + row;
        if let Some(place) = moved.get_mut(destination) {
            *place = lane.rotate_left(rotation);
        }
    }
    moved
}

/// The step chi: each lane combined with the next two of its row.
fn combine_rows(state: &mut State, moved: &State) {
    for (position, lane) in state.iter_mut().enumerate() {
        let (column, row) = (position % SIDE, position / SIDE);
        let next = lane_at(moved, column + 1, row);
        let after_next = lane_at(moved, column + 2, row);
        *lane = lane_at(moved, column, row) ^ (!next & after_next);
    }
}

fn digest_of(state: &State) -> [u8; DIGEST_BYTES] {
    let mut digest = [0_u8; DIGEST_BYTES];
    let (chunks, _none_left) = digest.as_chunks_mut::<LANE_BYTES>();
    for (bytes, lane) in chunks.iter_mut().zip(state) {
        *bytes = lane.to_le_bytes();
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::{RATE_BYTES, sha3_256};
    use crate::wallet::descriptor::display::hex_of;

    const EDGE_DIGESTS: [(usize, &str); 7] = [
        (
            135,
            "d51927265ca4bf0cc8b4453387700918c03f8894e395ad437d4573f3be4d2c34",
        ),
        (
            136,
            "0adf6bfb359ae40019b67d8c49c361574b70242a6b752de6f9e0d426ca177f7a",
        ),
        (
            137,
            "e2fa06eaa22fe60106af67d5f6ea093fe58f07d2dcfb06d51057953f114849a7",
        ),
        (
            271,
            "4a247a29191b7f1972cb50605c3e73ebc595d7a4744824bb635b32af7d273570",
        ),
        (
            272,
            "c4742d97ad8ff950c0b5b078600ab1908c864c75b60f419e2d208dfc26a8ba11",
        ),
        (
            273,
            "45e4a8772aa7f29907a00912f5eef4fb0bc19bd51b3d153c34216a4cdb099270",
        ),
        (
            1_000,
            "137072f2e5c641ea008ed29fc0e34adc170d0b62ae58072a880e2d38500b25ee",
        ),
    ];

    fn digest_hex(message: &[u8]) -> String {
        hex_of(&sha3_256(message))
    }

    /// The two messages every implementation gives, from FIPS 202's examples.
    #[test]
    fn passing_the_known_digests_are_found() {
        assert_eq!(
            digest_hex(b""),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            digest_hex(b"abc"),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    /// Lengths around the end of a block, where the two marks of the padding meet: digests from
    /// another implementation.
    #[test]
    fn breaking_a_message_that_ends_at_the_edge_of_a_block_is_padded_right() {
        for (length, expected) in EDGE_DIGESTS {
            assert_eq!(digest_hex(&vec![0xa3; length]), expected, "{length} bytes");
        }
    }

    #[test]
    fn neutral_the_same_message_has_the_same_digest() {
        let message = [7; 3 * RATE_BYTES + 5];

        assert_eq!(sha3_256(&message), sha3_256(&message));
    }

    /// One bit changed anywhere changes half the digest, about.
    #[test]
    fn inverse_one_bit_changed_changes_the_digest() {
        let message = [0_u8; 40];
        let digest = sha3_256(&message);
        for position in 0..message.len() {
            let mut changed = message;
            changed[position] ^= 1;
            let other = sha3_256(&changed);
            let differing_bits: u32 = digest
                .iter()
                .zip(other)
                .map(|(one, two)| (one ^ two).count_ones())
                .sum();
            assert!((80..176).contains(&differing_bits), "{differing_bits}");
        }
    }

    /// The padding ends the message: zeros after it make another one.
    #[test]
    fn derived_a_message_and_the_same_with_zeros_after_it_differ() {
        assert_ne!(sha3_256(b"onion"), sha3_256(b"onion\0"));
    }
}
