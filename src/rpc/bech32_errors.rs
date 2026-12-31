//! Where a Bech32 or Bech32m string is wrong.

use super::addresses::{
    BECH32_ALPHABET, BECH32_CHECKSUM_SYMBOLS, BECH32_CONSTANT, BECH32M_CONSTANT, MAX_BECH32_LENGTH,
    bech32_polymod, expand_human_readable_part,
};

/// The separator of the human-readable part and the data.
const SEPARATOR: char = '1';
/// The defining polynomial of GF(32), x^5 + x^3 + 1, as bits.
const GF32_MODULUS: u16 = 0b10_1001;
/// Non-zero elements of GF(32).
const GF32_ORDER: usize = 31;
/// Non-zero elements of GF(1024).
const GF1024_ORDER: usize = 1023;
/// The GF(32) coefficients of the multiplication by `e` in GF(1024).
const E_TIMES_HIGH_TO_LOW: u16 = 23;
const E_TIMES_HIGH_TO_HIGH: u16 = 9;
/// The roots `e^997`, `e^998`, `e^999` of the generator whose syndromes are computed.
const FIRST_ROOT_EXPONENT: usize = 997;
/// GF(32) sits in GF(1024) as the powers of `e^33`: an error value must be one of them.
const GF32_SUBGROUP_INDEX: usize = 33;
/// Bits of one GF(32) symbol, and of one GF(1024) value.
const SYMBOL_BITS: u32 = 5;
const SYNDROME_BITS: u32 = 10;
/// The mask of one GF(1024) value in the packed syndromes.
const SYNDROME_MASK: u32 = 0x3ff;
/// The residue's symbols after its constant term, each giving five syndrome constants.
const RESIDUE_HIGHER_BITS: usize = 25;

/// The GF(1024) tables: `e^i` for each exponent, and the exponent of each non-zero element (`None`
/// for zero).
struct FieldTables {
    exponentials: [u16; GF1024_ORDER],
    logarithms: [Option<u16>; GF1024_ORDER + 1],
    syndrome_constants: [u32; RESIDUE_HIGHER_BITS],
}

/// The GF(32) tables, built by repeated multiplication by `x`.
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "evaluated at compile time for the static tables: an index out of bounds or a \
              truncation fails the build, never the node; every index is below the field's \
              order (1023) and every exponent fits 16 bits"
)]
const fn gf32_tables() -> ([u16; GF32_ORDER], [u16; GF32_ORDER + 1]) {
    let mut exponentials = [0_u16; GF32_ORDER];
    let mut logarithms = [0_u16; GF32_ORDER + 1];
    let mut value: u16 = 1;
    let mut exponent = 0;
    while exponent < GF32_ORDER {
        exponentials[exponent] = value;
        logarithms[value as usize] = exponent as u16;
        value <<= 1;
        if value & 0b10_0000 != 0 {
            value ^= GF32_MODULUS;
        }
        exponent += 1;
    }
    (exponentials, logarithms)
}

/// A product in GF(32).
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated at compile time for the static tables: an index out of bounds fails \
              the build, never the node; every index is below the field's order (1023)"
)]
const fn gf32_multiply(
    left: u16,
    right: u16,
    tables: &([u16; GF32_ORDER], [u16; GF32_ORDER + 1]),
) -> u16 {
    if left == 0 || right == 0 {
        return 0;
    }
    let exponent =
        (tables.1[left as usize] as usize + tables.1[right as usize] as usize) % GF32_ORDER;
    tables.0[exponent]
}

/// The GF(1024) tables and the syndrome constants, built at compile time.
#[expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "evaluated at compile time for the static tables: an index out of bounds or a \
              truncation fails the build, never the node; every index is below the field's \
              order (1023) and every exponent fits 16 bits"
)]
const fn field_tables() -> FieldTables {
    let gf32 = gf32_tables();
    let mut exponentials = [0_u16; GF1024_ORDER];
    let mut logarithms = [None; GF1024_ORDER + 1];
    let mut value: u16 = 1;
    let mut exponent = 0;
    while exponent < GF1024_ORDER {
        exponentials[exponent] = value;
        logarithms[value as usize] = Some(exponent as u16);
        let low = value & 0x1f;
        let high = value >> SYMBOL_BITS;
        let next_low = gf32_multiply(high, E_TIMES_HIGH_TO_LOW, &gf32);
        let next_high = gf32_multiply(high, E_TIMES_HIGH_TO_HIGH, &gf32) ^ low;
        value = (next_high << SYMBOL_BITS) | next_low;
        exponent += 1;
    }
    let syndrome_constants = syndrome_constants(&exponentials, &logarithms);
    FieldTables {
        exponentials,
        logarithms,
        syndrome_constants,
    }
}

/// What each bit of the residue above its constant term adds to the three syndromes: the bit
/// `shift` of the coefficient of `x^k` is `2^shift · x^k`, evaluated at the three roots.
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated at compile time for the static tables: an index out of bounds fails \
              the build, never the node; every index is below the field's order (1023)"
)]
const fn syndrome_constants(
    exponentials: &[u16; GF1024_ORDER],
    logarithms: &[Option<u16>; GF1024_ORDER + 1],
) -> [u32; RESIDUE_HIGHER_BITS] {
    let mut constants = [0_u32; RESIDUE_HIGHER_BITS];
    let mut power = 1;
    while power <= 5 {
        let mut shift = 0;
        while shift < SYMBOL_BITS as usize {
            let bit_log = match logarithms[1 << shift] {
                Some(log) => log as usize,
                None => 0,
            };
            let first = exponentials[(FIRST_ROOT_EXPONENT * power + bit_log) % GF1024_ORDER] as u32;
            let second =
                exponentials[((FIRST_ROOT_EXPONENT + 1) * power + bit_log) % GF1024_ORDER] as u32;
            let third =
                exponentials[((FIRST_ROOT_EXPONENT + 2) * power + bit_log) % GF1024_ORDER] as u32;
            constants[5 * (power - 1) + shift] = (third << 20) | (second << 10) | first;
            shift += 1;
        }
        power += 1;
    }
    constants
}

static TABLES: FieldTables = field_tables();

/// The message and the positions of the likely errors in `text`, from its left.
#[must_use]
pub fn locate_errors(text: &str) -> (String, Vec<usize>) {
    match checks_before_checksum(text) {
        Err(refusal) => refusal,
        Ok((part, values)) => locate_checksum_errors(text, &part, &values),
    }
}

/// The checks before the checksum: the human-readable part, lowered, and the data symbols; or the
/// message and positions of the first failure.
fn checks_before_checksum(text: &str) -> Result<(String, Vec<u8>), (String, Vec<usize>)> {
    let refusal = |message: &str, positions: Vec<usize>| (message.to_owned(), positions);
    if text.len() > MAX_BECH32_LENGTH {
        return Err(refusal("Bech32 string too long", vec![MAX_BECH32_LENGTH]));
    }
    let bad_characters = bad_character_positions(text);
    if !bad_characters.is_empty() {
        return Err(refusal("Invalid character or mixed case", bad_characters));
    }
    let Some(separator) = text.rfind(SEPARATOR) else {
        return Err(refusal("Missing separator", Vec::new()));
    };
    if separator == 0 || separator.saturating_add(BECH32_CHECKSUM_SYMBOLS) >= text.len() {
        return Err(refusal("Invalid separator position", vec![separator]));
    }
    let part = text
        .get(..separator)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut values = Vec::with_capacity(text.len().saturating_sub(separator));
    for (position, character) in text.bytes().enumerate().skip(separator.saturating_add(1)) {
        let lowered = character.to_ascii_lowercase();
        let Some(value) = BECH32_ALPHABET.iter().position(|symbol| *symbol == lowered) else {
            return Err(refusal("Invalid Base 32 character", vec![position]));
        };
        values.push(u8::try_from(value).unwrap_or(0));
    }
    Ok((part, values))
}

/// Every character outside 33-126, and every letter whose case differs from the first letter's.
fn bad_character_positions(text: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut letter_case: Option<LetterCase> = None;
    for (position, character) in text.bytes().enumerate() {
        let this_case = if character.is_ascii_lowercase() {
            LetterCase::Lower
        } else if character.is_ascii_uppercase() {
            LetterCase::Upper
        } else {
            if !(PRINTABLE_FIRST..=PRINTABLE_LAST).contains(&character) {
                positions.push(position);
            }
            continue;
        };
        match letter_case {
            None => letter_case = Some(this_case),
            Some(first_case) if first_case != this_case => positions.push(position),
            Some(_) => {}
        }
    }
    positions
}

/// The case of the first letter of a string, which every other letter must share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LetterCase {
    Lower,
    Upper,
}

/// The printable characters a Bech32 string may hold, `!` to `~`.
const PRINTABLE_FIRST: u8 = 33;
const PRINTABLE_LAST: u8 = 126;

/// Which checksum a residue is taken against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checksum {
    Bech32,
    Bech32m,
}

/// The located substitutions under each checksum, the fewest kept, and the message of the checksum
/// that located them.
fn locate_checksum_errors(text: &str, part: &str, values: &[u8]) -> (String, Vec<usize>) {
    let mut coefficients = expand_human_readable_part(part);
    coefficients.extend_from_slice(values);
    let polymod = bech32_polymod(&coefficients);
    let mut best: Vec<usize> = Vec::new();
    let mut best_checksum: Option<Checksum> = None;
    for (checksum, constant) in [
        (Checksum::Bech32, BECH32_CONSTANT),
        (Checksum::Bech32m, BECH32M_CONSTANT),
    ] {
        let residue = polymod ^ constant;
        if residue == 0 {
            return (String::new(), Vec::new());
        }
        let located = locate_from_residue(residue, values.len(), text.len());
        let is_better = !located.is_empty() && located.len() < best.len();
        if best.is_empty() || is_better {
            best = located;
            if !best.is_empty() {
                best_checksum = Some(checksum);
            }
        }
    }
    let message = match best_checksum {
        Some(Checksum::Bech32m) => "Invalid Bech32m checksum",
        Some(Checksum::Bech32) => "Invalid Bech32 checksum",
        None => "Invalid checksum",
    };
    (message.to_owned(), best)
}

/// The three syndromes of a residue, each a GF(1024) value.
fn syndromes(residue: u32) -> [u16; 3] {
    let low = residue & 0x1f;
    let mut packed = low ^ (low << SYNDROME_BITS) ^ (low << (2 * SYNDROME_BITS));
    for (bit, constant) in TABLES.syndrome_constants.iter().enumerate() {
        let is_set = (residue >> (SYMBOL_BITS as usize + bit)) & 1 == 1;
        if is_set {
            packed ^= constant;
        }
    }
    let first = u16::try_from(packed & SYNDROME_MASK).unwrap_or(0);
    let second = u16::try_from((packed >> SYNDROME_BITS) & SYNDROME_MASK).unwrap_or(0);
    let third = u16::try_from(packed >> (2 * SYNDROME_BITS)).unwrap_or(0);
    [first, second, third]
}

/// `e^exponent`, the exponent taken modulo the field's order.
fn exponential(exponent: usize) -> u16 {
    TABLES
        .exponentials
        .get(exponent % GF1024_ORDER)
        .copied()
        .unwrap_or(0)
}

/// The exponent of a non-zero element.
fn logarithm(value: u16) -> Option<usize> {
    let log = TABLES
        .logarithms
        .get(usize::from(value))
        .copied()
        .flatten()?;
    Some(usize::from(log))
}

/// `value · e^exponent`, zero staying zero.
fn times_power(value: u16, exponent: usize) -> u16 {
    match logarithm(value) {
        Some(log) => exponential(log.saturating_add(exponent)),
        None => 0,
    }
}

/// Whether `e^log` lies in GF(32).
fn is_in_gf32(log: usize) -> bool {
    log.is_multiple_of(GF32_SUBGROUP_INDEX)
}

/// The positions, from the left of a string of `text_length` characters whose data has
/// `data_length` symbols, of one or two substitutions that explain the residue.
fn locate_from_residue(residue: u32, data_length: usize, text_length: usize) -> Vec<usize> {
    let [first, second, third] = syndromes(residue);
    let logs = (logarithm(first), logarithm(second), logarithm(third));
    if let (Some(log_first), Some(log_second), Some(log_third)) = logs {
        let is_single_error = (2 * log_second + 2 * GF1024_ORDER - log_third - log_first)
            .is_multiple_of(GF1024_ORDER);
        if is_single_error {
            return locate_single_error(log_first, log_second, data_length, text_length);
        }
    }
    locate_two_errors([first, second, third], data_length, text_length)
}

/// One error: its position from the right is `log s1 - log s0`, and its value must lie in GF(32).
fn locate_single_error(
    log_first: usize,
    log_second: usize,
    data_length: usize,
    text_length: usize,
) -> Vec<usize> {
    let position_from_right = (log_second + GF1024_ORDER - log_first) % GF1024_ORDER;
    let log_error_value = log_first + (GF1024_ORDER - FIRST_ROOT_EXPONENT) * position_from_right;
    if position_from_right < data_length && is_in_gf32(log_error_value) {
        return vec![text_length - position_from_right - 1];
    }
    Vec::new()
}

/// Two errors: each first position tried, the second solved from the syndromes, both values checked
/// to lie in GF(32); the first pair found, left to right.
fn locate_two_errors(
    syndrome_values: [u16; 3],
    data_length: usize,
    text_length: usize,
) -> Vec<usize> {
    for first_position in 0..data_length {
        let Some(second_position) = second_error_for(syndrome_values, first_position, data_length)
        else {
            continue;
        };
        let farther_from_right = first_position.max(second_position);
        let nearer_to_right = first_position.min(second_position);
        return vec![
            text_length - farther_from_right - 1,
            text_length - nearer_to_right - 1,
        ];
    }
    Vec::new()
}

/// The second error position that, with an error at `first_position` (from the right), explains the
/// syndromes with both values in GF(32).
fn second_error_for(
    syndrome_values: [u16; 3],
    first_position: usize,
    data_length: usize,
) -> Option<usize> {
    let [first, second, third] = syndrome_values;
    let third_less = third ^ times_power(second, first_position);
    let log_third_less = logarithm(third_less)?;
    let second_less = second ^ times_power(first, first_position);
    let log_second_less = logarithm(second_less)?;
    let second_position = (log_third_less + GF1024_ORDER - log_second_less) % GF1024_ORDER;
    if second_position >= data_length || second_position == first_position {
        return None;
    }
    let second_less_at_second = second ^ times_power(first, second_position);
    let log_second_less_at_second = logarithm(second_less_at_second)?;
    let sum_of_powers = exponential(first_position) ^ exponential(second_position);
    let log_inverse_sum = GF1024_ORDER - logarithm(sum_of_powers)?;
    let unscale = GF1024_ORDER - FIRST_ROOT_EXPONENT;
    let log_second_value = log_second_less + log_inverse_sum + unscale * second_position;
    if !is_in_gf32(log_second_value) {
        return None;
    }
    let log_first_value = log_second_less_at_second + log_inverse_sum + unscale * first_position;
    if !is_in_gf32(log_first_value) {
        return None;
    }
    Some(second_position)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strings, and the `error` and `error_locations` of `validateaddress`.
    const VALID_BECH32: &str = "bcrt1qmn2yg0k00ukwgejq3ckx6nel4dd3ul84hw0dgw";
    const ONE_SUBSTITUTION: &str = "bcrt1qmn2yd0k00ukwgejq3ckx6nel4dd3ul84hw0dgw";
    const TWO_SUBSTITUTIONS: &str = "bcrt1qmn2yd0k00ukwgejq3ckx6nel6dd3ul84hw0dgw";
    const THREE_SUBSTITUTIONS: &str = "bcrt1qmn2yd0k00ukwgejq3ckx6nel6dd3ul84hw5dgw";
    const BECH32M_ONE: &str = "bcrt1pys00pq0lfyv4djja286skvve6atyphqzmsw62entn0md69vhlzgse6th28";
    const BECH32M_TWO: &str = "bcrt1pys50pq0lfyv4djda286skvve6atyphqzmsw62entn0mdl9vhlzgse6th28";
    const BECH32M_ADJACENT: &str =
        "bcrt1pys00x90lfyv4djda286skvve6atyphqzmsw62entn0md69vhlzgse6th28";

    fn located(text: &str) -> (String, Vec<usize>) {
        locate_errors(text)
    }

    #[test]
    fn passing_one_substitution_is_located_under_its_checksum() {
        assert_eq!(
            located(ONE_SUBSTITUTION),
            ("Invalid Bech32 checksum".to_owned(), vec![10])
        );
        assert_eq!(
            located(BECH32M_ONE),
            ("Invalid Bech32m checksum".to_owned(), vec![20])
        );
        let last_changed = "bcrt1qmn2yg0k00ukwgejq3ckx6nel4dd3ul84hw0dgn";
        assert_eq!(
            located(last_changed),
            ("Invalid Bech32 checksum".to_owned(), vec![43])
        );
    }

    #[test]
    fn breaking_what_cannot_be_located_gets_the_message() {
        assert_eq!(
            located(THREE_SUBSTITUTIONS),
            ("Invalid checksum".to_owned(), Vec::new())
        );
        let too_long = format!("{VALID_BECH32}{}", "q".repeat(60));
        assert_eq!(
            located(&too_long),
            ("Bech32 string too long".to_owned(), vec![90])
        );
        let mixed = "BCRT1QMN2YG0K00UKWGEjq3ckx6nel4dd3ul84hw0dgw";
        let mixed_positions = vec![
            20, 21, 23, 24, 25, 27, 28, 29, 31, 32, 34, 35, 38, 39, 41, 42, 43,
        ];
        assert_eq!(
            located(mixed),
            (
                "Invalid character or mixed case".to_owned(),
                mixed_positions
            )
        );
        let no_separator = "bcrtqmn2yg0k00ukwgejq3ckx6nel4dd3ul84hw0dgw";
        assert_eq!(
            located(no_separator),
            ("Missing separator".to_owned(), Vec::new())
        );
        assert_eq!(
            located("bcrt1qqq"),
            ("Invalid separator position".to_owned(), vec![4])
        );
        let bad_symbol = "bcrt1qmn2yg0k00bkwgejq3ckx6nel4dd3ul84hw0dgw";
        assert_eq!(
            located(bad_symbol),
            ("Invalid Base 32 character".to_owned(), vec![15])
        );
    }

    #[test]
    fn neutral_a_valid_string_has_no_error() {
        assert_eq!(located(VALID_BECH32), (String::new(), Vec::new()));
    }

    #[test]
    fn inverse_two_substitutions_are_both_located_left_to_right() {
        assert_eq!(
            located(TWO_SUBSTITUTIONS),
            ("Invalid Bech32 checksum".to_owned(), vec![10, 30])
        );
        assert_eq!(
            located(BECH32M_TWO),
            ("Invalid Bech32m checksum".to_owned(), vec![8, 50])
        );
        assert_eq!(
            located(BECH32M_ADJACENT),
            ("Invalid Bech32m checksum".to_owned(), vec![10, 11])
        );
    }

    /// The tables are a field: `e` has order 1023, every non-zero element has one logarithm, and
    /// GF(32) is the subgroup of the powers of `e^33`.
    #[test]
    fn derived_the_tables_form_gf1024_with_gf32_inside() {
        assert_eq!(exponential(0), 1);
        assert_eq!(exponential(GF1024_ORDER), 1);
        for exponent in 0..GF1024_ORDER {
            assert_eq!(logarithm(exponential(exponent)), Some(exponent));
        }
        assert_eq!(logarithm(0), None);
        for value in 1..32_u16 {
            assert!(is_in_gf32(logarithm(value).unwrap()), "{value}");
        }
    }
}
