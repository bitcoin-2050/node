//! Base32 (RFC4648) as Tor and I2P write their addresses: in lower case, without padding.

const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// The bits one letter writes.
const BITS_PER_LETTER: usize = 5;
const BITS_PER_BYTE: usize = 8;

/// Why letters do not write the bytes expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Base32Error {
    WrongLength {
        letter_count: usize,
    },
    /// Another letter than those of base32.
    NotALetter,
    /// The last letter says more than the bytes: another text would write the same ones.
    BitsLeftOver,
}

/// How many letters write `byte_count` bytes.
pub(crate) const fn letter_count_of(byte_count: usize) -> usize {
    (byte_count * BITS_PER_BYTE).div_ceil(BITS_PER_LETTER)
}

/// `bytes` in base32, the last letter filled with zeros.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(letter_count_of(bytes.len()));
    let mut waiting_bits: u16 = 0;
    let mut waiting_count = 0;
    for byte in bytes {
        waiting_bits = (waiting_bits << BITS_PER_BYTE) | u16::from(*byte);
        waiting_count += BITS_PER_BYTE;
        while waiting_count >= BITS_PER_LETTER {
            waiting_count -= BITS_PER_LETTER;
            text.push(letter_of(waiting_bits >> waiting_count));
        }
    }
    if waiting_count > 0 {
        text.push(letter_of(waiting_bits << (BITS_PER_LETTER - waiting_count)));
    }
    text
}

/// The `COUNT` bytes that `letters` write, in lower case.
pub(crate) fn decode<const COUNT: usize>(letters: &str) -> Result<[u8; COUNT], Base32Error> {
    let letter_count = letters.chars().count();
    if letter_count != letter_count_of(COUNT) {
        return Err(Base32Error::WrongLength { letter_count });
    }
    let mut bytes = [0_u8; COUNT];
    let mut free_bytes = bytes.iter_mut();
    let mut waiting_bits: u16 = 0;
    let mut waiting_count = 0;
    for letter in letters.bytes() {
        waiting_bits = (waiting_bits << BITS_PER_LETTER) | value_of(letter)?;
        waiting_count += BITS_PER_LETTER;
        if waiting_count < BITS_PER_BYTE {
            continue;
        }
        waiting_count -= BITS_PER_BYTE;
        let [_, byte] = (waiting_bits >> waiting_count).to_be_bytes();
        if let Some(free_byte) = free_bytes.next() {
            *free_byte = byte;
        }
    }
    let bits_left = waiting_bits & ((1 << waiting_count) - 1);
    if bits_left != 0 {
        return Err(Base32Error::BitsLeftOver);
    }
    Ok(bytes)
}

/// The letter of the last five bits of `value`.
fn letter_of(value: u16) -> char {
    let position = usize::from(value) % LETTERS.len();
    LETTERS
        .get(position)
        .map_or('a', |letter| char::from(*letter))
}

fn value_of(letter: u8) -> Result<u16, Base32Error> {
    let position = LETTERS.iter().position(|known| *known == letter);
    position
        .and_then(|position| u16::try_from(position).ok())
        .ok_or(Base32Error::NotALetter)
}

#[cfg(test)]
mod tests {
    use super::{Base32Error, decode, encode, letter_count_of};

    /// The texts of RFC4648, without their padding.
    const KNOWN: [(&str, &str); 4] = [
        ("f", "my"),
        ("foo", "mzxw6"),
        ("fooba", "mzxw6ytb"),
        ("foobar", "mzxw6ytboi"),
    ];

    #[test]
    fn passing_the_known_texts_are_written() {
        for (text, letters) in KNOWN {
            assert_eq!(encode(text.as_bytes()), letters);
            assert_eq!(letter_count_of(text.len()), letters.len());
        }
    }

    #[test]
    fn inverse_what_is_written_is_read_back() {
        assert_eq!(decode::<3>("mzxw6"), Ok(*b"foo"));
        assert_eq!(decode::<6>("mzxw6ytboi"), Ok(*b"foobar"));
    }

    #[test]
    fn breaking_letters_that_write_something_else_say_why() {
        let wrong_length = Base32Error::WrongLength { letter_count: 4 };
        assert_eq!(decode::<3>("mzxw"), Err(wrong_length));
        assert_eq!(decode::<3>("mzxw1"), Err(Base32Error::NotALetter));
        assert_eq!(decode::<3>("mzxw7"), Err(Base32Error::BitsLeftOver));
    }

    #[test]
    fn neutral_nothing_is_written_with_nothing() {
        assert_eq!(encode(&[]), "");
        assert_eq!(decode::<0>(""), Ok([]));
    }

    /// The addresses of both networks: 35 bytes fill their letters, 32 leave four bits.
    #[test]
    fn derived_the_addresses_have_the_letters_of_their_networks() {
        assert_eq!(letter_count_of(35), 56);
        assert_eq!(letter_count_of(32), 52);
    }
}
