//! The address of an onion service of Tor, version 3: 56 letters and `.onion`, which write the
//! service's public key, a checksum and the version.

use std::fmt;
use std::str::FromStr;

use crate::base32::{self, Base32Error};
use crate::sha3::sha3_256;

/// What ends every onion address.
pub const ONION_SUFFIX: &str = ".onion";
/// The bytes of the service's public key.
pub const PUBLIC_KEY_BYTES: usize = 32;
/// The bytes of the checksum: the first of a digest.
const CHECKSUM_BYTES: usize = 2;
/// The version written last, and the only one Tor still serves.
const VERSION: u8 = 3;
/// The key, the checksum and the version.
const WRITTEN_BYTES: usize = PUBLIC_KEY_BYTES + CHECKSUM_BYTES + 1;
/// What the checksum covers before the key.
const CHECKSUM_PREFIX: &[u8] = b".onion checksum";

/// The letters of an address: its bytes fill them to the last bit.
const LETTER_COUNT: usize = base32::letter_count_of(WRITTEN_BYTES);

/// An onion service, by its public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OnionAddress {
    public_key: [u8; PUBLIC_KEY_BYTES],
}

/// Why a text is no onion address of version 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnionAddressError {
    /// It does not end in `.onion`.
    MissingSuffix,
    /// Another count of letters than 56: 16 for the addresses of version 2, gone.
    WrongLength {
        /// The letters given.
        letter_count: usize,
    },
    /// A letter outside base32.
    NotBase32,
    /// Another version than 3.
    UnknownVersion {
        /// The version written.
        version: u8,
    },
    /// The checksum is not the key's: a letter was mistyped.
    ChecksumMismatch,
}

impl fmt::Display for OnionAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OnionAddressError::MissingSuffix => {
                write!(formatter, "an onion address ends in {ONION_SUFFIX}")
            }
            OnionAddressError::WrongLength { letter_count } => write!(
                formatter,
                "an onion address has {LETTER_COUNT} letters before {ONION_SUFFIX}, not {letter_count}"
            ),
            OnionAddressError::NotBase32 => {
                formatter.write_str("an onion address is written with a to z and 2 to 7")
            }
            OnionAddressError::UnknownVersion { version } => write!(
                formatter,
                "an onion address of version {version} is not known: Tor serves version {VERSION}"
            ),
            OnionAddressError::ChecksumMismatch => {
                formatter.write_str("the onion address is mistyped: its checksum does not match")
            }
        }
    }
}

impl std::error::Error for OnionAddressError {}

impl From<Base32Error> for OnionAddressError {
    fn from(error: Base32Error) -> OnionAddressError {
        match error {
            Base32Error::WrongLength { letter_count } => {
                OnionAddressError::WrongLength { letter_count }
            }
            // No bit is left over: the bytes fill the letters.
            Base32Error::NotALetter | Base32Error::BitsLeftOver => OnionAddressError::NotBase32,
        }
    }
}

impl OnionAddress {
    /// The service of `public_key`.
    #[must_use]
    pub const fn from_public_key(public_key: [u8; PUBLIC_KEY_BYTES]) -> OnionAddress {
        OnionAddress { public_key }
    }

    /// The service's public key: what the `addrv2` message carries.
    #[must_use]
    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    fn checksum(&self) -> [u8; CHECKSUM_BYTES] {
        let covered = [CHECKSUM_PREFIX, &self.public_key, &[VERSION]].concat();
        let [first, second, ..] = sha3_256(&covered);
        [first, second]
    }
}

impl fmt::Display for OnionAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let written = [&self.public_key[..], &self.checksum(), &[VERSION]].concat();
        write!(formatter, "{}{ONION_SUFFIX}", base32::encode(&written))
    }
}

impl fmt::Debug for OnionAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "OnionAddress({self})")
    }
}

impl FromStr for OnionAddress {
    type Err = OnionAddressError;

    fn from_str(text: &str) -> Result<OnionAddress, OnionAddressError> {
        let lower_case = text.to_ascii_lowercase();
        let letters = lower_case
            .strip_suffix(ONION_SUFFIX)
            .ok_or(OnionAddressError::MissingSuffix)?;
        let written: [u8; WRITTEN_BYTES] = base32::decode(letters)?;
        let [public_key @ .., first, second, version] = written;
        if version != VERSION {
            return Err(OnionAddressError::UnknownVersion { version });
        }
        let address = OnionAddress { public_key };
        if address.checksum() != [first, second] {
            return Err(OnionAddressError::ChecksumMismatch);
        }
        Ok(address)
    }
}

#[cfg(test)]
mod tests {
    use super::{OnionAddress, OnionAddressError};

    /// An address of Tor's own specification, and the key it writes.
    const KNOWN: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    const KNOWN_KEY_START: [u8; 4] = [0x79, 0xbc, 0xc6, 0x25];

    fn counting_key() -> [u8; 32] {
        let mut key = [0; 32];
        for (byte, value) in key.iter_mut().zip(0..) {
            *byte = value;
        }
        key
    }

    #[test]
    fn passing_an_address_of_tors_specification_is_read() {
        let address: OnionAddress = KNOWN.parse().unwrap();

        assert_eq!(address.public_key()[..4], KNOWN_KEY_START);
        assert_eq!(address.to_string(), KNOWN);
    }

    #[test]
    fn breaking_each_text_that_is_no_address_has_its_reason() {
        let mistyped = KNOWN.replacen('p', "q", 1);
        let cases = [
            ("example.com", OnionAddressError::MissingSuffix),
            (
                "expyuzz4wqqyqhjn.onion",
                OnionAddressError::WrongLength { letter_count: 16 },
            ),
            (&KNOWN.replacen('p', "1", 1), OnionAddressError::NotBase32),
            (&mistyped, OnionAddressError::ChecksumMismatch),
            (
                &KNOWN.replace("d.onion", "e.onion"),
                OnionAddressError::UnknownVersion { version: 4 },
            ),
            (".onion", OnionAddressError::WrongLength { letter_count: 0 }),
        ];

        for (text, expected) in cases {
            assert_eq!(text.parse::<OnionAddress>(), Err(expected), "{text}");
        }
    }

    #[test]
    fn neutral_capitals_change_nothing() {
        let capitals: OnionAddress = KNOWN.to_uppercase().parse().unwrap();

        assert_eq!(capitals.to_string(), KNOWN);
    }

    /// Written then read, a key is itself; the texts are another implementation's.
    #[test]
    fn inverse_a_key_written_is_read_back() {
        let cases = [
            (
                counting_key(),
                "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead",
            ),
            (
                [0x01; 32],
                "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead",
            ),
            (
                [0xff; 32],
                "777777777777777777777777777777777777777777777777777vpaqd",
            ),
        ];
        for (key, letters) in cases {
            let address = OnionAddress::from_public_key(key);
            assert_eq!(address.to_string(), format!("{letters}.onion"));
            assert_eq!(address.to_string().parse(), Ok(address));
        }
    }

    /// Whichever letter is mistyped, the address is refused.
    #[test]
    fn derived_every_letter_is_covered_by_the_checksum() {
        for position in 0..56 {
            let mut letters = KNOWN.to_owned().into_bytes();
            letters[position] = if letters[position] == b'a' {
                b'b'
            } else {
                b'a'
            };
            let mistyped = String::from_utf8(letters).unwrap();

            assert!(mistyped.parse::<OnionAddress>().is_err(), "{mistyped}");
        }
    }
}
