//! The address of a destination of I2P: 52 letters and `.b32.i2p`, which write the SHA-256 of the destination.

use std::fmt;
use std::str::FromStr;

use crate::base32::{self, Base32Error};

/// What ends every address.
pub const I2P_SUFFIX: &str = ".b32.i2p";
/// The bytes of the hash.
pub const HASH_BYTES: usize = 32;
/// The bridges of version 3.1 know no port: every address is at this one.
pub const I2P_PORT: u16 = 0;

/// A destination of I2P, by its hash.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I2pAddress {
    hash: [u8; HASH_BYTES],
}

/// Why a text is no address of I2P.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2pAddressError {
    /// It does not end in `.b32.i2p`.
    MissingSuffix,
    WrongLength {
        letter_count: usize,
    },
    NotBase32,
}

impl fmt::Display for I2pAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            I2pAddressError::MissingSuffix => {
                write!(formatter, "an I2P address ends in {I2P_SUFFIX}")
            }
            I2pAddressError::WrongLength { letter_count } => write!(
                formatter,
                "an I2P address has {} letters before {I2P_SUFFIX}, not {letter_count}",
                base32::letter_count_of(HASH_BYTES)
            ),
            I2pAddressError::NotBase32 => {
                formatter.write_str("an I2P address is written with a to z and 2 to 7")
            }
        }
    }
}

impl std::error::Error for I2pAddressError {}

impl From<Base32Error> for I2pAddressError {
    fn from(error: Base32Error) -> I2pAddressError {
        match error {
            Base32Error::WrongLength { letter_count } => {
                I2pAddressError::WrongLength { letter_count }
            }
            Base32Error::NotALetter | Base32Error::BitsLeftOver => I2pAddressError::NotBase32,
        }
    }
}

impl I2pAddress {
    /// The destination whose hash is `hash`.
    #[must_use]
    pub const fn from_hash(hash: [u8; HASH_BYTES]) -> I2pAddress {
        I2pAddress { hash }
    }

    /// What the `addrv2` message carries.
    #[must_use]
    pub const fn hash(&self) -> &[u8; HASH_BYTES] {
        &self.hash
    }
}

impl fmt::Display for I2pAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{I2P_SUFFIX}", base32::encode(&self.hash))
    }
}

impl fmt::Debug for I2pAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "I2pAddress({self})")
    }
}

impl FromStr for I2pAddress {
    type Err = I2pAddressError;

    fn from_str(text: &str) -> Result<I2pAddress, I2pAddressError> {
        let lower_case = text.to_ascii_lowercase();
        let letters = lower_case
            .strip_suffix(I2P_SUFFIX)
            .ok_or(I2pAddressError::MissingSuffix)?;
        Ok(I2pAddress {
            hash: base32::decode(letters)?,
        })
    }
}
