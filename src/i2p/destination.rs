//! A destination of I2P: the keys behind an address. The router makes one, and the node keeps the private part to be found at the same address.

use std::io::{self, Read};
use std::path::Path;

use bitcoin2050_utxo_store::held_files;
use zeroize::Zeroizing;

use super::address::I2pAddress;
use super::bridge::I2pError;
use crate::rpc::auth::decode_base64;
use crate::rpc::json::base64_string;
use crate::system_files::{naming, replace_file_of_its_owner};
use crate::wallet::hashes::sha256;

/// Where the file of a node that others can call is, in its data directory: under the usual name, so that a node takes over the address of another.
pub const I2P_KEY_FILE_NAME: &str = "i2p_private_key";
/// What comes before the certificate: the keys, its kind and its length.
const BYTES_BEFORE_THE_CERTIFICATE: usize = 387;
/// Where the length of the certificate is written, on two bytes.
const CERTIFICATE_LENGTH_AT: usize = 385;
/// The longest key file read. The kind that the node asks for takes 679 bytes.
const MAX_KEY_BYTES: usize = 8_192;

/// The private keys of a destination, never shown.
pub(super) struct PrivateDestination(Zeroizing<Vec<u8>>);

impl PrivateDestination {
    /// The one that a router wrote in its own base64.
    pub(super) fn of_router_text(text: &str) -> Result<PrivateDestination, I2pError> {
        let bytes = decode_router_base64(text).ok_or(I2pError::NotADestination)?;
        PrivateDestination::of_bytes(Zeroizing::new(bytes))
    }

    fn of_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<PrivateDestination, I2pError> {
        let destination = PrivateDestination(bytes);
        destination.public_part()?;
        Ok(destination)
    }

    /// The one kept in the file at `path`; `None` when there is no such file.
    pub(super) fn read(path: &Path) -> Result<Option<PrivateDestination>, I2pError> {
        let file_error = |error: io::Error| I2pError::KeyFile(naming(path)(error).to_string());
        let file = match held_files::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(file_error(error)),
        };
        let one_byte_more = u64::try_from(MAX_KEY_BYTES + 1).unwrap_or(u64::MAX);
        // All the room that it takes: a list that grows leaves a copy of the key where it was.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_BYTES + 1));
        file.take(one_byte_more)
            .read_to_end(&mut bytes)
            .map_err(file_error)?;
        if bytes.len() > MAX_KEY_BYTES {
            return Err(I2pError::NotADestination);
        }
        PrivateDestination::of_bytes(bytes).map(Some)
    }

    /// Keeps it in the file at `path`, for its owner alone.
    pub(super) fn keep(&self, path: &Path) -> Result<(), I2pError> {
        replace_file_of_its_owner(path, &self.0)
            .map_err(|error| I2pError::KeyFile(naming(path)(error).to_string()))
    }

    /// As a router reads it.
    pub(super) fn router_text(&self) -> Zeroizing<String> {
        let usual = Zeroizing::new(base64_string(&self.0));
        with_letters(&usual, |letter| match letter {
            '+' => '-',
            '/' => '~',
            other => other,
        })
    }

    /// The address that others know it by.
    pub(super) fn address(&self) -> Result<I2pAddress, I2pError> {
        self.public_part().map(address_of)
    }

    /// The part that is told to everybody: up to the end of the certificate.
    fn public_part(&self) -> Result<&[u8], I2pError> {
        let bytes: &[u8] = &self.0;
        let length_bytes = bytes
            .get(CERTIFICATE_LENGTH_AT..BYTES_BEFORE_THE_CERTIFICATE)
            .and_then(|written| <[u8; 2]>::try_from(written).ok())
            .ok_or(I2pError::NotADestination)?;
        let certificate_bytes = usize::from(u16::from_be_bytes(length_bytes));
        let end = BYTES_BEFORE_THE_CERTIFICATE.saturating_add(certificate_bytes);
        bytes.get(..end).ok_or(I2pError::NotADestination)
    }
}

/// The address of the peer whose public destination a router wrote as `text`.
pub(super) fn address_of_router_text(text: &str) -> Result<I2pAddress, I2pError> {
    let destination = decode_router_base64(text).ok_or(I2pError::NotADestination)?;
    if destination.len() < BYTES_BEFORE_THE_CERTIFICATE {
        return Err(I2pError::NotADestination);
    }
    Ok(address_of(&destination))
}

fn address_of(public_destination: &[u8]) -> I2pAddress {
    I2pAddress::from_hash(sha256(public_destination))
}

/// The routers write `-` and `~` where the usual base64 has `+` and `/`.
fn decode_router_base64(text: &str) -> Option<Vec<u8>> {
    if text.contains(['+', '/']) {
        return None;
    }
    let usual = with_letters(text, |letter| match letter {
        '-' => '+',
        '~' => '/',
        other => other,
    });
    decode_base64(&usual)
}

/// `text`, each letter as `letter_for` has it: in one piece, since a text that grows leaves copies of the keys where it was.
fn with_letters(text: &str, letter_for: impl Fn(char) -> char) -> Zeroizing<String> {
    let mut written = Zeroizing::new(String::with_capacity(text.len()));
    written.extend(text.chars().map(letter_for));
    written
}
