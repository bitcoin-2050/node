//! Addresses: Base58 for P2PKH and P2SH, Bech32 (BIP173) for witness version 0 and Bech32m (BIP350)
//! for the later versions.

use crate::rpc::bech32_errors::locate_errors;
pub use bitcoin2050_primitives::address::Destination;
use bitcoin2050_primitives::address::{self as codec, AddressPrefixes};
pub(crate) use bitcoin2050_primitives::address::{
    BECH32_ALPHABET, BECH32_CHECKSUM_SYMBOLS, BECH32_CONSTANT, BECH32M_CONSTANT, MAX_BECH32_LENGTH,
    bech32_polymod, decode_base58_check, decode_base58_check_in, encode_base58_check_bytes,
    encode_base58_check_in, expand_human_readable_part,
};

use super::json::hex_string;
use crate::chain::ChainName;

/// The prefix of a chain's segwit addresses (`bech32_hrp`).
#[must_use]
pub fn bech32_human_readable_part(chain: ChainName) -> &'static str {
    prefixes_of(chain).human_readable_part
}

/// The prefixes of a chain's addresses.
fn prefixes_of(chain: ChainName) -> AddressPrefixes {
    match chain {
        ChainName::Mainnet => AddressPrefixes::MAINNET,
        ChainName::Testnet3 | ChainName::Testnet4 | ChainName::Signet | ChainName::OwnSignet(_) => {
            AddressPrefixes::TEST_CHAINS
        }
        ChainName::Regtest | ChainName::TunedRegtest(_) => AddressPrefixes::REGTEST,
        ChainName::Own(own_chain) => own_chain.address_prefixes(),
    }
}

/// The address of `destination` on `chain`; empty for a witness program the node would not encode.
#[must_use]
pub fn encode_destination(destination: &Destination, chain: ChainName) -> String {
    codec::encode_destination(destination, &prefixes_of(chain))
}

/// Why an address did not decode: the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressError {
    /// The text.
    pub message: String,
    /// The positions of the likely errors, for a Bech32 string the node locates them in; empty
    /// otherwise.
    pub error_locations: Vec<usize>,
}

fn address_error(message: &str) -> AddressError {
    AddressError {
        message: message.to_owned(),
        error_locations: Vec::new(),
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the addresses this thread read from their texts.
    pub(crate) static ADDRESSES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The destination of `text` on `chain`.
///
/// # Errors
///
/// [`AddressError`].
pub fn decode_destination(text: &str, chain: ChainName) -> Result<Destination, AddressError> {
    #[cfg(test)]
    ADDRESSES_READ.set(ADDRESSES_READ.get() + 1);
    codec::decode_destination(text, &prefixes_of(chain)).map_err(|error| message(text, &error))
}

/// "byte" or "bytes".
fn byte_word(count: usize) -> &'static str {
    if count == 1 { "byte" } else { "bytes" }
}

/// The message for each refusal of the codec; a Bech32 string that does not decode gets the
/// positions of its errors too.
fn message(text: &str, error: &codec::AddressError) -> AddressError {
    match error {
        codec::AddressError::Bech32(_) => {
            let (message, error_locations) = locate_errors(text);
            AddressError {
                message,
                error_locations,
            }
        }
        codec::AddressError::EmptyBech32Data => address_error("Empty Bech32 data section"),
        codec::AddressError::WrongPrefix { expected, found } => address_error(&format!(
            "Invalid or unsupported prefix for Segwit (Bech32) address (expected {expected}, got {found})."
        )),
        codec::AddressError::Version0NeedsBech32 => {
            address_error("Version 0 witness address must use Bech32 checksum")
        }
        codec::AddressError::Version1NeedsBech32m => {
            address_error("Version 1+ witness address must use Bech32m checksum")
        }
        codec::AddressError::InvalidPadding => {
            address_error("Invalid padding in Bech32 data section")
        }
        codec::AddressError::Version0ProgramSize { program_bytes } => address_error(&format!(
            "Invalid Bech32 v0 address program size ({program_bytes} {}), per BIP141",
            byte_word(*program_bytes)
        )),
        codec::AddressError::InvalidWitnessVersion => {
            address_error("Invalid Bech32 address witness version")
        }
        codec::AddressError::ProgramSize { program_bytes } => address_error(&format!(
            "Invalid Bech32 address program size ({program_bytes} {})",
            byte_word(*program_bytes)
        )),
        codec::AddressError::NotBase58 => {
            address_error("Invalid or unsupported Segwit (Bech32) or Base58 encoding.")
        }
        codec::AddressError::Base58ChecksumOrLength => {
            address_error("Invalid checksum or length of Base58 address (P2PKH or P2SH)")
        }
        codec::AddressError::Base58HashLength => {
            address_error("Invalid length for Base58 address (P2PKH or P2SH)")
        }
        codec::AddressError::UnsupportedBase58Version => {
            address_error("Invalid or unsupported Base58-encoded address.")
        }
    }
}

/// What `validateaddress` adds for a valid address, as `(isscript, iswitness, witness version and
/// program)`.
#[must_use]
pub fn describe(destination: &Destination) -> (Option<bool>, bool, Option<(u8, String)>) {
    let witness = destination
        .witness()
        .map(|(version, program)| (version, hex_string(&program)));
    match destination {
        Destination::PublicKeyHash(_) => (Some(false), false, None),
        Destination::ScriptHash(_) => (Some(true), false, None),
        Destination::WitnessV0KeyHash(_) => (Some(false), true, witness),
        Destination::WitnessV0ScriptHash(_) | Destination::WitnessV1Taproot(_) => {
            (Some(true), true, witness)
        }
        Destination::Anchor => (Some(true), true, None),
        Destination::WitnessUnknown { .. } => (None, true, witness),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_bip173_example_encodes_and_decodes() {
        // BIP173's P2WPKH example program, on regtest's prefix.
        let hash: [u8; 20] =
            crate::rpc::json::decode_hex("751e76e8199196d454941c45d1b3a323f1433bd6")
                .unwrap()
                .try_into()
                .unwrap();
        let destination = Destination::WitnessV0KeyHash(hash);
        let address = encode_destination(&destination, ChainName::Regtest);
        assert_eq!(address, "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
        assert_eq!(
            decode_destination(&address, ChainName::Regtest),
            Ok(destination)
        );
    }

    #[test]
    fn passing_a_testnet_p2pkh_address_round_trips() {
        let destination = Destination::PublicKeyHash([0x11; 20]);
        let address = encode_destination(&destination, ChainName::Testnet4);
        assert!(address.starts_with('m') || address.starts_with('n'));
        assert_eq!(
            decode_destination(&address, ChainName::Testnet4),
            Ok(destination)
        );
    }

    #[test]
    fn breaking_malformed_addresses_get_the_messages() {
        let wrong_prefix = decode_destination(
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            ChainName::Regtest,
        );
        assert_eq!(
            wrong_prefix.unwrap_err().message,
            "Invalid or unsupported Segwit (Bech32) or Base58 encoding."
        );
        let bad_checksum = decode_destination(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt08q",
            ChainName::Regtest,
        );
        assert_eq!(bad_checksum.unwrap_err().message, "Invalid Bech32 checksum");
        let not_base58 = decode_destination("0OIl", ChainName::Regtest);
        assert_eq!(
            not_base58.unwrap_err().message,
            "Invalid or unsupported Segwit (Bech32) or Base58 encoding."
        );
    }

    #[test]
    fn neutral_the_case_of_a_bech32_address_does_not_change_it() {
        let lower = decode_destination(
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            ChainName::Regtest,
        );
        let upper = decode_destination(
            "BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080",
            ChainName::Regtest,
        );
        assert_eq!(lower, upper);
    }

    #[test]
    fn inverse_every_destination_round_trips_through_its_address() {
        let destinations = [
            Destination::ScriptHash([0x22; 20]),
            Destination::WitnessV0ScriptHash([0x33; 32]),
            Destination::WitnessV1Taproot([0x44; 32]),
            Destination::Anchor,
            Destination::of_witness(2, vec![0x55; 10]).unwrap(),
        ];
        for destination in destinations {
            let address = encode_destination(&destination, ChainName::Regtest);
            assert_eq!(
                decode_destination(&address, ChainName::Regtest),
                Ok(destination)
            );
        }
    }

    #[test]
    fn derived_scripts_follow_the_destination_shapes() {
        assert_eq!(
            Destination::Anchor.script_pubkey(),
            vec![0x51, 0x02, 0x4e, 0x73]
        );
        let p2pkh = Destination::PublicKeyHash([0; 20]).script_pubkey();
        assert_eq!(p2pkh.len(), 25);
        assert_eq!(describe(&Destination::Anchor), (Some(true), true, None));
    }
}
