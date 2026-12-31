//! What the log says of a message received, in the words that those who watch a node look for.

use bitcoin2050_p2p::message::addresses::AddressMessageError;
use bitcoin2050_p2p::message::{InventoryEntry, InventoryKind};
use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};

use crate::served_chain::{COMPACT_BLOCK, FILTERED_BLOCK};
use crate::tx_relay::MSG_WTX;

/// The bit of a kind that asks for the witnesses too (BIP144).
const WITNESS_BIT: u32 = 1 << 30;

/// What `entry` names, as `block <hash>` or `witness-tx <hash>`.
pub(crate) fn name_of_entry(entry: &InventoryEntry) -> String {
    let bits = entry.kind.bits();
    let prefix = if bits & WITNESS_BIT == 0 {
        ""
    } else {
        "witness-"
    };
    let name = match InventoryKind::from_bits(bits & !WITNESS_BIT) {
        InventoryKind::TRANSACTION => "tx",
        InventoryKind::BLOCK => "block",
        MSG_WTX => "wtx",
        FILTERED_BLOCK => "merkleblock",
        COMPACT_BLOCK => "cmpctblock",
        _unknown => return format!("{bits:#010x} {}", entry.hash.to_display_hex()),
    };
    format!("{prefix}{name} {}", entry.hash.to_display_hex())
}

/// The line of a `command` of `payload_bytes` bytes that did not read because of `reason`.
pub(crate) fn line_of_unread_message(
    command: &str,
    payload_bytes: usize,
    reason: &str,
    peer: &str,
) -> String {
    format!("ProcessMessages({command}, {payload_bytes} bytes): {reason}, {peer}")
}

/// What stopped the reading, as `Exception '<the usual words>' caught`, with where it did.
pub(crate) fn reason_not_to_read(error: &DecodeError) -> String {
    let usual_words = match error.kind {
        DecodeErrorKind::UnexpectedEnd { .. } => "DataStream::read(): end of data",
        DecodeErrorKind::NonCanonicalCompactSize { .. } => "non-canonical ReadCompactSize()",
        DecodeErrorKind::SizeOrCountAboveLimit { .. } => "ReadCompactSize(): size too large",
        DecodeErrorKind::SuperfluousWitnessRecord => "Superfluous witness record",
        DecodeErrorKind::UnknownTransactionOptionalData { .. } => {
            "Unknown transaction optional data"
        }
        DecodeErrorKind::TrailingBytes { .. } | DecodeErrorKind::RangeNotRead { .. } => {
            return error.to_string();
        }
    };
    format!("Exception '{usual_words}' caught: {error}")
}

/// [`reason_not_to_read`] for a message of addresses.
pub(crate) fn reason_not_to_read_addresses(error: &AddressMessageError) -> String {
    match error {
        AddressMessageError::Decode(error) => reason_not_to_read(error),
        AddressMessageError::AddressTooLong {
            length_bytes,
            limit_bytes,
        } => format!("Exception 'Address too long: {length_bytes} > {limit_bytes}' caught"),
        AddressMessageError::TooManyAddresses { .. }
        | AddressMessageError::WrongAddressLength { .. }
        | AddressMessageError::NotEncodableInAddr => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::command::CommandName;
    use bitcoin2050_p2p::message::addresses::{AddressEncoding, AddressMessage};
    use bitcoin2050_p2p::message::{MessageError, MessageFrame, NetworkMessage};
    use bitcoin2050_primitives::{Hash256, Transaction};

    use super::*;

    /// Why the node does not read `payload` as a `command`.
    fn reason_for(command: &str, payload: &[u8]) -> String {
        let frame = MessageFrame {
            command: CommandName::from_text(command).unwrap(),
            payload: payload.to_vec(),
        };
        let Err(MessageError::Decode(error)) = NetworkMessage::decode(&frame) else {
            panic!("{command} reads");
        };
        reason_not_to_read(&error)
    }

    #[test]
    fn passing_what_is_asked_for_is_named() {
        let hash = Hash256::ZERO;
        let first_word_of = |bits: u32| {
            let kind = InventoryKind::from_bits(bits);
            let full_name = name_of_entry(&InventoryEntry { kind, hash });
            full_name.split(' ').next().unwrap().to_owned()
        };
        let names = [
            (1, "tx"),
            (2 | WITNESS_BIT, "witness-block"),
            (3, "merkleblock"),
            (4, "cmpctblock"),
            (5, "wtx"),
            (77, "0x0000004d"),
        ];
        for (bits, expected) in names {
            assert_eq!(first_word_of(bits), expected);
        }
    }

    #[test]
    fn passing_a_message_cut_short_is_told_in_the_usual_words() {
        let reason = reason_for("ping", &[1, 2, 3]);
        let line = line_of_unread_message("ping", 3, &reason, "peer=4");

        assert!(
            line.starts_with(
                "ProcessMessages(ping, 3 bytes): Exception 'DataStream::read(): end of data' caught: "
            ),
            "{line}"
        );
        assert!(line.ends_with(", peer=4"), "{line}");
    }

    #[test]
    fn breaking_each_fault_of_a_transaction_has_its_own_words() {
        // The version, then the mark of a witness and its flags, one input, no output, its witness, the lock time.
        let with_witness = |flags: u8, witness: &[u8]| {
            let mut bytes = vec![2, 0, 0, 0, 0, flags, 1];
            bytes.extend([0; 41]);
            bytes.push(0);
            bytes.extend(witness);
            bytes.extend([0; 4]);
            bytes
        };
        let faults = [
            (with_witness(1, &[0]), "Superfluous witness record"),
            (
                with_witness(3, &[1, 1, 7]),
                "Unknown transaction optional data",
            ),
            (
                vec![2, 0, 0, 0, 0xfd, 1, 0],
                "non-canonical ReadCompactSize()",
            ),
        ];
        for (payload, words) in faults {
            let reason = reason_not_to_read(&Transaction::decode_exact(&payload).unwrap_err());
            assert!(
                reason.starts_with(&format!("Exception '{words}' caught: ")),
                "{reason}"
            );
        }
    }

    #[test]
    fn derived_an_address_too_long_is_told_with_both_lengths() {
        // One address: its time, its services, its network, then its length.
        let payload = [1, 0x61, 0xbc, 0x66, 0x49, 0, 1, 0xfd, 1, 2];

        let refused = AddressMessage::decode(AddressEncoding::AddrV2, &payload).unwrap_err();

        assert_eq!(
            reason_not_to_read_addresses(&refused),
            "Exception 'Address too long: 513 > 512' caught"
        );
    }
}
