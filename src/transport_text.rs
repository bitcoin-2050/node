//! What the log says of bytes that the transport of a peer refuses or throws away, in the words of other nodes: whoever
//! knows their log finds the same line here.

use std::fmt::Write as _;

use bitcoin2050_p2p::transport::{DroppedMessage, TransportError};

/// The line for the failure that ends a connection; `None` when it is a fault of ours, told where it happens.
#[must_use]
pub fn failure_text(failure: &TransportError) -> Option<String> {
    let line = match failure {
        TransportError::WrongNetworkMagic { received, .. } => format!(
            "Header error: Wrong MessageStart {} received",
            hexadecimal(received)
        ),
        TransportError::PayloadTooLarge {
            command_field,
            announced_bytes,
            ..
        } => format!(
            "Header error: Size too large ({}, {announced_bytes} bytes)",
            command_of(command_field)
        ),
        TransportError::PacketTooLarge {
            announced_contents_bytes,
            ..
        } => format!("V2 transport error: packet too large ({announced_contents_bytes} bytes)"),
        TransportError::V1PeerOnAnotherNetwork { received_magic } => format!(
            "V2 transport error: V1 peer with wrong MessageStart {}",
            hexadecimal(received_magic)
        ),
        TransportError::MissingGarbageTerminator { .. } => {
            "V2 transport error: missing garbage terminator".to_owned()
        }
        TransportError::PacketAuthenticationFailed { .. } => {
            "V2 transport error: packet decryption failure".to_owned()
        }
        _ => return None,
    };
    Some(line)
}

/// The line for a message thrown away, its peer kept.
#[must_use]
pub fn dropped_text(dropped: &DroppedMessage) -> String {
    match dropped {
        DroppedMessage::ChecksumMismatch {
            command_field,
            payload_size_bytes,
            expected,
            received,
        } => {
            format!(
                "Header error: Wrong checksum ({}, {payload_size_bytes} bytes), expected {} was {}",
                command_of(command_field),
                hexadecimal(expected),
                hexadecimal(received)
            )
        }
        DroppedMessage::InvalidCommandName { reason } => {
            format!("Header error: Invalid message type ({reason})")
        }
        DroppedMessage::UnknownShortMessageId { message_id } => {
            format!("V2 transport error: invalid message type (number {message_id})")
        }
        DroppedMessage::EmptyContents => {
            "V2 transport error: invalid message type (0 bytes contents)".to_owned()
        }
        DroppedMessage::TruncatedLongMessageType {
            contents_size_bytes,
        } => {
            format!(
                "V2 transport error: invalid message type ({contents_size_bytes} bytes contents)"
            )
        }
    }
}

/// The name in a command field, up to the first zero, as the log may show it.
fn command_of(command_field: &[u8]) -> String {
    let name = command_field.split(|byte| *byte == 0).next();
    readable_part_of(name.unwrap_or_default())
}

/// What a name of the peer's holds of letters, digits and ordinary marks: the rest is left out.
fn readable_part_of(name: &[u8]) -> String {
    const ORDINARY_MARKS: &[u8] = b" .,;-_/:?@()";
    let is_readable = |byte: &&u8| byte.is_ascii_alphanumeric() || ORDINARY_MARKS.contains(byte);
    name.iter()
        .filter(is_readable)
        .copied()
        .map(char::from)
        .collect()
}

fn hexadecimal(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing in a text of memory cannot fail.
        let _written = write!(text, "{byte:02x}").is_ok();
    }
    text
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::network::Network;

    use super::*;

    #[test]
    fn passing_a_peer_of_another_network_is_told_by_its_first_bytes() {
        let failure = TransportError::WrongNetworkMagic {
            expected: Network::Regtest.magic(),
            received: [0xff, 0x0f, 0, 1],
        };
        let line = failure_text(&failure).unwrap();
        assert_eq!(line, "Header error: Wrong MessageStart ff0f0001 received");
    }

    /// The name is the peer's: it is written so that no line of the log is made up by it.
    #[test]
    fn breaking_a_name_that_is_no_text_does_not_reach_the_log_as_it_is() {
        let dropped = DroppedMessage::ChecksumMismatch {
            command_field: *b"tx\nfake\0\0\0\0\0",
            payload_size_bytes: 2,
            expected: [0xab; 4],
            received: [0xff; 4],
        };
        assert_eq!(
            dropped_text(&dropped),
            "Header error: Wrong checksum (txfake, 2 bytes), expected abababab was ffffffff"
        );
    }

    #[test]
    fn derived_a_message_too_large_is_named_with_the_size_it_announces() {
        let failure = TransportError::PayloadTooLarge {
            command_field: *b"badmsg\0\0\0\0\0\0",
            announced_bytes: 4_000_001,
            limit_bytes: 4_000_000,
        };
        let line = failure_text(&failure).unwrap();
        assert_eq!(line, "Header error: Size too large (badmsg, 4000001 bytes)");
    }

    #[test]
    fn neutral_a_fault_of_ours_is_not_laid_on_the_peer() {
        assert_eq!(failure_text(&TransportError::EncryptionRefused), None);
    }
}
