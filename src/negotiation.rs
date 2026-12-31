//! The feature negotiation messages a peer sends between its `version` and its `verack`, and what
//! the node does with each when it comes at the wrong time.

use std::fmt;

use bitcoin2050_p2p::message::NetworkMessage;
use bitcoin2050_primitives::{ByteReader, DecodeError, write_compact_size};

/// The protocol version the node announces, from which a peer may send `feature`.
pub const FEATURE_VERSION: i32 = 70_017;
/// The type name of the BIP434 message.
pub const FEATURE_COMMAND: &str = "feature";
/// The longest feature identifier, in bytes.
pub const MAX_FEATURE_ID_BYTES: usize = 80;
/// The shortest feature identifier the node accepts, in bytes.
pub const MIN_FEATURE_ID_BYTES: usize = 4;
/// The longest feature data, in bytes.
pub const MAX_FEATURE_DATA_BYTES: usize = 512;

/// A message that negotiates a feature of the connection, which must come before `verack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiationMessage {
    /// `wtxidrelay` (BIP339).
    WtxidRelay,
    /// `sendaddrv2` (BIP155).
    SendAddrV2,
    /// `feature` (BIP434).
    Feature,
}

impl NegotiationMessage {
    /// The message's type name.
    #[must_use]
    pub const fn command_text(self) -> &'static str {
        match self {
            NegotiationMessage::WtxidRelay => "wtxidrelay",
            NegotiationMessage::SendAddrV2 => "sendaddrv2",
            NegotiationMessage::Feature => FEATURE_COMMAND,
        }
    }

    /// The negotiation message `message` is, if any: those the node disconnects for once the
    /// connection is up.
    #[must_use]
    pub fn classify(message: &NetworkMessage) -> Option<NegotiationMessage> {
        match message {
            NetworkMessage::WtxidRelay => Some(NegotiationMessage::WtxidRelay),
            NetworkMessage::SendAddrV2 => Some(NegotiationMessage::SendAddrV2),
            NetworkMessage::Unknown(frame) if frame.command.as_text() == FEATURE_COMMAND => {
                Some(NegotiationMessage::Feature)
            }
            _ => None,
        }
    }
}

/// Why a `feature` message ends the connection during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureRefusal {
    /// The common protocol version is below [`FEATURE_VERSION`] ("feature received with
    /// incompatible version").
    IncompatibleVersion {
        /// The common version of the connection.
        common_version: i32,
    },
    /// The payload does not read as BIP434 says ("invalid feature payload").
    InvalidPayload(FeaturePayloadError),
}

impl fmt::Display for FeatureRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeatureRefusal::IncompatibleVersion { common_version } => write!(
                formatter,
                "feature received with incompatible version {common_version}"
            ),
            FeatureRefusal::InvalidPayload(payload_error) => {
                write!(formatter, "invalid feature payload: {payload_error}")
            }
        }
    }
}

/// Why a `feature` payload does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeaturePayloadError {
    /// The bytes end early, or a `CompactSize` is not canonical.
    Decode(DecodeError),
    /// The identifier is longer than [`MAX_FEATURE_ID_BYTES`].
    IdentifierTooLong {
        /// Its announced length.
        length_bytes: u64,
    },
    /// The identifier is shorter than [`MIN_FEATURE_ID_BYTES`].
    IdentifierTooShort { length_bytes: usize },
    /// The data is longer than [`MAX_FEATURE_DATA_BYTES`].
    DataTooLong {
        /// Its announced length.
        length_bytes: u64,
    },
    /// Bytes are left after the data.
    TrailingBytes {
        /// How many.
        count: usize,
    },
}

impl fmt::Display for FeaturePayloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeaturePayloadError::Decode(decode_error) => write!(formatter, "{decode_error}"),
            FeaturePayloadError::IdentifierTooLong { length_bytes } => write!(
                formatter,
                "identifier of {length_bytes} bytes, above {MAX_FEATURE_ID_BYTES}"
            ),
            FeaturePayloadError::IdentifierTooShort { length_bytes } => write!(
                formatter,
                "identifier of {length_bytes} bytes, below {MIN_FEATURE_ID_BYTES}"
            ),
            FeaturePayloadError::DataTooLong { length_bytes } => write!(
                formatter,
                "data of {length_bytes} bytes, above {MAX_FEATURE_DATA_BYTES}"
            ),
            FeaturePayloadError::TrailingBytes { count } => {
                write!(formatter, "{count} bytes after the data")
            }
        }
    }
}

impl From<DecodeError> for FeaturePayloadError {
    fn from(decode_error: DecodeError) -> FeaturePayloadError {
        FeaturePayloadError::Decode(decode_error)
    }
}

/// A well-formed `feature` message: a feature the node does not know, ignored as the node ignores
/// it ("unknown feature advertised").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureAdvertisement {
    /// The feature's identifier.
    pub identifier: Vec<u8>,
    pub data: Vec<u8>,
}

/// Reads a `feature` payload (module documentation), each length checked against its bound before
/// anything is taken.
///
/// # Errors
///
/// [`FeaturePayloadError`] for the first part that does not read.
pub fn decode_feature_payload(payload: &[u8]) -> Result<FeatureAdvertisement, FeaturePayloadError> {
    let mut reader = ByteReader::new(payload);
    let identifier_length = reader.read_compact_size()?;
    let identifier_length_bytes = bounded_length(identifier_length, MAX_FEATURE_ID_BYTES).ok_or(
        FeaturePayloadError::IdentifierTooLong {
            length_bytes: identifier_length,
        },
    )?;
    let identifier = reader.read_bytes(identifier_length_bytes)?.to_vec();
    let data_length = reader.read_compact_size()?;
    let data_length_bytes = bounded_length(data_length, MAX_FEATURE_DATA_BYTES).ok_or(
        FeaturePayloadError::DataTooLong {
            length_bytes: data_length,
        },
    )?;
    let data = reader.read_bytes(data_length_bytes)?.to_vec();
    let trailing_count = reader.unread_byte_count();
    if trailing_count != 0 {
        return Err(FeaturePayloadError::TrailingBytes {
            count: trailing_count,
        });
    }
    if identifier.len() < MIN_FEATURE_ID_BYTES {
        return Err(FeaturePayloadError::IdentifierTooShort {
            length_bytes: identifier.len(),
        });
    }
    Ok(FeatureAdvertisement { identifier, data })
}

/// The check of a `feature` received during the handshake, on a connection whose common protocol
/// version is `common_version`: `Ok` for a feature to ignore.
///
/// # Errors
///
/// [`FeatureRefusal`]: the version first, then the payload.
pub fn check_feature_during_handshake(
    common_version: i32,
    payload: &[u8],
) -> Result<FeatureAdvertisement, FeatureRefusal> {
    if common_version < FEATURE_VERSION {
        return Err(FeatureRefusal::IncompatibleVersion { common_version });
    }
    decode_feature_payload(payload).map_err(FeatureRefusal::InvalidPayload)
}

/// `length` as a size in bytes, when it is at most `bound`.
fn bounded_length(length: u64, bound: usize) -> Option<usize> {
    let length_bytes = usize::try_from(length).ok()?;
    (length_bytes <= bound).then_some(length_bytes)
}

/// The `feature` payload of `identifier` and `data`, as BIP434 lays it out: what the tests and the
/// fuzz target compare a decoded payload with.
#[must_use]
pub fn encode_feature_payload(identifier: &[u8], data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    write_length_prefixed(&mut payload, identifier);
    write_length_prefixed(&mut payload, data);
    payload
}

/// `bytes` after their length as a `CompactSize`.
fn write_length_prefixed(payload: &mut Vec<u8>, bytes: &[u8]) {
    // A slice in memory is shorter than `u64::MAX` bytes on every platform Rust runs on.
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    write_compact_size(payload, length);
    payload.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::command::CommandName;
    use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};

    use super::{
        FEATURE_VERSION, FeaturePayloadError, FeatureRefusal, MAX_FEATURE_DATA_BYTES,
        MAX_FEATURE_ID_BYTES, NegotiationMessage, check_feature_during_handshake,
        decode_feature_payload, encode_feature_payload,
    };

    fn frame_of(command_text: &str, payload: Vec<u8>) -> NetworkMessage {
        NetworkMessage::Unknown(MessageFrame {
            command: CommandName::from_text(command_text).unwrap(),
            payload,
        })
    }

    #[test]
    fn passing_a_well_formed_unknown_feature_is_read_and_ignored() {
        let payload = encode_feature_payload(b"test-feature", &[1, 2, 3]);

        let advertisement = check_feature_during_handshake(FEATURE_VERSION, &payload).unwrap();

        assert_eq!(advertisement.identifier, b"test-feature");
        assert_eq!(advertisement.data, vec![1, 2, 3]);
    }

    #[test]
    fn breaking_a_feature_below_protocol_70017_is_refused_with_the_common_version() {
        let payload = encode_feature_payload(b"test-feature", &[]);

        assert_eq!(
            check_feature_during_handshake(70_016, &payload),
            Err(FeatureRefusal::IncompatibleVersion {
                common_version: 70_016
            })
        );
    }

    #[test]
    fn breaking_an_identifier_shorter_than_four_bytes_is_an_invalid_payload() {
        let payload = encode_feature_payload(b"abc", &[]);

        assert_eq!(
            decode_feature_payload(&payload),
            Err(FeaturePayloadError::IdentifierTooShort { length_bytes: 3 })
        );
    }

    #[test]
    fn breaking_an_identifier_past_80_bytes_is_refused_before_reading_it() {
        let long_identifier = vec![b'a'; MAX_FEATURE_ID_BYTES + 1];
        let payload = encode_feature_payload(&long_identifier, &[]);

        assert_eq!(
            decode_feature_payload(&payload),
            Err(FeaturePayloadError::IdentifierTooLong { length_bytes: 81 })
        );
    }

    #[test]
    fn breaking_data_past_512_bytes_and_trailing_bytes_are_refused() {
        let long_data = vec![0; MAX_FEATURE_DATA_BYTES + 1];
        let too_long = encode_feature_payload(b"test", &long_data);
        let mut trailing = encode_feature_payload(b"test", &[]);
        trailing.push(0);

        assert_eq!(
            decode_feature_payload(&too_long),
            Err(FeaturePayloadError::DataTooLong { length_bytes: 513 })
        );
        assert_eq!(
            decode_feature_payload(&trailing),
            Err(FeaturePayloadError::TrailingBytes { count: 1 })
        );
    }

    #[test]
    fn breaking_a_truncated_payload_is_a_decode_error() {
        let mut payload = encode_feature_payload(b"test-feature", &[9; 4]);
        payload.pop();

        assert!(matches!(
            decode_feature_payload(&payload),
            Err(FeaturePayloadError::Decode(_))
        ));
    }

    #[test]
    fn neutral_other_messages_are_no_negotiation_and_sendtxrcncl_is_ignored() {
        assert_eq!(NegotiationMessage::classify(&NetworkMessage::Verack), None);
        assert_eq!(
            NegotiationMessage::classify(&NetworkMessage::SendHeaders),
            None
        );
        assert_eq!(
            NegotiationMessage::classify(&frame_of("sendtxrcncl", vec![0; 12])),
            None
        );
    }

    #[test]
    fn inverse_a_payload_encoded_then_decoded_comes_back_whole() {
        let identifier = vec![b'z'; MAX_FEATURE_ID_BYTES];
        let data = vec![7; MAX_FEATURE_DATA_BYTES];
        let payload = encode_feature_payload(&identifier, &data);

        let advertisement = decode_feature_payload(&payload).unwrap();

        assert_eq!(
            encode_feature_payload(&advertisement.identifier, &advertisement.data),
            payload
        );
    }

    #[test]
    fn derived_the_three_negotiation_messages_carry_the_type_names() {
        assert_eq!(
            NegotiationMessage::classify(&NetworkMessage::WtxidRelay),
            Some(NegotiationMessage::WtxidRelay)
        );
        assert_eq!(
            NegotiationMessage::classify(&NetworkMessage::SendAddrV2),
            Some(NegotiationMessage::SendAddrV2)
        );
        let feature = frame_of("feature", encode_feature_payload(b"test", &[]));
        assert_eq!(
            NegotiationMessage::classify(&feature),
            Some(NegotiationMessage::Feature)
        );
        for message in [
            NegotiationMessage::WtxidRelay,
            NegotiationMessage::SendAddrV2,
            NegotiationMessage::Feature,
        ] {
            assert!(
                CommandName::from_text(message.command_text()).is_ok(),
                "{message:?}"
            );
        }
    }
}
