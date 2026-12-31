//! BIP-455's `feature` (BIP-434) between our nodes.

use bitcoin2050_p2p::command::{CommandName, CommandNameError};
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_swiftsync::{SPENT_COINS_FEATURE_DATA, SPENT_COINS_FEATURE_ID};

use crate::negotiation::{FEATURE_COMMAND, FeatureAdvertisement, encode_feature_payload};

/// Whether BIP-455's messages may go over a connection: whether the peer sent the feature in its
/// handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpentCoinsAccess {
    /// The peer did not send the feature: a `getbspent` from it is an unknown message, which gets
    /// no answer.
    #[default]
    NotNegotiated,
    /// The peer sent the feature: its `getbspent` are answered.
    Negotiated,
}

/// The `feature` message of BIP-455, identifier and data together.
///
/// # Errors
///
/// [`CommandNameError`] if the `feature` type name is refused: a fault of the node.
pub fn spent_coins_feature_message() -> Result<NetworkMessage, CommandNameError> {
    let payload = encode_feature_payload(SPENT_COINS_FEATURE_ID, &SPENT_COINS_FEATURE_DATA);
    let command = CommandName::from_text(FEATURE_COMMAND)?;
    Ok(NetworkMessage::Unknown(MessageFrame { command, payload }))
}

/// What a peer's `advertisement` negotiates: BIP-455's identifier with its data `0x00`; anything
/// else, nothing.
#[must_use]
pub fn access_announced_by(advertisement: &FeatureAdvertisement) -> SpentCoinsAccess {
    let is_spent_coins_feature = advertisement.identifier == SPENT_COINS_FEATURE_ID;
    let is_first_version = advertisement.data == SPENT_COINS_FEATURE_DATA;
    if is_spent_coins_feature && is_first_version {
        return SpentCoinsAccess::Negotiated;
    }
    SpentCoinsAccess::NotNegotiated
}

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::NetworkMessage;

    use super::{SpentCoinsAccess, access_announced_by, spent_coins_feature_message};
    use crate::negotiation::{FeatureAdvertisement, decode_feature_payload};

    fn payload_of(message: &NetworkMessage) -> Vec<u8> {
        let NetworkMessage::Unknown(frame) = message else {
            panic!("not a feature: {message:?}");
        };
        assert_eq!(frame.command.as_text(), "feature");
        frame.payload.clone()
    }

    /// The message the node sends reads back, through BIP-434's payload, as a negotiation.
    #[test]
    fn passing_the_feature_sent_negotiates_bip455() {
        let message = spent_coins_feature_message().unwrap();

        let advertisement = decode_feature_payload(&payload_of(&message)).unwrap();

        assert_eq!(
            access_announced_by(&advertisement),
            SpentCoinsAccess::Negotiated
        );
    }

    /// Our identifier with other data (a later version), or the identifier of another feature,
    /// negotiates nothing.
    #[test]
    fn breaking_other_data_or_another_identifier_negotiates_nothing() {
        let later_version = FeatureAdvertisement {
            identifier: b"blockspentcoinsv1".to_vec(),
            data: vec![0x01],
        };
        let empty_data = FeatureAdvertisement {
            identifier: b"blockspentcoinsv1".to_vec(),
            data: Vec::new(),
        };
        let other_feature = FeatureAdvertisement {
            identifier: b"blockspentcoinsv2".to_vec(),
            data: vec![0x00],
        };

        for advertisement in [later_version, empty_data, other_feature] {
            assert_eq!(
                access_announced_by(&advertisement),
                SpentCoinsAccess::NotNegotiated,
                "{advertisement:?}"
            );
        }
    }

    /// A connection negotiates nothing until a feature says so.
    #[test]
    fn neutral_a_connection_starts_without_the_feature() {
        assert_eq!(SpentCoinsAccess::default(), SpentCoinsAccess::NotNegotiated);
    }

    /// The payload is the draft's table byte for byte: `CompactSize(17)`, `blockspentcoinsv1`,
    /// `CompactSize(1)`, `0x00`.
    #[test]
    fn derived_the_payload_is_the_drafts_table() {
        let mut expected = vec![17];
        expected.extend_from_slice(b"blockspentcoinsv1");
        expected.extend_from_slice(&[1, 0x00]);

        let message = spent_coins_feature_message().unwrap();

        assert_eq!(payload_of(&message), expected);
    }

    /// The archive's identifier is another feature: it does not open BIP-455.
    #[test]
    fn inverse_the_archive_feature_does_not_negotiate_bip455() {
        let archive = FeatureAdvertisement {
            identifier: bitcoin2050_partial_archives::FEATURE_IDENTIFIER.to_vec(),
            data: vec![0x00],
        };

        assert_eq!(
            access_announced_by(&archive),
            SpentCoinsAccess::NotNegotiated
        );
    }
}
