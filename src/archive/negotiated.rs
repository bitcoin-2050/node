//! The archive's `feature` (BIP434) between our nodes: what the node announces of its archive, to
//! whom, and what it takes from a peer's announcement.

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, VersionMessage};
use bitcoin2050_partial_archives::{ArchiveAnnouncement, FEATURE_IDENTIFIER, STANDARD_UNIT_BLOCKS};

use crate::archive::served_history::{ArchiveMode, HistoryAccess, HistoryValidity, ServedHistory};
use crate::negotiation::{
    FEATURE_COMMAND, FEATURE_VERSION, FeatureAdvertisement, encode_feature_payload,
};

/// The prefix of our nodes' user agent (`crate::handshake::NODE_USER_AGENT`): the feature goes to
/// them only.
pub const OWN_USER_AGENT_PREFIX: &[u8] = b"/Bitcoin2050:";
/// What a full archive announces: one class, the whole chain.
const WHOLE_CHAIN_CLASS_COUNT: u16 = 1;
/// The whole chain's class.
const WHOLE_CHAIN_CLASS: u16 = 0;

impl ServedHistory {
    /// What the node announces of its archive, if it keeps one: no class served while its history
    /// awaits validation.
    #[must_use]
    pub fn announcement(&self) -> Option<ArchiveAnnouncement> {
        let is_validated = self.validity() == HistoryValidity::Validated;
        let mut announcement = match self.mode() {
            ArchiveMode::NoArchive => return None,
            ArchiveMode::Full => ArchiveAnnouncement {
                unit_blocks: STANDARD_UNIT_BLOCKS.get(),
                class_count: WHOLE_CHAIN_CLASS_COUNT,
                served_classes: std::iter::once(WHOLE_CHAIN_CLASS).collect(),
            },
            ArchiveMode::Partial(ledger) => {
                let plan = ledger.plan();
                ArchiveAnnouncement {
                    unit_blocks: plan.unit_size.blocks().get(),
                    class_count: plan.classes.class_count().get(),
                    served_classes: plan.classes.kept().clone(),
                }
            }
        };
        if !is_validated {
            announcement.served_classes.clear();
        }
        Some(announcement)
    }
}

/// The `feature` message announcing `announcement`, identifier and data together; `None`, told in
/// the log, for an announcement that does not encode.
#[must_use]
pub fn feature_message_of(announcement: &ArchiveAnnouncement) -> Option<NetworkMessage> {
    let data = match announcement.encode() {
        Ok(data) => data,
        Err(refusal) => {
            crate::log_warning!("the archive is announced to no peer: {refusal}");
            return None;
        }
    };
    let command = match CommandName::from_text(FEATURE_COMMAND) {
        Ok(command) => command,
        Err(refusal) => {
            crate::log_warning!("the archive is announced to no peer: {refusal}");
            return None;
        }
    };
    let payload = encode_feature_payload(&FEATURE_IDENTIFIER, &data);
    Some(NetworkMessage::Unknown(MessageFrame { command, payload }))
}

/// Whether the feature goes to a peer of `their_version`: BIP434's protocol and our user agent.
#[must_use]
pub fn sends_feature_to(their_version: &VersionMessage) -> bool {
    let knows_features = their_version.protocol_version >= FEATURE_VERSION;
    let is_own_node = their_version
        .user_agent
        .as_bytes()
        .starts_with(OWN_USER_AGENT_PREFIX);
    knows_features && is_own_node
}

/// The archive a peer announced in `advertisement`, when it is our feature and its data reads.
#[must_use]
pub fn announced_archive(advertisement: &FeatureAdvertisement) -> Option<ArchiveAnnouncement> {
    if advertisement.identifier != FEATURE_IDENTIFIER {
        return None;
    }
    ArchiveAnnouncement::decode(&advertisement.data).ok()
}

/// What a peer may be served of the history, from what it announced.
#[must_use]
pub fn access_of(announced: Option<&ArchiveAnnouncement>) -> HistoryAccess {
    match announced {
        Some(_) => HistoryAccess::NegotiatedArchive,
        None => HistoryAccess::AsAnyPeer,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::num::NonZeroU32;

    use bitcoin2050_p2p::message::NetworkMessage;
    use bitcoin2050_partial_archives::{
        ArchiveAnnouncement, ArchiveClasses, FEATURE_IDENTIFIER, UnitSize,
    };

    use super::{access_of, announced_archive, feature_message_of};
    use crate::archive::ledger::ArchiveLedger;
    use crate::archive::plan::PartialArchivePlan;
    use crate::archive::served_history::{
        ArchiveMode, HistoryAccess, HistoryValidity, ServedHistory,
    };
    use crate::negotiation::{FeatureAdvertisement, decode_feature_payload};

    fn partial_history(name: &str, validity: HistoryValidity) -> ServedHistory {
        let directory = crate::test_folders::own_folder().join(format!(
            "node-archive-negotiated-{}-{name}",
            std::process::id()
        ));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let plan = PartialArchivePlan {
            classes: ArchiveClasses::parse("40:3,17").unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(2016).unwrap()),
            budget_bytes: 1 << 30,
        };
        let ledger = ArchiveLedger::open(&directory.join("archive.limit"), plan).unwrap();
        ServedHistory::new(ArchiveMode::Partial(ledger), validity)
    }

    fn payload_of(message: &NetworkMessage) -> Vec<u8> {
        let NetworkMessage::Unknown(frame) = message else {
            panic!("not a feature: {message:?}");
        };
        assert_eq!(frame.command.as_text(), "feature");
        frame.payload.clone()
    }

    /// A validated partial archive announces its classes; the message reads back to them through
    /// BIP434's payload.
    #[test]
    fn passing_a_validated_partial_archive_announces_its_classes() {
        let history = partial_history("passing", HistoryValidity::Validated);

        let announcement = history.announcement().unwrap();
        let message = feature_message_of(&announcement).unwrap();
        let advertisement = decode_feature_payload(&payload_of(&message)).unwrap();

        assert_eq!(announcement.class_count, 40);
        assert_eq!(announcement.served_classes, BTreeSet::from([3, 17]));
        assert_eq!(announced_archive(&advertisement), Some(announcement));
    }

    /// Another feature's identifier, or our identifier with data that does not read, gives nothing:
    /// the feature is ignored as BIP434 says, and the peer is served as any.
    #[test]
    fn breaking_another_feature_or_bad_data_gives_no_archive() {
        let other = FeatureAdvertisement {
            identifier: b"https://example.org/other".to_vec(),
            data: Vec::new(),
        };
        let garbled = FeatureAdvertisement {
            identifier: FEATURE_IDENTIFIER.to_vec(),
            data: vec![9; 3],
        };

        assert_eq!(announced_archive(&other), None);
        assert_eq!(announced_archive(&garbled), None);
        assert_eq!(access_of(None), HistoryAccess::AsAnyPeer);
    }

    /// Without an archive, nothing is announced; a history still awaiting validation announces
    /// support with no class.
    #[test]
    fn neutral_no_archive_announces_nothing_and_an_unvalidated_one_no_class() {
        let awaiting = partial_history("awaiting", HistoryValidity::AwaitingBackgroundValidation);

        assert_eq!(ServedHistory::default().announcement(), None);
        assert_eq!(
            awaiting.announcement().unwrap().served_classes,
            BTreeSet::new()
        );
    }

    /// A full archive announces one class, the whole chain, once validated.
    #[test]
    fn inverse_a_full_archive_announces_the_whole_chain() {
        let history = ServedHistory::new(ArchiveMode::Full, HistoryValidity::Validated);

        let announcement = history.announcement().unwrap();

        assert_eq!(announcement.class_count, 1);
        assert_eq!(announcement.served_classes, BTreeSet::from([0]));
    }

    /// A peer that announced the archive, whatever its classes, may be served the units.
    #[test]
    fn derived_an_announcement_negotiates_the_archive() {
        let nothing_served = ArchiveAnnouncement {
            unit_blocks: 1,
            class_count: 1,
            served_classes: BTreeSet::new(),
        };

        assert_eq!(
            access_of(Some(&nothing_served)),
            HistoryAccess::NegotiatedArchive
        );
    }
}
