//! What the node may serve of its history beyond BIP159's last 288 blocks, shared between the
//! session that serves its peers, the background chainstate that validates the history under a
//! snapshot, and the start of the node.

use std::path::PathBuf;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::archive::history_blocks::HistoryBlocks;
use crate::archive::ledger::ArchiveLedger;

/// What a peer may be served of the history: what decides it is whether the peer negotiated the
/// archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryAccess {
    /// Any peer: BIP159's rule for a pruned node.
    AsAnyPeer,
    /// A peer that negotiated the archive between its `version` and its `verack`: the kept units
    /// too.
    NegotiatedArchive,
    /// A peer that the operator trusts (the `noban` permission): whatever the files still hold.
    WhateverIsHeld,
}

/// What the node keeps of its history.
#[derive(Debug, Clone, Default)]
pub enum ArchiveMode {
    /// Nothing beyond what pruning leaves, or a node that prunes nothing and was never started from
    /// a snapshot (every block is in its active storage).
    #[default]
    NoArchive,
    /// Every block: `-prune=0`.
    Full,
    /// The units of a plan, within its budget.
    Partial(ArchiveLedger),
}

/// Whether the history the node holds is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HistoryValidity {
    /// Validated: the node synced from the genesis block, or validated the history under its
    /// snapshot.
    #[default]
    Validated,
    /// The active chainstate stands on a snapshot whose history is still being validated in the
    /// background.
    AwaitingBackgroundValidation,
}

#[derive(Debug, Default)]
struct HistoryState {
    mode: ArchiveMode,
    validity: HistoryValidity,
    blocks: Option<Arc<HistoryBlocks>>,
    /// Where the counts of its transactions are, its blocks gone or not ([`crate::history_counts`]).
    counts_file: Option<PathBuf>,
}

/// What the node may serve of its history, shared.
#[derive(Debug, Clone, Default)]
pub struct ServedHistory {
    shared: Arc<RwLock<HistoryState>>,
}

impl ServedHistory {
    /// The history of a node keeping what `mode` says, validated or not.
    #[must_use]
    pub fn new(mode: ArchiveMode, validity: HistoryValidity) -> ServedHistory {
        let state = HistoryState {
            mode,
            validity,
            blocks: None,
            counts_file: None,
        };
        ServedHistory {
            shared: Arc::new(RwLock::new(state)),
        }
    }

    /// The same keeping for the background chainstate's own session: its history is not validated,
    /// and it serves none of it.
    #[must_use]
    pub fn for_background_session(&self) -> ServedHistory {
        ServedHistory::new(self.mode(), HistoryValidity::AwaitingBackgroundValidation)
    }

    /// What the node keeps.
    #[must_use]
    pub fn mode(&self) -> ArchiveMode {
        self.read().mode.clone()
    }

    /// The partial archive's ledger, if the node keeps one.
    #[must_use]
    pub fn archive_ledger(&self) -> Option<ArchiveLedger> {
        match &self.read().mode {
            ArchiveMode::Partial(ledger) => Some(ledger.clone()),
            ArchiveMode::NoArchive | ArchiveMode::Full => None,
        }
    }

    /// Whether the node keeps history beyond pruning: a full or partial archive.
    #[must_use]
    pub fn keeps_history(&self) -> bool {
        match &self.read().mode {
            ArchiveMode::NoArchive => false,
            ArchiveMode::Full | ArchiveMode::Partial(_) => true,
        }
    }

    /// Whether the history is validated.
    #[must_use]
    pub fn validity(&self) -> HistoryValidity {
        self.read().validity
    }

    /// Whether the node serves its whole history to every peer and offers `NODE_NETWORK`: a full
    /// archive whose history is validated.
    #[must_use]
    pub fn offers_whole_history(&self) -> bool {
        let state = self.read();
        let is_full = matches!(state.mode, ArchiveMode::Full);
        is_full && state.validity == HistoryValidity::Validated
    }

    /// Whether the block at `height` is served beyond BIP159's threshold to a peer of `access`: a
    /// kept unit of a partial archive whose history is validated, to a peer that negotiated the
    /// archive.
    #[must_use]
    pub fn serves_kept_height(&self, height: u32, access: HistoryAccess) -> bool {
        if access == HistoryAccess::AsAnyPeer {
            return false;
        }
        let state = self.read();
        if state.validity != HistoryValidity::Validated {
            return false;
        }
        match &state.mode {
            ArchiveMode::Partial(ledger) => ledger.keeps_height(height),
            ArchiveMode::NoArchive | ArchiveMode::Full => false,
        }
    }

    /// The history validated, served from `blocks` when they lie in another directory than the
    /// active chainstate's (the history under a snapshot).
    pub fn attach_validated(&self, blocks: Option<HistoryBlocks>) {
        let mut state = self.write();
        state.validity = HistoryValidity::Validated;
        state.blocks = blocks.map(Arc::new);
    }

    /// The transactions of the history's blocks are counted in the file at `path` from now on.
    pub fn count_from(&self, path: PathBuf) {
        self.write().counts_file = Some(path);
    }

    /// Where the transactions of the history's blocks are counted, if they are.
    #[must_use]
    pub fn counts_file(&self) -> Option<PathBuf> {
        self.read().counts_file.clone()
    }

    /// The history's blocks in another directory, if attached.
    #[must_use]
    pub fn blocks(&self) -> Option<Arc<HistoryBlocks>> {
        self.read().blocks.clone()
    }

    fn read(&self) -> RwLockReadGuard<'_, HistoryState> {
        // A lock poisoned by a writer that panicked: each change is a set of assignments that leave
        // a whole state.
        match self.shared.read() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn write(&self) -> RwLockWriteGuard<'_, HistoryState> {
        match self.shared.write() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitcoin2050_partial_archives::{ArchiveClasses, UnitSize};

    use super::{ArchiveMode, HistoryAccess, HistoryValidity, ServedHistory};
    use crate::archive::ledger::ArchiveLedger;
    use crate::archive::plan::PartialArchivePlan;

    fn partial_mode(name: &str) -> ArchiveMode {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-served-history-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number is stale.
        let _stale = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let plan = PartialArchivePlan {
            classes: ArchiveClasses::parse("4:1").unwrap(),
            unit_size: UnitSize::of_blocks(NonZeroU32::new(10).unwrap()),
            budget_bytes: 1_000_000,
        };
        ArchiveMode::Partial(ArchiveLedger::open(&directory.join("archive.limit"), plan).unwrap())
    }

    /// A validated partial archive serves its kept units to a negotiated peer.
    #[test]
    fn passing_a_validated_partial_archive_serves_its_units_to_a_negotiated_peer() {
        let history = ServedHistory::new(partial_mode("passing"), HistoryValidity::Validated);

        assert!(history.serves_kept_height(10, HistoryAccess::NegotiatedArchive));
        assert!(history.serves_kept_height(19, HistoryAccess::NegotiatedArchive));
        assert!(!history.serves_kept_height(20, HistoryAccess::NegotiatedArchive));
    }

    /// Any other peer, the among them, gets BIP159's rule; a history not validated is served to
    /// nobody.
    #[test]
    fn breaking_another_peer_or_an_unvalidated_history_gets_no_unit() {
        let validated =
            ServedHistory::new(partial_mode("ordinary-peer"), HistoryValidity::Validated);
        let awaiting = ServedHistory::new(
            partial_mode("awaiting"),
            HistoryValidity::AwaitingBackgroundValidation,
        );

        assert!(!validated.serves_kept_height(10, HistoryAccess::AsAnyPeer));
        assert!(!awaiting.serves_kept_height(10, HistoryAccess::NegotiatedArchive));
    }

    /// Without an archive, nothing changes: no unit, no whole history.
    #[test]
    fn neutral_no_archive_serves_nothing_more() {
        let history = ServedHistory::default();

        assert!(!history.keeps_history());
        assert!(!history.offers_whole_history());
        assert!(!history.serves_kept_height(10, HistoryAccess::NegotiatedArchive));
    }

    /// A full archive offers its whole history once validated, not before.
    #[test]
    fn inverse_a_full_archive_offers_its_history_once_validated() {
        let history = ServedHistory::new(
            ArchiveMode::Full,
            HistoryValidity::AwaitingBackgroundValidation,
        );
        let before = history.offers_whole_history();

        history.attach_validated(None);

        assert!(!before);
        assert!(history.offers_whole_history());
        assert_eq!(history.validity(), HistoryValidity::Validated);
    }

    /// The background session's copy keeps the same archive, unvalidated, apart from the active
    /// one's.
    #[test]
    fn derived_the_background_sessions_history_is_its_own() {
        let active = ServedHistory::new(ArchiveMode::Full, HistoryValidity::Validated);

        let background = active.for_background_session();

        assert!(background.keeps_history());
        assert_eq!(
            background.validity(),
            HistoryValidity::AwaitingBackgroundValidation
        );
        assert!(active.offers_whole_history());
        assert!(!background.offers_whole_history());
    }
}
