//! Coins that a later version of the node wrote. Put back, a former version does not read them, and its owner must not take them for damaged.

use std::fmt;
use std::path::PathBuf;

use crate::sync::STORAGE_DIRECTORY_NAME;

/// Coins in a format that this version does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinsOfALaterVersion {
    /// What was found, and its format.
    pub detail: String,
    /// Their file or their folder.
    pub place: PathBuf,
    /// Whether the node has every block, and so can make its coins again.
    pub has_every_block: bool,
    /// The folders of the blocks, as their owner is told to remove them.
    pub blocks: String,
}

impl fmt::Display for CoinsOfALaterVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = self.place.display();
        write!(
            formatter,
            "a later version of the node wrote the coins in {place} ({}). Nothing is wrong with them, and nothing was changed: start that version again.\nTo go on with this one, ",
            self.detail
        )?;
        if self.has_every_block {
            write!(
                formatter,
                "remove {place} alone, leave {STORAGE_DIRECTORY_NAME} and the wallets, and start: the node has every block, and makes its coins again from them without downloading anything."
            )
        } else {
            write!(
                formatter,
                "remove {place} and {}, leave the wallets, and start: the node downloads and validates the chain anew.",
                self.blocks
            )
        }
    }
}
