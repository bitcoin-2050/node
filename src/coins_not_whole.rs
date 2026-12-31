//! What the node says of coins that do not open, on the disk or in one file, and what its owner does then.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::final_state::FinalStateError;
use crate::sync::STORAGE_DIRECTORY_NAME;

/// Why the coins at `place` do not open, and what to do: `remedy`, when they are no copy.
pub(crate) fn coins_not_whole(detail: &str, place: &Path, remedy: &str) -> String {
    format!(
        "{detail}.\nThe coins in {} are not whole: they were copied while their node ran, or the disk lost some.\nIf they are a copy, stop that node and copy its directory again. Otherwise {remedy}",
        place.display()
    )
}

/// What the owner of a node with all its blocks does: `coins`, which hold nothing else, are made again.
pub(crate) fn made_again_from_the_blocks(coins: &str) -> String {
    format!(
        "remove {coins} alone, leave {STORAGE_DIRECTORY_NAME} and the wallets, and start again: the node has every block, and makes its coins again from them without downloading anything."
    )
}

/// What the owner of a node without all its blocks does: nothing but the network can give the coins back, once `places` are removed.
pub(crate) fn started_over_without(places: &str) -> String {
    format!(
        "remove {places}, leave the wallets, and start again: the node downloads and validates the chain anew."
    )
}

/// The one file of the coins is damaged or cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinsFileNotWhole {
    /// What reading it found.
    pub damage: FinalStateError,
    pub file: PathBuf,
    /// Whether the node has every block, and so can make its coins again.
    pub has_every_block: bool,
    /// The folders of the blocks, as their owner is told to remove them.
    pub blocks: String,
}

impl fmt::Display for CoinsFileNotWhole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.file.file_name().unwrap_or(self.file.as_os_str());
        let file = format!("the file {}", name.display());
        let remedy = if self.has_every_block {
            made_again_from_the_blocks(&file)
        } else {
            started_over_without(&format!("{file} and {}", self.blocks))
        };
        formatter.write_str(&coins_not_whole(
            &format!("reading the state: {}", self.damage),
            &self.file,
            &remedy,
        ))
    }
}
