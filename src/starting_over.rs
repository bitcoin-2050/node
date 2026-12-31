//! What goes when a node starts its chain again, in one place: an advice that forgets a file has its owner refused a second time.

use std::fmt;
use std::path::PathBuf;

use crate::archive::layout::archive_directory;
use crate::settings::data_directory::STATE_FILE_NAME;
use crate::snapshot_chainstates::{background_directory, background_persistence};
use crate::state_form::FormsHeld;
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, Persistence, STORAGE_DIRECTORY_NAME};

/// The blocks and the coins of a node, as its owner is told to remove them: each where this node keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainOnDisk {
    directory: PathBuf,
    /// The folder of the blocks, when `-blocksdir` puts it in another directory.
    blocks_elsewhere: Option<PathBuf>,
    /// What a node that started from a snapshot has of the blocks under it, checked already or not: the folders that are there. The next life has its own.
    history: Vec<PathBuf>,
    coins: FormsHeld,
}

impl ChainOnDisk {
    /// Those of `persistence`, as they are now.
    #[must_use]
    pub fn kept_in(persistence: &Persistence) -> ChainOnDisk {
        let directory = persistence.state_directory().to_path_buf();
        let blocks = persistence.storage_directory();
        let are_beside_the_coins = blocks == directory.join(STORAGE_DIRECTORY_NAME);
        ChainOnDisk {
            directory,
            blocks_elsewhere: (!are_beside_the_coins).then_some(blocks),
            history: folders_of_the_history(persistence),
            coins: FormsHeld::in_directory_of(persistence),
        }
    }

    /// Every folder of blocks, by its name beside the coins, by its path when they are elsewhere.
    pub(crate) fn folders_of_blocks(&self) -> String {
        match &self.blocks_elsewhere {
            Some(blocks) => {
                let history = self
                    .history
                    .iter()
                    .map(|folder| folder.display().to_string());
                folders_named([blocks.display().to_string()].into_iter().chain(history))
            }
            None => folders_named(self.names_beside_the_coins(&[STORAGE_DIRECTORY_NAME])),
        }
    }

    /// `first`, then the folders of the history, all of them in the directory of the coins.
    fn names_beside_the_coins<'chain>(
        &'chain self,
        first: &'chain [&str],
    ) -> impl Iterator<Item = String> + 'chain {
        let history = self.history.iter().filter_map(|folder| folder.file_name());
        let history = history.map(|name| name.to_string_lossy().into_owned());
        first.iter().map(ToString::to_string).chain(history)
    }

    /// Whether more goes with the coins than the folder of the blocks beside them.
    pub(crate) fn has_other_folders_of_blocks(&self) -> bool {
        self.blocks_elsewhere.is_some() || !self.history.is_empty()
    }

    /// The coins without the blocks, for a node that has none.
    pub(crate) fn coins_alone(&self) -> String {
        let place = self.directory.display();
        let folder = format!("the folder {CHAINSTATE_DIRECTORY_NAME}");
        let file = format!("the file {STATE_FILE_NAME}");
        match (self.coins.has_file, self.coins.has_directory) {
            (true, false) => format!("{file} of {place}"),
            (true, true) => format!("{folder} and {file} of {place}"),
            (false, _) => format!("{folder} of {place}"),
        }
    }
}

impl fmt::Display for ChainOnDisk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.blocks_elsewhere.is_some() {
            let blocks = self.folders_of_blocks();
            return write!(formatter, "{blocks}, and {}", self.coins_alone());
        }
        let place = self.directory.display();
        let blocks = self.folders_of_blocks();
        let blocks_and_coins = folders_named(
            self.names_beside_the_coins(&[STORAGE_DIRECTORY_NAME, CHAINSTATE_DIRECTORY_NAME]),
        );
        match (self.coins.has_file, self.coins.has_directory) {
            (true, false) if self.history.is_empty() => {
                write!(
                    formatter,
                    "{blocks} and the file {STATE_FILE_NAME} of {place}"
                )
            }
            (true, false) => write!(
                formatter,
                "{blocks}, and the file {STATE_FILE_NAME}, of {place}"
            ),
            (true, true) => write!(
                formatter,
                "{blocks_and_coins}, and the file {STATE_FILE_NAME}, of {place}"
            ),
            (false, _) => write!(formatter, "{blocks_and_coins} of {place}"),
        }
    }
}

fn folders_of_the_history(persistence: &Persistence) -> Vec<PathBuf> {
    let mut folders = vec![
        archive_directory(persistence),
        background_directory(persistence),
        // With -blocksdir, its blocks are not where its coins are.
        background_persistence(persistence)
            .root_of_the_blocks()
            .to_path_buf(),
    ];
    folders.dedup();
    folders.retain(|folder| folder.is_dir());
    folders
}

/// "the folder a", "the folders a and b", "the folders a, b and c".
fn folders_named(names: impl Iterator<Item = String>) -> String {
    let mut names: Vec<String> = names.collect();
    let last = names.pop().unwrap_or_default();
    if names.is_empty() {
        format!("the folder {last}")
    } else {
        format!("the folders {} and {last}", names.join(", "))
    }
}

/// Added to an advice that names the folder of the blocks where nobody knows which folders this node has, nor whether `-blocksdir` is given.
pub(crate) const WHERE_THE_FOLDERS_OF_BLOCKS_ARE: &str = "With -blocksdir, the folder blocks is in the directory that it names. A folder archive or background goes too, if there is one: a start from a snapshot left it.";

#[cfg(test)]
mod tests {
    use super::*;

    fn told(has_file: bool, has_directory: bool, blocks_elsewhere: Option<&str>) -> String {
        let chain = ChainOnDisk {
            directory: PathBuf::from("/data"),
            blocks_elsewhere: blocks_elsewhere.map(PathBuf::from),
            history: Vec::new(),
            coins: FormsHeld {
                has_file,
                has_directory,
            },
        };
        chain.to_string()
    }

    #[test]
    fn derived_the_blocks_and_the_coins_are_named_where_they_are() {
        assert_eq!(
            told(false, true, None),
            "the folders blocks and chainstate of /data"
        );
        assert_eq!(
            told(true, false, None),
            "the folder blocks and the file utxo-set.bin of /data"
        );
        assert_eq!(
            told(true, true, None),
            "the folders blocks and chainstate, and the file utxo-set.bin, of /data"
        );
        assert_eq!(
            told(false, true, Some("/disk/blocks")),
            "the folder /disk/blocks, and the folder chainstate of /data"
        );
        assert_eq!(
            told(true, false, Some("/disk/blocks")),
            "the folder /disk/blocks, and the file utxo-set.bin of /data"
        );
    }

    /// Left there, the archive and the history of a former life are in the way of those of the next one, or have it check everything twice.
    #[test]
    fn derived_the_folders_of_a_history_go_with_the_blocks() {
        let coins_on_the_disk = FormsHeld {
            has_file: false,
            has_directory: true,
        };
        let beside = ChainOnDisk {
            directory: PathBuf::from("/data"),
            blocks_elsewhere: None,
            history: vec![
                PathBuf::from("/data/archive"),
                PathBuf::from("/data/background"),
            ],
            coins: coins_on_the_disk,
        };
        let elsewhere = ChainOnDisk {
            blocks_elsewhere: Some(PathBuf::from("/disk/blocks")),
            history: vec![PathBuf::from("/data/archive")],
            ..beside.clone()
        };

        assert_eq!(
            beside.to_string(),
            "the folders blocks, chainstate, archive and background of /data"
        );
        assert_eq!(
            beside.folders_of_blocks(),
            "the folders blocks, archive and background"
        );
        assert_eq!(
            elsewhere.to_string(),
            "the folders /disk/blocks and /data/archive, and the folder chainstate of /data"
        );
    }
}
