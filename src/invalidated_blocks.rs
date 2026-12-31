//! The blocks that the operator refuses (`invalidateblock`), whatever the rules say of them. They are
//! kept in a file: a node that starts again still refuses them, until `reconsiderblock`.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_utxo_store::held_files;
use serde_json::{Value, json};

use crate::system_files::replace_file;

/// The file of the refused blocks, beside the state.
pub const INVALIDATED_BLOCKS_FILE_NAME: &str = "invalidated-blocks.json";
/// The member of the file that holds their hashes.
const LIST_MEMBER: &str = "invalidated_blocks";

/// The blocks refused, and the file that keeps them.
#[derive(Debug, Default)]
pub struct InvalidatedBlocks {
    hashes: BTreeSet<BlockHash>,
    /// `None` for a list that dies with the node.
    file: Option<PathBuf>,
}

/// Why the list is not read. The node does not start then: it would follow a chain that its operator
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableList {
    file: PathBuf,
    reason: String,
}

impl fmt::Display for UnreadableList {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the blocks of invalidateblock are not read from {}: {}. Remove the file, and start again: getchaintips calls invalid the chains still refused, and reconsiderblock takes one back",
            self.file.display(),
            self.reason
        )
    }
}

impl std::error::Error for UnreadableList {}

impl InvalidatedBlocks {
    /// The list of the file in `directory`, empty when there is no file.
    ///
    /// # Errors
    ///
    /// [`UnreadableList`].
    pub fn read_from(directory: &Path) -> Result<InvalidatedBlocks, UnreadableList> {
        let file = directory.join(INVALIDATED_BLOCKS_FILE_NAME);
        let unreadable = |reason: String| UnreadableList {
            file: file.clone(),
            reason,
        };
        let hashes = match held_files::read(&file) {
            Ok(contents) => hashes_of(&contents).map_err(unreadable)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(error) => return Err(unreadable(error.to_string())),
        };
        Ok(InvalidatedBlocks {
            hashes,
            file: Some(file),
        })
    }

    /// Every one of them.
    pub fn iter(&self) -> impl Iterator<Item = &BlockHash> {
        self.hashes.iter()
    }

    /// Whether the operator refuses `block_hash` itself.
    #[must_use]
    pub fn contains(&self, block_hash: &BlockHash) -> bool {
        self.hashes.contains(block_hash)
    }

    /// Refuses `block_hash` from now on.
    ///
    /// # Errors
    ///
    /// The file system's: the list is then as it was.
    pub fn add(&mut self, block_hash: BlockHash) -> io::Result<()> {
        let mut changed = self.hashes.clone();
        changed.insert(block_hash);
        self.write(changed)
    }

    /// Refuses none of `block_hashes` any more.
    ///
    /// # Errors
    ///
    /// The file system's: the list is then as it was.
    pub fn remove(&mut self, block_hashes: &[BlockHash]) -> io::Result<()> {
        let mut changed = self.hashes.clone();
        for block_hash in block_hashes {
            changed.remove(block_hash);
        }
        self.write(changed)
    }

    /// The file first: what it does not say would be forgotten at the next start.
    fn write(&mut self, changed: BTreeSet<BlockHash>) -> io::Result<()> {
        if changed == self.hashes {
            return Ok(());
        }
        if let Some(file) = &self.file {
            let names: Vec<String> = changed
                .iter()
                .map(|block_hash| block_hash.as_hash().to_display_hex())
                .collect();
            let contents = format!("{:#}\n", json!({ LIST_MEMBER: names }));
            replace_file(file, contents.as_bytes())?;
        }
        self.hashes = changed;
        Ok(())
    }
}

fn hashes_of(contents: &[u8]) -> Result<BTreeSet<BlockHash>, String> {
    let document: Value = serde_json::from_slice(contents).map_err(|error| error.to_string())?;
    let names = document.get(LIST_MEMBER).and_then(Value::as_array);
    let names = names.ok_or_else(|| format!("it has no list \"{LIST_MEMBER}\""))?;
    let mut hashes = BTreeSet::new();
    for name in names {
        let hash = name.as_str().and_then(|text| text.parse::<Hash256>().ok());
        let hash = hash.ok_or_else(|| format!("{name} is no block hash"))?;
        hashes.insert(BlockHash::from_hash(hash));
    }
    Ok(hashes)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use bitcoin2050_primitives::{BlockHash, Hash256};

    use super::{INVALIDATED_BLOCKS_FILE_NAME, InvalidatedBlocks};

    fn block(number: u8) -> BlockHash {
        BlockHash::from_hash(Hash256::from_bytes([number; 32]))
    }

    fn scratch(name: &str) -> PathBuf {
        let folder = format!("invalidated-blocks-{}-{name}", std::process::id());
        let directory = crate::test_folders::own_folder().join(folder);
        fs::remove_dir_all(&directory).ok();
        fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn listed(refused: &InvalidatedBlocks) -> Vec<BlockHash> {
        refused.iter().copied().collect()
    }

    #[test]
    fn passing_a_block_refused_is_still_refused_after_a_start() {
        let directory = scratch("kept");
        let mut refused = InvalidatedBlocks::read_from(&directory).unwrap();

        refused.add(block(2)).unwrap();
        refused.add(block(1)).unwrap();

        let read_again = InvalidatedBlocks::read_from(&directory).unwrap();
        assert_eq!(listed(&read_again), [block(1), block(2)]);
    }

    /// Taken for an empty list, it would let the node follow the chain that its operator refused.
    #[test]
    fn breaking_a_list_that_does_not_read_is_an_error() {
        let directory = scratch("damaged");
        let file = directory.join(INVALIDATED_BLOCKS_FILE_NAME);
        let cases = [
            ("{\"invalidated_blocks\": [", "EOF while parsing"),
            ("{}", "it has no list \"invalidated_blocks\""),
            (
                "{\"invalidated_blocks\": [\"moon\"]}",
                "\"moon\" is no block hash",
            ),
        ];

        for (contents, reason) in cases {
            fs::write(&file, contents).unwrap();
            let refusal = InvalidatedBlocks::read_from(&directory).unwrap_err();
            assert!(refusal.to_string().contains(reason), "{refusal}");
        }
    }

    #[test]
    fn neutral_without_a_file_nothing_is_refused_and_none_is_made() {
        let directory = scratch("none");

        let mut refused = InvalidatedBlocks::read_from(&directory).unwrap();
        refused.remove(&[block(1)]).unwrap();

        assert_eq!(listed(&refused), []);
        assert!(!directory.join(INVALIDATED_BLOCKS_FILE_NAME).exists());
    }

    #[test]
    fn inverse_a_block_taken_back_is_refused_no_more() {
        let directory = scratch("taken-back");
        let mut refused = InvalidatedBlocks::read_from(&directory).unwrap();
        refused.add(block(1)).unwrap();
        refused.add(block(2)).unwrap();

        refused.remove(&[block(1), block(3)]).unwrap();

        let read_again = InvalidatedBlocks::read_from(&directory).unwrap();
        assert_eq!(listed(&read_again), [block(2)]);
    }

    /// What the disk refused is not in the list either: both say the same.
    #[test]
    fn derived_a_list_that_cannot_be_written_is_as_it_was() {
        let directory = scratch("unwritable");
        let mut refused = InvalidatedBlocks::read_from(&directory).unwrap();
        refused.add(block(1)).unwrap();
        fs::remove_dir_all(&directory).unwrap();

        assert!(refused.add(block(2)).is_err());

        assert_eq!(listed(&refused), [block(1)]);
    }
}
