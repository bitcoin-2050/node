//! The blocks of files that some node wrote one after the other, in plain bytes (`-loadblock`): read where they are, as those that the node holds
//! already. They enter its own files when they are validated, as any block does; those that no block leads to, at once.

use std::collections::HashMap;
use std::path::PathBuf;

use bitcoin2050_obfuscation::ObfuscationKey;
use bitcoin2050_p2p::hashed_header::HashedHeader;
use bitcoin2050_primitives::BlockHash;

use crate::chain::ChainName;
use crate::clock::Instant;
use crate::storage::block_encoding::BlockEncoding;
use crate::storage::file_walk::{RecordsRead, walk_file};
use crate::storage::flat_files::{FileError, FlatFileReader};
use crate::storage::header_tree::HeaderTree;
use crate::storage::{NodeStorage, StorageError};

/// Where a block is among those of [`ImportedBlocks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportedPlace {
    file: usize,
    data_offset_bytes: u64,
    data_length_bytes: u32,
}

/// The files, open, and where each of their blocks is.
#[derive(Debug, Default)]
pub struct ImportedBlocks {
    files: Vec<FlatFileReader>,
    places: HashMap<BlockHash, ImportedPlace>,
}

impl ImportedBlocks {
    /// The blocks of the files at `paths`, whose headers `storage` learns. A file that does not open is told in the log, and passed over.
    pub(crate) fn of_files(
        paths: &[PathBuf],
        chain: ChainName,
        storage: &mut NodeStorage,
    ) -> ImportedBlocks {
        let mut imported = ImportedBlocks::default();
        let mut headers = HeaderTree::new();
        for path in paths {
            crate::log_info!("Importing blocks file {}...", path.display());
            let started = Instant::now();
            match imported.take_file(path, chain) {
                Ok(found) => {
                    crate::log_info!(
                        "Loaded {} blocks from external file in {}ms",
                        found.len(),
                        started.elapsed().as_millis()
                    );
                    for hashed in found {
                        headers.add(hashed, ());
                    }
                }
                Err(refusal) => {
                    crate::log_warning!("Could not open blocks file {}: {refusal}", path.display());
                }
            }
        }
        let unknown_count = storage.learn_headers(headers);
        if unknown_count > 0 {
            crate::log_warning!(
                "{unknown_count} of these blocks come after one that this node does not know: they are left out."
            );
        }
        imported
    }

    /// The headers of the blocks of the file at `path`, whose places are noted.
    fn take_file(
        &mut self,
        path: &std::path::Path,
        chain: ChainName,
    ) -> Result<Vec<HashedHeader>, FileError> {
        let records = RecordsRead {
            chain,
            key: ObfuscationKey::default(),
        };
        let file = FlatFileReader::of_path(path)?;
        let walk = walk_file(&file, Some(BlockEncoding::Raw), records)?;
        let mut found = Vec::with_capacity(walk.blocks.len());
        for block in walk.blocks {
            let place = ImportedPlace {
                file: self.files.len(),
                data_offset_bytes: block.data_offset_bytes,
                data_length_bytes: block.data_length_bytes,
            };
            self.places
                .entry(block.hashed.block_hash())
                .or_insert(place);
            found.push(block.hashed);
        }
        self.files.push(file);
        Ok(found)
    }

    pub(crate) fn place_of(&self, block_hash: &BlockHash) -> Option<ImportedPlace> {
        self.places.get(block_hash).copied()
    }

    /// Whether the operator gave no block.
    pub(crate) fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    /// Where each block is, in no order.
    pub(crate) fn places(&self) -> impl Iterator<Item = (BlockHash, ImportedPlace)> + '_ {
        self.places
            .iter()
            .map(|(block_hash, place)| (*block_hash, *place))
    }

    /// The bytes of the block at `place`.
    ///
    /// # Errors
    ///
    /// [`StorageError::Directory`]: the file does not give them.
    pub(crate) fn read(&self, place: ImportedPlace) -> Result<Vec<u8>, StorageError> {
        let Some(file) = self.files.get(place.file) else {
            // Every place comes with its file.
            return Ok(Vec::new());
        };
        file.read_at(place.data_offset_bytes, place.data_length_bytes)
            .map_err(StorageError::Directory)
    }
}

impl NodeStorage {
    /// Adds to the index the headers of `headers` that come after a block it knows; how many do not.
    fn learn_headers(&mut self, mut headers: HeaderTree<()>) -> usize {
        let mut known = Vec::new();
        for parent in headers.parents() {
            known.extend(
                self.index()
                    .entry(parent)
                    .map(|entry| (entry.height, *parent)),
            );
        }
        known.sort_unstable_by_key(|(height, _)| *height);
        for (height, node) in headers.take_those_after(known) {
            self.add_hashed_header(height, &node.hashed);
        }
        headers.left().count()
    }
}
