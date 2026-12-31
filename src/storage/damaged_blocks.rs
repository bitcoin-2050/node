//! A block of the files that no longer reads: the disk lost it, or it was copied while its node ran. The index lets go of it, and the network gives it
//! again as if it had never been stored. Kept there, it would stop the node at each start, or be found once the good one has been connected.

use bitcoin2050_primitives::BlockHash;

use crate::storage::NodeStorage;
use crate::storage::block_index::BlockValidity;

impl NodeStorage {
    /// Lets go of the stored block `block_hash` and of its undo data.
    pub(crate) fn forget_damaged_block(&mut self, block_hash: &BlockHash) {
        self.index.update(block_hash, |entry| {
            entry.block_position = None;
            entry.undo_position = None;
            entry.transaction_count = 0;
            // One that was connected and has no bytes is a block that the node pruned.
            entry.validity = BlockValidity::Header;
        });
    }

    /// Lets go of the stored copy of `block_hash`, a block that just came from a peer and is `block_bytes`, unless it reads as it should. Its undo data
    /// is looked at too. Reading them costs less than storing the block for the first time.
    pub(crate) fn forget_a_copy_unlike(&mut self, block_hash: &BlockHash, block_bytes: &[u8]) {
        let entry = self.index.entry(block_hash);
        let Some(stored) = entry.filter(|entry| entry.block_position.is_some()) else {
            return;
        };
        let damage = match self.read_block(block_hash) {
            Ok(read) if read == block_bytes => None,
            Ok(_) => Some("it is not the block that a peer gave".to_owned()),
            Err(error) => error.is_damage().then(|| error.to_string()),
        };
        let Some(damage) = damage else {
            self.forget_damaged_undo(block_hash);
            return;
        };
        crate::log_warning!(
            "Block {block_hash} at height {} was damaged on the disk ({damage}): the copy that a peer gave takes its place.",
            stored.height
        );
        self.forget_damaged_block(block_hash);
    }

    /// Lets go of the undo data of `block_hash`, a block about to be connected again, when it does not read: the connection makes it again.
    pub(crate) fn forget_damaged_undo(&mut self, block_hash: &BlockHash) {
        let known = self.index.entry(block_hash);
        let Some(connected) = known.filter(|known| known.undo_position.is_some()) else {
            return;
        };
        let Some(damage) = self.read_undo(block_hash).err() else {
            return;
        };
        if !damage.is_damage() {
            return;
        }
        crate::log_warning!(
            "The undo data of block {block_hash} at height {} was damaged on the disk ({damage}): it is written again.",
            connected.height
        );
        self.index.update(block_hash, |entry| {
            entry.undo_position = None;
            entry.validity = BlockValidity::Transactions;
        });
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]
mod tests {
    use std::path::PathBuf;

    use bitcoin2050_block_files::NetworkMagic;
    use bitcoin2050_primitives::BlockHash;

    use crate::storage::block_index::{BlockPosition, BlockValidity};
    use crate::storage::undo::BlockUndo;
    use crate::storage::{NodeStorage, StorageError};
    use crate::test_blocks::mined_regtest_headers;

    const BLOCKS: &str = "blocks-00000.dat";
    const UNDO: &str = "undo-00000.dat";

    /// One block connected, whose bytes are its header alone, on the disk with its undo data.
    struct OneBlock {
        directory: PathBuf,
        storage: NodeStorage,
        block_hash: BlockHash,
        block_bytes: Vec<u8>,
    }

    impl OneBlock {
        fn stored(name: &str) -> OneBlock {
            let directory = crate::test_folders::own_folder()
                .join(format!("node-damaged-{}-{name}", std::process::id()));
            std::fs::remove_dir_all(&directory).ok();
            let header = mined_regtest_headers(1, 1)[0];
            let (block_hash, block_bytes) = (header.block_hash(), header.encode());
            let mut storage = NodeStorage::open(&directory, NetworkMagic::REGTEST).unwrap();
            storage.add_header_of_block(1, &block_bytes).unwrap();
            let mut one_block = OneBlock {
                directory,
                storage,
                block_hash,
                block_bytes,
            };
            one_block.store();
            one_block.storage.flush().unwrap();
            one_block
        }

        fn store(&mut self) {
            self.storage
                .store_block(&self.block_hash, &self.block_bytes, 1)
                .unwrap();
            self.storage
                .store_undo(&self.block_hash, &BlockUndo::default())
                .unwrap();
        }

        /// Changes the last byte written in `file_name`.
        fn damage(&self, file_name: &str) {
            let path = self.directory.join(file_name);
            let mut bytes = std::fs::read(&path).unwrap();
            let last_written = bytes.iter().rposition(|byte| *byte != 0).unwrap();
            bytes[last_written] ^= 1;
            std::fs::write(path, bytes).unwrap();
        }

        /// The block comes again from a peer.
        fn receive_again(&mut self) {
            self.storage
                .forget_a_copy_unlike(&self.block_hash, &self.block_bytes);
        }

        fn position(&self) -> Option<BlockPosition> {
            let entry = self.storage.index().entry(&self.block_hash);
            entry.unwrap().block_position
        }

        fn is_known_as_stored(&self) -> bool {
            let entry = self.storage.index().entry(&self.block_hash).unwrap();
            entry.block_position.is_some() && entry.undo_position.is_some()
        }
    }

    impl Drop for OneBlock {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.directory).ok();
        }
    }

    #[test]
    fn passing_a_whole_copy_is_kept() {
        let mut one_block = OneBlock::stored("whole");

        one_block.receive_again();

        assert!(one_block.is_known_as_stored());
    }

    #[test]
    fn breaking_a_damaged_copy_gives_its_place_to_the_block_received() {
        for file_name in [BLOCKS, UNDO] {
            let mut one_block = OneBlock::stored(file_name);
            one_block.damage(file_name);

            one_block.receive_again();
            assert!(!one_block.is_known_as_stored(), "{file_name}");
            one_block.store();
            one_block.storage.flush().unwrap();

            let magic = NetworkMagic::REGTEST;
            let reopened = NodeStorage::open(&one_block.directory, magic).unwrap();
            let read = reopened.read_block(&one_block.block_hash).unwrap();
            assert_eq!(read, one_block.block_bytes, "{file_name}");
            assert!(reopened.read_undo(&one_block.block_hash).is_ok());
        }
    }

    /// The block reads, and what its connection left does not: only that is made again.
    #[test]
    fn neutral_a_whole_block_stays_when_its_undo_data_is_damaged() {
        let mut one_block = OneBlock::stored("undo-alone");
        let block_hash = one_block.block_hash;
        let position = one_block.position();
        one_block.damage(UNDO);

        one_block.storage.forget_damaged_undo(&block_hash);
        one_block.store();

        assert_eq!(one_block.position(), position);
        assert!(one_block.storage.read_undo(&block_hash).is_ok());
    }

    /// The system gives nothing of a file that is a folder: nothing tells that the block is damaged.
    #[test]
    fn neutral_a_copy_that_the_system_refuses_is_not_let_go() {
        let mut one_block = OneBlock::stored("refused");
        let magic = NetworkMagic::REGTEST;
        one_block.storage = NodeStorage::open(&one_block.directory, magic).unwrap();
        let blocks = one_block.directory.join(BLOCKS);
        std::fs::remove_file(&blocks).unwrap();
        std::fs::create_dir(&blocks).unwrap();
        let refusal = one_block.storage.read_block(&one_block.block_hash);
        assert!(!refusal.unwrap_err().is_damage());

        one_block.receive_again();

        assert!(one_block.is_known_as_stored());
    }

    /// Taken for one that the node pruned, it would keep the node from starting without `-prune`.
    #[test]
    fn derived_a_block_let_go_is_not_one_that_was_pruned() {
        let mut one_block = OneBlock::stored("not-pruned");

        one_block
            .storage
            .forget_damaged_block(&one_block.block_hash);

        assert_eq!(one_block.storage.last_height_without_its_bytes(), None);
        let entry = one_block.storage.index().entry(&one_block.block_hash);
        assert_eq!(entry.unwrap().validity, BlockValidity::Header);
    }

    #[test]
    fn inverse_a_block_let_go_is_stored_as_if_it_had_never_been() {
        let mut one_block = OneBlock::stored("stored-again");
        one_block
            .storage
            .forget_damaged_block(&one_block.block_hash);
        let block_hash = one_block.block_hash;
        assert_eq!(
            one_block.storage.read_block(&block_hash),
            Err(StorageError::BlockNotStored { block_hash })
        );

        one_block.store();

        assert!(one_block.is_known_as_stored());
    }
}
