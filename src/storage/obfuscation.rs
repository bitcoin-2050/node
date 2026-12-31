//! The key that masks every byte the node writes to its block and undo files.

use std::fmt;
use std::path::{Path, PathBuf};

pub use bitcoin2050_obfuscation::{KeyFileError, OBFUSCATION_KEY_SIZE_BYTES, ObfuscationKey};
use bitcoin2050_obfuscation::{read_key_file, read_or_create_key_file};

use crate::archive::small_files::write_replacing;
use crate::storage::flat_files::FileKind;

/// The file holding the key, in the storage directory.
pub const OBFUSCATION_KEY_FILE_NAME: &str = "obfuscation.key";

/// The key of the storage at `directory`.
///
/// # Errors
///
/// [`KeyFileError`]: a key file of another length, the file system or the random source failing.
pub fn read_or_create_key(directory: &Path) -> Result<ObfuscationKey, KeyFileError> {
    read_or_create_key_file(&directory.join(OBFUSCATION_KEY_FILE_NAME))
}

/// Whether the block and undo files are masked: `-blocksxor`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockMasking {
    #[default]
    Masked,
    /// Written as they are: any program can read them.
    Plain,
}

/// Why the blocks cannot be left without a mask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlainBlocksRefusal {
    /// Those there are have one.
    AlreadyMasked {
        key: ObfuscationKey,
        path: PathBuf,
    },
    KeyFile(KeyFileError),
}

impl fmt::Display for PlainBlocksRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlainBlocksRefusal::AlreadyMasked { key, path } => {
                formatter.write_str(
                    "The blocksdir XOR-key can not be disabled when a random key was already stored! Stored key: '",
                )?;
                for byte in key.as_bytes() {
                    write!(formatter, "{byte:02x}")?;
                }
                write!(formatter, "', stored path: '{}'.", path.display())
            }
            PlainBlocksRefusal::KeyFile(refusal) => write!(formatter, "{refusal}"),
        }
    }
}

impl std::error::Error for PlainBlocksRefusal {}

/// Has the storage at `directory` write its blocks as they are: it is given the key that masks nothing before it draws one. The
/// key of a storage that has blocks and lost it is left to the storage, which finds it again in them.
///
/// # Errors
///
/// [`PlainBlocksRefusal`].
pub fn leave_blocks_plain(directory: &Path) -> Result<(), PlainBlocksRefusal> {
    let path = directory.join(OBFUSCATION_KEY_FILE_NAME);
    let refused_by_the_system = |error: std::io::Error| {
        PlainBlocksRefusal::KeyFile(KeyFileError::FileSystem {
            path: path.clone(),
            kind: error.kind(),
            system_code: error.raw_os_error(),
        })
    };
    if let Some(key) = read_key_file(&path).map_err(PlainBlocksRefusal::KeyFile)? {
        if key.is_none() {
            return Ok(());
        }
        return Err(PlainBlocksRefusal::AlreadyMasked { key, path });
    }
    std::fs::create_dir_all(directory).map_err(refused_by_the_system)?;
    let entries = std::fs::read_dir(directory).map_err(refused_by_the_system)?;
    let names = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name());
    let mut names_of_blocks =
        names.filter(|name| FileKind::Blocks.is_name_of_one(&name.to_string_lossy()));
    if names_of_blocks.next().is_some() {
        return Ok(());
    }
    write_replacing(&path, ObfuscationKey::NONE.as_bytes()).map_err(refused_by_the_system)
}

#[cfg(test)]
mod tests {
    use super::{
        KeyFileError, OBFUSCATION_KEY_FILE_NAME, ObfuscationKey, PlainBlocksRefusal,
        leave_blocks_plain, read_or_create_key,
    };

    fn scratch_directory(name: &str) -> std::path::PathBuf {
        let directory = crate::test_folders::own_folder()
            .join(format!("node-obfuscation-{}-{name}", std::process::id()));
        // A directory left by an earlier run of the same process number, if any.
        let _was_left = std::fs::remove_dir_all(&directory).is_ok();
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    #[test]
    fn passing_a_key_created_once_is_read_back_unchanged() {
        let directory = scratch_directory("created-once");

        let created = read_or_create_key(&directory).unwrap();
        let read_back = read_or_create_key(&directory).unwrap();

        assert_eq!(created, read_back);
        assert_eq!(
            std::fs::read(directory.join(OBFUSCATION_KEY_FILE_NAME))
                .unwrap()
                .len(),
            8
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn inverse_a_new_storage_left_plain_masks_nothing_and_stays_so() {
        let directory = scratch_directory("plain").join("blocks");
        std::fs::create_dir_all(&directory).unwrap();
        // What a node writes there before its first block.
        std::fs::write(directory.join("block-index.log"), []).unwrap();

        leave_blocks_plain(&directory).unwrap();
        leave_blocks_plain(&directory).unwrap();

        assert_eq!(read_or_create_key(&directory), Ok(ObfuscationKey::NONE));
        std::fs::remove_dir_all(directory.parent().unwrap()).unwrap();
    }

    /// Without its key, a storage would read none of the blocks that it has.
    #[test]
    fn breaking_a_storage_already_masked_is_not_left_plain() {
        let directory = scratch_directory("already-masked");
        let path = directory.join(OBFUSCATION_KEY_FILE_NAME);
        std::fs::write(&path, [1, 2, 3, 4, 5, 6, 7, 0xab]).unwrap();

        let refusal = leave_blocks_plain(&directory).unwrap_err();

        assert_eq!(
            refusal.to_string(),
            format!(
                "The blocksdir XOR-key can not be disabled when a random key was already stored! Stored key: '01020304050607ab', stored path: '{}'.",
                path.display()
            )
        );
        assert!(matches!(refusal, PlainBlocksRefusal::AlreadyMasked { .. }));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn neutral_the_lost_key_of_a_storage_with_blocks_is_not_replaced() {
        let directory = scratch_directory("lost-key");
        std::fs::write(directory.join("blocks-00007.dat"), [1; 8]).unwrap();

        leave_blocks_plain(&directory).unwrap();

        assert!(!directory.join(OBFUSCATION_KEY_FILE_NAME).exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn breaking_a_key_file_of_another_length_is_refused_with_its_length() {
        let directory = scratch_directory("wrong-length");
        let path = directory.join(OBFUSCATION_KEY_FILE_NAME);
        std::fs::write(&path, [1, 2, 3]).unwrap();

        let refusal = read_or_create_key(&directory);

        assert_eq!(
            refusal,
            Err(KeyFileError::WrongLength {
                path,
                found_bytes: 3
            })
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
