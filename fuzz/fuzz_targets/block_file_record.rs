//! `storage::block_files::BlockFiles::read_block` and `read_undo` on any bytes a block file or an
//! undo file could hold, at any position: they never panic and never allocate past the file.

#![no_main]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050::storage::block_encoding::DirectoryEncoding;
use bitcoin2050::storage::block_files::{BlockFiles, MAX_BLOCK_FILE_SIZE_BYTES, RecordFormat};
use bitcoin2050::storage::block_index::{BlockPosition, UndoPosition};
use bitcoin2050::storage::obfuscation::ObfuscationKey;
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, Hash256};
use libfuzzer_sys::fuzz_target;

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|input: &[u8]| {
    let Some((position_byte, file_bytes)) = input.split_first() else {
        return;
    };
    let number = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let directory =
        std::env::temp_dir().join(format!("node-fuzz-records-{}-{number}", std::process::id()));
    let written = std::fs::create_dir_all(&directory)
        .and_then(|()| std::fs::write(directory.join("blocks-00000.dat"), file_bytes))
        .and_then(|()| std::fs::write(directory.join("undo-00000.dat"), file_bytes));
    // A scratch directory the system refuses says nothing of the reader: skip the input.
    if written.is_err() {
        return;
    }
    let format = RecordFormat {
        magic: NetworkMagic::REGTEST,
        key: ObfuscationKey::NONE,
        max_block_file_size_bytes: MAX_BLOCK_FILE_SIZE_BYTES,
        encoding: DirectoryEncoding::Raw,
    };
    let files = BlockFiles::new(&directory, format, BTreeMap::new(), None);
    let data_offset_bytes = u32::from(*position_byte);
    let block_position = BlockPosition {
        file_number: 0,
        data_offset_bytes,
    };
    let expected = file_bytes
        .get(usize::from(*position_byte)..)
        .and_then(|block_start| BlockHeader::decode(&mut ByteReader::new(block_start)).ok())
        .map_or(BlockHash::from_hash(Hash256::ZERO), |header| {
            header.block_hash()
        });
    if let Ok(block_bytes) = files.read_block(block_position, &expected) {
        let header = BlockHeader::decode(&mut ByteReader::new(&block_bytes));
        let read_hash = header.map(|decoded| decoded.block_hash()).ok();
        assert_eq!(
            read_hash,
            Some(expected),
            "a block read back is the one asked for"
        );
    }
    let undo_position = UndoPosition {
        file_number: 0,
        data_offset_bytes: u64::from(data_offset_bytes),
    };
    // Only the absence of a panic is checked here: any verdict is acceptable.
    let _verdict_only = files.read_undo(undo_position, &expected);
    let compact_format = RecordFormat {
        encoding: DirectoryEncoding::Compact,
        ..format
    };
    let compact_files = BlockFiles::new(&directory, compact_format, BTreeMap::new(), None);
    if let Ok(block_bytes) = compact_files.read_block(block_position, &expected) {
        let header = BlockHeader::decode(&mut ByteReader::new(&block_bytes));
        let read_hash = header.map(|decoded| decoded.block_hash()).ok();
        assert_eq!(
            read_hash,
            Some(expected),
            "a compact block read back is the one asked for"
        );
    }
    // Whatever the bytes say, only the absence of a panic is checked.
    let _compact_verdict_only = compact_files.read_undo(undo_position, &expected);
    // A scratch directory left behind fails nothing: the system's temporary space is cleaned
    // anyway.
    let _left_behind = std::fs::remove_dir_all(&directory);
});
