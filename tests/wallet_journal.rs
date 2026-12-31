//! A wallet's journal opened again and again between its writes holds what a plain table holds.

#[path = "../src/test_folders.rs"]
mod test_folders;

use std::collections::BTreeMap;
use std::path::PathBuf;

use bitcoin2050::wallet::storage::log_file::LogFileStore;
use bitcoin2050::wallet::storage::{RecordBatch, WalletStore};
use bitcoin2050_block_files::NetworkMagic;

type Records = BTreeMap<Vec<u8>, Vec<u8>>;

const SEEDS: [u64; 3] = [0x30, 0x3030, 0x0030_3030];
const STEPS: u32 = 400;
/// Few keys, so that most writes replace a value and the journal outgrows its records.
const KEYS: u64 = 12;
const LARGEST_VALUE_BYTES: u64 = 120_000;
/// One step in so many opens the journal again, or erases instead of writing.
const OPENING_RATE: u64 = 7;
const ERASURE_RATE: u64 = 9;

/// A fixed sequence of numbers (Marsaglia's xorshift64).
struct Draw(u64);

impl Draw {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }

    fn batch(&mut self) -> RecordBatch {
        let mut batch = RecordBatch::new();
        for _ in 0..=self.below(3) {
            let key = format!("key {}", self.below(KEYS)).into_bytes();
            if self.below(ERASURE_RATE) == 0 {
                batch.erase(key);
                continue;
            }
            let length = usize::try_from(self.below(LARGEST_VALUE_BYTES)).unwrap();
            let fill_byte = u8::try_from(self.below(256)).unwrap();
            batch.put(key, vec![fill_byte; length]);
        }
        batch
    }
}

fn journal_path(name: &str) -> PathBuf {
    let directory =
        test_folders::own_folder().join(format!("journal-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory.join("wallet.dat")
}

fn size_of(path: &PathBuf) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

#[test]
fn derived_a_journal_opened_between_its_writes_holds_what_a_table_holds() {
    for seed in SEEDS {
        let path = journal_path(&seed.to_string());
        let mut draw = Draw(seed);
        let mut expected = Records::new();
        let mut journal = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
        let mut rewritten_count = 0_u32;
        for step in 0..STEPS {
            let batch = draw.batch();
            batch.apply_to(&mut expected);
            journal.apply(&batch).unwrap();
            if draw.below(OPENING_RATE) != 0 {
                continue;
            }
            drop(journal);
            let bytes_before = size_of(&path);
            journal = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
            rewritten_count += u32::from(size_of(&path) < bytes_before);
            assert_eq!(journal.torn_bytes(), 0, "seed {seed}, step {step}");
            assert!(journal.records() == &expected, "seed {seed}, step {step}");
        }
        // Without it, the test would not have met what it is about.
        assert!(rewritten_count > 3, "seed {seed}: {rewritten_count}");
    }
}

/// The write that follows the rewriting is the one that covered the header.
#[test]
fn breaking_the_first_write_after_a_rewriting_is_there_at_the_next_opening() {
    let path = journal_path("first-write");
    let mut grown = LogFileStore::create(&path, NetworkMagic::REGTEST).unwrap();
    for fill_byte in 0..40_u8 {
        let mut batch = RecordBatch::new();
        batch.put(b"seed".to_vec(), vec![fill_byte; 100_000]);
        grown.apply(&batch).unwrap();
    }
    drop(grown);
    let bytes_before = size_of(&path);
    let mut rewritten = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();
    assert!(size_of(&path) < bytes_before);
    let mut batch = RecordBatch::new();
    batch.put(b"address".to_vec(), b"one".to_vec());
    rewritten.apply(&batch).unwrap();
    drop(rewritten);

    let reopened = LogFileStore::open(&path, NetworkMagic::REGTEST).unwrap();

    let expected = Records::from([
        (b"address".to_vec(), b"one".to_vec()),
        (b"seed".to_vec(), vec![39; 100_000]),
    ]);
    // Compared without printing: a value is of a hundred thousand bytes.
    let holds_both = reopened.records() == &expected;
    assert!(holds_both, "{} records", reopened.records().len());
}
