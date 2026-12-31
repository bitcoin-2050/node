//! A legacy wallet written by the library that made such files.

use std::fmt::Write;

use sha2::{Digest, Sha256};

use bitcoin2050::tools::wallet_tool::legacy_wallet::{
    LegacyWalletError, WalletRecord, read_wallet_records,
};
use bitcoin2050::wallet::storage::dump::{DumpError, DumpFormat, DumpReader, write_dump_in_order};

/// A wallet file in the oldest format.
const WALLET_FILE: &[u8] = include_bytes!("data/wallets/legacy.wallet");
/// Its records.
const KNOWN_DUMP: &str = include_str!("data/wallets/legacy.dump");
/// The SHA-256 of the two files.
const WALLET_SHA256_HEX: &str = "429a626b57cbede8da340c9f6c1811065846103bc4290b1d32921764696db9aa";
const DUMP_SHA256_HEX: &str = "a28b1a56fbaddbf69e1046e780e594d3b439fda28572c66aa3b61fcfc1505a49";
/// The records the wallet holds.
const RECORD_COUNT: usize = 97;
/// The bytes of the long address-book label that goes on an overflow page, with the one byte of its
/// length before it (a compact size of three bytes for 3,000).
const LONG_LABEL_VALUE_BYTES: usize = 3_000 + 3;
/// Where a metadata page keeps its page size.
const PAGE_SIZE_OFFSET: usize = 20;
/// The last of the file's 13 pages.
const LAST_PAGE: u32 = 12;

/// The wallet's records, read by the node.
fn our_records() -> Vec<WalletRecord> {
    read_wallet_records(WALLET_FILE).unwrap()
}

/// The dump of `records`, a legacy wallet's.
fn legacy_dump_of(records: &[WalletRecord]) -> String {
    write_dump_in_order(
        DumpFormat::LegacyWallet,
        records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

#[test]
fn passing_the_dump_of_the_records_read_is_the_known_dump_byte_for_byte() {
    let records = our_records();

    let dump = legacy_dump_of(&records);

    assert_eq!(records.len(), RECORD_COUNT);
    assert_eq!(dump, KNOWN_DUMP);
}

/// The file cut after its first page no longer ends at the last page its metadata names: refused
/// before any tree is read.
#[test]
fn breaking_the_file_cut_after_its_first_page_is_refused_by_its_last_page() {
    let page_size_bytes: [u8; 4] = WALLET_FILE[PAGE_SIZE_OFFSET..PAGE_SIZE_OFFSET + 4]
        .try_into()
        .unwrap();
    let page_size = usize::try_from(u32::from_le_bytes(page_size_bytes)).unwrap();

    let refused = read_wallet_records(&WALLET_FILE[..page_size]);

    assert_eq!(
        refused,
        Err(LegacyWalletError::LastPageMismatch {
            recorded: LAST_PAGE,
            expected: 0
        })
    );
}

/// Reading the same bytes again gives the same records, in key order.
#[test]
fn neutral_reading_the_file_again_gives_the_same_records_in_key_order() {
    let first = our_records();

    let second = our_records();

    assert_eq!(first, second);
    assert!(first.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

/// The other direction of `dump`: `createfromdump` refuses a legacy dump, and the node's with
/// the message; the same records as a descriptor dump read back.
#[test]
fn inverse_a_legacy_dump_is_refused_back_and_its_descriptor_twin_reads() {
    let records = our_records();
    let descriptor_dump = write_dump_in_order(
        DumpFormat::Descriptor,
        records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    );

    let refused = DumpReader::new(KNOWN_DUMP.as_bytes()).read_header();
    let mut reader = DumpReader::new(descriptor_dump.as_bytes());
    reader.read_header().unwrap();

    let message = "Error: Dumpfile specifies an unsupported database format (bdb). Only dumps of descriptor wallets are supported";
    assert_eq!(
        refused,
        Err(DumpError {
            message: message.to_owned()
        })
    );
    assert_eq!(reader.read_records().unwrap(), records);
}

/// The vector is the one its record describes, and it reaches every kind of page the reader reads:
/// the long label's value came back whole from its overflow page.
#[test]
fn derived_the_vector_is_the_recorded_one_and_its_long_value_read_whole() {
    let records = our_records();

    assert_eq!(sha256_hex(WALLET_FILE), WALLET_SHA256_HEX);
    assert_eq!(sha256_hex(KNOWN_DUMP.as_bytes()), DUMP_SHA256_HEX);
    let longest_value = records.iter().map(|(_, value)| value.len()).max().unwrap();
    assert_eq!(longest_value, LONG_LABEL_VALUE_BYTES);
}

/// The damaged copy of the vector on which the fuzzer found the reader giving records out of key
/// order: it reads.
const FUZZ_0019_FILE: &[u8] = include_bytes!("data/wallets/legacy-leaves-out-of-order.wallet");

#[test]
fn derived_the_copy_the_fuzzer_damaged_reads_in_key_order_each_time() {
    let records = read_wallet_records(FUZZ_0019_FILE).unwrap();

    for pair in records.windows(2) {
        assert!(pair[0].0 < pair[1].0, "strictly in key order");
    }
    assert_eq!(read_wallet_records(FUZZ_0019_FILE).unwrap(), records);
    assert_eq!(records.len(), RECORD_COUNT);
}
