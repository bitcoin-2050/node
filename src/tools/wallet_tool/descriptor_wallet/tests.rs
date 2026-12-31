//! Tests of the reader of the wallet file.

use super::{DescriptorWalletError, is_descriptor_wallet_of, read_descriptor_wallet};
use crate::wallet::storage::dump::{DumpFormat, write_dump_in_order};

const DESCRIPTOR_WALLET: &[u8] = include_bytes!("../../../../tests/data/wallets/descriptor.sqlite");
const KNOWN_DUMP: &str = include_str!("../../../../tests/data/wallets/descriptor.dump");
/// Regtest's message start, which the node writes as the file's application id.
const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];

#[test]
fn passing_the_file_reads_with_every_record() {
    let wallet = read_descriptor_wallet(DESCRIPTOR_WALLET).unwrap();
    let dump_record_lines = KNOWN_DUMP.lines().count() - 3;
    assert_eq!(wallet.records.len(), dump_record_lines);
    assert_eq!(wallet.records[0].0, b"\x07version".to_vec());
}

#[test]
fn breaking_files_that_are_not_or_no_longer_descriptor_wallets_are_refused() {
    assert_eq!(
        read_descriptor_wallet(b"not a database"),
        Err(DescriptorWalletError::NotADescriptorWallet)
    );
    let mut bad_page_size = DESCRIPTOR_WALLET.to_vec();
    bad_page_size[16] = 0x03;
    bad_page_size[17] = 0x00;
    assert_eq!(
        read_descriptor_wallet(&bad_page_size),
        Err(DescriptorWalletError::BadHeader("page size"))
    );
    let truncated = &DESCRIPTOR_WALLET[..4096 + 100];
    assert!(matches!(
        read_descriptor_wallet(truncated),
        Err(DescriptorWalletError::Corrupt(_))
    ));
    let mut wrong_page_type = DESCRIPTOR_WALLET.to_vec();
    wrong_page_type[100] = 0x02;
    assert_eq!(
        read_descriptor_wallet(&wrong_page_type),
        Err(DescriptorWalletError::Corrupt(
            "a table page of another type"
        ))
    );
}

#[test]
fn neutral_another_networks_file_is_not_recognised_as_this_ones() {
    assert!(is_descriptor_wallet_of(DESCRIPTOR_WALLET, REGTEST_MAGIC));
    assert!(!is_descriptor_wallet_of(
        DESCRIPTOR_WALLET,
        [0x1c, 0x16, 0x3f, 0x28]
    ));
    assert!(!is_descriptor_wallet_of(
        &DESCRIPTOR_WALLET[..511],
        REGTEST_MAGIC
    ));
}

#[test]
fn inverse_the_records_in_rowid_order_give_the_known_dump() {
    let wallet = read_descriptor_wallet(DESCRIPTOR_WALLET).unwrap();
    let dump = write_dump_in_order(
        DumpFormat::Descriptor,
        wallet
            .records
            .iter()
            .map(|(key, value)| (key.as_slice(), value.as_slice())),
    );
    assert_eq!(dump, KNOWN_DUMP);
}

#[test]
fn derived_the_header_carries_the_network_and_the_schema_version() {
    let wallet = read_descriptor_wallet(DESCRIPTOR_WALLET).unwrap();
    assert_eq!(wallet.application_id, u32::from_be_bytes(REGTEST_MAGIC));
    assert_eq!(wallet.user_version, 0);
}
