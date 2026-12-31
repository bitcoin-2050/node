//! Damaged legacy wallets are refused with their reason, and a valid file reads.

use super::*;

/// The page size of the files built here, the smallest.
const PAGE: usize = 512;

/// The byte order a file is built in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder {
    Little,
    Big,
}

/// An item of a leaf built here.
#[derive(Debug, Clone, Copy)]
enum TestItem<'bytes> {
    Data(&'bytes [u8]),
    Overflow { first_page: u32, total_length: u32 },
}

fn put_u32(page: &mut [u8], offset: usize, value: u32, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    page[offset..offset + 4].copy_from_slice(&bytes);
}

fn put_u16(page: &mut [u8], offset: usize, value: u16, order: ByteOrder) {
    let bytes = match order {
        ByteOrder::Little => value.to_le_bytes(),
        ByteOrder::Big => value.to_be_bytes(),
    };
    page[offset..offset + 2].copy_from_slice(&bytes);
}

/// A page whose log was reset, holding its own `number`.
fn blank_page(number: u32, order: ByteOrder) -> Vec<u8> {
    let mut page = vec![0_u8; PAGE];
    put_u32(&mut page, LOG_FILE_OFFSET, RESET_LOG_FILE, order);
    put_u32(&mut page, LOG_OFFSET_OFFSET, RESET_LOG_OFFSET, order);
    put_u32(&mut page, PAGE_NUMBER_OFFSET, number, order);
    page
}

fn metadata_page(number: u32, root: u32, last_page: u32, order: ByteOrder) -> Vec<u8> {
    let mut page = blank_page(number, order);
    put_u32(&mut page, MAGIC_OFFSET, BTREE_MAGIC, order);
    put_u32(&mut page, VERSION_OFFSET, SUPPORTED_VERSION, order);
    put_u32(
        &mut page,
        PAGE_SIZE_OFFSET,
        u32::try_from(PAGE).unwrap(),
        order,
    );
    page[TYPE_OFFSET] = BTREE_METADATA_PAGE;
    put_u32(&mut page, FLAGS_OFFSET, SUBDATABASES_FLAG, order);
    put_u32(&mut page, LAST_PAGE_OFFSET, last_page, order);
    put_u32(&mut page, ROOT_OFFSET, root, order);
    page
}

/// A data page's header: its number, level, type and number of items.
fn data_page(number: u32, level: u8, page_type: u8, entries: usize, order: ByteOrder) -> Vec<u8> {
    let mut page = blank_page(number, order);
    put_u16(
        &mut page,
        ENTRIES_OFFSET,
        u16::try_from(entries).unwrap(),
        order,
    );
    page[LEVEL_OFFSET] = level;
    page[TYPE_OFFSET] = page_type;
    page
}

/// Writes `item` (its header and content) before `end`, and its offset at `index` of the table;
/// where it starts.
fn put_item(page: &mut [u8], index: usize, end: usize, item: &[u8], order: ByteOrder) -> usize {
    let start = end - item.len();
    page[start..end].copy_from_slice(item);
    put_u16(
        page,
        PAGE_HEADER_BYTES + index * 2,
        u16::try_from(start).unwrap(),
        order,
    );
    start
}

/// A leaf page at level 1 holding `items`, packed from the page's end.
fn leaf_page_of(number: u32, items: &[TestItem<'_>], order: ByteOrder) -> Vec<u8> {
    let mut page = data_page(number, LEAF_LEVEL, LEAF_PAGE, items.len(), order);
    let mut end = PAGE;
    for (index, item) in items.iter().enumerate() {
        let mut encoded = vec![0_u8; ITEM_HEADER_BYTES];
        match item {
            TestItem::Data(bytes) => {
                put_u16(&mut encoded, 0, u16::try_from(bytes.len()).unwrap(), order);
                encoded[2] = KEY_DATA_ITEM;
                encoded.extend_from_slice(bytes);
            }
            TestItem::Overflow {
                first_page,
                total_length,
            } => {
                encoded[2] = OVERFLOW_ITEM;
                encoded.resize(ITEM_HEADER_BYTES + OVERFLOW_ITEM_BYTES, 0);
                put_u32(&mut encoded, ITEM_PAGE_OFFSET, *first_page, order);
                put_u32(&mut encoded, ITEM_LENGTH_OFFSET, *total_length, order);
            }
        }
        end = put_item(&mut page, index, end, &encoded, order);
    }
    page
}

fn leaf_page(number: u32, items: &[&[u8]], order: ByteOrder) -> Vec<u8> {
    let data_items: Vec<TestItem<'_>> = items.iter().map(|bytes| TestItem::Data(bytes)).collect();
    leaf_page_of(number, &data_items, order)
}

/// An internal page at `level` pointing to `children`, in key order, with empty keys.
fn internal_page(number: u32, level: u8, children: &[u32], order: ByteOrder) -> Vec<u8> {
    let mut page = data_page(number, level, INTERNAL_PAGE, children.len(), order);
    let mut end = PAGE;
    for (index, child) in children.iter().enumerate() {
        let mut encoded = vec![0_u8; ITEM_HEADER_BYTES + INTERNAL_ITEM_FIXED_BYTES];
        encoded[2] = KEY_DATA_ITEM;
        put_u32(&mut encoded, ITEM_PAGE_OFFSET, *child, order);
        end = put_item(&mut page, index, end, &encoded, order);
    }
    page
}

/// An overflow page at level 0 holding `data`, followed by `next_page` (0 for none).
fn overflow_page(number: u32, next_page: u32, data: &[u8]) -> Vec<u8> {
    let order = ByteOrder::Little;
    let mut page = data_page(number, OVERFLOW_LEVEL, OVERFLOW_PAGE, 1, order);
    put_u32(&mut page, NEXT_PAGE_OFFSET, next_page, order);
    put_u16(
        &mut page,
        FREE_OFFSET_OFFSET,
        u16::try_from(data.len()).unwrap(),
        order,
    );
    page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + data.len()].copy_from_slice(data);
    page
}

/// The master metadata (page 0) and its root naming `main` at page 2 (page 1), for a file whose
/// last page is `last_page`.
fn master_pages(last_page: u32, order: ByteOrder) -> Vec<u8> {
    let mut file = metadata_page(0, 1, last_page, order);
    file.extend(leaf_page(
        1,
        &[MAIN_DATABASE_NAME, &2_u32.to_be_bytes()],
        order,
    ));
    file
}

/// A wallet file in `order`: the master pages, `main`'s metadata (page 2) and its leaf of `records`
/// (page 3).
fn wallet_file_in(records: &[&[u8]], order: ByteOrder) -> Vec<u8> {
    let mut file = master_pages(3, order);
    file.extend(metadata_page(2, 3, 3, order));
    file.extend(leaf_page(3, records, order));
    file
}

fn wallet_file(records: &[&[u8]]) -> Vec<u8> {
    wallet_file_in(records, ByteOrder::Little)
}

/// A wallet file whose `main` tree is an internal page (page 3) over `children`, the leaves
/// `first_leaf` (page 4) and `second_leaf` (page 5).
fn two_leaf_wallet_file(children: &[u32], first_leaf: &[&[u8]], second_leaf: &[&[u8]]) -> Vec<u8> {
    let order = ByteOrder::Little;
    let mut file = master_pages(5, order);
    file.extend(metadata_page(2, 3, 5, order));
    file.extend(internal_page(3, 2, children, order));
    file.extend(leaf_page(4, first_leaf, order));
    file.extend(leaf_page(5, second_leaf, order));
    file
}

/// A wallet file whose record `key` has its value on the overflow pages from page 4, `total_length`
/// bytes announced, the pages `overflow` following `main`'s leaf.
fn overflow_wallet_file(total_length: u32, overflow: &[Vec<u8>]) -> Vec<u8> {
    let order = ByteOrder::Little;
    let last_page = 3 + u32::try_from(overflow.len()).unwrap();
    let mut file = master_pages(last_page, order);
    file.extend(metadata_page(2, 3, last_page, order));
    let items = [
        TestItem::Data(b"key"),
        TestItem::Overflow {
            first_page: 4,
            total_length,
        },
    ];
    file.extend(leaf_page_of(3, &items, order));
    for page in overflow {
        file.extend(page);
    }
    file
}

/// Marks deleted the item at `index` of the little-endian page `page_number`.
fn delete_item(file: &mut [u8], page_number: usize, index: usize) {
    let page_start = page_number * PAGE;
    let slot = page_start + PAGE_HEADER_BYTES + index * 2;
    let offset = usize::from(u16::from_le_bytes([file[slot], file[slot + 1]]));
    file[page_start + offset + 2] |= DELETED_FLAG;
}

/// Sets the little-endian field at `offset` of page `page_number`.
fn set_u32(file: &mut [u8], page_number: usize, offset: usize, value: u32) {
    let start = page_number * PAGE + offset;
    file[start..start + 4].copy_from_slice(&value.to_le_bytes());
}

fn records(pairs: &[(&[u8], &[u8])]) -> Vec<WalletRecord> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_vec(), value.to_vec()))
        .collect()
}

#[test]
fn passing_the_main_database_s_records_read_in_order() {
    let file = wallet_file(&[b"key1", b"value1", b"key2", b"value2"]);

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key1", b"value1"), (b"key2", b"value2")]));
}

/// A leaf out of key order, as the fuzzer made one, reads in key order.
#[test]
fn passing_a_leaf_out_of_key_order_reads_in_key_order() {
    let file = wallet_file(&[b"key2", b"value2", b"key1", b"value1"]);

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key1", b"value1"), (b"key2", b"value2")]));
}

/// A value on two overflow pages reads whole.
#[test]
fn passing_a_value_on_overflow_pages_reads_whole() {
    let file = overflow_wallet_file(
        7,
        &[overflow_page(4, 5, b"long"), overflow_page(5, 0, b"val")],
    );

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key", b"longval")]));
}

#[test]
fn breaking_a_file_without_the_btree_magic_is_refused() {
    let file = vec![0_u8; PAGE];

    assert_eq!(read_wallet_records(&file), Err(LegacyWalletError::NotBtree));
}

/// A leaf listing an odd number of items is refused with its page: a record is a key and a value.
#[test]
fn breaking_a_leaf_listing_an_odd_number_of_items_is_refused() {
    let file = wallet_file(&[b"key1", b"value1", b"key2"]);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnpairedKey { page: 3 })
    );
}

#[test]
fn breaking_metadata_of_another_version_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 2, VERSION_OFFSET, 8);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnsupportedVersion(8))
    );
}

#[test]
fn breaking_metadata_with_other_flags_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 0, FLAGS_OFFSET, SUBDATABASES_FLAG | 1);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnsupportedFlags(0x21))
    );
}

#[test]
fn breaking_an_encrypted_file_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[2 * PAGE + ENCRYPTION_OFFSET] = 1;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::Encrypted)
    );
}

#[test]
fn breaking_a_page_holding_another_number_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 3, PAGE_NUMBER_OFFSET, 9);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::PageNumberMismatch { page: 3, found: 9 })
    );
}

/// A file cut, or grown, past the last page its metadata names is refused.
#[test]
fn breaking_a_last_page_other_than_the_files_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file.extend(blank_page(4, ByteOrder::Little));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::LastPageMismatch {
            recorded: 3,
            expected: 4
        })
    );
}

/// A page whose log was not reset needs the log files the node does not read.
#[test]
fn breaking_a_page_whose_log_was_not_reset_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 3, LOG_OFFSET_OFFSET, 2);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::LogNotReset { page: 3 })
    );
}

#[test]
fn breaking_a_master_root_of_four_items_is_refused() {
    let order = ByteOrder::Little;
    let mut file = metadata_page(0, 1, 3, order);
    let root_items: [&[u8]; 4] = [MAIN_DATABASE_NAME, &2_u32.to_be_bytes(), b"x", b"y"];
    file.extend(leaf_page(1, &root_items, order));
    file.extend(metadata_page(2, 3, 3, order));
    file.extend(leaf_page(3, &[b"key", b"value"], order));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::OuterRootItems(4))
    );
}

#[test]
fn breaking_main_past_the_last_page_is_refused() {
    let order = ByteOrder::Little;
    let mut file = metadata_page(0, 1, 1, order);
    file.extend(leaf_page(
        1,
        &[MAIN_DATABASE_NAME, &7_u32.to_be_bytes()],
        order,
    ));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::MainPagePastEnd {
            page: 7,
            last_page: 1
        })
    );
}

#[test]
fn breaking_a_leaf_not_at_level_one_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[3 * PAGE + LEVEL_OFFSET] = 2;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadLevel {
            page: 3,
            level: 2,
            rule: LevelRule::Leaf
        })
    );
}

/// An internal page at level 3 gives its children level 2: a leaf at level 1 under it is refused.
#[test]
fn breaking_a_child_not_at_the_level_its_parent_gives_is_refused() {
    let mut file = two_leaf_wallet_file(&[4, 5], &[b"key1", b"one"], &[b"key2", b"two"]);
    file[3 * PAGE + LEVEL_OFFSET] = 3;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadLevel {
            page: 5,
            level: 1,
            rule: LevelRule::Parent
        })
    );
}

/// An item whose offset points back into the page's table of offsets is refused ("Data record
/// position not in page").
#[test]
fn breaking_an_item_pointing_into_the_offset_table_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    let slot = 3 * PAGE + PAGE_HEADER_BYTES;
    file[slot..slot + 2].copy_from_slice(&u16::try_from(PAGE_HEADER_BYTES).unwrap().to_le_bytes());

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadItem {
            page: 3,
            fault: ItemFault::PositionInOffsetTable
        })
    );
}

/// An item of an unknown type is refused, deleted or not
#[test]
fn breaking_an_item_of_unknown_type_is_refused_even_deleted() {
    let mut file = wallet_file(&[b"key", b"value", b"gone", b"value"]);
    let slot = 3 * PAGE + PAGE_HEADER_BYTES + 2 * 2;
    let offset = usize::from(u16::from_le_bytes([file[slot], file[slot + 1]]));
    file[3 * PAGE + offset + 2] = DELETED_FLAG | 2;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadItem {
            page: 3,
            fault: ItemFault::UnknownType
        })
    );
}

/// An overflow item longer than every page of the file but the metadata could hold is refused
/// before any page is read ("Overflow record has an impossible length").
#[test]
fn breaking_an_overflow_item_longer_than_the_file_is_refused() {
    let file = overflow_wallet_file(u32::MAX, &[overflow_page(4, 0, b"data")]);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::OverflowLongerThanFile {
            page: 4,
            total_length: u32::MAX
        })
    );
}

#[test]
fn breaking_overflow_pages_holding_more_than_stated_are_refused() {
    let file = overflow_wallet_file(
        5,
        &[overflow_page(4, 5, b"long"), overflow_page(5, 0, b"val")],
    );

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::OverflowLongerThanStated { page: 5 })
    );
}

/// An overflow chain that comes back to its page, holding no data, would keep the reader for ever:
/// it is refused.
#[test]
fn breaking_an_overflow_chain_coming_back_is_refused() {
    let file = overflow_wallet_file(4, &[overflow_page(4, 4, b"")]);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::OverflowChainLoops { page: 4 })
    );
}

#[test]
fn neutral_a_deleted_item_is_left_out() {
    let mut file = wallet_file(&[b"key1", b"value1", b"gone", b"value"]);
    delete_item(&mut file, 3, 2);
    delete_item(&mut file, 3, 3);

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key1", b"value1")]));
}

/// A key whose value is deleted is dropped, the records before it unchanged.
#[test]
fn neutral_a_key_whose_value_is_deleted_is_dropped() {
    let mut file = wallet_file(&[b"key1", b"value1", b"key2", b"value2"]);
    delete_item(&mut file, 3, 3);

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key1", b"value1")]));
}

/// A leaf named twice by its parent gives its records once: what the table keeps when the node
/// reads it twice.
#[test]
fn neutral_a_page_reached_twice_at_its_level_gives_its_records_once() {
    let twice = two_leaf_wallet_file(&[4, 4], &[b"key1", b"one"], &[b"key2", b"two"]);

    let read = read_wallet_records(&twice).unwrap();

    assert_eq!(read, records(&[(b"key1", b"one")]));
}

#[test]
fn breaking_a_master_root_naming_another_subdatabase_is_refused() {
    let order = ByteOrder::Little;
    let mut file = metadata_page(0, 1, 3, order);
    file.extend(leaf_page(1, &[b"other", &2_u32.to_be_bytes()], order));
    file.extend(metadata_page(2, 3, 3, order));
    file.extend(leaf_page(3, &[b"key", b"value"], order));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::SubdatabaseName)
    );
}

/// A key read twice keeps the first value read.
#[test]
fn inverse_a_repeated_key_keeps_the_first_value_read() {
    let file = wallet_file(&[b"key1", b"first", b"key1", b"second"]);

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key1", b"first")]));
}

/// The same file written in the other byte order reads the same records; `main`'s page number stays
/// big-endian in both.
#[test]
fn inverse_the_file_in_the_other_byte_order_reads_the_same_records() {
    let items: [&[u8]; 4] = [b"key2", b"value2", b"key1", b"value1"];
    let little = wallet_file_in(&items, ByteOrder::Little);
    let big = wallet_file_in(&items, ByteOrder::Big);

    let from_little = read_wallet_records(&little).unwrap();
    let from_big = read_wallet_records(&big).unwrap();

    assert_ne!(little, big);
    assert_eq!(from_big, from_little);
}

/// The node walks the last child first: of a key in two leaves, the second leaf's value stays; a
/// deleted child is not walked.
#[test]
fn derived_the_last_child_is_read_first_and_a_deleted_child_is_skipped() {
    let first_leaf: [&[u8]; 4] = [b"key1", b"first", b"key3", b"third"];
    let second_leaf: [&[u8]; 4] = [b"key1", b"second", b"key2", b"two"];
    let file = two_leaf_wallet_file(&[4, 5], &first_leaf, &second_leaf);
    let mut without_second = file.clone();
    delete_item(&mut without_second, 3, 1);

    let read = read_wallet_records(&file).unwrap();
    let first_leaf_records = read_wallet_records(&without_second).unwrap();

    assert_eq!(
        read,
        records(&[(b"key1", b"second"), (b"key2", b"two"), (b"key3", b"third")])
    );
    assert_eq!(
        first_leaf_records,
        records(&[(b"key1", b"first"), (b"key3", b"third")])
    );
}

#[test]
fn derived_a_root_past_the_file_is_refused_as_truncated() {
    let file = metadata_page(0, 40, 0, ByteOrder::Little);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::Truncated)
    );
}

/// The offset of item `index` of the little-endian page `page_number`, in `file`.
fn item_offset(file: &[u8], page_number: usize, index: usize) -> usize {
    let slot = page_number * PAGE + PAGE_HEADER_BYTES + index * 2;
    usize::from(u16::from_le_bytes([file[slot], file[slot + 1]]))
}

/// A metadata page holding another page's number is refused before its magic is read.
#[test]
fn breaking_a_metadata_page_holding_another_number_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 0, PAGE_NUMBER_OFFSET, 5);
    set_u32(&mut file, 0, MAGIC_OFFSET, 0);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::PageNumberMismatch { page: 0, found: 5 })
    );
}

#[test]
fn breaking_a_page_size_out_of_range_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 0, PAGE_SIZE_OFFSET, 1_000);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadPageSize(1_000))
    );
}

#[test]
fn breaking_a_metadata_page_of_another_type_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[2 * PAGE + TYPE_OFFSET] = LEAF_PAGE;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnexpectedPageType {
            page: 2,
            page_type: LEAF_PAGE,
            role: PageRole::Metadata
        })
    );
}

#[test]
fn breaking_an_outer_root_that_is_not_a_leaf_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[PAGE + TYPE_OFFSET] = INTERNAL_PAGE;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnexpectedPageType {
            page: 1,
            page_type: INTERNAL_PAGE,
            role: PageRole::OuterRoot
        })
    );
}

#[test]
fn breaking_a_main_page_number_of_another_length_is_refused() {
    let order = ByteOrder::Little;
    let mut file = metadata_page(0, 1, 3, order);
    file.extend(leaf_page(1, &[MAIN_DATABASE_NAME, &[0, 0, 2]], order));
    file.extend(metadata_page(2, 3, 3, order));
    file.extend(leaf_page(3, &[b"key", b"value"], order));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::SubdatabasePageNumberLength { length: 3 })
    );
}

#[test]
fn breaking_main_metadata_of_another_page_size_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 2, PAGE_SIZE_OFFSET, 1_024);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::MainPageSizeMismatch {
            found: 1_024,
            expected: 512
        })
    );
}

#[test]
fn breaking_main_last_page_past_the_files_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    set_u32(&mut file, 2, LAST_PAGE_OFFSET, 9);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::MainLastPagePastEnd {
            main_last_page: 9,
            last_page: 3
        })
    );
}

#[test]
fn breaking_an_encrypted_master_database_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[ENCRYPTION_OFFSET] = 1;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::Encrypted)
    );
}

#[test]
fn breaking_an_internal_item_pointing_into_the_offset_table_is_refused() {
    let mut file = two_leaf_wallet_file(&[4, 5], &[b"key1", b"one"], &[b"key2", b"two"]);
    let slot = 3 * PAGE + PAGE_HEADER_BYTES;
    let into_table = u16::try_from(PAGE_HEADER_BYTES).unwrap();
    file[slot..slot + 2].copy_from_slice(&into_table.to_le_bytes());

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadItem {
            page: 3,
            fault: ItemFault::PositionInOffsetTable
        })
    );
}

#[test]
fn breaking_an_internal_item_of_unknown_type_is_refused() {
    let mut file = two_leaf_wallet_file(&[4, 5], &[b"key1", b"one"], &[b"key2", b"two"]);
    let offset = item_offset(&file, 3, 0);
    file[3 * PAGE + offset + ITEM_TYPE_OFFSET] = OVERFLOW_ITEM;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadItem {
            page: 3,
            fault: ItemFault::UnknownType
        })
    );
}

/// An overflow chain that reaches a page of another type is refused ("Bad overflow record page
/// type").
#[test]
fn breaking_an_overflow_chain_reaching_a_leaf_is_refused() {
    let file = overflow_wallet_file(4, &[overflow_page(4, 3, b"long")]);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnexpectedPageType {
            page: 3,
            page_type: LEAF_PAGE,
            role: PageRole::OverflowPage
        })
    );
}

#[test]
fn breaking_a_tree_page_of_unknown_type_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    file[3 * PAGE + TYPE_OFFSET] = 13;

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::UnexpectedPageType {
            page: 3,
            page_type: 13,
            role: PageRole::TreePage
        })
    );
}

#[test]
fn breaking_an_overflow_page_not_at_level_zero_is_refused() {
    let mut overflow = overflow_page(4, 0, b"data");
    overflow[LEVEL_OFFSET] = LEAF_LEVEL;
    let file = overflow_wallet_file(4, &[overflow]);

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadLevel {
            page: 4,
            level: LEAF_LEVEL,
            rule: LevelRule::PageKind
        })
    );
}

/// An item running past the end of its page is refused, where the stream would read on into the
/// next page.
#[test]
fn breaking_an_item_running_past_its_page_is_refused() {
    let mut file = wallet_file(&[b"key", b"value"]);
    let offset = item_offset(&file, 3, 1);
    let page_start = 3 * PAGE;
    let past_page = u16::try_from(PAGE).unwrap();
    file[page_start + offset..page_start + offset + 2].copy_from_slice(&past_page.to_le_bytes());

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::BadItem {
            page: 3,
            fault: ItemFault::PastPageEnd
        })
    );
}

/// Two items naming one overflow chain are refused at its first page read again: the records never
/// hold more bytes than the file.
#[test]
fn breaking_items_sharing_one_overflow_chain_are_refused() {
    let order = ByteOrder::Little;
    let mut file = master_pages(4, order);
    file.extend(metadata_page(2, 3, 4, order));
    let shared = TestItem::Overflow {
        first_page: 4,
        total_length: 4,
    };
    let items = [
        TestItem::Data(b"key1"),
        shared,
        TestItem::Data(b"key2"),
        shared,
    ];
    file.extend(leaf_page_of(3, &items, order));
    file.extend(overflow_page(4, 0, b"long"));

    assert_eq!(
        read_wallet_records(&file),
        Err(LegacyWalletError::OverflowPageShared { page: 4 })
    );
}

/// `main`'s database in the other byte order than the master's reads; the log sequence numbers of
/// every page are read in page 0's order, so they are written in it.
#[test]
fn neutral_a_tree_in_the_other_byte_order_reads() {
    let mut file = master_pages(3, ByteOrder::Little);
    file.extend(metadata_page(2, 3, 3, ByteOrder::Big));
    file.extend(leaf_page(3, &[b"key", b"value"], ByteOrder::Big));
    for page_number in [2, 3] {
        set_u32(&mut file, page_number, LOG_OFFSET_OFFSET, RESET_LOG_OFFSET);
    }

    let read = read_wallet_records(&file).unwrap();

    assert_eq!(read, records(&[(b"key", b"value")]));
}

/// The refusals of the file and of its metadata, one of each.
fn file_refusals() -> Vec<LegacyWalletError> {
    let mut refusals = vec![
        LegacyWalletError::Truncated,
        LegacyWalletError::NotBtree,
        LegacyWalletError::BadPageSize(1),
        LegacyWalletError::MainPageSizeMismatch {
            found: 1,
            expected: 2,
        },
        LegacyWalletError::UnsupportedVersion(1),
        LegacyWalletError::UnsupportedFlags(1),
        LegacyWalletError::Encrypted,
        LegacyWalletError::PageNumberMismatch { page: 1, found: 2 },
        LegacyWalletError::LastPageMismatch {
            recorded: 1,
            expected: 2,
        },
        LegacyWalletError::LogNotReset { page: 1 },
        LegacyWalletError::OuterRootItems(1),
        LegacyWalletError::SubdatabaseName,
        LegacyWalletError::SubdatabasePageNumberLength { length: 1 },
        LegacyWalletError::MainPagePastEnd {
            page: 1,
            last_page: 2,
        },
        LegacyWalletError::MainLastPagePastEnd {
            main_last_page: 1,
            last_page: 2,
        },
    ];
    let roles = [
        PageRole::Metadata,
        PageRole::OuterRoot,
        PageRole::TreePage,
        PageRole::OverflowPage,
    ];
    for role in roles {
        refusals.push(LegacyWalletError::UnexpectedPageType {
            page: 1,
            page_type: 2,
            role,
        });
    }
    refusals
}

/// The refusals of `main`'s tree and of its items, one of each.
fn tree_refusals() -> Vec<LegacyWalletError> {
    let mut refusals = vec![
        LegacyWalletError::OverflowChainLoops { page: 1 },
        LegacyWalletError::OverflowPageShared { page: 1 },
        LegacyWalletError::OverflowLongerThanFile {
            page: 1,
            total_length: 2,
        },
        LegacyWalletError::OverflowLongerThanStated { page: 1 },
        LegacyWalletError::UnpairedKey { page: 1 },
    ];
    for rule in [LevelRule::PageKind, LevelRule::Parent, LevelRule::Leaf] {
        refusals.push(LegacyWalletError::BadLevel {
            page: 1,
            level: 2,
            rule,
        });
    }
    let faults = [
        ItemFault::PositionInOffsetTable,
        ItemFault::UnknownType,
        ItemFault::PastPageEnd,
    ];
    for fault in faults {
        refusals.push(LegacyWalletError::BadItem { page: 1, fault });
    }
    refusals
}

/// Each refusal says itself apart: no two of the refusals share a message.
#[test]
fn derived_each_refusal_has_its_own_message() {
    let mut refusals = file_refusals();
    refusals.extend(tree_refusals());

    let messages: std::collections::BTreeSet<String> =
        refusals.iter().map(ToString::to_string).collect();

    assert_eq!(refusals.len(), 30);
    assert_eq!(messages.len(), refusals.len());
}
