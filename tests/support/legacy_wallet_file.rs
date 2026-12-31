//! Makes the file of a legacy wallet: a b-tree of its records, in the format that such wallets had.

use std::collections::BTreeMap;

const PAGE_BYTES: usize = 4096;
const PAGE_HEADER_BYTES: usize = 26;
const BTREE_MAGIC: u32 = 0x0005_3162;
const VERSION: u32 = 9;
const HAS_SUBDATABASES: u32 = 0x20;
const INTERNAL_PAGE: u8 = 3;
const LEAF_PAGE: u8 = 5;
const OVERFLOW_PAGE: u8 = 7;
const METADATA_PAGE: u8 = 9;
const DATA_ITEM: u8 = 1;
const OVERFLOW_ITEM: u8 = 3;
/// A longer item has its bytes on pages of their own.
const MOST_BYTES_ON_A_LEAF: usize = PAGE_BYTES / 4;
/// The pages of the file itself come first: its metadata, the name of its one database, and the metadata of that one.
const DATABASE_PAGE: u32 = 2;
const FIRST_TREE_PAGE: u32 = 3;

fn put_u32(page: &mut [u8], offset: usize, value: u32) {
    page[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u16(page: &mut [u8], offset: usize, value: usize) {
    let value = u16::try_from(value).unwrap();
    page[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn blank_page(number: u32) -> Vec<u8> {
    let mut page = vec![0; PAGE_BYTES];
    put_u32(&mut page, 4, 1); // its log was reset
    put_u32(&mut page, 8, number);
    page
}

fn metadata_page(number: u32, root: u32, last_page: u32) -> Vec<u8> {
    let mut page = blank_page(number);
    put_u32(&mut page, 12, BTREE_MAGIC);
    put_u32(&mut page, 16, VERSION);
    put_u32(&mut page, 20, u32::try_from(PAGE_BYTES).unwrap());
    page[25] = METADATA_PAGE;
    put_u32(&mut page, 32, last_page);
    put_u32(&mut page, 48, HAS_SUBDATABASES);
    put_u32(&mut page, 88, root);
    page
}

/// A page of `items`, each with its header, packed from the end of the page.
fn page_of_items(number: u32, level: u8, page_type: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let mut page = blank_page(number);
    put_u16(&mut page, 20, items.len());
    page[24] = level;
    page[25] = page_type;
    let mut end = PAGE_BYTES;
    for (index, item) in items.iter().enumerate() {
        let start = end - item.len();
        page[start..end].copy_from_slice(item);
        put_u16(&mut page, PAGE_HEADER_BYTES + 2 * index, start);
        end = start;
    }
    page
}

fn data_item(bytes: &[u8]) -> Vec<u8> {
    let mut item = vec![0; 3];
    put_u16(&mut item, 0, bytes.len());
    item[2] = DATA_ITEM;
    item.extend_from_slice(bytes);
    item
}

fn item_naming_a_page(item_type: u8, page: u32, length: usize) -> Vec<u8> {
    let mut item = vec![0; 12];
    item[2] = item_type;
    put_u32(&mut item, 4, page);
    put_u32(&mut item, 8, u32::try_from(length).unwrap());
    item
}

/// The tree of a wallet, its pages numbered as they come.
struct Tree {
    pages: Vec<Vec<u8>>,
    leaves: Vec<u32>,
}

impl Tree {
    fn next_number(&self) -> u32 {
        FIRST_TREE_PAGE + u32::try_from(self.pages.len()).unwrap()
    }

    fn item_of(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.len() <= MOST_BYTES_ON_A_LEAF {
            return data_item(bytes);
        }
        let first_page = self.next_number();
        let parts: Vec<&[u8]> = bytes.chunks(PAGE_BYTES - PAGE_HEADER_BYTES).collect();
        for (index, part) in parts.iter().enumerate() {
            let number = self.next_number();
            let mut page = blank_page(number);
            page[25] = OVERFLOW_PAGE;
            if index + 1 < parts.len() {
                put_u32(&mut page, 16, number + 1);
            }
            put_u16(&mut page, 20, 1);
            put_u16(&mut page, 22, part.len());
            page[PAGE_HEADER_BYTES..PAGE_HEADER_BYTES + part.len()].copy_from_slice(part);
            self.pages.push(page);
        }
        item_naming_a_page(OVERFLOW_ITEM, first_page, bytes.len())
    }

    fn end_leaf(&mut self, items: &mut Vec<Vec<u8>>) {
        let number = self.next_number();
        self.pages.push(page_of_items(number, 1, LEAF_PAGE, items));
        self.leaves.push(number);
        items.clear();
    }

    /// Gives the page to begin with: the only leaf, or one above all of them.
    fn end(&mut self) -> u32 {
        if let [only_leaf] = self.leaves[..] {
            return only_leaf;
        }
        let children = self.leaves.iter();
        let items: Vec<Vec<u8>> = children
            .map(|leaf| item_naming_a_page(DATA_ITEM, *leaf, 0))
            .collect();
        let number = self.next_number();
        self.pages
            .push(page_of_items(number, 2, INTERNAL_PAGE, &items));
        number
    }
}

/// The file of a legacy wallet that has `records`.
pub(crate) fn legacy_wallet_file(records: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    let mut tree = Tree {
        pages: Vec::new(),
        leaves: Vec::new(),
    };
    let mut items: Vec<Vec<u8>> = Vec::new();
    let mut taken_bytes = PAGE_HEADER_BYTES;
    for (key, value) in records {
        let record = [tree.item_of(key), tree.item_of(value)];
        let record_bytes = record.iter().map(|item| item.len() + 2).sum::<usize>();
        if taken_bytes + record_bytes > PAGE_BYTES {
            tree.end_leaf(&mut items);
            taken_bytes = PAGE_HEADER_BYTES;
        }
        taken_bytes += record_bytes;
        items.extend(record);
    }
    tree.end_leaf(&mut items);
    let root = tree.end();
    let last_page = tree.next_number() - 1;
    let database_name = [data_item(b"main"), data_item(&DATABASE_PAGE.to_be_bytes())];
    let mut file = metadata_page(0, 1, last_page);
    file.extend(page_of_items(1, 1, LEAF_PAGE, &database_name));
    file.extend(metadata_page(DATABASE_PAGE, root, last_page));
    file.extend(tree.pages.concat());
    file
}
