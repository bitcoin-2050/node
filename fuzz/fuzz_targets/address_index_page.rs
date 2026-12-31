//! `address_index::pages::read_page` on any bytes the disk could hold where a page stands: what is read
//! is in order, under the last height, and is read again from the page written with it.

#![no_main]

use bitcoin2050::address_index::pages::{read_page, write_page};
use bitcoin2050::address_index::{Row, Table};
use libfuzzer_sys::fuzz_target;

const LAST_HEIGHT: u32 = 1_000_000;

fuzz_target!(|input: (bool, u64, &[u8])| {
    let (is_of_scripts, first_key, bytes) = input;
    let table = if is_of_scripts {
        Table::Scripts
    } else {
        Table::Transactions
    };
    let mut rows: Vec<Row> = Vec::new();
    if read_page(table, first_key, LAST_HEIGHT, bytes, &mut rows).is_err() {
        return;
    }
    assert!(rows.len() <= bytes.len(), "a row takes a byte at least");
    assert!(rows.is_sorted_by_key(|row| row.key));
    assert!(rows.iter().all(|row| row.height <= LAST_HEIGHT));
    let mut again = Vec::new();
    let written = write_page(table, LAST_HEIGHT, &rows);
    let outcome = read_page(table, first_key, LAST_HEIGHT, &written, &mut again);
    assert!(outcome.is_ok(), "a page written reads");
    assert_eq!(again, rows);
});
