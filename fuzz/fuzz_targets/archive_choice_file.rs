//! The archive keeper's choice file reader (`bitcoin2050::archive::replication`) on any bytes: it
//! never panics, and what it reads writes back to a text it reads the same way.

#![no_main]

use bitcoin2050::archive::replication::{choice_text, parse_choice_text};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|file_bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(file_bytes) else {
        return;
    };
    let Ok(extra) = parse_choice_text(text) else {
        return;
    };
    assert_eq!(
        parse_choice_text(&choice_text(extra)),
        Ok(extra),
        "the text written reads back the same"
    );
});
