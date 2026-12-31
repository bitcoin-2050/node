//! The partial archive's limit file reader (`bitcoin2050::archive::ledger`) on any bytes: it never
//! panics, and what it reads writes back to a text it reads the same way.

#![no_main]

use bitcoin2050::archive::ledger::parse_limit_text;
use libfuzzer_sys::fuzz_target;

/// The limit file's form, as the ledger writes it.
const HEADER: &str = "bitcoin2050 archive limit 1";
/// The prefix of its limit line.
const LIMIT_PREFIX: &str = "first-unit-not-kept=";

fuzz_target!(|file_bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(file_bytes) else {
        return;
    };
    let Ok(parsed) = parse_limit_text(text) else {
        return;
    };
    let written = format!(
        "{HEADER}\n{}\n{LIMIT_PREFIX}{}\n",
        parsed.plan_signature,
        parsed.limit.number()
    );
    assert_eq!(
        parse_limit_text(&written),
        Ok(parsed),
        "the text written reads back the same"
    );
});
