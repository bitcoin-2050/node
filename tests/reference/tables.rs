//! Reads the tables of `tests/data/reference`.

#![allow(
    dead_code,
    reason = "two programs of tests include this module, and each uses part of it"
)]

use serde_json::Value;

pub(crate) fn table(json_text: &str) -> Value {
    serde_json::from_str(json_text).unwrap()
}

/// The rows of a list, as many as `expected_count`: a row lost is seen.
pub(crate) fn rows(list: &Value, expected_count: usize) -> &[Value] {
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), expected_count);
    rows
}

pub(crate) fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

pub(crate) fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

pub(crate) fn integer(value: &Value) -> i64 {
    value.as_i64().unwrap()
}

/// The bytes that a hexadecimal text writes.
pub(crate) fn bytes(value: &Value) -> Vec<u8> {
    bytes_of_hex(text(value))
}

/// The bytes of a text, which is written in hexadecimal under `bytes` when it is no UTF-8.
pub(crate) fn bytes_of_text(value: &Value) -> Vec<u8> {
    match value.as_str() {
        Some(text) => text.as_bytes().to_vec(),
        None => bytes(&value["bytes"]),
    }
}

pub(crate) fn bytes_of_hex(digits: &str) -> Vec<u8> {
    assert!(digits.len().is_multiple_of(2), "{digits}");
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for pair in digits.as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}
