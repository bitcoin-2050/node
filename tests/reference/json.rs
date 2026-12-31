//! The texts of JSON that nodes check their reader against (`tests/data/reference/univalue`): the files whose name starts with `fail`
//! are refused, the others are read, and those that start with `round` are written back as they are.

use std::fs;
use std::path::Path;

use bitcoin2050::tools::univalue::{JsonValue, parse};

const REFUSED_COUNT: usize = 44;
const READ_COUNT: usize = 11;
const WRITTEN_BACK_COUNT: usize = 7;

/// The files whose names start with `prefix`, each with its bytes.
fn files_named(prefix: &str) -> Vec<(String, Vec<u8>)> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/reference/univalue");
    let mut files = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.starts_with(prefix) {
            files.push((name, fs::read(path).unwrap()));
        }
    }
    files
}

#[test]
fn breaking_every_known_text_that_is_no_json_is_refused() {
    let files = files_named("fail");
    assert_eq!(files.len(), REFUSED_COUNT);
    for (name, bytes) in files {
        assert_eq!(parse(&bytes), None, "{name}");
    }
}

#[test]
fn passing_every_known_json_is_read() {
    let files = [files_named("pass"), files_named("round")].concat();
    assert_eq!(files.len(), READ_COUNT);
    for (name, bytes) in files {
        assert!(parse(&bytes).is_some(), "{name}");
    }
}

#[test]
fn inverse_every_known_json_of_one_line_is_written_as_it_was_read() {
    let files = files_named("round");
    assert_eq!(files.len(), WRITTEN_BACK_COUNT);
    for (name, bytes) in files {
        let written = parse(&bytes).unwrap().write_compact();
        assert_eq!(written, bytes.trim_ascii_end(), "{name}");
    }
}

#[test]
fn derived_an_escaped_letter_is_read_as_the_letter() {
    for (given, expected) in [
        (r#"["\u0022"]"#, "\""),
        (r#"["\u0191"]"#, "\u{191}"),
        (r#"["\u2191"]"#, "\u{2191}"),
        (r#"["\ud834\udd61"]"#, "\u{1d161}"),
    ] {
        let read = parse(given.as_bytes()).unwrap();
        assert_eq!(read.element_at(0), &JsonValue::text(expected), "{given}");
    }
}
