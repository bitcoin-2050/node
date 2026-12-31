//! Tests of the JSON values.

use super::{JsonAccessError, JsonValue, RESULT_INDENT_SPACES, parse};

fn parsed(text: &str) -> JsonValue {
    parse(text.as_bytes()).unwrap()
}

fn pretty(value: &JsonValue) -> String {
    String::from_utf8(value.write_pretty(RESULT_INDENT_SPACES)).unwrap()
}

#[test]
fn passing_a_reply_is_read_and_printed_as_bitcoin_cli_prints_it() {
    let reply = parsed(
        r#"{"result":{"chain":"regtest","blocks":101,"fee":0.00001000},"error":null,"id":"1"}"#,
    );
    let result = reply.get("result");
    assert_eq!(
        pretty(result),
        "{\n  \"chain\": \"regtest\",\n  \"blocks\": 101,\n  \"fee\": 0.00001000\n}"
    );
    assert!(reply.get("error").is_null());
    assert_eq!(result.get("blocks").get_integer::<i64>(), Ok(101));
}

#[test]
fn passing_every_scalar_reads_at_the_top_level() {
    assert_eq!(parsed("null"), JsonValue::Null);
    assert_eq!(parsed("true"), JsonValue::Bool(true));
    assert_eq!(parsed("false"), JsonValue::Bool(false));
    assert_eq!(parsed("-12.5e+3"), JsonValue::Number("-12.5e+3".to_owned()));
    assert_eq!(
        parsed("\"a\\u00e9\""),
        JsonValue::Text("aé".as_bytes().to_vec())
    );
}

#[test]
fn breaking_texts_out_of_the_rules_are_refused() {
    let refused = [
        "",
        " ",
        "[1,]",
        "{\"a\":1,}",
        "[,1]",
        "01",
        "-01",
        "1.",
        "1.e5",
        "1e",
        "1e+",
        "-a",
        "[1 2]",
        "{\"a\" 1}",
        "{1:2}",
        "{\"a\":1 \"b\":2}",
        "[\"a\":1]",
        "nul",
        "tru",
        "\"\u{1}\"",
        "\"\\x\"",
        "\"\\u12\"",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"\\ud800\\u0041\"",
        "\"abc",
        "1 2",
        "{} x",
        "]",
        "}",
        ",",
        ":",
        "[}",
        "{]",
        "+1",
        ".5",
    ];
    for text in refused {
        assert_eq!(parse(text.as_bytes()), None, "{text:?}");
    }
}

#[test]
fn breaking_invalid_utf8_inside_a_string_is_refused() {
    for bytes in [
        b"\"\x80\"".as_slice(),
        b"\"\xc3\"".as_slice(),
        b"\"\xc3\x41\"".as_slice(),
        b"\"\xf8\x80\x80\x80\x80\"".as_slice(),
    ] {
        assert_eq!(parse(bytes), None, "{bytes:?}");
    }
}

#[test]
fn breaking_depth_above_512_is_refused() {
    let at_limit = format!("{}{}", "[".repeat(512), "]".repeat(512));
    let above_limit = format!("{}{}", "[".repeat(513), "]".repeat(513));
    assert!(parse(at_limit.as_bytes()).is_some());
    assert_eq!(parse(above_limit.as_bytes()), None);
}

#[test]
fn breaking_typed_accessors_refuse_with_the_messages() {
    let null_error = JsonValue::Null.get_integer::<i32>().unwrap_err();
    assert_eq!(
        null_error.to_string(),
        "JSON value of type null is not of expected type number"
    );
    assert_eq!(
        parsed("1.5").get_integer::<i32>(),
        Err(JsonAccessError::IntegerOutOfRange)
    );
    assert_eq!(
        parsed("3000000000").get_integer::<i32>(),
        Err(JsonAccessError::IntegerOutOfRange)
    );
    assert_eq!(
        parsed("[1]").get_object().unwrap_err().to_string(),
        "JSON value of type array is not of expected type object"
    );
    assert_eq!(
        parsed("\"x\"").get_elements().unwrap_err().to_string(),
        "JSON value is not an object or array as expected"
    );
    assert_eq!(
        parsed("-").get_real(),
        Err(JsonAccessError::DoubleOutOfRange)
    );
}

#[test]
fn neutral_whitespace_around_and_inside_changes_nothing() {
    let tight = parsed(r#"{"a":[1,2],"b":"c"}"#);
    let spaced = parsed(" \t\r\n{ \"a\" : [ 1 , 2 ] ,\n\"b\":\"c\" } \n");
    assert_eq!(tight, spaced);
}

#[test]
fn neutral_a_duplicate_key_is_kept_and_the_first_one_is_read() {
    let value = parsed(r#"{"a":1,"a":2}"#);
    assert_eq!(value.element_count(), 2);
    assert_eq!(value.get("a"), &JsonValue::Number("1".to_owned()));
    assert_eq!(value.write_compact(), br#"{"a":1,"a":2}"#.to_vec());
}

#[test]
fn neutral_push_key_value_replaces_in_place_and_push_end_appends() {
    let mut object = parsed(r#"{"a":1,"b":2}"#);
    object.push_key_value("a", JsonValue::integer(9));
    object.push_key_value("c", JsonValue::integer(3));
    object.push_key_value_end(b"a".to_vec(), JsonValue::integer(4));
    assert_eq!(
        object.write_compact(),
        br#"{"a":9,"b":2,"c":3,"a":4}"#.to_vec()
    );
}

#[test]
fn inverse_writing_then_reading_gives_the_value_back() {
    let all_bytes: Vec<u8> = (0x01_u8..=0x7f).collect();
    let value = JsonValue::Array(vec![
        JsonValue::Text(all_bytes),
        JsonValue::Text("é😀".as_bytes().to_vec()),
        JsonValue::Number("-0.000100".to_owned()),
        JsonValue::new_object(),
        JsonValue::Array(Vec::new()),
    ]);
    assert_eq!(parse(&value.write_compact()), Some(value.clone()));
    assert_eq!(parse(&value.write_pretty(4)), Some(value));
}

#[test]
fn inverse_a_compact_text_is_written_back_to_the_byte() {
    let text = br#"{"method":"echo","params":["a\"b\\c",1.10,true,null,{}],"id":"1"}"#;
    assert_eq!(parse(text).unwrap().write_compact(), text.to_vec());
}

#[test]
fn derived_control_bytes_and_delete_are_escaped() {
    let value = JsonValue::Text(vec![
        0x00, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1f, 0x7f, b'/',
    ]);
    assert_eq!(
        value.write_compact(),
        br#""\u0000\b\t\n\u000b\f\r\u001f\u007f/""#.to_vec()
    );
}

#[test]
fn derived_empty_containers_print_on_two_lines() {
    assert_eq!(pretty(&JsonValue::Array(Vec::new())), "[\n]");
    assert_eq!(pretty(&JsonValue::new_object()), "{\n}");
    assert_eq!(
        pretty(&parsed(r#"{"a":[],"b":[{}]}"#)),
        "{\n  \"a\": [\n  ],\n  \"b\": [\n    {\n    }\n  ]\n}"
    );
}

#[test]
fn derived_the_quirks_of_the_reader_are_kept() {
    assert_eq!(parsed("-"), JsonValue::Number("-".to_owned()));
    assert_eq!(parse(b"\"\xc0\x80\""), Some(JsonValue::Text(vec![0])));
    assert_eq!(
        parsed("\"\\ud83d\\ude00\""),
        JsonValue::Text("😀".as_bytes().to_vec())
    );
    assert_eq!(
        parse(b"\"\xed\xa0\xbd\xed\xb8\x80\""),
        Some(JsonValue::Text("😀".as_bytes().to_vec()))
    );
}

#[test]
fn derived_the_text_of_a_value_is_what_was_written() {
    assert_eq!(JsonValue::Bool(true).value_text(), b"1".to_vec());
    assert_eq!(JsonValue::Bool(false).value_text(), Vec::<u8>::new());
    assert_eq!(JsonValue::Null.value_text(), Vec::<u8>::new());
    assert_eq!(parsed("12.30").value_text(), b"12.30".to_vec());
    assert_eq!(parsed("[1]").value_text(), Vec::<u8>::new());
}

/// Letters that stand for themselves are read many at once, the others one by one: whatever follows what, the text is the one that any reader gives.
#[test]
fn derived_a_text_reads_the_same_whatever_its_letters_follow() {
    let pieces = [
        "",
        "abc",
        "é",
        "€",
        "😀",
        "\u{7f}",
        r"\n",
        r#"\""#,
        r"\u00e9",
        r"\ud83d\ude00",
    ];
    for first in pieces {
        for second in pieces {
            for third in pieces {
                let written = format!("\"{first}{second}{third}\"");
                let expected: String = serde_json::from_str(&written).unwrap();
                assert_eq!(
                    parsed(&written).get_text(),
                    Ok(expected.as_bytes()),
                    "{written}"
                );
            }
        }
    }
}

/// A block in hexadecimal, a passphrase with something else than letters in it: nothing is lost where the room grows.
#[test]
fn passing_a_long_text_is_read_whole() {
    let hexadecimal = "0123456789abcdef".repeat(4_096);
    for middle in ["", "é", r"\u00e9"] {
        let written = format!("\"{hexadecimal}{middle}{hexadecimal}\"");
        let read = parsed(&written);
        let letters = read.get_text().unwrap();
        let expected_middle = if middle.is_empty() { "" } else { "é" };
        assert_eq!(
            letters,
            format!("{hexadecimal}{expected_middle}{hexadecimal}").as_bytes()
        );
    }
}

/// A sequence that is cut stays refused, however many good letters come after it.
#[test]
fn breaking_a_sequence_cut_by_letters_is_refused() {
    for cut in [
        &b"\"\xc3abcdefgh\""[..],
        b"\"\xe2\x82abcdefgh\"",
        br#""\ud83dabcdefgh""#,
    ] {
        assert_eq!(parse(cut), None);
    }
}
