//! What a node reads and writes as text: amounts, dates, numbers, the escapes of a URL, Base64, the paragraphs of the help.

use std::time::{Duration, UNIX_EPOCH};

use bitcoin2050::http_date::rfc1123_date;
use bitcoin2050::rpc::amount::amount_from_value;
use bitcoin2050::rpc::auth::decode_base64;
use bitcoin2050::rpc::http::url_decode;
use bitcoin2050::rpc::json::{Json, base64_string};
use bitcoin2050::rpc::protocol::RpcErrorCode;
use bitcoin2050::tools::args::numbers::{atoi_i32, atoi_i64, to_integral, to_integral_hex};
use bitcoin2050::tools::text::{SCREEN_WIDTH, format_paragraph};
use bitcoin2050::tools::tx_tool::mutate::parse_money;
use bitcoin2050::upload_target::bytes_of;
use bitcoin2050::wallet::spend::build::format_money;
use serde_json::{Value, json};

use crate::tables::{bytes_of_text, integer, rows, table, text};

const HTTP_DATE_COUNT: usize = 10;
/// Rows of times before 1970 or after the year 9999, which no answer is dated of.
const HTTP_DATE_OUT_OF_THE_CLOCK_COUNT: usize = 6;
const FORMAT_MONEY_COUNT: usize = 28;
const PARSE_MONEY_COUNT: usize = 49;
const ATOI_COUNT: usize = 58;
/// Those of the two sizes that the options of the node have.
const ATOI_OF_OUR_SIZES_COUNT: usize = 34;
const ATOI_64_COUNT: usize = 8;
const TO_INTEGRAL_COUNT: usize = 41;
const TO_INTEGRAL_REFUSED_COUNT: usize = 24;
const BYTE_UNIT_COUNT: usize = 21;
const PARAGRAPH_COUNT: usize = 16;
const URL_DECODE_COUNT: usize = 36;
/// Rows whose bytes are no UTF-8: what the node decodes is a text already.
const URL_NOT_UTF8_COUNT: usize = 1;
const BASE64_ENCODE_COUNT: usize = 9;
const BASE64_DECODE_COUNT: usize = 8;
const SHOWN_AMOUNT_COUNT: usize = 37;
const READ_AMOUNT_COUNT: usize = 28;

/// The last second of the year 9999.
const LAST_DATED_SECOND: i64 = 253_402_300_799;
const KIBIBYTE: u64 = 1 << 10;
const MEBIBYTE: u64 = 1 << 20;

/// The only one that is a number of satoshis: the others are too precise, too large to be read at all, or no number.
const BELOW_ZERO: &str = "-0.00000001";

fn texts() -> Value {
    table(include_str!("../data/reference/texts.json"))
}

#[test]
fn passing_every_known_time_is_written_as_http_writes_it() {
    let mut out_of_the_clock = 0;
    for row in rows(&texts()["FormatRFC1123DateTime"], HTTP_DATE_COUNT) {
        let seconds = integer(&row[0]);
        if !(0..=LAST_DATED_SECOND).contains(&seconds) {
            out_of_the_clock += 1;
            continue;
        }
        let time = UNIX_EPOCH + Duration::from_secs(seconds.unsigned_abs());
        assert_eq!(rfc1123_date(time), text(&row[1]));
    }
    assert_eq!(out_of_the_clock, HTTP_DATE_OUT_OF_THE_CLOCK_COUNT);
}

#[test]
fn passing_every_known_amount_of_money_is_written() {
    for row in rows(&texts()["FormatMoney"], FORMAT_MONEY_COUNT) {
        assert_eq!(format_money(integer(&row[0])), text(&row[1]));
        let in_a_refusal = bitcoin2050::mempool::replacement::format_money(integer(&row[0]));
        assert_eq!(in_a_refusal, text(&row[1]));
    }
}

#[test]
fn breaking_every_known_amount_of_money_is_read_or_refused() {
    for row in rows(&texts()["ParseMoney"], PARSE_MONEY_COUNT) {
        assert_eq!(parse_money(text(&row[0])), row[1].as_i64(), "{row}");
    }
}

#[test]
fn passing_every_known_number_at_the_start_of_a_text_is_read() {
    let texts = texts();
    let mut played = 0;
    for row in rows(&texts["LocaleIndependentAtoi"], ATOI_COUNT) {
        let given = text(&row[1]).as_bytes();
        match text(&row[0]) {
            "int32_t" => assert_eq!(i64::from(atoi_i32(given)), integer(&row[2]), "{row}"),
            "int64_t" => assert_eq!(atoi_i64(given), integer(&row[2]), "{row}"),
            _ => continue,
        }
        played += 1;
    }
    assert_eq!(played, ATOI_OF_OUR_SIZES_COUNT);
    for row in rows(&texts["atoi64_test_pairs"], ATOI_64_COUNT) {
        assert_eq!(atoi_i64(text(&row[0]).as_bytes()), integer(&row[1]));
    }
}

/// What `given` reads as in the size named `type_name`.
fn integral_of(type_name: &str, given: &str) -> Value {
    let given = given.as_bytes();
    match type_name {
        "int8_t" => json!(to_integral::<i8>(given)),
        "uint8_t" => json!(to_integral::<u8>(given)),
        "int16_t" => json!(to_integral::<i16>(given)),
        "uint16_t" => json!(to_integral::<u16>(given)),
        "int32_t" => json!(to_integral::<i32>(given)),
        "uint32_t" => json!(to_integral::<u32>(given)),
        "int64_t" => json!(to_integral::<i64>(given)),
        "uint64_t" => json!(to_integral::<u64>(given)),
        other => panic!("a size of integers without its reader: {other}"),
    }
}

#[test]
fn breaking_every_known_number_is_the_whole_of_its_text_or_is_refused() {
    let texts = texts();
    for row in rows(&texts["ToIntegral"], TO_INTEGRAL_COUNT) {
        let expected = if row[2] == false {
            &Value::Null
        } else {
            &row[2]
        };
        assert_eq!(
            &integral_of(text(&row[0]), text(&row[1])),
            expected,
            "{row}"
        );
    }
    for row in rows(
        &texts["ToIntegral of every type"],
        TO_INTEGRAL_REFUSED_COUNT,
    ) {
        for type_name in [
            "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t",
            "uint64_t",
        ] {
            assert_eq!(integral_of(type_name, text(&row[0])), Value::Null, "{row}");
        }
    }
}

#[test]
fn breaking_every_known_number_in_base_16_is_the_whole_of_its_text_or_is_refused() {
    for (given, expected) in [
        ("1234", 0x1234),
        ("a", 0xa),
        ("0000000a", 0xa),
        ("100", 0x100),
        ("DEADbeef", 0xdead_beef),
        ("FfFfFfFf", 0xffff_ffff),
        ("123456789", 0x1_2345_6789),
        ("0", 0),
        ("FfFfFfFfFfFfFfFf", u64::MAX),
    ] {
        assert_eq!(to_integral_hex(given.as_bytes()), Some(expected), "{given}");
    }
    for given in ["", "-1", "10 00", "1 ", "0xAB", "FfFfFfFfFfFfFfFf0"] {
        assert_eq!(to_integral_hex(given.as_bytes()), None, "{given}");
    }
}

/// The table reads a number alone as bytes, or as its default says; the only option of ours that takes such a text reads it as
/// mebibytes.
#[test]
fn breaking_every_known_size_is_read_with_its_unit_or_is_refused() {
    for row in rows(&texts()["ParseByteUnits"], BYTE_UNIT_COUNT) {
        let given = text(&row[0]);
        let has_no_unit = given.ends_with(|last: char| last.is_ascii_digit());
        let expected = match (row[2].as_u64(), text(&row[1])) {
            (Some(bytes), "NOOP") if has_no_unit => Some(bytes * MEBIBYTE),
            (Some(kibibytes), "K") => Some(kibibytes / KIBIBYTE * MEBIBYTE),
            (bytes, _) => bytes,
        };
        assert_eq!(bytes_of(given), expected, "{row}");
    }
}

#[test]
fn passing_every_known_paragraph_is_folded_at_its_width() {
    for row in rows(&texts()["FormatParagraph"], PARAGRAPH_COUNT) {
        let values = row.as_array().unwrap();
        let (expected, given) = values.split_last().unwrap();
        let size = |position: usize, by_default: usize| {
            let given_size = given.get(position).and_then(Value::as_u64);
            given_size.map_or(by_default, |size| usize::try_from(size).unwrap())
        };
        let folded = format_paragraph(text(&given[0]), size(1, SCREEN_WIDTH), size(2, 0));
        assert_eq!(folded, text(expected));
    }
}

#[test]
fn passing_every_known_escape_of_a_url_is_read() {
    let urls = table(include_str!("../data/reference/urls.json"));
    let mut not_utf8_count = 0;
    for row in rows(&urls["UrlDecode"], URL_DECODE_COUNT) {
        let Some(given) = row[0].as_str() else {
            let is_utf8 = str::from_utf8(&bytes_of_text(&row[0])).is_ok();
            assert!(!is_utf8);
            not_utf8_count += 1;
            continue;
        };
        let expected = bytes_of_text(&row[1]);
        // What is no UTF-8 is replaced: the paths and the queries of the node are texts.
        let expected = String::from_utf8_lossy(&expected);
        assert_eq!(url_decode(given), expected, "{row}");
    }
    assert_eq!(not_utf8_count, URL_NOT_UTF8_COUNT);
}

#[test]
fn inverse_every_known_text_is_written_in_base64_and_read_back() {
    let tables = table(include_str!("../data/reference/base_64.json"));
    for row in rows(&tables["EncodeBase64"], BASE64_ENCODE_COUNT) {
        let bytes = bytes_of_text(&row[0]);
        assert_eq!(base64_string(&bytes), text(&row[1]));
        assert_eq!(decode_base64(text(&row[1])), Some(bytes));
    }
    for row in rows(&tables["DecodeBase64"], BASE64_DECODE_COUNT) {
        let is_read = decode_base64(text(&row[0])).is_some();
        assert_eq!(Value::Bool(is_read), row[1], "{row}");
    }
}

#[test]
fn passing_every_known_amount_is_shown_by_the_commands() {
    let tables = table(include_str!("../data/reference/amounts.json"));
    for row in rows(&tables["ValueFromAmount"], SHOWN_AMOUNT_COUNT) {
        let shown = Json::amount(integer(&row[0])).to_compact_string();
        assert_eq!(shown, text(&row[1]));
    }
}

/// The amount as a number of JSON, and as a text: a command takes both.
#[test]
fn breaking_every_known_amount_given_to_a_command_is_read_or_refused() {
    let tables = table(include_str!("../data/reference/amounts.json"));
    for row in rows(&tables["AmountFromValue"], READ_AMOUNT_COUNT) {
        let given = text(&row[0]);
        let read = amount_from_value(&json!(given));
        if let Some(amount_sats) = row[1].as_i64() {
            assert_eq!(read, Ok(amount_sats), "{row}");
            continue;
        }
        let refusal = read.unwrap_err();
        assert_eq!(refusal.code, RpcErrorCode::TypeError, "{row}");
        let message = if given == BELOW_ZERO {
            "Amount out of range"
        } else {
            "Invalid amount"
        };
        assert_eq!(refusal.message, message, "{row}");
    }
}
