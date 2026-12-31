//! What a client may send wrong, from the line of its request to the parameters of its call, and
//! the numbers and texts it gets back.

#[cfg(target_os = "linux")]
#[path = "secrets_in_memory_tests.rs"]
mod secrets_in_memory_tests;

use serde_json::{Value, json};

use super::http::{HttpMethod, HttpParseError, HttpRequest, HttpStatus, RequestParser};
use super::params::{
    CallParams, ParamSpec, ParamType, check_types, integer_of, named_to_positional,
};
use super::protocol::{RpcError, RpcErrorCode, json_of_request_value, type_name};

fn read(bytes: &[u8]) -> Result<Option<HttpRequest>, HttpParseError> {
    RequestParser::new().push_bytes(bytes)
}

/// The request line, each part wrong in its turn.
#[test]
fn breaking_each_wrong_request_line_has_its_own_error() {
    let cases: [(&[u8], HttpParseError); 9] = [
        (b"GET /HTTP/1.1\r\n", HttpParseError::RequestLineTooShort),
        (b"GET /\0 HTTP/1.1\r\n", HttpParseError::RequestLineHasNul),
        (
            b"GET /\xff\xfe HTTP/1.1\r\n",
            HttpParseError::MalformedRequestLine,
        ),
        (
            b"GET / FTP/1.1 more\r\n",
            HttpParseError::MalformedRequestLine,
        ),
        (b"GET / FTPS/1.1\r\n", HttpParseError::MalformedRequestLine),
        (b"GET / HTTP/1-1\r\n", HttpParseError::MalformedRequestLine),
        (
            b"GET / HTTP/1.1.1\r\n",
            HttpParseError::MalformedRequestLine,
        ),
        (b"GET / HTTP/2.0\r\n", HttpParseError::BadVersion),
        (b"GET / HTTP/1.10\r\n", HttpParseError::BadVersion),
    ];
    for (bytes, error) in cases {
        assert_eq!(read(bytes), Err(error), "{}", bytes.escape_ascii());
    }
}

/// The headers and the length they announce, each wrong in its turn.
#[test]
fn breaking_each_wrong_header_has_its_own_error() {
    let cases = [
        ("Bad: a\0b", HttpParseError::HeaderInvalidCharacter),
        ("Bad: a\rb", HttpParseError::HeaderInvalidCharacter),
        (": no name", HttpParseError::EmptyHeaderName),
        ("Content-Length: ", HttpParseError::BadContentLength),
        ("Content-Length: -1", HttpParseError::BadContentLength),
        (
            "Content-Length: 99999999999999999999",
            HttpParseError::BadContentLength,
        ),
    ];
    for (header, error) in cases {
        let request = format!("POST / HTTP/1.1\r\n{header}\r\n\r\n");
        assert_eq!(read(request.as_bytes()), Err(error), "{header:?}");
    }
}

/// A line that never ends is refused once past the bound, received whole or not.
#[test]
fn breaking_a_line_past_its_bound_is_refused() {
    let longest = [b"GET / HTTP/1.1\r\nName: ".to_vec(), vec![b'a'; 8_186]].concat();
    let too_long = [longest.clone(), b"a".to_vec()].concat();
    let too_long_and_ended = [too_long.clone(), b"\n".to_vec()].concat();

    assert_eq!(read(&longest), Ok(None));
    assert_eq!(read(&too_long), Err(HttpParseError::LineTooLong));
    assert_eq!(read(&too_long_and_ended), Err(HttpParseError::LineTooLong));
}

/// A chunked body: what follows a chunk, the size of all of them, and the trailer's.
#[test]
fn breaking_each_wrong_chunk_has_its_own_error() {
    let chunked = |body: &str| {
        let request = format!("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        read(request.as_bytes())
    };
    let trailer = format!("Name: {}\r\n", "a".repeat(1_000)).repeat(9);

    assert_eq!(
        chunked("2\r\nokmore\r\n"),
        Err(HttpParseError::ImproperChunkTerminator)
    );
    assert_eq!(chunked("2000001\r\n"), Err(HttpParseError::BodyTooLarge));
    assert_eq!(
        chunked("2\r\nok\r\n1ffffff\r\n"),
        Err(HttpParseError::BodyTooLarge)
    );
    assert_eq!(
        chunked("fffffffffffffffff\r\n"),
        Err(HttpParseError::BadChunkSize)
    );
    assert_eq!(chunked("\r\n"), Err(HttpParseError::BadChunkSize));
    assert_eq!(
        chunked(&format!("0\r\n{trailer}")),
        Err(HttpParseError::HeadersTooLarge)
    );
    assert_eq!(
        chunked("0\r\nno colon\r\n"),
        Err(HttpParseError::HeaderMissingColon)
    );
}

/// The methods are read by their names, any other being unknown, never a refusal here.
#[test]
fn neutral_every_method_is_read() {
    for (word, method) in [
        ("GET", HttpMethod::Get),
        ("POST", HttpMethod::Post),
        ("HEAD", HttpMethod::Head),
        ("PUT", HttpMethod::Put),
        ("DELETE", HttpMethod::Unknown),
        ("get", HttpMethod::Unknown),
    ] {
        let request = read(format!("{word} / HTTP/1.1\r\n\r\n").as_bytes());
        assert_eq!(request.unwrap().unwrap().method, method, "{word}");
    }
}

/// While its body is awaited, a request tells its version and what was received.
#[test]
fn derived_a_request_still_arriving_tells_what_is_known_of_it() {
    let mut parser = RequestParser::default();
    assert!(parser.awaited_body().is_none());
    assert_eq!(parser.version_so_far().minor, 1);

    let first_part = b"POST / HTTP/1.0\r\nContent-Length: 5\r\n\r\nab";
    assert_eq!(parser.push_bytes(first_part), Ok(None));

    let awaited = parser.awaited_body().unwrap();
    assert_eq!(awaited.received_bytes(), 2);
    assert_eq!(awaited.header("content-length"), Some("5"));
    assert_eq!(parser.version_so_far().minor, 0);
}

/// The statuses, by number and by name.
#[test]
fn derived_each_status_has_its_code_and_its_reason() {
    for (status, code, reason) in [
        (HttpStatus::Success, 200, "OK"),
        (HttpStatus::NoContent, 204, "No Content"),
        (HttpStatus::BadRequest, 400, "Bad Request"),
        (HttpStatus::Unauthorized, 401, "Unauthorized"),
        (HttpStatus::Forbidden, 403, "Forbidden"),
        (HttpStatus::NotFound, 404, "Not Found"),
        (HttpStatus::BadMethod, 405, "Method Not Allowed"),
        (HttpStatus::ContentTooLarge, 413, "Content too large"),
        (
            HttpStatus::InternalServerError,
            500,
            "Internal Server Error",
        ),
        (HttpStatus::ServiceUnavailable, 503, "Service Unavailable"),
    ] {
        assert_eq!((status.code(), status.reason()), (code, reason));
    }
}

/// The error numbers, which programs compare.
#[test]
fn derived_each_error_keeps_the_number_programs_know() {
    for (code, number) in [
        (RpcErrorCode::InvalidRequest, -32_600),
        (RpcErrorCode::MethodNotFound, -32_601),
        (RpcErrorCode::InvalidParams, -32_602),
        (RpcErrorCode::InternalError, -32_603),
        (RpcErrorCode::ParseError, -32_700),
        (RpcErrorCode::MiscError, -1),
        (RpcErrorCode::TypeError, -3),
        (RpcErrorCode::InvalidAddressOrKey, -5),
        (RpcErrorCode::InvalidParameter, -8),
        (RpcErrorCode::DatabaseError, -20),
        (RpcErrorCode::DeserializationError, -22),
        (RpcErrorCode::VerifyError, -25),
        (RpcErrorCode::VerifyRejected, -26),
        (RpcErrorCode::VerifyAlreadyInUtxoSet, -27),
        (RpcErrorCode::InWarmup, -28),
        (RpcErrorCode::ClientNotConnected, -9),
        (RpcErrorCode::ClientInInitialDownload, -10),
        (RpcErrorCode::ClientNodeAlreadyAdded, -23),
        (RpcErrorCode::ClientNodeNotAdded, -24),
        (RpcErrorCode::ClientNodeNotConnected, -29),
        (RpcErrorCode::ClientInvalidIpOrSubnet, -30),
        (RpcErrorCode::ClientP2pDisabled, -31),
        (RpcErrorCode::MethodDeprecated, -32),
        (RpcErrorCode::ClientMempoolDisabled, -33),
        (RpcErrorCode::ClientNodeCapacityReached, -34),
        (RpcErrorCode::WalletError, -4),
        (RpcErrorCode::WalletInsufficientFunds, -6),
        (RpcErrorCode::WalletInvalidLabelName, -11),
        (RpcErrorCode::WalletKeypoolRanOut, -12),
        (RpcErrorCode::WalletUnlockNeeded, -13),
        (RpcErrorCode::WalletPassphraseIncorrect, -14),
        (RpcErrorCode::WalletWrongEncryptionState, -15),
        (RpcErrorCode::WalletEncryptionFailed, -16),
        (RpcErrorCode::WalletAlreadyUnlocked, -17),
        (RpcErrorCode::WalletNotFound, -18),
        (RpcErrorCode::WalletNotSpecified, -19),
        (RpcErrorCode::WalletAlreadyLoaded, -35),
        (RpcErrorCode::WalletAlreadyExists, -36),
    ] {
        assert_eq!(code.number(), number, "{code:?}");
        let shown = RpcError::new(code, "why").to_string();
        assert_eq!(shown, format!("why ({number})"));
    }
}

/// An `id` of any kind comes back as it was.
#[test]
fn inverse_a_value_is_written_back_as_it_was_read() {
    for text in [
        "null",
        "true",
        "-7",
        "18446744073709551615",
        "1.5",
        "\"a \\\"b\\\"\"",
        "[1,[false],{}]",
        "{\"a\":{\"b\":[null]}}",
    ] {
        let value: Value = serde_json::from_str(text).unwrap();
        let written = json_of_request_value(&value).to_compact_string();
        assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), value);
    }
}

const SPECS: [ParamSpec; 3] = [
    ParamSpec::required("first|one", ParamType::Number, ""),
    ParamSpec::optional("second", ParamType::List(&[]), ""),
    ParamSpec::optional("third", ParamType::Bool, ""),
];

fn positions(params: &Value) -> Result<Vec<Value>, RpcError> {
    named_to_positional(params.as_object().unwrap(), &SPECS)
}

/// `args` gives the first positions, the names the ones after.
#[test]
fn passing_args_and_names_share_the_positions() {
    assert_eq!(
        positions(&json!({"args": [1, []], "third": true})),
        Ok(vec![json!(1), json!([]), json!(true)])
    );
    assert_eq!(
        positions(&json!({"args": [1], "third": true})),
        Ok(vec![json!(1), json!(null), json!(true)])
    );
    assert_eq!(positions(&json!({"args": [1]})), Ok(vec![json!(1)]));
    assert_eq!(positions(&json!({"args": 5, "one": 1})), Ok(vec![json!(1)]));
}

/// A position given both ways is refused by its names.
#[test]
fn breaking_a_position_given_by_args_and_by_name_is_refused() {
    let refused = positions(&json!({"args": [1, [2]], "second": []})).unwrap_err();

    assert_eq!(
        refused.to_string(),
        "Parameter second specified twice both as positional and named argument (-8)"
    );
}

/// Each reader of a parameter refuses another type by name.
#[test]
fn breaking_each_reader_refuses_another_type() {
    let values = [json!("text"), json!(7), json!(null), json!("xyz")];
    let params = CallParams::new(&values);

    let refusals = [
        params.bool_or(0, true).unwrap_err(),
        params.string(1).unwrap_err(),
        params.string(2).unwrap_err(),
        params.integer_or(0, 1).unwrap_err(),
        params.hex(3, "data").unwrap_err(),
        params.hex(1, "data").unwrap_err(),
    ];

    assert_eq!(
        refusals.map(|refusal| refusal.to_string()),
        [
            "JSON value of type string is not of expected type bool (-3)",
            "JSON value of type number is not of expected type string (-3)",
            "JSON value of type null is not of expected type string (-3)",
            "JSON value of type string is not of expected type number (-3)",
            "data must be hexadecimal string (not 'xyz') (-8)",
            "data must be hexadecimal string (not '') (-8)",
        ]
    );
    assert_eq!(
        integer_of(&json!(1.5)).unwrap_err().to_string(),
        "JSON integer out of range (-1)"
    );
    assert_eq!(params.bool_or(2, true), Ok(true));
}

/// Every wrong type of a call is told at once; an amount or an unchecked parameter never is.
#[test]
fn breaking_all_wrong_types_are_told_together() {
    let refused = check_types(&SPECS, &[json!("a"), json!({}), json!(null)]).unwrap_err();
    let free = [
        ParamSpec::required("amount", ParamType::Amount, ""),
        ParamSpec::required("any", ParamType::Unchecked, ""),
        ParamSpec::required("hex", ParamType::Hex, ""),
        ParamSpec::required("object", ParamType::Object(&[]), ""),
        ParamSpec::required("text", ParamType::String, ""),
    ];

    assert_eq!(
        refused.message,
        "Wrong type passed:\n{\n    \"Position 1 (first|one)\": \"JSON value of type string is not of expected type number\",\n    \"Position 2 (second)\": \"JSON value of type object is not of expected type array\"\n}"
    );
    let any_values = [json!("1"), json!([]), json!("00"), json!({}), json!("a")];
    assert_eq!(check_types(&free, &any_values), Ok(()));
}

/// The types, as the help names them and as the errors do.
#[test]
fn derived_each_type_has_its_name() {
    let help_names = [
        (ParamType::Number, "numeric"),
        (ParamType::String, "string"),
        (ParamType::Hex, "string, hex"),
        (ParamType::Bool, "boolean"),
        (ParamType::Object(&[]), "json object"),
        (ParamType::List(&[]), "json array"),
        (ParamType::Amount, "numeric or string"),
        (ParamType::Unchecked, "any"),
    ];
    for (kind, name) in help_names {
        assert_eq!(kind.help_name(), name);
    }
    for (value, name) in [
        (json!(null), "null"),
        (json!(true), "bool"),
        (json!(1), "number"),
        (json!("a"), "string"),
        (json!([]), "array"),
        (json!({}), "object"),
    ] {
        assert_eq!(type_name(&value), name);
    }
}
