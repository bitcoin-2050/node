//! The replies of the control port, whole, cut and wrong.

use super::{
    ControlReply, MAX_LINE_BYTES, MAX_REPLY_LINES, ReplyError, ReplyReader, arguments_of,
    split_first_word,
};

fn reply_to(received: &[u8]) -> Result<Option<ControlReply>, ReplyError> {
    let mut reader = ReplyReader::default();
    reader.take_in(received);
    reader.next_reply()
}

fn value_of(text: &str, key: &str) -> Option<String> {
    let mut arguments = arguments_of(text.as_bytes())?;
    let value = arguments.remove(key.as_bytes())?;
    Some(String::from_utf8(value).unwrap())
}

/// The reply of a Tor that offers its cookie, as it comes.
const PROTOCOL_INFO: &[u8] = b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"/var/lib/tor/control_auth_cookie\"\r\n250-VERSION Tor=\"0.4.8.13\"\r\n250 OK\r\n";

#[test]
fn passing_a_reply_of_several_lines_is_read_whole() {
    let reply = reply_to(PROTOCOL_INFO).unwrap().unwrap();

    assert!(reply.is_ok());
    assert_eq!(reply.lines.len(), 4);
    let (word, rest) = split_first_word(&reply.lines[1]);
    assert_eq!(word, b"AUTH");
    let rest = std::str::from_utf8(rest).unwrap();
    assert_eq!(value_of(rest, "METHODS").unwrap(), "COOKIE,SAFECOOKIE");
    assert_eq!(
        value_of(rest, "COOKIEFILE").unwrap(),
        "/var/lib/tor/control_auth_cookie"
    );
}

#[test]
fn breaking_bytes_that_are_no_reply_are_refused_and_bounded() {
    let endless_line = vec![b'2'; MAX_LINE_BYTES + 1];
    let endless_reply = b"250-more\r\n".repeat(MAX_REPLY_LINES + 1);

    assert_eq!(
        reply_to(b"HTTP/1.1 400 Bad Request\r\n"),
        Err(ReplyError::NotAReply)
    );
    assert_eq!(reply_to(b"250?no\r\n"), Err(ReplyError::NotAReply));
    assert_eq!(reply_to(b"25\r\n"), Err(ReplyError::NotAReply));
    assert_eq!(reply_to(&endless_line), Err(ReplyError::LineTooLong));
    assert_eq!(reply_to(&endless_reply), Err(ReplyError::TooManyLines));
}

/// An argument whose quotes do not end, or a last word that is none, gives nothing at all.
#[test]
fn breaking_arguments_that_do_not_end_are_refused() {
    for text in [
        "KEY=\"never ended",
        "KEY=\"ends in \\",
        "LONELY",
        "KEY=\"\\",
    ] {
        assert_eq!(arguments_of(text.as_bytes()), None, "{text}");
    }
}

/// The events Tor sends by itself are passed over, wherever they come.
#[test]
fn neutral_an_event_is_passed_over() {
    let mut received = b"650 CIRC 1000 EXTENDED\r\n650-A\r\n650 B\r\n".to_vec();
    received.extend_from_slice(b"250 OK\r\n");

    let reply = reply_to(&received).unwrap().unwrap();

    assert_eq!(reply.lines, [b"OK"]);
}

/// Cut anywhere, a reply is the same once its last byte came, and not there before.
#[test]
fn inverse_a_reply_that_comes_in_pieces_is_the_same() {
    let whole = reply_to(PROTOCOL_INFO).unwrap();
    for cut in 0..PROTOCOL_INFO.len() {
        let (first, second) = PROTOCOL_INFO.split_at(cut);
        let mut reader = ReplyReader::default();
        reader.take_in(first);
        assert_eq!(reader.next_reply(), Ok(None), "cut at {cut}");
        reader.take_in(second);
        assert_eq!(reader.next_reply().unwrap(), whole, "cut at {cut}");
    }
}

/// The escapes of the control port's quoted values.
#[test]
fn derived_quoted_values_are_read_as_tor_writes_them() {
    let cases = [
        (r#"K="plain""#, "plain"),
        (r#"K="with space" L=1"#, "with space"),
        (r#"K="a\"b\\c""#, "a\"b\\c"),
        (r#"K="\n\t\r\q""#, "\n\t\rq"),
        (r#"K="\101\1018""#, "AA8"),
        (r#"K="\0601""#, "01"),
        ("K=a=b", "a=b"),
        ("K=a=b then more", "a=b"),
        ("K=", ""),
        ("K=\"\"", ""),
    ];

    for (text, expected) in cases {
        assert_eq!(value_of(text, "K").unwrap(), expected, "{text}");
    }
    assert_eq!(arguments_of(b"K=\"\\401\"").unwrap()[&b"K"[..]], b"\x201");
    assert_eq!(value_of("K=1 word L=2", "L"), None);
}

/// The data after a `+` line is of the reply, up to the dot that ends it.
#[test]
fn derived_a_data_block_is_of_its_reply() {
    let reply = reply_to(b"250+key=\r\nfirst\r\n250 second\r\n.\r\n250 OK\r\n")
        .unwrap()
        .unwrap();

    assert_eq!(reply.lines.len(), 5);
    assert_eq!(reply.lines[2], b"250 second");
}
