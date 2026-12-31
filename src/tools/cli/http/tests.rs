//! Tests of the HTTP client's reply reader, in the five families: each refusal is the message.

use std::time::{Duration, Instant};

use super::{
    ConnectionFailure, HttpResponse, PiecewiseSource, SocketSource, read_response, request_bytes,
};
use crate::socket_timeouts::test_support::left_after_saying;

fn read(bytes: &[u8], cuts: &[usize]) -> Result<HttpResponse, ConnectionFailure> {
    let mut source = PiecewiseSource::new(bytes, cuts);
    read_response(&mut source, Instant::now() + Duration::from_secs(60))
}

fn failure(message: &str) -> Result<HttpResponse, ConnectionFailure> {
    Err(ConnectionFailure(message.to_owned()))
}

#[test]
fn passing_a_reply_with_its_length_is_read() {
    let reply =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
    assert_eq!(
        read(reply, &[]),
        Ok(HttpResponse {
            status: 200,
            body: b"hello".to_vec()
        })
    );
}

#[test]
fn passing_a_chunked_reply_is_joined() {
    let reply = b"HTTP/1.1 500 Internal\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n";
    assert_eq!(read(reply, &[]).unwrap().body, b"abcde".to_vec());
    assert_eq!(read(reply, &[]).unwrap().status, 500);
}

#[test]
fn breaking_refused_replies_get_the_messages() {
    let cases: [(&[u8], &str); 8] = [
        (b"HTTP/1.1 20\r\n\r\n", "HTTP error: Invalid status line"),
        (
            b"HTTX/1.1 200 OK\r\n\r\n",
            "HTTP error: Invalid status line",
        ),
        (
            b"HTTP/1.1_2000000\r\n\r\n",
            "HTTP error: Invalid status line format",
        ),
        (
            b"HTTP/1.1 2x0 OK\r\n\r\n",
            "HTTP error: Invalid status code",
        ),
        (
            b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
            "HTTP error: Header missing colon (:)",
        ),
        (
            b"HTTP/1.1 200 OK\r\n : v\r\n\r\n",
            "HTTP error: Empty header name",
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP error: Invalid Content-Length",
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP error: Invalid chunk size",
        ),
    ];
    for (reply, message) in cases {
        assert_eq!(
            read(reply, &[]),
            failure(message),
            "{}",
            String::from_utf8_lossy(reply)
        );
    }
}

#[test]
fn breaking_a_reply_cut_short_is_an_end_of_stream() {
    assert_eq!(
        read(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", &[]),
        failure("EOF")
    );
    assert_eq!(read(b"HTTP/1.1 200 OK\r\n", &[]), failure("EOF"));
    let huge = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n";
    assert_eq!(read(huge, &[]), failure("HTTP error: Chunk size too large"));
}

#[test]
fn neutral_where_the_bytes_are_cut_changes_nothing() {
    let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n4\r\nwiki\r\n0\r\n\r\n";
    let whole = read(reply, &[]);
    for cut in 1..reply.len() {
        assert_eq!(read(reply, &[cut]), whole, "cut at {cut}");
        assert_eq!(read(reply, &[cut, cut + 3]), whole, "cuts at {cut}");
    }
}

#[test]
fn inverse_without_a_length_the_body_runs_until_the_server_closes() {
    let reply = b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\nall of it";
    assert_eq!(
        read(reply, &[30]),
        Ok(HttpResponse {
            status: 404,
            body: b"all of it".to_vec()
        })
    );
}

#[test]
fn derived_the_request_keeps_its_form() {
    let request = request_bytes(
        b"127.0.0.1",
        b"/wallet/a%20b",
        &[
            ("Content-Type", b"application/json".to_vec()),
            ("Authorization", b"Basic eDp5".to_vec()),
        ],
        b"{}\n",
    );
    assert_eq!(
        String::from_utf8(request).unwrap(),
        "POST /wallet/a%20b HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: 3\r\nContent-Type: application/json\r\nAuthorization: Basic eDp5\r\n\r\n{}\n"
    );
}

/// What is read of a server that refused, and closed without reading the whole request.
fn read_of_a_server_that_has_left() -> Result<HttpResponse, ConnectionFailure> {
    let reply = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno";
    let mut stream = left_after_saying(reply);
    let mut source = SocketSource {
        stream: &mut stream,
    };
    read_response(&mut source, Instant::now() + Duration::from_secs(60))
}

/// The system threw its answer away: the connection was cut, and nothing came too late.
#[cfg(windows)]
#[test]
fn breaking_a_server_that_has_left_is_a_connection_cut() {
    const CONNECTION_RESET: &str = "(10054)";

    let ConnectionFailure(reason) = read_of_a_server_that_has_left().unwrap_err();

    assert!(reason.starts_with("Read error: "), "{reason}");
    assert!(reason.ends_with(CONNECTION_RESET), "{reason}");
}

#[cfg(not(windows))]
#[test]
fn breaking_the_answer_of_a_server_that_has_left_is_read() {
    assert_eq!(
        read_of_a_server_that_has_left(),
        Ok(HttpResponse {
            status: 403,
            body: b"no".to_vec()
        })
    );
}
