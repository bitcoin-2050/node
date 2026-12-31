//! What an HTTP request costs before its password is read.

use std::time::{Duration, Instant};

use bitcoin2050::rpc::http::RequestParser;

/// What the server reads from a socket at once (`READ_CHUNK_BYTES`, `rpc/server.rs`).
const SERVER_READ_BYTES: usize = 64 * 1024;
/// A client that writes little at a time.
const SMALL_READ_BYTES: usize = 1024;
/// One megabyte of body: a thirtieth of what the server takes.
const BODY_BYTES: usize = 1_000_000;

/// A request without a password, its body of `BODY_BYTES` in chunks of `chunk_bytes`.
fn chunked_request(chunk_bytes: usize) -> Vec<u8> {
    let mut request = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let mut chunk = format!("{chunk_bytes:x}\r\n").into_bytes();
    chunk.resize(chunk.len() + chunk_bytes, b' ');
    chunk.extend_from_slice(b"\r\n");
    for _ in 0..BODY_BYTES / chunk_bytes {
        request.extend_from_slice(&chunk);
    }
    request.extend_from_slice(b"0\r\n\r\n");
    request
}

/// The time to read `request` given `read_bytes` at once, and its body's length.
fn time_to_read(request: &[u8], read_bytes: usize) -> (Duration, usize) {
    let mut parser = RequestParser::new();
    let mut complete = None;
    let started = Instant::now();
    for received in request.chunks(read_bytes) {
        if let Some(read) = parser.push_bytes(received).unwrap() {
            complete = Some(read);
        }
    }
    (started.elapsed(), complete.unwrap().body.len())
}

/// The control: whatever the chunks and the reads, the same body comes out.
#[test]
fn passing_a_body_in_chunks_of_any_size_is_read_whole() {
    for chunk_bytes in [1, 10, 1_000, 100_000] {
        let request = chunked_request(chunk_bytes);
        for read_bytes in [SMALL_READ_BYTES, SERVER_READ_BYTES] {
            let (_, body_bytes) = time_to_read(&request, read_bytes);
            assert_eq!(body_bytes, BODY_BYTES, "chunks of {chunk_bytes}");
        }
    }
}

/// The same bytes cost as much however many are read at once.
#[test]
fn breaking_small_chunks_cost_no_more_in_long_reads() {
    let request = chunked_request(1);
    time_to_read(&request, SMALL_READ_BYTES);

    let (in_small_reads, _) = time_to_read(&request, SMALL_READ_BYTES);
    let (in_long_reads, _) = time_to_read(&request, SERVER_READ_BYTES);

    assert!(
        in_long_reads < 4 * in_small_reads,
        "{BODY_BYTES} chunks of one byte: read by {SMALL_READ_BYTES} bytes {in_small_reads:?}, \
         by {SERVER_READ_BYTES} bytes {in_long_reads:?}"
    );
}
