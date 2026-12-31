//! `rpc::http::RequestParser`, the reader of the RPC and REST requests, on any bytes, delivered in
//! two parts split where the first byte says.

#![no_main]

use bitcoin2050::rpc::http::{
    HttpParseError, HttpReply, HttpRequest, HttpStatus, MAX_BODY_BYTES, RequestConnection,
    RequestParser, serialize_reply,
};
use libfuzzer_sys::fuzz_target;

/// Every request `bytes` complete, delivered in `parts`, then the refusal if any.
fn parse_in_parts(parts: &[&[u8]]) -> (Vec<HttpRequest>, Option<HttpParseError>) {
    let mut parser = RequestParser::new();
    let mut requests = Vec::new();
    for part in parts {
        let mut outcome = parser.push_bytes(part);
        loop {
            match outcome {
                Ok(Some(request)) => {
                    requests.push(request);
                    outcome = parser.next_request();
                }
                Ok(None) => break,
                Err(error) => return (requests, Some(error)),
            }
        }
    }
    (requests, None)
}

fuzz_target!(|data: &[u8]| {
    let Some((split, bytes)) = data.split_first() else {
        return;
    };
    let split_at = usize::from(*split).min(bytes.len());
    let (head, tail) = bytes.split_at(split_at);
    let whole = parse_in_parts(&[bytes]);
    let split = parse_in_parts(&[head, tail]);
    assert_eq!(whole, split);
    for request in &whole.0 {
        assert!(request.body.len() <= MAX_BODY_BYTES);
        let reply = HttpReply::new(HttpStatus::Success, request.body.clone());
        let (written, _after) = serialize_reply(
            &reply,
            RequestConnection::of_request(request),
            std::time::UNIX_EPOCH,
        );
        assert!(written.len() >= request.body.len());
    }
});
