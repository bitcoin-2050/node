//! BIP157's requests as the node's link decodes them from a peer
//! (`bitcoin2050::block_filter_serving::decode_request`) on any payload, for each of the three
//! commands and one other.

#![no_main]

use bitcoin2050::block_filter_serving::{FilterRequest, decode_request};
use libfuzzer_sys::fuzz_target;

/// A filter type (1 byte), a start height (4) and a stop hash (32).
const RANGED_REQUEST_BYTES: usize = 37;
/// A filter type (1 byte) and a stop hash (32).
const CHECKPOINT_REQUEST_BYTES: usize = 33;

fuzz_target!(|input: &[u8]| {
    assert!(
        decode_request("getdata", input).is_none(),
        "not a filter command"
    );
    for command in ["getcfilters", "getcfheaders", "getcfcheckpt"] {
        let Some(decoded) = decode_request(command, input) else {
            panic!("{command} is a filter command");
        };
        let Ok(request) = decoded else {
            continue;
        };
        let expected = leading_layout(&request);
        assert_eq!(
            input.get(..expected.len()),
            Some(expected.as_slice()),
            "{command} reads the leading bytes in BIP157's layout"
        );
    }
});

/// The bytes a request is read from, in BIP157's layout.
fn leading_layout(request: &FilterRequest) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RANGED_REQUEST_BYTES);
    match request {
        FilterRequest::Filters {
            filter_type,
            start_height,
            stop_hash,
        }
        | FilterRequest::Headers {
            filter_type,
            start_height,
            stop_hash,
        } => {
            bytes.push(*filter_type);
            bytes.extend_from_slice(&start_height.to_le_bytes());
            bytes.extend_from_slice(stop_hash.as_hash().as_bytes());
            assert_eq!(bytes.len(), RANGED_REQUEST_BYTES);
        }
        FilterRequest::Checkpoint {
            filter_type,
            stop_hash,
        } => {
            bytes.push(*filter_type);
            bytes.extend_from_slice(stop_hash.as_hash().as_bytes());
            assert_eq!(bytes.len(), CHECKPOINT_REQUEST_BYTES);
        }
    }
    bytes
}
