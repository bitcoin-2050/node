//! The HTTP reply reader of `bitcoin2050-cli` on any bytes a server could send.

#![no_main]

use std::time::{Duration, Instant};

use bitcoin2050::tools::cli::http::{PiecewiseSource, read_response};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((&cut_byte, reply)) = input.split_first() else {
        return;
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut whole = PiecewiseSource::new(reply, &[]);
    let read_whole = read_response(&mut whole, deadline);
    let cut = usize::from(cut_byte) % (reply.len() + 1);
    let mut pieces = PiecewiseSource::new(reply, &[cut, cut.saturating_mul(2)]);
    let read_in_pieces = read_response(&mut pieces, deadline);
    assert_eq!(read_whole, read_in_pieces, "the cut changes nothing");
    if let Ok(response) = read_whole {
        assert!(
            response.body.len() <= reply.len(),
            "no body beyond what was sent"
        );
    }
});
