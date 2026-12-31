//! The replies of Tor's control port, and what the node makes of them, on any bytes.

#![no_main]

use bitcoin2050::tor::authentication::{CookieChallenge, OfferedMethods};
use bitcoin2050::tor::control_reply::{
    ControlReply, MAX_LINE_BYTES, MAX_REPLY_LINES, ReplyError, ReplyReader, arguments_of,
};
use libfuzzer_sys::fuzz_target;

/// Every reply of `pieces`, taken in one after the other, up to the first error.
fn replies_of(pieces: &[&[u8]]) -> (Vec<ControlReply>, Option<ReplyError>) {
    let mut reader = ReplyReader::default();
    let mut replies = Vec::new();
    for piece in pieces {
        reader.take_in(piece);
        loop {
            match reader.next_reply() {
                Ok(Some(reply)) => replies.push(reply),
                Ok(None) => break,
                Err(error) => return (replies, Some(error)),
            }
        }
    }
    (replies, None)
}

fuzz_target!(|input: &[u8]| {
    let Some((&cut_byte, received)) = input.split_first() else {
        return;
    };
    let whole = replies_of(&[received]);
    let cut = usize::from(cut_byte) % (received.len() + 1);
    let (first, second) = received.split_at(cut);
    assert_eq!(
        replies_of(&[first, second]),
        whole,
        "the cut changes nothing"
    );

    let challenge = CookieChallenge::from_parts([7; 32], [9; 32]);
    for reply in &whole.0 {
        assert!(reply.lines.len() <= MAX_REPLY_LINES, "bounded lines");
        for line in &reply.lines {
            assert!(line.len() <= MAX_LINE_BYTES, "bounded line");
            if let Some(arguments) = arguments_of(line) {
                let held: usize = arguments.values().map(Vec::len).sum();
                assert!(held <= line.len(), "no value beyond what was sent");
            }
        }
        // Neither may panic; a proof is never given to who does not know the cookie.
        OfferedMethods::of_reply(reply).choose(None).ok();
        assert!(challenge.answer_to(reply).is_err(), "no proof for a guess");
    }
});
