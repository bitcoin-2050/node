//! The client of the SOCKS5 proxies on any bytes a proxy could answer.

#![no_main]

use std::io::{self, Read, Write};

use bitcoin2050::dialer::socks5::{
    ProxiedHost, ProxyCredentials, ProxyStream, Socks5Error, request_connection,
};
use libfuzzer_sys::fuzz_target;

/// The most a whole exchange reads: the method, the authentication, the reply with the longest
/// name, and its port.
const LONGEST_EXCHANGE_BYTES: usize = 2 + 2 + 4 + 1 + 255 + 2;

/// A proxy that answers `answers`, a few bytes at a time, and forgets what it is sent.
struct AnyProxy<'input> {
    answers: &'input [u8],
    piece_bytes: usize,
}

impl Read for AnyProxy<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let asked = buffer.len().min(self.piece_bytes);
        let mut piece = self.answers.take(u64::try_from(asked).unwrap_or(0));
        let read = piece.read(buffer)?;
        self.answers = self.answers.get(read..).unwrap_or_default();
        Ok(read)
    }
}

impl Write for AnyProxy<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ProxyStream for AnyProxy<'_> {}

fn outcome_of(
    answers: &[u8],
    piece_bytes: usize,
    credentials: Option<&ProxyCredentials>,
) -> (Result<(), Socks5Error>, usize) {
    let mut proxy = AnyProxy {
        answers,
        piece_bytes,
    };
    let host = ProxiedHost::new("seed.example".to_owned(), 8_333);
    let outcome = host.and_then(|host| request_connection(&mut proxy, &host, credentials));
    (outcome, answers.len() - proxy.answers.len())
}

fuzz_target!(|input: &[u8]| {
    let Some((&first_byte, answers)) = input.split_first() else {
        return;
    };
    let credentials = match first_byte & 1 {
        0 => None,
        _ => ProxyCredentials::random().ok(),
    };
    let (outcome, read_bytes) = outcome_of(answers, usize::MAX, credentials.as_ref());
    assert!(read_bytes <= LONGEST_EXCHANGE_BYTES, "read past the reply");
    let in_pieces = outcome_of(answers, 1, credentials.as_ref());
    assert_eq!(in_pieces, (outcome, read_bytes), "the cut changes nothing");
});
