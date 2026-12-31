//! A connection for the tests, closed by its other end.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// A connection whose other end said `last_words`, and closed without reading what was written to it.
pub(crate) fn left_after_saying(last_words: &[u8]) -> TcpStream {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut theirs, _) = listener.accept().unwrap();
    ours.write_all(b"never read").unwrap();
    theirs.peek(&mut [0; 1]).unwrap();
    theirs.write_all(last_words).unwrap();
    drop(theirs);
    std::thread::sleep(Duration::from_millis(50));
    ours
}
