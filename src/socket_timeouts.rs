//! The timeouts of a connection whose other end may have left.
//!
//! macOS refuses them, as invalid, once that end has closed the connection. What it said before is still to be read, and
//! neither a read nor a write waits for anything then: that refusal is no failure, and the socket says the rest itself.
//!
//! When that end closes with bytes of ours unread, Windows throws away what we had received and not read yet: only a read
//! that waits already hears its last words. The next one ends at once, as reset. An end that shuts its sending first,
//! as this node does when it leaves, is heard on every system.

use std::io::{self, ErrorKind};
use std::net::TcpStream;
use std::time::Duration;

/// Bounds each read by `timeout`, which is not zero; `None` for a read that waits as long as it takes.
///
/// # Errors
///
/// The system's, but for the other end that has left.
pub(crate) fn set_read_timeout(stream: &TcpStream, timeout: Option<Duration>) -> io::Result<()> {
    unless_the_other_end_has_left(stream.set_read_timeout(timeout))
}

/// [`set_read_timeout`], for each write.
///
/// # Errors
///
/// The same.
pub(crate) fn set_write_timeout(stream: &TcpStream, timeout: Option<Duration>) -> io::Result<()> {
    unless_the_other_end_has_left(stream.set_write_timeout(timeout))
}

fn unless_the_other_end_has_left(outcome: io::Result<()>) -> io::Result<()> {
    match outcome {
        Err(error) if error.kind() == ErrorKind::InvalidInput => Ok(()),
        other => other,
    }
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests {
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use super::test_support::left_after_saying;
    use super::{set_read_timeout, set_write_timeout, unless_the_other_end_has_left};
    use crate::clock::Instant;

    const A_MINUTE: Duration = Duration::from_secs(60);

    fn open_connection() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (ours, listener.accept().unwrap().0)
    }

    #[cfg(not(windows))]
    #[test]
    fn passing_the_last_words_are_read_after_the_other_end_has_left() {
        let mut stream = left_after_saying(b"goodbye");
        let start = Instant::now();
        let mut heard = [0; 7];

        set_read_timeout(&stream, Some(A_MINUTE)).unwrap();
        stream.read_exact(&mut heard).unwrap();

        assert_eq!(&heard, b"goodbye");
        assert!(start.elapsed() < A_MINUTE / 2);
    }

    /// The system keeps nothing of them: the end is told for what it is, at once, and is no timeout.
    #[cfg(windows)]
    #[test]
    fn breaking_the_last_words_that_the_system_threw_away_are_a_reset() {
        let mut stream = left_after_saying(b"goodbye");
        let start = Instant::now();

        set_read_timeout(&stream, Some(A_MINUTE)).unwrap();
        let failure = stream.read(&mut [0; 7]).unwrap_err();

        assert_eq!(failure.kind(), ErrorKind::ConnectionReset);
        assert!(start.elapsed() < A_MINUTE / 2);
    }

    /// Whoever waits already hears them, on every system.
    #[test]
    fn inverse_a_read_that_waits_hears_the_last_words() {
        let (mut ours, mut theirs) = open_connection();
        ours.write_all(b"never read").unwrap();
        theirs.peek(&mut [0; 1]).unwrap();
        set_read_timeout(&ours, Some(A_MINUTE)).unwrap();
        let waiting = std::thread::spawn(move || {
            let mut heard = [0; 7];
            ours.read(&mut heard).map(|size| heard[..size].to_vec())
        });
        std::thread::sleep(Duration::from_millis(100));

        theirs.write_all(b"goodbye").unwrap();
        drop(theirs);

        assert_eq!(waiting.join().unwrap().unwrap(), b"goodbye");
    }

    #[test]
    fn breaking_a_write_to_an_end_that_has_left_fails_without_waiting() {
        let mut stream = left_after_saying(b"");
        let start = Instant::now();

        set_write_timeout(&stream, Some(A_MINUTE)).unwrap();
        let failure = stream.write_all(&vec![0; 1_000_000]).unwrap_err();

        assert_ne!(failure.kind(), ErrorKind::InvalidInput);
        assert!(start.elapsed() < A_MINUTE / 2);
    }

    #[test]
    fn inverse_a_connection_that_is_open_takes_both_and_gives_them_back() {
        let (ours, _theirs) = open_connection();

        set_read_timeout(&ours, Some(A_MINUTE)).unwrap();
        set_write_timeout(&ours, Some(A_MINUTE)).unwrap();
        let taken = (ours.read_timeout().unwrap(), ours.write_timeout().unwrap());
        set_read_timeout(&ours, None).unwrap();
        set_write_timeout(&ours, None).unwrap();
        let given_back = (ours.read_timeout().unwrap(), ours.write_timeout().unwrap());

        assert_eq!(taken, (Some(A_MINUTE), Some(A_MINUTE)));
        assert_eq!(given_back, (None, None));
    }

    /// An end that is there and says nothing is not waited for longer than was said.
    #[test]
    fn derived_an_end_that_is_silent_is_left_in_time() {
        let (mut ours, _silent) = open_connection();
        let start = Instant::now();

        set_read_timeout(&ours, Some(Duration::from_millis(50))).unwrap();
        let failure = ours.read(&mut [0; 1]).unwrap_err();

        assert!(matches!(
            failure.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
        assert!(start.elapsed() < A_MINUTE / 2);
    }

    #[test]
    fn neutral_any_other_refusal_stays_one() {
        let refused = io::Error::from(ErrorKind::PermissionDenied);

        let outcome = unless_the_other_end_has_left(Err(refused));

        assert_eq!(outcome.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
}
