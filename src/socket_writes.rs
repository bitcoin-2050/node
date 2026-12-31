//! Writes to a connection that the node may leave meanwhile. Closing the socket ends the write under way,
//! except on Windows, where it goes on for as long as the other end reads by drops.

use std::io::{self, Write};
use std::net::TcpStream;

#[cfg(windows)]
use rustix::event::{PollFd, PollFlags, Timespec, poll};
#[cfg(windows)]
use rustix::io::Errno;

#[cfg(windows)]
use crate::clock::Instant;

/// What is written at once. Windows takes the whole of a write as soon as it has some room: this much more,
/// for each connection, is held by the system.
#[cfg(windows)]
const PIECE_BYTES: usize = 64 * 1024;
/// The longest wait for room before the thread looks whether the connection was left.
#[cfg(windows)]
const LONGEST_WAIT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 250_000_000,
};

/// Writes all of `bytes`, and gives up once the connection is closed: by its other end, or here, when
/// `is_left` says so too.
///
/// # Errors
///
/// The socket's; its write timeout, when it has one, with no room for that long.
#[cfg(unix)]
pub(crate) fn write_all_unless_left(
    mut stream: &TcpStream,
    bytes: &[u8],
    _is_left: impl Fn() -> bool,
) -> io::Result<()> {
    stream.write_all(bytes)
}

/// Writes all of `bytes`, and gives up once the connection is closed: by its other end, or here, when
/// `is_left` says so too.
///
/// # Errors
///
/// The socket's; its write timeout, when it has one, with no room for that long.
#[cfg(windows)]
pub(crate) fn write_all_unless_left(
    mut stream: &TcpStream,
    bytes: &[u8],
    is_left: impl Fn() -> bool,
) -> io::Result<()> {
    for piece in bytes.chunks(PIECE_BYTES) {
        wait_for_room(stream, &is_left)?;
        stream.write_all(piece)?;
    }
    Ok(())
}

/// Sleeps until a write to `stream` would be taken, or would fail, at once.
#[cfg(windows)]
fn wait_for_room(stream: &TcpStream, is_left: &impl Fn() -> bool) -> io::Result<()> {
    let longest_without_room = stream.write_timeout()?;
    let started = Instant::now();
    loop {
        let mut watched = [PollFd::new(stream, PollFlags::OUT)];
        match poll(&mut watched, Some(&LONGEST_WAIT)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_ready_count) => return Ok(()),
            Err(errno) => return Err(errno.into()),
        }
        if is_left() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if longest_without_room.is_some_and(|longest| started.elapsed() >= longest) {
            return Err(io::ErrorKind::TimedOut.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use super::write_all_unless_left;
    use crate::clock::Instant;

    /// More than any system holds for a peer that does not read.
    const FLOOD_BYTES: usize = 64 * 1024 * 1024;
    /// Long enough for the write to wait for room.
    const A_WHILE: Duration = Duration::from_millis(500);
    const PATIENCE: Duration = Duration::from_secs(30);

    fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (theirs, _) = listener.accept().unwrap();
        (ours, theirs)
    }

    fn is_never_left() -> bool {
        false
    }

    #[test]
    fn passing_a_peer_that_reads_late_gets_every_byte_in_order() {
        let (ours, mut theirs) = connected_pair();
        let sent: Vec<u8> = (0..3_000_000_u32)
            .map(|position| u8::try_from(position % 251).unwrap())
            .collect();
        let expected = sent.clone();
        let writing = thread::spawn(move || write_all_unless_left(&ours, &sent, is_never_left));
        thread::sleep(A_WHILE);

        let mut received = Vec::new();
        theirs.read_to_end(&mut received).unwrap();

        writing.join().unwrap().unwrap();
        assert!(received == expected, "{} bytes", received.len());
    }

    /// The node leaves the peer as it does everywhere: it says so, and closes the socket.
    #[test]
    fn breaking_a_write_under_way_ends_once_the_peer_is_left() {
        let (ours, _reads_nothing) = connected_pair();
        let ours = Arc::new(ours);
        let is_left = Arc::new(AtomicBool::new(false));
        let writing = {
            let (ours, is_left) = (Arc::clone(&ours), Arc::clone(&is_left));
            thread::spawn(move || {
                let looks = || is_left.load(Ordering::Acquire);
                write_all_unless_left(&ours, &vec![0; FLOOD_BYTES], looks)
            })
        };
        thread::sleep(A_WHILE);
        assert!(!writing.is_finished(), "the system took it all");

        let left_at = Instant::now();
        is_left.store(true, Ordering::Release);
        ours.shutdown(Shutdown::Both).unwrap();

        let refusal = writing.join().unwrap().unwrap_err();
        assert_eq!(refusal.kind(), io::ErrorKind::BrokenPipe);
        assert!(left_at.elapsed() < PATIENCE);
    }

    #[test]
    fn breaking_a_peer_that_reads_nothing_is_given_up_after_the_time_allowed() {
        let (ours, _reads_nothing) = connected_pair();
        ours.set_write_timeout(Some(A_WHILE)).unwrap();

        let refusal =
            write_all_unless_left(&ours, &vec![0; FLOOD_BYTES], is_never_left).unwrap_err();

        let is_timeout = matches!(
            refusal.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        );
        assert!(is_timeout, "{refusal:?}");
    }
}
