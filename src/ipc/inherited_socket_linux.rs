//! The socket a parent passes with `-ipcfd`, taken under Linux.

#![allow(
    unsafe_code,
    reason = "one `UnixStream::from_raw_fd` on the descriptor `-ipcfd` names"
)]

use std::io;
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;

/// What `/proc/self/fd/<n>` names for a socket: `socket:[<inode>]`.
const SOCKET_LINK_PREFIX: &str = "socket:";

/// The socket at `descriptor`, taken once: the descriptor is checked open and naming a socket
/// first, through its `/proc` entry.
///
/// # Errors
///
/// The `/proc` entry cannot be read (the descriptor is not open), or names no socket.
pub(super) fn take_inherited_socket(descriptor: RawFd) -> io::Result<UnixStream> {
    let link = std::fs::read_link(format!("/proc/self/fd/{descriptor}"))?;
    let is_socket = link.to_string_lossy().starts_with(SOCKET_LINK_PREFIX);
    if !is_socket {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "descriptor {descriptor} is not a socket ({})",
                link.display()
            ),
        ));
    }
    // SAFETY: `descriptor` is open in this process and names a socket (its `/proc` entry was just
    // read).
    let stream = unsafe { UnixStream::from_raw_fd(descriptor) };
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;

    use super::*;

    #[test]
    fn passing_an_inherited_socket_carries_bytes_both_ways() {
        let (parent, child) = UnixStream::pair().unwrap();
        let descriptor = child.into_raw_fd();

        let mut taken = take_inherited_socket(descriptor).unwrap();
        let mut parent = parent;
        parent.write_all(b"ping").unwrap();
        let mut received = [0_u8; 4];
        taken.read_exact(&mut received).unwrap();

        assert_eq!(&received, b"ping");
    }

    #[test]
    fn breaking_a_descriptor_that_is_not_open_is_refused() {
        let refused = take_inherited_socket(9_999).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn neutral_a_regular_file_is_refused_as_no_socket() {
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        let descriptor = file.into_raw_fd();

        let refused = take_inherited_socket(descriptor).unwrap_err();

        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn inverse_the_child_writes_and_the_parent_reads() {
        let (mut parent, child) = UnixStream::pair().unwrap();
        let mut taken = take_inherited_socket(child.into_raw_fd()).unwrap();

        taken.write_all(b"pong").unwrap();
        let mut received = [0_u8; 4];
        parent.read_exact(&mut received).unwrap();

        assert_eq!(&received, b"pong");
    }

    #[test]
    fn derived_dropping_the_taken_socket_closes_it_for_the_parent() {
        let (mut parent, child) = UnixStream::pair().unwrap();
        let taken = take_inherited_socket(child.into_raw_fd()).unwrap();

        drop(taken);
        let mut received = Vec::new();
        parent.read_to_end(&mut received).unwrap();

        assert_eq!(received, [] as [u8; 0]);
    }
}
