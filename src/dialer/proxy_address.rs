//! Where a proxy listens: an address of the network, or a socket of the file system.

use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

/// What starts the text of a socket of the file system.
pub const UNIX_SOCKET_PREFIX: &str = "unix:";
/// The longest path of a socket that every system takes: macOS keeps 104 bytes for it, Linux 108,
/// each with the zero that ends it.
const MAX_SOCKET_PATH_BYTES: usize = 103;

/// Where a proxy listens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAddress {
    Tcp(SocketAddr),
    /// A socket of the file system, `unix:<path>`.
    Unix(SocketPath),
}

/// The path of a socket, no longer than a system takes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SocketPath {
    bytes: [u8; MAX_SOCKET_PATH_BYTES],
    length: usize,
}

impl SocketPath {
    /// The path `text`; `None` when it is empty or too long for a socket.
    #[must_use]
    pub fn new(text: &str) -> Option<SocketPath> {
        if text.is_empty() {
            return None;
        }
        let mut bytes = [0_u8; MAX_SOCKET_PATH_BYTES];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(SocketPath {
            bytes,
            length: text.len(),
        })
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        let written = self.bytes.get(..self.length).unwrap_or_default();
        // Made of a text, and read back as it was.
        Path::new(std::str::from_utf8(written).unwrap_or_default())
    }
}

impl fmt::Debug for SocketPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "SocketPath({})", self.as_path().display())
    }
}

impl From<SocketAddr> for ProxyAddress {
    fn from(address: SocketAddr) -> ProxyAddress {
        ProxyAddress::Tcp(address)
    }
}

impl fmt::Display for ProxyAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyAddress::Tcp(address) => write!(formatter, "{address}"),
            ProxyAddress::Unix(path) => {
                write!(
                    formatter,
                    "{UNIX_SOCKET_PREFIX}{}",
                    path.as_path().display()
                )
            }
        }
    }
}

impl ProxyAddress {
    /// Opens a connection to the proxy, `timeout` at most; a socket of the file system answers at
    /// once or not at all.
    pub(crate) fn connect(&self, timeout: Duration) -> io::Result<TcpStream> {
        match self {
            ProxyAddress::Tcp(address) => {
                let stream = TcpStream::connect_timeout(address, timeout)?;
                stream.set_nodelay(true)?;
                Ok(stream)
            }
            ProxyAddress::Unix(path) => connect_in_the_file_system(path),
        }
    }
}

#[cfg(unix)]
fn connect_in_the_file_system(path: &SocketPath) -> io::Result<TcpStream> {
    let stream = std::os::unix::net::UnixStream::connect(path.as_path())?;
    // Reads, writes, timeouts and the closing are the same on both kinds of socket.
    Ok(TcpStream::from(std::os::fd::OwnedFd::from(stream)))
}

/// Tor offers no socket of this kind on Windows: it listens on an address.
#[cfg(windows)]
fn connect_in_the_file_system(_path: &SocketPath) -> io::Result<TcpStream> {
    Err(io::ErrorKind::Unsupported.into())
}
