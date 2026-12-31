//! `-ipcbind=<address>`, read: `unix` listens on `<data directory>/node.sock`, `unix:<path>` on a
//! path, relative to the network's data directory unless absolute.

use std::fmt;
use std::path::{Path, PathBuf};

/// The socket's name for `unix`
pub const DEFAULT_SOCKET_FILE_NAME: &str = "node.sock";
/// The scheme of the only address kind the node knows.
const UNIX_SCHEME: &str = "unix";
/// What separates the scheme from the path.
const SCHEME_SEPARATOR: char = ':';
/// The bytes; a path must be shorter, its NUL included.
#[cfg(target_os = "macos")]
pub const SOCKET_PATH_CAPACITY_BYTES: usize = 104;
/// The bytes; a path must be shorter, its NUL included.
#[cfg(not(target_os = "macos"))]
pub const SOCKET_PATH_CAPACITY_BYTES: usize = 108;

/// An address to listen on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcAddress {
    /// A Unix socket at this path.
    Unix(PathBuf),
}

impl IpcAddress {
    /// The socket's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            IpcAddress::Unix(path) => path,
        }
    }
}

impl fmt::Display for IpcAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcAddress::Unix(path) => write!(formatter, "unix:{}", path.display()),
        }
    }
}

/// Why an `-ipcbind` value is refused, with the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcAddressError {
    /// Neither `unix` nor `unix:<path>`.
    Unrecognized {
        /// The value given.
        address: String,
    },
    /// The path does not fit in a socket address.
    PathTooLong { path: PathBuf },
}

impl fmt::Display for IpcAddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcAddressError::Unrecognized { address } => {
                write!(formatter, "Unrecognized address '{address}'")
            }
            IpcAddressError::PathTooLong { path } => write!(
                formatter,
                "Unix address path \"{}\" exceeded maximum socket path length",
                path.display()
            ),
        }
    }
}

impl std::error::Error for IpcAddressError {}

/// Reads `address` as `-ipcbind` takes it, paths relative to `data_directory` (the network's).
///
/// # Errors
///
/// [`IpcAddressError`] with the message.
pub fn parse_ipc_address(
    address: &str,
    data_directory: &Path,
) -> Result<IpcAddress, IpcAddressError> {
    let path = match address.strip_prefix(UNIX_SCHEME) {
        Some("") => data_directory.join(DEFAULT_SOCKET_FILE_NAME),
        Some(rest) => match rest.strip_prefix(SCHEME_SEPARATOR) {
            Some("") => data_directory.join(DEFAULT_SOCKET_FILE_NAME),
            Some(path) => data_directory.join(path),
            None => {
                return Err(IpcAddressError::Unrecognized {
                    address: address.to_owned(),
                });
            }
        },
        None => {
            return Err(IpcAddressError::Unrecognized {
                address: address.to_owned(),
            });
        }
    };
    if path.as_os_str().len() >= SOCKET_PATH_CAPACITY_BYTES {
        return Err(IpcAddressError::PathTooLong { path });
    }
    Ok(IpcAddress::Unix(path))
}

// The paths are Unix's, as the sockets are.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    #[test]
    fn passing_unix_alone_listens_on_node_sock_in_the_data_directory() {
        let address = parse_ipc_address("unix", Path::new("/data/regtest")).unwrap();
        assert_eq!(
            address,
            IpcAddress::Unix(PathBuf::from("/data/regtest/node.sock"))
        );
        assert_eq!(address.to_string(), "unix:/data/regtest/node.sock");
    }

    #[test]
    fn breaking_other_schemes_and_overlong_paths_are_refused_with_the_messages() {
        let refused = parse_ipc_address("tcp:127.0.0.1:1", Path::new("/data")).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "Unrecognized address 'tcp:127.0.0.1:1'"
        );
        let unixish = parse_ipc_address("unixsocket", Path::new("/data")).unwrap_err();
        assert_eq!(
            unixish,
            IpcAddressError::Unrecognized {
                address: "unixsocket".to_owned()
            }
        );
        let long = format!("unix:/{}", "x".repeat(SOCKET_PATH_CAPACITY_BYTES));
        let too_long = parse_ipc_address(&long, Path::new("/data")).unwrap_err();
        assert!(matches!(too_long, IpcAddressError::PathTooLong { .. }));
        assert!(
            too_long
                .to_string()
                .ends_with("exceeded maximum socket path length")
        );
    }

    #[test]
    fn neutral_an_absolute_path_ignores_the_data_directory() {
        let address = parse_ipc_address("unix:/run/miner.sock", Path::new("/data")).unwrap();
        assert_eq!(address.path(), Path::new("/run/miner.sock"));
    }

    #[test]
    fn inverse_a_relative_path_is_read_from_the_data_directory() {
        let address = parse_ipc_address("unix:ipc/mine.sock", Path::new("/data/signet")).unwrap();
        assert_eq!(address.path(), Path::new("/data/signet/ipc/mine.sock"));
        let empty = parse_ipc_address("unix:", Path::new("/data")).unwrap();
        assert_eq!(empty.path(), Path::new("/data/node.sock"));
    }

    #[test]
    fn derived_a_path_one_byte_short_of_the_capacity_fits() {
        let directory = format!(
            "/{}",
            "d".repeat(SOCKET_PATH_CAPACITY_BYTES - 2 - DEFAULT_SOCKET_FILE_NAME.len() - 1)
        );
        let address = parse_ipc_address("unix", Path::new(&directory)).unwrap();
        assert_eq!(
            address.path().as_os_str().len(),
            SOCKET_PATH_CAPACITY_BYTES - 1
        );
    }
}
