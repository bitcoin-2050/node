//! A node process spawned by another with `-ipcfd`.

use std::ffi::OsString;
#[cfg(not(target_os = "linux"))]
use std::fs::OpenOptions;
#[cfg(not(target_os = "linux"))]
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
#[cfg(not(target_os = "linux"))]
use std::path::PathBuf;
use std::sync::Arc;

use bitcoin2050_ipc::rpc::server::{ConnectionEnd, ServerSettings, serve_connection};

use super::init::NodeInit;
use crate::whole_number::read_whole_number;

/// The option alone after the program's name.
const SPAWNED_OPTION: &str = "-ipcfd";
/// The directory whose entries reopen the process's descriptors (macOS).
#[cfg(not(target_os = "linux"))]
const DESCRIPTOR_DIRECTORY: &str = "/dev/fd";
/// The name the server threads take after, the multiprocess node's.
pub const SPAWNED_EXECUTABLE_NAME: &str = "bitcoin2050-node";

/// The descriptor a spawned process was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnedDescriptor(i32);

/// Why a spawned process cannot serve its parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnError {
    /// The descriptor is not a number.
    InvalidNumber {
        /// The text given.
        text: String,
    },
    /// The descriptor cannot be reopened: closed, or a system that cannot reopen it.
    Unopenable {
        descriptor: i32,
        /// The system's error.
        reason: String,
    },
    /// The connection failed.
    Connection {
        /// The system's error.
        reason: String,
    },
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The message when the node that serves the parent stops.
            SpawnError::InvalidNumber { text } => write!(
                formatter,
                "Invalid -ipcfd number '{text}' (Invalid socket descriptor '{text}')"
            ),
            SpawnError::Unopenable { descriptor, reason } => write!(
                formatter,
                "-ipcfd descriptor {descriptor} cannot be taken as a socket: {reason}"
            ),
            SpawnError::Connection { reason } => {
                write!(formatter, "the -ipcfd connection failed: {reason}")
            }
        }
    }
}

impl std::error::Error for SpawnError {}

/// The descriptor of a process spawned with exactly `-ipcfd <descriptor>`, `None` for any other
/// command line, which starts the node as usual (the option is not valid with any other, the parent
/// controlling the child through the protocol).
///
/// # Errors
///
/// [`SpawnError::InvalidNumber`] for a descriptor that is not a decimal number: an optional `-`,
/// digits, nothing else.
#[must_use]
pub fn spawned_descriptor(
    command_line: &[OsString],
) -> Option<Result<SpawnedDescriptor, SpawnError>> {
    // The program, the option, the descriptor: nothing else.
    let [_program, option, descriptor] = command_line else {
        return None;
    };
    if option != SPAWNED_OPTION {
        return None;
    }
    let text = descriptor.to_string_lossy().into_owned();
    Some(parse_descriptor(&text).ok_or(SpawnError::InvalidNumber { text }))
}

/// No `+` and no space.
fn parse_descriptor(text: &str) -> Option<SpawnedDescriptor> {
    read_whole_number(text).map(SpawnedDescriptor)
}

/// The socket of `descriptor`: taken on Linux, duplicated through `/dev/fd` elsewhere. Nothing else in
/// the process may own the descriptor.
///
/// # Errors
///
/// [`SpawnError::Unopenable`] when the system refuses to reopen it.
pub fn socket_of(descriptor: SpawnedDescriptor) -> Result<UnixStream, SpawnError> {
    let SpawnedDescriptor(number) = descriptor;
    #[cfg(target_os = "linux")]
    {
        super::inherited_socket_linux::take_inherited_socket(number).map_err(|error| {
            SpawnError::Unopenable {
                descriptor: number,
                reason: error.to_string(),
            }
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        reopen_through_descriptor_directory(number)
    }
}

/// The socket of descriptor `number`, duplicated through `/dev/fd` (macOS).
#[cfg(not(target_os = "linux"))]
fn reopen_through_descriptor_directory(number: i32) -> Result<UnixStream, SpawnError> {
    let path = PathBuf::from(DESCRIPTOR_DIRECTORY).join(number.to_string());
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .map_err(|error| SpawnError::Unopenable {
            descriptor: number,
            reason: error.to_string(),
        })?;
    Ok(UnixStream::from(OwnedFd::from(file)))
}

/// Serves the parent on `stream` until it closes the connection, with an `Init` whose node is not
/// started.
///
/// # Errors
///
/// [`SpawnError::Connection`] when the socket fails.
pub fn serve_parent(stream: UnixStream) -> Result<ConnectionEnd, SpawnError> {
    let bootstrap = Arc::new(NodeInit::spawned());
    let settings = ServerSettings::new(SPAWNED_EXECUTABLE_NAME);
    serve_connection(stream, bootstrap, settings).map_err(|error| SpawnError::Connection {
        reason: error.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::IntoRawFd;
    use std::thread;

    use bitcoin2050_ipc::node_client::{ConnectStyle, NodeConnection};
    use bitcoin2050_ipc::rpc::client::ClientError;

    use super::*;

    fn words(line: &[&str]) -> Vec<OsString> {
        line.iter().map(OsString::from).collect()
    }

    /// A parent and its spawned child over a socket pair; the child's serving thread gives how the
    /// connection ended.
    fn spawned_pair() -> (
        NodeConnection,
        thread::JoinHandle<Result<ConnectionEnd, SpawnError>>,
    ) {
        let (parent_end, child_end) = UnixStream::pair().unwrap();
        let child = thread::spawn(move || serve_parent(child_end));
        let parent =
            NodeConnection::over(parent_end, "parent", ConnectStyle::Libmultiprocess).unwrap();
        (parent, child)
    }

    #[test]
    fn passing_a_spawned_process_echoes_to_its_parent_and_ends_with_the_connection() {
        let (parent, child) = spawned_pair();
        let echo = parent.make_echo().unwrap();
        assert_eq!(echo.echo("spawned").unwrap(), "spawned");
        drop(echo);
        drop(parent);
        assert_eq!(child.join().unwrap(), Ok(ConnectionEnd::ClosedByClient));
    }

    #[test]
    fn breaking_a_descriptor_that_is_no_number_gets_the_message() {
        for text in ["abc", "+3", "", " 3", "3x"] {
            let outcome = spawned_descriptor(&words(&["bitcoin2050-node", "-ipcfd", text]));
            let error = outcome.unwrap().unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("Invalid -ipcfd number '{text}' (Invalid socket descriptor '{text}')")
            );
        }
    }

    #[test]
    fn neutral_any_other_command_line_starts_the_node_as_usual() {
        for line in [
            vec!["bitcoin2050-node"],
            vec!["bitcoin2050-node", "-ipcfd=3"],
            vec!["bitcoin2050-node", "-ipcfd", "3", "-regtest"],
            vec!["bitcoin2050-node", "-regtest", "-ipcfd"],
            vec!["bitcoin2050-node", "--ipcfd", "3"],
        ] {
            assert_eq!(spawned_descriptor(&words(&line)), None, "{line:?}");
        }
        let accepted = spawned_descriptor(&words(&["bitcoin2050-node", "-ipcfd", "-1"]));
        assert_eq!(accepted, Some(Ok(SpawnedDescriptor(-1))));
    }

    #[test]
    fn inverse_mining_and_rpc_are_refused_where_the_node_is_not_started() {
        let (parent, child) = spawned_pair();
        for refused in [
            parent.make_mining().map(|_| ()),
            parent.make_rpc().map(|_| ()),
        ] {
            match refused {
                Err(ClientError::Remote(exception)) => {
                    assert_eq!(exception.reason, super::super::init::NODE_NOT_STARTED);
                }
                other => panic!("expected the node's refusal, got {other:?}"),
            }
        }
        let echo = parent.make_echo().unwrap();
        assert_eq!(echo.echo("still served").unwrap(), "still served");
        drop(echo);
        drop(parent);
        child.join().unwrap().unwrap();
    }

    #[test]
    fn derived_a_descriptor_reopened_through_dev_fd_is_the_same_socket() {
        let (inherited, far_end) = UnixStream::pair().unwrap();
        // As in a spawned process, nothing else in it owns the descriptor.
        let descriptor = SpawnedDescriptor(inherited.into_raw_fd());
        let mut reopened = socket_of(descriptor).unwrap();
        reopened.write_all(b"ipc").unwrap();
        let mut received = [0_u8; 3];
        let mut reader = far_end;
        reader.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"ipc");
        let closed = socket_of(SpawnedDescriptor(-1)).unwrap_err();
        assert!(matches!(
            closed,
            SpawnError::Unopenable { descriptor: -1, .. }
        ));
    }
}
