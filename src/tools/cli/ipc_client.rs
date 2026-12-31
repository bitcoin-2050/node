//! `-ipcconnect`: a call goes through the node's IPC socket, `Init.makeRpc` then `Rpc.executeRpc`,
//! when the socket is there.

use std::io;
use std::os::unix::net::UnixStream;

use bitcoin2050_ipc::node_client::{ConnectStyle, NodeConnection};

use super::CliError;
use crate::chain::ChainName;
use crate::ipc::address::parse_ipc_address;
use crate::settings::MULTIPROCESS_DAEMON_NAME;
use crate::tools::CLI_NAME;
use crate::tools::args::ArgsManager;
use crate::tools::text::shown;

/// The option's default: IPC when the socket is there, HTTP otherwise.
const AUTO_ADDRESS: &[u8] = b"auto";
/// The option's value that turns IPC off (`-noipcconnect`).
const DISABLED_ADDRESS: &[u8] = b"0";
/// What `auto` connects to, as `unix` does.
const DEFAULT_UNIX_ADDRESS: &str = "unix";

/// How a call reaches the server.
#[derive(Debug)]
pub(super) enum Route {
    /// Over HTTP.
    Http,
    /// Over this connection to the IPC socket.
    Ipc(UnixStream),
}

/// Whether a socket that refuses the connection sends `auto` back to HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fallback {
    /// `auto`: no socket, a refused one or a path through a file means HTTP.
    ToHttp,
    /// `unix`, `unix:<path>`: every failure is the caller's.
    None,
}

/// The route of a call.
///
/// # Errors
///
/// The message: `-rpcconnect` with an explicit `-ipcconnect`, or an address that is not a Unix one.
pub(super) fn route(args: &ArgsManager) -> Result<Route, CliError> {
    let address = args.get_arg_or("-ipcconnect", "auto");
    if address.is_empty() || address.as_slice() == DISABLED_ADDRESS {
        return Ok(Route::Http);
    }
    let is_auto = address.as_slice() == AUTO_ADDRESS;
    let is_rpc_connect_on = args.is_arg_set("-rpcconnect") && !args.is_arg_negated("-rpcconnect");
    if is_rpc_connect_on {
        if is_auto {
            return Ok(Route::Http);
        }
        return Err(CliError::Runtime(
            "-rpcconnect and -ipcconnect options cannot both be enabled".to_owned(),
        ));
    }
    let (text, fallback) = if is_auto {
        (DEFAULT_UNIX_ADDRESS.to_owned(), Fallback::ToHttp)
    } else {
        (shown(&address), Fallback::None)
    };
    let network_directory = args.data_directory_network();
    let parsed = match (parse_ipc_address(&text, &network_directory), fallback) {
        (Ok(parsed), _) => parsed,
        // A data directory too deep for a socket's path: `auto` keeps HTTP.
        (Err(_too_long), Fallback::ToHttp) => return Ok(Route::Http),
        (Err(error), Fallback::None) => return Err(connection_failed(&error.to_string(), args)),
    };
    match (UnixStream::connect(parsed.path()), fallback) {
        (Ok(stream), _) => Ok(Route::Ipc(stream)),
        (Err(error), Fallback::ToHttp) if leaves_ipc_to_http(&error) => Ok(Route::Http),
        (Err(error), Fallback::ToHttp | Fallback::None) => {
            Err(connection_failed(&system_message(&error), args))
        }
    }
}

/// The failures after which `auto` uses HTTP.
fn leaves_ipc_to_http(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// The system's text of `error`: without Rust's "(os error N)".
fn system_message(error: &io::Error) -> String {
    let text = error.to_string();
    match text.find(" (os error ") {
        Some(position) => text.get(..position).unwrap_or(&text).to_owned(),
        None => text,
    }
}

/// The connection failure, `-rpcwait` retrying it.
fn connection_failed(reason: &str, args: &ArgsManager) -> CliError {
    let chain = args.selected_network().unwrap_or(ChainName::Mainnet).text();
    CliError::ConnectionFailed(format!(
        "{reason}\n\nProbably {MULTIPROCESS_DAEMON_NAME} is not running or not listening on a unix socket. Can be started with:\n\n    {MULTIPROCESS_DAEMON_NAME} -chain={chain} -ipcbind=unix"
    ))
}

/// One request on `stream`: `Init.makeRpc`, then `Rpc.executeRpc` with the request's JSON, the
/// wallet's endpoint and `-rpcuser`.
///
/// # Errors
///
/// [`CliError::Runtime`] with the client's or the server's text when the call fails.
pub(super) fn execute(
    stream: UnixStream,
    request: &str,
    endpoint: &str,
    username: &str,
) -> Result<String, CliError> {
    let connection = NodeConnection::over(stream, CLI_NAME, ConnectStyle::Libmultiprocess)
        .map_err(|error| CliError::Runtime(error.to_string()))?;
    let rpc = connection
        .make_rpc()
        .map_err(|error| CliError::Runtime(error.to_string()))?;
    rpc.execute(request, endpoint, username)
        .map_err(|error| CliError::Runtime(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaking_the_system_text_loses_rust_s_error_number() {
        let refused = io::Error::from_raw_os_error(61);
        assert!(!system_message(&refused).contains("os error"));
        let custom = io::Error::other("plain text");
        assert_eq!(system_message(&custom), "plain text");
    }

    #[test]
    fn derived_auto_falls_back_on_the_three_failures_only() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::NotFound,
            io::ErrorKind::NotADirectory,
        ] {
            assert!(leaves_ipc_to_http(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(!leaves_ipc_to_http(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }
}
