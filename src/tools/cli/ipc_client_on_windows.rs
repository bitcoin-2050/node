//! `-ipcconnect` on Windows, where no node listens on a socket of this kind: every call goes over HTTP, and an address
//! given is refused.

use super::CliError;
use crate::tools::args::ArgsManager;
use crate::tools::text::shown;

/// The option's default: IPC when the socket is there, HTTP otherwise.
const AUTO_ADDRESS: &[u8] = b"auto";
/// The option's value that turns IPC off (`-noipcconnect`).
const DISABLED_ADDRESS: &[u8] = b"0";

/// How a call reaches the server.
#[derive(Debug)]
pub(super) enum Route {
    /// Over HTTP.
    Http,
}

/// The route of a call.
///
/// # Errors
///
/// The message: an address given.
pub(super) fn route(args: &ArgsManager) -> Result<Route, CliError> {
    let address = args.get_arg_or("-ipcconnect", "auto");
    if address.is_empty() || [AUTO_ADDRESS, DISABLED_ADDRESS].contains(&address.as_slice()) {
        return Ok(Route::Http);
    }
    if args.is_arg_set("-rpcconnect") && !args.is_arg_negated("-rpcconnect") {
        return Err(CliError::Runtime(
            "-rpcconnect and -ipcconnect options cannot both be enabled".to_owned(),
        ));
    }
    Err(CliError::Runtime(format!(
        "-ipcconnect={}: this interface is not offered on Windows, use -rpcconnect",
        shown(&address)
    )))
}
