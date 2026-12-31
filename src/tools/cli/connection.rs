//! A call to the server: the host and port from `-rpcconnect` and `-rpcport`, the credentials from
//! `-rpcpassword` or the cookie, the wallet's endpoint, the reply's status read, and `-rpcwait`'s
//! retries.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::{Duration, Instant};

use super::handlers::RequestHandler;
use super::http::{ConnectionFailure, PostRequest, Server, post};
use super::ipc_client::{self, Route};
use super::netinfo::NetinfoContext;
use super::options::{
    DEFAULT_HTTP_CLIENT_TIMEOUT_SECONDS, DEFAULT_RPC_CONNECT, DEFAULT_WAIT_CLIENT_TIMEOUT_SECONDS,
};
use super::{CliEnvironment, CliError};
use bitcoin2050_utxo_store::held_files;

use crate::chain::ChainName;
use crate::settings::DAEMON_NAME;
use crate::settings::data_directory::default_rpc_port;
use crate::tools::CLI_NAME;
use crate::tools::args::ArgsManager;
use crate::tools::args::numbers::to_integral;
use crate::tools::text::shown;
use crate::tools::univalue::{JsonValue, parse};

/// The cookie's default name.
const COOKIE_FILE_NAME: &str = ".cookie";
/// The code for a server still starting (`RPC_IN_WARMUP`).
const RPC_IN_WARMUP: i32 = -28;
/// The "indefinite" timeout: five years of 365.2425 days, in minutes.
const INDEFINITE_TIMEOUT: Duration = Duration::from_mins(2_629_746);
/// The pause between two attempts under `-rpcwait`.
const WAIT_RETRY_PAUSE: Duration = Duration::from_secs(1);
/// HTTP statuses the node treats apart.
const HTTP_BAD_REQUEST: i32 = 400;
const HTTP_UNAUTHORIZED: i32 = 401;
const HTTP_NOT_FOUND: i32 = 404;
const HTTP_INTERNAL_SERVER_ERROR: i32 = 500;
const HTTP_SERVICE_UNAVAILABLE: i32 = 503;

/// What reading the cookie gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CookieOutcome {
    Read,
    Unreadable,
    Disabled,
}

/// `-rpcwallet`, `None` when unset or negated.
#[must_use]
pub fn rpc_wallet_name(args: &ArgsManager) -> Option<Vec<u8>> {
    if args.is_arg_negated("-rpcwallet") {
        return None;
    }
    args.get_arg("-rpcwallet")
}

/// An `int64` option assigned to an `int`: the low 32 bits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the value wraps to 32 bits, as clients expect"
)]
fn wrapped_to_int(value: i64) -> i32 {
    value as i32
}

/// The wallet's endpoint, its name percent-encoded, or `/`.
fn endpoint_of(wallet_name: Option<&[u8]>) -> Vec<u8> {
    let Some(name) = wallet_name else {
        return b"/".to_vec();
    };
    let mut endpoint = b"/wallet/".to_vec();
    for byte in name {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if is_unreserved {
            endpoint.push(*byte);
        } else {
            endpoint.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    endpoint
}

/// What one call asks: the method, its arguments, the wallet it goes to.
#[derive(Debug, Clone, Copy)]
pub struct RpcCall<'call> {
    /// The method, empty for the CLI commands, whose handler names its own.
    pub method: &'call [u8],
    /// The arguments after the method.
    pub arguments: &'call [Vec<u8>],
    /// `-rpcwallet`, or the wallet `-getinfo` asks the balance of.
    pub wallet_name: Option<&'call [u8]>,
}

/// One call, retried under `-rpcwait` while the server cannot be reached or warms up.
///
/// # Errors
///
/// [`CliError`]: the connection failed (after the wait, if any), or the message for a refused call
/// or reply.
pub fn connect_and_call(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    handler: &mut RequestHandler,
    call: &RpcCall<'_>,
) -> Result<JsonValue, CliError> {
    let is_waiting = args.get_bool_arg("-rpcwait", false);
    let wait_option = args.get_int_arg("-rpcwaittimeout", DEFAULT_WAIT_CLIENT_TIMEOUT_SECONDS);
    let wait_seconds = wrapped_to_int(wait_option);
    let wait_duration = Duration::from_secs(u64::try_from(wait_seconds).unwrap_or(0));
    let wait_deadline = Instant::now().checked_add(wait_duration);
    loop {
        let attempt = call_once(args, environment, handler, call);
        let failure = match attempt.and_then(|reply| warmup_as_failure(reply, is_waiting)) {
            Ok(reply) => return Ok(reply),
            Err(CliError::ConnectionFailed(failure)) => failure,
            Err(other) => return Err(other),
        };
        if !is_waiting {
            return Err(CliError::ConnectionFailed(failure));
        }
        let is_before_deadline = wait_deadline.is_some_and(|deadline| Instant::now() < deadline);
        if wait_seconds > 0 && !is_before_deadline {
            return Err(CliError::ConnectionFailed(format!(
                "timeout on transient error: {failure}"
            )));
        }
        std::thread::sleep(WAIT_RETRY_PAUSE);
    }
}

/// Under `-rpcwait`, a server still warming up is a connection to retry.
fn warmup_as_failure(reply: JsonValue, is_waiting: bool) -> Result<JsonValue, CliError> {
    if !is_waiting {
        return Ok(reply);
    }
    let error = reply.get("error");
    if !error.is_null() && error.get("code").get_integer::<i32>()? == RPC_IN_WARMUP {
        return Err(CliError::ConnectionFailed("server in warmup".to_owned()));
    }
    Ok(reply)
}

/// One call, through the IPC socket when `-ipcconnect` finds it, over HTTP otherwise.
fn call_once(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    handler: &mut RequestHandler,
    call: &RpcCall<'_>,
) -> Result<JsonValue, CliError> {
    match ipc_client::route(args)? {
        #[cfg(unix)]
        Route::Ipc(stream) => call_ipc(stream, args, environment, handler, call),
        Route::Http => call_rpc(args, environment, handler, call),
    }
}

/// One call through the IPC socket: the same request and the same reading of the reply as over
/// HTTP, without HTTP's status.
#[cfg(unix)]
fn call_ipc(
    stream: std::os::unix::net::UnixStream,
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    handler: &mut RequestHandler,
    call: &RpcCall<'_>,
) -> Result<JsonValue, CliError> {
    let request = handler
        .prepare_request(args, call.method, call.arguments)?
        .write_compact();
    let endpoint = endpoint_of(call.wallet_name);
    let username = args.get_arg_or("-rpcuser", "");
    let reply_text = ipc_client::execute(
        stream,
        &shown(&request),
        &shown(&endpoint),
        &shown(&username),
    )?;
    processed_reply(args, environment, handler, reply_text.as_bytes())
}

/// The host and port: `-rpcport`, else a port in `-rpcconnect`, else the network's.
fn host_and_port(
    args: &ArgsManager,
    stderr: &mut dyn std::io::Write,
) -> Result<(Vec<u8>, u16), CliError> {
    let chain = args.selected_network().unwrap_or(ChainName::Mainnet);
    let mut port = default_rpc_port(chain);
    let rpc_connect = args.get_arg_or("-rpcconnect", DEFAULT_RPC_CONNECT);
    let Some((host, connect_port)) = split_host_port(&rpc_connect) else {
        return Err(CliError::Runtime(format!(
            "Invalid port provided in -rpcconnect: {}",
            shown(&rpc_connect)
        )));
    };
    if connect_port != 0 {
        port = connect_port;
    }
    if let Some(rpc_port_text) = args.get_arg("-rpcport") {
        let rpc_port = to_integral::<u16>(&rpc_port_text).unwrap_or(0);
        if rpc_port == 0 {
            return Err(CliError::Runtime(format!(
                "Invalid port provided in -rpcport: {}",
                shown(&rpc_port_text)
            )));
        }
        port = rpc_port;
        if connect_port != 0 {
            super::write_out(
                stderr,
                format!("Warning: Port specified in both -rpcconnect and -rpcport. Using -rpcport {port}\n").as_bytes(),
            );
        }
    }
    Ok((host, port))
}

/// `host[:port]`, `[v6]:port`: `None` for a port that is no number or is 0; the port is 0 when none
/// is given.
#[must_use]
pub fn split_host_port(text: &[u8]) -> Option<(Vec<u8>, u16)> {
    let mut host_part = text;
    let mut port = 0_u16;
    let mut is_valid = true;
    if let Some(colon) = text.iter().rposition(|byte| *byte == b':') {
        let is_bracketed = text.first() == Some(&b'[')
            && colon > 0
            && text.get(colon.saturating_sub(1)) == Some(&b']');
        let has_other_colon = colon > 0
            && text
                .get(..colon)
                .is_some_and(|before| before.contains(&b':'));
        if colon == 0 || is_bracketed || !has_other_colon {
            is_valid = false;
            if let Some(parsed) =
                to_integral::<u16>(text.get(colon.saturating_add(1)..).unwrap_or_default())
            {
                host_part = text.get(..colon).unwrap_or_default();
                port = parsed;
                is_valid = port != 0;
            }
        }
    }
    if !is_valid {
        return None;
    }
    let unbracketed = host_part
        .strip_prefix(b"[")
        .and_then(|inner| inner.strip_suffix(b"]"))
        .unwrap_or(host_part);
    Some((unbracketed.to_vec(), port))
}

/// The cookie's first line: `-rpccookiefile`, relative to the network's data directory, or
/// `.cookie` there; disabled by `-norpccookiefile`.
fn read_cookie(args: &ArgsManager) -> (Vec<u8>, CookieOutcome) {
    let given = args.get_path_arg("-rpccookiefile", Path::new(COOKIE_FILE_NAME));
    if given.as_os_str().is_empty() {
        return (Vec::new(), CookieOutcome::Disabled);
    }
    let path = args.network_path_for(&given);
    let Ok(file) = held_files::open(&path) else {
        return (Vec::new(), CookieOutcome::Unreadable);
    };
    let mut first_line = Vec::new();
    // `getline` leaves the credentials empty when the read fails; so does this.
    if BufReader::new(file)
        .read_until(b'\n', &mut first_line)
        .is_err()
    {
        first_line.clear();
    }
    if first_line.last() == Some(&b'\n') {
        first_line.pop();
    }
    (first_line, CookieOutcome::Read)
}

/// Base64 with padding.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digit = |value: u32| -> u8 {
        let position = usize::try_from(value & 0x3f).unwrap_or(0);
        ALPHABET.get(position).copied().unwrap_or(b'=')
    };
    let mut encoded = Vec::new();
    for group in bytes.chunks(3) {
        let first = u32::from(group.first().copied().unwrap_or(0));
        let second = u32::from(group.get(1).copied().unwrap_or(0));
        let third = u32::from(group.get(2).copied().unwrap_or(0));
        let joined = (first << 16) | (second << 8) | third;
        encoded.push(digit(joined >> 18));
        encoded.push(digit(joined >> 12));
        encoded.push(if group.len() > 1 {
            digit(joined >> 6)
        } else {
            b'='
        });
        encoded.push(if group.len() > 2 { digit(joined) } else { b'=' });
    }
    encoded
}

/// One call over HTTP.
fn call_rpc(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    handler: &mut RequestHandler,
    call: &RpcCall<'_>,
) -> Result<JsonValue, CliError> {
    let (host, port) = host_and_port(args, environment.stderr)?;
    let timeout_seconds =
        wrapped_to_int(args.get_int_arg("-rpcclienttimeout", DEFAULT_HTTP_CLIENT_TIMEOUT_SECONDS));
    let timeout = match u64::try_from(timeout_seconds) {
        Ok(seconds) if seconds > 0 => Duration::from_secs(seconds),
        Ok(_) | Err(_) => INDEFINITE_TIMEOUT,
    };
    let mut body = handler
        .prepare_request(args, call.method, call.arguments)?
        .write_compact();
    body.push(b'\n');
    let endpoint = endpoint_of(call.wallet_name);
    let server = Server {
        host: &host,
        port,
        timeout,
    };
    let post_as = |credentials: &[u8]| {
        let authorization = [b"Basic ".as_slice(), &encode_base64(credentials)].concat();
        let headers = [
            ("Content-Type", b"application/json".to_vec()),
            ("Authorization", authorization),
        ];
        let request = PostRequest {
            endpoint: &endpoint,
            headers: &headers,
            body: &body,
        };
        post(&server, &request).map_err(|failure| communication_failure(&host, port, &failure))
    };
    let (credentials, mut cookie) = credentials_of(args);
    let mut response = post_as(&credentials)?;
    if response.status == HTTP_UNAUTHORIZED {
        // A node that starts writes its cookie while the client connects: Windows tries again for two
        // seconds before it says that nobody listens.
        let (credentials_now, cookie_now) = credentials_of(args);
        if credentials_now != credentials {
            cookie = cookie_now;
            response = post_as(&credentials_now)?;
        }
    }
    let reply_text = check_status(args, response.status, response.body, cookie)?;
    processed_reply(args, environment, handler, &reply_text)
}

/// The server's reply read by the request's handler.
fn processed_reply(
    args: &ArgsManager,
    environment: &mut CliEnvironment<'_>,
    handler: &mut RequestHandler,
    reply_text: &[u8],
) -> Result<JsonValue, CliError> {
    let Some(reply) = parse(reply_text) else {
        return Err(CliError::Runtime(
            "couldn't parse reply from server".to_owned(),
        ));
    };
    let context = NetinfoContext {
        chain: args.selected_network().unwrap_or(ChainName::Mainnet),
        now_seconds: (environment.clock)(),
    };
    let processed = handler.process_reply(&reply, &context)?;
    if processed.element_count() == 0 {
        return Err(CliError::Runtime(
            "expected reply to have result, error and id properties".to_owned(),
        ));
    }
    Ok(processed)
}

/// `-rpcuser:-rpcpassword`, or the cookie and how its reading went.
fn credentials_of(args: &ArgsManager) -> (Vec<u8>, Option<CookieOutcome>) {
    let password = args.get_arg_or("-rpcpassword", "");
    if password.is_empty() {
        let (cookie_credentials, outcome) = read_cookie(args);
        return (cookie_credentials, Some(outcome));
    }
    let username = args.get_arg_or("-rpcuser", "");
    ([username.as_slice(), b":", &password].concat(), None)
}

fn communication_failure(host: &[u8], port: u16, failure: &ConnectionFailure) -> CliError {
    let detail = if failure.0.is_empty() {
        String::new()
    } else {
        format!(" ({})", failure.0)
    };
    CliError::ConnectionFailed(format!(
        "Error while attempting to communicate with server {}:{port}{detail}\n\nMake sure the {DAEMON_NAME} server is running and that you are connecting to the correct RPC port.\nUse \"{CLI_NAME} -help\" for more info.",
        shown(host)
    ))
}

/// The body if the status lets it through, else the message.
fn check_status(
    args: &ArgsManager,
    status: i32,
    body: Vec<u8>,
    cookie: Option<CookieOutcome>,
) -> Result<Vec<u8>, CliError> {
    if status == HTTP_UNAUTHORIZED {
        let reason = match cookie {
            Some(CookieOutcome::Unreadable) => {
                "Failed to read cookie file and no rpcpassword was specified."
            }
            Some(CookieOutcome::Disabled) => {
                "Cookie file was disabled via -norpccookiefile and no rpcpassword was specified."
            }
            Some(CookieOutcome::Read) => {
                "Cookie file credentials were invalid and no rpcpassword was specified."
            }
            None => "Incorrect rpcuser or rpcpassword were specified.",
        };
        return Err(CliError::Runtime(format!(
            "Authorization failed: {reason} Configuration file: ({})",
            args.config_file_path().display()
        )));
    }
    if status == HTTP_SERVICE_UNAVAILABLE {
        return Err(CliError::Runtime(format!(
            "Server response: {}",
            shown(&body)
        )));
    }
    let is_passed_error = matches!(
        status,
        HTTP_BAD_REQUEST | HTTP_NOT_FOUND | HTTP_INTERNAL_SERVER_ERROR
    );
    if status >= HTTP_BAD_REQUEST && !is_passed_error {
        return Err(CliError::Runtime(format!(
            "server returned HTTP error {status}"
        )));
    }
    if body.is_empty() {
        return Err(CliError::Runtime("no response from server".to_owned()));
    }
    Ok(body)
}
