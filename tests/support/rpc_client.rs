//! A JSON-RPC client of its own for the tests, so that an error of the node's client cannot hide
//! one of its server.

use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HEADERS_END: &[u8] = b"\r\n\r\n";

/// Why a call has no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RpcError {
    /// The node answered with an error.
    Remote {
        code: i64,
        /// Its text.
        message: String,
    },
    /// No answer that could be read.
    Failed(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RpcError::Remote { code, message } => write!(formatter, "error {code}: {message}"),
            RpcError::Failed(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for RpcError {}

fn failed(error: impl fmt::Display) -> RpcError {
    RpcError::Failed(error.to_string())
}

/// The `user:password` a client signs in with.
#[derive(Debug, Clone)]
pub(crate) struct RpcCookie(String);

impl RpcCookie {
    /// Reads the cookie file of a node.
    pub(crate) fn read_from_file(path: &Path) -> Result<RpcCookie, RpcError> {
        let text = fs::read_to_string(path).map_err(failed)?;
        RpcCookie::from_cookie_text(&text)
    }

    /// The cookie `text`, one line `user:password`.
    pub(crate) fn from_cookie_text(text: &str) -> Result<RpcCookie, RpcError> {
        let line = text.trim_end();
        let is_whole = line
            .split_once(':')
            .is_some_and(|(user, password)| !user.is_empty() && !password.is_empty());
        if !is_whole || line.contains('\n') {
            return Err(failed("the cookie is not user:password"));
        }
        Ok(RpcCookie(line.to_owned()))
    }
}

/// A client of the node at one address.
#[derive(Debug)]
pub(crate) struct RpcClient {
    address: SocketAddr,
    cookie: RpcCookie,
    last_id: u64,
}

impl RpcClient {
    /// A client of the node at `address`.
    pub(crate) fn new(address: SocketAddr, cookie: RpcCookie) -> RpcClient {
        RpcClient {
            address,
            cookie,
            last_id: 0,
        }
    }

    /// Calls `method`, and waits at most `patience` for each part of the answer.
    pub(crate) fn call(
        &mut self,
        method: &str,
        params: &Value,
        patience: Duration,
    ) -> Result<Value, RpcError> {
        self.call_at("/", method, params, patience)
    }

    /// The same at `path`: `/wallet/<name>` is for the wallet of that name.
    pub(crate) fn call_at(
        &mut self,
        path: &str,
        method: &str,
        params: &Value,
        patience: Duration,
    ) -> Result<Value, RpcError> {
        let body = self.next_request(method, params).to_string();
        let answer = self.answer_to(path, &body, patience)?;
        result_of(read_json(&answer)?)
    }

    /// The answers to `calls`, each a method and its parameters, all asked at once: thousands of connections, one for each, would use up those that a
    /// computer remembers.
    #[allow(
        dead_code,
        reason = "shared by several test programs, each using its own part"
    )]
    pub(crate) fn call_all(
        &mut self,
        calls: &[(&str, Value)],
        patience: Duration,
    ) -> Result<Vec<Result<Value, RpcError>>, RpcError> {
        let requests = calls
            .iter()
            .map(|(method, params)| self.next_request(method, params));
        let body = Value::Array(requests.collect()).to_string();
        let answer = read_json(&self.answer_to("/", &body, patience)?)?;
        let Value::Array(answers) = answer else {
            return Err(failed(format!("one answer to {} calls", calls.len())));
        };
        if answers.len() != calls.len() {
            let count = answers.len();
            return Err(failed(format!("{count} answers to {} calls", calls.len())));
        }
        Ok(answers.into_iter().map(result_of).collect())
    }

    fn next_request(&mut self, method: &str, params: &Value) -> Value {
        self.last_id += 1;
        json!({"jsonrpc": "2.0", "id": self.last_id, "method": method, "params": params})
    }

    /// The body of the answer to one HTTP request.
    fn answer_to(&self, path: &str, body: &str, patience: Duration) -> Result<Vec<u8>, RpcError> {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.address,
            encode_base64(self.cookie.0.as_bytes()),
            body.len()
        );
        let mut stream =
            TcpStream::connect_timeout(&self.address, CONNECT_TIMEOUT).map_err(failed)?;
        stream.set_read_timeout(Some(patience)).map_err(failed)?;
        stream.write_all(request.as_bytes()).map_err(failed)?;
        read_body(&mut stream)
    }
}

/// The body of an answer, up to its announced length: the node closes a little later.
fn read_body(stream: &mut TcpStream) -> Result<Vec<u8>, RpcError> {
    let mut answer = Vec::new();
    let mut chunk = [0; 16 * 1024];
    loop {
        if let Some(body) = whole_body(&answer) {
            return Ok(body.to_vec());
        }
        let read = stream.read(&mut chunk).map_err(failed)?;
        if read == 0 {
            return Err(failed("the node closed before the end of its answer"));
        }
        answer.extend_from_slice(&chunk[..read]);
    }
}

fn whole_body(answer: &[u8]) -> Option<&[u8]> {
    let headers_length = answer
        .windows(HEADERS_END.len())
        .position(|window| window == HEADERS_END)?;
    let headers = String::from_utf8_lossy(&answer[..headers_length]).to_ascii_lowercase();
    let announced = headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))?;
    let body_length: usize = announced.trim().parse().ok()?;
    let body = &answer[headers_length + HEADERS_END.len()..];
    (body.len() >= body_length).then(|| &body[..body_length])
}

fn read_json(body: &[u8]) -> Result<Value, RpcError> {
    serde_json::from_slice(body)
        .map_err(|error| failed(format!("{error}: {}", String::from_utf8_lossy(body))))
}

fn result_of(mut answer: Value) -> Result<Value, RpcError> {
    let error = answer["error"].take();
    if error.is_null() {
        return Ok(with_plain_numbers(answer["result"].take()));
    }
    Err(RpcError::Remote {
        code: error["code"].as_i64().unwrap_or_default(),
        message: error["message"].as_str().unwrap_or_default().to_owned(),
    })
}

/// `value`, its numbers as a test writes them: the node writes an amount with its eight decimals, and `0.10000000` is `0.1`.
pub(crate) fn with_plain_numbers(value: Value) -> Value {
    match value {
        Value::Number(number) => {
            let integer = number.as_i64().map(Value::from);
            let real = || number.as_f64().map(Value::from);
            integer.or_else(real).unwrap_or(Value::Null)
        }
        Value::Array(items) => items.into_iter().map(with_plain_numbers).collect(),
        Value::Object(entries) => entries
            .into_iter()
            .map(|(key, held)| (key, with_plain_numbers(held)))
            .collect(),
        other @ (Value::Null | Value::Bool(_) | Value::String(_)) => other,
    }
}

/// `bytes` in base64 (RFC 4648), padded.
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for group in bytes.chunks(3) {
        let mut packed = 0;
        for position in 0..3 {
            packed = packed << 8 | usize::from(group.get(position).copied().unwrap_or(0));
        }
        for position in 0..4 {
            if position <= group.len() {
                text.push(char::from(ALPHABET[packed >> (18 - 6 * position) & 63]));
            } else {
                text.push('=');
            }
        }
    }
    text
}
