//! The HTTP client.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use crate::socket_timeouts;
use crate::tools::args::numbers::{to_integral, to_integral_hex};
use crate::tools::text::shown;

/// What `recv` reads at once.
const RECEIVE_BUFFER_BYTES: usize = 4096;
/// The most addresses a name resolves to.
const MAX_RESOLVED_ADDRESSES: usize = 256;
/// The shortest status line, `HTTP/1.1 200`.
const MIN_STATUS_LINE_BYTES: usize = 12;
/// The end of the headers.
const HEADERS_END: &[u8] = b"\r\n\r\n";
/// A line's end in the chunked encoding.
const LINE_END: &[u8] = b"\r\n";

/// A reply's status and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: i32,
    /// The body, chunks joined.
    pub body: Vec<u8>,
}

/// Why nothing was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiveFailure {
    /// The deadline passed (`"timeout"`).
    Timeout,
    /// The server closed the connection (`"EOF"`).
    EndOfStream,
    /// A permanent error (`"Read error: …"`).
    Failed(String),
}

impl ReceiveFailure {
    fn message(&self) -> String {
        match self {
            ReceiveFailure::Timeout => "timeout".to_owned(),
            ReceiveFailure::EndOfStream => "EOF".to_owned(),
            ReceiveFailure::Failed(reason) => format!("Read error: {reason}"),
        }
    }
}

/// Where the reply's bytes come from: the socket, or a test's bytes.
pub trait ByteSource {
    /// The next bytes before `deadline`, `Ok(None)` for a transient error to retry.
    ///
    /// # Errors
    ///
    /// [`ReceiveFailure`]: the deadline passed, the server closed, a permanent error.
    fn receive(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, ReceiveFailure>;
}

/// A refused reply (`HTTPError`), the message.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpError(&'static str);

/// Why the reply could not be had, with its message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionFailure(pub String);

impl From<ReceiveFailure> for ConnectionFailure {
    fn from(failure: ReceiveFailure) -> ConnectionFailure {
        ConnectionFailure(failure.message())
    }
}

impl From<HttpError> for ConnectionFailure {
    fn from(error: HttpError) -> ConnectionFailure {
        ConnectionFailure(format!("HTTP error: {}", error.0))
    }
}

/// A connected socket as a [`ByteSource`].
struct SocketSource<'stream> {
    stream: &'stream mut TcpStream,
}

impl ByteSource for SocketSource<'_> {
    fn receive(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, ReceiveFailure> {
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(ReceiveFailure::Timeout);
        }
        if socket_timeouts::set_read_timeout(self.stream, Some(time_left)).is_err() {
            return Err(ReceiveFailure::Timeout);
        }
        let mut buffer = [0_u8; RECEIVE_BUFFER_BYTES];
        match self.stream.read(&mut buffer) {
            Ok(0) => Err(ReceiveFailure::EndOfStream),
            Ok(received) => Ok(Some(buffer.get(..received).unwrap_or_default().to_vec())),
            Err(error) if error.kind() == ErrorKind::Interrupted => Ok(None),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Err(ReceiveFailure::Timeout)
            }
            Err(error) => Err(ReceiveFailure::Failed(system_error_text(&error))),
        }
    }
}

/// An error: the system's text, then its number.
fn system_error_text(error: &std::io::Error) -> String {
    let description = crate::tools::text::os_error_description(error);
    match error.raw_os_error() {
        Some(code) => format!("{description} ({code})"),
        None => description,
    }
}

/// The server a request goes to.
#[derive(Debug, Clone, Copy)]
pub struct Server<'host> {
    /// Its name or address, without brackets.
    pub host: &'host [u8],
    pub port: u16,
    /// The time allowed to connect, to send, then to read the reply.
    pub timeout: Duration,
}

/// What is posted.
#[derive(Debug, Clone, Copy)]
pub struct PostRequest<'request> {
    /// The path, `/` or `/wallet/<name>`.
    pub endpoint: &'request [u8],
    /// The headers after `Content-Length`.
    pub headers: &'request [(&'request str, Vec<u8>)],
    pub body: &'request [u8],
}

/// A reply's headers, names and values.
type Headers = Vec<(Vec<u8>, Vec<u8>)>;

/// One `POST` to the server (`HTTPClient::Connect`, `Post`).
///
/// # Errors
///
/// [`ConnectionFailure`] with the message: no address, no connection, the request not sent, or the
/// reply not read.
pub fn post(
    server: &Server<'_>,
    request: &PostRequest<'_>,
) -> Result<HttpResponse, ConnectionFailure> {
    let mut stream = connect(server.host, server.port, server.timeout)?;
    let request_bytes = request_bytes(server.host, request.endpoint, request.headers, request.body);
    if !send_request(&mut stream, &request_bytes, deadline_after(server.timeout)) {
        return Err(ConnectionFailure("Failed to send HTTP request".to_owned()));
    }
    let read_deadline = deadline_after(server.timeout);
    let mut source = SocketSource {
        stream: &mut stream,
    };
    read_response(&mut source, read_deadline)
}

/// Now plus `timeout`; a year from now if the clock cannot hold it.
fn deadline_after(timeout: Duration) -> Instant {
    const FALLBACK_SECONDS: u64 = 365 * 24 * 3600;
    let now = Instant::now();
    now.checked_add(timeout)
        .or_else(|| now.checked_add(Duration::from_secs(FALLBACK_SECONDS)))
        .unwrap_or(now)
}

/// The addresses `host` names, then the first that accepts before the deadline.
fn connect(host: &[u8], port: u16, timeout: Duration) -> Result<TcpStream, ConnectionFailure> {
    let addresses = resolve(host, port);
    if addresses.is_empty() {
        return Err(ConnectionFailure(format!(
            "Could not resolve host: {}",
            shown(host)
        )));
    }
    let deadline = deadline_after(timeout);
    for address in addresses {
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            break;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&address, time_left) {
            return Ok(stream);
        }
    }
    Err(ConnectionFailure(
        "Could not connect to the server".to_owned(),
    ))
}

/// What the system resolves `host` to, at most the bound; nothing for a name that is no text or
/// does not resolve.
fn resolve(host: &[u8], port: u16) -> Vec<SocketAddr> {
    let Ok(host_text) = std::str::from_utf8(host) else {
        return Vec::new();
    };
    match (host_text, port).to_socket_addrs() {
        Ok(addresses) => addresses.take(MAX_RESOLVED_ADDRESSES).collect(),
        Err(_) => Vec::new(),
    }
}

/// The request: `Host` without the port, `Connection: close`, the length, then the caller's
/// headers.
fn request_bytes(
    host: &[u8],
    endpoint: &[u8],
    headers: &[(&str, Vec<u8>)],
    body: &[u8],
) -> Vec<u8> {
    let mut request = Vec::new();
    request.extend_from_slice(b"POST ");
    request.extend_from_slice(endpoint);
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(host);
    request.extend_from_slice(
        format!(
            "\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        )
        .as_bytes(),
    );
    for (name, value) in headers {
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    request
}

/// Sends every byte before the deadline (`SendRequest`); false on a timeout or a permanent error.
fn send_request(stream: &mut TcpStream, request: &[u8], deadline: Instant) -> bool {
    let mut remaining = request;
    while !remaining.is_empty() {
        let time_left = deadline.saturating_duration_since(Instant::now());
        if time_left.is_zero() || stream.set_write_timeout(Some(time_left)).is_err() {
            return false;
        }
        match stream.write(remaining) {
            Ok(0) => return false,
            Ok(sent) => remaining = remaining.get(sent..).unwrap_or_default(),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    true
}

/// The next bytes, retried past transient errors.
fn receive_more(source: &mut dyn ByteSource, deadline: Instant) -> Result<Vec<u8>, ReceiveFailure> {
    loop {
        if let Some(bytes) = source.receive(deadline)? {
            return Ok(bytes);
        }
    }
}

/// The reply.
///
/// # Errors
///
/// [`ConnectionFailure`]: the message for a refused reply or a failed read.
pub fn read_response(
    source: &mut dyn ByteSource,
    deadline: Instant,
) -> Result<HttpResponse, ConnectionFailure> {
    let mut buffer = Vec::new();
    let headers_end = loop {
        let more = receive_more(source, deadline)?;
        buffer.extend_from_slice(&more);
        if let Some(position) = find(&buffer, HEADERS_END) {
            break position.saturating_add(HEADERS_END.len());
        }
    };
    let header_bytes = buffer.get(..headers_end).unwrap_or_default().to_vec();
    let (status, headers) = read_head(&header_bytes)?;
    let body_start = buffer.split_off(headers_end);
    let body = match body_framing(&headers)? {
        BodyFraming::Chunked => read_chunked(source, body_start, deadline)?,
        BodyFraming::Length(length) if length > 0 => {
            read_length(source, body_start, length, deadline)?
        }
        BodyFraming::Length(_) => read_until_close(source, body_start, deadline)?,
    };
    Ok(HttpResponse { status, body })
}

/// How the body ends.
enum BodyFraming {
    Chunked,
    Length(usize),
}

/// The status and the headers (`HTTPResponseHeaders::Read`), from the header block.
fn read_head(header_bytes: &[u8]) -> Result<(i32, Headers), HttpError> {
    let mut lines = header_lines(header_bytes).into_iter();
    let status_line = lines
        .next()
        .ok_or(HttpError("Failed to read status line"))?;
    let status = status_of(status_line)?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or(HttpError("Header missing colon (:)"))?;
        let (key, with_colon) = line.split_at(colon);
        let key = trim_whitespace(key);
        if key.is_empty() {
            return Err(HttpError("Empty header name"));
        }
        let value = trim_whitespace(with_colon.get(1..).unwrap_or_default());
        headers.push((key.to_vec(), value.to_vec()));
    }
    Ok((status, headers))
}

/// The block's lines: split at `\n`, one `\r` off the end, a last line without `\n` left out.
fn header_lines(block: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut rest = block;
    while let Some(newline) = rest.iter().position(|byte| *byte == b'\n') {
        let (line, after) = rest.split_at(newline);
        lines.push(line.strip_suffix(b"\r").unwrap_or(line));
        rest = after.get(1..).unwrap_or_default();
    }
    lines
}

fn status_of(status_line: &[u8]) -> Result<i32, HttpError> {
    const STATUS_CODE_DIGITS: usize = 3;
    if status_line.len() < MIN_STATUS_LINE_BYTES || !status_line.starts_with(b"HTTP/") {
        return Err(HttpError("Invalid status line"));
    }
    let space = status_line
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or(HttpError("Invalid status line format"))?;
    let code_start = space.saturating_add(1);
    let code_end = code_start.saturating_add(STATUS_CODE_DIGITS);
    if space.saturating_add(4) > status_line.len() {
        return Err(HttpError("Invalid status line format"));
    }
    let code = status_line.get(code_start..code_end).unwrap_or_default();
    to_integral::<i32>(code).ok_or(HttpError("Invalid status code"))
}

/// The first header named `name`, case aside.
fn header_value<'headers>(
    headers: &'headers [(Vec<u8>, Vec<u8>)],
    name: &str,
) -> Option<&'headers [u8]> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(_, value)| value.as_slice())
}

/// `Transfer-Encoding: chunked` wins over `Content-Length`.
fn body_framing(headers: &[(Vec<u8>, Vec<u8>)]) -> Result<BodyFraming, HttpError> {
    if let Some(encoding) = header_value(headers, "transfer-encoding")
        && find(&encoding.to_ascii_lowercase(), b"chunked").is_some()
    {
        return Ok(BodyFraming::Chunked);
    }
    let Some(length_text) = header_value(headers, "content-length") else {
        return Ok(BodyFraming::Length(0));
    };
    let length = to_integral::<usize>(length_text).ok_or(HttpError("Invalid Content-Length"))?;
    Ok(BodyFraming::Length(length))
}

fn read_length(
    source: &mut dyn ByteSource,
    mut buffer: Vec<u8>,
    length: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ConnectionFailure> {
    while buffer.len() < length {
        let more = receive_more(source, deadline)?;
        buffer.extend_from_slice(&more);
    }
    buffer.truncate(length);
    Ok(buffer)
}

fn read_until_close(
    source: &mut dyn ByteSource,
    mut buffer: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ConnectionFailure> {
    loop {
        match receive_more(source, deadline) {
            Ok(more) => buffer.extend_from_slice(&more),
            Err(ReceiveFailure::EndOfStream) => return Ok(buffer),
            Err(failure) => return Err(failure.into()),
        }
    }
}

/// The chunked body: each chunk's size line (extensions after `;` left out), its data and the two
/// bytes after it, until the empty chunk and its trailer.
fn read_chunked(
    source: &mut dyn ByteSource,
    mut buffer: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ConnectionFailure> {
    let mut body = Vec::new();
    loop {
        if let Some(line_end) = find(&buffer, LINE_END) {
            let chunk_size = chunk_size_of(buffer.get(..line_end).unwrap_or_default())?;
            let chunk_start = line_end.saturating_add(LINE_END.len());
            if chunk_size == 0 {
                buffer.drain(..chunk_start);
                skip_trailer(source, buffer, deadline)?;
                return Ok(body);
            }
            let chunk_end = chunk_end_of(chunk_start, chunk_size)?;
            if buffer.len() >= chunk_end {
                let data_end = chunk_end.saturating_sub(LINE_END.len());
                body.extend_from_slice(buffer.get(chunk_start..data_end).unwrap_or_default());
                buffer.drain(..chunk_end);
                continue;
            }
        }
        let more = receive_more(source, deadline)?;
        buffer.extend_from_slice(&more);
    }
}

fn chunk_size_of(size_line: &[u8]) -> Result<u64, HttpError> {
    let without_extensions = match size_line.iter().position(|byte| *byte == b';') {
        Some(semicolon) => size_line.get(..semicolon).unwrap_or_default(),
        None => size_line,
    };
    to_integral_hex(trim_whitespace(without_extensions)).ok_or(HttpError("Invalid chunk size"))
}

/// Where a chunk and its two closing bytes end; refused past the address space.
fn chunk_end_of(chunk_start: usize, chunk_size: u64) -> Result<usize, HttpError> {
    let too_large = HttpError("Chunk size too large");
    let size = usize::try_from(chunk_size).map_err(|_| HttpError("Chunk size too large"))?;
    chunk_start
        .checked_add(size)
        .and_then(|end| end.checked_add(LINE_END.len()))
        .ok_or(too_large)
}

/// The lines after the empty chunk, until an empty one.
fn skip_trailer(
    source: &mut dyn ByteSource,
    mut buffer: Vec<u8>,
    deadline: Instant,
) -> Result<(), ReceiveFailure> {
    loop {
        let Some(line_end) = find(&buffer, LINE_END) else {
            let more = receive_more(source, deadline)?;
            buffer.extend_from_slice(&more);
            continue;
        };
        buffer.drain(..line_end.saturating_add(LINE_END.len()));
        if line_end == 0 {
            return Ok(());
        }
    }
}

/// The first position of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The text without the blanks around it.
fn trim_whitespace(bytes: &[u8]) -> &[u8] {
    const WHITESPACE: &[u8] = b" \x0c\n\r\t\x0b";
    let start = bytes
        .iter()
        .position(|byte| !WHITESPACE.contains(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !WHITESPACE.contains(byte))
        .map_or(start, |last| last.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}

/// Bytes handed out piece by piece, then the end of the stream: the reader's tests and its fuzz
/// target.
#[derive(Debug, Clone)]
pub struct PiecewiseSource {
    pieces: std::collections::VecDeque<Vec<u8>>,
}

impl PiecewiseSource {
    /// `bytes` cut at each of `cut_points`.
    #[must_use]
    pub fn new(bytes: &[u8], cut_points: &[usize]) -> PiecewiseSource {
        let mut pieces = std::collections::VecDeque::new();
        let mut start = 0;
        let mut sorted_cuts = cut_points.to_vec();
        sorted_cuts.sort_unstable();
        for cut in sorted_cuts {
            let end = cut.min(bytes.len());
            if end > start {
                pieces.push_back(bytes.get(start..end).unwrap_or_default().to_vec());
                start = end;
            }
        }
        if start < bytes.len() {
            pieces.push_back(bytes.get(start..).unwrap_or_default().to_vec());
        }
        PiecewiseSource { pieces }
    }
}

impl ByteSource for PiecewiseSource {
    fn receive(&mut self, _deadline: Instant) -> Result<Option<Vec<u8>>, ReceiveFailure> {
        self.pieces
            .pop_front()
            .map(Some)
            .ok_or(ReceiveFailure::EndOfStream)
    }
}

#[cfg(test)]
mod tests;
