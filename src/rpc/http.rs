//! HTTP/1.1: a request is read line by line within the bounds before anything is allocated for its
//! body, with a `Content-Length` or chunked body.

use std::time::SystemTime;

use zeroize::Zeroize;

use crate::http_date::rfc1123_date;
use crate::secret_bytes;

/// The request line, the headers, and a chunked body's trailer, each bounded by it.
pub const MAX_HEADERS_BYTES: usize = 8_192;
/// 32 MiB.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// The length of `GET / HTTP/1.0`.
const MIN_REQUEST_LINE_BYTES: usize = 14;
/// The longest line read before the request fails.
const MAX_LINE_BYTES: usize = MAX_HEADERS_BYTES;
/// The highest minor version the node accepts after `HTTP/1.`.
const MAX_MINOR_VERSION: u8 = 9;
/// The default content type when a handler set none.
const DEFAULT_CONTENT_TYPE: &str = "text/html; charset=ISO-8859-1";

/// The method of a request (`HTTPRequestMethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Head,
    Put,
    /// Anything else: refused with 405 before any handler.
    Unknown,
}

/// `HTTP/1.x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpVersion {
    /// The digit after the point.
    pub minor: u8,
}

impl HttpVersion {
    /// `HTTP/1.1`, the version for a request it could not read.
    pub const ONE_ONE: HttpVersion = HttpVersion { minor: 1 };
}

/// A complete request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    /// Its target: the path and the query.
    pub target: String,
    pub version: HttpVersion,
    /// Its headers, in order, values trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// It may have held a passphrase, a private key, and the password of the caller: none of them stays in the memory once it is answered.
impl Drop for HttpRequest {
    fn drop(&mut self) {
        self.body.zeroize();
        for (_, value) in &mut self.headers {
            value.zeroize();
        }
    }
}

impl HttpRequest {
    /// The first header named `name`, the case of the name ignored.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        first_header(&self.headers, name)
    }
}

fn first_header<'headers>(
    headers: &'headers [(String, String)],
    name: &str,
) -> Option<&'headers str> {
    for (header_name, value) in headers {
        if header_name.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
    None
}

/// Why a request was refused before it reached a handler, answered 400, except
/// [`HttpParseError::BodyTooLarge`], answered 413.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParseError {
    /// A line longer than the bound of the headers, [`MAX_HEADERS_BYTES`].
    LineTooLong,
    /// The request line is shorter than `GET / HTTP/1.0`.
    RequestLineTooShort,
    /// The request line holds a NUL byte.
    RequestLineHasNul,
    /// The request line is not three words, or its version is not `HTTP/x.y`.
    MalformedRequestLine,
    /// A version other than `HTTP/1.0` to `HTTP/1.9`.
    BadVersion,
    /// The headers exceed [`MAX_HEADERS_BYTES`].
    HeadersTooLarge,
    /// A header line holds a CR or NUL byte.
    HeaderInvalidCharacter,
    /// A header line without a colon.
    HeaderMissingColon,
    /// A header name with white space.
    HeaderNameHasWhitespace,
    /// A header with an empty name.
    EmptyHeaderName,
    /// Two `Content-Length` headers that differ.
    DifferingContentLengths,
    /// A `Content-Length` that is not a decimal number.
    BadContentLength,
    /// A chunk size that is not a hexadecimal number.
    BadChunkSize,
    /// A chunk not followed by an empty line.
    ImproperChunkTerminator,
    /// The body would exceed [`MAX_BODY_BYTES`].
    BodyTooLarge,
}

/// Where the body's end is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    /// No `Content-Length` and no chunked encoding: no body.
    None,
    /// A body of this many bytes.
    Length(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked,
}

/// Where the parser stands in a chunked body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// Before a chunk's size line.
    SizeLine,
    /// Inside a chunk, this many bytes left.
    Data(usize),
    /// After a chunk's data, before its CRLF.
    DataEnd,
    /// After the last chunk, in the trailer, this many bytes of it read.
    Trailer(usize),
    /// After the trailer.
    Complete,
}

/// A request's line and its headers, those read so far.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestHead {
    method: HttpMethod,
    target: String,
    version: HttpVersion,
    headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParserState {
    /// Before the end of the request line.
    RequestLine,
    /// Before the empty line that ends the headers, which took `header_bytes` so far.
    Headers {
        head: RequestHead,
        header_bytes: usize,
    },
    Body {
        head: RequestHead,
        framing: BodyFraming,
        body: Vec<u8>,
        chunk: ChunkState,
    },
}

/// What is known of a request before its body.
#[derive(Debug, Clone, Copy)]
pub struct AwaitedBody<'parser> {
    head: &'parser RequestHead,
    received_bytes: usize,
}

impl AwaitedBody<'_> {
    /// The first header named `name`, the case of the name ignored.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        first_header(&self.head.headers, name)
    }

    /// The version of the request.
    #[must_use]
    pub fn version(&self) -> HttpVersion {
        self.head.version
    }

    /// The bytes of its body received so far.
    #[must_use]
    pub fn received_bytes(&self) -> usize {
        self.received_bytes
    }
}

/// Reads requests from the bytes of one connection, as they arrive; several requests may follow one
/// another on the same connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestParser {
    received: Vec<u8>,
    state: ParserState,
}

impl Default for RequestParser {
    fn default() -> RequestParser {
        RequestParser::new()
    }
}

impl RequestParser {
    /// A parser at the start of a connection.
    #[must_use]
    pub fn new() -> RequestParser {
        RequestParser {
            received: Vec::new(),
            state: ParserState::RequestLine,
        }
    }

    /// The version of the request being read, once its line is read; `HTTP/1.1` before.
    #[must_use]
    pub fn version_so_far(&self) -> HttpVersion {
        match &self.state {
            ParserState::RequestLine => HttpVersion::ONE_ONE,
            ParserState::Headers { head, .. } | ParserState::Body { head, .. } => head.version,
        }
    }

    /// The line and headers of the request whose body is still to come, if there is one.
    #[must_use]
    pub fn awaited_body(&self) -> Option<AwaitedBody<'_>> {
        match &self.state {
            ParserState::RequestLine | ParserState::Headers { .. } => None,
            ParserState::Body { head, body, .. } => Some(AwaitedBody {
                head,
                received_bytes: body.len(),
            }),
        }
    }

    /// Takes `bytes` received, and returns the next complete request, if they complete one. Bytes
    /// past a complete request are kept for the next call.
    ///
    /// # Errors
    ///
    /// [`HttpParseError`]: the connection is then of no further use.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Option<HttpRequest>, HttpParseError> {
        secret_bytes::append(&mut self.received, bytes);
        self.next_request()
    }

    /// The next complete request from the bytes already received, if any.
    ///
    /// # Errors
    ///
    /// As [`RequestParser::push_bytes`].
    pub fn next_request(&mut self) -> Result<Option<HttpRequest>, HttpParseError> {
        self.advance_request_line()?;
        self.advance_headers()?;
        let is_complete = self.advance_body()?;
        if !is_complete {
            return Ok(None);
        }
        let finished = std::mem::replace(&mut self.state, ParserState::RequestLine);
        let ParserState::Body { head, body, .. } = finished else {
            return Ok(None);
        };
        Ok(Some(HttpRequest {
            method: head.method,
            target: head.target,
            version: head.version,
            headers: head.headers,
            body,
        }))
    }

    /// Reads the request line once it is whole.
    fn advance_request_line(&mut self) -> Result<(), HttpParseError> {
        if self.state != ParserState::RequestLine {
            return Ok(());
        }
        let Some((line, line_bytes)) = read_line(&self.received, 0)? else {
            return Ok(());
        };
        let head = parse_request_line(line)?;
        secret_bytes::take_away_first(&mut self.received, line_bytes);
        self.state = ParserState::Headers {
            head,
            header_bytes: 0,
        };
        Ok(())
    }

    /// Reads the header lines that are whole, and each one once: read again from the first whenever a byte arrives, thousands
    /// of short lines would keep a processor busy for whoever sends one byte at a time.
    fn advance_headers(&mut self) -> Result<(), HttpParseError> {
        let ParserState::Headers { head, header_bytes } = &mut self.state else {
            return Ok(());
        };
        let mut taken_bytes = 0_usize;
        let mut are_complete = false;
        while !are_complete && let Some((line, next)) = read_line(&self.received, taken_bytes)? {
            let line_bytes = next.saturating_sub(taken_bytes);
            *header_bytes = header_bytes.saturating_add(line_bytes);
            if *header_bytes > MAX_HEADERS_BYTES {
                return Err(HttpParseError::HeadersTooLarge);
            }
            taken_bytes = next;
            are_complete = line.is_empty();
            if !are_complete {
                head.headers.push(parse_header_line(line)?);
            }
        }
        secret_bytes::take_away_first(&mut self.received, taken_bytes);
        if are_complete {
            let framing = body_framing(&head.headers)?;
            let whole_head = RequestHead {
                method: head.method,
                target: std::mem::take(&mut head.target),
                version: head.version,
                headers: std::mem::take(&mut head.headers),
            };
            self.state = ParserState::Body {
                head: whole_head,
                framing,
                body: Vec::new(),
                chunk: ChunkState::SizeLine,
            };
        }
        Ok(())
    }

    /// Moves received bytes into the body; whether the body is complete.
    fn advance_body(&mut self) -> Result<bool, HttpParseError> {
        let ParserState::Body {
            framing,
            body,
            chunk,
            ..
        } = &mut self.state
        else {
            return Ok(false);
        };
        match *framing {
            BodyFraming::None => Ok(true),
            BodyFraming::Length(length_bytes) => {
                let missing_bytes = length_bytes.saturating_sub(body.len());
                let taken_bytes = missing_bytes.min(self.received.len());
                let taken = self.received.get(..taken_bytes).unwrap_or_default();
                secret_bytes::append(body, taken);
                secret_bytes::take_away_first(&mut self.received, taken_bytes);
                Ok(body.len() == length_bytes)
            }
            BodyFraming::Chunked => {
                let taken_bytes = advance_chunks(&self.received, body, chunk)?;
                secret_bytes::take_away_first(&mut self.received, taken_bytes);
                Ok(*chunk == ChunkState::Complete)
            }
        }
    }
}

/// The line starting at `start`, without its `\n` or `\r\n`, and where the next starts; `None`
/// until its line feed is received.
fn read_line(received: &[u8], start: usize) -> Result<Option<(&[u8], usize)>, HttpParseError> {
    let rest = received.get(start..).unwrap_or_default();
    let Some(feed_position) = rest.iter().position(|byte| *byte == b'\n') else {
        if rest.len() > MAX_LINE_BYTES {
            return Err(HttpParseError::LineTooLong);
        }
        return Ok(None);
    };
    if feed_position > MAX_LINE_BYTES {
        return Err(HttpParseError::LineTooLong);
    }
    let with_return = rest.get(..feed_position).unwrap_or_default();
    let line = with_return.strip_suffix(b"\r").unwrap_or(with_return);
    let next = start.saturating_add(feed_position).saturating_add(1);
    Ok(Some((line, next)))
}

/// `METHOD TARGET HTTP/1.x`: a head without its headers yet.
fn parse_request_line(line: &[u8]) -> Result<RequestHead, HttpParseError> {
    if line.len() < MIN_REQUEST_LINE_BYTES {
        return Err(HttpParseError::RequestLineTooShort);
    }
    if line.contains(&0) {
        return Err(HttpParseError::RequestLineHasNul);
    }
    let text =
        std::str::from_utf8(line).map_err(|_not_text| HttpParseError::MalformedRequestLine)?;
    let words: Vec<&str> = text.split(' ').collect();
    let [method_word, target, version_word] = words.as_slice() else {
        return Err(HttpParseError::MalformedRequestLine);
    };
    let method = match *method_word {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "HEAD" => HttpMethod::Head,
        "PUT" => HttpMethod::Put,
        _ => HttpMethod::Unknown,
    };
    Ok(RequestHead {
        method,
        target: (*target).to_owned(),
        version: parse_version(version_word)?,
        headers: Vec::new(),
    })
}

/// `HTTP/1.x`, one digit on each side of the point, major 1, minor up to 9.
fn parse_version(word: &str) -> Result<HttpVersion, HttpParseError> {
    let Some(numbers) = word.strip_prefix("HTTP/") else {
        return Err(HttpParseError::MalformedRequestLine);
    };
    let Some((major_text, minor_text)) = numbers.split_once('.') else {
        return Err(HttpParseError::MalformedRequestLine);
    };
    if minor_text.contains('.') {
        return Err(HttpParseError::MalformedRequestLine);
    }
    let is_one_digit_each = major_text.len() == 1 && minor_text.len() == 1;
    let major = major_text.parse::<u8>().ok();
    let minor = minor_text.parse::<u8>().ok();
    match (is_one_digit_each, major, minor) {
        (true, Some(1), Some(minor)) if minor <= MAX_MINOR_VERSION => Ok(HttpVersion { minor }),
        _ => Err(HttpParseError::BadVersion),
    }
}

/// `Name: value` (`HTTPHeaders::Read`).
fn parse_header_line(line: &[u8]) -> Result<(String, String), HttpParseError> {
    if line.contains(&b'\r') || line.contains(&0) {
        return Err(HttpParseError::HeaderInvalidCharacter);
    }
    let text = String::from_utf8_lossy(line);
    let Some((name, value)) = text.split_once(':') else {
        return Err(HttpParseError::HeaderMissingColon);
    };
    let has_whitespace = name
        .chars()
        .any(|character| " \t\n\r\x0c\x0b".contains(character));
    if has_whitespace {
        return Err(HttpParseError::HeaderNameHasWhitespace);
    }
    if name.is_empty() {
        return Err(HttpParseError::EmptyHeaderName);
    }
    Ok((name.to_owned(), trim_http_whitespace(value).to_owned()))
}

/// Spaces, tabs, line feeds, carriage returns, form feeds and vertical tabs on both sides.
fn trim_http_whitespace(value: &str) -> &str {
    value.trim_matches(|character: char| " \t\n\r\x0c\x0b".contains(character))
}

/// The body's framing from the headers.
fn body_framing(headers: &[(String, String)]) -> Result<BodyFraming, HttpParseError> {
    if let Some(encoding) = first_header(headers, "Transfer-Encoding")
        && encoding.eq_ignore_ascii_case("chunked")
    {
        return Ok(BodyFraming::Chunked);
    }
    let mut lengths = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            lengths.push(value.as_str());
        }
    }
    let Some(first_length) = lengths.first() else {
        return Ok(BodyFraming::None);
    };
    if lengths.iter().any(|length| length != first_length) {
        return Err(HttpParseError::DifferingContentLengths);
    }
    let is_decimal =
        !first_length.is_empty() && first_length.bytes().all(|digit| digit.is_ascii_digit());
    if !is_decimal {
        return Err(HttpParseError::BadContentLength);
    }
    let length_bytes = first_length
        .parse::<u64>()
        .map_err(|_out_of_range| HttpParseError::BadContentLength)?;
    if length_bytes > MAX_BODY_BYTES as u64 {
        return Err(HttpParseError::BodyTooLarge);
    }
    let length_bytes =
        usize::try_from(length_bytes).map_err(|_out_of_range| HttpParseError::BodyTooLarge)?;
    Ok(BodyFraming::Length(length_bytes))
}

/// Copies the chunks received into `body`, as far as they go; how many bytes of `received` that
/// took.
fn advance_chunks(
    received: &[u8],
    body: &mut Vec<u8>,
    chunk: &mut ChunkState,
) -> Result<usize, HttpParseError> {
    let mut taken_bytes = 0_usize;
    loop {
        let unread = received.get(taken_bytes..).unwrap_or_default();
        let step_bytes = match *chunk {
            ChunkState::SizeLine => advance_size_line(unread, body.len(), chunk)?,
            ChunkState::Data(left_bytes) => advance_data(unread, left_bytes, body, chunk),
            ChunkState::DataEnd => advance_data_end(unread, chunk)?,
            ChunkState::Trailer(read_bytes) => advance_trailer(unread, read_bytes, chunk)?,
            ChunkState::Complete => None,
        };
        let Some(step_bytes) = step_bytes else {
            return Ok(taken_bytes);
        };
        taken_bytes = taken_bytes.saturating_add(step_bytes);
    }
}

/// Reads a chunk's size line: the bytes it took, or `None` until it is all there.
fn advance_size_line(
    unread: &[u8],
    body_bytes: usize,
    chunk: &mut ChunkState,
) -> Result<Option<usize>, HttpParseError> {
    let Some((size_bytes, line_length)) = read_chunk_size(unread, body_bytes)? else {
        return Ok(None);
    };
    *chunk = if size_bytes == 0 {
        ChunkState::Trailer(0)
    } else {
        ChunkState::Data(size_bytes)
    };
    Ok(Some(line_length))
}

/// Copies what is there of a chunk's data, `left_bytes` of which are still to come: the bytes it
/// took, or `None` when none is there.
fn advance_data(
    unread: &[u8],
    left_bytes: usize,
    body: &mut Vec<u8>,
    chunk: &mut ChunkState,
) -> Option<usize> {
    let data = unread.get(..left_bytes.min(unread.len()))?;
    if data.is_empty() {
        return None;
    }
    secret_bytes::append(body, data);
    let still_left = left_bytes.saturating_sub(data.len());
    *chunk = if still_left > 0 {
        ChunkState::Data(still_left)
    } else {
        ChunkState::DataEnd
    };
    Some(data.len())
}

/// Reads the empty line after a chunk's data: the bytes it took, or `None` until it is there.
fn advance_data_end(
    unread: &[u8],
    chunk: &mut ChunkState,
) -> Result<Option<usize>, HttpParseError> {
    let Some((line, line_length)) = read_line(unread, 0)? else {
        return Ok(None);
    };
    if !line.is_empty() {
        return Err(HttpParseError::ImproperChunkTerminator);
    }
    *chunk = ChunkState::SizeLine;
    Ok(Some(line_length))
}

/// A chunk's size line, its extensions ignored: the size and the line's length; the size is refused
/// when the body would exceed its bound.
fn read_chunk_size(
    received: &[u8],
    body_bytes: usize,
) -> Result<Option<(usize, usize)>, HttpParseError> {
    let Some((line, next)) = read_line(received, 0)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(line);
    let without_extensions = text.split(';').next().unwrap_or_default();
    let size_text = trim_http_whitespace(without_extensions);
    let is_hexadecimal =
        !size_text.is_empty() && size_text.bytes().all(|digit| digit.is_ascii_hexdigit());
    if !is_hexadecimal {
        return Err(HttpParseError::BadChunkSize);
    }
    let size_bytes =
        u64::from_str_radix(size_text, 16).map_err(|_too_long| HttpParseError::BadChunkSize)?;
    let room_bytes = (MAX_BODY_BYTES as u64).saturating_sub(body_bytes as u64);
    if body_bytes > MAX_BODY_BYTES || size_bytes > room_bytes {
        return Err(HttpParseError::BodyTooLarge);
    }
    let size_bytes =
        usize::try_from(size_bytes).map_err(|_out_of_range| HttpParseError::BodyTooLarge)?;
    Ok(Some((size_bytes, next)))
}

/// Reads one line of the trailer after the last chunk, which ends at an empty one: a header,
/// checked and dropped, within the headers' bound.
fn advance_trailer(
    unread: &[u8],
    already_read_bytes: usize,
    chunk: &mut ChunkState,
) -> Result<Option<usize>, HttpParseError> {
    let Some((line, line_length)) = read_line(unread, 0)? else {
        return Ok(None);
    };
    let read_bytes = already_read_bytes.saturating_add(line_length);
    if read_bytes > MAX_HEADERS_BYTES {
        return Err(HttpParseError::HeadersTooLarge);
    }
    if line.is_empty() {
        *chunk = ChunkState::Complete;
    } else {
        parse_header_line(line)?;
        *chunk = ChunkState::Trailer(read_bytes);
    }
    Ok(Some(line_length))
}

/// The HTTP statuses the node answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStatus {
    /// 200 OK.
    Success,
    /// 204.
    NoContent,
    /// 400.
    BadRequest,
    /// 401.
    Unauthorized,
    /// 403.
    Forbidden,
    /// 404.
    NotFound,
    /// 405.
    BadMethod,
    /// 413.
    ContentTooLarge,
    /// 500.
    InternalServerError,
    /// 503.
    ServiceUnavailable,
}

impl HttpStatus {
    /// The status code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            HttpStatus::Success => 200,
            HttpStatus::NoContent => 204,
            HttpStatus::BadRequest => 400,
            HttpStatus::Unauthorized => 401,
            HttpStatus::Forbidden => 403,
            HttpStatus::NotFound => 404,
            HttpStatus::BadMethod => 405,
            HttpStatus::ContentTooLarge => 413,
            HttpStatus::InternalServerError => 500,
            HttpStatus::ServiceUnavailable => 503,
        }
    }

    /// The reason phrase (`HTTPStatusReasonString`).
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            HttpStatus::Success => "OK",
            HttpStatus::NoContent => "No Content",
            HttpStatus::BadRequest => "Bad Request",
            HttpStatus::Unauthorized => "Unauthorized",
            HttpStatus::Forbidden => "Forbidden",
            HttpStatus::NotFound => "Not Found",
            HttpStatus::BadMethod => "Method Not Allowed",
            HttpStatus::ContentTooLarge => "Content too large",
            HttpStatus::InternalServerError => "Internal Server Error",
            HttpStatus::ServiceUnavailable => "Service Unavailable",
        }
    }
}

/// A reply a handler made: its status, the headers it chose, its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: HttpStatus,
    /// The handler's headers, in order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpReply {
    /// A reply with no header of its own.
    #[must_use]
    pub fn new(status: HttpStatus, body: Vec<u8>) -> HttpReply {
        HttpReply {
            status,
            headers: Vec::new(),
            body,
        }
    }

    /// The reply with one more header.
    #[must_use]
    pub fn with_header(mut self, name: &str, value: &str) -> HttpReply {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// `Cache-Control: no-store` and the text given.
    #[must_use]
    pub fn no_store_error(status: HttpStatus, text: &str) -> HttpReply {
        HttpReply::new(status, text.as_bytes().to_vec()).with_header("Cache-Control", "no-store")
    }
}

/// Whether the connection stays open after a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionAfterReply {
    /// Kept open for the next request.
    KeepAlive,
    /// Closed once the reply is sent.
    Close,
}

/// What the request said of its connection, for the reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestConnection {
    /// The request's version.
    pub version: HttpVersion,
    /// It sent `Connection: keep-alive`.
    pub asks_keep_alive: bool,
    /// It sent `Connection: close`.
    pub asks_close: bool,
}

impl RequestConnection {
    /// What `request` said of its connection.
    #[must_use]
    pub fn of_request(request: &HttpRequest) -> RequestConnection {
        let connection = request.header("Connection");
        RequestConnection {
            version: request.version,
            asks_keep_alive: connection
                .is_some_and(|value| value.eq_ignore_ascii_case("keep-alive")),
            asks_close: connection.is_some_and(|value| value.eq_ignore_ascii_case("close")),
        }
    }

    /// The connection of a request of `version` is closed after its reply, whatever it asked.
    #[must_use]
    pub fn closing(version: HttpVersion) -> RequestConnection {
        RequestConnection {
            version,
            asks_keep_alive: false,
            asks_close: true,
        }
    }

    /// A request that could not be read: HTTP/1.1, nothing asked.
    #[must_use]
    pub fn unread(version: HttpVersion) -> RequestConnection {
        RequestConnection {
            version,
            asks_keep_alive: false,
            asks_close: false,
        }
    }
}

/// The bytes of `reply` to `request`, with the headers the node adds: for HTTP/1.0, `Connection:
/// keep-alive` and `Content-Length` when asked.
#[must_use]
pub fn serialize_reply(
    reply: &HttpReply,
    request: RequestConnection,
    now: SystemTime,
) -> (Vec<u8>, ConnectionAfterReply) {
    let mut headers = reply.headers.clone();
    let needs_body = reply.status != HttpStatus::NoContent;
    let mut needs_content_length = false;
    let mut keeps_alive = false;
    if request.version.minor == 0 && request.asks_keep_alive {
        headers.push(("Connection".to_owned(), "keep-alive".to_owned()));
        keeps_alive = true;
        needs_content_length = needs_body;
    }
    if request.version.minor >= 1 {
        headers.push(("Date".to_owned(), rfc1123_date(now)));
        needs_content_length = needs_body;
        keeps_alive = true;
    }
    if needs_content_length {
        headers.push(("Content-Length".to_owned(), reply.body.len().to_string()));
    }
    if needs_body && first_header(&headers, "Content-Type").is_none() {
        headers.push(("Content-Type".to_owned(), DEFAULT_CONTENT_TYPE.to_owned()));
    }
    if request.asks_close {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Connection"));
        headers.push(("Connection".to_owned(), "close".to_owned()));
        keeps_alive = false;
    }
    let mut bytes = format!(
        "HTTP/1.{} {} {}\r\n",
        request.version.minor,
        reply.status.code(),
        reply.status.reason()
    )
    .into_bytes();
    for (name, value) in &headers {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(&reply.body);
    let after = if keeps_alive {
        ConnectionAfterReply::KeepAlive
    } else {
        ConnectionAfterReply::Close
    };
    (bytes, after)
}

/// `%` and its two hexadecimal digits.
const URL_ESCAPE_BYTES: usize = 3;

/// Each `%` followed by two hexadecimal digits becomes that byte, everything else is kept; the one
/// decoder of the RPC paths and of REST queries.
#[must_use]
pub fn url_decode(encoded: &str) -> String {
    let bytes = encoded.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index: usize = 0;
    while let Some(byte) = bytes.get(index) {
        let digits = bytes.get(index.saturating_add(1)..index.saturating_add(URL_ESCAPE_BYTES));
        if let (b'%', Some(escaped_byte)) = (*byte, digits.and_then(escaped_byte_of)) {
            decoded.push(escaped_byte);
            index = index.saturating_add(URL_ESCAPE_BYTES);
            continue;
        }
        decoded.push(*byte);
        index = index.saturating_add(1);
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

/// The byte two hexadecimal digits write, if both are digits.
fn escaped_byte_of(digits: &[u8]) -> Option<u8> {
    let [high, low] = digits else {
        return None;
    };
    let high_value = hexadecimal_digit_value(*high)?;
    let low_value = hexadecimal_digit_value(*low)?;
    Some(high_value << 4 | low_value)
}

/// The value of one hexadecimal digit, either case.
fn hexadecimal_digit_value(digit: u8) -> Option<u8> {
    let value = char::from(digit).to_digit(16)?;
    u8::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_all(bytes: &[u8]) -> Result<Option<HttpRequest>, HttpParseError> {
        RequestParser::new().push_bytes(bytes)
    }

    #[test]
    fn passing_a_post_with_content_length_is_read_whole() {
        let request = parse_all(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody")
            .unwrap()
            .unwrap();
        assert_eq!(request.method, HttpMethod::Post);
        assert_eq!(request.target, "/");
        assert_eq!(request.body, b"body");
        assert_eq!(request.header("host"), Some("x"));
    }

    #[test]
    fn passing_a_chunked_body_is_joined() {
        let bytes = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;ext\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: t\r\n\r\n";
        let request = parse_all(bytes).unwrap().unwrap();
        assert_eq!(request.body, b"abcde");
    }

    #[test]
    fn breaking_an_announced_body_over_32_mib_is_refused_before_it_arrives() {
        let bytes = b"POST / HTTP/1.1\r\nContent-Length: 33554433\r\n\r\n";
        assert_eq!(parse_all(bytes), Err(HttpParseError::BodyTooLarge));
    }

    #[test]
    fn breaking_headers_over_8_kib_are_refused() {
        let mut bytes = b"GET / HTTP/1.1\r\n".to_vec();
        for _ in 0..200 {
            bytes.extend_from_slice(b"X-Padding: 0123456789012345678901234567890123456789\r\n");
        }
        assert_eq!(parse_all(&bytes), Err(HttpParseError::HeadersTooLarge));
    }

    #[test]
    fn breaking_malformed_lines_get_their_own_errors() {
        assert_eq!(
            parse_all(b"GET /\r\n"),
            Err(HttpParseError::RequestLineTooShort)
        );
        assert_eq!(
            parse_all(b"GET / HTTP/2.0\r\n\r\n"),
            Err(HttpParseError::BadVersion)
        );
        assert_eq!(
            parse_all(b"GET /  HTTP/1.1\r\n\r\n"),
            Err(HttpParseError::MalformedRequestLine)
        );
        assert_eq!(
            parse_all(b"GET / HTTP/1.1\r\nNoColon\r\n\r\n"),
            Err(HttpParseError::HeaderMissingColon)
        );
        assert_eq!(
            parse_all(b"GET / HTTP/1.1\r\nBad Name: x\r\n\r\n"),
            Err(HttpParseError::HeaderNameHasWhitespace)
        );
        assert_eq!(
            parse_all(b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
            Err(HttpParseError::DifferingContentLengths)
        );
        assert_eq!(
            parse_all(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"),
            Err(HttpParseError::BadChunkSize)
        );
    }

    #[test]
    fn neutral_bytes_arriving_one_at_a_time_give_the_same_request() {
        let bytes = b"POST /rest HTTP/1.0\r\nContent-Length: 2\r\n\r\nok";
        let mut parser = RequestParser::new();
        let mut request = None;
        for byte in bytes {
            if let Some(complete) = parser.push_bytes(&[*byte]).unwrap() {
                request = Some(complete);
            }
        }
        assert_eq!(request, parse_all(bytes).unwrap());
    }

    /// Whoever reaches the port sends it, without a password: at each byte, the lines before would be read again, all of them.
    #[test]
    fn breaking_the_lines_of_a_head_are_read_once_however_slowly_the_next_comes() {
        let mut parser = RequestParser::new();
        let mut head = format!("GET /{} HTTP/1.1\r\n", "x".repeat(8_000));
        head.push_str(&"a:\n".repeat(2_700));
        assert_eq!(parser.push_bytes(head.as_bytes()), Ok(None));

        assert_eq!(parser.push_bytes(b"b"), Ok(None));

        assert_eq!(parser.received, b"b", "what is still to be read");
    }

    /// The bound of the headers is that of them all, whatever they came with.
    #[test]
    fn breaking_headers_over_8_kib_are_refused_when_they_come_one_by_one() {
        let mut parser = RequestParser::new();
        assert_eq!(parser.push_bytes(b"GET / HTTP/1.1\r\n"), Ok(None));
        let an_eighth = format!("a:{}\n", "b".repeat(MAX_HEADERS_BYTES / 8 - 3));

        for _ in 0..8 {
            assert_eq!(parser.push_bytes(an_eighth.as_bytes()), Ok(None));
        }

        assert_eq!(
            parser.push_bytes(b"\n"),
            Err(HttpParseError::HeadersTooLarge)
        );
    }

    /// A refusal is written in the version of its request, as soon as its line was read.
    #[test]
    fn derived_a_header_refused_is_refused_in_the_version_of_its_request() {
        let mut parser = RequestParser::new();

        let refused = parser.push_bytes(b"GET / HTTP/1.0\r\nNoColon\r\n");

        assert_eq!(refused, Err(HttpParseError::HeaderMissingColon));
        assert_eq!(parser.version_so_far().minor, 0);
    }

    #[test]
    fn inverse_two_pipelined_requests_come_out_in_order() {
        let mut parser = RequestParser::new();
        let first = parser
            .push_bytes(b"GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n")
            .unwrap()
            .unwrap();
        let second = parser.next_request().unwrap().unwrap();
        assert_eq!(
            (first.target.as_str(), second.target.as_str()),
            ("/a", "/b")
        );
        assert_eq!(parser.next_request().unwrap(), None);
    }

    #[test]
    fn derived_a_reply_carries_its_headers_in_order() {
        let reply = HttpReply::new(HttpStatus::Success, b"{}".to_vec())
            .with_header("Content-Type", "application/json");
        let request = RequestConnection {
            version: HttpVersion::ONE_ONE,
            asks_keep_alive: false,
            asks_close: true,
        };
        let (bytes, after) = serialize_reply(&reply, request, std::time::UNIX_EPOCH);
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        );
        assert_eq!(after, ConnectionAfterReply::Close);
    }

    #[test]
    fn derived_http_1_0_closes_unless_asked_to_keep_alive() {
        let reply = HttpReply::new(HttpStatus::NoContent, Vec::new());
        let request = RequestConnection::unread(HttpVersion { minor: 0 });
        let (bytes, after) = serialize_reply(&reply, request, std::time::UNIX_EPOCH);
        assert_eq!(bytes, b"HTTP/1.0 204 No Content\r\n\r\n");
        assert_eq!(after, ConnectionAfterReply::Close);
    }

    /// An escape with its two digits becomes its byte.
    #[test]
    fn passing_an_escape_of_two_digits_becomes_its_byte() {
        assert_eq!(url_decode("my%20wallet%2F2"), "my wallet/2");
    }

    /// A `+` in place of a digit is no escape; Rust's `from_str_radix` read `%+1` as the byte 1.
    #[test]
    fn breaking_a_sign_in_place_of_a_digit_is_no_escape() {
        assert_eq!(url_decode("a%+1b"), "a%+1b");
    }

    /// An escape cut short at the end, or with a digit that is not hexadecimal, is kept as written.
    #[test]
    fn neutral_an_incomplete_or_invalid_escape_is_kept() {
        assert_eq!(url_decode("a%2"), "a%2");
        assert_eq!(url_decode("a%zz%"), "a%zz%");
    }

    /// A chunked body is read the same however its bytes are cut on their way, down to chunks of
    /// one byte with a trailer, and the request after it is read too.
    #[test]
    fn neutral_a_chunked_body_reads_the_same_however_it_is_cut() {
        const BODY: &[u8] = b"a body in chunks of one byte";
        let mut sent = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for byte in BODY {
            sent.extend_from_slice(b"1;extension\r\n");
            sent.push(*byte);
            sent.extend_from_slice(b"\r\n");
        }
        sent.extend_from_slice(b"0\r\nA-Trailer: read\r\n\r\nGET /next HTTP/1.1\r\n\r\n");

        for piece_bytes in [1, 2, 3, 7, 64, sent.len()] {
            let mut parser = RequestParser::new();
            let mut requests = Vec::new();
            for piece in sent.chunks(piece_bytes) {
                let mut found = parser.push_bytes(piece).unwrap();
                while let Some(request) = found {
                    requests.push(request);
                    found = parser.next_request().unwrap();
                }
            }

            assert_eq!(requests.len(), 2, "pieces of {piece_bytes} bytes");
            assert_eq!(requests[0].body, BODY);
            assert_eq!(requests[1].target, "/next");
        }
    }
}
