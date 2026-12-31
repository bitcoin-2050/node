//! The connection to Tor's control port: one command, one reply.

use std::fmt;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bitcoin2050_timed_stream::TimedReader;
use zeroize::Zeroize;

use super::DEFAULT_CONTROL_PORT;
use super::control_reply::{ControlReply, ReplyError, ReplyReader};

/// How long opening the connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long writing a command may take.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How often a wait looks whether the node stops.
const STOP_LOOK_INTERVAL: Duration = Duration::from_millis(250);
/// The bytes read at once.
const READ_CHUNK_BYTES: usize = 4_096;

/// Where the control port is: `<host>[:<port>]`, looked up at each connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlAddress {
    host: String,
    port: u16,
}

impl ControlAddress {
    /// The address `text`; `None` when its port is none, or its host empty.
    #[must_use]
    pub fn parse(text: &str) -> Option<ControlAddress> {
        if let Ok(address) = text.parse::<SocketAddr>() {
            return (address.port() != 0).then(|| ControlAddress::numeric(address));
        }
        let unbracketed = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(text);
        if let Ok(host) = unbracketed.parse() {
            return Some(ControlAddress::numeric(SocketAddr::new(
                host,
                DEFAULT_CONTROL_PORT,
            )));
        }
        let (host, port) = match text.rsplit_once(':') {
            Some((host, port_text)) => (host, port_text.parse().ok()?),
            None => (text, DEFAULT_CONTROL_PORT),
        };
        let names_a_place = !host.is_empty() && port != 0;
        names_a_place.then(|| ControlAddress {
            host: host.to_owned(),
            port,
        })
    }

    fn numeric(address: SocketAddr) -> ControlAddress {
        ControlAddress {
            host: address.ip().to_string(),
            port: address.port(),
        }
    }

    /// Opens a connection to it.
    fn connect(&self) -> io::Result<TcpStream> {
        let mut last_error = io::Error::from(io::ErrorKind::NotFound);
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }
}

impl fmt::Display for ControlAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            return write!(formatter, "[{}]:{}", self.host, self.port);
        }
        write!(formatter, "{}:{}", self.host, self.port)
    }
}

/// Why the conversation with the control port ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ControlError {
    /// The connection could not be opened, or failed.
    Socket { kind: io::ErrorKind },
    /// Tor closed the connection.
    Closed,
    /// Its bytes are no reply.
    Reply(ReplyError),
    /// The node stops.
    Stopping,
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Socket { kind } => write!(formatter, "{kind}"),
            ControlError::Closed => formatter.write_str("it closed the connection"),
            ControlError::Reply(error) => write!(formatter, "it answered {error}"),
            ControlError::Stopping => formatter.write_str("the node stops"),
        }
    }
}

impl From<io::Error> for ControlError {
    fn from(error: io::Error) -> ControlError {
        ControlError::Socket { kind: error.kind() }
    }
}

/// An open connection to the control port.
pub(super) struct ControlPort<'stop> {
    /// Its reads give up, and lose nothing.
    reader: TimedReader<TcpStream>,
    replies: ReplyReader,
    is_stopping: &'stop AtomicBool,
}

impl<'stop> ControlPort<'stop> {
    /// Opens the connection; its waits end once `is_stopping`.
    pub(super) fn open(
        address: &ControlAddress,
        is_stopping: &'stop AtomicBool,
    ) -> Result<ControlPort<'stop>, ControlError> {
        let stream = address.connect()?;
        stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
        Ok(ControlPort {
            reader: TimedReader::new(stream),
            replies: ReplyReader::default(),
            is_stopping,
        })
    }

    /// Sends `command`, and waits for its reply as long as Tor takes.
    pub(super) fn ask(&mut self, command: &str) -> Result<ControlReply, ControlError> {
        let mut stream = self.reader.get_ref();
        stream.write_all(command.as_bytes())?;
        stream.write_all(b"\r\n")?;
        loop {
            if let Some(reply) = self.replies.next_reply().map_err(ControlError::Reply)? {
                return Ok(reply);
            }
            self.read_more()?;
        }
    }

    /// Keeps the connection open until Tor closes it or the node stops: the service lasts as long
    /// as the connection that asked for it.
    pub(super) fn hold(&mut self) -> ControlError {
        loop {
            if let Err(error) = self.read_more() {
                return error;
            }
            // Nothing was asked: a reply that comes all the same tells nothing.
            if let Err(error) = self.replies.next_reply() {
                return ControlError::Reply(error);
            }
        }
    }

    /// Reads what comes before the next look at the node's stop.
    fn read_more(&mut self) -> Result<(), ControlError> {
        if self.is_stopping.load(Ordering::Acquire) {
            return Err(ControlError::Stopping);
        }
        let mut chunk = [0_u8; READ_CHUNK_BYTES];
        match self.reader.read_within(&mut chunk, STOP_LOOK_INTERVAL) {
            Ok(0) => Err(ControlError::Closed),
            Ok(read_bytes) => {
                let received = chunk.get(..read_bytes).unwrap_or_default();
                self.replies.take_in(received);
                // The key of the service may be in it.
                chunk.zeroize();
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ControlAddress;

    fn written(text: &str) -> Option<String> {
        ControlAddress::parse(text).map(|address| address.to_string())
    }

    #[test]
    fn passing_an_address_and_a_name_are_read_with_their_port() {
        assert_eq!(written("127.0.0.1:9151").unwrap(), "127.0.0.1:9151");
        assert_eq!(written("[::1]:9151").unwrap(), "[::1]:9151");
        assert_eq!(written("tor:9151").unwrap(), "tor:9151");
    }

    #[test]
    fn breaking_a_port_that_is_none_is_refused() {
        for text in ["127.0.0.1:0", "127.0.0.1:99999", "tor:x", ":9051", ""] {
            assert_eq!(written(text), None, "{text}");
        }
    }

    #[test]
    fn derived_the_usual_port_is_taken_when_none_is_given() {
        assert_eq!(written("127.0.0.1").unwrap(), "127.0.0.1:9051");
        assert_eq!(written("::1").unwrap(), "[::1]:9051");
        assert_eq!(written("tor").unwrap(), "tor:9051");
    }
}
