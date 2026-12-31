//! The client's side of SOCKS5 (RFC1928), with a user name and a password when asked (RFC1929): a
//! connection to a host named by its text, which the proxy resolves itself.

use std::fmt;
use std::io::{self, Read, Write};

use crate::wallet::descriptor::display::hex_of;

/// The protocol's version, first byte of every message but the authentication's.
const SOCKS_VERSION: u8 = 0x05;
/// No authentication.
const METHOD_NONE: u8 = 0x00;
/// A user name and a password.
const METHOD_USER_AND_PASSWORD: u8 = 0x02;
/// The version of the authentication by user name and password.
const AUTHENTICATION_VERSION: u8 = 0x01;
/// The authentication succeeded.
const AUTHENTICATED: u8 = 0x00;
/// The command that opens a connection.
const COMMAND_CONNECT: u8 = 0x01;
/// The reserved byte.
const RESERVED: u8 = 0x00;
/// How an address is written: four bytes, a name after its length, sixteen bytes.
const ADDRESS_IPV4: u8 = 0x01;
const ADDRESS_NAME: u8 = 0x03;
const ADDRESS_IPV6: u8 = 0x04;
/// The connection is open.
const REPLY_SUCCEEDED: u8 = 0x00;

const IPV4_ADDRESS_BYTES: usize = 4;
const IPV6_ADDRESS_BYTES: usize = 16;
const PORT_BYTES: usize = 2;

/// The longest text one length byte announces: a host, a user name, a password.
pub const MAX_TEXT_BYTES: usize = 255;
/// The random bytes of a user name.
const CREDENTIAL_BYTES: usize = 16;

/// What the exchange with the proxy goes through.
pub trait ProxyStream: Read + Write {
    /// The proxy's time for its next answer starts now.
    fn await_answer(&mut self) {}
}

/// A host the proxy is asked for, by its text: a name, a literal address, a `.onion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxiedHost {
    text: String,
    port: u16,
}

impl ProxiedHost {
    /// The host `text`, at `port`.
    ///
    /// # Errors
    ///
    /// [`Socks5Error::HostTooLong`] past [`MAX_TEXT_BYTES`].
    pub fn new(text: String, port: u16) -> Result<ProxiedHost, Socks5Error> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(Socks5Error::HostTooLong {
                length_bytes: text.len(),
            });
        }
        Ok(ProxiedHost { text, port })
    }
}

/// The user name and the password of one connection, the same text: Tor gives two connections of
/// different ones two circuits.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    text: String,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProxyCredentials(..)")
    }
}

impl ProxyCredentials {
    /// Credentials no other connection has.
    ///
    /// # Errors
    ///
    /// [`Socks5Error::NoRandomness`]: two connections could then share a circuit.
    pub fn random() -> Result<ProxyCredentials, Socks5Error> {
        let mut random_bytes = [0_u8; CREDENTIAL_BYTES];
        getrandom::fill(&mut random_bytes).map_err(|_| Socks5Error::NoRandomness)?;
        Ok(ProxyCredentials {
            text: hex_of(&random_bytes),
        })
    }
}

/// Why the proxy opened no connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5Error {
    /// The host's text does not fit in a request.
    HostTooLong {
        /// Its length.
        length_bytes: usize,
    },
    /// The system gave no randomness for the credentials.
    NoRandomness,
    /// The connection to the proxy failed.
    Socket {
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The proxy did not answer in time.
    Silent,
    /// The proxy closed the connection before its answer was whole.
    Closed,
    /// The answer is of another protocol.
    NotSocks5 {
        /// Its first byte.
        first_byte: u8,
    },
    /// The proxy asks for an authentication the node did not offer.
    MethodNotOffered {
        /// The method it chose.
        method: u8,
    },
    /// The proxy refused the user name and the password.
    AuthenticationRefused,
    /// The proxy could not open the connection.
    Refused(ProxyRefusal),
    /// The proxy's answer breaks the protocol.
    Malformed,
}

impl fmt::Display for Socks5Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Socks5Error::HostTooLong { length_bytes } => write!(
                formatter,
                "a host name of {length_bytes} bytes is longer than the {MAX_TEXT_BYTES} a proxy takes"
            ),
            Socks5Error::NoRandomness => {
                formatter.write_str("the system gave no randomness for the proxy's credentials")
            }
            Socks5Error::Socket { kind } => {
                write!(formatter, "the connection to the proxy failed: {kind}")
            }
            Socks5Error::Silent => formatter.write_str("the proxy did not answer in time"),
            Socks5Error::Closed => {
                formatter.write_str("the proxy closed the connection before it answered")
            }
            Socks5Error::NotSocks5 { first_byte } => write!(
                formatter,
                "the proxy does not speak SOCKS5: its answer starts with {first_byte:#04x}"
            ),
            Socks5Error::MethodNotOffered { method } => write!(
                formatter,
                "the proxy asks for an authentication the node does not have ({method:#04x})"
            ),
            Socks5Error::AuthenticationRefused => {
                formatter.write_str("the proxy refused the user name and the password")
            }
            Socks5Error::Refused(refusal) => {
                write!(formatter, "the proxy opened no connection: {refusal}")
            }
            Socks5Error::Malformed => {
                formatter.write_str("the proxy's answer breaks the SOCKS5 protocol")
            }
        }
    }
}

impl std::error::Error for Socks5Error {}

/// The proxy's own reason, by its code: those of RFC1928, and those Tor adds for onion services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRefusal {
    /// The code of the reply.
    pub code: u8,
}

impl fmt::Display for ProxyRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.code {
            0x01 => "it failed without saying why",
            0x02 => "its rules do not allow it",
            0x03 => "the network cannot be reached",
            0x04 => "the host cannot be reached",
            0x05 => "the host refused it",
            0x06 => "it took too many hops",
            0x07 => "it does not open connections",
            0x08 => "it does not take this kind of address",
            0xf0 => "the onion service is not published",
            0xf1 => "the onion service's descriptor is invalid",
            0xf2 => "the onion service could not be introduced to",
            0xf3 => "the onion service did not come to the rendezvous",
            0xf4 => "the onion service asks for a client authorization",
            0xf5 => "the onion service refused the client authorization",
            0xf6 => "the onion address is invalid",
            0xf7 => "the introduction to the onion service took too long",
            _ => return write!(formatter, "it gives the unknown reason {:#04x}", self.code),
        };
        formatter.write_str(reason)
    }
}

/// Asks the proxy at the other end of `stream` for a connection to `host`: once done, `stream`
/// carries what the host and the node say to each other, and nothing of it was read.
///
/// # Errors
///
/// [`Socks5Error`].
pub fn request_connection(
    stream: &mut impl ProxyStream,
    host: &ProxiedHost,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), Socks5Error> {
    agree_on_a_method(stream, credentials)?;
    write_whole(stream, &connect_request(host))?;
    read_connect_reply(stream)
}

/// Offers the methods the node has, and authenticates when the proxy chooses to.
fn agree_on_a_method(
    stream: &mut impl ProxyStream,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), Socks5Error> {
    let offer: &[u8] = match credentials {
        Some(_) => &[SOCKS_VERSION, 2, METHOD_NONE, METHOD_USER_AND_PASSWORD],
        None => &[SOCKS_VERSION, 1, METHOD_NONE],
    };
    write_whole(stream, offer)?;
    let [version, method] = read_answer::<2>(stream)?;
    check_version(version)?;
    match (method, credentials) {
        (METHOD_NONE, _) => Ok(()),
        (METHOD_USER_AND_PASSWORD, Some(credentials)) => authenticate(stream, credentials),
        (method, _) => Err(Socks5Error::MethodNotOffered { method }),
    }
}

fn authenticate(
    stream: &mut impl ProxyStream,
    credentials: &ProxyCredentials,
) -> Result<(), Socks5Error> {
    let mut request = vec![AUTHENTICATION_VERSION];
    push_text(&mut request, &credentials.text);
    push_text(&mut request, &credentials.text);
    write_whole(stream, &request)?;
    let answer = read_answer::<2>(stream)?;
    if answer != [AUTHENTICATION_VERSION, AUTHENTICATED] {
        return Err(Socks5Error::AuthenticationRefused);
    }
    Ok(())
}

/// The request for `host`, always by its text: the proxy looks a name up, never the node.
fn connect_request(host: &ProxiedHost) -> Vec<u8> {
    let mut request = vec![SOCKS_VERSION, COMMAND_CONNECT, RESERVED, ADDRESS_NAME];
    push_text(&mut request, &host.text);
    request.extend_from_slice(&host.port.to_be_bytes());
    request
}

/// A text after its length: both hosts and credentials are built within [`MAX_TEXT_BYTES`].
fn push_text(message: &mut Vec<u8>, text: &str) {
    message.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
    message.extend_from_slice(text.as_bytes());
}

/// The proxy's reply, read to its last byte: what follows is the host's.
fn read_connect_reply(stream: &mut impl ProxyStream) -> Result<(), Socks5Error> {
    let [version, reply, reserved, address_kind] = read_answer::<4>(stream)?;
    check_version(version)?;
    if reply != REPLY_SUCCEEDED {
        return Err(Socks5Error::Refused(ProxyRefusal { code: reply }));
    }
    if reserved != RESERVED {
        return Err(Socks5Error::Malformed);
    }
    let address_bytes = match address_kind {
        ADDRESS_IPV4 => IPV4_ADDRESS_BYTES,
        ADDRESS_IPV6 => IPV6_ADDRESS_BYTES,
        ADDRESS_NAME => {
            let [length_bytes] = read_answer::<1>(stream)?;
            usize::from(length_bytes)
        }
        _ => return Err(Socks5Error::Malformed),
    };
    // The address the proxy connected from is of no use to the node.
    let mut bound_address = [0_u8; MAX_TEXT_BYTES];
    let bound_address = bound_address
        .get_mut(..address_bytes)
        .ok_or(Socks5Error::Malformed)?;
    read_into(stream, bound_address)?;
    read_answer::<PORT_BYTES>(stream)?;
    Ok(())
}

fn check_version(first_byte: u8) -> Result<(), Socks5Error> {
    if first_byte == SOCKS_VERSION {
        return Ok(());
    }
    Err(Socks5Error::NotSocks5 { first_byte })
}

fn write_whole(stream: &mut impl ProxyStream, message: &[u8]) -> Result<(), Socks5Error> {
    stream
        .write_all(message)
        .map_err(|error| exchange_error(&error))
}

fn read_answer<const SIZE: usize>(
    stream: &mut impl ProxyStream,
) -> Result<[u8; SIZE], Socks5Error> {
    let mut answer = [0_u8; SIZE];
    read_into(stream, &mut answer)?;
    Ok(answer)
}

fn read_into(stream: &mut impl ProxyStream, answer: &mut [u8]) -> Result<(), Socks5Error> {
    stream.await_answer();
    stream
        .read_exact(answer)
        .map_err(|error| exchange_error(&error))
}

fn exchange_error(error: &io::Error) -> Socks5Error {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Socks5Error::Silent,
        io::ErrorKind::UnexpectedEof => Socks5Error::Closed,
        kind => Socks5Error::Socket { kind },
    }
}

#[cfg(test)]
#[path = "socks5_tests.rs"]
mod tests;
