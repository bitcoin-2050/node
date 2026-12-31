//! The address of `-zmqpub<topic>=<address>`: what the option takes, and where it has the node listen.
//!
//! An address has one of three fates, those that the configuration files already written rely on. One whose port does not read
//! stops the start. One where the node cannot listen lets it start, and nothing is published. The node listens at any other.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(unix)]
use std::path::PathBuf;
use std::str::FromStr;

use crate::dialer::UNIX_SOCKET_PREFIX;
use crate::tools::cli::connection::split_host_port;

/// What starts the address of a port.
const TCP_PREFIX: &str = "tcp://";
/// What starts that of a Unix socket for who subscribes to it, and in `getzmqnotifications`.
const IPC_PREFIX: &str = "ipc://";
/// In the place of a host, every IPv4 address of the computer; in that of a port or of a path, one that the system picks.
const ANY: &str = "*";
/// The port that stands for one the system picks.
const PORT_OF_THE_SYSTEM: u16 = 0;
/// What starts the name of a Unix socket without a file.
#[cfg(unix)]
const WITHOUT_A_FILE_PREFIX: &str = "@";

/// An address as given, and where it has the node listen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherAddress {
    /// As a subscriber is given it.
    text: String,
    place: Result<Place, UnusableAddress>,
}

/// Where a publisher listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    Port {
        host: Host,
        /// [`PORT_OF_THE_SYSTEM`] for one that the system picks.
        port: u16,
    },
    #[cfg(unix)]
    SocketFile(PathBuf),
    /// A Unix socket that has a name and no file.
    #[cfg(target_os = "linux")]
    SocketName(String),
}

/// What an address of the network is named by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Host {
    Address(IpAddr),
    /// The name of a network card or of a computer, or an address written in a way that only the system reads: it is
    /// looked up when the node listens.
    Name(String),
}

/// An address whose port does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPort;

/// Why the node can listen at no such address, whatever the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnusableAddress {
    UnknownProtocol,
    NoSuchPort,
    NoHost,
    /// A Unix socket without a path.
    NoPath,
    /// A Unix socket whose path is left to the system: no subscriber would learn it.
    UntoldPath,
    /// A Unix socket, on a system where the node opens none.
    NoUnixSocket,
    /// A Unix socket without a file, on a system where each has one.
    NoSocketWithoutAFile,
}

impl fmt::Display for UnusableAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            UnusableAddress::UnknownProtocol => "it starts neither with tcp:// nor with unix:",
            UnusableAddress::NoSuchPort => "its port is not a number up to 65535",
            UnusableAddress::NoHost => "it names no host",
            UnusableAddress::NoPath => "it names no file",
            UnusableAddress::UntoldPath => "no subscriber would learn which file the system picks",
            UnusableAddress::NoUnixSocket => "the node opens no Unix socket on this system",
            UnusableAddress::NoSocketWithoutAFile => {
                "on this system, a Unix socket has a file, and its name does not start with @"
            }
        })
    }
}

impl std::error::Error for UnusableAddress {}

impl fmt::Display for PublisherAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl FromStr for PublisherAddress {
    type Err = InvalidPort;

    fn from_str(given: &str) -> Result<PublisherAddress, InvalidPort> {
        let has_a_path = cfg!(unix) && given.starts_with(UNIX_SOCKET_PREFIX);
        if !has_a_path && split_host_port(given.as_bytes()).is_none() {
            return Err(InvalidPort);
        }
        let text = match given.strip_prefix(UNIX_SOCKET_PREFIX) {
            Some(path) => format!("{IPC_PREFIX}{path}"),
            None => given.to_owned(),
        };
        let place = place_of(&text);
        Ok(PublisherAddress { text, place })
    }
}

impl PublisherAddress {
    /// Where the node is to listen.
    ///
    /// # Errors
    ///
    /// Why it cannot.
    pub(super) fn place(&self) -> Result<&Place, UnusableAddress> {
        self.place.as_ref().map_err(|unusable| *unusable)
    }
}

fn place_of(text: &str) -> Result<Place, UnusableAddress> {
    if let Some(host_and_port) = text.strip_prefix(TCP_PREFIX) {
        return port_place_of(host_and_port);
    }
    if let Some(path) = text.strip_prefix(IPC_PREFIX) {
        return socket_place_of(path);
    }
    Err(UnusableAddress::UnknownProtocol)
}

fn port_place_of(host_and_port: &str) -> Result<Place, UnusableAddress> {
    let (host, port) = host_and_port
        .rsplit_once(':')
        .ok_or(UnusableAddress::NoSuchPort)?;
    Ok(Place::Port {
        host: host_of(host)?,
        port: port_of(port)?,
    })
}

fn host_of(text: &str) -> Result<Host, UnusableAddress> {
    let host = text
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(text);
    if host.is_empty() {
        return Err(UnusableAddress::NoHost);
    }
    if host == ANY {
        return Ok(Host::Address(Ipv4Addr::UNSPECIFIED.into()));
    }
    let host = match host.parse() {
        Ok(address) => Host::Address(address),
        Err(_not_an_address) => Host::Name(host.to_owned()),
    };
    Ok(host)
}

/// A port counts by its first digits, as the other numbers of the options do: `28332/` is 28332.
fn port_of(text: &str) -> Result<u16, UnusableAddress> {
    if text == ANY {
        return Ok(PORT_OF_THE_SYSTEM);
    }
    let digit_count = text.bytes().take_while(u8::is_ascii_digit).count();
    let digits = text.get(..digit_count).unwrap_or_default();
    digits
        .parse()
        .map_err(|_not_a_port| UnusableAddress::NoSuchPort)
}

#[cfg(unix)]
fn socket_place_of(path: &str) -> Result<Place, UnusableAddress> {
    match path {
        "" | WITHOUT_A_FILE_PREFIX => Err(UnusableAddress::NoPath),
        ANY => Err(UnusableAddress::UntoldPath),
        _ => match path.strip_prefix(WITHOUT_A_FILE_PREFIX) {
            Some(name) => named_socket(name),
            None => Ok(Place::SocketFile(PathBuf::from(path))),
        },
    }
}

#[cfg(not(unix))]
fn socket_place_of(_path: &str) -> Result<Place, UnusableAddress> {
    Err(UnusableAddress::NoUnixSocket)
}

#[cfg(target_os = "linux")]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the other systems have no such socket"
)]
fn named_socket(name: &str) -> Result<Place, UnusableAddress> {
    Ok(Place::SocketName(name.to_owned()))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn named_socket(_name: &str) -> Result<Place, UnusableAddress> {
    Err(UnusableAddress::NoSocketWithoutAFile)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    fn read(text: &str) -> PublisherAddress {
        text.parse().unwrap()
    }

    fn place_at(host: impl Into<IpAddr>, port: u16) -> Place {
        Place::Port {
            host: Host::Address(host.into()),
            port,
        }
    }

    #[test]
    fn passing_every_address_of_the_network_is_taken() {
        let every_ipv4 = Ipv4Addr::UNSPECIFIED;
        let cases = [
            (
                "tcp://127.0.0.1:28332",
                place_at(Ipv4Addr::LOCALHOST, 28_332),
            ),
            (
                "tcp://192.168.1.2:28332",
                place_at(Ipv4Addr::new(192, 168, 1, 2), 28_332),
            ),
            ("tcp://0.0.0.0:28332", place_at(every_ipv4, 28_332)),
            ("tcp://*:28332", place_at(every_ipv4, 28_332)),
            ("tcp://[::1]:28332", place_at(Ipv6Addr::LOCALHOST, 28_332)),
            ("tcp://::1:28332", place_at(Ipv6Addr::LOCALHOST, 28_332)),
            ("tcp://[::]:28332", place_at(Ipv6Addr::UNSPECIFIED, 28_332)),
            (
                "tcp://127.0.0.1:*",
                place_at(Ipv4Addr::LOCALHOST, PORT_OF_THE_SYSTEM),
            ),
        ];

        for (text, place) in cases {
            assert_eq!(read(text).place, Ok(place), "{text}");
        }
    }

    /// The names are the system's to look up, when the node listens.
    #[test]
    fn passing_a_name_is_kept_for_the_system_to_look_up() {
        for name in ["localhost", "eth0", "fe80::1%eth0", "127.1"] {
            let address = read(&format!("tcp://{name}:28332"));

            let expected = Place::Port {
                host: Host::Name(name.to_owned()),
                port: 28_332,
            };
            assert_eq!(address.place, Ok(expected), "{name}");
        }
    }

    /// These stop the start, as the port of any other option does.
    #[test]
    fn breaking_an_address_whose_port_does_not_read_is_refused() {
        let refused = [
            "tcp://moon",
            "tcp://127.0.0.1",
            "ipc:///tmp/news",
            "127.0.0.1:moon",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "[::1]:moon",
            ":",
        ];

        for text in refused {
            assert_eq!(
                text.parse::<PublisherAddress>(),
                Err(InvalidPort),
                "{text:?}"
            );
        }
    }

    /// These do not: the node starts, and says in its log why it publishes nothing.
    #[test]
    fn breaking_an_address_where_nobody_can_listen_says_why() {
        let neither = "it starts neither with tcp:// nor with unix:";
        let no_such_port = "its port is not a number up to 65535";
        let cases = [
            ("foo", neither),
            ("", neither),
            ("127.0.0.1:28332", neither),
            ("TCP://127.0.0.1:28332", neither),
            ("tcp://127.0.0.1:moon", no_such_port),
            ("tcp://127.0.0.1:", no_such_port),
            ("tcp://127.0.0.1:94514", no_such_port),
            ("tcp://127.0.0.1:-1", no_such_port),
            ("tcp://:28332", "it names no host"),
            ("tcp://[]:28332", "it names no host"),
        ];

        for (text, reason) in cases {
            let unusable = read(text).place.unwrap_err();
            assert_eq!(unusable.to_string(), reason, "{text:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn breaking_a_unix_socket_that_nobody_could_call_says_why() {
        let cases = [
            ("unix:", "it names no file"),
            ("unix:@", "it names no file"),
            (
                "unix:*",
                "no subscriber would learn which file the system picks",
            ),
        ];

        for (text, reason) in cases {
            let unusable = read(text).place.unwrap_err();
            assert_eq!(unusable.to_string(), reason, "{text}");
        }
    }

    /// `getzmqnotifications` gives the address as it was written, whatever the node read in it.
    #[test]
    fn neutral_an_address_is_shown_as_it_was_given() {
        for text in ["tcp://*:28332", "tcp://127.0.0.1:0", "tcp://::1:1", "foo"] {
            assert_eq!(read(text).to_string(), text);
        }
    }

    #[cfg(unix)]
    #[test]
    fn inverse_a_unix_socket_is_shown_as_its_subscribers_call_it() {
        let address = read("unix:/run/news.sock");

        assert_eq!(address.to_string(), "ipc:///run/news.sock");
        let file = PathBuf::from("/run/news.sock");
        assert_eq!(address.place, Ok(Place::SocketFile(file)));
    }

    #[cfg(windows)]
    #[test]
    fn breaking_a_unix_socket_is_refused_where_there_is_none() {
        assert_eq!("unix:news".parse::<PublisherAddress>(), Err(InvalidPort));
        let with_a_drive = read(r"unix:C:\news");
        assert_eq!(with_a_drive.place, Err(UnusableAddress::NoUnixSocket));
    }

    #[test]
    fn derived_a_port_counts_by_its_first_digits() {
        let expected = place_at(Ipv4Addr::LOCALHOST, 28_332);

        assert_eq!(read("tcp://127.0.0.1:28332/").place, Ok(expected));
    }
}
