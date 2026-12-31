//! The one door the node's connections leave by: each goes through the proxy of its network when
//! there is one, and never beside it. One that the operator asks for, to an address of their own machine or
//! of their own network, leaves no trace outside, and no proxy leads there: it is opened directly.

mod proxy_address;
pub mod socks5;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub use self::proxy_address::{ProxyAddress, SocketPath, UNIX_SOCKET_PREFIX};
use self::socks5::{ProxiedHost, ProxyCredentials, ProxyStream, Socks5Error, request_connection};
use crate::clock::Instant;
use crate::i2p::{I2P_SUFFIX, I2pError};
use crate::onion_address::ONION_SUFFIX;
use crate::peer_endpoint::{PeerEndpoint, PeerHost, PeerNetwork};
use crate::socket_timeouts;

/// How long the proxy has for each of its answers: a circuit takes seconds to build.
pub const PROXY_ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
/// The shortest timeout a socket accepts: zero means to wait for ever.
const SHORTEST_TIMEOUT: Duration = Duration::from_millis(1);

/// Whether each connection has credentials of its own (`-proxyrandomize`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamIsolation {
    /// Tor gives each connection a circuit of its own.
    PerConnection,
    /// No credentials.
    Off,
}

/// A SOCKS5 proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proxy {
    /// Where it listens.
    pub address: ProxyAddress,
    pub isolation: StreamIsolation,
}

/// An address, and the door that leads to it.
#[derive(Debug, Clone, Copy)]
pub struct Destination<'dialer> {
    pub dialer: &'dialer Dialer,
    pub address: SocketAddr,
}

/// Which proxy leads to each network; without one, the node connects directly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dialer {
    ipv4: Option<Proxy>,
    ipv6: Option<Proxy>,
    /// The way to the onion services: without it, the node calls none.
    onion: Option<Proxy>,
    /// The bridge of the router of I2P, which is no proxy: [`crate::ways_out::WaysOut`] goes through it.
    i2p: Option<Proxy>,
    cjdns: Option<Proxy>,
    /// The one that looks host names up.
    names: Option<Proxy>,
    system_lookups: SystemLookups,
    local_addresses: LocalAddresses,
}

/// How the addresses that no one can reach from outside are called: those of the machine and of its network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LocalAddresses {
    /// As any other of their network.
    #[default]
    ThroughTheProxy,
    /// Beside the proxy, which could not lead there.
    Directly,
}

/// Whether a host name may be asked of the system, when no proxy looks it up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
enum SystemLookups {
    #[default]
    Allowed,
    /// `-dns=0`.
    Refused,
}

/// Why a connection could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialError {
    /// The address, dialled directly, did not answer.
    Unreachable {
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The connection was opened, and its socket refused an option.
    NotConfigured {
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// The proxy opened no connection.
    Proxy(ProxyFailure),
    /// An onion service, and no proxy leads to Tor.
    NoWayToOnions,
    /// An address of I2P, and no router leads there.
    NoWayToI2p,
    /// The router of I2P opened no connection.
    I2p(I2pError),
    /// A host name, and nobody may be asked for its address.
    NameNotLookedUp,
}

/// A proxy that opened no connection, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyFailure {
    pub proxy: Box<ProxyAddress>,
    pub fault: ProxyFault,
}

/// What went wrong with a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyFault {
    /// It did not answer: nothing is known of the address asked for.
    Unreachable {
        /// The kind of failure.
        kind: io::ErrorKind,
    },
    /// It answered, and opened no connection.
    Exchange(Socks5Error),
}

impl DialError {
    /// A name that leads to no address.
    pub(crate) const NO_ADDRESS: DialError = DialError::Unreachable {
        kind: io::ErrorKind::NotFound,
    };
}

impl fmt::Display for DialError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialError::Unreachable { kind } => write!(formatter, "cannot connect: {kind}"),
            DialError::NotConfigured { kind } => {
                write!(formatter, "cannot set the connection up: {kind}")
            }
            DialError::Proxy(failure) => write!(formatter, "{failure}"),
            DialError::NameNotLookedUp => {
                formatter.write_str("its name is not looked up: -dns is off, and no proxy does it")
            }
            DialError::NoWayToI2p => formatter.write_str("no router leads to I2P: see -i2psam"),
            DialError::I2p(error) => write!(formatter, "through I2P: {error}"),
            DialError::NoWayToOnions => {
                formatter.write_str("no proxy leads to the onion services: see -onion and -proxy")
            }
        }
    }
}

impl std::error::Error for DialError {}

impl fmt::Display for ProxyFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let proxy = &self.proxy;
        match self.fault {
            ProxyFault::Unreachable { kind } => {
                write!(formatter, "cannot connect to the proxy {proxy}: {kind}")
            }
            ProxyFault::Exchange(error) => write!(formatter, "through the proxy {proxy}: {error}"),
        }
    }
}

impl Dialer {
    /// Without any proxy.
    #[must_use]
    pub fn direct() -> Dialer {
        Dialer::default()
    }

    /// Everything through `proxy`, or directly for `None`: `-proxy` without a network.
    pub fn route_all(&mut self, proxy: Option<Proxy>) {
        *self = Dialer {
            ipv4: proxy,
            ipv6: proxy,
            onion: proxy,
            // No proxy leads there.
            i2p: self.i2p,
            cjdns: proxy,
            names: proxy,
            system_lookups: self.system_lookups,
            local_addresses: self.local_addresses,
        };
    }

    /// The same, to call a peer that the operator named: a local address is then called directly. A peer that the node picks
    /// never has one, unless its list was tampered with.
    #[must_use]
    pub fn for_a_named_peer(&self) -> Dialer {
        Dialer {
            local_addresses: LocalAddresses::Directly,
            ..*self
        }
    }

    /// Asks the system for no host name any more (`-dns=0`): a node named by its host is reached
    /// through a proxy, or not at all.
    pub fn refuse_system_lookups(&mut self) {
        self.system_lookups = SystemLookups::Refused;
    }

    /// `network` through `proxy`, or directly for `None` (an onion service, not at all). The last
    /// proxy given for IPv4 or IPv6 looks the host names up.
    pub fn route(&mut self, network: PeerNetwork, proxy: Option<Proxy>) {
        match network {
            PeerNetwork::Ipv4 => self.ipv4 = proxy,
            PeerNetwork::Ipv6 => self.ipv6 = proxy,
            PeerNetwork::Onion => {
                self.onion = proxy;
                return;
            }
            PeerNetwork::I2p => {
                self.i2p = proxy;
                return;
            }
            PeerNetwork::Cjdns => {
                self.cjdns = proxy;
                return;
            }
        }
        self.names = proxy;
    }

    /// The proxy of `network`, if any.
    #[must_use]
    pub fn proxy_of(&self, network: PeerNetwork) -> Option<Proxy> {
        match network {
            PeerNetwork::Ipv4 => self.ipv4,
            PeerNetwork::Ipv6 => self.ipv6,
            PeerNetwork::Onion => self.onion,
            PeerNetwork::I2p => self.i2p,
            PeerNetwork::Cjdns => self.cjdns,
        }
    }

    /// The proxy that leads to `address`, if any; an IPv4 address mapped into IPv6 is reached as
    /// the IPv4 address it is.
    #[must_use]
    pub fn proxy_to(&self, address: impl Into<PeerEndpoint>) -> Option<Proxy> {
        let address = unmapped(address.into());
        if self.local_addresses == LocalAddresses::Directly && !address.host().is_routable() {
            return None;
        }
        self.proxy_of(address.network())
    }

    /// The proxy that looks host names up, if any: the node then never asks the system for one.
    #[must_use]
    pub fn proxy_for_names(&self) -> Option<Proxy> {
        self.names
    }

    /// Whether one of the proxies is at `host`.
    #[must_use]
    pub fn is_a_proxy(&self, host: IpAddr) -> bool {
        let proxies = [
            self.ipv4, self.ipv6, self.onion, self.i2p, self.cjdns, self.names,
        ];
        proxies.into_iter().flatten().any(
            |proxy| matches!(proxy.address, ProxyAddress::Tcp(address) if address.ip() == host),
        )
    }

    /// Opens a connection to `address`, `timeout` at most to reach it, or to reach its proxy.
    ///
    /// # Errors
    ///
    /// [`DialError`]: a proxy that fails is never gone around.
    pub fn dial(
        &self,
        address: impl Into<PeerEndpoint>,
        timeout: Duration,
    ) -> Result<TcpStream, DialError> {
        let address = unmapped(address.into());
        if let Some(proxy) = self.proxy_to(address) {
            let host = address.host().to_string();
            return dial_through(proxy, host, address.port(), timeout);
        }
        match address {
            PeerEndpoint::Internet(socket_address) => connect_directly(socket_address, timeout),
            PeerEndpoint::Onion(_) => Err(DialError::NoWayToOnions),
            PeerEndpoint::I2p(_) => Err(DialError::NoWayToI2p),
            PeerEndpoint::Cjdns(cjdns) => connect_directly(cjdns.socket_address(), timeout),
        }
    }

    /// Opens a connection to the host `name` at `port`: looked up by its proxy or, without any, by
    /// the system.
    ///
    /// # Errors
    ///
    /// [`DialError`], that of the last address tried for a name the system knows several of.
    pub fn dial_name(
        &self,
        name: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, DialError> {
        if let Some(proxy) = self.names {
            return dial_through(proxy, name.to_owned(), port, timeout);
        }
        let mut last_error = DialError::NO_ADDRESS;
        for address in self.look_up(name, port)? {
            match self.dial(address, timeout) {
                Ok(stream) => return Ok(stream),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    /// The addresses of the host `name`, each with `port`, as the system knows them.
    ///
    /// # Errors
    ///
    /// [`DialError`] when the system knows none, or may not be asked.
    pub fn look_up(&self, name: &str, port: u16) -> Result<Vec<SocketAddr>, DialError> {
        // The system would ask its name servers, and so tell them of a service of Tor (RFC 7686).
        let bare_name = name.trim_end_matches('.').to_ascii_lowercase();
        if bare_name.ends_with(ONION_SUFFIX) {
            return Err(DialError::NoWayToOnions);
        }
        if bare_name.ends_with(I2P_SUFFIX) {
            return Err(DialError::NoWayToI2p);
        }
        if self.system_lookups == SystemLookups::Refused {
            return Err(DialError::NameNotLookedUp);
        }
        let addresses = (name, port)
            .to_socket_addrs()
            .map_err(|error| DialError::Unreachable { kind: error.kind() })?;
        Ok(addresses.collect())
    }
}

/// What the log calls the network that has no direct way.
const ONION_SERVICES: &str = "onion services";

/// `address`, the IPv4 address itself when it is one mapped into IPv6.
pub(crate) fn unmapped(address: PeerEndpoint) -> PeerEndpoint {
    match address.host() {
        PeerHost::Internet(ip_address) => {
            PeerHost::Internet(ip_address.to_canonical()).at_port(address.port())
        }
        PeerHost::Onion(_) | PeerHost::I2p(_) | PeerHost::Cjdns(_) => address,
    }
}

impl fmt::Display for Dialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let routes = [
            ("IPv4", self.ipv4),
            ("IPv6", self.ipv6),
            (ONION_SERVICES, self.onion),
            ("host names", self.names),
        ];
        for (position, (network, proxy)) in routes.into_iter().enumerate() {
            let separator = if position == 0 { "" } else { ", " };
            match proxy {
                Some(proxy) => write!(formatter, "{separator}{network} through {}", proxy.address)?,
                None if network == ONION_SERVICES => {
                    write!(formatter, "{separator}{network} not at all")?;
                }
                None => write!(formatter, "{separator}{network} directly")?,
            }
        }
        Ok(())
    }
}

fn connect_directly(address: SocketAddr, timeout: Duration) -> Result<TcpStream, DialError> {
    let stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| DialError::Unreachable { kind: error.kind() })?;
    stream
        .set_nodelay(true)
        .map_err(|error| DialError::NotConfigured { kind: error.kind() })?;
    Ok(stream)
}

fn dial_through(
    proxy: Proxy,
    host: String,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, DialError> {
    let failure = |fault| {
        DialError::Proxy(ProxyFailure {
            proxy: Box::new(proxy.address),
            fault,
        })
    };
    let stream = proxy
        .address
        .connect(timeout)
        .map_err(|error| failure(ProxyFault::Unreachable { kind: error.kind() }))?;
    ask_proxy(&stream, proxy.isolation, host, port)
        .map_err(|error| failure(ProxyFault::Exchange(error)))?;
    Ok(stream)
}

/// Asks the proxy at the other end of `stream` for the host, then gives the socket back without
/// the timeouts of the exchange.
fn ask_proxy(
    stream: &TcpStream,
    isolation: StreamIsolation,
    host: String,
    port: u16,
) -> Result<(), Socks5Error> {
    let host = ProxiedHost::new(host, port)?;
    let credentials = match isolation {
        StreamIsolation::PerConnection => Some(ProxyCredentials::random()?),
        StreamIsolation::Off => None,
    };
    let mut exchange = TimedStream {
        stream,
        answer_deadline: Instant::now(),
    };
    request_connection(&mut exchange, &host, credentials.as_ref())?;
    let without_timeouts = socket_timeouts::set_read_timeout(stream, None)
        .and_then(|()| socket_timeouts::set_write_timeout(stream, None));
    without_timeouts.map_err(|error| Socks5Error::Socket { kind: error.kind() })
}

/// The socket to the proxy, [`PROXY_ANSWER_TIMEOUT`] for each answer however slowly its bytes come.
struct TimedStream<'stream> {
    stream: &'stream TcpStream,
    answer_deadline: Instant,
}

impl ProxyStream for TimedStream<'_> {
    fn await_answer(&mut self) {
        self.answer_deadline = Instant::now() + PROXY_ANSWER_TIMEOUT;
    }
}

impl Read for TimedStream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let time_left = self
            .answer_deadline
            .saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        socket_timeouts::set_read_timeout(self.stream, Some(time_left.max(SHORTEST_TIMEOUT)))?;
        self.stream.read(buffer)
    }
}

impl Write for TimedStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        socket_timeouts::set_write_timeout(self.stream, Some(PROXY_ANSWER_TIMEOUT))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::time::Duration;

    use super::{DialError, Dialer, ProxyStream, TimedStream};
    use crate::clock::Instant;
    use crate::socket_timeouts::test_support::left_after_saying;

    const CONNECTION_NOT_ALLOWED: [u8; 4] = [5, 2, 0, 1];

    /// What is read of a proxy that said why it refuses, and closed without reading the rest.
    fn read_of_a_proxy_that_has_left() -> io::Result<[u8; 4]> {
        let stream = left_after_saying(&CONNECTION_NOT_ALLOWED);
        let mut exchange = TimedStream {
            stream: &stream,
            answer_deadline: Instant::now(),
        };
        exchange.await_answer();
        let mut answer = [0; 4];
        exchange.read_exact(&mut answer).map(|()| answer)
    }

    /// Asked of the system, the name would leave this computer in clear.
    #[test]
    fn breaking_a_service_of_tor_is_never_asked_of_the_system() {
        let dialer = Dialer::direct();

        for name in ["nobody.onion", "NOBODY.Onion", "nobody.onion."] {
            let refused = dialer.dial_name(name, 8_333, Duration::from_secs(1));
            assert_eq!(refused.unwrap_err(), DialError::NoWayToOnions, "{name}");
        }
    }

    /// With `-dns=0`, a name goes to nobody; an address needs none.
    #[test]
    fn breaking_no_name_is_asked_of_the_system_when_the_operator_refuses_it() {
        let mut dialer = Dialer::direct();
        dialer.refuse_system_lookups();
        let patience = Duration::from_secs(1);

        let refused = dialer.dial_name("localhost", 8_333, patience);

        assert_eq!(refused.unwrap_err(), DialError::NameNotLookedUp);
        dialer.route_all(None);
        let still_refused = dialer.dial_name("localhost", 8_333, patience);
        assert_eq!(still_refused.unwrap_err(), DialError::NameNotLookedUp);
    }

    #[cfg(not(windows))]
    #[test]
    fn breaking_the_reason_of_a_proxy_that_has_left_is_read() {
        assert_eq!(
            read_of_a_proxy_that_has_left().unwrap(),
            CONNECTION_NOT_ALLOWED
        );
    }

    /// The system threw its reason away: the proxy has left, and is not said to be slow.
    #[cfg(windows)]
    #[test]
    fn breaking_a_proxy_that_has_left_is_a_reset() {
        let failure = read_of_a_proxy_that_has_left().unwrap_err();

        assert_eq!(failure.kind(), io::ErrorKind::ConnectionReset);
    }
}
