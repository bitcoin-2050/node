//! A socket that listens for subscribers, on whichever address they call: a port or a Unix socket.

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixListener;

use rustix::net::{AddressFamily, SocketType, sockopt};

use super::address::{Host, Place};
#[cfg(target_os = "linux")]
use super::network_card;
#[cfg(unix)]
use super::socket_file;
use crate::accept_wait::{AcceptWait, AcceptWake};

/// How many callers the system keeps until they are accepted; what the standard library asks for.
const WAITING_CALLERS: i32 = 128;
/// What separates an IPv6 address from the network card it is that of.
const CARD_SEPARATOR: char = '%';

/// A bound socket, whichever its kind.
#[derive(Debug)]
pub(super) enum Listener {
    Port(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    /// Listens at `place`.
    ///
    /// # Errors
    ///
    /// The system's, or that of a name nobody has.
    pub(super) fn listening_at(place: &Place) -> io::Result<Listener> {
        match place {
            Place::Port { host, port } => Listener::on_port(address_of(host, *port)?),
            #[cfg(unix)]
            Place::SocketFile(path) => socket_file::listen_at(path).map(Listener::Unix),
            #[cfg(target_os = "linux")]
            Place::SocketName(name) => socket_file::listen_without_a_file(name).map(Listener::Unix),
        }
    }

    pub(super) fn on_port(address: SocketAddr) -> io::Result<Listener> {
        let listener = if address.is_ipv4() {
            TcpListener::bind(address)?
        } else {
            ipv6_listener(address)?
        };
        Ok(Listener::Port(listener))
    }

    /// The address it listens on; none for a Unix socket.
    pub(super) fn local_address(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Listener::Port(listener) => listener.local_addr().map(Some),
            #[cfg(unix)]
            Listener::Unix(_) => Ok(None),
        }
    }

    pub(super) fn set_nonblocking(&self) -> io::Result<()> {
        match self {
            Listener::Port(listener) => listener.set_nonblocking(true),
            #[cfg(unix)]
            Listener::Unix(listener) => listener.set_nonblocking(true),
        }
    }

    /// Sleeps until somebody calls, or `wait` is stopped.
    pub(super) fn sleep(&self, wait: &AcceptWait) -> io::Result<AcceptWake> {
        match self {
            Listener::Port(listener) => wait.until_connection_or_stop(listener),
            #[cfg(unix)]
            Listener::Unix(listener) => wait.until_connection_or_stop(listener),
        }
    }

    /// The connection of the next caller. A failure is for the loop that asks, which takes it through [`crate::accept_failures::AcceptFailures`].
    ///
    /// That of a Unix socket comes as a `TcpStream` too: to a Unix system both are a descriptor, read, written, timed and closed by the
    /// same calls, and those are all that the publisher asks of it. Every subscriber is then held to the same bounds by the same code.
    pub(super) fn accept(&self) -> io::Result<TcpStream> {
        match self {
            Listener::Port(listener) => {
                let (stream, _caller) = listener.accept()?;
                suit_the_network(&stream);
                Ok(stream)
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                let (stream, _caller) = listener.accept()?;
                let descriptor = std::os::fd::OwnedFd::from(stream);
                Ok(TcpStream::from(descriptor))
            }
        }
    }
}

/// What a subscriber on another computer needs: its news at once, however small, and its place given back when its computer went
/// off without a word.
fn suit_the_network(stream: &TcpStream) {
    // Refused only for a caller that left already: the handshake says so.
    stream.set_nodelay(true).ok();
    sockopt::set_socket_keepalive(stream, true).ok();
}

/// A socket on an IPv6 address. `[::]` hears the callers of both kinds, whatever the habit of the system.
fn ipv6_listener(address: SocketAddr) -> io::Result<TcpListener> {
    #[cfg(windows)]
    rustix::net::wsa_startup()?;
    let protocol = Some(rustix::net::ipproto::TCP);
    let socket = rustix::net::socket(AddressFamily::INET6, SocketType::STREAM, protocol)?;
    #[cfg(unix)]
    {
        // As the standard library does: no program that the node runs keeps the port after it, and the next start takes it back at once.
        rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
        sockopt::set_socket_reuseaddr(&socket, true)?;
    }
    sockopt::set_ipv6_v6only(&socket, false)?;
    rustix::net::bind(&socket, &address)?;
    rustix::net::listen(&socket, WAITING_CALLERS)?;
    Ok(TcpListener::from(socket))
}

fn address_of(host: &Host, port: u16) -> io::Result<SocketAddr> {
    let name = match host {
        Host::Address(address) => return Ok(SocketAddr::new(*address, port)),
        Host::Name(name) => name,
    };
    // Where the system does not tell the addresses of its cards, as a service may be kept from asking, the name is looked up.
    #[cfg(target_os = "linux")]
    if let Ok(Some(address)) = network_card::address_of(name) {
        return Ok(SocketAddr::new(address.into(), port));
    }
    looked_up(name, port)
}

/// The address that the system knows `name` by, the first when there are several: an IPv4 one, or the IPv6 one of a network card,
/// which has to be written as such.
fn looked_up(name: &str, port: u16) -> io::Result<SocketAddr> {
    let is_ipv6_of_a_card = name.contains(CARD_SEPARATOR);
    (name, port)
        .to_socket_addrs()?
        .find(|address| address.is_ipv6() == is_ipv6_of_a_card)
        .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no IPv4 address has this name"))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn on_any_port(host: Host) -> io::Result<Listener> {
        Listener::listening_at(&Place::Port { host, port: 0 })
    }

    fn port_of(listener: &Listener) -> u16 {
        listener.local_address().unwrap().unwrap().port()
    }

    /// How Unix lets the loopback be written.
    const IN_TWO_NUMBERS: &str = "127.1";

    /// Whether this computer has IPv6 at all.
    fn has_ipv6() -> bool {
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
    }

    #[test]
    fn passing_each_kind_of_host_is_listened_at() {
        let mut hosts = vec![
            Host::Address(Ipv4Addr::LOCALHOST.into()),
            Host::Name("localhost".to_owned()),
        ];
        if cfg!(unix) {
            hosts.push(Host::Name(IN_TWO_NUMBERS.to_owned()));
        }
        if has_ipv6() {
            hosts.push(Host::Address(Ipv6Addr::LOCALHOST.into()));
        }

        for host in hosts {
            let listener = on_any_port(host.clone()).unwrap();

            let address = listener.local_address().unwrap().unwrap();
            assert!(address.ip().is_loopback(), "{host:?} is {address}");
            TcpStream::connect(address).unwrap();
            assert!(listener.accept().is_ok(), "{host:?}");
        }
    }

    /// Its system reads four numbers, and takes anything else for the name of a computer.
    #[cfg(windows)]
    #[test]
    fn breaking_an_address_in_two_numbers_is_the_name_of_nobody_on_windows() {
        const WSAHOST_NOT_FOUND: i32 = 11_001;

        let refusal = on_any_port(Host::Name(IN_TWO_NUMBERS.to_owned())).unwrap_err();

        assert_eq!(refusal.raw_os_error(), Some(WSAHOST_NOT_FOUND));
    }

    #[test]
    fn breaking_an_address_of_another_computer_is_refused_by_the_system() {
        let elsewhere = Host::Address(Ipv4Addr::new(192, 0, 2, 7).into());

        let refusal = on_any_port(elsewhere).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn breaking_a_port_already_taken_is_refused() {
        let first = on_any_port(Host::Address(Ipv4Addr::LOCALHOST.into())).unwrap();
        let taken = Place::Port {
            host: Host::Address(Ipv4Addr::LOCALHOST.into()),
            port: port_of(&first),
        };

        let refusal = Listener::listening_at(&taken).unwrap_err();

        assert_eq!(refusal.kind(), ErrorKind::AddrInUse);
    }

    /// `[::]` alone hears both kinds of callers: whoever writes it writes nothing for IPv4.
    #[test]
    fn inverse_every_ipv6_address_hears_the_ipv4_callers_too() {
        if !has_ipv6() {
            return;
        }
        let everywhere = on_any_port(Host::Address(Ipv6Addr::UNSPECIFIED.into())).unwrap();
        let port = port_of(&everywhere);

        for caller in [
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port),
        ] {
            TcpStream::connect(caller).unwrap();
            assert!(everywhere.accept().is_ok(), "{caller}");
        }
    }

    /// Two small messages in a row would otherwise wait for each other on a network, and a computer that went off would keep its
    /// place for ever.
    #[test]
    fn derived_a_subscriber_of_the_network_is_told_at_once_and_looked_after() {
        let listener = on_any_port(Host::Address(Ipv4Addr::LOCALHOST.into())).unwrap();
        let _caller = TcpStream::connect((Ipv4Addr::LOCALHOST, port_of(&listener))).unwrap();

        let stream = listener.accept().unwrap();

        assert!(stream.nodelay().unwrap());
        assert!(sockopt::socket_keepalive(&stream).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn neutral_a_network_card_is_named_as_well_as_its_address() {
        let listener = on_any_port(Host::Name("lo".to_owned())).unwrap();

        let address = listener.local_address().unwrap().unwrap();
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
    }
}
