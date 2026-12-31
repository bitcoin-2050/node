//! The routers of this machine, and the addresses of IPv6 it has behind them, as its system says them. Nothing is sent to anybody.

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(windows, test))]
mod windows;

#[cfg(not(target_os = "linux"))]
use std::net::UdpSocket;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use super::ROUTER_PORT;
use crate::address_book::is_routable;

/// The routers that a node asks for its port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routers {
    /// Those of this machine, looked for at each question: it may have changed networks.
    OfThisMachine,
    /// These alone, wherever the machine is.
    Named(Surroundings),
}

impl Routers {
    pub(super) fn look_around(&self) -> Surroundings {
        match self {
            Routers::OfThisMachine => Surroundings::of_this_machine(),
            Routers::Named(surroundings) => surroundings.clone(),
        }
    }
}

/// Whom a node asks for its port, and for which of its addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Surroundings {
    /// The router that leads out of the local network in IPv4, where it takes such questions.
    pub router_v4: Option<SocketAddrV4>,
    /// The one in IPv6.
    pub router_v6: Option<SocketAddrV6>,
    /// The addresses of IPv6 of this machine that a peer elsewhere may call: a router lets nobody in to them unless it is asked.
    pub own_v6: Vec<Ipv6Addr>,
}

impl Surroundings {
    fn of_this_machine() -> Surroundings {
        let (router_v4, router_v6) = default_routers();
        let mut own_v6 = own_addresses_v6();
        own_v6.retain(|address| is_routable((*address).into()));
        Surroundings {
            router_v4: router_v4
                .filter(|router| !router.is_unspecified())
                .map(|router| SocketAddrV4::new(router, ROUTER_PORT)),
            router_v6: router_v6
                .filter(|router| !router.address.is_unspecified())
                .map(RouterV6::endpoint),
            own_v6,
        }
    }
}

/// A router of IPv6: most have an address of their local network alone, which says nothing without the interface that leads there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouterV6 {
    address: Ipv6Addr,
    interface: u32,
}

impl RouterV6 {
    const fn endpoint(self) -> SocketAddrV6 {
        const NO_FLOW: u32 = 0;
        SocketAddrV6::new(self.address, ROUTER_PORT, NO_FLOW, self.interface)
    }
}

#[cfg(target_os = "linux")]
fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    linux::default_routers()
}

#[cfg(target_os = "macos")]
fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    macos::default_routers()
}

#[cfg(windows)]
fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    windows::default_routers()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn own_addresses_v6() -> Vec<Ipv6Addr> {
    linux::own_addresses_v6()
}

/// The address this machine calls the others from: the system lists all of them through an interface of C alone.
#[cfg(not(target_os = "linux"))]
fn own_addresses_v6() -> Vec<Ipv6Addr> {
    let address = address_calling_out().ok();
    address.into_iter().collect()
}

#[cfg(not(target_os = "linux"))]
fn address_calling_out() -> std::io::Result<Ipv6Addr> {
    /// An address kept for documents (RFC 3849): the system chooses the way to it, and nothing is sent there.
    const SOMEWHERE_ELSE: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
    socket.connect((SOMEWHERE_ELSE, ROUTER_PORT))?;
    match socket.local_addr()? {
        std::net::SocketAddr::V6(own) => Ok(*own.ip()),
        std::net::SocketAddr::V4(_) => Err(std::io::ErrorKind::AddrNotAvailable.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever network this machine is on, or none: what is said of it is of use, or is not said.
    #[test]
    fn derived_what_this_machine_says_of_its_network_is_of_use() {
        let surroundings = Surroundings::of_this_machine();

        let router_v4 = surroundings.router_v4;
        assert!(router_v4.is_none_or(|router| !router.ip().is_unspecified()));
        assert!(router_v4.is_none_or(|router| router.port() == ROUTER_PORT));
        let router_v6 = surroundings.router_v6;
        assert!(router_v6.is_none_or(|router| !router.ip().is_unspecified()));
        assert!(router_v6.is_none_or(|router| router.port() == ROUTER_PORT));
        let mut own_v6 = surroundings.own_v6.iter();
        assert!(own_v6.all(|address| is_routable((*address).into())));
    }
}
