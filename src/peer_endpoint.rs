//! Where a peer is: an address and a port of the Internet, an onion service of Tor, or an address of I2P or of CJDNS; and the
//! networks the node may look for its peers on.

use std::fmt;
use std::net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use crate::address::{BIP155_CJDNS, BIP155_I2P, BIP155_TORV3, GossipedAddress, NetworkAddress};
use crate::address_book::{NetGroup, carried_ipv4, is_local, is_routable, net_group_of};
use crate::i2p::{I2P_PORT, I2P_SUFFIX, I2pAddress, I2pAddressError};
use crate::onion_address::{ONION_SUFFIX, OnionAddress, OnionAddressError};

/// What an operator is told in place of a network, for an address no one reaches from the Internet.
const NOT_PUBLICLY_ROUTABLE: &str = "not_publicly_routable";

/// The first groups of sixteen bits of the addresses that stand for a name, and for an onion service of 16 letters.
const KEPT_RANGES: [[u16; 3]; 2] = [[0xfd6b, 0x88c0, 0x8724], [0xfd87, 0xd87e, 0xeb43]];

/// The bits of an address made from a key that tell its group, in the first byte that is drawn.
const KEY_GROUP_MASK: u8 = 0xf0;
/// The first byte of every address of CJDNS.
const CJDNS_FIRST_BYTE: u8 = 0xfc;

/// Where a peer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerEndpoint {
    /// An IPv4 or IPv6 address, and a port.
    Internet(SocketAddr),
    /// An onion service, and a port.
    Onion(OnionEndpoint),
    /// An address of I2P, and a port, which its routers do not know: `0`.
    I2p(I2pEndpoint),
    /// An address of CJDNS, and a port.
    Cjdns(CjdnsEndpoint),
}

/// A port of an address of I2P.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct I2pEndpoint {
    pub address: I2pAddress,
    pub port: u16,
}

/// An address of CJDNS, an encrypted network whose addresses are made from keys. They are written as those of IPv6, in a range that the Internet leaves
/// to each one's own network: only an operator who has CJDNS knows that they are of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CjdnsAddress(Ipv6Addr);

impl CjdnsAddress {
    /// The address that `written` is on CJDNS, if it is of its range.
    #[must_use]
    pub const fn of_ipv6(written: Ipv6Addr) -> Option<CjdnsAddress> {
        let [first_byte, ..] = written.octets();
        if first_byte == CJDNS_FIRST_BYTE {
            Some(CjdnsAddress(written))
        } else {
            None
        }
    }

    /// As the system takes it to open a connection.
    #[must_use]
    pub const fn ipv6(&self) -> Ipv6Addr {
        self.0
    }
}

impl fmt::Display for CjdnsAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A port of an address of CJDNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CjdnsEndpoint {
    pub address: CjdnsAddress,
    pub port: u16,
}

impl CjdnsEndpoint {
    /// As the system takes it to open a connection.
    #[must_use]
    pub const fn socket_address(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(self.address.ipv6()), self.port)
    }
}

/// A port of an onion service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OnionEndpoint {
    pub address: OnionAddress,
    pub port: u16,
}

/// Who is at an endpoint, whatever the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerHost {
    Internet(IpAddr),
    Onion(OnionAddress),
    I2p(I2pAddress),
    Cjdns(CjdnsAddress),
}

/// A network the node finds peers on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerNetwork {
    Ipv4,
    Ipv6,
    /// Tor.
    Onion,
    I2p,
    Cjdns,
}

impl PeerNetwork {
    /// Every one of them.
    pub const ALL: [PeerNetwork; 5] = [
        PeerNetwork::Ipv4,
        PeerNetwork::Ipv6,
        PeerNetwork::Onion,
        PeerNetwork::I2p,
        PeerNetwork::Cjdns,
    ];

    /// Its name in the options and the answers of the node.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            PeerNetwork::Ipv4 => "ipv4",
            PeerNetwork::Ipv6 => "ipv6",
            PeerNetwork::Onion => "onion",
            PeerNetwork::I2p => "i2p",
            PeerNetwork::Cjdns => "cjdns",
        }
    }

    /// Whether its addresses are made from keys: anybody has as many as wanted, and those that look alike tell nothing of who holds them.
    #[must_use]
    pub const fn has_addresses_made_from_keys(self) -> bool {
        match self {
            PeerNetwork::Ipv4 | PeerNetwork::Ipv6 => false,
            PeerNetwork::Onion | PeerNetwork::I2p | PeerNetwork::Cjdns => true,
        }
    }

    /// Its place among the bits of [`ReachableNetworks`].
    const fn bit(self) -> u8 {
        match self {
            PeerNetwork::Ipv4 => 1,
            PeerNetwork::Ipv6 => 1 << 1,
            PeerNetwork::Onion => 1 << 2,
            PeerNetwork::I2p => 1 << 3,
            PeerNetwork::Cjdns => 1 << 4,
        }
    }

    /// The network of `name`, in capitals or not.
    #[must_use]
    pub fn from_name(name: &str) -> Option<PeerNetwork> {
        PeerNetwork::ALL
            .into_iter()
            .find(|network| network.name().eq_ignore_ascii_case(name))
    }
}

/// The networks the node may look for its peers on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachableNetworks {
    /// One for each network, at its place.
    bits: u8,
}

impl Default for ReachableNetworks {
    /// The Internet: Tor and I2P need a way there, and CJDNS an operator who has it.
    fn default() -> ReachableNetworks {
        ReachableNetworks::none()
            .with(PeerNetwork::Ipv4)
            .with(PeerNetwork::Ipv6)
    }
}

impl ReachableNetworks {
    /// Not one.
    #[must_use]
    pub const fn none() -> ReachableNetworks {
        ReachableNetworks { bits: 0 }
    }

    /// Every one.
    #[must_use]
    pub const fn all() -> ReachableNetworks {
        ReachableNetworks::none()
            .with(PeerNetwork::Ipv4)
            .with(PeerNetwork::Ipv6)
            .with(PeerNetwork::Onion)
            .with(PeerNetwork::I2p)
            .with(PeerNetwork::Cjdns)
    }

    /// These, and `network`.
    #[must_use]
    pub const fn with(self, network: PeerNetwork) -> ReachableNetworks {
        ReachableNetworks {
            bits: self.bits | network.bit(),
        }
    }

    /// These, without `network`.
    #[must_use]
    pub const fn without(self, network: PeerNetwork) -> ReachableNetworks {
        ReachableNetworks {
            bits: self.bits & !network.bit(),
        }
    }

    /// Whether `network` is one of them.
    #[must_use]
    pub const fn contains(&self, network: PeerNetwork) -> bool {
        self.bits & network.bit() != 0
    }
}

impl fmt::Display for ReachableNetworks {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names = Vec::new();
        for network in PeerNetwork::ALL {
            if self.contains(network) {
                names.push(network.name());
            }
        }
        formatter.write_str(&names.join(", "))
    }
}

/// Why a text names no peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointError {
    /// It is no address of the Internet, nor of Tor.
    Internet(AddrParseError),
    /// It is of a range that programs of the network keep for what is no address: names, and the onion services of before.
    KeptRange(Ipv6Addr),
    Onion(OnionAddressError),
    /// The port of an onion service is no number up to 65535.
    OnionPort,
    I2p(I2pAddressError),
    /// The port of an address of I2P is no number up to 65535.
    I2pPort,
}

impl fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EndpointError::Internet(error) => write!(formatter, "{error}"),
            EndpointError::KeptRange(address) => {
                write!(formatter, "{address} stands for no address of the Internet")
            }
            EndpointError::Onion(error) => write!(formatter, "{error}"),
            EndpointError::I2p(error) => write!(formatter, "{error}"),
            EndpointError::I2pPort => formatter.write_str("invalid port after the I2P address"),
            EndpointError::OnionPort => formatter.write_str("invalid port after the onion address"),
        }
    }
}

impl std::error::Error for EndpointError {}

impl From<SocketAddr> for PeerEndpoint {
    fn from(address: SocketAddr) -> PeerEndpoint {
        PeerEndpoint::Internet(address)
    }
}

impl From<&SocketAddr> for PeerEndpoint {
    fn from(address: &SocketAddr) -> PeerEndpoint {
        PeerEndpoint::Internet(*address)
    }
}

impl From<&PeerEndpoint> for PeerEndpoint {
    fn from(endpoint: &PeerEndpoint) -> PeerEndpoint {
        *endpoint
    }
}

impl From<IpAddr> for PeerHost {
    fn from(address: IpAddr) -> PeerHost {
        PeerHost::Internet(address)
    }
}

impl PartialEq<SocketAddr> for PeerEndpoint {
    fn eq(&self, other: &SocketAddr) -> bool {
        self.socket_address() == Some(*other)
    }
}

impl fmt::Display for PeerEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerEndpoint::Internet(address) => write!(formatter, "{address}"),
            PeerEndpoint::Onion(onion) => write!(formatter, "{}:{}", onion.address, onion.port),
            PeerEndpoint::I2p(i2p) => write!(formatter, "{}:{}", i2p.address, i2p.port),
            PeerEndpoint::Cjdns(cjdns) => write!(formatter, "{}", cjdns.socket_address()),
        }
    }
}

impl FromStr for PeerEndpoint {
    type Err = EndpointError;

    /// An address and its port.
    fn from_str(text: &str) -> Result<PeerEndpoint, EndpointError> {
        if let Some((host, port_text)) = text.rsplit_once(':')
            && let Some(network) = network_by_the_end_of(host)
        {
            let port = port_text.parse().map_err(|_| network.port_error())?;
            return network.endpoint(host, Some(port));
        }
        let address = text
            .parse::<SocketAddr>()
            .map_err(EndpointError::Internet)?;
        internet_endpoint(address)
    }
}

/// A network whose addresses end in a word of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedNetwork {
    Onion,
    I2p,
}

fn network_by_the_end_of(host: &str) -> Option<NamedNetwork> {
    let host = host.to_ascii_lowercase();
    if host.ends_with(ONION_SUFFIX) {
        return Some(NamedNetwork::Onion);
    }
    host.ends_with(I2P_SUFFIX).then_some(NamedNetwork::I2p)
}

/// The endpoint at `address`, at the IPv4 address itself when it is one mapped into IPv6: the two are one peer.
fn internet_endpoint(address: SocketAddr) -> Result<PeerEndpoint, EndpointError> {
    let SocketAddr::V6(ipv6_address) = address else {
        return Ok(address.into());
    };
    let host = *ipv6_address.ip();
    let is_kept = KEPT_RANGES
        .iter()
        .any(|groups| host.segments().starts_with(groups));
    if is_kept {
        return Err(EndpointError::KeptRange(host));
    }
    match host.to_ipv4_mapped() {
        Some(ipv4_address) => Ok(SocketAddr::from((ipv4_address, address.port())).into()),
        // As it is, its zone included.
        None => Ok(address.into()),
    }
}

/// `text`, an IPv4 address of two or three numbers and maybe its port.
fn short_ipv4_place(text: &str, default_port: u16) -> Option<SocketAddr> {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port_text)) => (host, port_text.parse().ok()?),
        None => (text, default_port),
    };
    Some((short_ipv4(host)?, port).into())
}

/// An IPv4 address of two or three numbers, as `127.1`, read as the systems read it: the last number fills all the bytes left.
fn short_ipv4(text: &str) -> Option<Ipv4Addr> {
    let (first_numbers, last_number) = text.rsplit_once('.')?;
    let mut bytes = [0_u8; 4];
    let mut given_count = 0_usize;
    for number in first_numbers.split('.') {
        *bytes.get_mut(given_count)? = plain_number(number)?.try_into().ok()?;
        given_count = given_count.saturating_add(1);
    }
    let last_bytes = plain_number(last_number)?.to_be_bytes();
    let (written_over, filled) = last_bytes.split_at_checked(given_count)?;
    let is_too_large = written_over.iter().any(|byte| *byte != 0);
    if is_too_large || filled.len() < 2 {
        return None;
    }
    bytes.get_mut(given_count..)?.copy_from_slice(filled);
    Some(Ipv4Addr::from(bytes))
}

/// `text` in base ten. One that starts with a zero is in another base for some systems: it is left to them, as a name.
fn plain_number(text: &str) -> Option<u32> {
    let is_plain = text.bytes().all(|byte| byte.is_ascii_digit());
    let is_in_another_base = text.len() > 1 && text.starts_with('0');
    if !is_plain || is_in_another_base {
        return None;
    }
    text.parse().ok()
}

impl NamedNetwork {
    const fn port_error(self) -> EndpointError {
        match self {
            NamedNetwork::Onion => EndpointError::OnionPort,
            NamedNetwork::I2p => EndpointError::I2pPort,
        }
    }

    /// The endpoint of `host` at `port`, or at the one of the network when none is given and it has one.
    fn endpoint(self, host: &str, port: Option<u16>) -> Result<PeerEndpoint, EndpointError> {
        match self {
            NamedNetwork::Onion => {
                let address = host.parse().map_err(EndpointError::Onion)?;
                let port = port.unwrap_or_default();
                Ok(PeerEndpoint::Onion(OnionEndpoint { address, port }))
            }
            NamedNetwork::I2p => {
                let address = host.parse().map_err(EndpointError::I2p)?;
                let port = port.unwrap_or(I2P_PORT);
                Ok(PeerEndpoint::I2p(I2pEndpoint { address, port }))
            }
        }
    }
}

impl PeerEndpoint {
    /// The endpoint `text` names, at `default_port` when it gives none; an IPv6 address alone may
    /// stand in brackets.
    ///
    /// # Errors
    ///
    /// [`EndpointError`].
    pub fn parse_with_default_port(
        text: &str,
        default_port: u16,
    ) -> Result<PeerEndpoint, EndpointError> {
        match network_by_the_end_of(text) {
            Some(NamedNetwork::Onion) => {
                return NamedNetwork::Onion.endpoint(text, Some(default_port));
            }
            // The default port is that of the other networks.
            Some(NamedNetwork::I2p) => return NamedNetwork::I2p.endpoint(text, None),
            None => {}
        }
        let unbracketed = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(text);
        if let Ok(host) = unbracketed.parse::<Ipv4Addr>() {
            return internet_endpoint((host, default_port).into());
        }
        // Read with its port, for the zone that may follow it.
        if let Ok(address) = format!("[{unbracketed}]:{default_port}").parse() {
            return internet_endpoint(address);
        }
        if let Some(address) = short_ipv4_place(text, default_port) {
            return internet_endpoint(address);
        }
        text.parse()
    }

    /// The endpoint a peer told of, when it is of a network the node knows how to dial.
    #[must_use]
    pub fn of_gossip(gossiped: &GossipedAddress) -> Option<PeerEndpoint> {
        let host = match &gossiped.address {
            NetworkAddress::Ipv4(ipv4_address) => PeerHost::Internet(IpAddr::V4(*ipv4_address)),
            NetworkAddress::Ipv6(ipv6_address) => PeerHost::Internet(IpAddr::V6(*ipv6_address)),
            NetworkAddress::Other {
                network_id: BIP155_TORV3,
                address_bytes,
            } => {
                let public_key = address_bytes.as_slice().try_into().ok()?;
                PeerHost::Onion(OnionAddress::from_public_key(public_key))
            }
            NetworkAddress::Other {
                network_id: BIP155_I2P,
                address_bytes,
            } => {
                let hash = address_bytes.as_slice().try_into().ok()?;
                PeerHost::I2p(I2pAddress::from_hash(hash))
            }
            NetworkAddress::Other {
                network_id: BIP155_CJDNS,
                address_bytes,
            } => {
                let written: [u8; 16] = address_bytes.as_slice().try_into().ok()?;
                PeerHost::Cjdns(CjdnsAddress::of_ipv6(written.into())?)
            }
            NetworkAddress::Other { .. } => return None,
        };
        Some(host.at_port(gossiped.port))
    }

    /// The address as peers gossip it, its port aside.
    #[must_use]
    pub fn network_address(&self) -> NetworkAddress {
        match self.host() {
            PeerHost::Internet(IpAddr::V4(ipv4_address)) => NetworkAddress::Ipv4(ipv4_address),
            PeerHost::Internet(IpAddr::V6(ipv6_address)) => NetworkAddress::Ipv6(ipv6_address),
            PeerHost::Onion(address) => NetworkAddress::Other {
                network_id: BIP155_TORV3,
                address_bytes: address.public_key().to_vec(),
            },
            PeerHost::I2p(address) => NetworkAddress::Other {
                network_id: BIP155_I2P,
                address_bytes: address.hash().to_vec(),
            },
            PeerHost::Cjdns(address) => NetworkAddress::Other {
                network_id: BIP155_CJDNS,
                address_bytes: address.ipv6().octets().to_vec(),
            },
        }
    }

    #[must_use]
    pub const fn host(&self) -> PeerHost {
        match self {
            PeerEndpoint::Internet(address) => PeerHost::Internet(address.ip()),
            PeerEndpoint::Onion(onion) => PeerHost::Onion(onion.address),
            PeerEndpoint::I2p(i2p) => PeerHost::I2p(i2p.address),
            PeerEndpoint::Cjdns(cjdns) => PeerHost::Cjdns(cjdns.address),
        }
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            PeerEndpoint::Internet(address) => address.port(),
            PeerEndpoint::Onion(onion) => onion.port,
            PeerEndpoint::I2p(i2p) => i2p.port,
            PeerEndpoint::Cjdns(cjdns) => cjdns.port,
        }
    }

    /// The network it is on.
    #[must_use]
    pub const fn network(&self) -> PeerNetwork {
        self.host().network()
    }

    /// The address of the Internet it is at, if it is at one.
    #[must_use]
    pub const fn socket_address(&self) -> Option<SocketAddr> {
        match self {
            PeerEndpoint::Internet(address) => Some(*address),
            PeerEndpoint::Onion(_) | PeerEndpoint::I2p(_) | PeerEndpoint::Cjdns(_) => None,
        }
    }

    /// Where the system connects to reach it; `None` for an onion service and an address of I2P, which it does not know.
    #[must_use]
    pub const fn connected_address(&self) -> Option<SocketAddr> {
        match self {
            PeerEndpoint::Internet(address) => Some(*address),
            PeerEndpoint::Cjdns(cjdns) => Some(cjdns.socket_address()),
            PeerEndpoint::Onion(_) | PeerEndpoint::I2p(_) => None,
        }
    }

    /// The same endpoint for a node that has CJDNS: an address of its range is then of it, and no longer of a network of one's own.
    #[must_use]
    pub fn read_with_cjdns(self) -> PeerEndpoint {
        self.host().read_with_cjdns().at_port(self.port())
    }
}

/// Its address alone, an IPv6 one without brackets.
impl fmt::Display for PeerHost {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerHost::Internet(ip_address) => write!(formatter, "{ip_address}"),
            PeerHost::Onion(onion_address) => write!(formatter, "{onion_address}"),
            PeerHost::I2p(i2p_address) => write!(formatter, "{i2p_address}"),
            PeerHost::Cjdns(cjdns_address) => write!(formatter, "{cjdns_address}"),
        }
    }
}

impl PeerHost {
    /// The host written as an address, in brackets or not; a name is none.
    #[must_use]
    pub fn of_text(text: &str) -> Option<PeerHost> {
        if let Ok(onion_address) = text.parse::<OnionAddress>() {
            return Some(PeerHost::Onion(onion_address));
        }
        if let Ok(i2p_address) = text.parse::<I2pAddress>() {
            return Some(PeerHost::I2p(i2p_address));
        }
        let inside = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'));
        let address: IpAddr = inside.unwrap_or(text).parse().ok()?;
        Some(PeerHost::Internet(address.to_canonical()))
    }

    /// The endpoint of this host at `port`.
    #[must_use]
    pub const fn at_port(self, port: u16) -> PeerEndpoint {
        match self {
            PeerHost::Internet(address) => PeerEndpoint::Internet(SocketAddr::new(address, port)),
            PeerHost::Onion(address) => PeerEndpoint::Onion(OnionEndpoint { address, port }),
            PeerHost::I2p(address) => PeerEndpoint::I2p(I2pEndpoint { address, port }),
            PeerHost::Cjdns(address) => PeerEndpoint::Cjdns(CjdnsEndpoint { address, port }),
        }
    }

    /// See [`PeerEndpoint::read_with_cjdns`].
    #[must_use]
    pub fn read_with_cjdns(self) -> PeerHost {
        let PeerHost::Internet(IpAddr::V6(written)) = self else {
            return self;
        };
        CjdnsAddress::of_ipv6(written).map_or(self, PeerHost::Cjdns)
    }

    /// The network it is on; an IPv4 address mapped into IPv6 is of IPv6, as it is written.
    #[must_use]
    pub const fn network(&self) -> PeerNetwork {
        match self {
            PeerHost::Internet(IpAddr::V4(_)) => PeerNetwork::Ipv4,
            PeerHost::Internet(IpAddr::V6(_)) => PeerNetwork::Ipv6,
            PeerHost::Onion(_) => PeerNetwork::Onion,
            PeerHost::I2p(_) => PeerNetwork::I2p,
            PeerHost::Cjdns(_) => PeerNetwork::Cjdns,
        }
    }

    /// The network an operator is told it is on: that of the IPv4 address when one of IPv6 carries
    /// it, and none for an address no one reaches from the Internet.
    #[must_use]
    pub fn shown_network_name(&self) -> &'static str {
        let written = match self {
            PeerHost::Internet(address) => PeerHost::Internet(address.to_canonical()),
            PeerHost::Onion(_) | PeerHost::I2p(_) | PeerHost::Cjdns(_) => *self,
        };
        if !written.is_routable() {
            return NOT_PUBLICLY_ROUTABLE;
        }
        if written.carries_an_ipv4() {
            return PeerNetwork::Ipv4.name();
        }
        written.network().name()
    }

    fn carries_an_ipv4(&self) -> bool {
        let PeerHost::Internet(IpAddr::V6(address)) = self else {
            return false;
        };
        carried_ipv4(*address).is_some()
    }

    /// Whether the node may dial it on a stranger's word: every onion service, every address of I2P and of CJDNS, and those of
    /// [`is_routable`].
    #[must_use]
    pub fn is_routable(&self) -> bool {
        match self {
            PeerHost::Internet(address) => is_routable(*address),
            PeerHost::Onion(_) | PeerHost::I2p(_) | PeerHost::Cjdns(_) => true,
        }
    }

    /// The group it belongs to for outbound diversity; an onion service's keeps the first bits of
    /// its key, which is drawn and tells nothing of who holds it.
    #[must_use]
    pub fn net_group(&self) -> NetGroup {
        match self {
            PeerHost::Internet(address) => net_group_of(*address),
            PeerHost::Onion(address) => {
                let [first_byte, ..] = *address.public_key();
                NetGroup::Onion(first_byte & KEY_GROUP_MASK)
            }
            PeerHost::I2p(address) => {
                let [first_byte, ..] = address.hash();
                NetGroup::I2p(first_byte & KEY_GROUP_MASK)
            }
            // The first byte is the same for all.
            PeerHost::Cjdns(address) => {
                let [_, first_drawn, ..] = address.ipv6().octets();
                NetGroup::Cjdns(first_drawn & KEY_GROUP_MASK)
            }
        }
    }

    /// Whether it is this machine ([`is_local`]).
    #[must_use]
    pub fn is_local(&self) -> bool {
        match self {
            PeerHost::Internet(address) => is_local(*address),
            PeerHost::Onion(_) | PeerHost::I2p(_) | PeerHost::Cjdns(_) => false,
        }
    }
}

/// The endpoint of a peer whose address nobody told: no address, no port.
pub const UNKNOWN_ENDPOINT: PeerEndpoint =
    PeerEndpoint::Internet(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0));

#[cfg(test)]
mod tests {
    use bitcoin2050_p2p::message::ServiceFlags;

    use super::{
        EndpointError, NOT_PUBLICLY_ROUTABLE, PeerEndpoint, PeerNetwork, ReachableNetworks,
        short_ipv4,
    };
    use crate::address::{GossipedAddress, NetworkAddress};
    use crate::onion_address::OnionAddressError;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

    fn endpoint(text: &str) -> PeerEndpoint {
        text.parse().unwrap()
    }

    fn gossip_of(told: &PeerEndpoint) -> GossipedAddress {
        GossipedAddress {
            time_seconds: 0,
            services: ServiceFlags::NONE,
            address: told.network_address(),
            port: told.port(),
        }
    }

    #[test]
    fn passing_each_network_is_told_from_the_text() {
        let cases = [
            ("8.8.8.8:8333", PeerNetwork::Ipv4),
            ("[2a01:4f8::1]:8333", PeerNetwork::Ipv6),
            (&format!("{ONION}:8333"), PeerNetwork::Onion),
        ];

        for (text, network) in cases {
            assert_eq!(endpoint(text).network(), network, "{text}");
            assert_eq!(endpoint(text).port(), 8_333);
        }
    }

    #[test]
    fn passing_an_operator_is_told_the_network_of_each_address() {
        let cases = [
            ("8.8.8.8:8333", "ipv4"),
            ("[2a01:4f8::1]:8333", "ipv6"),
            (&format!("{ONION}:8333"), "onion"),
        ];

        for (text, name) in cases {
            assert_eq!(endpoint(text).host().shown_network_name(), name, "{text}");
        }
    }

    #[test]
    fn breaking_an_address_no_one_reaches_is_on_no_network() {
        let addresses = [
            "127.0.0.1:18444",
            "10.0.0.7:8333",
            "192.0.2.10:8333",
            "[::1]:8333",
            "[fd00::1]:8333",
            "[2001:db8::1]:8333",
            "[3fff:123::1]:8333",
            "[::ffff:127.0.0.1]:8333",
        ];

        for text in addresses {
            let shown = endpoint(text).host().shown_network_name();
            assert_eq!(shown, NOT_PUBLICLY_ROUTABLE, "{text}");
        }
    }

    #[test]
    fn derived_an_ipv6_address_that_carries_an_ipv4_one_is_told_as_ipv4() {
        let addresses = [
            "[64:ff9b::808:808]:8333",
            "[::ffff:0:808:808]:8333",
            "[2002:808:808::1]:8333",
            "[2001:0:808:808::1]:8333",
            "[::ffff:8.8.8.8]:8333",
        ];

        for text in addresses {
            let shown = endpoint(text).host().shown_network_name();
            assert_eq!(shown, "ipv4", "{text}");
        }
    }

    /// The last number fills the bytes that are left; four numbers, a number too large or one in another base are read elsewhere.
    #[test]
    fn derived_an_ipv4_address_of_fewer_numbers_is_read_as_the_systems_read_it() {
        let read = |text: &str| PeerEndpoint::parse_with_default_port(text, 8_333);
        let is_read_as = |text: &str, address: &str| read(text) == read(address);

        assert!(is_read_as("127.1:18444", "127.0.0.1:18444"));
        assert!(is_read_as("127.1", "127.0.0.1:8333"));
        assert!(is_read_as("10.1.258", "10.1.1.2"));
        assert!(is_read_as("1.16777215", "1.255.255.255"));
        for text in [
            "127",
            "1.16777216",
            "1.2.65536",
            "256.1",
            "127.01",
            "127..1",
            "127.",
            "a.1",
            "1.2.3.4.5",
        ] {
            assert_eq!(short_ipv4(text), None, "{text}");
        }
    }

    #[test]
    fn breaking_a_text_that_names_no_peer_says_why() {
        let refusal = |text: &str| text.parse::<PeerEndpoint>().unwrap_err();

        assert_eq!(refusal("moon").to_string(), "invalid socket address syntax");
        assert_eq!(refusal(&format!("{ONION}:99999")), EndpointError::OnionPort);
        assert_eq!(
            refusal("expyuzz4wqqyqhjn.onion:8333"),
            EndpointError::Onion(OnionAddressError::WrongLength { letter_count: 16 })
        );
    }

    /// A gossiped address of a network the node does not dial names no endpoint.
    #[test]
    fn neutral_the_other_networks_of_bip155_are_no_endpoints() {
        for network_id in [3, 6, 99] {
            let gossiped = GossipedAddress {
                address: NetworkAddress::Other {
                    network_id,
                    address_bytes: vec![1; 32],
                },
                ..gossip_of(&endpoint("8.8.8.8:8333"))
            };
            assert_eq!(PeerEndpoint::of_gossip(&gossiped), None, "{network_id}");
        }
    }

    const ON_CJDNS: &str = "[fc32:17ea:e415:c3bf:9808:149d:b5a2:c9aa]:8333";

    /// An address that starts with `fc` is of CJDNS for a node that is there, and for it alone.
    #[test]
    fn passing_a_node_on_cjdns_reads_its_addresses_there() {
        let written = endpoint(ON_CJDNS);
        assert_eq!(written.network(), PeerNetwork::Ipv6);
        assert!(!written.host().is_routable());

        let read = written.read_with_cjdns();

        assert_eq!(read.network(), PeerNetwork::Cjdns);
        assert!(read.host().is_routable());
        assert_eq!(read.to_string(), ON_CJDNS);
        assert_eq!(read.connected_address(), written.socket_address());
    }

    #[test]
    fn neutral_a_node_on_cjdns_reads_the_other_addresses_as_before() {
        for text in [
            "8.8.8.8:8333",
            "[2a01:4f8::1]:18333",
            "[fd00::1]:8333",
            &format!("{ONION}:1"),
        ] {
            let written = endpoint(text);
            assert_eq!(written.read_with_cjdns(), written);
        }
    }

    /// Told under the number of CJDNS, an address of another range, or of another length, is of nobody.
    #[test]
    fn breaking_an_address_told_as_of_cjdns_starts_with_fc() {
        let told = |address_bytes: Vec<u8>| GossipedAddress {
            address: NetworkAddress::Other {
                network_id: 6,
                address_bytes,
            },
            ..gossip_of(&endpoint("8.8.8.8:8333"))
        };
        let mut address_bytes = vec![0xfc; 16];
        assert!(PeerEndpoint::of_gossip(&told(address_bytes.clone())).is_some());
        assert_eq!(PeerEndpoint::of_gossip(&told(vec![0xfc; 15])), None);
        address_bytes[0] = 0xfd;
        assert_eq!(PeerEndpoint::of_gossip(&told(address_bytes)), None);
    }

    #[test]
    fn inverse_an_address_of_cjdns_gossiped_is_read_back() {
        let there = endpoint(ON_CJDNS).read_with_cjdns();
        let gossiped = gossip_of(&there);
        assert!(matches!(
            gossiped.address,
            NetworkAddress::Other { network_id: 6, .. }
        ));
        assert_eq!(PeerEndpoint::of_gossip(&gossiped), Some(there));
    }

    /// The first byte is the same for all: the four bits after it tell the group.
    #[test]
    fn derived_the_groups_of_cjdns_are_told_by_the_second_byte() {
        let group = |text: &str| endpoint(text).read_with_cjdns().host().net_group();
        assert_eq!(group("[fc12::1]:1"), group("[fc1f:2::3]:4"));
        assert_ne!(group("[fc12::1]:1"), group("[fc22::1]:1"));
    }

    #[test]
    fn inverse_an_endpoint_gossiped_or_written_is_read_back() {
        for text in ["8.8.8.8:8333", "[2a01:4f8::1]:18333", &format!("{ONION}:1")] {
            let written = endpoint(text);
            assert_eq!(written.to_string(), text);
            assert_eq!(PeerEndpoint::of_gossip(&gossip_of(&written)), Some(written));
        }
    }

    /// Without a port, the default one; the networks are kept and let go one by one.
    #[test]
    fn derived_the_default_port_and_the_reachable_networks_follow() {
        for text in ["8.8.8.8", "2a01:4f8::1", "[2a01:4f8::1]", ONION] {
            let named = PeerEndpoint::parse_with_default_port(text, 38_333).unwrap();
            assert_eq!(named.port(), 38_333, "{text}");
        }
        let given = PeerEndpoint::parse_with_default_port(&format!("{ONION}:7"), 38_333).unwrap();
        assert_eq!(given.port(), 7);

        let only_tor = ReachableNetworks::none().with(PeerNetwork::Onion);
        assert!(only_tor.contains(PeerNetwork::Onion));
        assert!(!only_tor.contains(PeerNetwork::Ipv4));
        assert_eq!(
            only_tor.without(PeerNetwork::Onion),
            ReachableNetworks::none()
        );
        assert!(!ReachableNetworks::default().contains(PeerNetwork::Onion));
        assert_eq!(PeerNetwork::from_name("ONION"), Some(PeerNetwork::Onion));
        assert_eq!(PeerNetwork::from_name("i2p"), Some(PeerNetwork::I2p));
        assert_eq!(PeerNetwork::from_name("moon"), None);
    }
}
