//! The options that name the node's proxies, read into the door its connections leave by
//! ([`crate::dialer`]).

use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use crate::dialer::{Dialer, Proxy, ProxyAddress, SocketPath, StreamIsolation, UNIX_SOCKET_PREFIX};
use crate::peer_endpoint::{PeerNetwork, ReachableNetworks};

/// Tor's usual port for SOCKS5: the port of a proxy given without one.
pub const DEFAULT_PROXY_PORT: u16 = 9_050;
/// The value that asks for no proxy, `-noproxy`'s.
const NO_PROXY: &str = "0";
/// What stands between a proxy and the network it is for.
const NETWORK_SEPARATOR: char = '=';

/// The usual port of the bridge of a router of I2P.
const DEFAULT_I2P_BRIDGE_PORT: u16 = 7_656;

/// The texts of the options that say how the node leaves for its peers, and which it may pick.
#[derive(Debug, Clone, Copy)]
pub struct OutboundTexts<'texts> {
    /// Every `-proxy`, in order.
    pub proxies: &'texts [&'texts str],
    /// `-onion`, if given.
    pub onion: Option<&'texts str>,
    /// Every `-onlynet`.
    pub only_networks: &'texts [&'texts str],
    /// `-proxyrandomize`.
    pub isolation: StreamIsolation,
    /// Whether the node asks Tor for a service of its own (`-listenonion`), and may learn from it
    /// the way to the others.
    pub is_service_asked: bool,
    /// `-i2psam`, if given.
    pub i2p_bridge: Option<&'texts str>,
    /// `-cjdnsreachable`.
    pub cjdns: CjdnsPresence,
}

/// Whether this machine is on CJDNS, as its operator says: nothing in an address tells it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CjdnsPresence {
    #[default]
    Absent,
    Present,
}

/// How the node leaves for its peers, and the networks it may pick them on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundPlan {
    pub dialer: Dialer,
    pub reachable: ReachableNetworks,
    /// Whether the onion services are among the networks asked for: they are reached once Tor says
    /// the way, when no option did.
    pub is_onion_wanted: bool,
}

/// An option that names a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOption {
    Proxy,
    Onion,
    I2pBridge,
}

impl fmt::Display for ProxyOption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyOption::Proxy => formatter.write_str("-proxy"),
            ProxyOption::Onion => formatter.write_str("-onion"),
            ProxyOption::I2pBridge => formatter.write_str("-i2psam"),
        }
    }
}

impl ProxyOption {
    /// The port of a proxy given without one.
    const fn default_port(self) -> u16 {
        match self {
            ProxyOption::Proxy | ProxyOption::Onion => DEFAULT_PROXY_PORT,
            ProxyOption::I2pBridge => DEFAULT_I2P_BRIDGE_PORT,
        }
    }
}

/// Why these options are refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyOptionError {
    /// No address, or a host name the system does not know.
    InvalidAddress { option: ProxyOption, value: String },
    /// A port that is none.
    InvalidPort { option: ProxyOption, value: String },
    /// `=` with no network after it.
    MissingNetwork { value: String },
    /// Another network than those a proxy may be given for.
    UnknownNetwork {
        value: String,
        /// The name given.
        network: String,
    },
    /// A name of `-onlynet` that is no network's.
    UnknownOnlyNetwork { value: String },
    /// `-onlynet=i2p`, and no router of I2P.
    I2pWithoutBridge,
    /// `-onlynet=cjdns`, on a machine that is not there.
    CjdnsAbsent,
    /// `-onlynet=onion`, and `-onion=0`.
    OnionForbidden,
    /// `-onlynet=onion`, and nothing that leads to Tor.
    OnionWithoutProxy,
}

impl fmt::Display for ProxyOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyOptionError::InvalidAddress { option, value } => {
                write!(formatter, "Invalid {option} address or hostname: '{value}'")
            }
            ProxyOptionError::InvalidPort { option, value } => {
                write!(formatter, "Invalid port specified in {option}: '{value}'")
            }
            ProxyOptionError::MissingNetwork { value } => write!(
                formatter,
                "Invalid -proxy address or hostname, ends with '=': '{value}'"
            ),
            ProxyOptionError::UnknownNetwork { value, network } => write!(
                formatter,
                "Unrecognized network in -proxy='{value}': '{network}'"
            ),
            ProxyOptionError::UnknownOnlyNetwork { value } => {
                write!(formatter, "Unknown network specified in -onlynet: '{value}'")
            }
            ProxyOptionError::I2pWithoutBridge => formatter.write_str(
                "Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided",
            ),
            ProxyOptionError::CjdnsAbsent => formatter.write_str(
                "Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided",
            ),
            ProxyOptionError::OnionForbidden => formatter.write_str(
                "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is explicitly forbidden: -onion=0",
            ),
            ProxyOptionError::OnionWithoutProxy => formatter.write_str(
                "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is not provided: none of -proxy, -onion or -listenonion is given",
            ),
        }
    }
}

impl std::error::Error for ProxyOptionError {}

/// How the node leaves for its peers, as `texts` say: `-onion` over `-proxy` for the onion
/// services, and the networks of `-onlynet` alone when it is given.
///
/// # Errors
///
/// [`ProxyOptionError`] for the first value refused, or for networks the node would have no way to.
pub fn outbound_plan_of(texts: &OutboundTexts<'_>) -> Result<OutboundPlan, ProxyOptionError> {
    let mut asked = networks_asked_for(texts.only_networks)?;
    let is_kept_to = |network| !texts.only_networks.is_empty() && asked.contains(network);
    if texts.cjdns == CjdnsPresence::Absent && is_kept_to(PeerNetwork::Cjdns) {
        return Err(ProxyOptionError::CjdnsAbsent);
    }
    let mut dialer = dialer_of(texts.proxies, texts.isolation)?;
    let bridge = i2p_bridge_of(texts.i2p_bridge)?;
    if bridge.is_none() && is_kept_to(PeerNetwork::I2p) {
        return Err(ProxyOptionError::I2pWithoutBridge);
    }
    dialer.route(PeerNetwork::I2p, bridge);
    if bridge.is_none() {
        asked = asked.without(PeerNetwork::I2p);
    }
    if texts.cjdns == CjdnsPresence::Absent {
        asked = asked.without(PeerNetwork::Cjdns);
    }
    // An empty value leaves the onion services to `-proxy`.
    let onion_text = texts.onion.filter(|text| !text.is_empty());
    if let Some(onion_text) = onion_text {
        let proxy = proxy_of(ProxyOption::Onion, onion_text, texts.isolation)?;
        dialer.route(PeerNetwork::Onion, proxy);
    }
    let is_onion_wanted = asked.contains(PeerNetwork::Onion);
    if dialer.proxy_of(PeerNetwork::Onion).is_some() {
        return Ok(OutboundPlan {
            dialer,
            reachable: asked,
            is_onion_wanted,
        });
    }
    let keeps_to_onion = !texts.only_networks.is_empty() && is_onion_wanted;
    match onion_text {
        Some(_) if keeps_to_onion => Err(ProxyOptionError::OnionForbidden),
        None if keeps_to_onion && !texts.is_service_asked => {
            Err(ProxyOptionError::OnionWithoutProxy)
        }
        Some(_) | None => Ok(OutboundPlan {
            dialer,
            reachable: asked.without(PeerNetwork::Onion),
            is_onion_wanted,
        }),
    }
}

/// The bridge of the router of I2P, if `text` names one. Its sessions tell the peers apart: it is given no credentials.
fn i2p_bridge_of(text: Option<&str>) -> Result<Option<Proxy>, ProxyOptionError> {
    let Some(text) = text else {
        return Ok(None);
    };
    proxy_of(ProxyOption::I2pBridge, text, StreamIsolation::Off)
}

/// The networks `-onlynet` names, every one when it names none.
fn networks_asked_for(names: &[&str]) -> Result<ReachableNetworks, ProxyOptionError> {
    if names.is_empty() {
        return Ok(ReachableNetworks::all());
    }
    let mut asked = ReachableNetworks::none();
    for name in names {
        let network =
            PeerNetwork::from_name(name).ok_or_else(|| ProxyOptionError::UnknownOnlyNetwork {
                value: (*name).to_owned(),
            })?;
        asked = asked.with(network);
    }
    Ok(asked)
}

/// The door that the values of `-proxy`, in their order, make: `<host>[:<port>][=<network>]` or
/// `unix:<path>[=<network>]` each, a later one over an earlier one for the networks it names.
///
/// # Errors
///
/// [`ProxyOptionError`] for the first value refused.
pub fn dialer_of(texts: &[&str], isolation: StreamIsolation) -> Result<Dialer, ProxyOptionError> {
    let mut dialer = Dialer::direct();
    for text in texts {
        let (host_text, network_text) = match text.rsplit_once(NETWORK_SEPARATOR) {
            Some((_, "")) => {
                return Err(ProxyOptionError::MissingNetwork {
                    value: (*text).to_owned(),
                });
            }
            Some((host_text, network_text)) => (host_text, Some(network_text)),
            None => (*text, None),
        };
        let proxy = proxy_of(ProxyOption::Proxy, host_text, isolation)?;
        match network_text {
            None => dialer.route_all(proxy),
            Some(network_text) => dialer.route(network_of(text, network_text)?, proxy),
        }
    }
    Ok(dialer)
}

fn network_of(value: &str, network_text: &str) -> Result<PeerNetwork, ProxyOptionError> {
    // No proxy leads to I2P: `-i2psam` does.
    let network =
        PeerNetwork::from_name(network_text).filter(|network| *network != PeerNetwork::I2p);
    network.ok_or_else(|| ProxyOptionError::UnknownNetwork {
        value: value.to_owned(),
        network: network_text.to_owned(),
    })
}

/// The proxy at `host_text`; none for an empty text and for `0`.
fn proxy_of(
    option: ProxyOption,
    host_text: &str,
    isolation: StreamIsolation,
) -> Result<Option<Proxy>, ProxyOptionError> {
    if host_text.is_empty() || host_text == NO_PROXY {
        return Ok(None);
    }
    let address = address_of(option, host_text)?;
    Ok(Some(Proxy { address, isolation }))
}

/// The address of the proxy at `host_text`. A host name is looked up by the system, once, at the
/// start: it names the operator's own proxy, which nothing else can look up for the node.
fn address_of(option: ProxyOption, host_text: &str) -> Result<ProxyAddress, ProxyOptionError> {
    let invalid = || ProxyOptionError::InvalidAddress {
        option,
        value: host_text.to_owned(),
    };
    let path_text = host_text.strip_prefix(UNIX_SOCKET_PREFIX);
    if let Some(path_text) = path_text.filter(|_| option != ProxyOption::I2pBridge) {
        let path = SocketPath::new(path_text).ok_or_else(invalid)?;
        return Ok(ProxyAddress::Unix(path));
    }
    if let Some(address) = literal_address(host_text, option.default_port()) {
        return Ok(address.into());
    }
    let (name, port) = split_port(option, host_text)?;
    let mut addresses = (name, port).to_socket_addrs().map_err(|_| invalid())?;
    let address = addresses.next().ok_or_else(invalid)?;
    Ok(address.into())
}

/// An address written in digits, an IPv6 one in brackets when a port follows it.
fn literal_address(host_text: &str, default_port: u16) -> Option<SocketAddr> {
    if let Ok(address) = host_text.parse::<SocketAddr>() {
        return (address.port() != 0).then_some(address);
    }
    let unbracketed = host_text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host_text);
    let host = unbracketed.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(host, default_port))
}

/// A host name and its port, the usual one when none is given.
fn split_port(option: ProxyOption, host_text: &str) -> Result<(&str, u16), ProxyOptionError> {
    let Some((name, port_text)) = host_text.rsplit_once(':') else {
        return Ok((host_text, option.default_port()));
    };
    match port_text.parse::<u16>() {
        Ok(port) if port != 0 => Ok((name, port)),
        Ok(_) | Err(_) => Err(ProxyOptionError::InvalidPort {
            option,
            value: host_text.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{
        CjdnsPresence, OutboundPlan, OutboundTexts, ProxyOptionError, dialer_of, outbound_plan_of,
    };
    use crate::dialer::{Dialer, Proxy, StreamIsolation};
    use crate::peer_endpoint::{PeerNetwork, ReachableNetworks};

    const IPV4_PEER: &str = "8.8.8.8:8333";
    const IPV6_PEER: &str = "[2a01:4f8::1]:8333";

    fn read(texts: &[&str]) -> Result<Dialer, ProxyOptionError> {
        dialer_of(texts, StreamIsolation::PerConnection)
    }

    /// Where `dialer` goes for an IPv4 peer, an IPv6 one, and a host name.
    fn routes_of(dialer: &Dialer) -> [Option<String>; 3] {
        let address_of = |proxy: Option<Proxy>| proxy.map(|proxy| proxy.address.to_string());
        let peer = |text: &str| text.parse::<SocketAddr>().unwrap();
        [
            address_of(dialer.proxy_to(peer(IPV4_PEER))),
            address_of(dialer.proxy_to(peer(IPV6_PEER))),
            address_of(dialer.proxy_for_names()),
        ]
    }

    /// The route through the proxy at `address`.
    fn through(address: &str) -> Option<String> {
        (!address.is_empty()).then(|| address.to_owned())
    }

    #[test]
    fn passing_one_proxy_takes_every_network_and_the_names() {
        let dialer = read(&["127.0.0.1:9150"]).unwrap();

        assert_eq!(
            routes_of(&dialer),
            [
                through("127.0.0.1:9150"),
                through("127.0.0.1:9150"),
                through("127.0.0.1:9150")
            ]
        );
    }

    #[test]
    fn breaking_a_value_that_names_no_proxy_says_which_part_is_wrong() {
        let sentence = |text| read(&[text]).unwrap_err().to_string();

        assert_eq!(
            sentence("127.0.0.1:9050="),
            "Invalid -proxy address or hostname, ends with '=': '127.0.0.1:9050='"
        );
        assert_eq!(
            sentence("127.0.0.1:99999"),
            "Invalid port specified in -proxy: '127.0.0.1:99999'"
        );
        assert_eq!(
            sentence("127.0.0.1:0"),
            "Invalid port specified in -proxy: '127.0.0.1:0'"
        );
        assert_eq!(
            sentence("127.0.0.1:9050=i2p"),
            "Unrecognized network in -proxy='127.0.0.1:9050=i2p': 'i2p'"
        );
        let too_long = format!("unix:/{}", "a".repeat(103));
        assert_eq!(
            sentence(&too_long),
            format!("Invalid -proxy address or hostname: '{too_long}'")
        );
        assert_eq!(
            sentence("unix:"),
            "Invalid -proxy address or hostname: 'unix:'"
        );
        assert_eq!(
            sentence("not a host"),
            "Invalid -proxy address or hostname: 'not a host'"
        );
    }

    /// `-noproxy`, `-proxy=0`, an empty value and no value at all are the same.
    #[test]
    fn neutral_no_proxy_is_the_direct_way() {
        for texts in [&[][..], &["0"], &[""], &["127.0.0.1", "0"]] {
            assert_eq!(read(texts).unwrap(), Dialer::direct(), "{texts:?}");
        }
    }

    fn plan(
        proxies: &[&str],
        onion: Option<&str>,
        only_networks: &[&str],
    ) -> Result<OutboundPlan, ProxyOptionError> {
        plan_with(proxies, onion, only_networks, CjdnsPresence::Absent)
    }

    fn plan_with(
        proxies: &[&str],
        onion: Option<&str>,
        only_networks: &[&str],
        cjdns: CjdnsPresence,
    ) -> Result<OutboundPlan, ProxyOptionError> {
        outbound_plan_of(&OutboundTexts {
            proxies,
            onion,
            only_networks,
            isolation: StreamIsolation::PerConnection,
            is_service_asked: false,
            i2p_bridge: None,
            cjdns,
        })
    }

    /// The proxy of the onion services, if they are reached.
    fn way_to_onions(plan: &OutboundPlan) -> Option<String> {
        let proxy = plan.dialer.proxy_of(PeerNetwork::Onion)?;
        assert!(plan.reachable.contains(PeerNetwork::Onion));
        Some(proxy.address.to_string())
    }

    /// `-onion` leads to Tor alone, over `-proxy` when both are given; `-onlynet` keeps to what it
    /// names.
    #[test]
    fn passing_onion_and_onlynet_say_the_way_to_tor_and_where_peers_are_picked() {
        let by_proxy = plan(&["127.0.0.1:1"], None, &[]).unwrap();
        let by_its_own = plan(&["127.0.0.1:1"], Some("127.0.0.1:2"), &["onion"]).unwrap();
        let alone = plan(&[], Some("127.0.0.1:2"), &[]).unwrap();

        assert_eq!(way_to_onions(&by_proxy), through("127.0.0.1:1"));
        assert_eq!(way_to_onions(&by_its_own), through("127.0.0.1:2"));
        assert!(!by_its_own.reachable.contains(PeerNetwork::Ipv4));
        assert_eq!(way_to_onions(&alone), through("127.0.0.1:2"));
        assert_eq!(routes_of(&alone.dialer), [None, None, None]);
        assert!(alone.reachable.contains(PeerNetwork::Ipv4));
    }

    /// Kept to a network without a way to it, the node would sit alone and not say why.
    #[test]
    fn breaking_networks_the_node_could_not_reach_are_refused_with_the_reason() {
        let sentence = |onion, only_networks: &[&str]| {
            plan(&[], onion, only_networks).unwrap_err().to_string()
        };

        assert_eq!(
            sentence(None, &["moon"]),
            "Unknown network specified in -onlynet: 'moon'"
        );
        assert_eq!(
            sentence(Some("0"), &["onion"]),
            "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is explicitly forbidden: -onion=0"
        );
        assert_eq!(
            sentence(None, &["ipv4", "onion"]),
            "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is not provided: none of -proxy, -onion or -listenonion is given"
        );
        assert_eq!(
            sentence(None, &["i2p"]),
            "Outbound connections restricted to i2p (-onlynet=i2p) but -i2psam is not provided"
        );
        assert_eq!(
            sentence(None, &["cjdns"]),
            "Outbound connections restricted to CJDNS (-onlynet=cjdns) but -cjdnsreachable is not provided"
        );
        assert_eq!(
            sentence(Some("127.0.0.1:x"), &[]),
            "Invalid port specified in -onion: '127.0.0.1:x'"
        );
    }

    /// CJDNS is reached directly, or by the proxy; `-onlynet` may keep the node to it.
    #[test]
    fn passing_a_machine_on_cjdns_reaches_it() {
        let plan_there = |proxies: &[&str], only_networks: &[&str]| {
            plan_with(proxies, None, only_networks, CjdnsPresence::Present).unwrap()
        };

        let everywhere = plan_there(&[], &[]);
        let there_alone = plan_there(&["127.0.0.1:1"], &["cjdns"]);

        assert!(everywhere.reachable.contains(PeerNetwork::Cjdns));
        assert!(everywhere.reachable.contains(PeerNetwork::Ipv4));
        assert_eq!(everywhere.dialer.proxy_of(PeerNetwork::Cjdns), None);
        assert_eq!(
            there_alone.reachable,
            ReachableNetworks::none().with(PeerNetwork::Cjdns)
        );
        assert!(there_alone.dialer.proxy_of(PeerNetwork::Cjdns).is_some());
    }

    /// Nothing said: the Internet, directly, and no onion service.
    #[test]
    fn neutral_without_any_option_the_node_leaves_as_it_did() {
        for onion in [None, Some(""), Some("0")] {
            let plan = plan(&[], onion, &[]).unwrap();
            assert_eq!(plan.dialer, Dialer::direct());
            assert_eq!(plan.reachable, ReachableNetworks::default());
        }
    }

    /// `-noonion` closes the way `-proxy` opens to Tor, and that one only.
    #[test]
    fn inverse_onion_0_takes_tor_out_of_what_proxy_reaches() {
        let without_tor = plan(&["127.0.0.1:1"], Some("0"), &[]).unwrap();

        assert_eq!(way_to_onions(&without_tor), None);
        assert!(!without_tor.reachable.contains(PeerNetwork::Onion));
        assert_eq!(routes_of(&without_tor.dialer)[0], through("127.0.0.1:1"));
    }

    /// Each network takes its own proxy, and the last one given looks the names up.
    #[test]
    fn inverse_a_proxy_for_one_network_leaves_the_other_direct() {
        let one = read(&["127.0.0.1:1=ipv4"]).unwrap();
        let both = read(&["127.0.0.1:1=ipv4", "127.0.0.1:2=ipv6"]).unwrap();

        assert_eq!(
            routes_of(&one),
            [through("127.0.0.1:1"), None, through("127.0.0.1:1")]
        );
        assert_eq!(
            routes_of(&both),
            [
                through("127.0.0.1:1"),
                through("127.0.0.1:2"),
                through("127.0.0.1:2")
            ]
        );
    }

    #[test]
    fn derived_a_proxy_without_a_port_is_at_tors() {
        for (text, address) in [
            ("127.0.0.1", "127.0.0.1:9050"),
            ("::1", "[::1]:9050"),
            ("[::1]", "[::1]:9050"),
            ("[::1]:9150", "[::1]:9150"),
            ("unix:/run/tor/socks", "unix:/run/tor/socks"),
        ] {
            let dialer = read(&[text]).unwrap();
            assert_eq!(routes_of(&dialer)[0], through(address));
        }
    }
}
