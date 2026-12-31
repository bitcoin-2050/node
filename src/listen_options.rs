//! The listening options, read: a parser hands over the texts it found ([`ListenOptionTexts`]) and
//! receives where the node listens and how it learns and gives its own address
//! ([`ListenSettings`]).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::IntErrorKind;

use crate::local_address::{AddressAdvertisement, LocalAddressPolicy, LocalDiscovery, PortMapping};
use crate::peer_endpoint::{OnionEndpoint, PeerEndpoint};
use crate::port_mapping::Routers;

/// The node listens by default.
const DEFAULT_LISTEN: bool = true;
/// And asks the router to let its peers in.
const DEFAULT_PORT_MAPPING: bool = true;

/// The texts a command line gave the listening options, and the two facts of the rest of the line
/// they depend on.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListenOptionTexts<'texts> {
    /// `-listen`, if given.
    pub listen: Option<&'texts str>,
    /// Every `-bind`, in order.
    pub binds: &'texts [&'texts str],
    /// `-port`, if given.
    pub port: Option<&'texts str>,
    /// Every `-externalip`, in order.
    pub external_ips: &'texts [&'texts str],
    /// `-discover`, if given.
    pub discover: Option<&'texts str>,
    /// `--advertise-address`, if given.
    pub advertise_address: Option<&'texts str>,
    /// `-natpmp`, if given.
    pub port_mapping: Option<&'texts str>,
    /// How many peers the operator named (`-connect`).
    pub operator_peer_count: usize,
    /// `-maxconnections`.
    pub max_connections: u32,
    /// Whether `-proxy` names a proxy: the operator hides where the node is.
    pub is_behind_a_proxy: bool,
}

/// Where the node listens, and how it learns and gives its own address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenSettings {
    /// The addresses to listen on; none: no listening.
    pub binds: Vec<SocketAddr>,
    /// How many of them `-bind` named, which the node counts in its file descriptors.
    pub explicit_bind_count: usize,
    /// The listening port.
    pub listen_port: u16,
    /// The node's own addresses.
    pub local_addresses: LocalAddressPolicy,
    /// How the peers that come through Tor reach the node.
    pub onion: OnionListening,
}

/// How the peers that come through Tor reach the node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OnionListening {
    /// The addresses kept for them: `-bind=<addr>=onion`, or the port after the listening one on
    /// this machine.
    pub binds: Vec<SocketAddr>,
    /// Where the node's onion service leads: the first of those, or the first address listened on;
    /// `None` when the node does not listen.
    pub target: Option<SocketAddr>,
    /// The onion services the operator made for the node: `-externalip`.
    pub external: Vec<OnionEndpoint>,
}

impl ListenSettings {
    /// An address given twice to listen on, for the same peers or for others: the second would find it taken. The system
    /// picks another port each time for the port 0.
    #[must_use]
    pub fn address_bound_twice(&self) -> Option<SocketAddr> {
        let mut seen = HashSet::new();
        let mut binds = self.binds.iter().chain(&self.onion.binds);
        let is_seen_again = |bind: &&SocketAddr| bind.port() != 0 && !seen.insert(**bind);
        binds.find(is_seen_again).copied()
    }
}

/// The addresses of `-bind`, for the peers of the Internet and for those of Tor.
#[derive(Debug, Default)]
struct ExplicitBinds {
    plain: Vec<SocketAddr>,
    onion: Vec<SocketAddr>,
}

impl ExplicitBinds {
    fn is_empty(&self) -> bool {
        self.plain.is_empty() && self.onion.is_empty()
    }

    fn count(&self) -> usize {
        self.plain.len().saturating_add(self.onion.len())
    }
}

/// Why a number given to `-port` is refused, 0 included.
const PORT_OUT_OF_RANGE: &str = "not a port from 1 to 65535";

/// What ends a `-bind` kept for the peers that come through Tor.
const ONION_BIND_SUFFIX: &str = "=onion";

/// A listening option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenOption {
    Listen,
    Bind,
    Port,
    /// `-externalip`.
    ExternalIp,
    Discover,
    AdvertiseAddress,
    /// `-natpmp`.
    PortMapping,
}

/// A listening option whose value is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenOptionError {
    pub option: ListenOption,
    /// The value given.
    pub value: String,
    /// Why it is refused.
    pub reason: String,
}

impl ListenOptionError {
    /// Whether `-port` was given a number, and one that no port has.
    #[must_use]
    pub fn is_a_port_out_of_range(&self) -> bool {
        self.option == ListenOption::Port && self.reason == PORT_OUT_OF_RANGE
    }
}

impl fmt::Display for ListenOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} `{}`: {}",
            self.option, self.value, self.reason
        )
    }
}

impl std::error::Error for ListenOptionError {}

fn refused(option: ListenOption, value: &str, reason: &dyn fmt::Display) -> ListenOptionError {
    ListenOptionError {
        option,
        value: value.to_owned(),
        reason: reason.to_string(),
    }
}

/// Reads the listening options of `texts`, on a chain whose port is `chain_port` (module
/// documentation).
///
/// # Errors
///
/// [`ListenOptionError`] for the first value refused.
pub fn read_listen_options(
    texts: &ListenOptionTexts<'_>,
    chain_port: u16,
) -> Result<ListenSettings, ListenOptionError> {
    let bind_port = named_port(texts.port)?.unwrap_or(chain_port);
    let explicit_binds = explicit_binds(texts.binds, bind_port)?;
    let listen_port = listen_port(texts.port, &explicit_binds.plain, chain_port)?;
    let is_listening = is_listening(texts, &explicit_binds)?;
    let explicit_bind_count = explicit_binds.count();
    let onion_binds = onion_listen_addresses(&explicit_binds, is_listening, bind_port);
    let binds = listen_addresses(explicit_binds, is_listening, listen_port);
    let (external_addresses, external_onions) =
        external_addresses(texts.external_ips, listen_port, chain_port)?;
    let has_external = !texts.external_ips.is_empty();
    let discovery = discovery(texts, is_listening, has_external)?;
    let onion = OnionListening {
        target: onion_binds.first().or(binds.first()).copied(),
        binds: onion_binds,
        external: external_onions,
    };
    let advertisement = match switch(ListenOption::AdvertiseAddress, texts.advertise_address)? {
        Some(true) | None => AddressAdvertisement::Ordinary,
        Some(false) => AddressAdvertisement::Off,
    };
    let local_addresses = LocalAddressPolicy {
        listen_port,
        discovery,
        advertisement,
        port_mapping: port_mapping(texts, &binds)?,
        external: external_addresses,
    };
    Ok(ListenSettings {
        binds,
        explicit_bind_count,
        listen_port,
        local_addresses,
        onion,
    })
}

/// A switch of value `0` or `1`, if given.
fn switch(option: ListenOption, text: Option<&str>) -> Result<Option<bool>, ListenOptionError> {
    match text {
        None => Ok(None),
        Some("0") => Ok(Some(false)),
        Some("1") => Ok(Some(true)),
        Some(other) => Err(refused(option, other, &"is 0 or 1")),
    }
}

/// The addresses of `-bind`, in their order: one given without a port listens at `default_port`,
/// `-port` or the chain's, and one kept for Tor at the port after it.
fn explicit_binds(texts: &[&str], default_port: u16) -> Result<ExplicitBinds, ListenOptionError> {
    let mut binds = ExplicitBinds::default();
    for text in texts {
        if let Some(onion_text) = text.strip_suffix(ONION_BIND_SUFFIX) {
            let onion_port = default_port.saturating_add(1);
            binds
                .onion
                .push(bind_address(text, onion_text, onion_port)?);
        } else {
            binds.plain.push(bind_address(text, text, default_port)?);
        }
    }
    Ok(binds)
}

/// The address `address_text` names, of the `-bind` whose whole value is `text`.
fn bind_address(
    text: &str,
    address_text: &str,
    default_port: u16,
) -> Result<SocketAddr, ListenOptionError> {
    match (
        address_text.parse::<SocketAddr>(),
        bare_address(address_text),
    ) {
        (Ok(address), _) => Ok(address),
        (Err(_), Some(host)) => Ok(SocketAddr::new(host, default_port)),
        (Err(parse_error), None) => Err(refused(ListenOption::Bind, text, &parse_error)),
    }
}

/// The addresses to listen on for the peers that come through Tor: those of `-bind`, or, when the
/// node listens on every interface, one of this machine alone, at the port after `bind_port`.
fn onion_listen_addresses(
    explicit_binds: &ExplicitBinds,
    is_listening: bool,
    bind_port: u16,
) -> Vec<SocketAddr> {
    if !is_listening || !explicit_binds.is_empty() {
        return explicit_binds.onion.clone();
    }
    // No port follows the last one: the node then has no address of the kind.
    let onion_port = bind_port.checked_add(1);
    let address = onion_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    address.into_iter().collect()
}

/// An address without a port, an IPv6 one in brackets or not.
fn bare_address(text: &str) -> Option<IpAddr> {
    let unbracketed = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text);
    unbracketed.parse().ok()
}

/// The port of `-port`, when given.
fn named_port(port_text: Option<&str>) -> Result<Option<u16>, ListenOptionError> {
    let Some(port_text) = port_text else {
        return Ok(None);
    };
    // The system would choose the port 0, and nobody would know where to find the node.
    match port_text.parse::<u16>() {
        Ok(port) if port != 0 => Ok(Some(port)),
        Err(error) if *error.kind() != IntErrorKind::PosOverflow => {
            Err(refused(ListenOption::Port, port_text, &error))
        }
        Ok(_) | Err(_) => Err(refused(ListenOption::Port, port_text, &PORT_OUT_OF_RANGE)),
    }
}

/// The port of the first `-bind` that names one, else `-port`, else the chain's.
fn listen_port(
    port_text: Option<&str>,
    explicit_binds: &[SocketAddr],
    chain_port: u16,
) -> Result<u16, ListenOptionError> {
    if let Some(bound) = explicit_binds.iter().find(|bind| bind.port() != 0) {
        return Ok(bound.port());
    }
    Ok(named_port(port_text)?.unwrap_or(chain_port))
}

/// `-listen` after its parameter interactions.
fn is_listening(
    texts: &ListenOptionTexts<'_>,
    explicit_binds: &ExplicitBinds,
) -> Result<bool, ListenOptionError> {
    let default = listen_default(texts, explicit_binds);
    let is_listening = switch(ListenOption::Listen, texts.listen)?.unwrap_or(default);
    if !is_listening && !explicit_binds.is_empty() {
        let given = texts.listen.unwrap_or_default();
        let reason = "cannot be set to 0 together with -bind";
        return Err(refused(ListenOption::Listen, given, &reason));
    }
    Ok(is_listening)
}

/// The soft settings of `-listen`: on with `-bind`, else off with `-connect`,
/// `-maxconnections=0` or `-proxy`, else `DEFAULT_LISTEN`.
fn listen_default(texts: &ListenOptionTexts<'_>, explicit_binds: &ExplicitBinds) -> bool {
    if !explicit_binds.is_empty() {
        return true;
    }
    if texts.operator_peer_count > 0 || texts.max_connections == 0 || texts.is_behind_a_proxy {
        return false;
    }
    DEFAULT_LISTEN
}

/// The addresses to listen on: those of `-bind`; listening without them, every interface on the
/// listening port.
fn listen_addresses(
    explicit_binds: ExplicitBinds,
    is_listening: bool,
    listen_port: u16,
) -> Vec<SocketAddr> {
    if !is_listening {
        return Vec::new();
    }
    if !explicit_binds.is_empty() {
        return explicit_binds.plain;
    }
    vec![
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, listen_port)),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, listen_port)),
    ]
}

/// `-externalip` addresses, the listening port when none is named; and the onion services among
/// them, at the chain's port, where Tor's own configuration puts them.
fn external_addresses(
    texts: &[&str],
    listen_port: u16,
    chain_port: u16,
) -> Result<(Vec<SocketAddr>, Vec<OnionEndpoint>), ListenOptionError> {
    let mut addresses = Vec::with_capacity(texts.len());
    let mut onions = Vec::new();
    for text in texts {
        let endpoint = PeerEndpoint::parse_with_default_port(text, chain_port);
        if let Ok(PeerEndpoint::Onion(onion)) = endpoint {
            onions.push(onion);
            continue;
        }
        if let Ok(address) = text.parse::<SocketAddr>() {
            addresses.push(address);
            continue;
        }
        let host = text
            .parse::<IpAddr>()
            .map_err(|parse_error| refused(ListenOption::ExternalIp, text, &parse_error))?;
        addresses.push(SocketAddr::new(host, listen_port));
    }
    Ok((addresses, onions))
}

/// `-discover`: on by default when listening without `-externalip` nor `-proxy`.
fn discovery(
    texts: &ListenOptionTexts<'_>,
    is_listening: bool,
    has_external: bool,
) -> Result<LocalDiscovery, ListenOptionError> {
    let default = is_listening && !has_external && !texts.is_behind_a_proxy;
    let is_enabled = switch(ListenOption::Discover, texts.discover)?.unwrap_or(default);
    if is_enabled {
        return Ok(LocalDiscovery::Enabled);
    }
    Ok(LocalDiscovery::Disabled)
}

/// `-natpmp`: on by default when a peer outside would reach the node through the router, so not when it listens to nobody or to
/// this machine alone; nor with `-proxy`, which hides where the node is.
fn port_mapping(
    texts: &ListenOptionTexts<'_>,
    binds: &[SocketAddr],
) -> Result<PortMapping, ListenOptionError> {
    let is_open_to_others = binds.iter().any(|bind| !bind.ip().is_loopback());
    let default = DEFAULT_PORT_MAPPING && is_open_to_others && !texts.is_behind_a_proxy;
    let is_asked = switch(ListenOption::PortMapping, texts.port_mapping)?.unwrap_or(default);
    if is_asked {
        return Ok(PortMapping::AskedOf(Routers::OfThisMachine));
    }
    Ok(PortMapping::Off)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{
        ListenOption, ListenOptionTexts, ListenSettings, OnionListening, PORT_OUT_OF_RANGE,
        read_listen_options,
    };
    use crate::local_address::{AddressAdvertisement, LocalDiscovery, PortMapping};
    use crate::port_mapping::Routers;

    const ASKED: PortMapping = PortMapping::AskedOf(Routers::OfThisMachine);

    /// Mainnet's port.
    const MAINNET_PORT: u16 = 8_333;

    fn address(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn texts() -> ListenOptionTexts<'static> {
        ListenOptionTexts {
            max_connections: 200,
            ..ListenOptionTexts::default()
        }
    }

    fn read(texts: &ListenOptionTexts<'_>) -> ListenSettings {
        read_listen_options(texts, MAINNET_PORT).unwrap()
    }

    /// Nothing said: the node listens on every interface at the chain's port, and tells its peers the address that it finds.
    #[test]
    fn passing_by_default_the_node_listens_everywhere_at_the_chains_port() {
        let settings = read(&texts());

        assert_eq!(
            settings.binds,
            vec![address("0.0.0.0:8333"), address("[::]:8333")]
        );
        assert_eq!(settings.listen_port, MAINNET_PORT);
        assert_eq!(settings.explicit_bind_count, 0);
        assert_eq!(settings.local_addresses.discovery, LocalDiscovery::Enabled);
        assert_eq!(
            settings.local_addresses.advertisement,
            AddressAdvertisement::Ordinary
        );
    }

    /// `-bind=<addr>` without a port listens at `-port`, or the chain's port; an IPv6 address may
    /// stand in brackets or not.
    #[test]
    fn passing_a_bind_without_a_port_takes_the_ports_own() {
        let binds = ["127.0.0.1", "[::1]", "127.0.0.1:9000"];
        let without_port = ListenOptionTexts {
            binds: &binds,
            ..texts()
        };
        let with_port = ListenOptionTexts {
            port: Some("7000"),
            ..without_port
        };

        let chain_port = address(&format!("127.0.0.1:{MAINNET_PORT}"));
        assert_eq!(read(&without_port).binds.first(), Some(&chain_port));
        let named = read(&with_port).binds;
        assert_eq!(
            named,
            [
                address("127.0.0.1:7000"),
                address("[::1]:7000"),
                address("127.0.0.1:9000")
            ]
        );
    }

    #[test]
    fn breaking_an_address_given_twice_is_found_whoever_it_is_for() {
        const HERE: &str = "127.0.0.1:11012";
        const HERE_FOR_TOR: &str = "127.0.0.1:11012=onion";
        for binds in [
            [HERE, HERE],
            [HERE, HERE_FOR_TOR],
            [HERE_FOR_TOR, HERE_FOR_TOR],
        ] {
            let settings = read(&ListenOptionTexts {
                binds: &binds,
                ..texts()
            });
            assert_eq!(settings.address_bound_twice(), Some(address(HERE)));
        }
    }

    #[test]
    fn neutral_two_ports_of_one_address_are_two_addresses() {
        for binds in [
            ["127.0.0.1:11012", "127.0.0.1:11013=onion"],
            ["127.0.0.1:0", "127.0.0.1:0=onion"],
        ] {
            let settings = read(&ListenOptionTexts {
                binds: &binds,
                ..texts()
            });
            assert_eq!(settings.address_bound_twice(), None);
        }
    }

    #[test]
    fn breaking_listen_0_with_a_bind_and_bad_values_are_refused_with_the_option() {
        let binds = ["127.0.0.1:18444"];
        let with_bind = ListenOptionTexts {
            listen: Some("0"),
            binds: &binds,
            ..texts()
        };
        let bad_port = ListenOptionTexts {
            port: Some("70000"),
            ..texts()
        };
        let bad_external = ["not-an-address"];
        let bad_externalip = ListenOptionTexts {
            external_ips: &bad_external,
            ..texts()
        };

        let refusal = read_listen_options(&with_bind, MAINNET_PORT).unwrap_err();
        assert_eq!(refusal.option, ListenOption::Listen);
        assert_eq!(refusal.reason, "cannot be set to 0 together with -bind");
        let port_refusal = read_listen_options(&bad_port, MAINNET_PORT).unwrap_err();
        assert_eq!(port_refusal.option, ListenOption::Port);
        let no_port = ListenOptionTexts {
            port: Some("0"),
            ..texts()
        };
        let no_port_refusal = read_listen_options(&no_port, MAINNET_PORT).unwrap_err();
        assert_eq!(no_port_refusal.reason, PORT_OUT_OF_RANGE);
        let external_refusal = read_listen_options(&bad_externalip, MAINNET_PORT).unwrap_err();
        assert_eq!(external_refusal.option, ListenOption::ExternalIp);
    }

    /// `-connect` or `-maxconnections=0` turn listening and discovery off unless asked; a `-bind`
    /// turns it back on.
    #[test]
    fn neutral_operator_peers_or_no_connections_turn_listening_off_unless_asked() {
        let with_peers = ListenOptionTexts {
            operator_peer_count: 1,
            ..texts()
        };
        let without_connections = ListenOptionTexts {
            max_connections: 0,
            ..texts()
        };
        let binds = ["127.0.0.1:18444"];
        let peers_and_bind = ListenOptionTexts {
            binds: &binds,
            ..with_peers
        };

        for quiet in [read(&with_peers), read(&without_connections)] {
            assert_eq!(quiet.binds, Vec::<SocketAddr>::new());
            assert_eq!(quiet.local_addresses.discovery, LocalDiscovery::Disabled);
        }
        let bound = read(&peers_and_bind);
        assert_eq!(bound.binds, vec![address("127.0.0.1:18444")]);
        assert_eq!(bound.listen_port, 18_444);
        assert_eq!(bound.explicit_bind_count, 1);
    }

    /// Behind a proxy, the node neither listens nor learns its own addresses, unless asked to.
    #[test]
    fn passing_behind_a_proxy_the_node_neither_listens_nor_learns_its_addresses() {
        let behind_a_proxy = ListenOptionTexts {
            is_behind_a_proxy: true,
            ..texts()
        };
        let binds = ["127.0.0.1:18444"];
        let bound = ListenOptionTexts {
            binds: &binds,
            ..behind_a_proxy
        };
        let asked = ListenOptionTexts {
            listen: Some("1"),
            discover: Some("1"),
            ..behind_a_proxy
        };

        let by_default = read(&behind_a_proxy);
        assert_eq!(by_default.binds, Vec::<SocketAddr>::new());
        assert_eq!(
            by_default.local_addresses.discovery,
            LocalDiscovery::Disabled
        );
        let bound = read(&bound);
        assert_eq!(bound.binds, vec![address("127.0.0.1:18444")]);
        assert_eq!(bound.local_addresses.discovery, LocalDiscovery::Disabled);
        let asked = read(&asked);
        assert_eq!(asked.binds.len(), 2);
        assert_eq!(asked.local_addresses.discovery, LocalDiscovery::Enabled);
    }

    /// Listening, the node keeps an address of this machine for Tor, at the port after its own.
    #[test]
    fn passing_an_address_is_kept_for_the_peers_of_tor() {
        let by_default = read(&texts()).onion;
        let elsewhere = read(&ListenOptionTexts {
            port: Some("18555"),
            ..texts()
        });

        assert_eq!(by_default.binds, vec![address("127.0.0.1:8334")]);
        assert_eq!(by_default.target, Some(address("127.0.0.1:8334")));
        assert_eq!(elsewhere.onion.binds, vec![address("127.0.0.1:18556")]);
    }

    /// `-bind=…=onion` names it, and `-bind` alone leaves none: the service then leads to the first
    /// address listened on.
    #[test]
    fn inverse_the_operator_binds_the_address_of_tor_or_none() {
        let named = ["127.0.0.1:18444", "127.0.0.1=onion", "[::1]:7=onion"];
        let with_named = read(&ListenOptionTexts {
            binds: &named,
            ..texts()
        });
        let plain = ["127.0.0.1:18444"];
        let without = read(&ListenOptionTexts {
            binds: &plain,
            ..texts()
        });

        assert_eq!(with_named.binds, vec![address("127.0.0.1:18444")]);
        let expected = vec![address("127.0.0.1:8334"), address("[::1]:7")];
        assert_eq!(with_named.onion.binds, expected);
        assert_eq!(with_named.onion.target, Some(address("127.0.0.1:8334")));
        assert_eq!(with_named.explicit_bind_count, 3);
        assert_eq!(without.onion.binds, Vec::<SocketAddr>::new());
        assert_eq!(without.onion.target, Some(address("127.0.0.1:18444")));
    }

    /// Not listening, the node keeps no address for Tor either; past the last port, there is none.
    #[test]
    fn neutral_without_listening_nothing_is_kept_for_tor() {
        let quiet = read(&ListenOptionTexts {
            listen: Some("0"),
            ..texts()
        });
        let last_port = read(&ListenOptionTexts {
            port: Some("65535"),
            ..texts()
        });

        assert_eq!(quiet.onion, OnionListening::default());
        assert_eq!(last_port.onion.binds, Vec::<SocketAddr>::new());
        let refused = read_listen_options(
            &ListenOptionTexts {
                binds: &["127.0.0.1:1=moon"],
                ..texts()
            },
            MAINNET_PORT,
        );
        assert_eq!(refused.unwrap_err().option, ListenOption::Bind);
    }

    /// An onion service the operator made is his address for Tor, never one of the Internet, and
    /// turns discovery off as any other.
    #[test]
    fn derived_an_onion_service_named_is_told_apart_from_the_addresses() {
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let externals = [onion, "203.0.114.7"];
        let settings = read(&ListenOptionTexts {
            external_ips: &externals,
            port: Some("18555"),
            ..texts()
        });

        assert_eq!(
            settings.local_addresses.external,
            vec![address("203.0.114.7:18555")]
        );
        assert_eq!(settings.onion.external.len(), 1);
        assert_eq!(settings.onion.external[0].address.to_string(), onion);
        assert_eq!(settings.onion.external[0].port, MAINNET_PORT);
        assert_eq!(settings.local_addresses.discovery, LocalDiscovery::Disabled);
    }

    /// `--advertise-address 1` turns the advertisement on, `-externalip` turns discovery off, an
    /// `-externalip` without a port takes the listening port, `-port` moves it.
    #[test]
    fn inverse_advertisement_on_and_discovery_off_follow_their_options() {
        let externals = ["203.0.114.7", "[2a01:4f8::1]:18333"];
        let settings = read(&ListenOptionTexts {
            advertise_address: Some("1"),
            external_ips: &externals,
            port: Some("18555"),
            ..texts()
        });

        assert_eq!(
            settings.local_addresses.advertisement,
            AddressAdvertisement::Ordinary
        );
        assert_eq!(settings.local_addresses.discovery, LocalDiscovery::Disabled);
        assert_eq!(
            settings.local_addresses.external,
            vec![address("203.0.114.7:18555"), address("[2a01:4f8::1]:18333")]
        );
        assert_eq!(
            settings.binds,
            vec![address("0.0.0.0:18555"), address("[::]:18555")]
        );
    }

    /// The address that the operator gives is told as the one that the node finds, unless they refuse it.
    #[test]
    fn passing_an_external_address_is_advertised_unless_it_is_refused() {
        let externals = ["203.0.114.7"];
        let advertisement_when = |advertise_address| {
            let settings = read(&ListenOptionTexts {
                advertise_address,
                external_ips: &externals,
                ..texts()
            });
            settings.local_addresses.advertisement
        };

        assert_eq!(advertisement_when(None), AddressAdvertisement::Ordinary);
        assert_eq!(
            advertisement_when(Some("1")),
            AddressAdvertisement::Ordinary
        );
        assert_eq!(advertisement_when(Some("0")), AddressAdvertisement::Off);
    }

    /// The listening port is the first `-bind` naming one, before `-port`; `-discover 1` wins over
    /// the `-externalip` default.
    #[test]
    fn derived_the_listening_port_and_discovery_follow_the_order() {
        let binds = ["127.0.0.1:0", "127.0.0.1:18444"];
        let externals = ["203.0.114.7"];
        let settings = read(&ListenOptionTexts {
            binds: &binds,
            port: Some("18555"),
            external_ips: &externals,
            discover: Some("1"),
            ..texts()
        });

        assert_eq!(settings.listen_port, 18_444);
        assert_eq!(settings.local_addresses.discovery, LocalDiscovery::Enabled);
        assert_eq!(
            settings.local_addresses.external,
            vec![address("203.0.114.7:18444")]
        );
    }

    fn port_mapping_of(texts: &ListenOptionTexts<'_>) -> PortMapping {
        read(texts).local_addresses.port_mapping
    }

    /// Nothing said: the port the node listens on is asked of the router, whatever says the address is advertised or not.
    #[test]
    fn passing_by_default_the_router_is_asked_for_the_port() {
        assert_eq!(port_mapping_of(&texts()), ASKED);
        let bound_here = ListenOptionTexts {
            binds: &["127.0.0.1", "192.168.1.2"],
            ..texts()
        };
        assert_eq!(port_mapping_of(&bound_here), ASKED);
    }

    /// A port that would lead to nobody, or tell where a node behind a proxy is, is not asked for.
    #[test]
    fn inverse_a_node_that_no_peer_outside_reaches_asks_for_no_port() {
        let quiet = [
            ListenOptionTexts {
                listen: Some("0"),
                ..texts()
            },
            ListenOptionTexts {
                operator_peer_count: 1,
                ..texts()
            },
            ListenOptionTexts {
                is_behind_a_proxy: true,
                listen: Some("1"),
                ..texts()
            },
            ListenOptionTexts {
                binds: &["127.0.0.1", "[::1]:9000"],
                ..texts()
            },
            ListenOptionTexts {
                binds: &["192.168.1.2:9000=onion"],
                ..texts()
            },
        ];
        for texts in &quiet {
            assert_eq!(port_mapping_of(texts), PortMapping::Off, "{texts:?}");
            // What the operator asks for is done, even so.
            let asked = ListenOptionTexts {
                port_mapping: Some("1"),
                ..*texts
            };
            assert_eq!(port_mapping_of(&asked), ASKED, "{texts:?}");
        }
        let refused = ListenOptionTexts {
            port_mapping: Some("0"),
            ..texts()
        };
        assert_eq!(port_mapping_of(&refused), PortMapping::Off);
    }
}
