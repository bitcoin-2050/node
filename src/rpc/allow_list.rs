//! The addresses the RPC server listens on, and those it answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::peer_endpoint::{CjdnsAddress, PeerNetwork, ReachableNetworks};
use crate::tools::args::numbers::to_integral;

/// Between a network and its mask.
const MASK_SEPARATOR: char = '/';
/// Bits of an IPv4 address.
const IPV4_BITS: u8 = 32;
/// Bits of an IPv6 address.
const IPV6_BITS: u8 = 128;
/// The loopback network the node always lets in: 127.0.0.0/8.
const LOOPBACK_V4_PREFIX_BITS: u8 = 8;

/// A network: an address and the length of its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subnet {
    network: IpAddr,
    prefix_bits: u8,
}

/// Why an `-rpcallowip` value is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSubnet {
    /// The value given.
    pub value: String,
}

impl std::fmt::Display for InvalidSubnet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Invalid -rpcallowip subnet specification: {}. Valid values are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0), a network/CIDR (e.g. 1.2.3.4/24), all ipv4 (0.0.0.0/0), or all ipv6 (::/0). RFC4193 is allowed only if -cjdnsreachable=0.",
            self.value
        )
    }
}

impl std::error::Error for InvalidSubnet {}

impl std::fmt::Display for Subnet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix_bits)
    }
}

impl Subnet {
    /// The same network under its first address, whatever address of it was given: two ways to write it
    /// are then one.
    #[must_use]
    pub fn without_host_bits(self) -> Subnet {
        let network = match self.network {
            IpAddr::V4(address) => {
                let host_bits = u32::from(IPV4_BITS.saturating_sub(self.prefix_bits));
                let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
                IpAddr::V4(Ipv4Addr::from_bits(address.to_bits() & mask))
            }
            IpAddr::V6(address) => {
                let host_bits = u32::from(IPV6_BITS.saturating_sub(self.prefix_bits));
                let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
                IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() & mask))
            }
        };
        Subnet { network, ..self }
    }

    /// One address alone.
    #[must_use]
    pub fn single(address: IpAddr) -> Subnet {
        let prefix_bits = match address {
            IpAddr::V4(_) => IPV4_BITS,
            IpAddr::V6(_) => IPV6_BITS,
        };
        Subnet {
            network: address,
            prefix_bits,
        }
    }

    /// Its only address, `None` when it holds several.
    #[must_use]
    pub fn single_address(&self) -> Option<IpAddr> {
        (Subnet::single(self.network).prefix_bits == self.prefix_bits).then_some(self.network)
    }

    /// An address, `address/bits`, or `address/netmask`.
    ///
    /// # Errors
    ///
    /// [`InvalidSubnet`], with the text.
    pub fn parse(text: &str) -> Result<Subnet, InvalidSubnet> {
        let invalid = || InvalidSubnet {
            value: text.to_owned(),
        };
        let (address_text, mask_text) = match text.split_once(MASK_SEPARATOR) {
            Some((address, mask)) => (address, Some(mask)),
            None => (text, None),
        };
        let address = without_brackets(address_text);
        let address: IpAddr = address.parse().map_err(|_unreadable| invalid())?;
        let address = canonical(address);
        let Some(mask_text) = mask_text else {
            return Ok(Subnet::single(address));
        };
        let prefix_bits = prefix_bits_of(address, mask_text).ok_or_else(invalid)?;
        Ok(Subnet {
            network: address,
            prefix_bits,
        })
    }

    fn is_of_cjdns(&self) -> bool {
        match self.network {
            IpAddr::V4(_) => false,
            IpAddr::V6(network) => CjdnsAddress::of_ipv6(network).is_some(),
        }
    }

    /// Whether `address` lies in the network. The address `0.0.0.0` or `::`, which is nobody's, lies in none.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        if address.is_unspecified() {
            return false;
        }
        match (self.network, canonical(address)) {
            (IpAddr::V4(network), IpAddr::V4(client)) => {
                shares_prefix(&network.octets(), &client.octets(), self.prefix_bits)
            }
            (IpAddr::V6(network), IpAddr::V6(client)) => {
                shares_prefix(&network.octets(), &client.octets(), self.prefix_bits)
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }
}

/// An IPv6 address as it is written beside a port, `[::1]`, without what sets it apart.
fn without_brackets(text: &str) -> &str {
    let inside = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    inside.unwrap_or(text)
}

/// An IPv4 address mapped into IPv6 compared as IPv4.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(version_six) => version_six.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// The prefix length of `/bits` or `/netmask`; a netmask must be ones then zeros.
fn prefix_bits_of(address: IpAddr, mask_text: &str) -> Option<u8> {
    let address_bits = match address {
        IpAddr::V4(_) => IPV4_BITS,
        IpAddr::V6(_) => IPV6_BITS,
    };
    if let Some(bits) = to_integral::<u8>(mask_text.as_bytes()) {
        return (bits <= address_bits).then_some(bits);
    }
    let mask: IpAddr = mask_text.parse().ok()?;
    let mask_octets = match (address, mask) {
        (IpAddr::V4(_), IpAddr::V4(mask)) => mask.octets().to_vec(),
        (IpAddr::V6(_), IpAddr::V6(mask)) => mask.octets().to_vec(),
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => return None,
    };
    contiguous_prefix_bits(&mask_octets)
}

/// The number of leading ones of a netmask whose ones are all leading.
fn contiguous_prefix_bits(mask_octets: &[u8]) -> Option<u8> {
    let mut ones: u32 = 0;
    let mut has_seen_zero = false;
    for octet in mask_octets {
        for shift in (0..8).rev() {
            let is_one = (octet >> shift) & 1 == 1;
            if is_one && has_seen_zero {
                return None;
            }
            if is_one {
                ones += 1;
            } else {
                has_seen_zero = true;
            }
        }
    }
    u8::try_from(ones).ok()
}

/// Whether two addresses share their first `prefix_bits` bits.
fn shares_prefix(network: &[u8], client: &[u8], prefix_bits: u8) -> bool {
    let mut bits_left = u32::from(prefix_bits);
    for (network_octet, client_octet) in network.iter().zip(client) {
        if bits_left == 0 {
            return true;
        }
        let compared_bits = bits_left.min(8);
        let mask = u8::MAX << (8 - compared_bits);
        if network_octet & mask != client_octet & mask {
            return false;
        }
        bits_left -= compared_bits;
    }
    true
}

/// Whom the server lets in: the loopback networks, then each `-rpcallowip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowList {
    subnets: Vec<Subnet>,
}

impl AllowList {
    /// The list for the `-rpcallowip` values given.
    ///
    /// # Errors
    ///
    /// [`InvalidSubnet`] for the first value that does not read. On a node that has CJDNS, an address there is made from a key: a range of them is no
    /// network of anybody.
    pub fn with_allowed(
        allowed: &[String],
        reachable: ReachableNetworks,
    ) -> Result<AllowList, InvalidSubnet> {
        let mut subnets = vec![
            Subnet {
                network: IpAddr::V4(Ipv4Addr::LOCALHOST),
                prefix_bits: LOOPBACK_V4_PREFIX_BITS,
            },
            Subnet::single(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ];
        for value in allowed {
            let subnet = Subnet::parse(value)?;
            let is_a_range = value.contains(MASK_SEPARATOR);
            if is_a_range && reachable.contains(PeerNetwork::Cjdns) && subnet.is_of_cjdns() {
                return Err(InvalidSubnet {
                    value: value.clone(),
                });
            }
            subnets.push(subnet);
        }
        Ok(AllowList { subnets })
    }

    /// The loopback networks only: the list without `-rpcallowip`.
    #[must_use]
    pub fn loopback_only() -> AllowList {
        AllowList {
            subnets: vec![
                Subnet {
                    network: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    prefix_bits: LOOPBACK_V4_PREFIX_BITS,
                },
                Subnet::single(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
        }
    }

    #[must_use]
    pub fn allows(&self, client: IpAddr) -> bool {
        self.subnets.iter().any(|subnet| subnet.contains(client))
    }
}

/// Why an `-rpcbind` value is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBind {
    /// The value given.
    pub value: String,
}

impl std::fmt::Display for InvalidBind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Invalid port specified in -rpcbind: '{}'",
            self.value
        )
    }
}

impl std::error::Error for InvalidBind {}

/// Whether the operator names the addresses that the server listens on: `-rpcbind` counts with `-rpcallowip` alone.
#[must_use]
pub fn names_its_addresses(binds: &[String], allowed: &[String]) -> bool {
    !binds.is_empty() && !allowed.is_empty()
}

/// The addresses the server listens on: the loopback pair unless both `-rpcallowip` and `-rpcbind`
/// are given, then each `-rpcbind` address.
///
/// # Errors
///
/// [`InvalidBind`] for an address or port that does not read.
pub fn bind_addresses(
    port: u16,
    binds: &[String],
    allowed: &[String],
) -> Result<Vec<SocketAddr>, InvalidBind> {
    if !names_its_addresses(binds, allowed) {
        // The pair, IPv4 first here so that the address the node reports (the first bound) stays
        // 127.0.0.1 as before.
        return Ok(vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ]);
    }
    let mut addresses = Vec::with_capacity(binds.len());
    for value in binds {
        addresses.push(bind_address_of(value, port)?);
    }
    Ok(addresses)
}

/// What the log says of an address that other computers call: nothing encrypts the calls, and whoever is on the network in between reads the password in them,
/// then commands the node and its wallets.
pub(crate) fn warning_about(address: SocketAddr) -> Option<String> {
    let is_open_to_a_network = !address.ip().to_canonical().is_loopback();
    is_open_to_a_network.then(|| {
        format!(
            "Whoever is on the way to {address} reads the passwords of the RPC, which come in the clear. A tunnel hides them, and needs no -rpcbind"
        )
    })
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`.
fn bind_address_of(value: &str, default_port: u16) -> Result<SocketAddr, InvalidBind> {
    let invalid = || InvalidBind {
        value: value.to_owned(),
    };
    if let Ok(address) = value.parse::<SocketAddr>() {
        if address.port() == 0 {
            return Err(invalid());
        }
        return Ok(address);
    }
    let host = value.trim_start_matches('[').trim_end_matches(']');
    let address: IpAddr = host.parse().map_err(|_unreadable| invalid())?;
    Ok(SocketAddr::new(address, default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private network carries the passwords in the clear too.
    #[test]
    fn breaking_an_address_open_to_a_network_has_its_warning() {
        for address in [
            "0.0.0.0:8332",
            "192.168.1.5:8332",
            "[::]:8332",
            "[2001:db8::7]:8332",
        ] {
            let warning = warning_about(address.parse().unwrap()).unwrap();
            assert!(warning.contains(&format!("on the way to {address} reads the passwords")));
        }
    }

    #[test]
    fn neutral_an_address_of_this_computer_has_no_warning() {
        for address in [
            "127.0.0.1:8332",
            "127.0.0.2:8332",
            "[::1]:8332",
            "[::ffff:127.0.0.1]:8332",
        ] {
            assert_eq!(warning_about(address.parse().unwrap()), None, "{address}");
        }
    }

    fn allowed(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// A client inside an `-rpcallowip` network is let in.
    #[test]
    fn passing_a_client_inside_an_allowed_network_is_let_in() {
        let list =
            AllowList::with_allowed(&allowed(&["192.168.1.0/24"]), ReachableNetworks::default())
                .unwrap();

        assert!(list.allows("192.168.1.42".parse().unwrap()));
    }

    #[test]
    fn inverse_an_address_in_brackets_is_the_address() {
        let list = AllowList::with_allowed(
            &allowed(&["[fd00::1]", "[fd01::]/16"]),
            ReachableNetworks::default(),
        )
        .unwrap();

        assert!(list.allows("fd00::1".parse().unwrap()));
        assert!(list.allows("fd01:2::3".parse().unwrap()));
        assert!(!list.allows("fd00::2".parse().unwrap()));
        let unclosed = "[fd00::1".to_owned();
        assert_eq!(
            AllowList::with_allowed(
                std::slice::from_ref(&unclosed),
                ReachableNetworks::default()
            ),
            Err(InvalidSubnet { value: unclosed })
        );
    }

    /// A value that is not a network is refused with the value, never ignored.
    #[test]
    fn breaking_an_unreadable_network_is_refused_with_its_value() {
        let refused =
            AllowList::with_allowed(&allowed(&["not-a-network"]), ReachableNetworks::default());

        assert_eq!(
            refused,
            Err(InvalidSubnet {
                value: "not-a-network".to_owned()
            })
        );
    }

    /// The addresses of CJDNS start as those of a network of one's own may: a range of them is refused where the node has CJDNS, and there alone. Those that
    /// start with `fd` are never of CJDNS.
    #[test]
    fn breaking_a_range_of_cjdns_is_refused_on_a_node_that_has_it() {
        let with_cjdns = ReachableNetworks::default().with(PeerNetwork::Cjdns);
        let range = "fc00:db8:c0:ff:ee::/80";

        let refused = AllowList::with_allowed(&allowed(&[range]), with_cjdns);

        let value = range.to_owned();
        assert_eq!(refused, Err(InvalidSubnet { value }));
        for (text, reachable) in [
            (range, ReachableNetworks::default()),
            ("fd00:db8:c0:ff:ee::/80", with_cjdns),
            ("fc00:db8::1", with_cjdns),
        ] {
            let list = AllowList::with_allowed(&allowed(&[text]), reachable);
            assert!(list.is_ok(), "{text}");
        }
    }

    /// Without `-rpcallowip`, only the loopback clients come in, and `-rpcbind` alone is ignored:
    /// the server stays on the loopback pair.
    #[test]
    fn neutral_without_rpcallowip_only_the_loopback_is_listened_on_and_let_in() {
        let list = AllowList::with_allowed(&[], ReachableNetworks::default()).unwrap();
        let addresses = bind_addresses(8332, &allowed(&["0.0.0.0"]), &[]).unwrap();

        assert!(list.allows(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!list.allows("10.0.0.1".parse().unwrap()));
        assert_eq!(
            addresses,
            vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8332),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8332),
            ]
        );
        assert_eq!(list, AllowList::loopback_only());
    }

    /// The other side: a client outside every allowed network is kept out.
    #[test]
    fn inverse_a_client_outside_the_allowed_networks_is_kept_out() {
        let list =
            AllowList::with_allowed(&allowed(&["192.168.1.0/24"]), ReachableNetworks::default())
                .unwrap();

        assert!(!list.allows("192.168.2.1".parse().unwrap()));
    }

    /// With both options, each `-rpcbind` is listened on, a port given kept, the `-rpcport` taken
    /// otherwise.
    #[test]
    fn derived_with_both_options_each_rpcbind_is_listened_on() {
        let addresses = bind_addresses(
            8332,
            &allowed(&["10.0.0.5", "10.0.0.6:18000"]),
            &allowed(&["10.0.0.0/8"]),
        )
        .unwrap();

        assert_eq!(
            addresses,
            vec![
                "10.0.0.5:8332".parse::<SocketAddr>().unwrap(),
                "10.0.0.6:18000".parse::<SocketAddr>().unwrap(),
            ]
        );
    }
}
