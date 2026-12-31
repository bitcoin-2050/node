//! The groups of the network, for outbound diversity: whoever holds one address of a group is taken to hold them all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bitcoin2050_primitives::Hash256;

use super::is_routable;
use crate::as_map::NetworkNumber;

/// The first two groups of sixteen bits of the addresses that one provider lends to anybody who asks: each of its clients holds a
/// /48, so that its /32 is no single holder.
const PREFIX_LENT_TO_ANYBODY: [u16; 2] = [0x2001, 0x0470];
/// The bits of the fifth byte of such an address that are not of its /36.
const BITS_BELOW_36: u8 = 0x0f;

/// The group an address belongs to for outbound diversity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetGroup {
    /// The addresses that nobody reaches from the Internet, together.
    Unroutable,
    /// An IPv4 /16.
    Ipv4([u8; 2]),
    /// An IPv6 /32.
    Ipv6([u8; 4]),
    /// An IPv6 /36 of a provider whose /32 is shared by strangers; the last four bits are ones.
    SharedIpv6([u8; 5]),
    /// The onion services whose keys start with the same four bits.
    Onion(u8),
    /// The addresses of I2P whose first four bits are the same.
    I2p(u8),
    /// The addresses of CJDNS whose first bits drawn are the same four.
    Cjdns(u8),
    /// A host known by its name alone, by the start of the name's hash.
    Name([u8; 4]),
    /// Every address that one network of the Internet announces, by its number, when the operator gave a map of them.
    Announced(NetworkNumber),
}

impl NetGroup {
    /// The group of the host `name`: a group to itself.
    #[must_use]
    pub fn of_name(name: &str) -> NetGroup {
        let hash = Hash256::double_sha256(name.as_bytes());
        let [first, second, third, fourth, ..] = *hash.as_bytes();
        NetGroup::Name([first, second, third, fourth])
    }

    /// The group as bytes, the first of which tells its kind: what the keyed hashes read.
    #[must_use]
    pub fn key_bytes(self) -> [u8; 6] {
        match self {
            NetGroup::Unroutable => [0; 6],
            NetGroup::Ipv4([first, second]) => [4, first, second, 0, 0, 0],
            NetGroup::Ipv6([first, second, third, fourth]) => [6, first, second, third, fourth, 0],
            NetGroup::SharedIpv6([first, second, third, fourth, fifth]) => {
                [7, first, second, third, fourth, fifth]
            }
            NetGroup::Onion(first_bits) => [3, first_bits, 0, 0, 0, 0],
            NetGroup::Cjdns(first_bits) => [5, first_bits, 0, 0, 0, 0],
            NetGroup::I2p(first_bits) => [6, first_bits, 0, 0, 0, 0],
            NetGroup::Name([first, second, third, fourth]) => [1, first, second, third, fourth, 0],
            NetGroup::Announced(network) => {
                let [first, second, third, fourth] = network.value().to_be_bytes();
                [8, first, second, third, fourth, 0]
            }
        }
    }
}

/// The group of `ip_address`. An IPv6 address that carries one of IPv4 is in the group of the latter: whoever holds the IPv4 address
/// has as many of the others as wanted.
#[must_use]
pub fn net_group_of(ip_address: IpAddr) -> NetGroup {
    let ip_address = ip_address.to_canonical();
    if !is_routable(ip_address) {
        return NetGroup::Unroutable;
    }
    let ipv6_address = match ip_address {
        IpAddr::V4(ipv4_address) => return group_of_ipv4(ipv4_address),
        IpAddr::V6(ipv6_address) => ipv6_address,
    };
    if let Some(ipv4_address) = carried_ipv4(ipv6_address) {
        return group_of_ipv4(ipv4_address);
    }
    let [first, second, third, fourth, fifth, ..] = ipv6_address.octets();
    if ipv6_address.segments().starts_with(&PREFIX_LENT_TO_ANYBODY) {
        return NetGroup::SharedIpv6([first, second, third, fourth, fifth | BITS_BELOW_36]);
    }
    NetGroup::Ipv6([first, second, third, fourth])
}

fn group_of_ipv4(ipv4_address: Ipv4Addr) -> NetGroup {
    let [first, second, ..] = ipv4_address.octets();
    NetGroup::Ipv4([first, second])
}

/// The IPv4 address that a gateway or a tunnel reaches under `ipv6_address`, if it carries one.
#[must_use]
pub fn carried_ipv4(ipv6_address: Ipv6Addr) -> Option<Ipv4Addr> {
    let last_32_bits = u32::try_from(ipv6_address.to_bits() & u128::from(u32::MAX)).ok()?;
    match ipv6_address.segments() {
        // RFC 6052, the well-known prefix, then RFC 6145, translated.
        [0x0064, 0xff9b, 0, 0, 0, 0, _, _] | [0, 0, 0, 0, 0xffff, 0, _, _] => {
            Some(Ipv4Addr::from_bits(last_32_bits))
        }
        // RFC 3964, 6to4: right after the prefix.
        [0x2002, high, low, ..] => {
            Some(Ipv4Addr::from_bits(u32::from(high) << 16 | u32::from(low)))
        }
        // RFC 4380, Teredo: at the end, its bits turned over.
        [0x2001, 0, ..] => Some(Ipv4Addr::from_bits(!last_32_bits)),
        _ => None,
    }
}
