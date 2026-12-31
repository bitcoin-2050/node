//! What Linux says of its network, in the files of `/proc/net`.

#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr};

use super::RouterV6;

/// The most that is read of a table: a machine that routes for others may have a million lines, and its way out is among the first.
#[cfg(target_os = "linux")]
const LONGEST_TABLE_BYTES: u64 = 1 << 20;
/// The flag of a route that goes through a router (`RTF_GATEWAY`).
const THROUGH_A_ROUTER: u32 = 0x0002;

#[cfg(target_os = "linux")]
pub(super) fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    let router_v4 = router_v4_of(&table("/proc/net/route"));
    let interfaces = table("/proc/net/if_inet6");
    let router_v6 = router_v6_of(&table("/proc/net/ipv6_route"), &interfaces);
    (router_v4, router_v6)
}

#[cfg(target_os = "linux")]
pub(super) fn own_addresses_v6() -> Vec<Ipv6Addr> {
    addresses_v6_of(&table("/proc/net/if_inet6"))
}

/// The table at `path`, empty when this system has none: it is then without that protocol.
#[cfg(target_os = "linux")]
fn table(path: &str) -> String {
    let read_table = || -> io::Result<String> {
        let mut text = String::new();
        let mut file = File::open(path)?.take(LONGEST_TABLE_BYTES);
        file.read_to_string(&mut text)?;
        Ok(text)
    };
    read_table().unwrap_or_default()
}

/// The router of the first route to everywhere of `routes`, the text of `/proc/net/route`.
fn router_v4_of(routes: &str) -> Option<Ipv4Addr> {
    routes.lines().find_map(router_of_line_v4)
}

fn router_of_line_v4(line: &str) -> Option<Ipv4Addr> {
    let mut fields = line.split_whitespace();
    let _interface = fields.next()?;
    let destination = hexadecimal(fields.next()?)?;
    let router = hexadecimal(fields.next()?)?;
    let flags = hexadecimal(fields.next()?)?;
    let (_references, _uses, _metric) = (fields.next()?, fields.next()?, fields.next()?);
    let mask = hexadecimal(fields.next()?)?;
    let is_to_everywhere = destination == 0 && mask == 0;
    let is_a_way_out = is_to_everywhere && flags & THROUGH_A_ROUTER != 0;
    // The number is written as this machine reads the four bytes, which are in the order of the network.
    is_a_way_out.then(|| Ipv4Addr::from(router.to_ne_bytes()))
}

/// The router of the first route to everywhere of `routes`, the text of `/proc/net/ipv6_route`, with the number that `interfaces`,
/// the text of `/proc/net/if_inet6`, gives its interface.
fn router_v6_of(routes: &str, interfaces: &str) -> Option<RouterV6> {
    let (address, name) = routes.lines().find_map(router_of_line_v6)?;
    let mut interfaces = interfaces.lines().filter_map(InterfaceAddress::of_line);
    let interface = interfaces.find(|interface| interface.name == name)?;
    Some(RouterV6 {
        address,
        interface: interface.number,
    })
}

fn router_of_line_v6(line: &str) -> Option<(Ipv6Addr, &str)> {
    let mut fields = line.split_whitespace();
    let destination = address_v6(fields.next()?)?;
    let prefix_length = hexadecimal(fields.next()?)?;
    let (_source, _source_length) = (fields.next()?, fields.next()?);
    let router = address_v6(fields.next()?)?;
    let (_metric, _references, _uses) = (fields.next()?, fields.next()?, fields.next()?);
    let flags = hexadecimal(fields.next()?)?;
    let interface = fields.next()?;
    let is_to_everywhere = destination.is_unspecified() && prefix_length == 0;
    (is_to_everywhere && flags & THROUGH_A_ROUTER != 0).then_some((router, interface))
}

/// Every address of `interfaces`, the text of `/proc/net/if_inet6`.
fn addresses_v6_of(interfaces: &str) -> Vec<Ipv6Addr> {
    let lines = interfaces.lines().filter_map(InterfaceAddress::of_line);
    lines.map(|interface| interface.address).collect()
}

/// A line of `/proc/net/if_inet6`.
struct InterfaceAddress<'line> {
    address: Ipv6Addr,
    number: u32,
    name: &'line str,
}

impl InterfaceAddress<'_> {
    fn of_line(line: &str) -> Option<InterfaceAddress<'_>> {
        let mut fields = line.split_whitespace();
        let address = address_v6(fields.next()?)?;
        let number = hexadecimal(fields.next()?)?;
        let (_prefix_length, _scope, _flags) = (fields.next()?, fields.next()?, fields.next()?);
        Some(InterfaceAddress {
            address,
            number,
            name: fields.next()?,
        })
    }
}

fn hexadecimal(field: &str) -> Option<u32> {
    u32::from_str_radix(field, 16).ok()
}

fn address_v6(field: &str) -> Option<Ipv6Addr> {
    /// Two digits for each of its sixteen bytes.
    const DIGITS: usize = 32;
    let is_whole = field.len() == DIGITS;
    let number = u128::from_str_radix(field, 16).ok();
    number.filter(|_| is_whole).map(Ipv6Addr::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES_V4: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
    const ROUTES_V6: &str = "\
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
    const INTERFACES_V6: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
2a001450000000000000000000000002 0b 40 00 00     eth0
fe80000000000000021122fffe334455 0b 40 20 80     eth0
";

    /// The four bytes of an address are written as the machine reads them: this text is that of a processor that starts with the last.
    #[cfg(target_endian = "little")]
    #[test]
    fn passing_the_first_way_out_names_the_router() {
        let router = router_v4_of(ROUTES_V4);
        assert_eq!(router, Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn passing_a_router_of_ipv6_comes_with_the_interface_that_leads_there() {
        let expected = RouterV6 {
            address: "fe80::1".parse().unwrap(),
            interface: 11,
        };
        assert_eq!(router_v6_of(ROUTES_V6, INTERFACES_V6), Some(expected));
    }

    #[test]
    fn breaking_a_machine_without_a_way_out_has_no_router() {
        let (heading, rest) = ROUTES_V4.split_once('\n').unwrap();
        let of_the_local_network = rest.lines().last().unwrap();
        for routes in ["", heading, of_the_local_network, "eth0 00000000", "\0"] {
            assert_eq!(router_v4_of(routes), None, "{routes}");
        }
        let without_a_router = ROUTES_V6.replace("00000003", "00000001");
        assert_eq!(router_v6_of(&without_a_router, INTERFACES_V6), None);
        assert_eq!(router_v6_of(ROUTES_V6, ""), None);
    }

    /// Half of all addresses share the first byte of a route such as 0.0.0.0/1, which a tunnel puts before the way out.
    #[test]
    fn neutral_a_route_to_half_of_the_addresses_is_not_the_way_out() {
        let half = "tun0\t00000000\t0100000A\t0003\t0\t0\t0\t00000080\t0\t0\t0\n";
        assert_eq!(router_v4_of(half), None);
        let with_it = format!("{half}{ROUTES_V4}");
        assert_eq!(router_v4_of(&with_it), router_v4_of(ROUTES_V4));
    }

    #[test]
    fn inverse_an_address_is_read_as_it_is_written() {
        let address: Ipv6Addr = "2a00:1450::2".parse().unwrap();
        let written = format!("{:032x}", u128::from(address));
        assert_eq!(address_v6(&written), Some(address));
        assert_eq!(address_v6(&written[1..]), None);
        assert_eq!(address_v6(&format!("{written}0")), None);
    }

    #[test]
    fn derived_every_address_of_the_machine_is_listed() {
        let expected: Vec<Ipv6Addr> = ["::1", "2a00:1450::2", "fe80::211:22ff:fe33:4455"]
            .map(|text| text.parse().unwrap())
            .to_vec();
        assert_eq!(addresses_v6_of(INTERFACES_V6), expected);
    }
}
