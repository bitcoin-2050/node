//! What Windows says of its network, by its own program `route.exe`: the words it prints change with the language of the system, the
//! addresses do not.

use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use std::time::Duration;

use super::RouterV6;
#[cfg(windows)]
use crate::system_programs::{printed_by, program_of_windows, system_root};

/// How long the program is waited for: without its answer, the node goes on as without a router.
#[cfg(windows)]
const PATIENCE: Duration = Duration::from_secs(5);
/// A route to everywhere, as the program writes it: in IPv4 with its mask.
const EVERYWHERE_V4: [&str; 2] = ["0.0.0.0", "0.0.0.0"];
const EVERYWHERE_V6: &str = "::/0";
/// The number that stands for the interface of a route kept for the next start.
const NO_INTERFACE: u32 = 0;

#[cfg(windows)]
pub(super) fn default_routers() -> (Option<Ipv4Addr>, Option<RouterV6>) {
    let printed = program_of_windows(system_root(), "route.exe")
        .and_then(|program| printed_by(&program, &["print"], PATIENCE))
        .unwrap_or_default();
    let routes = String::from_utf8_lossy(&printed);
    (router_v4_of(&routes), router_v6_of(&routes))
}

fn router_v4_of(routes: &str) -> Option<Ipv4Addr> {
    routes.lines().find_map(router_of_line_v4)
}

/// The router of a line of the routes in use: `0.0.0.0  0.0.0.0  <router>  <own address>  <metric>`. A route kept for the next start
/// has no address of this machine.
fn router_of_line_v4(line: &str) -> Option<Ipv4Addr> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [destination, mask, router, own_address, _metric] = fields.as_slice() else {
        return None;
    };
    own_address.parse::<Ipv4Addr>().ok()?;
    let router = router.parse().ok()?;
    ([*destination, *mask] == EVERYWHERE_V4).then_some(router)
}

fn router_v6_of(routes: &str) -> Option<RouterV6> {
    routes.lines().find_map(router_of_line_v6)
}

/// The router of a line of the routes in use: `<interface>  <metric>  ::/0  <router>`.
fn router_of_line_v6(line: &str) -> Option<RouterV6> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let [interface, _metric, destination, router] = fields.as_slice() else {
        return None;
    };
    let interface = interface.parse().ok()?;
    let address: Ipv6Addr = router.parse().ok()?;
    let is_a_way_out = *destination == EVERYWHERE_V6 && interface != NO_INTERFACE;
    is_a_way_out.then_some(RouterV6 { address, interface })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a server prints, in English, its addresses changed; it has no way out in IPv6.
    const IN_ENGLISH: &str = "\
===========================================================================\r
Interface List\r
  6...fa 16 3e 81 5c 30 ......Red Hat VirtIO Ethernet Adapter\r
  1...........................Software Loopback Interface 1\r
===========================================================================\r
\r
IPv4 Route Table\r
===========================================================================\r
Active Routes:\r
Network Destination        Netmask          Gateway       Interface  Metric\r
          0.0.0.0          0.0.0.0      203.0.113.1     203.0.113.32     15\r
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r
     203.0.113.32  255.255.255.255         On-link      203.0.113.32    271\r
        224.0.0.0        240.0.0.0         On-link         127.0.0.1    331\r
===========================================================================\r
Persistent Routes:\r
  None\r
\r
IPv6 Route Table\r
===========================================================================\r
Active Routes:\r
 If Metric Network Destination      Gateway\r
  1    331 ::1/128                  On-link\r
  6    271 fe80::/64                On-link\r
  6    271 fe80::3200:9940:77a0:9ceb/128\r
                                    On-link\r
===========================================================================\r
Persistent Routes:\r
  None\r
";
    /// A computer at home, in French: a tunnel that is the way out to nobody, and a route kept for the next start.
    const IN_FRENCH: &str = "\
IPv4 Table de routage\r
===========================================================================\r
Itin\u{fffd}raires actifs\u{fffd}:\r
Destination r\u{fffd}seau    Masque r\u{fffd}seau  Adr. passerelle   Adr. interface M\u{fffd}trique\r
          0.0.0.0          0.0.0.0         On-link         10.8.0.6      5\r
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25\r
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\r
===========================================================================\r
Itin\u{fffd}raires persistants\u{fffd}:\r
  Adresse r\u{fffd}seau    Masque r\u{fffd}seau  Adresse passerelle M\u{fffd}trique\r
          0.0.0.0          0.0.0.0    192.168.1.254   Par d\u{fffd}faut\r
\r
IPv6 Table de routage\r
===========================================================================\r
Itin\u{fffd}raires actifs\u{fffd}:\r
 If Metric Network Destination      Gateway\r
 12    281 ::/0                     fe80::1\r
  1    331 ::1/128                  On-link\r
===========================================================================\r
Itin\u{fffd}raires persistants\u{fffd}:\r
 If Metric Network Destination      Gateway\r
  0 4294967295 ::/0                     fe80::99\r
";

    #[test]
    fn passing_the_router_is_found_whatever_the_language() {
        let english = Ipv4Addr::new(203, 0, 113, 1);
        assert_eq!(router_v4_of(IN_ENGLISH), Some(english));
        let french = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(router_v4_of(IN_FRENCH), Some(french));
        let router_v6 = RouterV6 {
            address: "fe80::1".parse().unwrap(),
            interface: 12,
        };
        assert_eq!(router_v6_of(IN_FRENCH), Some(router_v6));
    }

    #[test]
    fn breaking_a_machine_without_a_way_out_has_no_router() {
        assert_eq!(router_v6_of(IN_ENGLISH), None);
        for printed in ["", "0.0.0.0 0.0.0.0", "::/0", "12 281 ::/0 On-link"] {
            assert_eq!(router_v4_of(printed), None, "{printed}");
            assert_eq!(router_v6_of(printed), None, "{printed}");
        }
    }

    /// A route kept for the next start may not lead anywhere now.
    #[test]
    fn neutral_the_routes_kept_for_the_next_start_are_not_read() {
        let kept_v4 = "0.0.0.0          0.0.0.0    192.168.1.254  Default";
        assert_eq!(router_v4_of(kept_v4), None);
        let kept_twice = "0.0.0.0          0.0.0.0    192.168.1.254   Par d\u{fffd}faut";
        assert_eq!(router_v4_of(kept_twice), None);
        let kept_v6 = "  0 4294967295 ::/0                     fe80::99";
        assert_eq!(router_v6_of(kept_v6), None);
    }
}
