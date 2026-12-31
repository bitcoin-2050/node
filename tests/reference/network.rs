//! The addresses of peers, the subnets and the permissions: what is read, what is refused, what is reached, and the replies of Tor.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use bitcoin2050::address_book::{NetGroup, is_bad_port};
use bitcoin2050::ban_list::BannedNet;
use bitcoin2050::i2p::I2pAddress;
use bitcoin2050::onion_address::OnionAddress;
use bitcoin2050::peer_endpoint::{PeerEndpoint, PeerHost, PeerNetwork};
use bitcoin2050::peer_permissions::{AllowedBind, AllowedNet, UsualRelaying};
use bitcoin2050::tools::cli::connection::split_host_port;
use bitcoin2050::tor::control_reply::{arguments_of, split_first_word};
use serde_json::Value;

use crate::tables::{bytes_of_text, number, rows, table, text};

const NETWORK_COUNT: usize = 6;
const PROPERTY_COUNT: usize = 29;
const HOST_AND_PORT_COUNT: usize = 32;
const NUMERIC_ADDRESS_COUNT: usize = 9;
const SAME_SUBNET_COUNT: usize = 2;
const MATCH_COUNT: usize = 27;
const VALID_SUBNET_COUNT: usize = 22;
const SHOWN_SUBNET_COUNT: usize = 39;
const GROUP_COUNT: usize = 11;
const NETWORK_NAME_COUNT: usize = 14;
const HOST_COUNT: usize = 4;
const BAD_PORT_ROW_COUNT: usize = 6;
const BAD_PORT_COUNT: usize = 85;
const PERMISSION_COUNT: usize = 27;
const SPECIAL_NAME_COUNT: usize = 14;
const I2P_NAME_COUNT: usize = 6;
const IPV6_FORM_COUNT: usize = 40;
const REPLY_LINE_COUNT: usize = 10;
const REPLY_ARGUMENT_COUNT: usize = 26;

/// What rows about CJDNS and names kept apart are of: an address alone does not tell that it is of CJDNS.
const NETWORKS_NOT_REACHED: [&str; 2] = ["NET_CJDNS", "NET_INTERNAL"];

fn addresses() -> Value {
    table(include_str!("../data/reference/network_addresses.json"))
}

fn host_of(written: &str) -> Option<PeerHost> {
    if let Ok(address) = written.parse::<IpAddr>() {
        return Some(PeerHost::Internet(address.to_canonical()));
    }
    written.parse().ok().map(PeerHost::Onion)
}

#[test]
fn passing_every_known_address_is_of_its_network() {
    let mut not_reached = 0;
    for row in rows(&addresses()["GetNetwork"], NETWORK_COUNT) {
        let expected = match text(&row[1]) {
            "NET_UNROUTABLE" => None,
            "NET_IPV4" => Some(PeerNetwork::Ipv4),
            "NET_IPV6" => Some(PeerNetwork::Ipv6),
            "NET_ONION" => Some(PeerNetwork::Onion),
            other => {
                assert!(NETWORKS_NOT_REACHED.contains(&other), "{row}");
                not_reached += 1;
                continue;
            }
        };
        let host = host_of(text(&row[0])).unwrap();
        let network = host.is_routable().then(|| host.network());
        assert_eq!(network, expected, "{row}");
    }
    assert_eq!(not_reached, 1);
}

#[test]
fn passing_every_known_property_of_an_address_says_whether_it_is_reached() {
    let mut played = 0;
    for row in rows(&addresses()["properties"], PROPERTY_COUNT) {
        let (property, holds) = (text(&row[0]), row[2] == true);
        let is_routable = match (property, holds) {
            ("IsInternal", _) => continue,
            ("IsRFC3964" | "IsRFC4380" | "IsRFC6052" | "IsTor" | "IsRoutable", true)
            | ("IsRFC9637", false) => true,
            ("IsIPv4" | "IsIPv6" | "IsValid", true) => {
                let host = host_of(text(&row[1])).unwrap();
                let is_ipv4 = host.network() == PeerNetwork::Ipv4;
                assert_eq!(is_ipv4, property != "IsIPv6", "{row}");
                played += 1;
                continue;
            }
            (_, true) | ("IsValid", false) => false,
            (_, false) => panic!("a property that nothing reads: {row}"),
        };
        let host = host_of(text(&row[1])).unwrap();
        assert_eq!(host.is_routable(), is_routable, "{row}");
        assert_eq!(host.is_local(), property == "IsLocal", "{row}");
        played += 1;
    }
    assert_eq!(played, PROPERTY_COUNT - 2);
}

#[test]
fn breaking_every_known_host_and_port_are_split_or_refused() {
    for row in rows(&addresses()["SplitHostPort"], HOST_AND_PORT_COUNT) {
        let is_valid = row[3] == true;
        let expected_port = u16::try_from(number(&row[2])).unwrap();
        let expected = is_valid.then(|| (text(&row[1]).as_bytes().to_vec(), expected_port));
        assert_eq!(split_host_port(text(&row[0]).as_bytes()), expected, "{row}");
    }
}

#[test]
fn breaking_every_known_numeric_address_is_read_with_its_port_or_refused() {
    // What the table shows of an address that does not read.
    let nowhere = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    let mut refused = 0;
    for row in rows(&addresses()["LookupNumeric"], NUMERIC_ADDRESS_COUNT) {
        let read = PeerEndpoint::parse_with_default_port(text(&row[0]), u16::MAX);
        let shown = match &read {
            Ok(PeerEndpoint::Internet(address)) => address.to_string(),
            Ok(PeerEndpoint::Onion(_) | PeerEndpoint::I2p(_) | PeerEndpoint::Cjdns(_)) => {
                panic!("no address made from keys is in the table")
            }
            Err(_) => {
                refused += 1;
                nowhere.to_string()
            }
        };
        assert_eq!(shown, text(&row[1]), "{row}");
    }
    assert_eq!(refused, 2);
}

#[test]
fn neutral_two_ways_to_write_one_subnet_are_one() {
    for row in rows(&addresses()["same subnets"], SAME_SUBNET_COUNT) {
        let is_same = BannedNet::parse(text(&row[0])) == BannedNet::parse(text(&row[1]));
        assert_eq!(Value::Bool(is_same), row[2], "{row}");
    }
}

#[test]
fn passing_every_known_address_is_in_its_subnet_and_in_no_other() {
    for row in rows(&addresses()["Match"], MATCH_COUNT) {
        let subnet = BannedNet::parse(text(&row[0]));
        let host = host_of(text(&row[1]));
        let is_inside = match (subnet, host) {
            (Some(subnet), Some(host)) => subnet.contains(host),
            (None, _) | (_, None) => false,
        };
        assert_eq!(Value::Bool(is_inside), row[2], "{row}");
    }
}

#[test]
fn breaking_every_known_subnet_is_read_or_refused() {
    for row in rows(&addresses()["IsValid"], VALID_SUBNET_COUNT) {
        let is_read = BannedNet::parse(text(&row[0])).is_some();
        assert_eq!(Value::Bool(is_read), row[1], "{row}");
    }
}

#[test]
fn passing_every_known_subnet_is_shown_under_its_first_address() {
    for row in rows(&addresses()["ToString"], SHOWN_SUBNET_COUNT) {
        let shown = BannedNet::parse(text(&row[0])).map(|subnet| subnet.to_string());
        assert_eq!(shown.as_deref(), row[1].as_str(), "{row}");
    }
}

#[test]
fn derived_every_known_address_is_in_its_group() {
    const NET_IPV4: u64 = 1;
    const NET_IPV6: u64 = 2;
    for row in rows(&addresses()["GetGroup"], GROUP_COUNT) {
        let mut expected = Vec::new();
        for byte in row[2].as_array().unwrap() {
            expected.push(number(byte));
        }
        let Some(host) = host_of(text(&row[1])) else {
            assert_eq!(expected, [0], "{row}");
            continue;
        };
        let group = match host.net_group() {
            NetGroup::Unroutable => vec![0],
            NetGroup::Ipv4(start) => [vec![NET_IPV4], start.map(u64::from).to_vec()].concat(),
            NetGroup::Ipv6(start) => [vec![NET_IPV6], start.map(u64::from).to_vec()].concat(),
            NetGroup::SharedIpv6(start) => [vec![NET_IPV6], start.map(u64::from).to_vec()].concat(),
            NetGroup::Onion(_)
            | NetGroup::I2p(_)
            | NetGroup::Cjdns(_)
            | NetGroup::Name(_)
            | NetGroup::Announced(_) => {
                panic!("no such address is in the table")
            }
        };
        assert_eq!(group, expected, "{row}");
    }
}

#[test]
fn breaking_every_known_name_of_a_network_is_read_or_refused() {
    for row in rows(&addresses()["ParseNetwork"], NETWORK_NAME_COUNT) {
        let expected = match text(&row[1]) {
            "NET_IPV4" => Some(PeerNetwork::Ipv4),
            "NET_IPV6" => Some(PeerNetwork::Ipv6),
            "NET_ONION" => Some(PeerNetwork::Onion),
            "NET_CJDNS" => Some(PeerNetwork::Cjdns),
            other => {
                assert_eq!(other, "NET_UNROUTABLE");
                None
            }
        };
        let name = bytes_of_text(&row[0]);
        let read = str::from_utf8(&name).ok().and_then(PeerNetwork::from_name);
        assert_eq!(read, expected, "{row}");
    }
}

#[test]
fn breaking_a_host_with_a_zero_byte_inside_is_no_address() {
    for row in rows(&addresses()["LookupHost"], HOST_COUNT) {
        let is_read = PeerEndpoint::parse_with_default_port(text(&row[0]), 1).is_ok();
        assert_eq!(Value::Bool(is_read), row[2], "{row}");
    }
}

#[test]
fn passing_every_known_port_is_left_to_its_program() {
    for row in rows(&addresses()["IsBadPort"], BAD_PORT_ROW_COUNT) {
        let port = u16::try_from(number(&row[0])).unwrap();
        assert_eq!(Value::Bool(is_bad_port(port)), row[1], "{row}");
    }
    let bad_ports = (1..=u16::MAX).filter(|port| is_bad_port(*port));
    assert_eq!(bad_ports.count(), BAD_PORT_COUNT);
}

/// What the node gives of the flags that the table names.
fn permission_names(flags: &Value) -> Vec<&'static str> {
    let mut names = Vec::new();
    for flag in flags.as_array().unwrap() {
        let more: &[&str] = match text(flag) {
            "None" => &[],
            "BloomFilter" => &["bloomfilter"],
            "Relay" => &["relay"],
            "ForceRelay" => &["forcerelay", "relay"],
            "Download" => &["download"],
            "NoBan" => &["noban", "download"],
            "All" => &[
                "bloomfilter",
                "noban",
                "forcerelay",
                "relay",
                "mempool",
                "download",
                "addr",
            ],
            other => panic!("a permission without its name: {other}"),
        };
        names.extend_from_slice(more);
    }
    names.sort_unstable();
    names.dedup();
    names
}

#[test]
fn breaking_every_known_permission_is_read_or_refused_with_its_message() {
    let relaying = UsualRelaying::default();
    for row in rows(&addresses()["TryParse"], PERMISSION_COUNT) {
        let given = text(&row["text"]);
        let read = if row["option"] == "whitebind" {
            AllowedBind::parse(given, relaying).map(|bind| bind.permissions)
        } else {
            AllowedNet::parse(given, relaying).map(|net| net.permissions)
        };
        assert_eq!(Value::Bool(read.is_ok()), row["is_accepted"], "{row}");
        if let Some(message) = row["message"].as_str() {
            let refusal = read.unwrap_err().to_string();
            assert!(refusal.contains(message), "{refusal}: {row}");
            continue;
        }
        // "Implicit" is what is given without a word: another test tells what it holds.
        let has_flags = row["flags"].is_array() && row["flags"][0] != "Implicit";
        if let (true, Ok(permissions)) = (has_flags, read) {
            let mut names: Vec<&str> = permissions.names().collect();
            names.sort_unstable();
            assert_eq!(names, permission_names(&row["flags"]), "{row}");
        }
    }
}

fn tor_replies() -> Value {
    table(include_str!("../data/reference/tor_replies.json"))
}

#[test]
fn passing_every_known_reply_of_tor_is_split_after_its_first_word() {
    for row in rows(&tor_replies()["SplitTorReplyLine"], REPLY_LINE_COUNT) {
        let (word, rest) = split_first_word(text(&row[0]).as_bytes());
        assert_eq!(word, text(&row[1]).as_bytes());
        assert_eq!(rest, text(&row[2]).as_bytes());
    }
}

/// No argument at all is written the same way as a line that does not read: the caller of the node takes both for nothing said.
#[test]
fn breaking_every_known_reply_of_tor_gives_its_arguments_or_none() {
    for row in rows(&tor_replies()["ParseTorReplyMapping"], REPLY_ARGUMENT_COUNT) {
        let mut expected = BTreeMap::new();
        for pair in row[1].as_array().unwrap() {
            expected.insert(bytes_of_text(&pair[0]), bytes_of_text(&pair[1]));
        }
        let read = arguments_of(&bytes_of_text(&row[0])).unwrap_or_default();
        assert_eq!(read, expected, "{row}");
    }
}

fn shown_addresses() -> Value {
    table(include_str!("../data/reference/shown_addresses.json"))
}

/// The names of I2P are none of Tor.
#[test]
fn breaking_every_known_onion_name_is_read_or_refused() {
    let mut not_reached = 0;
    for row in rows(&shown_addresses()["SetSpecial"], SPECIAL_NAME_COUNT) {
        let name = text(&row[0]);
        let is_of_i2p = name.to_lowercase().ends_with(".i2p");
        let is_read = name.parse::<OnionAddress>().is_ok();
        assert_eq!(is_read, row[1] == true && !is_of_i2p, "{row}");
        not_reached += usize::from(is_of_i2p);
    }
    assert_eq!(not_reached, I2P_NAME_COUNT);
}

#[test]
fn breaking_every_known_name_of_i2p_is_read_or_refused() {
    let mut played = 0;
    for row in rows(&shown_addresses()["SetSpecial"], SPECIAL_NAME_COUNT) {
        let name = text(&row[0]);
        if name.to_lowercase().ends_with(".i2p") {
            assert_eq!(name.parse::<I2pAddress>().is_ok(), row[1] == true, "{row}");
            played += 1;
        }
    }
    assert_eq!(played, I2P_NAME_COUNT);
}

#[test]
fn passing_every_known_address_of_ipv6_is_shown_in_its_one_form() {
    for row in rows(&shown_addresses()["ipv6"], IPV6_FORM_COUNT) {
        let endpoint = PeerEndpoint::parse_with_default_port(text(&row[0]), 1).unwrap();
        assert_eq!(endpoint.to_string(), format!("[{}]:1", text(&row[1])));
    }
}

/// The zone of an address that only the machines of one link know is kept: without it, no way leads there.
#[test]
fn neutral_the_zone_of_an_address_of_one_link_is_kept() {
    for written in ["fe80::1%32", "[fe80::1%32]", "[fe80::1%32]:8333"] {
        let endpoint = PeerEndpoint::parse_with_default_port(written, 8333).unwrap();
        assert_eq!(endpoint.to_string(), "[fe80::1%32]:8333", "{written}");
    }
}
