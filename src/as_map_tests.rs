//! Maps built here step by step, and what is read of them.

use super::*;
use crate::address_book::AddressBook;
use crate::peer_endpoint::PeerHost;
use crate::test_folders::own_folder;

/// The bits of a map, written as its file holds them.
#[derive(Debug, Default)]
struct MapWriter {
    bits: Vec<bool>,
}

impl MapWriter {
    fn push_big_endian(&mut self, number: u32, bit_count: u32) {
        for place in (0..bit_count).rev() {
            self.bits.push(number >> place & 1 == 1);
        }
    }

    fn push_number(&mut self, number: u32, least: u32, widths: &[u32]) {
        let mut first_of_class = least;
        for (class, width) in widths.iter().enumerate() {
            let is_last_class = class + 1 == widths.len();
            let next_class = first_of_class + (1 << width);
            if is_last_class || number < next_class {
                if !is_last_class {
                    self.bits.push(false);
                }
                self.push_big_endian(number - first_of_class, *width);
                return;
            }
            self.bits.push(true);
            first_of_class = next_class;
        }
    }

    fn push_step(&mut self, step: Step) {
        let kind = match step {
            Step::End(_) => 0,
            Step::Choose(_) => 1,
            Step::Ask(_) => 2,
            Step::Otherwise(_) => 3,
        };
        self.push_number(kind, 0, &KIND_WIDTHS);
        match step {
            Step::End(network) | Step::Otherwise(network) => {
                self.push_number(network, LEAST_NETWORK, &NETWORK_WIDTHS);
            }
            Step::Choose(distance) => {
                self.push_number(distance, LEAST_DISTANCE, &DISTANCE_WIDTHS);
            }
            Step::Ask(pattern) => {
                let number = 1 << pattern.bit_count | pattern.bits;
                self.push_number(number, LEAST_PATTERN, &PATTERN_WIDTHS);
            }
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        let bytes = self.bits.chunks(8).map(|bits| {
            let set = bits.iter().enumerate().filter(|(_, bit)| **bit);
            set.map(|(place, _)| 1_u8 << place).sum()
        });
        bytes.collect()
    }
}

fn map_of(steps: &[Step]) -> Vec<u8> {
    let mut writer = MapWriter::default();
    for step in steps {
        writer.push_step(*step);
    }
    writer.into_bytes()
}

fn size_of_step(step: Step) -> u32 {
    let mut writer = MapWriter::default();
    writer.push_step(step);
    u32::try_from(writer.bits.len()).unwrap()
}

fn ask_for(bit_count: u32, bits: u32) -> Step {
    Step::Ask(Pattern { bit_count, bits })
}

/// The steps that lead to the addresses of IPv4: their first 96 bits, 80 zeros and 16 ones.
fn way_to_ipv4() -> Vec<Step> {
    let mut steps = vec![ask_for(8, 0); 10];
    steps.extend([ask_for(8, 0xff); 2]);
    steps
}

/// 101.0.0.0/8 is of network 7, whose upper half is of network 70 000; the rest of IPv4 is of network 9, and IPv6 of none that is known.
fn known_map() -> Vec<u8> {
    let mut steps = way_to_ipv4();
    steps.push(Step::Otherwise(9));
    steps.push(ask_for(8, 101));
    let lower_half = Step::End(7);
    steps.push(Step::Choose(size_of_step(lower_half)));
    steps.push(lower_half);
    steps.push(Step::End(70_000));
    map_of(&steps)
}

fn network_in(map: &AsMap, address: &str) -> Option<u32> {
    let network = map.network_of(address.parse().unwrap());
    network.map(NetworkNumber::value)
}

#[test]
fn passing_each_address_is_of_the_network_that_the_map_says() {
    let map = AsMap::from_bytes(known_map()).unwrap();

    assert_eq!(network_in(&map, "101.0.0.1"), Some(7));
    assert_eq!(network_in(&map, "101.127.255.255"), Some(7));
    assert_eq!(network_in(&map, "101.128.0.0"), Some(70_000));
    assert_eq!(network_in(&map, "102.0.0.1"), Some(9));
}

/// The map knows none for it: 0 is no network.
#[test]
fn neutral_an_address_that_the_map_does_not_know_is_of_no_network() {
    let map = AsMap::from_bytes(known_map()).unwrap();

    assert_eq!(network_in(&map, "2a01:4f8::1"), None);
}

/// An IPv6 address that carries one of IPv4, by a tunnel or a gateway, is of the network of the latter.
#[test]
fn inverse_an_ipv4_address_carried_by_ipv6_is_looked_for_as_itself() {
    let map = AsMap::from_bytes(known_map()).unwrap();

    for carried in ["::ffff:101.0.0.1", "64:ff9b::101.0.0.1", "2002:6500:1::1"] {
        assert_eq!(network_in(&map, carried), Some(7), "{carried}");
    }
}

/// A file cut, longer than its map, or with a step that leads out of it: none is used, whatever address would have been asked.
#[test]
fn breaking_a_file_that_could_lead_an_address_out_of_it_is_no_map() {
    let whole = known_map();
    let mut longer = whole.clone();
    longer.push(0);
    let mut with_a_stray_bit = whole.clone();
    *with_a_stray_bit.last_mut().unwrap() |= 0x80;
    let end = Step::End(7);
    let cases = [
        ("empty", Vec::new()),
        ("longer", longer),
        ("a bit after the last step", with_a_stray_bit),
        (
            "a side past the end",
            map_of(&[Step::Choose(1_000), end, end]),
        ),
        (
            "a side inside a step",
            map_of(&[Step::Choose(17 + 1), end, end]),
        ),
        ("no end", map_of(&[ask_for(8, 1), ask_for(8, 2)])),
        (
            "too many bits asked for",
            map_of(&[&[ask_for(8, 1); 17][..], &[end]].concat()),
        ),
        (
            "an end after an otherwise",
            map_of(&[Step::Otherwise(3), end]),
        ),
    ];

    assert!(AsMap::from_bytes(whole.clone()).is_some());
    for size in 0..whole.len() {
        assert!(
            AsMap::from_bytes(whole[..size].to_vec()).is_none(),
            "{size}"
        );
    }
    for (what, bytes) in cases {
        assert!(AsMap::from_bytes(bytes).is_none(), "{what}");
    }
}

/// A map damaged at random is refused, or leads each address to an answer: those of the network that the whole map cuts in two among them.
#[test]
fn derived_a_map_that_is_taken_answers_for_every_address() {
    let whole = known_map();
    let mut state = 2_050_u64;
    let mut next_number = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        state >> 32
    };
    let mut taken_count = 0;
    for _ in 0..20_000 {
        let mut bytes = whole.clone();
        for _ in 0..=next_number() % 3 {
            let place = usize::try_from(next_number()).unwrap() % (bytes.len() * 8);
            bytes[place / 8] ^= 1 << (place % 8);
        }
        if AsMap::from_bytes(bytes.clone()).is_none() {
            continue;
        }
        taken_count += 1;
        for _ in 0..16 {
            let anywhere = u128::from(next_number()) << 96 | u128::from(next_number());
            let last_bytes = u32::try_from(next_number() & 0x00ff_ffff).unwrap();
            let in_the_network = bits_of(Ipv4Addr::from_bits(101 << 24 | last_bytes).into());
            for address in [anywhere, in_the_network] {
                assert!(number_on_the_way_of(&bytes, address).is_some(), "{bytes:?}");
            }
        }
    }
    assert!(taken_count > 0);
}

/// The words of each refusal are those that programs look for.
#[test]
fn breaking_a_map_that_is_not_there_says_which_file() {
    let directory = own_folder();
    let missing = AsMap::asked_by("no-such-map-2050", &directory).unwrap_err();
    let inside = AsMap::asked_by("1", &directory).unwrap_err();

    let path = directory.join("no-such-map-2050");
    let words = format!("Could not find asmap file \"{}\"", path.display());
    assert_eq!(missing.to_string(), words);
    assert_eq!(inside.to_string(), "Embedded asmap data not available");
}

/// Two addresses of one network are in one group, however far from each other; without a map, their ranges say otherwise.
#[test]
fn derived_the_addresses_of_one_network_are_of_one_group() {
    let host = |text: &str| PeerHost::from(text.parse::<IpAddr>().unwrap());
    let grouped = AddressBook::new().with_map(AsMap::from_bytes(known_map()));
    let ungrouped = AddressBook::new();

    let [near, far, stranger] = ["101.0.0.1", "101.90.0.1", "102.0.0.1"].map(host);

    assert_eq!(grouped.group_of(near), grouped.group_of(far));
    assert_ne!(grouped.group_of(near), grouped.group_of(stranger));
    assert_ne!(ungrouped.group_of(near), ungrouped.group_of(far));
}
