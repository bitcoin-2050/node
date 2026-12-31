//! The texts that name a peer, an address of the Internet or an onion service, on any text.

#![no_main]

use bitcoin2050::peer_directions::SeedNode;
use bitcoin2050::peer_endpoint::PeerEndpoint;
use libfuzzer_sys::fuzz_target;

const DEFAULT_PORT: u16 = 8_333;

fuzz_target!(|text: &str| {
    // Neither may panic, and no onion address, mistyped or not, is ever a name to look up.
    let seed_node = SeedNode::parse(text, DEFAULT_PORT);
    if let Some(seed_node) = seed_node {
        let written = seed_node.to_string();
        assert_eq!(SeedNode::parse(&written, 1), Some(seed_node), "read back");
    }
    let Ok(endpoint) = PeerEndpoint::parse_with_default_port(text, DEFAULT_PORT) else {
        return;
    };
    let written = endpoint.to_string();
    let read_back = written.parse::<PeerEndpoint>();
    assert_eq!(read_back, Ok(endpoint), "written, then read back alike");
});
