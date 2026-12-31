//! `peers_file::decode_peers_file` on any bytes the peers file could hold, and on the same bytes
//! sealed with their own checksum, so that the fuzzer reaches the chunks past a check it could
//! never pass by chance.

#![no_main]

use std::net::{IpAddr, SocketAddr};

use bitcoin2050::address::{GossipedAddress, MAX_ADDRESSES_PER_MESSAGE, NetworkAddress};
use bitcoin2050::address_book::MAX_CANDIDATE_ADDRESSES;
use bitcoin2050::peers_file::{decode_peers_file, encode_peers_file};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_primitives::Hash256;
use libfuzzer_sys::fuzz_target;

/// When the file is written: any time serves, the round trip compares addresses only.
const WRITTEN_AT_SECONDS: u32 = 1_766_000_000;

fuzz_target!(|input: &[u8]| {
    check_decoding(input);
    let mut sealed = input.to_vec();
    sealed.extend_from_slice(Hash256::double_sha256(input).as_bytes());
    check_decoding(&sealed);
});

/// The properties of the module documentation, on `contents`.
fn check_decoding(contents: &[u8]) {
    let Ok(addresses) = decode_peers_file(contents, NetworkMagic::REGTEST) else {
        return;
    };
    let chunk_capacity = MAX_CANDIDATE_ADDRESSES
        .div_ceil(MAX_ADDRESSES_PER_MESSAGE)
        .saturating_mul(MAX_ADDRESSES_PER_MESSAGE);
    assert!(addresses.len() <= chunk_capacity, "bounded by the chunks");
    let socket_addresses = ip_addresses_of(&addresses);
    let written = encode_peers_file(NetworkMagic::REGTEST, &socket_addresses, WRITTEN_AT_SECONDS);
    let read_back =
        decode_peers_file(&written, NetworkMagic::REGTEST).map(|again| ip_addresses_of(&again));
    assert_eq!(
        read_back,
        Ok(socket_addresses),
        "written again, read back alike"
    );
}

/// The IPv4 and IPv6 addresses of `addresses`, in order: the ones the node writes.
fn ip_addresses_of(addresses: &[GossipedAddress]) -> Vec<SocketAddr> {
    let mut socket_addresses = Vec::new();
    for gossiped in addresses {
        let ip_address = match gossiped.address {
            NetworkAddress::Ipv4(ipv4_address) => IpAddr::V4(ipv4_address),
            NetworkAddress::Ipv6(ipv6_address) => IpAddr::V6(ipv6_address),
            NetworkAddress::Other { .. } => continue,
        };
        socket_addresses.push(SocketAddr::new(ip_address, gossiped.port));
    }
    socket_addresses
}
