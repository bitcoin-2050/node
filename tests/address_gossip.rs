//! Address gossip as the link takes it: decoded, rate-limited, and a message the node punishes
//! refused, against a raw peer on the loopback interface.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050::address::{
    AddressEncoding, AddressMessage, AddressMessageError, GossipedAddress,
    MAX_ADDRESSES_PER_MESSAGE, NetworkAddress,
};
use bitcoin2050::clock::Instant;
use bitcoin2050::peer::{PeerError, PeerLink, PeerMessage};
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, ServiceFlags};
use bitcoin2050_p2p::network::Network;
use bitcoin2050_p2p::transport::Transport;

/// Long enough for a loaded machine to deliver a few tens of kilobytes on the loopback.
const RECEIVE_WINDOW: Duration = Duration::from_secs(30);

fn node_at(index: u32) -> GossipedAddress {
    GossipedAddress {
        time_seconds: 1_766_000_000,
        services: ServiceFlags::NETWORK.union(ServiceFlags::WITNESS),
        address: NetworkAddress::Ipv4(Ipv4Addr::from(0x0b00_0000 + index)),
        port: 48_333,
    }
}

fn address_frame(encoding: AddressEncoding, payload: Vec<u8>) -> MessageFrame {
    MessageFrame {
        command: CommandName::from_text(encoding.command_text()).unwrap(),
        payload,
    }
}

fn addresses_frame(encoding: AddressEncoding, first: u32, count: u32) -> MessageFrame {
    let addresses = (first..first + count).map(node_at).collect();
    let message = AddressMessage::new(encoding, addresses).unwrap();
    address_frame(encoding, message.encode())
}

/// A peer that sends `frames`, then a `sendheaders` that marks their end, and waits for us to
/// close.
fn serve_frames(frames: Vec<MessageFrame>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut transport = Transport::new_v1(Network::Regtest);
        for frame in &frames {
            transport.queue_message(frame).unwrap();
        }
        transport
            .queue_message(&NetworkMessage::SendHeaders.to_frame())
            .unwrap();
        stream.write_all(&transport.take_bytes_to_send()).unwrap();
        let mut sink = [0_u8; 1_024];
        while let Ok(read_size) = std::io::Read::read(&mut stream, &mut sink) {
            if read_size == 0 {
                return;
            }
        }
    });
    (address, handle)
}

fn connect(address: SocketAddr) -> PeerLink {
    PeerLink::connect(address, Network::Regtest, RECEIVE_WINDOW).unwrap()
}

/// Reads until the peer's end marker: every message before it was taken by the link.
fn read_up_to_the_end_marker(link: &mut PeerLink) -> Result<(), PeerError> {
    let deadline = Instant::now() + RECEIVE_WINDOW;
    loop {
        let message = link.receive_before(deadline)?;
        match message {
            Some(PeerMessage::Decoded(NetworkMessage::SendHeaders)) => return Ok(()),
            Some(_) => {}
            None => panic!("the peer's end marker did not come in time"),
        }
    }
}

#[test]
fn passing_addresses_gossiped_after_our_getaddr_are_kept_for_the_caller() {
    let (address, peer) = serve_frames(vec![addresses_frame(AddressEncoding::AddrV2, 0, 3)]);
    let mut link = connect(address);
    link.send_getaddr().unwrap();

    read_up_to_the_end_marker(&mut link).unwrap();

    let expected: Vec<GossipedAddress> = (0..3).map(node_at).collect();
    assert_eq!(link.take_gossiped_addresses(), expected);
    link.close().unwrap();
    peer.join().unwrap();
}

/// The start of an `addr` that announces one address more than a message may hold.
fn count_past_the_limit() -> Vec<u8> {
    let count = u16::try_from(MAX_ADDRESSES_PER_MESSAGE + 1).unwrap();
    let mut payload = vec![0xfd];
    payload.extend_from_slice(&count.to_le_bytes());
    payload
}

#[test]
fn breaking_an_addr_of_more_than_the_limit_is_a_misbehaviour_of_the_peer() {
    let one_address = addresses_frame(AddressEncoding::Addr, 0, 1).payload;
    let mut payload = count_past_the_limit();
    for _ in 0..=MAX_ADDRESSES_PER_MESSAGE {
        payload.extend_from_slice(&one_address[1..]);
    }
    let (address, peer) = serve_frames(vec![address_frame(AddressEncoding::Addr, payload)]);
    let mut link = connect(address);

    let deadline = Instant::now() + RECEIVE_WINDOW;
    let outcome = link.receive_before(deadline);

    assert_eq!(
        outcome,
        Err(PeerError::AddressMisbehaviour(
            AddressMessageError::TooManyAddresses {
                count: MAX_ADDRESSES_PER_MESSAGE + 1,
                limit: MAX_ADDRESSES_PER_MESSAGE
            }
        ))
    );
    link.close().unwrap();
    peer.join().unwrap();
}

/// A list is read whole before it is counted: one cut short is a message that does not read, whatever it announces.
#[test]
fn neutral_an_addr_that_lacks_the_addresses_it_announces_is_dropped_and_keeps_the_peer() {
    let frames = vec![
        address_frame(AddressEncoding::Addr, count_past_the_limit()),
        addresses_frame(AddressEncoding::Addr, 0, 1),
    ];
    let (address, peer) = serve_frames(frames);
    let mut link = connect(address);
    link.send_getaddr().unwrap();

    read_up_to_the_end_marker(&mut link).unwrap();

    assert_eq!(link.dropped_message_count(), 1);
    assert_eq!(link.take_gossiped_addresses(), vec![node_at(0)]);
    link.close().unwrap();
    peer.join().unwrap();
}

#[test]
fn neutral_an_address_of_a_wrong_length_drops_its_message_and_keeps_the_peer() {
    let mut wrong_length = vec![1];
    wrong_length.extend_from_slice(&0_u32.to_le_bytes());
    wrong_length.extend_from_slice(&[9, 1, 5, 1, 2, 3, 4, 5, 0, 1]);
    let frames = vec![
        address_frame(AddressEncoding::AddrV2, wrong_length),
        addresses_frame(AddressEncoding::Addr, 0, 1),
    ];
    let (address, peer) = serve_frames(frames);
    let mut link = connect(address);
    link.send_getaddr().unwrap();

    read_up_to_the_end_marker(&mut link).unwrap();

    assert_eq!(link.dropped_message_count(), 1);
    assert_eq!(link.take_gossiped_addresses(), vec![node_at(0)]);
    link.close().unwrap();
    peer.join().unwrap();
}

/// Unasked, a peer has one token: one address is kept, the rest counted.
#[test]
fn inverse_without_our_getaddr_the_peer_has_a_single_token() {
    let (address, peer) = serve_frames(vec![addresses_frame(AddressEncoding::Addr, 0, 10)]);
    let mut link = connect(address);

    read_up_to_the_end_marker(&mut link).unwrap();

    assert_eq!(link.take_gossiped_addresses(), vec![node_at(0)]);
    assert_eq!(link.rate_limited_address_count(), 9);
    link.close().unwrap();
    peer.join().unwrap();
}

/// After our `getaddr`, the peer has 1,001 tokens: two full messages leave 999 addresses
/// rate-limited, whatever the rest of the session does.
#[test]
fn derived_two_full_messages_after_one_getaddr_are_cut_at_the_token_count() {
    let message_count = u32::try_from(MAX_ADDRESSES_PER_MESSAGE).unwrap();
    let frames = vec![
        addresses_frame(AddressEncoding::Addr, 0, message_count),
        addresses_frame(AddressEncoding::Addr, message_count, message_count),
    ];
    let (address, peer) = serve_frames(frames);
    let mut link = connect(address);
    link.send_getaddr().unwrap();

    read_up_to_the_end_marker(&mut link).unwrap();

    assert_eq!(link.take_gossiped_addresses().len(), 1_001);
    assert_eq!(link.rate_limited_address_count(), 999);
    link.close().unwrap();
    peer.join().unwrap();
}
