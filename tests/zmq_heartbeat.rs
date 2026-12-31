//! The heartbeats of a ZMQ subscriber (37/ZMTP, "Connection Heartbeating").

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use bitcoin2050::zmq::socket::PubSocket;
use bitcoin2050_zmtp::{
    FrameKind, GREETING_BYTES, SocketType, encode_message, greeting, ready_command, write_frame,
};

/// The longest a test waits for the publisher.
const WITHIN: Duration = Duration::from_secs(30);

/// A subscriber to every topic, past its handshake.
fn subscribe(address: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(WITHIN)).unwrap();
    stream.write_all(&greeting()).unwrap();
    let mut from_the_publisher = vec![0_u8; GREETING_BYTES + ready_command(SocketType::Pub).len()];
    let mut frames = Vec::new();
    let mut ready = b"\x05READY\x0bSocket-Type".to_vec();
    ready.extend_from_slice(&3_u32.to_be_bytes());
    ready.extend_from_slice(b"SUB");
    write_frame(&mut frames, FrameKind::Command, &ready);
    write_frame(&mut frames, FrameKind::Command, b"\x09SUBSCRIBE");
    stream.write_all(&frames).unwrap();
    stream.read_exact(&mut from_the_publisher).unwrap();
    stream
}

/// Sends a `PING` of `time_to_live` tenths of a second and `context`.
fn ping(stream: &mut TcpStream, time_to_live: u16, context: &[u8]) {
    let mut body = b"\x04PING".to_vec();
    body.extend_from_slice(&time_to_live.to_be_bytes());
    body.extend_from_slice(context);
    let mut frame = Vec::new();
    write_frame(&mut frame, FrameKind::Command, &body);
    stream.write_all(&frame).unwrap();
}

/// What the publisher sends next, `size_bytes` of it.
fn read_bytes(stream: &mut TcpStream, size_bytes: usize) -> Vec<u8> {
    let mut bytes = vec![0_u8; size_bytes];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}

/// Publishes `message` until the subscriber has it: its subscription takes a moment.
fn publish_until_read(socket: &PubSocket, stream: &mut TcpStream) -> Vec<u8> {
    let message = encode_message(&[b"rawtx", b"body"]);
    let started = Instant::now();
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let mut received = vec![0_u8; message.len()];
    loop {
        assert!(started.elapsed() < WITHIN, "the message never came");
        socket.publish(b"rawtx", message.clone());
        if stream.read_exact(&mut received).is_ok() {
            stream.set_read_timeout(Some(WITHIN)).unwrap();
            return received;
        }
    }
}

#[test]
fn passing_a_ping_is_answered_and_the_messages_go_on() {
    let socket = PubSocket::bind("127.0.0.1:0".parse().unwrap(), 1_000).unwrap();
    let mut subscriber = subscribe(socket.local_address().unwrap());

    ping(&mut subscriber, 0, b"context");
    let pong = read_bytes(&mut subscriber, 14);
    let message = publish_until_read(&socket, &mut subscriber);

    assert_eq!(pong, b"\x04\x0c\x04PONGcontext");
    assert_eq!(message, encode_message(&[b"rawtx", b"body"]));
    socket.stop();
}

/// The time to live a subscriber gives is the silence it allows itself: past it, its place goes to
/// another.
#[test]
fn breaking_a_subscriber_silent_past_its_time_to_live_is_left() {
    let socket = PubSocket::bind("127.0.0.1:0".parse().unwrap(), 1_000).unwrap();
    let mut subscriber = subscribe(socket.local_address().unwrap());

    ping(&mut subscriber, 1, b"");
    let pong = read_bytes(&mut subscriber, 7);
    let mut after_the_silence = [0_u8; 1];
    let read_count = subscriber.read(&mut after_the_silence).unwrap();

    assert_eq!(pong, b"\x04\x05\x04PONG");
    assert_eq!(read_count, 0, "the publisher closes the connection");
    socket.stop();
}
