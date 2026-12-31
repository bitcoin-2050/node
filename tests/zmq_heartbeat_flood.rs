//! The heartbeats of a ZMQ subscriber: one that sends nothing but `PING`, as fast as it can and
//! without reading its `PONG`s, costs the others nothing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::zmq::socket::PubSocket;
use bitcoin2050_zmtp::{
    FrameKind, GREETING_BYTES, SocketType, encode_message, greeting, ready_command, write_frame,
};

const WITHIN: Duration = Duration::from_secs(30);
const QUEUED_MESSAGES: usize = 1_000;
const PUBLISHED_MESSAGES: u32 = 20_000;
const PINGS_PER_WRITE: usize = 500;
/// A tenth of a second, the smallest time to live.
const SHORTEST_TIME_TO_LIVE: u16 = 1;

fn subscribe(address: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(WITHIN)).unwrap();
    stream.write_all(&greeting()).unwrap();
    let mut ready = b"\x05READY\x0bSocket-Type".to_vec();
    ready.extend_from_slice(&3_u32.to_be_bytes());
    ready.extend_from_slice(b"SUB");
    let mut frames = Vec::new();
    write_frame(&mut frames, FrameKind::Command, &ready);
    write_frame(&mut frames, FrameKind::Command, b"\x09SUBSCRIBE");
    stream.write_all(&frames).unwrap();
    let mut answer = vec![0_u8; GREETING_BYTES + ready_command(SocketType::Pub).len()];
    stream.read_exact(&mut answer).unwrap();
    stream
}

fn ping_frame(time_to_live: u16) -> Vec<u8> {
    let mut body = b"\x04PING".to_vec();
    body.extend_from_slice(&time_to_live.to_be_bytes());
    let mut frame = Vec::new();
    write_frame(&mut frame, FrameKind::Command, &body);
    frame
}

fn message(number: u32) -> Vec<u8> {
    encode_message(&[b"rawtx", &number.to_le_bytes()])
}

/// Publishes a first message until `stream` has it: its subscription then counts.
fn wait_for_the_subscription(socket: &PubSocket, stream: &mut TcpStream) {
    let started = Instant::now();
    stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let first = message(u32::MAX);
    let mut received = vec![0_u8; first.len()];
    while stream.read_exact(&mut received).is_err() {
        assert!(started.elapsed() < WITHIN, "no message came");
        socket.publish(b"rawtx", first.clone());
    }
    stream.set_read_timeout(Some(WITHIN)).unwrap();
}

/// Every message published reaches an ordinary subscriber, in order, beside one that floods the
/// publisher with heartbeats and reads nothing.
#[test]
fn breaking_a_flood_of_heartbeats_costs_the_other_subscribers_nothing() {
    let socket = PubSocket::bind("127.0.0.1:0".parse().unwrap(), QUEUED_MESSAGES).unwrap();
    let mut flooding = subscribe(socket.local_address().unwrap());
    let mut ordinary = subscribe(socket.local_address().unwrap());
    wait_for_the_subscription(&socket, &mut ordinary);
    let is_over = AtomicBool::new(false);
    let pings = ping_frame(0).repeat(PINGS_PER_WRITE);

    let (written_pings, received) = thread::scope(|scope| {
        let flood = scope.spawn(|| {
            let mut written = 0_usize;
            while !is_over.load(Ordering::Acquire) && flooding.write_all(&pings).is_ok() {
                written += PINGS_PER_WRITE;
            }
            written
        });
        let mut received = 0_u32;
        for number in 0..PUBLISHED_MESSAGES {
            let expected = message(number);
            socket.publish(b"rawtx", expected.clone());
            let mut bytes = vec![0_u8; expected.len()];
            loop {
                ordinary.read_exact(&mut bytes).unwrap();
                if bytes != message(u32::MAX) {
                    break;
                }
            }
            assert_eq!(bytes, expected, "message {number}");
            received += 1;
        }
        is_over.store(true, Ordering::Release);
        (flood.join().unwrap(), received)
    });

    println!("{written_pings} heartbeats beside {received} messages");
    assert!(written_pings > QUEUED_MESSAGES);
    assert_eq!(received, PUBLISHED_MESSAGES);
    socket.stop();
}

/// A heartbeat that allows no silence, then one that allows any: the subscriber may then say
/// nothing for longer than the first allowed.
#[test]
fn inverse_a_later_heartbeat_lifts_the_silence_allowed_before() {
    let socket = PubSocket::bind("127.0.0.1:0".parse().unwrap(), QUEUED_MESSAGES).unwrap();
    let mut subscriber = subscribe(socket.local_address().unwrap());
    let mut frames = ping_frame(SHORTEST_TIME_TO_LIVE);
    frames.extend(ping_frame(0));
    subscriber.write_all(&frames).unwrap();
    let mut pongs = [0_u8; 14];
    subscriber.read_exact(&mut pongs).unwrap();

    thread::sleep(Duration::from_millis(500));
    wait_for_the_subscription(&socket, &mut subscriber);

    assert_eq!(pongs, *b"\x04\x05\x04PONG\x04\x05\x04PONG");
    socket.stop();
}
