//! A subscriber that leaves gives its thread back. Alone in its file: the count is the process's.

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use bitcoin2050::connection_threads::{ConnectionThread, running_count};
use bitcoin2050::zmq::socket::{MAX_SUBSCRIBERS, PubSocket};
use bitcoin2050_zmtp::{FrameKind, GREETING_BYTES, encode_message, greeting, write_frame};

const WITHIN: Duration = Duration::from_secs(30);
/// More than the two ends of a loopback connection hold for a client that reads nothing.
const UNREAD_BODY_BYTES: usize = 2 * 1024 * 1024;

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < WITHIN, "never: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A subscriber to everything, past its handshake, which reads nothing more.
fn subscribe(address: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(&greeting()).unwrap();
    let mut publisher_greeting = [0_u8; GREETING_BYTES];
    stream.read_exact(&mut publisher_greeting).unwrap();
    let mut ready = vec![5];
    ready.extend_from_slice(b"READY");
    ready.push(11);
    ready.extend_from_slice(b"Socket-Type");
    ready.extend_from_slice(&3_u32.to_be_bytes());
    ready.extend_from_slice(b"SUB");
    let mut frames = Vec::new();
    write_frame(&mut frames, FrameKind::Command, &ready);
    // ZMTP 3.0's subscription to every topic: one byte, 1, then no prefix.
    write_frame(&mut frames, FrameKind::LastMessagePart, &[1]);
    stream.write_all(&frames).unwrap();
    stream
}

/// A subscriber that stops sending, and no longer reads, gives its place back.
#[test]
fn breaking_a_subscriber_that_left_its_place_keeps_no_thread() {
    let socket = PubSocket::bind("127.0.0.1:0".parse().unwrap(), 1_000).unwrap();
    let rounds = MAX_SUBSCRIBERS + 6;
    let mut clients = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let client = subscribe(socket.local_address().unwrap());
        wait_until("the subscriber is served", || {
            socket.subscriber_count() == 1
        });
        // The subscription arrives after the handshake: the message is published until it is on its
        // way, which a first byte to read shows.
        client.set_nonblocking(true).unwrap();
        wait_until("a message is on its way", || {
            socket.publish(
                b"rawblock",
                encode_message(&[b"rawblock", &vec![0x55; UNREAD_BODY_BYTES], &[0; 4]]),
            );
            let mut past_ready = [0_u8; 256];
            client.peek(&mut past_ready).is_ok_and(|count| count == 256)
        });
        client.shutdown(Shutdown::Write).unwrap();
        wait_until("the place is given back", || socket.subscriber_count() == 0);
        clients.push(client);
    }

    // A thread kept would be there for ever: its client is still connected, and reads nothing.
    wait_until("every thread has ended", || {
        running_count(ConnectionThread::ZmqSubscriber) == 0
    });
    assert_eq!(clients.len(), rounds);
}
