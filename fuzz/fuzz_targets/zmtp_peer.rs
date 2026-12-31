//! `zmq::zmtp`, what a ZMQ subscriber sends the node's PUB socket, on any bytes: the greeting, then
//! frames, each a `READY` command, a subscription or a heartbeat.

#![no_main]

use bitcoin2050::zmq::zmtp::{
    FrameKind, FrameReader, GREETING_BYTES, Ping, SocketType, Subscription, check_peer_ready,
    parse_greeting, write_frame,
};
use libfuzzer_sys::fuzz_target;

/// The bound the reader is given: small, so that a frame of the input can pass it.
const MAX_BODY_BYTES: usize = 1_024;
const FRAME_KINDS: [FrameKind; 3] = [
    FrameKind::MessagePart,
    FrameKind::LastMessagePart,
    FrameKind::Command,
];

fuzz_target!(|data: &[u8]| {
    if let Some(greeting) = data.first_chunk::<GREETING_BYTES>() {
        let _verdict = parse_greeting(greeting);
    }
    read_every_frame(data);
    for kind in FRAME_KINDS {
        read_as_the_node_reads(kind, data);
        written_frames_read_back(kind, data);
    }
});

/// The frames of `bytes`, as the subscriber's stream gives them, up to the end or a refusal.
fn read_every_frame(bytes: &[u8]) {
    let mut frames = FrameReader::new(bytes, MAX_BODY_BYTES);
    while let Ok(Some(frame)) = frames.next_frame() {
        assert!(frame.body.len() <= MAX_BODY_BYTES);
        read_as_the_node_reads(frame.kind, frame.body);
    }
}

fn read_as_the_node_reads(kind: FrameKind, body: &[u8]) {
    let _ready = check_peer_ready(body, SocketType::Pub);
    let _subscription = Subscription::parse(kind, body);
    if let Ok(Some(ping)) = Ping::parse(kind, body) {
        let pong = ping.pong();
        let mut frames = FrameReader::new(pong.as_slice(), MAX_BODY_BYTES);
        assert!(matches!(frames.next_frame(), Ok(Some(_))));
    }
}

fn written_frames_read_back(kind: FrameKind, data: &[u8]) {
    let body = data.get(..MAX_BODY_BYTES).unwrap_or(data);
    let mut written = Vec::new();
    write_frame(&mut written, kind, body);
    let mut frames = FrameReader::new(written.as_slice(), MAX_BODY_BYTES);
    let read_back = frames.next_frame();
    let is_the_same = matches!(
        &read_back,
        Ok(Some(frame)) if frame.kind == kind && frame.body == body
    );
    assert!(is_the_same, "{read_back:?}");
}
