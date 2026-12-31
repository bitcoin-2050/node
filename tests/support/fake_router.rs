//! A router of I2P for the tests: it speaks as the bridge of one (SAM 3.1), keeps what it was asked, and leads each address to the place that the test
//! gave it.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050::i2p::I2pAddress;
use bitcoin2050::wallet::hashes::sha256;

/// The bytes of the public part of a destination of the usual kind.
const PUBLIC_BYTES: usize = 391;
/// With its private keys.
const PRIVATE_BYTES: usize = 679;
/// Where the kind of the certificate is, then its length on two bytes, then what it says.
const CERTIFICATE_AT: usize = 384;
const CERTIFICATE: [u8; 7] = [5, 0, 4, 0, 7, 0, 0];

/// The keys of a destination, told apart by `seed`: enough for a node, which reads none of them.
pub(crate) fn private_destination(seed: u8) -> Vec<u8> {
    let mut bytes = vec![seed; PRIVATE_BYTES];
    bytes[CERTIFICATE_AT..PUBLIC_BYTES].copy_from_slice(&CERTIFICATE);
    bytes
}

/// The address of the destination of `seed`.
pub(crate) fn address_of(seed: u8) -> I2pAddress {
    I2pAddress::from_hash(sha256(&private_destination(seed)[..PUBLIC_BYTES]))
}

fn router_text(bytes: &[u8]) -> String {
    let usual = bitcoin2050::rpc::json::base64_string(bytes);
    usual.replace('+', "-").replace('/', "~")
}

/// The destination that the router draws for a node that others may call.
pub(crate) const DRAWN_FOR_A_NODE: u8 = 1;
/// The destination that it draws for each session that lasts no longer than its peer.
pub(crate) const DRAWN_FOR_A_SESSION: u8 = 2;

struct Shared {
    questions: Mutex<Vec<String>>,
    /// Where each address leads, with the seed of its destination.
    places: HashMap<String, (u8, SocketAddr)>,
    /// The connections of a node that waits for the next peer that calls it.
    waits_for_a_peer: Sender<TcpStream>,
    waiting: Mutex<Receiver<TcpStream>>,
}

/// The router, listening until the test ends.
pub(crate) struct FakeRouter {
    pub(crate) address: SocketAddr,
    shared: Arc<Shared>,
}

impl FakeRouter {
    /// A router that leads the destination of each seed to its address, and that of a node which waits for its peers to it. It does not know the others.
    pub(crate) fn leading_to(places: &[(u8, SocketAddr)]) -> FakeRouter {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let (waits_for_a_peer, waiting) = mpsc::channel();
        let mut shared = Shared {
            questions: Mutex::default(),
            places: HashMap::new(),
            waits_for_a_peer,
            waiting: Mutex::new(waiting),
        };
        for (seed, place) in places {
            let name = address_of(*seed).to_string();
            shared.places.insert(name, (*seed, *place));
        }
        let shared = Arc::new(shared);
        let served = Arc::clone(&shared);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let served = Arc::clone(&served);
                thread::spawn(move || serve(stream, &served));
            }
        });
        FakeRouter { address, shared }
    }

    /// Every question so far, in the order they were read.
    pub(crate) fn questions(&self) -> Vec<String> {
        self.shared.questions.lock().unwrap().clone()
    }

    /// The questions that begin with `start`, once there are `count` of them.
    pub(crate) fn wait_for(&self, start: &str, count: usize, patience: Duration) -> Vec<String> {
        let started = Instant::now();
        loop {
            let mut questions = self.questions();
            questions.retain(|question| question.starts_with(start));
            if questions.len() >= count {
                return questions;
            }
            assert!(started.elapsed() < patience, "{:?}", self.questions());
            thread::sleep(Duration::from_millis(20));
        }
    }
}

/// One connection of a node: questions, until one gives the connection to a peer.
fn serve(stream: TcpStream, shared: &Shared) {
    let mut lines = BufReader::with_capacity(1, stream.try_clone().unwrap());
    loop {
        let mut question = String::new();
        if lines.read_line(&mut question).unwrap_or(0) == 0 {
            return;
        }
        let question = question.trim_end().to_owned();
        shared.questions.lock().unwrap().push(question.clone());
        if question.starts_with("STREAM ACCEPT") {
            say(&stream, "STREAM STATUS RESULT=OK");
            shared.waits_for_a_peer.send(stream).ok();
            return;
        }
        if question.starts_with("STREAM CONNECT") {
            lead_to_a_peer(&stream, &question, shared);
            return;
        }
        say(&stream, &answer_to(&question, shared));
    }
}

/// What the router says to a question that gives no connection.
fn answer_to(question: &str, shared: &Shared) -> String {
    if question.starts_with("HELLO") {
        return "HELLO REPLY RESULT=OK VERSION=3.1".to_owned();
    }
    if question.starts_with("DEST GENERATE") {
        let keys = router_text(&private_destination(DRAWN_FOR_A_NODE));
        return format!("DEST REPLY PUB=x PRIV={keys}");
    }
    if question.starts_with("SESSION CREATE") {
        let keys = router_text(&private_destination(DRAWN_FOR_A_SESSION));
        return format!("SESSION STATUS RESULT=OK DESTINATION={keys}");
    }
    let name = value_in(question, "NAME=");
    let known = shared.places.get(&name).map(|(seed, _)| *seed);
    let waiting = (name == address_of(DRAWN_FOR_A_NODE).to_string()).then_some(DRAWN_FOR_A_NODE);
    match known.or(waiting) {
        Some(seed) => {
            let destination = public_text(seed);
            format!("NAMING REPLY RESULT=OK NAME={name} VALUE={destination}")
        }
        None => format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}"),
    }
}

/// What `question` gives for `key`, `=` included.
pub(crate) fn value_in(question: &str, key: &str) -> String {
    let mut words = question.split(' ');
    let value = words.find_map(|word| word.strip_prefix(key));
    value.unwrap().to_owned()
}

fn public_text(seed: u8) -> String {
    router_text(&private_destination(seed)[..PUBLIC_BYTES])
}

fn lead_to_a_peer(node: &TcpStream, question: &str, shared: &Shared) {
    let destination = value_in(question, "DESTINATION=");
    let mut places = shared.places.values();
    let known = places.find(|(seed, _)| public_text(*seed) == destination);
    let peer = match known {
        Some((_, place)) => TcpStream::connect(place).ok(),
        None => shared.waiting.lock().unwrap().recv().ok(),
    };
    let Some(peer) = peer else {
        say(node, "STREAM STATUS RESULT=CANT_REACH_PEER");
        return;
    };
    if known.is_none() {
        say(
            &peer,
            &format!("{} FROM_PORT=0 TO_PORT=0", public_text(DRAWN_FOR_A_SESSION)),
        );
    }
    say(node, "STREAM STATUS RESULT=OK");
    carry_both_ways(node, &peer);
}

fn say(mut stream: &TcpStream, answer: &str) {
    stream.write_all(format!("{answer}\n").as_bytes()).ok();
}

fn carry_both_ways(node: &TcpStream, peer: &TcpStream) {
    thread::scope(|scope| {
        scope.spawn(|| carry(node, peer));
        carry(peer, node);
    });
}

fn carry(mut giver: &TcpStream, mut taker: &TcpStream) {
    let mut bytes = [0; 4_096];
    while let Ok(count @ 1..) = giver.read(&mut bytes) {
        if taker.write_all(&bytes[..count]).is_err() {
            break;
        }
    }
    taker.shutdown(std::net::Shutdown::Both).ok();
}
