//! What a stranger may take from a publisher, wherever it calls from: the places, the time and the memory have the same bounds at an
//! address of the network and at a Unix socket as on the loopback.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::tests::{
    Door, block_event, drain, greet_byte_by_byte_past_the_handshake_time, is_closed_by_the_socket,
    publish_to_all, read_message, shake_hands_then_send, subscribe, wait_until,
    wait_until_it_receives,
};
use super::zmtp::{FrameKind, GREETING_BYTES, encode_message, greeting, write_frame};
use super::*;
use crate::test_blocks::identified_genesis;

/// The longest that anything of these tests takes.
const PATIENCE: Duration = Duration::from_secs(30);

/// The address other computers call this one at, or that of the loopback when it is on no network. Nothing is sent to learn it.
fn address_on_the_network() -> IpAddr {
    let asking = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let somewhere_else = (Ipv4Addr::new(192, 0, 2, 1), 9);
    match asking.connect(somewhere_else) {
        Ok(()) => asking.local_addr().unwrap().ip(),
        Err(_no_network) => Ipv4Addr::LOCALHOST.into(),
    }
}

/// Publishes `hashblock` at `address`.
fn publishers_at(address: &str, high_water_mark: usize) -> ZmqPublishers {
    crate::test_open_files::make_room_for_many_files();
    let setting = PublisherSetting {
        topic: Topic::HashBlock,
        address: address.parse().unwrap(),
        high_water_mark,
    };
    ZmqPublishers::bind(&[setting]).unwrap()
}

/// Plays `scene` at an address of the network: what a stranger meets there is not seen from the loopback. The publisher has nothing to tell but the
/// genesis block, and is gone in a few seconds.
fn on_the_network(high_water_mark: usize, scene: impl FnOnce(&ZmqPublishers, &SocketAddr)) {
    let publishers = publishers_at("tcp://*:0", high_water_mark);
    let port = publishers
        .local_address_of(Topic::HashBlock)
        .unwrap()
        .port();
    let door = SocketAddr::new(address_on_the_network(), port);
    scene(&publishers, &door);
}

/// Plays `scene` at a Unix socket, whose file is named after `name`.
#[cfg(unix)]
fn at_a_unix_socket(
    name: &str,
    high_water_mark: usize,
    scene: impl FnOnce(&ZmqPublishers, &std::path::Path),
) {
    let path = crate::test_folders::own_folder().join(format!("zmq-{name}"));
    let publishers = publishers_at(&format!("unix:{}", path.display()), high_water_mark);
    scene(&publishers, &path);
    std::fs::remove_file(&path).unwrap();
}

fn is_served(publishers: &ZmqPublishers, subscriber: &mut TcpStream) {
    wait_until_it_receives(publishers, subscriber);
    let frames = read_message(subscriber);
    assert_eq!(frames.first(), Some(&b"hashblock".to_vec()));
}

fn a_block_reaches_its_subscriber<D: Door + ?Sized>(publishers: &ZmqPublishers, door: &D) {
    let mut subscriber = subscribe(door, b"hashblock");
    is_served(publishers, &mut subscriber);
}

#[test]
fn passing_a_block_reaches_a_subscriber_of_the_network() {
    on_the_network(DEFAULT_HIGH_WATER_MARK, a_block_reaches_its_subscriber);
}

#[cfg(unix)]
#[test]
fn passing_a_block_reaches_a_subscriber_of_a_unix_socket() {
    at_a_unix_socket(
        "news",
        DEFAULT_HIGH_WATER_MARK,
        a_block_reaches_its_subscriber,
    );
}

/// Every place taken by who says nothing, then by who greets by half, then by who shakes hands and asks for nothing: one that
/// subscribes gets in all the same.
fn the_silent_leave_their_places<D: Door + ?Sized>(publishers: &ZmqPublishers, door: &D) {
    let says_nothing = || door.call();
    let greets_by_half = || {
        let mut stranger = door.call();
        stranger
            .write_all(&greeting()[..GREETING_BYTES / 2])
            .unwrap();
        stranger
    };
    let asks_for_nothing = || shake_hands_then_send(door, None);
    let strangers: [&dyn Fn() -> TcpStream; 3] =
        [&says_nothing, &greets_by_half, &asks_for_nothing];

    for stranger in strangers {
        let in_place: Vec<TcpStream> = (0..MAX_SUBSCRIBERS).map(|_| stranger()).collect();
        let mut subscriber = subscribe(door, b"hashblock");
        is_served(publishers, &mut subscriber);
        drop(in_place);
    }
}

#[test]
fn breaking_the_silent_leave_their_places_on_the_network() {
    on_the_network(DEFAULT_HIGH_WATER_MARK, the_silent_leave_their_places);
}

#[cfg(unix)]
#[test]
fn breaking_the_silent_leave_their_places_at_a_unix_socket() {
    at_a_unix_socket(
        "silent",
        DEFAULT_HIGH_WATER_MARK,
        the_silent_leave_their_places,
    );
}

/// Subscribers that asked for a topic hold every place: one more is closed before any greeting, and they go on.
fn no_more_than_the_places_are_served<D: Door + ?Sized>(publishers: &ZmqPublishers, door: &D) {
    let socket = &publishers.notifiers[0].socket;
    let mut holders: Vec<TcpStream> = (0..MAX_SUBSCRIBERS)
        .map(|_| subscribe(door, b"hashblock"))
        .collect();
    wait_until(|| socket.subscriber_count() == MAX_SUBSCRIBERS && socket.silent_places() == 0);

    let mut one_more = door.call();

    assert!(is_closed_by_the_socket(&mut one_more));
    for holder in &mut holders {
        drain(holder);
    }
    publish_to_all(publishers, &mut holders);
    assert_eq!(socket.peak_serving_threads(), MAX_SUBSCRIBERS);
}

#[test]
fn breaking_one_more_than_the_places_is_refused_on_the_network() {
    on_the_network(DEFAULT_HIGH_WATER_MARK, no_more_than_the_places_are_served);
}

#[cfg(unix)]
#[test]
fn breaking_one_more_than_the_places_is_refused_at_a_unix_socket() {
    at_a_unix_socket(
        "places",
        DEFAULT_HIGH_WATER_MARK,
        no_more_than_the_places_are_served,
    );
}

/// The time of a handshake is one for the whole of it, and the silence that a subscriber allows itself is held to.
fn the_time_of_each_is_counted<D: Door + ?Sized>(_publishers: &ZmqPublishers, door: &D) {
    let mut slow_greeters = [door.call(), door.call()];
    let mut subscriber = subscribe(door, b"nothing");
    // A heartbeat that promises another within a tenth of a second, and none comes.
    let mut heartbeat = Vec::new();
    write_frame(&mut heartbeat, FrameKind::Command, b"\x04PING\x00\x01");

    subscriber.write_all(&heartbeat).unwrap();

    assert!(is_closed_by_the_socket(&mut subscriber));
    greet_byte_by_byte_past_the_handshake_time(&mut slow_greeters);
    for slow_greeter in &mut slow_greeters {
        assert!(is_closed_by_the_socket(slow_greeter));
    }
}

#[test]
fn breaking_the_slow_and_the_silent_are_left_in_time_on_the_network() {
    on_the_network(DEFAULT_HIGH_WATER_MARK, the_time_of_each_is_counted);
}

#[cfg(unix)]
#[test]
fn breaking_the_slow_and_the_silent_are_left_in_time_at_a_unix_socket() {
    at_a_unix_socket("time", DEFAULT_HIGH_WATER_MARK, the_time_of_each_is_counted);
}

/// The high-water mark of the tests of a subscriber that reads nothing.
const LOW_MARK: usize = 2;
/// How many messages it is sent, each larger than what the system keeps for a connection.
const SENT_WHILE_IT_READS_NOTHING: usize = 40;
const LARGE_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// How many large messages `subscriber` finds once it reads, up to the small one that ends them.
fn large_messages_found(subscriber: &mut TcpStream) -> usize {
    subscriber.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut found = 0;
    while read_message(subscriber)
        .get(1)
        .is_some_and(|body| !body.is_empty())
    {
        found += 1;
    }
    found
}

/// Who reads nothing holds up nobody, and the node keeps no more for it than its mark: the message being written and those that
/// wait. The rest is lost to it alone.
fn who_reads_nothing_is_kept_little<D: Door + ?Sized>(publishers: &ZmqPublishers, door: &D) {
    let socket = &publishers.notifiers[0].socket;
    let mut late = subscribe(door, b"hashblock");
    is_served(publishers, &mut late);
    drain(&mut late);
    let large = encode_message(&[b"hashblock", &vec![7; LARGE_MESSAGE_BYTES]]);
    let (sent, all_sent) = mpsc::channel();

    thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..SENT_WHILE_IT_READS_NOTHING {
                socket.publish(b"hashblock", large.clone());
            }
            sent.send(()).unwrap();
        });
        all_sent.recv_timeout(PATIENCE).unwrap();
    });
    // Until there is room for it: the queue is full, and the subscriber reads only now.
    let last = encode_message(&[b"hashblock", b""]);
    let reading = thread::spawn(move || large_messages_found(&mut late));
    while !reading.is_finished() {
        socket.publish(b"hashblock", last.clone());
        thread::sleep(Duration::from_millis(5));
    }

    let kept = reading.join().unwrap();
    assert!((1..=LOW_MARK + 1).contains(&kept), "{kept} messages kept");
}

#[test]
fn breaking_who_reads_nothing_is_kept_little_on_the_network() {
    on_the_network(LOW_MARK, who_reads_nothing_is_kept_little);
}

#[cfg(unix)]
#[test]
fn breaking_who_reads_nothing_is_kept_little_at_a_unix_socket() {
    at_a_unix_socket("late", LOW_MARK, who_reads_nothing_is_kept_little);
}

/// Without a mark, one that is late loses nothing.
#[test]
fn neutral_without_a_mark_who_is_late_finds_every_message() {
    on_the_network(NO_MARK, |publishers, address| {
        let socket = &publishers.notifiers[0].socket;
        let mut late = subscribe(address, b"hashblock");
        is_served(publishers, &mut late);
        drain(&mut late);
        let large = encode_message(&[b"hashblock", &vec![7; LARGE_MESSAGE_BYTES / 8]]);

        for _ in 0..SENT_WHILE_IT_READS_NOTHING {
            socket.publish(b"hashblock", large.clone());
        }
        socket.publish(b"hashblock", encode_message(&[b"hashblock", b""]));

        let found = large_messages_found(&mut late);
        assert_eq!(found, SENT_WHILE_IT_READS_NOTHING);
    });
}

/// Two topics at one address, whose subscriber hears both on one connection, in order.
fn two_topics_share_their_address<D: Door + ?Sized>(
    address: &str,
    door: impl FnOnce(&ZmqPublishers) -> Box<D>,
) {
    let settings = [Topic::HashBlock, Topic::Sequence].map(|topic| PublisherSetting {
        topic,
        address: address.parse().unwrap(),
        high_water_mark: DEFAULT_HIGH_WATER_MARK,
    });
    let publishers = ZmqPublishers::bind(&settings).unwrap();
    let mut subscriber = subscribe(&*door(&publishers), b"");
    wait_until_it_receives(&publishers, &mut subscriber);
    drain(&mut subscriber);
    let genesis = identified_genesis();

    publishers.block_connected(&block_event(&genesis));
    publishers.tip_updated(&block_event(&genesis), DownloadState::Following);

    let topics = [(); 2].map(|()| read_message(&mut subscriber).swap_remove(0));
    assert_eq!(topics, [b"sequence".to_vec(), b"hashblock".to_vec()]);
}

#[test]
fn derived_two_topics_share_the_port_they_name() {
    two_topics_share_their_address("tcp://127.0.0.1:0", |publishers| {
        Box::new(publishers.local_address_of(Topic::Sequence).unwrap())
    });
}

#[cfg(unix)]
#[test]
fn derived_two_topics_share_the_unix_socket_they_name() {
    let path = crate::test_folders::own_folder().join("zmq-shared");

    two_topics_share_their_address(&format!("unix:{}", path.display()), |_| {
        path.clone().into_boxed_path()
    });

    std::fs::remove_file(&path).unwrap();
}
