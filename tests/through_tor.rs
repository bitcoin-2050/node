//! The program reached through Tor: a fake Tor gives it its onion service and the way to the
//! others, and the peers that come by it learn nothing else.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/daemon.rs"]
mod daemon;
#[path = "support/fake_control_port.rs"]
mod fake_control_port;
#[path = "support/fake_proxy.rs"]
mod fake_proxy;
#[path = "support/rpc_client.rs"]
mod rpc_client;
#[path = "support/telling_node.rs"]
mod telling_node;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin2050::address::{GossipedAddress, NetworkAddress};
use bitcoin2050::chain::ChainName;
use bitcoin2050::clock::Instant;
use bitcoin2050::handshake::{REQUIRED_PEER_SERVICES, node_version_message_offering};
use bitcoin2050::peer::{PeerLink, PeerMessage, TransportChoice};
use bitcoin2050::peers_file::{PEERS_FILE_NAME, write_peers_file};
use bitcoin2050_block_files::NetworkMagic;
use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage, VersionMessage};
use bitcoin2050_p2p::network::Network;
use daemon::Daemon;
use daemon::local_ports::{two_unused_local_ports, unused_local_port};
use daemon::test_folders;
use fake_control_port::{Authentication, FakeControlPort, FakeTor, SERVICE_ID, SERVICE_KEY};
use fake_proxy::FakeProxy;
use serde_json::{Value, json};
use telling_node::TellingNode;

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a test watches for what must not happen.
const WATCH: Duration = Duration::from_secs(1);
const OTHER_ONION: &str = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp3kead.onion:18444";
const EXTERNAL_IP: &str = "203.0.114.7";

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// Waits until the log of `daemon` holds `text`.
fn wait_for_line(daemon: &Daemon, text: &str) {
    let deadline = Instant::now() + WITHIN;
    while !daemon.log().contains(text) {
        assert!(
            Instant::now() < deadline,
            "no line has {text:?}: {}",
            daemon.log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The peers of `daemon`, a moment after they have heard from it: it lists them once both have spoken.
fn peers_once_there_are(daemon: &mut Daemon, count: usize) -> Vec<Value> {
    let deadline = Instant::now() + WITHIN;
    loop {
        let peers = daemon.expect("getpeerinfo", &json!([]));
        let peers = peers.as_array().unwrap();
        if peers.len() >= count {
            return peers.clone();
        }
        assert!(Instant::now() < deadline, "{peers:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A peer that connects to the node at an address, as one of the Internet does, or as Tor does for
/// one of its own.
struct Visitor {
    link: PeerLink,
    /// What the node said of itself, and of the visitor.
    node_version: VersionMessage,
}

impl Visitor {
    fn calling(address: SocketAddr) -> Visitor {
        let mut link = PeerLink::connect_with(
            address,
            Network::Regtest,
            WITHIN,
            TransportChoice::V1Plaintext,
        )
        .unwrap();
        let version = node_version_message_offering(address, 0, REQUIRED_PEER_SERVICES).unwrap();
        link.send(&NetworkMessage::Version(version)).unwrap();
        let deadline = Instant::now() + WITHIN;
        let mut node_version = None;
        loop {
            match link.receive_before(deadline).unwrap().unwrap() {
                PeerMessage::Decoded(NetworkMessage::Version(received)) => {
                    node_version = Some(received);
                    link.send(&NetworkMessage::SendAddrV2).unwrap();
                    link.send(&NetworkMessage::Verack).unwrap();
                }
                PeerMessage::Decoded(NetworkMessage::Verack) => break,
                _ => {}
            }
        }
        let node_version = node_version.unwrap();
        Visitor { link, node_version }
    }

    /// The addresses the node tells within `patience`, once asked, up to the first message.
    fn addresses_told_within(&mut self, patience: Duration) -> Vec<GossipedAddress> {
        let command = CommandName::from_text("getaddr").unwrap();
        let payload = Vec::new();
        self.link
            .send(&NetworkMessage::Unknown(MessageFrame { command, payload }))
            .unwrap();
        let deadline = Instant::now() + patience;
        while Instant::now() < deadline {
            let look = Instant::now() + Duration::from_millis(100);
            self.link.receive_before(look).unwrap();
            let told = self.link.take_gossiped_addresses();
            if !told.is_empty() {
                return told;
            }
        }
        Vec::new()
    }
}

fn is_onion_service(address: &NetworkAddress) -> bool {
    matches!(address, NetworkAddress::Other { network_id: 4, .. })
}

/// Without a word about Tor but where its control port is, the node gets its service, which leads
/// to the port after its own on this machine alone, and keeps its key among its data.
#[test]
fn passing_a_node_that_listens_gets_its_onion_service() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let (port, onion_port) = two_unused_local_ports();

    let daemon = Daemon::start_on_every_interface(
        "gets-its-service",
        &[
            "-listen=1",
            &format!("-port={port}"),
            &format!("-torcontrol={}", tor.address),
        ],
    );

    let is_asked = |commands: &[String]| {
        commands
            .iter()
            .any(|command| command.starts_with("ADD_ONION"))
    };
    assert!(tor.wait_for(WITHIN, is_asked));
    let expected =
        format!("ADD_ONION NEW:ED25519-V3 PoWDefensesEnabled=1 Port=18444,127.0.0.1:{onion_port}");
    assert_eq!(tor.services_asked(), [expected]);
    let key_file = daemon.directory.join("regtest/onion_v3_private_key");
    let started = Instant::now();
    while !key_file.exists() && started.elapsed() < WITHIN {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(std::fs::read_to_string(key_file).unwrap(), SERVICE_KEY);
    // The key is written first, and the address said just after.
    let address = format!("{SERVICE_ID}.onion:18444");
    while !daemon.log().contains(&address) && started.elapsed() < WITHIN {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(daemon.log().contains(&address));
}

/// Starts a node beside `tor`, has Tor leave once it gave the service, and waits until the node has given it back its key: what the log then says.
fn log_once_the_key_is_given_back(name: &str, tor: &FakeControlPort) -> String {
    let (port, onion_port) = two_unused_local_ports();
    let options = [
        "-listen=1",
        &format!("-bind=127.0.0.1:{port}"),
        &format!("-bind=127.0.0.1:{onion_port}=onion"),
        &format!("-torcontrol={}", tor.address),
    ];
    let daemon = Daemon::start_with(name, &options);
    let published = format!("Got tor service ID {SERVICE_ID}");
    wait_for_line(&daemon, &published);
    let before = daemon.log();
    assert!(!before.contains("asks for no proof"), "{before}");

    tor.leave();

    let is_given_back = |commands: &[String]| {
        let given = |command: &String| command.contains(SERVICE_KEY);
        commands.iter().any(given)
    };
    assert!(tor.wait_for(WITHIN, is_given_back));
    let deadline = Instant::now() + WITHIN;
    while daemon.log().matches(&published).count() < 2 {
        assert!(Instant::now() < deadline, "{}", daemon.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    daemon.log()
}

/// Whoever answers in the place of a Tor that asks for no proof gets the key of the service: the operator is told of it, once each time it is given.
#[test]
fn breaking_a_key_given_to_a_tor_that_asks_for_no_proof_is_told() {
    let tor = FakeControlPort::answering_as(FakeTor::default());

    let log = log_once_the_key_is_given_back("no-proof", &tor);

    let told = format!(
        "tor: {} asks for no proof, and is given the private key of the onion service",
        tor.address
    );
    assert_eq!(log.matches(&told).count(), 1, "{log}");
    assert!(log.contains("put CookieAuthentication 1 in the torrc of Tor"));
    assert!(!log.contains(SERVICE_KEY), "{log}");
}

/// By the cookie, each side proves itself to the other: there is nothing to tell.
#[test]
fn neutral_a_tor_that_knows_the_cookie_is_given_the_key_without_a_word() {
    let cookie_file = test_folders::own_folder().join(format!("tor-cookie-{}", std::process::id()));
    std::fs::write(&cookie_file, [0x5a; 32]).unwrap();
    let tor = FakeControlPort::answering_as(FakeTor {
        authentication: Authentication::Cookie(cookie_file.clone()),
        ..FakeTor::default()
    });

    let log = log_once_the_key_is_given_back("proof", &tor);

    std::fs::remove_file(&cookie_file).unwrap();
    assert!(!log.contains("asks for no proof"), "{log}");
}

/// Each peer is told the address that suits the way it came: one of Tor, the onion service alone,
/// and nothing of where the node is; one of the Internet, never the onion service.
#[test]
fn passing_each_peer_is_told_the_address_of_its_own_network() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let (port, onion_port) = two_unused_local_ports();
    let mut daemon = Daemon::start_with(
        "told-its-own",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{port}"),
            &format!("-bind=127.0.0.1:{onion_port}=onion"),
            &format!("-torcontrol={}", tor.address),
            &format!("-externalip={EXTERNAL_IP}"),
            "-advertise-address=1",
        ],
    );
    // Out of the initial download, before which a node tells nobody where it is.
    daemon.expect("createwallet", &json!(["miner"]));
    let reward_address = daemon.expect("getnewaddress", &json!([]));
    daemon.expect("generatetoaddress", &json!([1, reward_address]));

    let mut through_tor = Visitor::calling(local(onion_port));
    let mut direct = Visitor::calling(local(port));

    let told_through_tor = through_tor.addresses_told_within(WITHIN);
    let told_directly = direct.addresses_told_within(WITHIN);
    assert_eq!(told_through_tor.len(), 1);
    assert!(is_onion_service(&told_through_tor[0].address));
    assert_eq!(told_through_tor[0].port, 18_444);
    let expected = NetworkAddress::Ipv4(EXTERNAL_IP.parse().unwrap());
    assert_eq!(told_directly.len(), 1);
    assert_eq!(told_directly[0].address, expected);
    assert!(
        through_tor
            .node_version
            .receiver
            .ip_address
            .is_unspecified()
    );
    let peers = peers_once_there_are(&mut daemon, 2);
    assert_eq!(peers[0]["network"], "onion");
    assert_eq!(peers[1]["network"], "not_publicly_routable");
    let info = daemon.expect("getnetworkinfo", &json!([]));
    let own_addresses = info["localaddresses"].as_array().unwrap();
    let hosts: Vec<&str> = own_addresses
        .iter()
        .map(|own| own["address"].as_str().unwrap())
        .collect();
    assert_eq!(hosts, [EXTERNAL_IP, &format!("{SERVICE_ID}.onion")]);
    assert_eq!(info["networks"][2]["reachable"], true);
    assert_eq!(info["networks"][2]["proxy"], "127.0.0.1:9050");
}

/// Enough addresses for two draws among them never to be the same by chance.
const KNOWN_ADDRESSES: u8 = 200;
const FIRST_SEEN_SECONDS_AGO: u64 = 24 * 60 * 60;

/// Addresses of the Internet, each last seen at a second of its own.
fn addresses_seen_in_turn() -> Vec<GossipedAddress> {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let first_seen = u32::try_from(since_epoch.as_secs() - FIRST_SEEN_SECONDS_AGO).unwrap();
    let mut addresses = Vec::new();
    for index in 0..KNOWN_ADDRESSES {
        addresses.push(GossipedAddress {
            time_seconds: first_seen + u32::from(index),
            services: REQUIRED_PEER_SERVICES,
            address: NetworkAddress::Ipv4(Ipv4Addr::new(11, index, 0, 1)),
            port: 18_444,
        });
    }
    addresses
}

/// Whoever asks for addresses on both sides gets two draws, in which nothing says that one node
/// gave them: neither the same addresses, nor the second at which the node last stopped.
#[test]
fn breaking_the_addresses_told_do_not_tie_the_onion_service_to_the_address() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let (port, onion_port) = two_unused_local_ports();
    let arguments = [
        "-listen=1",
        "-connect=0",
        &format!("-bind=127.0.0.1:{port}"),
        &format!("-bind=127.0.0.1:{onion_port}=onion"),
        &format!("-torcontrol={}", tor.address),
    ];
    let known = addresses_seen_in_turn();
    let mut daemon = Daemon::start_with("two-draws", &arguments);
    let peers_file = daemon.directory.join("regtest").join(PEERS_FILE_NAME);
    daemon.restart_after(&arguments, || {
        write_peers_file(&peers_file, NetworkMagic::REGTEST, &known).unwrap();
    });
    // The addresses go through one more stop: the node writes them itself, then reads them.
    daemon.restart(&arguments);

    let told_through_tor = Visitor::calling(local(onion_port)).addresses_told_within(WITHIN);
    let told_directly = Visitor::calling(local(port)).addresses_told_within(WITHIN);

    for told in [&told_through_tor, &told_directly] {
        assert_ne!(told.len(), 0);
        assert!(told.iter().all(|address| known.contains(address)));
    }
    let hosts_of = |told: &[GossipedAddress]| -> HashSet<NetworkAddress> {
        told.iter().map(|told| told.address.clone()).collect()
    };
    assert_ne!(hosts_of(&told_through_tor), hosts_of(&told_directly));
}

/// The page the measures are given on, asked as a program that watches the node asks it.
fn page_of_measures(address: SocketAddr) -> String {
    let mut client = TcpStream::connect(address).unwrap();
    client.set_read_timeout(Some(WITHIN)).unwrap();
    client
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut page = String::new();
    client.read_to_string(&mut page).unwrap();
    page
}

/// The words that would tell a hidden node from another on the page of its measures.
const TELLING_WORDS: [&str; 8] = [
    "onion", "tor", "proxy", "socks", "ipv4", "ipv6", "i2p", "cjdns",
];

/// The measures of a hidden node count its peers, and tell nothing of where they are, nor of the
/// service that leads to it; the proxy is never asked for them.
#[test]
fn breaking_the_measures_tell_nothing_of_a_hidden_node() {
    let proxy = FakeProxy::leading_nowhere();
    let tor = FakeControlPort::answering_as(FakeTor {
        proxies: format!("\"{}\"", proxy.address),
        ..FakeTor::default()
    });
    let (onion_port, measures_port) = two_unused_local_ports();
    let mut daemon = Daemon::start_with(
        "hidden-measures",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{onion_port}=onion"),
            &format!("-proxy={}", proxy.address),
            "-onlynet=onion",
            &format!("-torcontrol={}", tor.address),
            &format!("-metricsbind=127.0.0.1:{measures_port}"),
        ],
    );
    let _visitor = Visitor::calling(local(onion_port));
    let started = Instant::now();
    while started.elapsed() < WITHIN {
        let info = daemon.expect("getnetworkinfo", &json!([]));
        if info["localaddresses"][0]["address"] == format!("{SERVICE_ID}.onion") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let page = page_of_measures(local(measures_port));

    assert!(
        page.contains("bitcoin2050_peers{direction=\"inbound\"} 1\n"),
        "{page}"
    );
    let lower_case = page.to_lowercase();
    let words: Vec<&str> = lower_case
        .split(|letter: char| !letter.is_ascii_alphanumeric())
        .collect();
    for telling in TELLING_WORDS {
        assert!(!words.contains(&telling), "`{telling}` in {page}");
    }
    assert!(!page.contains(SERVICE_ID));
    assert!(!page.contains("127.0.0.1"));
    assert_eq!(proxy.hosts(), Vec::<String>::new());
}

/// Options that cannot go together stop the program, with the reason.
#[test]
fn breaking_an_onion_service_without_listening_is_refused() {
    let cases = [
        (
            vec!["-listen=0", "-listenonion=1"],
            "Cannot set -listen=0 together with -listenonion=1",
        ),
        (
            vec!["-torcontrol=127.0.0.1:0", "-listenonion=1"],
            "Invalid port specified in -torcontrol: '127.0.0.1:0'",
        ),
        (
            vec!["-onlynet=onion", "-listenonion=0"],
            "Outbound connections restricted to Tor (-onlynet=onion) but the proxy for reaching the Tor network is not provided: none of -proxy, -onion or -listenonion is given",
        ),
    ];
    for (arguments, reason) in cases {
        let refused = Command::new(env!("CARGO_BIN_EXE_bitcoin2050d"))
            .arg("-natpmp=0")
            .arg("-regtest")
            .arg(format!("-datadir={}", test_folders::own_folder().display()))
            .args(&arguments)
            .output()
            .unwrap();
        let errors = String::from_utf8(refused.stderr).unwrap();
        assert_eq!(refused.status.code(), Some(1), "{arguments:?}");
        assert!(errors.contains(&format!("Error: {reason}")), "{errors}");
    }
}

/// Without a Tor, the node is as one told not to look for any, but for a line of its log.
#[test]
fn neutral_without_a_tor_only_a_line_of_the_log_tells_of_it() {
    let nowhere = local(unused_local_port());
    let (first_port, _) = two_unused_local_ports();
    let (second_port, _) = two_unused_local_ports();
    let mut looking = Daemon::start_with(
        "looks-for-tor",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{first_port}"),
            &format!("-torcontrol={nowhere}"),
        ],
    );
    let mut told_not_to = Daemon::start_with(
        "told-not-to",
        &["-listen=1", &format!("-bind=127.0.0.1:{second_port}")],
    );
    std::thread::sleep(WATCH + WATCH);

    for method in ["getnetworkinfo", "getpeerinfo", "getaddrmaninfo"] {
        let mut answers = [&mut looking, &mut told_not_to].map(|daemon| {
            let mut answer = daemon.expect(method, &json!([]));
            // They fill with time, whatever the options.
            if let Some(fields) = answer.as_object_mut() {
                fields.remove("inv_buckets");
            }
            answer
        });
        let expected = std::mem::take(&mut answers[0]);
        assert_eq!(answers[1], expected, "{method}");
    }
    let line = format!("tor: no control port at {nowhere}");
    assert_eq!(looking.log().matches(&line).count(), 1);
    assert!(!told_not_to.log().contains("tor: "));
    Visitor::calling(local(first_port));
}

/// The way to the other onion services comes from Tor itself: a node kept to Tor needs no other
/// option, and one kept to the Internet dials none all the same.
#[test]
fn inverse_tor_says_the_way_to_the_other_onion_services() {
    let addresses = [GossipedAddress {
        time_seconds: 1_798_000_000,
        services: REQUIRED_PEER_SERVICES,
        address: NetworkAddress::Ipv4(Ipv4Addr::new(11, 1, 0, 1)),
        port: 18_444,
    }];
    let node = TellingNode::telling(ChainName::Regtest, &addresses);
    let proxy = FakeProxy::leading_to(&[(OTHER_ONION, node.address)]);
    let tor = FakeControlPort::answering_as(FakeTor {
        proxies: format!("\"{}\"", proxy.address),
        ..FakeTor::default()
    });
    let (port, _) = two_unused_local_ports();
    let mut daemon = Daemon::start_with(
        "way-from-tor",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{port}"),
            &format!("-torcontrol={}", tor.address),
            "-onlynet=onion",
            &format!("-addnode={OTHER_ONION}"),
        ],
    );

    node.next_version();

    let peers = peers_once_there_are(&mut daemon, 1);
    assert_eq!(peers[0]["addr"], OTHER_ONION);
    assert!(proxy.hosts().iter().all(|host| host == OTHER_ONION));
    for request in proxy.requests() {
        assert!(request.credentials.is_some());
    }
}

/// The only seed node of a node kept to Tor waits for Tor: asked before the way is known, it would
/// be lost, and the node would find nobody.
#[test]
fn derived_a_seed_node_of_tor_waits_for_a_tor_that_starts_late() {
    let node = TellingNode::serving(ChainName::Regtest);
    let proxy = FakeProxy::leading_to(&[(OTHER_ONION, node.address)]);
    let control = local(unused_local_port());
    let daemon = Daemon::start_with(
        "seed-waits-for-tor",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{}", unused_local_port()),
            &format!("-torcontrol={control}"),
            "-onlynet=onion",
            &format!("-seednode={OTHER_ONION}"),
            "-debug=tor",
        ],
    );
    wait_for_line(&daemon, "no Tor at ");
    let start = daemon.log();
    assert!(start.contains("peers picked on: none, until Tor says the way"));
    assert!(!start.contains("adding seednode"), "{start}");

    let _tor = FakeControlPort::listening_on(
        TcpListener::bind(control).unwrap(),
        FakeTor {
            proxies: format!("\"{}\"", proxy.address),
            ..FakeTor::default()
        },
    );

    node.next_version();
    assert!(proxy.hosts().iter().all(|host| host == OTHER_ONION));
}

/// `-bind=…=onion` keeps the address for Tor, and the service leads there.
#[test]
fn derived_the_address_kept_for_tor_is_the_one_the_operator_binds() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let (port, onion_port) = two_unused_local_ports();
    let _daemon = Daemon::start_with(
        "bound-for-tor",
        &[
            "-listen=1",
            &format!("-bind=127.0.0.1:{port}"),
            &format!("-bind=127.0.0.1:{onion_port}=onion"),
            &format!("-torcontrol={}", tor.address),
        ],
    );

    assert!(tor.wait_for(WITHIN, |commands| commands.len() >= 4));

    let asked = tor.services_asked();
    assert!(asked[0].ends_with(&format!(" Port=18444,127.0.0.1:{onion_port}")));
    let through_tor = Visitor::calling(local(onion_port));
    let direct = Visitor::calling(local(port));
    for visitor in [through_tor, direct] {
        assert!(visitor.node_version.sender.ip_address.is_unspecified());
    }
}
