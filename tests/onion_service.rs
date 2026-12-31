//! The node's onion service, asked of a fake Tor: how the node proves itself, what it asks for,
//! what it keeps, and what it does when Tor goes away.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

#[path = "support/fake_control_port.rs"]
mod fake_control_port;
#[path = "../src/test_folders.rs"]
mod test_folders;

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use bitcoin2050::tor::service_key::SERVICE_KEY_FILE_NAME;
use bitcoin2050::tor::{
    ControlAddress, ControlPassword, OnionServiceSettings, ServiceTarget, TorController, TorNews,
    WayToTor,
};
use fake_control_port::{Authentication, FakeControlPort, FakeTor, SERVICE_ID, SERVICE_KEY};

/// How long a test waits for what it expects: far more than a loaded machine needs.
const WITHIN: Duration = Duration::from_secs(60);
/// How long a test watches for what must not happen.
const WATCH: Duration = Duration::from_millis(700);
const TARGET: &str = "127.0.0.1:18445";
const SERVICE_PORT: u16 = 18_444;

/// The service of one test: its thread, what it tells, and where its key is kept.
struct Service {
    _controller: TorController,
    news: Receiver<TorNews>,
    key_file: PathBuf,
}

/// A directory of its own for the test `name`, empty.
fn directory_of(name: &str) -> PathBuf {
    let directory =
        test_folders::own_folder().join(format!("onion-service-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&directory).ok();
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

impl Service {
    fn asked_at(control: SocketAddr, name: &str, password: Option<&str>) -> Service {
        let key_file = directory_of(name).join(SERVICE_KEY_FILE_NAME);
        Service::with_key_at(control, key_file, password)
    }

    fn with_key_at(control: SocketAddr, key_file: PathBuf, password: Option<&str>) -> Service {
        let settings = OnionServiceSettings {
            control: ControlAddress::parse(&control.to_string()).unwrap(),
            password: password.and_then(ControlPassword::new),
            key_file: key_file.clone(),
            way_to_tor: WayToTor::AskedOfTor,
        };
        let target = ServiceTarget {
            service_port: SERVICE_PORT,
            address: TARGET.parse().unwrap(),
        };
        let (teller, news) = mpsc::channel();
        Service {
            _controller: TorController::start(settings, target, teller).unwrap(),
            news,
            key_file,
        }
    }

    fn next_news(&self) -> TorNews {
        self.news.recv_timeout(WITHIN).unwrap()
    }

    /// The proxy told, then the service.
    fn expect_published(&self) {
        let TorNews::ProxyFound(proxy) = self.next_news() else {
            panic!("the way to the onion services comes first");
        };
        assert_eq!(proxy, "127.0.0.1:9050".parse().unwrap());
        let TorNews::ServicePublished(service) = self.next_news() else {
            panic!("the service comes next");
        };
        assert_eq!(service.address.to_string(), format!("{SERVICE_ID}.onion"));
        assert_eq!(service.port, SERVICE_PORT);
    }
}

/// Whatever way Tor asks for, the node proves itself, asks for a service at the chain's port that
/// leads to it, and keeps its key.
#[test]
fn passing_each_way_to_authenticate_gives_the_service() {
    let cookie_file = directory_of("cookie").join("control_auth_cookie");
    std::fs::write(&cookie_file, [0x5a; 32]).unwrap();
    let cases = [
        ("open", Authentication::Open, None),
        (
            "password",
            Authentication::Password("secret".to_owned()),
            Some("secret"),
        ),
        ("safecookie", Authentication::Cookie(cookie_file), None),
    ];

    for (name, authentication, password) in cases {
        let tor = FakeControlPort::answering_as(FakeTor {
            authentication,
            ..FakeTor::default()
        });
        let service = Service::asked_at(tor.address, name, password);

        service.expect_published();

        let expected =
            format!("ADD_ONION NEW:ED25519-V3 PoWDefensesEnabled=1 Port={SERVICE_PORT},{TARGET}");
        assert_eq!(tor.services_asked(), [expected], "{name}");
        let kept = std::fs::read_to_string(&service.key_file).unwrap();
        assert_eq!(kept, SERVICE_KEY, "{name}");
        let cookie_in_hex = "5a".repeat(32);
        assert!(!tor.commands().concat().contains(&cookie_in_hex));
    }
}

/// A wrong password is told of once: no service is asked for, and the node does not insist.
#[test]
fn breaking_a_password_refused_asks_for_no_service_and_is_not_tried_again() {
    let tor = FakeControlPort::answering_as(FakeTor {
        authentication: Authentication::Password("secret".to_owned()),
        ..FakeTor::default()
    });
    let service = Service::asked_at(tor.address, "refused", Some("wrong"));

    assert!(tor.wait_for(WITHIN, |commands| commands.len() == 2));
    let told = service.news.recv_timeout(WATCH + WATCH);

    assert_eq!(told, Err(RecvTimeoutError::Timeout));
    assert_eq!(tor.commands(), ["PROTOCOLINFO 1", "AUTHENTICATE \"wrong\""]);
    assert!(!service.key_file.exists());
}

/// A key file that holds something else stops the service, not the node, and is left as it is: a
/// new key would change the address without a word.
#[test]
fn breaking_a_damaged_key_file_is_never_written_over() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let key_file = directory_of("damaged").join(SERVICE_KEY_FILE_NAME);
    std::fs::write(&key_file, "ED25519-V3:abc\r\nSIGNAL HALT").unwrap();

    let service = Service::with_key_at(tor.address, key_file.clone(), None);

    assert!(matches!(service.next_news(), TorNews::ProxyFound(_)));
    assert_eq!(
        service.news.recv_timeout(WATCH),
        Err(RecvTimeoutError::Timeout)
    );
    assert_eq!(tor.services_asked(), Vec::<String>::new());
    let content = std::fs::read_to_string(&key_file).unwrap();
    assert_eq!(content, "ED25519-V3:abc\r\nSIGNAL HALT");
}

/// Without any Tor, nothing is told; one that starts later is found.
#[test]
fn neutral_without_tor_nothing_happens_until_one_starts() {
    let place = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = place.local_addr().unwrap();
    drop(place);
    let service = Service::asked_at(address, "late", None);
    assert_eq!(
        service.news.recv_timeout(WATCH),
        Err(RecvTimeoutError::Timeout)
    );

    let _tor =
        FakeControlPort::listening_on(TcpListener::bind(address).unwrap(), FakeTor::default());

    service.expect_published();
}

/// Tor gone, the service is gone; Tor back, it is the same service, by the key kept.
#[test]
fn inverse_a_tor_that_comes_back_gives_the_same_service() {
    let tor = FakeControlPort::answering_as(FakeTor::default());
    let service = Service::asked_at(tor.address, "back", None);
    service.expect_published();

    tor.leave();

    assert_eq!(service.next_news(), TorNews::ServiceGone);
    service.expect_published();
    let asked = tor.services_asked();
    assert_eq!(asked.len(), 2);
    let expected =
        format!("ADD_ONION {SERVICE_KEY} PoWDefensesEnabled=1 Port={SERVICE_PORT},{TARGET}");
    assert_eq!(asked[1], expected);
}

/// A Tor without the defence against floods is asked again without it.
#[test]
fn derived_an_older_tor_gives_the_service_without_the_defence() {
    let tor = FakeControlPort::answering_as(FakeTor {
        is_defended: false,
        ..FakeTor::default()
    });
    let service = Service::asked_at(tor.address, "undefended", None);

    service.expect_published();

    let expected = format!("ADD_ONION NEW:ED25519-V3 Port={SERVICE_PORT},{TARGET}");
    assert_eq!(tor.services_asked().last(), Some(&expected));
}
