//! The bytes of each message, and what the client makes of each answer.

use std::collections::HashSet;
use std::io::{self, Cursor, Read, Write};

use super::{
    MAX_TEXT_BYTES, ProxiedHost, ProxyCredentials, ProxyRefusal, ProxyStream, Socks5Error,
    request_connection,
};

/// A proxy whose answers are written beforehand.
struct ScriptedProxy {
    answers: Cursor<Vec<u8>>,
    received: Vec<u8>,
}

impl ScriptedProxy {
    fn answering(answers: &[&[u8]]) -> ScriptedProxy {
        ScriptedProxy {
            answers: Cursor::new(answers.concat()),
            received: Vec::new(),
        }
    }

    /// The bytes it said and the client did not read.
    fn unread(&self) -> &[u8] {
        let position = usize::try_from(self.answers.position()).unwrap();
        &self.answers.get_ref()[position..]
    }
}

impl Read for ScriptedProxy {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.answers.read(buffer)
    }
}

impl Write for ScriptedProxy {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.received.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ProxyStream for ScriptedProxy {}

const NO_AUTHENTICATION: &[u8] = &[5, 0];
const ASKS_FOR_A_PASSWORD: &[u8] = &[5, 2];
const AUTHENTICATED: &[u8] = &[1, 0];
const CONNECTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

fn host() -> ProxiedHost {
    ProxiedHost::new("seed.example".to_owned(), 8_333).unwrap()
}

fn credentials() -> ProxyCredentials {
    ProxyCredentials {
        text: "ab".to_owned(),
    }
}

fn outcome_of(answers: &[&[u8]]) -> Result<(), Socks5Error> {
    request_connection(
        &mut ScriptedProxy::answering(answers),
        &host(),
        Some(&credentials()),
    )
}

#[test]
fn passing_a_name_is_asked_for_as_it_is_written_with_its_port() {
    let mut proxy = ScriptedProxy::answering(&[NO_AUTHENTICATION, CONNECTED]);

    request_connection(&mut proxy, &host(), None).unwrap();

    let mut expected = vec![5, 1, 0];
    expected.extend_from_slice(&[5, 1, 0, 3, 12]);
    expected.extend_from_slice(b"seed.example");
    expected.extend_from_slice(&[0x20, 0x8d]);
    assert_eq!(proxy.received, expected);
}

#[test]
fn passing_the_credentials_are_sent_once_the_proxy_asks_for_them() {
    let mut proxy = ScriptedProxy::answering(&[ASKS_FOR_A_PASSWORD, AUTHENTICATED, CONNECTED]);

    request_connection(&mut proxy, &host(), Some(&credentials())).unwrap();

    let greeting_and_password = [5, 2, 0, 2, 1, 2, b'a', b'b', 2, b'a', b'b'];
    assert_eq!(
        proxy.received[..greeting_and_password.len()],
        greeting_and_password
    );
}

#[test]
fn breaking_each_bad_answer_has_its_own_error() {
    let refused = |code| Socks5Error::Refused(ProxyRefusal { code });
    let cases: [(&[&[u8]], Socks5Error); 9] = [
        (&[], Socks5Error::Closed),
        (&[&[5]], Socks5Error::Closed),
        (&[&[4, 0]], Socks5Error::NotSocks5 { first_byte: 4 }),
        (
            &[&[5, 0xff]],
            Socks5Error::MethodNotOffered { method: 0xff },
        ),
        (
            &[ASKS_FOR_A_PASSWORD, &[1, 1]],
            Socks5Error::AuthenticationRefused,
        ),
        (&[NO_AUTHENTICATION, &[5, 5, 0, 1]], refused(5)),
        (&[NO_AUTHENTICATION, &[5, 0xf0, 0, 1]], refused(0xf0)),
        (&[NO_AUTHENTICATION, &[5, 0, 1, 1]], Socks5Error::Malformed),
        (&[NO_AUTHENTICATION, &[5, 0, 0, 9]], Socks5Error::Malformed),
    ];

    for (answers, expected) in cases {
        assert_eq!(outcome_of(answers), Err(expected), "{answers:?}");
    }
}

/// The node offered no password: a proxy that wants one is refused, nothing is made up.
#[test]
fn breaking_a_password_asked_for_and_not_offered_is_refused() {
    let mut proxy = ScriptedProxy::answering(&[ASKS_FOR_A_PASSWORD]);

    let refused = request_connection(&mut proxy, &host(), None);

    assert_eq!(refused, Err(Socks5Error::MethodNotOffered { method: 2 }));
    assert_eq!(proxy.received, [5, 1, 0]);
}

#[test]
fn breaking_a_host_past_the_length_a_request_holds_is_refused() {
    let longest = ProxiedHost::new("a".repeat(MAX_TEXT_BYTES), 1);
    let too_long = ProxiedHost::new("a".repeat(MAX_TEXT_BYTES + 1), 1);

    assert!(longest.is_ok());
    assert_eq!(
        too_long,
        Err(Socks5Error::HostTooLong { length_bytes: 256 })
    );
}

/// What the host said right after the proxy's reply is left for the peer's link, whatever address
/// the proxy names.
#[test]
fn neutral_the_hosts_first_bytes_are_not_read() {
    let ipv4: &[u8] = &[5, 0, 0, 1, 9, 9, 9, 9, 0, 1];
    let ipv6: &[u8] = &[
        5, 0, 0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 1,
    ];
    let name: &[u8] = &[5, 0, 0, 3, 3, b'a', b'.', b'b', 0, 1];
    let empty_name: &[u8] = &[5, 0, 0, 3, 0, 0, 1];

    for reply in [ipv4, ipv6, name, empty_name] {
        let mut proxy = ScriptedProxy::answering(&[NO_AUTHENTICATION, reply, b"version"]);

        request_connection(&mut proxy, &host(), None).unwrap();

        assert_eq!(proxy.unread(), b"version", "{reply:?}");
    }
}

/// A proxy that wants no password is given none, though the node had one.
#[test]
fn inverse_the_credentials_stay_with_the_node_when_the_proxy_wants_none() {
    let mut proxy = ScriptedProxy::answering(&[NO_AUTHENTICATION, CONNECTED]);

    request_connection(&mut proxy, &host(), Some(&credentials())).unwrap();

    assert_eq!(proxy.received[..8], [5, 2, 0, 2, 5, 1, 0, 3]);
}

#[test]
fn derived_no_two_connections_have_the_same_credentials_and_none_is_shown() {
    let mut texts = HashSet::new();
    for _ in 0..1_000 {
        let credentials = ProxyCredentials::random().unwrap();
        assert_eq!(format!("{credentials:?}"), "ProxyCredentials(..)");
        texts.insert(credentials.text);
    }

    assert_eq!(texts.len(), 1_000);
}

/// Every code has a sentence, an unknown one its number.
#[test]
fn derived_each_reason_of_the_proxy_reads_as_a_sentence() {
    let sentence = |code| Socks5Error::Refused(ProxyRefusal { code }).to_string();

    assert_eq!(
        sentence(0x05),
        "the proxy opened no connection: the host refused it"
    );
    assert_eq!(
        sentence(0xf0),
        "the proxy opened no connection: the onion service is not published"
    );
    assert_eq!(
        sentence(0x42),
        "the proxy opened no connection: it gives the unknown reason 0x42"
    );
}
