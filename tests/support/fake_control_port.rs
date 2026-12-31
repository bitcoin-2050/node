//! A Tor for the tests: its control port alone, which answers as Tor does, keeps what it was asked,
//! and goes away when the test says so.
#![allow(
    dead_code,
    reason = "shared by several test programs, each using its own part"
)]

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The service it always gives, and its key.
pub(crate) const SERVICE_ID: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";
pub(crate) const SERVICE_KEY: &str = "ED25519-V3:c2VjcmV0IGtleSBvZiB0aGUgdGVzdHM=";

const TOR_NONCE: [u8; 32] = [0x22; 32];

/// How the node must prove itself.
#[derive(Debug, Clone)]
pub(crate) enum Authentication {
    Open,
    Password(String),
    /// By the cookie of this file, which it writes.
    Cookie(PathBuf),
}

/// What this Tor is.
#[derive(Debug, Clone)]
pub(crate) struct FakeTor {
    pub(crate) authentication: Authentication,
    /// What it answers to who asks for its proxies.
    pub(crate) proxies: String,
    /// Whether it knows the defence against floods of introductions.
    pub(crate) is_defended: bool,
}

impl Default for FakeTor {
    fn default() -> FakeTor {
        FakeTor {
            authentication: Authentication::Open,
            proxies: "\"127.0.0.1:9050\"".to_owned(),
            is_defended: true,
        }
    }
}

/// The control port of a [`FakeTor`].
pub(crate) struct FakeControlPort {
    pub(crate) address: SocketAddr,
    commands: Arc<Mutex<Vec<String>>>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
}

impl FakeControlPort {
    pub(crate) fn answering_as(tor: FakeTor) -> FakeControlPort {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        FakeControlPort::listening_on(listener, tor)
    }

    /// On an address the test chose: a Tor that starts after the node.
    pub(crate) fn listening_on(listener: TcpListener, tor: FakeTor) -> FakeControlPort {
        let address = listener.local_addr().unwrap();
        let commands = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(Vec::new()));
        let (seen, held) = (Arc::clone(&commands), Arc::clone(&connections));
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                held.lock().unwrap().push(stream.try_clone().unwrap());
                let (tor, seen) = (tor.clone(), Arc::clone(&seen));
                thread::spawn(move || Visitor::new(stream, tor).serve(&seen));
            }
        });
        FakeControlPort {
            address,
            commands,
            connections,
        }
    }

    /// The commands received so far.
    pub(crate) fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }

    /// Those that ask for a service.
    pub(crate) fn services_asked(&self) -> Vec<String> {
        let mut commands = self.commands();
        commands.retain(|command| command.starts_with("ADD_ONION"));
        commands
    }

    /// Waits until `is_enough` holds of the commands received; whether it did within `patience`.
    pub(crate) fn wait_for(
        &self,
        patience: Duration,
        is_enough: impl Fn(&[String]) -> bool,
    ) -> bool {
        let started = Instant::now();
        while started.elapsed() < patience {
            if is_enough(&self.commands()) {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        is_enough(&self.commands())
    }

    /// Closes every connection, as a Tor that stops; it answers again at once.
    pub(crate) fn leave(&self) {
        for connection in self.connections.lock().unwrap().drain(..) {
            connection.shutdown(Shutdown::Both).ok();
        }
    }
}

/// One connection to the control port.
struct Visitor {
    stream: TcpStream,
    tor: FakeTor,
    is_known: bool,
    /// What its proof must be, once it opened the challenge.
    expected_proof: Option<String>,
}

impl Visitor {
    fn new(stream: TcpStream, tor: FakeTor) -> Visitor {
        Visitor {
            stream,
            tor,
            is_known: false,
            expected_proof: None,
        }
    }

    fn serve(mut self, seen: &Mutex<Vec<String>>) {
        let reader = BufReader::new(self.stream.try_clone().unwrap());
        for line in reader.lines() {
            let Ok(command) = line else {
                return;
            };
            let answer = self.answer_to(&command);
            seen.lock().unwrap().push(command);
            if self.stream.write_all(answer.as_bytes()).is_err() {
                return;
            }
        }
    }

    fn answer_to(&mut self, command: &str) -> String {
        let (name, rest) = command.split_once(' ').unwrap_or((command, ""));
        match name {
            "PROTOCOLINFO" => self.offer(),
            "AUTHCHALLENGE" => self.challenge(rest),
            "AUTHENTICATE" => self.authenticate(rest),
            _ if !self.is_known => "514 Authentication required.\r\n".to_owned(),
            "GETINFO" if rest == "net/listeners/socks" => {
                format!("250-net/listeners/socks={}\r\n250 OK\r\n", self.tor.proxies)
            }
            "ADD_ONION" => self.add_service(rest),
            _ => "510 Unrecognized command\r\n".to_owned(),
        }
    }

    fn offer(&self) -> String {
        let methods = match &self.tor.authentication {
            Authentication::Open => "METHODS=NULL".to_owned(),
            Authentication::Password(_) => "METHODS=HASHEDPASSWORD".to_owned(),
            Authentication::Cookie(path) => {
                // Tor writes the backslashes of Windows twice, as it does in any quoted text.
                let path = path.display().to_string().replace('\\', "\\\\");
                format!("METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{path}\"")
            }
        };
        format!(
            "250-PROTOCOLINFO 1\r\n250-AUTH {methods}\r\n250-VERSION Tor=\"0.4.8.13\"\r\n250 OK\r\n"
        )
    }

    fn challenge(&mut self, rest: &str) -> String {
        let Authentication::Cookie(path) = &self.tor.authentication else {
            return "513 AUTHCHALLENGE only supports SAFECOOKIE\r\n".to_owned();
        };
        let cookie = std::fs::read(path).unwrap();
        let node_nonce = bytes_of_hex(rest.strip_prefix("SAFECOOKIE ").unwrap());
        assert_eq!(node_nonce.len(), 32);
        let proof = |key: &str| {
            let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
            for part in [&cookie, &node_nonce, &TOR_NONCE.to_vec()] {
                mac.update(part);
            }
            hex_of(&mac.finalize().into_bytes())
        };
        let node_key = "Tor safe cookie authentication controller-to-server hash";
        self.expected_proof = Some(proof(node_key));
        let tor_proof = proof("Tor safe cookie authentication server-to-controller hash");
        format!(
            "250 AUTHCHALLENGE SERVERHASH={tor_proof} SERVERNONCE={}\r\n",
            hex_of(&TOR_NONCE)
        )
    }

    fn authenticate(&mut self, rest: &str) -> String {
        self.is_known = match &self.tor.authentication {
            Authentication::Open => rest.is_empty(),
            Authentication::Password(password) => rest == format!("\"{password}\""),
            Authentication::Cookie(_) => self.expected_proof.as_deref() == Some(rest),
        };
        if self.is_known {
            return "250 OK\r\n".to_owned();
        }
        "515 Authentication failed\r\n".to_owned()
    }

    fn add_service(&self, rest: &str) -> String {
        if rest.contains("PoWDefensesEnabled") && !self.tor.is_defended {
            return "512 Unrecognized argument: PoWDefensesEnabled=1\r\n".to_owned();
        }
        let key_line = if rest.starts_with("NEW:ED25519-V3 ") {
            format!("250-PrivateKey={SERVICE_KEY}\r\n")
        } else {
            assert!(rest.starts_with(SERVICE_KEY), "{rest}");
            String::new()
        };
        format!("250-ServiceID={SERVICE_ID}\r\n{key_line}250 OK\r\n")
    }
}

fn hex_of(bytes: &[u8]) -> String {
    let pairs: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    pairs.concat()
}

fn bytes_of_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}
