//! The thread that keeps the node's onion service: it asks the control port for it, holds the
//! connection the service lasts with, and starts again when Tor goes away.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zeroize::Zeroize;

use super::authentication::{
    AuthenticationError, ChosenMethod, CookieChallenge, OfferedMethods, password_command,
};
use super::control_port::{ControlError, ControlPort};
use super::control_reply::{
    ControlReply, REPLY_UNRECOGNIZED_ARGUMENT, REPLY_UNRECOGNIZED_COMMAND, arguments_of,
};
use super::service_key::{ServiceKey, ServiceKeyError};
use super::{ControlAddress, OnionServiceSettings, ServiceTarget, WayToTor};
use crate::clock::Instant;
use crate::logging::LogCategory;
use crate::onion_address::{ONION_SUFFIX, OnionAddress};
use crate::peer_endpoint::OnionEndpoint;
use crate::proxy_options::DEFAULT_PROXY_PORT;
use crate::wallet::keys::secret_text::SecretText;

/// The wait before the first new try, and what each multiplies it by, up to the longest.
const FIRST_RETRY_WAIT: Duration = Duration::from_secs(1);
const RETRY_WAIT_GROWTH: f64 = 1.5;
const LONGEST_RETRY_WAIT: Duration = Duration::from_mins(10);
/// How often the wait looks whether the node stops.
const STOP_LOOK_INTERVAL: Duration = Duration::from_millis(250);
/// Where Tor's proxy usually is, when Tor does not say.
const USUAL_PROXY: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    DEFAULT_PROXY_PORT,
);
/// The line that names Tor's proxies.
const PROXIES_KEY: &[u8] = b"net/listeners/socks=";

/// What the thread tells the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorNews {
    /// This proxy leads to the onion services.
    ProxyFound(SocketAddr),
    /// The node is reached at this onion service.
    ServicePublished(OnionEndpoint),
    /// Tor went away, and the service with it.
    ServiceGone,
}

/// The thread, which ends with this.
#[derive(Debug)]
pub struct TorController {
    is_stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl TorController {
    /// Starts the thread, which asks for a service leading to `target` and tells `news`.
    ///
    /// # Errors
    ///
    /// The system's refusal of a thread.
    pub fn start(
        settings: OnionServiceSettings,
        target: ServiceTarget,
        news: Sender<TorNews>,
    ) -> io::Result<TorController> {
        let is_stopping = Arc::new(AtomicBool::new(false));
        let conversation = Conversation {
            settings,
            target,
            news,
            is_stopping: Arc::clone(&is_stopping),
            is_absence_told: false,
        };
        let thread = thread::Builder::new()
            .name("torcontrol".to_owned())
            .spawn(move || conversation.keep_service())?;
        Ok(TorController {
            is_stopping,
            thread: Some(thread),
        })
    }
}

impl Drop for TorController {
    /// Ends the thread, whose waits are all short, and with its connection the service.
    fn drop(&mut self) {
        self.is_stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            // A thread that panicked has nothing left to end.
            thread.join().ok();
        }
    }
}

/// Why the service could not be had, though Tor answers.
#[derive(Debug)]
enum ServiceFailure {
    Control(ControlError),
    Authentication(AuthenticationError),
    Key(ServiceKeyError),
    /// Tor refused a command.
    Refused {
        command: &'static str,
        code: u16,
    },
    /// Tor's reply names no service.
    NoServiceNamed,
}

impl fmt::Display for ServiceFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceFailure::Control(error) => write!(formatter, "{error}"),
            ServiceFailure::Authentication(error) => write!(formatter, "{error}"),
            ServiceFailure::Key(error) => write!(formatter, "{error}"),
            ServiceFailure::Refused { command, code } => {
                write!(formatter, "Tor refused {command} (code {code})")?;
                if *code == REPLY_UNRECOGNIZED_COMMAND {
                    formatter.write_str(": it is too old, and needs an upgrade")?;
                }
                Ok(())
            }
            ServiceFailure::NoServiceNamed => {
                formatter.write_str("Tor's answer names no onion service")
            }
        }
    }
}

impl From<ControlError> for ServiceFailure {
    fn from(error: ControlError) -> ServiceFailure {
        ServiceFailure::Control(error)
    }
}

impl From<AuthenticationError> for ServiceFailure {
    fn from(error: AuthenticationError) -> ServiceFailure {
        ServiceFailure::Authentication(error)
    }
}

impl From<ServiceKeyError> for ServiceFailure {
    fn from(error: ServiceKeyError) -> ServiceFailure {
        ServiceFailure::Key(error)
    }
}

/// What the thread works with.
struct Conversation {
    settings: OnionServiceSettings,
    target: ServiceTarget,
    news: Sender<TorNews>,
    is_stopping: Arc<AtomicBool>,
    /// Whether the log already says that no Tor answers.
    is_absence_told: bool,
}

impl Conversation {
    fn keep_service(mut self) {
        let is_stopping = Arc::clone(&self.is_stopping);
        let mut wait = FIRST_RETRY_WAIT;
        while !is_stopping.load(Ordering::Acquire) {
            match ControlPort::open(&self.settings.control, &is_stopping) {
                Ok(mut control_port) => {
                    wait = FIRST_RETRY_WAIT;
                    self.is_absence_told = false;
                    self.converse(&mut control_port);
                }
                Err(error) => self.tell_absence(error),
            }
            self.wait_before_a_new_try(wait);
            wait = wait.mul_f64(RETRY_WAIT_GROWTH).min(LONGEST_RETRY_WAIT);
        }
    }

    /// The service asked for, then held for as long as Tor stays; a refusal is told once, and the
    /// connection kept all the same: asking again would only be refused again.
    fn converse(&self, control_port: &mut ControlPort<'_>) {
        crate::log_debug!(
            LogCategory::Tor,
            "connected to Tor's control port {}",
            self.settings.control
        );
        let is_published = match self.publish_service(control_port) {
            Ok(service) => {
                crate::log_info!(
                    "Got tor service ID {}, advertising service {}:{}",
                    service.address,
                    service.address,
                    service.port
                );
                self.tell(TorNews::ServicePublished(service));
                true
            }
            Err(ServiceFailure::Control(ControlError::Stopping)) => return,
            Err(failure) => {
                crate::log_warning!("tor: no onion service: {failure}");
                false
            }
        };
        let end = control_port.hold();
        crate::log_debug!(LogCategory::Tor, "Tor's control port is left: {end}");
        if is_published {
            self.tell(TorNews::ServiceGone);
        }
    }

    fn publish_service(
        &self,
        control_port: &mut ControlPort<'_>,
    ) -> Result<OnionEndpoint, ServiceFailure> {
        let proof = self.authenticate(control_port)?;
        if self.settings.way_to_tor == WayToTor::AskedOfTor {
            let reply = control_port.ask("GETINFO net/listeners/socks")?;
            let proxy = proxy_named_by(&reply);
            crate::log_debug!(LogCategory::Tor, "onion services reached through {proxy}");
            self.tell(TorNews::ProxyFound(proxy));
        }
        let key = ServiceKey::read(&self.settings.key_file)?;
        if proof == TorProof::NotAsked && key.is_kept() {
            let control = &self.settings.control;
            crate::log_warning!("{}", key_given_without_a_proof(control));
        }
        let reply = self.ask_for_service(control_port, &key)?;
        let (address, new_key) = service_named_by(&reply)?;
        if let Some(new_key) = new_key {
            // Without the file the service works for this run, under an address the next loses.
            if let Err(error) = new_key.keep(&self.settings.key_file) {
                crate::log_warning!("tor: {error}: the next start gets another address");
            }
        }
        Ok(OnionEndpoint {
            address,
            port: self.target.service_port,
        })
    }

    fn authenticate(&self, control_port: &mut ControlPort<'_>) -> Result<TorProof, ServiceFailure> {
        let offer = accepted("PROTOCOLINFO", control_port.ask("PROTOCOLINFO 1")?)?;
        let method = OfferedMethods::of_reply(&offer).choose(self.settings.password.as_ref())?;
        let proof = match method {
            ChosenMethod::Open => TorProof::NotAsked,
            ChosenMethod::Password(_) | ChosenMethod::CookieProof(_) => TorProof::Asked,
        };
        let command = match method {
            ChosenMethod::Open => SecretText::of_parts(&["AUTHENTICATE"]),
            ChosenMethod::Password(password) => password_command(&password),
            ChosenMethod::CookieProof(cookie_file) => {
                let challenge = CookieChallenge::open(&cookie_file)?;
                let reply = control_port.ask(&challenge.command())?;
                challenge
                    .answer_to(&accepted("AUTHCHALLENGE", reply)?)?
                    .into()
            }
        };
        accepted("AUTHENTICATE", control_port.ask(&command)?)?;
        Ok(proof)
    }

    /// The reply to `ADD_ONION`, asked with Tor's defence against floods of introductions, and
    /// without it when this Tor does not have it.
    fn ask_for_service(
        &self,
        control_port: &mut ControlPort<'_>,
        key: &ServiceKey,
    ) -> Result<ControlReply, ServiceFailure> {
        let ServiceTarget {
            service_port,
            address,
        } = self.target;
        let port = format!(" Port={service_port},{address}");
        let command_with = |defence: &str| {
            SecretText::of_parts(&["ADD_ONION ", key.as_argument(), defence, &port])
        };
        let reply = control_port.ask(&command_with(" PoWDefensesEnabled=1"))?;
        if reply.code != REPLY_UNRECOGNIZED_ARGUMENT {
            return accepted("ADD_ONION", reply);
        }
        accepted("ADD_ONION", control_port.ask(&command_with(""))?)
    }

    fn tell(&self, news: TorNews) {
        // The pool may be gone already: the thread then ends at its next look.
        self.news.send(news).ok();
    }

    /// No Tor answers: said once in the log, then only among the debug lines, for as long as it
    /// lasts.
    fn tell_absence(&mut self, error: ControlError) {
        let control = &self.settings.control;
        if self.is_absence_told {
            crate::log_debug!(LogCategory::Tor, "no Tor at {control}: {error}");
            return;
        }
        self.is_absence_told = true;
        crate::log_info!(
            "tor: no control port at {control} ({error}): no onion service until one answers"
        );
    }

    fn wait_before_a_new_try(&self, wait: Duration) {
        crate::log_debug!(
            LogCategory::Tor,
            "Tor's control port is tried again in {:.2} s",
            wait.as_secs_f64()
        );
        let until = Instant::now() + wait;
        while !self.is_stopping.load(Ordering::Acquire) {
            let time_left = until.saturating_duration_since(Instant::now());
            if time_left.is_zero() {
                return;
            }
            thread::sleep(time_left.min(STOP_LOOK_INTERVAL));
        }
    }
}

/// Whether what answers at the control port asked the node to prove itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TorProof {
    Asked,
    NotAsked,
}

/// The line of the log when the key kept goes to `control`, which asked for no proof: whoever answers there first, when Tor does not, gets it.
fn key_given_without_a_proof(control: &ControlAddress) -> String {
    format!(
        "tor: {control} asks for no proof, and is given the private key of the onion service: another program that would answer there in the place of Tor would get it, and could pass for this node. To avoid it, put CookieAuthentication 1 in the torrc of Tor, or start the node with -listenonion=0"
    )
}

/// `reply`, when it says that `command` succeeded.
fn accepted(command: &'static str, reply: ControlReply) -> Result<ControlReply, ServiceFailure> {
    if reply.is_ok() {
        return Ok(reply);
    }
    Err(ServiceFailure::Refused {
        command,
        code: reply.code,
    })
}

/// The proxy `reply` names: the one of this machine first, else the last it names; the usual one
/// when it names none that reads.
fn proxy_named_by(reply: &ControlReply) -> SocketAddr {
    let mut found = None;
    for line in &reply.lines {
        let Some(list) = line.strip_prefix(PROXIES_KEY) else {
            continue;
        };
        for word in list.split(|byte| *byte == b' ') {
            let unquoted = word.trim_ascii_start().strip_prefix(b"\"").unwrap_or(word);
            let unquoted = unquoted.strip_suffix(b"\"").unwrap_or(unquoted);
            let text = std::str::from_utf8(unquoted).unwrap_or_default();
            // A socket of the file system is not an address: another is taken.
            let Ok(address) = text.parse::<SocketAddr>() else {
                continue;
            };
            if address.ip().is_loopback() {
                return address;
            }
            found = Some(address);
        }
    }
    found.unwrap_or(USUAL_PROXY)
}

/// The service `reply` names, and its key when Tor has just drawn it.
fn service_named_by(
    reply: &ControlReply,
) -> Result<(OnionAddress, Option<ServiceKey>), ServiceFailure> {
    let mut address = None;
    let mut new_key = None;
    for line in &reply.lines {
        let mut arguments = arguments_of(line).unwrap_or_default();
        if let Some(service_id) = arguments.get(&b"ServiceID"[..]) {
            let letters = std::str::from_utf8(service_id).unwrap_or_default();
            address = format!("{letters}{ONION_SUFFIX}").parse().ok();
        }
        if let Some(key) = arguments.get(&b"PrivateKey"[..]) {
            new_key = ServiceKey::parse(key);
        }
        arguments.values_mut().for_each(Zeroize::zeroize);
    }
    let address = address.ok_or(ServiceFailure::NoServiceNamed)?;
    Ok((address, new_key))
}

#[cfg(test)]
mod tests {
    use super::{ServiceFailure, USUAL_PROXY, proxy_named_by, service_named_by};
    use crate::tor::control_reply::ControlReply;

    const SERVICE: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";

    fn reply(lines: &[&str]) -> ControlReply {
        ControlReply {
            code: 250,
            lines: lines.iter().map(|line| line.as_bytes().to_vec()).collect(),
        }
    }

    fn proxy_of(list: &str) -> String {
        let line = format!("net/listeners/socks={list}");
        proxy_named_by(&reply(&[&line, "OK"])).to_string()
    }

    #[test]
    fn passing_the_proxy_of_this_machine_is_taken_before_the_others() {
        assert_eq!(proxy_of("\"127.0.0.1:9150\""), "127.0.0.1:9150");
        assert_eq!(
            proxy_of("\"192.168.1.2:1\" \"127.0.0.1:2\" \"10.0.0.1:3\""),
            "127.0.0.1:2"
        );
        assert_eq!(proxy_of("\"192.168.1.2:1\" \"10.0.0.1:3\""), "10.0.0.1:3");
    }

    #[test]
    fn breaking_an_answer_without_a_service_is_a_failure() {
        for lines in [&["OK"][..], &["ServiceID=tooshort", "OK"]] {
            assert!(matches!(
                service_named_by(&reply(lines)),
                Err(ServiceFailure::NoServiceNamed)
            ));
        }
    }

    #[test]
    fn neutral_without_a_proxy_that_reads_the_usual_one_is_taken() {
        for list in ["", "\"unix:/run/tor/socks\"", "\"\""] {
            assert_eq!(proxy_of(list), USUAL_PROXY.to_string(), "{list}");
        }
    }

    /// The key comes with the service the first time only.
    #[test]
    fn inverse_a_service_kept_comes_back_without_its_key() {
        let service_line = format!("ServiceID={SERVICE}");
        let (first, new_key) =
            service_named_by(&reply(&[&service_line, "PrivateKey=ED25519-V3:AbC=", "OK"])).unwrap();
        let (again, no_key) = service_named_by(&reply(&[&service_line, "OK"])).unwrap();

        assert_eq!(first, again);
        assert_eq!(new_key.unwrap().as_argument(), "ED25519-V3:AbC=");
        assert!(no_key.is_none());
    }

    /// What proves the node to Tor, and what makes the address of its service, are looked for in the whole memory of this program once they have served.
    #[cfg(target_os = "linux")]
    mod memory_tests {
        use std::path::PathBuf;

        use zeroize::{Zeroizing, zeroize_stack};

        use super::super::service_named_by;
        use crate::random::NodeRandom;
        use crate::rpc::json::hex_string;
        use crate::script_signing::memory_search_test_support::Masked;
        use crate::tor::ControlPassword;
        use crate::tor::authentication::{CookieChallenge, password_command};
        use crate::tor::control_reply::ReplyReader;
        use crate::tor::service_key::ServiceKey;
        use crate::wallet::keys::secret_text::SecretText;

        const STACK_OF_A_TEST_BYTES: usize = 256 * 1024;
        const SERVICE_LINE: &[u8] =
            b"250-ServiceID=pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd\r\n";
        /// The letters of a key before what is looked for, and its kind among them.
        const SOUGHT_FROM: usize = 40;

        fn drawn() -> Zeroizing<[u8; 32]> {
            Zeroizing::new(NodeRandom::from_system().unwrap().next_32_bytes())
        }

        fn path_of(name: &str) -> PathBuf {
            let path = crate::test_folders::own_folder()
                .join(format!("tor-memory-{}-{name}", std::process::id()));
            std::fs::remove_file(&path).ok();
            path
        }

        #[inline(never)]
        fn cookie_that_served() -> Masked {
            let path = path_of("cookie");
            let cookie = drawn();
            std::fs::write(&path, &cookie[..]).unwrap();

            let challenge = CookieChallenge::open(&path).unwrap();
            assert!(challenge.command().starts_with("AUTHCHALLENGE SAFECOOKIE "));

            std::fs::remove_file(&path).unwrap();
            // The second half: a block given back to the system may lose the first.
            Masked::starting(&cookie[16..])
        }

        #[test]
        fn breaking_the_cookie_that_served_is_nowhere_in_the_memory() {
            let sought = cookie_that_served();
            zeroize_stack::<STACK_OF_A_TEST_BYTES>();

            assert_eq!(sought.places_in_memory(), 0);
        }

        /// A key as Tor gives it, 64 bytes after its kind.
        #[inline(never)]
        fn key_that_was_kept_then_given_back() -> Masked {
            let bytes = Zeroizing::new([*drawn(), *drawn()].concat());
            let letters = SecretText::from(hex_string(&bytes));
            let text = SecretText::of_parts(&["ED25519-V3:", &letters]);
            drop(letters);
            let sought = Masked::starting(&text.as_bytes()[SOUGHT_FROM..]);
            let mut reader = ReplyReader::default();
            reader.take_in(SERVICE_LINE);
            reader.take_in(b"250-PrivateKey=");
            let (start, end) = text.as_bytes().split_at(SOUGHT_FROM + 8);
            reader.take_in(start);
            reader.take_in(end);
            reader.take_in(b"\r\n250 OK\r\n");
            drop(text);

            let reply = reader.next_reply().unwrap().unwrap();
            let (_address, new_key) = service_named_by(&reply).unwrap();
            let path = path_of("key");
            new_key.unwrap().keep(&path).unwrap();
            let kept = ServiceKey::read(&path).unwrap();
            assert!(kept.is_kept());
            drop((reply, kept));
            zeroize_stack::<STACK_OF_A_TEST_BYTES>();
            assert_eq!(sought.places_in_memory(), 0, "the reader stays open");
            drop(reader);
            std::fs::remove_file(&path).unwrap();
            sought
        }

        #[test]
        fn breaking_the_key_of_the_service_is_nowhere_once_it_was_given() {
            let sought = key_that_was_kept_then_given_back();
            zeroize_stack::<STACK_OF_A_TEST_BYTES>();

            assert_eq!(sought.places_in_memory(), 0);
        }

        /// It grows letter by letter, some of them escaped.
        #[inline(never)]
        fn password_that_was_told() -> Masked {
            let text = SecretText::from(hex_string(&drawn()[..]));
            let password = ControlPassword::new(&text).unwrap();
            let command = password_command(&password);
            assert_eq!(command.len(), text.len() + "AUTHENTICATE \"\"".len());
            Masked::starting(&text.as_bytes()[32..])
        }

        #[test]
        fn breaking_the_password_that_was_told_is_nowhere_in_the_memory() {
            let sought = password_that_was_told();
            zeroize_stack::<STACK_OF_A_TEST_BYTES>();

            assert_eq!(sought.places_in_memory(), 0);
        }
    }
}
