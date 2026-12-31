//! The sessions of the node with an I2P router: a session is an address there, and lasts as long as its connection to the bridge.
//!
//! A node that others may call has one session, at the address that its key file keeps. One that only calls has a new address for each peer, so that two
//! peers cannot tell that they are called by the same node.

use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use super::address::{I2P_PORT, I2pAddress};
use super::bridge::{Answer, Bridge, I2pError, Question};
use super::destination::{PrivateDestination, address_of_router_text};
use crate::dialer::ProxyAddress;
use crate::logging::LogCategory;
use crate::peer_endpoint::I2pEndpoint;
use crate::random::NodeRandom;
use crate::rpc::json::hex_string;

/// Ed25519, by its number: old routers do not read its name.
const SIGNATURE_KIND: &str = "SIGNATURE_TYPE=7";
/// The kinds of encryption that the node takes, the newest first.
const ENCRYPTION_KINDS: &str = "i2cp.leaseSetEncType=4,0";
/// The most sessions kept for the next peer when the one they were made for did not answer.
const MOST_SPARE_SESSIONS: usize = 10;
/// The bytes of the name of a session: enough for two of the same router not to meet.
const SESSION_NAME_BYTES: usize = 5;

/// Whether others may call the node on I2P (`-i2pacceptincoming`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I2pReach {
    /// They may, at the address of the keys in this file.
    Callable { key_file: PathBuf },
    /// The node only calls.
    CallsAlone,
}

/// From which address the node calls a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallFrom {
    /// The one where others find it, if they may call it.
    ItsOwnAddress,
    /// One that says nothing of who calls: for a payment whose origin is hidden.
    ANewAddress,
}

/// How long a session lasts, and what it is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionKind<'way> {
    /// The address of the keys in this file.
    Persistent(&'way Path),
    /// A new address, for one peer.
    Transient,
}

impl SessionKind<'_> {
    const fn name(&self) -> &'static str {
        match self {
            SessionKind::Persistent(_) => "persistent",
            SessionKind::Transient => "transient",
        }
    }
}

/// How the operator has the node reach I2P (`-i2psam`, `-i2pacceptincoming`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I2pSettings {
    /// Where the bridge of the router is.
    pub bridge: ProxyAddress,
    pub reach: I2pReach,
}

/// The connection that keeps a session open, and what the router knows it by.
#[derive(Debug)]
pub struct I2pSession {
    name: String,
    bridge: Bridge,
    own_address: I2pAddress,
}

/// A connection to a peer. The session it goes through must last as long as it.
#[derive(Debug)]
pub struct I2pConnection {
    pub stream: TcpStream,
    pub peer: I2pAddress,
    pub session: Arc<I2pSession>,
}

/// What the node waits on for the next peer that calls it.
#[derive(Debug)]
pub(super) struct AwaitedPeer {
    bridge: Bridge,
    session: Arc<I2pSession>,
}

impl AwaitedPeer {
    /// The address of the node, for others to call it.
    pub(super) fn own_address(&self) -> I2pAddress {
        self.session.own_address
    }
}

/// The way to I2P and back, through the bridge of a router.
#[derive(Debug)]
pub struct I2pWay {
    bridge: ProxyAddress,
    reach: I2pReach,
    /// The session of a node that others may call.
    own_session: Mutex<Option<Arc<I2pSession>>>,
    spare_sessions: Mutex<Vec<Arc<I2pSession>>>,
    is_stopping: Arc<AtomicBool>,
}

impl I2pWay {
    /// The way that `settings` describe; nothing is asked of the router yet.
    #[must_use]
    pub fn new(settings: I2pSettings) -> I2pWay {
        I2pWay {
            bridge: settings.bridge,
            reach: settings.reach,
            own_session: Mutex::new(None),
            spare_sessions: Mutex::new(Vec::new()),
            is_stopping: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Whether others may call the node there.
    #[must_use]
    pub fn is_callable(&self) -> bool {
        matches!(self.reach, I2pReach::Callable { .. })
    }

    /// Ends every wait, now and from now on.
    pub fn stop(&self) {
        self.is_stopping.store(true, Ordering::Relaxed);
    }

    pub(super) fn is_stopping(&self) -> bool {
        self.is_stopping.load(Ordering::Relaxed)
    }

    /// Calls the peer at `place`, from the address that `call_from` says.
    ///
    /// # Errors
    ///
    /// [`I2pError`]: only [`I2pError::PeerUnreachable`] is about the peer.
    pub fn call(&self, place: I2pEndpoint, call_from: CallFrom) -> Result<I2pConnection, I2pError> {
        if place.port != I2P_PORT {
            crate::log_debug!(
                LogCategory::I2p,
                "Error connecting to {}:{}, connection refused due to arbitrary port {}",
                place.address,
                place.port,
                place.port
            );
            return Err(I2pError::PeerUnreachable {
                answer: format!("no port {} there", place.port),
            });
        }
        let called = if self.is_callable() && call_from == CallFrom::ItsOwnAddress {
            self.call_from_its_own_address(place.address)
        } else {
            self.call_from_a_new_address(place.address)
        };
        if let Err(refusal) = &called {
            crate::log_debug!(
                LogCategory::I2p,
                "Error connecting to {}:{}: {refusal}",
                place.address,
                place.port
            );
        }
        called
    }

    fn call_from_its_own_address(&self, peer: I2pAddress) -> Result<I2pConnection, I2pError> {
        let session = self.own_session()?;
        match self.open_a_stream(&session, peer) {
            Ok(stream) => Ok(I2pConnection {
                stream,
                peer,
                session,
            }),
            Err(refusal) => {
                self.forget_a_lost_session(&session, &refusal);
                Err(refusal)
            }
        }
    }

    fn call_from_a_new_address(&self, peer: I2pAddress) -> Result<I2pConnection, I2pError> {
        let session = self.new_session()?;
        match self.open_a_stream(&session, peer) {
            Ok(stream) => Ok(I2pConnection {
                stream,
                peer,
                session,
            }),
            Err(refusal) => {
                self.keep_for_the_next_call(session, &refusal);
                Err(refusal)
            }
        }
    }

    /// A session whose address no peer has seen.
    fn new_session(&self) -> Result<Arc<I2pSession>, I2pError> {
        let mut spare_sessions = lock(&self.spare_sessions);
        while let Some(session) = spare_sessions.pop() {
            if session.bridge.is_open() {
                return Ok(session);
            }
        }
        drop(spare_sessions);
        self.open_a_session(&SessionKind::Transient).map(Arc::new)
    }

    /// A session whose peer did not answer serves for the next one: nobody saw its address.
    fn keep_for_the_next_call(&self, session: Arc<I2pSession>, refusal: &I2pError) {
        let mut spare_sessions = lock(&self.spare_sessions);
        if spare_sessions.len() < MOST_SPARE_SESSIONS && *refusal != I2pError::SessionLost {
            spare_sessions.push(session);
        }
    }

    /// Opens a stream from `session` to `peer`.
    fn open_a_stream(&self, session: &I2pSession, peer: I2pAddress) -> Result<TcpStream, I2pError> {
        let mut bridge = Bridge::open(self.bridge, &self.is_stopping)?;
        let looked_up = Question::new(format!("NAMING LOOKUP NAME={peer}"), "NAMING LOOKUP");
        let answer = bridge.ask(&looked_up)?;
        if answer.result()? != "OK" {
            return Err(I2pError::PeerUnreachable {
                answer: answer.without_keys(),
            });
        }
        let connect = Question::new(
            format!(
                "STREAM CONNECT ID={} DESTINATION={} SILENT=false",
                session.name,
                answer.value("VALUE")?
            ),
            "STREAM CONNECT",
        );
        judge_a_stream(bridge.ask(&connect)?)?;
        bridge.into_stream()
    }

    /// Has the router hand over the next peer that calls the node.
    pub(super) fn await_a_peer(&self) -> Result<AwaitedPeer, I2pError> {
        let session = self.own_session()?;
        let awaited = self.ask_for_a_peer(&session);
        if let Err(refusal) = &awaited {
            self.forget_a_lost_session(&session, refusal);
        }
        Ok(AwaitedPeer {
            bridge: awaited?,
            session,
        })
    }

    fn ask_for_a_peer(&self, session: &I2pSession) -> Result<Bridge, I2pError> {
        let mut bridge = Bridge::open(self.bridge, &self.is_stopping)?;
        let accept = Question::new(
            format!("STREAM ACCEPT ID={} SILENT=false", session.name),
            "STREAM ACCEPT",
        );
        judge_a_stream(bridge.ask(&accept)?)?;
        Ok(bridge)
    }

    /// Waits for the peer that `awaited` will be, for as long as it takes.
    pub(super) fn take_the_peer(&self, awaited: AwaitedPeer) -> Result<I2pConnection, I2pError> {
        let AwaitedPeer {
            mut bridge,
            session,
        } = awaited;
        let taken = bridge.next_line(None).and_then(|line| who_calls(&line));
        match taken {
            Ok(peer) => Ok(I2pConnection {
                stream: bridge.into_stream()?,
                peer,
                session,
            }),
            Err(refusal) => {
                self.forget_a_lost_session(&session, &refusal);
                Err(refusal)
            }
        }
    }

    /// The session of the node's own address, opened again when the router ended it.
    fn own_session(&self) -> Result<Arc<I2pSession>, I2pError> {
        let I2pReach::Callable { key_file } = &self.reach else {
            return Err(I2pError::SessionLost);
        };
        let mut own_session = lock(&self.own_session);
        if let Some(session) = own_session.as_ref()
            && session.bridge.is_open()
        {
            return Ok(Arc::clone(session));
        }
        // The router would refuse a second session at the same address.
        *own_session = None;
        let session = Arc::new(self.open_a_session(&SessionKind::Persistent(key_file))?);
        *own_session = Some(Arc::clone(&session));
        Ok(session)
    }

    fn forget_a_lost_session(&self, session: &Arc<I2pSession>, refusal: &I2pError) {
        let is_lost = *refusal == I2pError::SessionLost || !session.bridge.is_open();
        let mut own_session = lock(&self.own_session);
        if is_lost
            && own_session
                .as_ref()
                .is_some_and(|own| Arc::ptr_eq(own, session))
        {
            *own_session = None;
        }
    }

    fn open_a_session(&self, kind: &SessionKind<'_>) -> Result<I2pSession, I2pError> {
        let name = new_session_name()?;
        crate::log_debug!(
            LogCategory::I2p,
            "Creating {} I2P SAM session {name} with {}",
            kind.name(),
            self.bridge
        );
        let mut bridge = Bridge::open(self.bridge, &self.is_stopping)?;
        let own_address = match kind {
            SessionKind::Persistent(key_file) => {
                let destination = destination_kept_in(key_file, &mut bridge)?;
                let question = question_for_a_session(&name, &destination.router_text(), 3);
                bridge.ask(&question)?.if_ok()?;
                destination.address()?
            }
            SessionKind::Transient => {
                let drawn = format!("TRANSIENT {SIGNATURE_KIND}");
                let question = question_for_a_session(&name, &drawn, 1);
                let answer = bridge.ask(&question)?.if_ok()?;
                PrivateDestination::of_router_text(answer.value("DESTINATION")?)?.address()?
            }
        };
        crate::log_info!(
            "I2P: {} session {name} opened, at {own_address}",
            kind.name()
        );
        Ok(I2pSession {
            name,
            bridge,
            own_address,
        })
    }
}

/// The question that opens the session `name` at `destination`, with `tunnel_count` tunnels each way.
fn question_for_a_session(name: &str, destination: &str, tunnel_count: u8) -> Question {
    let tunnels = format!("inbound.quantity={tunnel_count} outbound.quantity={tunnel_count}");
    // Written in one go: a text that grows leaves copies of the keys where it was.
    let line = [
        "SESSION CREATE STYLE=STREAM ID=",
        name,
        " DESTINATION=",
        destination,
        " ",
        ENCRYPTION_KINDS,
        " ",
        &tunnels,
    ];
    Question::new(line.concat(), "SESSION CREATE")
}

/// The keys in `key_file`, or new ones that the router draws, kept there at once.
fn destination_kept_in(
    key_file: &Path,
    bridge: &mut Bridge,
) -> Result<PrivateDestination, I2pError> {
    if let Some(kept) = PrivateDestination::read(key_file)? {
        return Ok(kept);
    }
    let draw = Question::new(format!("DEST GENERATE {SIGNATURE_KIND}"), "DEST GENERATE");
    let answer = bridge.ask(&draw)?;
    let drawn = PrivateDestination::of_router_text(answer.value("PRIV")?)?;
    drawn.keep(key_file)?;
    Ok(drawn)
}

/// What the bridge says of a stream asked for.
fn judge_a_stream(answer: Answer) -> Result<(), I2pError> {
    match answer.result()? {
        "OK" => Ok(()),
        "INVALID_ID" => Err(I2pError::SessionLost),
        "CANT_REACH_PEER" | "TIMEOUT" => Err(I2pError::PeerUnreachable {
            answer: answer.without_keys(),
        }),
        _ => answer.if_ok().map(|_yes| ()),
    }
}

/// The peer that `line` announces: its destination first. A router that ends the session says so in the same place.
fn who_calls(line: &str) -> Result<I2pAddress, I2pError> {
    if line.contains("RESULT=I2P_ERROR") {
        return Err(I2pError::SessionLost);
    }
    let destination = line.split(' ').next().unwrap_or_default();
    address_of_router_text(destination)
}

fn new_session_name() -> Result<String, I2pError> {
    let mut random = NodeRandom::from_system().map_err(|_none| I2pError::NoRandomness)?;
    let drawn = random.next_32_bytes();
    let name = drawn.get(..SESSION_NAME_BYTES).unwrap_or_default();
    Ok(hex_string(name))
}

fn lock<Held>(held: &Mutex<Held>) -> std::sync::MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}
