//! Tor's control port: the node asks the Tor of its operator for an onion service that leads to
//! it, and for the way to the others.

pub mod authentication;
mod control_port;
pub mod control_reply;
mod controller;
pub mod service_key;

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::wallet::keys::secret_text::SecretText;

pub use self::control_port::ControlAddress;
pub use self::controller::{TorController, TorNews};

/// The usual port of Tor's control port.
pub const DEFAULT_CONTROL_PORT: u16 = 9_051;
/// Where the control port is unless `-torcontrol` says otherwise.
pub const DEFAULT_CONTROL_ADDRESS: &str = "127.0.0.1:9051";

/// The onion service the node asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnionServiceSettings {
    /// `-torcontrol`.
    pub control: ControlAddress,
    /// `-torpassword`, when given.
    pub password: Option<ControlPassword>,
    /// The file that keeps the service's key, and so its address, from one run to the next.
    pub key_file: PathBuf,
    /// Whether the node learns from Tor the way to the other onion services: not when `-onion` says
    /// it.
    pub way_to_tor: WayToTor,
}

/// Who says which proxy leads to the onion services.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WayToTor {
    /// Tor, by its control port.
    AskedOfTor,
    /// The operator, by `-onion`.
    Given,
}

/// Where the onion service leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceTarget {
    /// The port of the service: the chain's usual one always, since another would tell this node
    /// from the rest.
    pub service_port: u16,
    /// The address the node listens on for the service.
    pub address: SocketAddr,
}

/// The password of the control port, never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlPassword(SecretText);

impl ControlPassword {
    /// The password `text`; `None` when it is empty.
    #[must_use]
    pub fn new(text: &str) -> Option<ControlPassword> {
        (!text.is_empty()).then(|| ControlPassword(SecretText::of_parts(&[text])))
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ControlPassword {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ControlPassword(..)")
    }
}
