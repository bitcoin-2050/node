//! I2P, an encrypted network whose addresses are made from keys. The node reaches it through the bridge of a router on this machine or near it, which
//! its operator names (`-i2psam`): it calls the peers that are there, and may be called by them.

mod address;
mod bridge;
mod callers;
mod destination;
mod session;

pub use address::{HASH_BYTES, I2P_PORT, I2P_SUFFIX, I2pAddress, I2pAddressError};
pub use bridge::I2pError;
pub use callers::{I2pCaller, I2pCallers, I2pNews};
pub use destination::I2P_KEY_FILE_NAME;
pub use session::{CallFrom, I2pConnection, I2pReach, I2pSession, I2pSettings, I2pWay};

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]
mod tests;
