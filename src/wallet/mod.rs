//! The wallet: a descriptor wallet with the RPC surface and behaviour, written from the sources and
//! the BIPs, never copied.

pub mod arguments;
pub mod chain_source;
pub mod context;
pub mod crypter;
pub mod descriptor;
pub mod hashes;
pub mod keys;
pub mod launch;
pub mod log;
pub mod migration;
pub mod model;
pub mod news;
pub mod notifications;
pub mod options;
pub mod relock;
pub mod rescan;
pub mod resubmission;
pub mod rpc;
pub mod script;
pub mod serialize;
pub mod settings_file;
pub mod spend;
pub mod storage;
pub mod unread_blocks;
pub(crate) mod wallet_name;

#[cfg(test)]
#[cfg(target_os = "linux")]
mod secrets_in_memory_tests;
