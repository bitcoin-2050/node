//! Where the node keeps its data: a data directory per user, the configuration file at its top, and
//! each test network in a subdirectory of it, the main network at the top.

use std::path::{Path, PathBuf};

use crate::chain::ChainName;
use crate::signet_options::SIGNET_DIRECTORY;

/// The configuration file's default name.
pub const CONFIG_FILE_NAME: &str = "bitcoin.conf";
/// The state file's name in the network's data directory: its directory holds the state on disk
/// (`chainstate/`), the blocks (`blocks/`) and the node's other files.
pub const STATE_FILE_NAME: &str = "utxo-set.bin";

/// The systems whose default data directory differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// macOS: `~/Library/Application Support/<name>`.
    MacOs,
    /// Windows: `%LOCALAPPDATA%\<name>`, here under the home directory.
    Windows,
    /// Every other Unix: `~/.<name in lower case>`.
    Unix,
}

impl Platform {
    /// The system the node was built for.
    #[must_use]
    pub const fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(target_os = "windows") {
            Platform::Windows
        } else {
            Platform::Unix
        }
    }
}

/// The variable that names the user's home directory.
const HOME_VARIABLE: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// The user's home directory, as the system names it to its programs.
#[must_use]
pub fn home_directory() -> Option<PathBuf> {
    std::env::var_os(HOME_VARIABLE).map(PathBuf::from)
}

/// The default data directory under `home_directory`, in the places under the node's own name.
#[must_use]
pub fn default_data_directory(home_directory: &Path, platform: Platform) -> PathBuf {
    match platform {
        Platform::MacOs => home_directory.join("Library/Application Support/Bitcoin-2050"),
        Platform::Windows => home_directory.join("AppData/Local/Bitcoin-2050"),
        Platform::Unix => home_directory.join(".bitcoin-2050"),
    }
}

/// The subdirectory of a network's data: none for the main network.
#[must_use]
pub const fn network_subdirectory(chain: ChainName) -> Option<&'static str> {
    match chain {
        ChainName::Mainnet => None,
        ChainName::Testnet3 => Some("testnet3"),
        ChainName::Testnet4 => Some("testnet4"),
        ChainName::Signet => Some(SIGNET_DIRECTORY),
        ChainName::Regtest | ChainName::TunedRegtest(_) => Some("regtest"),
        ChainName::OwnSignet(own_signet) => Some(own_signet.directory()),
        ChainName::Own(own_chain) => Some(own_chain.directory()),
    }
}

/// The directory of `chain`'s data under `data_directory`.
#[must_use]
pub fn network_directory(data_directory: &Path, chain: ChainName) -> PathBuf {
    match network_subdirectory(chain) {
        Some(subdirectory) => data_directory.join(subdirectory),
        None => data_directory.to_path_buf(),
    }
}

/// The JSON-RPC port of each network.
#[must_use]
pub const fn default_rpc_port(chain: ChainName) -> u16 {
    match chain {
        ChainName::Mainnet => 8_332,
        ChainName::Testnet3 => 18_332,
        ChainName::Testnet4 => 48_332,
        ChainName::Signet | ChainName::OwnSignet(_) => 38_332,
        ChainName::Own(own_chain) => own_chain.rpc_port(),
        ChainName::Regtest | ChainName::TunedRegtest(_) => 18_443,
    }
}

/// The section of a configuration file a network reads.
#[must_use]
pub const fn config_section(chain: ChainName) -> &'static str {
    chain.text()
}
