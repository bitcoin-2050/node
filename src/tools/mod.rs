//! The programs that come with the node.

/// The command-line client.
pub const CLI_NAME: &str = "bitcoin2050-cli";

pub mod args;
pub mod cli;
pub mod terminal;
#[cfg(test)]
mod test_support;
pub mod text;
pub mod tx_tool;
pub mod univalue;
pub mod util_tool;
pub mod version;
pub mod wallet_tool;
pub mod wrapper;
