//! The JSON-RPC interface: the server, the requests it reads and the methods it answers.

pub mod addresses;
pub mod allow_list;
pub mod allowed_methods;
pub mod amount;
pub mod answers;
pub mod auth;
pub mod bech32_errors;
mod call_log;
pub(crate) mod call_options;
pub(crate) mod coin_lookups;
pub mod coin_stats;
mod command_help;
pub mod context;
pub(crate) mod deprecated;
pub(crate) mod destination_order;
mod guesses;
pub mod http;
pub mod json;
pub mod methods;
pub mod params;
mod places;
pub(crate) mod previous_outputs;
pub mod protocol;
pub mod psbt_json;
pub(crate) mod raw_transaction;
pub(crate) mod running_scan;
pub(crate) mod scan_objects;
pub mod script_display;
pub mod server;
pub(crate) mod shared_answers;
pub(crate) mod shared_params;
pub(crate) mod strict_object;
pub mod table;
pub mod transaction_json;
mod waiting_room;

#[cfg(test)]
mod reading_tests;
#[cfg(test)]
#[path = "../../tests/support/rpc_client.rs"]
#[allow(dead_code, reason = "the tests of the whole node use the rest")]
mod test_client;
