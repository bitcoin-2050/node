//! The node's measures, for a program that watches it (`-metricsbind`): `GET /metrics` gives them all
//! in the text format of Prometheus, numbers only.
//!
//! They are given without a password, so what they say is chosen: no address of a peer, no wallet, no
//! path, no hash. And they are only ever given on this computer or a private network ([`address`]).

pub mod address;
mod readings;
pub mod server;
mod text;

pub use readings::measures_of;
