//! A Bitcoin node: it downloads the chain from its peers, checks every rule of every block, keeps the
//! set of unspent coins, and answers wallets and miners.
//!
//! The way of a block, from a peer to the disk:
//!
//! - [`peer_pool`] holds the connections, one [`peer`] each, and [`header_sync`] finds the chain with
//!   the most work;
//! - [`block_scheduler`] decides which peer gives which block, and [`receipt_check`] looks at what
//!   comes;
//! - the validation, a crate of its own, checks the block against the coins of [`paged_state`];
//! - [`storage`] writes the block, what undoes it, and the index of both.
//!
//! [`sync`] runs this until the tip, then [`follow`] takes over, block by block, and
//! [`background_validation`] checks the history under a snapshot at the same time.
//!
//! Around it: [`mempool`] and [`tx_relay`] for the transactions not yet in a block, [`mining`] for
//! the templates, [`wallet`] for the coins of the user, [`metrics`] for who watches the node, and
//! [`rpc`], [`rest`], [`zmq`] and [`ipc`] for the programs that talk to it. The programs themselves are in `src/bin/` and [`tools`].

pub mod accept_failures;
pub mod accept_wait;
pub mod active_chain;
pub mod address;
pub mod address_book;
pub mod address_index;
pub mod address_relay;
pub mod allocator_settings;
pub mod anchors_file;
pub mod archive;
pub mod arguments;
pub mod as_map;
pub mod assume_valid;
pub mod awaited_block;
pub mod background;
pub mod background_validation;
pub mod ban_list;
mod base32;
pub mod block_download;
pub mod block_filter;
pub mod block_filter_index;
pub mod block_filter_serving;
pub mod block_memory;
pub mod block_patience;
pub mod block_reconstruction;
pub mod block_rules;
pub mod block_scheduler;
mod block_sizes;
pub mod block_spill;
pub mod blocks_in_flight;
mod blocks_to_store;
pub mod blocks_wanted;
pub mod bloom_filter;
pub mod branch_ancestry;
pub mod cache_flush;
pub mod chain;
pub mod chain_check;
pub mod chain_work;
pub mod chainstate_share;
mod chunked_list;
pub mod clock;
mod coin_answers;
pub mod coin_stats_index;
pub mod coin_store;
pub mod coin_walk;
pub mod coin_writes;
pub mod coins_cache;
pub mod coins_not_whole;
pub mod compact_block;
pub mod compact_receipt;
pub mod compact_relay;
pub mod connection_limits;
mod connection_places;
pub mod connection_threads;
pub mod data_directory_lock;
pub mod departure_text;
pub mod deployment_options;
pub mod dialer;
mod disk_checksum;
pub mod disk_writes;
pub mod dns_seeds;
pub mod download_rates;
pub mod engine_report;
mod enough_work;
pub mod events_in_hand;
pub mod eviction;
pub mod external_signer;
pub mod fast_announce;
pub mod fee_estimation;
pub mod file_descriptors;
pub mod final_state;
pub mod fixed_seeds;
pub mod flow_control;
pub mod follow;
pub mod genesis;
pub mod going_on_alone;
pub mod handshake;
pub mod header_message_ends;
pub mod header_presync;
pub mod header_rules;
mod header_shares;
pub mod header_sync;
pub mod header_sync_peers;
pub mod header_tree;
pub mod hex_transaction;
pub mod history_counts;
pub mod hole_patience;
pub mod http_date;
pub mod i2p;
pub mod index_end;
pub mod index_progress;
mod index_walk;
pub mod interface_options;
pub mod interfaces_version;
pub mod invalidated_blocks;
#[cfg_attr(windows, path = "ipc/on_windows.rs")]
pub mod ipc;
pub mod job_threads;
pub mod kept_blocks;
#[cfg(test)]
mod known_scripts_tests;
pub mod last_blocks_check;
pub mod later_version;
pub mod lent_blocks;
pub mod lent_download;
mod linked_headers;
pub mod listen_options;
pub mod listener;
pub mod local_address;
pub mod logging;
mod lost_coins;
pub mod machine_memory;
pub mod memory_owners;
pub mod mempool;
pub mod mempool_runtime;
pub mod message_capture;
mod message_log;
pub mod metrics;
pub mod mining;
pub mod misbehaviour;
pub mod most_recent_block;
pub mod negotiation;
pub mod notify_commands;
pub mod old_blocks;
pub mod onion_address;
pub mod outbound_upkeep;
pub mod own_chain;
pub mod paged_state;
pub mod partial_merkle_tree;
pub mod peer;
pub mod peer_clocks;
pub mod peer_directions;
pub mod peer_endpoint;
pub mod peer_permissions;
pub mod peer_pool;
pub mod peers_file;
pub mod pending_state;
pub mod pid_file;
pub mod port_mapping;
pub mod private_broadcast;
pub mod process_options;
pub mod process_setup;
pub mod proxy_options;
pub mod psbt;
pub mod random;
pub mod reached_addresses;
pub mod ready_peers;
pub mod receipt_check;
mod recent_history;
pub mod reconciliation;
#[cfg(test)]
mod reference_tests;
pub mod refusal_text;
mod refused_chains;
#[cfg(test)]
#[cfg(unix)]
mod refused_looks_tests;
pub mod reindex;
pub mod relay_race;
pub mod relay_roles;
pub mod rest;
pub mod rolled_back_coins;
pub mod rolling_bloom;
pub mod rpc;
pub mod script_forms;
pub(crate) mod script_signing;
pub mod script_spends;
mod secret_bytes;
pub(crate) mod seen_items;
pub mod self_check;
pub mod served_blocks;
pub mod served_chain;
pub mod services;
pub mod settings;
pub mod sha3;
pub mod shared_chain;
pub mod shutdown;
pub mod shutdown_flush;
pub(crate) mod signed_message;
pub use bitcoin2050_validation::signet;
pub mod signet_options;
pub mod siphash;
pub mod snapshot_chainstates;
pub mod snapshot_load;
pub mod snapshot_switch;
mod socket_timeouts;
mod socket_writes;
pub mod solution_relay;
pub mod starting_over;
pub mod state;
pub mod state_form;
pub mod storage;
pub mod storage_sink;
pub mod storage_thread;
pub mod swiftsync;
pub mod sync;
mod system_files;
mod system_programs;
#[cfg(test)]
mod test_blocks;
#[cfg(test)]
mod test_branches;
#[cfg(test)]
mod test_folders;
#[cfg(test)]
mod test_folders_tests;
#[cfg(test)]
mod test_mempool;
#[cfg(test)]
mod test_open_files;
#[cfg(test)]
#[path = "../tests/support/local_ports.rs"]
#[allow(dead_code, reason = "a single port is needed here")]
mod test_ports;
pub mod thread_choice;
pub mod thread_priority;
pub mod tip_announcement;
pub mod tip_line;
pub mod tip_timeline;
pub mod tools;
pub mod tor;
pub mod traffic;
pub mod transaction_in_block;
pub mod transaction_index;
pub mod transport_text;
pub mod tuned_regtest;
pub mod tx_relay;
pub mod unfinished_state;
mod unrequested_block;
mod unwritten_end;
pub mod upload_target;
pub mod user_agent;
pub mod validation_options;
pub mod validation_waits;
pub mod wallet;
mod way_back;
pub mod ways_out;
mod whole_number;
pub mod witness_rules;
pub mod work_ahead;
pub mod zmq;
