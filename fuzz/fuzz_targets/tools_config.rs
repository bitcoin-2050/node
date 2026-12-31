//! The configuration file of the programs on any bytes a `bitcoin.conf` could hold, read by
//! `bitcoin2050-cli`'s declared options: it never panics.

#![no_main]

use bitcoin2050::tools::args::ArgsManager;
use bitcoin2050::tools::cli::options::declare_cli_options;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let mut args = ArgsManager::new(None);
    declare_cli_options(&mut args);
    if args.read_config_text(input, true).is_err() {
        return;
    }
    if let Ok(chain) = args.chain_type() {
        args.select_network(chain);
    }
    for name in [
        "-rpcport",
        "-rpcuser",
        "-rpcpassword",
        "-rpcconnect",
        "-rpcwallet",
        "-datadir",
    ] {
        // Any value is allowed: only a panic would be a fault.
        std::hint::black_box(args.get_arg(name));
        std::hint::black_box(args.get_bool_arg(name, false));
        std::hint::black_box(args.get_int_arg(name, 0));
        std::hint::black_box(args.get_path_arg(name, std::path::Path::new("")));
    }
});
