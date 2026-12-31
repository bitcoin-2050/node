//! The daemon decides every script with the node's own code: the elliptic curve is the only C
//! library it holds.

/// How the names of a script interpreter written in C begin.
const OTHER_SYMBOL_PREFIX: &[u8] = b"btck_";
/// How the names of the curve library begin: the one C library the daemon holds.
const SECP256K1_SYMBOL_PREFIX: &[u8] = b"secp256k1_";

fn holds(program: &[u8], name: &[u8]) -> bool {
    program.windows(name.len()).any(|window| window == name)
}

/// The curve's names are looked for the same way: a program stripped of its names cannot pass.
#[test]
fn derived_the_daemon_holds_one_c_library_alone() {
    for daemon in [
        env!("CARGO_BIN_EXE_bitcoin2050d"),
        env!("CARGO_BIN_EXE_bitcoin2050-node"),
    ] {
        let program = std::fs::read(daemon).unwrap();

        assert!(holds(&program, SECP256K1_SYMBOL_PREFIX), "{daemon}");
        assert!(!holds(&program, OTHER_SYMBOL_PREFIX), "{daemon}");
    }
}
