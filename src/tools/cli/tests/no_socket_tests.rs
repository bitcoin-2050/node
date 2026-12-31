//! `-ipcconnect` on Windows, end to end: no node listens there, and an address given is refused.

use super::{call, result_reply, run_with};
use crate::tools::test_support::{PlayedTerminal, scratch_directory};

#[test]
fn passing_a_call_goes_over_http_unless_told_otherwise() {
    for words in [
        &["getblockcount"][..],
        &["-ipcconnect=auto", "getblockcount"],
        &["-noipcconnect", "getblockcount"],
    ] {
        let (outcome, requests) = call("http-alone", words, vec![(200, &result_reply("7"))]);

        assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "7\n"));
        assert_eq!(requests.len(), 1);
    }
}

#[test]
fn breaking_an_address_given_is_refused_with_the_way_that_works() {
    let directory = scratch_directory("no-socket");
    let datadir = format!("-datadir={}", directory.display());
    for address in ["unix", "unix:node.sock", "tcp:1"] {
        let option = format!("-ipcconnect={address}");

        let outcome = run_with(
            &[&datadir, "-regtest", &option, "getblockcount"],
            "",
            &PlayedTerminal::default(),
            &directory,
        );

        assert_eq!(outcome.exit_code, 1);
        assert_eq!(
            outcome.stderr,
            format!("error: {option}: this interface is not offered on Windows, use -rpcconnect\n")
        );
    }
}
