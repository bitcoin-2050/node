//! `-ipcconnect` end to end: a call reaches a fake node over its Unix socket.

use std::path::{Path, PathBuf};

use super::{result_reply, run_with};
use crate::tools::test_support::{PlayedTerminal, fake_server, scratch_directory};

/// What the fake node's `Rpc.executeRpc` received: the request, the endpoint, the user.
type ReceivedIpcCall = (String, String, String);

/// A fake node's `Init`: `construct` and `makeRpc`, nothing else.
struct FakeInit {
    rpc: std::sync::Arc<FakeRpc>,
}

/// A fake node's `Rpc`: answers `reply` and records each call.
struct FakeRpc {
    reply: String,
    received: std::sync::Mutex<Vec<ReceivedIpcCall>>,
}

impl bitcoin2050_ipc::rpc::server::Capability for FakeInit {
    fn interface(&self) -> bitcoin2050_ipc::schema::InterfaceId {
        bitcoin2050_ipc::schema::init::INIT
    }

    fn call(
        &self,
        call: &mut bitcoin2050_ipc::rpc::server::IncomingCall<'_>,
    ) -> Result<(), bitcoin2050_ipc::rpc::ExceptionInfo> {
        let failed = |error: bitcoin2050_ipc::wire::WireError| {
            bitcoin2050_ipc::rpc::ExceptionInfo::failed(error.to_string())
        };
        if call.method() == bitcoin2050_ipc::schema::init::CONSTRUCT {
            let thread_map = call.thread_map();
            let results = call.results();
            let root = results
                .init_root(bitcoin2050_ipc::schema::init::construct_struct::SIZE)
                .map_err(failed)?;
            return results
                .set_capability(
                    root,
                    bitcoin2050_ipc::schema::init::construct_struct::THREAD_MAP,
                    thread_map,
                )
                .map_err(failed);
        }
        assert_eq!(call.method(), bitcoin2050_ipc::schema::init::MAKE_RPC);
        let rpc: std::sync::Arc<dyn bitcoin2050_ipc::rpc::server::Capability> = self.rpc.clone();
        let results = call.results();
        let root = results
            .init_root(bitcoin2050_ipc::schema::pointer_result::SIZE)
            .map_err(failed)?;
        results
            .set_capability(root, bitcoin2050_ipc::schema::pointer_result::RESULT, rpc)
            .map_err(failed)
    }
}

impl bitcoin2050_ipc::rpc::server::Capability for FakeRpc {
    fn interface(&self) -> bitcoin2050_ipc::schema::InterfaceId {
        bitcoin2050_ipc::schema::rpc_interface::RPC
    }

    fn call(
        &self,
        call: &mut bitcoin2050_ipc::rpc::server::IncomingCall<'_>,
    ) -> Result<(), bitcoin2050_ipc::rpc::ExceptionInfo> {
        use bitcoin2050_ipc::schema::rpc_interface::execute_rpc_params;
        let failed = |error: bitcoin2050_ipc::wire::WireError| {
            bitcoin2050_ipc::rpc::ExceptionInfo::failed(error.to_string())
        };
        let params = call.params();
        let text_of = |field| -> Result<String, bitcoin2050_ipc::rpc::ExceptionInfo> {
            Ok(params.pointer(field).text().map_err(failed)?.to_owned())
        };
        let received = (
            text_of(execute_rpc_params::REQUEST)?,
            text_of(execute_rpc_params::URI)?,
            text_of(execute_rpc_params::USER)?,
        );
        self.received.lock().unwrap().push(received);
        let results = call.results();
        let root = results
            .init_root(bitcoin2050_ipc::schema::pointer_result::SIZE)
            .map_err(failed)?;
        results
            .set_text(
                root,
                bitcoin2050_ipc::schema::pointer_result::RESULT,
                &self.reply,
            )
            .map_err(failed)
    }
}

/// A fake node serving one connection on `socket`, answering `reply`; the join handle gives the
/// calls it received once the client closed the connection.
fn fake_ipc_node(socket: &Path, reply: &str) -> std::thread::JoinHandle<Vec<ReceivedIpcCall>> {
    let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
    let rpc = std::sync::Arc::new(FakeRpc {
        reply: reply.to_owned(),
        received: std::sync::Mutex::new(Vec::new()),
    });
    std::thread::spawn(move || {
        let (stream, _address) = listener.accept().unwrap();
        let bootstrap = std::sync::Arc::new(FakeInit {
            rpc: std::sync::Arc::clone(&rpc),
        });
        let settings = bitcoin2050_ipc::rpc::server::ServerSettings::new("fake-node");
        bitcoin2050_ipc::rpc::server::serve_connection(stream, bootstrap, settings).unwrap();
        rpc.received.lock().unwrap().clone()
    })
}

/// A regtest data directory with its network's directory, short enough for a socket.
fn regtest_directory(name: &str) -> (PathBuf, PathBuf) {
    let directory = scratch_directory(name);
    let network = directory.join("regtest");
    std::fs::create_dir_all(&network).unwrap();
    (directory, network)
}

#[test]
fn passing_a_node_socket_in_the_data_directory_carries_the_call_by_default() {
    let (directory, network) = regtest_directory("ipc-auto");
    let node = fake_ipc_node(&network.join("node.sock"), &result_reply("42"));
    let datadir = format!("-datadir={}", directory.display());
    let outcome = run_with(
        &[&datadir, "-regtest", "-rpcport=1", "getblockcount"],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "42\n"));
    let received = node.join().unwrap();
    assert_eq!(received.len(), 1);
    let (request, endpoint, user) = &received[0];
    assert!(
        request.starts_with(r#"{"method":"getblockcount","params":[],"#),
        "{request}"
    );
    assert_eq!((endpoint.as_str(), user.as_str()), ("/", ""));
}

#[test]
fn breaking_an_explicit_socket_that_is_not_there_gets_the_advice() {
    let (directory, _network) = regtest_directory("ipc-missing");
    let datadir = format!("-datadir={}", directory.display());
    let outcome = run_with(
        &[&datadir, "-regtest", "-ipcconnect=unix", "getblockcount"],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!(outcome.exit_code, 1);
    assert_eq!(
        outcome.stderr,
        "error: No such file or directory\n\nProbably bitcoin2050-node is not running or not listening on a unix socket. Can be started with:\n\n    bitcoin2050-node -chain=regtest -ipcbind=unix\n"
    );
}

#[test]
fn neutral_no_ipc_connect_keeps_http_with_a_socket_present() {
    let (directory, network) = regtest_directory("ipc-disabled");
    let _listener = std::os::unix::net::UnixListener::bind(network.join("node.sock")).unwrap();
    let replies = vec![(200, result_reply("7"))];
    let (port, server) = fake_server(replies);
    let datadir = format!("-datadir={}", directory.display());
    let port_option = format!("-rpcport={port}");
    let outcome = run_with(
        &[
            &datadir,
            "-regtest",
            &port_option,
            "-rpcpassword=x",
            "-noipcconnect",
            "getblockcount",
        ],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "7\n"));
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn inverse_a_wallet_and_a_user_go_to_the_ipc_call_as_endpoint_and_user() {
    let (directory, network) = regtest_directory("ipc-wallet");
    let socket = network.join("w.sock");
    let node = fake_ipc_node(&socket, &result_reply("1.5"));
    let datadir = format!("-datadir={}", directory.display());
    let address = format!("-ipcconnect=unix:{}", socket.display());
    let outcome = run_with(
        &[
            &datadir,
            "-regtest",
            &address,
            "-rpcuser=alice",
            "-rpcwallet=my wallet",
            "getbalance",
        ],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!((outcome.exit_code, outcome.stdout.as_str()), (0, "1.5\n"));
    let received = node.join().unwrap();
    let (_request, endpoint, user) = &received[0];
    assert_eq!(
        (endpoint.as_str(), user.as_str()),
        ("/wallet/my%20wallet", "alice")
    );
}

#[test]
fn derived_an_address_that_is_not_a_unix_one_gets_the_message_and_advice() {
    let (directory, _network) = regtest_directory("ipc-tcp");
    let datadir = format!("-datadir={}", directory.display());
    let outcome = run_with(
        &[&datadir, "-regtest", "-ipcconnect=tcp:1", "getblockcount"],
        "",
        &PlayedTerminal::default(),
        &directory,
    );
    assert_eq!(outcome.exit_code, 1);
    assert!(
        outcome.stderr.starts_with(
            "error: Unrecognized address 'tcp:1'\n\nProbably bitcoin2050-node is not running"
        ),
        "{}",
        outcome.stderr
    );
}
