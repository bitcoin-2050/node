//! `Rpc.executeRpc`: a JSON-RPC request executed as the HTTP server executes it, on the node's
//! method table.

use std::sync::Arc;

use bitcoin2050_ipc::rpc::ExceptionInfo;
use bitcoin2050_ipc::rpc::server::{Capability, IncomingCall, METHOD_NOT_IMPLEMENTED, WipeBytes};
use bitcoin2050_ipc::schema::rpc_interface::{EXECUTE_RPC, RPC, execute_rpc_params};
use bitcoin2050_ipc::schema::{InterfaceId, pointer_result};
use zeroize::Zeroize;

use super::init::{read, written};
use crate::rpc::context::RpcContext;
use crate::rpc::server::{execute_request_value, read_request};
use crate::rpc::table::MethodTable;

/// What a request that is not JSON gets, in the words mining programs read.
const INVALID_JSON_ERROR: &str = "std::exception: invalid JSON received over IPC";
/// What a notification gets: `null`.
const NULL_REPLY: &str = "null";

/// A connection's `Rpc`.
pub(super) struct RpcServer {
    context: Option<Arc<RpcContext>>,
    table: MethodTable,
}

impl RpcServer {
    /// The `Rpc` of a node whose RPC context is `context` (none: no method served).
    pub(super) fn new(context: Option<Arc<RpcContext>>) -> RpcServer {
        RpcServer {
            context,
            table: MethodTable::standard(),
        }
    }

    fn execute(&self, request: &str, uri: &str, user: &str) -> Result<String, ExceptionInfo> {
        let Some(context) = self.context.as_deref() else {
            return Err(ExceptionInfo::failed(
                "this node serves no RPC methods (start it with -server or an -rpcport)",
            ));
        };
        // The reader, as the HTTP server reads a body.
        let parsed = read_request(request.as_bytes())
            .ok_or_else(|| ExceptionInfo::failed(INVALID_JSON_ERROR))?;
        let reply = execute_request_value(context, &self.table, &parsed, uri, user);
        Ok(reply.map_or_else(|| NULL_REPLY.to_owned(), |json| json.to_answer("")))
    }
}

impl Capability for RpcServer {
    fn interface(&self) -> InterfaceId {
        RPC
    }

    fn call(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        if call.method() != EXECUTE_RPC {
            return Err(ExceptionInfo::unimplemented(METHOD_NOT_IMPLEMENTED));
        }
        let params = call.params();
        let request = params
            .pointer(execute_rpc_params::REQUEST)
            .text()
            .map_err(read)?;
        let uri = params
            .pointer(execute_rpc_params::URI)
            .text()
            .map_err(read)?;
        let user = params
            .pointer(execute_rpc_params::USER)
            .text()
            .map_err(read)?;
        let mut reply = self.execute(request, uri, user)?;
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        let answered = results.set_text(root, pointer_result::RESULT, &reply);
        // It may show a private key.
        reply.zeroize();
        answered.map_err(written)
    }

    /// A request may give a passphrase, and its answer show a private key. Blocks go through other objects, which wipe
    /// nothing.
    fn wipe(&self) -> Option<WipeBytes> {
        Some(<[u8]>::zeroize)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use bitcoin2050_ipc::rpc::server::Capability;

    use super::{NULL_REPLY, RpcServer};
    use crate::rpc::allowed_methods::AllowedMethods;
    use crate::rpc::context::RpcContext;

    const UPTIME: &str = r#"{"jsonrpc":"2.0","id":1,"method":"uptime"}"#;

    fn server_with_lists(lists: &[&str]) -> RpcServer {
        let lists: Vec<String> = lists.iter().map(|list| (*list).to_owned()).collect();
        let mut context = RpcContext::for_tests();
        context.allowed_methods = AllowedMethods::of_options(&lists, None);
        RpcServer::new(Some(Arc::new(context)))
    }

    /// The local socket is another way in, not a way around the lists.
    #[test]
    fn inverse_the_lists_of_the_users_hold_on_the_local_socket() {
        let server = server_with_lists(&["reader:getblockcount"]);

        assert_eq!(server.execute(UPTIME, "/", "reader").unwrap(), NULL_REPLY);
        assert_eq!(server.execute(UPTIME, "/", "").unwrap(), NULL_REPLY);
    }

    /// What held a passphrase, or the key that an answer shows, is written over once the client has its answer.
    #[test]
    fn breaking_what_a_request_carries_is_wiped_by_the_local_socket() {
        let mut request = *b"walletpassphrase";

        let wipe = server_with_lists(&[]).wipe().unwrap();
        wipe(&mut request);

        assert_eq!(request, [0; 16]);
    }

    /// The objects that the node serves by its socket, and whether what held their calls is wiped. A new one is added here with a reason: whoever writes it has
    /// asked whether its calls carry a passphrase or a key.
    #[test]
    fn derived_each_object_of_the_socket_says_whether_its_calls_are_wiped() {
        const WIPED: &str = "a command carries a passphrase, and its answer a private key";
        const PUBLIC: &str = "blocks, headers and fees, which every node has";
        let decided = BTreeMap::from([
            ("RpcServer", (WIPED, true)),
            ("NodeInit", ("gives the other objects", false)),
            (
                "EchoServer",
                ("gives back what its own client wrote", false),
            ),
            ("MiningServer", (PUBLIC, false)),
            ("BlockTemplateServer", (PUBLIC, false)),
        ]);
        let mut served = BTreeMap::new();
        let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for file in rust_files_under(&sources) {
            let text = std::fs::read_to_string(&file).unwrap();
            for block in text.split("\nimpl Capability for ").skip(1) {
                let name = block.split_whitespace().next().unwrap().to_owned();
                let its_methods = block.split("\n}\n").next().unwrap();
                served.insert(name, its_methods.contains("fn wipe(&self)"));
            }
        }

        let expected: BTreeMap<String, bool> = decided
            .into_iter()
            .map(|(name, (_reason, is_wiped))| (name.to_owned(), is_wiped))
            .collect();
        assert_eq!(served, expected);
    }

    fn rust_files_under(directory: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(rust_files_under(&path));
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn neutral_without_a_list_the_local_socket_answers_everyone() {
        let server = server_with_lists(&[]);

        let answer = server.execute(UPTIME, "/", "").unwrap();

        assert!(
            answer.starts_with(r#"{"jsonrpc":"2.0","result":"#),
            "{answer}"
        );
    }
}
