//! `Init`, the bootstrap capability of every connection, and `Echo`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050_ipc::rpc::ExceptionInfo;
use bitcoin2050_ipc::rpc::server::{Capability, IncomingCall, METHOD_NOT_IMPLEMENTED};
use bitcoin2050_ipc::schema::echo::{DESTROY as ECHO_DESTROY, ECHO, ECHO_METHOD, echo_params};
use bitcoin2050_ipc::schema::init::{
    CONSTRUCT, INIT, MAKE_ECHO, MAKE_MINING, MAKE_MINING_OLD_2, MAKE_MINING_OLD_2_ERROR, MAKE_RPC,
    construct_struct,
};
use bitcoin2050_ipc::schema::{InterfaceId, pointer_result};
use bitcoin2050_ipc::wire::WireError;

use super::IpcServices;
use super::mining::{MiningServer, cxx_exception};
use super::rpc_interface::RpcServer;
use super::waits::{WaitInterrupt, WaitOutcome, wait_for_tip, watch_cancellation};

/// The error of results that could not be written.
pub(super) fn written(error: WireError) -> ExceptionInfo {
    ExceptionInfo::failed(format!("the results could not be written: {error}"))
}

/// The error of parameters that could not be read.
pub(super) fn read(error: WireError) -> ExceptionInfo {
    ExceptionInfo::failed(format!("the parameters could not be read: {error}"))
}

/// Returns `capability` as the call's `result @0`; a null capability for `None`.
pub(super) fn return_capability(
    call: &mut IncomingCall<'_>,
    capability: Option<Arc<dyn Capability>>,
) -> Result<(), ExceptionInfo> {
    let results = call.results();
    let root = results.init_root(pointer_result::SIZE).map_err(written)?;
    let Some(capability) = capability else {
        return Ok(());
    };
    results
        .set_capability(root, pointer_result::RESULT, capability)
        .map_err(written)
}

/// The error of `makeMining` and `makeRpc` in a process spawned with `-ipcfd`, whose node is
/// not started (`super::spawned`).
pub(super) const NODE_NOT_STARTED: &str =
    "the node is not started: a process spawned with -ipcfd serves Echo alone";

/// A connection's `Init`.
pub(super) struct NodeInit {
    /// The node's objects; none in a process spawned with `-ipcfd`.
    services: Option<Arc<IpcServices>>,
    /// Set at the first call of the client: its connection keeps its place from then on.
    has_called: Arc<AtomicBool>,
}

impl NodeInit {
    /// The `Init` of a connection to a node serving `services`, which sets `has_called` at the client's first call.
    pub(super) fn new(services: Arc<IpcServices>, has_called: Arc<AtomicBool>) -> NodeInit {
        NodeInit {
            services: Some(services),
            has_called,
        }
    }

    /// The `Init` of a process spawned with `-ipcfd`, whose node is not started.
    pub(super) fn spawned() -> NodeInit {
        NodeInit {
            services: None,
            has_called: Arc::new(AtomicBool::new(false)),
        }
    }

    /// `construct`: the connection's `ThreadMap` for the client's; the node never calls back, so
    /// the client's own `ThreadMap` is not kept.
    fn construct(call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let thread_map = call.thread_map();
        let results = call.results();
        let root = results.init_root(construct_struct::SIZE).map_err(written)?;
        results
            .set_capability(root, construct_struct::THREAD_MAP, thread_map)
            .map_err(written)
    }

    /// `makeMining`: once the chain is loaded; a null capability when the node shuts down first.
    fn make_mining(
        services: &Arc<IpcServices>,
        call: &mut IncomingCall<'_>,
    ) -> Result<(), ExceptionInfo> {
        let chain = &services.chain;
        let cancellation = Arc::clone(call.cancellation());
        watch_cancellation(chain, &cancellation);
        let no_interrupt = WaitInterrupt::default();
        let is_loaded = match chain.tip() {
            Some(_) => true,
            None => {
                wait_for_tip(chain, None, None, &no_interrupt, &cancellation)
                    != WaitOutcome::Interrupted
            }
        };
        if !is_loaded {
            return return_capability(call, None);
        }
        let mining = MiningServer::new(Arc::clone(services));
        return_capability(call, Some(Arc::new(mining)))
    }

    /// The node's objects, or the error of a process whose node is not started.
    fn started_services(&self) -> Result<&Arc<IpcServices>, ExceptionInfo> {
        self.services
            .as_ref()
            .ok_or_else(|| ExceptionInfo::failed(NODE_NOT_STARTED))
    }
}

impl Capability for NodeInit {
    fn interface(&self) -> InterfaceId {
        INIT
    }

    fn call(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        self.has_called.store(true, Ordering::Release);
        let method = call.method();
        if method == CONSTRUCT {
            return NodeInit::construct(call);
        }
        if method == MAKE_ECHO {
            return return_capability(call, Some(Arc::new(EchoServer)));
        }
        if method == MAKE_MINING {
            return NodeInit::make_mining(self.started_services()?, call);
        }
        if method == MAKE_RPC {
            let rpc = RpcServer::new(self.started_services()?.rpc.clone());
            return return_capability(call, Some(Arc::new(rpc)));
        }
        if method == MAKE_MINING_OLD_2 {
            return Err(cxx_exception(MAKE_MINING_OLD_2_ERROR));
        }
        Err(ExceptionInfo::unimplemented(METHOD_NOT_IMPLEMENTED))
    }
}

/// `Echo`: returns its text.
struct EchoServer;

impl Capability for EchoServer {
    fn interface(&self) -> InterfaceId {
        ECHO
    }

    fn call(&self, call: &mut IncomingCall<'_>) -> Result<(), ExceptionInfo> {
        let method = call.method();
        if method == ECHO_DESTROY {
            return Ok(());
        }
        if method != ECHO_METHOD {
            return Err(ExceptionInfo::unimplemented(METHOD_NOT_IMPLEMENTED));
        }
        let text = call
            .params()
            .pointer(echo_params::ECHO)
            .text()
            .map_err(read)?
            .to_owned();
        let results = call.results();
        let root = results.init_root(pointer_result::SIZE).map_err(written)?;
        results
            .set_text(root, pointer_result::RESULT, &text)
            .map_err(written)
    }
}
