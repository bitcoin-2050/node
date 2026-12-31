//! The interface of mining software (`-ipcbind`) on Windows, where its programs speak through no socket of this kind:
//! the option is read as on the other systems, then refused with the reason. `getblocktemplate` and the mining
//! interfaces of the RPC are there on every system.

pub mod address;

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;

use crate::mempool::service::SharedMempool;
use crate::mining::MiningService;
use crate::rpc::context::RpcContext;
use crate::services::chain_view::PublishedChain;
use crate::services::requests::LocalRequests;
use address::IpcAddress;

/// What the interface would read and ask.
#[derive(Debug, Clone)]
pub struct IpcServices {
    /// The chain the follower publishes, and its tip notification.
    pub chain: PublishedChain,
    /// The way to the follower.
    pub requests: LocalRequests,
    /// The template path.
    pub mining: Arc<MiningService>,
    /// The mempool, read for the transactions a client asks.
    pub mempool: Option<SharedMempool>,
    /// The RPC context; none when the node serves no RPC methods.
    pub rpc: Option<Arc<RpcContext>>,
}

/// Why the interface did not start.
#[derive(Debug)]
pub struct IpcBindError {
    pub address: String,
}

impl std::fmt::Display for IpcBindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Unable to bind to IPC address '{}'. This interface is not offered on Windows: use the RPC server.",
            self.address
        )
    }
}

impl std::error::Error for IpcBindError {}

/// A server that never runs.
#[derive(Debug)]
pub struct IpcServer {
    never: Infallible,
}

impl IpcServer {
    /// Refuses the first of `addresses`.
    ///
    /// # Errors
    ///
    /// [`IpcBindError`], always.
    pub fn bind(
        addresses: &[IpcAddress],
        _services: &Arc<IpcServices>,
    ) -> Result<IpcServer, IpcBindError> {
        let address = addresses.first().map(ToString::to_string);
        Err(IpcBindError {
            address: address.unwrap_or_default(),
        })
    }

    /// The sockets listened on.
    #[must_use]
    pub fn socket_paths(&self) -> Vec<PathBuf> {
        match self.never {}
    }

    /// Stops listening.
    pub fn stop(self) {
        match self.never {}
    }
}
