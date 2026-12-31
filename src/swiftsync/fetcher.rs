//! One BIP-455 server's link on a thread of its own ([`crate::swiftsync::peer_source`]).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin2050_p2p::command::CommandName;
use bitcoin2050_p2p::message::{MessageFrame, NetworkMessage};
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_swiftsync::{GetSpentCoins, SPENT_COINS_COMMAND, SpentCoinsMessage};

use crate::clock::Instant;
use crate::peer::{PeerLink, PeerMessage};
use crate::swiftsync::fetch_window::FetchWindow;
use crate::swiftsync::peer_source::{ANSWER_TIMEOUT, ServerFault};
use crate::swiftsync::spent_coins::cutoff_for;

/// How long the thread waits on the socket, or for room in the window, before it looks at a close
/// request again.
const WAIT_SLICE: Duration = Duration::from_millis(50);
/// The first height whose spent coins are asked: the genesis block spends nothing.
const FIRST_REQUESTED_HEIGHT: u32 = 1;

/// What the thread works with.
#[derive(Debug)]
pub struct FetchPlan {
    /// The server.
    pub address: SocketAddr,
    /// The request's type name.
    pub request_command: CommandName,
    /// The hashes of the chain from the genesis block to the base block.
    pub hashes: Arc<Vec<BlockHash>>,
    /// Blocks whose outputs the state keeps itself, for each request's cutoff.
    pub own_records_window: u32,
}

/// An answer received, held until the validation takes it.
#[derive(Debug)]
struct HeldAnswer {
    answer: SpentCoinsMessage,
    size_bytes: usize,
}

/// What the thread and the validation share.
#[derive(Debug)]
struct FetchState {
    held: HashMap<BlockHash, HeldAnswer>,
    window: FetchWindow,
    fault: Option<ServerFault>,
    is_closing: bool,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<FetchState>,
    changed: Condvar,
}

impl Shared {
    /// The state; a lock poisoned by a panic still holds a whole state, each change being a few
    /// assignments.
    fn lock(&self) -> MutexGuard<'_, FetchState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'guard>(
        &self,
        state: MutexGuard<'guard, FetchState>,
        timeout: Duration,
    ) -> MutexGuard<'guard, FetchState> {
        let (state, _timed_out) = self
            .changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner);
        state
    }
}

/// One server, its link on its thread.
#[derive(Debug)]
pub struct ServerFetcher {
    address: SocketAddr,
    hashes: Arc<Vec<BlockHash>>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl ServerFetcher {
    /// Starts the thread over `link`, handshake done, asking as `plan` says, from height 1 to the
    /// last hash of `plan`.
    ///
    /// # Errors
    ///
    /// [`ServerFault::Unreachable`] when the thread cannot be started.
    pub fn start(link: PeerLink, plan: FetchPlan) -> Result<ServerFetcher, ServerFault> {
        let last_height = last_height_of(&plan.hashes);
        let state = FetchState {
            held: HashMap::new(),
            window: FetchWindow::new(FIRST_REQUESTED_HEIGHT, last_height),
            fault: None,
            is_closing: false,
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            changed: Condvar::new(),
        });
        let address = plan.address;
        let hashes = Arc::clone(&plan.hashes);
        let thread_shared = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("bip455-client".to_owned())
            .spawn(move || fetch_until_closed(link, &plan, &thread_shared))
            .map_err(|error| ServerFault::Unreachable(format!("client thread: {error}")))?;
        Ok(ServerFetcher {
            address,
            hashes,
            shared,
            thread: Some(thread),
        })
    }

    /// The server's address.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The answer for the block `block_hash` at `height`, as soon as the thread holds it.
    ///
    /// # Errors
    ///
    /// [`ServerFault`]: the block is not the chain's at `height`, the link failed, or no answer
    /// came within `ANSWER_TIMEOUT`.
    pub fn answer_for(
        &self,
        height: u32,
        block_hash: &BlockHash,
    ) -> Result<SpentCoinsMessage, ServerFault> {
        let index = usize::try_from(height).unwrap_or(usize::MAX);
        if self.hashes.get(index) != Some(block_hash) {
            return Err(ServerFault::BlockNotOnItsChain { height });
        }
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        let mut state = self.shared.lock();
        loop {
            if let Some(held) = state.held.remove(block_hash) {
                state.window.answer_taken(held.size_bytes);
                self.shared.changed.notify_all();
                return Ok(held.answer);
            }
            if let Some(fault) = &state.fault {
                return Err(fault.clone());
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ServerFault::Silent);
            };
            state = self.shared.wait(state, remaining);
        }
    }
}

impl Drop for ServerFetcher {
    /// Asks the thread to close the link, and waits for it: it looks at the request at least every
    /// `WAIT_SLICE`.
    fn drop(&mut self) {
        self.shared.lock().is_closing = true;
        self.shared.changed.notify_all();
        let Some(thread) = self.thread.take() else {
            return;
        };
        if thread.join().is_err() {
            crate::log_warning!(
                "[swiftsync] the BIP-455 client thread of {} panicked",
                self.address
            );
        }
    }
}

/// The last height of `hashes`, from the genesis block.
fn last_height_of(hashes: &[BlockHash]) -> u32 {
    let last_index = hashes.len().saturating_sub(1);
    u32::try_from(last_index).unwrap_or(u32::MAX)
}

/// The thread: requests and answers until the validation closes the link or a fault ends it; the
/// fault is left for the validation.
fn fetch_until_closed(mut link: PeerLink, plan: &FetchPlan, shared: &Shared) {
    let outcome = fetch(&mut link, plan, shared);
    {
        let mut state = shared.lock();
        if let Err(fault) = outcome
            && !state.is_closing
        {
            state.fault = Some(fault);
        }
    }
    shared.changed.notify_all();
    if let Err(close_error) = link.close() {
        crate::log_debug!(
            crate::logging::LogCategory::Net,
            "[swiftsync] closing {}: {close_error}",
            plan.address
        );
    }
}

/// What the thread does next.
enum FetchStep {
    /// Send these heights' requests, then read.
    Send(Vec<u32>),
    /// Nothing awaited and no room: wait for the validation to take answers.
    WaitForRoom,
    /// The validation closes the link.
    Close,
}

fn fetch(link: &mut PeerLink, plan: &FetchPlan, shared: &Shared) -> Result<(), ServerFault> {
    let mut requested: HashSet<BlockHash> = HashSet::new();
    let mut awaited_since = Instant::now();
    loop {
        let heights = match next_step(shared) {
            FetchStep::Close => return Ok(()),
            FetchStep::WaitForRoom => {
                wait_for_room(shared);
                awaited_since = Instant::now();
                continue;
            }
            FetchStep::Send(heights) => heights,
        };
        for height in heights {
            send_request(link, plan, height, &mut requested)?;
        }
        match receive_answer(link, &mut requested)? {
            Some(held) => {
                hold(shared, held);
                awaited_since = Instant::now();
            }
            None if awaited_since.elapsed() >= ANSWER_TIMEOUT => return Err(ServerFault::Silent),
            None => {}
        }
    }
}

/// The requests the window has room for, or why none goes.
fn next_step(shared: &Shared) -> FetchStep {
    let mut state = shared.lock();
    if state.is_closing {
        return FetchStep::Close;
    }
    let mut heights = Vec::new();
    while let Some(height) = state.window.next_request() {
        heights.push(height);
    }
    if heights.is_empty() && !state.window.has_requests_in_flight() {
        return FetchStep::WaitForRoom;
    }
    FetchStep::Send(heights)
}

/// Waits a slice for the validation to take answers or close the link.
fn wait_for_room(shared: &Shared) {
    let state = shared.lock();
    if state.is_closing {
        return;
    }
    drop(shared.wait(state, WAIT_SLICE));
}

fn send_request(
    link: &mut PeerLink,
    plan: &FetchPlan,
    height: u32,
    requested: &mut HashSet<BlockHash>,
) -> Result<(), ServerFault> {
    let index = usize::try_from(height).unwrap_or(usize::MAX);
    let Some(block_hash) = plan.hashes.get(index).copied() else {
        return Err(ServerFault::BlockNotOnItsChain { height });
    };
    let request = GetSpentCoins {
        block_hash,
        cutoff: cutoff_for(plan.own_records_window, height),
    };
    let frame = MessageFrame {
        command: plan.request_command,
        payload: request.encode(),
    };
    link.send(&NetworkMessage::Unknown(frame))
        .map_err(|error| ServerFault::Unreachable(error.to_string()))?;
    requested.insert(block_hash);
    Ok(())
}

/// The next `bspent` within a slice, checked: read strictly, and for a block asked for and not
/// answered yet; `None` when none came.
fn receive_answer(
    link: &mut PeerLink,
    requested: &mut HashSet<BlockHash>,
) -> Result<Option<HeldAnswer>, ServerFault> {
    let received = link
        .receive_before(Instant::now() + WAIT_SLICE)
        .map_err(|error| ServerFault::Unreachable(error.to_string()))?;
    let Some(PeerMessage::Decoded(NetworkMessage::Unknown(frame))) = received else {
        return Ok(None);
    };
    if frame.command.as_text() != SPENT_COINS_COMMAND {
        return Ok(None);
    }
    let answer = SpentCoinsMessage::decode(&frame.payload)
        .map_err(|error| ServerFault::Undecodable(error.to_string()))?;
    if !requested.remove(&answer.block_hash) {
        return Err(ServerFault::UnrequestedBlock(answer.block_hash));
    }
    Ok(Some(HeldAnswer {
        answer,
        size_bytes: frame.payload.len(),
    }))
}

/// Holds `held` for the validation, and wakes it.
fn hold(shared: &Shared, held: HeldAnswer) {
    let mut state = shared.lock();
    state.window.answer_arrived(held.size_bytes);
    state.held.insert(held.answer.block_hash, held);
    drop(state);
    shared.changed.notify_all();
}
