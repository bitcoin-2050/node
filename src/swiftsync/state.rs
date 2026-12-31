//! The background chainstate's state under `SwiftSync`.

use std::ops::ControlFlow;
use std::path::Path;
use std::{fmt, io};

use bitcoin2050_consensus::Network;
use bitcoin2050_swiftsync::{
    Aggregates, CoinHasher, CoinbaseEntry, CoinbaseOutputs, HintedBlock, HintsfileError, Salt,
    StepFault, apply_hints, first_repeated_coinbase,
};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinWalkSnapshot, OutPoint, SpentCoins, StoreStatistics,
    TransactionChanges, UtxoStore, held_files,
};
use bitcoin2050_validation::OrderedSet;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::prepared_set::KeyPreparer;
use bitcoin2050_validation::verify::ConnectedBlock;

use crate::chain::ChainName;
use crate::coin_store::CoinReaders;
use crate::coin_writes::CoinWrites;
use crate::coins_cache::{CacheUsage, WriteCause};
use crate::paged_state::{EngineReport, PagedUtxoState};
use crate::state::{Checkpoint, StateError, UtxoState, inaccessible_at};
use crate::swiftsync::hints::LoadedHints;
use crate::swiftsync::peer_source::{PeerSpentCoins, SourceError, SpentCoinsSource};
use crate::swiftsync::plan::read_plan;
use crate::swiftsync::spent_coins::{OwnRecords, SpentCoinsFault, assemble_spent_coins};
use crate::sync::Persistence;
use crate::validation_waits::StateWaits;

/// The first height a `SwiftSync` state connects: the genesis block is never connected.
const FIRST_CONNECTED_HEIGHT: u32 = 1;

/// Why the state cannot be concluded. Never a verdict on a block: a fault may come from a server or
/// a hint as well as from the chain, and the ordered validation decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwiftSyncFault {
    /// A block given out of chain order.
    OutOfOrder {
        /// The height expected.
        expected_height: u32,
        /// The height given.
        given_height: u32,
    },
    /// No server could give a block's spent coins.
    Source(SourceError),
    /// A server's answer does not fit its block.
    AnswerDoesNotFit {
        /// The block's height.
        height: u32,
        /// How.
        fault: SpentCoinsFault,
    },
    /// The hints of a block cannot be read.
    Hints(HintsfileError),
    /// The `swiftsync` crate's step refuses a block.
    Step(StepFault),
    /// The final set refuses a block's survivors.
    FinalSet {
        /// The block's height.
        height: u32,
        /// Why.
        error: ApplyError,
    },
    /// The validation took a block back: it refused a block.
    BlockTakenBack {
        /// How many blocks were connected then.
        connected_block_count: u32,
    },
    /// The state was asked to apply or undo a block outside the validation.
    UsedOutsideTheValidation,
    /// The state ends before the base block.
    NotEveryBlock {
        /// The last height connected.
        last_height: u32,
        /// The base block's height.
        base_height: u32,
    },
    /// Two coinbases share a txid (BIP30, as the `swiftsync` crate checks it without a set).
    DuplicateCoinbaseTxid {
        /// The first block with it.
        first_height: u32,
        /// The second block with it.
        second_height: u32,
    },
    /// `Agg_inputs` and `Agg_outputs` differ at the base block: a hint, a spent coin or the chain
    /// is wrong.
    AggregatesDiffer,
}

impl fmt::Display for SwiftSyncFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SwiftSyncFault::OutOfOrder {
                expected_height,
                given_height,
            } => write!(
                formatter,
                "block {given_height} given, {expected_height} expected"
            ),
            SwiftSyncFault::Source(source_error) => write!(formatter, "{source_error}"),
            SwiftSyncFault::AnswerDoesNotFit { height, fault } => {
                write!(formatter, "block {height}: {fault}")
            }
            SwiftSyncFault::Hints(hints_error) => write!(formatter, "{hints_error}"),
            SwiftSyncFault::Step(step_fault) => write!(formatter, "{step_fault}"),
            SwiftSyncFault::FinalSet { height, error } => {
                write!(formatter, "block {height}: final set: {error}")
            }
            SwiftSyncFault::BlockTakenBack {
                connected_block_count,
            } => write!(
                formatter,
                "a block was refused after {connected_block_count} blocks"
            ),
            SwiftSyncFault::UsedOutsideTheValidation => {
                formatter.write_str("asked to apply or undo a block outside the validation")
            }
            SwiftSyncFault::NotEveryBlock {
                last_height,
                base_height,
            } => write!(
                formatter,
                "the state stops at {last_height}, before the base block {base_height}"
            ),
            SwiftSyncFault::DuplicateCoinbaseTxid {
                first_height,
                second_height,
            } => write!(
                formatter,
                "the coinbases of blocks {first_height} and {second_height} share a txid (BIP30)"
            ),
            SwiftSyncFault::AggregatesDiffer => formatter.write_str(
                "Agg_inputs and Agg_outputs differ: a hint, a spent coin or the chain is wrong",
            ),
        }
    }
}

impl std::error::Error for SwiftSyncFault {}

/// What a `SwiftSync` state is built from, besides its final set.
pub struct SwiftSyncSetup {
    pub chain: ChainName,
    /// The base block the hints are for.
    pub base: ChainTip,
    pub hints: LoadedHints,
    /// Blocks whose outputs the state keeps to answer the newest inputs itself.
    pub own_records_window: u32,
    /// Where the spent coins come from.
    pub source: Box<dyn SpentCoinsSource>,
    /// The secret salt of this validation.
    pub salt: Salt,
}

/// The state of a `SwiftSync` session (module documentation).
pub struct SwiftSyncState {
    final_set: PagedUtxoState,
    rule_chain: Network,
    base: ChainTip,
    hints: LoadedHints,
    hasher: CoinHasher,
    aggregates: Aggregates,
    coinbases: Vec<CoinbaseEntry>,
    own_records: OwnRecords,
    source: Box<dyn SpentCoinsSource>,
    next_height: u32,
    fault: Option<SwiftSyncFault>,
}

/// Never prints the hasher: its state after the salt is worth the salt.
impl fmt::Debug for SwiftSyncState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SwiftSyncState")
            .field("base", &self.base)
            .field("next_height", &self.next_height)
            .field("fault", &self.fault)
            .finish_non_exhaustive()
    }
}

impl SwiftSyncState {
    /// A state over `final_set`, empty after the genesis block, as `setup` says.
    #[must_use]
    pub fn new(final_set: PagedUtxoState, setup: SwiftSyncSetup) -> SwiftSyncState {
        SwiftSyncState {
            final_set,
            rule_chain: setup.chain.rule_chain(),
            base: setup.base,
            hints: setup.hints,
            hasher: CoinHasher::new(&setup.salt),
            aggregates: Aggregates::ZERO,
            coinbases: Vec::new(),
            own_records: OwnRecords::new(setup.own_records_window),
            source: setup.source,
            next_height: FIRST_CONNECTED_HEIGHT,
            fault: None,
        }
    }

    /// The first fault met, if any: the state can then never be concluded.
    #[must_use]
    pub fn fault(&self) -> Option<&SwiftSyncFault> {
        self.fault.as_ref()
    }

    /// The final set, once every block to the base is in, the coinbases unique and the two
    /// aggregates equal; the caller then compares its hash with the anchor.
    ///
    /// # Errors
    ///
    /// [`SwiftSyncFault`]: the first fault met, or the first check of the whole chain that fails.
    pub fn conclude(mut self) -> Result<PagedUtxoState, SwiftSyncFault> {
        if let Some(fault) = self.fault.take() {
            return Err(fault);
        }
        let last_height = self.next_height.saturating_sub(1);
        if last_height != self.base.height {
            return Err(SwiftSyncFault::NotEveryBlock {
                last_height,
                base_height: self.base.height,
            });
        }
        if let Some((first_height, second_height)) = first_repeated_coinbase(&mut self.coinbases) {
            return Err(SwiftSyncFault::DuplicateCoinbaseTxid {
                first_height,
                second_height,
            });
        }
        if !self.aggregates.are_equal() {
            return Err(SwiftSyncFault::AggregatesDiffer);
        }
        Ok(self.final_set)
    }

    /// Keeps `fault`, the first only, and stops the validation with it.
    fn stop_on(&mut self, fault: SwiftSyncFault) -> ApplyError {
        let description = format!("swiftsync: {fault}");
        crate::log_warning!("[swiftsync] {fault}");
        if self.fault.is_none() {
            self.fault = Some(fault);
        }
        ApplyError::Storage { description }
    }

    /// What `SwiftSync` makes of one block: its spent coins, its hints, the step, its survivors in
    /// the final set.
    fn connect_block(&mut self, block: &CheckedBlock) -> Result<SpentCoins, SwiftSyncFault> {
        let height = block.height();
        if height != self.next_height {
            return Err(SwiftSyncFault::OutOfOrder {
                expected_height: self.next_height,
                given_height: height,
            });
        }
        let block_hash = block.block().header.block_hash();
        let changes = block.changes();
        self.own_records.add_block(changes);
        let cutoff = self.own_records.cutoff_for(height);
        let answer = self
            .source
            .spent_coins(height, &block_hash, cutoff)
            .map_err(SwiftSyncFault::Source)?;
        let assembled =
            assemble_spent_coins(&block_hash, changes, &answer, cutoff, &self.own_records);
        let spent_coins = match assembled {
            Ok(spent_coins) => spent_coins,
            Err(fault) => {
                self.source.drop_server_for(&fault);
                return Err(SwiftSyncFault::AnswerDoesNotFit { height, fault });
            }
        };
        let hints = self
            .hints
            .unspent_indices(height)
            .map_err(SwiftSyncFault::Hints)?;
        let coinbase_outputs = CoinbaseOutputs::of_block(self.rule_chain, height, &block_hash);
        let hinted = HintedBlock {
            height,
            changes,
            spent_coins: &spent_coins,
            hints: &hints,
            coinbase_outputs,
        };
        let outcome = apply_hints(&hinted, &self.hasher).map_err(SwiftSyncFault::Step)?;
        self.keep_survivors(height, outcome.survivors)?;
        self.aggregates = self.aggregates.combined_with(outcome.aggregates);
        self.coinbases.extend(outcome.coinbase);
        self.next_height = height.saturating_add(1);
        Ok(outcome.spent)
    }

    /// Writes the outputs hinted unspent into the final set.
    fn keep_survivors(
        &mut self,
        height: u32,
        survivors: Vec<bitcoin2050_utxo_store::CoinCreation>,
    ) -> Result<(), SwiftSyncFault> {
        if survivors.is_empty() {
            return Ok(());
        }
        let creations = BlockChanges {
            transactions: vec![TransactionChanges {
                spent: Vec::new(),
                created: survivors,
            }],
        };
        self.final_set
            .apply_block(&creations)
            .map_err(|error| SwiftSyncFault::FinalSet { height, error })?;
        Ok(())
    }
}

impl OrderedSet for SwiftSyncState {
    /// No key is prepared: the final set takes only the survivors, by `apply_block`.
    fn key_preparer(&self) -> Option<KeyPreparer> {
        None
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        if let Some(fault) = self.fault.clone() {
            return Err(self.stop_on(fault));
        }
        match self.connect_block(block) {
            Ok(spent) => Ok(spent),
            Err(fault) => Err(self.stop_on(fault)),
        }
    }

    /// The validation refused a block after connecting it: the state is marked, and the ordered
    /// validation will take over.
    fn disconnect_connected(&mut self, _block: &ConnectedBlock) -> Result<(), ApplyError> {
        let connected_block_count = self.next_height.saturating_sub(FIRST_CONNECTED_HEIGHT);
        let fault = SwiftSyncFault::BlockTakenBack {
            connected_block_count,
        };
        if self.fault.is_none() {
            self.fault = Some(fault);
        }
        Ok(())
    }
}

impl UtxoStore for SwiftSyncState {
    fn apply_block(&mut self, _changes: &BlockChanges) -> Result<SpentCoins, ApplyError> {
        Err(self.stop_on(SwiftSyncFault::UsedOutsideTheValidation))
    }

    fn undo_block(
        &mut self,
        _changes: &BlockChanges,
        _spent_coins: &SpentCoins,
    ) -> Result<(), ApplyError> {
        Err(self.stop_on(SwiftSyncFault::UsedOutsideTheValidation))
    }

    /// A survivor kept so far: only the final set is held.
    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Coin>, ApplyError> {
        self.final_set.coin(outpoint)
    }

    fn coin_count(&self) -> usize {
        self.final_set.coin_count()
    }
}

/// The hashes of `header_chain` from the genesis block to `base`, if it holds `base` at its height.
fn chain_hashes_to(
    header_chain: &bitcoin2050_p2p::header_chain::HeaderChain,
    base: ChainTip,
) -> Option<Vec<bitcoin2050_primitives::BlockHash>> {
    let mut hashes = Vec::new();
    for height in 0..=base.height {
        hashes.push(header_chain.hash_at(height)?);
    }
    if hashes.last() != Some(&base.block_hash) {
        return None;
    }
    Some(hashes)
}

impl UtxoState for SwiftSyncState {
    /// Never a state to resume: its aggregates are salted with a secret never written, so an
    /// interrupted `SwiftSync` starts over, from the genesis block.
    fn read_checkpoint(
        _persistence: &Persistence,
        _chain: ChainName,
    ) -> Result<Option<Checkpoint<SwiftSyncState>>, StateError> {
        Ok(None)
    }

    /// A fresh state from the plan in `persistence`'s directory: the hints read and checked, a new
    /// salt from the system, the BIP-455 client, an empty final set (any earlier one removed).
    fn empty_after_genesis(
        persistence: Option<&Persistence>,
        chain: ChainName,
        expected_coin_count: usize,
    ) -> Result<SwiftSyncState, StateError> {
        let persistence = persistence.ok_or(StateError::NoDirectory)?;
        let directory = persistence
            .state_file
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let swiftsync_error = |reason: String| StateError::SwiftSync { reason };
        let plan = read_plan(&directory).map_err(|error| swiftsync_error(error.to_string()))?;
        let hints = LoadedHints::load(&plan.hints_file, plan.base.height)
            .map_err(|error| swiftsync_error(error.to_string()))?;
        let salt =
            Salt::from_operating_system().map_err(|error| swiftsync_error(error.to_string()))?;
        let source = PeerSpentCoins::new(chain, plan.base, plan.own_records_window, &plan.servers)
            .map_err(|error| swiftsync_error(error.to_string()))?;
        remove_earlier_final_set(persistence)?;
        let final_set =
            PagedUtxoState::empty_after_genesis(Some(persistence), chain, expected_coin_count)?;
        let setup = SwiftSyncSetup {
            chain,
            base: plan.base,
            hints,
            own_records_window: plan.own_records_window,
            source: Box::new(source),
            salt,
        };
        Ok(SwiftSyncState::new(final_set, setup))
    }

    fn write_checkpoint(
        &mut self,
        persistence: &Persistence,
        chain: ChainName,
        tip: ChainTip,
        cause: WriteCause,
    ) -> Result<(), StateError> {
        UtxoState::write_checkpoint(&mut self.final_set, persistence, chain, tip, cause)
    }

    /// The hashes of our own header chain to the base block go to the BIP-455 client: no server is
    /// asked for its headers.
    fn note_header_chain(&mut self, header_chain: &bitcoin2050_p2p::header_chain::HeaderChain) {
        let Some(hashes) = chain_hashes_to(header_chain, self.base) else {
            crate::log_warning!(
                "[swiftsync] the header chain does not reach the base block {}: the servers' headers are read",
                self.base.block_hash
            );
            return;
        };
        self.source.take_chain_hashes(std::sync::Arc::new(hashes));
    }

    fn take_dialer(&mut self, dialer: &crate::dialer::Dialer) {
        self.source.take_dialer(dialer);
    }

    fn take_coin_writes(&mut self, writes: CoinWrites) {
        UtxoState::take_coin_writes(&mut self.final_set, writes);
    }

    fn has_planned_crashes(&self) -> bool {
        UtxoState::has_planned_crashes(&self.final_set)
    }

    fn take_coin_readers(&mut self, readers: CoinReaders) -> Result<(), StateError> {
        UtxoState::take_coin_readers(&mut self.final_set, readers)
    }

    fn put_files_together(&mut self) -> Result<(), StateError> {
        UtxoState::put_files_together(&mut self.final_set)
    }

    fn walk_coins(
        &self,
        visit: &mut dyn FnMut(&OutPoint, &Coin) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, StateError> {
        UtxoState::walk_coins(&self.final_set, visit)
    }

    fn cache_usage(&self) -> Option<CacheUsage> {
        UtxoState::cache_usage(&self.final_set)
    }

    fn cache_usage_if_kept(&self) -> Option<CacheUsage> {
        UtxoState::cache_usage_if_kept(&self.final_set)
    }

    fn go_back_to(
        &mut self,
        _base: ChainTip,
        _spent_since: Vec<(OutPoint, Coin)>,
    ) -> Result<(), StateError> {
        // It validates a history whose end is known: no other branch ever takes its place.
        Err(StateError::SwiftSync {
            reason: "a history does not go back".to_owned(),
        })
    }

    fn engine_report(&self) -> Option<EngineReport> {
        UtxoState::engine_report(&self.final_set)
    }

    fn engine_statistics(&self) -> Option<StoreStatistics> {
        UtxoState::engine_statistics(&self.final_set)
    }

    fn engine_resident_bytes(&self) -> Option<u64> {
        UtxoState::engine_resident_bytes(&self.final_set)
    }

    fn write_waits(&self) -> StateWaits {
        UtxoState::write_waits(&self.final_set)
    }

    fn walks_from_snapshots(&self) -> bool {
        UtxoState::walks_from_snapshots(&self.final_set)
    }

    fn coin_walk_snapshot(&self) -> Option<Result<CoinWalkSnapshot, StateError>> {
        UtxoState::coin_walk_snapshot(&self.final_set)
    }
}

/// Removes the final set an interrupted `SwiftSync` left: it is never resumed.
fn remove_earlier_final_set(persistence: &Persistence) -> Result<(), StateError> {
    let directory = persistence.chainstate_directory();
    match held_files::remove_dir_all(&directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed.map_err(|error| inaccessible_at(&directory, &error)),
    }
}
