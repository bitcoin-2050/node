//! The blocks at their turn: the coins they spend are brought into the memory, from the coins kept by
//! earlier writes, from the write under way or from the engine, then the blocks are connected there.
//! The coins of the blocks that wait are read ahead.

use std::sync::Arc;

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinsAhead, CreationRule, OutPoint, SpentCoins,
};
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::prepared_set::{
    BlocksToLink, KeyPreparer, KeyedOutPoints, PreparedKeys, PreparedSet, SpentTogether,
};
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{ConnectedTogether, Crew, OrderedSet, SharedTask};

use super::every_strand::split_together;
use super::layers::LayersBeneath;
use super::started_write::StandingInWrite;
use super::{NetChange, PagedUtxoState};
use crate::clock::Instant;
use crate::coin_store::CoinReaders;

/// The coins looked up ahead at once, for every block that waits for its turn: about what eighty
/// ordinary blocks of the mainnet's tip read from the engine.
const MOST_COINS_READ_AHEAD: usize = 131_072;

/// The coins being read for a block that waits for its turn.
#[derive(Debug)]
pub(super) struct WaitingBlockCoins {
    coins: CoinsAhead,
    wanted_count: usize,
}

/// The layers over the engine, lent to the threads that look coins up in them.
#[derive(Clone)]
struct LayersToRead {
    memory: PreparedSet,
    kept: PreparedSet,
    write: Option<Arc<NetChange>>,
}

impl LayersToRead {
    /// The outpoints of `spends` that no layer has, sorted.
    fn those_lacked(&self, mut spends: KeyedOutPoints) -> Vec<OutPoint> {
        spends.retain_keys(|key| {
            let is_created_by_the_write = self
                .write
                .as_ref()
                .is_some_and(|write| write.created.coin_at(key).is_some());
            self.memory.coin_at(key).is_none()
                && self.kept.coin_at(key).is_none()
                && !is_created_by_the_write
        });
        let mut lacked = spends.into_outpoints();
        lacked.sort_unstable();
        lacked
    }
}

impl PagedUtxoState {
    /// Asks the engine for the coins `wanted` by the block at `height`, unless the blocks that wait
    /// already want as many as may be read ahead. A coin spent since, that only an invalid block asks
    /// for, is read for nothing: at the turn of the block, it is not taken.
    fn ask_ahead(&mut self, height: u32, wanted: Vec<OutPoint>) {
        let mut wanted_ahead = wanted.len();
        for block_coins in self.read_ahead.values() {
            wanted_ahead = wanted_ahead.saturating_add(block_coins.wanted_count);
        }
        let is_nobody_reading = self.coin_readers == CoinReaders::Nobody;
        if wanted.is_empty() || is_nobody_reading || wanted_ahead > MOST_COINS_READ_AHEAD {
            return;
        }
        let block_coins = WaitingBlockCoins {
            wanted_count: wanted.len(),
            coins: self.engine.read_ahead(wanted),
        };
        self.read_ahead.insert(height, block_coins);
    }

    /// The coins read ahead for the block at `height`, whose turn has come; those of the heights
    /// below, which no block claimed, go.
    fn take_read_ahead_of(&mut self, height: u32) -> Option<CoinsAhead> {
        let later_heights = self.read_ahead.split_off(&height.saturating_add(1));
        let mut up_to_height = std::mem::replace(&mut self.read_ahead, later_heights);
        let waiting = up_to_height.remove(&height)?;
        Some(waiting.coins)
    }

    /// Copies from the engine into the memory each coin of `outpoints` the memory lacks and the
    /// engine holds. One already copied since the last write was spent since: `from_engine` says so when
    /// the coin is about to enter the memory, and it stays out. To ask before too would be to look up
    /// every spent coin twice.
    fn bring_from_engine(
        &mut self,
        mut outpoints: KeyedOutPoints,
        ahead: Option<CoinsAhead>,
    ) -> Result<Vec<u32>, ApplyError> {
        self.memory.leave_those_lacked(&mut outpoints);
        outpoints.retain_keys(|key| {
            let Some(coin) = self.kept.take_at(key) else {
                return true;
            };
            if self.from_engine.insert(*key) {
                self.memory.put_at(*key, coin);
            }
            false
        });
        for (outpoint, coin) in self.bring_from_the_write(&mut outpoints) {
            if self.from_engine.insert(self.memory.key_of(&outpoint)) {
                self.memory.take_in(&outpoint, coin)?;
            }
        }
        let mut wanted = outpoints.into_outpoints();
        wanted.sort_unstable();
        wanted.dedup();
        let found = self.read_from_engine(&wanted, ahead)?;
        let mut brought_heights = Vec::new();
        for (outpoint, coin) in wanted.into_iter().zip(found) {
            let Some(coin) = coin else {
                continue;
            };
            if !self.from_engine.insert(self.memory.key_of(&outpoint)) {
                continue;
            }
            brought_heights.push(coin.height);
            self.memory.take_in(&outpoint, coin)?;
        }
        Ok(brought_heights)
    }

    /// For each block, the outpoints among those it spends that neither the memory, nor the coins
    /// kept, nor the write under way has, sorted. `keyed` hashes what it spends, if nobody did.
    fn those_lacked<Spends: Send + 'static>(
        &mut self,
        spends_by_block: Vec<Spends>,
        keyed: fn(&LayersToRead, Spends) -> KeyedOutPoints,
        crew: &Crew<'_>,
    ) -> Vec<Vec<OutPoint>> {
        let emptied_memory = self.memory.empty_with_same_salt();
        let emptied_kept = self.kept.empty_with_same_salt();
        let layers = Arc::new(LayersToRead {
            memory: std::mem::replace(&mut self.memory, emptied_memory),
            kept: std::mem::replace(&mut self.kept, emptied_kept),
            write: self
                .started_write
                .as_ref()
                .map(|started| Arc::clone(&started.change)),
        });
        let mut tasks: Vec<SharedTask<Vec<OutPoint>>> = Vec::with_capacity(spends_by_block.len());
        for spends in spends_by_block {
            let layers = Arc::clone(&layers);
            tasks.push(Box::new(move || {
                let keyed_spends = keyed(&layers, spends);
                layers.those_lacked(keyed_spends)
            }));
        }
        let lacked = crew.share(tasks);
        let layers = Arc::unwrap_or_clone(layers);
        self.memory = layers.memory;
        self.kept = layers.kept;
        lacked
    }

    /// The coins at `wanted`, sorted, those `ahead` found first.
    fn read_from_engine(
        &mut self,
        wanted: &[OutPoint],
        ahead: Option<CoinsAhead>,
    ) -> Result<Vec<Option<Coin>>, ApplyError> {
        let read_started = Instant::now();
        let found = match ahead {
            Some(ahead) => self.engine.coins_read_together_after(wanted, ahead)?,
            None => self.engine.coins_read_together(wanted)?,
        };
        self.lookup_wait = self.lookup_wait.saturating_add(read_started.elapsed());
        Ok(found)
    }

    /// Whether `blocks` can be connected together. The cache must be large enough for its tables to be
    /// split among the threads. Where BIP30 applies, none of the coins they create
    /// may be one that the engine or the write under way holds, spent since or not; and after a
    /// block undone, another branch may create again a coin of the engine.
    ///
    /// # Errors
    ///
    /// The engine could not be read.
    fn can_link(&self, blocks: &[CheckedBlock]) -> Result<bool, ApplyError> {
        let is_large = self.memory.is_split() || self.kept.is_split();
        if !is_large || self.has_undone_a_block {
            return Ok(false);
        }
        let mut created = Vec::new();
        for block in blocks {
            if self.duplicate_checks.applies_at(block.height()) {
                created.extend(created_by(block.changes()));
            }
        }
        let is_being_written = created.iter().any(|outpoint| {
            !matches!(self.standing_in_write(outpoint), StandingInWrite::Untouched)
        });
        if is_being_written {
            return Ok(false);
        }
        created.sort_unstable();
        created.dedup();
        let met = self.engine.coins_read_together(&created)?;
        Ok(met.iter().all(Option::is_none))
    }

    /// Connects `blocks` in the memory, their coins taken from the layers beneath it, and gives what
    /// each spent; none when they must be connected one by one, the state as it was.
    ///
    /// # Errors
    ///
    /// An internal fault: the blocks are connected, and the coins they spent unknown.
    fn link(
        &mut self,
        blocks: &BlocksToLink,
        crew: &Crew<'_>,
    ) -> Result<Option<Vec<SpentCoins>>, ApplyError> {
        let Some(spent) = self.over_the_layers(|memory, layers| memory.link(blocks, layers, crew))
        else {
            return Ok(None);
        };
        let Some(mut spent) = spent else {
            return Ok(None);
        };
        let is_every_coin_there = self.give_awaited_coins(blocks.blocks(), &mut spent);
        // A failure of the engine comes again at the block it stops, once they are connected one by one.
        if !matches!(is_every_coin_there, Ok(true)) {
            self.over_the_layers(|memory, layers| memory.unlink(blocks, spent, layers, crew));
            return Ok(None);
        }
        let spend_count = u64::try_from(blocks.spends_from_before()).unwrap_or(u64::MAX);
        self.spend_sources.spends = self.spend_sources.spends.saturating_add(spend_count);
        spent.into_spent_coins(blocks, crew).map(Some)
    }

    /// Does `work` on the memory and on the layers beneath its strands.
    fn over_the_layers<Done>(
        &mut self,
        work: impl FnOnce(&mut PreparedSet, &mut Vec<LayersBeneath>) -> Done,
    ) -> Option<Done> {
        if !split_together(&mut self.memory, &mut self.kept) {
            return None;
        }
        let write = self.started_write.as_ref().map(|started| &started.change);
        let mut layers = LayersBeneath::take_from(&mut self.from_engine, &mut self.kept, write)?;
        let done = work(&mut self.memory, &mut layers);
        LayersBeneath::give_back(layers, &mut self.from_engine, &mut self.kept);
        Some(done)
    }

    /// Reads from the engine the coins that `blocks`, linked, still await; whether each was there.
    fn give_awaited_coins(
        &mut self,
        blocks: &[CheckedBlock],
        spent: &mut SpentTogether,
    ) -> Result<bool, ApplyError> {
        for (block_position, block) in blocks.iter().enumerate() {
            let ahead = self.take_read_ahead_of(block.height());
            let wanted = spent.awaited_by(block_position);
            let found = self.read_from_engine(&wanted, ahead)?;
            for coin in found.iter().flatten() {
                self.spend_sources
                    .count_read(coin.height, Some(block.height()));
            }
            if !spent.give(block_position, found) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The coins `changes` spends and does not create itself, `prepared` by the check stage or
    /// worked out here, brought from the engine, those `ahead` found first.
    pub(super) fn bring_spent_coins(
        &mut self,
        changes: &BlockChanges,
        prepared: Option<&PreparedKeys>,
        ahead: Option<CoinsAhead>,
    ) -> Result<(), ApplyError> {
        let spends = self.memory.spends_from_before(changes, prepared);
        let spend_count = u64::try_from(spends.len()).unwrap_or(u64::MAX);
        let brought_heights = self.bring_from_engine(spends, ahead)?;
        self.spend_sources.spends = self.spend_sources.spends.saturating_add(spend_count);
        let block_height = creation_height_of(changes);
        for coin_height in brought_heights {
            self.spend_sources.count_read(coin_height, block_height);
        }
        Ok(())
    }

    /// The coins of the engine the creations of `changes` meet, brought into the memory: where
    /// BIP30 applies, every new coin's outpoint, so that the memory refuses a duplicate.
    pub(super) fn bring_coins_creations_meet(
        &mut self,
        changes: &BlockChanges,
    ) -> Result<(), ApplyError> {
        let Some(height) = creation_height_of(changes) else {
            return Ok(());
        };
        let checks_duplicates = self.duplicate_checks.applies_at(height);
        let mut met = Vec::new();
        for transaction in &changes.transactions {
            for creation in &transaction.created {
                let may_replace = creation.rule == CreationRule::MayReplaceExisting;
                if checks_duplicates || may_replace {
                    met.push(creation.outpoint);
                }
            }
        }
        let met = self.memory.keyed(met.iter());
        self.bring_from_engine(met, None)?;
        Ok(())
    }

    /// Notes the coins brought from the engine that the creations of `changes`, connected,
    /// replaced: the BIP30 repeats, and any coin a reorganisation undid and its other branch
    /// creates again. No other creation can meet a coin of the engine: it would be a second
    /// transaction with the same txid.
    pub(super) fn note_replaced_engine_coins(&mut self, changes: &BlockChanges) {
        let height = creation_height_of(changes);
        let is_checked = height.is_none_or(|height| self.duplicate_checks.applies_at(height));
        let may_all_replace = self.has_undone_a_block || is_checked;
        for transaction in &changes.transactions {
            for creation in &transaction.created {
                let may_replace =
                    may_all_replace || creation.rule == CreationRule::MayReplaceExisting;
                if may_replace && self.is_from_engine(&creation.outpoint) {
                    self.replaced_from_engine.insert(creation.outpoint);
                }
            }
        }
    }

    /// The coins `changes` created, brought from the engine, to undo the block.
    pub(super) fn bring_created_coins(&mut self, changes: &BlockChanges) -> Result<(), ApplyError> {
        let created: Vec<OutPoint> = created_by(changes).collect();
        let created = self.memory.keyed(created.iter());
        self.bring_from_engine(created, None)?;
        Ok(())
    }
}

/// The outpoints of the coins `changes` creates.
fn created_by(changes: &BlockChanges) -> impl Iterator<Item = OutPoint> + '_ {
    let created = changes
        .transactions
        .iter()
        .flat_map(|transaction| transaction.created.iter());
    created.map(|creation| creation.outpoint)
}

/// The height of the block `changes` comes from, as its first new coin says; `None` for a block
/// that creates nothing.
fn creation_height_of(changes: &BlockChanges) -> Option<u32> {
    let first_transaction = changes.transactions.first()?;
    let first_creation = first_transaction.created.first()?;
    Some(first_creation.coin.height)
}

impl OrderedSet for PagedUtxoState {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        OrderedSet::key_preparer(&self.memory)
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.finish_write_once_done()
            .map_err(|error| ApplyError::Storage {
                description: error.to_string(),
            })?;
        let ahead = self.take_read_ahead_of(block.height());
        self.bring_spent_coins(block.changes(), block.prepared_keys(), ahead)?;
        self.bring_coins_creations_meet(block.changes())?;
        let spent = OrderedSet::connect_checked(&mut self.memory, block)?;
        self.note_replaced_engine_coins(block.changes());
        self.connected.one_by_one = self.connected.one_by_one.saturating_add(1);
        Ok(spent)
    }

    fn connects_together(&self) -> bool {
        true
    }

    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        crew: &Crew<'_>,
    ) -> ConnectedTogether {
        if let Err(error) = self.finish_write_once_done() {
            return ConnectedTogether::stopped_by(ApplyError::Storage {
                description: error.to_string(),
            });
        }
        // A failure of the engine comes again at the block it stops.
        if !matches!(self.can_link(&blocks), Ok(true)) {
            return ConnectedTogether::one_by_one(blocks, |block| self.connect_checked(block));
        }
        let blocks = match BlocksToLink::from_checked(blocks) {
            Ok(blocks) => blocks,
            Err(blocks) => {
                return ConnectedTogether::one_by_one(blocks, |block| self.connect_checked(block));
            }
        };
        match self.link(&blocks, crew) {
            Ok(Some(spent)) => {
                let block_count = u64::try_from(spent.len()).unwrap_or(u64::MAX);
                self.connected.together = self.connected.together.saturating_add(block_count);
                blocks.connected_with(spent)
            }
            Ok(None) => ConnectedTogether::one_by_one(blocks.into_blocks(), |block| {
                self.connect_checked(block)
            }),
            Err(fault) => ConnectedTogether::stopped_by(fault),
        }
    }

    fn read_ahead(&mut self, waiting: &CheckedBlock) {
        self.read_ahead_together(&[waiting], &Crew::alone());
    }

    fn read_ahead_together(&mut self, waiting: &[&CheckedBlock], crew: &Crew<'_>) {
        let mut heights = Vec::with_capacity(waiting.len());
        let mut spends = Vec::with_capacity(waiting.len());
        for block in waiting {
            if self.read_ahead.contains_key(&block.height()) {
                // Announced before it was checked, with the batch before its own.
                continue;
            }
            heights.push(block.height());
            let of_block = self
                .memory
                .spends_from_before(block.changes(), block.prepared_keys());
            spends.push(of_block);
        }
        let lacked = self.those_lacked(spends, |_layers, spends| spends, crew);
        for (height, wanted) in heights.into_iter().zip(lacked) {
            self.ask_ahead(height, wanted);
        }
    }

    fn read_ahead_unchecked_together(
        &mut self,
        first_height: u32,
        spent_by_block: Vec<Vec<OutPoint>>,
        crew: &Crew<'_>,
    ) {
        let keyed = |layers: &LayersToRead, spent: Vec<OutPoint>| layers.memory.keyed(spent.iter());
        let lacked = self.those_lacked(spent_by_block, keyed, crew);
        for (height, wanted) in (first_height..).zip(lacked) {
            self.ask_ahead(height, wanted);
        }
    }

    fn read_ahead_unchecked(&mut self, height: u32, spent: &[OutPoint]) {
        self.read_ahead_unchecked_together(height, vec![spent.to_vec()], &Crew::alone());
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        // The blocks that waited behind it do not follow the set any more.
        self.read_ahead.clear();
        self.has_undone_a_block = true;
        OrderedSet::disconnect_connected(&mut self.memory, block)
    }
}
