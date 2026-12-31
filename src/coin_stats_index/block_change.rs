//! What one block does to the set of coins, told by its bytes and the coins it spent: made alone, whatever the blocks
//! around it.

use bitcoin2050_consensus::{BlockHeight, block_subsidy_sats};
use bitcoin2050_primitives::{Block, BlockHash, Transaction};
use bitcoin2050_swiftsync::CoinbaseOutputs;
use bitcoin2050_utxo_store::{Coin, OutPoint, is_unspendable};

use crate::chain::ChainName;
use crate::header_rules::network_parameters_of;
use crate::rpc::coin_stats::{MuHash, bogo_size_of, serialize_coin};

/// The amounts of one block, in satoshis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockAmounts {
    /// The coins it spent.
    pub prevouts_spent: u64,
    /// The coins that its coinbase created.
    pub coinbase: u64,
    /// The coins that its other transactions created.
    pub new_outputs: u64,
    pub unspendables: Unspendables,
}

/// What a block brought that nobody can ever spend, by reason, in satoshis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unspendables {
    /// The subsidy of the first block.
    pub genesis_block: u64,
    /// The coinbase that a later one with the same txid replaced (BIP30).
    pub replaced_coinbase: u64,
    /// The outputs whose script says that nobody spends them.
    pub scripts: u64,
    /// The part of the subsidy and of the fees that the miner did not take.
    pub unclaimed_rewards: u64,
}

impl Unspendables {
    /// Their sum, `None` past what a number holds.
    #[must_use]
    pub fn total(&self) -> Option<u64> {
        self.genesis_block
            .checked_add(self.replaced_coinbase)?
            .checked_add(self.scripts)?
            .checked_add(self.unclaimed_rewards)
    }
}

/// Coins that enter the set, or leave it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct CoinGroup {
    pub(super) count: u64,
    pub(super) bogo_size: u64,
    pub(super) amount_sats: u64,
    pub(super) set: MuHash,
}

impl CoinGroup {
    fn add(&mut self, outpoint: &OutPoint, coin: &Coin) -> Option<()> {
        self.count = self.count.checked_add(1)?;
        self.bogo_size = self.bogo_size.checked_add(bogo_size_of(coin))?;
        self.amount_sats = self.amount_sats.checked_add(coin.amount_sats)?;
        self.set.insert(&serialize_coin(outpoint, coin));
        Some(())
    }
}

/// What a block does to the set of coins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BlockChange {
    pub(super) block_hash: BlockHash,
    pub(super) height: u32,
    pub(super) created: CoinGroup,
    pub(super) spent: CoinGroup,
    pub(super) amounts: BlockAmounts,
}

/// Where a block is, and on which chain.
#[derive(Debug, Clone, Copy)]
pub(super) struct ChainPosition {
    pub(super) chain: ChainName,
    pub(super) height: u32,
    pub(super) block_hash: BlockHash,
}

impl BlockChange {
    /// What `block` does, `spent_coins` being the coins of its inputs, in their order. `None` when they are not its
    /// coins, or when the amounts are not those of a valid block.
    pub(super) fn of_block(
        position: &ChainPosition,
        block: &Block,
        spent_coins: &[Coin],
    ) -> Option<BlockChange> {
        let mut change = BlockChange {
            block_hash: position.block_hash,
            height: position.height,
            created: CoinGroup::default(),
            spent: CoinGroup::default(),
            amounts: BlockAmounts::default(),
        };
        let network = network_parameters_of(position.chain);
        let subsidy_sats = block_subsidy_sats(BlockHeight::new(position.height), network);
        if position.height == 0 {
            change.amounts.unspendables.genesis_block = subsidy_sats;
            return Some(change);
        }
        let (coinbase, payments) = block.transactions.split_first()?;
        match CoinbaseOutputs::of_block(
            position.chain.rule_chain(),
            position.height,
            &position.block_hash,
        ) {
            CoinbaseOutputs::Spendable => {
                change.amounts.coinbase = change.create_outputs(coinbase, true)?;
            }
            CoinbaseOutputs::Replaced => {
                change.amounts.unspendables.replaced_coinbase = subsidy_sats;
            }
        }
        for payment in payments {
            let created_sats = change.create_outputs(payment, false)?;
            change.amounts.new_outputs = change.amounts.new_outputs.checked_add(created_sats)?;
        }
        change.spend(payments, spent_coins)?;
        change.amounts.prevouts_spent = change.spent.amount_sats;
        change.amounts.unspendables.unclaimed_rewards =
            unclaimed_rewards(&change.amounts, subsidy_sats)?;
        Some(change)
    }

    /// Adds the outputs of `transaction` that can be spent, and gives their sum.
    fn create_outputs(&mut self, transaction: &Transaction, is_coinbase: bool) -> Option<u64> {
        let mut outpoint = OutPoint {
            txid: *transaction.txid().as_hash().as_bytes(),
            output_index: 0,
        };
        let mut created_sats: u64 = 0;
        for (output_index, output) in (0..).zip(&transaction.outputs) {
            let amount_sats = u64::try_from(output.value.0).ok()?;
            if is_unspendable(&output.script_pubkey) {
                let scripts = &mut self.amounts.unspendables.scripts;
                *scripts = scripts.checked_add(amount_sats)?;
                continue;
            }
            outpoint.output_index = output_index;
            let coin = Coin {
                height: self.height,
                is_coinbase,
                amount_sats,
                script_pubkey: output.script_pubkey.clone(),
            };
            self.created.add(&outpoint, &coin)?;
            created_sats = created_sats.checked_add(amount_sats)?;
        }
        Some(created_sats)
    }

    /// Takes the coins of the inputs of `payments` out of the set.
    fn spend(&mut self, payments: &[Transaction], spent_coins: &[Coin]) -> Option<()> {
        let mut coins = spent_coins.iter();
        for input in payments.iter().flat_map(|payment| &payment.inputs) {
            let previous = &input.previous_output;
            let outpoint = OutPoint {
                txid: *previous.txid.as_hash().as_bytes(),
                output_index: previous.output_index,
            };
            self.spent.add(&outpoint, coins.next()?)?;
        }
        coins.next().is_none().then_some(())
    }
}

/// What the miner could have taken and did not: what came in, less what is known to have gone out.
fn unclaimed_rewards(amounts: &BlockAmounts, subsidy_sats: u64) -> Option<u64> {
    let came_in = amounts.prevouts_spent.checked_add(subsidy_sats)?;
    came_in
        .checked_sub(amounts.new_outputs)?
        .checked_sub(amounts.coinbase)?
        .checked_sub(amounts.unspendables.total()?)
}
