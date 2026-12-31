//! The chain read from memory alone, never from the state, which belongs to the follower: as a block will leave it
//! while that block is still validated, or as it stands. A template is built on it beside the follower.

use std::cell::{Cell, RefCell};

use bitcoin2050_block_template::TemplateChain;
use bitcoin2050_block_template::versionbits::Bip9Deployment;
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters};
use bitcoin2050_p2p::chunked_headers::ChunkedHeaders;
use bitcoin2050_primitives::{BlockHash, BlockHeader, OutPoint};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::chain::ChainTip;

use crate::mempool::after_block::MempoolAfterBlock;
use crate::mempool::service::SharedMempool;
use crate::mining::parameters::TemplateParameters;

/// The height of the block that comes after the last of `headers`, which start at the genesis block.
pub(super) fn height_after(headers: &ChunkedHeaders) -> u32 {
    u32::try_from(headers.len()).unwrap_or(u32::MAX)
}

/// The confirmed coins held in memory: those that waiting transactions spend.
pub trait CoinsInMemory {
    /// The one at `outpoint`, if it is among them.
    fn coin_in_memory(&self, outpoint: &OutPoint) -> Option<Coin>;
}

impl CoinsInMemory for MempoolAfterBlock<'_> {
    fn coin_in_memory(&self, outpoint: &OutPoint) -> Option<Coin> {
        let coin = MempoolAfterBlock::coin_in_memory(self, outpoint)?;
        Some(Coin {
            height: coin.height,
            is_coinbase: coin.is_coinbase,
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.into(),
        })
    }
}

/// Held for one coin at a time: the follower does not wait for a whole template to change it.
impl CoinsInMemory for SharedMempool {
    fn coin_in_memory(&self, outpoint: &OutPoint) -> Option<Coin> {
        let mempool = self.read_for_a_template();
        let coin = mempool.confirmed_coin(outpoint)?;
        Some(Coin {
            height: coin.height,
            is_coinbase: coin.is_coinbase,
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.as_slice().into(),
        })
    }
}

/// The active chain with one block more, or as it stands ([`ChainAfterBlock::as_it_stands`]).
pub struct ChainAfterBlock<'state> {
    parameters: TemplateParameters,
    /// Those of the active chain, up to the parent of the block.
    headers: &'state ChunkedHeaders,
    coins: &'state dyn CoinsInMemory,
    header: BlockHeader,
    tip: ChainTip,
    /// The questions that the memory alone cannot answer: a template that asked one is not to be served.
    unanswered_count: Cell<usize>,
    /// The coins the template would create, where a rule asks that none stands yet (BIP30): the state is asked
    /// once the block is connected.
    must_be_absent: RefCell<Vec<OutPoint>>,
}

impl<'state> ChainAfterBlock<'state> {
    /// The chain of `headers` once the block of `header`, `block_hash`, stands on the last one, with the coins that
    /// `coins` knows.
    #[must_use]
    pub fn new(
        parameters: TemplateParameters,
        headers: &'state ChunkedHeaders,
        coins: &'state dyn CoinsInMemory,
        header: BlockHeader,
        block_hash: BlockHash,
    ) -> ChainAfterBlock<'state> {
        ChainAfterBlock {
            parameters,
            headers,
            coins,
            header,
            tip: ChainTip {
                height: height_after(headers),
                block_hash,
            },
            unanswered_count: Cell::new(0),
            must_be_absent: RefCell::new(Vec::new()),
        }
    }

    /// The chain of `headers`, the last one its tip, with the coins that `coins` knows; `None` without any header.
    #[must_use]
    pub fn as_it_stands(
        parameters: TemplateParameters,
        headers: &'state ChunkedHeaders,
        coins: &'state dyn CoinsInMemory,
    ) -> Option<ChainAfterBlock<'state>> {
        let header = *headers.last()?;
        let after_the_last =
            ChainAfterBlock::new(parameters, headers, coins, header, header.block_hash());
        let tip = ChainTip {
            height: height_after(headers).saturating_sub(1),
            ..after_the_last.tip
        };
        Some(ChainAfterBlock {
            tip,
            ..after_the_last
        })
    }

    /// Whether a question was asked that the memory alone cannot answer.
    #[must_use]
    pub fn has_unanswered(&self) -> bool {
        self.unanswered_count.get() > 0
    }

    /// The coins that the state must not hold, once the block is connected, for the template to be valid.
    #[must_use]
    pub fn into_must_be_absent(self) -> Vec<OutPoint> {
        self.must_be_absent.into_inner()
    }

    fn leave_unanswered(&self) {
        let count = self.unanswered_count.get();
        self.unanswered_count.set(count.saturating_add(1));
    }

    fn block_header_at(&self, height: BlockHeight) -> Option<&BlockHeader> {
        if height.value() == self.tip.height {
            return Some(&self.header);
        }
        self.headers.get(usize::try_from(height.value()).ok()?)
    }
}

impl HeaderAncestry for ChainAfterBlock<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.block_header_at(height)
            .map(AncestorHeader::from_header)
    }
}

impl TemplateChain for ChainAfterBlock<'_> {
    fn network(&self) -> &'static NetworkParameters {
        self.parameters.network
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.parameters.deployments
    }

    fn tip(&self) -> ChainTip {
        self.tip
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        self.block_header_at(height).map(|header| header.version)
    }

    fn has_unspent_coin(&self, outpoint: &OutPoint) -> bool {
        self.must_be_absent.borrow_mut().push(*outpoint);
        false
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        let coin = self.coins.coin_in_memory(outpoint);
        if coin.is_none() {
            self.leave_unanswered();
        }
        coin
    }
}
