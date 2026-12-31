//! The chain as the template path reads it on the follower ([`crate::follow`]).

use std::cell::RefCell;

use bitcoin2050_block_template::TemplateChain;
use bitcoin2050_block_template::versionbits::Bip9Deployment;
use bitcoin2050_consensus::{AncestorHeader, BlockHeight, HeaderAncestry, NetworkParameters};
use bitcoin2050_primitives::{BlockHash, OutPoint};
use bitcoin2050_utxo_store::{Coin, OutPoint as SetOutPoint, UtxoStore};
use bitcoin2050_validation::chain::ChainTip;

use crate::active_chain::ActiveChain;
use crate::mempool::Mempool;
use crate::mining::parameters::TemplateParameters;

/// The follower's chain and coins, borrowed for one template or one proposal.
pub struct NodeTemplateChain<'state> {
    parameters: TemplateParameters,
    active: &'state ActiveChain,
    coins: &'state dyn UtxoStore,
    /// The first coin the state failed to read.
    read_failure: RefCell<Option<String>>,
}

impl<'state> NodeTemplateChain<'state> {
    /// The chain `active` with the coins of `coins`, under the template rules `parameters`.
    #[must_use]
    pub fn new(
        parameters: TemplateParameters,
        active: &'state ActiveChain,
        coins: &'state dyn UtxoStore,
    ) -> NodeTemplateChain<'state> {
        NodeTemplateChain {
            parameters,
            active,
            coins,
            read_failure: RefCell::new(None),
        }
    }

    /// Why a coin could not be read, if one could not.
    #[must_use]
    pub fn read_failure(&self) -> Option<String> {
        self.read_failure.borrow().clone()
    }

    fn note_read_failure(&self, outpoint: &OutPoint, reason: &str) {
        let mut failure = self.read_failure.borrow_mut();
        if failure.is_none() {
            *failure = Some(format!(
                "the coin {}:{} could not be read: {reason}",
                outpoint.txid, outpoint.output_index
            ));
        }
    }
}

impl HeaderAncestry for NodeTemplateChain<'_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        let header = self.active.header_at(height.value())?;
        Some(AncestorHeader::from_header(header))
    }
}

impl TemplateChain for NodeTemplateChain<'_> {
    fn network(&self) -> &'static NetworkParameters {
        self.parameters.network
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.parameters.deployments
    }

    fn tip(&self) -> ChainTip {
        let block_hash = self
            .active
            .tip()
            .map_or_else(BlockHash::default, |tip| tip.block_hash);
        ChainTip {
            height: self.active.tip_height(),
            block_hash,
        }
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        let header = self.active.header_at(height.value())?;
        Some(header.version)
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        let key = SetOutPoint {
            txid: *outpoint.txid.as_hash().as_bytes(),
            output_index: outpoint.output_index,
        };
        match self.coins.coin(&key) {
            Ok(coin) => coin,
            Err(error) => {
                self.note_read_failure(outpoint, &error.to_string());
                None
            }
        }
    }
}

/// [`NodeTemplateChain`] with the confirmed coins the mempool's transactions spend read from memory
/// first ([`crate::mempool::confirmed_coins`]).
pub struct ChainWithMempoolCoins<'chain, 'state> {
    chain: &'chain NodeTemplateChain<'state>,
    mempool: Option<&'chain Mempool>,
}

impl<'chain, 'state> ChainWithMempoolCoins<'chain, 'state> {
    /// `chain`, with the confirmed coins of `mempool` read first when there is one.
    #[must_use]
    pub fn new(
        chain: &'chain NodeTemplateChain<'state>,
        mempool: Option<&'chain Mempool>,
    ) -> ChainWithMempoolCoins<'chain, 'state> {
        ChainWithMempoolCoins { chain, mempool }
    }
}

impl HeaderAncestry for ChainWithMempoolCoins<'_, '_> {
    fn header_at(&self, height: BlockHeight) -> Option<AncestorHeader> {
        self.chain.header_at(height)
    }
}

impl TemplateChain for ChainWithMempoolCoins<'_, '_> {
    fn network(&self) -> &'static NetworkParameters {
        self.chain.network()
    }

    fn deployments(&self) -> &'static [Bip9Deployment] {
        self.chain.deployments()
    }

    fn tip(&self) -> ChainTip {
        self.chain.tip()
    }

    fn version_at(&self, height: BlockHeight) -> Option<i32> {
        self.chain.version_at(height)
    }

    fn unspent_coin(&self, outpoint: &OutPoint) -> Option<Coin> {
        let held_coin = self
            .mempool
            .and_then(|mempool| mempool.confirmed_coin(outpoint));
        let Some(coin) = held_coin else {
            return self.chain.unspent_coin(outpoint);
        };
        Some(Coin {
            height: coin.height,
            is_coinbase: coin.is_coinbase,
            amount_sats: coin.amount_sats,
            script_pubkey: coin.script_pubkey.as_slice().into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{BlockHeader, Hash256, Txid};
    use bitcoin2050_validation::prepared_set::PreparedSet;

    use super::*;
    use crate::chain::ChainName;
    use crate::mining::parameters::template_parameters;

    fn regtest_chain(block_count: u32) -> ActiveChain {
        let mut active = ActiveChain::default();
        let genesis = ChainName::Regtest.p2p_network().genesis_header();
        active.push(genesis);
        let mut parent = genesis;
        for height in 1..=block_count {
            let header = BlockHeader {
                previous_block_hash: parent.block_hash(),
                time: parent.time.saturating_add(600),
                nonce: height,
                ..parent
            };
            active.push(header);
            parent = header;
        }
        active
    }

    fn outpoint(byte: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([byte; 32])),
            output_index: 1,
        }
    }

    fn set_holding(byte: u8) -> PreparedSet {
        let key = SetOutPoint {
            txid: [byte; 32],
            output_index: 1,
        };
        let coin = Coin {
            height: 3,
            is_coinbase: true,
            amount_sats: 5_000,
            script_pubkey: vec![0x51].into(),
        };
        PreparedSet::holding(&[(key, coin)]).unwrap()
    }

    #[test]
    fn passing_a_coin_of_the_node_reads_as_the_template_coin() {
        let active = regtest_chain(5);
        let set = set_holding(7);
        let chain = NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);
        let coin = chain.unspent_coin(&outpoint(7)).unwrap();
        assert_eq!(coin.amount_sats, 5_000);
        assert_eq!(coin.height, 3);
        assert!(coin.is_coinbase);
        assert!(chain.has_unspent_coin(&outpoint(7)));
        assert_eq!(chain.read_failure(), None);
    }

    #[test]
    fn breaking_a_coin_the_node_does_not_hold_is_missing() {
        let active = regtest_chain(5);
        let set = set_holding(7);
        let chain = NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);
        assert_eq!(chain.unspent_coin(&outpoint(8)), None);
        assert!(!chain.has_unspent_coin(&outpoint(8)));
    }

    #[test]
    fn neutral_reading_leaves_the_read_failure_empty() {
        let active = regtest_chain(2);
        let set = set_holding(7);
        let chain = NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);
        for byte in 0..10 {
            chain.unspent_coin(&outpoint(byte));
        }
        assert_eq!(chain.read_failure(), None);
    }

    #[test]
    fn inverse_the_tip_and_its_headers_are_the_active_chain_s() {
        let active = regtest_chain(12);
        let set = set_holding(7);
        let chain = NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);
        let tip = chain.tip();
        assert_eq!(tip.height, 12);
        assert_eq!(tip.block_hash, active.tip().unwrap().block_hash);
        let header = chain.header_at(BlockHeight::new(4)).unwrap();
        assert_eq!(header.time, active.block_at(4).unwrap().header.time);
        assert_eq!(chain.header_at(BlockHeight::new(13)), None);
        assert_eq!(
            chain.version_at(BlockHeight::new(4)),
            Some(active.block_at(4).unwrap().header.version)
        );
    }

    #[test]
    fn derived_the_median_time_past_is_the_sixth_of_eleven_times() {
        let active = regtest_chain(12);
        let set = set_holding(7);
        let chain = NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);
        let median = chain.median_time_past_at(BlockHeight::new(12)).unwrap();
        let expected = active.block_at(7).unwrap().header.time;
        assert_eq!(median.seconds(), i64::from(expected));
        assert_eq!(chain.median_time_past_at(BlockHeight::new(13)), None);
    }

    /// The template's checks read a coin the mempool's transactions spend from memory, even when
    /// the state would have to fetch it, and every other coin from the state.
    #[test]
    fn derived_a_coin_the_mempool_holds_reads_from_memory_and_others_from_the_state() {
        use crate::mempool::options::MempoolOptions;
        use crate::test_mempool::{
            FEE_SATS, TEST_COIN_VALUE_SATS, TestChain, accept, confirmed_outpoint, spending,
        };

        let mempool_chain = TestChain::with_coins(1);
        let mut mempool = Mempool::new(MempoolOptions::default());
        let transaction = spending(&[confirmed_outpoint(0)], &[TEST_COIN_VALUE_SATS - FEE_SATS]);
        accept(&mut mempool, &mempool_chain, &transaction).unwrap();
        let active = regtest_chain(5);
        let set = set_holding(7);
        let state_chain =
            NodeTemplateChain::new(template_parameters(ChainName::Regtest), &active, &set);

        let chain = ChainWithMempoolCoins::new(&state_chain, Some(&mempool));

        let from_memory = chain.unspent_coin(&confirmed_outpoint(0)).unwrap();
        assert_eq!(from_memory.amount_sats, TEST_COIN_VALUE_SATS);
        assert_eq!(state_chain.unspent_coin(&confirmed_outpoint(0)), None);
        let from_state = chain.unspent_coin(&outpoint(7)).unwrap();
        assert_eq!(from_state.amount_sats, 5_000);
        assert_eq!(chain.tip(), state_chain.tip());
    }
}
