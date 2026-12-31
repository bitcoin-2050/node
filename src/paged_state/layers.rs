//! Several blocks connected at once: what each strand of the memory finds beneath it, in the coins
//! that earlier writes kept and in the write under way. A coin found there is spent without ever
//! entering the memory; one that is nowhere is awaited from the engine.

use std::sync::Arc;

use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::prepared_set::{
    CoinBeneath, CoinStrand, CoinsBeneath, KeyedOutPoint, OutPointSet, OutPointStrand, PreparedSet,
};

use super::NetChange;

/// The layers beneath one strand of the memory.
#[derive(Debug)]
pub(super) struct LayersBeneath {
    from_engine: OutPointStrand,
    kept: CoinStrand,
    /// The change being written, which the engine may not have yet.
    write: Option<Arc<NetChange>>,
}

impl LayersBeneath {
    /// The layers beneath every strand, in the order of the strands, taken from `from_engine` and
    /// `kept`: both hold nothing until [`LayersBeneath::give_back`].
    pub(super) fn take_from(
        from_engine: &mut OutPointSet,
        kept: &mut PreparedSet,
        write: Option<&Arc<NetChange>>,
    ) -> Option<Vec<LayersBeneath>> {
        let kept_strands = kept.take_strands()?;
        let mut layers = Vec::with_capacity(kept_strands.len());
        for (of_engine, of_kept) in from_engine.take_strands().into_iter().zip(kept_strands) {
            layers.push(LayersBeneath {
                from_engine: of_engine,
                kept: of_kept,
                write: write.cloned(),
            });
        }
        Some(layers)
    }

    /// Gives back what [`LayersBeneath::take_from`] took.
    pub(super) fn give_back(
        layers: Vec<LayersBeneath>,
        from_engine: &mut OutPointSet,
        kept: &mut PreparedSet,
    ) {
        let mut from_engine_strands = Vec::with_capacity(layers.len());
        let mut kept_strands = Vec::with_capacity(layers.len());
        for of_strand in layers {
            from_engine_strands.push(of_strand.from_engine);
            kept_strands.push(of_strand.kept);
        }
        from_engine.put_strands(from_engine_strands);
        kept.put_strands(kept_strands);
    }
}

impl CoinsBeneath for LayersBeneath {
    /// A coin brought from the engine since the last write, and no longer in the memory, was spent.
    fn take(&mut self, key: &KeyedOutPoint) -> CoinBeneath {
        if !self.from_engine.insert(*key) {
            return CoinBeneath::Missing;
        }
        if let Some(coin) = self.kept.take(key) {
            return CoinBeneath::Found(coin);
        }
        let Some(write) = &self.write else {
            return CoinBeneath::Awaited;
        };
        // The coins created first: one that was replaced is among the spent ones too.
        if let Some(coin) = write.created.coin_at(key) {
            return CoinBeneath::Found(Coin::clone(coin));
        }
        if write.spent.contains(key) {
            self.from_engine.remove(key);
            return CoinBeneath::Missing;
        }
        CoinBeneath::Awaited
    }

    fn forget_awaited(&mut self, key: &KeyedOutPoint) {
        self.from_engine.remove(key);
    }
}
