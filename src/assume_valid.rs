//! The assumed-valid block (`-assumevalid`, on by default): the scripts of the blocks below a block
//! whose history the release attests are not run, every other rule is.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bitcoin2050_consensus::{AssumedValidBlock, BlockHeight};
use bitcoin2050_p2p::header_chain::HeaderChain;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::verify::{
    InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier, TransactionToVerify,
};

use crate::chain::ChainName;
use crate::chain_work::{ChainWork, work_between, work_of_chain};
use crate::sync::AssumeValid;

/// Two weeks, in seconds.
pub(crate) const TWO_WEEKS_SECONDS: u128 = 60 * 60 * 24 * 7 * 2;

/// Why the scripts of a block are run, in the words that programs look for in the log.
pub(crate) mod why_run {
    pub(crate) const BY_REQUEST: &str = "assumevalid=0 (always verify)";
    pub(crate) const NOT_IN_THE_HEADERS: &str = "assumevalid hash not in headers";
    pub(crate) const ABOVE_THE_ASSUMED: &str = "block height above assumevalid height";
    pub(crate) const OFF_THE_ASSUMED_CHAIN: &str = "block not in assumevalid chain";
    pub(crate) const OFF_THE_BEST_CHAIN: &str = "block not in best header chain";
    pub(crate) const TOO_LITTLE_WORK: &str = "best header chainwork below minimumchainwork";
    pub(crate) const TOO_RECENT: &str = "block too recent relative to best header";
}

/// The highest height whose blocks' scripts the node would skip on `header_chain`, whose tip is the
/// best header, for the block that `assume_valid` names; `None` when no block's are.
#[must_use]
pub fn last_assumed_valid_height(
    header_chain: &HeaderChain,
    chain: ChainName,
    assume_valid: AssumeValid,
    minimum_chain_work: ChainWork,
) -> Option<u32> {
    scripts_spared_up_to(header_chain, chain, assume_valid, minimum_chain_work).ok()
}

/// [`last_assumed_valid_height`], or why the scripts of the first block are run ([`why_run`]).
pub(crate) fn scripts_spared_up_to(
    header_chain: &HeaderChain,
    chain: ChainName,
    assume_valid: AssumeValid,
    minimum_chain_work: ChainWork,
) -> Result<u32, &'static str> {
    let parameters = chain.parameters();
    let named_block = match assume_valid {
        AssumeValid::Disabled => return Err(why_run::BY_REQUEST),
        AssumeValid::ChainDefault => parameters
            .assumed_valid_block()
            .ok_or(why_run::BY_REQUEST)?,
        AssumeValid::Block(block_hash) => {
            let height = header_chain
                .height_of(&block_hash)
                .ok_or(why_run::NOT_IN_THE_HEADERS)?;
            AssumedValidBlock {
                block_hash,
                height: BlockHeight::new(height),
            }
        }
    };
    let spacing_seconds = parameters.consensus().target_spacing_seconds().get();
    bound_or_why_run(
        header_chain,
        named_block,
        minimum_chain_work,
        spacing_seconds,
    )
}

/// Says in the log whether the scripts are run from this block on.
pub(crate) fn tell_of_the_scripts(
    height: u32,
    block_hash: &BlockHash,
    spared: Result<(), &'static str>,
) {
    match spared {
        Err(reason) => crate::log_info!(
            "Enabling script verification at block #{height} ({block_hash}): {reason}."
        ),
        Ok(()) => {
            crate::log_info!("Disabling script verification at block #{height} ({block_hash}).");
        }
    }
}

/// The block that `assume_valid` has the node take for valid on `chain`, if any.
#[must_use]
pub fn assumed_valid_hash(assume_valid: AssumeValid, chain: ChainName) -> Option<BlockHash> {
    match assume_valid {
        AssumeValid::Disabled => None,
        AssumeValid::ChainDefault => {
            let known = chain.parameters().assumed_valid_block()?;
            Some(known.block_hash)
        }
        AssumeValid::Block(block_hash) => Some(block_hash),
    }
}

/// [`last_assumed_valid_height`] for `assumed_valid`, a chain's minimum work and its target
/// spacing.
#[must_use]
pub fn assumed_valid_bound(
    header_chain: &HeaderChain,
    assumed_valid: AssumedValidBlock,
    minimum_chain_work: ChainWork,
    target_spacing_seconds: u32,
) -> Option<u32> {
    bound_or_why_run(
        header_chain,
        assumed_valid,
        minimum_chain_work,
        target_spacing_seconds,
    )
    .ok()
}

fn bound_or_why_run(
    header_chain: &HeaderChain,
    assumed_valid: AssumedValidBlock,
    minimum_chain_work: ChainWork,
    target_spacing_seconds: u32,
) -> Result<u32, &'static str> {
    let assumed_height = assumed_valid.height.value();
    if header_chain.hash_at(assumed_height) != Some(assumed_valid.block_hash) {
        return Err(why_run::NOT_IN_THE_HEADERS);
    }
    let best_work = work_of_chain(header_chain);
    if best_work < minimum_chain_work {
        return Err(why_run::TOO_LITTLE_WORK);
    }
    let spacing_seconds = u128::from(target_spacing_seconds);
    let best_header = header_chain
        .header_at(header_chain.tip_height())
        .ok_or(why_run::TOO_RECENT)?;
    let tip_proof = ChainWork::of_bits(best_header.bits).as_u128();
    let needed_gap_times_spacing = TWO_WEEKS_SECONDS
        .saturating_add(1)
        .saturating_mul(tip_proof);
    let highest_far_enough =
        highest_height_two_weeks_below_tip(header_chain, spacing_seconds, needed_gap_times_spacing)
            .ok_or(why_run::TOO_RECENT)?;
    Ok(highest_far_enough.min(assumed_height))
}

/// The highest height whose block the tip lies more than two weeks of its work past.
fn highest_height_two_weeks_below_tip(
    header_chain: &HeaderChain,
    spacing_seconds: u128,
    needed_gap_times_spacing: u128,
) -> Option<u32> {
    let tip_height = header_chain.tip_height();
    let mut gap = ChainWork::ZERO;
    let mut height = tip_height;
    while let Some(below) = height.checked_sub(1) {
        gap = gap.saturating_add(work_between(header_chain, height, height));
        let gap_times_spacing = gap.as_u128().saturating_mul(spacing_seconds);
        if gap_times_spacing >= needed_gap_times_spacing {
            return Some(below);
        }
        height = below;
    }
    None
}

/// The height at or below which scripts are skipped, as last noted: one value, whoever holds it.
/// None is skipped before the first note.
#[derive(Debug, Clone, Default)]
pub struct SharedAssumedHeight {
    /// The height plus one; zero when no scripts are skipped.
    noted: Arc<AtomicU64>,
}

impl SharedAssumedHeight {
    /// Holds `height` already.
    #[must_use]
    pub fn holding(height: Option<u32>) -> SharedAssumedHeight {
        let shared = SharedAssumedHeight::default();
        shared.note(height);
        shared
    }

    /// Takes `height`: every holder follows it from now on.
    pub fn note(&self, height: Option<u32>) {
        let encoded = height.map_or(0, |known| u64::from(known).saturating_add(1));
        self.noted.store(encoded, Ordering::Release);
    }

    /// The height, as last noted.
    #[must_use]
    pub fn height(&self) -> Option<u32> {
        let known = self.noted.load(Ordering::Acquire).checked_sub(1)?;
        u32::try_from(known).ok()
    }
}

/// An input verifier that runs `inner` on every input but those of the blocks at or below the
/// assumed height, which it counts: valid, their scripts not run.
pub struct AssumedValidVerifier<'inner> {
    inner: &'inner dyn InputVerifier,
    assumed_height: SharedAssumedHeight,
    assumed_inputs: AtomicU64,
}

impl<'inner> AssumedValidVerifier<'inner> {
    /// `inner`, skipping the scripts at or below `last_assumed_height`, none when `None`.
    #[must_use]
    pub fn new(
        inner: &'inner dyn InputVerifier,
        last_assumed_height: Option<u32>,
    ) -> AssumedValidVerifier<'inner> {
        AssumedValidVerifier::following(inner, SharedAssumedHeight::holding(last_assumed_height))
    }

    /// `inner`, skipping the scripts at or below what `assumed_height` holds when each transaction
    /// is judged.
    #[must_use]
    pub fn following(
        inner: &'inner dyn InputVerifier,
        assumed_height: SharedAssumedHeight,
    ) -> AssumedValidVerifier<'inner> {
        AssumedValidVerifier {
            inner,
            assumed_height,
            assumed_inputs: AtomicU64::new(0),
        }
    }

    /// The height at or below which scripts are skipped now.
    #[must_use]
    pub fn last_assumed_height(&self) -> Option<u32> {
        self.assumed_height.height()
    }

    /// Inputs whose scripts were skipped so far.
    #[must_use]
    pub fn assumed_inputs(&self) -> u64 {
        self.assumed_inputs.load(Ordering::Relaxed)
    }

    fn is_assumed(&self, height: u32) -> bool {
        self.last_assumed_height()
            .is_some_and(|last_assumed| height <= last_assumed)
    }

    /// Counts the `input_count` inputs of a transaction below the assumed-valid block as valid,
    /// their scripts not run.
    fn assume(&self, input_count: usize) -> InputCounts {
        let count = u64::try_from(input_count).unwrap_or(u64::MAX);
        self.assumed_inputs.fetch_add(count, Ordering::Relaxed);
        InputCounts {
            verified_inputs: count,
            uncovered_inputs: 0,
        }
    }
}

impl InputVerifier for AssumedValidVerifier<'_> {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        if self.is_assumed(input.height) {
            self.assume(1);
            return InputVerdict::Valid;
        }
        self.inner.verify_input(input)
    }

    fn judges_scripts_at(&self, height: u32) -> bool {
        !self.is_assumed(height) && self.inner.judges_scripts_at(height)
    }

    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        if self.is_assumed(transaction.height) {
            return Ok(self.assume(transaction.inputs.count()));
        }
        self.inner.verify_inputs(transaction)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use bitcoin2050_consensus::{AssumedValidBlock, BlockHeight};
    use bitcoin2050_p2p::header_chain::HeaderChain;
    use bitcoin2050_p2p::network::Network;
    use bitcoin2050_validation::verify::{InputToVerify, InputVerdict, InputVerifier};

    use super::{AssumedValidVerifier, SharedAssumedHeight, assumed_valid_bound};
    use crate::chain_work::ChainWork;
    use crate::chainstate_share::{ChainstateShare, ChainstatesPhase};
    use crate::coins_cache::CoinsCacheBudget;
    use crate::test_blocks::mined_regtest_headers;

    /// Ten minutes, the spacing of every chain.
    const SPACING_SECONDS: u32 = 600;

    fn chain_of(header_count: usize) -> HeaderChain {
        let mut chain = HeaderChain::new(Network::Regtest);
        chain
            .append(&mined_regtest_headers(header_count, 1))
            .unwrap();
        chain
    }

    fn assumed_at(chain: &HeaderChain, height: u32) -> AssumedValidBlock {
        AssumedValidBlock {
            block_hash: chain.hash_at(height).unwrap(),
            height: BlockHeight::new(height),
        }
    }

    /// A verifier that counts what reaches it and calls every input valid.
    #[derive(Default)]
    struct CountingVerifier {
        inputs_seen: AtomicU64,
    }

    impl InputVerifier for CountingVerifier {
        fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
            self.inputs_seen.fetch_add(1, Ordering::Relaxed);
            InputVerdict::Valid
        }
    }

    fn input_at(
        height: u32,
        transaction: &bitcoin2050_primitives::Transaction,
    ) -> InputToVerify<'_> {
        InputToVerify {
            transaction,
            input_index: 0,
            spent: &[],
            height,
            rules: bitcoin2050_script::ScriptFlags::POST_TAPROOT,
        }
    }

    fn one_input_transaction() -> bitcoin2050_primitives::Transaction {
        bitcoin2050_primitives::Transaction {
            version: 2,
            inputs: vec![bitcoin2050_primitives::TransactionInput {
                previous_output: bitcoin2050_primitives::OutPoint::NULL,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: bitcoin2050_primitives::Witness::default(),
            }],
            outputs: Vec::new(),
            lock_time: 0,
        }
    }

    /// Every regtest header proves 2: the tip lies more than two weeks of its work past a block
    /// once 2,017 headers stand above it (`2 * 2017 * 600 >= 2 * 1_209_601`), so on 3,000 headers
    /// the bound is 983, below an assumed block at 2,500.
    #[test]
    fn passing_the_bound_is_two_weeks_of_work_below_the_tip() {
        let chain = chain_of(3_000);

        let bound = assumed_valid_bound(
            &chain,
            assumed_at(&chain, 2_500),
            ChainWork::ZERO,
            SPACING_SECONDS,
        );

        assert_eq!(bound, Some(983));
    }

    #[test]
    fn breaking_an_assumed_block_off_the_chain_or_too_little_work_skips_nothing() {
        let chain = chain_of(3_000);
        let other_chain = mined_regtest_headers(600, 2);
        let off_chain = AssumedValidBlock {
            block_hash: other_chain[499].block_hash(),
            height: BlockHeight::new(500),
        };

        let off_chain_bound =
            assumed_valid_bound(&chain, off_chain, ChainWork::ZERO, SPACING_SECONDS);
        let low_work_bound = assumed_valid_bound(
            &chain,
            assumed_at(&chain, 500),
            ChainWork::from_u128(1_000_000),
            SPACING_SECONDS,
        );

        assert_eq!(off_chain_bound, None);
        assert_eq!(low_work_bound, None);
    }

    /// Without a bound, every input reaches the inner verifier.
    #[test]
    fn neutral_without_a_bound_every_script_is_run() {
        let inner = CountingVerifier::default();
        let verifier = AssumedValidVerifier::new(&inner, None);
        let transaction = one_input_transaction();

        for height in [1, 500, 1_000_000] {
            assert_eq!(
                verifier.verify_input(&input_at(height, &transaction)),
                InputVerdict::Valid
            );
        }

        assert_eq!(inner.inputs_seen.load(Ordering::Relaxed), 3);
        assert_eq!(verifier.assumed_inputs(), 0);
    }

    /// At or below the bound the scripts are skipped, above it they are run.
    #[test]
    fn inverse_inputs_at_or_below_the_bound_are_assumed_those_above_are_run() {
        let inner = CountingVerifier::default();
        let verifier = AssumedValidVerifier::new(&inner, Some(500));
        let transaction = one_input_transaction();

        for height in [499, 500, 501, 502] {
            verifier.verify_input(&input_at(height, &transaction));
        }

        assert_eq!(verifier.assumed_inputs(), 2);
        assert_eq!(inner.inputs_seen.load(Ordering::Relaxed), 2);
    }

    /// A history that starts before the active chainstate worked the bound out
    /// verifies its first blocks, then skips the scripts as soon as it is noted.
    #[test]
    fn breaking_a_history_that_starts_before_the_bound_is_noted_follows_it_all_the_same() {
        let (active, background) = ChainstateShare::pair(
            CoinsCacheBudget::of_bytes(1 << 30),
            ChainstatesPhase::ActiveInInitialDownload,
        );
        let inner = CountingVerifier::default();
        let verifier = AssumedValidVerifier::following(&inner, background.assumed_valid_height());
        let transaction = one_input_transaction();

        verifier.verify_input(&input_at(1, &transaction));
        let run_before = inner.inputs_seen.load(Ordering::Relaxed);
        active.note_assumed_valid_height(Some(500));
        for height in [2, 500, 501] {
            verifier.verify_input(&input_at(height, &transaction));
        }

        assert_eq!(run_before, 1);
        assert_eq!(verifier.assumed_inputs(), 2);
        assert_eq!(inner.inputs_seen.load(Ordering::Relaxed), 2);
        assert_eq!(verifier.last_assumed_height(), Some(500));
    }

    /// The genesis block's height is a bound of its own, not the absence of one; a bound taken back
    /// runs every script again.
    #[test]
    fn inverse_a_bound_noted_then_taken_back_is_read_as_it_was_noted() {
        let shared = SharedAssumedHeight::default();
        let other_holder = shared.clone();
        let mut read = vec![other_holder.height()];

        for noted in [Some(0), Some(u32::MAX), None] {
            shared.note(noted);
            read.push(other_holder.height());
        }

        assert_eq!(read, vec![None, Some(0), Some(u32::MAX), None]);
    }

    /// The bound never passes the assumed block, whatever the work above it.
    #[test]
    fn derived_the_bound_never_passes_the_assumed_block() {
        let chain = chain_of(3_000);

        let bound = assumed_valid_bound(
            &chain,
            assumed_at(&chain, 300),
            ChainWork::ZERO,
            SPACING_SECONDS,
        );

        assert_eq!(bound, Some(300));
    }

    /// The validation cuts a block in pieces only when its scripts are judged.
    #[test]
    fn derived_the_scripts_of_an_assumed_block_are_not_judged() {
        let counting = CountingVerifier::default();
        let verifier = AssumedValidVerifier::new(&counting, Some(5));

        assert!(!verifier.judges_scripts_at(5));
        assert!(verifier.judges_scripts_at(6));
    }
}
