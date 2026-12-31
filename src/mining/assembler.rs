//! A template made from the node's mempool.

use std::sync::Arc;

use bitcoin2050_block_template::script_checks::ScriptExecutionCache;
use bitcoin2050_block_template::selection::{BlockSlot, select_transactions};
use bitcoin2050_block_template::{
    AssemblerOptions, BuiltTemplate, ChunkSource, TemplateBuilder, TemplateChain, TemplateError,
    TemplateRequest, ValidityError,
};
use bitcoin2050_consensus::{BlockHeight, UnixTimeSeconds};
use bitcoin2050_primitives::Transaction;
use bitcoin2050_script::SignatureVerifier;

use crate::mempool::Mempool;
use crate::mempool::fee_rate::FeeRate;

/// `OP_TRUE`, what the coinbase of a template pays: the miner writes its own coinbase, and
/// `getblocktemplate` puts the same script in its own.
const DEFAULT_COINBASE_OUTPUT_SCRIPT: [u8; 1] = [0x51];

/// The template on the tip of `chain` that `request` asks for: the chunks of `source`, those of `mempool` or some of them, when
/// its options take them.
///
/// # Errors
///
/// [`TemplateError`].
pub fn create_new_block_with<Chain: TemplateChain + ?Sized, Source: ChunkSource>(
    chain: &Chain,
    source: &Source,
    mempool: Option<&Mempool>,
    verifier: &SignatureVerifier,
    request: &TemplateRequest<'_>,
) -> Result<BuiltTemplate, TemplateError> {
    let cache_guard = mempool.map(Mempool::script_cache);
    let without_mempool = ScriptExecutionCache::with_budget(0);
    let script_cache = cache_guard.as_deref().unwrap_or(&without_mempool);
    build_template(chain, source, script_cache, verifier, request)
}

/// The template asked for at the clock's `now`, with `options`.
pub(crate) const fn template_request(
    now: UnixTimeSeconds,
    options: AssemblerOptions,
) -> TemplateRequest<'static> {
    TemplateRequest {
        now,
        coinbase_output_script: &DEFAULT_COINBASE_OUTPUT_SCRIPT,
        options,
    }
}

/// The template on the tip of `chain` with the chunks of `source`, the scripts that `script_cache` knows not run
/// again.
///
/// # Errors
///
/// [`TemplateError`].
pub(crate) fn build_template<Chain: TemplateChain + ?Sized, Source: ChunkSource>(
    chain: &Chain,
    source: &Source,
    script_cache: &ScriptExecutionCache,
    verifier: &SignatureVerifier,
    request: &TemplateRequest<'_>,
) -> Result<BuiltTemplate, TemplateError> {
    TemplateBuilder::new(chain, verifier, script_cache).build(source, request)
}

/// The payment that made the template of `request` refused with `refusal`; `None` when none is at fault. The chunks of `source`
/// must be those the template was made of.
pub(crate) fn refused_payment<Chain: TemplateChain + ?Sized, Source: ChunkSource>(
    chain: &Chain,
    source: &Source,
    verifier: &SignatureVerifier,
    request: &TemplateRequest<'_>,
    refusal: &ValidityError,
) -> Option<Arc<Transaction>> {
    // The coinbase comes first in the block, and is none of the payments.
    let position = refusal.position()?.checked_sub(1)?;
    let no_script_is_run = ScriptExecutionCache::with_budget(0);
    let builder = TemplateBuilder::new(chain, verifier, &no_script_is_run);
    let chosen = builder.choose(source, request).ok()?;
    let entry = chosen.transactions().get(position)?;
    Some(Arc::clone(&entry.transaction))
}

/// The fee rate of each chunk taken from `mempool` for the block at `height`, in order: the chunk's
/// fee over its weight rounded up to virtual bytes.
///
/// # Errors
///
/// [`TemplateError`].
pub fn selected_chunk_fee_rates(
    mempool: &Mempool,
    height: BlockHeight,
    lock_time_cutoff: UnixTimeSeconds,
) -> Result<Vec<FeeRate>, TemplateError> {
    let slot = BlockSlot {
        height,
        lock_time_cutoff,
    };
    let selection = select_transactions(mempool, &AssemblerOptions::DEFAULT, slot)?;
    let mut fee_rates = Vec::with_capacity(selection.chunk_fee_rates.len());
    for chunk in selection.chunk_fee_rates {
        let size_vbytes = i64::try_from(chunk.virtual_size_vbytes)
            .map_err(|_too_large| TemplateError::Overflow)?;
        fee_rates.push(FeeRate::from_fee_and_size(chunk.fee_sats, size_vbytes));
    }
    Ok(fee_rates)
}
