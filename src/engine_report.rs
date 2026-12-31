//! The lines that say what a state's engine did, written once its work is over.

use crate::chainstate_share::ChainstateRole;
use crate::paged_state::EngineReport;

/// Logs what the engine of the state of `role` did: its flushes and compactions (the `utxo-store` crate's runs policy),
/// and its files. Nothing for a state kept whole in memory.
pub fn log_engine_report(role: ChainstateRole, report: Option<&EngineReport>) {
    let prefix = match role {
        ChainstateRole::Active => "",
        ChainstateRole::Background => "[background validation] ",
    };
    let Some(engine) = report else {
        return;
    };
    let statistics = engine.statistics;
    crate::log_info!(
        "{prefix}engine: {} flushes ({} installed) writing {} bytes of runs in {:.3} s on the maintenance thread, {:.3} s waited by the block's thread; {} runs merged writing {} bytes in {:.3} s; {} segments compacted writing {} bytes in {:.3} s; at most {} runs, {} now ({} bytes of memory), segments' directories and filters {} bytes of memory; {} bytes on disk ({} in runs); read {} bytes for lookups, {} for the merges (largest single read {}), {} for walks",
        statistics.flushes_started,
        statistics.flushes_installed,
        statistics.run_written_bytes,
        statistics.flush_time.as_secs_f64(),
        statistics.flush_wait_time.as_secs_f64(),
        statistics.runs_merged,
        statistics.run_merge_written_bytes,
        statistics.run_merge_time.as_secs_f64(),
        statistics.segments_compacted,
        statistics.compaction_written_bytes,
        statistics.compaction_time.as_secs_f64(),
        statistics.max_runs,
        engine.runs,
        engine.runs_memory_bytes,
        engine.segments_memory_bytes,
        engine.disk.total_bytes(),
        engine.disk.run_bytes,
        engine.read.lookup_bytes,
        engine.read.maintenance_bytes,
        engine.read.largest_maintenance_read_bytes,
        engine.read.walk_bytes
    );
    let sources = engine.spend_sources;
    crate::log_info!(
        "{prefix}spent coins: {} spent, {} read from the engine, waited for {:.3} s: {} created at most 250 blocks before their spend, {} at most 1,000, {} at most 3,000, {} older, {} at an unknown age",
        sources.spends,
        sources.read_from_engine(),
        engine.lookup_wait.as_secs_f64(),
        sources.read_within_250_blocks,
        sources.read_within_1_000_blocks,
        sources.read_within_3_000_blocks,
        sources.read_older,
        sources.read_at_unknown_age
    );
}
