//! The blocks that a node for tests validated before the rules of the witnesses held. Its operator moves these rules (`-testactivationheight=segwit@…`): moved
//! under the last block, some blocks were never judged by them, and the node says to validate them again, as other nodes do. On the shared networks, the rules
//! hold from the same height for ever.

use std::io;
use std::path::PathBuf;

use bitcoin2050_utxo_store::held_files;

use crate::archive::small_files::write_replacing;
use crate::chain::ChainName;
use crate::lost_coins::last_connected_block;
use crate::sync::Persistence;

/// Where the height is kept from which the rules held when the blocks were validated.
const HEIGHT_FILE_NAME: &str = "segwit-height";

/// Whether the blocks were validated already with the rules that the operator wants now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlocksAtStart {
    AsLeft,
    /// All of them are about to be.
    ValidatedAgain,
}

/// Checks that each block of `persistence` was validated by the rules that hold for `chain` now, and keeps from where they do.
///
/// # Errors
///
/// What the operator is told when some blocks were not, or when the disk refuses.
pub fn check_blocks_were_judged(
    chain: ChainName,
    persistence: &Persistence,
    blocks: BlocksAtStart,
) -> Result<(), String> {
    if !chain.is_regtest() {
        return Ok(());
    }
    let height_now = chain.parameters().segwit_height().value();
    let file = persistence.state_directory().join(HEIGHT_FILE_NAME);
    let told = |error: &dyn std::fmt::Display| format!("{}: {error}", file.display());
    let height_then = read_height(&file).map_err(|error| told(&error))?;
    if height_then == Some(height_now) {
        return Ok(());
    }
    let have_moved_down = height_then.is_some_and(|then| then > height_now);
    if have_moved_down && blocks == BlocksAtStart::AsLeft {
        let last = last_connected_block(chain, persistence).map_err(|error| error.to_string())?;
        if last.is_some_and(|last| last.height >= height_now) {
            return Err(format!(
                "Witness data for blocks after height {height_now} requires validation. Please restart with -reindex..\nPlease restart with -reindex or -reindex-chainstate to recover."
            ));
        }
    }
    write_replacing(&file, format!("{height_now}\n").as_bytes()).map_err(|error| told(&error))
}

/// `None` when nothing is kept yet, or nothing that reads: the rules are then those of now.
fn read_height(file: &PathBuf) -> io::Result<Option<u32>> {
    match held_files::read_to_string(file) {
        Ok(text) => Ok(text.trim_end().parse().ok()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
