//! The change itself, between two sessions: nobody holds the files of the node.

use std::io;
use std::path::Path;

use bitcoin2050_utxo_store::held_files;
use bitcoin2050_validation::chain::ChainTip;
use bitcoin2050_validation::verify::InputVerifier;

use super::SwitchPlace;
use crate::archive::layout::HistoryStorageFormat;
use crate::archive::small_files::write_replacing;
use crate::arguments::UtxoStateForm;
use crate::chain::ChainName;
use crate::lost_coins::{last_block_of_lost_coins, make_lost_coins_again};
use crate::paged_state::PagedUtxoState;
use crate::snapshot_chainstates::{
    NotExchanged, background_persistence, exchange_chainstates, forget_loading, loading_persistence,
};
use crate::storage::obfuscation::OBFUSCATION_KEY_FILE_NAME;
use crate::storage::{NodeStorage, StorageError};
use crate::sync::SyncOptions;

/// The session that ended for the snapshot.
pub struct EndedSession<'session> {
    pub chain: ChainName,
    /// Where its coins were.
    pub coins: UtxoStateForm,
    pub options: &'session SyncOptions,
    pub verifier: &'session dyn InputVerifier,
    /// Whether the node was asked to stop: what the next start does as well is then left to it.
    pub is_stopping: &'session dyn Fn() -> bool,
}

/// Why the snapshot did not take the place of the coins of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotChanged {
    /// The node goes on with the coins it had.
    AsBefore(String),
    /// The disk refused the change, then the way back: nobody may open the files of the node before its next start, which finishes it.
    HalfWay(String),
}

impl From<NotExchanged> for NotChanged {
    fn from(refusal: NotExchanged) -> NotChanged {
        match refusal {
            NotExchanged::AsBefore(error) => NotChanged::AsBefore(error.to_string()),
            NotExchanged::HalfWay(error) => NotChanged::HalfWay(error.to_string()),
        }
    }
}

/// Puts the snapshot loaded beside the chainstate of `place`, on `base`, in the place of the one of `ended`. The next session finds every header that the
/// node knew.
///
/// # Errors
///
/// [`NotChanged`].
pub fn change_places(
    place: &SwitchPlace,
    ended: &EndedSession<'_>,
    base: ChainTip,
) -> Result<(), NotChanged> {
    if let Err(reason) = carry_headers(place) {
        if let Err(left) = forget_loading(&place.persistence) {
            crate::log_warning!("{left}");
        }
        return Err(NotChanged::AsBefore(reason));
    }
    exchange_chainstates(&place.persistence, base.block_hash)?;
    crate::log_info!(
        "[snapshot] successfully activated snapshot {}",
        base.block_hash
    );
    if ended.coins == UtxoStateForm::Memory {
        put_coins_on_the_disk(place, ended);
    }
    Ok(())
}

/// Gives the headers of the node to the folder of the blocks that come after the snapshot, masked by the same key.
fn carry_headers(place: &SwitchPlace) -> Result<(), String> {
    let kept_directory = place.persistence.storage_directory();
    let new_directory = loading_persistence(&place.persistence).storage_directory();
    copy_key(&kept_directory, &new_directory)
        .map_err(|error| format!("{OBFUSCATION_KEY_FILE_NAME}: {error}"))?;
    carry_headers_into(&new_directory, &kept_directory, place.blocks)
        .map_err(|error| error.to_string())
}

fn copy_key(kept_directory: &Path, new_directory: &Path) -> io::Result<()> {
    std::fs::create_dir_all(new_directory)?;
    let key = held_files::read(kept_directory.join(OBFUSCATION_KEY_FILE_NAME))?;
    write_replacing(&new_directory.join(OBFUSCATION_KEY_FILE_NAME), &key)
}

fn carry_headers_into(
    new_directory: &Path,
    kept_directory: &Path,
    blocks: HistoryStorageFormat,
) -> Result<(), StorageError> {
    let kept = NodeStorage::open(kept_directory, blocks.magic)?;
    let mut carried = NodeStorage::open_with_encoding(
        new_directory,
        blocks.magic,
        blocks.max_block_file_size_bytes,
        blocks.encoding,
    )?;
    carried.take_headers_of(&kept);
    carried.flush().map(|_report| ())
}

/// The history is validated by a chainstate on the disk: that of a node which kept its coins in memory is made from its own blocks.
fn put_coins_on_the_disk(place: &SwitchPlace, ended: &EndedSession<'_>) {
    let background = background_persistence(&place.persistence);
    if let Err(error) = held_files::remove_file(&background.state_file) {
        crate::log_warning!(
            "[snapshot] the history is validated again from the first block: {}: {error}",
            background.state_file.display()
        );
        return;
    }
    if (ended.is_stopping)() {
        // The next start finds the blocks without their coins, and makes them.
        return;
    }
    match last_block_of_lost_coins(ended.chain, &background) {
        Ok(Some(tip)) => make_lost_coins_again::<PagedUtxoState>(
            ended.chain,
            tip,
            &background,
            ended.verifier,
            ended.options.for_a_rebuild::<PagedUtxoState>(),
        ),
        Ok(None) => {}
        Err(error) => crate::log_warning!(
            "[snapshot] the history is validated again from the first block: {error}"
        ),
    }
}
