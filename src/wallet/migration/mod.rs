//! `migratewallet`: a legacy wallet, whose keys and scripts are kept apart, becomes a wallet of descriptors. What it only watched goes to a
//! second wallet, and what it could only help to spend to a third one: a wallet of descriptors signs for all that it has, or for nothing.
//!
//! Nothing here touches a file: records come in, records come out ([`crate::wallet::context`] has the files).

mod described;
mod legacy_records;
mod ownership;
mod plan;
mod shares;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;

use bitcoin2050_primitives::Txid;

use self::legacy_records::LegacyWallet;
use self::plan::{MigrationPlan, WatchedDescriptor, plan_migration};
use self::shares::NewWallets;
use crate::chain::ChainName;
use crate::wallet::crypter::MasterKey;
use crate::wallet::model::descriptor_manager::{DescriptorManager, DescriptorManagerError};
use crate::wallet::model::from_legacy::LegacyParts;
use crate::wallet::model::{Wallet, WalletError, WalletFlags};
use crate::wallet::options::WalletOptions;
use crate::wallet::storage::RecordBatch;
use crate::wallet::storage::legacy_wallet::WalletRecord;
use crate::wallet::storage::records::{RecordError, decode_locator, prefix, record_key, split_key};

/// What a migration needs to know besides the records.
#[derive(Debug, Clone, Copy)]
pub struct MigrationRequest<'request> {
    pub name: &'request str,
    pub chain: ChainName,
    pub options: &'request WalletOptions,
    pub passphrase: Option<&'request [u8]>,
    /// In seconds since 1970: the date of the new addresses.
    pub now: u64,
}

/// The records of the wallets that a legacy one becomes.
#[derive(Debug)]
pub struct MigratedRecords {
    /// The wallet itself; `None` when it had no key, and only watched.
    pub main: Option<RecordBatch>,
    /// What it watched, without the keys.
    pub watch_only: Option<RecordBatch>,
    /// What it could help to spend, and did not watch.
    pub solvables: Option<RecordBatch>,
}

/// Why a legacy wallet could not be turned into new ones. It is left as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationError {
    /// A record does not read, with which.
    Corrupt(String),
    /// A kind of key that no wallet reads since long.
    OldKeyRecord,
    OfAnotherChain,
    WrongPassphrase {
        has_a_null_character: bool,
    },
    SomeKeysDoNotOpen,
    TwoOfTheSameDescriptor,
    PaymentOfNobody(Txid),
    AddressOfNobody(String),
    /// The new wallet refuses what it is given, with why.
    NewWallet(String),
}

impl fmt::Display for MigrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MigrationError::Corrupt(what) => write!(
                formatter,
                "Wallet loading failed. Error loading the wallet: Wallet corrupted ({what})"
            ),
            MigrationError::OldKeyRecord => formatter.write_str(
                "Wallet loading failed. Found unsupported 'wkey' record, try loading with version 0.18",
            ),
            MigrationError::OfAnotherChain => formatter.write_str(
                "Wallet loading failed. Wallet files should not be reused across chains.",
            ),
            MigrationError::WrongPassphrase {
                has_a_null_character: false,
            } => formatter.write_str(
                "Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.",
            ),
            MigrationError::WrongPassphrase {
                has_a_null_character: true,
            } => formatter.write_str(
                "Error: Wallet decryption failed, the wallet passphrase entered was incorrect. The passphrase contains a null character (ie - a zero byte). If this passphrase was set with a version of this software prior to 25.0, please try again with only the characters up to — but not including — the first null character.",
            ),
            MigrationError::SomeKeysDoNotOpen => formatter.write_str(
                "Error unlocking wallet: some keys decrypt but not all. Your wallet file may be corrupt.",
            ),
            MigrationError::TwoOfTheSameDescriptor => formatter.write_str(
                "Error: Duplicate descriptors created during migration. Your wallet may be corrupted.",
            ),
            MigrationError::PaymentOfNobody(txid) => write!(
                formatter,
                "Error: Transaction {} in wallet cannot be identified to belong to migrated wallets",
                txid.as_hash().to_display_hex()
            ),
            MigrationError::AddressOfNobody(address) => write!(
                formatter,
                "Error: Address book data in wallet cannot be identified to belong to migrated wallets ({address})"
            ),
            MigrationError::NewWallet(refusal) => {
                write!(formatter, "Error: the new wallet could not be made: {refusal}")
            }
        }
    }
}

impl std::error::Error for MigrationError {}

fn corrupt(what: &str) -> MigrationError {
    MigrationError::Corrupt(what.to_owned())
}

impl From<RecordError> for MigrationError {
    fn from(error: RecordError) -> MigrationError {
        MigrationError::Corrupt(error.to_string())
    }
}

impl From<WalletError> for MigrationError {
    fn from(error: WalletError) -> MigrationError {
        MigrationError::NewWallet(error.to_string())
    }
}

impl From<DescriptorManagerError> for MigrationError {
    fn from(error: DescriptorManagerError) -> MigrationError {
        MigrationError::NewWallet(error.to_string())
    }
}

/// The wallets that `records`, a legacy wallet's, become.
///
/// # Errors
///
/// [`MigrationError`].
pub fn migrate_records(
    records: Vec<WalletRecord>,
    request: &MigrationRequest<'_>,
) -> Result<MigratedRecords, MigrationError> {
    refuse_another_chain(&records, request.chain)?;
    let legacy = LegacyWallet::read(records)?;
    let master_key = legacy.open(request.passphrase)?;
    let migration = Migration {
        request,
        master_key: master_key.as_ref(),
        flags: legacy.flags(),
    };
    if !legacy.has_legacy_records() {
        return migration.of_an_empty_wallet(legacy);
    }
    let plan = plan_migration(&legacy, request.chain, master_key.as_ref())?;
    refuse_two_of_the_same(&plan.descriptors)?;
    let watched_in_vain = legacy.watched_in_vain();
    migration.of_a_plan(plan, legacy.into_kept_records(), &watched_in_vain)
}

/// The blocks that a wallet writes to say how far it has read go back to the first one of its chain. Nothing else in a legacy wallet names
/// that chain.
fn refuse_another_chain(records: &[WalletRecord], chain: ChainName) -> Result<(), MigrationError> {
    let first_block = chain.p2p_network().genesis_block_hash();
    let locator_keys =
        [prefix::BEST_BLOCK, prefix::BEST_BLOCK_NO_MERKLE].map(|kind| record_key(kind, &[]));
    for (_, locator) in records.iter().filter(|(key, _)| locator_keys.contains(key)) {
        let hashes = decode_locator(locator)?;
        let is_of_another = |oldest: &[u8; 32]| oldest != first_block.as_hash().as_bytes();
        if hashes.last().is_some_and(is_of_another) {
            return Err(MigrationError::OfAnotherChain);
        }
    }
    Ok(())
}

struct Migration<'migration> {
    request: &'migration MigrationRequest<'migration>,
    master_key: Option<&'migration MasterKey>,
    /// Those of the legacy wallet.
    flags: WalletFlags,
}

impl Migration<'_> {
    /// A wallet that was made empty and never had anything stays so, ready for descriptors.
    fn of_an_empty_wallet(&self, legacy: LegacyWallet) -> Result<MigratedRecords, MigrationError> {
        let main = self.main_wallet(legacy.into_kept_records(), Vec::new())?;
        let nothing = BTreeSet::new();
        let wallets = NewWallets {
            main,
            watching: None,
            solvable: None,
        };
        Ok(MigratedRecords {
            main: Some(wallets.share_out(&nothing)?.main),
            watch_only: None,
            solvables: None,
        })
    }

    fn of_a_plan(
        &self,
        plan: MigrationPlan,
        kept: Vec<WalletRecord>,
        watched_in_vain: &BTreeSet<Vec<u8>>,
    ) -> Result<MigratedRecords, MigrationError> {
        let has_something_of_its_own = !plan.descriptors.is_empty() || plan.seed.is_some();
        let watching = self.watching_wallet(plan.watched, "_watchonly", &kept)?;
        let solvable = self.watching_wallet(plan.solvable, "_solvables", &kept)?;
        let mut main = self.main_wallet(kept, plan.descriptors)?;
        if has_something_of_its_own && !self.flags.has(WalletFlags::DISABLE_PRIVATE_KEYS) {
            main.make_new_addresses_from(plan.seed.as_ref(), self.request.now)?;
        }
        let wallets = NewWallets {
            main,
            watching,
            solvable,
        };
        let records = wallets.share_out(watched_in_vain)?;
        Ok(MigratedRecords {
            main: has_something_of_its_own.then_some(records.main),
            watch_only: records.watching,
            solvables: records.solvable,
        })
    }

    fn main_wallet(
        &self,
        records: Vec<WalletRecord>,
        descriptors: Vec<DescriptorManager>,
    ) -> Result<Wallet, MigrationError> {
        let of_descriptors = WalletFlags::DESCRIPTORS | WalletFlags::LAST_HARDENED_XPUB_CACHED;
        let wallet = Wallet::from_legacy_parts(LegacyParts {
            name: self.request.name,
            chain: self.request.chain,
            options: self.request.options,
            flags: self.flags | of_descriptors,
            records,
            descriptors,
            master_key: self.master_key,
        })?;
        Ok(wallet)
    }

    /// The wallet of `descriptors`, which have no private key; `None` when there are none.
    fn watching_wallet(
        &self,
        descriptors: Vec<WatchedDescriptor>,
        name_end: &str,
        kept: &[WalletRecord],
    ) -> Result<Option<Wallet>, MigrationError> {
        if descriptors.is_empty() {
            return Ok(None);
        }
        let chain = self.request.chain;
        let mut managers = Vec::with_capacity(descriptors.len());
        for descriptor in descriptors {
            let mut manager = descriptor.into_manager(chain);
            manager.top_up(0, None, &mut RecordBatch::new())?;
            managers.push(manager);
        }
        refuse_two_of_the_same(&managers)?;
        let passed_on = WalletFlags::AVOID_REUSE | WalletFlags::KEY_ORIGIN_METADATA;
        let of_a_watching_wallet = WalletFlags::DISABLE_PRIVATE_KEYS
            | WalletFlags::BLANK_WALLET
            | WalletFlags::DESCRIPTORS
            | WalletFlags::LAST_HARDENED_XPUB_CACHED;
        let mut wallet = Wallet::from_legacy_parts(LegacyParts {
            name: &format!("{}{name_end}", self.request.name),
            chain,
            options: self.request.options,
            flags: WalletFlags(self.flags.0 & passed_on) | of_a_watching_wallet,
            records: records_of_payments(kept),
            descriptors: managers,
            master_key: None,
        })?;
        // What the old wallet says of them is written over it, when the addresses are shared out.
        wallet.list_its_addresses()?;
        Ok(Some(wallet))
    }
}

fn refuse_two_of_the_same(descriptors: &[DescriptorManager]) -> Result<(), MigrationError> {
    let mut known = BTreeSet::new();
    let mut descriptors = descriptors.iter();
    if descriptors.all(|descriptor| known.insert(descriptor.descriptor_id())) {
        Ok(())
    } else {
        Err(MigrationError::TwoOfTheSameDescriptor)
    }
}

/// The payments of `records`, their order, and the block that the wallet had read up to.
fn records_of_payments(records: &[WalletRecord]) -> Vec<WalletRecord> {
    let is_of_payments = |key: &[u8]| {
        split_key(key).is_some_and(|(record_prefix, _)| {
            matches!(
                record_prefix.as_str(),
                prefix::TRANSACTION
                    | prefix::TRANSACTION_VARIANT
                    | prefix::ORDER_POSITION_NEXT
                    | prefix::BEST_BLOCK
                    | prefix::BEST_BLOCK_NO_MERKLE
            )
        })
    };
    let kept = records.iter().filter(|(key, _)| is_of_payments(key));
    kept.cloned().collect()
}
