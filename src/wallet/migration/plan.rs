//! What a legacy wallet becomes: its keys as descriptors that sign, and the outputs that it only watched, or could only help to spend, as
//! descriptors that do not.

use std::collections::BTreeSet;

use super::described::DescribedOutput;
use super::legacy_records::{HdChain, LegacyWallet};
use super::{MigrationError, corrupt};
use crate::chain::ChainName;
use crate::rpc::script_display::{OutputType, solve};
use crate::wallet::crypter::MasterKey;
use crate::wallet::descriptor::{
    ChecksumRequirement, Descriptor, KeyExpression, KeySource, SigningKeys, parse,
};
use crate::wallet::hashes::{hash160, ripemd160};
use crate::wallet::keys::extended::ExtendedPrivateKey;
use crate::wallet::keys::{KeyId, key_ids_of_x_only};
use crate::wallet::model::descriptor_manager::{DescriptorKeys, DescriptorManager};
use crate::wallet::storage::RecordBatch;

/// A seed says how many keys it gave. When it says more than the file has, it is followed up to here beyond them: a damaged file may say
/// billions, and each key takes some time.
const MOST_KEYS_WITHOUT_A_RECORD: usize = 1_000;

/// A descriptor that does not sign, and when the wallet began to know its output.
pub(super) struct WatchedDescriptor {
    descriptor: Descriptor,
    creation_time: u64,
}

impl WatchedDescriptor {
    /// It, with its one output, for the records of a wallet.
    pub(super) fn into_manager(self, chain: ChainName) -> DescriptorManager {
        DescriptorManager::new(
            self.descriptor,
            chain,
            DescriptorKeys::None,
            self.creation_time,
            (0, 0, 0),
        )
    }
}

/// Everything that the new wallets hold in the place of the keys and the scripts of the old one.
pub(super) struct MigrationPlan {
    /// Of the wallet itself.
    pub(super) descriptors: Vec<DescriptorManager>,
    /// Of the wallet that watches what the old one watched.
    pub(super) watched: Vec<WatchedDescriptor>,
    /// Of the wallet for the outputs that were not its own, and that it could still help to spend.
    pub(super) solvable: Vec<WatchedDescriptor>,
    /// The master key of the seed in use: the new addresses come from it too.
    pub(super) seed: Option<ExtendedPrivateKey>,
}

/// The descriptors being made, and the outputs that none of them gives yet.
struct Planner<'wallet> {
    wallet: &'wallet LegacyWallet,
    chain: ChainName,
    master_key: Option<&'wallet MasterKey>,
    outputs_left: BTreeSet<Vec<u8>>,
    plan: MigrationPlan,
}

/// What `wallet` becomes, its keys opened with `master_key` when they are encrypted.
pub(super) fn plan_migration(
    wallet: &LegacyWallet,
    chain: ChainName,
    master_key: Option<&MasterKey>,
) -> Result<MigrationPlan, MigrationError> {
    let mut planner = Planner {
        wallet,
        chain,
        master_key,
        outputs_left: wallet.own_scripts(),
        plan: MigrationPlan {
            descriptors: Vec::new(),
            watched: Vec::new(),
            solvable: Vec::new(),
            seed: None,
        },
    };
    planner.describe_keys_without_a_seed()?;
    planner.describe_seeds()?;
    planner.describe_outputs_left()?;
    planner.describe_solvable_outputs();
    Ok(planner.plan)
}

impl Planner<'_> {
    /// One descriptor for each key: it gives the four outputs that the old wallet made of it.
    fn describe_keys_without_a_seed(&mut self) -> Result<(), MigrationError> {
        for key_id in self.wallet.keys_without_a_seed() {
            let Some(public_key) = self.wallet.public_key(&key_id) else {
                continue;
            };
            let text = format!("combo({})", self.wallet.with_its_origin(public_key));
            let descriptor = self.read(&text)?;
            let creation_time = self.wallet.creation_time_of_key(&key_id);
            let keys = self.signing_keys([key_id])?;
            self.add_descriptor(descriptor, keys, creation_time, 0)?;
        }
        Ok(())
    }

    /// Two descriptors for each seed, of the addresses given out and of the change.
    fn describe_seeds(&mut self) -> Result<(), MigrationError> {
        let mut described: BTreeSet<[u8; 20]> = BTreeSet::new();
        for chain in self.wallet.hd_chains() {
            if described.insert(chain.seed) {
                self.describe_seed(&chain)?;
            }
        }
        if let Some(in_use) = self.wallet.hd_chain_in_use() {
            self.plan.seed = Some(self.master_of(in_use)?);
        }
        Ok(())
    }

    fn describe_seed(&mut self, chain: &HdChain) -> Result<(), MigrationError> {
        let master = self.master_of(chain)?;
        let master_text = master.to_public().encode(self.chain);
        let change_count = self
            .wallet
            .has_change_keys()
            .then_some(chain.internal_count);
        let branches = [Some(chain.external_count), change_count];
        for (branch, key_count) in branches.into_iter().enumerate() {
            let Some(key_count) = key_count else {
                continue;
            };
            let descriptor = self.read(&format!("combo({master_text}/0h/{branch}h/*h)"))?;
            let keys = SigningKeys::of_one(master.private_key.clone());
            let most_keys = self.wallet.public_keys().count() + MOST_KEYS_WITHOUT_A_RECORD;
            let most_keys = u32::try_from(most_keys).unwrap_or(u32::MAX);
            self.add_descriptor(descriptor, keys, 0, key_count.min(most_keys))?;
        }
        Ok(())
    }

    fn master_of(&self, chain: &HdChain) -> Result<ExtendedPrivateKey, MigrationError> {
        let seed = self
            .wallet
            .private_key(&KeyId(chain.seed), self.master_key)?
            .ok_or_else(|| corrupt("the seed of its keys is missing"))?;
        ExtendedPrivateKey::from_seed(seed.secret_bytes().as_ref())
            .map_err(|_| corrupt("the seed of its keys gives none"))
    }

    /// What was imported, one output at a time: with its keys when the wallet has them all, watched otherwise.
    fn describe_outputs_left(&mut self) -> Result<(), MigrationError> {
        while let Some(script) = self.outputs_left.pop_first() {
            let Some(described) = self.wallet.describe(&script, self.chain) else {
                continue;
            };
            let creation_time = self.wallet.creation_time_of_script(&script);
            let written = described.descriptor.key_expressions();
            let own_keys = self.wallet.own_keys_among(&written);
            let has_the_keys = !written.is_empty() && own_keys.len() == written.len();
            if has_the_keys || self.wallet.has_no_private_keys_by_choice() {
                let keys = self.signing_keys(own_keys)?;
                self.add_descriptor(described.descriptor, keys, creation_time, 0)?;
            } else {
                self.plan.watched.push(WatchedDescriptor {
                    descriptor: described.descriptor,
                    creation_time,
                });
            }
        }
        Ok(())
    }

    /// The outputs behind a hash that the wallet did not take for its own, though it knew what is behind it: it could still help the
    /// owners of the other keys to spend them.
    fn describe_solvable_outputs(&mut self) {
        for script in self.wallet.candidate_scripts() {
            let Some(behind) = self.wallet.known_behind(&script) else {
                continue;
            };
            if self.wallet.is_mine(&script) {
                continue;
            }
            let Some(DescribedOutput { descriptor }) = self.wallet.describe(&script, self.chain)
            else {
                continue;
            };
            let has_a_key = || {
                let written = descriptor.key_expressions();
                !self.wallet.own_keys_among(&written).is_empty()
            };
            let can_help = behind == Behind::Announced || has_a_key();
            if can_help && descriptor.is_solvable() {
                self.plan.solvable.push(WatchedDescriptor {
                    descriptor,
                    creation_time: self.wallet.creation_time_of_script(&script),
                });
            }
        }
    }

    fn read(&self, text: &str) -> Result<Descriptor, MigrationError> {
        let parsed = parse(text, self.chain, ChecksumRequirement::Optional)
            .map_err(|error| corrupt(&error.message))?;
        let descriptor = parsed.descriptors.into_iter().next();
        descriptor.ok_or_else(|| corrupt("a key without a descriptor"))
    }

    fn signing_keys(
        &self,
        key_ids: impl IntoIterator<Item = KeyId>,
    ) -> Result<SigningKeys, MigrationError> {
        let mut keys = SigningKeys::new();
        for key_id in key_ids {
            if let Some(private_key) = self.wallet.private_key(&key_id, self.master_key)? {
                keys.insert(private_key);
            }
        }
        Ok(keys)
    }

    /// Adds a descriptor of the wallet itself, with the `key_count` keys that were made from it, and takes its outputs out of those left.
    fn add_descriptor(
        &mut self,
        descriptor: Descriptor,
        keys: SigningKeys,
        creation_time: u64,
        key_count: u32,
    ) -> Result<(), MigrationError> {
        let range_end = i32::try_from(key_count)
            .map_err(|_| corrupt("a seed that gave more keys than a wallet can hold"))?;
        let keys = if keys.is_empty() {
            DescriptorKeys::None
        } else {
            DescriptorKeys::Plain(keys)
        };
        let mut manager = DescriptorManager::new(
            descriptor,
            self.chain,
            keys,
            creation_time,
            (0, range_end, 0),
        );
        // Its records are written later, all together: only its outputs are wanted now.
        let outputs = manager.top_up(0, None, &mut RecordBatch::new())?;
        for output in outputs {
            self.outputs_left.remove(&output);
        }
        self.plan.descriptors.push(manager);
        Ok(())
    }
}

/// How a wallet knows what is behind the hash of an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behind {
    /// It has the script, and was told of this output, or of its hash: it answers for it even without a key.
    Announced,
    /// It has the script alone.
    Known,
}

impl LegacyWallet {
    /// Those of `written` that it has the private key of. One that is written without its parity is either of two keys.
    fn own_keys_among(&self, written: &[&KeyExpression]) -> Vec<KeyId> {
        let own_key = |expression: &&KeyExpression| {
            let could_be = match &expression.source {
                KeySource::Single {
                    key,
                    is_x_only: true,
                } => key_ids_of_x_only(&key.x_only()).to_vec(),
                KeySource::Single { .. } | KeySource::Extended { .. } | KeySource::Musig(_) => {
                    expression.root_key_id().into_iter().collect()
                }
            };
            could_be.into_iter().find(|key_id| self.has_key(key_id))
        };
        written.iter().filter_map(own_key).collect()
    }

    /// `None` for an output that hides no script, or one that the wallet does not have.
    fn known_behind(&self, script: &[u8]) -> Option<Behind> {
        match solve(script) {
            OutputType::ScriptHash(hash) => self.script(&hash).map(|_| Behind::Announced),
            OutputType::WitnessV0ScriptHash(program) => {
                self.script(&ripemd160(&program))?;
                let is_announced = self.script(&hash160(script)).is_some();
                Some(if is_announced {
                    Behind::Announced
                } else {
                    Behind::Known
                })
            }
            OutputType::NonStandard
            | OutputType::Anchor
            | OutputType::NullData
            | OutputType::PublicKey(_)
            | OutputType::PublicKeyHash(_)
            | OutputType::Multisig { .. }
            | OutputType::WitnessV0KeyHash(_)
            | OutputType::WitnessV1Taproot(_)
            | OutputType::WitnessUnknown { .. } => None,
        }
    }
}
