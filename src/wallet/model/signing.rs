//! The private keys and scripts that spend an output of the wallet: the descriptor that derived the
//! script, expanded at its position with its private keys.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::descriptor_manager::{DescriptorManager, DescriptorManagerError};
use super::{Wallet, WalletError};
use crate::script_signing::{KeyOrigins, Keystore};
use crate::wallet::descriptor::SigningKeys;
use crate::wallet::descriptor::expand::{ExpandError, ExpandedOutput, PrivateParents};
use crate::wallet::storage::records::DescriptorId;

/// What signing a script of the wallet takes.
#[derive(Debug)]
pub struct ScriptSigningData {
    /// The private keys at the script's position.
    pub private_keys: SigningKeys,
    /// The public keys, sub-scripts and taproot facts at that position.
    pub expanded: ExpandedOutput,
}

impl Wallet {
    /// The keys and scripts of the first descriptor that derived `script` and holds its private
    /// keys; `None` when no descriptor of the wallet can sign it. For the coins of a transaction,
    /// [`SigningSession`].
    ///
    /// # Errors
    ///
    /// [`WalletError::Locked`] for an encrypted wallet without its key, or
    /// [`WalletError::Descriptor`] when a position does not expand.
    pub fn signing_data_for(
        &self,
        script: &[u8],
    ) -> Result<Option<ScriptSigningData>, WalletError> {
        SigningSession::new(self).data_for(script)
    }

    /// The keys and scripts that spend `scripts`, those of the wallet among them.
    ///
    /// # Errors
    ///
    /// Those of [`Wallet::signing_data_for`].
    pub(crate) fn keystore_of<'script>(
        &self,
        scripts: impl Iterator<Item = &'script [u8]>,
    ) -> Result<Keystore, WalletError> {
        let mut keystore = Keystore::default();
        let mut session = SigningSession::new(self);
        for script in scripts {
            for manager in self.managers_of(script) {
                let Some(position) = manager.position_of(script) else {
                    continue;
                };
                keystore.add_expanded(&manager.expand_from_cache(position)?, KeyOrigins::Hidden);
                for (_, key) in session.private_keys_of(manager, position)?.iter() {
                    keystore.add_key(key.clone());
                }
            }
        }
        Ok(keystore)
    }

    /// The private keys of `manager` before its positions; none when it only watches.
    ///
    /// # Errors
    ///
    /// Those of [`Wallet::signing_data_for`].
    pub(super) fn private_parents_of(
        &self,
        manager: &DescriptorManager,
    ) -> Result<PrivateParents, WalletError> {
        let root_keys = manager
            .signing_keys(self.unlocked_master_key.as_ref())
            .map_err(|error| match error {
                DescriptorManagerError::Locked => WalletError::Locked,
                other => WalletError::Descriptor(other),
            })?;
        manager
            .descriptor()
            .private_parents(&root_keys)
            .map_err(cannot_expand)
    }
}

/// The keys of a wallet while one transaction is signed. What its coins have in common, the path of each
/// descriptor, is derived once: a transaction may spend thousands of coins of one.
pub struct SigningSession<'wallet> {
    wallet: &'wallet Wallet,
    parents_of: BTreeMap<DescriptorId, PrivateParents>,
}

impl<'wallet> SigningSession<'wallet> {
    /// A session that has asked for no key yet.
    #[must_use]
    pub fn new(wallet: &'wallet Wallet) -> SigningSession<'wallet> {
        SigningSession {
            wallet,
            parents_of: BTreeMap::new(),
        }
    }

    /// [`Wallet::signing_data_for`].
    ///
    /// # Errors
    ///
    /// Those of [`Wallet::signing_data_for`].
    pub fn data_for(&mut self, script: &[u8]) -> Result<Option<ScriptSigningData>, WalletError> {
        for manager in self.wallet.managers_of(script) {
            let Some(position) = manager.position_of(script) else {
                continue;
            };
            if !manager.has_private_keys() {
                continue;
            }
            return Ok(Some(ScriptSigningData {
                private_keys: self.private_keys_of(manager, position)?,
                expanded: manager.expand_from_cache(position)?,
            }));
        }
        Ok(None)
    }

    /// The private keys of `manager` at `position`; none when it only watches.
    fn private_keys_of(
        &mut self,
        manager: &DescriptorManager,
        position: i32,
    ) -> Result<SigningKeys, WalletError> {
        let parents = match self.parents_of.entry(manager.descriptor_id()) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(place) => place.insert(self.wallet.private_parents_of(manager)?),
        };
        private_keys_at(parents, position)
    }
}

/// The private keys of a descriptor of the wallet at `position`.
///
/// # Errors
///
/// A position that is none, or that BIP32 refuses.
pub(super) fn private_keys_at(
    parents: &PrivateParents,
    position: i32,
) -> Result<SigningKeys, WalletError> {
    if parents.is_empty() {
        return Ok(SigningKeys::new());
    }
    let position = u32::try_from(position)
        .map_err(|_| WalletError::Corrupt("a negative descriptor position".to_owned()))?;
    parents.keys_at(position).map_err(cannot_expand)
}

fn cannot_expand(error: ExpandError) -> WalletError {
    WalletError::Descriptor(DescriptorManagerError::CannotExpand(error))
}

#[cfg(test)]
mod tests {
    use super::SigningSession;
    use crate::wallet::keys::extended::CHILDREN_DERIVED;
    use crate::wallet::model::test_support::{receiving_script, test_wallet};

    const COIN_COUNT: usize = 40;

    /// The path of a descriptor is derived once for all the coins of a transaction, then one step for each.
    #[test]
    fn derived_the_keys_of_many_coins_take_one_derivation_each() {
        /// `m/84'/1'/0'/0`, before the position.
        const STEPS_BEFORE_THE_POSITION: usize = 4;
        /// The keys kept from the wallet's own expansion: one public step for each coin.
        const PUBLIC_STEPS_OF_A_COIN: usize = 1;
        let mut wallet = test_wallet();
        let scripts: Vec<Vec<u8>> = (0..COIN_COUNT)
            .map(|_| receiving_script(&mut wallet))
            .collect();
        let derived_before = CHILDREN_DERIVED.with(std::cell::Cell::get);

        let keystore = wallet.keystore_of(scripts.iter().map(Vec::as_slice));

        assert!(keystore.is_ok());
        let derived = CHILDREN_DERIVED.with(std::cell::Cell::get) - derived_before;
        let of_the_coins = COIN_COUNT * (1 + PUBLIC_STEPS_OF_A_COIN);
        assert_eq!(derived, STEPS_BEFORE_THE_POSITION + of_the_coins);
    }

    /// The way a payment sent is signed: one coin after the other, in one session.
    #[test]
    fn passing_a_session_gives_each_coin_its_own_keys() {
        let mut wallet = test_wallet();
        let scripts = [0; COIN_COUNT].map(|_| receiving_script(&mut wallet));
        let derived_before = CHILDREN_DERIVED.with(std::cell::Cell::get);
        let mut session = SigningSession::new(&wallet);

        let of_each = scripts
            .iter()
            .map(|script| session.data_for(script).unwrap().unwrap().private_keys);
        let of_each: Vec<_> = of_each.collect();

        let derived = CHILDREN_DERIVED.with(std::cell::Cell::get) - derived_before;
        assert_eq!(derived, 4 + 2 * COIN_COUNT);
        for (script, private_keys) in scripts.iter().zip(of_each) {
            let alone = wallet.signing_data_for(script).unwrap().unwrap();
            assert_eq!(private_keys, alone.private_keys);
        }
    }

    /// Asked for one script, the wallet gives the keys that it gives for many.
    #[test]
    fn inverse_the_keys_of_one_coin_are_those_of_its_position() {
        let mut wallet = test_wallet();
        let first = receiving_script(&mut wallet);
        let second = receiving_script(&mut wallet);

        for script in [&first, &second] {
            let alone = wallet.signing_data_for(script).unwrap().unwrap();
            let public_keys: Vec<_> = alone.expanded.keys.keys().collect();
            let private_keys: Vec<_> = alone
                .private_keys
                .iter()
                .map(|(key_id, _)| key_id)
                .collect();
            assert_eq!(private_keys, public_keys);
        }
        let of_the_first = wallet.signing_data_for(&first).unwrap().unwrap();
        let of_the_second = wallet.signing_data_for(&second).unwrap().unwrap();
        assert_ne!(of_the_first.private_keys, of_the_second.private_keys);
    }

    #[test]
    fn neutral_a_script_of_somebody_else_has_no_key() {
        let wallet = test_wallet();

        assert!(wallet.signing_data_for(&[0x51]).unwrap().is_none());
    }
}
