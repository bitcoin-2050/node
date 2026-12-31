//! What a legacy wallet took for its own. It kept keys and scripts apart, and found out which outputs they made its own by looking into
//! each of them: a wallet of descriptors has to get every output that these rules gave, and no other.

use std::collections::BTreeSet;

use super::legacy_records::LegacyWallet;
use crate::rpc::script_display::{OutputType, solve};
use crate::wallet::hashes::{hash160, ripemd160};
use crate::wallet::keys::{COMPRESSED_PUBLIC_KEY_BYTES, KeyId, PublicKey};
use crate::wallet::script::{
    pay_to_public_key, pay_to_public_key_hash, pay_to_script_hash, pay_to_witness_public_key_hash,
    pay_to_witness_script_hash,
};

/// Where a script stands: what may be inside it, and which keys, depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScriptPlace {
    Output,
    /// Behind the hash of a P2SH output.
    Redeem,
    /// Behind the hash of a P2WSH output, or what a P2WPKH output stands for.
    Witness,
}

/// How a script belongs to a wallet, the strongest last: the best of all that is found counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ownership {
    NotMine,
    Watched,
    Spendable,
    /// Nobody can spend it, whoever has the keys.
    Unspendable,
}

impl LegacyWallet {
    /// Whether an output that has this script was the wallet's.
    pub(super) fn is_mine(&self, script: &[u8]) -> bool {
        match self.ownership_of(script, ScriptPlace::Output) {
            Ownership::Watched | Ownership::Spendable => true,
            Ownership::NotMine | Ownership::Unspendable => false,
        }
    }

    /// Every output script that was the wallet's.
    pub(super) fn own_scripts(&self) -> BTreeSet<Vec<u8>> {
        let mut scripts = self.candidate_scripts();
        scripts.retain(|script| self.is_mine(script));
        scripts
    }

    /// The scripts that it was asked to watch and could not: no output of theirs was ever its own.
    pub(super) fn watched_in_vain(&self) -> BTreeSet<Vec<u8>> {
        let watched = self.watched_scripts().iter();
        watched
            .filter(|script| !self.is_mine(script))
            .cloned()
            .collect()
    }

    /// Every output that its keys and its scripts could make, those that nobody can spend among them.
    pub(super) fn candidate_scripts(&self) -> BTreeSet<Vec<u8>> {
        let mut candidates = BTreeSet::new();
        for public_key in self.public_keys() {
            let key_hash = public_key.key_id().0;
            let witness_program = pay_to_witness_public_key_hash(&key_hash);
            candidates.insert(pay_to_public_key(public_key));
            candidates.insert(pay_to_public_key_hash(&key_hash));
            candidates.insert(pay_to_script_hash(&witness_program));
            candidates.insert(witness_program);
        }
        for script in self.known_scripts().chain(self.watched_scripts()) {
            let witness_program = pay_to_witness_script_hash(script);
            candidates.insert(script.clone());
            candidates.insert(pay_to_script_hash(script));
            candidates.insert(pay_to_script_hash(&witness_program));
            candidates.insert(witness_program);
        }
        candidates
    }

    /// It goes no deeper than an output, what is behind its hash, and what is behind the hash of that.
    fn ownership_of(&self, script: &[u8], place: ScriptPlace) -> Ownership {
        let by_its_keys = match solve(script) {
            OutputType::PublicKey(key) => self.ownership_by_key(&key, place),
            OutputType::PublicKeyHash(hash) => self.ownership_by_key_hash(KeyId(hash), place),
            OutputType::WitnessV0KeyHash(hash) => {
                if place == ScriptPlace::Witness {
                    return Ownership::Unspendable;
                }
                self.ownership_behind_a_program(script, place, || {
                    let stands_for = pay_to_public_key_hash(&hash);
                    self.ownership_of(&stands_for, ScriptPlace::Witness)
                })
            }
            OutputType::ScriptHash(hash) => {
                if place != ScriptPlace::Output {
                    return Ownership::Unspendable;
                }
                self.ownership_by_script(&hash, ScriptPlace::Redeem)
            }
            OutputType::WitnessV0ScriptHash(program) => {
                if place == ScriptPlace::Witness {
                    return Ownership::Unspendable;
                }
                self.ownership_behind_a_program(script, place, || {
                    self.ownership_by_script(&ripemd160(&program), ScriptPlace::Witness)
                })
            }
            OutputType::Multisig { keys, .. } => self.ownership_by_keys(&keys, place),
            OutputType::NonStandard
            | OutputType::Anchor
            | OutputType::NullData
            | OutputType::WitnessV1Taproot(_)
            | OutputType::WitnessUnknown { .. } => Ownership::NotMine,
        };
        if by_its_keys == Ownership::NotMine && self.watched_scripts().contains(script) {
            return Ownership::Watched;
        }
        by_its_keys
    }

    fn ownership_by_key(&self, key: &[u8], place: ScriptPlace) -> Ownership {
        if place == ScriptPlace::Witness && key.len() != COMPRESSED_PUBLIC_KEY_BYTES {
            return Ownership::Unspendable;
        }
        spendable_if(self.has_key(&KeyId(hash160(key))))
    }

    fn ownership_by_key_hash(&self, key_id: KeyId, place: ScriptPlace) -> Ownership {
        let is_long = |key: &PublicKey| !key.is_compressed();
        if place == ScriptPlace::Witness && self.public_key(&key_id).is_some_and(is_long) {
            return Ownership::Unspendable;
        }
        spendable_if(self.has_key(&key_id))
    }

    /// A witness program in an output counts only when the wallet knows it as a script too, as it does for the program of each of its
    /// own keys: before segwit, nobody could have spent another one.
    fn ownership_behind_a_program(
        &self,
        program: &[u8],
        place: ScriptPlace,
        behind: impl FnOnce() -> Ownership,
    ) -> Ownership {
        if place == ScriptPlace::Output && self.script(&hash160(program)).is_none() {
            return Ownership::NotMine;
        }
        behind()
    }

    fn ownership_by_script(&self, hash: &[u8; 20], place: ScriptPlace) -> Ownership {
        match self.script(hash) {
            Some(script) => self.ownership_of(script, place),
            None => Ownership::NotMine,
        }
    }

    /// Several signatures: the wallet's only when all the keys are, and never when the output itself lists them.
    fn ownership_by_keys(&self, keys: &[Vec<u8>], place: ScriptPlace) -> Ownership {
        if place == ScriptPlace::Output {
            return Ownership::NotMine;
        }
        let is_short = |key: &Vec<u8>| key.len() == COMPRESSED_PUBLIC_KEY_BYTES;
        if place == ScriptPlace::Witness && !keys.iter().all(is_short) {
            return Ownership::Unspendable;
        }
        let mut keys = keys.iter();
        spendable_if(keys.all(|key| self.has_key(&KeyId(hash160(key)))))
    }
}

fn spendable_if(has_the_keys: bool) -> Ownership {
    if has_the_keys {
        Ownership::Spendable
    } else {
        Ownership::NotMine
    }
}
