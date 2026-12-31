//! One input signed from keys and scripts: the wallet and `bitcoin2050-tx` share this one writing
//! of the rules.

pub(crate) mod data;
pub(crate) mod miniscript_signing;
pub(crate) mod musig;
pub(crate) mod musig_shares;
pub(crate) mod placeholder;
pub(crate) mod produce;
pub(crate) mod raw;
pub(crate) mod signing_pair;
pub(crate) mod taproot;
pub(crate) mod work;

#[cfg(test)]
mod descriptor_tests;
#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) mod memory_search_test_support;

use std::collections::{BTreeMap, BTreeSet};

use crate::psbt::MusigParticipants;
use crate::wallet::descriptor::KeyOrigin;
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::taproot::TaprootOutput;
use crate::wallet::hashes::hash160;
use crate::wallet::keys::{KeyId, PrivateKey, PublicKey};
use crate::wallet::script::pay_to_witness_public_key_hash;
use data::KeyHash;
use musig_shares::PaymentNonces;
use signing_pair::SigningPair;

/// The first byte of a compressed public key whose Y is even, and of one whose Y is odd.
pub(crate) const EVEN_KEY_PREFIX: u8 = 0x02;
pub(crate) const ODD_KEY_PREFIX: u8 = 0x03;

/// A private key and its public one, computed once: a transaction of many inputs asks for it at each of
/// them, and computing it costs as much as a signature.
struct KeyPair {
    private: PrivateKey,
    public: PublicKey,
}

#[cfg(test)]
thread_local! {
    /// How many participants this thread looked for the private keys of.
    pub(crate) static PARTICIPANTS_LOOKED_FOR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The keys and scripts signing can use.
#[derive(Default)]
pub(crate) struct Keystore {
    keys: BTreeMap<KeyHash, KeyPair>,
    scripts: BTreeMap<KeyHash, Vec<u8>>,
    /// The public keys known without their private key.
    public_keys: BTreeMap<KeyHash, PublicKey>,
    /// Where the keys come from, when that may be told.
    origins: BTreeMap<KeyHash, KeyOrigin>,
    /// The same when it may not: a key derived from one that several make is signed for by whoever knows how it is derived.
    hidden_origins: BTreeMap<KeyHash, KeyOrigin>,
    /// The taproot outputs, by output key.
    taproot_outputs: BTreeMap<[u8; 32], TaprootOutput>,
    /// The keys that several make together, each with theirs, compressed (BIP327).
    aggregate_keys: MusigParticipants,
    /// The nonces of the wallet of the keys, for this payment: without them, no part is taken in a signature that several make.
    nonces: Option<PaymentNonces>,
    /// The compressed public keys that have their private key here.
    signing_keys: BTreeSet<[u8; 33]>,
}

/// Whether a keystore tells where its keys come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOrigins {
    Told,
    Hidden,
}

impl Keystore {
    /// A key, and for a compressed one the P2WPKH script of it, as the keystore learns it
    /// implicitly so that a P2SH-P2WPKH output signs without its redeem script.
    pub(crate) fn add_key(&mut self, key: PrivateKey) {
        let public_key = key.public_key();
        if public_key.is_compressed() {
            self.add_script(pay_to_witness_public_key_hash(&public_key.key_id().0));
        }
        self.add_pair(key, public_key);
    }

    /// A key and nothing else: a script it could spend must be given too.
    pub(crate) fn add_bare_key(&mut self, key: PrivateKey) {
        let public_key = key.public_key();
        self.add_pair(key, public_key);
    }

    fn add_pair(&mut self, private: PrivateKey, public: PublicKey) {
        let key_hash = public.key_id().0;
        if public.is_compressed() {
            self.signing_keys.insert(public.inner().serialize());
        }
        self.keys.insert(key_hash, KeyPair { private, public });
    }

    /// A redeem or witness script.
    pub(crate) fn add_script(&mut self, script: Vec<u8>) {
        self.scripts.insert(hash160(&script), script);
    }

    /// The script whose HASH160 is `script_hash`.
    pub(crate) fn script_of(&self, script_hash: &KeyHash) -> Option<&[u8]> {
        self.scripts.get(script_hash).map(Vec::as_slice)
    }

    /// The public side of a descriptor's position: its public keys, scripts and taproot outputs.
    pub(crate) fn add_expanded(&mut self, expanded: &ExpandedOutput, origins: KeyOrigins) {
        for (key_id, (public_key, origin)) in &expanded.keys {
            self.public_keys.insert(key_id.0, *public_key);
            let known = match origins {
                KeyOrigins::Told => &mut self.origins,
                KeyOrigins::Hidden => &mut self.hidden_origins,
            };
            known.insert(key_id.0, origin.clone());
        }
        for script in expanded.scripts.values() {
            self.add_script(script.clone());
        }
        for output in &expanded.taproot_outputs {
            self.taproot_outputs
                .insert(output.output_key, output.clone());
        }
        for (aggregate, participants) in &expanded.aggregate_keys {
            let compressed = |key: &PublicKey| key.inner().serialize();
            let participants = participants.iter().map(compressed).collect();
            self.aggregate_keys
                .insert(compressed(aggregate), participants);
        }
    }

    /// Takes part in the signatures that several make, with `nonces`.
    pub(crate) fn sign_together_with(&mut self, nonces: &PaymentNonces) {
        self.nonces = Some(nonces.clone());
    }

    /// Whether the private key of `participant`, a compressed key, is here.
    fn has_key_of(&self, participant: &[u8; 33]) -> bool {
        #[cfg(test)]
        PARTICIPANTS_LOOKED_FOR.with(|looked_for| looked_for.set(looked_for.get() + 1));
        self.signing_keys.contains(participant)
    }

    /// The keys of `participants`, compressed, that have their private key here.
    fn signing_pairs_of(&self, participants: &BTreeSet<[u8; 33]>) -> Vec<SigningPair> {
        // Room for all at once: a list that grows leaves a copy of the keys where it was.
        let mut pairs = Vec::with_capacity(participants.len());
        for participant in participants {
            if let Some(pair) = self.keys.get(&hash160(participant)) {
                pairs.push(SigningPair::new(&pair.private));
            }
        }
        pairs
    }

    /// The private key whose x-only public key is `x_only`, of either parity.
    fn key_of_x_only(&self, x_only: &[u8; 32]) -> Option<&PrivateKey> {
        both_parities(x_only)
            .iter()
            .find_map(|key_id| self.keys.get(&key_id.0))
            .map(|pair| &pair.private)
    }

    /// Of `participants`, those whose origin may be told, once each.
    fn known_participants(
        &self,
        participants: &MusigParticipants,
    ) -> BTreeMap<[u8; 32], KeyOrigin> {
        if self.origins.is_empty() {
            return BTreeMap::new();
        }
        let mut known = BTreeMap::new();
        for participant in participants.values().flatten() {
            let [_parity, x_only @ ..] = participant;
            if let Some(origin) = self.origins.get(&hash160(participant)) {
                known.entry(*x_only).or_insert_with(|| origin.clone());
            }
        }
        known
    }

    /// Where the key of `x_only`, of either parity, comes from, when that may be told.
    fn origin_of_x_only(&self, x_only: &[u8; 32]) -> Option<&KeyOrigin> {
        both_parities(x_only)
            .iter()
            .find_map(|key_id| self.origins.get(&key_id.0))
    }

    /// Where the key of `x_only`, of either parity, comes from, when that may not be told.
    fn hidden_origin_of_x_only(&self, x_only: &[u8; 32]) -> Option<&KeyOrigin> {
        if self.hidden_origins.is_empty() {
            return None;
        }
        both_parities(x_only)
            .iter()
            .find_map(|key_id| self.hidden_origins.get(&key_id.0))
    }
}

/// The hashes of the two public keys an x-only key stands for, the even one first.
fn both_parities(x_only: &[u8; 32]) -> [KeyId; 2] {
    [EVEN_KEY_PREFIX, ODD_KEY_PREFIX].map(|prefix| {
        let mut bytes = vec![prefix];
        bytes.extend_from_slice(x_only);
        KeyId(hash160(&bytes))
    })
}
