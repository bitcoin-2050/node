//! BIP32 extended keys, written from BIP32 (no code copied): the master key of a seed, child
//! derivation (private and public), and the 78-byte serialization.

use secp256k1::Scalar;
use zeroize::{Zeroize, Zeroizing};

use super::path::ChildNumber;
use super::secret_text::SecretText;
use super::{
    COMPRESSED_PUBLIC_KEY_BYTES, PrivateKey, PublicKey, SECRET_KEY_BYTES, secret_base58_text,
    secret_bytes_of_base58,
};
use crate::chain::ChainName;
use crate::rpc::addresses::{decode_base58_check, encode_base58_check_bytes};
use crate::wallet::hashes::hmac_sha512;

/// Bytes of a serialized extended key without its version (`BIP32_EXTKEY_SIZE`).
const EXTENDED_KEY_BYTES: usize = 74;
/// Bytes of the version that starts an encoded extended key.
const VERSION_BYTES: usize = 4;
pub const CHAIN_CODE_BYTES: usize = 32;
/// BIP32's key for the master key's HMAC.
const MASTER_KEY_HMAC_KEY: &[u8] = b"Bitcoin seed";
/// The shortest and longest seed BIP32 allows, in bytes.
const MIN_SEED_BYTES: usize = 16;
const MAX_SEED_BYTES: usize = 64;

/// The chain code of a key that several made together: the SHA-256 of `MuSig2MuSig2MuSig2` (BIP328).
const AGGREGATE_KEY_CHAIN_CODE: [u8; CHAIN_CODE_BYTES] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

/// A chain code, wiped when dropped.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ChainCode([u8; CHAIN_CODE_BYTES]);

impl std::fmt::Debug for ChainCode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ChainCode(..)")
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the keys this thread derived from their parent.
    pub(crate) static CHILDREN_DERIVED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Drop for ChainCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl ChainCode {
    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CHAIN_CODE_BYTES] {
        &self.0
    }
}

/// The version bytes of extended keys on `chain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExtendedKeyVersions {
    public: [u8; VERSION_BYTES],
    private: [u8; VERSION_BYTES],
}

const fn versions_of(chain: ChainName) -> ExtendedKeyVersions {
    match chain {
        ChainName::Mainnet => ExtendedKeyVersions {
            public: [0x04, 0x88, 0xb2, 0x1e],
            private: [0x04, 0x88, 0xad, 0xe4],
        },
        ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => ExtendedKeyVersions {
            public: [0x04, 0x35, 0x87, 0xcf],
            private: [0x04, 0x35, 0x83, 0x94],
        },
    }
}

/// Why a derivation failed: BIP32's "proceed with the next index" cases, which the node reports as
/// a failure of `Derive` (probability below 2^-127).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerivationError {
    /// `IL` is not below the curve order, or the child key is zero or infinity.
    InvalidChild,
    /// A hardened child was asked of a public key.
    HardenedFromPublic,
    /// The depth would pass 255.
    DepthOverflow,
}

/// What an extended key records of where it sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExtendedKeyPlace {
    /// Its depth, 0 for a master key.
    pub depth: u8,
    /// The fingerprint of its parent, zero for a master key.
    pub parent_fingerprint: [u8; 4],
    /// The step that made it from its parent.
    pub child_number: ChildNumber,
}

impl ExtendedKeyPlace {
    const MASTER: ExtendedKeyPlace = ExtendedKeyPlace {
        depth: 0,
        parent_fingerprint: [0; 4],
        child_number: ChildNumber::from_encoded(0),
    };

    fn child(
        &self,
        parent: &PublicKey,
        step: ChildNumber,
    ) -> Result<ExtendedKeyPlace, DerivationError> {
        let depth = self
            .depth
            .checked_add(1)
            .ok_or(DerivationError::DepthOverflow)?;
        Ok(ExtendedKeyPlace {
            depth,
            parent_fingerprint: parent.key_id().fingerprint(),
            child_number: step,
        })
    }
}

/// An extended public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtendedPublicKey {
    /// Where it sits.
    pub place: ExtendedKeyPlace,
    pub chain_code: ChainCode,
    /// Its key, always compressed.
    pub public_key: PublicKey,
}

/// An extended private key, wiped when dropped through its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedPrivateKey {
    /// Where it sits.
    pub place: ExtendedKeyPlace,
    pub chain_code: ChainCode,
    /// Its key, always compressed.
    pub private_key: PrivateKey,
}

/// Splits BIP32's `I` into its left half (a scalar) and its right half (a chain code).
fn split_hmac(output: &Zeroizing<[u8; 64]>) -> (Zeroizing<[u8; 32]>, ChainCode) {
    let mut left = Zeroizing::new([0_u8; 32]);
    let mut right = [0_u8; CHAIN_CODE_BYTES];
    let (left_half, right_half) = output.split_at(32);
    left.copy_from_slice(left_half);
    right.copy_from_slice(right_half);
    (left, ChainCode(right))
}

impl ExtendedPrivateKey {
    /// The master key of `seed`: `HMAC-SHA512("Bitcoin seed", seed)`.
    ///
    /// # Errors
    ///
    /// [`DerivationError::InvalidChild`] when the seed's length is outside BIP32's 16 to 64 bytes
    /// or `IL` is not a valid key.
    pub fn from_seed(seed: &[u8]) -> Result<ExtendedPrivateKey, DerivationError> {
        if !(MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed.len()) {
            return Err(DerivationError::InvalidChild);
        }
        let output = Zeroizing::new(hmac_sha512(MASTER_KEY_HMAC_KEY, seed));
        let (left, chain_code) = split_hmac(&output);
        let private_key =
            PrivateKey::from_bytes(&left, true).ok_or(DerivationError::InvalidChild)?;
        Ok(ExtendedPrivateKey {
            place: ExtendedKeyPlace::MASTER,
            chain_code,
            private_key,
        })
    }

    /// Its public form.
    #[must_use]
    pub fn to_public(&self) -> ExtendedPublicKey {
        ExtendedPublicKey {
            place: self.place,
            chain_code: self.chain_code.clone(),
            public_key: self.private_key.public_key(),
        }
    }

    /// The child at `step` (BIP32 `CKDpriv`).
    ///
    /// # Errors
    ///
    /// [`DerivationError`].
    pub fn derive_child(&self, step: ChildNumber) -> Result<ExtendedPrivateKey, DerivationError> {
        #[cfg(test)]
        CHILDREN_DERIVED.with(|derived| derived.set(derived.get() + 1));
        let parent_public = self.private_key.public_key();
        let mut data = Zeroizing::new(Vec::with_capacity(COMPRESSED_PUBLIC_KEY_BYTES + 4));
        if step.is_hardened() {
            data.push(0);
            data.extend_from_slice(self.private_key.secret_bytes().as_ref());
        } else {
            data.extend_from_slice(&parent_public.to_bytes());
        }
        data.extend_from_slice(&step.encoded().to_be_bytes());
        let output = Zeroizing::new(hmac_sha512(self.chain_code.as_bytes(), &data));
        let (left, chain_code) = split_hmac(&output);
        let tweak = Scalar::from_be_bytes(*left).map_err(|_| DerivationError::InvalidChild)?;
        let secret = self
            .private_key
            .secret()
            .add_tweak(&tweak)
            .map_err(|_| DerivationError::InvalidChild)?;
        Ok(ExtendedPrivateKey {
            place: self.place.child(&parent_public, step)?,
            chain_code,
            private_key: PrivateKey::compressed(secret),
        })
    }

    /// The key at the end of `steps`.
    ///
    /// # Errors
    ///
    /// [`DerivationError`].
    pub fn derive_path(
        &self,
        steps: &[ChildNumber],
    ) -> Result<ExtendedPrivateKey, DerivationError> {
        let mut key = self.clone();
        for step in steps {
            key = key.derive_child(*step)?;
        }
        Ok(key)
    }

    /// The 78-byte serialization, wiped when dropped.
    fn to_bytes(&self, chain: ChainName) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(VERSION_BYTES + EXTENDED_KEY_BYTES));
        bytes.extend_from_slice(&versions_of(chain).private);
        push_place(&mut bytes, &self.place, &self.chain_code);
        bytes.push(0);
        bytes.extend_from_slice(self.private_key.secret_bytes().as_ref());
        bytes
    }

    /// The `xprv` or `tprv` text.
    #[must_use]
    pub fn encode(&self, chain: ChainName) -> SecretText {
        secret_base58_text(&self.to_bytes(chain))
    }

    /// The key of an `xprv` or `tprv` text of `chain`.
    #[must_use]
    pub fn decode(text: &str, chain: ChainName) -> Option<ExtendedPrivateKey> {
        let bytes = secret_bytes_of_base58(text, VERSION_BYTES + EXTENDED_KEY_BYTES)?;
        let (version, body) = bytes.split_first_chunk::<VERSION_BYTES>()?;
        if *version != versions_of(chain).private || body.len() != EXTENDED_KEY_BYTES {
            return None;
        }
        let (place, chain_code, key_bytes) = read_place(body)?;
        let (marker, secret) = key_bytes.split_first()?;
        if *marker != 0 {
            return None;
        }
        let secret: Zeroizing<[u8; SECRET_KEY_BYTES]> = Zeroizing::new(secret.try_into().ok()?);
        let private_key = PrivateKey::from_bytes(&secret, true)?;
        Some(ExtendedPrivateKey {
            place,
            chain_code,
            private_key,
        })
    }
}

impl ExtendedPublicKey {
    /// The child at `step` (BIP32 `CKDpub`): unhardened only.
    ///
    /// # Errors
    ///
    /// [`DerivationError`].
    pub fn derive_child(&self, step: ChildNumber) -> Result<ExtendedPublicKey, DerivationError> {
        let (child, _tweak) = self.derive_child_with_tweak(step)?;
        Ok(child)
    }

    /// The extended key that stands for a key made by several together (BIP328): a fixed chain code.
    #[must_use]
    pub(crate) fn of_aggregate(public_key: PublicKey) -> ExtendedPublicKey {
        ExtendedPublicKey {
            place: ExtendedKeyPlace::MASTER,
            chain_code: ChainCode(AGGREGATE_KEY_CHAIN_CODE),
            public_key,
        }
    }

    /// [`ExtendedPublicKey::derive_child`], and the number whose point was added to the key.
    ///
    /// # Errors
    ///
    /// [`DerivationError`].
    pub(crate) fn derive_child_with_tweak(
        &self,
        step: ChildNumber,
    ) -> Result<(ExtendedPublicKey, Scalar), DerivationError> {
        #[cfg(test)]
        CHILDREN_DERIVED.with(|derived| derived.set(derived.get() + 1));
        if step.is_hardened() {
            return Err(DerivationError::HardenedFromPublic);
        }
        let mut data = Vec::with_capacity(COMPRESSED_PUBLIC_KEY_BYTES + 4);
        data.extend_from_slice(&self.public_key.to_bytes());
        data.extend_from_slice(&step.encoded().to_be_bytes());
        let output = Zeroizing::new(hmac_sha512(self.chain_code.as_bytes(), &data));
        let (left, chain_code) = split_hmac(&output);
        let tweak = Scalar::from_be_bytes(*left).map_err(|_| DerivationError::InvalidChild)?;
        let key = self
            .public_key
            .inner()
            .add_exp_tweak(&tweak)
            .map_err(|_| DerivationError::InvalidChild)?;
        let child = ExtendedPublicKey {
            place: self.place.child(&self.public_key, step)?,
            chain_code,
            public_key: PublicKey::compressed(key),
        };
        Ok((child, tweak))
    }

    /// The key at the end of `steps`, all unhardened.
    ///
    /// # Errors
    ///
    /// [`DerivationError`].
    pub fn derive_path(&self, steps: &[ChildNumber]) -> Result<ExtendedPublicKey, DerivationError> {
        let mut key = self.clone();
        for step in steps {
            key = key.derive_child(*step)?;
        }
        Ok(key)
    }

    /// The 78-byte serialization behind its version.
    fn to_bytes(&self, chain: ChainName) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(VERSION_BYTES + EXTENDED_KEY_BYTES);
        bytes.extend_from_slice(&versions_of(chain).public);
        push_place(&mut bytes, &self.place, &self.chain_code);
        bytes.extend_from_slice(&self.public_key.to_bytes());
        bytes
    }

    /// The `xpub` or `tpub` text.
    #[must_use]
    pub fn encode(&self, chain: ChainName) -> String {
        encode_base58_check_bytes(&self.to_bytes(chain))
    }

    /// The 74 bytes the node caches and stores, without a version.
    #[must_use]
    pub fn to_unversioned_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(EXTENDED_KEY_BYTES);
        push_place(&mut bytes, &self.place, &self.chain_code);
        bytes.extend_from_slice(&self.public_key.to_bytes());
        bytes
    }

    /// The key of the 74 unversioned bytes.
    #[must_use]
    pub fn from_unversioned_bytes(bytes: &[u8]) -> Option<ExtendedPublicKey> {
        if bytes.len() != EXTENDED_KEY_BYTES {
            return None;
        }
        let (place, chain_code, key_bytes) = read_place(bytes)?;
        let public_key = PublicKey::from_slice(key_bytes)?;
        if !public_key.is_compressed() {
            return None;
        }
        Some(ExtendedPublicKey {
            place,
            chain_code,
            public_key,
        })
    }

    /// The key of an `xpub` or `tpub` text of `chain`.
    #[must_use]
    pub fn decode(text: &str, chain: ChainName) -> Option<ExtendedPublicKey> {
        let bytes = decode_base58_check(text, VERSION_BYTES + EXTENDED_KEY_BYTES)?;
        let (version, body) = bytes.split_first_chunk::<VERSION_BYTES>()?;
        if *version != versions_of(chain).public {
            return None;
        }
        ExtendedPublicKey::from_unversioned_bytes(body)
    }

    /// The fingerprint of its own key: the first four bytes of its key ID.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 4] {
        self.public_key.key_id().fingerprint()
    }
}

/// Depth, parent fingerprint, child number and chain code, as BIP32 serializes them.
fn push_place(bytes: &mut Vec<u8>, place: &ExtendedKeyPlace, chain_code: &ChainCode) {
    bytes.push(place.depth);
    bytes.extend_from_slice(&place.parent_fingerprint);
    bytes.extend_from_slice(&place.child_number.encoded().to_be_bytes());
    bytes.extend_from_slice(chain_code.as_bytes());
}

/// The place and chain code of a 74-byte body, and its last 33 bytes (the key part). A key without a parent that tells of one is
/// none: its bytes were changed (BIP32, test vector 5).
fn read_place(body: &[u8]) -> Option<(ExtendedKeyPlace, ChainCode, &[u8])> {
    let (depth, rest) = body.split_first()?;
    let (parent_fingerprint, rest) = rest.split_first_chunk::<4>()?;
    let (child_number, rest) = rest.split_first_chunk::<4>()?;
    let (chain_code, key_bytes) = rest.split_first_chunk::<CHAIN_CODE_BYTES>()?;
    if key_bytes.len() != COMPRESSED_PUBLIC_KEY_BYTES {
        return None;
    }
    let place = ExtendedKeyPlace {
        depth: *depth,
        parent_fingerprint: *parent_fingerprint,
        child_number: ChildNumber::from_encoded(u32::from_be_bytes(*child_number)),
    };
    if place.depth == ExtendedKeyPlace::MASTER.depth && place != ExtendedKeyPlace::MASTER {
        return None;
    }
    Some((place, ChainCode(*chain_code), key_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|position| u8::from_str_radix(&text[position..position + 2], 16).unwrap())
            .collect()
    }

    /// BIP32 test vector 1: its seed, then each derivation step with its xpub and xprv.
    const VECTOR_ONE_SEED: &str = "000102030405060708090a0b0c0d0e0f";
    const VECTOR_ONE_MASTER_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    const VECTOR_ONE_MASTER_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    /// Chain m/0H/1/2H/2/1000000000.
    const VECTOR_ONE_DEEP_XPUB: &str = "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy";
    const VECTOR_ONE_DEEP_XPRV: &str = "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76";

    fn vector_one_master() -> ExtendedPrivateKey {
        ExtendedPrivateKey::from_seed(&decode_hex(VECTOR_ONE_SEED)).unwrap()
    }

    fn vector_one_deep_path() -> Vec<ChildNumber> {
        vec![
            ChildNumber::hardened(0),
            ChildNumber::normal(1),
            ChildNumber::hardened(2),
            ChildNumber::normal(2),
            ChildNumber::normal(1_000_000_000),
        ]
    }

    #[test]
    fn passing_bip32_vector_one_master_and_deep_keys() {
        let master = vector_one_master();
        assert_eq!(master.encode(ChainName::Mainnet), VECTOR_ONE_MASTER_XPRV);
        assert_eq!(
            master.to_public().encode(ChainName::Mainnet),
            VECTOR_ONE_MASTER_XPUB
        );
        let deep = master.derive_path(&vector_one_deep_path()).unwrap();
        assert_eq!(deep.encode(ChainName::Mainnet), VECTOR_ONE_DEEP_XPRV);
        assert_eq!(
            deep.to_public().encode(ChainName::Mainnet),
            VECTOR_ONE_DEEP_XPUB
        );
    }

    #[test]
    fn breaking_a_hardened_child_of_a_public_key_and_a_wrong_chain_are_refused() {
        let public = vector_one_master().to_public();
        assert_eq!(
            public.derive_child(ChildNumber::hardened(0)),
            Err(DerivationError::HardenedFromPublic)
        );
        assert_eq!(
            ExtendedPublicKey::decode(VECTOR_ONE_MASTER_XPUB, ChainName::Regtest),
            None
        );
        assert_eq!(
            ExtendedPrivateKey::decode(VECTOR_ONE_MASTER_XPUB, ChainName::Mainnet),
            None
        );
        assert_eq!(
            ExtendedPrivateKey::from_seed(&[0; 15]),
            Err(DerivationError::InvalidChild)
        );
    }

    #[test]
    fn neutral_public_derivation_of_unhardened_steps_equals_private_then_neuter() {
        let account = vector_one_master()
            .derive_child(ChildNumber::hardened(0))
            .unwrap();
        let steps = [ChildNumber::normal(1), ChildNumber::normal(7)];
        let from_private = account.derive_path(&steps).unwrap().to_public();
        let from_public = account.to_public().derive_path(&steps).unwrap();
        assert_eq!(from_private, from_public);
    }

    #[test]
    fn inverse_encoded_keys_decode_to_themselves() {
        let deep = vector_one_master()
            .derive_path(&vector_one_deep_path())
            .unwrap();
        assert_eq!(
            ExtendedPrivateKey::decode(VECTOR_ONE_DEEP_XPRV, ChainName::Mainnet),
            Some(deep.clone())
        );
        let public = deep.to_public();
        let unversioned = public.to_unversioned_bytes();
        assert_eq!(
            ExtendedPublicKey::from_unversioned_bytes(&unversioned),
            Some(public.clone())
        );
        let test_chain_text = public.encode(ChainName::Regtest);
        assert!(test_chain_text.starts_with("tpub"));
        assert_eq!(
            ExtendedPublicKey::decode(&test_chain_text, ChainName::Testnet4),
            Some(public)
        );
    }

    #[test]
    fn derived_depth_parent_fingerprint_and_child_number_follow_the_path() {
        let master = vector_one_master();
        let child = master.derive_child(ChildNumber::hardened(0)).unwrap();
        assert_eq!(child.place.depth, 1);
        assert_eq!(
            child.place.parent_fingerprint,
            master.to_public().fingerprint()
        );
        assert_eq!(child.place.child_number, ChildNumber::hardened(0));
        assert_eq!(hex_of(&master.to_public().fingerprint()), "3442193e");
    }

    fn hex_of(bytes: &[u8]) -> String {
        crate::wallet::descriptor::display::hex_of(bytes)
    }
}
