//! A private key at hand for a signature, with its public one, wiped once it has signed.

use std::ops::Deref;

use secp256k1::{Keypair, Scalar, XOnlyPublicKey, schnorr};

use crate::wallet::keys::PrivateKey;

/// A private key and its public one. The pair of the library stays in the memory once it is let go of; this one is wiped. What is left of it on the
/// stack is written over by the calls that follow.
pub(crate) struct SigningPair(Keypair);

impl SigningPair {
    pub(crate) fn new(private_key: &PrivateKey) -> SigningPair {
        SigningPair(Keypair::from_secret_key(private_key.secret()))
    }

    /// The pair whose x-only public key is this one's plus `tweak` times the generator (BIP341); `None` when there is none.
    pub(crate) fn tweaked(&self, tweak: &Scalar) -> Option<SigningPair> {
        self.0.add_xonly_tweak(tweak).ok().map(SigningPair)
    }
}

/// Who signs for a taproot output: a private key, and the key that the output or its leaf names.
pub(crate) struct TaprootSigner<'key> {
    pub(crate) private_key: &'key PrivateKey,
    /// The public key of `private_key`, as the output or its leaf has it.
    pub(crate) x_only: &'key [u8; 32],
    /// How the output tweaks that key, on the key path of its internal one (BIP341).
    pub(crate) tweak: Option<[u8; 32]>,
}

impl TaprootSigner<'_> {
    /// The signature of `digest`, checked with the key that the output names: one made while a bit of the memory was wrong may tell something of the
    /// private key, and nobody gets it.
    pub(crate) fn sign(&self, digest: &[u8; 32], auxiliary: &[u8; 32]) -> Option<[u8; 64]> {
        let mut pair = SigningPair::new(self.private_key);
        let mut named_key = XOnlyPublicKey::from_byte_array(*self.x_only).ok()?;
        if let Some(tweak) = self.tweak {
            let tweak = Scalar::from_be_bytes(tweak).ok()?;
            pair = pair.tweaked(&tweak)?;
            (named_key, _) = named_key.add_tweak(&tweak).ok()?;
        }
        let signature = schnorr::sign_with_aux_rand(digest, &pair, auxiliary);
        schnorr::verify(&signature, digest, &named_key).ok()?;
        Some(signature.to_byte_array())
    }
}

impl Deref for SigningPair {
    type Target = Keypair;

    fn deref(&self) -> &Keypair {
        &self.0
    }
}

impl Drop for SigningPair {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
