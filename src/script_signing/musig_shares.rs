//! The part that this wallet takes in a signature that several keys make together (BIP327): first its nonces, then, once everybody gave
//! theirs, its partial signatures. A PSBT carries both (BIP373).
//!
//! A secret nonce that signs twice gives the private key away. It is therefore kept here alone, in the memory of the program: it is written in no
//! file, no message and no log, though the system may put this memory in its swap file as it does with the keys. It is taken out for good by the
//! signature that uses it: another payment, or the same one asked again, needs other nonces. A wallet that is locked keeps those that wait, because the
//! other signers may answer days later; it signs with them once it is unlocked.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use secp256k1::musig::{
    AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, SecretNonce, Session,
    SessionSecretRand,
};
use secp256k1::{Keypair, PublicKey};
use zeroize::Zeroizing;

use crate::psbt::MusigSession;
use crate::random::NodeRandom;
use crate::wallet::hashes::sha256;

/// The most secret nonces that wait for the nonces of the others: four payments that each ask for as many as they may, some seventy megabytes. Beyond,
/// the payment that has the most of them loses its oldest one, and starts again: whoever asks for many does not push out those of the others.
const MOST_NONCES_KEPT: usize = 4 * super::work::NONCES_FOR_A_PAYMENT;
/// The most nonces whose name is remembered once their secret side is gone, the last ones.
const MOST_NAMES_KEPT: usize = MOST_NONCES_KEPT;

/// Which signature a nonce is for: who signs, with which key, what, and the public side of the nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct NonceId([u8; 32]);

/// What a participant signs, for one signature.
#[derive(Clone, Copy)]
pub(super) struct Share<'share> {
    /// The key that signs, as the output and its script tweak it, and the leaf.
    pub(super) session: &'share MusigSession,
    /// The participant, who is this wallet.
    pub(super) keypair: &'share Keypair,
    pub(super) digest: &'share [u8; 32],
}

impl Share<'_> {
    fn participant(&self) -> [u8; 33] {
        self.keypair.public_key().serialize()
    }

    fn nonce_id(&self, public_nonce: &PublicNonce) -> NonceId {
        let (signing_key, leaf_hash) = self.session;
        let parts = [
            &signing_key[..],
            leaf_hash,
            &self.participant(),
            self.digest,
            &public_nonce.serialize(),
        ];
        NonceId(sha256(&parts.concat()))
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread put the nonces of all the participants together.
    pub(crate) static SESSIONS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What the participants sign together, once the nonces of all are there.
pub(super) struct SharedSession<'shared> {
    session: Session,
    /// The key that signs, as the output and its script tweak it.
    signing_key: &'shared KeyAggCache,
}

impl<'shared> SharedSession<'shared> {
    pub(super) fn new(
        signing_key: &'shared KeyAggCache,
        nonces: &[PublicNonce],
        digest: &[u8; 32],
    ) -> SharedSession<'shared> {
        #[cfg(test)]
        SESSIONS_MADE.with(|made| made.set(made.get() + 1));
        let references: Vec<&PublicNonce> = nonces.iter().collect();
        let nonce_of_all = AggregatedNonce::new(&references);
        SharedSession {
            session: Session::new(signing_key, nonce_of_all, digest),
            signing_key,
        }
    }

    /// Whether `signature` is the part of `participant`, whose nonce is `nonce`.
    pub(super) fn is_signed_by(
        &self,
        participant: &PublicKey,
        nonce: &PublicNonce,
        signature: &[u8; 32],
    ) -> bool {
        PartialSignature::from_byte_array(signature).is_ok_and(|signature| {
            let session = &self.session;
            session.partial_verify(self.signing_key, &signature, nonce, *participant)
        })
    }
}

/// The bytes of a secret nonce, wiped when they are let go of. They stay at one place: what moves is where they are.
type NonceBytes = Box<Zeroizing<[u8; size_of::<SecretNonce>()]>>;

fn boxed(nonce: SecretNonce) -> NonceBytes {
    let given = Zeroizing::new(nonce.dangerous_into_bytes());
    let mut bytes: NonceBytes = Box::new(Zeroizing::new([0; size_of::<SecretNonce>()]));
    bytes.copy_from_slice(&given[..]);
    bytes
}

/// Why a wallet does not take its part in a signature that several make. The later ones ask more of the signers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NonceTrouble {
    /// It signed with this nonce already: what it signed is in another copy of the payment.
    Signed,
    /// It gave the nonce, and forgot its secret side since: it was asked for too many others.
    Forgotten,
    /// It does not know the nonce: it was started again since it gave it, or somebody else wrote it.
    Unknown,
    /// The system gave no randomness to make one.
    NoRandomness,
}

/// A secret nonce that waits.
struct WaitingNonce {
    /// The call that gave it.
    payment: u64,
    /// Its place among those that were ever kept.
    number: u64,
    bytes: NonceBytes,
}

/// The nonces that wait, and the names of the last ones that do not any more.
#[derive(Default)]
struct KeptNonces {
    waiting: BTreeMap<NonceId, WaitingNonce>,
    /// Those of each payment, from the oldest to the last.
    by_payment: BTreeMap<u64, BTreeMap<u64, NonceId>>,
    /// How many each payment has: the last one has the most, and is the oldest of those that have as many.
    by_count: BTreeSet<(usize, Reverse<u64>)>,
    gone: BTreeMap<NonceId, NonceTrouble>,
    gone_by_age: VecDeque<NonceId>,
    nonces_ever: u64,
    payments_ever: u64,
}

impl KeptNonces {
    fn insert(&mut self, payment: u64, nonce_id: NonceId, bytes: NonceBytes) {
        self.nonces_ever += 1;
        let number = self.nonces_ever;
        self.change_payment(payment, |nonces| nonces.insert(number, nonce_id));
        let nonce = WaitingNonce {
            payment,
            number,
            bytes,
        };
        self.waiting.insert(nonce_id, nonce);
    }

    fn remove(&mut self, nonce_id: NonceId) -> Option<NonceBytes> {
        let nonce = self.waiting.remove(&nonce_id)?;
        self.change_payment(nonce.payment, |nonces| nonces.remove(&nonce.number));
        Some(nonce.bytes)
    }

    /// Changes the nonces of `payment`, and counts them again.
    fn change_payment(
        &mut self,
        payment: u64,
        change: impl FnOnce(&mut BTreeMap<u64, NonceId>) -> Option<NonceId>,
    ) {
        let nonces = self.by_payment.entry(payment).or_default();
        self.by_count.remove(&(nonces.len(), Reverse(payment)));
        change(nonces);
        if nonces.is_empty() {
            self.by_payment.remove(&payment);
        } else {
            self.by_count.insert((nonces.len(), Reverse(payment)));
        }
    }

    /// Lets go of the oldest nonce of the payment that has the most.
    fn forget_one(&mut self) {
        let largest = self.by_count.last();
        let nonces = largest.and_then(|(_count, payment)| self.by_payment.get(&payment.0));
        let oldest = nonces.and_then(|nonces| nonces.first_key_value());
        let Some(nonce_id) = oldest.map(|(_number, nonce_id)| *nonce_id) else {
            return;
        };
        self.remove(nonce_id);
        self.remember(nonce_id, NonceTrouble::Forgotten);
    }

    /// Keeps the name of a nonce that somebody has, without its secret side.
    fn remember(&mut self, nonce_id: NonceId, reason: NonceTrouble) {
        self.gone.insert(nonce_id, reason);
        self.gone_by_age.push_back(nonce_id);
        if self.gone_by_age.len() > MOST_NAMES_KEPT
            && let Some(oldest) = self.gone_by_age.pop_front()
        {
            self.gone.remove(&oldest);
        }
    }

    /// Whether the nonce waits; if not, why.
    fn state_of(&self, nonce_id: NonceId) -> Result<(), NonceTrouble> {
        if self.waiting.contains_key(&nonce_id) {
            return Ok(());
        }
        let reason = self.gone.get(&nonce_id);
        Err(reason.copied().unwrap_or(NonceTrouble::Unknown))
    }
}

/// The secret nonces of a wallet that is open.
#[derive(Default)]
pub(crate) struct SecretNonces(Mutex<KeptNonces>);

impl std::fmt::Debug for SecretNonces {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretNonces")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl SecretNonces {
    pub(crate) fn count(&self) -> usize {
        self.kept().waiting.len()
    }
}

impl SecretNonces {
    /// Whatever stopped another thread, a nonce that is there is whole.
    fn kept(&self) -> MutexGuard<'_, KeptNonces> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The nonces that the call which starts now will give, for one payment.
    pub(crate) fn of_a_payment(self: &Arc<Self>) -> PaymentNonces {
        let mut kept = self.kept();
        kept.payments_ever += 1;
        PaymentNonces {
            secret_nonces: Arc::clone(self),
            payment: kept.payments_ever,
        }
    }
}

/// The secret nonces of a wallet, as one call uses them: those that it gives are for one payment.
#[derive(Debug, Clone)]
pub(crate) struct PaymentNonces {
    secret_nonces: Arc<SecretNonces>,
    payment: u64,
}

impl PaymentNonces {
    /// Lets go of the nonces that this call gave and that nobody got, because it ends by a refusal.
    pub(crate) fn forget(&self) {
        let mut kept = self.secret_nonces.kept();
        let given = kept.by_payment.remove(&self.payment).unwrap_or_default();
        kept.by_count.remove(&(given.len(), Reverse(self.payment)));
        for nonce_id in given.values() {
            kept.waiting.remove(nonce_id);
        }
    }

    /// Whether `nonce` is kept: one that is known already is not, whatever made it come back, because it may have been shown or may have signed.
    fn keep(&self, nonce_id: NonceId, nonce: SecretNonce) -> bool {
        let bytes = boxed(nonce);
        let mut kept = self.secret_nonces.kept();
        if kept.state_of(nonce_id) != Err(NonceTrouble::Unknown) {
            return false;
        }
        kept.insert(self.payment, nonce_id, bytes);
        if kept.waiting.len() > MOST_NONCES_KEPT {
            kept.forget_one();
        }
        true
    }

    /// The nonce, which nobody finds here any more.
    fn take(&self, nonce_id: NonceId) -> Result<SecretNonce, NonceTrouble> {
        let mut kept = self.secret_nonces.kept();
        kept.state_of(nonce_id)?;
        let bytes = kept.remove(nonce_id).ok_or(NonceTrouble::Unknown)?;
        kept.remember(nonce_id, NonceTrouble::Signed);
        Ok(SecretNonce::dangerous_from_bytes(**bytes))
    }

    /// Whether the secret side of `own_nonce`, given for `share`, waits here; if not, why.
    pub(super) fn state_of(
        &self,
        share: Share<'_>,
        own_nonce: &PublicNonce,
    ) -> Result<(), NonceTrouble> {
        self.secret_nonces
            .kept()
            .state_of(share.nonce_id(own_nonce))
    }

    /// A new nonce for `share`, from randomness that the system gives for it alone: its public side is for the others.
    pub(super) fn new_nonce(
        &self,
        share: Share<'_>,
        aggregate: &KeyAggCache,
    ) -> Result<[u8; 66], NonceTrouble> {
        let mut random = NodeRandom::from_system().map_err(|_| NonceTrouble::NoRandomness)?;
        let randomness = Zeroizing::new(random.next_32_bytes());
        // Randomness that comes back is none.
        self.nonce_from(share, aggregate, &randomness)
            .ok_or(NonceTrouble::NoRandomness)
    }

    fn nonce_from(
        &self,
        share: Share<'_>,
        aggregate: &KeyAggCache,
        randomness: &[u8; 32],
    ) -> Option<[u8; 66]> {
        let participant = share.participant();
        let (signing_key, leaf_hash) = share.session;
        let drawn = |purpose: &[u8]| {
            let parts = [
                purpose,
                randomness,
                &participant,
                signing_key,
                leaf_hash,
                share.digest,
            ];
            sha256(&Zeroizing::new(parts.concat()))
        };
        // The private key is mixed in: whoever would foresee the randomness still learns nothing.
        let secret = SessionSecretRand::assume_unique_per_nonce_gen(
            drawn(b"MuSig2 session"),
            &share.keypair.secret_key(),
        );
        let (secret_nonce, public_nonce) = aggregate.nonce_gen_with_uniform_randomness(
            secret,
            share.keypair.public_key(),
            share.digest,
            drawn(b"MuSig2 extra"),
        );
        let is_kept = self.keep(share.nonce_id(&public_nonce), secret_nonce);
        is_kept.then(|| public_nonce.serialize())
    }

    /// The partial signature of `share`, once the nonces of all are there; if the secret side of `own_nonce` does not wait here, why. A signature
    /// that the others would refuse is not given: a wrong one could tell something of the private key (BIP327).
    pub(super) fn partial_signature(
        &self,
        share: Share<'_>,
        shared: &SharedSession<'_>,
        own_nonce: &PublicNonce,
    ) -> Result<[u8; 32], NonceTrouble> {
        let secret_nonce = self.take(share.nonce_id(own_nonce))?;
        let (session, signing_key) = (&shared.session, shared.signing_key);
        let signature = session.partial_sign(secret_nonce, share.keypair, signing_key);
        let signature = signature.serialize();
        let is_right = shared.is_signed_by(&share.keypair.public_key(), own_nonce, &signature);
        is_right.then_some(signature).ok_or(NonceTrouble::Forgotten)
    }
}

#[cfg(test)]
mod tests {
    use secp256k1::SecretKey;
    use secp256k1::musig::PartialSignature;

    use super::*;
    #[cfg(target_os = "linux")]
    use crate::script_signing::memory_search_test_support::{Masked, write_over_the_stack};
    #[cfg(target_os = "linux")]
    use crate::script_signing::signing_pair::SigningPair;
    #[cfg(target_os = "linux")]
    use crate::wallet::keys::PrivateKey;

    const DIGEST: [u8; 32] = [0x5a; 32];
    const RANDOMNESS: [u8; 32] = [0x33; 32];
    const SESSION: MusigSession = ([2; 33], [0; 32]);

    /// Two keys that sign together, and what they make.
    fn two_signers() -> ([Keypair; 2], KeyAggCache) {
        let keypairs = [1, 2].map(|byte| {
            let secret = SecretKey::from_secret_bytes([byte; 32]).unwrap();
            Keypair::from_secret_key(&secret)
        });
        let public = keypairs.map(|keypair| keypair.public_key());
        let aggregate = KeyAggCache::new(&[&public[0], &public[1]]);
        (keypairs, aggregate)
    }

    fn share<'share>(keypair: &'share Keypair, digest: &'share [u8; 32]) -> Share<'share> {
        Share {
            session: &SESSION,
            keypair,
            digest,
        }
    }

    /// The nonces that a wallet of its own gives for one payment.
    fn new_wallet() -> PaymentNonces {
        Arc::new(SecretNonces::default()).of_a_payment()
    }

    fn new_nonce(wallet: &PaymentNonces, share: Share<'_>, aggregate: &KeyAggCache) -> PublicNonce {
        PublicNonce::from_byte_array(&wallet.new_nonce(share, aggregate).unwrap()).unwrap()
    }

    /// One wallet that holds both keys, and the nonces that it gave for `DIGEST`.
    struct BothSigners {
        keypairs: [Keypair; 2],
        aggregate: KeyAggCache,
        wallet: PaymentNonces,
        nonces: [PublicNonce; 2],
    }

    impl BothSigners {
        fn new() -> BothSigners {
            let (keypairs, aggregate) = two_signers();
            let wallet = new_wallet();
            let nonces = [0, 1]
                .map(|signer| new_nonce(&wallet, share(&keypairs[signer], &DIGEST), &aggregate));
            BothSigners {
                keypairs,
                aggregate,
                wallet,
                nonces,
            }
        }

        fn own(&self) -> Share<'_> {
            share(&self.keypairs[0], &DIGEST)
        }

        /// What the wallet signs of `share`, told that `own_nonce` is its nonce.
        fn sign(&self, share: Share<'_>, own_nonce: usize) -> Option<[u8; 32]> {
            let shared = SharedSession::new(&self.aggregate, &self.nonces, &DIGEST);
            let own_nonce = &self.nonces[own_nonce];
            self.wallet
                .partial_signature(share, &shared, own_nonce)
                .ok()
        }
    }

    #[test]
    fn passing_the_shares_of_two_wallets_make_a_signature() {
        let (keypairs, aggregate) = two_signers();
        let wallets = [new_wallet(), new_wallet()];
        let nonces = [0, 1].map(|signer| {
            let own = share(&keypairs[signer], &DIGEST);
            new_nonce(&wallets[signer], own, &aggregate)
        });

        let signing = SharedSession::new(&aggregate, &nonces, &DIGEST);
        let shares = [0, 1].map(|signer| {
            let own = share(&keypairs[signer], &DIGEST);
            let made = wallets[signer].partial_signature(own, &signing, &nonces[signer]);
            PartialSignature::from_byte_array(&made.unwrap()).unwrap()
        });

        let signature = signing.session.partial_sig_agg(&[&shares[0], &shares[1]]);
        assert!(signature.verify(&aggregate.agg_pk(), &DIGEST).is_ok());
    }

    /// The nonce is taken out by its signature. It is for five things together, and signs when none of them has changed.
    #[test]
    fn breaking_a_nonce_signs_once_and_only_what_it_was_made_for() {
        let signers = BothSigners::new();
        let own = signers.own();
        let another_key_that_signs = ([3; 33], [0; 32]);
        let another_leaf = ([2; 33], [1; 32]);

        for session in [&another_key_that_signs, &another_leaf] {
            assert_eq!(signers.sign(Share { session, ..own }, 0), None);
        }
        let digest = &[0x5b; 32];
        assert_eq!(signers.sign(Share { digest, ..own }, 0), None);
        let keypair = &signers.keypairs[1];
        assert_eq!(signers.sign(Share { keypair, ..own }, 0), None);
        assert_eq!(signers.sign(own, 1), None);
        assert!(signers.sign(own, 0).is_some());
        assert_eq!(signers.sign(own, 0), None);
    }

    /// Sixteen askers at the same instant, a hundred times: one of them gets the signature, the others get nothing.
    #[test]
    fn breaking_many_askers_at_once_get_one_signature() {
        const ASKERS: usize = 16;
        for _round in 0..100 {
            let signers = BothSigners::new();
            let start = std::sync::Barrier::new(ASKERS);
            let ask = || {
                start.wait();
                signers.sign(signers.own(), 0)
            };
            let signed = std::thread::scope(|scope| {
                let askers: Vec<_> = (0..ASKERS).map(|_| scope.spawn(ask)).collect();
                let answers = askers.into_iter().map(|asker| asker.join().unwrap());
                answers.flatten().count()
            });
            assert_eq!(signed, 1);
        }
    }

    /// A fault of the memory in a nonce that waits: the signature would be wrong, and a wrong one may tell something of the private key.
    #[test]
    fn breaking_a_wrong_partial_signature_is_not_given() {
        // As the library lays a nonce out: behind four bytes that name it, two scalars.
        const INSIDE_THE_FIRST_SCALAR: usize = 20;
        let signers = BothSigners::new();
        let mut kept = signers.wallet.secret_nonces.kept();
        for nonce in kept.waiting.values_mut() {
            nonce.bytes[INSIDE_THE_FIRST_SCALAR] ^= 1;
        }
        drop(kept);

        assert_eq!(signers.sign(signers.own(), 0), None);
    }

    /// The randomness comes from the system for each nonce, and nobody who asks for one chooses it.
    #[test]
    fn passing_two_nonces_for_the_same_signature_are_never_the_same() {
        let signers = BothSigners::new();
        let again = new_nonce(&signers.wallet, signers.own(), &signers.aggregate);
        assert_ne!(again.serialize(), signers.nonces[0].serialize());
    }

    /// The same randomness twice, which should never be: other nonces for another signer and for another payment, and none for the same signature.
    #[test]
    fn neutral_the_randomness_alone_does_not_make_the_nonce() {
        let (keypairs, aggregate) = two_signers();
        let wallet = new_wallet();
        let nonce_of = |share| wallet.nonce_from(share, &aggregate, &RANDOMNESS);

        let nonces = [
            nonce_of(share(&keypairs[0], &DIGEST)),
            nonce_of(share(&keypairs[1], &DIGEST)),
            nonce_of(share(&keypairs[0], &[0x5b; 32])),
        ];

        let mut distinct = nonces.map(Option::unwrap).to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), nonces.len());
        assert_eq!(nonce_of(share(&keypairs[0], &DIGEST)), None);
    }

    /// The same randomness once more, after the nonce signed, which should never be: the nonce that would sign another challenge is not made again.
    #[test]
    fn breaking_a_nonce_that_signed_is_not_made_again_by_the_same_randomness() {
        let (keypairs, aggregate) = two_signers();
        let wallet = new_wallet();
        let own = share(&keypairs[0], &DIGEST);
        let given = |bytes: [u8; 66]| PublicNonce::from_byte_array(&bytes).unwrap();
        let nonce = given(wallet.nonce_from(own, &aggregate, &RANDOMNESS).unwrap());
        let other = share(&keypairs[1], &DIGEST);
        let of_the_other = [(), ()].map(|()| new_nonce(&wallet, other, &aggregate));
        let first = SharedSession::new(&aggregate, &[nonce, of_the_other[0]], &DIGEST);
        assert!(wallet.partial_signature(own, &first, &nonce).is_ok());

        let again = wallet.nonce_from(own, &aggregate, &RANDOMNESS).map(given);

        let second = SharedSession::new(&aggregate, &[nonce, of_the_other[1]], &DIGEST);
        let signed_twice = again.map(|again| wallet.partial_signature(own, &second, &again));
        assert_eq!(
            signed_twice, None,
            "two challenges, one nonce: the private key"
        );
    }

    fn name_of(payment: usize, number: usize) -> NonceId {
        let mut name = [0; 32];
        name[..8].copy_from_slice(&payment.to_be_bytes());
        name[8..16].copy_from_slice(&number.to_be_bytes());
        NonceId(name)
    }

    /// As many payments of a stranger as the wallet keeps nonces for: the one that waits is still signed.
    #[test]
    fn breaking_four_payments_of_a_stranger_do_not_push_out_the_nonce_that_waits() {
        let signers = BothSigners::new();
        let wallet = &signers.wallet.secret_nonces;
        for payment in 0..4 {
            let of_a_stranger = wallet.of_a_payment();
            for number in 0..MOST_NONCES_KEPT / 4 {
                let nonce = SecretNonce::dangerous_from_bytes([1; size_of::<SecretNonce>()]);
                assert!(of_a_stranger.keep(name_of(payment, number), nonce));
            }
        }
        assert_eq!(wallet.count(), MOST_NONCES_KEPT);
        assert!(signers.sign(signers.own(), 0).is_some());
    }

    /// A call that ends by a refusal gave its nonces to nobody: they are let go of, and those of the other payments stay.
    #[test]
    fn neutral_the_nonces_of_a_refused_call_do_not_stay() {
        let signers = BothSigners::new();
        let wallet = &signers.wallet.secret_nonces;
        let refused = wallet.of_a_payment();
        new_nonce(&refused, signers.own(), &signers.aggregate);
        assert_eq!(wallet.count(), 3);

        refused.forget();
        refused.forget();

        assert_eq!(wallet.count(), 2);
        assert!(signers.sign(signers.own(), 0).is_some());
    }

    /// Why a nonce does not sign: what the signers have to do is not the same.
    #[test]
    fn derived_the_reason_why_a_nonce_does_not_sign_is_told() {
        let signers = BothSigners::new();
        let (own, nonce) = (signers.own(), &signers.nonces[0]);
        let of_another_run = new_wallet();
        assert_eq!(signers.wallet.state_of(own, nonce), Ok(()));

        assert!(signers.sign(own, 0).is_some());
        signers.wallet.secret_nonces.kept().forget_one();

        assert_eq!(
            signers.wallet.state_of(own, nonce),
            Err(NonceTrouble::Signed)
        );
        let other = share(&signers.keypairs[1], &DIGEST);
        let forgotten = signers.wallet.state_of(other, &signers.nonces[1]);
        assert_eq!(forgotten, Err(NonceTrouble::Forgotten));
        assert_eq!(
            of_another_run.state_of(own, nonce),
            Err(NonceTrouble::Unknown)
        );
    }

    /// What was kept is what is taken, to the last byte.
    #[test]
    fn inverse_a_nonce_kept_is_the_one_taken() {
        let bytes: [u8; size_of::<SecretNonce>()] =
            std::array::from_fn(|place| u8::try_from(place).unwrap());
        let wallet = new_wallet();
        let nonce_id = NonceId([7; 32]);

        assert!(wallet.keep(nonce_id, SecretNonce::dangerous_from_bytes(bytes)));

        assert_eq!(wallet.take(nonce_id).unwrap().dangerous_into_bytes(), bytes);
        assert_eq!(wallet.take(nonce_id).err(), Some(NonceTrouble::Signed));
    }

    /// Once it signed, a secret nonce is nowhere in the memory: with the signature, which everybody has, it would be the private key.
    #[cfg(target_os = "linux")]
    #[test]
    fn breaking_a_nonce_that_signed_is_nowhere_in_the_memory() {
        const FIRST_SCALAR: usize = 4;
        let signers = BothSigners::new();
        let kept = signers.wallet.secret_nonces.kept();
        let scalars = kept
            .waiting
            .values()
            .map(|nonce| Masked::starting(&nonce.bytes[FIRST_SCALAR..]));
        let scalars: Vec<Masked> = scalars.collect();
        drop(kept);
        for scalar in &scalars {
            assert!(scalar.places_in_memory() > 0, "it waits");
        }

        for (signer, keypair) in signers.keypairs.iter().enumerate() {
            assert!(signers.sign(share(keypair, &DIGEST), signer).is_some());
        }

        let left: Vec<usize> = scalars.iter().map(Masked::places_in_memory).collect();
        assert_eq!(left, [0, 0]);
    }

    /// Where `key` is in the memory as long as two pairs hold it, which are let go of here.
    #[cfg(target_os = "linux")]
    #[inline(never)]
    fn places_with_two_pairs(key: &PrivateKey, searched: &Masked) -> usize {
        let pairs = vec![SigningPair::new(key), SigningPair::new(key)];
        let places = searched.places_in_memory();
        drop(pairs);
        places
    }

    /// The pairs of a private key are wiped when they are let go of.
    #[cfg(target_os = "linux")]
    #[test]
    fn breaking_a_private_key_that_signed_is_nowhere_in_the_memory() {
        let secret = Zeroizing::new(NodeRandom::from_system().unwrap().next_32_bytes());
        let searched = Masked::starting(&secret[..]);
        let key = PrivateKey::from_bytes(&secret, true).unwrap();
        drop(secret);
        write_over_the_stack(8);
        let places_of_the_key = searched.places_in_memory();

        assert!(places_with_two_pairs(&key, &searched) >= places_of_the_key + 2);
        write_over_the_stack(8);

        assert_eq!(searched.places_in_memory(), places_of_the_key);
    }

    #[test]
    fn neutral_the_nonces_printed_show_nothing() {
        let signers = BothSigners::new();
        let printed = format!("{:?}", signers.wallet.secret_nonces);
        assert_eq!(printed, "SecretNonces { .. }");
    }

    /// A payment that asks for as many nonces as it may, of a stranger whom nobody has to answer, does not take the place of one that waits.
    #[test]
    fn breaking_the_largest_payment_does_not_push_out_the_nonce_that_waits() {
        let signers = BothSigners::new();
        for number in 0..super::super::work::NONCES_FOR_A_PAYMENT {
            let mut name = [0; 32];
            name[..8].copy_from_slice(&number.to_be_bytes());
            let nonce = SecretNonce::dangerous_from_bytes([1; size_of::<SecretNonce>()]);
            assert!(signers.wallet.keep(NonceId(name), nonce));
        }
        assert!(signers.sign(signers.own(), 0).is_some());
    }

    /// Payments that nobody finishes do not fill the memory: the oldest nonce that waits is forgotten, and those that signed do not count.
    #[test]
    fn derived_the_oldest_nonce_is_forgotten_when_there_are_too_many() {
        let wallet = new_wallet();
        let nonce_id = |number: usize| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&number.to_be_bytes());
            NonceId(bytes)
        };
        let keep = |number| {
            let nonce = SecretNonce::dangerous_from_bytes([1; size_of::<SecretNonce>()]);
            assert!(wallet.keep(nonce_id(number), nonce));
        };
        for number in 0..MOST_NONCES_KEPT {
            keep(number);
        }
        assert!(wallet.take(nonce_id(5)).is_ok());
        keep(MOST_NONCES_KEPT);
        keep(MOST_NONCES_KEPT + 1);

        let forgotten = wallet.take(nonce_id(0)).err();
        assert_eq!(forgotten, Some(NonceTrouble::Forgotten));
        assert!(wallet.take(nonce_id(1)).is_ok());
        assert!(wallet.take(nonce_id(MOST_NONCES_KEPT + 1)).is_ok());
        let kept = wallet.secret_nonces.kept();
        assert_eq!(kept.waiting.len(), MOST_NONCES_KEPT - 2);
        let in_payments: usize = kept.by_payment.values().map(BTreeMap::len).sum();
        assert_eq!(in_payments, kept.waiting.len());
        assert_eq!(kept.by_count.len(), kept.by_payment.len());
    }
}
