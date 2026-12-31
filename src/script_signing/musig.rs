//! The shares of a signature that several keys make together (BIP327), carried by a PSBT (BIP373)
//! and joined into one. A wallet that holds the key of a participant takes its part: see [`super::musig_shares`].

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use secp256k1::musig::{AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, Session};
use secp256k1::{Keypair, Scalar};

use super::Keystore;
use super::data::SignatureData;
use super::musig_shares::{NonceTrouble, PaymentNonces, Share, SharedSession};
use super::signing_pair::SigningPair;
use super::work::{PointsFor, WorkLeft};
use super::{EVEN_KEY_PREFIX, ODD_KEY_PREFIX};
use crate::psbt::{MusigParticipants, MusigSession};
use crate::wallet::hashes::hash160;
use crate::wallet::keys::PublicKey;
use crate::wallet::keys::extended::ExtendedPublicKey;
use crate::wallet::keys::path::ChildNumber;

/// The most steps from a common key that are a part of its signature, whoever asks for it: a descriptor has two of them, `/0/*`. A step takes four
/// bytes of a PSBT and as long as a signature: a stranger may tell of longer ways, which are only looked at.
const STEPS_OF_A_USUAL_WAY: usize = 4;
/// To check a partial signature takes two points.
const POINTS_TO_CHECK_A_SHARE: usize = 2;

/// An aggregate key as its participants made it, then tweaked into the one that the output names.
struct TweakedKey {
    cache: KeyAggCache,
    /// The key that signs, compressed.
    signing_key: [u8; 33],
}

/// What the signature is for.
#[derive(Debug, Clone, Copy)]
pub(super) struct JoinedPlace<'place> {
    /// The key that the script or the output names.
    pub(super) key: &'place [u8; 32],
    /// How the output tweaks the key, on the key path.
    pub(super) taproot_tweak: Option<[u8; 32]>,
    /// The leaf that asks for the signature, zeros for the key path.
    pub(super) leaf_hash: [u8; 32],
}

/// The signature of `digest` that the shares in `data` make together, the first whose participants
/// have all signed; `None` when a share is missing or wrong.
pub(super) fn joined_signature(
    data: &SignatureData,
    place: JoinedPlace<'_>,
    digest: &[u8; 32],
) -> Option<[u8; 64]> {
    let musig = &data.taproot.musig;
    let candidates = aggregate_keys_leading_to(data, place.key);
    for aggregate_key in &candidates {
        // To make a key costs far more than to see that nobody signed for it: a stranger may name thousands of them.
        if !has_every_share(musig, aggregate_key, place, &data.work) {
            continue;
        }
        // The key that signs for an output is known only once it is made: nobody may have signed for it.
        let purpose = if place.taproot_tweak.is_some() {
            PointsFor::Looking
        } else {
            PointsFor::Signing
        };
        let Some(aggregate) = musig.aggregate(aggregate_key, &data.work, purpose) else {
            continue;
        };
        let Some(tweaked) = tweaked_key(data, &aggregate, place, purpose) else {
            continue;
        };
        let session = (tweaked.signing_key, place.leaf_hash);
        let participants = &aggregate.participants;
        let is_signed_for = musig.partial_signatures.contains_key(&session);
        if !is_signed_for {
            continue;
        }
        if !data
            .work
            .allows_points(participants.len(), PointsFor::Signing)
        {
            return None;
        }
        let signature = join(musig, &session, &tweaked.cache, participants, digest);
        if signature.is_some() {
            return signature;
        }
    }
    None
}

/// The part of `keystore` in the signature of `digest`, for each aggregate key that leads to the one of `place` and that it has a participant
/// of: its partial signatures when every nonce is there, else its nonces.
pub(super) fn take_part(
    data: &mut SignatureData,
    keystore: &Keystore,
    place: JoinedPlace<'_>,
    digest: &[u8; 32],
) {
    let Some(nonces) = keystore.nonces.as_ref() else {
        return;
    };
    for aggregate_key in aggregate_keys_leading_to(data, place.key) {
        let musig = &data.taproot.musig;
        let own_participants = musig.own_participants(&aggregate_key, keystore, &data.work);
        if own_participants.is_empty() {
            continue;
        }
        let purpose = PointsFor::Signing;
        let Some(aggregate) = musig.aggregate(&aggregate_key, &data.work, purpose) else {
            continue;
        };
        let Some(tweaked) = tweaked_key(data, &aggregate, place, purpose) else {
            continue;
        };
        let session = (tweaked.signing_key, place.leaf_hash);
        let part = Part {
            own_nonces: nonces,
            aggregate: &aggregate,
            tweaked: &tweaked.cache,
            digest,
            work: &data.work,
        };
        let own_keys = keystore.signing_pairs_of(&own_participants);
        part.sign_or_give_nonces(&mut data.taproot.musig, session, &own_keys);
    }
}

/// What a wallet has at hand to take its part in one signature.
struct Part<'part> {
    own_nonces: &'part PaymentNonces,
    aggregate: &'part Aggregate,
    tweaked: &'part KeyAggCache,
    digest: &'part [u8; 32],
    work: &'part WorkLeft,
}

impl Part<'_> {
    fn sign_or_give_nonces(
        &self,
        musig: &mut MusigData,
        session: MusigSession,
        own_keys: &[SigningPair],
    ) {
        let nonces_given = musig.public_nonces.entry(session).or_default();
        // What others signed is not looked at as long as a nonce is missing: anybody may write it, and it would keep ours back.
        match nonces_of_all(&self.aggregate.participants, nonces_given) {
            Some(nonces) => self.sign(musig, session, own_keys, &nonces),
            None => self.give_nonces(musig, session, own_keys),
        }
    }

    /// The nonces of those of `own_keys` that gave none. Of one that is given already, whether it can still sign is told now: the others would else
    /// answer for nothing.
    fn give_nonces(&self, musig: &mut MusigData, session: MusigSession, own_keys: &[SigningPair]) {
        let nonces_given = musig.public_nonces.entry(session).or_default();
        for keypair in own_keys {
            let participant = keypair.public_key().serialize();
            let share = self.share(&session, keypair);
            if let Some(given) = nonces_given.get(&participant) {
                let trouble = self.trouble_with(share, given);
                musig.nonce_trouble = musig.nonce_trouble.max(trouble);
                continue;
            }
            if !self.work.allows_a_nonce() {
                return;
            }
            match self.own_nonces.new_nonce(share, &self.aggregate.cache) {
                Ok(public_nonce) => drop(nonces_given.insert(participant, public_nonce.to_vec())),
                Err(trouble) => musig.nonce_trouble = musig.nonce_trouble.max(Some(trouble)),
            }
        }
    }

    /// Why `given`, a nonce in the name of the wallet, cannot sign for `share`; `None` when it can.
    fn trouble_with(&self, share: Share<'_>, given: &[u8]) -> Option<NonceTrouble> {
        let Some(nonce) = read_nonce(given) else {
            return Some(NonceTrouble::Unknown);
        };
        self.own_nonces.state_of(share, &nonce).err()
    }

    /// The partial signatures of those of `own_keys` that did not sign, with the nonces of all the participants, in their order. One that is wrong is
    /// not theirs, whoever wrote it in their name: the right one takes its place.
    fn sign(
        &self,
        musig: &mut MusigData,
        session: MusigSession,
        own_keys: &[SigningPair],
        nonces: &[PublicNonce],
    ) {
        if !self.work.allows_points(nonces.len(), PointsFor::Signing) {
            return;
        }
        // The nonces are put together once for all of them.
        let shared = SharedSession::new(self.tweaked, nonces, self.digest);
        let signed = musig.partial_signatures.entry(session).or_default();
        for keypair in own_keys {
            let own_key = keypair.public_key();
            let participant = own_key.serialize();
            let mut participants = self.aggregate.participants.iter().zip(nonces);
            let Some((_, own_nonce)) = participants.find(|(key, _)| **key == own_key) else {
                continue;
            };
            if let Some(given) = signed.get(&participant) {
                let is_checked = self
                    .work
                    .allows_points(POINTS_TO_CHECK_A_SHARE, PointsFor::Signing);
                if !is_checked || shared.is_signed_by(&own_key, own_nonce, given) {
                    continue;
                }
            }
            let share = self.share(&session, keypair);
            match self.own_nonces.partial_signature(share, &shared, own_nonce) {
                Ok(signature) => drop(signed.insert(participant, signature)),
                Err(trouble) => musig.nonce_trouble = musig.nonce_trouble.max(Some(trouble)),
            }
        }
        if signed.is_empty() {
            musig.partial_signatures.remove(&session);
        }
    }

    fn share<'share>(
        &'share self,
        session: &'share MusigSession,
        keypair: &'share Keypair,
    ) -> Share<'share> {
        Share {
            session,
            keypair,
            digest: self.digest,
        }
    }
}

fn read_nonce(nonce: &[u8]) -> Option<PublicNonce> {
    PublicNonce::from_byte_array(nonce.try_into().ok()?).ok()
}

/// The nonces of all the participants and of nobody else, in their order; `None` when one is missing or wrong.
fn nonces_of_all(
    participants: &[secp256k1::PublicKey],
    given: &BTreeMap<[u8; 33], Vec<u8>>,
) -> Option<Vec<PublicNonce>> {
    if given.len() != participants.len() {
        return None;
    }
    let nonce_of = |participant: &secp256k1::PublicKey| {
        let nonce = given.get(&participant.serialize())?;
        read_nonce(nonce)
    };
    participants.iter().map(nonce_of).collect()
}

/// The aggregate keys told that are `key`, or that it says that it was derived from, in their order.
pub(super) fn aggregate_keys_leading_to(data: &SignatureData, key: &[u8; 32]) -> Vec<[u8; 33]> {
    let musig = &data.taproot.musig;
    let mut leading: Vec<[u8; 33]> = compressed_forms(key)
        .into_iter()
        .filter(|form| musig.participants.contains_key(form))
        .collect();
    for origin in data.taproot.origins_of(key) {
        if origin.path.steps().is_empty() {
            continue;
        }
        if let Some(named) = musig.keys_of_fingerprint(origin.fingerprint) {
            leading.extend(named);
        }
    }
    leading.sort_unstable();
    leading.dedup();
    leading
}

/// The two compressed keys that an x-only one stands for.
fn compressed_forms(key: &[u8; 32]) -> [[u8; 33]; 2] {
    [EVEN_KEY_PREFIX, ODD_KEY_PREFIX].map(|prefix| {
        let mut form = [prefix; 33];
        form[1..].copy_from_slice(key);
        form
    })
}

/// Whether each participant of `aggregate_key` gave a nonce and a share for `place`. The key that signs for an output is known only once it is
/// made: nothing is said of it here.
fn has_every_share(
    musig: &MusigData,
    aggregate_key: &[u8; 33],
    place: JoinedPlace<'_>,
    work: &WorkLeft,
) -> bool {
    if place.taproot_tweak.is_some() {
        return true;
    }
    let Some(participants) = musig.participants.get(aggregate_key) else {
        return false;
    };
    compressed_forms(place.key).into_iter().any(|signing_key| {
        let session = (signing_key, place.leaf_hash);
        let nonces = musig.public_nonces.get(&session);
        let shares = musig.partial_signatures.get(&session);
        nonces.zip(shares).is_some_and(|(nonces, shares)| {
            // The list may name the same signer over and over, and every leaf goes through it.
            work.allows_searches(participants.len())
                && participants
                    .iter()
                    .all(|key| nonces.contains_key(key) && shares.contains_key(key))
        })
    })
}

#[cfg(test)]
thread_local! {
    /// How many aggregate keys this thread made from their participants.
    pub(crate) static AGGREGATE_KEYS_MADE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A key made from those of its participants.
#[derive(Debug)]
struct Aggregate {
    cache: KeyAggCache,
    participants: Vec<secp256k1::PublicKey>,
}

impl Aggregate {
    /// `None` when there is no participant, when one is no key, or when they do not make `key`.
    fn made_of(key: &[u8; 33], participants: &[[u8; 33]]) -> Option<Aggregate> {
        #[cfg(test)]
        AGGREGATE_KEYS_MADE.with(|made| made.set(made.get() + 1));
        if participants.is_empty() {
            return None;
        }
        let participants = participants
            .iter()
            .map(|participant| secp256k1::PublicKey::from_slice(participant).ok())
            .collect::<Option<Vec<_>>>()?;
        let references: Vec<&secp256k1::PublicKey> = participants.iter().collect();
        let cache = KeyAggCache::new(&references);
        (cache.agg_pk_full().serialize() == *key).then_some(Aggregate {
            cache,
            participants,
        })
    }
}

/// Extended keys, by their public key, compressed.
pub(crate) type ExtendedKeys = BTreeMap<[u8; 33], ExtendedPublicKey>;

/// Keys derived from an aggregate one, compressed, each by its x-only form.
type DerivedKeys = BTreeMap<([u8; 33], [u8; 32]), KeyAggCache>;

/// Of those who sign together, the ones that this wallet signs for, compressed.
type OwnParticipants = BTreeSet<[u8; 33]>;

/// What a PSBT tells of the keys that sign together.
#[derive(Debug, Clone, Default)]
pub(crate) struct MusigData {
    pub(crate) participants: MusigParticipants,
    pub(crate) public_nonces: BTreeMap<MusigSession, BTreeMap<[u8; 33], Vec<u8>>>,
    pub(crate) partial_signatures: BTreeMap<MusigSession, BTreeMap<[u8; 33], [u8; 32]>>,
    /// Why this wallet does not take its part, the gravest reason.
    pub(crate) nonce_trouble: Option<NonceTrouble>,
    /// The extended keys that the PSBT gives, by public key: one of an aggregate key says how others are derived from it (BIP373).
    pub(crate) extended_keys: Rc<ExtendedKeys>,
    /// The aggregate keys already made, once each.
    aggregates: RefCell<BTreeMap<[u8; 33], Option<Rc<Aggregate>>>>,
    /// The keys derived from an aggregate one, by both: every leaf may ask for the same.
    derived: RefCell<DerivedKeys>,
    /// The aggregate keys told, by the fingerprint that a key derived from them tells.
    by_fingerprint: OnceCell<BTreeMap<[u8; 4], Vec<[u8; 33]>>>,
    /// Of the participants of an aggregate key, those whose private key is here, once each: looked for once, whatever asks for the key.
    own_participants: RefCell<BTreeMap<[u8; 33], Rc<OwnParticipants>>>,
}

impl MusigData {
    fn aggregate(
        &self,
        key: &[u8; 33],
        work: &WorkLeft,
        purpose: PointsFor,
    ) -> Option<Rc<Aggregate>> {
        let participants = self.participants.get(key)?;
        let mut aggregates = self.aggregates.borrow_mut();
        let made = aggregates.entry(*key).or_insert_with(|| {
            // Nobody signs with the same key twice: such a list only costs what it takes to look at it.
            let distinct: BTreeSet<&[u8; 33]> = participants.iter().collect();
            let purpose = if distinct.len() < participants.len() {
                PointsFor::Looking
            } else {
                purpose
            };
            let is_allowed = work.allows_points(participants.len(), purpose);
            let made = is_allowed.then(|| Aggregate::made_of(key, participants))?;
            made.map(Rc::new)
        });
        made.clone()
    }

    /// The participants of `key` that `keystore` signs for; it is the same one each time.
    fn own_participants(
        &self,
        key: &[u8; 33],
        keystore: &Keystore,
        work: &WorkLeft,
    ) -> Rc<OwnParticipants> {
        let mut known = self.own_participants.borrow_mut();
        let own = known.entry(*key).or_insert_with(|| {
            let told = self.participants.get(key).map_or(&[][..], Vec::as_slice);
            let is_allowed = work.allows_searches(told.len());
            let participants = told.iter().filter(|_| is_allowed);
            let own = participants.filter(|participant| keystore.has_key_of(participant));
            Rc::new(own.copied().collect())
        });
        Rc::clone(own)
    }

    fn keys_of_fingerprint(&self, fingerprint: [u8; 4]) -> Option<&Vec<[u8; 33]>> {
        let by_fingerprint = self.by_fingerprint.get_or_init(|| {
            let mut keys: BTreeMap<[u8; 4], Vec<[u8; 33]>> = BTreeMap::new();
            for key in self.participants.keys() {
                let [first, second, third, fourth, ..] = hash160(key);
                let same_fingerprint = keys.entry([first, second, third, fourth]).or_default();
                same_fingerprint.push(*key);
            }
            keys
        });
        by_fingerprint.get(&fingerprint)
    }
}

/// `aggregate` brought to the key that `place` names, then tweaked by the output. `None` when it does not lead there.
fn tweaked_key(
    data: &SignatureData,
    aggregate: &Aggregate,
    place: JoinedPlace<'_>,
    purpose: PointsFor,
) -> Option<TweakedKey> {
    let mut cache = key_led_to(data, aggregate, place.key, purpose)?;
    let mut key = cache.agg_pk_full();
    if let Some(tweak) = place.taproot_tweak {
        let tweak = Scalar::from_be_bytes(tweak).ok()?;
        key = cache.pubkey_xonly_tweak_add(&tweak).ok()?;
    }
    Some(TweakedKey {
        cache,
        signing_key: key.serialize(),
    })
}

/// `aggregate` itself when it is `key`, or the key derived from it that is. What the wallet knows of the way there comes before what the input says,
/// and the usual extended key (BIP328) before one that the PSBT gives: anybody may have written those.
fn key_led_to(
    data: &SignatureData,
    aggregate: &Aggregate,
    key: &[u8; 32],
    purpose: PointsFor,
) -> Option<KeyAggCache> {
    let common_key = aggregate.cache.agg_pk_full();
    if is_x_only_of(key, &common_key) {
        return Some(aggregate.cache);
    }
    let musig = &data.taproot.musig;
    let name = (common_key.serialize(), *key);
    if let Some(known) = musig.derived.borrow().get(&name) {
        return Some(*known);
    }
    let usual = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common_key));
    let given = musig.extended_keys.get(&common_key.serialize());
    let given = given.filter(|given| given.chain_code != usual.chain_code);
    for origin in data.taproot.origins_of(key) {
        let steps = origin.path.steps();
        for extended in std::iter::once(&usual).chain(given) {
            if !data
                .work
                .allows_points(steps.len(), purpose_of(steps, purpose))
            {
                return None;
            }
            let Some(derived) = derived_by(steps, aggregate.cache, extended) else {
                continue;
            };
            if is_x_only_of(key, &derived.agg_pk_full()) {
                musig.derived.borrow_mut().insert(name, derived);
                return Some(derived);
            }
        }
    }
    None
}

/// What the points of these steps are for, in a signature that is for `purpose`.
fn purpose_of(steps: &[ChildNumber], purpose: PointsFor) -> PointsFor {
    if steps.len() > STEPS_OF_A_USUAL_WAY {
        return PointsFor::Looking;
    }
    purpose
}

/// `cache` after `steps`, each derived from the one before, `extended` first.
fn derived_by(
    steps: &[ChildNumber],
    mut cache: KeyAggCache,
    extended: &ExtendedPublicKey,
) -> Option<KeyAggCache> {
    let mut extended = extended.clone();
    for step in steps {
        let (child, tweak) = extended.derive_child_with_tweak(*step).ok()?;
        cache.pubkey_ec_tweak_add(&tweak).ok()?;
        extended = child;
    }
    Some(cache)
}

fn is_x_only_of(x_only: &[u8; 32], key: &secp256k1::PublicKey) -> bool {
    key.x_only_public_key().0.to_byte_array() == *x_only
}

/// The nonces and the shares of every participant put together, each share checked.
fn join(
    musig: &MusigData,
    session: &MusigSession,
    cache: &KeyAggCache,
    participants: &[secp256k1::PublicKey],
    digest: &[u8; 32],
) -> Option<[u8; 64]> {
    let nonces_given = musig.public_nonces.get(session)?;
    let shares_given = musig.partial_signatures.get(session)?;
    let mut nonces = Vec::with_capacity(participants.len());
    let mut shares = Vec::with_capacity(participants.len());
    for participant in participants {
        let serialized = participant.serialize();
        let nonce = nonces_given.get(&serialized)?.as_slice().try_into().ok()?;
        nonces.push(PublicNonce::from_byte_array(nonce).ok()?);
        shares.push(PartialSignature::from_byte_array(shares_given.get(&serialized)?).ok()?);
    }
    let nonce_references: Vec<&PublicNonce> = nonces.iter().collect();
    let signing = Session::new(cache, AggregatedNonce::new(&nonce_references), digest);
    for ((participant, nonce), share) in participants.iter().zip(&nonces).zip(&shares) {
        if !signing.partial_verify(cache, share, nonce, *participant) {
            return None;
        }
    }
    let share_references: Vec<&PartialSignature> = shares.iter().collect();
    let joined = signing.partial_sig_agg(&share_references);
    Some(joined.assume_valid().to_byte_array())
}

#[cfg(test)]
mod tests {
    use secp256k1::{Keypair, SecretKey, schnorr};

    use std::sync::Arc;

    use super::super::musig_shares::SecretNonces;
    use super::*;
    use crate::wallet::descriptor::KeyOrigin;
    use crate::wallet::keys::PrivateKey;
    use crate::wallet::keys::path::KeyPath;

    const DIGEST: [u8; 32] = [0x5a; 32];
    const LEAF: [u8; 32] = [0x77; 32];

    /// Three keys that sign together, and all they tell each other.
    struct Signers {
        keys: Vec<Keypair>,
        data: SignatureData,
        aggregate_key: [u8; 33],
    }

    /// How the common key is changed before it signs.
    #[derive(Clone, Copy)]
    struct Tweaks<'tweaks> {
        steps: &'tweaks [ChildNumber],
        taproot: Option<[u8; 32]>,
        leaf_hash: [u8; 32],
    }

    const NO_TWEAK: Tweaks<'static> = Tweaks {
        steps: &[],
        taproot: None,
        leaf_hash: [0; 32],
    };

    impl Signers {
        fn new() -> Signers {
            let keys: Vec<Keypair> = (1..=3)
                .map(|byte| {
                    Keypair::from_secret_key(&SecretKey::from_secret_bytes([byte; 32]).unwrap())
                })
                .collect();
            let public: Vec<_> = keys.iter().map(Keypair::public_key).collect();
            let references: Vec<_> = public.iter().collect();
            let aggregate_key = KeyAggCache::new(&references).agg_pk_full().serialize();
            let mut data = SignatureData::default();
            let participants = public.iter().map(secp256k1::PublicKey::serialize).collect();
            data.taproot
                .musig
                .participants
                .insert(aggregate_key, participants);
            Signers {
                keys,
                data,
                aggregate_key,
            }
        }

        /// The key that signs after `tweaks`, with every nonce and share put in the data.
        fn sign(&mut self, tweaks: Tweaks<'_>) -> [u8; 32] {
            let public: Vec<_> = self.keys.iter().map(Keypair::public_key).collect();
            let references: Vec<_> = public.iter().collect();
            let mut cache = KeyAggCache::new(&references);
            let mut extended =
                ExtendedPublicKey::of_aggregate(PublicKey::compressed(cache.agg_pk_full()));
            for step in tweaks.steps {
                let (child, tweak) = extended.derive_child_with_tweak(*step).unwrap();
                cache.pubkey_ec_tweak_add(&tweak).unwrap();
                extended = child;
            }
            let named_key = cache.agg_pk().to_byte_array();
            if let Some(tweak) = tweaks.taproot {
                let tweak = Scalar::from_be_bytes(tweak).unwrap();
                cache.pubkey_xonly_tweak_add(&tweak).unwrap();
            }
            let mut secrets = Vec::new();
            let mut nonces = Vec::new();
            for (counter, key) in (0..).zip(&self.keys) {
                let (secret, nonce) = cache.nonce_gen(counter, key, &DIGEST, None);
                secrets.push(secret);
                nonces.push(nonce);
            }
            let nonce_references: Vec<_> = nonces.iter().collect();
            let session = Session::new(&cache, AggregatedNonce::new(&nonce_references), &DIGEST);
            let place = (cache.agg_pk_full().serialize(), tweaks.leaf_hash);
            let musig = &mut self.data.taproot.musig;
            for ((secret, nonce), key) in secrets.into_iter().zip(&nonces).zip(&self.keys) {
                let name = key.public_key().serialize();
                let share = session.partial_sign(secret, key, &cache);
                let given = musig.public_nonces.entry(place).or_default();
                given.insert(name, nonce.serialize().to_vec());
                let shares = musig.partial_signatures.entry(place).or_default();
                shares.insert(name, share.serialize());
            }
            named_key
        }

        fn joined(&self, key: &[u8; 32], tweaks: Tweaks<'_>) -> Option<[u8; 64]> {
            let place = JoinedPlace {
                key,
                taproot_tweak: tweaks.taproot,
                leaf_hash: tweaks.leaf_hash,
            };
            joined_signature(&self.data, place, &DIGEST)
        }
    }

    /// Whether `signature` is that of the digest by `key` once the output tweaked it.
    fn is_valid(signature: [u8; 64], key: &[u8; 32], tweak: Option<[u8; 32]>) -> bool {
        let mut key = secp256k1::XOnlyPublicKey::from_byte_array(*key).unwrap();
        if let Some(tweak) = tweak {
            key = key
                .add_tweak(&Scalar::from_be_bytes(tweak).unwrap())
                .unwrap()
                .0;
        }
        schnorr::verify(
            &schnorr::Signature::from_byte_array(signature),
            &DIGEST,
            &key,
        )
        .is_ok()
    }

    #[test]
    fn passing_every_share_together_makes_the_signature_of_the_common_key() {
        let taproot = Some([3; 32]);
        for tweaks in [
            NO_TWEAK,
            Tweaks {
                taproot,
                ..NO_TWEAK
            },
            Tweaks {
                leaf_hash: LEAF,
                ..NO_TWEAK
            },
        ] {
            let mut signers = Signers::new();
            let key = signers.sign(tweaks);

            let signature = signers.joined(&key, tweaks).unwrap();

            assert!(is_valid(signature, &key, tweaks.taproot));
        }
    }

    #[test]
    fn breaking_a_share_missing_or_wrong_makes_no_signature() {
        let mut signers = Signers::new();
        let key = signers.sign(NO_TWEAK);
        let session = (signers.aggregate_key, [0; 32]);
        let whole = signers.data.clone();
        let last = signers.keys[2].public_key().serialize();

        for damage in 0..5 {
            signers.data = whole.clone();
            let musig = &mut signers.data.taproot.musig;
            let shares = musig.partial_signatures.get_mut(&session).unwrap();
            let nonces = musig.public_nonces.get_mut(&session).unwrap();
            match damage {
                0 => drop(shares.remove(&last)),
                1 => shares.get_mut(&last).unwrap()[31] ^= 1,
                2 => drop(shares.insert(last, [0xff; 32])),
                3 => drop(nonces.remove(&last)),
                _ => drop(nonces.insert(last, vec![2; 5])),
            }
            assert_eq!(signers.joined(&key, NO_TWEAK), None, "damage {damage}");
        }
    }

    #[test]
    fn neutral_other_participants_or_none_change_nothing() {
        let mut signers = Signers::new();
        let key = signers.sign(NO_TWEAK);
        let expected = signers.joined(&key, NO_TWEAK);
        let participants = &mut signers.data.taproot.musig.participants;
        participants.insert([2; 33], Vec::new());
        participants.insert([0; 33], vec![[0; 33]]);

        assert!(expected.is_some());
        assert_eq!(signers.joined(&key, NO_TWEAK), expected);
    }

    /// A PSBT may name any key it likes: only the one its participants really make is signed for.
    #[test]
    fn breaking_participants_that_do_not_make_the_key_named_sign_nothing() {
        let mut signers = Signers::new();
        let key = signers.sign(NO_TWEAK);
        let of_the_common_key = (signers.aggregate_key, NO_TWEAK.leaf_hash);
        let named = signers.keys[0].public_key().serialize();
        let of_the_key_named = (named, NO_TWEAK.leaf_hash);
        let musig = &mut signers.data.taproot.musig;
        let true_ones = musig.participants.remove(&signers.aggregate_key).unwrap();
        musig.participants.insert(named, true_ones);
        let nonces = musig.public_nonces[&of_the_common_key].clone();
        musig.public_nonces.insert(of_the_key_named, nonces);
        let shares = musig.partial_signatures[&of_the_common_key].clone();
        musig.partial_signatures.insert(of_the_key_named, shares);
        let [_parity, named_x_only @ ..] = named;

        assert_eq!(signers.joined(&named_x_only, NO_TWEAK), None);
        assert_eq!(signers.joined(&key, NO_TWEAK), None);
        let told = &signers.data.taproot.musig;
        let made = told.aggregate(&named, &signers.data.work, PointsFor::Signing);
        assert!(made.is_none(), "another key than the one that they make");
    }

    /// The way told from the common key leads elsewhere than to the key of the output.
    #[test]
    fn breaking_a_way_that_does_not_lead_to_the_key_named_signs_nothing() {
        let steps = [ChildNumber::normal(3)];
        let tweaks = Tweaks {
            steps: &steps,
            ..NO_TWEAK
        };
        let mut signers = Signers::new();
        let key = signers.sign(tweaks);
        let origin_by = |number| KeyOrigin {
            fingerprint: hash160(&signers.aggregate_key)[..4].try_into().unwrap(),
            path: KeyPath::from_steps(vec![ChildNumber::normal(number)]),
        };
        let (right, wrong) = (origin_by(3), origin_by(4));
        let aggregate = signers.data.taproot.musig.aggregate(
            &signers.aggregate_key,
            &signers.data.work,
            PointsFor::Signing,
        );
        let aggregate = aggregate.unwrap();
        let place = JoinedPlace {
            key: &key,
            taproot_tweak: None,
            leaf_hash: NO_TWEAK.leaf_hash,
        };
        let mut leads_there = |origin| {
            let key_paths = &mut signers.data.taproot.key_paths;
            key_paths.insert(key, (BTreeSet::new(), origin));
            tweaked_key(&signers.data, &aggregate, place, PointsFor::Signing).is_some()
        };

        assert!(!leads_there(wrong));
        assert!(leads_there(right));
    }

    /// A PSBT may give the extended key of the common one: its chain code takes the place of the usual one (BIP373).
    #[test]
    fn inverse_the_extended_key_that_the_payment_gives_says_how_to_derive() {
        let step = ChildNumber::normal(7);
        let mut signers = Signers::new();
        let common = secp256k1::PublicKey::from_slice(&signers.aggregate_key).unwrap();
        let usual = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common));
        let given = ExtendedPublicKey {
            chain_code: ExtendedPublicKey::of_aggregate(
                usual.derive_child(step).unwrap().public_key,
            )
            .derive_child(step)
            .unwrap()
            .chain_code,
            ..usual.clone()
        };
        let derived = given.derive_child(step).unwrap().public_key;
        let key = derived.x_only();
        assert_ne!(key, usual.derive_child(step).unwrap().public_key.x_only());
        let origin = KeyOrigin {
            fingerprint: hash160(&signers.aggregate_key)[..4].try_into().unwrap(),
            path: KeyPath::from_steps(vec![step]),
        };
        let key_paths = &mut signers.data.taproot.key_paths;
        key_paths.insert(key, (BTreeSet::new(), origin));
        let leads_there = |all: &Signers| {
            let (musig, work) = (&all.data.taproot.musig, &all.data.work);
            let aggregate = musig.aggregate(&all.aggregate_key, work, PointsFor::Signing);
            let place = JoinedPlace {
                key: &key,
                taproot_tweak: None,
                leaf_hash: NO_TWEAK.leaf_hash,
            };
            tweaked_key(&all.data, &aggregate.unwrap(), place, PointsFor::Signing).is_some()
        };
        assert!(!leads_there(&signers));

        let extended_keys = BTreeMap::from([(signers.aggregate_key, given)]);
        signers.data.taproot.musig.extended_keys = Rc::new(extended_keys);

        assert!(leads_there(&signers));
    }

    /// The steps from the common key to another are points too: a stranger may tell of millions of them.
    #[test]
    fn breaking_a_way_of_many_steps_is_counted_as_work() {
        const STEP_COUNT: usize = 100;
        let mut signers = Signers::new();
        let origin = KeyOrigin {
            fingerprint: hash160(&signers.aggregate_key)[..4].try_into().unwrap(),
            path: KeyPath::from_steps(vec![ChildNumber::normal(1); STEP_COUNT]),
        };
        let key_paths = &mut signers.data.taproot.key_paths;
        key_paths.insert([9; 32], (BTreeSet::new(), origin));
        let work = signers.data.work.clone();
        let place = JoinedPlace {
            key: &[9; 32],
            taproot_tweak: None,
            leaf_hash: NO_TWEAK.leaf_hash,
        };
        let musig = &signers.data.taproot.musig;
        let aggregate = musig.aggregate(&signers.aggregate_key, &work, PointsFor::Signing);
        assert!(work.allows_points(25_000 - STEP_COUNT + 1, PointsFor::Looking));

        let tweaked = tweaked_key(
            &signers.data,
            &aggregate.unwrap(),
            place,
            PointsFor::Signing,
        );

        assert!(tweaked.is_none());
        assert!(work.is_over());
    }

    /// The output may name a key derived from the common one: the way to it is in the PSBT.
    #[test]
    fn inverse_a_key_derived_from_the_common_one_is_signed_for() {
        let steps = [ChildNumber::normal(0), ChildNumber::normal(7)];
        let tweaks = Tweaks {
            steps: &steps,
            taproot: Some([4; 32]),
            ..NO_TWEAK
        };
        let mut signers = Signers::new();
        let key = signers.sign(tweaks);
        assert_eq!(
            signers.joined(&key, tweaks),
            None,
            "nothing says how the key is derived"
        );

        let mut fingerprint = [0; 4];
        fingerprint.copy_from_slice(&hash160(&signers.aggregate_key)[..4]);
        let origin = KeyOrigin {
            fingerprint,
            path: KeyPath::from_steps(steps.to_vec()),
        };
        let key_paths = &mut signers.data.taproot.key_paths;
        key_paths.insert(key, (BTreeSet::new(), origin));

        let signature = signers.joined(&key, tweaks).unwrap();
        assert!(is_valid(signature, &key, tweaks.taproot));
    }

    #[test]
    fn derived_a_share_for_the_key_path_does_not_serve_a_leaf() {
        let mut signers = Signers::new();
        let key = signers.sign(NO_TWEAK);
        let in_a_leaf = Tweaks {
            leaf_hash: LEAF,
            ..NO_TWEAK
        };

        assert_eq!(signers.joined(&key, in_a_leaf), None);
    }

    /// To make a common key costs as much as its participants are many: it is made once, whoever asks and however often.
    #[test]
    fn derived_a_common_key_is_made_once_for_all_that_it_signs() {
        let steps = [ChildNumber::normal(1), ChildNumber::normal(2)];
        let derived_here = Tweaks {
            steps: &steps,
            leaf_hash: LEAF,
            ..NO_TWEAK
        };
        let itself = Tweaks {
            leaf_hash: LEAF,
            ..NO_TWEAK
        };
        let mut signers = Signers::new();
        let derived_key = signers.sign(derived_here);
        let common_key = signers.sign(itself);
        let origin = KeyOrigin {
            fingerprint: hash160(&signers.aggregate_key)[..4].try_into().unwrap(),
            path: KeyPath::from_steps(steps.to_vec()),
        };
        let key_paths = &mut signers.data.taproot.key_paths;
        key_paths.insert(derived_key, (BTreeSet::new(), origin));
        let made_before = AGGREGATE_KEYS_MADE.with(std::cell::Cell::get);

        for _ in 0..3 {
            assert!(signers.joined(&derived_key, derived_here).is_some());
            assert!(signers.joined(&common_key, itself).is_some());
        }

        let made = AGGREGATE_KEYS_MADE.with(std::cell::Cell::get) - made_before;
        assert_eq!(made, 1);
    }

    /// The nonces of a payment are counted as they are given: past those that it may ask for, it is refused in the first round.
    #[test]
    fn breaking_a_nonce_past_those_of_a_payment_is_not_given() {
        const NONCES_ALLOWED: u64 = 2;
        let mut signers = Signers::new();
        signers.data.work = WorkLeft::with_nonces(NONCES_ALLOWED);
        let mut keystore = Keystore::default();
        for keypair in &signers.keys {
            keystore.add_bare_key(PrivateKey::compressed(keypair.secret_key()));
        }
        keystore.sign_together_with(&Arc::new(SecretNonces::default()).of_a_payment());
        let [_parity, key @ ..] = signers.aggregate_key;
        let place = JoinedPlace {
            key: &key,
            taproot_tweak: None,
            leaf_hash: LEAF,
        };

        take_part(&mut signers.data, &keystore, place, &DIGEST);

        let session = (signers.aggregate_key, LEAF);
        let given = &signers.data.taproot.musig.public_nonces[&session];
        assert_eq!(given.len(), 2);
        assert!(signers.data.work.is_over());
    }

    /// Nothing is made for a key that nobody, or not everybody, signed for.
    #[test]
    fn breaking_a_common_key_without_every_share_is_not_made() {
        let mut signers = Signers::new();
        let here = Tweaks {
            leaf_hash: LEAF,
            ..NO_TWEAK
        };
        let key = signers.sign(here);
        let session = (signers.aggregate_key, LEAF);
        let last = signers.keys[2].public_key().serialize();
        let shares = &mut signers.data.taproot.musig.partial_signatures;
        shares.get_mut(&session).unwrap().remove(&last);
        let made_before = AGGREGATE_KEYS_MADE.with(std::cell::Cell::get);

        assert_eq!(signers.joined(&key, here), None);
        assert_eq!(signers.joined(&key, NO_TWEAK), None);
        assert_eq!(signers.joined(&[9; 32], here), None);

        assert_eq!(AGGREGATE_KEYS_MADE.with(std::cell::Cell::get), made_before);
    }
}
