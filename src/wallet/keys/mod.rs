//! The wallet's keys: private and public keys, their encodings, BIP32 extended keys ([`extended`])
//! and derivation paths ([`path`]).

pub mod extended;
pub mod path;
pub mod secret_text;

use zeroize::Zeroizing;

use self::secret_text::SecretText;
use super::hashes::{HASH160_BYTES, hash160};
use crate::chain::ChainName;
use crate::rpc::addresses::{decode_base58_check_in, encode_base58_check_in};

/// Bytes of a private key.
pub const SECRET_KEY_BYTES: usize = 32;
pub const COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;
pub const UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;
/// Bytes of an x-only public key (BIP340).
pub const X_ONLY_PUBLIC_KEY_BYTES: usize = 32;
/// The first byte of a compressed public key: whether its Y coordinate is even or odd.
pub(crate) const EVEN_Y_PREFIX: u8 = 0x02;
pub(crate) const ODD_Y_PREFIX: u8 = 0x03;
/// The byte after a WIF secret that marks a compressed public key.
const WIF_COMPRESSED_MARKER: u8 = 0x01;

/// The prefix of a WIF private key on `chain`.
#[must_use]
pub const fn secret_key_prefix(chain: ChainName) -> u8 {
    match chain {
        ChainName::Mainnet => 128,
        ChainName::Testnet3
        | ChainName::Testnet4
        | ChainName::Signet
        | ChainName::Regtest
        | ChainName::TunedRegtest(_)
        | ChainName::OwnSignet(_)
        | ChainName::Own(_) => 239,
    }
}

/// A key ID: HASH160 of a serialized public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; HASH160_BYTES]);

impl KeyId {
    /// The first four bytes: a BIP32 fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 4] {
        let [first, second, third, fourth, ..] = self.0;
        [first, second, third, fourth]
    }
}

/// The IDs of the two keys whose X coordinate is `x_only`: a key that is written without its parity is the one or the other.
#[must_use]
pub fn key_ids_of_x_only(x_only: &[u8; X_ONLY_PUBLIC_KEY_BYTES]) -> [KeyId; 2] {
    [EVEN_Y_PREFIX, ODD_Y_PREFIX].map(|prefix| {
        let mut public_key = vec![prefix];
        public_key.extend_from_slice(x_only);
        KeyId(hash160(&public_key))
    })
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the public keys this thread computed from private ones.
    pub(crate) static PUBLIC_KEYS_COMPUTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A public key, compressed or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    key: secp256k1::PublicKey,
    is_compressed: bool,
}

impl PublicKey {
    /// A compressed public key.
    #[must_use]
    pub const fn compressed(key: secp256k1::PublicKey) -> PublicKey {
        PublicKey {
            key,
            is_compressed: true,
        }
    }

    /// The key of `bytes`, 33 or 65 of them, fully validated; hybrid keys (`0x06`, `0x07`) are
    /// refused, as descriptors refuse them.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<PublicKey> {
        let is_compressed = match (bytes.first(), bytes.len()) {
            (Some(0x02 | 0x03), COMPRESSED_PUBLIC_KEY_BYTES) => true,
            (Some(0x04), UNCOMPRESSED_PUBLIC_KEY_BYTES) => false,
            _ => return None,
        };
        let key = secp256k1::PublicKey::from_slice(bytes).ok()?;
        Some(PublicKey { key, is_compressed })
    }

    /// The key.
    #[must_use]
    pub const fn inner(&self) -> &secp256k1::PublicKey {
        &self.key
    }

    /// Whether it serializes in 33 bytes.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// Its serialization, 33 or 65 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.is_compressed {
            self.key.serialize().to_vec()
        } else {
            self.key.serialize_uncompressed().to_vec()
        }
    }

    /// Its x-only form (BIP340): the X coordinate.
    #[must_use]
    pub fn x_only(&self) -> [u8; X_ONLY_PUBLIC_KEY_BYTES] {
        self.key.x_only_public_key().0.to_byte_array()
    }

    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId(hash160(&self.to_bytes()))
    }
}

/// A private key and whether its public key is compressed. Wiped when dropped, never printed. Its bytes stay at one place: a table that makes room,
/// or a value that moves, would leave them where they were.
#[derive(Clone)]
pub struct PrivateKey {
    secret: Box<secp256k1::SecretKey>,
    is_compressed: bool,
}

/// `secret` at the place where it stays, and nowhere else.
fn boxed(mut secret: secp256k1::SecretKey) -> Box<secp256k1::SecretKey> {
    let kept = Box::new(secret);
    secret.non_secure_erase();
    kept
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PrivateKey(hidden)")
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &PrivateKey) -> bool {
        // The library's own comparison of secret keys runs in constant time.
        self.secret == other.secret && self.is_compressed == other.is_compressed
    }
}

impl Eq for PrivateKey {}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

impl PrivateKey {
    /// A compressed key from its secret.
    #[must_use]
    pub fn compressed(secret: secp256k1::SecretKey) -> PrivateKey {
        PrivateKey {
            secret: boxed(secret),
            is_compressed: true,
        }
    }

    /// The key of 32 bytes, if they are a valid scalar.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_BYTES], is_compressed: bool) -> Option<PrivateKey> {
        let secret = secp256k1::SecretKey::from_secret_bytes(*bytes).ok()?;
        Some(PrivateKey {
            secret: boxed(secret),
            is_compressed,
        })
    }

    /// A new random key from the operating system's source.
    ///
    /// # Errors
    ///
    /// The source's error.
    pub fn random() -> Result<PrivateKey, getrandom::Error> {
        loop {
            let mut bytes = Zeroizing::new([0_u8; SECRET_KEY_BYTES]);
            getrandom::fill(bytes.as_mut())?;
            if let Some(key) = PrivateKey::from_bytes(&bytes, true) {
                return Ok(key);
            }
        }
    }

    #[must_use]
    pub fn secret(&self) -> &secp256k1::SecretKey {
        &self.secret
    }

    /// Whether its public key is compressed.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// The 32 secret bytes, in a buffer wiped when dropped.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_BYTES]> {
        Zeroizing::new(self.secret.to_secret_bytes())
    }

    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        #[cfg(test)]
        PUBLIC_KEYS_COMPUTED.with(|computed| computed.set(computed.get() + 1));
        let key = self.secret.public_key();
        PublicKey {
            key,
            is_compressed: self.is_compressed,
        }
    }

    /// Its WIF encoding on `chain`.
    #[must_use]
    pub fn to_wif(&self, chain: ChainName) -> SecretText {
        let mut payload = Zeroizing::new(Vec::with_capacity(SECRET_KEY_BYTES + 2));
        payload.push(secret_key_prefix(chain));
        payload.extend_from_slice(self.secret_bytes().as_ref());
        if self.is_compressed {
            payload.push(WIF_COMPRESSED_MARKER);
        }
        secret_base58_text(&payload)
    }

    /// The key of a WIF text on `chain`: `None` for anything that is not one, including a key of
    /// another chain.
    #[must_use]
    pub fn from_wif(text: &str, chain: ChainName) -> Option<PrivateKey> {
        let payload = secret_bytes_of_base58(text, SECRET_KEY_BYTES + 2)?;
        let (prefix, rest) = payload.split_first()?;
        if *prefix != secret_key_prefix(chain) {
            return None;
        }
        let (secret_bytes, is_compressed) = match rest.len() {
            SECRET_KEY_BYTES => (rest, false),
            33 if rest.last() == Some(&WIF_COMPRESSED_MARKER) => {
                (rest.get(..SECRET_KEY_BYTES)?, true)
            }
            _ => return None,
        };
        let bytes: Zeroizing<[u8; SECRET_KEY_BYTES]> =
            Zeroizing::new(secret_bytes.try_into().ok()?);
        PrivateKey::from_bytes(&bytes, is_compressed)
    }
}

/// `bytes`, which hold a private key, and their checksum in Base58: what the work on them leaves is wiped.
fn secret_base58_text(bytes: &[u8]) -> SecretText {
    let mut room = Zeroizing::new(Vec::new());
    SecretText::from(encode_base58_check_in(&mut room, bytes))
}

/// The bytes that `text`, which may be that of a private key, writes in Base58, at most `most_bytes` of them, once their checksum is checked.
fn secret_bytes_of_base58(text: &str, most_bytes: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    decode_base58_check_in(&mut bytes, text, most_bytes)?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The private key 1, and the WIF every library gives it on the mainnet.
    const KEY_ONE_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

    fn key_one() -> PrivateKey {
        let mut bytes = [0_u8; SECRET_KEY_BYTES];
        bytes[31] = 1;
        PrivateKey::from_bytes(&bytes, true).unwrap()
    }

    #[test]
    fn passing_the_key_one_encodes_to_its_known_wif() {
        assert_eq!(key_one().to_wif(ChainName::Mainnet), KEY_ONE_WIF_COMPRESSED);
        let public = key_one().public_key();
        assert_eq!(
            hex(&public.to_bytes()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn breaking_a_wif_of_another_chain_or_out_of_range_is_refused() {
        assert_eq!(
            PrivateKey::from_wif(KEY_ONE_WIF_COMPRESSED, ChainName::Regtest),
            None
        );
        assert_eq!(PrivateKey::from_bytes(&[0; SECRET_KEY_BYTES], true), None);
        assert_eq!(
            PrivateKey::from_bytes(&[0xff; SECRET_KEY_BYTES], true),
            None
        );
        assert_eq!(PublicKey::from_slice(&[0x06; 65]), None);
    }

    #[test]
    fn neutral_a_private_key_never_prints_its_secret() {
        let printed = format!("{:?}", key_one());
        assert_eq!(printed, "PrivateKey(hidden)");
    }

    #[test]
    fn inverse_a_wif_decodes_to_the_key_it_encodes_on_every_chain() {
        for chain in [ChainName::Mainnet, ChainName::Testnet4, ChainName::Regtest] {
            let wif = key_one().to_wif(chain);
            assert_eq!(PrivateKey::from_wif(&wif, chain), Some(key_one()));
        }
        let uncompressed = PrivateKey::from_bytes(&key_one().secret_bytes(), false).unwrap();
        let wif = uncompressed.to_wif(ChainName::Mainnet);
        assert_eq!(
            PrivateKey::from_wif(&wif, ChainName::Mainnet),
            Some(uncompressed)
        );
    }

    #[test]
    fn derived_the_key_id_is_hash160_of_the_serialized_key() {
        let public = key_one().public_key();
        assert_eq!(public.key_id().0, hash160(&public.to_bytes()));
        assert_eq!(
            hex(&public.key_id().0),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        let round_trip = PublicKey::from_slice(&public.to_bytes()).unwrap();
        assert_eq!(round_trip, public);
    }

    fn hex(bytes: &[u8]) -> String {
        crate::wallet::descriptor::display::hex_of(bytes)
    }
}
