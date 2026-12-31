//! The wallet's encryption: a passphrase opens the master key, and the master key every private key.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::time::Duration;

use aes::Aes256;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use zeroize::{Zeroize, Zeroizing, zeroize_stack};

use super::hashes::{double_sha256, sha512};
use super::keys::{PrivateKey, PublicKey, SECRET_KEY_BYTES};
use super::storage::records::StoredMasterKey;
use crate::clock::Instant;

/// Bytes of an AES-256 key and of the master key.
pub const KEY_BYTES: usize = 32;
/// Bytes of the passphrase's salt.
pub const SALT_BYTES: usize = 8;
/// Bytes of an AES block and of the IV.
const BLOCK_BYTES: usize = 16;
/// The fewest iterations the node uses.
pub const DEFAULT_DERIVE_ITERATIONS: u32 = 25_000;
/// The time the derivation should take.
const DERIVATION_TARGET: Duration = Duration::from_millis(100);
/// The only derivation method the node knows: `EVP_BytesToKey` with SHA-512.
const DERIVATION_METHOD_SHA512: u32 = 0;

/// The master key in the clear. It has a place of its own in the memory: handed on, it leaves no copy behind, and the place is wiped when it goes.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterKey(Box<[u8; KEY_BYTES]>);

impl MasterKey {
    fn zeros() -> MasterKey {
        MasterKey(Box::new([0; KEY_BYTES]))
    }

    /// The key whose bytes are all `byte`.
    #[cfg(test)]
    pub(crate) fn of_equal_bytes(byte: u8) -> MasterKey {
        MasterKey(Box::new([byte; KEY_BYTES]))
    }
}

impl Deref for MasterKey {
    type Target = [u8; KEY_BYTES];

    fn deref(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

impl DerefMut for MasterKey {
    fn deref_mut(&mut self) -> &mut [u8; KEY_BYTES] {
        &mut self.0
    }
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MasterKey(..)")
    }
}

/// Why encryption or decryption failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The derivation parameters are unusable (no iteration, a salt of the wrong size, an unknown
    /// method).
    BadParameters,
    /// The padding or the length is wrong: a wrong key, or damaged data.
    DecryptionFailed,
    /// The operating system's random source failed.
    RandomSourceFailed,
    /// The measured iterations do not fit (`target_iterations` out of range).
    CalibrationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::BadParameters => {
                formatter.write_str("the parameters of the key derivation cannot be used")
            }
            CryptoError::DecryptionFailed => {
                formatter.write_str("the decryption failed: a wrong key, or damaged data")
            }
            CryptoError::RandomSourceFailed => {
                formatter.write_str("the system's random source failed")
            }
            CryptoError::CalibrationFailed => {
                formatter.write_str("the iterations measured are out of range")
            }
        }
    }
}

impl std::error::Error for CryptoError {}

/// A key and an IV for AES-256-CBC, wiped when dropped.
struct Crypter {
    key: Zeroizing<[u8; KEY_BYTES]>,
    initialization_vector: Zeroizing<[u8; BLOCK_BYTES]>,
}

impl Crypter {
    /// The key a passphrase gives.
    fn from_passphrase(
        passphrase: &[u8],
        salt: &[u8],
        iterations: u32,
        method: u32,
    ) -> Result<Crypter, CryptoError> {
        if iterations == 0 || salt.len() != SALT_BYTES || method != DERIVATION_METHOD_SHA512 {
            return Err(CryptoError::BadParameters);
        }
        let mut input = Zeroizing::new(Vec::with_capacity(passphrase.len() + SALT_BYTES));
        input.extend_from_slice(passphrase);
        input.extend_from_slice(salt);
        let mut digest = Zeroizing::new(sha512(&input));
        for _ in 1..iterations {
            *digest = sha512(digest.as_ref());
        }
        let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
        let mut initialization_vector = Zeroizing::new([0_u8; BLOCK_BYTES]);
        key.copy_from_slice(digest.get(..KEY_BYTES).ok_or(CryptoError::BadParameters)?);
        initialization_vector.copy_from_slice(
            digest
                .get(KEY_BYTES..KEY_BYTES + BLOCK_BYTES)
                .ok_or(CryptoError::BadParameters)?,
        );
        Ok(Crypter {
            key,
            initialization_vector,
        })
    }

    fn from_key(key: &[u8; KEY_BYTES], initialization_vector: &[u8; BLOCK_BYTES]) -> Crypter {
        Crypter {
            key: Zeroizing::new(*key),
            initialization_vector: Zeroizing::new(*initialization_vector),
        }
    }

    fn cipher(&self) -> Aes256 {
        // By reference: a copy would stay where it was made.
        Aes256::new((&*self.key).into())
    }

    /// AES-256-CBC with PKCS#7 padding: always at least one byte of padding.
    fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let cipher = self.cipher();
        let padding = BLOCK_BYTES - plaintext.len() % BLOCK_BYTES;
        let mut padded = Zeroizing::new(plaintext.to_vec());
        padded.extend(std::iter::repeat_n(
            u8::try_from(padding).unwrap_or(0),
            padding,
        ));
        let mut chained = Zeroizing::new(*self.initialization_vector);
        let mut ciphertext = Vec::with_capacity(padded.len());
        let (blocks, _) = padded.as_chunks::<BLOCK_BYTES>();
        for block in blocks {
            xor_into(&mut chained, block);
            cipher.encrypt_block((&mut *chained).into());
            ciphertext.extend_from_slice(chained.as_slice());
        }
        ciphertext
    }

    /// The plaintext of `ciphertext`, its padding checked and removed.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_BYTES) {
            return Err(CryptoError::DecryptionFailed);
        }
        let cipher = self.cipher();
        let mut previous = &*self.initialization_vector;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
        let mut decrypted = Zeroizing::new([0_u8; BLOCK_BYTES]);
        let (blocks, _) = ciphertext.as_chunks::<BLOCK_BYTES>();
        for block in blocks {
            *decrypted = *block;
            cipher.decrypt_block((&mut *decrypted).into());
            xor_into(&mut decrypted, previous);
            plaintext.extend_from_slice(decrypted.as_slice());
            previous = block;
        }
        strip_padding(&mut plaintext)?;
        Ok(plaintext)
    }
}

/// What is wiped of the stack after a work on keys: more than the ciphers and the curve take of it.
const STACK_OF_THE_KEYS_BYTES: usize = 64 * 1024;

/// Does `work` on keys, then wipes the part of the stack that it had under it. What owns a key wipes it, but not the copies that were made of it as it
/// was handed on.
fn leaving_no_trace<T>(work: impl FnOnce() -> T) -> T {
    #[inline(never)]
    fn under_us<T>(work: impl FnOnce() -> T) -> T {
        work()
    }
    let done = under_us(work);
    zeroize_stack::<STACK_OF_THE_KEYS_BYTES>();
    done
}

/// Mixes `mask` into `block` where it stands: a new block would be one more place to wipe.
fn xor_into(block: &mut [u8; BLOCK_BYTES], mask: &[u8; BLOCK_BYTES]) {
    for (byte, mask_byte) in block.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
}

/// Removes PKCS#7 padding: 1 to 16 bytes, each equal to the count.
fn strip_padding(plaintext: &mut Zeroizing<Vec<u8>>) -> Result<(), CryptoError> {
    let padding = usize::from(*plaintext.last().ok_or(CryptoError::DecryptionFailed)?);
    if padding == 0 || padding > BLOCK_BYTES || padding > plaintext.len() {
        return Err(CryptoError::DecryptionFailed);
    }
    let kept = plaintext.len() - padding;
    let is_uniform = plaintext
        .get(kept..)
        .is_some_and(|tail| tail.iter().all(|byte| usize::from(*byte) == padding));
    if !is_uniform {
        return Err(CryptoError::DecryptionFailed);
    }
    plaintext.truncate(kept);
    Ok(())
}

/// The IV of a private key's encryption: the first 16 bytes of the double SHA-256 of its public
/// key.
fn key_iv(public_key: &PublicKey) -> [u8; BLOCK_BYTES] {
    let hash = double_sha256(&public_key.to_bytes());
    let mut initialization_vector = [0_u8; BLOCK_BYTES];
    initialization_vector.copy_from_slice(hash.get(..BLOCK_BYTES).unwrap_or(&[0; BLOCK_BYTES]));
    initialization_vector
}

/// A private key encrypted under the master key.
#[must_use]
pub fn encrypt_private_key(master_key: &MasterKey, private_key: &PrivateKey) -> Vec<u8> {
    leaving_no_trace(|| {
        let initialization_vector = key_iv(&private_key.public_key());
        Crypter::from_key(master_key, &initialization_vector)
            .encrypt(private_key.secret_bytes().as_ref())
    })
}

/// The private key of `ciphertext`, which must match `public_key`.
///
/// # Errors
///
/// [`CryptoError::DecryptionFailed`].
pub fn decrypt_private_key(
    master_key: &MasterKey,
    ciphertext: &[u8],
    public_key: &PublicKey,
) -> Result<PrivateKey, CryptoError> {
    leaving_no_trace(|| {
        let initialization_vector = key_iv(public_key);
        let secret = Crypter::from_key(master_key, &initialization_vector).decrypt(ciphertext)?;
        let secret_array: Zeroizing<[u8; SECRET_KEY_BYTES]> = Zeroizing::new(
            secret
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::DecryptionFailed)?,
        );
        let private_key = PrivateKey::from_bytes(&secret_array, public_key.is_compressed())
            .ok_or(CryptoError::DecryptionFailed)?;
        if private_key.public_key() != *public_key {
            return Err(CryptoError::DecryptionFailed);
        }
        Ok(private_key)
    })
}

/// Fills `buffer` from the operating system's random source.
///
/// # Errors
///
/// [`CryptoError::RandomSourceFailed`].
pub fn random_bytes(buffer: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buffer).map_err(|_| CryptoError::RandomSourceFailed)
}

/// A new random master key.
///
/// # Errors
///
/// [`CryptoError::RandomSourceFailed`].
pub fn new_master_key() -> Result<MasterKey, CryptoError> {
    let mut key = MasterKey::zeros();
    random_bytes(&mut *key)?;
    Ok(key)
}

/// The master key encrypted under `passphrase`, with iterations measured to take about 100 ms over
/// two runs, at least 25 000, and the stored record's salt and method kept.
///
/// # Errors
///
/// [`CryptoError`].
pub fn encrypt_master_key(
    passphrase: &[u8],
    master_key: &MasterKey,
    template: &StoredMasterKey,
) -> Result<StoredMasterKey, CryptoError> {
    let mut iterations = template.derive_iterations.max(1);
    for run in 0..2_u64 {
        let started = Instant::now();
        Crypter::from_passphrase(
            passphrase,
            &template.salt,
            iterations,
            template.derivation_method,
        )?;
        let elapsed = started.elapsed();
        if elapsed.is_zero() {
            iterations = DEFAULT_DERIVE_ITERATIONS;
            break;
        }
        let target =
            f64::from(iterations) * DERIVATION_TARGET.as_secs_f64() / elapsed.as_secs_f64();
        if !(1.0..=f64::from(u32::MAX)).contains(&target) {
            return Err(CryptoError::CalibrationFailed);
        }
        // The cast is checked by the range just above.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "target is within 1 to u32::MAX"
        )]
        let target_iterations = target as u32;
        let averaged = (u64::from(iterations) * run + u64::from(target_iterations)) / (run + 1);
        iterations = u32::try_from(averaged).map_err(|_| CryptoError::CalibrationFailed)?;
    }
    iterations = iterations.max(DEFAULT_DERIVE_ITERATIONS);
    encrypt_master_key_with(passphrase, master_key, template, iterations)
}

/// The master key encrypted with exactly `iterations` (for the tests and for a passphrase change
/// measured elsewhere).
///
/// # Errors
///
/// [`CryptoError`].
pub fn encrypt_master_key_with(
    passphrase: &[u8],
    master_key: &MasterKey,
    template: &StoredMasterKey,
    iterations: u32,
) -> Result<StoredMasterKey, CryptoError> {
    let encrypted_key = leaving_no_trace(|| {
        let crypter = Crypter::from_passphrase(
            passphrase,
            &template.salt,
            iterations,
            template.derivation_method,
        )?;
        Ok(crypter.encrypt(&**master_key))
    })?;
    Ok(StoredMasterKey {
        encrypted_key,
        salt: template.salt.clone(),
        derivation_method: template.derivation_method,
        derive_iterations: iterations,
        other_derivation_parameters: template.other_derivation_parameters.clone(),
    })
}

/// A new master key record's parameters: a random salt, the method and starting iterations.
///
/// # Errors
///
/// [`CryptoError::RandomSourceFailed`].
pub fn new_master_key_template() -> Result<StoredMasterKey, CryptoError> {
    let mut salt = vec![0_u8; SALT_BYTES];
    random_bytes(&mut salt)?;
    Ok(StoredMasterKey {
        encrypted_key: Vec::new(),
        salt,
        derivation_method: DERIVATION_METHOD_SHA512,
        derive_iterations: DEFAULT_DERIVE_ITERATIONS,
        other_derivation_parameters: Vec::new(),
    })
}

/// The master key of `stored`, if `passphrase` opens it.
///
/// # Errors
///
/// [`CryptoError`].
pub fn decrypt_master_key(
    passphrase: &[u8],
    stored: &StoredMasterKey,
) -> Result<MasterKey, CryptoError> {
    leaving_no_trace(|| {
        let crypter = Crypter::from_passphrase(
            passphrase,
            &stored.salt,
            stored.derive_iterations,
            stored.derivation_method,
        )?;
        let plaintext = crypter.decrypt(&stored.encrypted_key)?;
        if plaintext.len() != KEY_BYTES {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut key = MasterKey::zeros();
        key.copy_from_slice(&plaintext);
        Ok(key)
    })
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

    fn template_with(iterations: u32) -> StoredMasterKey {
        StoredMasterKey {
            encrypted_key: Vec::new(),
            salt: vec![7; SALT_BYTES],
            derivation_method: DERIVATION_METHOD_SHA512,
            derive_iterations: iterations,
            other_derivation_parameters: Vec::new(),
        }
    }

    #[test]
    fn passing_aes_256_cbc_matches_nist_sp_800_38a_f_2_5() {
        // NIST SP 800-38A, F.2.5, CBC-AES256.Encrypt, first block (no padding involved: the second
        // block is the padding).
        let key: [u8; 32] =
            decode_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .try_into()
                .unwrap();
        let initialization_vector: [u8; 16] = decode_hex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let plaintext = decode_hex("6bc1bee22e409f96e93d7e117393172a");
        let ciphertext = Crypter::from_key(&key, &initialization_vector).encrypt(&plaintext);
        assert_eq!(
            ciphertext.get(..16).unwrap(),
            decode_hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6").as_slice()
        );
        assert_eq!(ciphertext.len(), 32);
    }

    #[test]
    fn breaking_a_wrong_passphrase_does_not_open_the_master_key() {
        let master_key = MasterKey::of_equal_bytes(9);
        let stored =
            encrypt_master_key_with(b"right", &master_key, &template_with(10), 10).unwrap();
        assert_eq!(
            decrypt_master_key(b"wrong", &stored).map(|key| *key),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(
            Crypter::from_passphrase(b"x", &[0; 7], 1, 0).map(|_| ()),
            Err(CryptoError::BadParameters)
        );
    }

    #[test]
    fn neutral_the_same_passphrase_salt_and_iterations_give_the_same_key() {
        let first = Crypter::from_passphrase(b"phrase", &[1; SALT_BYTES], 3, 0).unwrap();
        let second = Crypter::from_passphrase(b"phrase", &[1; SALT_BYTES], 3, 0).unwrap();
        assert_eq!(*first.key, *second.key);
        assert_eq!(first.initialization_vector, second.initialization_vector);
    }

    #[test]
    fn inverse_a_private_key_encrypted_then_decrypted_is_the_same_key() {
        let master_key = MasterKey::of_equal_bytes(3);
        let private_key = PrivateKey::from_bytes(&[0x42; 32], true).unwrap();
        let ciphertext = encrypt_private_key(&master_key, &private_key);
        // 32 bytes of secret and a whole block of padding: 48 bytes.
        assert_eq!(ciphertext.len(), 48);
        let public_key = private_key.public_key();
        assert_eq!(
            decrypt_private_key(&master_key, &ciphertext, &public_key),
            Ok(private_key)
        );
        let other_master = MasterKey::of_equal_bytes(4);
        assert!(decrypt_private_key(&other_master, &ciphertext, &public_key).is_err());
    }

    #[test]
    fn derived_the_derivation_is_sha512_iterated_as_evp_bytes_to_key() {
        let crypter = Crypter::from_passphrase(b"pass", &[2; SALT_BYTES], 2, 0).unwrap();
        let mut input = b"pass".to_vec();
        input.extend_from_slice(&[2; SALT_BYTES]);
        let expected = sha512(&sha512(&input));
        assert_eq!(&crypter.key[..], &expected[..32]);
        assert_eq!(&crypter.initialization_vector[..], &expected[32..48]);
        let calibrated =
            encrypt_master_key(b"pass", &MasterKey::of_equal_bytes(1), &template_with(1000))
                .unwrap();
        assert!(calibrated.derive_iterations >= DEFAULT_DERIVE_ITERATIONS);
    }

    /// The hashes and the ciphers that nodes check themselves against.
    const REFERENCE_JSON: &str = include_str!("../../tests/data/reference/hashes.json");
    const AES_256_COUNT: usize = 5;
    const AES_256_CBC_COUNT: usize = 8;

    fn reference_rows(table: &str, expected_count: usize) -> Vec<serde_json::Value> {
        let tables: serde_json::Value = serde_json::from_str(REFERENCE_JSON).unwrap();
        let rows = tables[table].as_array().unwrap().clone();
        assert_eq!(rows.len(), expected_count, "{table}");
        rows
    }

    fn field(row: &serde_json::Value, name: &str) -> Vec<u8> {
        decode_hex(row[name].as_str().unwrap())
    }

    #[test]
    fn inverse_every_known_block_is_encrypted_by_aes_256_and_decrypted_back() {
        for row in reference_rows("aes_256", AES_256_COUNT) {
            let key: [u8; KEY_BYTES] = field(&row, "key").try_into().unwrap();
            let crypter = Crypter::from_key(&key, &[0; BLOCK_BYTES]);
            let plaintext: [u8; BLOCK_BYTES] = field(&row, "plaintext").try_into().unwrap();
            let mut block = aes::cipher::Array::from(plaintext);
            crypter.cipher().encrypt_block(&mut block);
            assert_eq!(block.as_slice(), field(&row, "ciphertext"), "{row}");
            crypter.cipher().decrypt_block(&mut block);
            assert_eq!(block.as_slice(), plaintext, "{row}");
        }
    }

    /// The rows without padding are the first blocks of what we write, which is always padded.
    #[test]
    fn inverse_every_known_text_is_encrypted_by_aes_256_cbc_and_decrypted_back() {
        for row in reference_rows("aes_256_cbc", AES_256_CBC_COUNT) {
            let key: [u8; KEY_BYTES] = field(&row, "key").try_into().unwrap();
            let vector: [u8; BLOCK_BYTES] =
                field(&row, "initialization_vector").try_into().unwrap();
            let plaintext = field(&row, "plaintext");
            let expected = field(&row, "ciphertext");
            let crypter = Crypter::from_key(&key, &vector);
            let ciphertext = crypter.encrypt(&plaintext);
            if row["is_padded"].as_bool().unwrap() {
                assert_eq!(ciphertext, expected, "{row}");
            } else {
                assert_eq!(ciphertext.len(), expected.len() + BLOCK_BYTES);
                assert_eq!(&ciphertext[..expected.len()], expected, "{row}");
            }
            assert_eq!(*crypter.decrypt(&ciphertext).unwrap(), plaintext);
        }
    }

    #[test]
    fn passing_a_known_passphrase_gives_its_known_key_and_vector() {
        let salt = decode_hex("0000deadbeef0000");
        let crypter =
            Crypter::from_passphrase(b"test", &salt, DEFAULT_DERIVE_ITERATIONS, 0).unwrap();
        assert_eq!(
            crypter.key.as_slice(),
            decode_hex("fc7aba077ad5f4c3a0988d8daa4810d0d4a0e3bcb53af662998898f33df0556a")
        );
        assert_eq!(
            crypter.initialization_vector.as_slice(),
            decode_hex("cf2f2691526dd1aa220896fb8bf7c369")
        );
    }

    /// Texts once met that are no ciphertext of this key: nothing in them is a padding.
    #[test]
    fn breaking_a_text_that_this_key_did_not_write_is_refused() {
        let salt = decode_hex("0000deadbeef0000");
        let crypter =
            Crypter::from_passphrase(b"passphrase", &salt, DEFAULT_DERIVE_ITERATIONS, 0).unwrap();
        for ciphertext in [
            "795643ce39d736088367822cdc50535ec6f103715e3e48f4f3b1a60a08ef59ca",
            "de096f4a8f9bd97db012aa9d90d74de8cdea779c3ee8bc7633d8b5d6da703486",
            "32d0a8974e3afd9c6c3ebf4d66aa4e6419f8c173de25947f98cf8b7ace49449c",
            "e7c055cca2faa78cb9ac22c9357a90b4778ded9b2cc220a14cea49f931e596ea",
            "b88efddd668a6801d19516d6830da4ae9811988ccbaf40df8fbb72f3f4d335fd",
            "8cae76aa6a43694e961ebcb28c8ca8f8540b84153d72865e8561ddd93fa7bfa9",
        ] {
            assert_eq!(
                crypter.decrypt(&decode_hex(ciphertext)),
                Err(CryptoError::DecryptionFailed),
                "{ciphertext}"
            );
        }
    }
}
