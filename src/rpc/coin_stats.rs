//! The UTXO set's statistics: every coin serialized as outpoint, height and coinbase flag, and
//! output.

use std::fmt;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::JoinHandle;

use bitcoin2050_primitives::{BlockHash, Hash256, Sha256};
use bitcoin2050_utxo_store::{Coin, OutPoint, WalkedCoins};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use num_bigint::BigUint;

use crate::services::requests::{CoinSetDigest, CoinSetHashType, CoinSetStatistics};

/// Bytes of a `MuHash3072` number.
pub(crate) const MUHASH_NUMBER_BYTES: usize = 384;
/// Bits of a `MuHash3072` number.
const MUHASH_NUMBER_BITS: u64 = 3_072;
/// The prime is 2^3072 minus this.
const MUHASH_PRIME_DISTANCE: u32 = 1_103_717;
/// `ChaCha20`'s nonce for `MuHash`: zero, the key alone making the stream unique.
const MUHASH_NONCE: [u8; 12] = [0; 12];
/// The fixed part of a coin's size: txid, output index, height and coinbase flag, amount, script
/// length.
const BOGO_SIZE_FIXED_BYTES: u64 = 32 + 4 + 4 + 8 + 2;
/// The bytes of a serialized coin before its script: txid, output index, height and coinbase flag,
/// amount, and the script length's largest compact size.
const SERIALIZED_COIN_FIXED_BYTES: usize = 32 + 4 + 4 + 8 + 9;
/// Threads of a [`ParallelMuHash`]: a 3,072-bit product costs about 4 µs per coin on the
/// development machine, 11 minutes for the mainnet's 165 million coins on one thread.
const MUHASH_WORKER_COUNT: usize = 4;
/// Elements sent to a worker at once: one message per few thousand coins.
const MUHASH_BATCH_ELEMENTS: usize = 4_096;
/// Batches waiting for each worker: bounds the memory a slow worker lets pile up.
const MUHASH_QUEUED_BATCHES_PER_WORKER: usize = 4;

/// Why a walk of the set gave no statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoinSetWalkError {
    /// A coin came at or before the previous one in key order: the hash would be another.
    OutOfKeyOrder {
        /// The coin before.
        previous: OutPoint,
        /// The coin out of order.
        current: OutPoint,
    },
    /// A thread of the `MuHash` product stopped before giving its part.
    MuHashWorkerLost,
}

impl fmt::Display for CoinSetWalkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoinSetWalkError::OutOfKeyOrder { previous, current } => write!(
                formatter,
                "coin {}:{} came after {}:{}, out of key order",
                Hash256::from_bytes(current.txid),
                current.output_index,
                Hash256::from_bytes(previous.txid),
                previous.output_index
            ),
            CoinSetWalkError::MuHashWorkerLost => {
                formatter.write_str("a thread of the MuHash product stopped")
            }
        }
    }
}

impl std::error::Error for CoinSetWalkError {}

/// The outpoint, `height << 1 | coinbase`, then the output.
pub(crate) fn serialize_coin(outpoint: &OutPoint, coin: &Coin) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SERIALIZED_COIN_FIXED_BYTES + coin.script_pubkey.len());
    bytes.extend_from_slice(&outpoint.txid);
    bytes.extend_from_slice(&outpoint.output_index.to_le_bytes());
    let height_and_flag = (coin.height << 1) | u32::from(coin.is_coinbase);
    bytes.extend_from_slice(&height_and_flag.to_le_bytes());
    bytes.extend_from_slice(&coin.amount_sats.to_le_bytes());
    bitcoin2050_primitives::write_compact_size(
        &mut bytes,
        u64::try_from(coin.script_pubkey.len()).unwrap_or(u64::MAX),
    );
    bytes.extend_from_slice(&coin.script_pubkey);
    bytes
}

/// What a coin counts for in the size of the set that does not depend on how it is kept.
pub(crate) fn bogo_size_of(coin: &Coin) -> u64 {
    let script_bytes = u64::try_from(coin.script_pubkey.len()).unwrap_or(u64::MAX);
    BOGO_SIZE_FIXED_BYTES.saturating_add(script_bytes)
}

/// The `MuHash3072` prime, 2^3072 - 1103717.
fn muhash_prime() -> BigUint {
    (BigUint::from(1_u32) << MUHASH_NUMBER_BITS) - BigUint::from(MUHASH_PRIME_DISTANCE)
}

/// `value` modulo the `MuHash3072` prime, by folding rather than dividing: since 2^3072 is 1103717
/// modulo the prime, `high * 2^3072 + low` is `high * 1103717 + low`.
fn reduce_modulo_prime(mut value: BigUint, prime: &BigUint) -> BigUint {
    let low_mask = (BigUint::from(1_u32) << MUHASH_NUMBER_BITS) - BigUint::from(1_u32);
    while value.bits() > MUHASH_NUMBER_BITS {
        let high = &value >> MUHASH_NUMBER_BITS;
        let low = &value & &low_mask;
        value = high * BigUint::from(MUHASH_PRIME_DISTANCE) + low;
    }
    if &value >= prime {
        value -= prime;
    }
    value
}

/// The element's SHA-256 keys `ChaCha20`, whose first 384 bytes, read little-endian, are the
/// number.
fn element_number(element: &[u8]) -> BigUint {
    let key = Sha256::digest(element);
    let mut keystream = [0_u8; MUHASH_NUMBER_BYTES];
    let mut cipher = ChaCha20::new(&key.into(), &MUHASH_NONCE.into());
    cipher.apply_keystream(&mut keystream);
    BigUint::from_bytes_le(&keystream)
}

/// `product` on 384 bytes, little-endian.
fn product_bytes(product: &BigUint) -> Vec<u8> {
    let mut bytes = product.to_bytes_le();
    bytes.resize(MUHASH_NUMBER_BYTES, 0);
    bytes
}

/// `Finalize`: SHA-256 of the product's bytes.
fn digest_of_product(product: &BigUint) -> [u8; 32] {
    Sha256::digest(&product_bytes(product))
}

/// The `MuHash3072` of a set of elements, added one by one on the caller's thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuHash {
    product: BigUint,
    prime: BigUint,
}

impl Default for MuHash {
    fn default() -> MuHash {
        MuHash::new()
    }
}

impl MuHash {
    /// The empty set.
    #[must_use]
    pub fn new() -> MuHash {
        MuHash {
            product: BigUint::from(1_u32),
            prime: muhash_prime(),
        }
    }

    /// Adds `element` (`MuHash3072::Insert`).
    pub fn insert(&mut self, element: &[u8]) {
        self.multiply_by(&element_number(element));
    }

    /// Adds every element of `other`.
    pub(crate) fn insert_all(&mut self, other: &MuHash) {
        self.multiply_by(&other.product);
    }

    /// The set that takes the elements of this one out of another when it is added to it. `None` for a product of
    /// zero, which no element known gives.
    pub(crate) fn inverse(&self) -> Option<MuHash> {
        let product = self.product.modinv(&self.prime)?;
        Some(MuHash {
            product,
            prime: self.prime.clone(),
        })
    }

    /// The product, little-endian: what [`Self::of_bytes`] reads.
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        product_bytes(&self.product)
    }

    /// The set whose product is `bytes`.
    pub(crate) fn of_bytes(bytes: &[u8; MUHASH_NUMBER_BYTES]) -> MuHash {
        let prime = muhash_prime();
        MuHash {
            product: reduce_modulo_prime(BigUint::from_bytes_le(bytes), &prime),
            prime,
        }
    }

    fn multiply_by(&mut self, number: &BigUint) {
        self.product = reduce_modulo_prime(&self.product * number, &self.prime);
    }

    /// The digest (`MuHash3072::Finalize`).
    #[must_use]
    pub fn finalize(&self) -> [u8; 32] {
        digest_of_product(&self.product)
    }
}

/// One worker's share of a [`ParallelMuHash`]: the product of the elements it received.
fn multiply_batches(batches: &Receiver<Vec<Vec<u8>>>) -> BigUint {
    let mut part = MuHash::new();
    for batch in batches {
        for element in &batch {
            part.insert(element);
        }
    }
    part.product
}

/// The `MuHash3072` of a set of elements, whose products are computed on four threads
/// (`MUHASH_WORKER_COUNT`): elements go by batches to the workers in turn.
#[derive(Debug)]
pub struct ParallelMuHash {
    senders: Vec<SyncSender<Vec<Vec<u8>>>>,
    workers: Vec<JoinHandle<BigUint>>,
    batch: Vec<Vec<u8>>,
    next_worker: usize,
    has_lost_a_worker: bool,
}

impl Default for ParallelMuHash {
    fn default() -> ParallelMuHash {
        ParallelMuHash::new()
    }
}

impl ParallelMuHash {
    /// The empty set, its workers started.
    #[must_use]
    pub fn new() -> ParallelMuHash {
        let mut senders = Vec::with_capacity(MUHASH_WORKER_COUNT);
        let mut workers = Vec::with_capacity(MUHASH_WORKER_COUNT);
        for _ in 0..MUHASH_WORKER_COUNT {
            let (sender, batches) = sync_channel(MUHASH_QUEUED_BATCHES_PER_WORKER);
            let started = std::thread::Builder::new().spawn(move || multiply_batches(&batches));
            let Ok(worker) = started else {
                // The workers there are share the set; without any, `send_batch` says so.
                break;
            };
            senders.push(sender);
            workers.push(worker);
        }
        ParallelMuHash {
            senders,
            workers,
            batch: Vec::with_capacity(MUHASH_BATCH_ELEMENTS),
            next_worker: 0,
            has_lost_a_worker: false,
        }
    }

    /// Adds `element`.
    pub fn insert(&mut self, element: Vec<u8>) {
        self.batch.push(element);
        if self.batch.len() >= MUHASH_BATCH_ELEMENTS {
            self.send_batch();
        }
    }

    /// Sends the batch to the next worker in turn.
    fn send_batch(&mut self) {
        let full_batch =
            std::mem::replace(&mut self.batch, Vec::with_capacity(MUHASH_BATCH_ELEMENTS));
        let Some(sender) = self.senders.get(self.next_worker) else {
            self.has_lost_a_worker = true;
            return;
        };
        if sender.send(full_batch).is_err() {
            self.has_lost_a_worker = true;
        }
        self.next_worker = (self.next_worker + 1) % self.senders.len();
    }

    /// The digest, once every worker has given its part.
    ///
    /// # Errors
    ///
    /// [`CoinSetWalkError::MuHashWorkerLost`] when a worker stopped before its part.
    pub fn finalize(mut self) -> Result<[u8; 32], CoinSetWalkError> {
        if !self.batch.is_empty() {
            self.send_batch();
        }
        // Closing the channels ends each worker's loop.
        self.senders.clear();
        let prime = muhash_prime();
        let mut product = BigUint::from(1_u32);
        for worker in self.workers {
            let part = worker
                .join()
                .map_err(|_| CoinSetWalkError::MuHashWorkerLost)?;
            product = reduce_modulo_prime(product * part, &prime);
        }
        if self.has_lost_a_worker {
            return Err(CoinSetWalkError::MuHashWorkerLost);
        }
        Ok(digest_of_product(&product))
    }
}

/// The hash a walk feeds, the one the caller asked for.
#[derive(Debug)]
enum WalkHasher {
    Serialized(Sha256),
    MuHash(ParallelMuHash),
    /// The coins as they are hashed, kept by a part until its turn comes.
    Kept(Vec<u8>),
    None,
}

/// The set's statistics, computed as its coins are given in key order, one at a time.
#[derive(Debug)]
pub struct CoinSetWalk {
    hasher: WalkHasher,
    first: Option<OutPoint>,
    previous: Option<OutPoint>,
    transaction_count: u64,
    output_count: u64,
    bogo_size: u64,
    total_amount_sats: u64,
    first_error: Option<CoinSetWalkError>,
}

impl CoinSetWalk {
    /// A walk that computes `hash_type`.
    #[must_use]
    pub fn new(hash_type: CoinSetHashType) -> CoinSetWalk {
        let hasher = match hash_type {
            CoinSetHashType::Serialized => WalkHasher::Serialized(Sha256::new()),
            CoinSetHashType::MuHash => WalkHasher::MuHash(ParallelMuHash::new()),
            CoinSetHashType::None => WalkHasher::None,
        };
        CoinSetWalk::hashing_with(hasher)
    }

    /// A part of this walk, taken on a thread of its own, for this one to take after the parts before
    /// it ([`Self::add_part`]).
    #[must_use]
    pub fn new_part(&self) -> CoinSetWalk {
        CoinSetWalk::hashing_with(match self.hasher {
            WalkHasher::None => WalkHasher::None,
            WalkHasher::Serialized(_) | WalkHasher::MuHash(_) | WalkHasher::Kept(_) => {
                WalkHasher::Kept(Vec::new())
            }
        })
    }

    fn hashing_with(hasher: WalkHasher) -> CoinSetWalk {
        CoinSetWalk {
            hasher,
            first: None,
            previous: None,
            transaction_count: 0,
            output_count: 0,
            bogo_size: 0,
            total_amount_sats: 0,
            first_error: None,
        }
    }

    /// Adds the coins of `part`, which come next in key order.
    pub fn add_part(&mut self, part: &CoinSetWalk) {
        if self.first_error.is_some() {
            return;
        }
        self.first_error.clone_from(&part.first_error);
        let (Some(first), Some(last)) = (part.first, part.previous) else {
            return;
        };
        if let Some(previous) = self.previous {
            if first <= previous {
                self.first_error
                    .get_or_insert(CoinSetWalkError::OutOfKeyOrder {
                        previous,
                        current: first,
                    });
            }
            if first.txid == previous.txid {
                // Counted on both sides of the cut.
                self.transaction_count = self.transaction_count.saturating_sub(1);
            }
        }
        self.first.get_or_insert(first);
        self.previous = Some(last);
        self.transaction_count = self
            .transaction_count
            .saturating_add(part.transaction_count);
        self.output_count = self.output_count.saturating_add(part.output_count);
        self.bogo_size = self.bogo_size.saturating_add(part.bogo_size);
        self.total_amount_sats = self
            .total_amount_sats
            .saturating_add(part.total_amount_sats);
        if let (WalkHasher::Serialized(stream), WalkHasher::Kept(serialized)) =
            (&mut self.hasher, &part.hasher)
        {
            stream.update(serialized);
        }
    }

    /// Adds the next coin. A coin out of key order spoils the walk: [`Self::finish`] reports the
    /// first one.
    pub fn add(&mut self, outpoint: &OutPoint, coin: &Coin) {
        if self.first_error.is_some() {
            return;
        }
        if let Some(previous) = self.previous {
            if *outpoint <= previous {
                self.first_error = Some(CoinSetWalkError::OutOfKeyOrder {
                    previous,
                    current: *outpoint,
                });
                return;
            }
            if previous.txid != outpoint.txid {
                self.transaction_count = self.transaction_count.saturating_add(1);
            }
        } else {
            self.transaction_count = 1;
        }
        self.first.get_or_insert(*outpoint);
        self.previous = Some(*outpoint);
        self.count_coin(coin);
        self.hash_coin(outpoint, coin);
    }

    /// Adds one coin to the counts.
    fn count_coin(&mut self, coin: &Coin) {
        self.output_count = self.output_count.saturating_add(1);
        self.total_amount_sats = self.total_amount_sats.saturating_add(coin.amount_sats);
        self.bogo_size = self.bogo_size.saturating_add(bogo_size_of(coin));
    }

    /// Adds one coin to the hash.
    fn hash_coin(&mut self, outpoint: &OutPoint, coin: &Coin) {
        match &mut self.hasher {
            WalkHasher::Serialized(stream) => stream.update(&serialize_coin(outpoint, coin)),
            WalkHasher::MuHash(muhash) => muhash.insert(serialize_coin(outpoint, coin)),
            WalkHasher::Kept(serialized) => {
                serialized.extend_from_slice(&serialize_coin(outpoint, coin));
            }
            WalkHasher::None => {}
        }
    }

    /// Whether a coin came out of key order: nothing more is worth walking.
    #[must_use]
    pub fn is_spoiled(&self) -> bool {
        self.first_error.is_some()
    }

    /// The statistics of the coins given, the set after `best_block` at `height`.
    ///
    /// # Errors
    ///
    /// [`CoinSetWalkError`]: a coin came out of key order, or the `MuHash` product lost a thread.
    pub fn finish(
        self,
        height: u32,
        best_block: BlockHash,
    ) -> Result<CoinSetStatistics, CoinSetWalkError> {
        if let Some(error) = self.first_error {
            return Err(error);
        }
        let digest = match self.hasher {
            WalkHasher::Serialized(stream) => {
                CoinSetDigest::Serialized(*Hash256::from_first_sha256_pass(stream).as_bytes())
            }
            WalkHasher::MuHash(muhash) => CoinSetDigest::MuHash(muhash.finalize()?),
            WalkHasher::Kept(serialized) => {
                let mut stream = Sha256::new();
                stream.update(&serialized);
                CoinSetDigest::Serialized(*Hash256::from_first_sha256_pass(stream).as_bytes())
            }
            WalkHasher::None => CoinSetDigest::None,
        };
        Ok(CoinSetStatistics {
            height,
            best_block,
            transaction_count: self.transaction_count,
            output_count: self.output_count,
            bogo_size: self.bogo_size,
            total_amount_sats: self.total_amount_sats,
            digest,
        })
    }
}

impl WalkedCoins for CoinSetWalk {
    fn add(&mut self, outpoint: &OutPoint, coin: &Coin) {
        CoinSetWalk::add(self, outpoint, coin);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wherever the set is cut, within a transaction included, its parts give what one walk gives.
    #[test]
    fn neutral_the_parts_of_a_walk_give_what_the_whole_gives() {
        let one_coin = coin(5);
        let mut outpoints = Vec::new();
        for (byte, output_index) in [(1, 0), (1, 1), (1, 2), (2, 7), (3, 0)] {
            outpoints.push(OutPoint {
                txid: [byte; 32],
                output_index,
            });
        }
        let best_block = BlockHash::from_hash(Hash256::ZERO);
        for hash_type in [CoinSetHashType::Serialized, CoinSetHashType::None] {
            let mut whole = CoinSetWalk::new(hash_type);
            for outpoint in &outpoints {
                whole.add(outpoint, &one_coin);
            }
            let expected = whole.finish(9, best_block).unwrap();
            for cut_at in 0..=outpoints.len() {
                let mut walk = CoinSetWalk::new(hash_type);
                let (before, after) = outpoints.split_at(cut_at);
                for share in [before, after] {
                    let mut part = walk.new_part();
                    for outpoint in share {
                        part.add(outpoint, &one_coin);
                    }
                    walk.add_part(&part);
                }
                assert_eq!(walk.finish(9, best_block).unwrap(), expected, "{cut_at}");
            }
        }
    }

    #[test]
    fn breaking_parts_given_out_of_order_are_refused() {
        let outpoint = |byte| OutPoint {
            txid: [byte; 32],
            output_index: 0,
        };
        let mut walk = CoinSetWalk::new(CoinSetHashType::Serialized);
        for byte in [2, 1] {
            let mut part = walk.new_part();
            part.add(&outpoint(byte), &coin(5));
            walk.add_part(&part);
        }

        assert!(walk.is_spoiled());
        assert_eq!(
            walk.finish(9, BlockHash::from_hash(Hash256::ZERO)),
            Err(CoinSetWalkError::OutOfKeyOrder {
                previous: outpoint(2),
                current: outpoint(1),
            })
        );
    }

    /// A coin with its outpoint, as a test gives them.
    #[derive(Debug, Clone, Copy)]
    struct SetCoin<'set> {
        outpoint: &'set OutPoint,
        coin: &'set Coin,
    }

    /// The reference: the coins held, sorted into key order, then walked.
    fn statistics_of(
        coins: &mut [SetCoin<'_>],
        height: u32,
        best_block: BlockHash,
        hash_type: CoinSetHashType,
    ) -> CoinSetStatistics {
        coins.sort_by(|left, right| left.outpoint.cmp(right.outpoint));
        let mut walk = CoinSetWalk::new(hash_type);
        for set_coin in coins.iter() {
            walk.add(set_coin.outpoint, set_coin.coin);
        }
        walk.finish(height, best_block).unwrap()
    }

    fn coin_set_statistics(
        coins: &mut [SetCoin<'_>],
        height: u32,
        best_block: BlockHash,
    ) -> CoinSetStatistics {
        statistics_of(coins, height, best_block, CoinSetHashType::Serialized)
    }

    fn coin(amount_sats: u64) -> Coin {
        Coin {
            height: 1,
            is_coinbase: true,
            amount_sats,
            script_pubkey: vec![0x51].into(),
        }
    }

    fn outpoint(seed: &[u8], output_index: u32) -> OutPoint {
        OutPoint {
            txid: *Hash256::double_sha256(seed).as_bytes(),
            output_index,
        }
    }

    #[test]
    fn passing_the_empty_set_hashes_the_number_one() {
        let mut one = vec![1_u8];
        one.resize(MUHASH_NUMBER_BYTES, 0);
        assert_eq!(MuHash::new().finalize(), Sha256::digest(&one));
    }

    #[test]
    fn breaking_no_coin_gives_zero_counts() {
        let statistics = coin_set_statistics(&mut [], 0, BlockHash::from_hash(Hash256::ZERO));
        assert_eq!(statistics.output_count, 0);
        assert_eq!(statistics.transaction_count, 0);
        assert_eq!(statistics.total_amount_sats, 0);
    }

    #[test]
    fn neutral_the_order_coins_are_given_in_does_not_change_the_hashes() {
        let first = OutPoint {
            txid: *Hash256::double_sha256(b"a").as_bytes(),
            output_index: 0,
        };
        let second = OutPoint {
            txid: *Hash256::double_sha256(b"b").as_bytes(),
            output_index: 1,
        };
        let (first_coin, second_coin) = (coin(1), coin(2));
        let tip = BlockHash::from_hash(Hash256::ZERO);
        let mut forward = [
            SetCoin {
                outpoint: &first,
                coin: &first_coin,
            },
            SetCoin {
                outpoint: &second,
                coin: &second_coin,
            },
        ];
        let mut backward = [
            SetCoin {
                outpoint: &second,
                coin: &second_coin,
            },
            SetCoin {
                outpoint: &first,
                coin: &first_coin,
            },
        ];
        assert_eq!(
            coin_set_statistics(&mut forward, 1, tip),
            coin_set_statistics(&mut backward, 1, tip)
        );
    }

    #[test]
    fn inverse_two_outputs_of_one_transaction_count_one_transaction() {
        let txid = *Hash256::double_sha256(b"a").as_bytes();
        let outpoints = [
            OutPoint {
                txid,
                output_index: 0,
            },
            OutPoint {
                txid,
                output_index: 1,
            },
        ];
        let coins = [coin(5), coin(7)];
        let mut set = [
            SetCoin {
                outpoint: &outpoints[0],
                coin: &coins[0],
            },
            SetCoin {
                outpoint: &outpoints[1],
                coin: &coins[1],
            },
        ];
        let statistics = coin_set_statistics(&mut set, 3, BlockHash::from_hash(Hash256::ZERO));
        assert_eq!(statistics.transaction_count, 1);
        assert_eq!(statistics.output_count, 2);
        assert_eq!(statistics.total_amount_sats, 12);
        assert_eq!(statistics.bogo_size, 2 * (50 + 1));
    }

    #[test]
    fn derived_a_coin_serializes_to_the_known_bytes() {
        let outpoint = OutPoint {
            txid: [0; 32],
            output_index: 2,
        };
        let bytes = serialize_coin(&outpoint, &coin(256));
        let mut expected = vec![0_u8; 32];
        expected.extend_from_slice(&[2, 0, 0, 0, 3, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x51]);
        assert_eq!(bytes, expected);
    }

    /// The `hash_serialized_3` of a stream of serialized coins, written out by hand.
    fn expected_serialized_hash(coins: &[(OutPoint, Coin)]) -> [u8; 32] {
        let mut stream = Vec::new();
        for (outpoint, coin) in coins {
            stream.extend_from_slice(&serialize_coin(outpoint, coin));
        }
        *Hash256::double_sha256(&stream).as_bytes()
    }

    #[test]
    fn passing_a_walk_in_key_order_hashes_the_serialized_stream() {
        let coins = vec![
            (outpoint(b"a", 0), coin(1)),
            (outpoint(b"a", 3), coin(2)),
            (outpoint(b"b", 1), coin(3)),
        ];
        let mut sorted = coins.clone();
        sorted.sort_by_key(|(outpoint, _)| *outpoint);
        let mut walk = CoinSetWalk::new(CoinSetHashType::Serialized);
        for (outpoint, coin) in &sorted {
            walk.add(outpoint, coin);
        }
        let statistics = walk.finish(7, BlockHash::from_hash(Hash256::ZERO)).unwrap();
        assert_eq!(
            statistics.digest,
            CoinSetDigest::Serialized(expected_serialized_hash(&sorted))
        );
        assert_eq!(statistics.transaction_count, 2);
        assert_eq!(statistics.output_count, 3);
        assert_eq!(statistics.height, 7);
    }

    #[test]
    fn breaking_a_coin_out_of_key_order_spoils_the_walk() {
        let later = outpoint(b"a", 5);
        let earlier = OutPoint {
            txid: later.txid,
            output_index: 4,
        };
        let mut walk = CoinSetWalk::new(CoinSetHashType::Serialized);
        walk.add(&later, &coin(1));
        walk.add(&earlier, &coin(1));
        assert_eq!(
            walk.finish(1, BlockHash::from_hash(Hash256::ZERO)),
            Err(CoinSetWalkError::OutOfKeyOrder {
                previous: later,
                current: earlier,
            })
        );
    }

    #[test]
    fn breaking_the_same_coin_twice_spoils_the_walk() {
        let repeated = outpoint(b"a", 0);
        let mut walk = CoinSetWalk::new(CoinSetHashType::None);
        walk.add(&repeated, &coin(1));
        walk.add(&repeated, &coin(1));
        assert_eq!(
            walk.finish(1, BlockHash::from_hash(Hash256::ZERO)),
            Err(CoinSetWalkError::OutOfKeyOrder {
                previous: repeated,
                current: repeated,
            })
        );
    }

    /// The node hashes a transaction's outputs by index, not in its
    /// database's key order, where the encoding of 16,512 sorts before that of 256 (`80 80 00`
    /// against `81 00`).
    #[test]
    fn derived_outputs_hash_by_index_where_the_database_order_differs() {
        let low = outpoint(b"wide", 256);
        let high = outpoint(b"wide", 16_512);
        let coins = vec![(low, coin(1)), (high, coin(2))];
        let mut walk = CoinSetWalk::new(CoinSetHashType::Serialized);
        walk.add(&low, &coin(1));
        walk.add(&high, &coin(2));
        let statistics = walk.finish(1, BlockHash::from_hash(Hash256::ZERO)).unwrap();
        assert_eq!(
            statistics.digest,
            CoinSetDigest::Serialized(expected_serialized_hash(&coins))
        );
    }

    #[test]
    fn inverse_the_parallel_muhash_equals_the_one_thread_muhash() {
        let element_count = MUHASH_WORKER_COUNT * MUHASH_BATCH_ELEMENTS + 17;
        let mut one_thread = MuHash::new();
        let mut parallel = ParallelMuHash::new();
        for index in 0..element_count {
            let element = u64::try_from(index).unwrap().to_le_bytes().to_vec();
            one_thread.insert(&element);
            parallel.insert(element);
        }
        assert_eq!(parallel.finalize().unwrap(), one_thread.finalize());
    }

    #[test]
    fn neutral_a_walk_without_a_hash_counts_the_same_coins() {
        let coins = [(outpoint(b"a", 0), coin(4)), (outpoint(b"c", 2), coin(6))];
        let mut counted = Vec::new();
        for hash_type in [
            CoinSetHashType::None,
            CoinSetHashType::Serialized,
            CoinSetHashType::MuHash,
        ] {
            let mut sorted = coins.clone();
            sorted.sort_by_key(|(outpoint, _)| *outpoint);
            let mut walk = CoinSetWalk::new(hash_type);
            for (outpoint, coin) in &sorted {
                walk.add(outpoint, coin);
            }
            let statistics = walk.finish(2, BlockHash::from_hash(Hash256::ZERO)).unwrap();
            counted.push((
                statistics.transaction_count,
                statistics.output_count,
                statistics.total_amount_sats,
                statistics.bogo_size,
            ));
        }
        assert_eq!(counted, vec![(2, 2, 10, 102); 3]);
    }

    #[test]
    fn derived_folding_reduces_as_division_does() {
        let prime = muhash_prime();
        let samples = [
            BigUint::from(0_u32),
            prime.clone(),
            &prime + BigUint::from(5_u32),
            (&prime - BigUint::from(1_u32)) * (&prime - BigUint::from(1_u32)),
            element_number(b"x") * element_number(b"y"),
            BigUint::from(1_u32) << 6_200,
        ];
        for sample in samples {
            let expected = &sample % &prime;
            assert_eq!(reduce_modulo_prime(sample, &prime), expected);
        }
    }

    /// The product is commutative: the elements spread over the workers, in any order, give the
    /// digest of the same elements multiplied one by one in reverse order.
    #[test]
    fn derived_the_parallel_digest_is_independent_of_the_worker_split() {
        let elements: Vec<Vec<u8>> = (0_u8..=40).map(|seed| vec![seed; 33]).collect();
        let mut forward = ParallelMuHash::new();
        for element in &elements {
            forward.insert(element.clone());
        }
        let mut backward = MuHash::new();
        for element in elements.iter().rev() {
            backward.insert(element);
        }
        assert_eq!(forward.finalize().unwrap(), backward.finalize());
    }

    /// The number of the 32 bytes that start with `first_byte` and go on with zeros.
    fn small_element_number(first_byte: u8) -> BigUint {
        let mut element = [0; 32];
        element[0] = first_byte;
        element_number(&element)
    }

    fn shown_digest(product: &BigUint) -> String {
        Hash256::from_bytes(digest_of_product(product)).to_string()
    }

    /// 0 and 1 put in the set, 2 taken out of it: what the division gives is multiplied here by the inverse, which Fermat gives.
    #[test]
    fn passing_the_known_set_has_its_muhash() {
        let prime = muhash_prime();
        let inverse_of_two =
            small_element_number(2).modpow(&(&prime - BigUint::from(2_u32)), &prime);
        let mut set = MuHash::new();
        for first_byte in [0, 1] {
            let mut element = [0; 32];
            element[0] = first_byte;
            set.insert(&element);
        }
        let product = reduce_modulo_prime(set.product * inverse_of_two, &prime);
        assert_eq!(
            shown_digest(&product),
            "10d312b100cbd32ada024a6646e40d3482fcff103668d2625f10002a607d5863"
        );
    }

    #[test]
    fn derived_a_product_above_the_prime_is_reduced_before_its_digest() {
        let greatest_number = (BigUint::from(1_u32) << MUHASH_NUMBER_BITS) - BigUint::from(1_u32);
        let reduced = reduce_modulo_prime(greatest_number, &muhash_prime());
        let mut digest = digest_of_product(&reduced);
        digest.reverse();
        assert_eq!(
            Hash256::from_bytes(digest).to_string(),
            "3a31e6903aff0de9f62f9a9f7f8b861de76ce2cda09822b90014319ae5dc2271"
        );
    }
}
