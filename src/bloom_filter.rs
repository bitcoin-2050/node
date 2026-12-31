//! The filter that a light wallet gives the node, so that it hears only of its own payments (BIP37): `filterload`,
//! `filteradd` and `filterclear`, and what they make of a payment.
//!
//! The filter says "perhaps" or "no". Nobody has to say what they own to have one, but whoever reads it learns much of it:
//! the node serves filters only when its operator asks for it (`-peerbloomfilters`), or allows a peer.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bitcoin2050_p2p::message::ServiceFlags;
use bitcoin2050_primitives::{ByteReader, DecodeError, OutPoint, Transaction, Txid};

use crate::rolling_bloom::murmur_hash3;
use crate::script_forms::{MAX_SCRIPT_ELEMENT_BYTES, OutputForm, classify_output, read_operation};

/// What a node offers that takes the filters of its peers (`NODE_BLOOM`, BIP111).
pub const FILTER_SERVICE: ServiceFlags = ServiceFlags::from_bits(1 << 2);
/// The largest filter, in bytes: twenty thousand things at one mistake in a thousand (BIP37).
pub const MAX_FILTER_BYTES: usize = 36_000;
/// The most positions that one thing takes in it (BIP37).
pub const MAX_HASH_FUNCTIONS: u32 = 50;
/// What sets the seeds of two hash functions apart (BIP37).
const SEED_STEP: u32 = 0xfba4_c795;
/// The bits of the flags that say what the node adds to the filter by itself.
const UPDATE_MASK: u8 = 0b11;
const UPDATE_ALL: u8 = 1;
const UPDATE_KEYS_ONLY: u8 = 2;

/// What the node adds to a filter by itself, so that the payment which spends a coin found is found too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddedCoins {
    None,
    All,
    /// Those paid to a key or to several, whose script the spender does not show.
    PaidToKeys,
}

/// Why a message about filters is held against its sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterFault {
    /// Past [`MAX_FILTER_BYTES`] or [`MAX_HASH_FUNCTIONS`].
    TooLarge,
    /// Something longer than what a script holds, or no filter to add it to.
    BadAddition,
}

impl fmt::Display for FilterFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            FilterFault::TooLarge => "too-large bloom filter",
            FilterFault::BadAddition => "bad filteradd message",
        })
    }
}

/// A light wallet's filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bytes: Vec<u8>,
    hash_function_count: u32,
    tweak: u32,
    added_coins: AddedCoins,
}

impl BloomFilter {
    /// The filter of the payload of a `filterload`; what follows it is left alone.
    ///
    /// # Errors
    ///
    /// [`DecodeError`]. Its size is not checked ([`BloomFilter::is_too_large`]).
    pub fn decode(payload: &[u8]) -> Result<BloomFilter, DecodeError> {
        let mut reader = ByteReader::new(payload);
        let bytes = reader.read_length_prefixed_bytes()?.to_vec();
        let hash_function_count = reader.read_u32_le()?;
        let tweak = reader.read_u32_le()?;
        let added_coins = match reader.read_u8()? & UPDATE_MASK {
            UPDATE_ALL => AddedCoins::All,
            UPDATE_KEYS_ONLY => AddedCoins::PaidToKeys,
            _ => AddedCoins::None,
        };
        Ok(BloomFilter {
            bytes,
            hash_function_count,
            tweak,
            added_coins,
        })
    }

    #[must_use]
    pub fn is_too_large(&self) -> bool {
        self.bytes.len() > MAX_FILTER_BYTES || self.hash_function_count > MAX_HASH_FUNCTIONS
    }

    /// The byte and the bit in it of `element` for each hash function; nothing in an empty filter.
    fn places_of(&self, element: &[u8]) -> impl Iterator<Item = (usize, u8)> {
        let bit_count = u32::try_from(self.bytes.len().saturating_mul(8)).unwrap_or(u32::MAX);
        let tweak = self.tweak;
        let hashes = (0..self.hash_function_count).filter_map(move |number| {
            let seed = number.wrapping_mul(SEED_STEP).wrapping_add(tweak);
            murmur_hash3(seed, element).checked_rem(bit_count)
        });
        hashes.map(|bit| {
            (
                usize::try_from(bit / 8).unwrap_or(usize::MAX),
                1 << (bit % 8),
            )
        })
    }

    pub fn insert(&mut self, element: &[u8]) {
        let places: Vec<(usize, u8)> = self.places_of(element).collect();
        for (position, bit) in places {
            if let Some(byte) = self.bytes.get_mut(position) {
                *byte |= bit;
            }
        }
    }

    /// Whether `element` may have been put in it. All may have been in an empty one.
    #[must_use]
    pub fn may_contain(&self, element: &[u8]) -> bool {
        self.places_of(element)
            .all(|(position, bit)| self.bytes.get(position).is_some_and(|byte| byte & bit != 0))
    }

    /// Whether `transaction` may be of the wallet: its identifier, something in one of its scripts, or a coin it spends is in
    /// the filter. The coins it makes for the wallet are added, as the wallet asked.
    pub fn is_about(&mut self, txid: &Txid, transaction: &Transaction) -> bool {
        if self.bytes.is_empty() {
            return true;
        }
        let mut is_found = self.may_contain(txid.as_hash().as_bytes());
        for (index, output) in transaction.outputs.iter().enumerate() {
            if !self.may_contain_a_push_of(&output.script_pubkey) {
                continue;
            }
            is_found = true;
            if self.adds_the_coin_of(&output.script_pubkey) {
                let output_index = u32::try_from(index).unwrap_or(u32::MAX);
                self.insert(&coin_bytes(&OutPoint {
                    txid: *txid,
                    output_index,
                }));
            }
        }
        is_found
            || transaction.inputs.iter().any(|input| {
                self.may_contain(&coin_bytes(&input.previous_output))
                    || self.may_contain_a_push_of(&input.script_sig)
            })
    }

    fn may_contain_a_push_of(&self, script: &[u8]) -> bool {
        let mut position = 0;
        while let Some((operation, next)) = read_operation(script, position) {
            if !operation.pushed.is_empty() && self.may_contain(operation.pushed) {
                return true;
            }
            position = next;
        }
        false
    }

    fn adds_the_coin_of(&self, script_pubkey: &[u8]) -> bool {
        match self.added_coins {
            AddedCoins::None => false,
            AddedCoins::All => true,
            AddedCoins::PaidToKeys => matches!(
                classify_output(script_pubkey),
                OutputForm::PayToPublicKey | OutputForm::Multisig { .. }
            ),
        }
    }
}

/// A coin as a filter knows it: the bytes that a payment names it by.
fn coin_bytes(coin: &OutPoint) -> Vec<u8> {
    let mut bytes = coin.txid.as_hash().as_bytes().to_vec();
    bytes.extend_from_slice(&coin.output_index.to_le_bytes());
    bytes
}

/// The filter of one peer: read for the blocks by the thread of the peer, for the payments by the node's loop.
#[derive(Debug, Clone, Default)]
pub struct PeerFilter(Arc<Mutex<Option<BloomFilter>>>);

impl PeerFilter {
    /// Runs `task` on the filter, if the peer gave one.
    fn with<Answer>(&self, task: impl FnOnce(&mut BloomFilter) -> Answer) -> Option<Answer> {
        // A filter half changed says "no" to a payment at worst, and its owner gives another.
        let mut filter = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        filter.as_mut().map(task)
    }

    /// Does what the message `command` of `payload` asks; `None` for a message that is not about filters.
    #[must_use]
    pub fn take_message(&self, command: &str, payload: &[u8]) -> Option<Result<(), FilterFault>> {
        match command {
            "filterload" => Some(self.load(payload)),
            "filteradd" => Some(self.add(payload)),
            "filterclear" => {
                self.replace(None);
                Some(Ok(()))
            }
            _ => None,
        }
    }

    /// The payload of a `filterload`: the filter before is forgotten.
    ///
    /// # Errors
    ///
    /// [`FilterFault`]; the filter before is then kept, as it is when the payload does not read.
    fn load(&self, payload: &[u8]) -> Result<(), FilterFault> {
        let Ok(filter) = BloomFilter::decode(payload) else {
            return Ok(());
        };
        if filter.is_too_large() {
            return Err(FilterFault::TooLarge);
        }
        self.replace(Some(filter));
        Ok(())
    }

    /// The payload of a `filteradd`.
    ///
    /// # Errors
    ///
    /// [`FilterFault::BadAddition`].
    fn add(&self, payload: &[u8]) -> Result<(), FilterFault> {
        let mut reader = ByteReader::new(payload);
        let Ok(element) = reader.read_length_prefixed_bytes() else {
            return Ok(());
        };
        if element.len() > MAX_SCRIPT_ELEMENT_BYTES {
            return Err(FilterFault::BadAddition);
        }
        self.with(|filter| filter.insert(element))
            .ok_or(FilterFault::BadAddition)
    }

    /// Whether the peer gave one, and did not take it back.
    #[must_use]
    pub fn is_given(&self) -> bool {
        self.with(|_filter| ()).is_some()
    }

    /// Whether `transaction` is told to the peer: any is, without a filter.
    #[must_use]
    pub fn lets_through(&self, txid: &Txid, transaction: &Transaction) -> bool {
        self.with(|filter| filter.is_about(txid, transaction))
            .unwrap_or(true)
    }

    fn replace(&self, filter: Option<BloomFilter>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = filter;
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{OutPoint, Transaction, Txid, write_compact_size};

    use super::{
        BloomFilter, FilterFault, MAX_FILTER_BYTES, MAX_HASH_FUNCTIONS, PeerFilter, UPDATE_ALL,
        UPDATE_KEYS_ONLY,
    };
    use crate::script_forms::MAX_SCRIPT_ELEMENT_BYTES;
    use crate::test_mempool::{TEST_COIN_VALUE_SATS, confirmed_outpoint, spending};

    const NOTHING_ADDED: u8 = 0;
    /// Large enough for a mistake to be out of the question with so few things in it.
    const ROOMY_BYTES: usize = 1_000;
    const HASH_FUNCTIONS: u32 = 10;
    const WATCHED_HASH: [u8; 20] = [0x11; 20];

    /// The payload of a `filterload`.
    fn payload(bytes: &[u8], hash_function_count: u32, tweak: u32, flags: u8) -> Vec<u8> {
        let mut payload = Vec::new();
        write_compact_size(&mut payload, bytes.len() as u64);
        payload.extend_from_slice(bytes);
        payload.extend_from_slice(&hash_function_count.to_le_bytes());
        payload.extend_from_slice(&tweak.to_le_bytes());
        payload.push(flags);
        payload
    }

    fn roomy(flags: u8) -> BloomFilter {
        let payload = payload(&[0; ROOMY_BYTES], HASH_FUNCTIONS, 7, flags);
        BloomFilter::decode(&payload).unwrap()
    }

    fn addition(element: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        write_compact_size(&mut payload, element.len() as u64);
        payload.extend_from_slice(element);
        payload
    }

    /// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`.
    fn paid_to_a_hash(hash: &[u8; 20]) -> Vec<u8> {
        [&[0x76, 0xa9, 20][..], hash, &[0x88, 0xac]].concat()
    }

    /// `<key> OP_CHECKSIG`.
    fn paid_to_a_key(key: &[u8; 33]) -> Vec<u8> {
        [&[33][..], key, &[0xac]].concat()
    }

    fn payment(number: u8, script_pubkey: Vec<u8>) -> (Txid, Transaction) {
        let mut transaction = spending(&[confirmed_outpoint(number)], &[TEST_COIN_VALUE_SATS]);
        transaction.outputs[0].script_pubkey = script_pubkey.into();
        (transaction.txid(), transaction)
    }

    fn spend_of(txid: Txid) -> (Txid, Transaction) {
        let coin = OutPoint {
            txid,
            output_index: 0,
        };
        let transaction = spending(&[coin], &[TEST_COIN_VALUE_SATS]);
        (transaction.txid(), transaction)
    }

    fn hash_of(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
            .collect()
    }

    /// The bytes that every wallet makes of these three things, with these seeds.
    #[test]
    fn passing_a_filter_has_the_bytes_that_others_give_it() {
        let elements = [
            "99108ad8ed9bb6274d3980bab5a85c048f0950c8",
            "b5a2c786d9ef4658287ced5914b37a1b4aa32eee",
            "b9300670b4c5366e95b2699e8b18bc75e5f729c5",
        ]
        .map(hash_of);
        for (tweak, expected) in [(0, [0x61, 0x4e, 0x9b]), (2_147_483_649, [0xce, 0x42, 0x99])] {
            let payload = payload(&[0; 3], 5, tweak, UPDATE_ALL);
            let mut filter = BloomFilter::decode(&payload).unwrap();
            for element in &elements {
                filter.insert(element);
            }
            assert_eq!(filter.bytes, expected);
            for element in &elements {
                assert!(filter.may_contain(element));
            }
        }
    }

    #[test]
    fn neutral_a_payment_of_others_is_not_told() {
        let mut filter = roomy(UPDATE_ALL);
        filter.insert(&WATCHED_HASH);
        let (txid, transaction) = payment(0, paid_to_a_hash(&[0x22; 20]));
        assert!(!filter.is_about(&txid, &transaction));
    }

    /// The payment is found by what its script shows; the next, by the coin of the first, which the wallet never named.
    #[test]
    fn derived_the_coins_found_are_followed_as_the_wallet_asked() {
        let watched_key = [0x02; 33];
        let to_a_hash = payment(0, paid_to_a_hash(&WATCHED_HASH));
        let to_a_key = payment(1, paid_to_a_key(&watched_key));
        for (flags, follows_a_hash, follows_a_key) in [
            (NOTHING_ADDED, false, false),
            (UPDATE_ALL, true, true),
            (UPDATE_KEYS_ONLY, false, true),
        ] {
            let mut filter = roomy(flags);
            filter.insert(&WATCHED_HASH);
            filter.insert(&watched_key);
            for ((txid, transaction), is_followed) in
                [(&to_a_hash, follows_a_hash), (&to_a_key, follows_a_key)]
            {
                assert!(filter.is_about(txid, transaction));
                let (spender_txid, spender) = spend_of(*txid);
                let is_told = filter.is_about(&spender_txid, &spender);
                assert_eq!(is_told, is_followed, "flags {flags}");
            }
        }
    }

    /// The other ways to be found: its own identifier, the coin it spends, and what its input shows.
    #[test]
    fn inverse_a_payment_is_found_by_its_name_and_by_what_it_spends() {
        let (txid, mut transaction) = payment(0, paid_to_a_hash(&[0x22; 20]));
        transaction.inputs[0].script_sig = [&[20][..], &WATCHED_HASH].concat();
        let spent = super::coin_bytes(&transaction.inputs[0].previous_output);
        let name = txid.as_hash().as_bytes().to_vec();
        for element in [name, spent, WATCHED_HASH.to_vec()] {
            let mut filter = roomy(NOTHING_ADDED);
            assert!(!filter.is_about(&txid, &transaction));
            filter.insert(&element);
            assert!(filter.is_about(&txid, &transaction));
        }
    }

    #[test]
    fn breaking_a_filter_past_its_bounds_is_refused_and_the_one_before_kept() {
        let filter = PeerFilter::default();
        let largest = payload(
            &vec![0; MAX_FILTER_BYTES],
            MAX_HASH_FUNCTIONS,
            0,
            UPDATE_ALL,
        );
        assert_eq!(filter.take_message("filterload", &largest), Some(Ok(())));
        for too_large in [
            payload(&vec![0; MAX_FILTER_BYTES + 1], 1, 0, UPDATE_ALL),
            payload(&[0], MAX_HASH_FUNCTIONS + 1, 0, UPDATE_ALL),
        ] {
            let refused = filter.take_message("filterload", &too_large);
            assert_eq!(refused, Some(Err(FilterFault::TooLarge)));
        }
        let kept_bytes = filter.with(|kept| kept.bytes.len());
        assert_eq!(kept_bytes, Some(MAX_FILTER_BYTES));
    }

    #[test]
    fn breaking_an_addition_too_long_or_to_no_filter_is_refused() {
        let filter = PeerFilter::default();
        let refused = Some(Err(FilterFault::BadAddition));
        let longest = addition(&[1; MAX_SCRIPT_ELEMENT_BYTES]);
        assert_eq!(filter.take_message("filteradd", &longest), refused);
        let loaded = payload(&[0; ROOMY_BYTES], HASH_FUNCTIONS, 0, UPDATE_ALL);
        assert_eq!(filter.take_message("filterload", &loaded), Some(Ok(())));
        assert_eq!(filter.take_message("filteradd", &longest), Some(Ok(())));
        let too_long = addition(&[1; MAX_SCRIPT_ELEMENT_BYTES + 1]);
        assert_eq!(filter.take_message("filteradd", &too_long), refused);
    }

    /// A filter without a bit lets everything through, and nothing is divided by its size.
    #[test]
    fn breaking_a_filter_without_a_bit_lets_everything_through() {
        let filter = PeerFilter::default();
        let without_a_bit = payload(&[], 1, 0, UPDATE_ALL);
        assert_eq!(
            filter.take_message("filterload", &without_a_bit),
            Some(Ok(()))
        );
        assert_eq!(
            filter.take_message("filteradd", &addition(&[1])),
            Some(Ok(()))
        );
        let (txid, transaction) = payment(0, paid_to_a_hash(&WATCHED_HASH));
        assert!(filter.lets_through(&txid, &transaction));
    }

    #[test]
    fn inverse_a_filter_taken_back_lets_everything_through_again() {
        let filter = PeerFilter::default();
        let (txid, transaction) = payment(0, paid_to_a_hash(&WATCHED_HASH));
        let loaded = payload(&[0; ROOMY_BYTES], HASH_FUNCTIONS, 0, UPDATE_ALL);
        assert_eq!(filter.take_message("filterload", &loaded), Some(Ok(())));
        assert!(filter.is_given());
        assert!(!filter.lets_through(&txid, &transaction));
        assert_eq!(filter.take_message("filterclear", &[]), Some(Ok(())));
        assert!(!filter.is_given());
        assert!(filter.lets_through(&txid, &transaction));
    }

    #[test]
    fn neutral_a_message_that_does_not_read_or_is_of_something_else_changes_nothing() {
        let filter = PeerFilter::default();
        let whole = payload(&[0; ROOMY_BYTES], HASH_FUNCTIONS, 0, UPDATE_ALL);
        let cut = &whole[..whole.len() - 1];
        assert_eq!(filter.take_message("filterload", cut), Some(Ok(())));
        assert_eq!(filter.take_message("mempool", &whole), None);
        assert!(!filter.is_given());
    }
}
