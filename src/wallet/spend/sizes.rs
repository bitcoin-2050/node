//! The size of a transaction once signed, before it is signed.

use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionOutput};

use super::preselected::InputSize;
use super::selection::WEIGHT_UNITS_PER_VIRTUAL_BYTE;
use crate::rpc::script_display::{OutputType as ScriptType, solve};

/// An ECDSA signature with a low R, and its hash type byte.
pub(super) const LOW_R_SIGNATURE_BYTES: i64 = 71;
/// A compressed public key.
const COMPRESSED_KEY_BYTES: i64 = 33;
/// A key-path Schnorr signature with a hash type byte, at most (`TRDescriptor` 65).
const SCHNORR_SIGNATURE_BYTES: i64 = 65;
/// The `wpkh` script inside a `sh(wpkh)` output: version, push, 20-byte hash.
const WITNESS_KEY_HASH_SCRIPT_BYTES: i64 = 22;
/// An input's outpoint and sequence: 32-byte txid, 4-byte index, 4-byte sequence.
const INPUT_FIXED_BYTES: i64 = 32 + 4 + 4;
/// A transaction's version and lock time.
const VERSION_AND_LOCK_TIME_BYTES: i64 = 4 + 4;
/// The segwit marker and flag, in weight units.
const SEGWIT_MARKER_WEIGHT: i64 = 2;

/// The groups coin selection keeps apart, in the order (`OutputType`'s values, which key the map).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoinGroup {
    /// P2PKH.
    Legacy,
    /// P2SH-P2WPKH and P2SH-P2WSH.
    P2shSegwit,
    /// P2WPKH and P2WSH.
    Bech32,
    /// P2TR.
    Bech32m,
    /// Every other script: `pk`, bare multisig, and P2SH around a legacy script.
    Unknown,
}

/// The spend of a script other than the four the wallet makes addresses of: an imported
/// descriptor's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScriptSpend {
    /// Its satisfaction's weight.
    pub satisfaction_weight: i64,
    /// Its satisfaction's element count.
    pub satisfaction_elements: i64,
    /// Its group in coin selection.
    pub group: CoinGroup,
}

/// The kinds of output the node's wallets spend: their own descriptors' single-key forms, and any
/// other script of an imported descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendKind {
    /// `pkh(KEY)`.
    PublicKeyHash,
    /// `sh(wpkh(KEY))`.
    NestedWitnessKeyHash,
    /// `wpkh(KEY)`.
    WitnessKeyHash,
    /// `tr(KEY)` spent by its key.
    TaprootKey,
    /// Any other script the wallet can satisfy.
    Script(ScriptSpend),
}

impl SpendKind {
    /// The kind of an address the wallet makes, from its template: a P2SH address it makes is
    /// always `sh(wpkh)`. `None` for a template it never makes.
    #[must_use]
    pub fn of_script(script_pubkey: &[u8]) -> Option<SpendKind> {
        match solve(script_pubkey) {
            ScriptType::PublicKeyHash(_) => Some(SpendKind::PublicKeyHash),
            ScriptType::ScriptHash(_) => Some(SpendKind::NestedWitnessKeyHash),
            ScriptType::WitnessV0KeyHash(_) => Some(SpendKind::WitnessKeyHash),
            ScriptType::WitnessV1Taproot(_) => Some(SpendKind::TaprootKey),
            ScriptType::NonStandard
            | ScriptType::Anchor
            | ScriptType::PublicKey(_)
            | ScriptType::Multisig { .. }
            | ScriptType::NullData
            | ScriptType::WitnessV0ScriptHash(_)
            | ScriptType::WitnessUnknown { .. } => None,
        }
    }

    /// Its group in coin selection.
    #[must_use]
    pub const fn group(self) -> CoinGroup {
        match self {
            SpendKind::PublicKeyHash => CoinGroup::Legacy,
            SpendKind::NestedWitnessKeyHash => CoinGroup::P2shSegwit,
            SpendKind::WitnessKeyHash => CoinGroup::Bech32,
            SpendKind::TaprootKey => CoinGroup::Bech32m,
            SpendKind::Script(script_spend) => script_spend.group,
        }
    }

    /// Whether the spend is witnessed (an output type other than legacy).
    #[must_use]
    pub const fn is_segwit(self) -> bool {
        match self.group() {
            CoinGroup::P2shSegwit | CoinGroup::Bech32 | CoinGroup::Bech32m => true,
            CoinGroup::Legacy | CoinGroup::Unknown => false,
        }
    }

    /// The satisfaction's weight: script-signature bytes count four times, witness bytes once.
    #[must_use]
    pub const fn satisfaction_weight(self) -> i64 {
        let key_hash_satisfaction_bytes = 1 + LOW_R_SIGNATURE_BYTES + 1 + COMPRESSED_KEY_BYTES;
        match self {
            SpendKind::PublicKeyHash => key_hash_satisfaction_bytes * WEIGHT_UNITS_PER_VIRTUAL_BYTE,
            SpendKind::NestedWitnessKeyHash => {
                (1 + WITNESS_KEY_HASH_SCRIPT_BYTES) * WEIGHT_UNITS_PER_VIRTUAL_BYTE
                    + key_hash_satisfaction_bytes
            }
            SpendKind::WitnessKeyHash => key_hash_satisfaction_bytes,
            SpendKind::TaprootKey => 1 + SCHNORR_SIGNATURE_BYTES,
            SpendKind::Script(script_spend) => script_spend.satisfaction_weight,
        }
    }

    /// The witness stack's element count.
    #[must_use]
    pub const fn satisfaction_elements(self) -> i64 {
        match self {
            SpendKind::PublicKeyHash | SpendKind::WitnessKeyHash => 2,
            SpendKind::NestedWitnessKeyHash => 3,
            SpendKind::TaprootKey => 1,
            SpendKind::Script(script_spend) => script_spend.satisfaction_elements,
        }
    }

    /// The input's weight once signed: outpoint, sequence and script-signature length, the witness
    /// stack's count when the transaction has a witness, and the satisfaction.
    #[must_use]
    pub fn input_weight(self, transaction_is_segwit: bool) -> i64 {
        let satisfaction_weight = self.satisfaction_weight();
        let script_sig_length_bytes = if self.is_segwit() {
            1
        } else {
            compact_size_bytes(satisfaction_weight / WEIGHT_UNITS_PER_VIRTUAL_BYTE)
        };
        let witness_count_bytes = if self.is_segwit() {
            compact_size_bytes(self.satisfaction_elements())
        } else {
            // A legacy input of a witnessed transaction still has an empty witness count.
            i64::from(transaction_is_segwit)
        };
        (INPUT_FIXED_BYTES + script_sig_length_bytes) * WEIGHT_UNITS_PER_VIRTUAL_BYTE
            + witness_count_bytes
            + satisfaction_weight
    }

    /// The input's virtual size once signed, counted in a witnessed transaction, as coin selection
    /// prices it.
    #[must_use]
    pub fn input_vbytes(self) -> i64 {
        virtual_size(self.input_weight(true))
    }
}

#[must_use]
pub const fn compact_size_bytes(value: i64) -> i64 {
    if value < 253 {
        1
    } else if value <= 0xffff {
        3
    } else if value <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// The virtual size of `weight`.
#[must_use]
pub const fn virtual_size(weight: i64) -> i64 {
    (weight + WEIGHT_UNITS_PER_VIRTUAL_BYTE - 1) / WEIGHT_UNITS_PER_VIRTUAL_BYTE
}

/// The serialized size of `output`.
#[must_use]
pub fn output_size_bytes(output: &TransactionOutput) -> i64 {
    let script_bytes = i64::try_from(output.script_pubkey.len()).unwrap_or(i64::MAX);
    8_i64
        .saturating_add(compact_size_bytes(script_bytes))
        .saturating_add(script_bytes)
}

/// A transaction's virtual size and weight once signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedSize {
    /// Its virtual size.
    pub vbytes: i64,
    pub weight: i64,
}

/// The size of `transaction` once each input, spending an output of the kind in `spent_kinds` (in
/// input order), is signed.
#[must_use]
pub fn signed_size(transaction: &Transaction, spent_kinds: &[SpendKind]) -> SignedSize {
    let input_count = i64::try_from(transaction.inputs.len()).unwrap_or(i64::MAX);
    let output_count = i64::try_from(transaction.outputs.len()).unwrap_or(i64::MAX);
    let mut weight = (VERSION_AND_LOCK_TIME_BYTES
        + compact_size_bytes(input_count)
        + compact_size_bytes(output_count))
        * WEIGHT_UNITS_PER_VIRTUAL_BYTE;
    let is_segwit = spent_kinds.iter().any(|kind| kind.is_segwit());
    if is_segwit {
        weight += SEGWIT_MARKER_WEIGHT;
    }
    for output in &transaction.outputs {
        weight = weight.saturating_add(output_size_bytes(output) * WEIGHT_UNITS_PER_VIRTUAL_BYTE);
    }
    for kind in spent_kinds {
        weight = weight.saturating_add(kind.input_weight(is_segwit));
    }
    SignedSize {
        vbytes: virtual_size(weight),
        weight,
    }
}

/// [`signed_size`] with inputs whose weight may be given instead of known; `None` when nothing tells
/// the size of one.
#[must_use]
pub fn signed_size_of(transaction: &Transaction, inputs: &[InputSize]) -> Option<SignedSize> {
    let is_segwit = inputs.iter().any(|input| input.is_segwit());
    let without_inputs = signed_size(transaction, &[]);
    let mut weight = without_inputs.weight;
    if is_segwit {
        weight = weight.saturating_add(SEGWIT_MARKER_WEIGHT);
    }
    for input in inputs {
        weight = weight.saturating_add(input.weight_in(is_segwit)?);
    }
    Some(SignedSize {
        vbytes: virtual_size(weight),
        weight,
    })
}

/// A transaction's actual weight, signed.
#[must_use]
pub fn transaction_weight(transaction: &Transaction) -> i64 {
    let stripped = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let total = transaction.encoded_size_bytes(TransactionEncoding::WithWitness);
    let stripped = i64::try_from(stripped).unwrap_or(i64::MAX);
    let total = i64::try_from(total).unwrap_or(i64::MAX);
    stripped
        .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE - 1)
        .saturating_add(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_each_kind_has_the_signed_input_size() {
        assert_eq!(SpendKind::PublicKeyHash.input_vbytes(), 148);
        assert_eq!(SpendKind::NestedWitnessKeyHash.input_vbytes(), 91);
        assert_eq!(SpendKind::WitnessKeyHash.input_vbytes(), 68);
        assert_eq!(SpendKind::TaprootKey.input_vbytes(), 58);
    }

    #[test]
    fn breaking_a_script_the_wallet_never_makes_has_no_kind() {
        let bare_multisig = [0x51, 0x21, 0x02];

        assert_eq!(SpendKind::of_script(&bare_multisig), None);
        assert_eq!(SpendKind::of_script(&[]), None);
    }

    #[test]
    fn neutral_a_legacy_input_weighs_one_more_unit_only_in_a_witnessed_transaction() {
        assert_eq!(
            SpendKind::PublicKeyHash.input_weight(true),
            SpendKind::PublicKeyHash.input_weight(false) + 1
        );
        assert_eq!(
            SpendKind::WitnessKeyHash.input_weight(true),
            SpendKind::WitnessKeyHash.input_weight(false)
        );
    }

    #[test]
    fn inverse_a_kind_is_found_back_from_the_script_it_spends() {
        let mut witness_key_hash = vec![0x00, 0x14];
        witness_key_hash.extend_from_slice(&[7; 20]);
        let mut taproot = vec![0x51, 0x20];
        taproot.extend_from_slice(&[7; 32]);

        assert_eq!(
            SpendKind::of_script(&witness_key_hash),
            Some(SpendKind::WitnessKeyHash)
        );
        assert_eq!(SpendKind::of_script(&taproot), Some(SpendKind::TaprootKey));
    }

    #[test]
    fn derived_compact_sizes_follow_the_serialization_thresholds() {
        assert_eq!(compact_size_bytes(252), 1);
        assert_eq!(compact_size_bytes(253), 3);
        assert_eq!(compact_size_bytes(0x1_0000), 5);
        assert_eq!(compact_size_bytes(0x1_0000_0000), 9);
        assert_eq!(virtual_size(271), 68);
    }
}
