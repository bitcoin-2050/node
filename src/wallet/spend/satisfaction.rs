//! How a coin of the wallet is spent, from the scripts behind it, for the size of a transaction
//! before it is signed.

use bitcoin2050_miniscript::ScriptContext;

use super::selection::WEIGHT_UNITS_PER_VIRTUAL_BYTE;
use super::sizes::{CoinGroup, LOW_R_SIGNATURE_BYTES, ScriptSpend, SpendKind, compact_size_bytes};
use crate::rpc::script_display::{OutputType as ScriptType, solve};
use crate::wallet::descriptor::expand::ExpandedOutput;
use crate::wallet::descriptor::miniscript::read_known_script;
use crate::wallet::descriptor::{Descriptor, KeySource, ScriptExpression};
use crate::wallet::hashes::ripemd160;
use crate::wallet::keys::KeyId;
use crate::wallet::model::{Wallet, WalletFlags};

/// A push's length byte, before a signature, a key or a script of at most 75 bytes.
const PUSH_LENGTH_BYTES: i64 = 1;
/// A P2WSH output script, pushed in the script signature of a `sh(wsh())`.
const WITNESS_SCRIPT_HASH_SCRIPT_BYTES: i64 = 34;

/// What satisfies a script: its bytes with their lengths and how many elements they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Satisfaction {
    size_bytes: i64,
    elements: i64,
}

/// How large the ECDSA signatures of an input are counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignatureSize {
    /// The wallet's own, whose first number is always short.
    LowR,
    /// The largest there is: someone else signs.
    Largest,
}

impl SignatureSize {
    const fn bytes(self) -> i64 {
        match self {
            SignatureSize::LowR => LOW_R_SIGNATURE_BYTES,
            SignatureSize::Largest => LOW_R_SIGNATURE_BYTES + 1,
        }
    }
}

/// How a coin of `script_pubkey` is spent with the keys and scripts of `expanded`; `None` when they
/// do not say.
pub(crate) fn spend_kind_with(
    script_pubkey: &[u8],
    expanded: &ExpandedOutput,
    signature: SignatureSize,
) -> Option<SpendKind> {
    if !names_a_known_key(script_pubkey, expanded) {
        return None;
    }
    kind_of_script(script_pubkey, expanded, signature)
}

/// Whether the key that `script` pays to is known, where it pays to one. A taproot output names its own,
/// which can sign for it whatever else it holds.
fn names_a_known_key(script: &[u8], expanded: &ExpandedOutput) -> bool {
    match solve(script) {
        ScriptType::WitnessV0KeyHash(key_hash) => expanded.keys.contains_key(&KeyId(key_hash)),
        ScriptType::WitnessV1Taproot(output_key) => {
            secp256k1::XOnlyPublicKey::from_byte_array(output_key).is_ok()
        }
        ScriptType::ScriptHash(script_hash) => {
            // Any other redeem script is looked into when it is measured.
            let redeem_script = expanded.scripts.get(&script_hash);
            redeem_script.is_none_or(|behind| match solve(behind) {
                ScriptType::WitnessV0KeyHash(key_hash) => {
                    expanded.keys.contains_key(&KeyId(key_hash))
                }
                _ => true,
            })
        }
        _ => true,
    }
}

impl Wallet {
    /// How the wallet spends a coin of `script_pubkey`; `None` when it is not solvable.
    #[must_use]
    pub fn spend_kind_of(&self, script_pubkey: &[u8]) -> Option<SpendKind> {
        let signature = self.signature_size();
        for manager in self.managers_of(script_pubkey) {
            if let Some(kind) = kind_of_every_script(manager.descriptor()) {
                return Some(with_signature(kind, signature));
            }
            let Some(position) = manager.position_of(script_pubkey) else {
                continue;
            };
            let Ok(expanded) = manager.expand_from_cache(position) else {
                continue;
            };
            let kind = kind_of_script(script_pubkey, &expanded, signature);
            if let Some(kind) = kind {
                return Some(kind);
            }
        }
        None
    }

    /// The size its inputs' signatures are counted: a wallet that only watches does not know who
    /// will sign.
    fn signature_size(&self) -> SignatureSize {
        if self.flags().has(WalletFlags::DISABLE_PRIVATE_KEYS) {
            SignatureSize::Largest
        } else {
            SignatureSize::LowR
        }
    }
}

/// The kind of every script of a single-key descriptor, known without deriving one: a key derived
/// by BIP32 is always compressed.
fn kind_of_every_script(descriptor: &Descriptor) -> Option<SpendKind> {
    match descriptor.root() {
        ScriptExpression::Wpkh(_) => Some(SpendKind::WitnessKeyHash),
        ScriptExpression::Taproot { .. } | ScriptExpression::RawTr(_) => {
            Some(SpendKind::TaprootKey)
        }
        ScriptExpression::Pkh(key) if matches!(key.source, KeySource::Extended { .. }) => {
            Some(SpendKind::PublicKeyHash)
        }
        ScriptExpression::ScriptHash(inner)
            if matches!(inner.as_ref(), ScriptExpression::Wpkh(_)) =>
        {
            Some(SpendKind::NestedWitnessKeyHash)
        }
        ScriptExpression::Pkh(_)
        | ScriptExpression::ScriptHash(_)
        | ScriptExpression::PublicKey(_)
        | ScriptExpression::Combo(_)
        | ScriptExpression::Multi { .. }
        | ScriptExpression::MultiA { .. }
        | ScriptExpression::Miniscript(_)
        | ScriptExpression::Wsh(_)
        | ScriptExpression::Unused(_)
        | ScriptExpression::Addr(_)
        | ScriptExpression::Raw(_) => None,
    }
}

/// The kind of `script_pubkey`, whose keys and inner scripts are in `expanded`.
fn kind_of_script(
    script_pubkey: &[u8],
    expanded: &ExpandedOutput,
    signature: SignatureSize,
) -> Option<SpendKind> {
    match solve(script_pubkey) {
        ScriptType::WitnessV0KeyHash(_) => {
            Some(with_signature(SpendKind::WitnessKeyHash, signature))
        }
        ScriptType::WitnessV1Taproot(_) => Some(SpendKind::TaprootKey),
        ScriptType::WitnessV0ScriptHash(program) => {
            let satisfaction = witness_script_satisfaction(&program, expanded, signature)?;
            Some(SpendKind::Script(ScriptSpend {
                satisfaction_weight: satisfaction.size_bytes,
                satisfaction_elements: satisfaction.elements,
                group: CoinGroup::Bech32,
            }))
        }
        ScriptType::ScriptHash(script_hash) => {
            let redeem_script = expanded.scripts.get(&script_hash)?;
            kind_of_redeem_script(redeem_script, expanded, signature)
        }
        ScriptType::PublicKey(_) | ScriptType::PublicKeyHash(_) | ScriptType::Multisig { .. } => {
            let satisfaction = script_satisfaction(script_pubkey, expanded, signature)?;
            Some(SpendKind::Script(ScriptSpend {
                satisfaction_weight: satisfaction.size_bytes * WEIGHT_UNITS_PER_VIRTUAL_BYTE,
                satisfaction_elements: satisfaction.elements,
                group: legacy_group_of(script_pubkey),
            }))
        }
        ScriptType::NonStandard
        | ScriptType::Anchor
        | ScriptType::NullData
        | ScriptType::WitnessUnknown { .. } => None,
    }
}

/// `kind`, spent by one key of the wallet, with its signature of the size asked.
fn with_signature(kind: SpendKind, signature: SignatureSize) -> SpendKind {
    let weight_per_byte = match (signature, kind) {
        (SignatureSize::LowR, _) | (_, SpendKind::TaprootKey | SpendKind::Script(_)) => {
            return kind;
        }
        (SignatureSize::Largest, SpendKind::PublicKeyHash) => WEIGHT_UNITS_PER_VIRTUAL_BYTE,
        (SignatureSize::Largest, SpendKind::WitnessKeyHash | SpendKind::NestedWitnessKeyHash) => 1,
    };
    SpendKind::Script(ScriptSpend {
        satisfaction_weight: kind.satisfaction_weight().saturating_add(weight_per_byte),
        satisfaction_elements: kind.satisfaction_elements(),
        group: kind.group(),
    })
}

/// The kind of a P2SH output of `redeem_script`, whose push is never witness data.
fn kind_of_redeem_script(
    redeem_script: &[u8],
    expanded: &ExpandedOutput,
    signature: SignatureSize,
) -> Option<SpendKind> {
    let script_type = solve(redeem_script);
    if matches!(script_type, ScriptType::WitnessV0KeyHash(_)) {
        return Some(with_signature(SpendKind::NestedWitnessKeyHash, signature));
    }
    if let ScriptType::WitnessV0ScriptHash(program) = script_type {
        let satisfaction = witness_script_satisfaction(&program, expanded, signature)?;
        let push_weight =
            (PUSH_LENGTH_BYTES + WITNESS_SCRIPT_HASH_SCRIPT_BYTES) * WEIGHT_UNITS_PER_VIRTUAL_BYTE;
        return Some(SpendKind::Script(ScriptSpend {
            satisfaction_weight: push_weight.saturating_add(satisfaction.size_bytes),
            satisfaction_elements: satisfaction.elements.saturating_add(1),
            group: CoinGroup::P2shSegwit,
        }));
    }
    let satisfaction = script_satisfaction(redeem_script, expanded, signature)?;
    let pushed_bytes = PUSH_LENGTH_BYTES.saturating_add(length_of(redeem_script));
    Some(SpendKind::Script(ScriptSpend {
        satisfaction_weight: pushed_bytes
            .saturating_add(satisfaction.size_bytes)
            .saturating_mul(WEIGHT_UNITS_PER_VIRTUAL_BYTE),
        satisfaction_elements: satisfaction.elements.saturating_add(1),
        group: legacy_group_of(redeem_script),
    }))
}

/// The group the node gives a legacy script.
fn legacy_group_of(script: &[u8]) -> CoinGroup {
    match solve(script) {
        ScriptType::PublicKeyHash(_) => CoinGroup::Legacy,
        ScriptType::PublicKey(_)
        | ScriptType::Multisig { .. }
        | ScriptType::ScriptHash(_)
        | ScriptType::NonStandard
        | ScriptType::Anchor
        | ScriptType::NullData
        | ScriptType::WitnessV0KeyHash(_)
        | ScriptType::WitnessV0ScriptHash(_)
        | ScriptType::WitnessV1Taproot(_)
        | ScriptType::WitnessUnknown { .. } => CoinGroup::Unknown,
    }
}

/// What satisfies the P2WSH output of `program`: its witness script, and what satisfies it.
fn witness_script_satisfaction(
    program: &[u8; 32],
    expanded: &ExpandedOutput,
    signature: SignatureSize,
) -> Option<Satisfaction> {
    // The node finds it by the HASH160 of the script.
    let witness_script = expanded.scripts.get(&ripemd160(program))?;
    let inner = script_satisfaction(witness_script, expanded, signature)
        .or_else(|| miniscript_satisfaction(witness_script, expanded))?;
    let script_bytes = length_of(witness_script);
    Some(Satisfaction {
        size_bytes: compact_size_bytes(script_bytes)
            .saturating_add(script_bytes)
            .saturating_add(inner.size_bytes),
        elements: inner.elements.saturating_add(1),
    })
}

/// What satisfies a script that holds no other.
fn script_satisfaction(
    script: &[u8],
    expanded: &ExpandedOutput,
    signature: SignatureSize,
) -> Option<Satisfaction> {
    let signature_bytes = PUSH_LENGTH_BYTES + signature.bytes();
    match solve(script) {
        ScriptType::PublicKey(_) => Some(Satisfaction {
            size_bytes: signature_bytes,
            elements: 1,
        }),
        ScriptType::PublicKeyHash(key_hash) => {
            let (public_key, _) = expanded.keys.get(&KeyId(key_hash))?;
            let key_bytes = length_of(&public_key.to_bytes());
            Some(Satisfaction {
                size_bytes: signature_bytes + PUSH_LENGTH_BYTES + key_bytes,
                elements: 2,
            })
        }
        ScriptType::Multisig { required, .. } => {
            let signature_count = i64::from(required);
            // The empty element `OP_CHECKMULTISIG` takes by mistake comes first.
            Some(Satisfaction {
                size_bytes: 1 + signature_bytes * signature_count,
                elements: 1 + signature_count,
            })
        }
        ScriptType::NonStandard
        | ScriptType::Anchor
        | ScriptType::NullData
        | ScriptType::ScriptHash(_)
        | ScriptType::WitnessV0KeyHash(_)
        | ScriptType::WitnessV0ScriptHash(_)
        | ScriptType::WitnessV1Taproot(_)
        | ScriptType::WitnessUnknown { .. } => None,
    }
}

/// What satisfies a witness script of Miniscript at most. Its signatures are counted as large as can be, whoever signs, as other nodes do.
fn miniscript_satisfaction(script: &[u8], expanded: &ExpandedOutput) -> Option<Satisfaction> {
    let expression = read_known_script(script, ScriptContext::WitnessV0, expanded)?;
    let costs = expression.costs()?;
    Some(Satisfaction {
        size_bytes: i64::from(costs.witness_bytes),
        elements: i64::from(costs.witness_elements),
    })
}

fn length_of(bytes: &[u8]) -> i64 {
    i64::try_from(bytes.len()).unwrap_or(i64::MAX)
}
