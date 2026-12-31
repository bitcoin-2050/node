//! The descriptor of an output of a legacy wallet, written from the keys and the scripts that the wallet knows.

use bitcoin2050_miniscript::{Allowed, Flaw, ScriptContext};

use super::legacy_records::LegacyWallet;
use super::ownership::ScriptPlace;
use crate::chain::ChainName;
use crate::rpc::json::hex_string;
use crate::rpc::script_display::{OutputType, descriptor_body, solve, with_descriptor_checksum};
use crate::wallet::descriptor::miniscript::read_known_script;
use crate::wallet::descriptor::{ChecksumRequirement, Descriptor, KeyOrigin, parse};
use crate::wallet::hashes::ripemd160;
use crate::wallet::keys::path::HardenedMarker;
use crate::wallet::keys::{KeyId, PublicKey, key_ids_of_x_only};

/// Beyond this, an output that lists its keys itself is not relayed: its descriptor writes its bytes.
const MOST_KEYS_OF_A_BARE_MULTISIG: usize = 3;

/// An output with its descriptor, read back from its text.
pub(super) struct DescribedOutput {
    pub(super) descriptor: Descriptor,
}

impl LegacyWallet {
    /// The descriptor of `script`: what its keys and what is behind its hashes say of it, its address or its bytes when the wallet
    /// knows no more. `None` for one whose text no descriptor reads, which no wallet can hold.
    pub(super) fn describe(&self, script: &[u8], chain: ChainName) -> Option<DescribedOutput> {
        let known = self.known_text(script, ScriptPlace::Output);
        let body = known.unwrap_or_else(|| text_without_keys(script, chain));
        let text = with_descriptor_checksum(&body);
        let parsed = parse(&text, chain, ChecksumRequirement::Required).ok()?;
        let descriptor = parsed.descriptors.into_iter().next()?;
        Some(DescribedOutput { descriptor })
    }

    /// `None` when the wallet lacks a key or a script of it, or when it has a form that no descriptor has.
    fn known_text(&self, script: &[u8], place: ScriptPlace) -> Option<String> {
        let text = match solve(script) {
            OutputType::PublicKey(key) => format!("pk({})", self.key_text(&key, place)?),
            OutputType::PublicKeyHash(hash) => {
                format!("pkh({})", self.text_of_known_key(&KeyId(hash), place)?)
            }
            OutputType::WitnessV0KeyHash(hash) if place != ScriptPlace::Witness => {
                let key_text = self.text_of_known_key(&KeyId(hash), ScriptPlace::Witness)?;
                format!("wpkh({key_text})")
            }
            OutputType::Multisig { required, keys } => {
                let is_too_long = keys.len() > MOST_KEYS_OF_A_BARE_MULTISIG;
                if place == ScriptPlace::Output && is_too_long {
                    return None;
                }
                let texts: Option<Vec<String>> =
                    keys.iter().map(|key| self.key_text(key, place)).collect();
                format!("multi({required},{})", texts?.join(","))
            }
            OutputType::ScriptHash(hash) if place == ScriptPlace::Output => {
                let behind = self.known_text(self.script(&hash)?, ScriptPlace::Redeem)?;
                format!("sh({behind})")
            }
            OutputType::WitnessV0ScriptHash(program) if place != ScriptPlace::Witness => {
                let witness_script = self.script(&ripemd160(&program))?;
                let simple = self.known_text(witness_script, ScriptPlace::Witness);
                let behind = simple.or_else(|| self.miniscript_text(witness_script))?;
                format!("wsh({behind})")
            }
            OutputType::WitnessV1Taproot(output_key) if place == ScriptPlace::Output => {
                let mut could_be = key_ids_of_x_only(&output_key).into_iter();
                let origin = could_be.find_map(|key_id| self.origin_of(&key_id))?;
                format!("rawtr({}{})", origin_text(&origin), hex_string(&output_key))
            }
            OutputType::NonStandard
            | OutputType::Anchor
            | OutputType::NullData
            | OutputType::WitnessV0KeyHash(_)
            | OutputType::ScriptHash(_)
            | OutputType::WitnessV0ScriptHash(_)
            | OutputType::WitnessV1Taproot(_)
            | OutputType::WitnessUnknown { .. } => return None,
        };
        Some(text)
    }

    /// `None` for a key that no descriptor may have there: a hybrid one, or one that is not compressed behind a witness.
    fn key_text(&self, key: &[u8], place: ScriptPlace) -> Option<String> {
        let public_key = PublicKey::from_slice(key)?;
        if place == ScriptPlace::Witness && !public_key.is_compressed() {
            return None;
        }
        Some(self.with_its_origin(&public_key))
    }

    fn text_of_known_key(&self, key_id: &KeyId, place: ScriptPlace) -> Option<String> {
        self.key_text(&self.public_key(key_id)?.to_bytes(), place)
    }

    /// The key, after where it comes from when the wallet wrote something about it.
    pub(super) fn with_its_origin(&self, public_key: &PublicKey) -> String {
        let key_text = hex_string(&public_key.to_bytes());
        match self.origin_of(&public_key.key_id()) {
            Some(origin) => format!("{}{key_text}", origin_text(&origin)),
            None => key_text,
        }
    }

    /// `script`, behind a P2WSH output, as Miniscript.
    fn miniscript_text(&self, script: &[u8]) -> Option<String> {
        // The program of each key is among the scripts, and no expression: the wallet may have thousands of them.
        if matches!(solve(script), OutputType::WitnessV0KeyHash(_)) {
            return None;
        }
        let expression = read_known_script(script, ScriptContext::WitnessV0, self.keys_by_hash())?;
        let as_written = Allowed::NOTHING.and(Flaw::Unspendable);
        expression.check_allowing(as_written).ok()?;
        let written = expression.map_keys(|key| match PublicKey::from_slice(key) {
            Some(public_key) => self.with_its_origin(&public_key),
            None => hex_string(key),
        });
        Some(written.to_string())
    }
}

fn origin_text(origin: &KeyOrigin) -> String {
    let fingerprint = hex_string(&origin.fingerprint);
    let path = origin.path.to_suffix(HardenedMarker::Letter);
    format!("[{fingerprint}{path}]")
}

/// The address of `script`, or its bytes. The keys that it lists itself were tried before.
fn text_without_keys(script: &[u8], chain: ChainName) -> String {
    match solve(script) {
        OutputType::PublicKey(_) | OutputType::Multisig { .. } => {
            format!("raw({})", hex_string(script))
        }
        _ => descriptor_body(script, chain),
    }
}
