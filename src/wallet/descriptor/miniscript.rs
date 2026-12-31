//! The Miniscript of a descriptor (BIP379): what `wsh()` and the leaves of `tr()` hold when it is none of the simple scripts.

use bitcoin2050_miniscript::{Expression, Flaw, Fragment, Miniscript, ScriptContext};

use super::KeyExpression;
use super::expand::ExpandedOutput;
use crate::script_forms::is_valid_public_key_size;
use crate::wallet::keys::KeyId;

/// An expression whose keys are those of a descriptor.
pub type DescribedMiniscript = Miniscript<KeyExpression>;

/// The bit of a relative lock that counts time, by 512 seconds, and not blocks (BIP68).
const LOCK_IN_TIME: u32 = 1 << 22;
/// The longest relative lock: the bits above it say nothing (BIP68).
const LONGEST_RELATIVE_LOCK: u32 = 0xffff;

/// A key of an expression, to tell those that are there twice: the one of the first position, or its text when it cannot be derived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum KeyIdentity {
    Underived(String),
    Derived(Vec<u8>),
}

/// Why no wallet should pay to `expression`, as nodes say it; its keys are told apart by `identity_of` and written by `text_of`.
pub(super) fn check_with<Key>(
    expression: &Miniscript<Key>,
    identity_of: impl FnMut(&Key) -> KeyIdentity,
    text_of: impl FnMut(&Key) -> String,
) -> Result<(), String> {
    let Err(insane) = expression.map_keys(identity_of).check() else {
        return Ok(());
    };
    let reason = match insane.flaw {
        Flaw::Invalid => "is invalid",
        Flaw::Malleable => "is not sane: malleable witnesses exist",
        Flaw::NoSignature => "is not sane: witnesses without signature exist",
        Flaw::MixedLocks => {
            "is not sane: contains mixes of timelocks expressed in blocks and seconds"
        }
        Flaw::RepeatedKey => "is not sane: contains duplicate public keys",
        Flaw::TooCostly => "is not sane: needs witnesses that may exceed resource limits",
        Flaw::OnlyAPart | Flaw::NotRelayed => "is not sane",
        Flaw::Unspendable => "is not satisfiable",
    };
    let written = expression.map_keys(text_of);
    let part = written
        .expression(insane.place)
        .map(|part| part.to_string());
    Err(format!("{} {reason}", part.unwrap_or_default()))
}

/// What is said to who imports `expression` of its relative locks: the network reads only the low bits of one, and one that is longer opens
/// before it seems to.
pub(super) fn warnings_of(expression: &DescribedMiniscript) -> Vec<String> {
    let locks = expression
        .expressions()
        .filter(|part| part.fragment() == Fragment::Older)
        .map(Expression::number);
    let too_long = locks.filter(|lock| lock & !LOCK_IN_TIME > LONGEST_RELATIVE_LOCK);
    too_long
        .map(|lock| {
            if lock & LOCK_IN_TIME != 0 {
                format!(
                    "time-based relative locktime: older({lock}) > (65535 * 512) seconds is unsafe"
                )
            } else {
                format!("height-based relative locktime: older({lock}) > 65535 blocks is unsafe")
            }
        })
        .collect()
}

/// The expression that `script` is, its keys as the script has them; one that is hidden behind its hash is whole, as `expanded` has it.
pub(crate) fn read_known_script(
    script: &[u8],
    context: ScriptContext,
    expanded: &ExpandedOutput,
) -> Option<Miniscript<Vec<u8>>> {
    let key_of_hash = |hash: &[u8; 20]| {
        let (key, _) = expanded.keys.get(&KeyId(*hash))?;
        Some(key.to_bytes())
    };
    // What stands in the place of a key may be no key: nobody could read a descriptor written with it.
    let key_in_script = |bytes: &[u8]| {
        let is_key = context == ScriptContext::Tapscript || is_valid_public_key_size(bytes);
        is_key.then(|| bytes.to_vec())
    };
    // Any script may be asked for here, and most are no Miniscript.
    Miniscript::from_script(script, context, key_in_script, key_of_hash).ok()
}

#[cfg(test)]
#[path = "miniscript_tests.rs"]
mod miniscript_tests;
