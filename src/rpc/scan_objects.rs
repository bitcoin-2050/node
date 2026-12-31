//! The scripts a caller looks for: descriptors, alone or with the positions to look at.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::params::type_error;
use super::protocol::{RpcError, RpcErrorCode};
use super::script_display::infer_descriptor;
use crate::chain::ChainName;
use crate::wallet::descriptor::expand::{ExpandError, ExpandedOutput, PrivateParents};
use crate::wallet::descriptor::infer::infer_descriptor as infer_with_keys;
use crate::wallet::descriptor::{
    ChecksumRequirement, Descriptor, DescriptorCache, SigningKeys, parse,
};
use crate::wallet::rpc::descriptors::parse_descriptor_range;

/// The positions looked at in a ranged descriptor, both included, unless the caller says which.
const DEFAULT_POSITIONS: (i64, i64) = (0, 1_000);

/// The scripts looked for, each with the descriptor it is shown as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WatchedScripts {
    descriptors: HashMap<Vec<u8>, String>,
}

impl WatchedScripts {
    /// The scripts of every object of `scan_objects`.
    ///
    /// # Errors
    ///
    /// [`RpcError`]: an object that is no descriptor, or a script that needs a private key.
    pub(crate) fn of_objects(
        scan_objects: &[Value],
        chain: ChainName,
    ) -> Result<WatchedScripts, RpcError> {
        let mut watched = WatchedScripts::default();
        for scan_object in scan_objects {
            watched.add_object(scan_object, chain)?;
        }
        Ok(watched)
    }

    /// Whether `script` is looked for.
    pub(crate) fn contains(&self, script: &[u8]) -> bool {
        self.descriptors.contains_key(script)
    }

    /// The descriptor `script` is shown as, when it is looked for.
    pub(crate) fn descriptor_of(&self, script: &[u8]) -> Option<&str> {
        self.descriptors.get(script).map(String::as_str)
    }

    /// Every script looked for, for the one who holds the coins.
    pub(crate) fn to_set(&self) -> HashSet<Vec<u8>> {
        self.descriptors.keys().cloned().collect()
    }

    /// Every script looked for, in no order.
    pub(crate) fn scripts(&self) -> impl Iterator<Item = &[u8]> {
        self.descriptors.keys().map(Vec::as_slice)
    }

    fn add_object(&mut self, scan_object: &Value, chain: ChainName) -> Result<(), RpcError> {
        for_each_position(scan_object, chain, |derived| {
            for script in &derived.expanded.script_pubkeys {
                let shown = infer_with_keys(script, &derived.expanded)
                    .unwrap_or_else(|| infer_descriptor(script, chain));
                self.descriptors.entry(script.clone()).or_insert(shown);
            }
        })
    }
}

/// One position of a descriptor.
pub(crate) struct DerivedPosition<'object> {
    range: &'object DescriptorRange<'object>,
    position: u32,
    pub(crate) expanded: ExpandedOutput,
}

impl DerivedPosition<'_> {
    /// The private keys at this position, from those written in the descriptor's text.
    ///
    /// # Errors
    ///
    /// Those of [`Descriptor::private_keys_at`].
    pub(crate) fn private_keys(&self) -> Result<SigningKeys, ExpandError> {
        let DescriptorRange {
            descriptor, keys, ..
        } = self.range;
        let parents = self
            .range
            .private_parents
            .get_or_init(|| descriptor.private_parents(keys));
        parents
            .as_ref()
            .map_err(|error| *error)?
            .keys_at(self.position)
    }
}

/// A descriptor looked at from one position to the next, and what is the same at all of them: derived again
/// from the root of its keys each time, a thousand positions would take five thousand derivations.
struct DescriptorRange<'object> {
    descriptor: &'object Descriptor,
    keys: &'object SigningKeys,
    cache: DescriptorCache,
    private_parents: OnceCell<Result<PrivateParents, ExpandError>>,
}

impl DescriptorRange<'_> {
    fn expand(&mut self, position: u32) -> Result<ExpandedOutput, ExpandError> {
        if let Ok((expanded, _nothing_new)) =
            self.descriptor.expand(position, None, Some(&self.cache))
        {
            return Ok(expanded);
        }
        let (expanded, written) = self.descriptor.expand(position, Some(self.keys), None)?;
        // The keys of a hardened range serve one position: only the last ones are kept.
        self.cache = written;
        Ok(expanded)
    }
}

/// Gives `visit` each position of the descriptor that `scan_object` names.
///
/// # Errors
///
/// [`RpcError`]: an object that is no descriptor, or a script that needs a private key.
pub(crate) fn for_each_position(
    scan_object: &Value,
    chain: ChainName,
    mut visit: impl FnMut(DerivedPosition<'_>),
) -> Result<(), RpcError> {
    let (text, asked_positions) = descriptor_and_positions(scan_object)?;
    let parsed = parse(text, chain, ChecksumRequirement::Optional)
        .map_err(|error| RpcError::repeating(RpcErrorCode::InvalidAddressOrKey, error.message))?;
    let is_range = parsed.descriptors.first().is_some_and(Descriptor::is_range);
    let (first, last) = if is_range { asked_positions } else { (0, 0) };
    let not_derived = || {
        let message = format!("Cannot derive script without private keys: '{text}'");
        RpcError::new(RpcErrorCode::InvalidAddressOrKey, &message)
    };
    let ranges = parsed.descriptors.iter().map(|descriptor| DescriptorRange {
        descriptor,
        keys: &parsed.keys,
        cache: DescriptorCache::default(),
        private_parents: OnceCell::new(),
    });
    let mut ranges: Vec<DescriptorRange<'_>> = ranges.collect();
    for position in first..=last {
        let position = u32::try_from(position).map_err(|_out_of_range| not_derived())?;
        for range in &mut ranges {
            let expanded = range
                .expand(position)
                .map_err(|_not_derived| not_derived())?;
            visit(DerivedPosition {
                range,
                position,
                expanded,
            });
        }
    }
    Ok(())
}

/// The descriptor `scan_object` names, and the positions to look at.
fn descriptor_and_positions(scan_object: &Value) -> Result<(&str, (i64, i64)), RpcError> {
    let members = match scan_object {
        Value::String(text) => return Ok((text, DEFAULT_POSITIONS)),
        Value::Object(members) => members,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Scan object needs to be either a string or an object",
            ));
        }
    };
    let text = match members.get("desc") {
        Some(Value::String(text)) => text,
        None | Some(Value::Null) => {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParameter,
                "Descriptor needs to be provided in scan object",
            ));
        }
        Some(other) => return Err(type_error(other, "string")),
    };
    let positions = match members.get("range") {
        None | Some(Value::Null) => DEFAULT_POSITIONS,
        Some(range) => parse_descriptor_range(range)?,
    };
    Ok((text, positions))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::rpc::json::decode_hex;
    use crate::wallet::keys::extended::{CHILDREN_DERIVED, ExtendedPrivateKey};

    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    /// BIP32's first test vector, its master key as a test chain writes it.
    const RANGED: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)";

    fn watched(scan_objects: &Value) -> Result<WatchedScripts, RpcError> {
        WatchedScripts::of_objects(scan_objects.as_array().unwrap(), ChainName::Regtest)
    }

    fn refusal(scan_object: &Value) -> RpcError {
        watched(&json!([scan_object])).unwrap_err()
    }

    #[test]
    fn passing_a_key_gives_its_four_scripts_with_their_descriptors() {
        let scripts = watched(&json!([format!("combo({KEY})")])).unwrap();

        assert_eq!(scripts.scripts().count(), 4);
        let pay_to_witness = decode_hex("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let shown = scripts.descriptor_of(&pay_to_witness).unwrap();
        assert!(
            shown.starts_with(&format!("wpkh([751e76e8]{KEY})#")),
            "{shown}"
        );
    }

    #[test]
    fn breaking_what_is_no_descriptor_is_refused_with_its_reason() {
        let invalid = |message| RpcError::new(RpcErrorCode::InvalidParameter, message);
        assert_eq!(
            refusal(&json!(5)),
            invalid("Scan object needs to be either a string or an object")
        );
        assert_eq!(
            refusal(&json!({"range": 5})),
            invalid("Descriptor needs to be provided in scan object")
        );
        assert_eq!(
            refusal(&json!({"desc": RANGED, "range": [5, 2]})),
            invalid("Range specified as [begin,end] must not have begin after end")
        );
        assert_eq!(
            refusal(&json!("nonsense")).code,
            RpcErrorCode::InvalidAddressOrKey
        );
    }

    #[test]
    fn neutral_a_range_changes_nothing_for_a_descriptor_without_positions() {
        let alone = watched(&json!([format!("pkh({KEY})")])).unwrap();
        let with_a_range =
            watched(&json!([{"desc": format!("pkh({KEY})"), "range": [3, 900]}])).unwrap();

        assert_eq!(with_a_range, alone);
        assert_eq!(alone.scripts().count(), 1);
    }

    /// The other way: a script nobody asked for is not looked for.
    #[test]
    fn inverse_a_script_that_was_not_asked_is_not_watched() {
        let scripts = watched(&json!(["raw(51)"])).unwrap();

        assert!(scripts.contains(&[0x51]));
        assert!(!scripts.contains(&[0x52]));
        assert_eq!(scripts.descriptor_of(&[0x52]), None);
    }

    #[test]
    fn derived_a_ranged_descriptor_has_a_script_for_each_position() {
        let by_default = watched(&json!([RANGED])).unwrap();
        let three = watched(&json!([{"desc": RANGED, "range": [4, 6]}])).unwrap();

        assert_eq!(by_default.scripts().count(), 1_001);
        assert_eq!(three.scripts().count(), 3);
        for script in three.scripts() {
            assert!(by_default.contains(script));
        }
    }

    /// How many keys are derived from their parent to look at the first positions of `descriptor`.
    fn keys_derived_over(descriptor: &str, last_position: u32) -> usize {
        let chain = ChainName::Regtest;
        let scan_object = json!({"desc": descriptor, "range": [0, last_position]});
        let parsed = parse(descriptor, chain, ChecksumRequirement::Optional).unwrap();
        let mut seen = Vec::new();
        let derived_before = CHILDREN_DERIVED.with(std::cell::Cell::get);

        for_each_position(&scan_object, chain, |derived| {
            seen.push((derived.private_keys(), derived.expanded.clone()));
        })
        .unwrap();

        let derived = CHILDREN_DERIVED.with(std::cell::Cell::get) - derived_before;
        assert_eq!(seen.len(), usize::try_from(last_position).unwrap() + 1);
        // The same as each position derived from the root.
        for (position, (private_keys, expanded)) in (0..).zip(seen) {
            let alone = &parsed.descriptors[0];
            let (expected, _) = alone.expand(position, Some(&parsed.keys), None).unwrap();
            assert_eq!(expanded.script_pubkeys, expected.script_pubkeys);
            assert_eq!(expanded.keys, expected.keys);
            assert_eq!(
                private_keys,
                alone.private_keys_at(position, &parsed.keys),
                "position {position}"
            );
        }
        derived
    }

    /// The path is derived once for the scripts and once for the private keys, then one step for each of them
    /// at each position, whatever the length of the path.
    #[test]
    fn derived_the_path_of_a_descriptor_is_not_derived_again_at_each_position() {
        const POSITIONS: usize = 100;
        const STEPS: usize = 4;
        let descriptor = format!("wpkh({}/84h/1h/0h/0/*)", master_key_text());

        let derived = keys_derived_over(&descriptor, 99);

        assert_eq!(derived, 2 * (STEPS + POSITIONS));
    }

    /// A range whose own step is hardened has nothing before its positions that serves the scripts: they
    /// come from the root, and are the same.
    #[test]
    fn neutral_a_hardened_range_gives_the_keys_it_gave() {
        let descriptor = format!("pkh({}/1/*h)", master_key_text());

        assert!(keys_derived_over(&descriptor, 9) >= 20);
    }

    /// An extended private key that holds nothing anywhere.
    fn master_key_text() -> String {
        let master = ExtendedPrivateKey::from_seed(&[1; 32]).unwrap();
        master.encode(ChainName::Regtest).into_string()
    }
}
