//! The options that protect the operator, asked for in `settings.json`: only the wallets to load are read from there. Ignored with a warning, as any
//! other, they would leave a door open to someone who believes it is shut: the node does not start.

use super::SettingsError;
use super::config_file::ConfigEntry;
use super::registry::find_option;
use crate::wallet::settings_file::Settings;

/// An option that protects, and the value that asks for no protection.
struct Protection {
    name: &'static str,
    value_without_it: &'static str,
}

/// The protections that the node takes from `bitcoin.conf` and the command line only.
const NOT_READ_FROM_SETTINGS: [Protection; 13] = [
    // Another file, whose lines may ask for any of them.
    asked_unless("includeconf", ""),
    asked_unless("networkactive", "1"),
    asked_unless("dns", "1"),
    asked_unless("rpcwhitelist", "0"),
    asked_unless("rpcwhitelistdefault", "0"),
    asked_unless("proxy", "0"),
    asked_unless("onion", "0"),
    asked_unless("onlynet", "0"),
    asked_unless("natpmp", "1"),
    asked_unless("i2psam", "0"),
    asked_unless("dnsseed", "1"),
    asked_unless("walletbroadcast", "1"),
    asked_unless("privatebroadcast", "0"),
];

const fn asked_unless(name: &'static str, value_without_it: &'static str) -> Protection {
    Protection {
        name,
        value_without_it,
    }
}

impl Protection {
    /// Whether `entry` asks for it, by its name or by `no` before it.
    fn is_asked_by(&self, entry: &ConfigEntry) -> bool {
        if entry.name == self.name {
            return entry.value != self.value_without_it;
        }
        let negated = entry.name.strip_prefix("no");
        let is_negated = negated == Some(self.name) && entry.value != "0";
        is_negated && self.value_without_it == "1"
    }
}

/// Refuses the first member of `settings.json` that names a protection: only the wallets to load
/// are read from that file, and it would be ignored there.
///
/// # Errors
///
/// [`SettingsError::ProtectionNotOfferedInSettings`].
pub(super) fn refuse_missing_protections_of_settings(
    settings: &Settings,
) -> Result<(), SettingsError> {
    for (name, setting) in settings {
        if setting.is_null() {
            continue;
        }
        let entry = ConfigEntry {
            section: None,
            name: name.clone(),
            value: text_of(setting),
            line: 0,
        };
        let mut protections = NOT_READ_FROM_SETTINGS.iter();
        if let Some(protection) = protections.find(|protection| protection.is_asked_by(&entry)) {
            return Err(SettingsError::ProtectionNotOfferedInSettings {
                option: protection.name,
            });
        }
    }
    Ok(())
}

/// A warning for each member of `settings.json` that names no option: one letter changed by the disk would otherwise leave out the wallets to load
/// without a word.
pub(super) fn unknown_settings(settings: &Settings) -> Vec<String> {
    let mut warnings = Vec::new();
    for name in settings.keys() {
        if find_option(name).is_none() {
            warnings.push(format!("Ignoring unknown rw_settings value {name}"));
        }
    }
    warnings
}

/// A member of `settings.json` as a line of `bitcoin.conf` would write it.
fn text_of(setting: &serde_json::Value) -> String {
    match setting {
        serde_json::Value::Bool(true) => "1".to_owned(),
        serde_json::Value::Bool(false) => "0".to_owned(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}
