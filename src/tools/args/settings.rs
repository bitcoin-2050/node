//! Where an option's value comes from, merged.

use std::collections::BTreeMap;

/// One value of an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    /// A text, possibly empty (`-name` alone).
    Text(Vec<u8>),
    /// A negation (`-noname`).
    False,
    /// A double negation (`-noname=0`).
    True,
}

/// Every value the sources gave, by option name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Values set by the program itself.
    pub forced: BTreeMap<String, SettingValue>,
    /// The command line's values, in order.
    pub command_line: BTreeMap<String, Vec<SettingValue>>,
    /// The configuration file's values, by section (`""` for the top part), in order.
    pub config: BTreeMap<String, BTreeMap<String, Vec<SettingValue>>>,
}

/// The sources in the order of precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Forced,
    CommandLine,
    ConfigNetworkSection,
    ConfigDefaultSection,
}

impl Source {
    fn is_config_file(self) -> bool {
        matches!(
            self,
            Source::ConfigNetworkSection | Source::ConfigDefaultSection
        )
    }
}

/// How an option is looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup<'name> {
    /// The network section to read, empty for none.
    pub section: &'name str,
    /// The option's name, without its dash.
    pub name: &'name str,
    /// Whether the file's top part is left out (a network-only option off main).
    pub ignores_default_section: bool,
}

/// The values of each source that holds the option, in precedence order.
fn sources_of<'settings>(
    settings: &'settings Settings,
    lookup: &Lookup<'_>,
) -> Vec<(&'settings [SettingValue], Source)> {
    let mut found = Vec::new();
    if let Some(value) = settings.forced.get(lookup.name) {
        found.push((std::slice::from_ref(value), Source::Forced));
    }
    if let Some(values) = settings.command_line.get(lookup.name) {
        found.push((values.as_slice(), Source::CommandLine));
    }
    if !lookup.section.is_empty() {
        let network_values = settings
            .config
            .get(lookup.section)
            .and_then(|section| section.get(lookup.name));
        if let Some(values) = network_values {
            found.push((values.as_slice(), Source::ConfigNetworkSection));
        }
    }
    let default_values = settings
        .config
        .get("")
        .and_then(|section| section.get(lookup.name));
    if let Some(values) = default_values {
        found.push((values.as_slice(), Source::ConfigDefaultSection));
    }
    found
}

/// The number of values up to and including the last negation.
fn negated_count(values: &[SettingValue]) -> usize {
    values
        .iter()
        .rposition(|value| *value == SettingValue::False)
        .map_or(0, |last| last.saturating_add(1))
}

/// Whether the last value is a negation.
fn is_last_negated(values: &[SettingValue]) -> bool {
    values.last() == Some(&SettingValue::False)
}

/// The values after the last negation (`begin()` to `end()`); empty when the last value is a
/// negation.
fn live_values(values: &[SettingValue]) -> &[SettingValue] {
    if is_last_negated(values) {
        return &[];
    }
    values.get(negated_count(values)..).unwrap_or_default()
}

/// The option's value, `None` when no source holds it. `is_chain_type` is the lookup of a network
/// switch.
#[must_use]
pub fn setting(
    settings: &Settings,
    lookup: &Lookup<'_>,
    is_chain_type: bool,
) -> Option<SettingValue> {
    for (values, source) in sources_of(settings, lookup) {
        let is_negation_kept = is_last_negated(values);
        let is_first_value_wanted = source.is_config_file() && !is_chain_type;
        let is_ignored_default = lookup.ignores_default_section
            && source == Source::ConfigDefaultSection
            && !is_negation_kept;
        if is_ignored_default {
            continue;
        }
        if is_chain_type && is_last_negated(values) {
            continue;
        }
        let live = live_values(values);
        let chosen = if is_first_value_wanted {
            live.first()
        } else {
            live.last()
        };
        if let Some(value) = chosen {
            return Some(value.clone());
        }
        if is_last_negated(values) {
            return Some(SettingValue::False);
        }
    }
    None
}

/// Whether the top part of the file gives the option a value, and nothing else does. For an option that
/// a test network reads from its own section, that value is then left out, which its operator is told.
#[must_use]
pub fn is_in_the_default_section_alone(settings: &Settings, lookup: &Lookup<'_>) -> bool {
    let mut with_a_value = sources_of(settings, lookup);
    with_a_value.retain(|(values, _)| !live_values(values).is_empty());
    let is_default_section = |(_, source): &(_, Source)| *source == Source::ConfigDefaultSection;
    !with_a_value.is_empty() && with_a_value.iter().all(is_default_section)
}

/// Every value of a repeatable option, with the "zombie" values.
#[must_use]
pub fn settings_list(settings: &Settings, lookup: &Lookup<'_>) -> Vec<SettingValue> {
    let mut result = Vec::new();
    let mut is_done = false;
    let mut was_negated_empty = false;
    for (values, source) in sources_of(settings, lookup) {
        let adds_zombie_values = source.is_config_file() && !was_negated_empty;
        if lookup.ignores_default_section && source == Source::ConfigDefaultSection {
            continue;
        }
        if !is_done || adds_zombie_values {
            let after_negation = values.get(negated_count(values)..).unwrap_or_default();
            result.extend_from_slice(after_negation);
        }
        is_done |= negated_count(values) > 0 || source == Source::Forced;
        was_negated_empty |= is_last_negated(values) && result.is_empty();
    }
    result
}

#[cfg(test)]
mod reference_tests;

#[cfg(test)]
mod tests {
    use super::{Lookup, SettingValue, Settings, setting, settings_list};

    fn text(value: &str) -> SettingValue {
        SettingValue::Text(value.as_bytes().to_vec())
    }

    fn lookup<'name>(section: &'name str, name: &'name str) -> Lookup<'name> {
        Lookup {
            section,
            name,
            ignores_default_section: false,
        }
    }

    fn with_config(section: &str, name: &str, values: Vec<SettingValue>) -> Settings {
        let mut settings = Settings::default();
        settings
            .config
            .entry(section.to_owned())
            .or_default()
            .insert(name.to_owned(), values);
        settings
    }

    #[test]
    fn passing_the_command_line_wins_with_its_last_value() {
        let mut settings = with_config("", "rpcport", vec![text("1")]);
        settings
            .command_line
            .insert("rpcport".to_owned(), vec![text("2"), text("3")]);
        assert_eq!(
            setting(&settings, &lookup("", "rpcport"), false),
            Some(text("3"))
        );
    }

    #[test]
    fn breaking_a_negation_gives_false() {
        let mut settings = Settings::default();
        settings.command_line.insert(
            "rpccookiefile".to_owned(),
            vec![text("a"), SettingValue::False],
        );
        assert_eq!(
            setting(&settings, &lookup("", "rpccookiefile"), false),
            Some(SettingValue::False)
        );
    }

    #[test]
    fn neutral_the_file_keeps_its_first_value() {
        let settings = with_config("", "rpcuser", vec![text("first"), text("second")]);
        assert_eq!(
            setting(&settings, &lookup("", "rpcuser"), false),
            Some(text("first"))
        );
    }

    #[test]
    fn neutral_a_network_only_option_skips_the_top_part_but_not_its_negation() {
        let ignoring = Lookup {
            section: "regtest",
            name: "rpcport",
            ignores_default_section: true,
        };
        let plain = with_config("", "rpcport", vec![text("9")]);
        assert_eq!(setting(&plain, &ignoring, false), None);
        let negated = with_config("", "rpcport", vec![SettingValue::False]);
        assert_eq!(
            setting(&negated, &ignoring, false),
            Some(SettingValue::False)
        );
    }

    #[test]
    fn inverse_a_value_after_a_negation_brings_the_file_back_in_the_list() {
        let mut settings = with_config("", "debug", vec![text("net")]);
        settings
            .command_line
            .insert("debug".to_owned(), vec![SettingValue::False]);
        assert_eq!(settings_list(&settings, &lookup("", "debug")), Vec::new());
        settings
            .command_line
            .insert("debug".to_owned(), vec![SettingValue::False, text("rpc")]);
        assert_eq!(
            settings_list(&settings, &lookup("", "debug")),
            vec![text("rpc"), text("net")]
        );
    }

    #[test]
    fn derived_a_negated_network_switch_on_the_command_line_is_skipped() {
        let mut settings = with_config("", "regtest", vec![text("1")]);
        settings
            .command_line
            .insert("regtest".to_owned(), vec![SettingValue::False]);
        assert_eq!(
            setting(&settings, &lookup("", "regtest"), true),
            Some(text("1"))
        );
        assert_eq!(
            setting(&settings, &lookup("", "regtest"), false),
            Some(SettingValue::False)
        );
    }
}
