//! An option that shuts a door, with a value that leaves it open against what its writer means. `true` starts with no
//! number: other nodes read it as 0, so that `v2transport=true` turns it off, `nolisten=true` turns it on, and say so at
//! most. This one does not start, and says what to write.

use std::fmt;

use super::SettingsError;
use super::command_line::NEGATION_PREFIX;
use super::config_file::ConfigEntry;
use super::loose_values::{Notice, take_value};
use super::registry::{OptionSpec, ValueKind, find_option};
use super::{SWITCH_OFF, SWITCH_ON};

/// How an option is written: by its name, or with `no` before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Plain,
    Negated,
}

/// The switches that shut a door when they are on, and the numbers that say for how long it is.
const SHUT_WHEN_ON: [&str; 8] = [
    // Who may call the node, and what they may ask of it.
    "rpcwhitelistdefault",
    "disablewallet",
    "bantime",
    // Who may tell that two connections, or two payments, come from the same person, and read what goes by.
    "proxyrandomize",
    "avoidpartialspends",
    "v2transport",
    // Who may tell that a payment comes from here.
    "privatebroadcast",
    // Who may fill the disk.
    "logratelimit",
];
/// The switches that shut a door when they are off.
const SHUT_WHEN_OFF: [&str; 15] = [
    // Who may call the node, and with which rights.
    "listen",
    "listenonion",
    "i2pacceptincoming",
    "natpmp",
    "server",
    "rest",
    "whitelistrelay",
    "whitelistforcerelay",
    // Who may tell that there is a node here, and where.
    "networkactive",
    "discover",
    "advertise-address",
    "dns",
    "dnsseed",
    // Who may tell that a payment comes from here.
    "walletbroadcast",
    // Who may have the node read its blocks again and again.
    "peerbloomfilters",
];

/// A value that leaves a door open, against what its writer means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MisreadProtection {
    /// The option and its value, as written.
    pub given: String,
    /// What it would count for.
    pub read_as: String,
    pub what_to_write: String,
}

impl fmt::Display for MisreadProtection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let MisreadProtection {
            given,
            read_as,
            what_to_write,
        } = self;
        write!(
            formatter,
            "{given} means {read_as} here, and this option is there to protect you: write {what_to_write}"
        )
    }
}

/// Refuses the value `written` for `option`, in this form, if it shuts a door and leaves it open by mistake.
///
/// # Errors
///
/// [`SettingsError::ProtectionMisread`].
pub(super) fn refuse_a_misread_protection(
    option: &OptionSpec,
    form: Form,
    written: &str,
) -> Result<(), SettingsError> {
    let doors: &[&str] = match form {
        Form::Plain => &SHUT_WHEN_ON,
        Form::Negated => &SHUT_WHEN_OFF,
    };
    if !doors.contains(&option.name) {
        return Ok(());
    }
    let taken = take_value(option, written);
    let is_misread = matches!(taken.notice, Some(Notice::Misleading(_)));
    let is_a_switch = option.kind == ValueKind::Switch;
    if !is_misread || (is_a_switch && taken.text == SWITCH_ON) {
        return Ok(());
    }
    let name = option.name;
    let what_to_write = if is_a_switch {
        format!("{name}={SWITCH_ON} to turn it on, {name}={SWITCH_OFF} to turn it off")
    } else {
        "a whole number".to_owned()
    };
    let (given, read_as) = match form {
        Form::Plain => (format!("{name}={written}"), taken.text),
        Form::Negated => (format!("no{name}={written}"), format!("{name}={SWITCH_ON}")),
    };
    Err(SettingsError::ProtectionMisread(MisreadProtection {
        given,
        read_as,
        what_to_write,
    }))
}

/// Refuses the first of `entries`, for the network of `section`, that leaves a door open by mistake.
///
/// # Errors
///
/// [`SettingsError::ProtectionMisread`].
pub(super) fn refuse_misread_protections(
    entries: &[ConfigEntry],
    section: &str,
) -> Result<(), SettingsError> {
    for entry in entries {
        let its_section = entry.section.as_deref();
        let is_of_another_network = its_section.is_some_and(|its_section| its_section != section);
        if is_of_another_network {
            continue;
        }
        let negated = entry.name.strip_prefix(NEGATION_PREFIX);
        if let Some(option) = find_option(&entry.name) {
            refuse_a_misread_protection(option, Form::Plain, &entry.value)?;
        } else if let Some(option) = negated.and_then(find_option) {
            refuse_a_misread_protection(option, Form::Negated, &entry.value)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(name: &str, written: &str) -> Result<(), SettingsError> {
        refuse_a_misread_protection(find_option(name).unwrap(), Form::Plain, written)
    }

    fn verdict_on_no(name: &str, written: &str) -> Result<(), SettingsError> {
        refuse_a_misread_protection(find_option(name).unwrap(), Form::Negated, written)
    }

    fn entry(section: Option<&str>, name: &str, value: &str) -> ConfigEntry {
        ConfigEntry {
            section: section.map(str::to_owned),
            name: name.to_owned(),
            value: value.to_owned(),
            line: 1,
        }
    }

    #[test]
    fn passing_a_protection_turned_on_or_off_as_asked_is_taken() {
        for written in ["1", "0", "2"] {
            for name in SHUT_WHEN_ON {
                assert_eq!(verdict(name, written), Ok(()), "{name}={written}");
            }
            for name in SHUT_WHEN_OFF {
                assert_eq!(verdict_on_no(name, written), Ok(()), "no{name}={written}");
            }
        }
    }

    /// `nolisten=true` says no to 0: the node would listen, against what is written.
    #[test]
    fn breaking_a_negation_that_a_word_would_turn_into_its_reverse_is_refused() {
        for name in SHUT_WHEN_OFF {
            let refusal = verdict_on_no(name, "true").unwrap_err();

            let expected = format!(
                "no{name}=true means {name}=1 here, and this option is there to protect you: write {name}=1 to turn it on, {name}=0 to turn it off"
            );
            assert_eq!(refusal.to_string(), expected);
        }
    }

    #[test]
    fn breaking_a_switch_that_a_word_would_leave_open_is_refused_with_what_to_write() {
        for written in ["true", "yes", "on", "enabled", "0x1"] {
            let refusal = verdict("rpcwhitelistdefault", written).unwrap_err();

            let expected = format!(
                "rpcwhitelistdefault={written} means 0 here, and this option is there to protect you: write rpcwhitelistdefault=1 to turn it on, rpcwhitelistdefault=0 to turn it off"
            );
            assert_eq!(refusal.to_string(), expected);
        }
    }

    /// One second is not the day that was meant.
    #[test]
    fn breaking_a_duration_with_its_unit_is_refused() {
        let refusal = verdict("bantime", "1d").unwrap_err();

        let expected = "bantime=1d means 1 here, and this option is there to protect you: write a whole number";
        assert_eq!(refusal.to_string(), expected);
    }

    /// The door is open as its writer means, or shut whatever the word.
    #[test]
    fn neutral_what_leaves_no_door_open_by_mistake_is_taken() {
        for written in ["false", "no", "off", "", "1yes"] {
            assert_eq!(verdict("proxyrandomize", written), Ok(()), "{written}");
        }
        assert_eq!(verdict("listen", "true"), Ok(()));
        assert_eq!(verdict("server", "true"), Ok(()));
        assert_eq!(verdict_on_no("listen", "false"), Ok(()));
        assert_eq!(verdict_on_no("proxyrandomize", "true"), Ok(()));
        assert_eq!(verdict_on_no("txindex", "true"), Ok(()));
    }

    #[test]
    fn inverse_the_section_of_another_network_protects_nobody_here() {
        let written_in = |section| [entry(section, "v2transport", "true")];

        assert_eq!(
            refuse_misread_protections(&written_in(Some("signet")), "main"),
            Ok(())
        );
        for section in [None, Some("main")] {
            let refusal = refuse_misread_protections(&written_in(section), "main");
            let Err(SettingsError::ProtectionMisread(misread)) = refusal else {
                panic!("{refusal:?}");
            };
            assert_eq!(misread.given, "v2transport=true");
        }
    }

    /// The help says it of each, since other nodes start.
    #[test]
    fn derived_the_help_of_each_door_says_that_the_node_does_not_start() {
        for name in SHUT_WHEN_ON {
            let option = find_option(name).unwrap();
            let help = option.help;
            assert!(
                help.contains("anything else than a number stops the start"),
                "{name}: {help}"
            );
        }
    }
}
