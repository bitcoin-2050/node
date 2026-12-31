//! Which form the coins of a data directory take: the one asked for; otherwise the one the directory already has, so
//! that no node starts its chain again because a default changed; otherwise the chain's own.
//!
//! A node asked for the other form starts its chain again beside the coins it had. It notes which ones these are, to go on with them once nobody asks
//! for the other form any more.

use std::path::Path;
use std::{fmt, io};

use bitcoin2050_utxo_store::held_files;

use crate::archive::small_files::write_replacing;
use crate::arguments::UtxoStateForm;
use crate::settings::data_directory::STATE_FILE_NAME;
use crate::sync::{CHAINSTATE_DIRECTORY_NAME, Persistence};
use crate::system_files;

/// The file that names the form a node had before it was asked for the other one.
pub const FORMER_FORM_FILE_NAME: &str = "chainstate.former";
const MEMORY_NAME: &str = "memory";
const DISK_NAME: &str = "disk";

/// What a data directory holds of each form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormsHeld {
    /// The file of the state in memory.
    pub has_file: bool,
    /// The directory of the state on disk.
    pub has_directory: bool,
}

impl FormsHeld {
    /// What stands in the data directory of `persistence`, or may: a node that took coins which cannot be looked at for absent would start its chain again. It
    /// opens them, and says why it cannot.
    #[must_use]
    pub fn in_directory_of(persistence: &Persistence) -> FormsHeld {
        FormsHeld {
            has_file: system_files::may_be_there(&persistence.state_file),
            has_directory: holds_an_entry(&persistence.chainstate_directory()),
        }
    }

    /// The only form held; `None` when there is none, or both.
    fn only_one(self) -> Option<UtxoStateForm> {
        match (self.has_file, self.has_directory) {
            (true, false) => Some(UtxoStateForm::Memory),
            (false, true) => Some(UtxoStateForm::Disk),
            (true, true) | (false, false) => None,
        }
    }
}

/// Whether `directory` holds anything, or may: the engine makes its directory before its first file.
fn holds_an_entry(directory: &Path) -> bool {
    system_files::holds_anything(directory).unwrap_or(true)
}

/// Who chose the form that the arguments name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormChoice {
    /// `--utxo-state`, or a snapshot, which loads on the disk alone.
    Asked,
    /// Nobody: it is the chain's default.
    Default,
}

/// The form a node starts with, and what its owner should know of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartingForm {
    pub form: UtxoStateForm,
    pub notice: Option<FormNotice>,
}

/// What the log says when the directory and the form named do not go together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormNotice {
    /// The directory goes on in its own form, which is not the default.
    KeptAsFound(UtxoStateForm),
    /// The form asked for holds no coins yet; those of the other are left as they are.
    StartsAgainIn(UtxoStateForm),
    /// The directory holds both, and goes on in the one it had before the other was tried.
    BackOn(UtxoStateForm),
}

impl fmt::Display for FormNotice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormNotice::KeptAsFound(kept) => {
                write!(
                    formatter,
                    "the coins of this data directory are {}: the node goes on with them. A new directory would keep them {}",
                    place_of(*kept),
                    place_of(other_than(*kept))
                )
            }
            FormNotice::StartsAgainIn(asked) => write!(
                formatter,
                "the coins of this data directory are {}, and --utxo-state asks for them {}: the node starts its chain again \
                 from the first block, and leaves the former ones as they are: to be done with them, remove `{}` once it has caught up. Without --utxo-state, it goes on with them",
                place_of(other_than(*asked)),
                place_of(*asked),
                file_of(other_than(*asked))
            ),
            FormNotice::BackOn(former) => write!(
                formatter,
                "the coins of this data directory are {}: the node goes on with them. It holds others, of --utxo-state={}: start it with this option to go on with those, and remove `{}` to keep them for good",
                place_of(*former),
                name_of(other_than(*former)),
                file_of(*former)
            ),
        }
    }
}

const fn place_of(form: UtxoStateForm) -> &'static str {
    match form {
        UtxoStateForm::Memory => "in memory, written to one file",
        UtxoStateForm::Disk => "on the disk, in `chainstate`",
    }
}

/// The file or the folder, in the data directory, that holds the coins in this form.
const fn file_of(form: UtxoStateForm) -> &'static str {
    match form {
        UtxoStateForm::Memory => STATE_FILE_NAME,
        UtxoStateForm::Disk => CHAINSTATE_DIRECTORY_NAME,
    }
}

pub(crate) const fn other_than(form: UtxoStateForm) -> UtxoStateForm {
    match form {
        UtxoStateForm::Memory => UtxoStateForm::Disk,
        UtxoStateForm::Disk => UtxoStateForm::Memory,
    }
}

/// The form to start with when the arguments name `named`, chosen as `choice` says, and the directory holds `held`.
#[must_use]
pub fn starting_form(named: UtxoStateForm, choice: FormChoice, held: FormsHeld) -> StartingForm {
    let as_named = StartingForm {
        form: named,
        notice: None,
    };
    let Some(found) = held.only_one().filter(|found| *found != named) else {
        return as_named;
    };
    match choice {
        FormChoice::Asked => StartingForm {
            form: named,
            notice: Some(FormNotice::StartsAgainIn(named)),
        },
        FormChoice::Default => StartingForm {
            form: found,
            notice: Some(FormNotice::KeptAsFound(found)),
        },
    }
}

/// The form to start with in the data directory of `persistence`, as [`starting_form`] says. When both forms are there and nobody asks for one, the node
/// goes on with the coins it had before the other form was tried.
///
/// # Errors
///
/// The file system refuses to read or to write which coins these are.
pub fn starting_form_in(
    persistence: &Persistence,
    named: UtxoStateForm,
    choice: FormChoice,
) -> io::Result<StartingForm> {
    let held = FormsHeld::in_directory_of(persistence);
    let former_file = persistence.state_file.with_file_name(FORMER_FORM_FILE_NAME);
    let has_both = held.has_file && held.has_directory;
    if has_both && choice == FormChoice::Default {
        let former = read_former_form(&former_file)?;
        return Ok(former.map_or_else(
            || starting_form(named, choice, held),
            |former| StartingForm {
                form: former,
                notice: Some(FormNotice::BackOn(former)),
            },
        ));
    }
    let starting = starting_form(named, choice, held);
    if let Some(FormNotice::StartsAgainIn(asked)) = starting.notice {
        let former = name_of(other_than(asked));
        write_replacing(&former_file, format!("{former}\n").as_bytes())?;
    }
    Ok(starting)
}

/// The coins of one form that cannot be brought to the present: the blocks after them are deleted. The directory holds others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinsLeftBehind {
    /// The form of those coins.
    pub form: UtxoStateForm,
    /// Their last block.
    pub height: u32,
}

impl CoinsLeftBehind {
    /// Those of `form`, which stand at `height`, when the data directory of `persistence` holds coins in the other form too.
    #[must_use]
    pub fn beside_others(
        persistence: &Persistence,
        form: UtxoStateForm,
        height: u32,
    ) -> Option<CoinsLeftBehind> {
        let held = FormsHeld::in_directory_of(persistence);
        (held.has_file && held.has_directory).then_some(CoinsLeftBehind { form, height })
    }
}

impl fmt::Display for CoinsLeftBehind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the coins {} stand at height {}, and the blocks after them are deleted: the node cannot bring them to the present.\nThis data directory holds others, {}. Start it with -utxo-state={} to go on with those, and remove `{}` to keep them for good.",
            place_of(self.form),
            self.height,
            place_of(other_than(self.form)),
            name_of(other_than(self.form)),
            file_of(self.form)
        )
    }
}

const fn name_of(form: UtxoStateForm) -> &'static str {
    match form {
        UtxoStateForm::Memory => MEMORY_NAME,
        UtxoStateForm::Disk => DISK_NAME,
    }
}

/// The form that the file at `path` names; none without a file, or in one that names no form.
fn read_former_form(path: &Path) -> io::Result<Option<UtxoStateForm>> {
    let text = match held_files::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let forms = [UtxoStateForm::Memory, UtxoStateForm::Disk];
    Ok(forms
        .into_iter()
        .find(|form| name_of(*form) == text.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::{FormChoice, FormNotice, FormsHeld, StartingForm, starting_form};
    use crate::arguments::UtxoStateForm::{Disk, Memory};

    const NOTHING: FormsHeld = FormsHeld {
        has_file: false,
        has_directory: false,
    };
    const THE_FILE: FormsHeld = FormsHeld {
        has_file: true,
        ..NOTHING
    };
    const THE_DIRECTORY: FormsHeld = FormsHeld {
        has_directory: true,
        ..NOTHING
    };
    const BOTH: FormsHeld = FormsHeld {
        has_file: true,
        has_directory: true,
    };

    #[test]
    fn passing_a_directory_goes_on_in_its_own_form_when_nobody_asks() {
        let kept = starting_form(Disk, FormChoice::Default, THE_FILE);

        assert_eq!(
            kept,
            StartingForm {
                form: Memory,
                notice: Some(FormNotice::KeptAsFound(Memory)),
            }
        );
    }

    #[test]
    fn breaking_the_form_asked_for_is_taken_and_the_new_start_told() {
        let asked = starting_form(Disk, FormChoice::Asked, THE_FILE);

        assert_eq!(asked.form, Disk);
        assert_eq!(asked.notice, Some(FormNotice::StartsAgainIn(Disk)));
    }

    /// Nothing to go on with, the same form, or both: the form named, without a word.
    #[test]
    fn neutral_no_other_form_alone_changes_nothing() {
        for choice in [FormChoice::Asked, FormChoice::Default] {
            for held in [NOTHING, THE_DIRECTORY, BOTH] {
                let started = starting_form(Disk, choice, held);
                assert_eq!((started.form, started.notice), (Disk, None), "{held:?}");
            }
        }
    }

    #[test]
    fn inverse_a_state_on_disk_is_kept_where_memory_is_the_default() {
        let kept = starting_form(Memory, FormChoice::Default, THE_DIRECTORY);

        assert_eq!(kept.form, Disk);
        assert_eq!(kept.notice, Some(FormNotice::KeptAsFound(Disk)));
    }

    #[test]
    fn derived_the_notice_of_a_new_start_says_how_to_go_on() {
        let notice = FormNotice::StartsAgainIn(Disk).to_string();

        assert!(
            notice.contains("starts its chain again from the first block"),
            "{notice}"
        );
        assert!(
            notice.ends_with("Without --utxo-state, it goes on with them"),
            "{notice}"
        );
    }
}
