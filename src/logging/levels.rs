//! From which level the lines of a category that is turned on are written: `-loglevel`.

use std::fmt;

use super::{LogCategory, LogLevel};

/// The levels that may be asked for. The lines above them are always written.
const LEVELS: [LogLevel; 3] = [LogLevel::Info, LogLevel::Debug, LogLevel::Trace];
/// Between a category and its level.
const SEPARATOR: char = ':';
/// No category has a name so short: a separator before that is part of a level that does not read.
const SHORTEST_CATEGORY_BYTES: usize = 3;
/// The word for every category, which has no level of its own.
const EVERY_CATEGORY: &str = "all";

/// From which level the lines of the categories turned on are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryLevels {
    usual: LogLevel,
    /// Those of some categories, the last given last.
    apart: Vec<(LogCategory, LogLevel)>,
}

impl Default for CategoryLevels {
    fn default() -> CategoryLevels {
        CategoryLevels {
            usual: LogLevel::Debug,
            apart: Vec::new(),
        }
    }
}

impl CategoryLevels {
    /// What each `-loglevel` asks for: `<level>` for all of them, `<category>:<level>` for one.
    ///
    /// # Errors
    ///
    /// [`LevelRefusal`]: a level or a category that does not exist.
    pub fn read(given: &[String]) -> Result<CategoryLevels, LevelRefusal> {
        let mut levels = CategoryLevels::default();
        for text in given {
            let names_a_category = text
                .bytes()
                .skip(SHORTEST_CATEGORY_BYTES)
                .any(|byte| char::from(byte) == SEPARATOR);
            if names_a_category {
                levels.read_apart(text)?;
            } else {
                levels.usual =
                    level_named(text).ok_or_else(|| LevelRefusal::Usual(text.clone()))?;
            }
        }
        Ok(levels)
    }

    fn read_apart(&mut self, text: &str) -> Result<(), LevelRefusal> {
        let refusal = || LevelRefusal::OfACategory(text.to_owned());
        let (name, level) = text.split_once(SEPARATOR).ok_or_else(refusal)?;
        let level = level_named(level).ok_or_else(refusal)?;
        if name == EVERY_CATEGORY {
            return Ok(());
        }
        let category = LogCategory::from_name(name).ok_or_else(refusal)?;
        self.apart.push((category, level));
        Ok(())
    }

    /// The lowest level written of `category`.
    #[must_use]
    pub fn lowest_of(&self, category: LogCategory) -> LogLevel {
        let own = self.apart.iter().rfind(|(apart, _)| *apart == category);
        own.map_or(self.usual, |(_, level)| *level)
    }
}

fn level_named(name: &str) -> Option<LogLevel> {
    LEVELS.into_iter().find(|level| level.name() == name)
}

/// A `-loglevel` that asks for nothing there is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LevelRefusal {
    Usual(String),
    OfACategory(String),
}

impl fmt::Display for LevelRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let levels = LEVELS.map(LogLevel::name).join(", ");
        match self {
            LevelRefusal::Usual(given) => write!(
                formatter,
                "Unsupported global logging level -loglevel={given}. Valid values: {levels}."
            ),
            LevelRefusal::OfACategory(given) => {
                let categories = LogCategory::in_alphabetical_order().map(LogCategory::name);
                let categories = categories.join(", ");
                write!(
                    formatter,
                    "Unsupported category-specific logging level -loglevel={given}. Expected -loglevel=<category>:<loglevel>. Valid categories: {categories}. Valid loglevels: {levels}."
                )
            }
        }
    }
}

impl std::error::Error for LevelRefusal {}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(given: &[&str]) -> Result<CategoryLevels, LevelRefusal> {
        let given: Vec<String> = given.iter().map(|text| (*text).to_owned()).collect();
        CategoryLevels::read(&given)
    }

    #[test]
    fn passing_a_category_has_a_level_of_its_own_and_the_last_given_counts() {
        let levels = read(&["net:trace", "info", "net:debug", "http:trace"]).unwrap();

        assert_eq!(levels.lowest_of(LogCategory::Net), LogLevel::Debug);
        assert_eq!(levels.lowest_of(LogCategory::Http), LogLevel::Trace);
        assert_eq!(levels.lowest_of(LogCategory::Rpc), LogLevel::Info);
    }

    #[test]
    fn neutral_the_debug_lines_are_written_when_nothing_is_asked() {
        assert_eq!(read(&[]), Ok(CategoryLevels::default()));
        assert_eq!(read(&["all:trace"]), Ok(CategoryLevels::default()));
        assert_eq!(
            CategoryLevels::default().lowest_of(LogCategory::Net),
            LogLevel::Debug
        );
    }

    /// The lines of warnings and errors are never left out.
    #[test]
    fn breaking_a_level_that_cannot_be_asked_for_is_refused() {
        for given in ["abc", "warning", "error", "", "a:info", "INFO"] {
            assert_eq!(
                read(&[given]).unwrap_err().to_string(),
                format!(
                    "Unsupported global logging level -loglevel={given}. Valid values: info, debug, trace."
                )
            );
        }
        for given in ["net:abc", "net:info:abc", "nothing:info", "net:error"] {
            let refusal = read(&[given]).unwrap_err().to_string();
            let start = format!(
                "Unsupported category-specific logging level -loglevel={given}. Expected -loglevel=<category>:<loglevel>. Valid categories: addrman, bench, "
            );
            assert!(refusal.starts_with(&start), "{refusal}");
            assert!(refusal.ends_with(". Valid loglevels: info, debug, trace."));
        }
    }
}
