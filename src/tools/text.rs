//! The text helpers the programs share: paragraphs wrapped at the screen's width, the help's
//! layout, and `printf`'s padding (`%*s`, `%-*s`), counted in bytes.

/// The screen width the node wraps text at.
pub const SCREEN_WIDTH: usize = 79;
/// Where an option's name starts in the help.
const OPTION_INDENT: usize = 2;
/// Where an option's text starts in the help.
const MESSAGE_INDENT: usize = 7;

/// `text` wrapped at `width` columns, each added line indented by `indent` spaces; a word longer
/// than the width stays whole.
#[must_use]
pub fn format_paragraph(text: &str, width: usize, indent: usize) -> String {
    let bytes = text.as_bytes();
    let mut output = String::new();
    let mut position = 0;
    let mut indented = 0;
    while position < bytes.len() {
        let line_end = find_from(bytes, position, b"\n").unwrap_or(bytes.len());
        let line_length = line_end.saturating_sub(position);
        let remaining_width = width.saturating_sub(indented);
        if line_length <= remaining_width {
            let through_newline = line_end.saturating_add(1).min(bytes.len());
            output.push_str(text.get(position..through_newline).unwrap_or_default());
            position = line_end.saturating_add(1);
            indented = 0;
            continue;
        }
        let search_end = position.saturating_add(remaining_width);
        let break_at = match find_last_before(bytes, search_end, b" \n") {
            Some(found) if found >= position => found,
            _ => {
                let Some(found) = find_from(bytes, position, b"\n ") else {
                    output.push_str(text.get(position..).unwrap_or_default());
                    break;
                };
                found
            }
        };
        output.push_str(text.get(position..break_at).unwrap_or_default());
        output.push('\n');
        if bytes.get(break_at) == Some(&b'\n') {
            indented = 0;
        } else if indent > 0 {
            output.push_str(&" ".repeat(indent));
            indented = indent;
        }
        position = break_at.saturating_add(1);
    }
    output
}

/// The first position at or after `start` holding one of `wanted`.
fn find_from(bytes: &[u8], start: usize, wanted: &[u8]) -> Option<usize> {
    let rest = bytes.get(start..)?;
    let offset = rest.iter().position(|byte| wanted.contains(byte))?;
    Some(start.saturating_add(offset))
}

/// The last position at or before `end` holding one of `wanted`; `end` may lie past the text.
fn find_last_before(bytes: &[u8], end: usize, wanted: &[u8]) -> Option<usize> {
    let searched_through = end.min(bytes.len().saturating_sub(1));
    let searched = bytes.get(..=searched_through)?;
    searched.iter().rposition(|byte| wanted.contains(byte))
}

/// A help section's title.
#[must_use]
pub fn help_group(title: &str) -> String {
    format!("{title}\n\n")
}

/// One option in the help (not a command's sub-option).
#[must_use]
pub fn help_option(name: &str, value_hint: &str, text: &str) -> String {
    help_entry(name, value_hint, text, OPTION_INDENT, MESSAGE_INDENT)
}

/// One option of a command in the help, indented one step further (`subopt`).
#[must_use]
pub fn help_sub_option(name: &str, value_hint: &str, text: &str) -> String {
    let bump = MESSAGE_INDENT.saturating_sub(OPTION_INDENT);
    help_entry(
        name,
        value_hint,
        text,
        OPTION_INDENT.saturating_add(bump),
        MESSAGE_INDENT.saturating_add(bump),
    )
}

fn help_entry(
    name: &str,
    value_hint: &str,
    text: &str,
    option_indent: usize,
    message_indent: usize,
) -> String {
    let message_width = SCREEN_WIDTH.saturating_sub(message_indent);
    let wrapped = format_paragraph(text, message_width, message_indent);
    format!(
        "{}{name}{value_hint}\n{}{wrapped}\n\n",
        " ".repeat(option_indent),
        " ".repeat(message_indent),
    )
}

/// `text` right-aligned in `width` bytes (`%*s`): never cut.
#[must_use]
pub fn right_aligned(text: &str, width: usize) -> String {
    let padding = width.saturating_sub(text.len());
    format!("{}{text}", " ".repeat(padding))
}

/// `text` left-aligned in `width` bytes (`%-*s`): never cut.
#[must_use]
pub fn left_aligned(text: &str, width: usize) -> String {
    let padding = width.saturating_sub(text.len());
    format!("{text}{}", " ".repeat(padding))
}

/// Appends formatted text to `text`: writing into a `String` cannot fail.
pub fn append(text: &mut String, piece: std::fmt::Arguments<'_>) {
    use std::fmt::Write as _;
    let _never_fails = text.write_fmt(piece);
}

/// The system's description of an error, without Rust's ` (os error N)`.
#[must_use]
pub fn os_error_description(error: &std::io::Error) -> String {
    let full = error.to_string();
    let Some(code) = error.raw_os_error() else {
        return full;
    };
    full.strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&full)
        .to_owned()
}

/// Bytes shown as text, an invalid UTF-8 sequence as U+FFFD (a message only: the bytes themselves
/// are passed on unchanged wherever they are data).
#[must_use]
pub fn shown(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{format_paragraph, help_option, left_aligned, right_aligned, shown};

    #[test]
    fn passing_a_long_line_wraps_at_the_last_space_with_the_indent() {
        let text = "aaaa bbbb cccc";
        assert_eq!(format_paragraph(text, 8, 2), "aaaa\n  bbbb\n  cccc");
        assert_eq!(format_paragraph(text, 9, 2), "aaaa bbbb\n  cccc");
    }

    #[test]
    fn breaking_a_word_longer_than_the_width_stays_whole() {
        assert_eq!(format_paragraph("abcdefghij kl", 4, 0), "abcdefghij\nkl");
        assert_eq!(format_paragraph("abcdefghij", 4, 0), "abcdefghij");
    }

    #[test]
    fn neutral_a_short_text_and_its_newlines_are_kept() {
        assert_eq!(format_paragraph("a b\n\nc\n", 79, 7), "a b\n\nc\n");
    }

    #[test]
    fn inverse_left_and_right_alignment_pad_opposite_sides() {
        assert_eq!(right_aligned("ab", 5), "   ab");
        assert_eq!(left_aligned("ab", 5), "ab   ");
        assert_eq!(right_aligned("abcdef", 3), "abcdef");
        assert_eq!(left_aligned("abcdef", 3), "abcdef");
    }

    #[test]
    fn derived_an_option_is_laid_out_in_the_help() {
        let entry = help_option(
            "-conf",
            "=<file>",
            "The configuration file; a path that is not whole starts in the data directory (default: bitcoin.conf)",
        );
        assert_eq!(
            entry,
            "  -conf=<file>\n       The configuration file; a path that is not whole starts in the data\n       directory (default: bitcoin.conf)\n\n"
        );
        assert_eq!(shown(b"a\xffb"), "a\u{fffd}b");
    }

    #[test]
    fn derived_the_licence_wraps_into_the_daemons_text() {
        let licence = "Distributed under the GNU Affero General Public License, version 3 or any later version, see the accompanying file LICENSE or <https://www.gnu.org/licenses/agpl-3.0.html>\n";
        assert_eq!(
            format_paragraph(licence, 79, 0),
            "Distributed under the GNU Affero General Public License, version 3 or any later\nversion, see the accompanying file LICENSE or\n<https://www.gnu.org/licenses/agpl-3.0.html>\n"
        );
    }
}
