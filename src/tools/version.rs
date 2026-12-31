//! The version line and the licence every program prints: AGPL-3.0 or any later version.

use super::text::{SCREEN_WIDTH, format_paragraph};
use crate::settings::CLIENT_NAME;

/// The licence, one paragraph per line.
const LICENCE_INFO: &str = "Copyright (C) 2026 Mounir R'Quiba\n\nThis is experimental software.\nDistributed under the GNU Affero General Public License, version 3 or any later version, see the accompanying file LICENSE or <https://www.gnu.org/licenses/agpl-3.0.html>\n";

/// Who wrote the node, and where to find it: the first line of its log.
pub const AUTHOR_LINE: &str = "By Mounir R'Quiba - https://bitcoin2050.org";

/// The version as the node writes its own (`v32.1.0`): `v` and the crate's version.
#[must_use]
pub fn full_version() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

/// The licence wrapped at the screen's width.
#[must_use]
pub fn licence_paragraph() -> String {
    format_paragraph(LICENCE_INFO, SCREEN_WIDTH, 0)
}

/// The first line of a program's `-version` and `-help`: the product's name, what the program is,
/// and the version.
#[must_use]
pub fn program_version_line(what_it_is: &str) -> String {
    format!("{CLIENT_NAME} {what_it_is} version {}", full_version())
}

#[cfg(test)]
mod tests {
    use super::{full_version, licence_paragraph, program_version_line};

    #[test]
    fn passing_the_cli_line_names_the_product_and_its_version() {
        assert_eq!(
            program_version_line("RPC client"),
            format!(
                "Bitcoin 2050 RPC client version v{}",
                env!("CARGO_PKG_VERSION")
            )
        );
    }

    #[test]
    fn breaking_the_version_never_carries_the_number_of_the_interfaces() {
        assert!(!full_version().contains("32.1"));
        assert!(full_version().starts_with('v'));
    }

    #[test]
    fn neutral_the_licence_is_the_same_for_every_program() {
        assert_eq!(licence_paragraph(), licence_paragraph());
        assert!(licence_paragraph().contains("Affero"));
    }

    #[test]
    fn inverse_the_daemons_version_text_is_its_line_then_this_licence() {
        let daemon_text = crate::settings::version_text();
        let licence = licence_paragraph();
        assert!(daemon_text.ends_with(&licence));
    }

    #[test]
    fn derived_every_licence_line_fits_the_screen() {
        for line in licence_paragraph().lines() {
            assert!(line.len() <= 79, "{line}");
        }
    }
}
