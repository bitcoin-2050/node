# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of what a computer may not add to a build."""

import pathlib
import tempfile
import unittest

import own_settings
import release_parts
from release_parts import Refused


class OwnSettingsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name)
        self.source, self.home = self.work / "clones/source", self.work / "cargo"
        self.source.mkdir(parents=True)
        self.home.mkdir()

    def refuse(self, **variables):
        own_settings.refuse(self.source, {"CARGO_HOME": str(self.home), **variables})

    def refusal_of(self, **variables):
        with self.assertRaises(Refused) as refusal:
            self.refuse(**variables)
        return str(refusal.exception)

    def write(self, place, text):
        place.parent.mkdir(exist_ok=True)
        place.write_text(text, encoding="utf-8")
        return place

    def test_passing_a_computer_that_adds_nothing_is_accepted(self):
        self.refuse(PATH="/usr/bin", HOME="/home/somebody", CARGO_TARGET_DIR="/build", CARGO_BUILD_JOBS="5",
                    CARGO_TERM_COLOR="never")

    def test_breaking_each_variable_that_changes_the_programs_is_refused(self):
        for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_PROFILE_RELEASE_LTO",
                     "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC", "CARGO_BUILD_RUSTC_WRAPPER",
                     "RUSTUP_TOOLCHAIN", "MACOSX_DEPLOYMENT_TARGET", "CC", "CFLAGS_x86_64_unknown_linux_gnu"):
            self.assertEqual(self.refusal_of(**{name: "x"}),
                             f"these variables change what is built, unset them first: {name}")

    def test_breaking_a_file_of_cargo_that_changes_the_programs_is_refused(self):
        places = (self.home / "config.toml", self.home / "config", self.work / "clones/.cargo/config.toml")
        texts = {"[profile.release]\nlto = false\n": "profile", "[build]\nrustflags = ['-O']\n": "build",
                 "build.rustc-wrapper = 'cache'\n": "build", "build = { rustflags = ['-O'] }\n": "build",
                 "[target.x86_64-apple-darwin]\nlinker = 'mine'\n": "target", "[ \"profile\" . release]\n": "profile",
                 "[net]\nretry = 3\n[source.crates-io]\nreplace-with = 'mine'\n": "source",
                 "paths = ['/work/mine']\n": "paths", "include = 'more.toml'\n": "include", "[[patch]]\n": "patch"}
        for place in places:
            for text, table in texts.items():
                self.write(place, text)
                self.assertEqual(self.refusal_of(), f"{place} may change what is built, set it aside first: {table}")
            place.unlink()

    def test_neutral_a_file_of_cargo_that_changes_something_else_is_accepted(self):
        self.write(self.home / "config.toml", "# profile: none\nterm.color = 'never'\n\n[net]\nretry = 3\n"
                                              "[alias]\ncheck-all = [\n  'check',\n  '--all-targets',\n]\n")
        self.refuse()

    def test_inverse_what_was_refused_is_accepted_once_set_aside(self):
        place = self.write(self.work / ".cargo/config.toml", "[env]\nCFLAGS = '-O0'\n")
        self.refusal_of()
        place.unlink()
        self.refuse()

    def test_derived_what_the_release_adds_itself_would_be_refused_from_anybody_else(self):
        added = {name for system in release_parts.SYSTEMS for name in system.cargo_settings}
        self.assertNotEqual(added, set())
        for name in added | {"CARGO_ENCODED_RUSTFLAGS"}:
            self.assertRegex(name, f"^({own_settings.VARIABLES.pattern})$")


if __name__ == "__main__":
    unittest.main()
