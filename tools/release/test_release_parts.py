# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of these scripts: python3 -B -m unittest discover -s tools/release

The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.
"""

import pathlib
import unittest

import release_parts

PROGRAMS_OF_THE_SOURCE = pathlib.Path(__file__).resolve().parents[2] / "src/bin"


class NamesTests(unittest.TestCase):
    def test_passing_each_system_has_its_archive(self):
        self.assertEqual(release_parts.archive_names("1.0.0"), [
            "bitcoin2050-1.0.0-linux-x86_64.tar.gz",
            "bitcoin2050-1.0.0-linux-aarch64.tar.gz",
            "bitcoin2050-1.0.0-macos-aarch64.tar.gz",
            "bitcoin2050-1.0.0-macos-x86_64.tar.gz",
            "bitcoin2050-1.0.0-windows-x86_64.zip",
        ])

    def test_breaking_what_is_not_the_tag_of_a_version_is_refused(self):
        for tag in ("1.0.0", "v1.0", "v1.0.0-rc1", "v1.0.0\n", "v1.0.0 $(id)", "main", ""):
            with self.assertRaises(release_parts.Refused) as refusal:
                release_parts.version_of_a_tag(tag)
            self.assertEqual(str(refusal.exception), f"{tag}: not the tag of a version, such as v1.0.0")

    def test_breaking_an_unknown_system_is_refused(self):
        with self.assertRaisesRegex(release_parts.Refused, "^solaris: not a system of a release: linux-x86_64, "):
            release_parts.system_named("solaris")

    def test_breaking_another_file_is_not_taken_for_an_archive(self):
        for name in ("SHA256SUMS", "bitcoin2050-1.0.0-linux-x86_64.zip", "bitcoin2050-1.0-linux-x86_64.tar.gz",
                     "bitcoin2050-..-linux-x86_64.tar.gz"):
            with self.assertRaises(release_parts.Refused) as refusal:
                release_parts.system_of_an_archive(name)
            self.assertEqual(str(refusal.exception), f"{name}: not the name of an archive of a release")

    def test_neutral_only_the_ending_of_a_program_depends_on_the_system(self):
        for system in release_parts.SYSTEMS:
            ending = ".exe" if system.name.startswith("windows") else ""
            self.assertEqual(release_parts.program_files(system), [name + ending for name in release_parts.PROGRAMS])

    def test_inverse_the_name_of_an_archive_says_its_version_and_its_system(self):
        for system in release_parts.SYSTEMS:
            name = release_parts.archive_name("10.20.30", system)
            self.assertEqual(release_parts.system_of_an_archive(name), ("10.20.30", system))
            self.assertEqual(release_parts.system_named(system.name), system)

    def test_derived_a_release_has_every_program_of_the_source(self):
        in_the_source = {path.stem for path in PROGRAMS_OF_THE_SOURCE.glob("*.rs")}
        self.assertEqual(set(release_parts.PROGRAMS), in_the_source)
        self.assertEqual(len(release_parts.PROGRAMS), len(in_the_source))


if __name__ == "__main__":
    unittest.main()
