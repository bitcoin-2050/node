# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of the last steps of a release: its version, its sums and its text."""

import hashlib
import pathlib
import tempfile
import unittest

import build_archive
import finish_release
import release_parts
from release_parts import Refused
from test_build_archive import COMMIT, filled_folder, first_commit

ADDRESS = "https://github.com/bitcoin-2050/node/releases/download/v1.0.0/"


class FinishReleaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = pathlib.Path(directory.name)

    def write_archives(self, commit=COMMIT, systems=release_parts.SYSTEMS):
        with tempfile.TemporaryDirectory() as work:
            for system in systems:
                folder = filled_folder(work, system)
                text = build_archive.readme_of("1.0.0", system, commit)
                build_archive.write_text(folder / release_parts.README, text)
                build_archive.pack(folder, system, commit, self.folder)

    def sums(self):
        return finish_release.sums_of(self.folder, "1.0.0", COMMIT.identifier)

    def refusal_of(self, call, *arguments):
        with self.assertRaises(Refused) as refusal:
            call(*arguments)
        return str(refusal.exception)

    def refusal_of_the_sums(self):
        return self.refusal_of(finish_release.sums_of, self.folder, "1.0.0", COMMIT.identifier)

    def test_passing_the_tag_of_the_version_of_the_source_is_released(self):
        commit = first_commit(self.folder, '[package]\nversion = "1.0.0"\n')
        self.assertEqual(finish_release.source_to_release("v1.0.0", self.folder), ("1.0.0", commit))

    def test_breaking_the_tag_of_another_version_is_refused(self):
        first_commit(self.folder, '[package]\nversion = "1.0.0"\n')
        self.assertEqual(self.refusal_of(finish_release.source_to_release, "v1.0.1", self.folder),
                         "the tag is v1.0.1, and Cargo.toml says 1.0.0")

    def test_breaking_an_archive_of_another_commit_is_refused(self):
        self.write_archives()
        other = build_archive.Commit("f" * 40, COMMIT.seconds)
        for system in (release_parts.system_named("macos-x86_64"), release_parts.system_named("windows-x86_64")):
            self.write_archives(other, [system])
            self.assertEqual(self.refusal_of_the_sums(), f"{release_parts.archive_name('1.0.0', system)} was built from the "
                             f"commit {other.identifier}, and the release is that of {COMMIT.identifier}")
            self.write_archives(COMMIT, [system])

    def test_breaking_an_archive_that_says_no_commit_is_refused(self):
        self.write_archives()
        name = "bitcoin2050-1.0.0-macos-aarch64.tar.gz"
        (self.folder / name).write_bytes(b"not an archive")
        self.assertRegex(self.refusal_of_the_sums(), f"^{name}: its README.txt cannot be read: ")
        system = release_parts.system_named("macos-aarch64")
        with tempfile.TemporaryDirectory() as work:
            build_archive.pack(filled_folder(work, system), system, COMMIT, self.folder)
        self.assertEqual(self.refusal_of_the_sums(), f"{name}: its README.txt says 0 commits")

    def test_breaking_a_draft_that_keeps_another_file_is_refused(self):
        built, attached = self.folder / "built", self.folder / "attached"
        for folder in (built, attached):
            folder.mkdir()
            (folder / "SHA256SUMS").write_bytes(b"the same")
        (attached / "bitcoin2050-0.9.0-windows-x86_64.zip").write_bytes(b"of a run before")
        refusal = self.refusal_of(finish_release.refuse_any_difference, built, attached)
        self.assertEqual(refusal, f"{built} and {attached} do not hold the same files: ['bitcoin2050-0.9.0-windows-x86_64.zip']")
        (attached / "bitcoin2050-0.9.0-windows-x86_64.zip").unlink()
        (attached / "SHA256SUMS").write_bytes(b"cut")
        refusal = self.refusal_of(finish_release.refuse_any_difference, built, attached)
        self.assertTrue(refusal.endswith("do not hold the same files: ['SHA256SUMS']"))

    def test_breaking_a_release_without_one_of_its_archives_is_refused(self):
        self.write_archives()
        (self.folder / "bitcoin2050-1.0.0-windows-x86_64.zip").unlink()
        self.assertRegex(self.refusal_of_the_sums(), "^.* holds .*, and the release is")

    def test_breaking_a_file_that_is_not_of_the_release_is_refused(self):
        self.write_archives()
        (self.folder / "bitcoin2050-1.0.1-windows-x86_64.zip").write_bytes(b"another version")
        self.assertIn("bitcoin2050-1.0.1-windows-x86_64.zip", self.refusal_of_the_sums())

    def test_breaking_an_empty_archive_or_a_link_in_its_place_is_refused(self):
        self.write_archives()
        name = "bitcoin2050-1.0.0-linux-aarch64.tar.gz"
        (self.folder / name).write_bytes(b"")
        self.assertEqual(self.refusal_of_the_sums(), f"{name} is not a file with something in it")
        (self.folder / name).unlink()
        (self.folder / name).symlink_to(self.folder / "bitcoin2050-1.0.0-linux-x86_64.tar.gz")
        self.assertEqual(self.refusal_of_the_sums(), f"{name} is not a file with something in it")

    def test_neutral_computing_the_sums_changes_no_archive(self):
        self.write_archives()
        before = {path.name: path.read_bytes() for path in self.folder.iterdir()}
        self.sums()
        self.assertEqual({path.name: path.read_bytes() for path in self.folder.iterdir()}, before)

    def test_neutral_the_same_files_in_two_folders_are_accepted(self):
        self.write_archives()
        self.assertEqual(finish_release.refuse_any_difference(self.folder, self.folder),
                         sorted(release_parts.archive_names("1.0.0")))

    def test_inverse_each_line_leads_back_to_its_file(self):
        self.write_archives()
        lines = self.sums().splitlines()
        self.assertEqual(len(lines), len(release_parts.SYSTEMS))
        for line in lines:
            # Two spaces, as `sha256sum --check` reads them.
            digest, name = line.split("  ")
            self.assertEqual(digest, hashlib.sha256((self.folder / name).read_bytes()).hexdigest())

    def test_derived_the_text_of_the_release_leads_to_each_archive(self):
        text = finish_release.notes_of("1.0.0", COMMIT.identifier)
        self.assertIn(f"`{COMMIT.identifier}`", text)
        for name in release_parts.archive_names("1.0.0"):
            self.assertIn(f"[{name}]({ADDRESS}{name})", text)
        self.assertEqual(text.count(ADDRESS), len(release_parts.SYSTEMS))
        self.assertNotRegex(text, r"[{}]")


if __name__ == "__main__":
    unittest.main()
