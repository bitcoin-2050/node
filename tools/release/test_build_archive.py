# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of how an archive is made, with a few bytes in the place of each program."""

import os
import pathlib
import subprocess
import tarfile
import tempfile
import unittest
import zipfile

import build_archive
import release_parts
from release_parts import Refused

COMMIT = build_archive.Commit("d32a0b8e56866115fd0f2222956ee9380eeb940e", 1798736400)
AUTHOR = {f"GIT_{role}_{what}": value for role in ("AUTHOR", "COMMITTER")
          for what, value in (("NAME", "Somebody"), ("EMAIL", "somebody@example.org"))}


def filled_folder(parent, system, version="1.0.0"):
    """A folder with every file of an archive, each one saying its own name."""
    folder = pathlib.Path(parent, release_parts.folder_name(version, system))
    folder.mkdir(parents=True)
    for name in release_parts.files_of_an_archive(system):
        (folder / name).write_bytes(f"this is {name}\n".encode())
    return folder


def git(folder, *words):
    subprocess.run(["git", *words], cwd=folder, env={**os.environ, **AUTHOR}, check=True, capture_output=True)


def first_commit(folder, manifest):
    """Makes the folder a clone with one commit, and says which one."""
    (folder / "Cargo.toml").write_text(manifest, encoding="utf-8")
    git(folder, "init", "--quiet")
    git(folder, "add", ".")
    git(folder, "commit", "--quiet", "--message", "First")
    return build_archive.clean_commit_of(folder).identifier


class BuildArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name)

    def clone(self, manifest='[package]\nname = "bitcoin2050"\nversion = "1.0.0"\n'):
        source = self.work / "source"
        source.mkdir()
        first_commit(source, manifest)
        return source

    def refusal_of(self, call, *arguments):
        with self.assertRaises(Refused) as refusal:
            call(*arguments)
        return str(refusal.exception)

    def test_passing_the_programs_may_be_run_and_the_texts_may_not(self):
        system = release_parts.system_named("linux-x86_64")
        path = build_archive.pack(filled_folder(self.work, system), system, COMMIT, self.work)
        self.assertEqual(path.name, "bitcoin2050-1.0.0-linux-x86_64.tar.gz")
        with tarfile.open(path) as archive:
            modes = {member.name.split("/")[-1]: member.mode for member in archive.getmembers() if member.isfile()}
        programs = {name for name, mode in modes.items() if mode == 0o755}
        self.assertEqual(programs, set(release_parts.PROGRAMS))
        self.assertEqual({mode for name, mode in modes.items() if name not in programs}, {0o644})

    def test_passing_the_commit_and_the_version_are_those_of_the_clone(self):
        source = self.clone()
        commit = build_archive.clean_commit_of(source)
        self.assertRegex(commit.identifier, "^[0-9a-f]{40}$")
        self.assertEqual(build_archive.version_of(source), "1.0.0")

    def test_breaking_a_clone_that_was_changed_is_refused(self):
        source = self.clone()
        (source / "Cargo.toml").write_text("changed", encoding="utf-8")
        self.assertEqual(self.refusal_of(build_archive.clean_commit_of, source),
                         f"{source} has changes that no commit holds: M Cargo.toml")

    def test_breaking_a_folder_with_a_file_missing_or_one_too_many_is_refused(self):
        system = release_parts.system_named("macos-aarch64")
        folder = filled_folder(self.work, system)
        (folder / "notes-of-the-builder.txt").write_text("not for others", encoding="utf-8")
        self.assertIn("notes-of-the-builder.txt", self.refusal_of(build_archive.pack, folder, system, COMMIT, self.work))
        (folder / "notes-of-the-builder.txt").unlink()
        (folder / "LICENSE").unlink()
        self.assertTrue(self.refusal_of(build_archive.pack, folder, system, COMMIT, self.work).startswith(f"{folder} holds "))

    def test_breaking_a_command_that_fails_stops_the_build(self):
        refusal = self.refusal_of(build_archive.answer_of, ["git", "show", "no-such-commit"], self.clone())
        self.assertTrue(refusal.endswith("git show no-such-commit: exit code 128"), refusal)

    def test_neutral_the_day_and_the_folder_of_the_build_change_nothing(self):
        for system in release_parts.SYSTEMS:
            first = filled_folder(self.work / f"{system.name}-monday", system)
            second = filled_folder(self.work / f"{system.name}-sunday", system)
            for path in second.iterdir():
                os.utime(path, (0, 0))
                path.chmod(0o600)
            archives = [build_archive.pack(folder, system, COMMIT, folder.parent) for folder in (first, second)]
            self.assertEqual(archives[0].read_bytes(), archives[1].read_bytes(), system.name)

    def test_neutral_the_version_of_a_dependency_is_not_that_of_the_node(self):
        source = self.clone('[package]\nname = "bitcoin2050"\n\n[dependencies.aes]\nversion = "0.9.4"\n')
        self.assertEqual(self.refusal_of(build_archive.version_of, source), f"{source / 'Cargo.toml'} says no version")

    def test_neutral_each_folder_of_the_builder_has_another_name(self):
        source = self.clone()
        named = build_archive.names_of_folders(source, source / "target")
        self.assertEqual(list(named.values()), ["/home", "/rust", "/cargo", "/source", "/build"])
        self.assertEqual(list(named)[-2:], [str(source), str(source / "target")])

    def test_inverse_what_is_unpacked_is_what_was_packed(self):
        for system in release_parts.SYSTEMS:
            folder = filled_folder(self.work, system)
            path = build_archive.pack(folder, system, COMMIT, self.work)
            unpacked = self.work / f"{system.name}-unpacked"
            opened = zipfile.ZipFile(path) if system.archive_ending == ".zip" else tarfile.open(path)
            with opened as archive:
                archive.extractall(unpacked)
            for original in folder.iterdir():
                self.assertEqual((unpacked / folder.name / original.name).read_bytes(), original.read_bytes())

    def test_derived_the_text_of_each_archive_is_about_that_archive(self):
        for system in release_parts.SYSTEMS:
            text = build_archive.readme_of("1.0.0", system, COMMIT)
            named = {word for word in text.replace(".\n", "\n").split() if word.startswith("bitcoin2050-1.0.0-")}
            self.assertEqual({word.rstrip(".") for word in named}, {release_parts.archive_name("1.0.0", system)})
            self.assertIn(COMMIT.identifier, text)
            self.assertNotRegex(text, r"[{}]")
            for name in release_parts.PROGRAMS:
                self.assertRegex(text, rf"(?m)^    {name}  +\S")


if __name__ == "__main__":
    unittest.main()
