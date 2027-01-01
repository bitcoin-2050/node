# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of what opens an archive and judges its programs. The programs themselves are tried by the release."""

import contextlib
import io
import pathlib
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
import zipfile

import build_archive
import release_parts
import try_archive
from release_parts import Refused
from test_build_archive import COMMIT, filled_folder

SOURCE = pathlib.Path(__file__).resolve().parents[2] / "src"


class TryArchiveTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name)
        self.destination = self.work / "unpacked"
        self.destination.mkdir()
        said = contextlib.redirect_stdout(io.StringIO())
        self.said = said.__enter__()
        self.addCleanup(said.__exit__, None, None, None)

    def packed(self, system):
        return build_archive.pack(filled_folder(self.work, system), system, COMMIT, self.work)

    def test_passing_an_archive_is_opened_into_its_folder(self):
        for system in release_parts.SYSTEMS:
            folder, version, found = try_archive.unpack(self.packed(system), self.destination)
            self.assertEqual((version, found), ("1.0.0", system))
            self.assertEqual(sorted(path.name for path in folder.iterdir()), release_parts.files_of_an_archive(system))

    def test_breaking_an_archive_with_one_file_too_many_is_not_opened(self):
        system = release_parts.system_named("linux-aarch64")
        path = self.work / release_parts.archive_name("1.0.0", system)
        for stranger in ("../outside", f"{release_parts.folder_name('1.0.0', system)}/more"):
            with tarfile.open(path, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo(stranger))
            with self.assertRaises(Refused) as refusal:
                try_archive.unpack(path, self.destination)
            self.assertEqual(str(refusal.exception), f"{path.name} holds its 12 files")
            self.assertEqual(list(self.destination.iterdir()), [])

    def test_breaking_a_zip_that_leads_elsewhere_is_not_opened(self):
        system = release_parts.system_named("windows-x86_64")
        path = self.work / release_parts.archive_name("1.0.0", system)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("..\\outside.exe", b"MZ")
        with self.assertRaises(Refused):
            try_archive.unpack(path, self.destination)
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_breaking_a_program_that_fails_is_a_failure_that_says_what_it_answered(self):
        with self.assertRaises(Refused) as refusal:
            try_archive.answer_of([sys.executable, "-c", "print('no such wallet'); raise SystemExit(3)"], "getbalance")
        self.assertEqual(str(refusal.exception), "getbalance -> no such wallet")

    def test_neutral_a_program_that_says_nothing_is_not_a_failure(self):
        self.assertEqual(try_archive.answer_of([sys.executable, "-c", ""], "stop"), "")
        self.assertEqual(self.said.getvalue(), "ok: stop -> nothing\n")

    def test_neutral_a_python_without_the_filter_of_archives_opens_the_same_files(self):
        system = release_parts.system_named("linux-x86_64")
        whole = tarfile.TarFile.extractall
        with unittest.mock.patch.object(tarfile.TarFile, "extractall", lambda opened, path: whole(opened, path)):
            folder, _, _ = try_archive.unpack(self.packed(system), self.destination)
        self.assertEqual(sorted(path.name for path in folder.iterdir()), release_parts.files_of_an_archive(system))

    def test_inverse_what_is_as_expected_is_said_and_goes_on(self):
        self.assertIsNone(try_archive.check(True, "the shop is paid"))
        self.assertEqual(self.said.getvalue(), "ok: the shop is paid\n")

    def test_derived_what_the_trial_relies_on_is_in_the_source(self):
        settings = "\n".join(path.read_text(encoding="utf-8") for path in (SOURCE / "settings").rglob("*.rs"))
        for option in try_archive.WITHOUT_ANYBODY:
            self.assertIn(f'"{option.lstrip("-").split("=")[0]}"', settings)
        daemon = (SOURCE / "bin/bitcoin2050d.rs").read_text(encoding="utf-8")
        self.assertIn(f'"{try_archive.LAST_WORDS.strip()}', daemon)


if __name__ == "__main__":
    unittest.main()
