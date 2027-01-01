# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of what a program asks of a computer, on a few bytes in the place of a program."""

import os
import pathlib
import tempfile
import unittest

import build_archive
import needs
import release_parts
from release_parts import Refused, system_named

LINUX, WINDOWS = system_named("linux-x86_64"), system_named("windows-x86_64")
ARM_MAC, INTEL_MAC = system_named("macos-aarch64"), system_named("macos-x86_64")
# As `readelf --dynamic` and `otool -l` write them.
NEEDED = " 0x0000000000000001 (NEEDED)             Shared library: [{}]\n"
OLDEST_OF_AN_ARM_MAC = "      cmd LC_BUILD_VERSION\n  cmdsize 32\n platform 1\n    minos 11.0\n      sdk 26.0\n"
OLDEST_OF_AN_INTEL_MAC = "      cmd LC_VERSION_MIN_MACOSX\n  cmdsize 16\n  version 10.12\n      sdk 26.0\n"

class NeedsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.program = pathlib.Path(directory.name, "bitcoin2050d")

    def refusal_of(self, check, *arguments):
        with self.assertRaises(Refused) as refusal:
            check(*arguments)
        return str(refusal.exception)

    def test_passing_a_program_that_every_system_can_start_is_accepted(self):
        self.program.write_bytes(b"\x7fELF\0libc.so.6\0GLIBC_2.17\0GLIBC_2.31\0GLIBC_2.2.5\0")
        needs.check_c_library(LINUX, self.program)
        needs.check_libraries_of_linux(self.program, NEEDED.format("libgcc_s.so.1") + NEEDED.format("libc.so.6"))
        self.program.write_bytes(b"MZ\0KERNEL32.dll\0bcryptprimitives.dll\0WS2_32.dll\0")
        needs.check_windows(WINDOWS, self.program)
        needs.check_libraries_of_macos(self.program, "bitcoin2050d:\n\t/usr/lib/libSystem.B.dylib (current 1.0)\n")
        needs.check_oldest_macos(ARM_MAC, self.program, OLDEST_OF_AN_ARM_MAC)
        needs.check_oldest_macos(INTEL_MAC, self.program, OLDEST_OF_AN_INTEL_MAC)

    def test_breaking_a_newer_c_library_is_refused(self):
        self.program.write_bytes(b"\x7fELF\0GLIBC_2.17\0GLIBC_2.34\0")
        self.assertEqual(self.refusal_of(needs.check_c_library, LINUX, self.program),
                         f"{self.program} asks for the C library 2.34, newer than 2.31")

    def test_breaking_a_library_that_windows_does_not_bring_is_refused(self):
        self.program.write_bytes(b"MZ\0KERNEL32.dll\0VCRUNTIME140.dll\0VCRUNTIME140_1.dll\0")
        self.assertEqual(self.refusal_of(needs.check_windows, WINDOWS, self.program), f"{self.program} asks for VCRUNTIME140.dll, "
                         "VCRUNTIME140_1.dll, which a new Windows does not have")

    def test_breaking_a_library_installed_apart_on_a_mac_is_refused(self):
        answer = "bitcoin2050d:\n\t/opt/homebrew/lib/libzstd.1.dylib (current 1.5)\n\t/usr/lib/libSystem.B.dylib (1)\n"
        self.assertEqual(self.refusal_of(needs.check_libraries_of_macos, self.program, answer),
                         f"{self.program} asks for ['/opt/homebrew/lib/libzstd.1.dylib'], and macOS has those of its own "
                         "folders alone")

    def test_breaking_a_library_that_some_linux_do_not_have_is_refused(self):
        answer = NEEDED.format("libssl.so.3") + NEEDED.format("libc.so.6")
        self.assertEqual(self.refusal_of(needs.check_libraries_of_linux, self.program, answer),
                         f"{self.program} asks for ['libssl.so.3'], which not every Linux has")

    def test_breaking_another_oldest_macos_than_the_one_of_the_text_is_refused(self):
        self.assertEqual(self.refusal_of(needs.check_oldest_macos, INTEL_MAC, self.program, OLDEST_OF_AN_ARM_MAC),
                         f"{self.program} is made for macOS 11.0 or later, and its README.txt says 10.12")
        self.assertIn("one that it does not say", self.refusal_of(needs.check_oldest_macos, ARM_MAC, self.program, ""))

    def test_breaking_a_program_that_names_the_folder_of_its_builder_is_refused(self):
        folder = self.program.parent
        self.program.write_bytes(f"panicked at {folder}{os.sep}crate{os.sep}lib.rs".encode())
        self.assertEqual(self.refusal_of(needs.check_nobody_is_named, self.program, ["/nobody", str(folder)]),
                         f"{self.program} names a folder of the one who built it: {folder}")

    def test_neutral_a_path_that_only_begins_alike_is_not_that_folder(self):
        self.program.write_bytes(f"panicked at {self.program.parent}-of-another{os.sep}lib.rs".encode())
        needs.check_nobody_is_named(self.program, [str(self.program.parent)])

    def test_neutral_a_version_written_in_a_sentence_is_not_asked_for(self):
        self.program.write_bytes(b"\x7fELF\0GLIBC_2.17\0this message speaks of GLIBC_2.99 too\0")
        needs.check_c_library(LINUX, self.program)

    def test_inverse_a_program_that_asks_for_nothing_is_not_one_of_ours(self):
        self.program.write_bytes(b"\x7fELF, and nothing that is known")
        self.assertEqual(self.refusal_of(needs.check_c_library, LINUX, self.program),
                         f"{self.program} does not say which C library it asks for")
        self.assertIn("asks for no library", self.refusal_of(needs.check_libraries_of_macos, self.program, "bitcoin2050d:\n"))

    def test_derived_each_system_is_checked_and_the_texts_say_the_oldest_one(self):
        self.assertEqual({system.text for system in release_parts.SYSTEMS}, set(needs.CHECKS))
        notes = (build_archive.TEXTS / "notes.md").read_text(encoding="utf-8")
        for system in release_parts.SYSTEMS:
            self.assertIn(f" {system.oldest.removesuffix('.0')} or later", notes)
            readme = build_archive.readme_of("1.0.0", system, build_archive.Commit("0" * 40, 0))
            self.assertIn(f" {system.oldest} or later", readme)


if __name__ == "__main__":
    unittest.main()
