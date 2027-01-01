# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The tests of the list of licenses, on packages made here."""

import pathlib
import tempfile
import unittest

import licenses
from release_parts import Refused

TREE = "bitcoin2050 v1.0.0 (/work/node)\nfast-hash v2.1.0\nfast-hash v2.1.0 (*)\ncurve v0.3.0 (proc-macro)\n"


class LicensesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)

    def package(self, name, version, files, license_name="MIT"):
        folder = self.root / f"{name}-{version}"
        for path, text in files.items():
            (folder / path).parent.mkdir(parents=True, exist_ok=True)
            (folder / path).write_text(text, encoding="utf-8")
        return {"name": name, "version": version, "license": license_name, "repository": f"https://example.org/{name}",
                "manifest_path": str(folder / "Cargo.toml")}

    def test_passing_a_library_is_listed_with_its_license_and_its_text(self):
        text = licenses.third_party_text([self.package("fast-hash", "2.1.0", {"LICENSE-MIT": "Free to use.\n"})])
        self.assertIn("\nfast-hash 2.1.0: MIT\n    https://example.org/fast-hash\n", text)
        self.assertTrue(text.endswith(f"\nfast-hash 2.1.0, LICENSE-MIT\n{licenses.LINE}\n\nFree to use.\n"))

    def test_passing_the_license_of_a_library_in_another_language_is_taken_too(self):
        package = self.package("curve", "0.3.0", {"LICENSE": "Ours.", "depend/curve-c/COPYING": "That of the C."})
        self.assertIn(f"\ncurve 0.3.0, depend/curve-c/COPYING\n{licenses.LINE}\n\nThat of the C.\n",
                      licenses.third_party_text([package]))

    def test_breaking_a_package_that_does_not_say_its_license_is_refused(self):
        with self.assertRaises(Refused) as refusal:
            licenses.third_party_text([self.package("secret", "1.0.0", {}, license_name=None)])
        self.assertEqual(str(refusal.exception), "secret 1.0.0 does not say its license")

    def test_breaking_a_library_that_nothing_describes_is_refused(self):
        metadata = {"packages": [{"name": "fast-hash", "version": "2.1.0"}]}
        with self.assertRaises(Refused) as refusal:
            licenses.packages_named(TREE, metadata)
        self.assertEqual(str(refusal.exception), "cargo metadata does not know [('curve', 'v0.3.0')]")

    def test_neutral_what_serves_the_tests_of_a_package_is_left_out(self):
        package = self.package("fast-hash", "2.1.0", {"LICENSE": "Free.", "tests/data/LICENSE": "Of a file of tests."})
        self.assertNotIn("Of a file of tests.", licenses.third_party_text([package]))

    def test_neutral_another_version_that_is_not_compiled_is_left_out(self):
        packages = [{"name": "fast-hash", "version": "2.1.0"}, {"name": "fast-hash", "version": "1.9.0"},
                    {"name": "curve", "version": "0.3.0"}, {"name": "bitcoin2050", "version": "1.0.0"}]
        named = licenses.packages_named(TREE, {"packages": packages})
        self.assertEqual([licenses.title_of(package) for package in named], ["curve 0.3.0", "fast-hash 2.1.0"])

    def test_inverse_a_package_without_any_text_is_said_to_have_none(self):
        text = licenses.third_party_text([self.package("curve", "0.3.0", {"README.md": "Free."}, "CC0-1.0")])
        self.assertIn("\ncurve 0.3.0: CC0-1.0, whose package carries no text of it\n", text)

    def test_derived_a_text_that_two_libraries_carry_is_written_once(self):
        packages = [self.package("curve", "0.3.0", {"LICENSE": "The same text.\n"}),
                    self.package("fast-hash", "2.1.0", {"LICENSE-MIT": "The same text.  \r\n\n"})]
        text = licenses.third_party_text(packages)
        self.assertEqual(text.count("The same text."), 1)
        self.assertIn("\ncurve 0.3.0, LICENSE\nfast-hash 2.1.0, LICENSE-MIT\n", text)


if __name__ == "__main__":
    unittest.main()
