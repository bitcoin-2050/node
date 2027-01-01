# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The inventory of an image, from texts like those that an image holds."""

import unittest
import urllib.parse
from unittest import mock

import inventory
from build_image import Refused

DEBIAN = {"status.d/libc6": "Package: libc6\nVersion: 2.41-12\nDescription: GNU C Library\n Version: of nothing\n",
          "status.d/libc6.md5sums": "00  usr/lib/libc.so.6\n",
          "status.d/base-files": "Package: base-files\nVersion: 1:13.8+deb13u8\n"}
LICENSES = ("First the list.\n\naes 0.9.4: MIT OR Apache-2.0\n    https://example.org/aes\nlibc 0.2.190: MIT/Apache-2.0\n\n"
            "The MIT License\n")
IMAGE = "ghcr.io/bitcoin-2050/bitcoin-node@sha256:" + "a" * 64
PACKAGES = [("base-files", "1:13.8+deb13u8"), ("libc6", "2.41-12")]
LIBRARIES = [("aes", "0.9.4", "MIT OR Apache-2.0"), ("libc", "0.2.190", "MIT OR Apache-2.0")]


class InventoryTests(unittest.TestCase):
    def document(self):
        return inventory.document(IMAGE, "2026-12-31T00:00:00Z", PACKAGES, LIBRARIES)

    def test_passing_the_packages_and_the_libraries_are_read(self):
        self.assertEqual(inventory.debian_packages(DEBIAN), PACKAGES)
        self.assertEqual(inventory.compiled_libraries(LICENSES), LIBRARIES)

    def test_breaking_a_text_without_what_is_looked_for_is_refused(self):
        with self.assertRaisesRegex(Refused, "broken does not say its name and its version"):
            inventory.debian_packages({"broken": "Package: libc6\n"})
        with self.assertRaisesRegex(Refused, "no package in"):
            inventory.debian_packages({})
        with self.assertRaisesRegex(Refused, "no library in"):
            inventory.compiled_libraries("The MIT License\n")

    def test_breaking_a_name_without_its_digest_is_refused(self):
        with self.assertRaisesRegex(Refused, "give the digest too"):
            inventory.inventory("ghcr.io/bitcoin-2050/bitcoin-node:latest")

    def test_breaking_machines_that_differ_are_not_described_as_one(self):
        name = IMAGE.partition("@")[0]
        contents = {f"{name}@sha256:amd64": (PACKAGES, LIBRARIES), f"{name}@sha256:arm64": (PACKAGES[:1], LIBRARIES)}
        for machines, refusal in ((("amd64", "arm64"), "does not have the same packages for every machine"),
                                  (("amd64",), "is for 1 kinds of machines")):
            index = {"manifests": [{"platform": {"architecture": machine}, "digest": f"sha256:{machine}"}
                                   for machine in machines]}
            with mock.patch.multiple(inventory, contents_of=contents.get, index_at=lambda image, index=index: index):
                with self.assertRaisesRegex(Refused, refusal):
                    inventory.inventory(IMAGE)

    def test_neutral_the_sums_of_a_package_are_no_package(self):
        without = {name: text for name, text in DEBIAN.items() if not name.endswith(".md5sums")}
        self.assertEqual(inventory.debian_packages(without), inventory.debian_packages(DEBIAN))

    def test_inverse_each_address_leads_back_to_its_package(self):
        addresses = [package["externalRefs"][0]["referenceLocator"] for package in self.document()["packages"][1:]]
        self.assertIn("pkg:deb/debian/base-files@1%3A13.8%2Bdeb13u8", addresses)
        itself = self.document()["packages"][0]["externalRefs"][0]["referenceLocator"]
        self.assertTrue(itself.startswith("pkg:oci/bitcoin-node@sha256:"), itself)
        found = [tuple(urllib.parse.unquote(address).rpartition("/")[2].split("@")) for address in addresses]
        self.assertEqual(found, PACKAGES + [library[:2] for library in LIBRARIES])

    def test_derived_nothing_is_left_of_the_containers_that_were_read(self):
        commands = []

        def run(command):
            commands.append(command)
            return "container"

        texts = {inventory.LIBRARIES: {"licenses": LICENSES}, inventory.DEBIAN_PACKAGES: DEBIAN}
        with mock.patch.multiple(inventory, run=run, files_at=lambda container, path: texts[path]):
            self.assertEqual(inventory.contents_of(IMAGE), (PACKAGES, LIBRARIES))
        self.assertEqual(commands[-1], ["docker", "rm", "--volumes", "container"])

    def test_derived_everything_listed_is_said_to_be_in_the_image(self):
        document = self.document()
        names = {package["SPDXID"] for package in document["packages"]}
        self.assertEqual(len(names), len(document["packages"]))
        self.assertEqual({relation["relatedSpdxElement"] for relation in document["relationships"]}, names)


if __name__ == "__main__":
    unittest.main()
