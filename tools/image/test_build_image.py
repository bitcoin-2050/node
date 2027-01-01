# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The sums, the names of a version and the commands that make its image. Nothing here calls docker nor the network."""

import hashlib
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import build_image
from build_image import Refused, Registry

SUMS = {"amd64": "a" * 64, "arm64": "b" * 64}
DIGEST = "sha256:" + "c" * 64


class SumsOfARelease(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = pathlib.Path(directory.name)
        self.names = [build_image.archive_name("1.2.3", machine) for machine in build_image.ARCHIVES]
        for name in self.names:
            (self.folder / name).write_bytes(name.encode())
        self.sums = {name: hashlib.sha256(name.encode()).hexdigest() for name in self.names}
        self.write_sums(self.sums)

    def write_sums(self, sums):
        text = "".join(f"{value}  {name}\n" for name, value in sums.items())
        (self.folder / build_image.SUMS).write_text(text, encoding="utf-8")

    def test_passing_the_sum_of_each_archive_is_computed_and_compared(self):
        found = build_image.checked_sums("1.2.3", self.folder)
        self.assertEqual(found, {"amd64": self.sums[self.names[0]], "arm64": self.sums[self.names[1]]})

    def test_breaking_an_archive_that_is_not_the_one_told_is_refused(self):
        (self.folder / self.names[1]).write_bytes(b"something else")
        with self.assertRaisesRegex(Refused, r"linux-aarch64\.tar\.gz: its sum is .*, and SHA256SUMS says"):
            build_image.checked_sums("1.2.3", self.folder)

    def test_breaking_an_archive_that_the_sums_do_not_name_is_refused(self):
        self.write_sums({self.names[0]: self.sums[self.names[0]]})
        with self.assertRaisesRegex(Refused, "says None"):
            build_image.checked_sums("1.2.3", self.folder)

    def test_breaking_a_line_that_is_no_sum_is_refused(self):
        with self.assertRaisesRegex(Refused, "not a sum and a name: 'hello'"):
            build_image.sums_written("hello\n")

    def test_neutral_the_archives_of_other_systems_change_nothing(self):
        expected = build_image.checked_sums("1.2.3", self.folder)
        self.write_sums({**self.sums, "bitcoin2050-1.2.3-windows-x86_64.zip": "0" * 64})
        self.assertEqual(build_image.checked_sums("1.2.3", self.folder), expected)


class NamesOfAVersion(unittest.TestCase):
    def test_passing_the_highest_version_takes_every_short_name(self):
        self.assertEqual(build_image.names_of_a_version("1.2.3", ["1.2.3", "1.2.2"]), ["1.2.3", "1.2", "1", "latest"])

    def test_neutral_a_correction_of_an_older_version_leaves_the_names_of_the_newer_one(self):
        self.assertEqual(build_image.names_of_a_version("1.0.5", ["1.0.5", "1.1.0", "1.0.4"]), ["1.0.5", "1.0"])
        self.assertEqual(build_image.names_of_a_version("1.9.1", ["2.0.0", "1.9.1"]), ["1.9.1", "1.9", "1"])

    def test_derived_versions_are_compared_as_numbers(self):
        self.assertEqual(build_image.names_of_a_version("1.9.0", ["1.10.0", "1.9.0"]), ["1.9.0", "1.9"])
        self.assertEqual(build_image.names_of_a_version("1.10.0", ["1.10.0", "1.9.0"]), ["1.10.0", "1.10", "1", "latest"])

    def test_breaking_what_is_not_a_published_release_has_no_name(self):
        with self.assertRaisesRegex(Refused, "v1.2.3 is not a published release"):
            build_image.names_of_a_version("1.2.3", ["1.2.2"])

    def test_breaking_what_is_not_the_tag_of_a_release_is_refused(self):
        for tag in ("1.0.0", "v1.0", "v1.0.0-rc1", "main", "v1.0.0 --push", "v1.0.0\n", "v\uff11.0.0"):
            with self.assertRaisesRegex(Refused, "not the tag of a release"):
                build_image.version_of(tag)

    def test_inverse_a_tag_gives_back_its_version(self):
        self.assertEqual(f"v{build_image.version_of('v1.20.3')}", "v1.20.3")


class AnswersOfARegistry(unittest.TestCase):
    """What docker writes for each answer, as the registries of GitHub and of Docker gave it."""
    IMAGE = "registry.example/node:1.0.0"

    def asked(self, returncode, stdout="", stderr=""):
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], returncode, stdout, stderr)):
            return build_image.asked_of_a_registry(self.IMAGE)

    def test_passing_an_image_that_is_there_gives_its_digest(self):
        self.assertEqual(self.asked(0, stdout=f"{DIGEST}\n"), DIGEST)

    def test_inverse_one_that_is_not_is_a_clear_no(self):
        self.assertIs(self.asked(1, stderr=f"ERROR: {self.IMAGE}: not found\n"), Registry.HAS_NONE)

    def test_breaking_a_repository_that_does_not_exist_or_is_private_is_not_a_no(self):
        for answer in ("ERROR: failed to authorize: failed to fetch anonymous token: unexpected status from GET request to "
                       "https://ghcr.io/token?service=ghcr.io: 403 Forbidden",
                       "ERROR: pull access denied, repository does not exist or may require authorization: server message: "
                       "insufficient_scope: authorization failed"):
            self.assertIs(self.asked(1, stderr=answer), Registry.WILL_NOT_SAY)

    def test_breaking_a_registry_that_does_not_answer_ends_it(self):
        for answer in ("ERROR: dial tcp: connection refused", "ERROR: 500 Internal Server Error", 'ERROR: builder "x" not found',
                       "ERROR: other.example/node:1.0.0: not found"):
            with self.assertRaisesRegex(Refused, "the registry does not answer"):
                self.asked(1, stderr=answer)


class Publication(unittest.TestCase):
    """The steps, with registries played by hand: what each name leads to, and the repositories that exist."""
    HERE, THERE = "registry.example/node", "other.example/node"

    def setUp(self):
        self.named, self.repositories, self.commands = {}, set(), []
        self.releases = ["1.0.0"]
        self.built = ("amd64", "arm64")

    def ask(self, image):
        if image.rpartition(":")[0] not in self.repositories:
            return Registry.WILL_NOT_SAY
        return self.named.get(image, Registry.HAS_NONE)

    def run_command(self, command, **_):
        self.commands.append(command)
        if "--raw" in command:
            entries = [{"platform": {"architecture": machine}, "digest": f"sha256:{machine}"}
                       for machine in (*self.built, "unknown")]
            return json.dumps({"manifests": entries})
        for word, name in zip(command, command[1:]):
            if word == "--tag":
                self.arrive(name, command[-1].partition("@")[2])
        return ""

    def arrive(self, name, digest):
        repository, separator, _ = name.partition("@")
        if separator:
            self.repositories.add(repository)
        else:
            self.named[name] = digest

    def build(self, *_):
        self.repositories.add(self.HERE)
        return DIGEST

    def played(self, step):
        with mock.patch.multiple(build_image, run=self.run_command, asked_of_a_registry=self.ask, build=self.build,
                                 published_versions=lambda: self.releases, date_of=lambda tag: "1",
                                 signed_sums=lambda tag, version: SUMS):
            return step()

    def push(self, tried=None):
        return self.played(lambda: build_image.push("v1.0.0", "1.0.0", self.HERE, tried))

    def name(self, place=None):
        return self.played(lambda: build_image.give_its_names("1.0.0", f"{self.HERE}@{DIGEST}", place))

    def every_name(self, image):
        return {f"{image}:{name}": DIGEST for name in ("1.0.0", "1.0", "1", "latest")}

    def tried(self, arm64="sha256:arm64"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        folder = pathlib.Path(directory.name)
        (folder / "digest-amd64").write_text("digest=sha256:amd64\n", encoding="utf-8")
        (folder / "digest-arm64").write_text(f"digest={arm64}\n", encoding="utf-8")
        return folder

    def test_passing_the_first_version_of_all_goes_to_both_registries(self):
        """Neither says anything of a repository that does not exist yet."""
        self.assertEqual(self.push(self.tried()), DIGEST)
        self.assertEqual(self.name(), DIGEST)
        self.assertEqual(self.named, self.every_name(self.HERE))
        self.assertEqual(self.name(self.THERE), DIGEST)
        self.assertEqual(self.named, {**self.every_name(self.HERE), **self.every_name(self.THERE)})

    def test_breaking_what_was_not_tried_is_refused(self):
        for folder, built in ((self.tried("sha256:other"), ("amd64", "arm64")), (self.tried(), ("amd64",))):
            self.built = built
            with self.assertRaisesRegex(Refused, "what was built is not what was tried"):
                self.push(folder)

    def test_breaking_a_version_that_is_published_stays_as_it_is(self):
        self.repositories = {self.HERE, self.THERE}
        self.named = {f"{self.HERE}:1.0.0": "sha256:before", f"{self.THERE}:1.0.0": "sha256:before"}
        before = dict(self.named)
        for step in (self.push, self.name, lambda: self.name(self.THERE)):
            with self.assertRaisesRegex(Refused, "what a version names never changes"):
                step()
        self.assertEqual(self.named, before)

    def test_breaking_nothing_is_named_while_the_registry_will_not_say(self):
        with self.assertRaisesRegex(Refused, "the registry does not say whether it is published"):
            self.name()
        self.assertEqual(self.named, {})

    def test_inverse_a_copy_that_failed_in_the_middle_is_finished_by_another_start(self):
        self.repositories = {self.HERE, self.THERE}
        self.named = {f"{self.THERE}:1.0.0": DIGEST}
        self.assertEqual(self.name(self.THERE), DIGEST)
        self.assertEqual(self.named, self.every_name(self.THERE))

    def test_neutral_a_push_gives_no_name(self):
        self.push(self.tried())
        self.assertEqual(self.named, {})

    def test_neutral_a_copy_started_late_leaves_the_names_of_a_newer_version(self):
        self.releases = ["1.0.0", "1.1.0"]
        self.repositories = {self.THERE}
        self.named = {f"{self.THERE}:{name}": "sha256:newer" for name in ("1.1.0", "1.1", "1", "latest")}
        newer = dict(self.named)
        self.name(self.THERE)
        self.assertEqual(self.named, {**newer, f"{self.THERE}:1.0.0": DIGEST, f"{self.THERE}:1.0": DIGEST})

    def test_derived_the_versions_come_from_the_releases_that_people_see(self):
        with mock.patch.object(build_image, "run", return_value="v1.1.0\nv1.0.0\nnightly\nv1.0.0-rc1") as asked:
            self.assertEqual(build_image.published_versions(), ["1.1.0", "1.0.0"])
        self.assertIn(".draft or .prerelease | not", " ".join(asked.call_args[0][0]))


class Commands(unittest.TestCase):
    def test_derived_every_way_builds_the_same_files(self):
        """What follows the destination is the same, and so is what comes before."""
        commands = [build_image.build_command("1.0.0", SUMS, destination)
                    for destination in (["--load"], build_image.for_every_machine("type=registry"))]
        self.assertEqual({tuple(command[:command.index("--build-arg") + 6]) for command in commands},
                         {tuple(commands[0][:commands[0].index("--build-arg") + 6])})
        self.assertIn(f"SHA256_ARM64={SUMS['arm64']}", commands[0])

    def test_derived_the_builder_is_one_image(self):
        self.assertRegex(build_image.BUILDKIT, r"^moby/buildkit:v[\d.]+@sha256:[0-9a-f]{64}$")

    def test_derived_what_a_registry_shows_is_what_the_image_says(self):
        dockerfile = build_image.DOCKERFILE.read_text(encoding="utf-8")
        for name, value in build_image.SHOWN_BY_REGISTRIES.items():
            self.assertIn(f'{name}="{value}"', dockerfile)


if __name__ == "__main__":
    unittest.main()
