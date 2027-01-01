# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Which release an image is compared with. Docker and the releases are played by hand."""

import contextlib
import hashlib
import io
import pathlib
import tarfile
import tempfile
import unittest
import urllib.error
from unittest import mock

import build_image
import try_image

PROGRAMS = {f"bitcoin2050-program-{number}": b"made from v1.0.0" for number in range(try_image.PROGRAMS_IN_A_RELEASE)}
ARCHIVE = "bitcoin2050-1.0.0-linux-x86_64.tar.gz"


def archive_of(files):
    written = io.BytesIO()
    with tarfile.open(fileobj=written, mode="w:gz") as opened:
        for name, content in files.items():
            member = tarfile.TarInfo(f"bitcoin2050-1.0.0/{name}")
            member.size = len(content)
            opened.addfile(member, io.BytesIO(content))
    return written.getvalue()


def sums_of(files):
    return {name: hashlib.sha256(content).hexdigest() for name, content in files.items()}


class ReleaseOfAnImage(unittest.TestCase):
    """The Dockerfile names another version than the image, as it does from a release until someone changes it."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        dockerfile = pathlib.Path(directory.name) / "Dockerfile"
        zeros = "0" * 64
        dockerfile.write_text(f"ARG VERSION=0.9.9\nARG SHA256_AMD64={zeros}\nARG SHA256_ARM64={zeros}\n", encoding="utf-8")
        archive = archive_of(PROGRAMS)
        self.release = {ARCHIVE: archive, try_image.SUMS: f"{hashlib.sha256(archive).hexdigest()}  {ARCHIVE}\n".encode()}
        self.in_the_image = sums_of(PROGRAMS)
        self.label = "1.0.0"
        self.answer_to_a_build = "digest mismatch"
        self.commands = []
        self.start(mock.patch.object(try_image, "DOCKERFILE", dockerfile))
        self.start(mock.patch.object(try_image, "docker", self.docker))
        self.start(mock.patch.object(build_image, "run", lambda command, **_: self.commands.append(tuple(command[1:]))))
        self.start(mock.patch.object(try_image, "files_in_the_image", lambda trial: self.in_the_image))
        self.start(mock.patch.object(try_image.urllib.request, "urlopen", self.download))

    def start(self, patch):
        patch.start()
        self.addCleanup(patch.stop)

    def docker(self, *words, **_):
        self.commands.append(words)
        if words[:2] == ("image", "inspect"):
            return self.label
        return self.answer_to_a_build if "build" in words else ""

    def download(self, address, **_):
        folder, _, name = address.rpartition("/")
        if not folder.endswith("/v1.0.0") or name not in self.release:
            raise urllib.error.URLError(f"{address}: not there")
        return io.BytesIO(self.release[name])

    def tried(self, *words, part="has_the_programs_of_the_release"):
        """How it ended, and what it said."""
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said), self.assertRaises(SystemExit) as ended:
            try_image.main(["my-node", "--platform", "linux/amd64", "--part", part, *words])
        return ended.exception.code, said.getvalue()

    def test_passing_the_image_is_compared_with_the_release_asked_for(self):
        code, said = self.tried("--tag", "v1.0.0")
        self.assertEqual(code, 0, said)
        self.assertIn(f"{ARCHIVE} has the sum that its release tells", said)

    def test_breaking_a_program_of_another_version_is_seen(self):
        self.in_the_image = {**self.in_the_image, "bitcoin2050-program-3": "0" * 64}
        code, said = self.tried("--tag", "v1.0.0")
        self.assertEqual(code, 1)
        self.assertIn("NOT AS EXPECTED: has_the_programs_of_the_release", said)
        self.assertIn("bitcoin2050-program-3", said)

    def test_breaking_an_archive_that_is_not_the_one_told_is_seen(self):
        self.release[try_image.SUMS] = f"{'0' * 64}  {ARCHIVE}\n".encode()
        code, said = self.tried("--tag", "v1.0.0")
        self.assertEqual(code, 1)
        self.assertIn(f"{ARCHIVE} has the sum that its release tells", said)

    def test_breaking_what_is_not_a_release_is_refused(self):
        code, said = self.tried("--tag", "main")
        self.assertEqual(code, 2)
        self.assertIn("main: not the tag of a release", said)

    def test_inverse_without_a_tag_the_image_says_which_release_it_is(self):
        self.assertEqual(self.tried()[0], 0)
        self.label = "1.0.1"
        code, said = self.tried()
        self.assertEqual(code, 1)
        self.assertIn("v1.0.1", said)

    def test_neutral_the_label_does_not_choose_when_a_tag_is_given(self):
        self.label = "1.0.1"
        self.assertEqual(self.tried("--tag", "v1.0.0")[0], 0)

    def test_derived_the_false_archive_is_one_of_the_same_release(self):
        code, said = self.tried("--tag", "v1.0.0", part="refuses_another_archive")
        self.assertEqual(code, 0, said)
        (build,) = [words for words in self.commands if "build" in words]
        self.assertIn("VERSION=1.0.0", build)

    def test_derived_the_false_archive_goes_to_a_builder_of_the_version_that_makes_the_image(self):
        """The Docker of the machines of GitHub did not know an option of the Dockerfile."""
        self.tried("--tag", "v1.0.0", part="refuses_another_archive")
        created, build, removed = [words for words in self.commands if words[0] == "buildx"]
        self.assertEqual((created[1], created[-1]), ("create", f"image={build_image.BUILDKIT}"))
        self.assertEqual(build[build.index("--builder") + 1], created[created.index("--name") + 1])
        self.assertEqual(removed, ("buildx", "rm", try_image.TRIAL_BUILDER))

    def test_breaking_a_build_that_fails_for_another_reason_is_seen_and_leaves_no_builder(self):
        self.answer_to_a_build = "dockerfile parse error on line 15: unknown flag: --unpack"
        code, said = self.tried("--tag", "v1.0.0", part="refuses_another_archive")
        self.assertEqual(code, 1)
        self.assertIn("unknown flag: --unpack", said)
        self.assertIn(("buildx", "rm", try_image.TRIAL_BUILDER), self.commands)


if __name__ == "__main__":
    unittest.main()
