# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The rules that the workflow of a release keeps, and the tests that each one is seen when it is broken."""

import pathlib
import re
import unittest

import build_archive
import release_parts

TEXTS_OF_THE_SYSTEMS = [build_archive.TEXTS / f"{text}.txt" for text in ("linux", "macos", "windows")]
WORKFLOW = pathlib.Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
JOB = re.compile(r"^  ([a-z]+):\n((?:    .*\n|\n)+)", re.MULTILINE)
PINNED_ACTION = re.compile(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+")
PINNED_IMAGE = re.compile(r"[\w./:-]+@sha256:[0-9a-f]{64}")
THE_ONE_THAT_WRITES = "draft"
THE_TAG, ITS_COMMIT = "refs/tags/${{ env.TAG }}", "${{ needs.check.outputs.commit }}"
WRITES = {"contents: write", "id-token: write", "attestations: write"}


def jobs_of(workflow):
    return dict(JOB.findall(workflow[workflow.index("\njobs:\n"):]))


def permissions_of(job):
    block = re.search(r"^    permissions:\n((?:      .*\n)+)", job, re.MULTILINE)
    return {line.strip() for line in block[1].splitlines()} if block else set()


def faults_of(workflow):
    faults = []
    if "\npermissions: {}\n" not in workflow:
        faults.append("a job that says nothing has permissions")
    faults += [f"{action} is not at one commit" for action in re.findall(r"uses: (.+)", workflow)
               if not PINNED_ACTION.fullmatch(action)]
    faults += [f"{image} is not one image" for image in re.findall(r"^ +container: ([^$\n]+)$", workflow, re.MULTILINE)
               if not PINNED_IMAGE.fullmatch(image)]
    for name, job in jobs_of(workflow).items():
        faults += [f"{name}: {fault}" for fault in faults_of_a_job(name, job)]
    return faults


def faults_of_a_job(name, job):
    expected = WRITES if name == THE_ONE_THAT_WRITES else {"contents: read"}
    if permissions_of(job) != expected:
        yield f"its permissions are {sorted(permissions_of(job))}"
    if "timeout-minutes:" not in job:
        yield "nothing ends it"
    if "secrets." in job:
        yield "it reads a secret"
    if job.count("actions/checkout@") != job.count("persist-credentials: false"):
        yield "a clone keeps the token"
    # In full: a branch of that name would be taken first. And read once: a tag may move between two readings.
    if set(re.findall(r" ref: (.+)", job)) - {THE_TAG if name == "check" else ITS_COMMIT}:
        yield "it takes another source than the commit of the tag"
    for script in re.findall(r"run: (?:\|\n((?: {10}.*\n|\n)+)|(.+))", job):
        if "${{" in "".join(script):
            yield "a value is written into a script"
    if name == THE_ONE_THAT_WRITES and re.search(r"cargo|build_archive|try_archive", job):
        yield "it builds or runs a program"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        self.jobs = jobs_of(self.workflow)

    def changed(self, old, new):
        self.assertIn(old, self.workflow)
        return self.workflow.replace(old, new, 1)

    def test_passing_the_workflow_keeps_every_rule(self):
        self.assertEqual(faults_of(self.workflow), [])
        self.assertEqual(list(self.jobs), ["check", "build", "try", "draft"])

    def test_breaking_each_rule_is_seen_when_it_is_broken(self):
        pinned = re.search(r"uses: (actions/checkout)@.+", self.workflow)
        broken = (
            (pinned[0], "uses: actions/checkout@v7", ["actions/checkout@v7 is not at one commit"]),
            ("\npermissions: {}\n", "\n", ["a job that says nothing has permissions"]),
            ("container: buildpack-deps:bullseye@", "container: buildpack-deps:bullseye#",
             ["buildpack-deps:bullseye#"]),
            ("      contents: read\n", "      contents: write\n", ["check: its permissions are ['contents: write']"]),
            ("          persist-credentials: false\n", "", ["check: a clone keeps the token"]),
            ("    timeout-minutes: 10\n", "", ["check: nothing ends it"]),
            ("ref: refs/tags/", "ref: ", ["check: it takes another source than the commit of the tag"]),
            (f"ref: {ITS_COMMIT}", f"ref: {THE_TAG}", ["build: it takes another source than the commit of the tag"]),
            ('source "$TAG" source', "source ${{ inputs.tag }} source", ["check: a value is written into a script"]),
            ("SYSTEM: ${{ matrix.system }}", "KEY: ${{ secrets.KEY }}", ["build: it reads a secret"]),
            ("finish_release.py sums", "build_archive.py sums", ["draft: it builds or runs a program"]),
        )
        for old, new, expected in broken:
            faults = faults_of(self.changed(old, new))
            self.assertEqual(len(faults), 1, (old, faults))
            self.assertTrue(faults[0].startswith(expected[0]), faults)

    def test_neutral_a_name_or_a_comment_may_say_anything(self):
        self.assertEqual(faults_of(self.changed("name: the tag\n", "name: the tag ${{ inputs.tag }}, secrets kept\n")), [])

    def test_inverse_nothing_publishes_what_was_drafted(self):
        commands = re.findall(r"gh release (\w+)((?:.*\\\n)*.*)", self.workflow)
        self.assertEqual([command for command, _ in commands], ["create", "upload", "download"])
        self.assertIn(" --draft ", commands[0][1])
        self.assertNotIn("--draft=false", self.workflow)
        self.assertNotIn("github.event_name", self.workflow)

    def test_derived_what_github_has_is_read_last(self):
        last = self.jobs["draft"].split("      - name: ")[-1]
        for command in ("gh release download", "finish_release.py same archives attached", "commits/tags/$TAG"):
            self.assertIn(command, last)

    def test_derived_each_system_of_a_release_is_built_once_and_tried(self):
        names = [system.name for system in release_parts.SYSTEMS]
        self.assertEqual(re.findall(r"- system: (\S+)", self.jobs["build"]), names)
        self.assertEqual(list(dict.fromkeys(re.findall(r"- system: (\S+)", self.jobs["try"]))), names)

    def test_derived_the_texts_name_the_systems_that_the_archives_are_tried_on(self):
        built = set(re.findall(r" machine: (\S+)", self.jobs["build"]))
        tried = re.findall(r" place: (.+)\n +machine: (\S+)\n( +container: )?", self.jobs["try"])
        self.assertEqual([machine for _, machine, container in tried if machine in built and not container], [])
        texts = [path.read_text(encoding="utf-8") for path in (build_archive.TEXTS / "notes.md", *TEXTS_OF_THE_SYSTEMS)]
        for place in {place for place, _, _ in tried}:
            self.assertIn(place, texts[0])
            self.assertIn(place, "".join(texts[1:]))


if __name__ == "__main__":
    unittest.main()
