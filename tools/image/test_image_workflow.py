# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The rules that the workflow of the image keeps, and the tests that each one is seen when it is broken."""

import pathlib
import re
import sys
import unittest

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
sys.path.append(str(REPOSITORY / "tools/release"))

# The workflow of the releases has the same form: it is read the same way.
from test_workflow import PINNED_ACTION, jobs_of, permissions_of  # noqa: E402

WORKFLOW = REPOSITORY / ".github/workflows/image.yml"
PERMISSIONS = {"try": {"contents: read"},
               "publish": {"contents: read", "packages: write", "id-token: write", "attestations: write"},
               "copy": {"contents: read", "packages: read"}}
# What each job may read of the secrets of the repository.
SECRETS = {"copy": ["DOCKERHUB_TOKEN"]}
# A script is on one line, where it is read whole. YAML has many other ways to write one, on several lines or between quotes:
# the line of a step that begins with a letter and is followed by no deeper line is none of them.
SCRIPT = re.compile(r"^      (?:- |  )run: ([a-z].*)\n(?!(?: *\n)* {9})", re.MULTILINE)
ANY_SCRIPT = re.compile(r"\brun[\"']?\s*:")


def faults_of(workflow):
    if "\npermissions: {}\n" not in workflow:
        yield "a job that says nothing has permissions"
    yield from (f"{action} is not at one commit" for action in re.findall(r"uses: (.+)", workflow)
                if not PINNED_ACTION.fullmatch(action))
    for name, job in jobs_of(workflow).items():
        if permissions_of(job) != PERMISSIONS.get(name):
            yield f"{name}: its permissions are {sorted(permissions_of(job))}"
        if "timeout-minutes:" not in job:
            yield f"{name}: nothing ends it"
        if re.findall(r"secrets\.(\w+)", job) != SECRETS.get(name, []):
            yield f"{name}: it reads a secret"
        if job.count("actions/checkout@") != job.count("persist-credentials: false"):
            yield f"{name}: a clone keeps the token"
        if any("${{" in script for script in SCRIPT.findall(job)):
            yield f"{name}: a value is written into a script"
        if len(SCRIPT.findall(job)) != len(ANY_SCRIPT.findall(job)):
            yield f"{name}: a script is hidden from these rules"
        if name != "try" and "try_image" in job:
            yield f"{name}: it runs the image"


class ImageWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = WORKFLOW.read_text(encoding="utf-8")
        self.jobs = jobs_of(self.workflow)

    def changed(self, old, new):
        self.assertIn(old, self.workflow)
        return self.workflow.replace(old, new, 1)

    def test_passing_the_workflow_keeps_every_rule(self):
        self.assertEqual(list(faults_of(self.workflow)), [])
        self.assertEqual(list(self.jobs), ["try", "publish", "copy"])

    def test_breaking_each_rule_is_seen_when_it_is_broken(self):
        pinned = re.search(r"uses: (actions/checkout)@.+", self.workflow)[0]
        broken = (
            (pinned, "uses: actions/checkout@v7", "actions/checkout@v7 is not at one commit"),
            ("\npermissions: {}\n", "\n", "a job that says nothing has permissions"),
            ("      contents: read\n", "      contents: write\n", "try: its permissions are ['contents: write']"),
            ("    timeout-minutes: 20\n", "", "try: nothing ends it"),
            ("KIND: ${{ matrix.kind }}", "KIND: ${{ secrets.KIND }}", "try: it reads a secret"),
            ("packages: read\n", "packages: write\n", "copy: its permissions are ['contents: read', 'packages: write']"),
            ("secrets.DOCKERHUB_TOKEN", "secrets.OTHER", "copy: it reads a secret"),
            ("run: docker logout ghcr.io && docker logout", "run: python3 tools/image/try_image.py", "copy: it runs the image"),
            ("          persist-credentials: false\n", "", "try: a clone keeps the token"),
            ('"$TAG" --load', "${{ inputs.tag }} --load", "try: a value is written into a script"),
            ("run: docker logout ghcr.io", "run: python3 tools/image/try_image.py", "publish: it runs the image"),
        )
        for old, new, expected in broken:
            self.assertEqual(list(faults_of(self.changed(old, new))), [expected], old)

    def test_breaking_a_script_on_several_lines_is_seen_however_it_is_written(self):
        for form in ("|\n          docker logout", ">-\n          docker logout", ">\n          docker logout",
                     "|2-\n          docker logout", "docker\n          logout", '"docker\n          logout"', "'docker logout'",
                     "\n          docker logout", "&again docker logout", "docker\n\n          logout"):
            hidden = self.changed("run: docker logout ghcr.io", f"run: {form} ${{{{ inputs.tag }}}}")
            self.assertIn("publish: a script is hidden from these rules", list(faults_of(hidden)), form)
        for key in ('"run":', "run :", "{run:"):
            hidden = self.changed("run: docker logout ghcr.io", f"{key} docker logout ghcr.io")
            self.assertIn("publish: a script is hidden from these rules", list(faults_of(hidden)), key)

    def test_neutral_a_name_may_say_anything(self):
        self.assertEqual(list(faults_of(self.changed("name: What it holds", "name: What it holds, secrets kept"))), [])

    def test_inverse_what_was_tried_is_what_is_published(self):
        self.assertIn("needs: try", self.jobs["publish"])
        self.assertIn('--load bitcoin2050-node:tried | tee "digest-$KIND"', self.jobs["try"])
        self.assertIn('--push "$IMAGE" --tried tried', self.jobs["publish"])

    def test_derived_what_is_tried_is_the_release_that_was_asked_for(self):
        self.assertIn('build_image.py "$TAG" --load bitcoin2050-node:tried', self.jobs["try"])
        self.assertIn('try_image.py bitcoin2050-node:tried --tag "$TAG"', self.jobs["try"])

    def test_inverse_the_copy_is_the_image_that_was_published(self):
        self.assertIn("needs: publish", self.jobs["copy"])
        self.assertIn("digest: ${{ steps.image.outputs.digest }}", self.jobs["publish"])
        self.assertIn("DIGEST: ${{ needs.publish.outputs.digest }}", self.jobs["copy"])
        self.assertIn('--name "$IMAGE@$DIGEST" --at "$COPY"', self.jobs["copy"])
        self.assertNotIn("--push", self.jobs["copy"])

    def test_derived_it_has_a_name_once_it_is_signed(self):
        steps = re.findall(r"(--push|inventory\.py|attest-build-provenance@|sbom-path|--name) ?", self.jobs["publish"])
        self.assertEqual(steps, ["--push", "inventory.py", "attest-build-provenance@", "sbom-path", "--name"])

    def test_derived_only_a_person_starts_it(self):
        started_by = self.workflow[self.workflow.index("\non:\n"):self.workflow.index("\npermissions: {}\n")]
        self.assertEqual(re.findall(r"^  (\w+):$", started_by, re.MULTILINE), ["release", "workflow_dispatch"])
        self.assertIn("types: [published]", started_by)


if __name__ == "__main__":
    unittest.main()
