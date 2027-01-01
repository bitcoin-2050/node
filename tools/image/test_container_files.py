# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The rules that the Dockerfile, the file for Compose and those for Kubernetes keep together, and the tests that each one is
seen when it is broken."""

import pathlib
import re
import unittest

CONTAINER = pathlib.Path(__file__).resolve().parents[2] / "container"
FILES = {str(path.relative_to(CONTAINER)): path for path in CONTAINER.rglob("*") if path.is_file()}
DATA = "/home/bitcoin2050/.bitcoin-2050"
STATEFUL_SET = "kubernetes/node/statefulset.yaml"
WALLET_COPY = "kubernetes/wallet-copy.yaml"
# What the cluster must refuse to any pod of ours.
RIGHTS_OF_A_POD = ("readOnlyRootFilesystem: true", "drop: [ALL]", "allowPrivilegeEscalation: false", "runAsNonRoot: true",
                   "type: RuntimeDefault", "automountServiceAccountToken: false")
SETTINGS_IN_THE_DATA = "/bitcoin.conf"


def without_comments(text):
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def one(pattern, text):
    """What the only place that says it says, or nothing."""
    found = set(re.findall(pattern, text, re.MULTILINE))
    return found.pop() if len(found) == 1 else None


def faults_of(texts):
    texts = {name: without_comments(text) for name, text in texts.items()}
    dockerfile, compose, stateful_set = texts["Dockerfile"], texts["compose.yaml"], texts[STATEFUL_SET]
    versions = {one(r"^ARG VERSION=(\S+)$", dockerfile), one(r"image: \S+:(\S+)$", compose),
                one(r"newTag: (\S+)$", texts["kubernetes/node/kustomization.yaml"])}
    if len(versions) != 1 or None in versions:
        yield "the files do not name one version"
    if not re.fullmatch(r"gcr\.io/distroless/\S+@sha256:[0-9a-f]{64}", re.findall(r"^FROM (\S+)$", dockerfile, re.MULTILINE)[-1]):
        yield "the system under the node is not one image"
    if not re.search(r"^ +image: docker\.io/library/busybox:\S+@sha256:[0-9a-f]{64}$", texts[WALLET_COPY], re.MULTILINE):
        yield "the pod that reads the wallets is not one image"
    if dockerfile.count("ADD ") != dockerfile.count("--checksum=sha256:"):
        yield "something is downloaded without its sum"
    if re.search(r"^RUN ", dockerfile, re.MULTILINE):
        yield "a command runs while the image is built"
    places = {one(r"^VOLUME (\S+)$", dockerfile), one(r"- data:(\S+)$", compose),
              *re.findall(r"mountPath: (\S+)$", stateful_set)} - {DATA + SETTINGS_IN_THE_DATA}
    if places != {DATA}:
        yield "the data are not at one place"
    if set(re.findall(r"(?:USER |runAsUser: |runAsGroup: |fsGroup: )(\d+)", dockerfile + stateful_set + texts[WALLET_COPY])) != {"65532"}:
        yield "the node is not one user"
    for file, text, words in (
            ("compose.yaml", compose, ("read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "stop_grace_period: 10m")),
            (STATEFUL_SET, stateful_set, (*RIGHTS_OF_A_POD, "terminationGracePeriodSeconds: 600", "memory: 6Gi")),
            (WALLET_COPY, texts[WALLET_COPY], (*RIGHTS_OF_A_POD, "activeDeadlineSeconds: 3600"))):
        yield from (f"{file} does not say {word}" for word in words if word not in text)
    for name, text in texts.items():
        if not name.startswith("kubernetes/rpc/") and re.search(r"rpc(bind|allowip|auth|user|password)|8332", text):
            yield f"{name} opens the commands"
        if re.search(r"rpcpassword|kind: Secret", text) or re.search(r"rpcauth=(?!\$\(RPC_USER_LINE\))", text):
            yield f"{name} holds a password"


class FilesOfTheContainer(unittest.TestCase):
    def setUp(self):
        self.texts = {name: path.read_text(encoding="utf-8") for name, path in FILES.items()}

    def changed(self, name, old, new):
        self.assertIn(old, self.texts[name])
        return {**self.texts, name: self.texts[name].replace(old, new)}

    def test_passing_the_files_keep_every_rule(self):
        self.assertEqual(list(faults_of(self.texts)), [])

    def test_breaking_each_rule_is_seen_when_it_is_broken(self):
        open_rpc = "kubernetes/rpc/open-rpc.yaml"
        version = one(r"^ARG VERSION=(\S+)$", self.texts["Dockerfile"])
        broken = (
            ("compose.yaml", f"node:{version}", "node:0.0.1", "the files do not name one version"),
            ("compose.yaml", f"node:{version}", "node", "the files do not name one version"),
            ("Dockerfile", "cc-debian13@sha256:", "cc-debian13:", "the system under the node is not one image"),
            ("Dockerfile", " --checksum=sha256:${SHA256_ARM64}", "", "something is downloaded without its sum"),
            ("Dockerfile", "\nEXPOSE", "\nRUN true\nEXPOSE", "a command runs while the image is built"),
            ("compose.yaml", f"data:{DATA}", "data:/data", "the data are not at one place"),
            ("Dockerfile", "USER 65532:65532", "USER 0", "the node is not one user"),
            ("compose.yaml", "read_only: true", "read_only: false", "compose.yaml does not say read_only: true"),
            (STATEFUL_SET, "terminationGracePeriodSeconds: 600", "",
             f"{STATEFUL_SET} does not say terminationGracePeriodSeconds: 600"),
            (STATEFUL_SET, "runAsNonRoot: true", "# runAsNonRoot: true", f"{STATEFUL_SET} does not say runAsNonRoot: true"),
            (WALLET_COPY, "runAsUser: 65532", "runAsUser: 0", "the node is not one user"),
            (WALLET_COPY, "activeDeadlineSeconds: 3600", "", f"{WALLET_COPY} does not say activeDeadlineSeconds: 3600"),
            (WALLET_COPY, "@sha256:", "", "the pod that reads the wallets is not one image"),
            (WALLET_COPY, "drop: [ALL]", "drop: []", f"{WALLET_COPY} does not say drop: [ALL]"),
            ("compose.yaml", "command: []", 'command: ["-rpcbind=0.0.0.0"]', "compose.yaml opens the commands"),
            (open_rpc, "$(RPC_USER_LINE)", "shop:ab$cd", f"{open_rpc} holds a password"),
        )
        for name, old, new, expected in broken:
            self.assertEqual(list(faults_of(self.changed(name, old, new))), [expected], (name, old))

    def test_neutral_a_comment_may_say_anything(self):
        commented = self.changed("compose.yaml", "services:\n", "# rpcbind, 8332, rpcpassword\nservices:\n")
        self.assertEqual(list(faults_of(commented)), [])

    def test_inverse_the_commands_are_opened_by_one_directory_and_closed_without_it(self):
        opened = "".join(text for name, text in self.texts.items() if name.startswith("kubernetes/rpc/"))
        self.assertIn("-rpcbind=0.0.0.0", opened)
        self.assertIn("kind: NetworkPolicy", opened)
        self.assertNotIn("../rpc", self.texts["kubernetes/node/kustomization.yaml"])

    def test_derived_the_pod_that_copies_a_wallet_is_beside_the_node_and_not_in_its_place(self):
        name = one(r"^  name: (\S+)$", self.texts[STATEFUL_SET])
        volume = re.search(r"volumeClaimTemplates:\n    - metadata:\n        name: (\S+)", self.texts[STATEFUL_SET])[1]
        pod = self.texts[WALLET_COPY]
        self.assertIn(f"claimName: {volume}-{name}-0", pod)
        self.assertEqual(pod.count(f"app.kubernetes.io/name: {name}"), 1, "only where it says beside which pod it goes")
        self.assertNotIn("labels:", pod)

    def test_derived_compose_takes_the_volume_of_the_command_for_docker(self):
        volumes = self.texts["compose.yaml"].partition("\nvolumes:\n")[2]
        self.assertEqual(volumes, "  data:\n    name: bitcoin2050\n")

    def test_derived_a_node_is_asked_if_it_is_well_in_one_way(self):
        self.assertIn('CMD ["bitcoin2050-cli", "uptime"]', self.texts["Dockerfile"])
        self.assertEqual(self.texts[STATEFUL_SET].count("command: [bitcoin2050-cli, uptime]"), 3)

    def test_derived_every_file_says_whose_it_is(self):
        for name, text in self.texts.items():
            self.assertTrue("Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later" in text or name.endswith(".conf"), name)


if __name__ == "__main__":
    unittest.main()
