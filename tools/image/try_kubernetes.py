#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Installs the files for Kubernetes in a cluster made for this, on a chain of its own, and uses the node there.

    try_kubernetes.py --kubeconfig <file> [--next-version <tag>]

The cluster must have the image, and a volume to give. The file that says where it is has to be named: the cluster that
kubectl calls by itself may be one that matters. What is installed is removed at the end, its volume included.
"""

import argparse
import hashlib
import hmac
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

from try_image import DATA, NotAsExpected, check, wait_until

KUBERNETES = pathlib.Path(__file__).resolve().parents[2] / "container/kubernetes"
NAMESPACE = "bitcoin2050"
POD = "bitcoin2050-0"
BLOCKS_TO_MINE = 101
# The same files, on a network without anybody. The port is that of the real network, which the files name.
SETTINGS = "dbcache=1024\nregtest=1\nnatpmp=0\nadvertise-address=0\n{more}[regtest]\nconnect=0\nrpcport=8332\n"
OVERLAY = """apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: bitcoin2050
resources: [{directory}]
images: [{{name: ghcr.io/bitcoin-2050/bitcoin-node, newTag: {version}}}]
configMapGenerator: [{{name: bitcoin2050, behavior: replace, files: [bitcoin.conf]}}]
"""
# It tries for some seconds: a cluster takes that long to let in a pod that has just come.
CALLER = """apiVersion: v1
kind: Pod
metadata: {{name: {name}, labels: {labels}}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {{runAsNonRoot: true, seccompProfile: {{type: RuntimeDefault}}}}
  containers:
    - name: caller
      image: ghcr.io/bitcoin-2050/bitcoin-node:{version}
      command: [bitcoin2050-cli, -regtest, -rpcport=8332, -rpcconnect={address}, -rpcuser=shop, -rpcpassword={password},
                -rpcclienttimeout=5, -rpcwait, -rpcwaittimeout=15, uptime]
      securityContext: {{allowPrivilegeEscalation: false, capabilities: {{drop: [ALL]}}}}
"""


class Cluster:
    def __init__(self, kubeconfig, version):
        self.command = ["kubectl", "--kubeconfig", str(kubeconfig), "--namespace", NAMESPACE]
        self.version = version

    def call(self, *words, text=None, may_fail=False):
        done = subprocess.run([*self.command, *words], input=text, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              encoding="utf-8", timeout=300)
        if done.returncode != 0 and not may_fail:
            raise NotAsExpected(f"kubectl {' '.join(words)}: {done.stdout.strip()[-600:]}")
        return done.stdout.strip()

    def bytes_of(self, path):
        """A file of the volume, as the pod that copies a wallet gives it."""
        done = subprocess.run([*self.command, "exec", "wallet-copy", "--", "cat", path], check=False, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=300)
        if done.returncode != 0:
            raise NotAsExpected(f"{path}: {done.stderr.decode(errors='replace').strip()[-600:]}")
        return done.stdout

    def sum_of(self, path):
        return self.call("exec", "wallet-copy", "--", "sha256sum", path).split()[0]

    def install(self, version=None, more_settings=""):
        with tempfile.TemporaryDirectory(prefix="bitcoin2050-kubernetes-") as directory:
            folder = pathlib.Path(directory).resolve()
            directory_of_the_files = os.path.relpath((KUBERNETES / "rpc").resolve(), folder)
            overlay = OVERLAY.format(directory=directory_of_the_files, version=version or self.version)
            (folder / "kustomization.yaml").write_text(overlay, encoding="utf-8")
            (folder / "bitcoin.conf").write_text(SETTINGS.format(more=more_settings), encoding="utf-8")
            return self.call("apply", "--kustomize", str(folder))

    def wait_for_the_node(self):
        self.call("rollout", "status", "statefulset/bitcoin2050", "--timeout=120s")

    def ask(self, *words, may_fail=False):
        return self.call("exec", POD, "--", "bitcoin2050-cli", *words, may_fail=may_fail)

    def changes_asked(self):
        """How many times what is asked of the cluster has changed, whether it has done it yet or not."""
        return self.call("get", "statefulset", "bitcoin2050", "--output", "jsonpath={.metadata.generation}")

    def pod(self):
        answer = self.call("get", "pod", POD, "--output", "json", may_fail=True)
        return json.loads(answer) if answer.startswith("{") else None

    def call_from_a_pod(self, name, labels, password):
        """What the client of another pod says."""
        address = self.call("get", "service", "bitcoin2050-rpc", "--output", "jsonpath={.spec.clusterIP}")
        self.call("apply", "--filename", "-", text=CALLER.format(name=name, labels=json.dumps(labels), address=address,
                                                                 password=password, version=self.version))
        phase = ("get", "pod", name, "--output", "jsonpath={.status.phase}")
        wait_until(lambda: self.call(*phase) in ("Succeeded", "Failed"), f"the pod {name} ends")
        return self.call("logs", name)


def why_it_waits(pod):
    statuses = (pod or {}).get("status", {}).get("containerStatuses", [])
    return [status["state"].get("waiting", {}).get("reason") for status in statuses]


def installs_and_keeps_its_blocks(cluster, next_version):
    cluster.install()
    wait_until(lambda: "CreateContainerConfigError" in why_it_waits(cluster.pod()), "the node without its secret waits")
    check(True, "BREAKING: without the secret of its user, the node that answers the cluster does not start")

    line = f"shop:ab12${hmac.new(b'ab12', b'right', 'sha256').hexdigest()}"
    cluster.call("create", "secret", "generic", "bitcoin2050-rpc", f"--from-literal=rpcauth={line}")
    cluster.wait_for_the_node()
    cluster.ask("-named", "createwallet", "wallet_name=savings", "load_on_startup=true")
    cluster.ask("-generate", str(BLOCKS_TO_MINE))
    tip = cluster.ask("getbestblockhash")
    check(cluster.ask("getbalance") == "50.00000000", "PASSING: with it, the node starts, answers, mines, and has its first coins")

    before = cluster.changes_asked()
    cluster.install()
    check(cluster.changes_asked() == before, "NEUTRAL: the same files applied again leave the node alone")
    first = cluster.pod()["metadata"]["uid"]

    cluster.call("delete", "pod", POD)
    cluster.wait_for_the_node()
    check(cluster.pod()["metadata"]["uid"] != first and cluster.ask("getbestblockhash") == tip,
          "INVERSE: its pod deleted, another one has the same last block")
    check(f"the node starts at height {BLOCKS_TO_MINE}" in cluster.call("logs", POD),
          "DERIVED: the node had written all it had before it left")

    cluster.install(more_settings="maxconnections=40\n")
    cluster.wait_for_the_node()
    check('Config file arg: maxconnections="40"' in cluster.call("logs", POD) and cluster.ask("getbestblockhash") == tip,
          "DERIVED: a new setting starts the node again by itself, with its blocks")
    if next_version:
        cluster.install(version=next_version, more_settings="maxconnections=40\n")
        cluster.wait_for_the_node()
        image = cluster.pod()["spec"]["containers"][0]["image"]
        check(image.endswith(f":{next_version}") and cluster.ask("getbestblockhash") == tip,
              "PASSING: another version takes its place, with its blocks")


def gives_a_wallet_and_takes_it_back(cluster):
    """What the guide says to do, with the pod made for it."""
    cluster.ask("backupwallet", f"{DATA}/savings.copy")
    cluster.call("apply", "--filename", str(KUBERNETES / "wallet-copy.yaml"))
    cluster.call("wait", "--for=condition=Ready", "pod/wallet-copy", "--timeout=120s")
    copy = cluster.bytes_of("/data/savings.copy")
    its_sum = hashlib.sha256(copy).hexdigest()
    check(cluster.sum_of("/data/savings.copy") == its_sum, "PASSING: the copy of a wallet leaves the cluster whole")

    with tempfile.TemporaryDirectory(prefix="bitcoin2050-kubernetes-") as directory:
        outside = pathlib.Path(directory) / "savings.copy"
        outside.touch(mode=0o600)
        outside.write_bytes(copy)
        # Not through the input of a command: half of the time, the end of the file was lost.
        cluster.call("cp", str(outside), f"{NAMESPACE}/wallet-copy:/data/returned.copy")
    check(cluster.sum_of("/data/returned.copy") == its_sum, "INVERSE: it comes back whole too")
    cluster.ask("restorewallet", "returned", f"{DATA}/returned.copy", "true")
    descriptors = [json.loads(cluster.ask(f"-rpcwallet={name}", "listdescriptors"))["descriptors"]
                   for name in ("savings", "returned")]
    check(descriptors[0] == descriptors[1] and cluster.ask("-rpcwallet=returned", "getbalance") == "50.00000000",
          "INVERSE: restored, it is the same wallet, with the same coins")
    cluster.call("delete", "pod", "wallet-copy")

    cluster.call("delete", "pod", POD)
    cluster.wait_for_the_node()
    check(json.loads(cluster.ask("listwallets")) == ["savings", "returned"], "DERIVED: another pod opens both by itself")


def is_closed_to_others(cluster):
    written = cluster.call("exec", POD, "--", "bitcoin2050-wallet", "-datadir=/tmp", "-wallet=other", "create", may_fail=True)
    check("read-only" in written.lower(), "BREAKING: nothing is written outside of the volume", written)
    answered = cluster.call_from_a_pod("allowed", {"bitcoin2050-rpc": "allowed"}, "right")
    check(answered.isdigit(), "PASSING: a pod with the label and the password is answered", answered)
    refused = cluster.call_from_a_pod("mistaken", {"bitcoin2050-rpc": "allowed"}, "wrong")
    check("incorrect" in refused.lower(), "BREAKING: with another password, it is refused", refused)
    unheard = cluster.call_from_a_pod("stranger", {}, "right")
    check("Could not connect" in unheard, "BREAKING: without the label, it does not reach the node", unheard)


def version_of_the_files():
    written = (KUBERNETES / "node/kustomization.yaml").read_text(encoding="utf-8")
    return re.search(r"newTag: (\S+)$", written, re.MULTILINE)[1]


def main(words):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kubeconfig", required=True, type=pathlib.Path)
    parser.add_argument("--version", default=version_of_the_files(), help="the one that the files name, unless another is asked")
    parser.add_argument("--next-version")
    asked = parser.parse_args(words)
    cluster = Cluster(asked.kubeconfig, asked.version)
    if "NotFound" not in cluster.call("get", "namespace", NAMESPACE, may_fail=True):
        sys.exit(f"REFUSED: this cluster has a namespace {NAMESPACE} already: what is in it would be deleted")
    try:
        installs_and_keeps_its_blocks(cluster, asked.next_version)
        gives_a_wallet_and_takes_it_back(cluster)
        is_closed_to_others(cluster)
    except NotAsExpected as failure:
        sys.exit(f"NOT AS EXPECTED: {failure}")
    finally:
        cluster.call("delete", "namespace", NAMESPACE, "--ignore-not-found", may_fail=True)


if __name__ == "__main__":
    main(sys.argv[1:])
