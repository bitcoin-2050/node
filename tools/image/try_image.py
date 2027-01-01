#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Uses an image as someone who pulls it would, on this computer, on chains of its own and without any peer.

    try_image.py <image> [--tag v1.0.0] [--platform linux/amd64]

The parts run at the same time, each with its own containers and volumes, removed at the end. Each step says what it saw,
after the family of tests that it belongs to. One that is not as expected ends its part, and the run as a failure. `--tag` is the release that the image must be: without it,
the image is compared with the one that its label names.
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

from build_image import ARCHIVES, DOCKERFILE, SUMS, Refused, archive_name, own_builder, sums_written, version_of

RELEASES = "https://github.com/bitcoin-2050/node/releases/download"
PROGRAMS_IN_THE_IMAGE = "/usr/local/bin"
PROGRAMS_IN_A_RELEASE = 7
VERSION_LABEL = "org.opencontainers.image.version"
DATA = "/home/bitcoin2050/.bitcoin-2050"
RPC_PORT = 18443
# Not the one that makes the images: both may be at work.
TRIAL_BUILDER = "bitcoin2050-trial-builder"

# Nobody is called, and nobody is told that this computer has a node.
ALONE = ("-connect=0", "-listenonion=0", "-natpmp=0", "-advertise-address=0")
ON_REGTEST = ("-regtest", *ALONE)
# What the files for Compose and Kubernetes ask for.
STRICT = ("--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges")
# A check every second, so as not to wait for the minutes of the image.
QUICK_HEALTH = ("--health-interval", "1s", "--health-start-interval", "1s", "--health-timeout", "2s", "--health-retries", "2")

PATIENCE_SECONDS = 120
# A node with a hundred blocks has little to write.
STOP_SECONDS = 20
BLOCKS_TO_MINE = 101
# What the log says once all that the node had is on the disk.
LAST_WORDS = " final state: "
# What the engine itself puts in a container: the names of its network, and for some engines a certificate.
MADE_BY_THE_ENGINE = re.compile(r"/usr(/local(/share(/ca-certificates.*)?)?)?|/etc(/(ssl.*|hosts|hostname|resolv\.conf|mtab))?|"
                                r"/(run|dev)(/.*)?")


class NotAsExpected(Exception):
    """What a step saw, when it is not what it should."""


def check(is_as_expected, what, seen=""):
    if not is_as_expected:
        raise NotAsExpected(f"{what}. Seen: {seen!r}" if seen != "" else what)
    print(f"ok: {what}", flush=True)


def docker(*words, may_fail=False):
    """What docker answers, its errors included."""
    done = subprocess.run(["docker", *words], check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", timeout=PATIENCE_SECONDS * 2)
    if done.returncode != 0 and not may_fail:
        raise NotAsExpected(f"docker {' '.join(words)}: {done.stdout.strip()[-600:]}")
    return done.stdout.strip()


def wait_until(condition, what):
    deadline = time.monotonic() + PATIENCE_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            raise NotAsExpected(f"{what}: not after {PATIENCE_SECONDS} seconds")
        time.sleep(0.2)


class Node:
    """A container of the image."""

    def __init__(self, trial, part, options, network_words=("-regtest",)):
        self.name = f"{trial.prefix}-{part}"
        self.network_words = network_words
        docker("run", "--detach", "--name", self.name, "--platform", trial.platform, *options)

    def ask(self, *words, may_fail=False):
        return docker("exec", self.name, "bitcoin2050-cli", *self.network_words, *words, may_fail=may_fail)

    def answers(self):
        return self.ask("uptime", may_fail=True).isdigit()

    def has_ended(self):
        return self.state(".State.Status") == "exited"

    def wait_for_an_answer(self):
        wait_until(self.answers, f"{self.name} answers")

    def state(self, path):
        return docker("inspect", self.name, "--format", "{{" + path + "}}")

    def health(self):
        return self.state(".State.Health.Status")

    def log(self):
        return docker("logs", self.name)

    def stop(self):
        """How long it took."""
        begun = time.monotonic()
        docker("stop", "--timeout", str(PATIENCE_SECONDS), self.name)
        return time.monotonic() - begun

    def start(self):
        docker("start", self.name)
        self.wait_for_an_answer()


class Trial:
    """One image on one kind of machine, and the names of what is made to try it."""

    def __init__(self, image, platform, version):
        self.image, self.platform = image, platform
        self.prefix = f"bitcoin2050-image-try-{os.getpid()}"
        self.machine = platform.partition("/")[2]
        self.version = version

    def volume(self, part):
        return f"{self.prefix}-{part}:{DATA}"

    def leave_nothing_behind(self):
        for kind, remove in (("container", ("rm", "--force", "--volumes")), ("volume", ("volume", "rm")),
                             ("network", ("network", "rm"))):
            listed = docker(kind, "ls", *(("--all",) if kind == "container" else ()), "--filter", f"name={self.prefix}",
                            "--format", "{{.Name}}" if kind != "container" else "{{.Names}}")
            for name in listed.split():
                docker(*remove, name, may_fail=True)


def keeps_its_blocks(trial):
    node = Node(trial, "blocks", (*STRICT, "--volume", trial.volume("blocks"), trial.image, *ON_REGTEST))
    node.wait_for_an_answer()
    node.ask("-named", "createwallet", "wallet_name=savings", "load_on_startup=true")
    node.ask("-generate", str(BLOCKS_TO_MINE))
    check(node.ask("getbalance") == "50.00000000", "PASSING: the node starts, answers, mines, and has its first coins")
    tip = node.ask("getbestblockhash")

    seconds = node.stop()
    check(node.state(".State.ExitCode") == "0", "PASSING: asked to stop, the node ends by itself", node.state(".State.ExitCode"))
    check(seconds < STOP_SECONDS, f"PASSING: it leaves in {seconds:.1f} s")
    check(LAST_WORDS in node.log().splitlines()[-1], "DERIVED: its last words say that all it had is written", node.log()[-300:])

    docker("rm", node.name)
    again = Node(trial, "blocks", (*STRICT, "--volume", trial.volume("blocks"), trial.image, *ON_REGTEST))
    again.wait_for_an_answer()
    check(again.ask("getbestblockhash") == tip, "INVERSE: another container on the same volume has the same last block")
    check(f"the node starts at height {BLOCKS_TO_MINE}" in again.log(), "INVERSE: it goes on from there, and makes nothing again")
    check(again.ask("getbalance") == "50.00000000", "INVERSE: and the same coins, in a wallet that it opens by itself")


def gives_a_wallet_and_takes_it_back(trial):
    """What the guide says to do, from one node to another that has never seen the wallet."""
    first = Node(trial, "wallet-from", (*STRICT, "--volume", trial.volume("wallet-from"), trial.image, *ON_REGTEST))
    second = Node(trial, "wallet-to", (*STRICT, "--volume", trial.volume("wallet-to"), trial.image, *ON_REGTEST))
    for node in (first, second):
        node.wait_for_an_answer()
    first.ask("createwallet", "savings")
    address = first.ask("getnewaddress")
    first.ask("backupwallet", f"{DATA}/savings.copy")
    with tempfile.TemporaryDirectory(prefix="bitcoin2050-wallet-") as directory:
        copy = f"{directory}/savings.copy"
        docker("cp", f"{first.name}:{DATA}/savings.copy", copy)
        check(os.stat(copy).st_mode & 0o077 == 0, "BREAKING: the copy of a wallet is for its owner alone, outside too")
        docker("cp", "--archive", copy, f"{second.name}:{DATA}/savings.copy")
    second.ask("restorewallet", "savings", f"{DATA}/savings.copy", "true")
    check(json.loads(second.ask("getaddressinfo", address))["ismine"], "INVERSE: put in another node, it is the same wallet")
    second.stop()
    second.start()
    check(json.loads(second.ask("listwallets")) == ["savings"], "DERIVED: the node opens it again when it starts")


def writes_in_its_volume_alone(trial):
    # Without --read-only: the rights of the image are enough to refuse it.
    log_elsewhere = Node(trial, "elsewhere", (trial.image, *ON_REGTEST, "-debuglogfile=/home/bitcoin2050/other.log"))
    wait_until(lambda: log_elsewhere.has_ended() or log_elsewhere.answers(), "the node with a file elsewhere starts, or ends")
    refusal = log_elsewhere.log()
    check(log_elsewhere.has_ended() and "/home/bitcoin2050/other.log" in refusal,
          "BREAKING: a file asked for outside of the volume is refused, by its name", refusal[-300:])

    node = Node(trial, "anywhere", ("--volume", trial.volume("anywhere"), trial.image, *ON_REGTEST))
    node.wait_for_an_answer()
    node.ask("createwallet", "savings")
    node.ask("-generate", "5")
    node.stop()
    changed = [line for line in docker("diff", node.name).splitlines() if not MADE_BY_THE_ENGINE.fullmatch(line[2:])]
    check(changed == [], "NEUTRAL: where nothing forbids it, the node writes nothing outside of its volume either", changed)

    # As the boxes that keep the data in a folder of their own user do.
    other_user = Node(trial, "other-user", (*STRICT, "--user", "1000:1000", "--tmpfs", f"{DATA}:uid=1000,gid=1000,mode=0700",
                                            trial.image, *ON_REGTEST))
    other_user.wait_for_an_answer()
    other_user.ask("createwallet", "savings")
    check(other_user.ask("-generate", "1").count("blocks") == 1, "NEUTRAL: as another user of the system, the node works the same")


def says_how_it_is(trial):
    # On the real network and without any peer: what the image asks by itself, and a node that has the whole chain to come.
    node = Node(trial, "health", (*QUICK_HEALTH, "--network", "none", trial.image, "-natpmp=0", "-advertise-address=0"), ())
    wait_until(lambda: node.health() == "healthy", "the node is healthy")
    chain = json.loads(node.ask("getblockchaininfo"))
    check(chain["initialblockdownload"] and chain["blocks"] == 0, "PASSING: a node that has the whole chain to come is healthy")

    docker("kill", "--signal", "STOP", node.name)
    wait_until(lambda: node.health() == "unhealthy", "the node that stands still is unhealthy")
    check(node.state(".State.Running") == "true", "BREAKING: a node that stands still is unhealthy, though its process is there")
    docker("kill", "--signal", "CONT", node.name)
    wait_until(lambda: node.health() == "healthy", "the node is healthy again")
    check(True, "INVERSE: once it goes on, it is healthy again")


def rpcauth_line(user, password, salt):
    """What the guide makes with openssl."""
    return f"{user}:{salt}${hmac.new(salt.encode(), password.encode(), 'sha256').hexdigest()}"


def answer_over_http(port):
    """What a program of this computer gets from the published port: the status, or nothing."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("POST", "/", body='{"method": "uptime"}')
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def answers_nobody_else(trial):
    network = f"{trial.prefix}-network"
    docker("network", "create", network)
    around = ("--network", network, "--publish", f"127.0.0.1::{RPC_PORT}", trial.image, *ON_REGTEST)
    node = Node(trial, "closed", around)
    node.wait_for_an_answer()
    published = int(docker("port", node.name, str(RPC_PORT)).rpartition(":")[2])
    check(answer_over_http(published) is None, "BREAKING: even with its port published, a node without a setting answers nobody")

    def call_from_another_container(target, *words):
        return docker("run", "--rm", "--name", f"{trial.prefix}-caller", "--platform", trial.platform, "--network", network,
                      "--entrypoint", "bitcoin2050-cli", trial.image, "-regtest", f"-rpcconnect={target.name}", *words, "uptime",
                      may_fail=True)

    refused = call_from_another_container(node, "-rpcuser=shop", "-rpcpassword=right")
    check("Could not connect to the server" in refused, "BREAKING: nor another container of its network", refused)

    # The name of the network of Docker may be any private one.
    opened = Node(trial, "opened", (*around, "-rpcbind=0.0.0.0", "-rpcallowip=172.16.0.0/12", "-rpcallowip=192.168.0.0/16",
                                    "-rpcallowip=10.0.0.0/8", f"-rpcauth={rpcauth_line('shop', 'right', 'ab12')}"))
    opened.wait_for_an_answer()
    answered = call_from_another_container(opened, "-rpcuser=shop", "-rpcpassword=right")
    check(answered.isdigit(), "INVERSE: opened by its settings, it answers who has the password", answered)
    refused = call_from_another_container(opened, "-rpcuser=shop", "-rpcpassword=wrong")
    check("incorrect" in refused.lower(), "BREAKING: and refuses who has not", refused)


def version_on_the_label(image):
    return docker("image", "inspect", image, "--format", f'{{{{index .Config.Labels "{VERSION_LABEL}"}}}}')


def files_in_the_image(trial):
    """The sum of each file of the folder of the programs."""
    container = docker("create", "--name", f"{trial.prefix}-files", "--platform", trial.platform, trial.image)
    copied = subprocess.run(["docker", "cp", f"{container}:{PROGRAMS_IN_THE_IMAGE}", "-"], check=True,
                            stdout=subprocess.PIPE).stdout
    return sums_of_an_archive(copied, lambda name: True)


def sums_of_an_archive(content, is_wanted):
    with tarfile.open(fileobj=io.BytesIO(content)) as opened:
        files = [member for member in opened if member.isfile() and is_wanted(member.name.rpartition("/")[2])]
        return {member.name.rpartition("/")[2]: hashlib.sha256(opened.extractfile(member).read()).hexdigest()
                for member in files}


def file_of_the_release(version, name):
    with urllib.request.urlopen(f"{RELEASES}/v{version}/{name}", timeout=PATIENCE_SECONDS) as answer:
        return answer.read()


def has_the_programs_of_the_release(trial):
    name = archive_name(trial.version, trial.machine)
    archive = file_of_the_release(trial.version, name)
    told = sums_written(file_of_the_release(trial.version, SUMS).decode())
    check(hashlib.sha256(archive).hexdigest() == told.get(name), f"DERIVED: {name} has the sum that its release tells")
    published = sums_of_an_archive(archive, lambda name: name.startswith("bitcoin2050"))
    found = files_in_the_image(trial)
    different = {name for name in {*found, *published} if found.get(name) != published.get(name)}
    check(not different and len(found) == PROGRAMS_IN_A_RELEASE,
          "DERIVED: the image has the seven programs of the release, to the byte, and no other", different)


def tells_what_it_is(trial):
    config = json.loads(docker("image", "inspect", trial.image))[0]["Config"]
    labels = config["Labels"]
    told = docker("run", "--rm", "--name", f"{trial.prefix}-version", "--platform", trial.platform, trial.image, "-version")
    label = labels[VERSION_LABEL]
    check(label == trial.version and f"v{label}" in told.splitlines()[0],
          f"DERIVED: its label and its program say {trial.version}", (label, told))
    told = (labels["org.opencontainers.image.licenses"], labels["org.opencontainers.image.source"])
    check(told == ("AGPL-3.0-or-later", "https://github.com/bitcoin-2050/node"), "DERIVED: it says its license and its source", told)
    check(config["User"] == "65532:65532", "BREAKING: it does not run as the administrator", config["User"])
    check(not any("RPC" in name or "PASS" in name.upper() for name in config["Env"]) and not config.get("Cmd"),
          "BREAKING: it has no password and no option of its own", config["Env"])
    check("8332/tcp" not in config["ExposedPorts"], "BREAKING: it does not offer the port of the commands", config["ExposedPorts"])
    shell = docker("run", "--rm", "--name", f"{trial.prefix}-shell", "--platform", trial.platform, "--entrypoint", "/bin/sh",
                   trial.image, may_fail=True)
    check("no such file or directory" in shell, "BREAKING: it has no shell to give to whoever gets in", shell)


def refuses_another_archive(trial):
    with own_builder(TRIAL_BUILDER):
        built = docker("buildx", "build", "--builder", TRIAL_BUILDER, "--target", f"release-{trial.machine}",
                       "--build-arg", f"VERSION={trial.version}", "--build-arg", f"SHA256_{trial.machine.upper()}={'0' * 64}",
                       "--output", "type=cacheonly", "--file", str(DOCKERFILE), str(DOCKERFILE.parent), may_fail=True)
    check("digest mismatch" in built, "BREAKING: an archive with another sum than the one expected ends the build", built[-400:])


PARTS = (keeps_its_blocks, gives_a_wallet_and_takes_it_back, writes_in_its_volume_alone, says_how_it_is, answers_nobody_else,
         has_the_programs_of_the_release, tells_what_it_is, refuses_another_archive)


def failures_of(trial, parts):
    with concurrent.futures.ThreadPoolExecutor(len(parts)) as pool:
        running = {pool.submit(part, trial): part.__name__ for part in parts}
        failures = []
        for ended in concurrent.futures.as_completed(running):
            if ended.exception():
                failures.append(f"{running[ended]}: {ended.exception()}")
        return failures


def main(words):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("image")
    parser.add_argument("--tag", help="the release that the image must be, such as v1.0.0")
    parser.add_argument("--platform", help="the kind of machine, when the image is not for this one")
    parser.add_argument("--part", action="append", choices=[part.__name__ for part in PARTS], help="this part alone")
    asked = parser.parse_args(words)
    platform = asked.platform or "linux/" + docker("version", "--format", "{{.Server.Arch}}")
    parts = [part for part in PARTS if not asked.part or part.__name__ in asked.part]
    if platform.partition("/")[2] not in ARCHIVES:
        parser.error(f"{platform}: a release has no programs for it")
    try:
        version = version_of(asked.tag) if asked.tag else version_on_the_label(asked.image)
    except (Refused, NotAsExpected) as problem:
        parser.error(str(problem))
    trial = Trial(asked.image, platform, version)
    try:
        failures = failures_of(trial, parts)
    finally:
        trial.leave_nothing_behind()
    for failure in failures:
        print(f"NOT AS EXPECTED: {failure}", file=sys.stderr)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main(sys.argv[1:])
