#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Uses the programs of an archive as someone who downloads it would, on this computer, on a chain of its own and without
any peer: each one says its version; the node starts, mines, pays, stops, and starts again with all that it had.

    try_archive.py <archive>

Each step says what it saw. The first one that is not what was expected ends the run as a failure.
"""

import os
import pathlib
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import zipfile

import release_parts
from release_parts import Refused

PATIENCE_SECONDS = 120
# The coins of a block can be spent once a hundred others have come after it.
BLOCKS_TO_MINE = 101
# What the log of the node says once all that it had is on the disk, and nothing comes after.
LAST_WORDS = " final state: "
FIRST_REWARD, PAID = "50.00000000", "1.50000000"
WITHOUT_ANYBODY = ("-connect=0", "-listen=0", "-listenonion=0", "-natpmp=0", "-advertise-address=0")


def check(is_as_expected, what):
    if not is_as_expected:
        raise Refused(what)
    print(f"ok: {what}", flush=True)


def unpack(archive, destination):
    """The folder of the archive, once its names are seen to be those of a release, and nothing else."""
    version, system = release_parts.system_of_an_archive(archive.name)
    folder = release_parts.folder_name(version, system)
    expected = [f"{folder}/{name}" for name in release_parts.files_of_an_archive(system)]
    if system.archive_ending == ".zip":
        with zipfile.ZipFile(archive) as opened:
            check(sorted(opened.namelist()) == expected, f"{archive.name} holds its {len(expected)} files")
            opened.extractall(destination)
    else:
        with tarfile.open(archive) as opened:
            files = sorted(member.name for member in opened.getmembers() if member.isfile())
            others = [member.name for member in opened.getmembers() if not member.isfile()]
            check(files == expected and others == [folder], f"{archive.name} holds its {len(expected)} files")
            # Python 3.11.2, that of Debian 12, does not know this filter yet. The names were checked just above.
            opened.extraction_filter = getattr(tarfile, "data_filter", None)
            opened.extractall(destination)
    return destination / folder, version, system


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Node:
    """The programs of the archive on one data directory."""

    def __init__(self, folder, system, data_directory):
        self.folder, self.system = folder, system
        self.log = data_directory / "regtest" / "debug.log"
        self.common = ["-regtest", f"-datadir={data_directory}", f"-rpcport={free_port()}"]
        self.process = None

    def program(self, name):
        return str(self.folder / (name + self.system.program_ending))

    def start(self):
        self.process = subprocess.Popen([self.program("bitcoin2050d"), *self.common, *WITHOUT_ANYBODY],
                                        stdout=subprocess.DEVNULL)
        self.ask("-rpcwait", f"-rpcwaittimeout={PATIENCE_SECONDS}", "getblockcount")

    def ask(self, *words):
        command = [self.program("bitcoin2050-cli"), *self.common, *words]
        return answer_of(command, " ".join(words))

    def stop(self):
        self.ask("stop")
        self.wait_for_its_end("the command stop")

    def interrupt(self):
        self.process.send_signal(signal.SIGINT)
        self.wait_for_its_end("Ctrl-C")

    def wait_for_its_end(self, how):
        exit_code = self.process.wait(timeout=PATIENCE_SECONDS)
        check(exit_code == 0, f"{how}: the node ends by itself, exit code {exit_code}")
        self.process = None

    def leave_nothing_behind(self):
        if self.process is not None:
            self.process.kill()
            self.process.wait()


def answer_of(command, what):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
                          timeout=PATIENCE_SECONDS + 60, check=False)
    answer = done.stdout.strip()
    check(done.returncode == 0, f"{what} -> {(answer.splitlines() or ['nothing'])[0][:100]}")
    return answer


def ask_the_versions(folder, version, system):
    for name in release_parts.PROGRAMS:
        # The wrapper tells its version by another word than the others.
        word = "--version" if name == "bitcoin2050" else "-version"
        answer = answer_of([str(folder / (name + system.program_ending)), word], f"{name} {word}")
        check(f"v{version}" in answer.splitlines()[0], f"{name} is version {version}")
    wrapper = str(folder / ("bitcoin2050" + system.program_ending))
    for words in (("node", "-version"), ("-m", "node", "-version"), ("rpc", "-version")):
        answer = answer_of([wrapper, *words], f"bitcoin2050 {' '.join(words)}")
        check(f"v{version}" in answer, f"bitcoin2050 {' '.join(words)} finds the program beside it")


def play(node):
    node.start()
    node.ask("createwallet", "savings")
    node.ask("-generate", str(BLOCKS_TO_MINE))
    check(node.ask("getbalance") == FIRST_REWARD, "the first coins may be spent")

    node.ask("createwallet", "shop")
    address = node.ask("-rpcwallet=shop", "getnewaddress")
    payment = node.ask("-rpcwallet=savings", "-named", "sendtoaddress", f"address={address}", f"amount={PAID}",
                       "fee_rate=1")
    check(payment in node.ask("getrawmempool"), "the payment waits for a block")
    node.ask("-rpcwallet=savings", "-generate", "1")
    check(node.ask("-rpcwallet=shop", "getbalance") == PAID, "the shop is paid")
    tip = node.ask("getbestblockhash")
    node.stop()

    node.start()
    check(node.ask("getbestblockhash") == tip, "started again, the node has the same last block")
    node.ask("loadwallet", "shop")
    check(node.ask("getbalance") == PAID, "and the same coins")
    if os.name == "nt":
        # Ctrl-C reaches a whole console there, this program included.
        node.stop()
    else:
        node.interrupt()
    clean_stops = node.log.read_text(encoding="utf-8").count(LAST_WORDS)
    check(clean_stops == 2, f"its log ends as that of a node that wrote all it had, {clean_stops} times")


def try_archive(archive):
    with tempfile.TemporaryDirectory(prefix="archive-tried-", ignore_cleanup_errors=True) as directory:
        work = pathlib.Path(directory)
        folder, version, system = unpack(archive, work)
        ask_the_versions(folder, version, system)
        data_directory = work / "data"
        data_directory.mkdir()
        node = Node(folder, system, data_directory)
        try:
            play(node)
        finally:
            node.leave_nothing_behind()


def main(words):
    if len(words) != 1:
        sys.exit(__doc__)
    try:
        try_archive(pathlib.Path(words[0]).resolve())
    except (Refused, subprocess.TimeoutExpired) as failure:
        sys.exit(f"NOT AS EXPECTED: {failure}")


if __name__ == "__main__":
    main(sys.argv[1:])
