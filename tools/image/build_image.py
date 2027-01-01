#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Makes the image of a published release, from the archives that GitHub signed.

    build_image.py <tag> --load <name>      for this machine, in its Docker
    build_image.py <tag> --save <file>      for every machine, in one file
    build_image.py <tag> --push <name>      for every machine, in a registry, where nobody sees it yet
    build_image.py <tag> --name <name>@<digest>     gives what was pushed each name of the version: it is published
    build_image.py <tag> --name <name>@<digest> --at <other name>     the same image in another registry, with the same names

The first three build the same files the same way: only the place where the image goes changes. With `--tried <folder>`, what
is pushed is compared with the images that were tried, whose digests are in this folder, and refused if it differs.
"""

import argparse
import contextlib
import enum
import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

REPOSITORY = "bitcoin-2050/node"
# The workflow whose signature an archive must have. Any other one of the repository is refused.
SIGNER = f"{REPOSITORY}/.github/workflows/release.yml"
DOCKERFILE = pathlib.Path(__file__).resolve().parents[2] / "container/Dockerfile"
TAG = re.compile(r"v([0-9]+\.[0-9]+\.[0-9]+)")
SUM_LINE = re.compile(r"([0-9a-f]{64})  (\S+)")
SUMS = "SHA256SUMS"
# How the registries of GitHub and of Docker say that they will not answer who asks, as Docker writes it.
NOT_ALLOWED = re.compile(r"\b(401 Unauthorized|403 Forbidden|insufficient_scope|denied)\b")
# What the last line says before the digest: a workflow reads it as a value.
DIGEST_OUTPUT = "digest="

# The kind of machine as images name it, and as our archives do.
ARCHIVES = {"amd64": "linux-x86_64", "arm64": "linux-aarch64"}

# The name of the builder that makes the images, and the one version of every builder of these scripts.
BUILDER = "bitcoin2050-image-builder"
BUILDKIT = "moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"

# Written on the index as well: a registry reads there what it shows of an image for several machines.
SHOWN_BY_REGISTRIES = {
    "org.opencontainers.image.title": "Bitcoin 2050",
    "org.opencontainers.image.description": "A full Bitcoin node written in Rust: it receives every block, checks it, "
                                            "and refuses the false ones.",
    "org.opencontainers.image.licenses": "AGPL-3.0-or-later",
    "org.opencontainers.image.source": f"https://github.com/{REPOSITORY}",
}


class Refused(Exception):
    """Why the image is not made."""


def run(command, **options):
    """What `command` printed. Its errors go to the terminal."""
    print("+", " ".join(command), file=sys.stderr, flush=True)
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, encoding="utf-8", **options).stdout.strip()


def version_of(tag):
    found = TAG.fullmatch(tag)
    if not found:
        raise Refused(f"{tag}: not the tag of a release, such as v1.0.0")
    return found[1]


def archive_name(version, machine):
    return f"bitcoin2050-{version}-{ARCHIVES[machine]}.tar.gz"


def sums_written(text):
    """The sum of each file, as SHA256SUMS says it."""
    sums = {}
    for line in text.splitlines():
        found = SUM_LINE.fullmatch(line)
        if not found:
            raise Refused(f"{SUMS}: this line is not a sum and a name: {line!r}")
        sums[found[2]] = found[1]
    return sums


def checked_sums(version, folder):
    """The sum of the archive of each machine, computed here, once it is the one that the release tells."""
    told = sums_written((folder / SUMS).read_text(encoding="utf-8"))
    computed = {}
    for machine in ARCHIVES:
        name = archive_name(version, machine)
        computed[machine] = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        if computed[machine] != told.get(name):
            raise Refused(f"{name}: its sum is {computed[machine]}, and {SUMS} says {told.get(name)}")
    return computed


def signed_sums(tag, version):
    """The same, once GitHub says that the workflow of the releases built each archive."""
    names = [archive_name(version, machine) for machine in ARCHIVES]
    with tempfile.TemporaryDirectory(prefix="bitcoin2050-image-") as directory:
        folder = pathlib.Path(directory)
        patterns = [word for name in (SUMS, *names) for word in ("--pattern", name)]
        run(["gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", directory, *patterns])
        sums = checked_sums(version, folder)
        for name in names:
            run(["gh", "attestation", "verify", str(folder / name), "--repo", REPOSITORY, "--signer-workflow", SIGNER])
    return sums


def numbers_of(version):
    """To compare versions: 1.10.0 comes after 1.9.0."""
    return tuple(int(number) for number in version.split("."))


def published_versions():
    """The version of each release that people can see."""
    listed = run(["gh", "api", f"repos/{REPOSITORY}/releases", "--paginate", "--jq",
                  ".[] | select(.draft or .prerelease | not) | .tag_name"])
    return [found[1] for found in map(TAG.fullmatch, listed.splitlines()) if found]


def names_of_a_version(version, published):
    """The version always. Each shorter name goes to the highest of the versions that it covers: a correction of an older
    version, published after a newer one, does not take it back."""
    if version not in published:
        raise Refused(f"v{version} is not a published release")
    major, minor, _ = version.split(".")
    covered = {f"{major}.{minor}": f"{major}.{minor}.", major: f"{major}.", "latest": ""}
    return [version, *(name for name, beginning in covered.items()
                       if version == max((other for other in published if other.startswith(beginning)), key=numbers_of))]


class Registry(enum.Enum):
    """What a registry says of a name, when it does not lead to an image."""
    HAS_NONE = "it has no image of this name"
    WILL_NOT_SAY = "it does not say whether it has one"


def asked_of_a_registry(image):
    """The digest of `image`, or what the registry says instead. Only its own "not found" is a no: to who asks for a
    repository that does not exist, registries answer as they do for one that is private. Any other answer ends here."""
    asked = subprocess.run(["docker", "buildx", "imagetools", "inspect", image, "--format", "{{.Manifest.Digest}}"], check=False,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8")
    if asked.returncode == 0:
        return asked.stdout.strip()
    if asked.stderr.strip().endswith(f"{image}: not found"):
        return Registry.HAS_NONE
    if NOT_ALLOWED.search(asked.stderr):
        return Registry.WILL_NOT_SAY
    raise Refused(f"the registry does not answer about {image}: {asked.stderr.strip()}")


def build_command(version, sums, destination):
    """What builds the image, whatever `destination` adds to it."""
    return ["docker", "buildx", "build", "--builder", BUILDER, "--file", str(DOCKERFILE), "--progress", "plain",
            "--build-arg", f"VERSION={version}", "--build-arg", f"SHA256_AMD64={sums['amd64']}",
            "--build-arg", f"SHA256_ARM64={sums['arm64']}", *destination, str(DOCKERFILE.parent)]


def for_every_machine(output):
    """An index of both images, with what says how each was built."""
    annotations = [word for name, value in SHOWN_BY_REGISTRIES.items() for word in ("--annotation", f"index:{name}={value}")]
    platforms = ",".join(f"linux/{machine}" for machine in ARCHIVES)
    return ["--platform", platforms, "--provenance", "mode=max", *annotations, "--output", f"{output},rewrite-timestamp=true"]


@contextlib.contextmanager
def own_builder(name):
    """A builder at the version of these scripts, removed afterwards: the Docker of a machine may be too old for the
    Dockerfile, and does not change what is built."""
    run(["docker", "buildx", "create", "--name", name, "--driver", "docker-container", "--driver-opt", f"image={BUILDKIT}"])
    try:
        yield
    finally:
        run(["docker", "buildx", "rm", name])


def build(version, sums, destination, date):
    """Builds, and returns the digest of what was made. Every file of the image takes the `date` of the source, in seconds:
    the same release gives the same image, whoever builds it and whenever."""
    with tempfile.TemporaryDirectory(prefix="bitcoin2050-image-") as directory:
        metadata = pathlib.Path(directory) / "metadata.json"
        command = build_command(version, sums, [*destination, "--metadata-file", str(metadata)])
        with own_builder(BUILDER):
            run(command, env={**os.environ, "SOURCE_DATE_EPOCH": date})
        return json.loads(metadata.read_text(encoding="utf-8"))["containerimage.digest"]


def date_of(tag):
    return run(["gh", "api", f"repos/{REPOSITORY}/commits/tags/{tag}", "--jq", ".commit.committer.date | fromdate"])


def images_of_an_index(index):
    """The digest of the image for each kind of machine. What says how they were built has none."""
    return {entry["platform"]["architecture"]: entry["digest"] for entry in index["manifests"]
            if entry["platform"]["architecture"] in ARCHIVES}


def digests_tried(folder):
    """What `--load` printed on a machine of each kind, each in its file."""
    return {machine: (folder / f"digest-{machine}").read_text(encoding="utf-8").strip().removeprefix(DIGEST_OUTPUT)
            for machine in ARCHIVES}


def index_at(image):
    return json.loads(run(["docker", "buildx", "imagetools", "inspect", "--raw", image]))


def refuse_a_published_version(image, version, digest=None):
    """Nothing is refused if the version leads to `digest` already: nothing would change."""
    found = asked_of_a_registry(f"{image}:{version}")
    if not isinstance(found, Registry) and found != digest:
        raise Refused(f"{image}:{version} is published: what a version names never changes")
    return found


def push(tag, version, image, tried):
    # Before the first version, the registry may not say. What follows gives no name, so it can replace nothing.
    refuse_a_published_version(image, version)
    output = for_every_machine(f"type=registry,name={image},push-by-digest=true")
    digest = build(version, signed_sums(tag, version), output, date_of(tag))
    pushed = images_of_an_index(index_at(f"{image}@{digest}"))
    if tried and pushed != digests_tried(tried):
        raise Refused(f"what was built is not what was tried: {pushed} and {digests_tried(tried)}")
    return digest


def copy_without_a_name(pushed, image, digest):
    """The image as it is, in another registry. Nobody sees it there yet."""
    run(["docker", "buildx", "imagetools", "create", "--tag", f"{image}@{digest}", pushed])


def give_its_names(version, pushed, place=None):
    """The last step: once it has a name, people take it. At another `place`, the image is copied there first, as it is.
    Started again after a failure, it gives the names that are missing."""
    source, _, digest = pushed.partition("@")
    names = names_of_a_version(version, published_versions())
    image = place or source
    if place:
        copy_without_a_name(pushed, image, digest)
    # The registry has the image, so it knows who asks, and its answer counts: without a clear no, nothing is named.
    if refuse_a_published_version(image, version, digest) is Registry.WILL_NOT_SAY:
        raise Refused(f"{image}:{version}: the registry does not say whether it is published")
    named = [f"{image}:{name}" for name in names]
    run(["docker", "buildx", "imagetools", "create", *(word for name in named for word in ("--tag", name)), f"{image}@{digest}"])
    for name in named:
        found = asked_of_a_registry(name)
        if found != digest:
            raise Refused(f"{name} leads to {found}, and the image is {digest}")
    return digest


def main(words):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tag")
    place = parser.add_mutually_exclusive_group(required=True)
    place.add_argument("--load", metavar="NAME")
    place.add_argument("--save", metavar="FILE")
    place.add_argument("--push", metavar="NAME")
    place.add_argument("--name", metavar="NAME@DIGEST")
    parser.add_argument("--tried", metavar="FOLDER", type=pathlib.Path)
    parser.add_argument("--at", metavar="OTHER NAME")
    asked = parser.parse_args(words)
    if asked.at and not asked.name:
        parser.error("--at goes with --name")
    try:
        version = version_of(asked.tag)
        if asked.push:
            digest = push(asked.tag, version, asked.push, asked.tried)
        elif asked.name:
            digest = give_its_names(version, asked.name, asked.at)
        elif asked.save:
            output = for_every_machine(f"type=oci,dest={asked.save}")
            digest = build(version, signed_sums(asked.tag, version), output, date_of(asked.tag))
        else:
            output = ["--tag", asked.load, "--output", "type=docker,rewrite-timestamp=true"]
            digest = build(version, signed_sums(asked.tag, version), output, date_of(asked.tag))
    except Refused as refusal:
        sys.exit(f"REFUSED: {refusal}")
    except subprocess.CalledProcessError as failure:
        sys.exit(f"FAILED: {' '.join(failure.cmd)}: exit code {failure.returncode}")
    print(f"{DIGEST_OUTPUT}{digest}")


if __name__ == "__main__":
    main(sys.argv[1:])
