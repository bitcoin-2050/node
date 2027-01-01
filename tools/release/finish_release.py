#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""What the workflow of a release asks before it builds, once every archive is built, and once GitHub has them.

    finish_release.py source <tag> <clone>               says the version of the tag and its commit, refused if the clone
                                                         has another version
    finish_release.py sums <folder> <version> <commit>   writes SHA256SUMS, refused unless the folder holds every archive,
                                                         alone, and all of them were built from that commit
    finish_release.py notes <version> <commit>           says the text of the release
    finish_release.py same <folder> <folder>             refused unless both hold the same files
"""

import hashlib
import pathlib
import re
import sys
import tarfile
import zipfile

import build_archive
import release_parts
from release_parts import Refused

COMMIT_OF_A_README = re.compile(r"\bcommit ([0-9a-f]{40})\b")


def source_to_release(tag, source):
    version = release_parts.version_of_a_tag(tag)
    written = build_archive.version_of(source)
    if written != version:
        raise Refused(f"the tag is {tag}, and Cargo.toml says {written}")
    return version, build_archive.clean_commit_of(source).identifier


def commit_said_by(path):
    """The commit that the README.txt of an archive says its programs were built from."""
    version, system = release_parts.system_of_an_archive(path.name)
    name = f"{release_parts.folder_name(version, system)}/{release_parts.README}"
    try:
        if system.archive_ending == ".zip":
            with zipfile.ZipFile(path) as archive:
                text = archive.read(name)
        else:
            with tarfile.open(path) as archive:
                text = archive.extractfile(name).read()
    except (KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise Refused(f"{path.name}: its {release_parts.README} cannot be read: {error}") from error
    said = set(COMMIT_OF_A_README.findall(text.decode("utf-8")))
    if len(said) != 1:
        raise Refused(f"{path.name}: its {release_parts.README} says {len(said)} commits")
    return said.pop()


def digest_of(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sums_of(folder, version, commit):
    """One line for each archive, as `sha256sum` writes and checks it."""
    expected = release_parts.archive_names(version)
    present = sorted(path.name for path in folder.iterdir())
    if present != sorted(expected):
        raise Refused(f"{folder} holds {present}, and the release is made of {expected}")
    for name in expected:
        path = folder / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise Refused(f"{name} is not a file with something in it")
        if commit_said_by(path) != commit:
            raise Refused(f"{name} was built from the commit {commit_said_by(path)}, and the release is that of {commit}")
    return "".join(f"{digest_of(folder / name)}  {name}\n" for name in expected)


def notes_of(version, commit):
    names = {system.name.replace("-", "_"): release_parts.archive_name(version, system)
             for system in release_parts.SYSTEMS}
    text = (build_archive.TEXTS / "notes.md").read_text(encoding="utf-8")
    return text.format(version=version, commit=commit, **names)


def refuse_any_difference(built, attached):
    digests = [{path.name: digest_of(path) for path in folder.iterdir()} for folder in (built, attached)]
    different = sorted(name for name in digests[0].keys() | digests[1].keys()
                       if digests[0].get(name) != digests[1].get(name))
    if different or not digests[0]:
        raise Refused(f"{built} and {attached} do not hold the same files: {different or 'there is none'}")
    return sorted(digests[0])


def answer(words):
    if len(words) == 3 and words[0] == "source":
        version, commit = source_to_release(words[1], pathlib.Path(words[2]))
        return f"version={version}\ncommit={commit}\n"
    if len(words) == 4 and words[0] == "sums":
        folder = pathlib.Path(words[1])
        sums = sums_of(folder, words[2], words[3])
        build_archive.write_text(folder / release_parts.SUMS, sums)
        return sums
    if len(words) == 3 and words[0] == "notes":
        return notes_of(words[1], words[2])
    if len(words) == 3 and words[0] == "same":
        names = refuse_any_difference(pathlib.Path(words[1]), pathlib.Path(words[2]))
        return f"the same {len(names)} files: {', '.join(names)}\n"
    sys.exit(__doc__)


def main(words):
    try:
        print(answer(words), end="")
    except Refused as refusal:
        sys.exit(f"refused: {refusal}")


if __name__ == "__main__":
    main(sys.argv[1:])
