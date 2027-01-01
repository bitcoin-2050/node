#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""Builds the programs from a clean clone, for one system, and packs them into the archive that people download.

    build_archive.py <clone> <system> <folder for the archive>

The systems are those of release_parts.py. Cargo builds with the lock file and the profile of the clone. The same programs
give the same archive, byte for byte, on any day: its files are in order, and at the time of the commit.
"""

import collections
import gzip
import io
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

import licenses
import needs
import own_settings
import release_parts
from release_parts import Refused

TEXTS = pathlib.Path(__file__).resolve().with_name("texts")
RUST_LICENSES = pathlib.Path("share/doc/rust/COPYRIGHT-library.html")
VERSION_OF_THE_MANIFEST = re.compile(r'^\[package\]\n(?:(?!\[).*\n)*?version = "([^"]+)"', re.MULTILINE)
PROGRAM_MODE, TEXT_MODE, FOLDER_MODE = 0o755, 0o644, 0o755

# How each system is spoken to in a terminal, and where the node keeps its files there.
WORDS_OF_A_SYSTEM = {
    "linux": {"here": "./", "sum_command": "sha256sum", "data_folder": "~/.bitcoin-2050"},
    "macos": {"here": "./", "sum_command": "shasum -a 256",
              "data_folder": "~/Library/Application Support/Bitcoin-2050"},
    "windows": {"here": ".\\", "sum_command": "Get-FileHash",
                "data_folder": "AppData\\Local\\Bitcoin-2050, in your user folder"},
}

Commit = collections.namedtuple("Commit", "identifier seconds")


def answer_of(command, folder, settings=None):
    done = subprocess.run(command, cwd=folder, env={**os.environ, **(settings or {})}, stdout=subprocess.PIPE,
                          encoding="utf-8", check=False)
    if done.returncode != 0:
        raise Refused(f"{folder}: {' '.join(command)}: exit code {done.returncode}")
    return done.stdout.strip()


def version_of(source):
    manifest = (source / "Cargo.toml").read_text(encoding="utf-8")
    version = VERSION_OF_THE_MANIFEST.search(manifest)
    if version is None:
        raise Refused(f"{source / 'Cargo.toml'} says no version")
    return version[1]


def clean_commit_of(source):
    """The commit of the clone, refused if a file of it was changed: the archive says that it comes from there."""
    changed = answer_of(["git", "status", "--porcelain"], source)
    if changed:
        raise Refused(f"{source} has changes that no commit holds: {changed}")
    identifier, seconds = answer_of(["git", "show", "--no-patch", "--format=%H %ct", "HEAD"], source).split()
    return Commit(identifier, int(seconds))


def names_of_folders(source, build_folder):
    """Each folder of the one who builds, and what a program says in its place. The last one that matches a path is taken,
    and the home comes first: the others may be in it."""
    sysroot = answer_of(["rustc", "--print", "sysroot"], source)
    return {str(pathlib.Path.home()): "/home", sysroot: "/rust", str(own_settings.home_of_cargo(os.environ)): "/cargo",
            str(source): "/source", str(build_folder): "/build"}


def build_programs(source, system, build_folder):
    """The folder where Cargo leaves the programs of this system."""
    own_settings.refuse(source, os.environ)
    renamed = [f"--remap-path-prefix={folder}={name}" for folder, name in names_of_folders(source, build_folder).items()]
    settings = {
        **system.cargo_settings,
        "CARGO_TARGET_DIR": str(build_folder),
        # A flag may hold a space, as the name of a folder does: this is how Cargo keeps them apart.
        "CARGO_ENCODED_RUSTFLAGS": "\x1f".join([*system.rust_flags, *renamed]),
    }
    answer_of(["cargo", "build", "--release", "--locked", "--bins", "--target", system.target], source, settings)
    return build_folder / system.target / "release"


def readme_of(version, system, commit):
    archive = release_parts.archive_name(version, system)
    on_this_system = (TEXTS / f"{system.text}.txt").read_text(encoding="utf-8").strip().format(oldest=system.oldest)
    return (TEXTS / "readme.txt").read_text(encoding="utf-8").format(
        version=version, commit=commit.identifier, archive=archive, on_this_system=on_this_system,
        **WORDS_OF_A_SYSTEM[system.text])


def fill_folder(folder, source, build_folder, system, version, commit):
    programs = build_programs(source, system, build_folder)
    for name in release_parts.program_files(system):
        needs.check(system, programs / name, names_of_folders(source, build_folder))
        shutil.copyfile(programs / name, folder / name)
    for name in ("LICENSE", "NOTICE"):
        shutil.copyfile(source / name, folder / name)
    sysroot = pathlib.Path(answer_of(["rustc", "--print", "sysroot"], source))
    shutil.copyfile(sysroot / RUST_LICENSES, folder / "RUST-LICENSES.html")
    libraries = licenses.packages_compiled_for(source, system.target)
    write_text(folder / "THIRD-PARTY-LICENSES.txt", licenses.third_party_text(libraries))
    write_text(folder / release_parts.README, readme_of(version, system, commit))


def write_text(path, text):
    path.write_bytes(text.encode("utf-8"))


def mode_of(name, system):
    return PROGRAM_MODE if name in release_parts.program_files(system) else TEXT_MODE


def write_tar(path, folder, system, seconds):
    with open(path, "wb") as file, gzip.GzipFile("", "wb", mtime=seconds, fileobj=file) as packed, \
            tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        head = tarfile.TarInfo(folder.name)
        head.type, head.mode, head.mtime = tarfile.DIRTYPE, FOLDER_MODE, seconds
        archive.addfile(head)
        for name in release_parts.files_of_an_archive(system):
            content = (folder / name).read_bytes()
            entry = tarfile.TarInfo(f"{folder.name}/{name}")
            entry.size, entry.mode, entry.mtime = len(content), mode_of(name, system), seconds
            archive.addfile(entry, io.BytesIO(content))


def write_zip(path, folder, system, seconds):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in release_parts.files_of_an_archive(system):
            entry = zipfile.ZipInfo(f"{folder.name}/{name}", time.gmtime(seconds)[:6])
            entry.compress_type = zipfile.ZIP_DEFLATED
            # A zip made on Unix keeps the mode of a file there.
            entry.external_attr = (stat.S_IFREG | mode_of(name, system)) << 16
            archive.writestr(entry, (folder / name).read_bytes())


def pack(folder, system, commit, destination):
    present = sorted(path.name for path in folder.iterdir())
    if present != release_parts.files_of_an_archive(system):
        raise Refused(f"{folder} holds {present}, and an archive holds {release_parts.files_of_an_archive(system)}")
    path = destination / (folder.name + system.archive_ending)
    write = write_zip if system.archive_ending == ".zip" else write_tar
    write(path, folder, system, commit.seconds)
    return path


def make(source, system, destination, build_folder):
    version, commit = version_of(source), clean_commit_of(source)
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination) as work:
        folder = pathlib.Path(work, release_parts.folder_name(version, system))
        folder.mkdir()
        fill_folder(folder, source, build_folder, system, version, commit)
        return pack(folder, system, commit, destination)


def main(words):
    if len(words) != 3:
        sys.exit(__doc__)
    source, destination = pathlib.Path(words[0]).resolve(), pathlib.Path(words[2]).resolve()
    build_folder = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", source / "target")).resolve()
    try:
        path = make(source, release_parts.system_named(words[1]), destination, build_folder)
    except Refused as refusal:
        sys.exit(f"refused: {refusal}")
    print(f"{path}: {path.stat().st_size} bytes")


if __name__ == "__main__":
    main(sys.argv[1:])
