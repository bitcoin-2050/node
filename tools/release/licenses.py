# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""The licenses of the libraries compiled into the programs of one system, each text as its package carries it."""

import json
import os
import pathlib
import re
import subprocess

from release_parts import Refused

LICENSE_FILE = re.compile(r"(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE)([-._].*)?", re.IGNORECASE)
# What a package holds for its own tests, or to compare itself with another, is not in the programs.
NOT_COMPILED = {"tests", "benches", "examples", "comparison", "fuzz"}
LINE = "=" * 100
INTRODUCTION = """\
The programs of this archive are Bitcoin 2050, whose license is in the file LICENSE. These libraries are compiled into
them, each under its own license. First the list, then the texts, each one once, with the libraries that carry it.

The standard library of Rust is in them too: its licenses are in RUST-LICENSES.html.
"""


def answer_of_cargo(source, *words):
    done = subprocess.run(["cargo", *words], cwd=source, capture_output=True, encoding="utf-8", check=False)
    if done.returncode != 0:
        raise Refused(f"{source}: cargo {words[0]}: {done.stderr.strip()}")
    return done.stdout


def packages_compiled_for(source, target):
    """Every package that Cargo compiles into the programs for this target. `cargo tree` knows which ones, `cargo
    metadata` where each one is: alone, it names those that only the tests ask for too."""
    tree = answer_of_cargo(source, "tree", "--locked", "--edges", "normal", "--target", target, "--prefix", "none")
    metadata = json.loads(answer_of_cargo(source, "metadata", "--locked", "--format-version", "1",
                                          "--filter-platform", target))
    return packages_named(tree, metadata)


def packages_named(tree, metadata):
    """The packages of the lines of `cargo tree`, such as `aes v0.9.4`. The first one is the node."""
    compiled = {tuple(line.split()[:2]) for line in tree.splitlines()[1:] if line.strip()}
    packages = [package for package in metadata["packages"] if (package["name"], f"v{package['version']}") in compiled]
    unknown = compiled - {(package["name"], f"v{package['version']}") for package in packages}
    if unknown:
        raise Refused(f"cargo metadata does not know {sorted(unknown)}")
    return sorted(packages, key=lambda package: (package["name"], package["version"]))


def license_files(folder):
    """The files of a package that hold a license, those of the C library it carries included."""
    found = []
    for parent, folders, names in os.walk(folder):
        folders[:] = sorted(name for name in folders if name not in NOT_COMPILED)
        found += [pathlib.Path(parent, name) for name in sorted(names) if LICENSE_FILE.fullmatch(name)]
    return found


def text_of(path):
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    return "\n".join(line.rstrip() for line in text.strip("\n").split("\n"))


def title_of(package):
    return f"{package['name']} {package['version']}"


def third_party_text(packages):
    carriers_of_a_text, listed = {}, []
    for package in packages:
        if not package["license"]:
            raise Refused(f"{title_of(package)} does not say its license")
        folder = pathlib.Path(package["manifest_path"]).parent
        files = license_files(folder)
        without = "" if files else ", whose package carries no text of it"
        listed.append(f"{title_of(package)}: {package['license']}{without}\n    {package['repository'] or 'crates.io'}")
        for path in files:
            carrier = f"{title_of(package)}, {path.relative_to(folder).as_posix()}"
            carriers_of_a_text.setdefault(text_of(path), []).append(carrier)
    texts = [f"{LINE}\n" + "\n".join(carriers) + f"\n{LINE}\n\n{text}\n" for text, carriers in carriers_of_a_text.items()]
    return "\n".join([INTRODUCTION, "\n".join(listed) + "\n", *texts])
