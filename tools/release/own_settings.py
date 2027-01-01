# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""What a computer adds by itself to a build. It is refused, not ignored: whoever set it knows why, and two people who
build the same source must have the same programs."""

import os
import pathlib
import re

from release_parts import Refused

VARIABLES = re.compile(r"(CARGO_(BUILD|ENCODED)_|CARGO_TARGET_.+_)?RUSTFLAGS|CARGO_TARGET_.+_(LINKER|RUNNER)|CARGO_PROFILE_.+"
                       r"|(CARGO_BUILD_)?RUSTC(_.+)?|RUSTUP_TOOLCHAIN|MACOSX_DEPLOYMENT_TARGET|(.+_)?(CC|CFLAGS)(_.+)?")
# What a file of Cargo may say without changing a program: how it downloads, how it speaks, and names for commands.
HARMLESS_TABLES = {"net", "http", "term", "alias"}
TABLE = re.compile(r"""\[\[?\s*["']?([\w-]+)""")
KEY = re.compile(r"""["']?([\w-]+)""")


def refuse(source, environment):
    variables = sorted(name for name in environment if VARIABLES.fullmatch(name))
    if variables:
        raise Refused(f"these variables change what is built, unset them first: {', '.join(variables)}")
    for path in files_of_cargo(source, environment):
        others = sorted(tables_of(path.read_text(encoding="utf-8")) - HARMLESS_TABLES)
        if others:
            raise Refused(f"{path} may change what is built, set it aside first: {', '.join(others)}")


def tables_of(text):
    """The first word of each table, and of each key written before any table, which names one too."""
    names, is_in_a_table = set(), False
    for line in map(str.strip, text.splitlines()):
        if not line or line.startswith("#"):
            continue
        table = TABLE.match(line)
        if table:
            is_in_a_table = True
            names.add(table[1])
        elif not is_in_a_table:
            key = KEY.match(line)
            names.add(key[1] if key else line)
    return names


def files_of_cargo(source, environment):
    """Those that Cargo reads beside the source: in each folder above it, and in its own."""
    folders = [parent / ".cargo" for parent in source.parents] + [home_of_cargo(environment)]
    return [folder / name for folder in folders for name in ("config.toml", "config") if (folder / name).is_file()]


def home_of_cargo(environment):
    return pathlib.Path(environment.get("CARGO_HOME") or pathlib.Path.home() / ".cargo")
