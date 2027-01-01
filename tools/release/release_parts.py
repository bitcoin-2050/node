# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""What a release is made of: its programs, the systems they are built for, the name of each file. It is said here and
nowhere else."""

import collections
import re

# `bitcoin2050 -m node` and an `ipcbind` in bitcoin.conf start bitcoin2050-node: without it, the first one fails.
PROGRAMS = ("bitcoin2050d", "bitcoin2050-cli", "bitcoin2050-wallet", "bitcoin2050-tx", "bitcoin2050-util",
            "bitcoin2050-node", "bitcoin2050")
LICENSE_FILES = ("LICENSE", "NOTICE", "THIRD-PARTY-LICENSES.txt", "RUST-LICENSES.html")
README = "README.txt"
SUMS = "SHA256SUMS"

System = collections.namedtuple("System", "name target archive_ending program_ending text oldest cargo_settings rust_flags")

# Added to the profile of Cargo.toml, which decides alone of the code that the processor runs.
# On Linux, the table of source lines would make up most of the program. On macOS, the list of the files it was linked from
# would be left in it. Windows keeps both apart.
WITHOUT_THE_TABLES_OF_A_DEBUGGER = {"CARGO_PROFILE_RELEASE_STRIP": "debuginfo"}
# A new Windows does not have the C library that Microsoft's compiler expects beside each program: it goes inside.
WITH_ITS_C_LIBRARY = ("-C", "target-feature=+crt-static")

# The oldest macOS is written in each program, and needs.py compares it with this one. The oldest Windows is that of the
# compiler: https://doc.rust-lang.org/rustc/platform-support.html
SYSTEMS = (
    System("linux-x86_64", "x86_64-unknown-linux-gnu", ".tar.gz", "", "linux", "2.31",
           WITHOUT_THE_TABLES_OF_A_DEBUGGER, ()),
    System("linux-aarch64", "aarch64-unknown-linux-gnu", ".tar.gz", "", "linux", "2.31",
           WITHOUT_THE_TABLES_OF_A_DEBUGGER, ()),
    System("macos-aarch64", "aarch64-apple-darwin", ".tar.gz", "", "macos", "11.0",
           WITHOUT_THE_TABLES_OF_A_DEBUGGER, ()),
    System("macos-x86_64", "x86_64-apple-darwin", ".tar.gz", "", "macos", "10.12",
           WITHOUT_THE_TABLES_OF_A_DEBUGGER, ()),
    System("windows-x86_64", "x86_64-pc-windows-msvc", ".zip", ".exe", "windows", "10", {}, WITH_ITS_C_LIBRARY),
)

VERSION = re.compile(r"\d+\.\d+\.\d+")


class Refused(Exception):
    """Why a release, or a file of it, cannot be made or cannot be trusted."""


def system_named(name):
    for system in SYSTEMS:
        if system.name == name:
            return system
    raise Refused(f"{name}: not a system of a release: {', '.join(system.name for system in SYSTEMS)}")


def folder_name(version, system):
    """The one folder that an archive holds."""
    return f"bitcoin2050-{version}-{system.name}"


def archive_name(version, system):
    return folder_name(version, system) + system.archive_ending


def archive_names(version):
    return [archive_name(version, system) for system in SYSTEMS]


def program_files(system):
    return [program + system.program_ending for program in PROGRAMS]


def files_of_an_archive(system):
    return sorted([*program_files(system), *LICENSE_FILES, README])


def system_of_an_archive(file_name):
    """The version and the system that the name of an archive says."""
    for system in SYSTEMS:
        ending = f"-{system.name}{system.archive_ending}"
        if file_name.startswith("bitcoin2050-") and file_name.endswith(ending):
            version = file_name[len("bitcoin2050-"):-len(ending)]
            if VERSION.fullmatch(version):
                return version, system
    raise Refused(f"{file_name}: not the name of an archive of a release")


def version_of_a_tag(tag):
    """v1.0.0 gives 1.0.0. Nothing but digits and dots goes on: the version is written into names and addresses."""
    if not tag.startswith("v") or not VERSION.fullmatch(tag[1:]):
        raise Refused(f"{tag}: not the tag of a version, such as v1.0.0")
    return tag[1:]
