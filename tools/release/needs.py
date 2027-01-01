# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
"""What a program asks of the computer it starts on, and what it says of the one that built it, read in the program itself.
A machine that builds has more than the one of someone who downloads, and starts a program that would not start there."""

import os
import re
import subprocess

from release_parts import Refused

C_LIBRARY_VERSION = re.compile(rb"\0GLIBC_(\d+)\.(\d+)(?:\.\d+)?(?=\0)")
NEEDED_LIBRARY = re.compile(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]")
# Those of the C library and of the compiler, that every Linux with that C library has.
LIBRARIES_OF_LINUX = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "libgcc_s.so.1",
                      "ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"}
# The C library of Microsoft's compiler, which Windows does not bring.
NOT_IN_WINDOWS = re.compile(rb"(?:VCRUNTIME|MSVCP|MSVCR)\d+[A-Z0-9_]*\.dll", re.IGNORECASE)
FOLDERS_OF_MACOS = ("/usr/lib/", "/System/Library/")
OLDEST_MACOS = re.compile(r"cmd LC_BUILD_VERSION\n(?:.*\n){2}\s*minos (\S+)|cmd LC_VERSION_MIN_MACOSX\n.*\n\s*version (\S+)")


def check(system, program, folders_of_the_builder):
    CHECKS[system.text](system, program)
    check_nobody_is_named(program, folders_of_the_builder)


def answer_about(program, *command):
    """What a tool of the system says of the program, in English whatever the language of the builder."""
    done = subprocess.run([*command, str(program)], capture_output=True, encoding="utf-8", check=False,
                          env={**os.environ, "LC_ALL": "C"})
    if done.returncode != 0:
        raise Refused(f"{program}: {command[0]}: {done.stderr.strip()}")
    return done.stdout


def check_linux(system, program):
    check_c_library(system, program)
    check_libraries_of_linux(program, answer_about(program, "readelf", "--dynamic"))


def check_c_library(system, program):
    asked = {(int(major), int(minor)) for major, minor in C_LIBRARY_VERSION.findall(program.read_bytes())}
    if not asked:
        raise Refused(f"{program} does not say which C library it asks for")
    newest = max(asked)
    if newest > numbers_of(system.oldest):
        raise Refused(f"{program} asks for the C library {newest[0]}.{newest[1]}, newer than {system.oldest}")


def numbers_of(version):
    return tuple(int(number) for number in version.split("."))


def check_libraries_of_linux(program, answer):
    asked = set(NEEDED_LIBRARY.findall(answer))
    if not asked or asked - LIBRARIES_OF_LINUX:
        raise Refused(f"{program} asks for {sorted(asked - LIBRARIES_OF_LINUX) or 'no library'}, which not every Linux has")


def check_windows(_system, program):
    asked = {name.decode() for name in NOT_IN_WINDOWS.findall(program.read_bytes())}
    if asked:
        raise Refused(f"{program} asks for {', '.join(sorted(asked))}, which a new Windows does not have")


def check_macos(system, program):
    check_libraries_of_macos(program, answer_about(program, "otool", "-L"))
    check_oldest_macos(system, program, answer_about(program, "otool", "-l"))


def check_libraries_of_macos(program, answer):
    """The first line of the answer is the program, and each other one a library, with its versions."""
    asked = [line.split()[0] for line in answer.splitlines()[1:] if line.strip()]
    elsewhere = [library for library in asked if not library.startswith(FOLDERS_OF_MACOS)]
    if not asked or elsewhere:
        raise Refused(f"{program} asks for {elsewhere or 'no library'}, and macOS has those of its own folders alone")


def check_oldest_macos(system, program, answer):
    found = OLDEST_MACOS.search(answer)
    oldest = (found[1] or found[2]) if found else "one that it does not say"
    if oldest != system.oldest:
        raise Refused(f"{program} is made for macOS {oldest} or later, and its README.txt says {system.oldest}")


def check_nobody_is_named(program, folders_of_the_builder):
    """A message of the program may say where a source file was: never in the folders of the person who built it."""
    content = program.read_bytes()
    for folder in folders_of_the_builder:
        if f"{folder}{os.sep}".encode() in content:
            raise Refused(f"{program} names a folder of the one who built it: {folder}")


CHECKS = {"linux": check_linux, "windows": check_windows, "macos": check_macos}
