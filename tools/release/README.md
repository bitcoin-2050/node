# The programs, ready to run

These scripts make what people download from [the releases](https://github.com/bitcoin-2050/node/releases): one archive for each system, with the seven programs, a `README.txt` and every license. `SHA256SUMS` comes with them.

| File of version X.Y.Z | For |
| --- | --- |
| `bitcoin2050-X.Y.Z-linux-x86_64.tar.gz` | Linux on x86-64, with the C library 2.31 or later: Debian 11, Ubuntu 20.04, and what came after |
| `bitcoin2050-X.Y.Z-linux-aarch64.tar.gz` | the same on ARM, 64 bits |
| `bitcoin2050-X.Y.Z-macos-aarch64.tar.gz` | a Mac with an Apple processor |
| `bitcoin2050-X.Y.Z-macos-x86_64.tar.gz` | a Mac with an Intel processor |
| `bitcoin2050-X.Y.Z-windows-x86_64.zip` | Windows, 64 bits |

## Make one yourself

You need what the node needs, and Python 3.9 or later. Start from a clean clone of the tag, beside a clone that has these scripts:

```sh
git clone --branch v1.0.0 https://github.com/bitcoin-2050/node source
git clone https://github.com/bitcoin-2050/node scripts
python3 scripts/tools/release/build_archive.py source linux-x86_64 archives
python3 scripts/tools/release/try_archive.py archives/bitcoin2050-1.0.0-linux-x86_64.tar.gz
```

The last command, which needs Python 3.10 or later, opens the archive and uses it: each program says its version, then the node starts on a chain of its own, mines, pays, stops, and starts again with all that it had.

Cargo compiles with the lock file and the release profile of the source, as `cargo build --release` does. A little is added, in `release_parts.py` and `build_archive.py`, and none of it changes the code that checks a block:

- on Linux and macOS, the tables that only a debugger reads are taken out of the programs;
- on Windows, the C library of Microsoft's compiler goes inside them: a new Windows does not have it;
- your folders are not named in the messages of the programs: `/cargo` and `/source` are written in their place.

What your computer would add by itself, such as `RUSTFLAGS` or a file `~/.cargo/config.toml` that says more than how to download, is refused. So is a program that names one of your folders, or that asks for more than the systems above have.

## Make a release

`.github/workflows/release.yml` reads the tag once, builds the five archives from its commit on the machines of GitHub, tries each one on an older system than the one that built it, writes `SHA256SUMS`, has GitHub sign where each file comes from, and puts the six files on a draft, which it then reads back.

- **A new version.** Set it in `Cargo.toml` and `CHANGELOG.md`, commit, then push the tag `vX.Y.Z`.
- **A tag that exists.** In the tab Actions, `release`, "Run workflow", and the tag. The same with the command line: `gh workflow run release.yml --repo bitcoin-2050/node --field tag=v1.0.0`.

Nothing is published by itself. Read the draft on the page of the releases, try a file of it, then press "Publish release".

A release that is published is refused: its files never change. A mistake is corrected by the next version.

Version 1.0.0 was tagged before these scripts were there. Its programs are built from the tag, and the signature of GitHub names the commit that the workflow was started from, which comes after. `README.txt` says the commit of the source.

## Tests

```sh
python3 -B -m unittest discover -s tools/release
```
