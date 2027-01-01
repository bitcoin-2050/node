The programs of Bitcoin 2050 {version}, ready to run: the node, its command line, and the tools beside them. [What it does](https://github.com/bitcoin-2050/node/blob/v{version}/CHANGELOG.md), one line each.

| Your computer | Download |
| --- | --- |
| Windows, 64 bits | [{windows_x86_64}](https://github.com/bitcoin-2050/node/releases/download/v{version}/{windows_x86_64}) |
| Mac with an Apple processor (M1 and later) | [{macos_aarch64}](https://github.com/bitcoin-2050/node/releases/download/v{version}/{macos_aarch64}) |
| Mac with an Intel processor | [{macos_x86_64}](https://github.com/bitcoin-2050/node/releases/download/v{version}/{macos_x86_64}) |
| Linux, x86-64 | [{linux_x86_64}](https://github.com/bitcoin-2050/node/releases/download/v{version}/{linux_x86_64}) |
| Linux, ARM 64 bits | [{linux_aarch64}](https://github.com/bitcoin-2050/node/releases/download/v{version}/{linux_aarch64}) |

Linux needs the C library 2.31 or later: Debian 11, Ubuntu 20.04, and what came after. macOS 11 or later on an Apple processor, 10.12 or later on an Intel one. Windows 10 or later. These files were tried on Debian 12, Ubuntu 22.04, macOS 15 and Windows Server 2022, and on nothing older.

**Check the file before you open it.** Its SHA-256 must be the one that `SHA256SUMS` says:

| On | Type |
| --- | --- |
| Linux | `sha256sum <file>` |
| macOS | `shasum -a 256 <file>` |
| Windows, in PowerShell | `Get-FileHash <file>`, which writes it in capital letters |

GitHub built these files from the tag `v{version}`, commit `{commit}`, and signed where they come from: `gh attestation verify <file> --repo bitcoin-2050/node`. What it signed names the commit whose scripts built them, which may come after the tag.

**The first time, your system may stop you.** The programs do not have the signature of a developer known to Apple or Microsoft. Once the SHA-256 is seen to be the right one:

- on macOS, start the program once, then open System Settings, Privacy & Security: "Open Anyway" is beside its name. It is once for each program, `bitcoin2050d` and `bitcoin2050-cli` first;
- on Windows, "More info", then "Run anyway";
- if an antivirus sets a program aside, take that file back from its quarantine, and leave the antivirus on.

The file `README.txt` of the archive says the rest: how to try the node on a network of your own, then how to follow the real one.
