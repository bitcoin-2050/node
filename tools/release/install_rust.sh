#!/bin/bash
# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
#
# Installs rustup on a Linux that does not have it, such as the container that the archives of Linux are built in. The
# installer is taken at one version, and run only if its SHA-256 is the one written here.
#   install_rust.sh <clone>    then installs the version of Rust that the clone asks for
set -euo pipefail

VERSION=1.29.4
case $(uname -m) in
  x86_64) expected=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13 ;;
  aarch64) expected=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125 ;;
  *) echo "no installer is known for $(uname -m)" >&2; exit 1 ;;
esac

clone=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --retry 3 --max-time 300 \
  --output "$work/rustup-init" "https://static.rust-lang.org/rustup/archive/$VERSION/$(uname -m)-unknown-linux-gnu/rustup-init"
echo "$expected  $work/rustup-init" | sha256sum --check --quiet
chmod +x "$work/rustup-init"
"$work/rustup-init" -y --quiet --profile minimal --default-toolchain none --no-modify-path

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
cd "$clone"
rustup toolchain install --no-self-update
rustc --version
