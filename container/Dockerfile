# Copyright (c) 2026 Mounir R'Quiba. AGPL-3.0 or later, see LICENSE. https://bitcoin2050.org
#
# The image of the node: the programs of a release, as they were published, on a system that has what they need and nothing
# else. Nothing is compiled here, and no command runs: each file is copied, so a machine of one kind builds the image of
# another. tools/image/README.md says how the image of a version is made.

# What is built without any argument. The script of a later version gives the three together.
ARG VERSION=1.0.1
ARG SHA256_AMD64=c05f3a824d43d3b84dc52117ee2f335e6fcb151e197e017f69f3c16727b62618
ARG SHA256_ARM64=bd400a49b553ef32ac9ca707ec55124e542cbe3f06792257d6582c0119cc280d

# An archive with another sum than the one above ends the build.
FROM scratch AS release-amd64
ARG VERSION SHA256_AMD64
ADD --unpack=true --checksum=sha256:${SHA256_AMD64} \
    https://github.com/bitcoin-2050/node/releases/download/v${VERSION}/bitcoin2050-${VERSION}-linux-x86_64.tar.gz /

FROM scratch AS release-arm64
ARG VERSION SHA256_ARM64
ADD --unpack=true --checksum=sha256:${SHA256_ARM64} \
    https://github.com/bitcoin-2050/node/releases/download/v${VERSION}/bitcoin2050-${VERSION}-linux-aarch64.tar.gz /

FROM release-${TARGETARCH} AS release

# An empty directory, to give to the user of the node below.
FROM scratch AS empty
WORKDIR /empty

# Debian 13 without a shell nor a package manager: the C library, the one that unwinds the stack of a Rust program, the
# certificates and the time zones.
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
ARG VERSION

LABEL org.opencontainers.image.title="Bitcoin 2050" \
      org.opencontainers.image.description="A full Bitcoin node written in Rust: it receives every block, checks it, and refuses the false ones." \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.authors="Mounir R'Quiba" \
      org.opencontainers.image.url="https://bitcoin2050.org" \
      org.opencontainers.image.source="https://github.com/bitcoin-2050/node" \
      org.opencontainers.image.documentation="https://github.com/bitcoin-2050/docs/blob/main/guide/node/docker.md"

COPY --from=release /bitcoin2050-*/bitcoin2050* /usr/local/bin/
COPY --from=release /bitcoin2050-*/LICENSE /bitcoin2050-*/NOTICE /bitcoin2050-*/*LICENSES* /usr/share/doc/bitcoin2050/

# The usual place of the node's data, so that no program needs to be told where it is. Its home is not that of a user of the
# system: the node may run under any number, and must be able to go through it. The data are for the node alone.
ENV HOME=/home/bitcoin2050
WORKDIR /home/bitcoin2050
COPY --from=empty --chown=65532:65532 --chmod=700 /empty /home/bitcoin2050/.bitcoin-2050
VOLUME /home/bitcoin2050/.bitcoin-2050

USER 65532:65532

# What other nodes call: on the real network, testnet4 and signet. The port of the commands is not here: the node answers
# them inside the container alone.
EXPOSE 8333 48333 38333

# The node takes it as a request to write what it holds, then to leave. Ten seconds, what Docker gives it, may not be enough.
STOPSIGNAL SIGTERM

# Healthy once it answers, however far it is in the chain. It answers nothing while it reads its files at the start, which may
# take long on a slow disk: this does not count as a failure in the first hour.
HEALTHCHECK --start-period=1h --start-interval=5s --interval=1m --timeout=30s --retries=5 \
    CMD ["bitcoin2050-cli", "uptime"]

ENTRYPOINT ["bitcoin2050d"]
