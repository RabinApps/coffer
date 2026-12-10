---
title: Install
description: Install Coffer from a GitHub release, or build it from source.
sidebar:
  order: 2
---

## With Homebrew (recommended on macOS)

On macOS, or Linux on x86_64, add the Coffer tap and install the formula:

```bash
brew tap RabinApps/coffer https://github.com/RabinApps/coffer
brew install RabinApps/coffer/coffer
```

The formula installs `coffer` and `coffer-memory` from the same release archives
as the steps below, and Homebrew checks each archive's SHA-256. The tap URL is
needed because the repository is not named `homebrew-*`.

Update with `brew upgrade coffer`. `coffer update install` refuses on Homebrew
installs so that Homebrew stays in charge of its files. Homebrew checks only the
SHA-256. To verify build provenance, run `gh attestation verify` yourself, as
described in the repository's [SECURITY.md](https://github.com/RabinApps/coffer/blob/main/SECURITY.md#updating).

## From a release

Use these steps if you don't use Homebrew. Linux on arm64 has no published
archive, so build from source there.

Each [GitHub release](https://github.com/RabinApps/coffer/releases) includes
prebuilt `coffer` and `coffer-memory` binaries for macOS (Apple silicon and
Intel) and Linux (x86_64), with a SHA-256 checksum for each archive.

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/RabinApps/coffer/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
TARGET=aarch64-apple-darwin   # or x86_64-apple-darwin, x86_64-unknown-linux-gnu
BASE=https://github.com/RabinApps/coffer/releases/download/v${VERSION}
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz" && \
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz.sha256" && \
{ sha256sum -c "coffer-v${VERSION}-${TARGET}.tar.gz.sha256" 2>/dev/null || shasum -a 256 -c "coffer-v${VERSION}-${TARGET}.tar.gz.sha256"; } && \
tar -xzf "coffer-v${VERSION}-${TARGET}.tar.gz" && \
./coffer-v${VERSION}-${TARGET}/coffer --help
```

Each command depends on the one before it. A failed download or checksum stops
the sequence before anything is extracted or run. `sha256sum` is used on Linux
and `shasum` on macOS.

## From source

You need a recent stable Rust toolchain (1.89 or newer).

```bash
git clone https://github.com/RabinApps/coffer.git
cd coffer
cargo build --release
./target/release/coffer --help
```

This builds `coffer` and `coffer-memory` into `target/release/`.

## Container

The repository includes a Dockerfile that builds both binaries into one image.
The image runs `coffer` by default. Override the command to run
`coffer-memory`. See the README's Container section for mounts and settings.
