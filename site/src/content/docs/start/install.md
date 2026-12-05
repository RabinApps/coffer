---
title: Install
description: Install Coffer from a GitHub release, or build it from source.
sidebar:
  order: 2
---

## From a release (recommended)

Each [GitHub release](https://github.com/RabinApps/coffer/releases) includes
prebuilt `coffer` and `coffer-memory` binaries for macOS (Apple silicon and
Intel) and Linux (x86_64), with a SHA-256 checksum for each archive.

```bash
VERSION=0.1.0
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
