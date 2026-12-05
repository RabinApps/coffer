# syntax=docker/dockerfile:1

# Base images are pinned by index digest (rust:alpine and alpine:3.21 as of
# this change). Refresh with: docker buildx imagetools inspect <image>
FROM rust:alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS builder
RUN apk add --no-cache build-base perl cmake
WORKDIR /src

# Cache dependency compilation separately from the project source. Both
# binaries need a valid stub so Cargo resolves the workspace before the real
# source is copied.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin \
    && printf '' > src/lib.rs \
    && printf 'fn main() {}\n' > src/main.rs \
    && printf 'fn main() {}\n' > src/bin/coffer-memory.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
# Ensure Cargo sees the real sources as newer than the stub build, otherwise it
# reuses the cached stub artifacts and ships a `fn main() {}` binary.
RUN find src -type f -exec touch {} + \
    && cargo build --release --locked

FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates \
    && addgroup -S coffer \
    && adduser -S -G coffer coffer

COPY --from=builder /src/target/release/coffer /usr/local/bin/coffer
COPY --from=builder /src/target/release/coffer-memory /usr/local/bin/coffer-memory

USER coffer
EXPOSE 8300 8301

# The broker is the default command. Run the memory service with:
#   container run ... coffer:dev coffer-memory --config /config/memory.json
CMD ["coffer", "--config", "/config/config.json"]
