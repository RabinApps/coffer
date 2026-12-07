#!/bin/sh
# Starts coffer-memory serve, reading the passphrase from the login keychain.
# Add the item once, in a terminal, so the passphrase is never typed into this
# script or into shell history:
#   security add-generic-password -s coffer-memory -a coffer-memory -w
# The passphrase goes to the service on stdin, never on the command line.
set -eu
bin=${COFFER_MEMORY_BIN:-$HOME/Projects/coffer/target/release/coffer-memory}
config=${COFFER_MEMORY_CONFIG:-$HOME/.coffer/memory-config.json}
security find-generic-password -s coffer-memory -a coffer-memory -w \
  | exec "$bin" --config "$config" --passphrase-stdin serve
