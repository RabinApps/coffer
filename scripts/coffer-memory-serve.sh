#!/bin/sh
# Starts coffer-memory serve. The memory passphrase is not stored on this host:
# the config's passphrase_openbao names the OpenBao field that holds it, and
# serve fetches it once at startup. This script reads only the narrow OpenBao
# token from the login keychain and passes it on stdin, never on the command
# line. Add the token once, in a terminal, so it never appears in this script
# or in shell history:
#   security add-generic-password -s coffer-memory-openbao -a coffer-memory -w
set -eu
bin=${COFFER_MEMORY_BIN:-$HOME/Projects/coffer/target/release/coffer-memory}
config=${COFFER_MEMORY_CONFIG:-$HOME/.coffer/memory-config.json}
security find-generic-password -s coffer-memory-openbao -a coffer-memory -w \
  | exec "$bin" --config "$config" --openbao-token-stdin serve
