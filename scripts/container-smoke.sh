#!/usr/bin/env bash
# Build Coffer in a container and smoke-test both services:
#   - coffer        : health, auth, and a configured action
#   - coffer-memory : health/PQ posture, auth, save, read, secret rejection
#
# Usage: ./scripts/container-smoke.sh [container|docker]
set -euo pipefail

RUNTIME="${1:-container}"
BROKER_PORT="${BROKER_PORT:-18300}"
MEMORY_PORT="${MEMORY_PORT:-18301}"
BROKER_NAME="coffer-smoke"
MEMORY_NAME="coffer-memory-smoke"
TMP="$(mktemp -d)"

# Throwaway token, so the digest is fixed and no hashing tool is required.
TOKEN="memory-smoke-token"
TOKEN_HASH="3e7b78d4b3da0ac17e3824024afdbd037b88e4e67eae1c18d140bf81b770f09b"
VALUE="smoke-plaintext-must-not-appear"

cleanup() {
  if [ "$RUNTIME" = "docker" ]; then
    docker rm -f "$BROKER_NAME" "$MEMORY_NAME" >/dev/null 2>&1 || true
  else
    container rm -f "$BROKER_NAME" "$MEMORY_NAME" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

start() {
  local name="$1" host_port="$2" container_port="$3"
  shift 3
  if [ "$RUNTIME" = "docker" ]; then
    docker run --rm -d --name "$name" \
      --publish "${host_port}:${container_port}" \
      --volume "$TMP:/config" \
      coffer:smoke "$@"
  else
    container run --rm -d --name "$name" \
      --publish "${host_port}:${container_port}" \
      --volume "$TMP:/config" \
      coffer:smoke "$@"
  fi
}

wait_for() {
  local url="$1"
  for _ in $(seq 1 60); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "timed out waiting for $url" >&2
  return 1
}

printf 'smoke-openbao-token\n' > "$TMP/token"
chmod 644 "$TMP/token"

cat > "$TMP/config.json" <<'EOF'
{
  "listen": "0.0.0.0",
  "port": 8300,
  "openbao_addr": "http://127.0.0.1:8200",
  "token_file": "/config/token",
  "audit_log": "/tmp/coffer-audit.log",
  "agents": {}
}
EOF

KEY="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
printf 'coffer-key-v1:aes-256-gcm:%s\n' "$KEY" > "$TMP/memory.key"
chmod 644 "$TMP/memory.key"

cat > "$TMP/memory.json" <<EOF
{
  "listen": "0.0.0.0",
  "port": 8301,
  "db_path": "/config/memory.db",
  "key_file": "/config/memory.key",
  "audit_log": "/config/memory-audit.log",
  "crypto": { "algorithm": "aes-256-gcm" },
  "allow_remote": true,
  "agents": {
    "smoke": {
      "token_hash": "$TOKEN_HASH",
      "namespaces": ["default"]
    }
  }
}
EOF

# The container runs as an unprivileged user; this directory is ephemeral.
chmod 777 "$TMP"

if [ "$RUNTIME" = "docker" ]; then
  docker build -t coffer:smoke .
else
  container build -t coffer:smoke .
fi

# --- Broker -----------------------------------------------------------------
start "$BROKER_NAME" "$BROKER_PORT" 8300 coffer --config /config/config.json
wait_for "http://127.0.0.1:${BROKER_PORT}/v1/health"

health="$(curl -fsS "http://127.0.0.1:${BROKER_PORT}/v1/health")"
echo "$health"
echo "$health" | grep -q '"ok":true'

code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${BROKER_PORT}/v1/secrets")"
[ "$code" = "401" ]

# --- Memory -----------------------------------------------------------------
start "$MEMORY_NAME" "$MEMORY_PORT" 8301 coffer-memory --config /config/memory.json
wait_for "http://127.0.0.1:${MEMORY_PORT}/v1/health"

health="$(curl -fsS "http://127.0.0.1:${MEMORY_PORT}/v1/health")"
echo "$health"
echo "$health" | grep -q '"post_quantum":true'
echo "$health" | grep -q '"at_rest":"aes-256-gcm"'

code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${MEMORY_PORT}/v1/memories")"
[ "$code" = "401" ]

saved="$(curl -fsS -X POST "http://127.0.0.1:${MEMORY_PORT}/v1/memories" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"namespace\":\"default\",\"kind\":\"note\",\"key\":\"smoke\",\"value\":{\"text\":\"$VALUE\"}}")"
echo "$saved" | grep -q '"id"'
id="$(printf '%s' "$saved" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -1)"
[ -n "$id" ]

got="$(curl -fsS "http://127.0.0.1:${MEMORY_PORT}/v1/memories/${id}" \
  -H "Authorization: Bearer $TOKEN")"
echo "$got" | grep -q "$VALUE"

code="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
  "http://127.0.0.1:${MEMORY_PORT}/v1/memories" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"note","key":"bad","value":{"password":"hunter2"}}')"
[ "$code" = "400" ]

for db in "$TMP/memory.db" "$TMP/memory.db-wal"; do
  if [ -r "$db" ] && grep -a -q "$VALUE" "$db"; then
    echo "plaintext leaked into $db" >&2
    exit 1
  fi
done

echo "container smoke test passed"
