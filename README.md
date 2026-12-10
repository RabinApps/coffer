# Coffer

**A credential broker that lets AI agents use secrets without seeing them, plus
encrypted memory that holds only references.**

Website and documentation: https://coffer.rabinapps.com

Coffer is two small, local-first services:

- **Coffer** (`:8300`) sits between an agent and
  [OpenBao](https://openbao.org/). The agent asks it to perform a pre-approved
  action and receives only the result.
- **Coffer Memory** (`:8301`) stores the non-secret context an agent needs
  between sessions: preferences, facts, tasks, and *references* to credentials.
  Values are encrypted at rest with AES-256-GCM and scoped per agent.

```text
┌─────────────┐   agent token   ┌──────────────┐   broker token   ┌───────────┐
│  AI agent   │ ──────────────▶ │    Coffer    │ ───────────────▶ │  OpenBao  │
│ (no secret) │ ◀────────────── │    :8300     │ ◀─────────────── │   :8200   │
└──────┬──────┘  result only    └──────────────┘  KV v2 data      └───────────┘
       │ agent token
       ▼
┌──────────────┐   AES-256-GCM   ┌────────────────────┐
│ Coffer Memory│ ──────────────▶ │ memory.db (0600)   │
│    :8301     │ ◀────────────── │ + SHA-512 audit    │
└──────────────┘   references    └────────────────────┘
```

Memory never stores a password, token, cookie, or private key. Coffer never
returns a secret value. Together they let an agent remember *which* credential
to use and *use* it, without either value entering the model context.

## Why this exists

Password managers such as Bitwarden/Vaultwarden are excellent for humans, but
their access model is "read the collection, get the password." They have no
"execute this action without revealing the value" permission. AI agents need
the latter:

- an agent should be able to call the GitHub API as you without ever printing
  the token;
- a model transcript should never contain a password, cookie, or TOTP seed;
- every use should be attributable to one agent and written to an audit log;
- one agent's token must not unlock another agent's secrets.

Coffer provides that layer.

## Design

- **OpenBao** stores secrets in KV v2 under `secret/agents/<agent>/<name>`.
- **Coffer** holds a read-only, periodic OpenBao token. It never exposes that
  token to agents.
- **Agents** hold Coffer tokens. Only the SHA-256 of each token is stored in
  Coffer's config.
- **Coffer Memory** encrypts values with AES-256-GCM, binds each ciphertext to
  its agent/namespace/key, hashes agent tokens with SHA-512/256, and writes a
  SHA-512 hash-chained audit log.
- **Actions** are pre-approved recipes. An action is either:
  - `http`: a fixed request to a fixed origin, with `{{value}}` and
    `{{field.name}}` interpolated into headers, body, or path; or
  - `exec`: a fixed command (`argv`, no shell) with the secret available only in
    an argument or on stdin.
- **Redaction** removes the raw, percent-encoded, hex, base64, and JSON-escaped
  forms of every secret field from the result before it is returned.
- **Guard rails**:
  - URL placeholders may not change the scheme, host, or port.
  - `{{param.*}}` is never allowed in headers.
  - `exec` params are opt-in (`"allow_params": true`).
  - Redirects are never followed.
  - Error text is never relayed to the agent (a URL can contain a secret).
  - Audit records contain names and parameter keys, never values.

## Install

Each release on the [GitHub Releases page](https://github.com/RabinApps/coffer/releases)
includes prebuilt `coffer` and `coffer-memory` binaries for macOS (Apple
silicon and Intel) and Linux (x86_64), with a SHA-256 checksum for each archive.

With Homebrew (macOS, or Linux on x86_64):

```bash
brew tap RabinApps/coffer https://github.com/RabinApps/coffer
brew install RabinApps/coffer/coffer
```

The formula installs the same release archives as the manual steps below, with
the SHA-256 checked by Homebrew. The tap URL is needed because this repository
is not named `homebrew-*`.

Or download the archive yourself:

```bash
VERSION=0.4.0
TARGET=aarch64-apple-darwin   # or x86_64-apple-darwin, x86_64-unknown-linux-gnu
BASE=https://github.com/RabinApps/coffer/releases/download/v${VERSION}
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz" && \
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz.sha256" && \
{ sha256sum -c "coffer-v${VERSION}-${TARGET}.tar.gz.sha256" 2>/dev/null || shasum -a 256 -c "coffer-v${VERSION}-${TARGET}.tar.gz.sha256"; } && \
tar -xzf "coffer-v${VERSION}-${TARGET}.tar.gz" && \
./coffer-v${VERSION}-${TARGET}/coffer --help
```

Each command depends on the one before it, so a failed download or checksum stops
the sequence before anything is extracted or run. `sha256sum` is used on Linux
and `shasum` on macOS.

### Checking for and installing updates

Coffer never updates itself in the background. You run these commands yourself:

```bash
coffer update check      # report the installed and latest versions; changes nothing
coffer update install    # download, verify, and install the latest release
```

If you installed with Homebrew, `coffer update install` refuses and points you to
`brew upgrade coffer`, so Homebrew stays in charge of its own files.

`install` refuses to proceed unless three things pass: the archive matches the
published SHA-256, its build provenance is verified with `gh attestation verify`
(so the `gh` CLI must be installed), and the archive contains both binaries.
Only then does it replace `coffer` and `coffer-memory` in the directory that
holds the running binary, keeping the previous binaries as `*.previous`. It does
not restart services; restart `coffer` and `coffer-memory` afterwards. To
install an older version, pass `--version X.Y.Z --allow-downgrade`.

To build from source instead, see [Quick start](#quick-start) below. Release
history is in the [changelog](https://github.com/RabinApps/coffer/blob/main/CHANGELOG.md).

## Quick start

### 1. OpenBao

Run OpenBao locally and enable KV v2. A minimal setup:

```bash
container run -d --name openbao \
  --publish 8200:8200 \
  --volume openbao-data:/openbao/file \
  --volume openbao-logs:/openbao/logs \
  --volume "$HOME/.openbao/config:/openbao/config" \
  docker.io/openbao/openbao:2.7.3 server
```

Initialize it once, save the unseal key and root token somewhere safe, then:

```bash
export BAO_ADDR=http://127.0.0.1:8200
bao operator init -key-shares=1 -key-threshold=1
bao operator unseal "$UNSEAL_KEY"
bao secrets enable -path=secret -version=2 kv
```

Create a read-only policy and a periodic token for Coffer:

```hcl
# broker-policy.hcl
path "secret/data/agents/*"     { capabilities = ["read"] }
path "secret/metadata/agents/*" { capabilities = ["read", "list"] }
path "auth/token/renew-self"    { capabilities = ["update"] }
path "auth/token/lookup-self"   { capabilities = ["read"] }
```

```bash
bao policy write broker broker-policy.hcl
bao token create -policy=broker -period=24h -display-name=broker
```

Store a secret:

```bash
bao kv put secret/agents/hermes/github \
  value="$GITHUB_TOKEN" \
  username="alex@rabinapps.com"
```

### 2. Coffer

```bash
cargo build --release
cp config.example.json config.json
$EDITOR config.json          # replace token_sha256, paths, and actions
security find-generic-password -s coffer-openbao -w \
  | ./target/release/coffer --config config.json --openbao-token-stdin
```

Coffer listens on `127.0.0.1:8300` by default. It assumes the host is untrusted:
the OpenBao token is read from stdin and kept in memory (any source you control
works; the macOS keychain is one example), and OpenBao must be reached over
`https`.

The example config points at `https://bao.example.internal:8200`, not the local
OpenBao from step 1. To use that local instance, set `openbao_addr` to
`http://127.0.0.1:8200` and `"trusted_host": true`. Loopback http is accepted
only with trust on. On a machine you control, `token_file` is then also allowed
in place of stdin. See [Configuration](#configuration).

### 3. Give an agent a token

Generate a token and store only its SHA-256 in `config.json`:

```bash
TOKEN="cof_$(openssl rand -hex 32)"
printf '%s' "$TOKEN" | shasum -a 256 | awk '{print $1}'
```

Give `$TOKEN` to the agent. It can then:

```bash
# What am I allowed to use? Metadata only.
curl -s http://127.0.0.1:8300/v1/secrets \
  -H "Authorization: Bearer $TOKEN"

# Use a secret. The token is substituted inside Coffer.
curl -s http://127.0.0.1:8300/v1/use \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"secret":"github","action":"whoami"}'
```

The response contains the HTTP result, but never the token.

## Agent memory: remember references, not passwords

`coffer-memory` is the recommended local memory service. It is a single SQLite
database, encrypted per value, scoped per agent:

```text
agent memory:  { "credential": "github", "account": "alex@rabinapps.com", "action": "whoami" }
OpenBao:       { "value": "<the actual token>" }
```

An agent that remembers `github-work` does not need the password. It calls
Coffer, and Coffer resolves the reference.

### Start it

```bash
cargo build --release
cp config.memory.example.json ~/.coffer/memory-config.json
$EDITOR ~/.coffer/memory-config.json     # replace the token hash and paths

read -rs PASS                 # type the passphrase (12+ characters); nothing is echoed
printf '%s\n' "$PASS" | ./target/release/coffer-memory --config ~/.coffer/memory-config.json --passphrase-stdin serve
```

To run unattended, store the passphrase in OpenBao and set `passphrase_openbao`
in the config. `serve` then fetches it at startup with `--openbao-token-stdin`.
See [`docs/remote-access.md`](docs/remote-access.md) for the setup and revocation.

`coffer-memory` exposes:

- HTTP on `127.0.0.1:8301` (`/v1/memories`, `/v1/memories/{id}`, `/v1/health`);
- MCP over stdio: `coffer-memory mcp --agent hermes --token-file <path>` (or `COFFER_MEMORY_TOKEN=...`).
  On an untrusted host, add `--upstream <url>` (or `COFFER_MEMORY_UPSTREAM`). The
  MCP process then forwards every tool call to the running `serve` and never
  holds the key. The URL must be https, or http to loopback. For a remote agent,
  put `serve` behind a Cloudflare tunnel and point `--upstream` at the tunnel
  hostname. To pass a Cloudflare Access policy, create a service token and set
  `COFFER_MEMORY_ACCESS_CLIENT_ID` and `COFFER_MEMORY_ACCESS_CLIENT_SECRET` in the
  MCP process's environment, both or neither. The proxy then sends them as
  `CF-Access-Client-Id` and `CF-Access-Client-Secret` on every request,
  including the startup `/v1/health` and `/v1/whoami` checks, so Access can
  guard every route without a path bypass. `/v1/health` is unauthenticated,
  and the proxy sends no agent token to it. `/v1/whoami`, `/v1/memories` and
  `/v1/memories/{id}` require an agent bearer token. If you cannot use a service
  token, exempting the API paths is the remaining option; the bearer token is
  then the only gate on those routes, so apply rate limiting at the edge. The
  tunnel's TLS ends at
  Cloudflare, so the post-quantum hybrid group covers only the edge's leg, not
  the whole path. This tunnel setup has not been tested end to end.
  The full setup, with the Access policies, is in [`docs/remote-access.md`](docs/remote-access.md).

Generate an agent token and store only its SHA-512/256 digest:

```bash
TOKEN="mem_$(openssl rand -hex 32)"
printf '%s' "$TOKEN" | ./target/release/coffer-memory hash-token
```

### What it guarantees

- **Encryption at rest.** AES-256-GCM with a fresh nonce; associated data binds
  each value to `agent + namespace + key`, so rows cannot be swapped.
- **Per-agent scoping.** The service injects the authenticated agent id; one
  token cannot read another agent's rows.
- **PQ-safe primitives.** AES-256, SHA-512/256 token hashes, and a SHA-512 audit
  chain. See [`docs/post-quantum.md`](docs/post-quantum.md).
- **Secret rejection.** Known token prefixes, JWTs, PEM keys, high-entropy
  tokens, and fields named `password`/`token`/`cookie`/... are refused.
- **Tamper-evident audit.** Each entry chains the previous SHA-512 hash.

Recommended kinds: `credential_ref`, `preference`, `fact`, `task`, `note`.
Credential references are validated to contain a `credential` name.

For the schema, backend comparison, and login/session roadmap, see
[`docs/agent-memory.md`](docs/agent-memory.md).

### What about logins?

A login is an action, not a memory. For simple HTTP services, define an action
that POSTs the credentials and returns the service's response. For services
that return a session cookie, prefer a future **session recipe** in Coffer:

```text
agent → Coffer: "log in to example.com as alex"
Coffer → site:  username/password (from OpenBao)
Coffer → agent: opaque session handle, TTL 15 minutes
agent → Coffer: "GET /dashboard with handle h_123"
Coffer → site:  request with cookie injected
```

That keeps both the password and the session cookie out of the model. It is on
the roadmap; start with HTTP actions that do not return reusable credentials.

## Configuration

See [`config.example.json`](config.example.json). Key fields:

| Field | Meaning |
| --- | --- |
| `listen`, `port` | Bind address (default `127.0.0.1:8300`). |
| `trusted_host` | Default `false`: the host is untrusted. `true` allows `token_file`, plain http on loopback, and `exec` actions. |
| `openbao_addr` | OpenBao API base URL. Must be `https`, except plain http on loopback when `trusted_host` is `true`. Redirects are not followed. |
| `token_file` | Trusted hosts only. A plaintext file with Coffer's read-only OpenBao token. Otherwise pass the token with `--openbao-token-stdin`. |
| `audit_log` | Required JSON-lines audit path (created `0600`). A request is refused if its audit event cannot be written. |
| `agents.<name>.token_sha256` | SHA-256 of the agent's Coffer token. |
| `secrets.<name>.path` | KV v2 path, must start with `secret/data/agents/`. |
| `secrets.<name>.account` | Non-secret account label for memory. |
| `secrets.<name>.aliases` | Stable alternative names for memory. |
| `secrets.<name>.tags` | Free-form labels. |
| `actions.<name>.type` | `http` or `exec`. `exec` needs `trusted_host`, or `allow_on_untrusted_host: true` on that action. |

Memory configuration is separate; see
[`config.memory.example.json`](config.memory.example.json):

| Field | Meaning |
| --- | --- |
| `listen`, `port` | Bind address (default `127.0.0.1:8301`). |
| `trusted_host` | Default `false`. `true` allows `key_file`. |
| `db_path` | SQLite database path (created `0600`). |
| `key_file` | Trusted hosts only. 32-byte key file from `coffer-memory keygen`. Otherwise the key comes from a passphrase on stdin (`--passphrase-stdin`). |
| `passphrase_openbao` | Optional. `{addr, path, field}` names a KV v2 field that holds the passphrase, read at startup with `--openbao-token-stdin`. Refused with `key_file`. `addr` must be https unless `trusted_host` is true and it is loopback. |
| `audit_log` | Required SHA-512 hash-chained JSON-lines path. Carries an anchor; see `coffer-memory audit verify` and `seal`. |
| `crypto.algorithm` | Must be `aes-256-gcm`. The suite is versioned in every ciphertext. |
| `limits.max_value_bytes` | Maximum serialized value size (default 64 KiB). |
| `limits.max_memories_per_agent` | Per-agent row cap (default 10,000). |
| `agents.<name>.token_hash` | SHA-512/256 digest of the agent's token. |
| `agents.<name>.namespaces` | Optional allowlist; empty means all. |
| `allow_remote` | Must be set to bind a non-loopback address. |

### `http` action

```json
{
  "type": "http",
  "method": "POST",
  "url": "https://api.example.com/v1/messages",
  "headers": {
    "Authorization": "Bearer {{value}}",
    "Content-Type": "application/json"
  },
  "body": "{\"text\":\"{{param.text}}\"}",
  "timeout": 30
}
```

- `{{value}}` is the secret's `value` field.
- `{{username}}` is the secret's `username` field.
- `{{field.NAME}}` is any other field in the KV secret.
- `{{param.NAME}}` is caller-supplied; allowed in URL path/query and body, not
  headers.
- The origin is fixed. A parameter cannot redirect the request.
- Redirects are returned to the caller, not followed.
- Response bodies are capped at 64 KiB and report `truncated: true` when cut.
- If a template uses a KV field that the secret does not have, the action fails
  with `missing_field`. It never runs with an empty value.

### `exec` action

```json
{
  "type": "exec",
  "command": ["/usr/bin/curl", "-sS", "-H", "Authorization: Bearer {{value}}", "https://api.example.com/me"],
  "timeout": 30
}
```

Prefer `http` or pass the secret on `stdin`. A secret in `argv` is visible to
processes running as the same local user.

- `command[0]` (the program) cannot contain placeholders.
- The whole run, including the stdin write, is bounded by `timeout`. On timeout
  the child is killed.
- Each of stdout and stderr is capped at 64 KiB and reports `truncated: true`
  when cut. Redaction runs before the cap, so a secret cannot leak as a prefix.
- `env` is an optional list of config-authored, secret-sourced environment
  entries applied after `env_clear`. Each entry has `name` and `template`; the
  template is rendered from secret fields only (`{{value}}`, `{{username}}`,
  `{{field.NAME}}`), never from `{{param.NAME}}`. Names must be non-empty,
  unique, and not contain `=`, a newline, a carriage return, NUL, or
  placeholders. The rendered value becomes a real environment variable in the
  child process and is readable through `/proc` and similar mechanisms by the
  same user or root; Coffer only keeps it out of its own logs and results.
- `long_lived`: when true, `/v1/use` starts a long-lived child process and
  returns `process_id`, `pid`, and `status`. Use the process endpoints above
  to inspect, restart, or stop it. Orphaned processes from a previous broker
  run are cleaned up on startup. Optional restart controls on the action:
  `max_restarts` (default 5) and `restart_backoff_ms` (default 1000).
- `process_limits` (per agent, optional): limits for long-lived processes.
  Fields and defaults:
  - `max_processes`: 4
  - `cpu_seconds`: 60 (RLIMIT_CPU on Unix)
  - `memory_bytes`: 536870912 (512 MiB). Uses `RLIMIT_AS`; Linux only.
  - `startup_timeout_ms`: 250
  CPU rlimits apply on Unix only; startup timeout applies on all platforms.
  Example:
  ```json
  "process_limits": {
    "max_processes": 2,
    "cpu_seconds": 30,
    "memory_bytes": 134217728,
    "startup_timeout_ms": 500
  }
  ```

## API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/v1/health` | no | Liveness and version. |
| `GET` | `/v1/secrets` | agent | List allowed secrets and actions (metadata only). |
| `GET` | `/v1/secrets/{name}` | agent | Metadata for one secret (never the value). |
| `POST` | `/v1/use` | agent | Execute an action. |
| `GET` | `/v1/processes/{id}` | agent | Status of a long-lived process. |
| `GET` | `/v1/processes/{id}/ready` | agent | Readiness of a long-lived process. |
| `GET` | `/v1/processes/{id}/logs` | agent | Redacted output ring buffer for a long-lived process. |
| `GET` | `/v1/processes/{id}/logs/stream` | agent | Tail process output over Server-Sent Events. |
| `POST` | `/v1/processes/{id}/restart` | agent | Restart a long-lived process. |
| `POST` | `/v1/processes/{id}/stop` | agent | Stop a long-lived process. |
| `POST` | `/v1/token/renew` | agent | Renew Coffer's OpenBao token. |

`POST /v1/use` body:

```json
{ "secret": "github", "action": "whoami", "params": {} }
```

### Memory API

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/v1/health` | no | Liveness, version, and crypto posture. |
| `GET` | `/v1/memories` | agent | Search/list memories (`q`, `kind`, `namespace`, `limit`, `offset`). |
| `POST` | `/v1/memories` | agent | Save a non-secret reference or fact. |
| `GET` | `/v1/memories/{id}` | agent | Read one memory. |
| `DELETE` | `/v1/memories/{id}` | agent | Forget one memory. |

`POST /v1/memories` body:

```json
{
  "namespace": "default",
  "kind": "credential_ref",
  "key": "github-work",
  "value": {
    "credential": "github",
    "action": "whoami",
    "account": "alex@rabinapps.com"
  },
  "tags": ["git", "work"]
}
```

The response echoes the stored memory. Passwords, tokens, cookies, and private
keys are rejected with `400`.

## Container

```bash
container build -t coffer:dev .
container run --rm -p 8300:8300 \
  -v "$PWD/config.json:/config/config.json:ro" \
  -v "$PWD/token:/config/token:ro" \
  coffer:dev
```

The image contains both binaries. Run the memory service by overriding the
command:

```bash
container run --rm -p 8301:8301 \
  -v "$HOME/.coffer/memory-config.json:/config/memory.json:ro" \
  -v "$HOME/.coffer/memory.key:/config/memory.key:ro" \
  -v "$HOME/.coffer/db:/data" \
  coffer:dev coffer-memory --config /config/memory.json
```

Set `listen` to `0.0.0.0` and `allow_remote` to `true` inside the container
config, point `db_path` at the mounted volume (for example `/data/memory.db`),
and point `openbao_addr` at a host the container can reach. An `audit_log` under
`/tmp` works for a smoke test; use a volume for production. A Dockerfile is
included for CI and for any Docker-compatible runtime.

## Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

The end-to-end test (`tests/e2e.rs`) starts the real binary, a mock OpenBao KV
server, and an echo server. It asserts:

- authentication and allowlists,
- metadata without secret values,
- exec and HTTP actions,
- redaction of raw/base64/hex forms,
- URL parameter encoding and fixed-origin enforcement,
- no redirect following,
- audit records without secret material.

The memory suite (`tests/memory_e2e.rs`) starts the real `coffer-memory`
binary and asserts:

- health advertises AES-256-GCM and the PQ posture,
- values are not present in plaintext in the database or WAL,
- per-agent isolation and namespace allowlists,
- secret-shaped values are rejected without echoing them,
- encryption fails when a row is tampered with,
- the audit log is hash-chained and value-free,
- the MCP stdio transport handles initialize, tools/list, save, search, and
  rejection.

There is also an ignored smoke test for a real OpenBao:

```bash
OPENBAO_ADDR=http://127.0.0.1:8200 OPENBAO_TOKEN=... cargo test --test e2e -- --ignored
```

### trimtest

This project uses [trimtest](https://trimtest.dev) to run only the tests a
change can reach, with a full run on `main` and nightly:

```bash
trimtest select
trimtest run
trimtest run --full
```

The config is in [`trimtest.toml`](trimtest.toml).

## Roadmap

- Multi-step login recipes (TOTP, CSRF, redirects).
- Server-side session handles so cookies never reach the agent.
- OpenBao AppRole / OIDC agent authentication.
- Per-agent rate limits and approval workflows.
- Semantic recall (`sqlite-vec`) behind the same memory API.

## Security

Please read [`SECURITY.md`](SECURITY.md) and
[`docs/post-quantum.md`](docs/post-quantum.md). Coffer is a local-first tool; do
not expose either service to the public internet without TLS, authentication,
and rate limiting.

## License

MIT © 2026 Rabin Apps
