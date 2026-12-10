# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.4.0] - 2026-12-10

### Changed (breaking)

- The host running Coffer and Coffer Memory is untrusted by default. Set
  `"trusted_host": true` in a config to restore the previous assumption. Startup
  refuses a configuration that depends on host trust and names the field to
  change.
- Coffer: a `token_file` is refused unless `trusted_host` is true. Pass the
  OpenBao token with `--openbao-token-stdin`; it is held in memory only.
- Coffer: OpenBao must use `https`, including on loopback, unless `trusted_host`
  is true.
- Coffer: `exec` actions are refused unless `trusted_host` is true or the action
  sets `allow_on_untrusted_host`.
- Coffer Memory: a `key_file` is refused unless `trusted_host` is true. The key
  comes from a passphrase on stdin (`--passphrase-stdin`), derived with
  Argon2id. Existing key-file databases move with
  `coffer-memory rekey --to-passphrase`.
- Coffer Memory: `passphrase_openbao` fetches the passphrase from an OpenBao KV
  field at startup, with the token on stdin (`--openbao-token-stdin`). It is
  refused with `key_file`.
- `coffer-memory mcp` cannot read a passphrase, because stdin carries the MCP
  protocol. On an untrusted host, run MCP with `--upstream` (see Added).

### Migration

Follow these steps in order when upgrading from 0.3.0.

1. Stop `coffer` and `coffer-memory`. A running `serve` holds the audit log lock,
   so the rekey cannot run while it is up.
2. Back up the memory database, its `-wal` file, its audit log, and the key file.
   The backup is encrypted under the old key, so keep the key file with it.
3. Key-file installs only: set `"trusted_host": true` in the memory config, then
   run `coffer-memory --config <config> --passphrase-stdin rekey --to-passphrase`.
   The rekey needs the current `key_file`, so it can run only while trust is on.
4. Remove `key_file` from the memory config. Keep the old key file, mode 600,
   off-host with the step-2 backup. Delete it from the host only after you have
   restored that backup and confirmed it opens. Otherwise the backup cannot be
   read.
5. Coffer: remove `token_file` from the Coffer config. Startup refuses it when
   `trusted_host` is false, before `--openbao-token-stdin` is read.
6. Coffer: for each `exec` action that must keep running, set
   `"allow_on_untrusted_host": true` on that action; delete the ones you no
   longer need. Startup refuses every remaining `exec` action once
   `trusted_host` is false.
7. Set `"trusted_host"` to `false` (or remove it) in both configs, and set
   `openbao_addr` to an `https` address. Start the memory service with either
   `--passphrase-stdin` (typed) or, for an unattended start, `passphrase_openbao`
   in its config with `--openbao-token-stdin`.
8. Restart both services and confirm the `host trust posture` log line.

### Added

- `coffer-memory mcp --upstream <url>` (or `COFFER_MEMORY_UPSTREAM`) runs MCP in
  proxy mode. Tool calls go to a running `serve`, which holds the key, so the MCP
  process needs no passphrase or key file. The URL must be https, or http to
  loopback. Proxied audit entries carry `"transport": "mcp"`.
- `trusted_host` in both configs, and a startup log line that reports the trust
  posture (`host trust posture`) without any token or path.
- `coffer --openbao-token-stdin` reads Coffer's OpenBao token at startup.
- Coffer: long-lived `exec` processes for actions marked `long_lived`.
  `POST /v1/use` returns a process id; `GET /v1/processes/{id}` and `/ready`
  report status, and `/restart` and `/stop` control it. Each process has a
  bounded, redacted output ring buffer at `/logs`, and `/logs/stream` tails it
  over Server-Sent Events. Per-agent process limits apply.
- `coffer-memory --passphrase-stdin` and `coffer-memory rekey --to-passphrase`.
- `allow_on_untrusted_host` on an `exec` action.
- Per-agent process limits (`max_processes`, `cpu_seconds`, `memory_bytes`,
  `startup_timeout_ms`).   `memory_bytes` uses `RLIMIT_AS` and is enforced on
  Linux only; CPU rlimits apply on Unix only, and startup timeout applies on
  all platforms.
- `tests/unhappy_path_edge_cases_e2e.rs`: an extensive black-box unhappy-path
  and security edge-case suite for the broker (auth, params, SSRF, redaction,
  exec runtime, long-lived processes, OpenBao failures, audit, untrusted host).
  A process-limit refusal during start now returns `process_limit_reached`
  (409) instead of a generic upstream error.
- `tests/memory_unhappy_path_edge_cases_e2e.rs`: an extensive black-box
  unhappy-path and security edge-case suite for coffer-memory (auth,
  malformed input, secret guard, per-agent scoping, encryption at rest,
  quota, untrusted host).

## [0.3.0] - 2026-12-05

### Added

- `limits.scan_limit` bounds how many rows a text search decrypts (default 5,000). A search that reaches it returns `truncated: true` over HTTP and MCP.
- `coffer-memory export-keygen`, `export` and `import` move one agent's memories
  to another machine. Exports are sealed with HPKE to a hybrid post-quantum
  recipient key (X25519 + ML-KEM-768, AES-256-GCM), so the at-rest key never
  leaves the source. The construction follows draft-ietf-hpke-pq and matches
  its published test vectors for decapsulation, the key schedule and the AEAD.
  It has not been independently audited. Import is all-or-nothing: a failed
  record rolls back the whole import.
- Optional HTTPS listener for `coffer-memory`, enabled with a `tls` section
  (`cert_file`, `key_file`, `require_pq_group`). It negotiates X25519MLKEM768
  and serves TLS 1.3 only. With `require_pq_group` (the default) a client that
  cannot offer the hybrid group is refused. Handshakes time out after 10
  seconds, idle connections after 30 seconds, and shutdown drains for at most
  30 seconds.
- `/v1/health` reports the real crypto posture: `at_rest_security_bits_pq`,
  `transport` and `export_kem`.

- `coffer update check` reports the installed and latest releases. It makes no
  changes.
- `coffer update install [--version X.Y.Z] [--allow-downgrade]` downloads the
  archive for this platform, checks it against the published SHA-256, verifies
  its build provenance with `gh attestation verify`, and then replaces the
  installed binaries, keeping the previous ones as `*.previous`. Nothing updates
  or restarts automatically.
- Release archives carry GitHub build provenance attestations.
- Dependabot opens weekly, grouped update PRs for Cargo dependencies and
  GitHub Actions.
- Homebrew formula in `Formula/coffer.rb`. Add the tap with
  `brew tap RabinApps/coffer https://github.com/RabinApps/coffer`, then run
  `brew install RabinApps/coffer/coffer`. It installs `coffer` and
  `coffer-memory` from the release archives, which are checked against their
  published SHA-256.

### Changed

- `coffer update install` refuses to run when the binary is managed by
  Homebrew (under a `Cellar` or the Homebrew prefix) and says to use
  `brew upgrade coffer`. `coffer update check` gives the matching hint.

### Changed

- The minimum supported Rust version is 1.89. `uuid` 1.29 and `icu` 2.4 in the
  lockfile already require it.
- `/v1/health` no longer reports `"post_quantum": true`, which overstated the
  transport. Clients that read that field must read `at_rest_security_bits_pq`
  and `transport` instead.

## [0.2.0] - 2026-12-05

Security hardening release. Several changes below are breaking: read the
BREAKING section and the migration steps before upgrading.

### BREAKING

- `audit_log` is required in both the broker (`coffer`) and memory
  (`coffer-memory`) configurations. Configurations without it are rejected at
  startup.
- An exec action's `command[0]` (the program path) cannot contain placeholders.
  Parameters and secret fields may still appear in later arguments.
- Unknown fields in actions are rejected at load time instead of being ignored.
- A non-loopback `listen` address requires `"allow_remote": true`.
- OpenBao must be reached over `https` unless `openbao_addr` is a loopback
  address.
- Audit writes fail closed. If an audit event cannot be written, the request is
  refused with a 500 and no action runs. Broker audit records each use before
  the action starts and again on completion.
- Coffer Memory's AAD now binds `id`, `agent`, `namespace`, `key`, `kind`,
  `tags`, `created_at` and `expires_at`. Existing rows must be migrated with
  `coffer-memory migrate` after upgrading.
- Memory key files must be mode `600`. Looser permissions are refused.
- `--token` on the command line is deprecated because argv is visible to other
  local users. Use `--token-file` or the `COFFER_MEMORY_TOKEN` environment
  variable.
- `keygen --force` writes a backup of the existing key file before replacing
  it.
- Coffer Memory's audit log has an anchor. If `audit verify` reports that the
  anchor is missing on an existing log, run `coffer-memory audit seal` once.

### Security

- Broker fails closed when the audit log cannot be written, when OpenBao is
  unreachable, returns an error, returns malformed JSON, or redirects.
- The OpenBao client never follows redirects, so `X-Vault-Token` is never sent
  to a second host.
- Exec and HTTP output is redacted before it is truncated, so a secret that
  straddles the output cap cannot leak as a prefix.
- Exec output and HTTP bodies are capped at 64 KiB and report
  `truncated: true` when cut.
- Exec actions run under one deadline that covers the stdin write as well as
  the wait. A child that never reads its stdin, or that keeps producing output,
  is killed when the deadline passes.
- An action whose template references a missing KV field fails with
  `missing_field` instead of rendering an empty credential.
- Denials and upstream failures are audited. Audit events carry names and
  parameter keys only, never secret or parameter values.
- Coffer Memory's AAD binds row metadata, so a row whose metadata has been
  edited no longer decrypts.
- Coffer Memory holds an exclusive lock on its audit log so two writers cannot fork the chain, and caps MCP input
  lines.

### Migration

1. Stop `coffer` and `coffer-memory`.
2. Back up the broker audit log (if present), and for memory the database, its
   `-wal` file and the key file.
3. Add `audit_log` to the broker config and to the memory config (see
   `config.example.json` and `config.memory.example.json`).
4. Remove placeholders from every exec `command[0]`, and remove unknown fields
   from actions.
5. If the service listens on a non-loopback address, add `"allow_remote": true`.
   If `openbao_addr` is not loopback, switch it to `https`.
6. Set memory key permissions: `chmod 600 ~/.coffer/memory.key`.
7. Run `coffer-memory migrate` to re-encrypt existing rows under the new AAD.
8. Replace `--token <value>` in any script or MCP launcher with
   `--token-file <path>` or `COFFER_MEMORY_TOKEN`.
9. Run `coffer-memory audit verify`. If it reports a missing anchor, run
   `coffer-memory audit seal` once, then verify again.
10. Start `coffer` and `coffer-memory`, then check `GET /v1/health` on both and
    run `coffer-memory check`.

## [0.1.0] - 2026-12-05

First public release.

### Added

- **Coffer broker** (`coffer`, `:8300`): agents run pre-approved HTTP and exec
  actions against OpenBao KV v2 secrets and receive only the result. Secret
  values are redacted from responses, including raw, base64, and hex forms.
- **Coffer Memory** (`coffer-memory`, `:8301`): per-agent encrypted memory that
  stores references to credentials rather than the credentials themselves.
  Values are encrypted at rest with AES-256-GCM. Secret-shaped values are
  rejected without being echoed.
- Value-free audit logs for both services. Coffer Memory's audit log is also
  hash-chained.
- MCP stdio transport for the memory service (initialize, tools/list, save,
  search, reject).
- Coffer Memory's `/v1/health` reports its crypto suite and post-quantum posture.
- Dockerfile for both binaries, and `scripts/container-smoke.sh` to smoke-test
  the container build.
- End-to-end test suites: `tests/e2e.rs`, `tests/memory_e2e.rs`, and
  `tests/security_e2e.rs`. The security suite covers fail-closed behavior when
  OpenBao is down or returns 500, and rejection of oversized request bodies.
- trimtest configuration (`trimtest.toml`) for selective test runs.

### Security

- Broker fails closed when OpenBao is unreachable or returns an error.
- Request bodies are size-limited.
- No redirect following on HTTP actions; URLs are fixed to configured origins.
- Memory database rows are authenticated; tampered rows are ignored or rejected.

[0.2.0]: https://github.com/RabinApps/coffer/releases/tag/v0.2.0
[0.1.0]: https://github.com/RabinApps/coffer/releases/tag/v0.1.0
