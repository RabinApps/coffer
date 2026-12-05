# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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

[0.1.0]: https://github.com/RabinApps/coffer/releases/tag/v0.1.0
