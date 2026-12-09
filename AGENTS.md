# Coffer coding agent guide

This file tells an AI coding agent how to work in this repository.

## Repository identity

- Repo: https://github.com/RabinApps/coffer
- Current version: `0.3.0` (from `Cargo.toml`)
- Default binary: `coffer`
- Companion service: `coffer-memory`
- Docs site: https://coffer.rabinapps.com
- Local working tree is now on `main`, which includes the merged PR #18.

## What this project is

Coffer is a small credential broker and encrypted memory store for AI agents.

- **Coffer** runs on `:8300`. Agents authenticate with their own token, ask it
  to perform a pre-approved action, and receive the result without ever getting
  the secret value.
- **Coffer Memory** runs on `:8301`. It stores non-secret references only,
  encrypted at rest with AES-256-GCM, scoped per agent.

## Source layout

- `src/` holds the broker.
  - `src/main.rs` - CLI, token resolution, startup posture
  - `src/server.rs` - HTTP API, auth, `/v1/use` dispatch
  - `src/actions.rs` - `http` and `exec` action runners
  - `src/config.rs` - configuration, `ActionSpec`, validation
  - `src/openbao.rs` - OpenBao token and KV read path
  - `src/redact.rs` - secret redaction
  - `src/render.rs` - placeholder rendering and URL-origin checks
  - `src/auth.rs` - agent token authentication
  - `src/update.rs` - release check/install
  - `src/lib.rs` - crate root
- `tests/` holds end-to-end tests.
  - `tests/e2e.rs` is the main broker end-to-end suite with a mocked OpenBao.
  - Other `tests/*_e2e.rs` files cover specific behaviors.
- `docs/` holds markdown guides.
- `site/` holds the Starlight/Astro documentation site.

## Coding standards

- Rust. The project enforces `cargo fmt --all -- --check` and
  `cargo clippy --all-targets -- -D warnings`.
- When you change code, also check whether docs, configuration examples,
  changelog, or tests need to change.
- Keep secrets out of logs, config files, and test output.
- A secret may reach an `exec` child only through a config-authored template
  rendered from secret fields: an `env` entry, a secret-only `stdin`
  template, or a secret-only `command` template. Prefer `env` or `stdin`.
  A secret in argv is visible to other local processes through `ps` and
  `/proc` for as long as the child runs, so it is the last choice.
- An agent-chosen `{{param.*}}` value may never sit in the same argv or stdin
  as a secret placeholder, or next to a secret-sourced `env` entry. Config
  loading refuses that combination.
- Do not introduce new ways for a secret value to leave the broker.
- Prefer small, reviewable commits. Do not bundle unrelated refactors with a
  feature or fix.

## Security posture

- By default, the host is treated as untrusted.
- On an untrusted host:
  - no `token_file`
  - OpenBao must be reached over HTTPS
  - `exec` actions need a per-action opt-in through `allow_on_untrusted_host`
- Redaction replaces raw, percent-encoded, hex, base64, and JSON-escaped forms
  of secret fields.
- Audit records contain names and metadata, not values.
- URL placeholders may not change scheme, host, or port.
- `{{param.*}}` is not allowed in headers.
- Redirects are never followed for authenticated actions. The update client may follow redirects to trusted hosts.
- Error text from transports is not relayed to the agent. HTTP action responses include the redacted upstream body even for error statuses, and exec results include redacted stderr.

## Current open work

- Open issue: **#19** - "Support launching a long-lived child process with
  secrets injected into its environment"
  - URL: https://github.com/RabinApps/coffer/issues/19
  - One open issue right now.
  - Implementation is in progress on branch feat/issue-19-long-lived-processes.

## Work boundaries

- Do not rewrite history.
- Do not merge, push, or publish unless the user asks.
- Do not add new dependencies unless the change really needs one.
- Do not change the three end-to-end test files below unless the user asks:
  - `tests/mcp_config_attack_e2e.rs`
  - `tests/audit_concurrency_e2e.rs`
  - `tests/broker_limits_e2e.rs`
- Leave `coffer-memory-read.hcl` out of version control unless the user asks.

## Verification

- After code changes:
  - `cargo fmt --all -- --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo check --all-targets`
- Where relevant, run the focused end-to-end test files, especially `tests/e2e.rs`
  and any file the change touches.

## Helpful commands

- Build: `cargo build --release`
- Check: `cargo check --all-targets`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Format check: `cargo fmt --all -- --check`
- Run the main end-to-end suite: `cargo test --test e2e`
- Run a specific test file: `cargo test --test <name>`

## Agent behavior

- Ask before making product-level decisions that are not already settled in an
  issue.
- Prefer the smallest change that satisfies the request.
- If a change touches security, redaction, environment injection, or process
  launching, call it out explicitly in the commit and in any comment.
