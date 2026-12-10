# CLAUDE.md

Guidance for changes in this repository.

## Current state

- Project is a Rust credential broker plus encrypted memory service for AI agents.
- `main` now includes PR #18, which made the host untrusted by default and added
  the MCP HTTP proxy.
- There is one open issue, **#19**, about launching a long-lived child process
  with secrets in its environment.

## Before you edit anything

1. Read the issue first.
2. Read the relevant code paths:
   - broker dispatch: `src/server.rs`
   - action runners: `src/actions.rs`
   - config and `ActionSpec`: `src/config.rs`
   - OpenBao read path: `src/openbao.rs`
   - redaction: `src/redact.rs`
   - rendering and URL-origin checks: `src/render.rs`
3. Decide whether the change is:
   - a feature
   - a fix
   - a docs/config update
   - a test addition
4. If it is a feature or fix, write the smallest change that satisfies the issue.

## Issue #19 plan

Implementation is in progress on branch feat/issue-19-long-lived-processes.

The short version:

- The first deliverable extends the current exec action model in
  `src/config.rs` and `src/actions.rs`, not a separate launch service.
- Tie the first deliverable to today's exec boundaries in those files:
  `env_clear`, the fixed safe env vars, process-group cleanup,
  `kill_on_drop`, render-based argv/stdin filling, redaction through
  `finish_text`, and the existing `allow_on_untrusted_host` opt-in.
- Short-lived actions run through `run_exec` in src/actions.rs. Long-lived
  actions run through `ProcessManager::start` in src/server.rs, launched via
  src/process.rs (`spawn_long_lived`). The long-lived path has distinct
  stdio (stdin is null) and `kill_on_drop(false)` behavior; account for
  these when changing either path.
- A separate launch service is not the smallest first cut.
- Secret values may enter an exec child only through config-authored
  templates rendered from secret fields:
  - `env` entries,
  - a secret-only `stdin` template (preferred for command-line reads),
  - a secret-only `command` template (visible to local processes via `ps`
    and `/proc`; prefer `stdin` or `http`).
  Agent-chosen parameters may never sit in the same argv or stdin as a secret,
  and secret values must not appear in logs or audit records. This rule is
  enforced: an exec action is refused if a secret placeholder and a
  `{{param.*}}` placeholder share its argv or stdin, and it is also refused if
  a secret-sourced `env` entry is paired with a `{{param.*}}` placeholder in
  argv or stdin. The same rules are stated in `AGENTS.md`; keep the two files
  in agreement.
- Do not weaken the untrusted-host posture.
- Record only names, paths, counts, and statuses in the audit log.
- Add both positive and negative tests.
- Update docs and the example configuration.

## Strong constraints

- Do not put secret values in:
  - process environment, except via config-authored exec `env` entries
    rendered from secret fields
  - argv, except via a config-authored secret-only template (prefer `stdin`)
  - stdin, except via a config-authored secret-only template
  - HTTP headers sent to untrusted origins
  - log output
  - test assertions or fixtures that would leak the value
- Do not let the rendered URL change scheme, host, or port.
- Do not allow `{{param.*}}` in headers.
- Do not follow redirects for authenticated actions.
- Do not relay raw error text to the agent when a URL may contain a secret.
- Keep audit records value-free.

## If you add process launching

- Start from the current `exec` runner in `src/actions.rs`.
- Pay attention to:
  - environment clearing and what is repopulated
  - stdin/stdout/stderr handling
  - process groups and cleanup on timeout or disconnect
  - concurrency limits in `src/server.rs`
  - audit logging at attempt/use/denied/error boundaries
- Treat environment injection as a first-class capability, not a side effect of
  reusing `exec`.

## Documentation to update when relevant

- `README.md`
- `docs/remote-access.md`
- `site/src/content/docs/reference/actions.md`
- `site/src/content/docs/reference/configuration.md`
- `config.example.json`
- `CHANGELOG.md`

## Verification

For code changes, run at least:

- `cargo fmt --all -- --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo check --all-targets`

If the change touches actions, launching, or redaction, also run:

- `cargo test --test e2e`
- any focused test files the change touches

## Protected files

Do not modify these unless the user asks:

- `tests/mcp_config_attack_e2e.rs`
- `tests/audit_concurrency_e2e.rs`
- `tests/broker_limits_e2e.rs`

Leave `coffer-memory-read.hcl` untracked unless the user asks.

## CLAUDE.md ownership

- This file lives in the repository root.
- Treat it like project documentation. Update it when the project norms change.
- Do not use it to store secrets, tokens, paths to secrets, or local machine
  details.
