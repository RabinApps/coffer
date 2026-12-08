# Implementation plan for issue #19

Issue: Support launching a long-lived child process with secrets injected into its environment
URL: https://github.com/RabinApps/coffer/issues/19
Status: open, no labels, no assignee, no comments
Created: 2026-12-08T18:24:50Z

## Scope

Extend `exec` by adding config-authored, secret-sourced environment entries.
Do not add a separate launch service.

- Primary files: `src/config.rs` and `src/actions.rs`.
- Dispatch, auth, secret resolution, and audit stay in `src/server.rs`.
- If the output shape changes, `src/redact.rs` must cover it.
- Docs and examples change only if the user-facing action model changes.

## Strongest first-cut security rule

The first cut does **not** put the raw secret value into the child environment as
a plain text environment variable value on the Coffer side.

This rule is concrete and testable:

- Coffer may render a secret field into a config-authored delivery entry.
- Coffer may set that rendered entry in the child environment.
- Coffer does not set the raw secret value itself as a plain environment variable.

The delivery mechanism is config-authored and stays inside the existing exec
security boundaries: `env_clear`, the fixed safe env vars the runner already sets,
process group, and `kill_on_drop`.

## First-cut delivery shape

The first cut uses **config-authored env entries**.

- One new exec field: a fixed map of environment variable name to a secret-sourced
  template, for example `"{{field.SOME_FIELD}}"` or `"{{value}}"`.
- The broker fills those entries from the resolved secret fields before starting
  the child.
- Agent parameters are not allowed to choose the env entries.

The first cut does **not** use a fixed path/fd mediator and does **not** use both
delivery channels. If a later cut wants a mediator, that is a later step.

## Chosen answers for the first cut

- Delivery is a field on `Exec`, not a new variant.
- The first cut uses config-authored env entries.
- The first cut starts with constrained, attached stdio and a finite timeout.
- Long-running stdio mirroring is out of scope for the first cut.

Reasons:

- A field on `Exec` keeps the new capability inside the existing validation and
  runner path. A new variant would split that logic.
- Config-authored env entries fit the strongest testable rule for this codebase:
  no raw secret as a plain env var value on the Coffer side.
- A fixed path/fd mediator is a stronger end-state, but not the smallest first cut.

## Constraints tied to today’s code

### Environment

From `src/actions.rs`, the current runner does:

- `process.env_clear()`
- then sets `PATH`, `HOME`, and `LANG`

The new capability must preserve that posture for everything except the explicitly
authorized, config-authored env entries.

Rules:

- Do not dump secret fields into the environment.
- Only the explicitly listed, config-authored env entries get secret-sourced
  values.
- The raw secret value must not become an environment variable value verbatim.

### Argv and stdin

Keep the existing exec rules:

- `command[0]` is config-authored and may not contain placeholders.
- Secret-sourced templates may appear in argv or stdin only through `render`.
- The existing `reject_secret_with_param` rule still applies.

### Untrusted host

Keep the existing exec rule:

- `exec` is refused on an untrusted host unless the action opts in through
  `allow_on_untrusted_host`.

A new exec capability must use the same opt-in, not open a new path around it.

### Redaction

Keep the existing model:

- `Redactor` is built from the fields the action reads.
- Output is redacted before it is returned to the agent.
- The audit log does not get the secret value.

If the variant returns child stdout/stderr, those streams must still be redacted
before reaching the agent. If the child can echo the secret, the broker must not
pass that through as raw output.

## Likely code changes

### `src/config.rs`

- Add the secret-sourced env entries field to `ActionSpec::Exec`.
- Validate that field in the same branch that already validates `Exec`:
  - the env entries are config-authored, not agent-parameter-sourced
  - the env var names are fixed by config
  - no raw-secret-as-plain-var semantics
  - the same `allow_on_untrusted_host` rules apply

### `src/actions.rs`

- Extend `run_exec` to render and apply the env entries after `env_clear`.
- Keep `env_clear`, the fixed safe env vars, the process group, and `kill_on_drop`.
- Keep secret-sourced templates out of `command[0]` and out of agent-controlled
  argv/stdin.
- Still redact stdout/stderr through `finish_text`.
- Still refuse to return the secret value.

### `src/server.rs`

- Keep the existing `/v1/use` dispatch path, auth, OpenBao read, audit, and
  redaction call.
- Keep the rule that the OpenBao read is refused when `openbao_allowed` is false.

### `src/redact.rs`

- Keep the new output shape covered by `redact_value` and `check_fields`.
- Keep the delivery from leaking through returned text.

### `src/render.rs`

- Unchanged if the env entries use the same placeholder syntax and `Encoding::Raw`.
- If a new encoding is needed, reuse the same origin and rendering discipline used
  elsewhere.

## Tests

The first implementation should include tests that show:

- the new variant starts the child and attaches stdio
- the child environment contains only the expected entries
- the child environment does not contain the raw secret as a plain variable value
- the returned output does not contain the secret value
- the audit log does not contain the secret value
- untrusted-host refusal when the action is not opted in
- timeout and process-group cleanup still work
- a negative test where the secret or capability is not authorized

`tests/e2e.rs` is the right model for a mocked OpenBao end-to-end test that
asserts non-leakage. If the variant changes the action model, add a unit test for
config validation and a unit test for redaction of the new output shape.

## Files the first cut will touch

- `src/config.rs`
- `src/actions.rs`
- `src/redact.rs`, if the output or field set changes
- `tests/e2e.rs`

## Files the first cut will not touch

- `src/server.rs`, unless a dispatch change is strictly required
- `src/render.rs`, unless a new encoding is strictly required
- `src/openbao.rs`
- `src/auth.rs`
- `src/main.rs`
- `tests/mcp_config_attack_e2e.rs`
- `tests/audit_concurrency_e2e.rs`
- `tests/broker_limits_e2e.rs`
- `coffer-memory-read.hcl`

## What stays out of the first cut

- a separate handle-based launch service
- attach/detach, restart, multiplexing, or persistent-session semantics
- broker-hosted MCP over a local socket or pipe
- any change that weakens `env_clear`, process-group cleanup, untrusted-host
  opt-in, redaction, or the no-secret-in-output rule
- any change that lets the agent choose env entries
- any change that puts the raw secret value into the child environment as a plain
  text variable value
- a fixed path/fd mediator in this first cut
- long-running stdio mirroring in this first cut

## Documentation

Update only if the user-facing action model changes:

- `site/src/content/docs/reference/actions.md`
- `site/src/content/docs/reference/configuration.md`
- `config.example.json`, if a useful example can be added
- `README.md`, if the user-facing action model changes
- `CHANGELOG.md`
