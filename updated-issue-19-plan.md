# Implementation plan for issue #19

Issue: Support launching a long-lived child process with secrets injected into its environment
URL: https://github.com/RabinApps/coffer/issues/19
Status: open, no labels, no assignee, no comments
Created: 2026-12-08T18:24:50Z

## Scope

Extend the current exec action model, not add a separate launch service.

- Files: `src/config.rs` and `src/actions.rs` are the primary boundaries.
- Dispatch, audit, and secret resolution stay in `src/server.rs`.
- If the output shape changes, `src/redact.rs` needs to cover it.

## What “extend exec” means

Add an exec variant that can start a child with a fixed, config-authored,
secret-sourced set of environment entries while keeping the current safety
boundaries intact.

The variant should:

- keep `env_clear` from the current exec runner
- keep the fixed safe env vars the runner currently sets
- add only a fixed set of environment entries filled from secret fields, not from
  agent input
- keep stdin/stdout/stderr piped
- keep process-group cleanup and `kill_on_drop`
- keep the current rule that the secret value is never returned in output
- keep the current rule that the environment does not contain the raw secret as a
  plain text variable value

This is a direct extension of the existing exec runner, not a new service.

## Why a separate launch service is not the smallest first cut

Today’s exec runner already provides the core capabilities the issue needs:

- `env_clear` plus the fixed safe env vars from `src/actions.rs`
- piped stdin/stdout/stderr
- process group plus `kill_on_drop` for timeout/disconnect cleanup
- config-authored command and stdin rendering through `render`
- redacted output through `finish_text`
- auth, secret resolution, and audit under the same `/v1/use` boundaries in
  `src/server.rs`

A standalone launch service would duplicate those pieces and add a new resource
lifecycle the issue does not require:

- handle-based attach/detach semantics
- restarted or multiplexed streams
- cleanup on disconnect, restart policy, and similar concerns
- a new auth story, a new audit story, a new configuration story, and a new
  redaction story

The issue asks for one of three forms, and the smallest one that fits the current
codebase is “the child can receive a secret-derived input and keep running with
stdio attached”. That is an exec-shaped capability, not a separate launch protocol.

## Recommended config shape

Add a new exec field for secret-sourced environment entries.

One likely shape:

- a fixed map of environment variable name to a secret-sourced template
- each value is something like `"{{field.SOME_FIELD}}"` or `"{{value}}"`
- the broker fills those entries from the resolved secret fields before starting
  the child
- agent parameters are not allowed to choose environment entries

This keeps the environment boundary config-authored, which matches the current exec
model where command and stdin templates are config-authored.

If the team does not want raw environment injection, the same boundary can deliver
the secret through a fixed path, fixed fd, or another mediator chosen by config.
The key constraint is that the mechanism stays config-authored and not
agent-controlled.

## Constraints tied to today’s code

### Environment

From `src/actions.rs`, the current runner does:

- `process.env_clear()`
- then sets `PATH`, `HOME`, and `LANG`

Any new capability must preserve that posture for everything except the explicitly
authorized secret-sourced entries.

Rules:

- do not dump secret fields into the environment
- only the explicitly listed env entries get secret-sourced values
- the raw secret value should not become an environment variable value verbatim

### Argv and stdin

Keep the existing exec rules:

- `command[0]` is config-authored and may not contain placeholders
- secret-sourced templates may appear in argv or stdin only through `render`
- the existing `reject_secret_with_param` rule still applies

### Untrusted host

Keep the existing exec rule:

- `exec` is refused on an untrusted host unless the action opts in through
  `allow_on_untrusted_host`

A launch-oriented exec variant should use the same opt-in, not open a new path
around it.

### Redaction

Keep the existing model:

- `Redactor` is built from the fields the action reads
- output is redacted before it is returned to the agent
- the audit log does not get the secret value

If the variant returns child stdout/stderr, those streams must still be redacted
before reaching the agent. If the child can echo the secret, the broker must not
pass that through as raw output.

## Likely code changes

### `src/config.rs`

Likely changes:

- extend `ActionSpec::Exec` with a new field for secret-sourced environment
  entries, or add a closely related exec variant
- validate the new field:
  - fixed env var names
  - templates are secret-sourced, not agent-parameter-sourced
  - no raw secret value semantics
  - the same untrusted-host opt-in rules apply

### `src/actions.rs`

Likely changes:

- extend `run_exec` or add a closely related runner path
- keep `env_clear`, the fixed safe env vars, the process group, and
  `kill_on_drop`
- render the new env templates from secret fields only
- set the authorized env entries after clearing the environment
- still redact stdout/stderr through `finish_text`
- still refuse to return the secret value

### `src/server.rs`

Likely changes:

- if the variant changes the `/v1/use` dispatch shape, keep the existing auth,
  secret resolution, audit-attempt, and audit-use boundaries
- keep the rule that the OpenBao read is refused when `openbao_allowed` is false
- keep the existing redaction call on the returned result

### `src/redact.rs`

Likely changes:

- ensure any new output shape is covered by `redact_value` and `check_fields`
- confirm that the secret-sourced environment does not leak through the returned
  text

### `src/render.rs`

Likely unchanged if the new env templates use the same placeholder syntax. If a
new encoding is needed, keep the same origin and rendering discipline used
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

## What stays out of the first cut

- a separate handle-based launch service
- attach/detach, restart, multiplexing, or persistent-session semantics
- broker-hosted MCP over a local socket or pipe
- any change that weakens `env_clear`, process-group cleanup, untrusted-host
  opt-in, redaction, or the no-secret-in-output rule
- any change that lets the agent choose environment entries
- any change that puts the raw secret value into the child environment as a plain
  variable

## Documentation

Update only if the action model changes:

- `site/src/content/docs/reference/actions.md`
- `site/src/content/docs/reference/configuration.md`
- `config.example.json`, if a useful example can be added
- `README.md`, if the user-facing action model changes
- `CHANGELOG.md`

## Open questions

- Should the new variant be a field on `Exec`, or a separate but closely related
  exec variant?
- How does the child actually receive the secret without it becoming a raw
  environment variable value?
- Does the broker reflect child stdout/stderr back to the agent, or redact/terminate
  that output differently for a long-lived process?
- Is the existing `allow_on_untrusted_host` opt-in enough for this variant?
- Should the first cut support long-running stdio interaction, or start with a
  constrained one-shot launch with attached stdio?

## Suggested next step

Before coding, answer the open questions and write down the chosen shape. Then
implement the smallest variant that:

- extends `src/config.rs` and `src/actions.rs`
- keeps `env_clear` and the existing untrusted-host and redaction boundaries
- does not introduce a separate launch service
