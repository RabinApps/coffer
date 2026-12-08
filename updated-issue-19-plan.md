# Updated implementation plan for issue #19

Issue: Support launching a long-lived child process with secrets injected into
its environment
URL: https://github.com/RabinApps/coffer/issues/19
Status: open, no labels, no assignee, no comments
Created: 2026-12-08T18:24:50Z

## Re-review basis

This plan was rewritten against the current code, not against the first generic
triage. The local tree is on `main`, including merged PR #18. I added
`AGENTS.md` and `CLAUDE.md`, then re-read the relevant implementation boundaries:

- `src/config.rs` for `ActionSpec` and validation
- `src/actions.rs` for the current exec runner
- `src/server.rs` for dispatch and audit/secret resolution flow
- `src/redact.rs` for the redaction model
- `src/render.rs` for placeholder rendering and URL-origin checking
- `tests/e2e.rs` for the existing broker end-to-end shape

Diagnostics still pass: `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings`, and `cargo check --all-targets`.

## What the issue asks for

The issue lists three possible forms:

1. An exec action variant that injects secret-sourced values into the child
   environment, with child stdin/stdout/stderr attached so long-lived processes
   like MCP stdio servers can work.
2. A dedicated launch primitive, for example `POST /v1/launch`, that starts a
   child with a secret-bearing environment and streams stdio, returning a handle.
3. A broker-side mode that runs the MCP server directly and exposes it over a
   local socket or pipe.

The issue is asking for one of these. The rest of this plan argues for the
smallest first cut: extend the current exec model, not build a separate launch
service.

## Why the first deliverable should extend exec, not start a launch service

Today’s exec action already rests on exactly the boundaries the new capability
needs to use:

- It clears the child environment (`env_clear`) and then sets a fixed, narrow set
  of safe variables (`PATH`, `HOME`, `LANG`).
- It controls stdin, stdout, and stderr as piped streams.
- It uses a process group plus `kill_on_drop` so a timeout or a disconnected
  request cannot leave descendants running.
- It runs a fixed command and renders secret-sourced values only into argv or
  stdin through `render`.
- It returns a redacted result through `finish_text`.
- It is behind the same auth, secret-resolution, and audit boundaries as every
  other `/v1/use` action.

Because of that, the current exec action is a better base than a standalone
launch service for the first implementation. The smallest first cut is a new
exec-shaped configuration and runtime behavior, not a new handle-based protocol.

A separate launch service is not the smallest first cut for several reasons:

- It duplicates the child-spawning, stdio, timeout, and cleanup work that exec
  already has.
- It introduces a new resource lifecycle: handles, attach/detach semantics,
  restarted or multiplexed streams, and cleanup on disconnect. That is a larger
  surface than the issue needs for its first win.
- It would need its own auth and audit story, its own configuration story, and
  its own redaction story, all of which exec already has.
- The issue does not require a persistent handle model; it requires “the child
  can receive a secret-derived input and keep running with stdio attached.”

So the first deliverable should add a launch-oriented exec variant. If later work
needs a full launch service, it can be designed later as a separate step.

## Proposed first deliverable

Add an exec variant that allows a fixed, secret-sourced list of environment
entries while keeping the existing safety boundaries intact. The variant should:

- keep `env_clear` and the fixed safe env vars from the current exec runner
- add a fixed, config-authored set of environment entries that are filled from
  secret fields, not from agent input
- keep stdin/stdout/stderr piped
- keep process-group cleanup and the timeout/disconnect kill behavior
- keep the existing rule that the secret value is never returned in output
- keep the existing rule that the environment does not contain the raw secret as
  a plain text variable value

This is a direct extension of `src/config.rs` and `src/actions.rs`, not a new
service.

## Recommended config shape

Add a new exec field such as `env`, modeled as a map of environment variable name
to a secret-sourced template. Example intent:

- `"env"` is a fixed map authored by the operator
- each value is a template such as `"{{field.SOME_FIELD}}"` or `"{{value}}"`
- the broker fills those entries from the resolved secret fields before starting
  the child
- agent parameters are not allowed to choose environment entries

This keeps control of the environment with the config, which matches the existing
exec model where the command and stdin templates are config-authored.

If the team prefers to avoid raw environment injection entirely, the same boundary
can instead deliver the secret through a fixed path, a fixed fd, or another
mediator chosen by config. The key point is to keep the mechanism config-authored
and not agent-controlled.

## Security design tied to existing boundaries

### Environment boundary

Today’s exec runner clears the environment and then sets only `PATH`, `HOME`, and
`LANG`. Any new capability must preserve that posture for everything except the
explicitly authorized secret-sourced entries.

That means:

- The broker does not dump secret fields into the environment.
- Only the explicitly listed env entries get secret-sourced values.
- The raw secret value does not become an environment variable value verbatim.
  If the desired child behavior is “receive the secret”, the environment variable
  itself should not be the raw secret. The broker should mediate that boundary.

### Argv and stdin boundary

Keep the existing rule:

- `command[0]` is config-authored and may not contain placeholders.
- Secret-sourced templates may appear in argv or stdin only through render.
- The current `reject_secret_with_param` rule stays relevant: do not combine a
  secret placeholder with an agent-chosen `{{param.*}}` placeholder in the same
  action.

If the new variant adds environment injection, it must not weaken those rules.

### Untrusted-host boundary

Keep the existing rule:

- `exec` is refused on an untrusted host unless the action opts in through
  `allow_on_untrusted_host`.

A launch-oriented exec variant should use the same opt-in, not open a new path
around it. If the new capability is more dangerous than today’s exec, the opt-in
should be equally explicit or stricter, not looser.

### Redaction boundary

Keep the existing model:

- `Redactor` is built from the fields the action reads.
- Output is redacted before it is returned to the agent.
- The audit log does not get the secret value.

If the new variant returns child stdout/stderr, those streams must still be
redacted before reaching the agent. If the child can echo the secret, the broker
must not pass that through as raw output.

## Likely code boundaries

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

- if the new variant changes the `/v1/use` dispatch shape, keep the existing auth,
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
new encoding is needed for environment entries, keep the same origin and rendering
discipline that applies elsewhere.

## What must be tested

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

## What should stay out of the first cut

- a separate handle-based launch service
- attach/detach, restart, multiplexing, or persistent-session semantics
- broker-hosted MCP that exposes a local socket or pipe
- any change that weakens `env_clear`, process-group cleanup, untrusted-host
  opt-in, redaction, or the no-secret-in-output rule
- any change that lets the agent choose environment entries
- any change that puts the raw secret value into the child environment as a plain
  variable

## Documentation to update

If the variant changes the action model:

- `site/src/content/docs/reference/actions.md`
- `site/src/content/docs/reference/configuration.md`
- `config.example.json`, if a useful example can be added
- `README.md`, if the user-facing action model changes
- `CHANGELOG.md`

## Open questions to answer before coding

- Should the new variant be a field on `Exec`, or a separate but closely related
  exec variant?
- How does the child actually receive the secret without it becoming a raw
  environment variable value?
  - environment entries mediated by the broker, or a file, or a pipe, or another
    fixed mechanism
- Does the broker reflect child stdout/stderr back to the agent, or does it
  redact/terminate that output differently for a long-lived process?
- Which untrusted-host rules apply to the new variant, and is the existing
  `allow_on_untrusted_host` opt-in enough?
- Should the first cut support long-running stdio interaction, or should it start
  with a constrained one-shot launch with attached stdio?

## Suggested next step

Before coding, write down the chosen shape and answer the open questions in the
“Open questions” section. Then implement the smallest variant that

- extends `src/config.rs` and `src/actions.rs`,
- keeps `env_clear` and the existing unsafe-host and redaction boundaries, and
- does not introduce a separate launch service.
