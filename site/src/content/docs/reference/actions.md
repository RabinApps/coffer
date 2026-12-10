---
title: Actions
description: The http and exec action types, the placeholders they support, and their guard rails.
sidebar:
  order: 2
---

Actions are defined in Coffer's configuration. Agents can run them through
[`POST /v1/use`](/reference/http-api/) but cannot change them.

## `http`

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

Placeholders:

- `{{value}}` is the secret's `value` field.
- `{{username}}` is the secret's `username` field.
- `{{field.NAME}}` is any other field in the KV secret.
- `{{param.NAME}}` is supplied by the caller. It is allowed in the URL path, the
  query, and the body, but not in headers.

Rules:

- The origin is fixed. A parameter cannot redirect the request.
- Redirects are returned to the caller and are not followed.

## `exec`

```json
{
  "type": "exec",
  "command": ["/usr/bin/curl", "-sS", "-H", "Authorization: Bearer {{value}}", "https://api.example.com/me"],
  "timeout": 30
}
```

`exec` runs a fixed command with no shell. Parameters require `"allow_params": true`.

Prefer `http` actions, or pass the secret on `stdin`. A secret in `argv` is
visible to other processes running as the same local user.

> **Warning: `{{value}}` in `argv` is exposed through `ps`.** Every argument of
> a running process is readable by other local users by default. On macOS and
> most Linux systems, `ps -ww -o args` (and `/proc/<pid>/cmdline` on Linux)
> shows the substituted secret for as long as the command runs, even though
> Coffer never returns it. Put any secret placeholder (`{{value}}`,
> `{{username}}`, `{{field.NAME}}`) on `stdin` or use an `http` action instead.
> This is a property of the command line, not of Coffer's redaction.

An exec action cannot combine a secret placeholder with a `{{param.NAME}}`
placeholder, in `command` or `stdin`. Coffer refuses to load such a config,
because an agent-chosen parameter could sit next to the secret.

### Long-lived exec actions

Set `"long_lived": true` to start a child that keeps running until it is stopped:

```json
{
  "type": "exec",
  "command": ["/usr/local/bin/worker"],
  "timeout": 5,
  "long_lived": true,
  "max_restarts": 5,
  "restart_backoff_ms": 1000,
  "env": [
    { "name": "APP_TOKEN", "template": "{{value}}" }
  ]
}
```

`/v1/use` returns `process_id`, `pid`, and `status`. Use these endpoints with
the same agent token:

- `GET /v1/processes/{id}` for status
- `GET /v1/processes/{id}/ready` for readiness
- `GET /v1/processes/{id}/logs` for the redacted stdout/stderr ring buffer
- `GET /v1/processes/{id}/logs/stream` to tail the same buffer over Server-Sent Events (SSE); it replays the current buffer on connect, then streams new lines as they arrive
- `POST /v1/processes/{id}/restart` to restart
- `POST /v1/processes/{id}/stop` to stop

Orphaned processes from a previous broker run are cleaned up on startup.

### Per-agent process limits

Each agent may set `process_limits` to bound long-lived processes. All fields
are optional.

| Field | Default |
| --- | --- |
| `max_processes` | 4 |
| `cpu_seconds` | 60 (RLIMIT_CPU on Unix) |
| `memory_bytes` | 536870912 (512 MiB). Uses `RLIMIT_AS`; Linux only. |
| `startup_timeout_ms` | 250 |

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

### Exec `env` entries

`env` is an optional list of config-authored, secret-sourced environment
entries applied after `env_clear`:

```json
{
  "type": "exec",
  "command": ["/usr/bin/env"],
  "timeout": 30,
  "env": [
    { "name": "APP_TOKEN", "template": "{{value}}" }
  ]
}
```

Each entry has:

- `name`: the environment variable name.
- `template`: rendered from secret fields only (`{{value}}`, `{{username}}`,
  `{{field.NAME}}`), never from `{{param.NAME}}`.

Names must be non-empty, unique, and must not contain `=`, a newline, a
carriage return, NUL, or placeholders. Templates must be non-empty and may not
depend on parameters. The rendered value becomes a real environment variable
in the child process and is readable through `/proc` and similar mechanisms by
the same user or root; Coffer only keeps it out of its own logs and results.
