---
title: HTTP API
description: Endpoints for Coffer (the broker) and Coffer Memory, with methods, auth, and purpose.
sidebar:
  order: 3
---

## Coffer broker (`:8300`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/v1/health` | none | Liveness and version. |
| `GET` | `/v1/secrets` | agent token | List allowed secrets and actions. Metadata only. |
| `GET` | `/v1/secrets/{name}` | agent token | Metadata for one secret. Never the value. |
| `POST` | `/v1/use` | agent token | Run an action. |
| `GET` | `/v1/processes/{id}/logs` | agent token | Redacted output ring buffer for a long-lived process. |
| `GET` | `/v1/processes/{id}/logs/stream` | agent token | Tail process output over Server-Sent Events. |
| `POST` | `/v1/token/renew` | agent token | Renew Coffer's OpenBao token. |

`POST /v1/use` body:

```json
{ "secret": "github", "action": "whoami", "params": {} }
```

## Coffer Memory (`:8301`)

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/v1/health` | none | Liveness, version, and crypto posture. |
| `GET` | `/v1/memories` | agent token | Search or list memories. Query: `q`, `kind`, `namespace`, `limit`, `offset`. |
| `POST` | `/v1/memories` | agent token | Save a non-secret reference or fact. |
| `GET` | `/v1/memories/{id}` | agent token | Read one memory. |
| `DELETE` | `/v1/memories/{id}` | agent token | Forget one memory. |

Recommended memory kinds: `credential_ref`, `preference`, `fact`, `task`, `note`.
Credential references must include a `credential` name.

The memory service also speaks MCP over stdio. Start it with
`coffer-memory mcp --agent <name>`, and provide the token in
`COFFER_MEMORY_TOKEN`.
