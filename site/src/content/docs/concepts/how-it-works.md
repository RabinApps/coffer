---
title: How it works
description: The parts of Coffer, how a request flows through them, and the rules that keep values out of agent context.
sidebar:
  order: 1
---

## Why this exists

Password managers are built for people: read the collection, get the password.
They have no way to say "run this action without revealing the value." AI agents
need that permission.

Coffer provides it. An agent should be able to call an API as you without ever
printing the token. A model transcript should never contain a password, cookie,
or TOTP seed. Every use should be attributable to one agent and written to an
audit log. One agent's token should never unlock another agent's secrets.

## The parts

- **OpenBao** stores secrets in KV v2 under `secret/agents/<agent>/<name>`.
- **Coffer** holds a read-only, periodic OpenBao token. It never exposes that
  token to agents.
- **Agents** hold Coffer tokens. Coffer's config stores only the SHA-256 of each
  token.
- **Coffer Memory** is a separate service for non-secret context. It stores
  references to credentials, not the credentials themselves. See
  [Agent memory](/concepts/agent-memory/).

## Actions

Actions are pre-approved recipes. Agents can run them but cannot change them.
An action is one of two types.

- **`http`**: a fixed request to a fixed origin. `{{value}}` and
  `{{field.name}}` are filled in from the secret, and the result is returned.
- **`exec`**: a fixed command (`argv`, no shell). The secret is available only in
  an argument or on stdin.

See [Actions](/reference/actions/) for the full format.

## What an agent gets back

Coffer removes every form of each secret from the result before returning it,
including raw, percent-encoded, hex, base64, and JSON-escaped forms. Error text
from the upstream service is never passed back, because a URL can contain a
secret.

For the full list of guarantees, see [Security model](/concepts/security-model/).
