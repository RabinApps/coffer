---
title: Quick start
description: Run Coffer in front of OpenBao, give an agent a token, and use a secret without the agent seeing it.
sidebar:
  order: 1
---

Coffer runs between an agent and [OpenBao](https://openbao.org/). The agent asks
for a pre-approved action. Coffer fetches the secret, performs the action, and
returns only the result.

## 1. Start OpenBao

Run OpenBao and store a secret under the `secret/agents/` prefix. Coffer only
reads paths under that prefix.

```bash
bao secrets enable -path=secret -version=2 kv
bao kv put secret/agents/github token="<your token>"
```

Create a read-only, periodic token for Coffer and write it to a file. Coffer
keeps that token; agents never see it.

## 2. Configure Coffer

```bash
cp config.example.json config.json
$EDITOR config.json   # replace token_sha256, paths, and actions
```

See [Configuration](/reference/configuration/) for every field.

## 3. Give an agent a token

Generate a token and store only its SHA-256 in `config.json`:

```bash
TOKEN="cof_$(openssl rand -hex 32)"
printf '%s' "$TOKEN" | shasum -a 256 | awk '{print $1}'
```

Give the agent `$TOKEN`. It can list what it may use, and it can run actions:

```bash
# What am I allowed to use? Metadata only.
curl -s http://127.0.0.1:8300/v1/secrets \
  -H "Authorization: Bearer $TOKEN"

# Use a secret. Coffer substitutes the token; the agent never sees it.
curl -s http://127.0.0.1:8300/v1/use \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"secret":"github","action":"whoami"}'
```

The response contains the HTTP result, never the token. See the
[HTTP API](/reference/http-api/) for every endpoint.
