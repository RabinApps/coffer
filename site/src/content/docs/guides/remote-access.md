---
title: "Remote access"
description: "Serve Coffer Memory behind a Cloudflare tunnel with Access."
sidebar:
  order: 0
---

<!-- Generated from docs/remote-access.md by scripts/sync.mjs. Edit the source, not this file. -->

This guide covers serving `coffer-memory` on an untrusted host and reaching it
from an agent on another machine through a Cloudflare tunnel with Cloudflare
Access. It assumes the host is untrusted by default (`trusted_host` is false),
so the encryption key comes from a passphrase at startup, not a key file.

The tunnel setup has not been tested end to end. Test it before relying on it.

## What runs where

| Piece | Where | Listens on |
|---|---|---|
| `coffer-memory serve` | the host | `127.0.0.1:8301`, plain HTTP |
| Cloudflare tunnel (`cloudflared`) | the host | outbound only, no open ports |
| Cloudflare Access | Cloudflare's edge | the public hostname |
| `coffer-memory mcp --upstream` | the agent's machine | stdio, to the MCP client |

The service never listens on a public address. Cloudflare's edge terminates
TLS, and the tunnel forwards plain HTTP to loopback. The post-quantum hybrid TLS
in `docs/post-quantum.md` covers only the leg from the agent to the edge, not
the tunnel's last hop.

## 1. Host: memory service, passphrase from OpenBao

The memory passphrase is not stored on this host. It lives in OpenBao, in one
KV field, and `serve` fetches it once at startup. The host keeps only a
narrow OpenBao token that can read that one path. This is the recommended
setup on an untrusted host.

What this protects, and what it does not, is set out under Limits below. Read
it before you start.

### 1a. OpenBao: store the passphrase and a read-only token

Run these from an admin shell on your OpenBao server or a machine with an
admin token. They are not run on the memory host.

The passphrase is the one you already use for the database. OpenBao cannot
show it back to you, so keep your own copy somewhere safe too. Write it through
a file, so it never appears in argv:

```bash
umask 077
IFS= read -rs P && printf '%s' "$P" > ~/coffer-passphrase.tmp; unset P
bao kv put secret/coffer/memory passphrase=@$HOME/coffer-passphrase.tmp
rm -f ~/coffer-passphrase.tmp
```

Create a policy that reads that one path and nothing else:

```hcl
# coffer-memory-read.hcl
path "secret/data/coffer/memory" {
  capabilities = ["read"]
}
```

```bash
bao policy write coffer-memory-read coffer-memory-read.hcl
```

Create a token for the memory host. Keep it short-lived and orphaned, so
revoking a parent does not change it, and give it only this policy:

```bash
bao token create -policy=coffer-memory-read -no-default-policy -orphan \
  -ttl=720h -display-name=coffer-memory-host -format=json
```

Copy the `token` value into the host keychain (step 1b). Note its `accessor`
too: the accessor is how you revoke this token later without holding the token
itself.

### 1b. Host: config and keychain

In `~/.coffer/memory-config.json`, set `trusted_host` to `false`, remove any
`key_file`, and name the OpenBao source:

```json
{
  "trusted_host": false,
  "passphrase_openbao": {
    "addr": "https://bao.example.com:8200",
    "path": "secret/data/coffer/memory",
    "field": "passphrase"
  }
}
```

`addr` must be https on an untrusted host. `key_file` is refused alongside
`passphrase_openbao`.

Add the OpenBao token to the login keychain, from a terminal. The command
prompts for it, so it never reaches argv or history:

```bash
security add-generic-password -s coffer-memory-openbao -a coffer-memory -w
```

### 1c. Start the service

Run the wrapper. It reads the token from the keychain and passes it to
`serve` on stdin:

```bash
~/Projects/coffer/scripts/coffer-memory-serve.sh
```

The service logs `memory passphrase fetched from OpenBao` and then serves. If
you see `HTTP 403`, the token is wrong, expired, revoked, or lacks the policy.

To start it by hand instead, with the token typed at the prompt:

```bash
read -rs T && printf '%s\n' "$T" | coffer-memory --config ~/.coffer/memory-config.json --openbao-token-stdin serve; unset T
```

Confirm it is up:

```bash
curl -s http://127.0.0.1:8301/v1/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8301/v1/whoami   # expect 401
```

`/v1/whoami` returning 401 without a token shows that the route exists and
requires an agent token. A 404 means the service is an older build.

### 1d. Keep it running

A service started in a terminal stops when the terminal closes. For a launch
agent, point `ProgramArguments` at `scripts/coffer-memory-serve.sh`. The plist
then holds no secret: the token stays in the keychain, and the passphrase stays
in OpenBao. Load the agent with `launchctl bootstrap`.

### 1e. Revoke

Revoke the host's OpenBao token by accessor, from an admin shell:

```bash
bao token revoke -accessor <accessor>
```

Revoking the token stops the host fetching the passphrase again, so the next
restart of `serve` fails. A running process keeps the key it already holds
until it stops, so stop it on the host too, to cut access at once.

If the passphrase itself may have been read, revoking the token is not enough.
Anyone who read it can open a copy of the database. Coffer has no command yet
to change the passphrase of a passphrase database, so treat the stored
memories as exposed until that exists. See Limits.

## 2. Host: tunnel to the service

In the Zero Trust dashboard, open **Networks → Tunnels**, select the tunnel, and
add a public hostname:

- Hostname: `memory.<your-domain>`
- Service: `http://localhost:8301`

The tunnel is remotely managed, so this routing lives in the dashboard, not in a
local config file.

## 3. Host: Cloudflare Access policies

Access puts the hostname behind a login. The MCP proxy is not a browser, so it
needs a service token. A human can use email.

1. **Email login (once).** Under **Settings → Authentication**, enable
   **One-time PIN**. People sign in with an emailed code.
2. **Service token.** Under **Access → Service Auth**, create a service token.
   Copy the client ID and client secret now. The secret is shown once.
3. **Application.** Under **Access → Applications**, add a self-hosted
   application for `memory.<your-domain>`. Add two policies:
   - **Action: Service Auth**, including the service token. The proxy uses this.
   - **Action: Allow**, including the human's email only. Browsers use this.

A visitor passes if either policy matches. Do not add a path bypass for the API
routes. Access then guards every route, and the agent token still guards the
memory routes.

## 4. Agent machine: the MCP proxy

The proxy needs the service-token pair in its environment. Set both or neither.
A single value makes it refuse to start.

```bash
read -rs COFFER_MEMORY_ACCESS_CLIENT_ID && export COFFER_MEMORY_ACCESS_CLIENT_ID
read -rs COFFER_MEMORY_ACCESS_CLIENT_SECRET && export COFFER_MEMORY_ACCESS_CLIENT_SECRET
coffer-memory mcp --agent <agent-name> --token-file <path-to-agent-token> \
  --upstream https://memory.<your-domain>
```

Both prompts echo nothing, so pasting the values leaves no secret in argv or
shell history. Or set `COFFER_MEMORY_UPSTREAM` and pass `--token-file` as usual.
Keep the secret out of the config file and out of shell history.

At startup the proxy calls `/v1/health`, then `/v1/whoami`. It refuses to start
if the agent token belongs to a different agent than `--agent`. It also sends
the Access headers on both calls. The URL must be `https`, or `http` to
loopback. Redirects are not followed.

## 5. Verify, in order

1. From the agent machine, `https://memory.<your-domain>/v1/health` in a
   browser asks for the email login. After sign-in, it returns `ok: true`.
2. A request with only the service-token headers reaches the service:
   ```bash
   curl -s -H "CF-Access-Client-Id: $COFFER_MEMORY_ACCESS_CLIENT_ID" \
     -H "CF-Access-Client-Secret: $COFFER_MEMORY_ACCESS_CLIENT_SECRET" \
     https://memory.<your-domain>/v1/health
   ```
   A 302 or 403 instead means the Access policy does not allow the token.
3. The proxy starts with the agent's token and reports no identity error.
4. A tool call from the MCP client, such as `memory_list`, returns a result.

## Limits

- Access and the agent token are both gates. Access does not authenticate
  agents; the token does. A leaked service token passes the service-token
  policy, so rotate it at once if it leaks.
- Rate limiting is not built into `coffer-memory`. Add it at the edge in
  Cloudflare if the hostname is public.
- A compromised host still exposes what is in memory while `serve` runs. The
  passphrase keeps the database unreadable at rest, not in use.
- The host can fetch the passphrase at any time while it holds a valid OpenBao
  token. Option A removes the passphrase from the host's disk and keychain, and
  makes every fetch an OpenBao audit event, but a host that is compromised
  while the token is valid can still get the passphrase. Revoke the token
  promptly when you suspect it, and watch OpenBao's audit log for reads of the
  path from other places.
- Revocation does not undo a read that already happened. There is no
  passphrase-change command yet, so a passphrase that was read must be treated
  as lost. Keep the database's exposure in mind before you rely on it again.
- The OpenBao commands above were not run against a live server while this
  page was written. Check them against your OpenBao version before you rely on
  them.
- The tunnel's TLS ends at Cloudflare. Traffic from the edge to the host is
  plain HTTP over the tunnel.
