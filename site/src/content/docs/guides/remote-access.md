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

## 1. Host: memory service on a passphrase

Use a passphrase, not a key file, on an untrusted host. See the migration steps
in the CHANGELOG if you are moving an older key-file install.

Start the service with the passphrase on stdin. The command prompts for the
passphrase, so it never appears in argv or shell history:

```bash
read -rs PASS && printf '%s\n' "$PASS" | coffer-memory --config ~/.coffer/memory-config.json --passphrase-stdin serve; unset PASS
```

Confirm it is up:

```bash
curl -s http://127.0.0.1:8301/v1/health
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8301/v1/whoami   # expect 401
```

`/v1/whoami` returning 401 without a token shows that the route exists and
requires an agent token. A 404 means the service is an older build.

**Keep the service running.** A service started in a terminal stops when the
terminal closes. Two options:

- **Terminal.** Keep the command above running in a terminal you leave open.
  The passphrase is typed each time, and it is held only by the running process.
- **launchd with the login keychain.** `scripts/coffer-memory-serve.sh` reads the
  passphrase from the keychain and starts `serve`. A launch agent can then run
  it at login and restart it on failure. This is convenient, with a real cost:
  the passphrase is then stored on this host, and any process running as your
  user can read it once the keychain is unlocked. The database is protected at
  rest by the passphrase, so a host compromise that reads the keychain also
  unlocks the memories. This is the trade-off the untrusted-host design
  avoids. Use it only if you accept that.

To use the keychain option, add the passphrase once in a terminal:

```bash
security add-generic-password -s coffer-memory -a coffer-memory -w
```

The command prompts for the passphrase. Then point the launch agent's
`ProgramArguments` at `scripts/coffer-memory-serve.sh`, and load it. Keep the
plist free of the passphrase.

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
export COFFER_MEMORY_ACCESS_CLIENT_ID=<client id>
export COFFER_MEMORY_ACCESS_CLIENT_SECRET=<client secret>
coffer-memory mcp --agent <agent-name> --token-file <path-to-agent-token> \
  --upstream https://memory.<your-domain>
```

Or set `COFFER_MEMORY_UPSTREAM` and pass `--token-file` as usual. Keep the
secret out of the config file and out of shell history.

At startup the proxy calls `/v1/health`, then `/v1/whoami`. It refuses to start
if the agent token belongs to a different agent than `--agent`. It also sends
the Access headers on both calls. The URL must be `https`, or `http` to
loopback. Redirects are not followed.

## 5. Verify, in order

1. From the agent machine, `https://memory.<your-domain>/v1/health` in a
   browser asks for the email login. After sign-in, it returns `ok: true`.
2. A request with only the service-token headers reaches the service:
   ```bash
   curl -s -H "CF-Access-Client-Id: <id>" -H "CF-Access-Client-Secret: <secret>" \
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
- The tunnel's TLS ends at Cloudflare. Traffic from the edge to the host is
  plain HTTP over the tunnel.
