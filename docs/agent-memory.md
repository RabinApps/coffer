# Agent memory and logins

Agents need continuity between sessions. They do **not** need to remember
passwords.

The short version:

> The agent remembers *which* credential to use. Coffer remembers *what* the
> credential is.

This document explains the split and how `coffer-memory` implements it.

## The wrong shape

```text
agent memory: { "github_password": "ghp_..." }   # never do this
```

If the memory store is leaked, backed up to the wrong place, pasted into a
prompt, or read by another agent, the secret is gone. Memory systems are
optimised for recall, not for secret custody.

## The right shape

```text
agent memory: { "credential": "github-work", "action": "whoami" }
OpenBao:      { "value": "<the GitHub token>" }
Coffer:       resolves "github-work" for this agent and runs the action
```

The memory entry is useful without being dangerous. It lets the agent say "use
my work GitHub account" without ever holding the token.

## What to store in memory

Store non-sensitive facts:

| Field | Example | Why |
| --- | --- | --- |
| `credential` | `github-work` | Stable name or alias configured in Coffer. |
| `action` | `whoami`, `list-repos` | The approved operation. |
| `account` | `alex@rabinapps.com` | Human-readable account label. |
| `service` | `github.com` | Helps the agent disambiguate. |
| `last_used` | `2026-12-04T23:00:00Z` | Operational context. |
| `notes` | `Use for the RabinApps org.` | Preferences, not secrets. |

Never store:

- passwords or passphrases,
- API tokens or bearer tokens,
- cookies or session IDs,
- TOTP seeds or recovery codes,
- private keys,
- one-time codes.

## The built-in store: coffer-memory

For a single Mac, SQLite is enough. `coffer-memory` is the built-in
implementation: one database under the agent user, mode `0600`, with every value
encrypted individually using AES-256-GCM. Each ciphertext is bound to
`agent + namespace + key` through AES-GCM associated data, so a row cannot be
moved to another scope.

```sql
CREATE TABLE memories (
    id          TEXT PRIMARY KEY,
    agent_id    TEXT NOT NULL,
    namespace   TEXT NOT NULL,
    kind        TEXT NOT NULL,      -- 'credential_ref' | 'preference' | 'fact' | 'task' | 'note'
    key         TEXT NOT NULL,
    value_enc   TEXT NOT NULL,      -- coffer:v1:aes-256-gcm:<nonce>:<ciphertext>
    tags        TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    expires_at  TEXT
);

CREATE UNIQUE INDEX memories_scope ON memories (agent_id, namespace, key);
```

The encryption key is derived from a passphrase given at startup (an
untrusted host keeps no key file; the passphrase is typed, or fetched from
OpenBao with `passphrase_openbao`), or, on a trusted host, lives in a separate
`0600` key file made by `coffer-memory keygen`. Agent tokens are stored only as SHA-512/256 digests.
The audit log is a SHA-512 hash chain with an anchor (see
[Operating coffer-memory](#operating-coffer-memory) below). See
[`post-quantum.md`](post-quantum.md) for the threat model.

Example rows (as seen through the API; `value_enc` is decrypted for the owning
agent only):

```json
{
  "kind": "credential_ref",
  "key": "github-work",
  "value": {
    "credential": "github",
    "action": "whoami",
    "account": "alex@rabinapps.com",
    "service": "github.com"
  }
}
```

```json
{
  "kind": "preference",
  "key": "commit_style",
  "value": { "style": "conventional commits", "language": "en" }
}
```

Keep the schema boring. A memory system that is easy to inspect is easier to
trust than one that hides state in a vector index.

## Operating coffer-memory

### Key file and token input

- The key file must be mode `600`. `coffer-memory` refuses a key file that other
  users can read.
- `coffer-memory keygen --force` replaces an existing key only after writing a
  backup of it. Keep the backup until you have confirmed the new key works. On
  an untrusted host there is no key file to replace; the passphrase is the key.
- Pass agent tokens with `--token-file <path>` or the `COFFER_MEMORY_TOKEN`
  environment variable. `--token` on the command line is deprecated because
  argv is visible to other local users.

### Migrating rows

Rows written before 0.2.0 use the legacy AAD format. After upgrading, run:

```bash
coffer-memory migrate
```

The command re-encrypts each value under the current AAD, which binds `id`,
`agent`, `namespace`, `key`, `kind`, `tags`, `created_at`, and `expires_at`.
The command is safe to re-run; a second run rewrites nothing. Back up the
database and key first.

### Single writer

A running `coffer-memory` holds an exclusive lock on its audit log. A second
process that needs to write the same audit log refuses to start instead of
forking the hash chain. Because `migrate` and `audit seal` also write the audit
log, they refuse to run while the service is up. Stop the service before running
them.

### Audit log anchor, verify and seal

The audit log is a hash chain with an anchor. After every write, the anchor
file (`<audit_log>.head`) records the chain's current head hash. Removing the
end of the log, or replacing it, no longer matches the anchor, so the service
refuses to start and `verify` reports the mismatch.

```bash
coffer-memory audit verify
```

`verify` checks every hash in the chain and reports whether the anchor is
present. A log created by 0.2.0 has its anchor from the first write. A log that
was created before 0.2.0 has no anchor yet. If `verify` reports the anchor as
missing on such a log, run this once:

```bash
coffer-memory audit seal
```

Then run `verify` again. Sealing an existing log only records the current head;
it does not change any entry. Do not seal a log you have not verified.

### MCP input

The MCP stdio transport reads newline-delimited JSON-RPC. Each input line is
capped in length. A line over the cap is rejected rather than buffered, so a
misbehaving client cannot exhaust memory.

## When SQLite is not enough

If agents need semantic recall ("which account did I use for the design tool?"),
add one of these:

- **[Mem0](https://github.com/mem0ai/mem0)** — self-hosted memory layer with
  vector and graph stores. Good fit if you already run Postgres/Redis.
- **[Letta](https://github.com/letta-ai/letta)** — stateful agents with their
  own memory blocks. Good fit if the agent runtime is Letta.
- **[Zep](https://github.com/getzep/zep)** — temporal knowledge graph for
  long-running agents.
- **SQLite + `sqlite-vec`** — a middle ground: local, single file, no server.

All of them should store references and preferences only.

## How Coffer supports memory

Two complementary APIs.

`coffer-memory` owns recall:

```bash
# Save a reference
curl -s http://127.0.0.1:8301/v1/memories \
  -H "Authorization: Bearer $MEMORY_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"credential_ref","key":"github-work","value":{"credential":"github","action":"whoami"}}'

# Search
curl -s "http://127.0.0.1:8301/v1/memories?q=github" \
  -H "Authorization: Bearer $MEMORY_TOKEN"
```

Agents that speak MCP run `coffer-memory mcp --agent hermes --token-file <path>`
(or with `COFFER_MEMORY_TOKEN` set in the environment). On an untrusted host,
where the key lives only in `serve`, add `--upstream <url>`. Tool calls then go
over HTTP to that `serve`, with `X-Coffer-Transport: mcp`, so the audit log still
says `mcp`. The tools and their validation are the same in both modes. The tools are `memory_save`, `memory_search`,
`memory_list`, `memory_get`, and `memory_forget`.

`coffer` exposes credential metadata without reading the secret value:

```bash
curl -s http://127.0.0.1:8300/v1/secrets \
  -H "Authorization: Bearer $AGENT_TOKEN"
```

```json
{
  "ok": true,
  "agent": "hermes",
  "secrets": [
    {
      "name": "github",
      "description": "GitHub API token",
      "account": "alex@rabinapps.com",
      "aliases": ["github-work"],
      "tags": ["git", "api"],
      "actions": ["whoami", "list-repos"]
    }
  ]
}
```

The agent stores `github` or `github-work` in memory and calls Coffer later.
If the secret is rotated in OpenBao, the memory entry stays valid because it
references the name, not the value.

## Logins are actions, not memories

A login is a short-lived operation. Model it in Coffer, not in the agent's
memory.

### Phase 1: HTTP login action

A fixed recipe that posts the username/password and returns the service's
response. This works for APIs that issue short-lived bearer tokens:

```json
{
  "type": "http",
  "method": "POST",
  "url": "https://api.example.com/session",
  "headers": { "Content-Type": "application/json" },
  "body": "{\"username\":\"{{username}}\",\"password\":\"{{value}}\"}"
}
```

The agent sees the API response, not the password.

### Phase 2: session broker

For websites that return a session cookie, returning the cookie to the agent is
still handing over a credential. Prefer a session handle:

```text
agent  → Coffer: POST /v1/login { "secret": "example", "recipe": "web" }
Coffer → site:   GET login page, POST credentials, handle TOTP
Coffer → agent:  { "handle": "h_...", "expires_in": 900 }
agent  → Coffer: GET /v1/session/h_.../dashboard
Coffer → site:   request with the cookie injected
```

The cookie never leaves Coffer. The handle is scoped to one agent and expires.

This is the roadmap direction. It requires a small recipe engine (a list of
steps, not arbitrary code), a server-side session store, and TOTP support.

### Phase 3: browser automation

For sites that require JavaScript, use a local browser (Playwright) with a
credential-injection extension or a Coffer-issued one-time login URL. The model
drives the browser but never sees the password field's value.

## Recommended rollout

1. Run `coffer-memory` for references and preferences (implemented; AES-256-GCM
   at rest with a SHA-512 audit chain).
2. Add HTTP actions for the APIs the agents need first.
3. Add login recipes only for services that cannot use API tokens.
4. Add the session broker before giving agents access to cookie-based sites.
5. Keep secrets in OpenBao, references in memory, and policy in Coffer.
