# DRAFT: Coffer 0.1.0 launch post

> Draft for review. Not posted anywhere.

## Agents should use secrets without seeing them

AI agents need credentials to do useful work: API keys, tokens, and passwords.
Most setups hand those values straight to the model, where they end up in
prompts, logs, and transcripts.

Coffer 0.1.0 is a local-first credential broker and encrypted memory store
built to keep secret values out of the model's context.

- **Coffer** (`:8300`) sits between an agent and
  [OpenBao](https://openbao.org/). The agent asks Coffer to run a pre-approved
  action, such as an HTTP call or a command. It receives the result, never the
  secret. Responses are redacted, including raw, base64, and hex forms.
- **Coffer Memory** (`:8301`) stores the non-secret context an agent needs
  between sessions: preferences, facts, tasks, and references to credentials.
  It rejects secret-shaped values, and it encrypts what it stores with
  AES-256-GCM, scoped per agent.

The point is that an agent can remember *which* credential to use and *use* it,
without either the value or the password entering its context.

### What 0.1.0 includes

- Pre-approved `http` and `exec` actions against OpenBao KV v2
- Per-agent allowlists and tokens; only SHA-512/256 digests of tokens are stored
- Value-free audit logs for both services; Coffer Memory's log is hash-chained
- MCP stdio transport for the memory service
- Prebuilt binaries for macOS (Apple silicon and Intel) and Linux (x86_64),
  with SHA-256 checksums, plus a Dockerfile

### What it does not do yet

We want to be clear about the limits:

- **Transport is not post-quantum TLS.** Coffer listens on loopback by default.
  Put a post-quantum-hybrid TLS proxy in front of it if you expose it.
- **No hybrid key exchange yet.** Key sharing and export are planned for
  X25519 + ML-KEM-768. They are not implemented.
- **Local-first.** Coffer assumes a trusted host and a trusted OpenBao. It is
  not a hosted service.

See [docs/post-quantum.md](post-quantum.md) for the full posture.

### Try it

```bash
VERSION=0.1.0
TARGET=aarch64-apple-darwin   # or x86_64-apple-darwin, x86_64-unknown-linux-gnu
BASE=https://github.com/RabinApps/coffer/releases/download/v${VERSION}
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz"
curl -fLO "${BASE}/coffer-v${VERSION}-${TARGET}.tar.gz.sha256"
shasum -a 256 -c "coffer-v${VERSION}-${TARGET}.tar.gz.sha256"
```

The [README](../README.md) has the full quick start, configuration, and API.
Source, issues, and the [changelog](../CHANGELOG.md) are at
https://github.com/RabinApps/coffer.

Security reports go to security@rabinapps.com. See [SECURITY.md](../SECURITY.md).

---

## Notes for the reviewer (delete before posting)

- Every claim above is taken from the README, CHANGELOG, or `docs/post-quantum.md`.
- The post says "post-quantum" only for at-rest primitives and is explicit that
  transport is not yet PQ TLS. Keep that framing.
- Decide where to post (and under whose name) before publishing. Nothing here
  has been posted.
