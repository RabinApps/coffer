---
title: Security model
description: The guarantees Coffer makes, the guard rails that enforce them, and what it does not protect against.
sidebar:
  order: 3
---

## Guard rails

- The host is untrusted by default. Coffer refuses a `token_file`, a `key_file`,
  and plain-http OpenBao on loopback unless `trusted_host` is true. It refuses
  `exec` actions unless `trusted_host` is true or the action sets
  `allow_on_untrusted_host`, which applies only to `exec`.
- URL placeholders cannot change the scheme, host, or port of a request.
- `{{param.*}}` placeholders are never allowed in headers.
- `exec` parameters are opt-in (`"allow_params": true`).
- Redirects are never followed. They are returned to the caller.
- Error text from upstream services is never relayed to the agent.
- Audit records contain names and parameter keys, never values.
- If OpenBao is unreachable or returns an error, the request fails closed.
- Request bodies are size-limited.

## Memory guarantees

- **Encryption at rest.** AES-256-GCM with a fresh nonce. Associated data binds
  each value to its agent, namespace, and key, so rows cannot be swapped.
- **Per-agent scoping.** The service injects the authenticated agent ID. One token
  cannot read another agent's rows.
- **Secret rejection.** Known token prefixes, JWTs, PEM keys, high-entropy tokens,
  and fields named `password`, `token`, or `cookie` are refused without being
  echoed back.
- **Tamper evidence.** Each memory audit entry chains the previous SHA-512 hash.
  Tampered rows are ignored or rejected, never returned as valid.

## What Coffer does not protect against

- **A compromised host, while a secret is in use.** Coffer keeps no token or key
  file on an untrusted host, so at rest there is nothing to steal. Root on the
  same machine can still read Coffer's memory during an `http` action. Setting
  `trusted_host: true` is an explicit choice to trust the host.
- **A compromised OpenBao.** Coffer trusts OpenBao's responses.
- **Secrets in `argv`.** A secret passed as a command-line argument is visible to
  other local users through `ps` (and `/proc/<pid>/cmdline` on Linux) for as long
  as the command runs. Coffer does not hide it. Prefer `http` actions or stdin.
  See the warning in [Actions](/reference/actions/#exec).
- **Transport.** Coffer listens on loopback by default. Its HTTP transport is not
  post-quantum TLS. See [Post-quantum posture](/security/post-quantum/).
- **Login flows.** Coffer does not yet manage session cookies or multi-step
  logins. See the README's roadmap.

To report a vulnerability, see the [security policy](/security/policy/).
