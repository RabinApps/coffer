# Security Policy

## Reporting a vulnerability

Email **security@rabinapps.com** with a description and reproduction steps.
Please do not open a public issue for a suspected vulnerability.

## Scope

Coffer is a local-first credential broker. It is designed to run on a trusted
host or private network. The threat model assumes:

- the host, the OpenBao deployment, and Coffer's config/token files are trusted;
- agents are untrusted *with respect to secret values*;
- an agent may be prompt-injected or otherwise malicious and will try to
  exfiltrate a secret through action parameters, URLs, headers, redirects, or
  output.

Coffer defends against the last point with fixed-origin actions, header
restrictions, no redirect following, error sanitization, and output redaction.
Redaction is defence in depth, not a proof: an action that transforms a secret
in an unexpected way could still return it. Do not define actions that reveal
the secret.

## Coffer Memory

`coffer-memory` stores non-secret references. Its threat model is different:

- values are encrypted at rest with AES-256-GCM, and the ciphertext is bound to
  the owning agent, namespace, and key;
- the service rejects obvious secret material, but it cannot prove that a note
  contains no secret, so agents and operators must follow the policy;
- the key file, database, and audit log are trusted files; an attacker who can
  read the key and the database can decrypt every value;
- the HTTP listener is loopback-only by default. Binding a non-loopback address
  requires `allow_remote` and should be behind a post-quantum-capable TLS
  terminator.

See [`docs/post-quantum.md`](docs/post-quantum.md) for primitives, limitations,
and the crypto-agility plan.

## Updating

`coffer update install` replaces the binaries only after the archive matches its
published SHA-256 and its build provenance verifies with
`gh attestation verify`. There is no flag to skip either check. Verify a release
yourself with:

```bash
gh attestation verify coffer-v<version>-<target>.tar.gz --repo RabinApps/coffer
```

Homebrew installs are updated with `brew upgrade coffer`. Homebrew checks the
archive's SHA-256 but does not run `gh attestation verify`, so run the command
above yourself if you need provenance for a Homebrew install.

## Deployment guidance

- Bind to `127.0.0.1` unless you have a specific reason not to.
- Never expose Coffer directly to the public internet without TLS, strong agent
  authentication, and rate limiting.
- Keep `config.json`, the OpenBao token file, and the audit log at mode `0600`.
- Use a read-only OpenBao policy (see the README).
- Rotate agent tokens and the broker's OpenBao token regularly.
