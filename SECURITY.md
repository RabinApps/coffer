# Security Policy

## Reporting a vulnerability

Email **security@rabinapps.com** with a description and reproduction steps.
Please do not open a public issue for a suspected vulnerability.

## Scope

Coffer is a local-first credential broker. It assumes the host it runs on is
**not** safe: anything stored there can be read by someone with host access. The
threat model assumes:

- the host is untrusted unless the operator sets `trusted_host: true` (see
  [Untrusted host](#untrusted-host) below);
- the OpenBao deployment is trusted and is reached over https;
- agents are untrusted *with respect to secret values*;
- an agent may be prompt-injected or otherwise malicious and will try to
  exfiltrate a secret through action parameters, URLs, headers, redirects, or
  output.

Coffer defends against the last point with fixed-origin actions, header
restrictions, no redirect following, error sanitization, and output redaction.
Redaction is defence in depth, not a proof: an action that transforms a secret
in an unexpected way could still return it. Do not define actions that reveal
the secret.

## Untrusted host

By default Coffer and Coffer Memory keep no long-lived secret on the host:

- Coffer's OpenBao token is read from stdin at startup (`--openbao-token-stdin`)
  and held only in memory. A `token_file` is refused.
- The OpenBao address must be https, including on loopback.
- `exec` actions are refused unless the action sets `allow_on_untrusted_host`.
- Coffer Memory's key is derived from a passphrase given on stdin at startup
  (Argon2id). A `key_file` is refused. The database holds only a salt and a
  check value.

`"trusted_host": true` restores the earlier trusted-host behaviour for one
installation. It is an explicit choice to trust the machine.

The config file is the control surface. Whoever can write it can add an
action, change where an action sends its request, or set `trusted_host`. Protect
it the way you protect the code that runs. The flag guards against operator
error. It does not stop someone with write access to the host. What keeps
secrets off the host is that no token or key file is stored there by default.

This does not protect a secret while it is in use. Root on the same machine can
read Coffer's memory during an `http` call. Keeping secrets from a compromised
host requires the secret-using step to run on a different machine.

## Coffer Memory

`coffer-memory` stores non-secret references. Its threat model is different:

- values are encrypted at rest with AES-256-GCM, and the ciphertext is bound to
  the owning agent, namespace, and key;
- the service rejects obvious secret material, but it cannot prove that a note
  contains no secret, so agents and operators must follow the policy;
- the database holds ciphertext only. With the default passphrase key source, an
  attacker who reads the database and audit log still needs the passphrase. With
  a key file (trusted hosts only), an attacker who can read the key file and the
  database can decrypt every value;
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
