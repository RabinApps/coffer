# Post-quantum posture

Coffer Memory is designed so that a future cryptographically relevant quantum
computer does not turn today's stored data into plaintext. This document is
explicit about what is protected, what is not, and how the design stays
crypto-agile.

## Short version

| Layer | Primitive | Post-quantum status |
| --- | --- | --- |
| Memory values at rest | AES-256-GCM | Safe: 256-bit key, 128-bit effective security under Grover |
| Value scoping | AES-GCM associated data | Safe: binds id, agent, namespace, key, kind, tags, created_at and expires_at |
| Agent token storage | SHA-512/256 of a 256-bit token | Safe: 256-bit preimage margin classically, 128-bit under Grover |
| Audit integrity | SHA-512 hash chain | Safe: 256-bit collision/preimage margin under Grover |
| Key file | 32 random bytes, mode `0600` | Safe if the filesystem and backups are protected |
| HTTP transport | loopback plain HTTP by default | Optional `tls` section serves TLS 1.3 with `X25519MLKEM768`; otherwise terminate TLS at a PQ-hybrid proxy |
| Key sharing / export | HPKE, `MLKEM768-X25519` + AES-256-GCM (`coffer-memory export` / `import`) | Hybrid, not audited; see below |

## Why AES-256 and SHA-512

Shor's algorithm breaks RSA, DSA, ECDSA, and classic Diffie-Hellman. It does not
break symmetric ciphers or hash functions. Grover's algorithm gives at most a
quadratic speedup, so a 256-bit key or a 512-bit hash retains roughly 128-bit
security. That is the standard, practical post-quantum baseline for data at
rest.

Every value is encrypted with a fresh 96-bit nonce and AES-256-GCM. The
associated data binds the row's identity and metadata: `id`, `agent`,
`namespace`, `key`, `kind`, `tags`, `created_at`, and `expires_at`.

Moving a ciphertext to another row, agent, namespace, or key makes decryption
fail. Editing any bound field, including a tag or an expiry time, makes
decryption fail too. Rows that fail authentication are never returned.

Earlier releases bound only agent, namespace, and key. Rows written in the
legacy `v1` format are migrated by `coffer-memory migrate`, which re-encrypts
each value under the full associated data. Run it once after upgrading.

## Crypto agility

Each ciphertext carries an explicit, versioned envelope:

```text
coffer:v1:aes-256-gcm:<nonce>:<ciphertext>
```

The configuration also names the suite (`crypto.algorithm`). An unsupported
suite is rejected at startup and at decrypt time, so a future suite can be
introduced without ambiguity:

```text
coffer:v2:mlkem768-x25519+aes-256-gcm:...
```

A v2 hybrid suite would be used for **sharing** memory between machines or
users, where a key-establishment step is required. For local at-rest
encryption, a KEM adds nothing: there is no second party and no key transport.

## What "post-quantum compatible" does *not* mean here

- **The database is not quantum-encrypted.** AES-256-GCM is a classical
  symmetric cipher that quantum computers do not break. That is the point.
- **The HTTP listener is plaintext on loopback.** Loopback traffic does not
  cross a network. If you bind a non-loopback address, put it behind a TLS
  terminator that supports a hybrid key exchange. Cloudflare's edge offers
  `X25519MLKEM768`; a local `rustls`/`aws-lc-rs` proxy can enable the same
  group.
- **The key comes from a passphrase by default.** The AES key is derived with
  Argon2id (64 MiB, three passes) from a passphrase given on stdin at startup.
  The database stores only a salt and a check value. A key file is accepted only
  with `trusted_host: true`, and then it is only as protected as the host:
  FileVault, `0600` permissions, and encrypted backups matter more than the
  cipher choice, and an attacker who can read the key file and the database can
  decrypt both.
- **Audit entries are tamper-evident, not tamper-proof.** The hash chain
  detects edits and reordering; it cannot stop someone with write access from
  replacing the whole file.

## Optional hybrid TLS listener

For a non-loopback deployment the service can terminate TLS itself. Add a
`tls` section to the memory config:

```json
"tls": {
  "cert_file": "/etc/coffer/memory-cert.pem",
  "key_file": "/etc/coffer/memory-key.pem",
  "require_pq_group": true
}
```

- `cert_file` and `key_file` are PEM files. Both must exist and be readable at
  load time. The key file must not be readable by group or others (`chmod 600`).
- The listener serves TLS 1.3 only, using the aws-lc-rs provider. The ring
  provider has no post-quantum groups, so it is not used here.
- `require_pq_group` (default `true`) offers only `X25519MLKEM768`. A client
  that cannot negotiate it is refused at the handshake. Set it to `false` to
  prefer `X25519MLKEM768` while still accepting X25519 and the NIST curves.
- Without a `tls` section the service keeps serving plain HTTP. The
  non-loopback refusal is unchanged: `allow_remote` is still required.
- `GET /v1/health` reports `"transport": "https-hybrid"` or `"http"`.

Proxies work too, and are the simpler choice when a certificate is already
managed upstream:

- **Caddy 2.10 or later** (built with Go 1.24 or later) negotiates
  `X25519MLKEM768` by default. Keep the service on loopback and reverse-proxy
  to it.
- **nginx built against OpenSSL 3.5 or later** can offer the hybrid group with
  `ssl_ecdh_curve X25519MLKEM768:X25519;`. Keep the service on loopback behind
  it.

Whichever path you use, confirm the negotiated group from a client. For
example, `openssl s_client -groups X25519MLKEM768 -connect host:port` (with
OpenSSL 3.5 or later) should complete the handshake.

## Key management

Untrusted host (the default): the key comes from a passphrase, typed once per
start and never written to disk. Use at least 12 characters. The first start
records the salt and check value in the database.

```bash
read -rs PASS                       # nothing is echoed
printf '%s\n' "$PASS" | coffer-memory --config ~/.coffer/memory-config.json --passphrase-stdin check
```

For an unattended start, the passphrase can instead be an OpenBao field named by
`passphrase_openbao`, fetched with `--openbao-token-stdin`. See
[remote access](../docs/remote-access.md#1-host-memory-service-passphrase-from-openbao).

A trusted host can still use a key file: set `trusted_host: true` and
`key_file`, then run `coffer-memory keygen --out ~/.coffer/memory.key`. To move
such a database to a passphrase, stop every `coffer-memory serve` and other
writer on it first, then run `coffer-memory --passphrase-stdin rekey
--to-passphrase` once. A service that is still running keeps its old key and
refuses to write after the rekey, but stop it anyway so that no request fails
mid-move. Then remove `key_file`, and keep the old key with the backup taken
before the rekey, since that backup is encrypted under it.

Operational rules:

1. Keep the key outside the database directory if your backup system uploads
   the directory wholesale. Losing the key means losing the memories.
2. Keep `memory.db`, `memory.db-wal`, and the key at mode `0600`; keep the
   directory at `0700`.
3. Back up the database and key through an encrypted channel (the same
   iCloud/age-style job used for the vault is fine).
4. Rotate agent tokens by replacing `token_hash` in the config. The service
   reloads on file change; no restart is required.
5. Do not reuse an agent token across agents. Memory scoping depends on it.

## Roadmap

1. **Hybrid KEM export** — built. `coffer-memory export-keygen`, `export`, and
   `import` seal one agent's memories to a recipient public key with HPKE
   (`MLKEM768-X25519`, draft-ietf-hpke-pq; AES-256-GCM). The construction
   follows the draft; the KEM decapsulation, combiner, and key schedule match
   the draft's published test vectors, but the implementation has not been
   audited and it is not a substitute for an audited library.
2. **Hybrid TLS** — built as an optional `[tls]` listener (see above).
3. **Optional signatures** — ML-DSA (FIPS 204) over audit checkpoints if
   entries must be verifiable by a third party.
4. **Key rotation** — re-encrypt with a new key while keeping old envelopes
   readable during a migration window.

## References

- NIST FIPS 197 (AES), FIPS 203 (ML-KEM), FIPS 204 (ML-DSA)
- NIST SP 800-208 and the post-quantum FAQ on symmetric security levels
- IETF `draft-ietf-tls-ecdhe-mlkem` for the hybrid TLS group
