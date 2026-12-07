---
title: Configuration
description: Every field in Coffer's and Coffer Memory's configuration files.
sidebar:
  order: 1
---

## Coffer

See [`config.example.json`](https://github.com/RabinApps/coffer/blob/main/config.example.json).

| Field | Meaning |
| --- | --- |
| `listen`, `port` | Bind address. Default `127.0.0.1:8300`. |
| `trusted_host` | Default `false`: the host is untrusted. `true` allows `token_file`, plain http on loopback, and `exec` actions. |
| `openbao_addr` | OpenBao API base URL. Must be `https`, except plain http on loopback when `trusted_host` is `true`. |
| `token_file` | Trusted hosts only. Plaintext file with Coffer's OpenBao token. Otherwise pass it with `--openbao-token-stdin`. |
| `audit_log` | Optional JSON-lines audit path. Created with mode `0600`. |
| `agents.<name>.token_sha256` | SHA-256 of the agent's Coffer token. |
| `secrets.<name>.path` | KV v2 path. Must start with `secret/data/agents/`. |
| `secrets.<name>.account` | Non-secret account label for memory. |
| `secrets.<name>.aliases` | Stable alternative names for memory. |
| `secrets.<name>.tags` | Free-form labels. |
| `actions.<name>.type` | `http` or `exec`. See [Actions](/reference/actions/). `exec` needs `trusted_host`, or `allow_on_untrusted_host: true` on the action. |

## Coffer Memory

See [`config.memory.example.json`](https://github.com/RabinApps/coffer/blob/main/config.memory.example.json).

| Field | Meaning |
| --- | --- |
| `listen`, `port` | Bind address. Default `127.0.0.1:8301`. |
| `trusted_host` | Default `false`. `true` allows `key_file`. |
| `db_path` | SQLite database path. Created with mode `0600`. |
| `key_file` | Trusted hosts only. 32-byte key file, created by `coffer-memory keygen`. Otherwise the key comes from a passphrase on stdin (`--passphrase-stdin`). |
| `audit_log` | Optional SHA-512 hash-chained JSON-lines path. |
| `crypto.algorithm` | Must be `aes-256-gcm`. The suite is versioned in every ciphertext. |
| `limits.max_value_bytes` | Maximum serialized value size. Default 64 KiB. |
| `limits.max_memories_per_agent` | Per-agent row cap. Default 10,000. |
| `limits.scan_limit` | Most rows a text search decrypts per request (1 to 100,000). Default 5,000. A search that reaches the limit returns `truncated: true`; matches beyond it are not returned. Raise it for large stores, at the cost of more decryption work per search. |
| `agents.<name>.token_hash` | SHA-512/256 digest of the agent's token. |
| `agents.<name>.namespaces` | Optional allowlist. Empty means all namespaces. |
| `allow_remote` | Must be `true` to bind a non-loopback address. |
