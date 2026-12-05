//! Sealed memory exports to a hybrid post-quantum recipient key.
//!
//! An export carries one agent's memories as plaintext JSON, sealed with
//! HPKE (X25519 + ML-KEM-768 hybrid KEM, AES-256-GCM) to the recipient's
//! public key. The at-rest key never leaves the source machine.
//!
//! File format (single line):
//! `coffer:v2:mlkem768-x25519+aes-256-gcm:<enc>:<ciphertext>`
//! where `<enc>` and `<ciphertext>` are unpadded base64url.
//!
//! The agent name is bound as HPKE associated data and in the payload, so an
//! export for one agent cannot be imported under another.

use super::hpke;
use super::store::{MemoryStore, SaveInput};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const EXPORT_PREFIX: &str = "coffer:v2:mlkem768-x25519+aes-256-gcm:";
const INFO: &[u8] = b"coffer-export-v2";
const SK_PREFIX: &str = "coffer-hpke-sk-v1:";
const PK_PREFIX: &str = "coffer-hpke-pk-v1:";

#[derive(Serialize, Deserialize)]
struct Payload {
    format: String,
    version: u32,
    agent: String,
    records: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    namespace: String,
    kind: String,
    key: String,
    value: serde_json::Value,
    tags: Vec<String>,
}

/// Writes a new hybrid key pair. The secret file is mode 0600 and is never
/// overwritten without `force`; the public file is safe to share.
pub fn generate_recipient_keys(secret_out: &Path, public_out: &Path, force: bool) -> Result<()> {
    if !force && (secret_out.exists() || public_out.exists()) {
        bail!("key output already exists (pass --force to overwrite)");
    }
    let (sk, pk) = hpke::generate_key_pair()?;
    write_private(
        secret_out,
        &format!("{SK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(sk)),
    )?;
    std::fs::write(
        public_out,
        format!("{PK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&pk)),
    )
    .with_context(|| format!("write public key: {}", public_out.display()))?;
    Ok(())
}

fn read_public(path: &Path) -> Result<Vec<u8>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read recipient key: {}", path.display()))?;
    let body = raw
        .trim()
        .strip_prefix(PK_PREFIX)
        .context("recipient key is not a coffer public key")?;
    let pk = URL_SAFE_NO_PAD
        .decode(body)
        .context("decode recipient key")?;
    if pk.len() != hpke::KEM_PK_LEN {
        bail!("recipient key has wrong length");
    }
    Ok(pk)
}

fn read_secret(path: &Path) -> Result<[u8; hpke::KEM_SK_LEN]> {
    check_private(path)?;
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read private key: {}", path.display()))?;
    let body = raw
        .trim()
        .strip_prefix(SK_PREFIX)
        .context("file is not a coffer private key")?;
    let bytes = URL_SAFE_NO_PAD.decode(body).context("decode private key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key has wrong length"))
}

/// Exports every live memory for `agent`, sealed to the recipient public key.
pub fn export_agent(store: &MemoryStore, agent: &str, recipient_public: &Path) -> Result<String> {
    let pk = read_public(recipient_public)?;
    let mut records = Vec::new();
    let page = 200usize;
    let mut offset = 0usize;
    loop {
        let batch = store.list(
            agent,
            &super::store::ListFilter {
                limit: page,
                offset,
                ..Default::default()
            },
        )?;
        let done = batch.len() < page;
        for r in batch {
            records.push(Record {
                namespace: r.namespace,
                kind: r.kind,
                key: r.key,
                value: r.value,
                tags: r.tags,
            });
        }
        if done {
            break;
        }
        offset += page;
    }

    let payload = Payload {
        format: "coffer-export".to_string(),
        version: 2,
        agent: agent.to_string(),
        records,
    };
    let plaintext = serde_json::to_vec(&payload)?;
    let sealed = hpke::seal(&pk, INFO, agent.as_bytes(), &plaintext)?;
    Ok(format!(
        "{EXPORT_PREFIX}{}:{}\n",
        URL_SAFE_NO_PAD.encode(&sealed.enc),
        URL_SAFE_NO_PAD.encode(&sealed.ciphertext)
    ))
}

/// Imports an export into `agent`'s scope. Each record goes through the
/// normal save path, so the secrets guard and AAD v2 still apply. Returns the
/// number of records written.
pub fn import_agent(
    store: &MemoryStore,
    agent: &str,
    secret_path: &Path,
    export_path: &Path,
) -> Result<usize> {
    let sk = read_secret(secret_path)?;
    let raw = std::fs::read_to_string(export_path)
        .with_context(|| format!("read export: {}", export_path.display()))?;
    let body = raw
        .trim()
        .strip_prefix(EXPORT_PREFIX)
        .context("not a coffer v2 export")?;
    let (enc_b64, ct_b64) = body.split_once(':').context("malformed export envelope")?;
    let enc = URL_SAFE_NO_PAD
        .decode(enc_b64)
        .context("decode export enc")?;
    let ct = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .context("decode export ciphertext")?;

    let plaintext = hpke::open(&sk, INFO, agent.as_bytes(), &enc, &ct)?;
    let payload: Payload = serde_json::from_slice(&plaintext).context("parse export payload")?;
    if payload.format != "coffer-export" || payload.version != 2 {
        bail!("unsupported export payload");
    }
    if payload.agent != agent {
        bail!("export belongs to agent {:?}, not {agent:?}", payload.agent);
    }
    let count = payload.records.len();
    for record in payload.records {
        let input = SaveInput {
            namespace: record.namespace,
            kind: record.kind,
            key: record.key,
            value: record.value,
            tags: record.tags,
            ttl_seconds: None,
        };
        store
            .save(agent, &input)
            .with_context(|| format!("import record {:?}", input.key))?;
    }
    Ok(count)
}

#[cfg(unix)]
fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("create private key: {}", path.display()))?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, contents: &str) -> Result<()> {
    std::fs::write(path, contents).with_context(|| format!("write private key: {}", path.display()))
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .with_context(|| format!("stat private key: {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "private key {} must not be accessible to group or others (chmod 600)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::config::Limits;
    use crate::memory::crypto::Cipher;
    use crate::memory::store::ListFilter;
    use serde_json::json;
    use tempfile::TempDir;

    fn store_in(dir: &Path, name: &str) -> MemoryStore {
        let key = dir.join(format!("{name}.key"));
        Cipher::generate_key_file(&key, false).unwrap();
        MemoryStore::open(
            &dir.join(format!("{name}.db")),
            Cipher::load(&key).unwrap(),
            Limits::default(),
        )
        .unwrap()
    }

    fn save(store: &MemoryStore, agent: &str, key: &str, text: &str) {
        store
            .save(
                agent,
                &SaveInput {
                    namespace: "default".to_string(),
                    kind: "note".to_string(),
                    key: key.to_string(),
                    value: json!({ "text": text }),
                    tags: vec!["ops".to_string()],
                    ttl_seconds: None,
                },
            )
            .unwrap();
    }

    fn keys_of(store: &MemoryStore, agent: &str) -> Vec<(String, serde_json::Value)> {
        let mut rows: Vec<_> = store
            .list(
                agent,
                &ListFilter {
                    limit: 100,
                    ..Default::default()
                },
            )
            .unwrap()
            .into_iter()
            .map(|r| (r.key, r.value))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    #[test]
    fn exports_and_imports_between_stores() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        save(
            &source,
            "agent-a",
            "api-note",
            "rotate the API client monthly",
        );

        let rkey = dir.path().join("recipient.key");
        let rpub = dir.path().join("recipient.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();

        let envelope = export_agent(&source, "agent-a", &rpub).unwrap();
        assert!(envelope.starts_with(EXPORT_PREFIX));
        let export_file = dir.path().join("export.txt");
        std::fs::write(&export_file, &envelope).unwrap();

        let dest = store_in(dir.path(), "dest");
        let written = import_agent(&dest, "agent-a", &rkey, &export_file).unwrap();
        assert_eq!(written, 2);
        assert_eq!(keys_of(&dest, "agent-a"), keys_of(&source, "agent-a"));
    }

    #[test]
    fn import_into_another_agent_is_refused() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        let rkey = dir.path().join("recipient.key");
        let rpub = dir.path().join("recipient.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();
        let export_file = dir.path().join("export.txt");
        std::fs::write(
            &export_file,
            export_agent(&source, "agent-a", &rpub).unwrap(),
        )
        .unwrap();

        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-b", &rkey, &export_file).is_err());
        assert!(keys_of(&dest, "agent-b").is_empty());
    }

    #[test]
    fn wrong_recipient_key_is_refused() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        let rpub = dir.path().join("recipient.pub");
        generate_recipient_keys(&dir.path().join("r1.key"), &rpub, false).unwrap();
        let export_file = dir.path().join("export.txt");
        std::fs::write(
            &export_file,
            export_agent(&source, "agent-a", &rpub).unwrap(),
        )
        .unwrap();

        generate_recipient_keys(
            &dir.path().join("r2.key"),
            &dir.path().join("r2.pub"),
            false,
        )
        .unwrap();
        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-a", &dir.path().join("r2.key"), &export_file).is_err());
    }

    #[test]
    fn secret_key_file_must_be_private() {
        let dir = TempDir::new().unwrap();
        let rkey = dir.path().join("r.key");
        let rpub = dir.path().join("r.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&rkey, std::fs::Permissions::from_mode(0o644)).unwrap();
            let store = store_in(dir.path(), "dest");
            let export_file = dir.path().join("e.txt");
            std::fs::write(
                &export_file,
                "coffer:v2:mlkem768-x25519+aes-256-gcm:AA:AA\n",
            )
            .unwrap();
            assert!(import_agent(&store, "a", &rkey, &export_file).is_err());
        }
    }
}
