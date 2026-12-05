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
use super::store::{MemoryRecord, MemoryStore, SaveInput};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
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
    let (sk, pk) = hpke::generate_key_pair()?;
    // Without `force` both files are created exclusively, so an existing file
    // is never overwritten, even if it appears after an earlier check.
    write_key_file(
        secret_out,
        &format!("{SK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(sk)),
        force,
        true,
    )?;
    if let Err(error) = write_key_file(
        public_out,
        &format!("{PK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&pk)),
        force,
        false,
    ) {
        // The secret file was created by this call, so remove it rather than
        // leave an unpaired private key behind.
        if !force {
            let _ = std::fs::remove_file(secret_out);
        }
        return Err(error);
    }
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
    let records = list_all_records(store, agent)?;
    let payload = Payload {
        format: "coffer-export".to_string(),
        version: 2,
        agent: agent.to_string(),
        records: records
            .into_iter()
            .map(|r| Record {
                namespace: r.namespace,
                kind: r.kind,
                key: r.key,
                value: r.value,
                tags: r.tags,
            })
            .collect(),
    };
    seal_envelope(&pk, agent, &payload)
}

fn seal_envelope(pk: &[u8], agent: &str, payload: &Payload) -> Result<String> {
    let plaintext = serde_json::to_vec(payload)?;
    let sealed = hpke::seal(pk, INFO, agent.as_bytes(), &plaintext)?;
    Ok(format!(
        "{EXPORT_PREFIX}{}:{}\n",
        URL_SAFE_NO_PAD.encode(&sealed.enc),
        URL_SAFE_NO_PAD.encode(&sealed.ciphertext)
    ))
}

/// Reads every live memory for `agent`, one page at a time.
fn list_all_records(
    store: &MemoryStore,
    agent: &str,
) -> Result<Vec<crate::memory::store::MemoryRecord>> {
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
        records.extend(batch);
        if done {
            break;
        }
        offset += page;
    }
    Ok(records)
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

    // Save is an upsert keyed by (namespace, key), so the agent's current
    // records are snapshotted first. A failed import then undoes exactly what
    // it wrote: new records are forgotten and overwritten ones are restored.
    let originals: HashMap<(String, String), MemoryRecord> = list_all_records(store, agent)?
        .into_iter()
        .map(|r| ((r.namespace.clone(), r.key.clone()), r))
        .collect();
    // (namespace, key, id) for each distinct key written so far.
    let mut written: Vec<(String, String, String)> = Vec::new();

    for record in payload.records {
        let input = SaveInput {
            namespace: record.namespace,
            kind: record.kind,
            key: record.key,
            value: record.value,
            tags: record.tags,
            ttl_seconds: None,
        };
        match store.save(agent, &input) {
            Ok(saved) => {
                let seen = written
                    .iter()
                    .any(|(ns, key, _)| *ns == input.namespace && *key == input.key);
                if !seen {
                    written.push((input.namespace.clone(), input.key.clone(), saved.id));
                }
            }
            Err(error) => {
                let failures = roll_back(store, agent, &written, &originals);
                let error = error.context(format!("import record {:?}", input.key));
                if failures.is_empty() {
                    return Err(error.context(format!(
                        "import aborted; {} earlier record(s) rolled back",
                        written.len()
                    )));
                }
                bail!(
                    "{error:#}; rollback incomplete for {} key(s): {}",
                    failures.len(),
                    failures.join("; ")
                );
            }
        }
    }
    Ok(count)
}

/// Undoes the writes recorded in `written`, newest first. Keys that existed
/// before the import are restored from `originals`; keys it created are
/// forgotten. Returns a description of each undo step that failed.
fn roll_back(
    store: &MemoryStore,
    agent: &str,
    written: &[(String, String, String)],
    originals: &HashMap<(String, String), MemoryRecord>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for (namespace, key, id) in written.iter().rev() {
        let undo = match originals.get(&(namespace.clone(), key.clone())) {
            Some(prior) => restore(store, agent, prior),
            None => store.forget(agent, id).map(|_| ()),
        };
        if let Err(error) = undo {
            failures.push(format!("{key:?}: {error:#}"));
        }
    }
    failures
}

/// Writes a record back exactly as it was, keeping its remaining lifetime.
fn restore(store: &MemoryStore, agent: &str, prior: &MemoryRecord) -> Result<()> {
    let ttl_seconds = match &prior.expires_at {
        Some(at) => {
            let at = DateTime::parse_from_rfc3339(at).context("parse record expiry")?;
            Some((at.with_timezone(&Utc) - Utc::now()).num_seconds().max(1))
        }
        None => None,
    };
    store.save(
        agent,
        &SaveInput {
            namespace: prior.namespace.clone(),
            kind: prior.kind.clone(),
            key: prior.key.clone(),
            value: prior.value.clone(),
            tags: prior.tags.clone(),
            ttl_seconds,
        },
    )?;
    Ok(())
}

/// Writes a key file. Without `force` the file must not exist yet: it is
/// created exclusively and an existing file is reported as an error. With
/// `force` it is overwrite-truncated. Private files are mode 0600.
fn write_key_file(path: &Path, contents: &str, force: bool, private: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    if private {
        set_private_mode(&mut options);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == ErrorKind::AlreadyExists {
            anyhow::anyhow!("key output already exists (pass --force to overwrite)")
        } else {
            anyhow::Error::new(error).context(format!("create key file: {}", path.display()))
        }
    })?;
    if private {
        // A forced overwrite keeps the mode of an existing file, so restrict it.
        restrict_private(&file)
            .with_context(|| format!("restrict private key: {}", path.display()))?;
    }
    file.write_all(contents.as_bytes())
        .with_context(|| format!("write key file: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync key file: {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn set_private_mode(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_mode(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn restrict_private(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_private(_file: &std::fs::File) -> std::io::Result<()> {
    Ok(())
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

    fn record(key: &str, value: serde_json::Value) -> Record {
        Record {
            namespace: "default".to_string(),
            kind: "note".to_string(),
            key: key.to_string(),
            value,
            tags: vec!["ops".to_string()],
        }
    }

    /// Seals a hand-built payload, so a test can include a record that a
    /// source store would never have accepted.
    fn sealed_file(
        dir: &Path,
        rpub: &Path,
        agent: &str,
        records: Vec<Record>,
    ) -> std::path::PathBuf {
        let pk = read_public(rpub).unwrap();
        let payload = Payload {
            format: "coffer-export".to_string(),
            version: 2,
            agent: agent.to_string(),
            records,
        };
        let path = dir.join("bad-export.txt");
        std::fs::write(&path, seal_envelope(&pk, agent, &payload).unwrap()).unwrap();
        path
    }

    #[test]
    fn rejected_record_rolls_back_whole_import() {
        let dir = TempDir::new().unwrap();
        let rkey = dir.path().join("recipient.key");
        let rpub = dir.path().join("recipient.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();
        let export_file = sealed_file(
            dir.path(),
            &rpub,
            "agent-a",
            vec![
                record("db-host", json!({ "text": "staging database host" })),
                // The secrets guard rejects this one.
                record("creds", json!({ "api_key": "abc123" })),
                record("api-note", json!({ "text": "rotate monthly" })),
            ],
        );

        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-a", &rkey, &export_file).is_err());
        assert!(keys_of(&dest, "agent-a").is_empty());
    }

    #[test]
    fn rollback_restores_overwritten_record() {
        let dir = TempDir::new().unwrap();
        let rkey = dir.path().join("recipient.key");
        let rpub = dir.path().join("recipient.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();
        let export_file = sealed_file(
            dir.path(),
            &rpub,
            "agent-a",
            vec![
                record("db-host", json!({ "text": "new value" })),
                record("creds", json!({ "password": "hunter2" })),
            ],
        );

        let dest = store_in(dir.path(), "dest");
        save(&dest, "agent-a", "db-host", "old value");
        assert!(import_agent(&dest, "agent-a", &rkey, &export_file).is_err());
        assert_eq!(
            keys_of(&dest, "agent-a"),
            vec![("db-host".to_string(), json!({ "text": "old value" }))]
        );
    }

    #[test]
    fn force_overwrites_and_refuses_existing_without_force() {
        let dir = TempDir::new().unwrap();
        let rkey = dir.path().join("r.key");
        let rpub = dir.path().join("r.pub");
        generate_recipient_keys(&rkey, &rpub, false).unwrap();
        let before = std::fs::read_to_string(&rpub).unwrap();
        assert!(generate_recipient_keys(&rkey, &rpub, false).is_err());
        assert_eq!(std::fs::read_to_string(&rpub).unwrap(), before);
        generate_recipient_keys(&rkey, &rpub, true).unwrap();
        assert_ne!(std::fs::read_to_string(&rpub).unwrap(), before);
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
