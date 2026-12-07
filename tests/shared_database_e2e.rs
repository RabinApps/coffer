//! Two configs pointing at one database must not seal it under two key
//! sources. A database records its key source, and the other source is refused
//! even when the audit logs differ.

use coffer::memory::store::{self, SaveInput};
use coffer::memory::{self, crypto::Cipher};
use serde_json::json;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";

/// Asserts that a result is a refusal and returns its error. `Build` has no
/// `Debug`, so `expect_err` cannot be used on it.
trait Refusal {
    fn refusal(self, why: &str) -> anyhow::Error;
}

impl<T> Refusal for anyhow::Result<T> {
    fn refusal(self, why: &str) -> anyhow::Error {
        match self {
            Ok(_) => panic!("{why}"),
            Err(error) => error,
        }
    }
}

fn token_hash() -> String {
    memory::auth::hash_token("agent-token")
}

/// Writes a memory config under `dir`, with its own audit log file. `key_file`
/// is included only when given.
fn write_config(
    dir: &Path,
    name: &str,
    audit_name: &str,
    trusted_host: bool,
    key_file: Option<&Path>,
) -> PathBuf {
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": 8301,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join(audit_name),
        "trusted_host": trusted_host,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": { "alex": { "token_hash": token_hash(), "namespaces": [] } }
    });
    if let Some(key_file) = key_file {
        config["key_file"] = json!(key_file);
    }
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn note(key: &str, text: &str) -> SaveInput {
    SaveInput {
        namespace: "default".to_string(),
        kind: "note".to_string(),
        key: key.to_string(),
        value: json!({ "text": text }),
        tags: Vec::new(),
        ttl_seconds: None,
    }
}

fn key_source(dir: &Path) -> Option<String> {
    store::meta_get(&dir.join("memory.db"), store::META_KEY_SOURCE).unwrap()
}

#[test]
fn key_file_database_refuses_passphrase_with_a_different_audit_log() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let keyed = write_config(dir.path(), "keyed.json", "audit-a.log", true, Some(&key));
    memory::build(&keyed).unwrap();
    assert_eq!(key_source(dir.path()).as_deref(), Some("key_file"));

    // Different audit log, so the audit lock does not stop this start.
    let passphrase = write_config(dir.path(), "passphrase.json", "audit-b.log", false, None);
    let error = memory::build_with_passphrase(&passphrase, Some(PASSPHRASE))
        .refusal("a passphrase must not claim a key-file database");
    let text = format!("{error:#}");
    assert!(
        text.contains("key_file") || text.contains("key source"),
        "{text}"
    );
    assert_eq!(key_source(dir.path()).as_deref(), Some("key_file"));
    assert!(
        store::meta_get(&dir.path().join("memory.db"), store::META_KDF_SALT)
            .unwrap()
            .is_none(),
        "a refused passphrase start must not write a salt"
    );
}

#[test]
fn passphrase_database_refuses_key_file_with_a_different_audit_log() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let passphrase = write_config(dir.path(), "passphrase.json", "audit-a.log", false, None);
    memory::build_with_passphrase(&passphrase, Some(PASSPHRASE)).unwrap();
    assert_eq!(key_source(dir.path()).as_deref(), Some("passphrase"));

    let keyed = write_config(dir.path(), "keyed.json", "audit-b.log", true, Some(&key));
    let error = memory::build(&keyed).refusal("a key file must not claim a passphrase database");
    let text = format!("{error:#}");
    assert!(
        text.contains("key_file") || text.contains("key source"),
        "{text}"
    );
    assert_eq!(key_source(dir.path()).as_deref(), Some("passphrase"));
}

#[test]
fn key_file_config_is_refused_after_rekey_even_with_another_audit_log() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let keyed = write_config(dir.path(), "keyed.json", "audit-a.log", true, Some(&key));
    memory::build(&keyed).unwrap();
    memory::rekey_to_passphrase(&keyed, PASSPHRASE).unwrap();
    assert_eq!(key_source(dir.path()).as_deref(), Some("passphrase"));

    let other = write_config(dir.path(), "keyed-b.json", "audit-b.log", true, Some(&key));
    let error = memory::build(&other).refusal("the old key file must stay refused after rekey");
    assert!(
        format!("{error:#}").contains("passphrase-protected"),
        "{error:#}"
    );
}

#[test]
fn legacy_key_file_database_without_key_source_still_opens_with_the_key_file() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let keyed = write_config(dir.path(), "keyed.json", "audit.log", true, Some(&key));
    let id = {
        let build = memory::build(&keyed).unwrap();
        build
            .store
            .save("alex", &note("remember", "legacy"))
            .unwrap()
            .id
    };

    // Simulate a database created before key_source existed.
    let db = dir.path().join("memory.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("DELETE FROM coffer_meta WHERE key = 'key_source'", [])
        .unwrap();
    assert_eq!(key_source(dir.path()), None);

    let build = memory::build(&keyed).expect("legacy key-file database must still open");
    let record = build
        .store
        .get("alex", &id)
        .unwrap()
        .expect("memory survives the legacy open");
    assert_eq!(record.value["text"], "legacy");
    drop(build);
    assert_eq!(key_source(dir.path()).as_deref(), Some("key_file"));
}

#[test]
fn legacy_passphrase_database_without_key_source_claims_it_and_refuses_key_file() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let passphrase = write_config(dir.path(), "passphrase.json", "audit.log", false, None);
    memory::build_with_passphrase(&passphrase, Some(PASSPHRASE)).unwrap();

    rusqlite::Connection::open(dir.path().join("memory.db"))
        .unwrap()
        .execute("DELETE FROM coffer_meta WHERE key = 'key_source'", [])
        .unwrap();

    memory::build_with_passphrase(&passphrase, Some(PASSPHRASE))
        .expect("legacy passphrase database must still open");
    assert_eq!(key_source(dir.path()).as_deref(), Some("passphrase"));

    let keyed = write_config(dir.path(), "keyed.json", "audit.log", true, Some(&key));
    let error = memory::build(&keyed).refusal("key file must be refused after the claim");
    assert!(format!("{error:#}").contains("key_file"), "{error:#}");
}

#[test]
fn writer_open_across_rekey_is_refused_on_save() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    // A key-file service keeps running, with its own audit log.
    let running = write_config(dir.path(), "running.json", "audit-a.log", true, Some(&key));
    let writer = memory::build(&running).unwrap();
    writer
        .store
        .save("alex", &note("before", "saved under the key file"))
        .unwrap();

    // Rekey through a config with another audit log, while the writer is still up.
    let rekey = write_config(dir.path(), "rekey.json", "audit-b.log", true, Some(&key));
    memory::rekey_to_passphrase(&rekey, PASSPHRASE).unwrap();

    // The stale writer must not seal a new row under the old key.
    let error = writer
        .store
        .save("alex", &note("after", "must be refused"))
        .expect_err("a writer opened before the rekey must not save");
    assert!(format!("{error:#}").contains("key changed"), "{error:#}");

    // A fresh passphrase service sees only the row written before the rekey.
    let passphrase = write_config(dir.path(), "passphrase.json", "audit-c.log", false, None);
    let fresh = memory::build_with_passphrase(&passphrase, Some(PASSPHRASE)).unwrap();
    let page = fresh
        .store
        .search(
            "alex",
            &store::ListFilter {
                namespace: None,
                kind: None,
                query: None,
                limit: 50,
                offset: 0,
            },
        )
        .unwrap();
    let keys: Vec<&str> = page
        .records
        .iter()
        .map(|record| record.key.as_str())
        .collect();
    assert_eq!(keys, vec!["before"], "the refused write must not be stored");
}

#[test]
fn rekey_between_cipher_choice_and_store_open_is_refused_on_save() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let running = write_config(dir.path(), "running.json", "audit-a.log", true, Some(&key));
    drop(memory::build(&running).unwrap());
    let db = dir.path().join("memory.db");

    // The cipher and its epoch are chosen together, as at startup.
    let epoch = store::meta_claim_key_source(&db, store::KeySource::KeyFile, &[]).unwrap();

    // A rekey commits before the store opens. Its audit log differs.
    let rekey = write_config(dir.path(), "rekey.json", "audit-b.log", true, Some(&key));
    memory::rekey_to_passphrase(&rekey, PASSPHRASE).unwrap();

    // The store is bound to the epoch chosen before the rekey, so it must refuse writes.
    let stale = store::MemoryStore::open_bound(
        &db,
        Cipher::load(&key).unwrap(),
        coffer::memory::config::Limits::default(),
        epoch,
    )
    .unwrap();
    let error = stale
        .save("alex", &note("late", "must be refused"))
        .expect_err("a store bound to the old key epoch must not write");
    assert!(format!("{error:#}").contains("key changed"), "{error:#}");
}
