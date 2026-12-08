//! Passphrase key source for coffer-memory on an untrusted host: the key is
//! derived at startup, never stored, and a key file is refused.

use coffer::memory::config::MemoryConfigStore;
use coffer::memory::store::SaveInput;
use coffer::memory::{self, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";
const MARKER: &str = "plaintext-marker-7f3a9c";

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

/// Writes a memory config under `dir`. `key_file` is included only when given.
fn write_config(dir: &Path, name: &str, trusted_host: bool, key_file: Option<&Path>) -> PathBuf {
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": 8301,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join("audit.log"),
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

/// Rewrites `db_path` in a written config, for paths the helper does not use.
fn set_db_path(config: &Path, db_path: &str) {
    let mut value: Value = serde_json::from_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    value["db_path"] = json!(db_path);
    std::fs::write(config, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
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

#[test]
fn passphrase_round_trips_across_restarts() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);

    let id = {
        let build = memory::build_with_passphrase(&config, Some(PASSPHRASE)).unwrap();
        build
            .store
            .save("alex", &note("remember", MARKER))
            .unwrap()
            .id
    };

    let build = memory::build_with_passphrase(&config, Some(PASSPHRASE)).unwrap();
    let record = build
        .store
        .get("alex", &id)
        .unwrap()
        .expect("memory survives restart");
    assert_eq!(record.value["text"], MARKER);
}

#[test]
fn wrong_passphrase_fails_closed() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);
    memory::build_with_passphrase(&config, Some(PASSPHRASE)).unwrap();

    let error = memory::build_with_passphrase(&config, Some("not the passphrase at all"))
        .refusal("wrong passphrase must not open the database");
    assert!(
        format!("{error:#}").contains("passphrase rejected"),
        "{error:#}"
    );
}

#[test]
fn startup_without_passphrase_is_refused_on_untrusted_host() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);
    let error =
        memory::build_with_passphrase(&config, None).refusal("no key source must be refused");
    assert!(
        format!("{error:#}").contains("--passphrase-stdin"),
        "{error:#}"
    );
}

#[test]
fn short_passphrase_is_refused_at_setup() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);
    let error = memory::build_with_passphrase(&config, Some("short"))
        .refusal("short passphrase must be refused");
    assert!(format!("{error:#}").contains("at least"), "{error:#}");
}

#[test]
fn key_file_is_refused_on_untrusted_host() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let config = write_config(dir.path(), "config.json", false, Some(&key));
    let error = MemoryConfigStore::new(config)
        .get()
        .refusal("key_file must be refused");
    assert!(format!("{error:#}").contains("key_file"), "{error:#}");
}

#[test]
fn database_on_disk_holds_no_plaintext_or_key_material() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);
    {
        let build = memory::build_with_passphrase(&config, Some(PASSPHRASE)).unwrap();
        build.store.save("alex", &note("remember", MARKER)).unwrap();
    }
    for name in ["memory.db", "memory.db-wal"] {
        let path = dir.path().join(name);
        if let Ok(bytes) = std::fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(MARKER),
                "{name} contains the plaintext value"
            );
            assert!(!text.contains(PASSPHRASE), "{name} contains the passphrase");
        }
    }
}

#[test]
fn rekey_moves_a_key_file_database_to_passphrase() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();

    // Trusted-host era: write under the key file.
    let keyed = write_config(dir.path(), "keyed.json", true, Some(&key));
    let id = {
        let build = memory::build(&keyed).unwrap();
        build
            .store
            .save("alex", &note("remember", MARKER))
            .unwrap()
            .id
    };

    let resealed = memory::rekey_to_passphrase(&keyed, PASSPHRASE).unwrap();
    assert_eq!(resealed, 1);

    // Untrusted era: no key file, passphrase only.
    let untrusted = write_config(dir.path(), "untrusted.json", false, None);
    let build = memory::build_with_passphrase(&untrusted, Some(PASSPHRASE)).unwrap();
    let record = build
        .store
        .get("alex", &id)
        .unwrap()
        .expect("value survives rekey");
    let value: Value = record.value;
    assert_eq!(value["text"], MARKER);
}

#[test]
fn key_file_database_refuses_passphrase_without_rekey() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let keyed = write_config(dir.path(), "keyed.json", true, Some(&key));
    memory::build(&keyed)
        .unwrap()
        .store
        .save("alex", &note("remember", MARKER))
        .unwrap();

    let untrusted = write_config(dir.path(), "untrusted.json", false, None);
    let error = memory::build_with_passphrase(&untrusted, Some(PASSPHRASE))
        .refusal("a key-file database must not be opened with a new passphrase");
    assert!(format!("{error:#}").contains("rekey"), "{error:#}");
}

#[test]
fn in_memory_database_with_key_file_is_refused_at_startup() {
    // A `:memory:` database is empty on every new connection, so the
    // key-source claim cannot outlive the call that writes it. Refusing at
    // startup beats starting and failing every save as a key change.
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let config = write_config(dir.path(), "config.json", true, Some(&key));
    set_db_path(&config, ":memory:");

    let error =
        memory::build(&config).refusal("an in-memory database must not open under a key file");
    assert!(format!("{error:#}").contains(":memory:"), "{error:#}");
}

#[test]
fn rekey_twice_is_refused() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let keyed = write_config(dir.path(), "keyed.json", true, Some(&key));
    memory::build(&keyed).unwrap();
    memory::rekey_to_passphrase(&keyed, PASSPHRASE).unwrap();
    let error =
        memory::rekey_to_passphrase(&keyed, PASSPHRASE).refusal("second rekey must be refused");
    assert!(
        format!("{error:#}").contains("already passphrase-protected"),
        "{error:#}"
    );
}

#[test]
fn short_passphrase_cannot_add_a_check_to_a_salt_only_database() {
    // An interrupted older init could leave a salt with no check value. A short
    // passphrase must not be able to complete it.
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "config.json", false, None);
    let db = dir.path().join("memory.db");
    let salt = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 16]);
    coffer::memory::store::meta_put_if_absent(&db, "kdf_salt", &salt).unwrap();

    let error = memory::build_with_passphrase(&config, Some("x"))
        .refusal("a one-character passphrase must be refused");
    assert!(format!("{error:#}").contains("at least"), "{error:#}");
}

#[test]
fn passphrase_is_refused_when_config_names_a_key_file() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let config = write_config(dir.path(), "config.json", true, Some(&key));

    let error = memory::build_with_passphrase(&config, Some(PASSPHRASE))
        .refusal("a passphrase must not be silently ignored when a key file is named");
    assert!(format!("{error:#}").contains("key_file"), "{error:#}");
}

#[test]
fn key_file_config_is_refused_after_passphrase_rekey() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let config = write_config(dir.path(), "config.json", true, Some(&key));
    memory::build(&config).unwrap();
    memory::rekey_to_passphrase(&config, PASSPHRASE).unwrap();

    let error = memory::build(&config)
        .refusal("the old key file must not open a passphrase-protected database");
    assert!(
        format!("{error:#}").contains("passphrase-protected"),
        "{error:#}"
    );
}
