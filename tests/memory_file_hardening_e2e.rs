//! Local file hardening e2e tests for coffer-memory.
#![cfg(unix)]

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-file-hardening";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(
    dir: &Path,
    port: u16,
    key_file: &Path,
    db_path: &Path,
    audit_path: &Path,
) -> PathBuf {
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": db_path,
        "trusted_host": true,
        "key_file": key_file,
        "audit_log": audit_path,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": {
                "token_hash": hash_token(TOKEN),
                "namespaces": ["default"]
            }
        }
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn run_binary(config_path: &Path) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", "error")
        .output()
        .expect("run coffer-memory")
}

struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_server(config_path: &Path, port: u16) -> Server {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coffer-memory");

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    for _ in 0..200 {
        let healthy = client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Server(child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

async fn save(client: &reqwest::Client, base: &str, key: &str) -> Value {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&json!({
            "kind": "note",
            "key": key,
            "value": { "text": "hardening test" }
        }))
        .send()
        .await
        .expect("save memory");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.json().await.unwrap()
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// ---------- Key file permissions ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_or_world_readable_key_file_is_refused() {
    for mode in [0o644, 0o640, 0o604] {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("memory.key");
        Cipher::generate_key_file(&key_path, false).unwrap();
        set_mode(&key_path, mode);

        let db_path = dir.path().join("memory.db");
        let audit_path = dir.path().join("audit.log");
        let config_path = write_config(dir.path(), free_port(), &key_path, &db_path, &audit_path);

        let output = run_binary(&config_path);
        assert!(!output.status.success(), "mode {mode:o} must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("chmod 600"), "mode {mode:o}: {stderr}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlinked_key_file_still_checks_target_permissions() {
    let dir = TempDir::new().unwrap();
    let key_target = dir.path().join("key.target");
    Cipher::generate_key_file(&key_target, false).unwrap();
    set_mode(&key_target, 0o644);
    let key_link = dir.path().join("memory.key");
    std::os::unix::fs::symlink(&key_target, &key_link).unwrap();

    let db_path = dir.path().join("memory.db");
    let audit_path = dir.path().join("audit.log");
    let config_path = write_config(dir.path(), free_port(), &key_link, &db_path, &audit_path);

    let output = run_binary(&config_path);
    assert!(
        !output.status.success(),
        "unsafe key target must be refused"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("chmod 600"), "{stderr}");
}

// ---------- Config permissions ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_and_world_readable_config_is_accepted() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.path().join("memory.db");
    let audit_path = dir.path().join("audit.log");
    let port = free_port();
    let config_path = write_config(dir.path(), port, &key_path, &db_path, &audit_path);
    // The config holds only hashes and paths, so its mode is not a secret.
    set_mode(&config_path, 0o644);

    let _server = start_server(&config_path, port).await;

    // A readable config is still usable for requests.
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    let response = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
}

// ---------- Created files ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_database_and_audit_are_owner_only() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.path().join("memory.db");
    let audit_path = dir.path().join("audit.log");
    let port = free_port();
    let config_path = write_config(dir.path(), port, &key_path, &db_path, &audit_path);

    let _server = start_server(&config_path, port).await;

    assert_eq!(mode_of(&db_path), 0o600, "database must be owner-only");
    assert_eq!(mode_of(&audit_path), 0o600, "audit log must be owner-only");
}

// ---------- Symlinked files ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlinked_key_database_and_audit_are_followed_safely() {
    let dir = TempDir::new().unwrap();

    let key_target = dir.path().join("key.target");
    Cipher::generate_key_file(&key_target, false).unwrap();
    let key_link = dir.path().join("memory.key");
    std::os::unix::fs::symlink(&key_target, &key_link).unwrap();

    let db_target = dir.path().join("db.target");
    let db_link = dir.path().join("memory.db");
    std::os::unix::fs::symlink(&db_target, &db_link).unwrap();

    let audit_target = dir.path().join("audit.target");
    let audit_link = dir.path().join("audit.log");
    std::os::unix::fs::symlink(&audit_target, &audit_link).unwrap();

    let port = free_port();
    let config_path = write_config(dir.path(), port, &key_link, &db_link, &audit_link);
    let _server = start_server(&config_path, port).await;

    // The service follows the symlinks and writes through them.
    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    let saved = save(&client, &base, "through-links").await;
    assert_eq!(saved["memory"]["key"], "through-links");

    assert!(std::fs::symlink_metadata(&db_link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        mode_of(&db_target),
        0o600,
        "database target must be owner-only"
    );
    assert_eq!(
        mode_of(&audit_target),
        0o600,
        "audit target must be owner-only"
    );
    assert_eq!(
        mode_of(&key_target),
        0o600,
        "key target must stay owner-only"
    );

    let audit = std::fs::read_to_string(&audit_target).unwrap();
    assert!(audit.contains("memory_save"), "{audit}");
}
