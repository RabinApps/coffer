//! Audit failure-path and injection tests for coffer-memory.
//!
//! Each test drives the compiled binary against a real on-disk database and
//! audit log, then reads the log back as JSON lines.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-audit-edge";
const MARKER: &str = "ordinary-note-marker-7f3a";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16, limits: Option<Value>) -> (PathBuf, PathBuf) {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.join("memory.db");
    let audit_path = dir.join("audit.log");

    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": db_path,
        "trusted_host": true,
        "key_file": key_path,
        "audit_log": audit_path,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": {
                "token_hash": hash_token(TOKEN),
                "namespaces": ["default"]
            }
        }
    });
    if let Some(limits) = limits {
        config["limits"] = limits;
    }

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, audit_path)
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
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Server(child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

async fn save(client: &reqwest::Client, base: &str, body: Value) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&body)
        .send()
        .await
        .expect("save memory");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn forget(client: &reqwest::Client, base: &str, id: &str) -> reqwest::StatusCode {
    client
        .delete(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("forget memory")
        .status()
}

/// Read every audit line and assert that each one is a single valid JSON object.
fn read_audit(path: &Path) -> Vec<Value> {
    let contents = std::fs::read_to_string(path).unwrap_or_default();
    contents
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("audit line is not JSON: {error}: {line}"));
            assert!(value.is_object(), "audit line is not an object: {line}");
            value
        })
        .collect()
}

fn audit_verify(config_path: &Path) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .arg("audit")
        .arg("verify")
        .env("RUST_LOG", "error")
        .output()
        .expect("run audit verify");
    assert!(
        output.status.success(),
        "audit verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse audit verify output")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_save_and_failed_forget_are_audited() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let limits = json!({ "max_memories_per_agent": 1 });
    let (config_path, audit_path) = write_config(dir.path(), port, Some(limits));
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "first", "value": { "text": "v1" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // The quota refusal is a refused save: the attempt is logged, the success is not.
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "second", "value": { "text": "v2" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");

    // A forget for an unknown id is refused after its attempt is logged.
    assert_eq!(
        forget(&client, &base, "missing-id").await,
        reqwest::StatusCode::NOT_FOUND
    );

    drop(_server);

    let events = read_audit(&audit_path);
    assert!(
        events.iter().any(|event| {
            event["event"] == "memory_save"
                && event["key"] == "second"
                && event["status"] == "attempt"
        }),
        "refused save attempt not audited: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            event["event"] == "memory_save" && event["key"] == "second" && event["status"] == "ok"
        }),
        "refused save must not be recorded as ok: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event["event"] == "memory_forget"
                && event["id"] == "missing-id"
                && event["status"] == "attempt"
        }),
        "failed forget attempt not audited: {events:?}"
    );
    assert!(
        !events.iter().any(|event| {
            event["event"] == "memory_forget"
                && event["id"] == "missing-id"
                && event["status"] == "ok"
        }),
        "failed forget must not be recorded as ok: {events:?}"
    );

    let verified = audit_verify(&config_path);
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["entries"].as_u64().unwrap() as usize, events.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_values_never_reach_the_audit_log() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // An accepted save records its key, not its value.
    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "note", "value": { "text": MARKER } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // Refused secrets must not reach the log either.
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "bad", "value": { "password": "hunter2" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("hunter2"));

    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "bad", "value": { "text": "ghp_abcdefghijklmnopqrstuvwxyz0123456789" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    drop(_server);

    let contents = std::fs::read_to_string(&audit_path).unwrap_or_default();
    assert!(
        !contents.contains(MARKER),
        "value leaked into audit: {contents}"
    );
    assert!(
        !contents.contains("hunter2"),
        "secret leaked into audit: {contents}"
    );
    assert!(
        !contents.contains("ghp_"),
        "secret leaked into audit: {contents}"
    );

    read_audit(&audit_path);
    assert_eq!(audit_verify(&config_path)["ok"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_metacharacters_in_key_keep_one_valid_line() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let key = "quote\"key\\slash";
    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": key, "value": { "text": "v" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    drop(_server);

    let events = read_audit(&audit_path);
    assert!(
        events.iter().any(|event| {
            event["event"] == "memory_save" && event["status"] == "ok" && event["key"] == key
        }),
        "key was not recorded exactly: {events:?}"
    );
    assert_eq!(audit_verify(&config_path)["ok"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newline_in_key_cannot_forge_an_audit_entry() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let before = read_audit(&audit_path).len();

    // A control character in the key is refused before the audit attempt.
    let (status, _) = save(
        &client,
        &base,
        json!({
            "kind": "note",
            "key": "line1\nline2",
            "value": { "text": "v" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    drop(_server);

    let events = read_audit(&audit_path);
    assert_eq!(
        events.len(),
        before,
        "refused key forged a line: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| { event["key"].as_str().is_some_and(|key| key.contains('\n')) }),
        "newline key reached the audit log: {events:?}"
    );
    assert_eq!(audit_verify(&config_path)["ok"], true);
}
