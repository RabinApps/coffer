//! Unhappy-path and security edge-case tests for coffer-memory.
//!
//! Every test drives the compiled `coffer-memory` binary against a real
//! on-disk database, like `tests/memory_e2e.rs`. Each test uses its own temp
//! dir and port.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-edge";
const OTHER_TOKEN: &str = "other-agent-token-edge";
const SECRET_TEXT: &str = "conventional commits and other context";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16, limits: Option<Value>) -> (PathBuf, PathBuf, PathBuf) {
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
            },
            "other": {
                "token_hash": hash_token(OTHER_TOKEN),
                "namespaces": []
            }
        }
    });
    if let Some(limits) = limits {
        config["limits"] = limits;
    }

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, db_path, audit_path)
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

async fn save(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("save memory");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

// ---------- A. Auth ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_missing_and_malformed() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // Missing header
    let resp = client
        .get(format!("{base}/v1/memories"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Empty bearer
    let resp = client
        .get(format!("{base}/v1/memories"))
        .header("authorization", "Bearer ")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Wrong token
    let resp = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth("not-the-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Malformed scheme
    let resp = client
        .get(format!("{base}/v1/memories"))
        .header("authorization", TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_routes() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    for p in ["/v1/memories", "/v1/whoami"] {
        let resp = client.get(format!("{base}{p}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED, "{p}");
    }
    // path-style get/forget
    let resp = client
        .get(format!("{base}/v1/memories/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let resp = client
        .delete(format!("{base}/v1/memories/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    // POST save
    let resp = client
        .post(format!("{base}/v1/memories"))
        .header("content-type", "application/json")
        .body(r#"{"kind":"note","key":"k","value":{"text":"v"}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
}

// ---------- B. Malformed input ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_json_no_echo() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let body = r#"{"kind":"note","key":"k","value":{"text":"SECRET_TEXT"},"broken"#;
    let resp = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(!text.contains("SECRET_TEXT"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let big = "x".repeat(300 * 1024);
    let body = json!({ "kind": "note", "key": "big", "value": { "text": big } });
    let resp = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_kind_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "nope", "key": "k", "value": { "text": "v" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_ttl_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    for ttl in [0i64, -5, 400_000_000] {
        let (status, body) = save(
            &client,
            &base,
            TOKEN,
            json!({ "kind": "note", "key": format!("t{ttl}"), "value": { "text": "v" }, "ttl_seconds": ttl }),
        )
        .await;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "ttl={ttl} body={body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn value_too_large_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let big = "x".repeat(70 * 1024);
    let (status, _body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "big", "value": { "text": big } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_list_params_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // unknown kind filter
    let resp = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("kind", "nope"), ("namespace", "default")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // missing namespace for agent that requires one
    let resp = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // namespace not allowed
    let resp = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "shared")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
}

// ---------- C. Secret guard ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_value_refused_no_leak() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, audit_path) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "bad", "value": { "password": "hunter2" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("hunter2"));

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "bad", "value": { "text": "ghp_abcdefghijklmnopqrstuvwxyz0123456789" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("ghp_"));

    // audit must not contain the secret either
    let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
    assert!(!audit.contains("hunter2"));
}

// ---------- D. Scoping ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_agent_cannot_read_or_delete() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "mine", "value": { "text": SECRET_TEXT } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let id = body["memory"]["id"].as_str().unwrap().to_string();

    // other agent cannot get
    let resp = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    // other agent cannot delete
    let resp = client
        .delete(format!("{base}/v1/memories/{id}"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    // original still present
    let resp = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_agent_list_empty() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "mine", "value": { "text": "v" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let resp = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(OTHER_TOKEN)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    // other has no memories of its own, so the list is empty.
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["count"], 0);
}

// ---------- E. Encryption at rest ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_at_rest() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, db_path, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "secret-note", "value": { "text": SECRET_TEXT } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // stop server to flush
    drop(_server);
    tokio::time::sleep(Duration::from_millis(200)).await;

    for path in [&db_path, &db_path.with_extension("db-wal")] {
        if let Ok(bytes) = std::fs::read(path) {
            let text = String::from_utf8_lossy(&bytes);
            assert!(
                !text.contains(SECRET_TEXT),
                "plaintext leaked into {}",
                path.display()
            );
        }
    }
}

// ---------- F. Quota ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_enforced() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let limits = json!({ "max_memories_per_agent": 1, "max_value_bytes": 65536 });
    let (config_path, _db, _audit) = write_config(dir.path(), port, Some(limits));
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "first", "value": { "text": "v1" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "second", "value": { "text": "v2" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "memory_limit_reached");
}

// ---------- G. Untrusted host ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_listen_requires_allow_remote() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .arg("--listen")
        .arg(format!("0.0.0.0:{port}"))
        .env("RUST_LOG", "error")
        .output()
        .expect("run serve");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("allow_remote"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_id_not_found() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let resp = client
        .get(format!("{base}/v1/memories/../../etc/passwd"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    // either 404 or 400, never 200
    assert_ne!(resp.status(), reqwest::StatusCode::OK);
}
