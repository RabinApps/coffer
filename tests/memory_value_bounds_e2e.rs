//! Black-box HTTP boundary tests for coffer-memory keys, values, and tags.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-bounds";
const MAX_VALUE_BYTES: usize = 64 * 1024;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "trusted_host": true,
        "key_file": key_path,
        "audit_log": dir.join("audit.log"),
        "crypto": { "algorithm": "aes-256-gcm" },
        "limits": { "max_value_bytes": MAX_VALUE_BYTES, "max_memories_per_agent": 100, "scan_limit": 100 },
        "agents": {
            "alex": {
                "token_hash": hash_token(TOKEN),
                "namespaces": ["default"]
            }
        }
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    config_path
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

fn note(key: impl Into<String>, value: Value) -> Value {
    json!({ "kind": "note", "key": key.into(), "value": value })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn value_at_limit_is_accepted_and_one_byte_over_is_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // A JSON string of n characters serializes to n + 2 bytes with its quotes.
    let at_limit = "x".repeat(MAX_VALUE_BYTES - 2);
    let (status, body) = save(&client, &base, note("at-limit", json!(at_limit))).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    let over_limit = "x".repeat(MAX_VALUE_BYTES - 1);
    let (status, body) = save(&client, &base, note("over-limit", json!(over_limit))).await;
    assert_eq!(status, reqwest::StatusCode::PAYLOAD_TOO_LARGE, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_length_bounds_and_empty_key() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let at_limit = "k".repeat(200);
    let (status, body) = save(&client, &base, note(at_limit, json!("v"))).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["memory"]["key"].as_str().unwrap().len(), 200);

    let over_limit = "k".repeat(201);
    let (status, body) = save(&client, &base, note(over_limit, json!("v"))).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = save(&client, &base, note("", json!("v"))).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tag_count_and_item_length_bounds() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let tags: Vec<String> = (0..32).map(|index| format!("tag{index}")).collect();
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "many-tags", "value": { "text": "v" }, "tags": tags }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["memory"]["tags"].as_array().unwrap().len(), 32);

    let tags: Vec<String> = (0..33).map(|index| format!("tag{index}")).collect();
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "too-many-tags", "value": { "text": "v" }, "tags": tags }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");

    let at_limit = "t".repeat(64);
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "long-tag", "value": { "text": "v" }, "tags": [at_limit] }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    let over_limit = "t".repeat(65);
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "too-long-tag", "value": { "text": "v" }, "tags": [over_limit] }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_tags_are_preserved() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "dup-tags", "value": { "text": "v" }, "tags": ["dup", "dup"] }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["memory"]["tags"], json!(["dup", "dup"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unicode_keys_and_tags_are_accepted() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let key = "café-ключ-🔑";
    let tag = "标签-🏷️";
    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": key, "value": { "text": "v" }, "tags": [tag] }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["memory"]["key"], key);
    assert_eq!(body["memory"]["tags"], json!([tag]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_null_json_value_types_are_accepted() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    for (key, value) in [
        ("string", json!("plain note")),
        ("number", json!(42)),
        ("boolean", json!(true)),
        ("array", json!(["a", "b"])),
        ("object", json!({ "text": "v" })),
    ] {
        let (status, body) = save(&client, &base, note(key, value.clone())).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{key}: {body}");
        assert_eq!(body["memory"]["value"], value, "{key}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn null_value_is_rejected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(&client, &base, note("null", Value::Null)).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
}
