//! Black-box HTTP e2e tests for coffer-memory duplicate-key behavior.
//!
//! A memory is keyed by (agent, namespace, key). Saving the same key again
//! updates the existing row: the id and created_at stay, the value, kind,
//! tags, and updated_at change. A different namespace is a different row.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-upsert";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16, limits: Option<Value>) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();

    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "trusted_host": true,
        "key_file": key_path,
        "audit_log": dir.join("audit.log"),
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": {
                "token_hash": hash_token(TOKEN),
                "namespaces": ["default", "shared"]
            }
        }
    });
    if let Some(limits) = limits {
        config["limits"] = limits;
    }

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

async fn list(client: &reqwest::Client, base: &str, namespace: &str, query: Option<&str>) -> Value {
    let mut request = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", namespace)]);
    if let Some(query) = query {
        request = request.query(&[("q", query)]);
    }
    request
        .send()
        .await
        .expect("list memories")
        .json()
        .await
        .unwrap()
}

async fn get(client: &reqwest::Client, base: &str, id: &str) -> (reqwest::StatusCode, Value) {
    let response = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("get memory");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn delete(client: &reqwest::Client, base: &str, id: &str) -> reqwest::StatusCode {
    client
        .delete(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("delete memory")
        .status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_key_updates_in_place() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, first) = save(
        &client,
        &base,
        json!({
            "kind": "note",
            "key": "commit",
            "value": { "text": "old value" },
            "tags": ["git"]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{first}");
    let first_id = first["memory"]["id"].as_str().unwrap().to_string();
    let first_created = first["memory"]["created_at"].as_str().unwrap().to_string();

    let (status, second) = save(
        &client,
        &base,
        json!({
            "kind": "preference",
            "key": "commit",
            "value": { "text": "new value" },
            "tags": ["git", "updated"]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{second}");
    assert_eq!(second["memory"]["id"], first_id.as_str());
    assert_eq!(second["memory"]["created_at"], first_created.as_str());
    assert_eq!(second["memory"]["kind"], "preference");
    assert_eq!(second["memory"]["value"]["text"], "new value");
    assert_eq!(second["memory"]["tags"], json!(["git", "updated"]));

    let (status, fetched) = get(&client, &base, &first_id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{fetched}");
    assert_eq!(fetched["memory"]["value"]["text"], "new value");

    let listed = list(&client, &base, "default", None).await;
    assert_eq!(listed["count"], 1, "{listed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_key_in_two_namespaces_creates_two_records() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, in_default) = save(
        &client,
        &base,
        json!({
            "namespace": "default",
            "kind": "note",
            "key": "dup",
            "value": { "text": "default copy" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{in_default}");

    let (status, in_shared) = save(
        &client,
        &base,
        json!({
            "namespace": "shared",
            "kind": "note",
            "key": "dup",
            "value": { "text": "shared copy" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{in_shared}");

    let default_id = in_default["memory"]["id"].as_str().unwrap().to_string();
    let shared_id = in_shared["memory"]["id"].as_str().unwrap().to_string();
    assert_ne!(default_id, shared_id);

    let default_list = list(&client, &base, "default", None).await;
    assert_eq!(default_list["count"], 1, "{default_list}");
    assert_eq!(default_list["memories"][0]["id"], default_id.as_str());

    let shared_list = list(&client, &base, "shared", None).await;
    assert_eq!(shared_list["count"], 1, "{shared_list}");
    assert_eq!(shared_list["memories"][0]["id"], shared_id.as_str());

    // Deleting one copy leaves the other.
    assert_eq!(
        delete(&client, &base, &default_id).await,
        reqwest::StatusCode::OK
    );
    let (status, _) = get(&client, &base, &shared_id).await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_then_recreate_gets_a_new_id() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, first) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "cycle", "value": { "text": "first" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{first}");
    let first_id = first["memory"]["id"].as_str().unwrap().to_string();

    assert_eq!(
        delete(&client, &base, &first_id).await,
        reqwest::StatusCode::OK
    );
    let (status, _) = get(&client, &base, &first_id).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);

    let (status, second) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "cycle", "value": { "text": "second" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{second}");
    let second_id = second["memory"]["id"].as_str().unwrap().to_string();
    assert_ne!(first_id, second_id);

    let listed = list(&client, &base, "default", None).await;
    assert_eq!(listed["count"], 1, "{listed}");
    assert_eq!(listed["memories"][0]["value"]["text"], "second");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_sees_only_the_latest_value() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, first) = save(
        &client,
        &base,
        json!({
            "kind": "note",
            "key": "searchable",
            "value": { "text": "alpha unique-token-one" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{first}");
    let id = first["memory"]["id"].as_str().unwrap().to_string();

    let (status, _) = save(
        &client,
        &base,
        json!({
            "kind": "note",
            "key": "searchable",
            "value": { "text": "beta unique-token-two" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let old = list(&client, &base, "default", Some("unique-token-one")).await;
    assert_eq!(old["count"], 0, "{old}");

    let new = list(&client, &base, "default", Some("unique-token-two")).await;
    assert_eq!(new["count"], 1, "{new}");
    assert_eq!(new["memories"][0]["id"], id.as_str());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_counts_an_update_once_and_frees_on_delete() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(
        dir.path(),
        port,
        Some(json!({ "max_memories_per_agent": 1 })),
    );
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, first) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "first", "value": { "text": "v1" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{first}");

    // Updating the same key does not consume a second slot.
    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "first", "value": { "text": "v2" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, body) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "second", "value": { "text": "v3" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "memory_limit_reached");

    let first_id = first["memory"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        delete(&client, &base, &first_id).await,
        reqwest::StatusCode::OK
    );

    let (status, _) = save(
        &client,
        &base,
        json!({ "kind": "note", "key": "second", "value": { "text": "v4" } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}
