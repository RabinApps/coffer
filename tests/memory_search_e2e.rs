//! Black-box HTTP e2e tests for coffer-memory search behavior.
//!
//! Each test drives the compiled `coffer-memory` binary against a real
//! on-disk database. Search is a case-insensitive substring match, so `%` and
//! `_` are literal characters, not wildcards.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-search";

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

fn rewrite_port_and_scan_limit(config_path: &Path, port: u16, scan_limit: i64) {
    let raw = std::fs::read_to_string(config_path).unwrap();
    let mut config: Value = serde_json::from_str(&raw).unwrap();
    config["port"] = json!(port);
    config["limits"]["scan_limit"] = json!(scan_limit);
    std::fs::write(config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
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

async fn save(client: &reqwest::Client, base: &str, key: &str, text: &str) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&json!({
            "namespace": "default",
            "kind": "note",
            "key": key,
            "value": { "text": text }
        }))
        .send()
        .await
        .expect("save memory");
    assert_eq!(response.status(), reqwest::StatusCode::OK, "save {key}");
}

async fn list(client: &reqwest::Client, base: &str, params: &[(&str, &str)]) -> Value {
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(params)
        .send()
        .await
        .expect("list memories");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    response.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcards_are_literal() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, "percent", "100% done").await;
    save(&client, &base, "under_score", "plain text").await;
    save(&client, &base, "plain", "nothing special").await;

    // '%' matches only the record that really contains a percent sign.
    let body = list(&client, &base, &[("namespace", "default"), ("q", "%")]).await;
    assert_eq!(body["count"], 1, "{body}");
    assert_eq!(body["memories"][0]["key"], "percent");
    assert_eq!(body["truncated"], false);

    // '_' matches only the record that really contains an underscore.
    let body = list(&client, &base, &[("namespace", "default"), ("q", "_")]).await;
    assert_eq!(body["count"], 1, "{body}");
    assert_eq!(body["memories"][0]["key"], "under_score");
    assert_eq!(body["truncated"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_query_lists_all() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, "one", "first").await;
    save(&client, &base, "two", "second").await;

    let body = list(&client, &base, &[("namespace", "default"), ("q", "")]).await;
    assert_eq!(body["count"], 2, "{body}");
    assert_eq!(body["truncated"], false);

    let body = list(&client, &base, &[("namespace", "default")]).await;
    assert_eq!(body["count"], 2, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_is_case_insensitive() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, "editor", "Vim Keybindings").await;
    save(&client, &base, "other", "unrelated").await;

    for query in ["vim", "VIM", "Vim Key"] {
        let body = list(&client, &base, &[("namespace", "default"), ("q", query)]).await;
        assert_eq!(body["count"], 1, "q={query}: {body}");
        assert_eq!(body["memories"][0]["key"], "editor");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn newest_first_and_paginates() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port, None);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // Timestamps have one-second precision, so space the saves out to make
    // the newest-first order deterministic.
    save(&client, &base, "old", "first").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    save(&client, &base, "mid", "second").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    save(&client, &base, "new", "third").await;

    let first = list(
        &client,
        &base,
        &[("namespace", "default"), ("limit", "2"), ("offset", "0")],
    )
    .await;
    assert_eq!(first["count"], 2, "{first}");
    assert_eq!(first["memories"][0]["key"], "new");
    assert_eq!(first["memories"][1]["key"], "mid");

    let second = list(
        &client,
        &base,
        &[("namespace", "default"), ("limit", "2"), ("offset", "2")],
    )
    .await;
    assert_eq!(second["count"], 1, "{second}");
    assert_eq!(second["memories"][0]["key"], "old");

    let past_end = list(
        &client,
        &base,
        &[("namespace", "default"), ("limit", "2"), ("offset", "10")],
    )
    .await;
    assert_eq!(past_end["count"], 0, "{past_end}");
    assert_eq!(past_end["truncated"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncated_flag_when_scan_limit_reached() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) =
        write_config(dir.path(), port, Some(json!({ "scan_limit": 2 })));
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, "one", "first").await;
    save(&client, &base, "two", "second").await;
    save(&client, &base, "three", "third").await;

    // No record matches, so the query examines only the two rows the limit
    // allows and reports that results may be incomplete.
    let body = list(&client, &base, &[("namespace", "default"), ("q", "zzz")]).await;
    assert_eq!(body["count"], 0, "{body}");
    assert_eq!(body["truncated"], true, "{body}");

    // A plain list has no scan budget, so the same rows are not truncated.
    let body = list(&client, &base, &[("namespace", "default")]).await;
    assert_eq!(body["count"], 3, "{body}");
    assert_eq!(body["truncated"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_limit_hides_a_match_beyond_the_budget() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) =
        write_config(dir.path(), port, Some(json!({ "scan_limit": 2 })));
    let server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // The only match is the oldest row. Sleep once so every filler is newer.
    save(&client, &base, "needle", "the buried reference").await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    save(&client, &base, "filler-a", "filler").await;
    save(&client, &base, "filler-b", "filler").await;
    save(&client, &base, "filler-c", "filler").await;

    let body = list(&client, &base, &[("namespace", "default"), ("q", "buried")]).await;
    assert_eq!(body["count"], 0, "{body}");
    assert_eq!(body["truncated"], true, "{body}");

    // Restart with a wider budget: the same match is now found.
    drop(server);
    let wider_port = free_port();
    rewrite_port_and_scan_limit(&config_path, wider_port, 10);
    let _server = start_server(&config_path, wider_port).await;
    let wider_base = format!("http://127.0.0.1:{wider_port}");

    let body = list(
        &client,
        &wider_base,
        &[("namespace", "default"), ("q", "buried")],
    )
    .await;
    assert_eq!(body["count"], 1, "{body}");
    assert_eq!(body["memories"][0]["key"], "needle");
    assert_eq!(body["truncated"], false);
}
