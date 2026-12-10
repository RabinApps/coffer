//! Resource-exhaustion e2e tests for coffer-memory JSON input.
//!
//! These tests send deeply nested, oversized, and over-tagged JSON to a real
//! `coffer-memory` process and to the MCP stdio transport. Every HTTP case
//! checks that the process stays alive and healthy.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "agent-token-json-depth";
const MAX_LINE_BYTES: usize = 256 * 1024;

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.join("memory.db");
    let audit_path = dir.join("audit.log");

    let config = json!({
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

async fn post_raw(client: &reqwest::Client, base: &str, body: String) -> (StatusCode, String) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("send save request");
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

async fn post_json(client: &reqwest::Client, base: &str, body: Value) -> (StatusCode, String) {
    post_raw(client, base, body.to_string()).await
}

async fn assert_alive_and_healthy(server: &mut Server, base: &str) {
    assert!(
        matches!(server.0.try_wait(), Ok(None)),
        "coffer-memory process exited"
    );
    let status = reqwest::get(format!("{base}/v1/health"))
        .await
        .expect("health request")
        .status();
    assert_eq!(status, StatusCode::OK, "health must still answer");
}

async fn spawn_mcp(
    config_path: &Path,
) -> (
    tokio::process::Child,
    tokio::process::ChildStdin,
    tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .arg("mcp")
        .arg("--agent")
        .arg("alex")
        .arg("--token")
        .arg(TOKEN)
        .env("RUST_LOG", "error")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mcp");

    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    (child, stdin, stdout)
}

async fn read_one(
    stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) -> Option<Value> {
    let line = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .ok()?
        .ok()??;
    if line.trim().is_empty() {
        return None;
    }
    Some(serde_json::from_str(&line).unwrap())
}

// ---------- HTTP ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deeply_nested_json_is_rejected_without_crash() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let mut server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let cases = [
        (
            "array nested 10000 deep",
            format!(
                r#"{{"kind":"note","key":"deep-array","value":{}}}"#,
                "[".repeat(10_000) + &"]".repeat(10_000)
            ),
        ),
        (
            "object nested 10000 deep",
            format!(
                r#"{{"kind":"note","key":"deep-object","value":{}1{}}}"#,
                r#"{"a":"#.repeat(10_000),
                "}".repeat(10_000)
            ),
        ),
    ];

    for (label, body) in cases {
        let (status, text) = post_raw(&client, &base, body).await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::PAYLOAD_TOO_LARGE,
            "{label}: {status} {text}"
        );
        assert_alive_and_healthy(&mut server, &base).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_json_array_value_hits_the_value_size_limit() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let mut server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // About 130 KiB of value, under the 256 KiB request-body limit but over
    // the 64 KiB value limit.
    let array: Vec<String> = (0..2_000).map(|_| "a".repeat(64)).collect();
    let (status, text) = post_json(
        &client,
        &base,
        json!({ "kind": "note", "key": "big-array", "value": array }),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert_alive_and_healthy(&mut server, &base).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn too_many_or_too_long_tags_are_refused_cleanly() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let mut server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let many: Vec<String> = (0..33).map(|i| format!("tag-{i}")).collect();
    let (status, text) = post_json(
        &client,
        &base,
        json!({ "kind": "note", "key": "many-tags", "value": { "text": "x" }, "tags": many }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");

    let (status, text) = post_json(
        &client,
        &base,
        json!({
            "kind": "note",
            "key": "long-tag",
            "value": { "text": "x" },
            "tags": ["a".repeat(65)]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");

    assert_alive_and_healthy(&mut server, &base).await;
}

// ---------- MCP ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_oversized_line_is_rejected_and_session_survives() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    let mut big = vec![b'a'; MAX_LINE_BYTES + 1];
    big.push(b'\n');
    stdin.write_all(&big).await.unwrap();
    stdin.flush().await.unwrap();

    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32600);
    assert_eq!(
        resp["error"]["message"],
        "invalid request: line exceeds 256 KiB"
    );

    // The session must still answer a normal request.
    let mut line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1" }
        }
    }))
    .unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["serverInfo"]["name"], "coffer-memory");

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}
