//! Unhappy-path e2e tests for the coffer-memory MCP stdio transport.
//!
//! Each test spawns the compiled `coffer-memory mcp` binary in direct mode
//! (no upstream) and drives it over stdin/stdout with JSON-RPC.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "agent-token-mcp-edge";
const MAX_LINE_BYTES: usize = 256 * 1024;

fn write_config(dir: &Path) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.join("memory.db");
    let audit_path = dir.join("audit.log");

    let config = json!({
        "listen": "127.0.0.1",
        "port": 0,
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

async fn send(stdin: &mut tokio::process::ChildStdin, message: Value) {
    let mut line = serde_json::to_string(&message).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
}

async fn send_raw(stdin: &mut tokio::process::ChildStdin, bytes: &[u8]) {
    stdin.write_all(bytes).await.unwrap();
    stdin.flush().await.unwrap();
}

async fn read_one(
    stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) -> Option<Value> {
    let line = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .ok()?
        .ok()??
        .to_string();
    if line.trim().is_empty() {
        return None;
    }
    Some(serde_json::from_str(&line).unwrap())
}

async fn initialize(
    stdin: &mut tokio::process::ChildStdin,
    stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) {
    send(
        stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }
        }),
    )
    .await;
    let resp = read_one(stdout).await.unwrap();
    assert_eq!(resp["result"]["serverInfo"]["name"], "coffer-memory");
}

// ---------- Malformed JSON-RPC ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_json_returns_parse_error() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    send_raw(&mut stdin, b"not json at all\n").await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32700);

    // session still alive
    initialize(&mut stdin, &mut stdout).await;

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_object_json_rejected() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    for body in [
        b"[]\n".as_slice(),
        b"42\n".as_slice(),
        b"\"str\"\n".as_slice(),
        b"null\n".as_slice(),
    ] {
        send_raw(&mut stdin, body).await;
        let resp = read_one(&mut stdout).await.unwrap();
        assert_eq!(resp["error"]["code"], -32600, "{body:?}");
    }

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_method_returns_method_not_found() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "nope/method", "params": {} }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32601);

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_without_id_is_ignored() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    // A tools/call with no id must not produce a response.
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
        }),
    )
    .await;

    // Follow with a ping that does have an id; only its response should arrive.
    send(
        &mut stdin,
        json!({ "jsonrpc": "2.0", "id": 9, "method": "ping" }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["id"], 9);
    assert!(resp.get("result").is_some());

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_null_id_rejected() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": null,
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": {} }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32600);

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

// ---------- Oversized lines ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_line_rejected_session_recovers() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    let mut big = vec![b'a'; MAX_LINE_BYTES + 1];
    big.push(b'\n');
    send_raw(&mut stdin, &big).await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32600);

    // session still alive
    initialize(&mut stdin, &mut stdout).await;

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

// ---------- Revoked tokens ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_token_closes_session() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    // Revoke by rewriting the config with a different token hash.
    let raw = std::fs::read_to_string(&config_path).unwrap();
    let mut config: Value = serde_json::from_str(&raw).unwrap();
    config["agents"]["alex"]["token_hash"] = json!(hash_token("revoked-token"));
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32001);

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

// ---------- Bad tool arguments ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_tool_returns_error_result() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "memory_nope", "arguments": {} }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("unknown tool"), "{text}");

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_bad_arguments_rejected() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    // missing required fields
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "memory_save", "arguments": { "kind": "note" } }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("invalid arguments"), "{text}");

    // secret value refused
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "memory_save",
                "arguments": {
                    "kind": "note",
                    "key": "bad",
                    "value": { "password": "hunter2" }
                }
            }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_forget_and_list_bad_arguments_rejected() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    // memory_get missing id
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "memory_get", "arguments": {} }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("missing required field"), "{text}");

    // memory_forget with non-string id
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "memory_forget", "arguments": { "id": 42 } }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("must be a string"), "{text}");

    // memory_list bad limit
    send(
        &mut stdin,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": { "limit": 0, "namespace": "default" } }
        }),
    )
    .await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("limit must be"), "{text}");

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn invalid_utf8_line_returns_parse_error() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path());
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

    send_raw(&mut stdin, &[0xff, 0xfe, b'\n']).await;
    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32700);

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}
