//! Identity consistency for coffer-memory across config changes.
//!
//! The service reads the config file on every request, so removing, renaming,
//! or re-adding an agent takes effect without a restart. These tests check
//! that tokens follow the current config and that stored data stays scoped to
//! the agent name.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const ALEX_TOKEN: &str = "identity-alex-token";
const NEW_ALEX_TOKEN: &str = "identity-alex-token-new";
const BOB_TOKEN: &str = "identity-bob-token";

fn write_atomic(path: &Path, value: &Value) {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn agents() -> Value {
    json!({
        "alex": { "token_hash": hash_token(ALEX_TOKEN), "namespaces": ["default"] },
        "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": ["default"] }
    })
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
        "agents": agents()
    });
    let path = dir.join("config.json");
    write_atomic(&path, &config);
    path
}

fn set_agents(config_path: &Path, agents: Value) {
    let mut config: Value =
        serde_json::from_str(&std::fs::read_to_string(config_path).unwrap()).unwrap();
    config["agents"] = agents;
    write_atomic(config_path, &config);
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

async fn whoami(client: &reqwest::Client, base: &str, token: &str) -> reqwest::StatusCode {
    client
        .get(format!("{base}/v1/whoami"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .status()
}

async fn list(client: &reqwest::Client, base: &str, token: &str) -> (reqwest::StatusCode, Value) {
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn save(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    key: &str,
) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .json(&json!({
            "kind": "note",
            "key": key,
            "value": { "text": "identity test" }
        }))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn get(client: &reqwest::Client, base: &str, token: &str, id: &str) -> reqwest::StatusCode {
    client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_agent_token_is_refused() {
    let dir = TempDir::new().unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    assert_eq!(whoami(&client, &base, ALEX_TOKEN).await, 200);
    let (status, _) = save(&client, &base, ALEX_TOKEN, "alex-note").await;
    assert_eq!(status, 200);

    // Remove alex from the config while the server runs.
    set_agents(
        &config_path,
        json!({ "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": ["default"] } }),
    );

    assert_eq!(whoami(&client, &base, ALEX_TOKEN).await, 401);
    assert_eq!(list(&client, &base, ALEX_TOKEN).await.0, 401);
    assert_eq!(
        save(&client, &base, ALEX_TOKEN, "after-removal").await.0,
        401
    );

    // The remaining agent still works and cannot see the removed agent's data.
    assert_eq!(whoami(&client, &base, BOB_TOKEN).await, 200);
    let (status, body) = list(&client, &base, BOB_TOKEN).await;
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_with_new_token_refuses_old_token() {
    let dir = TempDir::new().unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, ALEX_TOKEN, "alex-note").await;

    // Rename alex to alexander and give the new name a new token.
    set_agents(
        &config_path,
        json!({ "alexander": { "token_hash": hash_token(NEW_ALEX_TOKEN), "namespaces": ["default"] } }),
    );

    assert_eq!(whoami(&client, &base, ALEX_TOKEN).await, 401);
    assert_eq!(list(&client, &base, ALEX_TOKEN).await.0, 401);

    assert_eq!(whoami(&client, &base, NEW_ALEX_TOKEN).await, 200);
    // The renamed identity has no data under the old agent name.
    let (status, body) = list(&client, &base, NEW_ALEX_TOKEN).await;
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);

    // It can store its own data.
    assert_eq!(
        save(&client, &base, NEW_ALEX_TOKEN, "new-note").await.0,
        200
    );
    assert_eq!(list(&client, &base, NEW_ALEX_TOKEN).await.1["count"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_with_same_token_moves_identity() {
    let dir = TempDir::new().unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    save(&client, &base, ALEX_TOKEN, "alex-note").await;

    // Rename the key but keep the token digest.
    set_agents(
        &config_path,
        json!({ "alexander": { "token_hash": hash_token(ALEX_TOKEN), "namespaces": ["default"] } }),
    );

    // The old token still authenticates, but as the new name.
    let response = client
        .get(format!("{base}/v1/whoami"))
        .bearer_auth(ALEX_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["agent"], "alexander");

    // Data stored under the old name is not visible to the moved identity.
    let (status, body) = list(&client, &base, ALEX_TOKEN).await;
    assert_eq!(status, 200);
    assert_eq!(body["count"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readded_agent_with_new_token_keeps_old_data() {
    let dir = TempDir::new().unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config_path = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(&client, &base, ALEX_TOKEN, "alex-note").await;
    assert_eq!(status, 200);
    let id = body["memory"]["id"].as_str().unwrap().to_string();

    // Remove alex, then re-add the same name with a new token.
    set_agents(
        &config_path,
        json!({ "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": ["default"] } }),
    );
    assert_eq!(whoami(&client, &base, ALEX_TOKEN).await, 401);

    set_agents(&config_path, agents_with_new_alex_token());

    assert_eq!(whoami(&client, &base, ALEX_TOKEN).await, 401);
    assert_eq!(whoami(&client, &base, NEW_ALEX_TOKEN).await, 200);

    // The same agent name keeps access to its old data.
    let (status, body) = list(&client, &base, NEW_ALEX_TOKEN).await;
    assert_eq!(status, 200);
    assert_eq!(body["count"], 1);
    assert_eq!(get(&client, &base, NEW_ALEX_TOKEN, &id).await, 200);
}

fn agents_with_new_alex_token() -> Value {
    json!({
        "alex": { "token_hash": hash_token(NEW_ALEX_TOKEN), "namespaces": ["default"] },
        "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": ["default"] }
    })
}

async fn spawn_mcp(
    config_path: &Path,
) -> (
    tokio::process::Child,
    tokio::process::ChildStdin,
    tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
) {
    use tokio::io::AsyncBufReadExt;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .arg("mcp")
        .arg("--agent")
        .arg("alex")
        .arg("--token")
        .arg(ALEX_TOKEN)
        .env("RUST_LOG", "error")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mcp");
    let stdin = child.stdin.take().unwrap();
    let stdout = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    (child, stdin, stdout)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_revocation_closes_session() {
    use tokio::io::AsyncWriteExt;

    let dir = TempDir::new().unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config_path = write_config(dir.path(), port);
    let (mut child, mut stdin, mut stdout) = spawn_mcp(&config_path).await;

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
    let _ = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .unwrap()
        .unwrap();

    // Remove alex from the config, then call a tool.
    set_agents(
        &config_path,
        json!({ "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": ["default"] } }),
    );

    let mut line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
    }))
    .unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();

    let response = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let response: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(response["id"], 2);
    assert_eq!(response["error"]["code"], -32001);

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
}
