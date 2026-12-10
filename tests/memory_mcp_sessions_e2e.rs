//! Black-box e2e tests for coffer-memory MCP multi-session and shutdown behavior.
//!
//! Two MCP clients share one `serve` in proxy mode. The shutdown tests use
//! direct mode, because they only need one session.

use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "agent-token-mcp-sessions";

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

fn write_token(dir: &Path) -> PathBuf {
    let path = dir.join("agent.token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

struct Serve(std::process::Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_serve(config_path: &Path, port: u16) -> Serve {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .arg("serve")
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");

    let client = reqwest::Client::new();
    for _ in 0..200 {
        let healthy = client
            .get(format!("http://127.0.0.1:{port}/v1/health"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Serve(child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory serve did not become healthy");
}

type Session = (
    tokio::process::Child,
    tokio::process::ChildStdin,
    tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
);

async fn spawn_direct(config_path: &Path) -> Session {
    spawn_mcp(&[
        "--config",
        config_path.to_str().unwrap(),
        "mcp",
        "--agent",
        "alex",
        "--token",
        TOKEN,
    ])
    .await
}

async fn spawn_proxy(token_path: &Path, upstream: &str) -> Session {
    spawn_mcp(&[
        "--config",
        "/nonexistent/memory.json",
        "mcp",
        "--agent",
        "alex",
        "--token-file",
        token_path.to_str().unwrap(),
        "--upstream",
        upstream,
    ])
    .await
}

async fn spawn_mcp(args: &[&str]) -> Session {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args(args)
        .env("RUST_LOG", "error")
        .env_remove("COFFER_MEMORY_TOKEN")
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

async fn wait_ok(child: &mut tokio::process::Child) {
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("mcp exit timeout")
        .unwrap();
    assert!(status.success(), "mcp exited with {status}");
}

fn revoke(config_path: &Path) {
    let raw = std::fs::read_to_string(config_path).unwrap();
    let mut config: Value = serde_json::from_str(&raw).unwrap();
    config["agents"]["alex"]["token_hash"] = json!(hash_token("revoked-token"));
    std::fs::write(config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_sessions_for_same_agent_work() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let token_path = write_token(dir.path());
    let _serve = start_serve(&config_path, port).await;
    let upstream = format!("http://127.0.0.1:{port}");

    let (mut child_a, mut stdin_a, mut stdout_a) = spawn_proxy(&token_path, &upstream).await;
    let (mut child_b, mut stdin_b, mut stdout_b) = spawn_proxy(&token_path, &upstream).await;

    initialize(&mut stdin_a, &mut stdout_a).await;
    initialize(&mut stdin_b, &mut stdout_b).await;

    for (id, stdin, stdout) in [
        (2, &mut stdin_a, &mut stdout_a),
        (3, &mut stdin_b, &mut stdout_b),
    ] {
        send(
            stdin,
            json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} }),
        )
        .await;
        let resp = read_one(stdout).await.unwrap();
        assert_eq!(resp["id"], id);
        assert!(resp["result"]["tools"].is_array());
    }

    drop(stdin_a);
    drop(stdin_b);
    wait_ok(&mut child_a).await;
    wait_ok(&mut child_b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_agent_closes_both_sessions() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), port);
    let token_path = write_token(dir.path());
    let _serve = start_serve(&config_path, port).await;
    let upstream = format!("http://127.0.0.1:{port}");

    let (mut child_a, mut stdin_a, mut stdout_a) = spawn_proxy(&token_path, &upstream).await;
    let (mut child_b, mut stdin_b, mut stdout_b) = spawn_proxy(&token_path, &upstream).await;

    initialize(&mut stdin_a, &mut stdout_a).await;
    initialize(&mut stdin_b, &mut stdout_b).await;

    revoke(&config_path);

    for (id, stdin, stdout) in [
        (4, &mut stdin_a, &mut stdout_a),
        (5, &mut stdin_b, &mut stdout_b),
    ] {
        send(
            stdin,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
            }),
        )
        .await;
        let resp = read_one(stdout).await.unwrap();
        assert_eq!(resp["id"], id);
        assert_eq!(resp["error"]["code"], -32001);
        assert_eq!(
            resp["error"]["message"],
            "agent authentication failed; session closed"
        );
    }

    wait_ok(&mut child_a).await;
    wait_ok(&mut child_b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_line_at_eof_exits_cleanly() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path(), 0);
    let (mut child, mut stdin, mut stdout) = spawn_direct(&config_path).await;

    // A line with no newline, then EOF. The reader delivers the partial line.
    stdin.write_all(b"{\"jsonrpc\":\"2.0\",").await.unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);

    let resp = read_one(&mut stdout).await.unwrap();
    assert_eq!(resp["error"]["code"], -32700);

    wait_ok(&mut child).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_terminates_process() {
    use std::os::unix::process::ExitStatusExt;

    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path(), 0);
    let (mut child, mut stdin, mut stdout) = spawn_direct(&config_path).await;

    initialize(&mut stdin, &mut stdout).await;

    let pid = child.id().unwrap().to_string();
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("run kill");
    assert!(status.success());

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("mcp did not exit after SIGTERM")
        .unwrap();
    assert_eq!(status.signal(), Some(15));
}
