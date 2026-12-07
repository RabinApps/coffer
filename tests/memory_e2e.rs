use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const TOKEN: &str = "agent-token-alex";
const OTHER_TOKEN: &str = "agent-token-other";
const SECRET_TEXT: &str = "conventional commits and other context";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16) -> (PathBuf, PathBuf, PathBuf) {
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
            },
            "other": {
                "token_hash": hash_token(OTHER_TOKEN),
                "namespaces": []
            }
        }
    });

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
            .map(|response| response.status().is_success())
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_http_end_to_end() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, db_path, audit_path) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;

    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // Health advertises the post-quantum posture.
    let health: Value = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["service"], "coffer-memory");
    assert_eq!(health["crypto"]["at_rest"], "aes-256-gcm");
    assert!(health["crypto"].get("post_quantum").is_none());
    assert_eq!(health["crypto"]["at_rest_security_bits_pq"], 128);
    assert_eq!(health["crypto"]["transport"], "http");
    assert_eq!(health["crypto"]["export_kem"], "mlkem768-x25519");

    // Authentication is required.
    let unauthorized = client
        .get(format!("{base}/v1/memories"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Save a plain note.
    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({
            "kind": "note",
            "key": "commit-style",
            "value": { "text": SECRET_TEXT },
            "tags": ["git"]
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let id = body["memory"]["id"].as_str().unwrap().to_string();
    assert_eq!(body["memory"]["namespace"], "default");

    // The value is encrypted at rest.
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

    // Fetch, search, and list.
    let fetched: Value = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched["memory"]["value"]["text"], SECRET_TEXT);

    let found: Value = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("q", "conventional"), ("namespace", "default")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(found["count"], 1);

    // Another agent cannot see the memory.
    let hidden = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(hidden.status(), reqwest::StatusCode::NOT_FOUND);

    // The namespace allowlist is enforced.
    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({
            "namespace": "shared",
            "kind": "note",
            "key": "nope",
            "value": { "text": "not allowed" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // Obvious secrets are rejected with a safe error.
    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({
            "kind": "note",
            "key": "bad",
            "value": { "password": "hunter2" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert!(!body.to_string().contains("hunter2"));

    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({
            "kind": "note",
            "key": "bad",
            "value": { "text": "ghp_abcdefghijklmnopqrstuvwxyz0123456789" }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    // Credential references are the recommended shape.
    let (status, _) = save(
        &client,
        &base,
        TOKEN,
        json!({
            "kind": "credential_ref",
            "key": "github-work",
            "value": {
                "credential": "github",
                "action": "whoami",
                "account": "alex@rabinapps.com",
                "service": "github.com"
            }
        }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // Forgetting is scoped and idempotent enough to return 404 afterwards.
    let deleted = client
        .delete(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), reqwest::StatusCode::OK);
    let gone = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), reqwest::StatusCode::NOT_FOUND);

    // Audit records names and keys but never the value, and is hash-chained.
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("\"event\":\"memory_save\""));
    assert!(audit.contains("\"key\":\"commit-style\""));
    assert!(!audit.contains(SECRET_TEXT));
    let lines: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines[0]["prev"], "genesis");
    for pair in lines.windows(2) {
        assert_eq!(pair[1]["prev"], pair[0]["hash"]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_page_over_three_mib_is_rejected_as_a_client_error() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db_path, _audit_path) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;

    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    // 60 records of 60 KiB assemble into a page above the 3 MiB cap.
    let text = "x".repeat(60 * 1024);
    for index in 0..60 {
        let (status, body) = save(
            &client,
            &base,
            TOKEN,
            json!({
                "kind": "note",
                "key": format!("bulk-{index}"),
                "value": { "text": text }
            }),
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    }

    // The page cap is the caller's problem, so it is a 400 with a safe
    // message, not an internal failure.
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default"), ("limit", "500")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"], "bad_request");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("3 MiB"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_mcp_stdio() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db_path, _audit_path) = write_config(dir.path(), port);

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(&config_path)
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

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    async fn request(
        stdin: &mut tokio::process::ChildStdin,
        stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
        message: Value,
    ) -> Value {
        let mut line = serde_json::to_string(&message).unwrap();
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
        let response = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
            .await
            .expect("mcp response timeout")
            .unwrap()
            .expect("mcp response line");
        serde_json::from_str(&response).unwrap()
    }

    let initialized = request(
        &mut stdin,
        &mut stdout,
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
    assert_eq!(initialized["result"]["serverInfo"]["name"], "coffer-memory");

    // A notification must not produce a response.
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();

    let tools = request(
        &mut stdin,
        &mut stdout,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"memory_save"));
    assert!(names.contains(&"memory_search"));

    let saved = request(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "memory_save",
                "arguments": {
                    "kind": "note",
                    "key": "mcp-note",
                    "value": { "text": "remembered over mcp" }
                }
            }
        }),
    )
    .await;
    assert_eq!(saved["result"]["isError"], false);
    assert!(saved["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("mcp-note"));

    let searched = request(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "memory_search",
                "arguments": { "query": "over mcp", "namespace": "default" }
            }
        }),
    )
    .await;
    assert_eq!(searched["result"]["isError"], false);
    assert!(searched["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("remembered over mcp"));

    let rejected = request(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "memory_save",
                "arguments": {
                    "kind": "note",
                    "key": "bad",
                    "value": { "token": "ghp_abcdefghijklmnopqrstuvwxyz0123456789" }
                }
            }
        }),
    )
    .await;
    assert_eq!(rejected["result"]["isError"], true);

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("mcp exit timeout")
        .unwrap();
    assert!(status.success());
}

/// Spawn `coffer-memory mcp` for agent alex with extra arguments.
fn spawn_mcp(config_path: &Path, extra: &[&str]) -> tokio::process::Child {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .arg("mcp")
        .arg("--agent")
        .arg("alex")
        .args(extra)
        .env("RUST_LOG", "error")
        .env_remove("COFFER_MEMORY_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mcp")
}

async fn read_response(
    stdout: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
) -> Option<Value> {
    let line = tokio::time::timeout(Duration::from_secs(5), stdout.next_line())
        .await
        .expect("mcp response timeout")
        .unwrap()?;
    Some(serde_json::from_str(&line).unwrap())
}

fn write_token_file(dir: &Path, token: &str, mode: u32) -> PathBuf {
    let path = dir.join("agent.token");
    std::fs::write(&path, format!("{token}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = mode;
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_oversized_line_gets_error_and_session_survives() {
    let dir = TempDir::new().unwrap();
    let (config_path, _db, _audit) = write_config(dir.path(), free_port());
    let token_path = write_token_file(dir.path(), TOKEN, 0o600);

    let mut child = spawn_mcp(
        &config_path,
        &["--token-file", token_path.to_str().unwrap()],
    );
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    // 300 KiB on one line, above the 256 KiB cap.
    let mut input = vec![b'a'; 300 * 1024];
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n");
    stdin.write_all(&input).await.unwrap();
    stdin.flush().await.unwrap();

    let rejected = read_response(&mut stdout).await.unwrap();
    assert_eq!(rejected["error"]["code"], -32600);
    assert_eq!(rejected["id"], Value::Null);

    let pong = read_response(&mut stdout).await.unwrap();
    assert_eq!(pong["id"], 7);
    assert_eq!(pong["result"], json!({}));

    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("mcp exit timeout")
        .unwrap();
    assert!(status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_reports_revoked_agent_on_next_call() {
    let dir = TempDir::new().unwrap();
    let (config_path, _db, _audit) = write_config(dir.path(), free_port());
    let token_path = write_token_file(dir.path(), TOKEN, 0o600);

    let mut child = spawn_mcp(
        &config_path,
        &["--token-file", token_path.to_str().unwrap()],
    );
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    let call = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
        })
    );
    stdin.write_all(call.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
    let before = read_response(&mut stdout).await.unwrap();
    assert_eq!(before["result"]["isError"], false);

    // Rotate alex's token hash in the config file. Wait past coarse mtime
    // granularity so the config store notices the change.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut config: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    config["agents"]["alex"]["token_hash"] = json!(hash_token("rotated-token"));
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

    stdin.write_all(call.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
    let after = read_response(&mut stdout).await.unwrap();
    assert_eq!(after["error"]["code"], -32001, "{after}");

    // The session closes after the revocation error.
    assert!(read_response(&mut stdout).await.is_none());
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("mcp exit timeout")
        .unwrap();
    assert!(status.success());
}

#[test]
fn serve_refuses_remote_listen_override_without_allow_remote() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _db, _audit) = write_config(dir.path(), port);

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

#[test]
#[cfg(unix)]
fn mcp_refuses_group_or_world_readable_token_file() {
    let dir = TempDir::new().unwrap();
    let (config_path, _db, _audit) = write_config(dir.path(), free_port());
    let token_path = write_token_file(dir.path(), TOKEN, 0o644);

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(&config_path)
        .arg("mcp")
        .arg("--agent")
        .arg("alex")
        .arg("--token-file")
        .arg(&token_path)
        .env("RUST_LOG", "error")
        .output()
        .expect("run mcp");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("chmod 600"), "{stderr}");
}
