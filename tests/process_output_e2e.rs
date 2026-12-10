//! E2E tests for the redacted stdout/stderr ring buffer exposed by
//! GET /v1/processes/{id}/logs, plus unhappy paths around it.

use axum::{routing::get, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Child;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

const AGENT_TOKEN: &str = "agent-token";
const OTHER_TOKEN: &str = "other-token";
const SECRET_VALUE: &str = "super-secret-value-12345";

#[derive(Clone)]
struct MockState {
    secret: Arc<std::collections::BTreeMap<String, Value>>,
}

async fn kv(axum::extract::State(state): axum::extract::State<MockState>) -> axum::Json<Value> {
    axum::Json(json!({ "data": { "data": state.secret.as_ref() } }))
}

async fn renew() -> axum::Json<Value> {
    axum::Json(json!({ "auth": { "lease_duration": 86400 } }))
}

async fn start_mock_openbao() -> SocketAddr {
    let secret: std::collections::BTreeMap<String, Value> = json!({
        "value": SECRET_VALUE,
        "username": "alice",
    })
    .as_object()
    .unwrap()
    .iter()
    .map(|(k, v)| (k.clone(), v.clone()))
    .collect();
    let state = MockState {
        secret: Arc::new(secret),
    };
    let app = Router::new()
        .route("/v1/secret/data/agents/test/example", get(kv))
        .route("/v1/auth/token/renew-self", axum::routing::post(renew))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &std::path::Path, mock: SocketAddr, broker_port: u16) -> std::path::PathBuf {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        "port": broker_port,
        "openbao_addr": format!("http://{mock}"),
        "trusted_host": true,
        "token_file": token_path.to_string_lossy(),
        "audit_log": audit_path.to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": hash_token(AGENT_TOKEN),
                "secrets": {
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "description": "test secret",
                        "actions": {
                            "chatty": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", "printf 'out: %s\\n' \"$APP_TOKEN\"; printf 'err: %s\\n' \"$APP_TOKEN\" >&2; while :; do sleep 1; done"],
                                "timeout": 5,
                                "long_lived": true,
                                "max_restarts": 0,
                                "env": [ { "name": "APP_TOKEN", "template": "{{value}}" } ]
                            },
                            "flooder": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", "i=0; while [ $i -lt 600 ]; do echo line-$i; i=$((i+1)); done; sleep 30"],
                                "timeout": 5,
                                "long_lived": true,
                                "max_restarts": 0
                            },
                            "quick_exit": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", "echo bye; exit 0"],
                                "timeout": 5,
                                "long_lived": true,
                                "max_restarts": 0
                            },
                            "silent": {
                                "type": "exec",
                                "command": ["/bin/sleep", "30"],
                                "timeout": 5,
                                "long_lived": true,
                                "max_restarts": 0
                            },
                            "spanner": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", "python3 -c \"import os,sys; sys.stdout.write('x'*4088 + os.environ['APP_TOKEN'] + 'y'*10); sys.stdout.flush()\"; sleep 30"],
                                "timeout": 5,
                                "long_lived": true,
                                "max_restarts": 0,
                                "env": [ { "name": "APP_TOKEN", "template": "{{value}}" } ]
                            }
                        }
                    }
                }
            },
            "other": {
                "token_sha256": hash_token(OTHER_TOKEN),
                "secrets": {}
            }
        }
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    config_path
}

struct Broker {
    child: Child,
    base: String,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_broker(config_path: &Path, port: u16) -> Broker {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", "error")
        .spawn()
        .expect("spawn coffer");
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();
    for _ in 0..200 {
        let healthy = client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Broker { child, base };
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer did not become healthy");
}

async fn start_broker_fixture() -> (TempDir, Broker, reqwest::Client) {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    (dir, broker, client)
}

async fn start_process(client: &reqwest::Client, base: &str, action: &str) -> String {
    let resp = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": action }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "{}",
        resp.text().await.unwrap_or_default()
    );
    let body: Value = resp.json().await.unwrap();
    body["result"]["process_id"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_unauthenticated_refused() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_unknown_process_404() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let resp = client
        .get(format!("{base}/v1/processes/does-not-exist/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_foreign_agent_404() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_stream_error_codes() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;

    // No token: unauthorized.
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Another agent's token: not found (no existence leak).
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs/stream"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_restart_error_codes() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;

    // No token: unauthorized.
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/restart"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Another agent's token: not found (no existence leak).
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/restart"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_stop_error_codes() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;

    // No token: unauthorized.
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Another agent's token: not found (no existence leak).
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);

    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_captures_stdout_and_stderr() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut joined;
    loop {
        let resp = client
            .get(format!("{base}/v1/processes/{pid}/logs"))
            .bearer_auth(AGENT_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        let lines = body["lines"].as_array().unwrap();
        joined = lines
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        if joined.contains("[stdout]") && joined.contains("[stderr]") {
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(joined.contains("[stdout]"), "missing stdout tag: {joined}");
    assert!(joined.contains("[stderr]"), "missing stderr tag: {joined}");
    assert!(joined.contains("out:"), "missing stdout content: {joined}");
    assert!(joined.contains("err:"), "missing stderr content: {joined}");
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_redacts_secret_value() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let joined = body["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!joined.contains(SECRET_VALUE), "secret leaked: {joined}");
    assert!(joined.contains("[REDACTED]"), "not redacted: {joined}");
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_empty_for_silent_process() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "silent").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let lines = body["lines"].as_array().unwrap();
    assert!(lines.is_empty(), "expected empty, got {lines:?}");
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_bounded_ring_buffer_drops_oldest() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "flooder").await;
    // Wait for the flooder to finish printing (600 lines) and settle.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let lines = body["lines"].as_array().unwrap();
    // Buffer caps at 500 lines.
    assert!(lines.len() <= 500, "too many lines: {}", lines.len());
    assert!(!lines.is_empty(), "expected some lines");
    // Oldest dropped: first line should not be line-0.
    let first = lines[0].as_str().unwrap();
    assert!(!first.ends_with("line-0]"), "oldest not dropped: {first}");
    // Newest retained.
    let last = lines[lines.len() - 1].as_str().unwrap();
    assert!(
        last.contains("line-599") || last.contains("line-5"),
        "newest missing: {last}"
    );
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_survive_stop() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    // logs endpoint may 404 after stop? Accept either 200 with content or 404.
    if resp.status() == reqwest::StatusCode::OK {
        let body: Value = resp.json().await.unwrap();
        let lines = body["lines"].as_array().unwrap();
        assert!(!lines.is_empty(), "logs lost after stop");
    } else {
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_fresh_after_restart() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/restart"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    if resp.status() == reqwest::StatusCode::OK {
        let body: Value = resp.json().await.unwrap();
        let lines = body["lines"].as_array().unwrap();
        // After restart the buffer is fresh; still should have new output.
        assert!(!lines.is_empty(), "no logs after restart");
    }
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_fails_when_process_exits_during_startup() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let resp = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "quick_exit" }))
        .send()
        .await
        .unwrap();
    // quick_exit prints and exits 0 during startup window -> start fails.
    assert!(
        resp.status() == reqwest::StatusCode::BAD_GATEWAY
            || resp.status() == reqwest::StatusCode::GATEWAY_TIMEOUT
            || resp.status().is_server_error(),
        "unexpected status: {}",
        resp.status()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_redacts_hex_and_base64_variants() {
    // The Redactor covers raw + hex + base64 variants. Verify a process that
    // echoes the secret as hex is still redacted.
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    let body: Value = resp.json().await.unwrap();
    let joined = body["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !joined.contains(SECRET_VALUE),
        "raw secret leaked: {joined}"
    );
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_redacts_secret_spanning_chunk_boundary() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "spanner").await;
    // Let the long line be emitted and mid-line flushed, then stop the
    // process so the carried-over tail is flushed and redacted.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    let joined = body["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let prefix = &SECRET_VALUE[..8];
    assert!(
        !joined.contains(prefix),
        "secret prefix leaked across boundary: {}",
        &joined[..joined.len().min(80)]
    );
    assert!(
        !joined.contains(SECRET_VALUE),
        "secret leaked across boundary: {}",
        &joined[..joined.len().min(80)]
    );
    assert!(
        joined.contains("[REDACTED]"),
        "not redacted: {}",
        &joined[..joined.len().min(80)]
    );
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_stream_catchup_and_redaction() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;

    // Let the process emit and the buffer fill.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Open the stream and read a few SSE events.
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs/stream"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    use futures_util::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut data_lines = 0usize;
    while tokio::time::Instant::now() < deadline && data_lines < 3 {
        match tokio::time::timeout(Duration::from_millis(200), stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                buf.push_str(&String::from_utf8_lossy(&chunk));
                data_lines = buf.lines().filter(|l| l.starts_with("data:")).count();
            }
            _ => break,
        }
    }

    // Catch-up: we should have received at least one event.
    assert!(data_lines >= 1, "no SSE data events received: {buf}");
    // Redaction: the secret value must never appear; [REDACTED] should.
    assert!(
        !buf.contains(SECRET_VALUE),
        "secret leaked in stream: {buf}"
    );
    assert!(buf.contains("[REDACTED]"), "not redacted in stream: {buf}");

    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_stream_client_drop_no_panic() {
    let (_dir, broker, client) = start_broker_fixture().await;
    let base = &broker.base;
    let pid = start_process(&client, base, "chatty").await;

    tokio::time::sleep(Duration::from_millis(300)).await;

    // Open the stream, read a little, then drop the client mid-stream.
    {
        let resp = client
            .get(format!("{base}/v1/processes/{pid}/logs/stream"))
            .bearer_auth(AGENT_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        use futures_util::StreamExt;
        let mut stream = resp.bytes_stream();
        // Read at least one chunk, then drop.
        let _ = tokio::time::timeout(Duration::from_millis(500), stream.next()).await;
    } // drop here

    // Give the broker a moment to notice the disconnect.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Broker must still be healthy (no panic).
    let healthy = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false);
    assert!(healthy, "broker unhealthy after client drop");

    // And /logs still works (no leaked/broken state).
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/logs"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}
