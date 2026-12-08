use axum::{
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

const AGENT_TOKEN: &str = "agent-token-sec";

#[derive(Clone)]
struct MockState {
    secret: Arc<BTreeMap<String, Value>>,
    // When true, all KV lookups return 500
    fail: bool,
}

async fn kv(State(state): State<MockState>) -> impl IntoResponse {
    if state.fail {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"errors":["boom"]})),
        )
            .into_response();
    }
    Json(json!({ "data": { "data": state.secret.as_ref() } })).into_response()
}

async fn renew_fail() -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"errors":["down"]})),
    )
        .into_response()
}

async fn start_mock_openbao(fail: bool) -> SocketAddr {
    let secret: BTreeMap<String, Value> = json!({
        "value": "super-secret-value",
        "username": "alice",
    })
    .as_object()
    .unwrap()
    .iter()
    .map(|(k, v)| (k.clone(), v.clone()))
    .collect();

    let state = MockState {
        secret: Arc::new(secret),
        fail,
    };
    let app = Router::new()
        .route("/v1/secret/data/agents/test/example", get(kv))
        .route("/v1/auth/token/renew-self", post(renew_fail))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn write_config(dir: &Path, openbao_addr: String, broker_port: u16) -> PathBuf {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        "port": broker_port,
        "openbao_addr": openbao_addr,
        "trusted_host": true,
        "token_file": token_path.to_string_lossy(),
        "audit_log": audit_path.to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": {
                    // sha256 of AGENT_TOKEN
                },
                "secrets": {
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "ok"]
                            }
                        }
                    }
                }
            }
        }
    });
    // compute sha256 of AGENT_TOKEN
    let token_hash = hex::encode(Sha256::digest(AGENT_TOKEN.as_bytes()));
    let mut config = config;
    config["agents"]["test"]["token_sha256"] = json!(token_hash);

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

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_fails_closed_when_openbao_down() {
    // Point at a port with nothing listening.
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), "http://127.0.0.1:1".to_string(), port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "print" }))
        .send()
        .await
        .unwrap();
    // Should be 502 or 500 (fail closed) — must NOT be 200 and must not leak details
    assert!(resp.status().is_server_error());
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    let body_str = body.to_string();
    assert!(!body_str.contains("super-secret-value"));
    assert!(!body_str.contains("openbao-token"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_fails_when_openbao_returns_500() {
    let mock = start_mock_openbao(true).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), format!("http://{mock}"), port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "print" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_server_error());
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    // Must not echo mock error details
    assert!(!body.to_string().contains("boom"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_rejects_oversized_body() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    // point to nowhere; we expect body limit to reject before hitting upstream
    let config_path = write_config(dir.path(), "http://127.0.0.1:1".to_string(), port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    // > 1 MiB
    let big = "a".repeat(1024 * 1024 + 10);
    let resp = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .header("content-type", "application/json")
        .body(format!(
            "{{\"secret\":\"example\",\"action\":\"print\",\"note\":\"{}\"}}",
            big
        ))
        .send()
        .await
        .unwrap();
    // Axum DefaultBodyLimit returns 413
    assert_eq!(resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_renew_failure_is_an_error() {
    // The broker renews its token with POST; the mock must answer that route
    // so the failure path is the one under test.
    let mock = start_mock_openbao(false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), format!("http://{mock}"), port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{}/v1/token/renew", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_server_error());
    let body: Value = resp.json().await.unwrap_or(Value::Null);
    assert!(!body.to_string().contains("openbao-token"));
}
