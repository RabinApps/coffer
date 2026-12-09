use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::process::Child;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

const AGENT_TOKEN: &str = "agent-token";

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
        "value": "super-secret-value",
        "username": "alice",
    })
    .as_object()
    .unwrap()
    .iter()
    .map(|(key, value)| (key.clone(), value.clone()))
    .collect();

    let state = MockState {
        secret: Arc::new(secret),
    };

    let app = axum::Router::new()
        .route(
            "/v1/secret/data/agents/test/example",
            axum::routing::get(kv),
        )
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
async fn start_broker(config_path: &std::path::Path, port: u16) -> Broker {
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
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Broker { child, base };
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer did not become healthy");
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
                "process_limits": {
                    "max_processes": 1,
                    "cpu_seconds": 60,
                    "memory_bytes": 536870912,
                    "startup_timeout_ms": 250
                },
                "secrets": {
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "description": "test secret",
                        "actions": {
                            "sleep": {
                                "type": "exec",
                                "command": ["/bin/sleep", "30"],
                                "timeout": 5,
                                "long_lived": true
                            },
                            "quick": {
                                "type": "exec",
                                "command": ["/bin/true"],
                                "timeout": 5,
                                "long_lived": true
                            }
                        }
                    }
                }
            }
        }
    });

    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_string_pretty(&config).unwrap()).unwrap();
    path
}

#[tokio::test]
async fn per_agent_process_count_limit() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let first = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "sleep" }))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), reqwest::StatusCode::OK);

    let second = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "sleep" }))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), reqwest::StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn startup_timeout_enforced() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "quick" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_GATEWAY);
}
