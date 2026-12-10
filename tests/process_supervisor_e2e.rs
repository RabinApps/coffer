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
    // `proc` is a secret field value that also matches the prefix of every
    // broker-generated process ID. Broker fields must never pass through the
    // redactor, or this value would rewrite the ID and break the lifecycle
    // endpoints for the caller.
    let secret: std::collections::BTreeMap<String, Value> = json!({
        "value": "super-secret-value",
        "username": "alice",
        "id": "proc",
    })
    .as_object()
    .unwrap()
    .iter()
    .map(|(key, value)| (key.clone(), value.clone()))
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
                            }
                        }
                    }
                }
            },
            "other": {
                "token_sha256": hash_token(OTHER_TOKEN),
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
                            }
                        }
                    }
                }
            }
        }
    });

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    config_path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_supervisor_endpoints() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    // Unauthenticated start is refused.
    let unauth = client
        .post(format!("{}/v1/use", broker.base))
        .json(&json!({ "secret": "example", "action": "sleep" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Start a long-lived process as the owning agent.
    let (status, body) = {
        let response = client
            .post(format!("{}/v1/use", broker.base))
            .bearer_auth(AGENT_TOKEN)
            .json(&json!({ "secret": "example", "action": "sleep" }))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    };
    assert_eq!(status, reqwest::StatusCode::OK);
    let process_id = body["result"]["process_id"].as_str().unwrap().to_string();
    assert!(body["result"]["pid"].as_u64().unwrap() > 0);
    // The ID is broker metadata: it keeps its documented shape even though a
    // secret field value matches its prefix.
    assert!(process_id.starts_with("proc-"), "{process_id}");
    assert!(!process_id.contains("[REDACTED]"), "{process_id}");

    // Status and readiness work for the owner.
    let status_response = client
        .get(format!("{}/v1/processes/{}", broker.base, process_id))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(status_response.status(), reqwest::StatusCode::OK);

    let ready_response = client
        .get(format!("{}/v1/processes/{}/ready", broker.base, process_id))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(ready_response.status(), reqwest::StatusCode::OK);
    let ready_body: Value = ready_response.json().await.unwrap();
    assert_eq!(ready_body["ready"], true);

    // Another agent cannot inspect or stop the process.
    let foreign_status = client
        .get(format!("{}/v1/processes/{}", broker.base, process_id))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_status.status(), reqwest::StatusCode::NOT_FOUND);

    let foreign_stop = client
        .post(format!("{}/v1/processes/{}/stop", broker.base, process_id))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(foreign_stop.status(), reqwest::StatusCode::NOT_FOUND);

    // Unauthenticated process requests are refused.
    let unauth_status = client
        .get(format!("{}/v1/processes/{}", broker.base, process_id))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_status.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Restart keeps the process usable.
    let restart_response = client
        .post(format!(
            "{}/v1/processes/{}/restart",
            broker.base, process_id
        ))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(restart_response.status(), reqwest::StatusCode::OK);

    // Stop cleans up.
    let stop_response = client
        .post(format!("{}/v1/processes/{}/stop", broker.base, process_id))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(stop_response.status(), reqwest::StatusCode::OK);

    let after_stop = client
        .get(format!("{}/v1/processes/{}", broker.base, process_id))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(after_stop.status(), reqwest::StatusCode::OK);
    let after_body: Value = after_stop.json().await.unwrap();
    assert_eq!(after_body["process"]["status"], "stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_cleans_up_orphaned_process() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port);
    let mut broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;

    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "example", "action": "sleep" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    let pid = body["result"]["pid"].as_u64().unwrap() as u32;

    // Kill the broker without running its graceful shutdown, leaving an
    // orphaned child and a state file behind.
    broker.child.kill().unwrap();
    let _ = broker.child.wait();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // A new broker run performs orphan cleanup on startup.
    let broker2 = start_broker(&config_path, port).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let still_alive = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("kill -0 {pid} 2>/dev/null"))
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(!still_alive, "orphaned process {pid} is still running");

    drop(broker2);
}
