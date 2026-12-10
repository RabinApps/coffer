//! Black-box tests for how the broker's length check is scoped to the fields an
//! action uses. Each test spawns the real `coffer` binary against a mock
//! OpenBao. A short value is refused only when the selected action reads it.
//! Output redaction still covers every field.

use axum::{extract::Path, extract::State, routing::get, routing::post, Json, Router};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::process::Child;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

const LONG_SECRET: &str = "scope-test-long-secret-value";
const AGENT_TOKEN: &str = "scope-agent-token";

#[derive(Clone)]
struct MockState {
    /// Keyed by the secret's name, the last path segment under `agents/test/`.
    secrets: Arc<BTreeMap<String, BTreeMap<String, Value>>>,
}

async fn kv(
    State(state): State<MockState>,
    Path(name): Path<String>,
) -> Result<Json<Value>, axum::http::StatusCode> {
    let data = state
        .secrets
        .get(&name)
        .ok_or(axum::http::StatusCode::NOT_FOUND)?;
    Ok(Json(json!({ "data": { "data": data } })))
}

async fn renew() -> Json<Value> {
    Json(json!({ "auth": { "lease_duration": 86400 } }))
}

fn fixtures() -> BTreeMap<String, BTreeMap<String, Value>> {
    BTreeMap::from([
        (
            // An unused short numeric field next to a long value.
            "numeric".to_string(),
            BTreeMap::from([
                ("value".to_string(), json!(LONG_SECRET)),
                ("pin".to_string(), json!(42)),
            ]),
        ),
        (
            // An unused short container next to a long value.
            "container".to_string(),
            BTreeMap::from([
                ("value".to_string(), json!(LONG_SECRET)),
                ("tags".to_string(), json!(["ab"])),
                ("meta".to_string(), json!({ "k": "v" })),
            ]),
        ),
        (
            // A short string that one action uses.
            "short_text".to_string(),
            BTreeMap::from([
                ("value".to_string(), json!(LONG_SECRET)),
                ("code".to_string(), json!("ab")),
            ]),
        ),
    ])
}

async fn start_mock_openbao() -> SocketAddr {
    let app = Router::new()
        .route("/v1/secret/data/agents/test/{name}", get(kv))
        .route("/v1/auth/token/renew-self", post(renew))
        .with_state(MockState {
            secrets: Arc::new(fixtures()),
        });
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

fn exec_print(template: &str) -> Value {
    json!({
        "type": "exec",
        "command": ["/usr/bin/printf", "%s", template]
    })
}

fn write_config(dir: &FsPath, mock: SocketAddr, port: u16) -> (PathBuf, PathBuf) {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.join("audit.log");
    let secret = |name: &str, actions: Value| {
        json!({
            "path": format!("secret/data/agents/test/{name}"),
            "description": format!("{name} fixture"),
            "actions": actions,
        })
    };
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": format!("http://{mock}"),
        "trusted_host": true,
        "token_file": token_path.to_string_lossy(),
        "audit_log": audit_path.to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": hash_token(AGENT_TOKEN),
                "secrets": {
                    "numeric": secret("numeric", json!({
                        "print_value": exec_print("{{value}}"),
                        "print_pin": exec_print("{{field.pin}}"),
                    })),
                    "container": secret("container", json!({
                        "print_value": exec_print("{{value}}"),
                    })),
                    "short_text": secret("short_text", json!({
                        "print_value": exec_print("{{value}}"),
                        "print_code": exec_print("{{field.code}}"),
                    })),
                }
            }
        }
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, audit_path)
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
async fn start_broker(config_path: &FsPath, port: u16) -> Broker {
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

async fn use_action(
    client: &reqwest::Client,
    base: &str,
    secret: &str,
    action: &str,
) -> (reqwest::StatusCode, String) {
    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": secret, "action": action }))
        .send()
        .await
        .expect("send use request");
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

fn read_audit(path: &FsPath) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_numeric_value_in_used_field_is_refused() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "numeric", "print_pin").await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY, "body: {body}");
    assert!(!body.contains("\"ok\":true"), "body: {body}");
    assert!(!body.contains(LONG_SECRET), "secret leaked: {body}");
    assert!(
        read_audit(&audit_path).contains("secret_too_short"),
        "refusal not audited"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_numeric_value_in_unused_field_does_not_block() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    // `print_value` reads only `value`. The short `pin` is not used.
    let (status, body) = use_action(&client, &broker.base, "numeric", "print_value").await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(body.contains("\"ok\":true"), "body: {body}");
    assert!(body.contains("[REDACTED]"), "result not redacted: {body}");
    assert!(!body.contains(LONG_SECRET), "secret leaked: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_container_value_in_unused_field_does_not_block() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "container", "print_value").await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(body.contains("\"ok\":true"), "body: {body}");
    assert!(!body.contains(LONG_SECRET), "secret leaked: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_string_in_used_field_is_still_refused() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "short_text", "print_code").await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY, "body: {body}");
    assert!(!body.contains("\"ok\":true"), "body: {body}");
    assert!(!body.contains(LONG_SECRET), "secret leaked: {body}");

    // The same secret still works for an action that does not read `code`.
    let (status, body) = use_action(&client, &broker.base, "short_text", "print_value").await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(body.contains("[REDACTED]"), "result not redacted: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_absent_from_audit_log_and_output() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "numeric", "print_value").await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(
        !body.contains(LONG_SECRET),
        "secret leaked in response: {body}"
    );

    let audit = read_audit(&audit_path);
    assert!(
        !audit.contains(LONG_SECRET),
        "secret leaked in audit log: {audit}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_in_output_is_redacted() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "numeric", "print_value").await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    let response: Value = serde_json::from_str(&body).unwrap();
    let stdout = response["result"]["stdout"].as_str().unwrap_or_default();
    assert_eq!(stdout, "[REDACTED]", "stdout not redacted: {body}");
    assert!(!body.contains(LONG_SECRET), "secret leaked: {body}");
}
