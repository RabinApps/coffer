//! Black-box tests for the broker's agent authentication. Each test spawns the
//! real `coffer` binary against a mock OpenBao and checks what an
//! unauthenticated, malformed, or foreign caller can and cannot get.

use axum::{extract::State, routing::get, routing::post, Json, Router};
use reqwest::RequestBuilder;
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

const SECRET_VALUE: &str = "broker-auth-secret-value";
const AGENT_TOKEN: &str = "agent-token";
const OTHER_TOKEN: &str = "other-agent-token";
/// A token no agent holds. Its fragment must never reach the audit log.
const WRONG_TOKEN: &str = "wrong-token-7f3a9c";

#[derive(Clone)]
struct MockState {
    secret: Arc<BTreeMap<String, Value>>,
}

async fn kv(State(state): State<MockState>) -> Json<Value> {
    Json(json!({ "data": { "data": state.secret.as_ref() } }))
}

async fn renew() -> Json<Value> {
    Json(json!({ "auth": { "lease_duration": 86400 } }))
}

async fn start_mock_openbao() -> SocketAddr {
    let secret: BTreeMap<String, Value> = BTreeMap::from([
        ("value".to_string(), json!(SECRET_VALUE)),
        ("username".to_string(), json!("alice")),
    ]);
    let app = Router::new()
        .route("/v1/secret/data/agents/test/example", get(kv))
        .route("/v1/auth/token/renew-self", post(renew))
        .with_state(MockState {
            secret: Arc::new(secret),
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

/// Two agents: `test` may use `example`; `other` is valid but holds no secrets.
fn write_config(dir: &Path, mock: SocketAddr, port: u16) -> (PathBuf, PathBuf) {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.join("audit.log");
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
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "description": "test secret",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "{{value}}"]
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

#[derive(Clone, Copy, Debug)]
enum Credential {
    None,
    /// A Basic credential where a Bearer token is expected.
    Basic,
    /// `Bearer ` with nothing after it.
    EmptyBearer,
    Wrong,
    /// A valid token that belongs to a different agent.
    OtherAgent,
    /// The owning agent's valid token.
    Owner,
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Secrets,
    SecretMeta,
    Use,
    Renew,
}

impl Route {
    const ALL: [Route; 4] = [Route::Secrets, Route::SecretMeta, Route::Use, Route::Renew];
}

fn with_credential(request: RequestBuilder, credential: Credential) -> RequestBuilder {
    match credential {
        Credential::None => request,
        Credential::Basic => request.header("authorization", "Basic dGVzdDp0ZXN0"),
        Credential::EmptyBearer => request.header("authorization", "Bearer "),
        Credential::Wrong => request.bearer_auth(WRONG_TOKEN),
        Credential::OtherAgent => request.bearer_auth(OTHER_TOKEN),
        Credential::Owner => request.bearer_auth(AGENT_TOKEN),
    }
}

async fn send(
    client: &reqwest::Client,
    base: &str,
    route: Route,
    credential: Credential,
) -> (reqwest::StatusCode, String) {
    let request = match route {
        Route::Secrets => client.get(format!("{base}/v1/secrets")),
        Route::SecretMeta => client.get(format!("{base}/v1/secrets/example")),
        Route::Use => client.post(format!("{base}/v1/use")).json(&json!({
            "secret": "example",
            "action": "print"
        })),
        Route::Renew => client.post(format!("{base}/v1/token/renew")),
    };
    let response = with_credential(request, credential)
        .send()
        .await
        .expect("send request");
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

fn read_audit(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_and_foreign_requests_never_return_data() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    for route in Route::ALL {
        for credential in [
            Credential::None,
            Credential::Basic,
            Credential::EmptyBearer,
            Credential::Wrong,
        ] {
            let (status, body) = send(&client, &broker.base, route, credential).await;
            assert_eq!(
                status,
                reqwest::StatusCode::UNAUTHORIZED,
                "{route:?} with {credential:?} must be 401"
            );
            assert!(
                !body.contains(SECRET_VALUE) && !body.contains("\"secrets\""),
                "{route:?} with {credential:?} leaked data: {body}"
            );
        }
    }

    // A valid token for another agent sees only its own, empty, view.
    let (status, body) = send(
        &client,
        &broker.base,
        Route::Secrets,
        Credential::OtherAgent,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let list: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list["agent"], "other");
    assert_eq!(list["secrets"], json!([]), "other agent saw: {body}");

    let (status, body) = send(
        &client,
        &broker.base,
        Route::SecretMeta,
        Credential::OtherAgent,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert!(!body.contains("test secret"), "metadata leaked: {body}");

    let (status, body) = send(&client, &broker.base, Route::Use, Credential::OtherAgent).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert!(!body.contains(SECRET_VALUE), "secret leaked: {body}");

    // The owning agent still works, so the refusals above are not a blanket failure.
    // The same route with the owner's token must succeed, with the value redacted.
    let (status, body) = send(&client, &broker.base, Route::Use, Credential::Owner).await;
    assert_eq!(status, reqwest::StatusCode::OK, "owner refused: {body}");
    assert!(body.contains("\"ok\":true"), "owner result: {body}");
    assert!(
        body.contains("[REDACTED]"),
        "owner result not redacted: {body}"
    );
    assert!(!body.contains(SECRET_VALUE), "secret leaked: {body}");

    let (status, body) = send(&client, &broker.base, Route::Use, Credential::None).await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(!body.contains(SECRET_VALUE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_requests_are_audited_once_without_token() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    let cases = [
        (Credential::None, "missing", "", ""),
        (
            Credential::Basic,
            "malformed",
            "dGVzdDp0ZXN0",
            "dGVzdDp0ZXN0",
        ),
        (Credential::EmptyBearer, "malformed", "", ""),
        (Credential::Wrong, "unknown", WRONG_TOKEN, "7f3a9c"),
    ];

    for (credential, reason, secret_a, secret_b) in cases {
        let before = read_audit(&audit_path).lines().count();
        let (status, _) = send(&client, &broker.base, Route::Use, credential).await;
        assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

        let audit = read_audit(&audit_path);
        let lines: Vec<&str> = audit.lines().collect();
        assert_eq!(
            lines.len(),
            before + 1,
            "{credential:?} must add exactly one audit line"
        );
        let line = lines[before];
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["event"], "refused", "{line}");
        assert_eq!(event["reason"], reason, "{line}");
        assert_eq!(event["route"], "/v1/use", "{line}");
        assert_eq!(event["http_status"], 401, "{line}");
        assert!(
            event["peer"].as_str().unwrap().starts_with("127.0.0.1:"),
            "peer missing: {line}"
        );
        assert!(!line.contains("Bearer"), "header leaked: {line}");
        for fragment in [secret_a, secret_b] {
            if !fragment.is_empty() {
                assert!(!line.contains(fragment), "token fragment leaked: {line}");
            }
        }
    }
}
