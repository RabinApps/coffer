use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode, Uri},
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

const SECRET_VALUE: &str = "super-secret-value";
const AGENT_TOKEN: &str = "agent-token";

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

async fn echo(uri: Uri, headers: HeaderMap) -> Json<Value> {
    let headers: BTreeMap<String, String> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect();
    Json(json!({
        "path": uri.path_and_query().map(|p| p.as_str()).unwrap_or(""),
        "headers": headers,
    }))
}

async fn redirect() -> impl IntoResponse {
    (
        StatusCode::FOUND,
        [(header::LOCATION, "http://example.com/")],
    )
}

async fn start_mock_openbao() -> SocketAddr {
    let secret: BTreeMap<String, Value> = json!({
        "value": SECRET_VALUE,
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

    let app = Router::new()
        .route("/v1/secret/data/agents/test/example", get(kv))
        .route("/v1/auth/token/renew-self", post(renew))
        .route("/echo", get(echo))
        .route("/redirect", get(redirect))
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

fn write_config(dir: &Path, mock: SocketAddr, broker_port: u16) -> (PathBuf, PathBuf) {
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
                        "account": "alice@example.com",
                        "aliases": ["demo-login"],
                        "tags": ["test"],
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "{{value}}"]
                            },
                            "env": {
                                "type": "exec",
                                "command": ["/usr/bin/env"]
                            },
                            "env_with_secret": {
                                "type": "exec",
                                "command": ["/usr/bin/env"],
                                "timeout": 30,
                                "env": [
                                    {
                                        "name": "APP_TOKEN",
                                        "template": "{{value}}"
                                    }
                                ]
                            },
                            "http": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("http://{mock}/echo"),
                                "headers": {
                                    "Authorization": "Bearer {{value}}",
                                    "X-User": "{{username}}"
                                }
                            },
                            "param": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("http://{mock}/echo?q={{{{param.q}}}}"),
                                "headers": {
                                    "Authorization": "Bearer {{value}}"
                                }
                            },
                            "redirect": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("http://{mock}/redirect"),
                                "headers": {
                                    "Authorization": "Bearer {{value}}"
                                }
                            }
                        }
                    }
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

async fn call(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("call broker");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_end_to_end() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), mock, port);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    // Health is public.
    let health = client
        .get(format!("{}/v1/health", broker.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Listing requires a valid agent token.
    let unauthorized = client
        .get(format!("{}/v1/secrets", broker.base))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let list = client
        .get(format!("{}/v1/secrets", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(list.status(), StatusCode::OK);
    let list: Value = list.json().await.unwrap();
    assert_eq!(list["agent"], "test");
    let actions = list["secrets"][0]["actions"].as_array().unwrap();
    assert!(actions.iter().any(|action| action == "print"));

    // Metadata is available without reading the secret value.
    let meta = client
        .get(format!("{}/v1/secrets/example", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(meta.status(), StatusCode::OK);
    let meta: Value = meta.json().await.unwrap();
    assert_eq!(meta["account"], "alice@example.com");
    assert_eq!(meta["aliases"][0], "demo-login");
    assert!(!meta.to_string().contains(SECRET_VALUE));

    // A failed token is rejected.
    let (status, _) = call(
        &client,
        &broker.base,
        "wrong-token",
        json!({ "secret": "example", "action": "print" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Exec output is redacted.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "example", "action": "print" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["stdout"], "[REDACTED]");

    // The secret is not exposed in the child environment.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "example", "action": "env" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let env = body["result"]["stdout"].as_str().unwrap();
    assert!(!env.contains(SECRET_VALUE));
    // Redaction would hide a leaked value as "[REDACTED]", so also require the
    // child environment to contain only the variables the broker sets itself.
    assert!(
        !env.contains("[REDACTED]"),
        "secret reached the child env: {env}"
    );
    for line in env.lines() {
        assert!(
            line.starts_with("PATH=") || line.starts_with("HOME=") || line.starts_with("LANG="),
            "unexpected variable in child env: {line}"
        );
    }

    // The first-cut exec env entry uses a config-authored, secret-sourced
    // value. It becomes a real environment variable in the child and is readable
    // through /proc and similar mechanisms by the same user or root; Coffer only
    // keeps it out of its own logs and results.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({
            "secret": "example",
            "action": "env_with_secret"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let env = body["result"]["stdout"].as_str().unwrap();
    assert!(
        !env.contains(SECRET_VALUE),
        "raw secret reached the child env"
    );
    // Redaction replaces the secret value in the child's reported environment,
    // so the raw secret must not appear and the entry must be redacted.
    assert!(
        env.lines()
            .any(|line| line.starts_with("APP_TOKEN=[REDACTED]")),
        "secret-sourced env entry was not redacted: {env}"
    );

    // Only the expected variables should be present: the fixed broker variables
    // plus the single config-authored env entry.
    let expected_var_names: Vec<&str> = vec!["PATH", "HOME", "LANG", "APP_TOKEN"];
    for line in env.lines() {
        let name = line.split('=').next().unwrap_or("");
        assert!(
            expected_var_names.contains(&name),
            "unexpected variable in child env: {line}"
        );
    }

    // HTTP actions substitute the secret into headers, and the response is
    // redacted before it reaches the agent.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "example", "action": "http" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let echoed = body["result"]["body"].as_str().unwrap();
    assert!(echoed.contains("Bearer [REDACTED]"));
    assert!(echoed.contains("[REDACTED]"));
    assert!(!echoed.contains(SECRET_VALUE));

    // Parameters are percent-encoded in URLs.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({
            "secret": "example",
            "action": "param",
            "params": { "q": "hello world" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let echoed = body["result"]["body"].as_str().unwrap();
    assert!(echoed.contains("/echo?q=hello%20world"));

    // Redirects are not followed.
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "example", "action": "redirect" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["status"], 302);
    assert_eq!(body["result"]["headers"]["location"], "http://example.com/");

    // Unknown secrets and actions are forbidden.
    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "missing", "action": "print" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({ "secret": "example", "action": "missing" }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Token renewal is authenticated and proxied to OpenBao.
    let renew = client
        .post(format!("{}/v1/token/renew", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(renew.status(), StatusCode::OK);

    // The audit log records usage without any secret material.
    let audit = std::fs::read_to_string(audit_path).unwrap();
    assert!(audit.contains("\"event\":\"use\""));
    assert!(audit.contains("\"secret\":\"example\""));
    assert!(!audit.contains(SECRET_VALUE));
}

#[tokio::test]
#[ignore = "requires a real OpenBao at OPENBAO_ADDR and OPENBAO_TOKEN"]
async fn real_openbao_smoke() {
    let addr = std::env::var("OPENBAO_ADDR").expect("OPENBAO_ADDR");
    let token = std::env::var("OPENBAO_TOKEN").expect("OPENBAO_TOKEN");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .get(format!("{addr}/v1/sys/health"))
        .header("X-Vault-Token", token)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
}
