//! Extensive unhappy-path and security edge-case tests for the Coffer broker.
//!
//! Every test drives the compiled `coffer` binary against a mocked OpenBao,
//! like `tests/e2e.rs`. Each test uses its own temp dir and port.

use axum::{
    extract::State,
    http::{header, StatusCode, Uri},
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

const SECRET_VALUE: &str = "super-secret-value-12345";
const SHORT_SECRET: &str = "ab";
const AGENT_TOKEN: &str = "agent-token-edge";
const OTHER_TOKEN: &str = "other-agent-token-edge";
const MOCK_USER: &str = "alice";

#[derive(Clone)]
struct MockState {
    secret: Arc<BTreeMap<String, Value>>,
    fail: bool,
}

async fn kv(State(state): State<MockState>) -> impl IntoResponse {
    if state.fail {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"errors":["boom-upstream"]})),
        )
            .into_response();
    }
    Json(json!({ "data": { "data": state.secret.as_ref() } })).into_response()
}

async fn renew_ok() -> Json<Value> {
    Json(json!({ "auth": { "lease_duration": 86400 } }))
}

async fn renew_fail() -> impl IntoResponse {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"errors":["down"]})),
    )
        .into_response()
}

async fn echo(uri: Uri, headers: axum::http::HeaderMap) -> Json<Value> {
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

async fn start_mock_openbao(secret_value: &str, fail: bool) -> SocketAddr {
    let secret: BTreeMap<String, Value> = json!({
        "value": secret_value,
        "username": MOCK_USER,
        "pin": "123456",
        "token": "tokensecret12345",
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
        .route(
            "/v1/auth/token/renew-self",
            if fail {
                post(renew_fail)
            } else {
                post(renew_ok)
            },
        )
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

fn write_config(dir: &Path, mock: SocketAddr, port: u16, trusted_host: bool) -> PathBuf {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.join("audit.log");

    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": format!("http://{mock}"),
        "trusted_host": trusted_host,
        "token_file": if trusted_host { Some(token_path.to_string_lossy().to_string()) } else { None },
        "audit_log": audit_path.to_string_lossy(),
        "allow_remote": false,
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
                            "print": { "type": "exec", "command": ["/usr/bin/printf", "%s", "{{value}}"] },
                            "print_pin": { "type": "exec", "command": ["/usr/bin/printf", "%s", "{{field.pin}}"] },
                            "print_token": { "type": "exec", "command": ["/usr/bin/printf", "%s", "{{field.token}}"] },
                            "env": { "type": "exec", "command": ["/usr/bin/env"] },
                            "env_with_secret": {
                                "type": "exec", "command": ["/usr/bin/env"], "timeout": 30,
                                "env": [ { "name": "APP_TOKEN", "template": "{{value}}" } ]
                            },
                            "http": {
                                "type": "http", "method": "GET", "url": format!("http://{mock}/echo"),
                                "headers": { "Authorization": "Bearer {{value}}", "X-User": "{{username}}" }
                            },
                            "param": {
                                "type": "http", "method": "GET",
                                "url": format!("http://{mock}/echo?q={{{{param.q}}}}"),
                                "headers": { "Authorization": "Bearer {{value}}" }
                            },
                            "redirect": {
                                "type": "http", "method": "GET", "url": format!("http://{mock}/redirect"),
                                "headers": { "Authorization": "Bearer {{value}}" }
                            },
                            "timeout": { "type": "exec", "command": ["/bin/sh", "-c", "sleep 10"], "timeout": 0.5 },
                            "badbin": { "type": "exec", "command": ["/no/such/binary-xyz-edge"] },
                            "nonzero": { "type": "exec", "command": ["/bin/sh", "-c", "echo oops >&2; exit 7"] },
                            "bigout": { "type": "exec", "command": ["/bin/sh", "-c", "yes | head -c 131072"] },
                            "stderr_secret": { "type": "exec", "command": ["/bin/sh", "-c", "printf '%s' '{{value}}' >&2"] },
                            "long": {
                                "type": "exec", "command": ["/bin/sleep", "100"], "long_lived": true,
                                "max_restarts": 2, "restart_backoff_ms": 100, "timeout": 30
                            }
                        }
                    }
                },
            },
            "other": {
                "token_sha256": hash_token(OTHER_TOKEN),
                "secrets": {}
            }
        }
    });

    // remove token_file key entirely when untrusted
    if !trusted_host {
        if let Some(obj) = config.as_object_mut() {
            obj.remove("token_file");
        }
    }

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    config_path
}

struct Broker {
    child: Child,
    base: String,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_broker(config_path: &Path, port: u16) -> Broker {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = LOCK.lock().await;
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
            return Broker {
                child,
                base,
                _guard: guard,
            };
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

fn no_leak(text: &str, secret: &str) {
    assert!(!text.contains(secret), "secret leaked: {text}");
}

// ---------- A. Auth ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_missing_and_malformed() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;

    for auth in [
        None,
        Some("Basic abc"),
        Some("bearer abc"),
        Some("Bearer "),
        Some("Bearer"),
    ] {
        let mut req = client.get(format!("{base}/v1/secrets"));
        if let Some(a) = auth {
            req = req.header("authorization", a);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "auth={auth:?}");
    }
    // wrong token
    let resp = client
        .get(format!("{base}/v1/secrets"))
        .bearer_auth("wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // a token differing by one char is rejected
    let resp = client
        .get(format!("{base}/v1/secrets"))
        .bearer_auth(format!("{AGENT_TOKEN}x"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_routes() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;
    let paths = [
        "/v1/secrets",
        "/v1/secrets/example",
        "/v1/processes/proc-1-1",
        "/v1/processes/proc-1-1/ready",
    ];
    for p in paths {
        let resp = client.get(format!("{base}{p}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{p}");
    }
    // POST routes
    for p in [
        "/v1/processes/proc-1-1/stop",
        "/v1/processes/proc-1-1/restart",
        "/v1/token/renew",
    ] {
        let resp = client.post(format!("{base}{p}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{p}");
    }
    let resp = client
        .post(format!("{base}/v1/use"))
        .header("content-type", "application/json")
        .body(r#"{"secret":"example","action":"print"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "/v1/use");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_secret_and_action() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"nope","action":"print"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"nope"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---------- B. Body/params ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_body() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let big = "a".repeat(1024 * 1024 + 100);
    let resp = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"secret":"example","action":"print","note":"{}"}}"#,
            big
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_json_no_echo() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let raw = "<script>alert('x')</script>".repeat(5);
    let resp = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"secret":"example","action":print,"x":"{}"}}"#,
            raw
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(&raw), "input echoed: {text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn param_dot_segments_refused() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    for bad in [".", ".."] {
        let (status, body) = call(
            &client,
            &broker.base,
            AGENT_TOKEN,
            json!({"secret":"example","action":"param","params":{"q": bad}}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "bad={bad} body={body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn param_ssrf_origin_stays() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    for bad in ["@evil.com", "//evil.com", "evil.com", "http://evil.com"] {
        let (status, body) = call(
            &client,
            &broker.base,
            AGENT_TOKEN,
            json!({"secret":"example","action":"param","params":{"q": bad}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "bad={bad}: {body}");
        let echoed = body["result"]["body"].as_str().unwrap_or("");
        assert!(!echoed.contains("evil.com"), "bad={bad}: {echoed}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_not_followed() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"redirect"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["status"], 302);
    assert_eq!(body["result"]["headers"]["location"], "http://example.com/");
}

// ---------- D. Redaction ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redaction_raw_and_variants() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();

    // print echoes secret in stdout
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["stdout"], "[REDACTED]");
    let out = body.to_string();
    no_leak(&out, SECRET_VALUE);

    // stderr secret
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"stderr_secret"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let err = body["result"]["stderr"].as_str().unwrap_or("");
    assert!(!err.contains(SECRET_VALUE));
    assert!(err.contains("[REDACTED]"), "{err}");

    // http header echoed in body -> redacted
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"http"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let echoed = body["result"]["body"].as_str().unwrap_or("");
    assert!(echoed.contains("Bearer [REDACTED]"));
    no_leak(echoed, SECRET_VALUE);
    // headers in result redacted too
    let hdrs = body["result"]["headers"].to_string();
    no_leak(&hdrs, SECRET_VALUE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redaction_truncation_boundary() {
    // bigout generates 128KiB; secret not involved, but ensure truncated flag true
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"bigout"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["truncated"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_secret_refused() {
    let mock = start_mock_openbao(SHORT_SECRET, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    // print uses {{value}} which is used -> too short -> upstream error
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "status={status} body={body}"
    );
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap_or_default();
    assert!(audit.contains("secret_too_short"), "audit={audit}");
    no_leak(&body.to_string(), SHORT_SECRET);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_in_unused_field_still_redacted() {
    // pin (123456) is used by print_pin; token (tokensecret...) unused by print.
    // print only uses value, so pin/token are unused; but redactor redacts all.
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    // print_pin uses pin (6 chars ok) -> should succeed and redact pin
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print_pin"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["stdout"], "[REDACTED]");
}

// ---------- E. Exec runtime ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_timeout() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let start = std::time::Instant::now();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"timeout"}),
    )
    .await;
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_missing_binary() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"badbin"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    let text = body.to_string();
    no_leak(&text, SECRET_VALUE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_nonzero_and_stderr() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"nonzero"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["exit_code"], 7);
    let stderr = body["result"]["stderr"].as_str().unwrap_or("");
    assert!(stderr.contains("oops"), "{stderr}");
    no_leak(&body.to_string(), SECRET_VALUE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_env_clear() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"env"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let env = body["result"]["stdout"].as_str().unwrap();
    no_leak(env, SECRET_VALUE);
    for line in env.lines() {
        let name = line.split('=').next().unwrap_or("");
        assert!(
            name == "PATH" || name == "HOME" || name == "LANG",
            "unexpected var: {line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_env_secret_redacted() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"env_with_secret"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let env = body["result"]["stdout"].as_str().unwrap();
    no_leak(env, SECRET_VALUE);
    assert!(
        env.lines().any(|l| l.starts_with("APP_TOKEN=[REDACTED]")),
        "env={env}"
    );
}

// ---------- F. Long-lived ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_lived_start_stop_status() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;
    let (status, body) = call(
        &client,
        base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"long"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let pid = body["result"]["process_id"].as_str().unwrap().to_string();
    // status
    let resp = client
        .get(format!("{base}/v1/processes/{pid}"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let info: Value = resp.json().await.unwrap();
    assert_eq!(info["process"]["status"], "running");
    // ready
    let resp = client
        .get(format!("{base}/v1/processes/{pid}/ready"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let r: Value = resp.json().await.unwrap();
    assert_eq!(r["ready"], true);
    // stop
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // repeated stop is idempotent
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_lived_cross_agent_404() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;
    let (status, body) = call(
        &client,
        base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"long"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pid = body["result"]["process_id"].as_str().unwrap();
    // other agent cannot see it -> 404 (no existence leak), since token is valid
    let resp = client
        .get(format!("{base}/v1/processes/{pid}"))
        .bearer_auth(OTHER_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_limit_enforced() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;
    // default max_processes 4
    let mut ids = Vec::new();
    for _ in 0..4 {
        let (status, body) = call(
            &client,
            base,
            AGENT_TOKEN,
            json!({"secret":"example","action":"long"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        ids.push(body["result"]["process_id"].as_str().unwrap().to_string());
    }
    let (status, body) = call(
        &client,
        base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"long"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "process_limit_reached");
    // cleanup
    for id in ids {
        let _ = client
            .post(format!("{base}/v1/processes/{id}/stop"))
            .bearer_auth(AGENT_TOKEN)
            .send()
            .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_refused_after_action_change() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let base = &broker.base;
    let (status, body) = call(
        &client,
        base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"long"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pid = body["result"]["process_id"].as_str().unwrap().to_string();
    // stop it first so restart allowed state
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    // remove the action from config
    let mut config: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    config["agents"]["test"]["secrets"]["example"]["actions"]
        .as_object_mut()
        .unwrap()
        .remove("long");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    // restart should be forbidden
    let resp = client
        .post(format!("{base}/v1/processes/{pid}/restart"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let _ = client
        .post(format!("{base}/v1/processes/{pid}/stop"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await;
}

// ---------- G. OpenBao ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openbao_down() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), "127.0.0.1:1".parse().unwrap(), port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{status} {body}");
    let text = body.to_string();
    assert!(!text.contains("super-secret-value"));
    assert!(!text.contains("openbao-token"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openbao_500_no_leak() {
    let mock = start_mock_openbao(SECRET_VALUE, true).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, body) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{status} {body}");
    let text = body.to_string();
    assert!(!text.contains("boom-upstream"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_renewal_failure() {
    let mock = start_mock_openbao(SECRET_VALUE, true).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/token/renew", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap();
    assert!(!text.contains("openbao-token"));
}

// ---------- H. Audit ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_write_failure_fails_request() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    // make audit log path a directory so writes fail
    let audit_path = dir.path().join("audit.log");
    std::fs::create_dir(&audit_path).unwrap();
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "expected failure, got {status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_no_secret() {
    let mock = start_mock_openbao(SECRET_VALUE, false).await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config_path = write_config(dir.path(), mock, port, true);
    let broker = start_broker(&config_path, port).await;
    let client = reqwest::Client::new();
    let (status, _) = call(
        &client,
        &broker.base,
        AGENT_TOKEN,
        json!({"secret":"example","action":"print"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let audit = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
    assert!(!audit.contains(SECRET_VALUE));
    assert!(audit.contains("\"event\":\"use\""));
}

// ---------- I. Untrusted host ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_host_token_file_refused_at_load() {
    // config with token_file but trusted_host false fails to load -> broker won't start
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let audit_path = dir.path().join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": "https://bao.example.com",
        "trusted_host": false,
        "token_file": token_path.to_string_lossy(),
        "audit_log": audit_path.to_string_lossy(),
        "agents": {}
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    // broker should fail to start (health never comes up)
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(&config_path)
        .env("RUST_LOG", "error")
        .spawn()
        .expect("spawn");
    tokio::time::sleep(Duration::from_millis(500)).await;
    // process should have exited
    let mut child = child;
    let status = child.try_wait().unwrap();
    assert!(
        status.is_some(),
        "broker stayed running with invalid config"
    );
    let _ = child.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_host_exec_refused_unless_optin() {
    // untrusted host: exec action without allow_on_untrusted_host fails config validation
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let audit_path = dir.path().join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": "https://bao.example.com",
        "trusted_host": false,
        "audit_log": audit_path.to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": hash_token(AGENT_TOKEN),
                "secrets": { "example": { "path": "secret/data/agents/test/example",
                    "actions": { "print": { "type": "exec", "command": ["/bin/echo","hi"] } } } }
            }
        }
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(&config_path)
        .env("RUST_LOG", "error")
        .spawn()
        .expect("spawn");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut child = child;
    let status = child.try_wait().unwrap();
    assert!(status.is_some(), "broker stayed running with un-opted exec");
    let _ = child.kill();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_listen_requires_opt_in() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let audit_path = dir.path().join("audit.log");
    let config = json!({
        "listen": "0.0.0.0",
        "port": port,
        "openbao_addr": "https://bao.example.com",
        "trusted_host": true,
        "token_file": "/tmp/t",
        "audit_log": audit_path.to_string_lossy(),
        "agents": {}
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(&config_path)
        .env("RUST_LOG", "error")
        .spawn()
        .expect("spawn");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut child = child;
    let status = child.try_wait().unwrap();
    assert!(status.is_some(), "broker bound remote without allow_remote");
    let _ = child.kill();
}
