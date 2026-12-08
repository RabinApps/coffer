//! Broker limits, timeouts, redaction and audit behaviour, against a mock
//! OpenBao. Every timeout in this file is one second, so the suite stays fast
//! and deterministic.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path as FsPath, PathBuf};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;

const SECRET_VALUE: &str = "super-secret-value";
const AGENT_TOKEN: &str = "agent-token-limits";
const MALFORMED_MARKER: &str = "MALFORMED-MARKER";
/// Matches MAX_BODY in src/actions.rs.
const MAX_BODY: usize = 64 * 1024;

#[derive(Clone)]
struct Mock {
    /// Address of the second origin, the target of the OpenBao redirect.
    capture: std::net::SocketAddr,
}

#[derive(Clone)]
struct Capture {
    hits: Arc<Mutex<Vec<String>>>,
}

async fn kv(Path(name): Path<String>, State(mock): State<Mock>) -> Response {
    let fields = match name.as_str() {
        "example" => json!({ "value": SECRET_VALUE, "username": "alice" }),
        "bulk" => json!({ "value": "y".repeat(512 * 1024) }),
        "partial" => json!({ "username": "alice" }),
        "malformed" => {
            return (StatusCode::OK, format!("not-json {MALFORMED_MARKER}")).into_response();
        }
        "redirect" => {
            let location = format!("http://{}/capture", mock.capture);
            return (StatusCode::FOUND, [(header::LOCATION, location)]).into_response();
        }
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    Json(json!({ "data": { "data": fields } })).into_response()
}

async fn slow() -> &'static str {
    tokio::time::sleep(Duration::from_secs(5)).await;
    "late"
}

async fn big() -> String {
    "x".repeat(200 * 1024)
}

async fn status_500() -> impl IntoResponse {
    (StatusCode::INTERNAL_SERVER_ERROR, "boom-upstream")
}

async fn capture(State(capture): State<Capture>, headers: HeaderMap) -> &'static str {
    let dump: Vec<String> = headers
        .iter()
        .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap_or("")))
        .collect();
    capture.hits.lock().unwrap().push(dump.join("\n"));
    "captured"
}

/// Starts the second origin and the mock OpenBao. Returns the OpenBao address
/// and the list of requests the second origin received.
async fn start_mocks() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let hits = Arc::new(Mutex::new(Vec::new()));

    let capture_app = Router::new()
        .route("/capture", get(capture).post(capture))
        .with_state(Capture { hits: hits.clone() });
    let capture_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let capture_addr = capture_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(capture_listener, capture_app).await.unwrap();
    });

    let app = Router::new()
        .route("/v1/secret/data/agents/test/{name}", get(kv))
        .route("/slow", get(slow))
        .route("/big", get(big))
        .route("/status500", get(status_500))
        .with_state(Mock {
            capture: capture_addr,
        });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, hits)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Paths the actions write to, so each test can check side effects.
struct Paths {
    pid_file: PathBuf,
    marker: PathBuf,
}

fn write_config(
    dir: &FsPath,
    mock: std::net::SocketAddr,
    port: u16,
    audit: &FsPath,
) -> (PathBuf, Paths) {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let paths = Paths {
        pid_file: dir.join("child.pid"),
        marker: dir.join("marker"),
    };
    let base = format!("http://{mock}");
    let pid_file = paths.pid_file.display().to_string();
    let marker = paths.marker.display().to_string();

    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": base,
        "trusted_host": true,
        "token_file": token_path.to_string_lossy(),
        "audit_log": audit.to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": hash_token(AGENT_TOKEN),
                "secrets": {
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "{{value}}"],
                                "timeout": 5
                            },
                            "sleep": {
                                "type": "exec",
                                "command": ["/bin/sleep", "30"],
                                "timeout": 1
                            },
                            "pid_sleep": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", format!("echo $$ > {pid_file}; exec /bin/sleep 30")],
                                "timeout": 1
                            },
                            "secret_arg_timeout": {
                                "type": "exec",
                                "command": ["/bin/sh", "-c", "exec /bin/sleep 30", "{{value}}"],
                                "timeout": 1
                            },
                            "huge_stdout": {
                                "type": "exec",
                                "command": ["/usr/bin/head", "-c", "2000000", "/dev/zero"],
                                "timeout": 5
                            },
                            "straddle": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s%s", "a".repeat(MAX_BODY - 5), "{{value}}"],
                                "timeout": 5
                            },
                            "touch": {
                                "type": "exec",
                                "command": ["/usr/bin/touch", marker],
                                "timeout": 5
                            },
                            "http_slow": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("{base}/slow"),
                                "headers": { "Authorization": "Bearer {{value}}" },
                                "timeout": 1
                            },
                            "http_big": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("{base}/big"),
                                "headers": { "Authorization": "Bearer {{value}}" },
                                "timeout": 5
                            },
                            "http_500": {
                                "type": "http",
                                "method": "GET",
                                "url": format!("{base}/status500"),
                                "headers": { "Authorization": "Bearer {{value}}" },
                                "timeout": 5
                            }
                        }
                    },
                    "bulk": {
                        "path": "secret/data/agents/test/bulk",
                        "actions": {
                            "stdin_hang": {
                                "type": "exec",
                                "command": ["/bin/sleep", "30"],
                                "stdin": "{{value}}",
                                "timeout": 1
                            }
                        }
                    },
                    "partial": {
                        "path": "secret/data/agents/test/partial",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "{{value}}"],
                                "timeout": 5
                            }
                        }
                    },
                    "malformed": {
                        "path": "secret/data/agents/test/malformed",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "ok"],
                                "timeout": 5
                            }
                        }
                    },
                    "redirect": {
                        "path": "secret/data/agents/test/redirect",
                        "actions": {
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "ok"],
                                "timeout": 5
                            }
                        }
                    }
                }
            }
        }
    });

    // Only this attempt's config knows the owner token, so a health probe can
    // prove which broker answered on the port. The action has no side effect
    // and does not touch the secret value, so it leaves the audit log alone.
    config["agents"][format!("owner-{port}").as_str()] = json!({
        "token_sha256": hash_token(&format!("owner-token-{port}")),
        "secrets": {
            "probe": {
                "path": "secret/data/agents/test/example",
                "actions": {
                    "print": {
                        "type": "exec",
                        "command": ["/usr/bin/true"],
                        "timeout": 5
                    }
                }
            }
        }
    });

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, paths)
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

/// Only this attempt's config knows the owner token, so another broker rejects
/// the probe as unauthenticated and an unrelated server answers 404 or worse.
/// The test's own broker answers 200, or 500 when its audit write is meant to
/// fail. Anything else is not proof of ownership.
async fn owns_port(client: &reqwest::Client, base: &str, port: u16) -> bool {
    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(format!("owner-token-{port}"))
        .json(&json!({ "secret": "probe", "action": "print" }))
        .send()
        .await;
    matches!(response, Ok(response) if matches!(response.status().as_u16(), 200 | 500))
}

/// Starts a broker on a free port. `free_port` only reserves the port while its
/// listener is open, so another test or another process on the machine can take
/// it before the broker binds. A bind failure makes the child exit; that, or a
/// broker that cannot prove it owns the port, retries on a fresh port and keeps
/// each attempt's stderr for the final panic.
#[allow(clippy::zombie_processes)]
async fn start_broker(dir: &FsPath, mock: std::net::SocketAddr, audit: &FsPath) -> (Paths, Broker) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let mut attempts = Vec::new();
    for _ in 0..10 {
        let port = free_port();
        let (config_path, paths) = write_config(dir, mock, port, audit);
        let stderr_path = dir.join(format!("broker-{port}.stderr"));
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer"))
            .arg("--config")
            .arg(&config_path)
            .env("RUST_LOG", "error")
            .stderr(Stdio::from(std::fs::File::create(&stderr_path).unwrap()))
            .spawn()
            .expect("spawn coffer");

        let base = format!("http://127.0.0.1:{port}");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut owned = false;
        while tokio::time::Instant::now() < deadline {
            // A refused bind exits immediately, before the port could belong
            // to this child.
            if child.try_wait().ok().flatten().is_some() {
                break;
            }
            let healthy = client
                .get(format!("{base}/v1/health"))
                .send()
                .await
                .map(|response| response.status().is_success())
                .unwrap_or(false);
            if healthy && owns_port(&client, &base, port).await {
                owned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if owned {
            return (paths, Broker { child, base });
        }
        let _ = child.kill();
        let _ = child.wait();
        let output = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        let last = output
            .trim()
            .lines()
            .last()
            .unwrap_or("no output")
            .to_string();
        attempts.push(format!("port {port}: {last}"));
    }
    panic!(
        "coffer did not become healthy on any port: {}",
        attempts.join(" | ")
    );
}

async fn use_action(
    client: &reqwest::Client,
    base: &str,
    secret: &str,
    action: &str,
) -> (StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": secret, "action": action }))
        .send()
        .await
        .expect("call broker");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

fn read_audit(path: &FsPath) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn process_alive(pid: &str) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .expect("run ps");
    let stat = String::from_utf8_lossy(&output.stdout).trim().to_string();
    // A killed child may linger as a zombie until it is reaped; that is not alive.
    !stat.is_empty() && !stat.starts_with('Z')
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_timeout_returns_error_and_kills_child() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "example", "pid_sleep").await;
    assert!(
        status.is_server_error(),
        "expected a timeout error, got {status}"
    );
    assert!(body.get("result").is_none());

    // The shell wrote its pid before exec-ing sleep, so the pid is the child's.
    let mut pid = String::new();
    for _ in 0..40 {
        if let Ok(text) = std::fs::read_to_string(&paths.pid_file) {
            if !text.trim().is_empty() {
                pid = text.trim().to_string();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!pid.is_empty(), "child never reported its pid");

    let mut alive = true;
    for _ in 0..40 {
        alive = process_alive(&pid);
        if !alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!alive, "child process {pid} is still running after timeout");

    let audit = read_audit(&audit);
    assert!(audit.contains("exec_timeout"));
    assert!(!audit.contains(SECRET_VALUE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn child_that_never_reads_stdin_times_out() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    // 512 KiB of stdin is far more than a pipe buffer, so the write blocks
    // until the child reads it, and the child never does.
    let started = Instant::now();
    let (status, _) = tokio::time::timeout(
        Duration::from_secs(10),
        use_action(&client, &broker.base, "bulk", "stdin_hang"),
    )
    .await
    .expect("broker hung on stdin instead of timing out");
    assert!(status.is_server_error());
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_stdout_is_capped_and_reports_truncated() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "example", "huge_stdout").await;
    assert_eq!(status, StatusCode::OK);
    let stdout = body["result"]["stdout"].as_str().unwrap();
    assert!(
        stdout.len() <= MAX_BODY,
        "stdout was {} bytes",
        stdout.len()
    );
    assert_eq!(body["result"]["truncated"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_straddling_output_cap_is_redacted() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    // The secret starts five bytes before the cap, so a cut-then-redact
    // implementation would leak the prefix "super-" into the output.
    let (status, body) = use_action(&client, &broker.base, "example", "straddle").await;
    assert_eq!(status, StatusCode::OK);
    let stdout = body["result"]["stdout"].as_str().unwrap();
    assert!(stdout.len() <= MAX_BODY);
    assert!(
        !stdout.contains("super"),
        "secret prefix leaked into output"
    );
    assert!(!stdout.contains(SECRET_VALUE));
    assert_eq!(body["result"]["truncated"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_upstream_timeout_returns_error() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let started = Instant::now();
    let (status, body) = use_action(&client, &broker.base, "example", "http_slow").await;
    assert!(status.is_server_error(), "expected an error, got {status}");
    assert!(body.get("result").is_none());
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "timeout was not applied"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_body_over_cap_is_truncated() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "example", "http_big").await;
    assert_eq!(status, StatusCode::OK);
    let result = &body["result"];
    assert_eq!(result["truncated"], true);
    assert!(result["body"].as_str().unwrap().len() <= MAX_BODY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_openbao_json_is_error_without_body() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let response = client
        .post(format!("{}/v1/use", broker.base))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "secret": "malformed", "action": "print" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let text = response.text().await.unwrap();
    assert!(!text.contains(MALFORMED_MARKER));
    assert!(!text.contains("not-json"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_2xx_upstream_action_sets_error_flag() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "example", "http_500").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["status"], 500);
    assert_eq!(body["result"]["error"], "http_error");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_kv_field_is_error_not_empty_render() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    // The "partial" secret has no `value` field. The action must not run with
    // an empty credential.
    let (status, body) = use_action(&client, &broker.base, "partial", "print").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.get("result").is_none());

    let audit = read_audit(&audit);
    assert!(audit.contains("missing_field"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openbao_redirect_does_not_forward_token() {
    let (mock, hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    // OpenBao answers 302 to a second origin. The broker must refuse rather
    // than follow it, and the second origin must never see the token.
    let (status, _) = use_action(&client, &broker.base, "redirect", "print").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    let received = hits.lock().unwrap();
    assert!(
        received.is_empty(),
        "redirect target was contacted: {received:?}"
    );
    for dump in received.iter() {
        assert!(!dump.to_lowercase().contains("x-vault-token"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audit_failure_refuses_request_and_runs_nothing() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    // A regular file where the audit directory should be: creating the
    // directory fails, and so does the audit write.
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, "not a directory").unwrap();
    let audit = blocker.join("audit.log");
    let (paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, body) = use_action(&client, &broker.base, "example", "touch").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.get("result").is_none());
    assert!(!paths.marker.exists(), "action ran without an audit record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denials_and_upstream_failures_are_audited_without_secrets() {
    let (mock, _hits) = start_mocks().await;
    let dir = TempDir::new().unwrap();
    let audit = dir.path().join("audit.log");
    let (_paths, broker) = start_broker(dir.path(), mock, &audit).await;
    let client = reqwest::Client::new();

    let (status, _) = use_action(&client, &broker.base, "missing", "print").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The secret value is passed as an argument, so it reaches the child's
    // argv but must never reach the audit log.
    let (status, _) = use_action(&client, &broker.base, "example", "secret_arg_timeout").await;
    assert!(status.is_server_error());

    let audit = read_audit(&audit);
    assert!(
        audit.contains("\"event\":\"denied\""),
        "no denial event: {audit}"
    );
    assert!(
        audit.contains("\"event\":\"error\""),
        "no upstream failure event: {audit}"
    );
    assert!(audit.contains("exec_timeout"));
    assert!(!audit.contains(SECRET_VALUE));
}
