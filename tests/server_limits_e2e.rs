//! Black-box tests for the resource limits on both HTTP servers: the broker's
//! concurrent-use cap, the memory server's TLS connection cap and header-read
//! timeout, and the audit cap on search queries. Each test spawns the real
//! binary (or serves the memory router in-process) and talks over the network.

use axum::{extract::State, routing::get, routing::post, Json, Router};
use coffer::memory::server::MAX_TLS_CONNECTIONS;
use coffer::memory::{auth::hash_token as memory_token_hash, crypto::Cipher};
use coffer::server::MAX_CONCURRENT_USES;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

/// Kills the spawned process on drop so a failed test cannot leak it.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

// ---------------------------------------------------------------------------
// Broker: concurrent-use cap
// ---------------------------------------------------------------------------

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
    let secret = BTreeMap::from([("value".to_string(), json!("limit-test-value"))]);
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

const BROKER_TOKEN: &str = "broker-limit-token";

fn write_broker_config(dir: &Path, mock: SocketAddr, port: u16) -> PathBuf {
    let token_path = dir.join("token");
    std::fs::write(&token_path, "openbao-token").unwrap();
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": format!("http://{mock}"),
        "trusted_host": true,
        "token_file": token_path.to_string_lossy(),
        "audit_log": dir.join("audit.log").to_string_lossy(),
        "agents": {
            "test": {
                "token_sha256": hex::encode(Sha256::digest(BROKER_TOKEN.as_bytes())),
                "secrets": {
                    "example": {
                        "path": "secret/data/agents/test/example",
                        "actions": {
                            "slow": { "type": "exec", "command": ["/bin/sleep", "4"] },
                            "print": {
                                "type": "exec",
                                "command": ["/usr/bin/printf", "%s", "{{value}}"]
                            }
                        }
                    }
                }
            }
        }
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

#[allow(clippy::zombie_processes)]
async fn start_broker(config: &Path, port: u16) -> (Process, String) {
    let child = Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "error")
        .spawn()
        .expect("spawn coffer");
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();
    for _ in 0..200 {
        if client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false)
        {
            return (Process(child), base);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer did not become healthy");
}

async fn use_action(
    client: &reqwest::Client,
    base: &str,
    action: &str,
) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/use"))
        .bearer_auth(BROKER_TOKEN)
        .json(&json!({ "secret": "example", "action": action }))
        .send()
        .await
        .expect("send use");
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broker_use_cap_returns_503_then_recovers() {
    let mock = start_mock_openbao().await;
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_broker_config(dir.path(), mock, port);
    let (_broker, base) = start_broker(&config, port).await;
    let client = reqwest::Client::new();

    // Fill every slot with actions that run for several seconds.
    let slow: Vec<_> = (0..MAX_CONCURRENT_USES)
        .map(|_| {
            let client = client.clone();
            let base = base.clone();
            tokio::spawn(async move { use_action(&client, &base, "slow").await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // The pool is full: the next use is refused at once rather than queued.
    let started = Instant::now();
    let (status, body) = use_action(&client, &base, "print").await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"], "busy");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "refusal was queued, not immediate"
    );

    // Health does not take a slot, so it still answers while the pool is full.
    let health = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // The slow actions finish and release their slots.
    for handle in slow {
        let (status, body) = handle.await.unwrap();
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    }

    // A later request is admitted again.
    let (status, body) = use_action(&client, &base, "print").await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["result"]["stdout"], "[REDACTED]");
}

// ---------------------------------------------------------------------------
// Memory server: TLS, plain header timeout, audit of refusals and queries
// ---------------------------------------------------------------------------

const MEMORY_TOKEN: &str = "memory-limit-token";
const OTHER_MEMORY_TOKEN: &str = "memory-other-token";

/// Writes a memory config (and key) under `dir`. With `tls`, the listener is HTTPS.
fn write_memory_config(dir: &Path, tls: Option<Value>) -> (PathBuf, PathBuf) {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let audit_path = dir.join("audit.log");
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": free_port(),
        "db_path": dir.join("memory.db"),
        "trusted_host": true,
        "key_file": key_path,
        "audit_log": audit_path,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": { "token_hash": memory_token_hash(MEMORY_TOKEN), "namespaces": ["default"] },
            "other": { "token_hash": memory_token_hash(OTHER_MEMORY_TOKEN), "namespaces": [] }
        }
    });
    if let Some(tls) = tls {
        config["tls"] = tls;
    }
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (path, audit_path)
}

#[allow(clippy::zombie_processes)]
fn spawn_memory(dir: &Path, config: &Path, port: u16) -> Process {
    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .arg("serve")
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn coffer-memory");
    Process(child)
}

/// Waits until the plain listener answers /v1/health.
async fn await_plain(addr: SocketAddr) {
    let client = reqwest::Client::new();
    for _ in 0..200 {
        if client
            .get(format!("http://{addr}/v1/health"))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy on {addr}");
}

fn tls_fixture(dir: &Path) -> (CertificateDer<'static>, Value) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let section = json!({
        "cert_file": cert_path,
        "key_file": key_path,
        "require_pq_group": false,
    });
    (certified.cert.der().clone(), section)
}

fn tls_client(cert: &CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

/// One HTTPS GET /v1/health on a fresh connection. Returns the raw response,
/// or an empty string if the server closed the connection without answering.
async fn https_health(addr: SocketAddr, config: Arc<ClientConfig>) -> String {
    let attempt = async {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut stream = TlsConnector::from(config).connect(name, tcp).await?;
        stream
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&raw).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(10), attempt)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_connection_cap_closes_excess_sockets_and_recovers() {
    let dir = TempDir::new().unwrap();
    let (cert, tls) = tls_fixture(dir.path());
    let (config, _audit) = write_memory_config(dir.path(), Some(tls));
    let port = free_port();
    let _server = spawn_memory(dir.path(), &config, port);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let client = tls_client(&cert);

    let mut ready = false;
    for _ in 0..200 {
        if https_health(addr, client.clone())
            .await
            .starts_with("HTTP/1.1 200")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "TLS listener did not become healthy");

    // Open MAX + 10 sockets that never handshake. Each one is read in its own
    // task: a socket the server closed at accept reads EOF at once, and a held
    // socket stays silent until the read timeout.
    let mut probes = Vec::new();
    for _ in 0..MAX_TLS_CONNECTIONS + 10 {
        let stream = TcpStream::connect(addr).await.unwrap();
        probes.push(tokio::spawn(async move {
            let mut stream = stream;
            let mut byte = [0u8; 1];
            matches!(
                tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte)).await,
                Ok(Ok(0))
            )
        }));
    }
    let mut closed = 0;
    for probe in probes {
        if probe.await.unwrap() {
            closed += 1;
        }
    }
    assert!(
        closed >= 10,
        "expected at least the 10 sockets beyond the cap to be closed at accept, got {closed}"
    );

    // The idle sockets are gone, so slots are free: a new TLS request answers
    // within a few seconds.
    let started = Instant::now();
    let mut answered = false;
    while started.elapsed() < Duration::from_secs(5) {
        if https_health(addr, client.clone())
            .await
            .starts_with("HTTP/1.1 200")
        {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(answered, "TLS health did not answer after the cap cleared");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_listener_disconnects_stalled_request_line() {
    let dir = TempDir::new().unwrap();
    let (config, _audit) = write_memory_config(dir.path(), None);
    let port = free_port();
    let _server = spawn_memory(dir.path(), &config, port);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    await_plain(addr).await;

    // A partial request line, then silence. The header-read timeout (30 s)
    // must close the connection; without it this read never finishes.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"GET /v1/hea").await.unwrap();
    let started = Instant::now();
    let mut raw = Vec::new();
    let finished =
        tokio::time::timeout(Duration::from_secs(40), stream.read_to_end(&mut raw)).await;
    assert!(
        finished.is_ok(),
        "stalled request was still open after 40 s"
    );
    assert!(started.elapsed() < Duration::from_secs(40));

    // A normal request still works.
    let health = reqwest::get(format!("http://{addr}/v1/health"))
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_search_query_is_capped_in_audit_log() {
    let dir = TempDir::new().unwrap();
    let (config, audit_path) = write_memory_config(dir.path(), None);
    let port = free_port();
    let _server = spawn_memory(dir.path(), &config, port);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    await_plain(addr).await;

    // 10 KB of distinctive text, far past the 128-character audit cap.
    let query: String = "abcdefghij".repeat(1000);
    let response = reqwest::Client::new()
        .get(format!("http://{addr}/v1/memories"))
        .bearer_auth(MEMORY_TOKEN)
        .query(&[("namespace", "default"), ("q", query.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(audit.contains("memory_list"), "search was not audited");
    assert!(
        !audit.contains(&query),
        "the full 10 KB query reached the audit log"
    );
    assert!(audit.contains(&query[..128]), "audit lost the capped query");
    assert!(
        !audit.contains(&query[..200]),
        "audit kept more than 128 characters"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_refusals_are_audited_without_token() {
    let dir = TempDir::new().unwrap();
    let (config, audit_path) = write_memory_config(dir.path(), None);
    let port = free_port();
    let _server = spawn_memory(dir.path(), &config, port);
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    await_plain(addr).await;
    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // A wrong token: one 401 line with the reason, never the token.
    let before = std::fs::read_to_string(&audit_path)
        .unwrap_or_default()
        .lines()
        .count();
    let wrong = "not-a-real-token-4d2e1b";
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(wrong)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(
        lines.len(),
        before + 1,
        "expected exactly one new audit line"
    );
    let line = lines[before];
    let event: Value = serde_json::from_str(line).unwrap();
    assert_eq!(event["event"], "refused", "{line}");
    assert_eq!(event["reason"], "unknown", "{line}");
    assert_eq!(event["route"], "/v1/memories", "{line}");
    assert!(!line.contains("4d2e1b"), "token fragment leaked: {line}");

    // A namespace the agent may not use: a 403 that names the agent.
    let before = lines.len();
    let response = client
        .get(format!("{base}/v1/memories?namespace=shared"))
        .bearer_auth(MEMORY_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let audit = std::fs::read_to_string(&audit_path).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert_eq!(
        lines.len(),
        before + 1,
        "expected exactly one new audit line"
    );
    let event: Value = serde_json::from_str(lines[before]).unwrap();
    assert_eq!(event["event"], "refused");
    assert_eq!(event["reason"], "forbidden");
    assert_eq!(event["agent"], "alex");
    assert!(!lines[before].contains(MEMORY_TOKEN), "token leaked");
}
