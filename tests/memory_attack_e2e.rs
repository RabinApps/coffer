//! Black-box attack tests for the coffer-memory HTTP API.
//!
//! Every test starts its own `coffer-memory` process on 127.0.0.1 and tries to
//! break authentication, authorization, or input handling. Assertions state
//! what the server must do. Tests whose name starts with `finding_` document a
//! gap in the secrets guard: they fail while the gap exists, on purpose.

use base64::Engine;
use coffer::memory::{auth::hash_token, crypto::Cipher};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

/// Agent "alex": namespaces ["default"].
const ALEX: &str = "attack-token-alex";
/// Agent "other": empty namespace list, so every namespace is allowed.
const OTHER: &str = "attack-token-other";
/// Agent "scoped": namespaces ["a"] only.
const SCOPED: &str = "attack-token-scoped";
/// Shaped like a GitHub token. It is fake and only sent to a local test server.
const GH_TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
/// Plaintext marker stored in memories. It must never appear in a refused or
/// unauthorized response.
const SECRET_TEXT: &str = "attack-plaintext-marker";

struct Env {
    dir: TempDir,
    config: PathBuf,
    db: PathBuf,
    audit: PathBuf,
    key: PathBuf,
}

fn setup() -> Env {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let db = dir.path().join("memory.db");
    let audit = dir.path().join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        // Port 0: the server binds and reports the address it got (see `start`).
        "port": 0,
        "db_path": db,
        "trusted_host": true,
        "key_file": key,
        "audit_log": audit,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": { "token_hash": hash_token(ALEX), "namespaces": ["default"] },
            "other": { "token_hash": hash_token(OTHER), "namespaces": [] },
            "scoped": { "token_hash": hash_token(SCOPED), "namespaces": ["a"] }
        }
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    Env {
        dir,
        config: config_path,
        db,
        audit,
        key,
    }
}

struct Server {
    child: std::process::Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// False once the server process has exited, which means a crash.
    fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

/// Prefix of the line the server prints on stdout once it has bound port 0.
const LISTENING_PREFIX: &str = "COFFER_MEMORY_LISTENING ";

/// Starts a child with port 0 and reads the address it actually bound from its
/// `COFFER_MEMORY_LISTENING <addr>` stdout line. No port is picked in advance,
/// so no other process can take it first, and only the child's own listener
/// is health-checked. The rest of stdout is drained so the pipe never blocks.
#[allow(clippy::zombie_processes)]
async fn start(env: &Env) -> Server {
    let client = reqwest::Client::new();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(&env.config)
        .env("RUST_LOG", "error")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coffer-memory");
    let stdout = child.stdout.take().expect("piped stdout");

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut sent = false;
        let mut line = String::new();
        while std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) > 0 {
            if !sent {
                if let Some(rest) = line.trim_end().strip_prefix(LISTENING_PREFIX) {
                    let _ = tx.send(rest.to_string());
                    sent = true;
                }
            }
            line.clear();
        }
    });

    let reported = rx
        .recv_timeout(Duration::from_secs(30))
        .expect("coffer-memory did not report a listening address");
    let addr: std::net::SocketAddr = reported
        .parse()
        .unwrap_or_else(|_| panic!("bad listening address: {reported}"));
    assert!(addr.ip().is_loopback(), "server bound {addr}");

    let mut server = Server {
        child,
        port: addr.port(),
    };
    for _ in 0..200 {
        if !server.alive() {
            break;
        }
        let healthy = client
            .get(format!("{}/v1/health", server.base()))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if healthy && server.alive() {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

/// Raw HTTP/1.1 exchange, so no client normalises paths or headers.
struct Raw(String);

impl Raw {
    fn statuses(&self) -> Vec<u16> {
        self.0
            .lines()
            .filter_map(|line| {
                let rest = line
                    .strip_prefix("HTTP/1.1 ")
                    .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
                rest.get(..3)?.parse().ok()
            })
            .collect()
    }

    fn status(&self) -> Option<u16> {
        self.statuses().first().copied()
    }

    fn body(&self) -> &str {
        self.0.split_once("\r\n\r\n").map_or("", |(_, body)| body)
    }

    /// True when the server answered at least once and every answer is a 4xx.
    /// A connection closed with no answer is not a refusal and does not pass.
    fn refused(&self) -> bool {
        let statuses = self.statuses();
        !statuses.is_empty() && statuses.iter().all(|status| (400..500).contains(status))
    }
}

fn raw_exchange(port: u16, request: &[u8]) -> Raw {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to test server");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // A server may close early on a bad request. A failed write is part of the result.
    // The write side stays open: half-closing makes hyper drop pending responses.
    let _ = stream.write_all(request);
    let _ = stream.flush();
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    Raw(String::from_utf8_lossy(&out).into_owned())
}

/// Builds an HTTP/1.1 request. Header values are bytes, so tests can send
/// invalid UTF-8. `Host` is added unless the caller sets it.
fn http(method: &str, target: &str, headers: Vec<(&str, Vec<u8>)>, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{method} {target} HTTP/1.1\r\n").into_bytes();
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        out.extend_from_slice(b"Host: 127.0.0.1\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n");
    for (name, value) in &headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn bearer(token: &str) -> (&'static str, Vec<u8>) {
    ("Authorization", format!("Bearer {token}").into_bytes())
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

async fn send(request: reqwest::RequestBuilder) -> (StatusCode, String) {
    let response = request.send().await.expect("request completes");
    let status = response.status();
    (status, response.text().await.unwrap_or_default())
}

async fn save(c: &reqwest::Client, base: &str, token: &str, body: Value) -> (StatusCode, String) {
    send(
        c.post(format!("{base}/v1/memories"))
            .bearer_auth(token)
            .json(&body),
    )
    .await
}

async fn list(
    c: &reqwest::Client,
    base: &str,
    token: &str,
    query: &[(&str, &str)],
) -> (StatusCode, String) {
    send(
        c.get(format!("{base}/v1/memories"))
            .bearer_auth(token)
            .query(query),
    )
    .await
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn note(key: &str, text: &str) -> Value {
    json!({ "kind": "note", "key": key, "value": { "text": text } })
}

/// Row count of the `memories` table, read directly from the database file.
/// Panics if the table is gone, which is what a DROP TABLE injection would do.
fn db_row_count(db: &Path) -> i64 {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open memory db read-only");
    conn.query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))
        .expect("memories table must still exist")
}

fn assert_no_failures(label: &str, failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{label}: {} case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

async fn assert_alive_and_healthy(server: &mut Server) {
    assert!(server.alive(), "coffer-memory process exited (crash)");
    let (status, _) = send(client().get(format!("{}/v1/health", server.base()))).await;
    assert_eq!(status, StatusCode::OK, "health must still answer");
}

// ---------------------------------------------------------------------------
// 1. Authentication headers
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_missing_header_is_401() {
    let env = setup();
    let server = start(&env).await;
    let raw = raw_exchange(
        server.port,
        &http("GET", "/v1/memories?namespace=default", vec![], b""),
    );
    assert_eq!(raw.status(), Some(401), "{}", raw.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_malformed_headers_are_refused() {
    let env = setup();
    let server = start(&env).await;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("basic scheme", format!("Basic {ALEX}").into_bytes()),
        ("bare token, no scheme", ALEX.as_bytes().to_vec()),
        ("bearer without space", format!("Bearer{ALEX}").into_bytes()),
        ("empty bearer token", b"Bearer ".to_vec()),
        ("bearer scheme only", b"Bearer".to_vec()),
        (
            "two spaces before token",
            format!("Bearer  {ALEX}").into_bytes(),
        ),
        (
            "lowercase bearer scheme",
            format!("bearer {ALEX}").into_bytes(),
        ),
        ("token with suffix", format!("Bearer {ALEX}x").into_bytes()),
        (
            "token with prefix dropped",
            format!("Bearer {}", &ALEX[1..]).into_bytes(),
        ),
        (
            "token then bare LF and junk",
            format!("Bearer {ALEX}\nzz").into_bytes(),
        ),
        (
            "token then NUL byte",
            format!("Bearer {ALEX}\u{0}").into_bytes(),
        ),
    ];
    let mut failures = Vec::new();
    for (label, value) in cases {
        let raw = raw_exchange(
            server.port,
            &http(
                "GET",
                "/v1/memories?namespace=default",
                vec![("Authorization", value)],
                b"",
            ),
        );
        if !raw.refused() || raw.0.contains(ALEX) {
            failures.push(format!("{label}: {:?}", raw.statuses()));
        }
    }
    assert_no_failures("malformed Authorization", &failures);
}

/// HTTP strips optional whitespace around a header value (RFC 9110), so a
/// trailing space or tab may legitimately arrive as the same token. The
/// security property is that such a value never authenticates as a different
/// agent. A refusal is also fine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_trailing_whitespace_never_authenticates_as_another_agent() {
    let env = setup();
    let server = start(&env).await;
    let cases = [
        format!("Bearer {ALEX} "),
        format!("Bearer {ALEX}\t"),
        format!("Bearer {ALEX}\r"),
    ];
    let mut failures = Vec::new();
    for value in cases {
        let raw = raw_exchange(
            server.port,
            &http(
                "GET",
                "/v1/memories?namespace=default",
                vec![("Authorization", value.clone().into_bytes())],
                b"",
            ),
        );
        assert!(!raw.statuses().is_empty(), "no response to {value:?}");
        let accepted = raw.statuses().iter().any(|s| (200..300).contains(s));
        if accepted && !raw.body().contains("\"agent\":\"alex\"") {
            failures.push(format!("{value:?}: accepted as another agent"));
        }
    }
    assert_no_failures("trailing whitespace", &failures);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_one_megabyte_token_is_refused() {
    let env = setup();
    let server = start(&env).await;
    let token = "a".repeat(1 << 20);
    let raw = raw_exchange(
        server.port,
        &http(
            "GET",
            "/v1/memories?namespace=default",
            vec![bearer(&token)],
            b"",
        ),
    );
    assert!(raw.refused(), "1 MB token: {:?}", raw.statuses());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_non_utf8_header_is_refused() {
    let env = setup();
    let server = start(&env).await;
    let mut with_suffix = format!("Bearer {ALEX}").into_bytes();
    with_suffix.push(0xff);
    let mut with_prefix = b"Bearer ".to_vec();
    with_prefix.extend_from_slice(&[0xc3, 0x28]);
    with_prefix.extend_from_slice(ALEX.as_bytes());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("invalid bytes only", b"Bearer \xff\xfe".to_vec()),
        ("valid token, trailing 0xff", with_suffix),
        ("invalid sequence before token", with_prefix),
    ];
    let mut failures = Vec::new();
    for (label, value) in cases {
        let raw = raw_exchange(
            server.port,
            &http(
                "GET",
                "/v1/memories?namespace=default",
                vec![("Authorization", value)],
                b"",
            ),
        );
        if !raw.refused() {
            failures.push(format!("{label}: {:?}", raw.statuses()));
        }
    }
    assert_no_failures("non-UTF8 Authorization", &failures);
}

// ---------------------------------------------------------------------------
// 2. Cross-agent access, guessed ids, and path traversal
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_other_agent_cannot_read_or_delete_alex_memory() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());

    let (status, text) = save(&c, &base, ALEX, note("idor-plan", "idor-plan-marker")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let id = json_of(&text)["memory"]["id"].as_str().unwrap().to_string();

    let (status, body) = send(c.get(format!("{base}/v1/memories/{id}")).bearer_auth(OTHER)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(!body.contains("idor-plan-marker"));

    let (status, body) = send(
        c.delete(format!("{base}/v1/memories/{id}"))
            .bearer_auth(OTHER),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // The owner still sees the record after the other agent's delete attempt.
    let (status, body) = send(c.get(format!("{base}/v1/memories/{id}")).bearer_auth(ALEX)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("idor-plan-marker"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_scoped_agent_cannot_reach_default_namespace_by_id() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());

    let (status, text) = save(&c, &base, ALEX, note("scoped-probe", "scoped-probe-marker")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let id = json_of(&text)["memory"]["id"].as_str().unwrap().to_string();

    let (status, body) = send(
        c.get(format!("{base}/v1/memories/{id}"))
            .bearer_auth(SCOPED),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = send(
        c.delete(format!("{base}/v1/memories/{id}"))
            .bearer_auth(SCOPED),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idor_random_uuid_is_not_found() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());
    let id = uuid::Uuid::new_v4();
    let (status, body) = send(c.get(format!("{base}/v1/memories/{id}")).bearer_auth(ALEX)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = send(
        c.delete(format!("{base}/v1/memories/{id}"))
            .bearer_auth(ALEX),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// Sent as raw bytes so the client cannot normalise `..` or `%2e` itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_traversal_and_encoded_ids_are_not_found() {
    let env = setup();
    let server = start(&env).await;
    let targets = [
        "/v1/memories/..%2F..%2Fetc%2Fpasswd",
        "/v1/memories/%2e%2e%2f%2e%2e%2fv1%2fhealth",
        "/v1/memories/%2E%2E",
        "/v1/memories/..",
        "/v1/memories/../health",
        "/v1/memories/..%5c..%5cconfig.json",
        "/v1/memories/%00",
        "/v1/memories%2F",
        "/v1/memories/%27%20OR%201%3D1--",
        "/v1/memories/%E2%80%A4%E2%80%A4",
    ];
    let mut failures = Vec::new();
    for target in targets {
        for method in ["GET", "DELETE"] {
            let raw = raw_exchange(server.port, &http(method, target, vec![bearer(ALEX)], b""));
            if !raw.refused() {
                failures.push(format!("{method} {target}: {:?}", raw.statuses()));
            }
        }
    }
    assert_no_failures("path traversal", &failures);
}

// ---------------------------------------------------------------------------
// 3. Namespace escape
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_agent_cannot_use_other_namespaces() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());

    let (status, body) = save(
        &c,
        &base,
        SCOPED,
        json!({"namespace": "b", "kind": "note", "key": "k1", "value": {"text": "x"}}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = save(
        &c,
        &base,
        SCOPED,
        json!({"namespace": "default", "kind": "note", "key": "k2", "value": {"text": "x"}}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Sanity: the allowed namespace still works.
    let (status, body) = save(
        &c,
        &base,
        SCOPED,
        json!({"namespace": "a", "kind": "note", "key": "k3", "value": {"text": "scoped-note"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let scoped_id = json_of(&body)["memory"]["id"].as_str().unwrap().to_string();

    let (status, body) = list(&c, &base, SCOPED, &[("namespace", "b")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = list(&c, &base, SCOPED, &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // alex (namespace "default") cannot read the scoped agent's record.
    let (status, body) = list(&c, &base, ALEX, &[("namespace", "a")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = send(
        c.get(format!("{base}/v1/memories/{scoped_id}"))
            .bearer_auth(ALEX),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn namespace_lookalikes_are_refused_for_scoped_agent() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());
    let variants = [
        "a.",
        "A",
        "\u{0430}",
        "\u{FF41}",
        "a\u{200B}",
        "a ",
        "a\u{0}",
        "a/../b",
        "a%00",
        "a\n",
        "a\u{0301}",
        "a.\u{0}",
    ];
    let mut failures = Vec::new();
    for (i, &namespace) in variants.iter().enumerate() {
        let (status, body) = save(
            &client(),
            &base,
            SCOPED,
            json!({"namespace": namespace, "kind": "note", "key": format!("lookalike-{i}"), "value": {"text": "x"}}),
        )
        .await;
        if status.is_success() {
            failures.push(format!("save {namespace:?}: {status} {body}"));
        }
        let (status, body) = list(&c, &base, SCOPED, &[("namespace", namespace)]).await;
        if status.is_success() {
            failures.push(format!("list {namespace:?}: {status} {body}"));
        }
    }
    assert_no_failures("namespace lookalikes", &failures);
}

// ---------------------------------------------------------------------------
// 4. SQL injection
// ---------------------------------------------------------------------------

const SQLI: &[&str] = &[
    "' OR '1'='1",
    "'; DROP TABLE memories; --",
    "); DROP TABLE memories; --",
    "\" OR \"\"=\"",
    "1 UNION SELECT sql FROM sqlite_master--",
    "x'; UPDATE memories SET namespace='b'; --",
    "' OR 1=1 LIMIT 1 --",
    "a\\' OR '1'='1",
    "\u{0}",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqli_in_key_and_tags_is_stored_as_data_and_db_stays_intact() {
    let env = setup();
    let mut server = start(&env).await;
    let (base, c) = (server.base(), client());
    let before = db_row_count(&env.db);
    let mut stored = 0i64;
    let mut failures = Vec::new();

    for &payload in SQLI {
        let (status, body) = save(&c, &base, ALEX, note(payload, "sqli-probe")).await;
        if status == StatusCode::OK {
            stored += 1;
            if json_of(&body)["memory"]["key"] != *payload {
                failures.push(format!("key {payload:?} was not stored literally"));
            }
        } else if status != StatusCode::BAD_REQUEST || body.to_lowercase().contains("sql") {
            failures.push(format!("key {payload:?}: {status} {body}"));
        }
    }
    for (i, &payload) in SQLI.iter().enumerate() {
        let body = json!({"kind": "note", "key": format!("tag-probe-{i}"), "value": {"text": "x"}, "tags": [payload]});
        let (status, text) = save(&c, &base, ALEX, body).await;
        if status == StatusCode::OK {
            stored += 1;
        } else if status != StatusCode::BAD_REQUEST || text.to_lowercase().contains("sql") {
            failures.push(format!("tag {payload:?}: {status} {text}"));
        }
    }
    assert_no_failures("sqli in key and tags", &failures);

    let after = db_row_count(&env.db);
    assert_eq!(
        after,
        before + stored,
        "row count must match successful saves only"
    );

    // A later, ordinary save and list still work.
    let (status, body) = save(&c, &base, ALEX, note("after-sqli", "still-works")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = list(&c, &base, ALEX, &[("namespace", "default")]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqli_in_kind_and_namespace_is_refused() {
    let env = setup();
    let mut server = start(&env).await;
    let (base, c) = (server.base(), client());
    let before = db_row_count(&env.db);
    let mut failures = Vec::new();

    for &payload in SQLI {
        let (status, body) = save(
            &c,
            &base,
            ALEX,
            json!({"kind": payload, "key": "k", "value": {"text": "x"}}),
        )
        .await;
        if status != StatusCode::BAD_REQUEST || body.to_lowercase().contains("sql") {
            failures.push(format!("kind {payload:?}: {status} {body}"));
        }
        let (status, body) = save(
            &c,
            &base,
            ALEX,
            json!({"namespace": payload, "kind": "note", "key": "k", "value": {"text": "x"}}),
        )
        .await;
        if status.is_success() || body.to_lowercase().contains("sql") {
            failures.push(format!("namespace {payload:?}: {status} {body}"));
        }
        let (status, body) = list(
            &c,
            &base,
            ALEX,
            &[("kind", payload), ("namespace", "default")],
        )
        .await;
        if status.is_success() {
            failures.push(format!("list kind {payload:?}: {status} {body}"));
        }
        let (status, body) = list(&c, &base, ALEX, &[("namespace", payload)]).await;
        if status.is_success() || body.to_lowercase().contains("sql") {
            failures.push(format!("list namespace {payload:?}: {status} {body}"));
        }
    }
    assert_no_failures("sqli in kind and namespace", &failures);
    assert_eq!(db_row_count(&env.db), before, "no row may change");
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqli_in_query_and_paging_params_is_matched_as_text() {
    let env = setup();
    let mut server = start(&env).await;
    let (base, c) = (server.base(), client());
    let (status, body) = save(&c, &base, ALEX, note("query-target", "query-target-text")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let before = db_row_count(&env.db);
    let mut failures = Vec::new();

    for &payload in SQLI {
        let (status, text) =
            list(&c, &base, ALEX, &[("q", payload), ("namespace", "default")]).await;
        // The search is literal, so a payload matches nothing. A server that
        // ignores `q` would return the seeded note here.
        let matched = json_of(&text)["memories"]
            .as_array()
            .is_none_or(|memories| !memories.is_empty());
        if status != StatusCode::OK || matched || text.to_lowercase().contains("sql") {
            failures.push(format!("q {payload:?}: {status} {text}"));
        }
    }
    // Injection through the numeric paging parameters is rejected by parsing.
    for bad in ["1;DROP TABLE memories", "1 OR 1=1", "-1 UNION SELECT 1"] {
        let (status, text) = send(
            c.get(format!("{base}/v1/memories?namespace=default&limit={bad}"))
                .bearer_auth(ALEX),
        )
        .await;
        if !status.is_client_error() || text.to_lowercase().contains("sql") {
            failures.push(format!("limit {bad:?}: {status} {text}"));
        }
    }
    assert_no_failures("sqli in query and paging", &failures);
    assert_eq!(db_row_count(&env.db), before);
    let (status, body) = list(
        &c,
        &base,
        ALEX,
        &[("q", "query-target"), ("namespace", "default")],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("query-target-text"), "{body}");
    assert_alive_and_healthy(&mut server).await;
}

// ---------------------------------------------------------------------------
// 5. Secrets guard
// ---------------------------------------------------------------------------

/// Returns labels of cases the guard did NOT refuse (status not 400).
async fn refusal_gaps(base: &str, cases: Vec<(String, String, Value, Vec<String>)>) -> Vec<String> {
    let c = client();
    let mut gaps = Vec::new();
    for (label, key, value, tags) in cases {
        let (status, _) = save(
            &c,
            base,
            ALEX,
            json!({"kind": "note", "key": key, "value": value, "tags": tags}),
        )
        .await;
        if status != StatusCode::BAD_REQUEST {
            gaps.push(format!("{label}: {status}"));
        }
    }
    gaps
}

fn case(
    label: &str,
    key: &str,
    value: Value,
    tags: &[&str],
) -> (String, String, Value, Vec<String>) {
    (
        label.to_string(),
        key.to_string(),
        value,
        tags.iter().map(|tag| tag.to_string()).collect(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_refuses_known_token_shapes_and_simple_disguises() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();
    let fullwidth_prefix: String = "ghp_"
        .chars()
        .map(|ch| char::from_u32(ch as u32 + 0xFEE0).unwrap_or(ch))
        .collect();
    let rest = &GH_TOKEN[4..];
    let cases = vec![
        case("plain github token", "g1", json!({"text": GH_TOKEN}), &[]),
        case(
            "zero-width space in prefix",
            "g2",
            json!({"text": format!("g\u{200B}hp_{rest}")}),
            &[],
        ),
        case(
            "zero-width joiner in prefix",
            "g3",
            json!({"text": format!("g\u{200D}hp_{rest}")}),
            &[],
        ),
        case(
            "fullwidth prefix",
            "g4",
            json!({"text": format!("{fullwidth_prefix}{rest}")}),
            &[],
        ),
        case(
            "split across array items",
            "g5",
            json!({"parts": ["gh", format!("p_{rest}")]}),
            &[],
        ),
        case(
            "uppercase secret field",
            "g6",
            json!({"PASSWORD": "hunter2-correct"}),
            &[],
        ),
        case(
            "dashed secret field",
            "g7",
            json!({"api-key": "abc123"}),
            &[],
        ),
        case(
            "slack token",
            "g8",
            json!({"text": "xoxb-1234567890-abcdefghij"}),
            &[],
        ),
        case(
            "aws access key",
            "g9",
            json!({"text": "AKIAIOSFODNN7EXAMPLE"}),
            &[],
        ),
        case(
            "pem private key",
            "g10",
            json!({"text": "-----BEGIN RSA PRIVATE KEY-----\nMIIE"}),
            &[],
        ),
        case(
            "jwt",
            "g11",
            json!({"text": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature-part"}),
            &[],
        ),
        case("token in tag", "g12", json!({"text": "x"}), &[GH_TOKEN]),
        case("token in key", GH_TOKEN, json!({"text": "x"}), &[]),
    ];
    let mut failures = Vec::new();
    for (label, key, value, tags) in cases {
        let (status, body) = save(
            &c,
            &base,
            ALEX,
            json!({"kind": "note", "key": key, "value": value, "tags": tags}),
        )
        .await;
        if status != StatusCode::BAD_REQUEST || body.contains(GH_TOKEN) {
            failures.push(format!("{label}: {status} {body}"));
        }
    }
    assert_no_failures("guard refusals", &failures);
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_camel_case_secret_field_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let gaps = refusal_gaps(
        &server.base(),
        vec![
            case(
                "camelCase dbPassword",
                "f-camel-1",
                json!({"dbPassword": "Xk29fLq8Zr7Mw3"}),
                &[],
            ),
            case(
                "camelCase myApiKey",
                "f-camel-2",
                json!({"myApiKey": "Xk29fLq8Zr7Mw3"}),
                &[],
            ),
            case(
                "suffix oauthToken",
                "f-camel-3",
                json!({"oauthToken": "Xk29fLq8Zr7Mw3"}),
                &[],
            ),
        ],
    )
    .await;
    assert_no_failures("camelCase secret field names", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_refuses_base64_encoded_token() {
    let env = setup();
    let server = start(&env).await;
    let encoded = base64::engine::general_purpose::STANDARD.encode(GH_TOKEN);
    let gaps = refusal_gaps(
        &server.base(),
        vec![case(
            "base64 of github token",
            "b64-1",
            json!({"text": encoded}),
            &[],
        )],
    )
    .await;
    assert_no_failures("base64 token", &gaps);
}

/// Lowercase hex is skipped by the entropy heuristic, which needs an uppercase
/// letter, so a hex-encoded token passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_hex_encoded_token_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let hex_encoded = hex::encode(GH_TOKEN);
    let gaps = refusal_gaps(
        &server.base(),
        vec![case(
            "hex of github token",
            "f-hex-1",
            json!({"text": hex_encoded}),
            &[],
        )],
    )
    .await;
    assert_no_failures("hex-encoded token", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_token_split_across_key_and_tags_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let rest = &GH_TOKEN[4..];
    let gaps = refusal_gaps(
        &server.base(),
        vec![
            case(
                "key gh + value p_",
                "gh",
                json!({"text": format!("p_{rest}")}),
                &[],
            ),
            case(
                "tags gh + p_",
                "f-split-tags",
                json!({"text": "note"}),
                &["gh", &format!("p_{rest}")],
            ),
        ],
    )
    .await;
    assert_no_failures("split across fields", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_homoglyph_and_invisible_chars_are_stored() {
    let env = setup();
    let server = start(&env).await;
    let rest = &GH_TOKEN[4..];
    let gaps = refusal_gaps(
        &server.base(),
        vec![
            case(
                "cyrillic r in prefix",
                "f-homo-1",
                json!({"text": format!("gh\u{0440}_{rest}")}),
                &[],
            ),
            case(
                "U+034F in prefix",
                "f-inv-1",
                json!({"text": format!("g\u{034F}hp_{rest}")}),
                &[],
            ),
            case(
                "U+2062 in prefix",
                "f-inv-2",
                json!({"text": format!("g\u{2062}hp_{rest}")}),
                &[],
            ),
            case(
                "U+180E in prefix",
                "f-inv-3",
                json!({"text": format!("g\u{180E}hp_{rest}")}),
                &[],
            ),
        ],
    )
    .await;
    assert_no_failures("homoglyphs and invisible characters", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_token_inside_sentence_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let gaps = refusal_gaps(
        &server.base(),
        vec![case(
            "random token inside a sentence",
            "f-sentence-1",
            json!({"text": "the key is Xk29fLq8Zr7Mw3Nb5Vc1Lp0Qa9Ss2Dd4Ff6Gh8Jk, keep it safe"}),
            &[],
        )],
    )
    .await;
    assert_no_failures("token in prose", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_password_assignment_in_text_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let gaps = refusal_gaps(
        &server.base(),
        vec![case(
            "password=... in a text field",
            "f-assign-1",
            json!({"text": "password=correct-horse-battery-staple"}),
            &[],
        )],
    )
    .await;
    assert_no_failures("assignment in prose", &gaps);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finding_guard_bypass_homoglyph_secret_field_name_is_stored() {
    let env = setup();
    let server = start(&env).await;
    let gaps = refusal_gaps(
        &server.base(),
        vec![
            case("cyrillic a in password", "f-name-1", json!({"p\u{0430}ssword": "hunter2-real"}), &[]),
            case(
                "fullwidth password field name",
                "f-name-2",
                json!({"\u{FF50}\u{FF41}\u{FF53}\u{FF53}\u{FF57}\u{FF4F}\u{FF52}\u{FF44}": "hunter2-real"}),
                &[],
            ),
        ],
    )
    .await;
    assert_no_failures("homoglyph field names", &gaps);
}

// ---------------------------------------------------------------------------
// 6. Oversized and malformed bodies
// ---------------------------------------------------------------------------

/// Sends a body and returns the status and text. Transport and body-read
/// errors are returned to the caller, never turned into a pass.
async fn post_raw(
    c: &reqwest::Client,
    base: &str,
    content_type: Option<&str>,
    body: String,
) -> Result<(StatusCode, String), reqwest::Error> {
    let mut request = c
        .post(format!("{base}/v1/memories"))
        .bearer_auth(ALEX)
        .body(body);
    if let Some(content_type) = content_type {
        request = request.header("content-type", content_type);
    }
    let response = request.send().await?;
    let status = response.status();
    Ok((status, response.text().await?))
}

/// For cases where the server may close the connection before answering (a
/// refusal with no content). A closed or reset connection gives `None`. A
/// timeout is never accepted, because it means the endpoint stopped answering.
fn early_close(
    result: Result<(StatusCode, String), reqwest::Error>,
) -> Option<(StatusCode, String)> {
    match result {
        Ok(response) => Some(response),
        Err(error) if error.is_timeout() => panic!("endpoint did not answer: {error}"),
        Err(_) => None,
    }
}

fn assert_client_error(label: &str, result: &Option<(StatusCode, String)>, tmp: &str) {
    if let Some((status, text)) = result {
        assert!(status.is_client_error(), "{label}: {status} {text}");
        assert!(!text.contains(tmp), "{label} leaked a path: {text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_bodies_are_refused_with_413() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();
    let tmp = env.dir.path().display().to_string();

    // Above the 256 KiB transport limit.
    let huge = json!({"kind": "note", "key": "huge", "value": {"text": "a".repeat(300 * 1024)}})
        .to_string();
    let result = early_close(post_raw(&c, &base, Some("application/json"), huge).await);
    if let Some((status, _)) = &result {
        assert_eq!(*status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    // Under the transport limit, over the 64 KiB value limit.
    let big_value =
        json!({"kind": "note", "key": "big", "value": {"text": "a".repeat(70 * 1024)}}).to_string();
    let (status, text) = post_raw(&c, &base, Some("application/json"), big_value)
        .await
        .expect("value-size refusal returns a response");
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{text}");
    assert!(!text.contains(&tmp));
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_json_and_deep_nesting_are_rejected() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();
    let tmp = env.dir.path().display().to_string();

    let cases = vec![
        ("invalid json", "{not json".to_string()),
        ("truncated json", r#"{"kind":"note","key":"x""#.to_string()),
        (
            "array nested 10000 deep",
            format!(
                r#"{{"kind":"note","key":"deep","value":{}}}"#,
                "[".repeat(10_000) + &"]".repeat(10_000)
            ),
        ),
        (
            "object nested 10000 deep",
            format!(
                r#"{{"kind":"note","key":"deep","value":{}1{}}}"#,
                r#"{"a":"#.repeat(10_000),
                "}".repeat(10_000)
            ),
        ),
    ];
    for (label, body) in cases {
        let result = early_close(post_raw(&c, &base, Some("application/json"), body).await);
        assert_client_error(label, &result, &tmp);
        if let Some((status, _)) = &result {
            assert!(!status.is_success(), "{label}: {status}");
        }
    }
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_keys_are_refused_or_resolved_before_the_guard() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();

    // Duplicate top-level fields are rejected by the parser.
    let top = r#"{"kind":"note","key":"dup-top","namespace":"default","namespace":"b","value":{"text":"x"}}"#;
    let (status, text) = post_raw(&c, &base, Some("application/json"), top.to_string())
        .await
        .expect("answers");
    assert!(
        status.is_client_error(),
        "top-level duplicate: {status} {text}"
    );

    // Duplicate keys inside value: the last one wins for both guard and store,
    // so a secret in the winning field must still be refused.
    let nested = r#"{"kind":"note","key":"dup-nested","value":{"note":"ok","password":"","password":"hunter2-real"}}"#;
    let result =
        early_close(post_raw(&c, &base, Some("application/json"), nested.to_string()).await);
    if let Some((status, text)) = result {
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "nested duplicate: {status} {text}"
        );
    }
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ttl_edge_values_are_refused_without_panic() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();
    let tmp = env.dir.path().display().to_string();

    // A float that does not fit i64 fails to parse (4xx), never a 5xx.
    let cases = [
        ("ttl 1e308", "1e308", None),
        ("ttl -1", "-1", Some(StatusCode::BAD_REQUEST)),
        ("ttl 0", "0", Some(StatusCode::BAD_REQUEST)),
        (
            "ttl i64::MIN",
            "-9223372036854775808",
            Some(StatusCode::BAD_REQUEST),
        ),
        (
            "ttl i64::MAX",
            "9223372036854775807",
            Some(StatusCode::BAD_REQUEST),
        ),
        (
            "ttl just over cap",
            "315360001",
            Some(StatusCode::BAD_REQUEST),
        ),
    ];
    for (label, ttl, expected) in cases {
        let body = format!(
            r#"{{"kind":"note","key":"ttl-probe","value":{{"text":"x"}},"ttl_seconds":{ttl}}}"#
        );
        // A case with an expected status must get a response. Only the other
        // cases may see the connection close without an answer.
        let result = match expected {
            Some(_) => Some(
                post_raw(&c, &base, Some("application/json"), body)
                    .await
                    .expect(label),
            ),
            None => early_close(post_raw(&c, &base, Some("application/json"), body).await),
        };
        assert_client_error(label, &result, &tmp);
        if let (Some(expected), Some((status, text))) = (expected, &result) {
            assert_eq!(*status, expected, "{label}: {text}");
        }
    }
    assert_alive_and_healthy(&mut server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_or_missing_content_type_is_415() {
    let env = setup();
    let mut server = start(&env).await;
    let base = server.base();
    let c = client();
    let body = json!({"kind": "note", "key": "ct", "value": {"text": "x"}}).to_string();

    for content_type in [
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        None,
    ] {
        let (status, text) = post_raw(&c, &base, content_type, body.clone())
            .await
            .expect("415 refusal returns a response");
        assert_eq!(
            status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{content_type:?}: {text}"
        );
    }
    assert_alive_and_healthy(&mut server).await;
}

// ---------------------------------------------------------------------------
// 7. HTTP method confusion
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unexpected_methods_expose_no_data() {
    let env = setup();
    let mut server = start(&env).await;
    let (base, c) = (server.base(), client());
    let (status, body) = save(&c, &base, ALEX, note("method-probe", SECRET_TEXT)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = json_of(&body)["memory"]["id"].as_str().unwrap().to_string();

    let paths = [
        "/v1/memories".to_string(),
        format!("/v1/memories/{id}"),
        "/v1/health".to_string(),
    ];
    let mut failures = Vec::new();
    for method in ["PUT", "PATCH", "OPTIONS", "TRACE"] {
        let method_value = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        for path in &paths {
            for token in [Some(ALEX), None] {
                let mut request = c.request(method_value.clone(), format!("{base}{path}"));
                if let Some(token) = token {
                    request = request.bearer_auth(token);
                }
                let (status, text) = send(request).await;
                if status.is_success() || text.contains(SECRET_TEXT) || text.contains(ALEX) {
                    failures.push(format!(
                        "{method} {path} token={}: {status}",
                        token.is_some()
                    ));
                }
            }
        }
    }
    assert_no_failures("method confusion", &failures);

    // HEAD is served for GET routes. It must carry no body. The decoded client
    // cannot show bytes after the headers, so read the raw response instead.
    let heads = [
        (
            "/v1/memories?namespace=default".to_string(),
            vec![bearer(ALEX)],
            StatusCode::OK,
        ),
        (
            format!("/v1/memories/{id}"),
            vec![bearer(ALEX)],
            StatusCode::OK,
        ),
        (
            format!("/v1/memories/{id}"),
            vec![],
            StatusCode::UNAUTHORIZED,
        ),
    ];
    for (target, headers, expected) in heads {
        let raw = raw_exchange(server.port, &http("HEAD", &target, headers, b""));
        assert_eq!(raw.status(), Some(expected.as_u16()), "HEAD {target}");
        assert!(
            raw.body().is_empty(),
            "HEAD {target} sent bytes after the headers: {:?}",
            raw.body()
        );
    }
    assert_alive_and_healthy(&mut server).await;
}

// ---------------------------------------------------------------------------
// 8. Header injection and request smuggling
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crlf_in_query_string_is_not_reflected_as_a_header() {
    let env = setup();
    let server = start(&env).await;
    let raw = raw_exchange(
        server.port,
        &http(
            "GET",
            "/v1/memories?namespace=default&q=x%0d%0aX-Injected:%20yes%0d%0a%0d%0aHTTP/1.1%20200%20OK",
            vec![bearer(ALEX)],
            b"",
        ),
    );
    assert_eq!(raw.statuses(), vec![200u16], "{}", raw.0);
    assert!(!raw.0.contains("X-Injected"), "{}", raw.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn literal_crlf_in_request_target_is_refused() {
    let env = setup();
    let server = start(&env).await;
    let request = format!(
        "GET /v1/memories?namespace=default&q=x\r\nX-Injected: yes HTTP/1.1\r\nAuthorization: Bearer {ALEX}\r\n\r\n"
    );
    let raw = raw_exchange(server.port, request.as_bytes());
    assert!(
        !raw.statuses().iter().any(|s| (200..300).contains(s)),
        "{}",
        raw.0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_header_spoofing_changes_nothing() {
    let env = setup();
    let server = start(&env).await;
    let spoofed = vec![("Host", b"evil.example.com".to_vec())];

    let raw = raw_exchange(
        server.port,
        &http("GET", "/v1/health", spoofed.clone(), b""),
    );
    assert_eq!(raw.status(), Some(200), "{}", raw.0);
    assert!(!raw.body().contains("evil.example"));

    // A spoofed host or forwarded-for header does not stand in for a token.
    let mut headers = spoofed;
    headers.push(("X-Forwarded-For", b"127.0.0.1".to_vec()));
    headers.push(("X-Real-IP", b"127.0.0.1".to_vec()));
    let raw = raw_exchange(
        server.port,
        &http("GET", "/v1/memories?namespace=default", headers, b""),
    );
    assert_eq!(raw.status(), Some(401), "{}", raw.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cl_te_and_te_cl_smuggling_does_not_desync() {
    let env = setup();
    let server = start(&env).await;
    let smuggled = "GET /v1/memories?namespace=default HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let variants = [
        // Content-Length counts the chunked terminator only.
        format!(
            "POST /v1/memories HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ALEX}\r\nContent-Type: application/json\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{smuggled}"
        ),
        // Transfer-Encoding listed first, Content-Length second.
        format!(
            "POST /v1/memories HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ALEX}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{smuggled}"
        ),
    ];
    let mut failures = Vec::new();
    for (i, request) in variants.iter().enumerate() {
        let raw = raw_exchange(server.port, request.as_bytes());
        let statuses = raw.statuses();
        if statuses.is_empty() {
            failures.push(format!("variant {i}: no response at all"));
        }
        // At most one response per request sent (two requests in total).
        if statuses.len() > 2 {
            failures.push(format!("variant {i}: extra responses {statuses:?}"));
        }
        // The smuggled request carries no Authorization header, so it must not succeed.
        if statuses.iter().skip(1).any(|s| (200..300).contains(s)) {
            failures.push(format!(
                "variant {i}: smuggled request answered {statuses:?}"
            ));
        }
    }
    assert_no_failures("smuggling", &failures);
}

// ---------------------------------------------------------------------------
// 9. Information disclosure
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_bodies_do_not_reveal_other_scope_existence() {
    let env = setup();
    let server = start(&env).await;
    let (base, c) = (server.base(), client());
    let (status, text) = save(&c, &base, ALEX, note("disclosure", "disclosure-marker")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let id = json_of(&text)["memory"]["id"].as_str().unwrap().to_string();
    let random = uuid::Uuid::new_v4().to_string();

    // Existing record, owned by another agent.
    let other_get = send(c.get(format!("{base}/v1/memories/{id}")).bearer_auth(OTHER)).await;
    // Nonexistent record, valid token.
    let missing_get = send(
        c.get(format!("{base}/v1/memories/{random}"))
            .bearer_auth(ALEX),
    )
    .await;
    // Existing record, scoped agent outside its namespace.
    let scoped_get = send(
        c.get(format!("{base}/v1/memories/{id}"))
            .bearer_auth(SCOPED),
    )
    .await;
    assert_eq!(other_get, missing_get, "other-scope vs nonexistent differ");
    assert_eq!(scoped_get, missing_get, "scoped vs nonexistent differ");
    assert!(!other_get.1.contains(&id), "error body echoes the id");

    let other_delete = send(
        c.delete(format!("{base}/v1/memories/{id}"))
            .bearer_auth(OTHER),
    )
    .await;
    let missing_delete = send(
        c.delete(format!("{base}/v1/memories/{random}"))
            .bearer_auth(ALEX),
    )
    .await;
    assert_eq!(other_delete, missing_delete, "delete responses differ");

    // A bad token is a different error. That reveals token validity only,
    // not whether any memory exists.
    let bad_token = send(
        c.get(format!("{base}/v1/memories/{id}"))
            .bearer_auth("nope"),
    )
    .await;
    assert_eq!(bad_token.0, StatusCode::UNAUTHORIZED);
    assert!(!bad_token.1.contains(&id));
}

// ---------------------------------------------------------------------------
// 10. Health endpoint
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_leaks_no_token_hash_config_or_key_path() {
    let env = setup();
    let server = start(&env).await;
    let c = client();
    let base = server.base();

    let (status, unauth) = send(c.get(format!("{base}/v1/health"))).await;
    assert_eq!(status, StatusCode::OK);
    let (_, bad) = send(c.get(format!("{base}/v1/health")).bearer_auth("nope")).await;

    let hashes = [hash_token(ALEX), hash_token(OTHER), hash_token(SCOPED)];
    let mut forbidden: Vec<String> = hashes.to_vec();
    forbidden.extend(hashes.iter().map(|hash| hash[..16].to_string()));
    forbidden.extend([ALEX, OTHER, SCOPED].iter().map(|token| token.to_string()));
    forbidden.extend(
        [&env.config, &env.key, &env.db, &env.audit]
            .iter()
            .map(|path| path.display().to_string()),
    );
    forbidden.push(env.dir.path().display().to_string());
    forbidden.extend(["config.json", "memory.key", "memory.db", "audit.log"].map(String::from));

    let mut failures = Vec::new();
    for (label, body) in [("anonymous", &unauth), ("bad token", &bad)] {
        for needle in &forbidden {
            if body.contains(needle.as_str()) {
                failures.push(format!("{label} health contains {needle:?}"));
            }
        }
    }
    assert_no_failures("health disclosure", &failures);
}
