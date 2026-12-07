//! The MCP proxy sends Cloudflare Access service-token headers only when both
//! values are configured. A local server records the headers it receives.

use coffer::memory::upstream::{AccessToken, Upstream};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tempfile::TempDir;

/// Serves one request with a fixed JSON body, and returns the raw request head.
fn one_shot_server() -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
        }
        sender
            .send(String::from_utf8_lossy(&head).to_string())
            .unwrap();
        let body = r#"{"agent":"alex"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    (base, receiver)
}

#[tokio::test]
async fn access_headers_are_sent_when_configured() {
    let (base, received) = one_shot_server();
    let access = AccessToken::new("client-id-123", "client-secret-456").unwrap();
    let upstream = Upstream::with_access(&base, "agent-token", Some(access)).unwrap();
    assert_eq!(upstream.whoami().await.unwrap(), "alex");

    let head = received.recv().unwrap().to_ascii_lowercase();
    assert!(
        head.contains("cf-access-client-id: client-id-123"),
        "{head}"
    );
    assert!(
        head.contains("cf-access-client-secret: client-secret-456"),
        "{head}"
    );
    assert!(head.contains("authorization: bearer agent-token"), "{head}");
}

#[tokio::test]
async fn access_headers_are_absent_without_a_service_token() {
    let (base, received) = one_shot_server();
    let upstream = Upstream::new(&base, "agent-token").unwrap();
    assert_eq!(upstream.whoami().await.unwrap(), "alex");

    let head = received.recv().unwrap().to_ascii_lowercase();
    assert!(!head.contains("cf-access-"), "{head}");
}

/// Serves `count` requests, answering 403 unless both Access headers are
/// present, and returns each request head it saw. `whoami` answers with
/// `agent`, so a startup test can exercise the token-owner check.
fn access_gated_server(count: usize, agent: &str) -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let agent = agent.to_string();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_string();
            let lowered = head.to_ascii_lowercase();
            let passed = lowered.contains("cf-access-client-id: client-id-123")
                && lowered.contains("cf-access-client-secret: client-secret-456");
            let whoami = format!(r#"{{"agent":"{agent}"}}"#);
            let (status, body) = if passed {
                ("200 OK", whoami.as_str())
            } else {
                ("403 Forbidden", r#"{"ok":false}"#)
            };
            sender.send(head).unwrap();
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (base, receiver)
}

/// Startup runs `health` and then `whoami`; both must carry the Access
/// headers or a policy covering every route stops the proxy.
#[tokio::test]
async fn startup_checks_send_access_headers_on_health_and_whoami() {
    let (base, received) = access_gated_server(2, "alex");
    let access = AccessToken::new("client-id-123", "client-secret-456").unwrap();
    let upstream = Upstream::with_access(&base, "agent-token", Some(access)).unwrap();
    upstream.health().await.unwrap();
    assert_eq!(upstream.whoami().await.unwrap(), "alex");

    let health = received.recv().unwrap().to_ascii_lowercase();
    assert!(
        health.contains("cf-access-client-id: client-id-123"),
        "{health}"
    );
    assert!(
        health.contains("cf-access-client-secret: client-secret-456"),
        "{health}"
    );
    assert!(
        !health.contains("authorization:"),
        "health must not carry the agent token: {health}"
    );

    let whoami = received.recv().unwrap().to_ascii_lowercase();
    assert!(
        whoami.contains("cf-access-client-id: client-id-123"),
        "{whoami}"
    );
    assert!(
        whoami.contains("cf-access-client-secret: client-secret-456"),
        "{whoami}"
    );
}

#[test]
fn a_single_access_value_is_refused() {
    assert!(AccessToken::new("client-id-123", "").is_err());
    assert!(AccessToken::new("  ", "client-secret-456").is_err());
}

/// The binary below reads the Access pair from its environment, so it must
/// enforce both-or-neither before sending any request.
fn memory_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_coffer-memory"));
    command
        .args(["--config", "/nonexistent/memory.json"])
        .env("RUST_LOG", "error")
        .env_remove("COFFER_MEMORY_TOKEN")
        .env_remove("COFFER_MEMORY_UPSTREAM")
        .env_remove("COFFER_MEMORY_ACCESS_CLIENT_ID")
        .env_remove("COFFER_MEMORY_ACCESS_CLIENT_SECRET");
    command
}

fn write_token(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("agent.token");
    std::fs::write(&path, "token-for-alex\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn assert_access_headers(head: &str) {
    assert!(
        head.contains("cf-access-client-id: client-id-123"),
        "{head}"
    );
    assert!(
        head.contains("cf-access-client-secret: client-secret-456"),
        "{head}"
    );
}

#[test]
fn binary_refuses_a_single_access_value() {
    // Nothing listens here: a refusal must happen before any connection.
    let upstream = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    };
    let dir = TempDir::new().unwrap();
    let token_file = write_token(dir.path());

    for (id, secret) in [
        (Some("client-id-123"), None),
        (None, Some("client-secret-456")),
    ] {
        let mut command = memory_command();
        command
            .args(["mcp", "--agent", "alex", "--token-file"])
            .arg(&token_file)
            .args(["--upstream", &upstream])
            .stdin(Stdio::null());
        if let Some(id) = id {
            command.env("COFFER_MEMORY_ACCESS_CLIENT_ID", id);
        }
        if let Some(secret) = secret {
            command.env("COFFER_MEMORY_ACCESS_CLIENT_SECRET", secret);
        }
        let output = command.output().unwrap();
        assert!(
            !output.status.success(),
            "a single Access value must be refused"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(
                "set both COFFER_MEMORY_ACCESS_CLIENT_ID and \
                 COFFER_MEMORY_ACCESS_CLIENT_SECRET, or neither"
            ),
            "{stderr}"
        );
    }
}

/// The spawned proxy, not the library in isolation, must send the Access
/// headers on health and then whoami, and reach the MCP loop only after both.
#[test]
fn binary_startup_sends_access_headers_on_health_then_whoami() {
    let (base, received) = access_gated_server(2, "alex");
    let dir = TempDir::new().unwrap();
    let token_file = write_token(dir.path());

    let mut child = memory_command()
        .args(["mcp", "--agent", "alex", "--token-file"])
        .arg(&token_file)
        .args(["--upstream", &base])
        .env("COFFER_MEMORY_ACCESS_CLIENT_ID", "client-id-123")
        .env("COFFER_MEMORY_ACCESS_CLIENT_SECRET", "client-secret-456")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let health = received
        .recv_timeout(Duration::from_secs(10))
        .expect("startup must request /v1/health first")
        .to_ascii_lowercase();
    assert!(health.starts_with("get /v1/health "), "{health}");
    assert_access_headers(&health);
    assert!(
        !health.contains("authorization:"),
        "health must not carry the agent token: {health}"
    );

    let whoami = received
        .recv_timeout(Duration::from_secs(10))
        .expect("startup must request /v1/whoami second")
        .to_ascii_lowercase();
    assert!(whoami.starts_with("get /v1/whoami "), "{whoami}");
    assert_access_headers(&whoami);
    assert!(
        whoami.contains("authorization: bearer token-for-alex"),
        "{whoami}"
    );

    // Both checks passed, so the process is now the MCP server.
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).ok();
        let _ = sender.send(line);
    });
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    )
    .unwrap();
    let line = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("the proxy should answer initialize");
    let response: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(response["result"]["serverInfo"]["name"], "coffer-memory");

    child.kill().ok();
    child.wait().ok();
}

/// A valid token behind a passing Access check still must not run calls under
/// the wrong agent label.
#[test]
fn binary_refuses_a_token_whose_owner_is_not_the_agent_behind_access() {
    let (base, received) = access_gated_server(2, "bob");
    let dir = TempDir::new().unwrap();
    let token_file = write_token(dir.path());

    let output = memory_command()
        .args(["mcp", "--agent", "alex", "--token-file"])
        .arg(&token_file)
        .args(["--upstream", &base])
        .env("COFFER_MEMORY_ACCESS_CLIENT_ID", "client-id-123")
        .env("COFFER_MEMORY_ACCESS_CLIENT_SECRET", "client-secret-456")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(!output.status.success(), "the mismatch must stop startup");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("token belongs to agent bob, not --agent alex"),
        "{stderr}"
    );

    // The mismatch could only be seen after the gated health check passed.
    let health = received
        .recv_timeout(Duration::from_secs(10))
        .expect("startup must request /v1/health first")
        .to_ascii_lowercase();
    assert!(health.starts_with("get /v1/health "), "{health}");
    assert_access_headers(&health);
    let whoami = received
        .recv_timeout(Duration::from_secs(10))
        .expect("startup must request /v1/whoami second")
        .to_ascii_lowercase();
    assert!(whoami.starts_with("get /v1/whoami "), "{whoami}");
    assert_access_headers(&whoami);
}
