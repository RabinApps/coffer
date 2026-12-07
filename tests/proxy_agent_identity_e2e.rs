//! Proxy mode checks that `--agent` names the owner of the token. The service
//! picks the acting agent from the bearer token, so a mismatched label must be
//! refused at startup rather than run calls as the token's owner.

use coffer::memory::auth::hash_token;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";
const ALEX_TOKEN: &str = "mem_identity_test_token_alex";
const BOB_TOKEN: &str = "mem_identity_test_token_bob";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Two agents, each with its own token. Untrusted-host config: the key comes
/// from the passphrase.
fn write_config(dir: &Path, port: u16) -> PathBuf {
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join("audit.log"),
        "trusted_host": false,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": { "token_hash": hash_token(ALEX_TOKEN), "namespaces": [] },
            "bob": { "token_hash": hash_token(BOB_TOKEN), "namespaces": [] }
        }
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn write_token(dir: &Path, name: &str, token: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("{token}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// Starts `serve` with the passphrase on stdin, then waits for health. The
/// caller kills the child.
#[allow(clippy::zombie_processes)]
fn start_serve(config: &Path, port: u16, dir: &Path) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .arg("--passphrase-stdin")
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("serve.log")).unwrap())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{PASSPHRASE}").unwrap();
    }
    for _ in 0..200 {
        if health_ok(port) {
            return child;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().ok();
    panic!("serve did not become healthy");
}

fn health_ok(port: u16) -> bool {
    http_status(port, "/v1/health", None).starts_with("HTTP/1.1 200")
}

/// Sends one GET and returns the raw response. `auth` is the full
/// Authorization header value, if any.
fn http_get(port: u16, path: &str, auth: Option<&str>) -> String {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return String::new();
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let authorization = auth
        .map(|value| format!("Authorization: {value}\r\n"))
        .unwrap_or_default();
    stream
        .write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\n{authorization}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

fn http_status(port: u16, path: &str, auth: Option<&str>) -> String {
    http_get(port, path, auth)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// Runs `mcp --upstream` as `agent` with the given token file and JSON-RPC
/// lines. Returns the parsed response lines, the exit success, and stderr.
fn run_mcp(
    agent: &str,
    upstream: &str,
    token_file: &Path,
    requests: &[Value],
) -> (Vec<Value>, bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args(["--config", "/nonexistent/memory.json"])
        .args(["mcp", "--agent", agent, "--token-file"])
        .arg(token_file)
        .args(["--upstream", upstream])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        // A refused startup closes stdout and exits, so a write may hit a broken pipe.
        for request in requests {
            let _ = writeln!(stdin, "{request}");
        }
    }
    let stdout = child.stdout.take().unwrap();
    let lines: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(&line).unwrap())
        .collect();
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    (lines, status.success(), stderr)
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

#[test]
fn whoami_names_the_token_owner_and_refuses_missing_token() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    let mut serve = start_serve(&config, port, dir.path());

    let bearer = format!("Bearer {ALEX_TOKEN}");
    let response = http_get(port, "/v1/whoami", Some(&bearer));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains(r#""agent":"alex""#), "{response}");

    let status = http_status(port, "/v1/whoami", None);
    assert!(status.starts_with("HTTP/1.1 401"), "{status}");
    let status = http_status(port, "/v1/whoami", Some("Bearer mem_not_a_token"));
    assert!(status.starts_with("HTTP/1.1 401"), "{status}");

    serve.kill().ok();
    serve.wait().ok();
}

#[test]
fn matching_agent_label_starts_and_runs_calls() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    let token_file = write_token(dir.path(), "alex.token", ALEX_TOKEN);
    let mut serve = start_serve(&config, port, dir.path());
    let upstream = format!("http://127.0.0.1:{port}");

    let (responses, ok, stderr) = run_mcp(
        "alex",
        &upstream,
        &token_file,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            call(
                2,
                "memory_save",
                json!({"kind":"note","key":"identity-note","value":{"text":"from alex"}}),
            ),
        ],
    );
    assert!(ok, "mcp should exit cleanly at EOF: {stderr}");
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "coffer-memory"
    );
    assert_eq!(
        responses[1]["result"]["isError"], false,
        "{:?}",
        responses[1]
    );

    serve.kill().ok();
    serve.wait().ok();
}

#[test]
fn mismatched_agent_label_is_refused_at_startup() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    // Bob's valid token, but the operator passes --agent alex.
    let bob_file = write_token(dir.path(), "bob.token", BOB_TOKEN);
    let mut serve = start_serve(&config, port, dir.path());
    let upstream = format!("http://127.0.0.1:{port}");

    let (responses, ok, stderr) = run_mcp(
        "alex",
        &upstream,
        &bob_file,
        &[call(1, "memory_list", json!({}))],
    );
    assert!(!ok, "mismatched agent must not start");
    assert!(
        responses.is_empty(),
        "no tool call may be answered: {responses:?}"
    );
    assert!(stderr.contains("token belongs to agent"), "{stderr}");
    assert!(stderr.contains("bob"), "{stderr}");

    serve.kill().ok();
    serve.wait().ok();
}
