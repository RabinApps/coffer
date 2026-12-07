//! MCP proxy mode: `coffer-memory mcp --upstream` forwards tool calls to a
//! running `serve` that holds the passphrase-derived key. The MCP process
//! never receives the passphrase or any key.

use coffer::memory::auth::hash_token;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";
const TOKEN: &str = "mem_proxy_test_token_alex";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Untrusted-host config: no key file, the key comes from the passphrase.
fn write_config(dir: &Path, port: u16) -> PathBuf {
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join("audit.log"),
        "trusted_host": false,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": { "alex": { "token_hash": hash_token(TOKEN), "namespaces": [] } }
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn write_token(dir: &Path, token: &str) -> PathBuf {
    let path = dir.join("agent.token");
    std::fs::write(&path, format!("{token}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

/// Starts `serve` with the passphrase on stdin, then waits for health. The
/// caller kills the child; the test is responsible for that.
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
    use std::io::Read;
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response.starts_with("HTTP/1.1 200")
}

/// Runs `mcp --upstream` with the given JSON-RPC lines, closes stdin, and
/// returns each response line parsed as JSON.
fn run_mcp(upstream: &str, token_file: &Path, requests: &[Value]) -> (Vec<Value>, bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args(["--config", "/nonexistent/memory.json"])
        .args(["mcp", "--agent", "alex", "--token-file"])
        .arg(token_file)
        .args(["--upstream", upstream])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for request in requests {
            writeln!(stdin, "{request}").unwrap();
        }
    }
    let stdout = child.stdout.take().unwrap();
    let lines: Vec<Value> = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(&line).unwrap())
        .collect();
    let status = child.wait().unwrap();
    (lines, status.success())
}

fn call(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments }
    })
}

/// The text of a tool result, parsed back to JSON when it is a success.
fn tool_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn proxy_round_trip_save_get_search_forget() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    let token_file = write_token(dir.path(), TOKEN);
    let mut serve = start_serve(&config, port, dir.path());
    let upstream = format!("http://127.0.0.1:{port}");

    let (responses, ok) = run_mcp(
        &upstream,
        &token_file,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            call(
                2,
                "memory_save",
                json!({"kind":"note","key":"proxy-note","value":{"text":"hello via proxy"}}),
            ),
        ],
    );
    assert!(ok, "mcp should exit cleanly at EOF");
    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        "coffer-memory"
    );
    assert_eq!(
        responses[1]["result"]["isError"], false,
        "{:?}",
        responses[1]
    );
    let saved: Value = serde_json::from_str(&tool_text(&responses[1])).unwrap();
    let id = saved["memory"]["id"].as_str().unwrap().to_string();

    let (responses, _) = run_mcp(
        &upstream,
        &token_file,
        &[
            call(3, "memory_get", json!({"id": id})),
            call(4, "memory_search", json!({"query": "proxy"})),
            call(5, "memory_forget", json!({"id": id})),
            call(6, "memory_get", json!({"id": id})),
        ],
    );
    let got: Value = serde_json::from_str(&tool_text(&responses[0])).unwrap();
    assert_eq!(got["memory"]["value"]["text"], "hello via proxy");

    let found: Value = serde_json::from_str(&tool_text(&responses[1])).unwrap();
    assert_eq!(found["count"], 1, "{found}");

    assert_eq!(responses[2]["result"]["isError"], false);
    assert_eq!(responses[3]["result"]["isError"], true);
    assert_eq!(tool_text(&responses[3]), "memory not found");

    serve.kill().ok();
    serve.wait().ok();
}

#[test]
fn proxy_passes_refusals_through_with_their_detail() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    let token_file = write_token(dir.path(), TOKEN);
    let mut serve = start_serve(&config, port, dir.path());
    let upstream = format!("http://127.0.0.1:{port}");

    let (responses, _) = run_mcp(
        &upstream,
        &token_file,
        &[call(
            1,
            "memory_save",
            json!({"kind":"not-a-kind","key":"x","value":{"text":"y"}}),
        )],
    );
    assert_eq!(responses[0]["result"]["isError"], true);
    assert!(!tool_text(&responses[0]).is_empty());
    assert_ne!(tool_text(&responses[0]), "internal error");

    serve.kill().ok();
    serve.wait().ok();
}

#[test]
fn proxy_refuses_a_token_the_service_rejects_at_startup() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port);
    let wrong = write_token(dir.path(), "mem_not_the_right_token");
    let mut serve = start_serve(&config, port, dir.path());
    let upstream = format!("http://127.0.0.1:{port}");

    // The identity check runs before any tool call, so the process exits with
    // the refusal and no JSON-RPC session starts.
    let output = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args([
            "--config",
            "/nonexistent/memory.json",
            "mcp",
            "--agent",
            "alex",
        ])
        .arg("--token-file")
        .arg(&wrong)
        .args(["--upstream", &upstream])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("refused"), "{stderr}");

    serve.kill().ok();
    serve.wait().ok();
}

#[test]
fn proxy_refuses_remote_plain_http_without_contacting_it() {
    let dir = TempDir::new().unwrap();
    let token_file = write_token(dir.path(), TOKEN);
    let output = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args([
            "--config",
            "/nonexistent/memory.json",
            "mcp",
            "--agent",
            "alex",
        ])
        .arg("--token-file")
        .arg(&token_file)
        .args(["--upstream", "http://203.0.113.7:8301"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("loopback"), "{stderr}");
}

#[test]
fn proxy_fails_at_startup_when_service_is_unreachable() {
    let dir = TempDir::new().unwrap();
    let token_file = write_token(dir.path(), TOKEN);
    let port = free_port();
    let output = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .args([
            "--config",
            "/nonexistent/memory.json",
            "mcp",
            "--agent",
            "alex",
        ])
        .arg("--token-file")
        .arg(&token_file)
        .args(["--upstream", &format!("http://127.0.0.1:{port}")])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot reach the memory service"),
        "{stderr}"
    );
}
