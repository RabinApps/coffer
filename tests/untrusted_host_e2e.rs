//! Coffer on an untrusted host: a token file and exec actions are refused at
//! startup, and a token passed on stdin is accepted and kept in memory.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;

/// An https OpenBao address that nothing listens on. Startup tolerates it: the
/// token renewal is best-effort and only logs a warning.
const UNREACHABLE_BAO: &str = "https://127.0.0.1:9";

fn write_config(dir: &Path, port: u16, extra: Value) -> PathBuf {
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": UNREACHABLE_BAO,
        "audit_log": dir.join("audit.log"),
        "agents": {}
    });
    for (key, value) in extra.as_object().unwrap() {
        config[key] = value.clone();
    }
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn run_coffer(config: &Path, extra_args: &[&str], stdin: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(config)
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The child may exit on a config error before it reads stdin, so a broken
    // pipe is expected. The tests assert on the exit status and stderr.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

/// Removes terminal colour codes that the tracing formatter adds to log lines.
fn strip_ansi(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn health_ok(port: u16) -> bool {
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

#[test]
fn token_file_is_refused_on_untrusted_host() {
    let dir = TempDir::new().unwrap();
    let config = write_config(
        dir.path(),
        free_port(),
        json!({ "token_file": dir.path().join("token") }),
    );
    let output = run_coffer(&config, &[], "");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("token_file"), "{stderr}");
}

#[test]
fn startup_without_any_token_source_is_refused() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), free_port(), json!({}));
    let output = run_coffer(&config, &[], "");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--openbao-token-stdin"), "{stderr}");
}

#[test]
fn exec_action_is_refused_on_untrusted_host() {
    let dir = TempDir::new().unwrap();
    let config = write_config(
        dir.path(),
        free_port(),
        json!({
            "agents": {
                "hermes": {
                    "token_sha256": "a".repeat(64),
                    "secrets": {
                        "demo": {
                            "path": "secret/data/agents/hermes/demo",
                            "actions": {
                                "run": { "type": "exec", "command": ["/bin/echo", "hi"] }
                            }
                        }
                    }
                }
            }
        }),
    );
    let output = run_coffer(&config, &["--openbao-token-stdin"], "token");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("allow_on_untrusted_host"), "{stderr}");
}

#[test]
fn stdin_token_starts_and_serves_health_on_untrusted_host() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port, json!({}));

    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(&config)
        .arg("--openbao-token-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"s.not-a-real-token\n")
        .unwrap();

    let mut ready = false;
    for _ in 0..100 {
        if health_ok(port) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = strip_ansi(&String::from_utf8_lossy(&output.stderr));
    assert!(ready, "server did not serve health: {stderr}");
    assert!(stderr.contains("host trust posture"), "{stderr}");
    assert!(stderr.contains("trusted_host=false"), "{stderr}");
    assert!(
        !stderr.contains("s.not-a-real-token"),
        "token leaked to logs"
    );
}

/// Minimal raw HTTP POST. Returns the status line and body.
fn post(port: u16, path: &str, bearer: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, response)
}

#[test]
fn reload_to_untrusted_stops_token_file_use() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, "s.file-token\n").unwrap();
    let agent_token = "cof_reload_test_token";
    let agents = json!({
        "hermes": { "token_sha256": hash_hex(agent_token), "secrets": {} }
    });
    let config = write_config(
        dir.path(),
        port,
        json!({
            "trusted_host": true,
            "token_file": token_path,
            "agents": agents,
        }),
    );

    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer"))
        .arg("--config")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if health_ok(port) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        child.kill().ok();
        child.wait().ok();
        panic!("coffer did not become healthy on port {port}");
    }

    // Trusted: the renew route reaches OpenBao, which is unreachable, so it fails upstream.
    let (before, _) = post(port, "/v1/token/renew", agent_token);
    assert_ne!(before, 500, "trusted host should attempt the renewal");

    // Reload to untrusted: remove the token file and turn trust off.
    let untrusted = json!({
        "listen": "127.0.0.1",
        "port": port,
        "openbao_addr": UNREACHABLE_BAO,
        "audit_log": dir.path().join("audit.log"),
        "trusted_host": false,
        "agents": agents,
    });
    // Stage the file and rename it into place, so the server never reads a partial config.
    let staged = dir.path().join("config.json.tmp");
    std::fs::write(&staged, serde_json::to_vec_pretty(&untrusted).unwrap()).unwrap();
    std::fs::rename(&staged, &config).unwrap();

    // Poll until the reload takes effect, instead of sleeping once and asking once.
    let mut after = 0;
    for _ in 0..100 {
        after = post(port, "/v1/token/renew", agent_token).0;
        if after == 500 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().ok();
    child.wait().ok();
    assert_eq!(after, 500, "after reload, the token file must not be used");
}

/// SHA-256 hex digest, the form the agent entries in the config take.
fn hash_hex(token: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(token.as_bytes()))
}
