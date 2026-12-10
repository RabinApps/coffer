//! OpenBao passphrase lifecycle for coffer-memory.
//!
//! The config's `passphrase_openbao` source is read exactly once, at startup.
//! The derived key stays in memory, so the running service does not contact
//! OpenBao again. These tests prove that, and check that a restart fails closed
//! when OpenBao is unreachable or the stored secret no longer matches the
//! database.

use coffer::memory::auth::hash_token;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";
const WRONG_PASSPHRASE: &str = "not the passphrase at all";
const BAO_TOKEN: &str = "bao-test-token-for-runtime-read";
const AGENT_TOKEN: &str = "agent-token-openbao-runtime";
const SECRET_PATH: &str = "secret/data/coffer/memory";

fn read_head(stream: &mut std::net::TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 512];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn kv_body(field: &str, value: &str) -> String {
    json!({ "data": { "data": { field: value } } }).to_string()
}

/// A loopback OpenBao stand-in that can change its answer and count requests.
struct MockBao {
    port: u16,
    requests: Arc<AtomicUsize>,
    response: Arc<Mutex<(u16, String)>>,
}

impl MockBao {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(AtomicUsize::new(0));
        let response = Arc::new(Mutex::new((200u16, String::new())));

        let thread_requests = requests.clone();
        let thread_response = response.clone();
        std::thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let head = read_head(&mut stream);
            if !head.is_empty() {
                thread_requests.fetch_add(1, Ordering::SeqCst);
            }
            let (status, body) = thread_response.lock().unwrap().clone();
            let reason = if status == 200 { "OK" } else { "Forbidden" };
            let payload = if body.is_empty() {
                r#"{"errors":["permission denied"]}"#.to_string()
            } else {
                body
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            stream.write_all(response.as_bytes()).ok();
        });

        Self {
            port,
            requests,
            response,
        }
    }

    fn addr(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn set(&self, status: u16, body: &str) {
        *self.response.lock().unwrap() = (status, body.to_string());
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_config(dir: &Path, port: u16, addr: &str) -> PathBuf {
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join("audit.log"),
        "trusted_host": true,
        "crypto": { "algorithm": "aes-256-gcm" },
        "passphrase_openbao": { "addr": addr, "path": SECRET_PATH },
        "agents": { "alex": { "token_hash": hash_token(AGENT_TOKEN), "namespaces": [] } }
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn run(config: &Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut pipe = child.stdin.take().unwrap();
        if let Some(stdin) = stdin {
            pipe.write_all(stdin.as_bytes()).ok();
        }
    }
    child.wait_with_output().unwrap()
}

fn check(config: &Path, token: &str) -> Output {
    run(
        config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{token}\n")),
    )
}

struct Serve(std::process::Child);
impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_serve(config: &Path, port: u16) -> Serve {
    let mut child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .arg("--openbao-token-stdin")
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{BAO_TOKEN}").unwrap();
    }

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");
    for _ in 0..200 {
        let healthy = client
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if healthy {
            return Serve(child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passphrase_is_fetched_once_and_runtime_works_without_openbao() {
    let dir = TempDir::new().unwrap();
    let bao = MockBao::start();
    bao.set(200, &kv_body("passphrase", PASSPHRASE));
    let port = free_port();
    let config = write_config(dir.path(), port, &bao.addr());

    let _serve = start_serve(&config, port).await;
    assert_eq!(bao.requests(), 1, "startup must fetch the passphrase once");

    // OpenBao now refuses every request, but the service holds the key.
    bao.set(403, r#"{"errors":["permission denied"]}"#);

    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();
    let saved = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(AGENT_TOKEN)
        .json(&json!({ "kind": "note", "key": "after-bao", "value": { "text": "still works" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(saved.status(), reqwest::StatusCode::OK);

    let listed: Value = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(AGENT_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["count"], 1);

    assert_eq!(
        bao.requests(),
        1,
        "runtime operations must not re-fetch the passphrase"
    );
}

#[test]
fn restart_fails_closed_when_openbao_is_unreachable() {
    let dir = TempDir::new().unwrap();
    let bao = MockBao::start();
    bao.set(200, &kv_body("passphrase", PASSPHRASE));
    let config = write_config(dir.path(), 1, &bao.addr());
    let created = check(&config, BAO_TOKEN);
    assert!(created.status.success(), "{created:?}");

    // Point the config at a closed loopback port and try to start again.
    let closed_port = free_port();
    let config = write_config(dir.path(), 1, &format!("http://127.0.0.1:{closed_port}"));
    let output = check(&config, BAO_TOKEN);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("read the memory passphrase"), "{stderr}");
    assert!(!stderr.contains(PASSPHRASE), "{stderr}");
    assert!(!stderr.contains(BAO_TOKEN), "{stderr}");
}

#[test]
fn restart_fails_closed_when_the_stored_secret_changed() {
    let dir = TempDir::new().unwrap();
    let bao = MockBao::start();
    bao.set(200, &kv_body("passphrase", PASSPHRASE));
    let config = write_config(dir.path(), 1, &bao.addr());
    let created = check(&config, BAO_TOKEN);
    assert!(created.status.success(), "{created:?}");

    bao.set(200, &kv_body("passphrase", WRONG_PASSPHRASE));
    let output = check(&config, BAO_TOKEN);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("passphrase rejected"), "{stderr}");
    assert!(!stderr.contains(PASSPHRASE), "{stderr}");
    assert!(!stderr.contains(WRONG_PASSPHRASE), "{stderr}");
    assert!(!stderr.contains(BAO_TOKEN), "{stderr}");
}
