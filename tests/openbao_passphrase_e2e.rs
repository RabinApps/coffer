//! Startup passphrase from OpenBao: `coffer-memory --openbao-token-stdin` reads
//! the config's `passphrase_openbao` source once, at startup. These tests run
//! the real binary against a loopback stand-in for OpenBao's KV v2 read.

use coffer::memory::auth::hash_token;
use coffer::memory::crypto::Cipher;
use serde_json::json;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";
const WRONG_PASSPHRASE: &str = "not the passphrase at all";
const BAO_TOKEN: &str = "bao-test-token-for-startup-read";
const SECRET_PATH: &str = "secret/data/coffer/memory";

/// Reads one HTTP request head (up to the blank line) from the stream.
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

/// A loopback stand-in for OpenBao. It answers one connection: 200 with
/// `body` when the request names the expected path and token, otherwise 403.
fn mock_openbao(body: String) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let head = read_head(&mut stream);
        let wants_path = head.starts_with(&format!("GET /v1/{SECRET_PATH} "));
        let token_line = format!("x-vault-token: {BAO_TOKEN}");
        let has_token = head
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&token_line));
        let (status, reason, payload) = if wants_path && has_token {
            (200, "OK", body)
        } else {
            (
                403,
                "Forbidden",
                r#"{"errors":["permission denied"]}"#.to_string(),
            )
        };
        let response = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(response.as_bytes()).ok();
    });
    port
}

fn kv_body(field: &str, value: &str) -> String {
    json!({ "data": { "data": { field: value } } }).to_string()
}

/// Writes a config whose passphrase comes from OpenBao at `addr`.
fn write_config(
    dir: &Path,
    addr: &str,
    trusted_host: bool,
    field: Option<&str>,
    key_file: Option<&Path>,
) -> PathBuf {
    let mut source = json!({ "addr": addr, "path": SECRET_PATH });
    if let Some(field) = field {
        source["field"] = json!(field);
    }
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": 8301,
        "db_path": dir.join("memory.db"),
        "audit_log": dir.join("audit.log"),
        "trusted_host": trusted_host,
        "crypto": { "algorithm": "aes-256-gcm" },
        "passphrase_openbao": source,
        "agents": { "alex": { "token_hash": hash_token("agent-token"), "namespaces": [] } }
    });
    if let Some(key_file) = key_file {
        config["key_file"] = json!(key_file);
    }
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

/// Runs the binary with `args`, writing `stdin` (when given) and closing it.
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

/// Opens the store with a passphrase on stdin, to create or check a database.
fn check_with_passphrase(config: &Path, passphrase: &str) -> Output {
    run(
        config,
        &["--passphrase-stdin", "check"],
        Some(&format!("{passphrase}\n")),
    )
}

#[test]
fn startup_fetches_the_passphrase_and_opens_the_store() {
    let dir = TempDir::new().unwrap();
    let port = mock_openbao(kv_body("passphrase", PASSPHRASE));
    let config = write_config(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        true,
        None,
        None,
    );

    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"ok\": true"), "{stdout}");

    // The database now answers to the same passphrase given by hand.
    let by_hand = check_with_passphrase(&config, PASSPHRASE);
    assert!(by_hand.status.success(), "{by_hand:?}");

    // Neither the token nor the passphrase reaches the output.
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!combined.contains(BAO_TOKEN), "{combined}");
    assert!(!combined.contains(PASSPHRASE), "{combined}");
}

#[test]
fn a_passphrase_that_does_not_match_the_database_is_refused() {
    let dir = TempDir::new().unwrap();
    let by_hand_config = write_config(dir.path(), "http://127.0.0.1:1", true, None, None);
    assert!(check_with_passphrase(&by_hand_config, PASSPHRASE)
        .status
        .success());

    let port = mock_openbao(kv_body("passphrase", WRONG_PASSPHRASE));
    let config = write_config(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        true,
        None,
        None,
    );
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("passphrase rejected"), "{stderr}");
}

#[test]
fn a_custom_field_name_is_read() {
    let dir = TempDir::new().unwrap();
    let port = mock_openbao(kv_body("memory_key", PASSPHRASE));
    let config = write_config(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        true,
        Some("memory_key"),
        None,
    );
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn a_missing_field_is_refused_without_echoing_the_secret() {
    let dir = TempDir::new().unwrap();
    let port = mock_openbao(kv_body("other", PASSPHRASE));
    let config = write_config(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        true,
        None,
        None,
    );
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("has no string field"), "{stderr}");
    assert!(!stderr.contains(PASSPHRASE), "{stderr}");
}

#[test]
fn a_rejected_openbao_token_is_refused() {
    let dir = TempDir::new().unwrap();
    let port = mock_openbao(kv_body("passphrase", PASSPHRASE));
    let config = write_config(
        dir.path(),
        &format!("http://127.0.0.1:{port}"),
        true,
        None,
        None,
    );
    // The stand-in answers 403 unless the right token is sent.
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some("some-other-token\n"),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HTTP 403"), "{stderr}");
    assert!(!stderr.contains("some-other-token"), "{stderr}");
}

#[test]
fn a_config_with_an_openbao_source_needs_the_token_flag() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "http://127.0.0.1:1", true, None, None);
    let output = run(&config, &["check"], None);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--openbao-token-stdin"), "{stderr}");
}

#[test]
fn the_token_flag_is_refused_without_an_openbao_source() {
    let dir = TempDir::new().unwrap();
    let config = dir.path().join("config.json");
    let plain = json!({
        "listen": "127.0.0.1",
        "port": 8301,
        "db_path": dir.path().join("memory.db"),
        "audit_log": dir.path().join("audit.log"),
        "trusted_host": false,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {}
    });
    std::fs::write(&config, serde_json::to_vec_pretty(&plain).unwrap()).unwrap();
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some("token\n"),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("passphrase_openbao"), "{stderr}");
}

#[test]
fn the_token_flag_and_passphrase_stdin_cannot_both_read_stdin() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "http://127.0.0.1:1", true, None, None);
    let output = run(
        &config,
        &["--openbao-token-stdin", "--passphrase-stdin", "check"],
        Some("both\n"),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("both read stdin"), "{stderr}");
}

#[test]
fn the_token_flag_is_refused_for_commands_that_do_not_open_the_store() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "http://127.0.0.1:1", true, None, None);
    let output = run(
        &config,
        &["--openbao-token-stdin", "keygen"],
        Some("token\n"),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("only applies to"), "{stderr}");
}

#[test]
fn an_untrusted_host_refuses_plain_http_openbao_before_any_request() {
    let dir = TempDir::new().unwrap();
    let config = write_config(dir.path(), "http://127.0.0.1:1", false, None, None);
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("https"), "{stderr}");
}

#[test]
fn a_key_file_and_an_openbao_source_cannot_both_be_named() {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let config = write_config(dir.path(), "http://127.0.0.1:1", true, None, Some(&key));
    let output = run(
        &config,
        &["--openbao-token-stdin", "check"],
        Some(&format!("{BAO_TOKEN}\n")),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("both set"), "{stderr}");
}
