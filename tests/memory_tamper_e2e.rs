//! Ciphertext tamper detection for coffer-memory.
//!
//! Each test saves one memory, stops the service, changes bytes in the stored
//! AES-GCM envelope, restarts the service, and checks that the row fails closed:
//! a direct read returns an internal error, list and search skip the row, and
//! no plaintext is ever returned.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-tamper";
const SECRET_TEXT: &str = "tamper detection conventional commits";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn write_config(dir: &Path, port: u16) -> (PathBuf, PathBuf) {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let db_path = dir.join("memory.db");
    let audit_path = dir.join("audit.log");

    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": db_path,
        "trusted_host": true,
        "key_file": key_path,
        "audit_log": audit_path,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": {
                "token_hash": hash_token(TOKEN),
                "namespaces": ["default"]
            }
        }
    });

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, db_path)
}

struct Server(std::process::Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_server(config_path: &Path, port: u16) -> Server {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config_path)
        .env("RUST_LOG", "error")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coffer-memory");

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
            return Server(child);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

async fn save(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: Value,
) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .expect("save memory");
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

#[derive(Clone, Copy, Debug)]
enum Part {
    Nonce,
    Ciphertext,
    Tag,
}

/// Flip one bit in the chosen part of a `coffer:v1:aes-256-gcm:nonce:ciphertext`
/// envelope and return the new envelope.
fn tamper_envelope(envelope: &str, part: Part) -> String {
    let parts: Vec<&str> = envelope.split(':').collect();
    assert_eq!(parts.len(), 5, "unexpected envelope: {envelope}");
    assert_eq!(parts[0], "coffer");
    assert_eq!(parts[1], "v1");
    assert_eq!(parts[2], "aes-256-gcm");

    let index = match part {
        Part::Nonce => 3,
        Part::Ciphertext | Part::Tag => 4,
    };
    let mut bytes = URL_SAFE_NO_PAD.decode(parts[index]).unwrap();
    let offset = if matches!(part, Part::Tag) {
        bytes.len() - 1
    } else {
        0
    };
    bytes[offset] ^= 0x01;
    let encoded = URL_SAFE_NO_PAD.encode(&bytes);

    let nonce = if matches!(part, Part::Nonce) {
        encoded.clone()
    } else {
        parts[3].to_string()
    };
    let ciphertext = if matches!(part, Part::Nonce) {
        parts[4].to_string()
    } else {
        encoded
    };
    format!("coffer:v1:aes-256-gcm:{nonce}:{ciphertext}")
}

async fn tamper_and_expect_fail(part: Part) {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, db_path) = write_config(dir.path(), port);
    let server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let (status, body) = save(
        &client,
        &base,
        TOKEN,
        json!({ "kind": "note", "key": "tampered", "value": { "text": SECRET_TEXT } }),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let id = body["memory"]["id"].as_str().unwrap().to_string();

    // Stop the service so the row can be changed underneath it.
    drop(server);

    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let envelope: String = conn
            .query_row(
                "SELECT value_enc FROM memories WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        let changed = tamper_envelope(&envelope, part);
        assert_ne!(changed, envelope);
        let updated = conn
            .execute(
                "UPDATE memories SET value_enc = ?1 WHERE id = ?2",
                rusqlite::params![changed, id],
            )
            .unwrap();
        assert_eq!(updated, 1);
    }

    let _server = start_server(&config_path, port).await;

    let health = client
        .get(format!("{base}/v1/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), reqwest::StatusCode::OK);

    // A direct read must fail closed with no detail.
    let response = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "tampered {part:?} must not be served"
    );
    let text = response.text().await.unwrap();
    assert!(!text.contains(SECRET_TEXT), "{text}");
    assert!(!text.contains("coffer:v1"), "{text}");

    // List must skip the unreadable row.
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["count"], 0, "{body}");
    assert!(body["memories"].as_array().unwrap().is_empty(), "{body}");
    assert!(!body.to_string().contains(SECRET_TEXT), "{body}");

    // Search must skip it too.
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default"), ("q", "conventional")])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["count"], 0, "{body}");
    assert!(!body.to_string().contains(SECRET_TEXT), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ciphertext_tamper_fails_closed() {
    tamper_and_expect_fail(Part::Ciphertext).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonce_tamper_fails_closed() {
    tamper_and_expect_fail(Part::Nonce).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tag_tamper_fails_closed() {
    tamper_and_expect_fail(Part::Tag).await;
}
