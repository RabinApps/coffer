//! Black-box e2e tests for the coffer-memory secret guard.
//!
//! Every test drives the compiled `coffer-memory` binary and saves values over
//! HTTP. Refused values must return 400, must not be echoed back, and must not
//! reach the audit log. Benign text that only looks like a secret must pass.

use base64::Engine;
use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "agent-token-guard-e2e";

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
    (config_path, audit_path)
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
    key: &str,
    value: Value,
) -> (reqwest::StatusCode, Value) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&json!({ "kind": "note", "key": key, "value": value }))
        .send()
        .await
        .expect("save memory");
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}

async fn assert_refused(
    client: &reqwest::Client,
    base: &str,
    key: &str,
    value: Value,
    fragments: &[&str],
) {
    let (status, body) = save(client, base, key, value).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{key}: {body}");
    assert_eq!(body["error"], "bad_request", "{key}: {body}");
    let rendered = body.to_string();
    for fragment in fragments {
        assert!(
            !rendered.contains(fragment),
            "{key}: response echoed {fragment}: {rendered}"
        );
    }
}

/// Recursively checks whether any string field in a JSON value equals `secret`.
fn audit_value_equals(value: &Value, secret: &str) -> bool {
    match value {
        Value::String(text) => text == secret,
        Value::Array(items) => items.iter().any(|item| audit_value_equals(item, secret)),
        Value::Object(map) => map.values().any(|item| audit_value_equals(item, secret)),
        _ => false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encoded_secrets_refused_without_leaking() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, audit_path) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let github = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let assignment = "password=correct-horse-battery";
    let base64_secret = base64::engine::general_purpose::STANDARD.encode(assignment);
    let hex_token = hex::encode(github);
    let hex_assignment = hex::encode(assignment);

    assert_refused(
        &client,
        &base,
        "base64-assignment",
        json!({ "text": base64_secret.clone() }),
        &[base64_secret.as_str(), assignment],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "hex-token",
        json!({ "text": hex_token.clone() }),
        &[hex_token.as_str(), github],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "hex-assignment",
        json!({ "text": hex_assignment.clone() }),
        &[hex_assignment.as_str(), assignment],
    )
    .await;

    // Nothing was stored.
    let list = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    let body: Value = list.json().await.unwrap();
    assert_eq!(body["count"], 0);

    // The audit log must not contain any form of the secret.
    let audit = std::fs::read_to_string(&audit_path).unwrap_or_default();
    for secret in [
        github,
        assignment,
        base64_secret.as_str(),
        hex_token.as_str(),
        hex_assignment.as_str(),
    ] {
        assert!(!audit.contains(secret), "audit log leaked {secret}");
        for line in audit.lines() {
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                assert!(
                    !audit_value_equals(&value, secret),
                    "audit field equals secret {secret}: {line}"
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_shapes_refused() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...";
    let aws_access = "AKIAIOSFODNN7EXAMPLE";
    let aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let github = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let high_entropy = "Xk29fLq8Zr7Mw3Nb5Vc1Lp0Qa9Ss2Dd4Ff6Gh8Jk";

    for (key, text) in [
        ("jwt", jwt),
        ("pem", pem),
        ("aws-access", aws_access),
        ("aws-secret", aws_secret),
        ("github", github),
        ("high-entropy", high_entropy),
    ] {
        assert_refused(&client, &base, key, json!({ "text": text }), &[text]).await;
    }

    // None of the refused values was stored.
    let list = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    let body: Value = list.json().await.unwrap();
    assert_eq!(body["count"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_fields_and_split_secrets_refused() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let split_rest = "p_abcdefghijklmnopqrstuvwxyz0123456789";

    assert_refused(
        &client,
        &base,
        "password-field",
        json!({ "password": "hunter2" }),
        &["hunter2"],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "cookie-field",
        json!({ "cookie": "session=abc" }),
        &["session=abc"],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "api-key-field",
        json!({ "api_key": "abc123" }),
        &["abc123"],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "camel-password",
        json!({ "dbPassword": "Xk29fLq8Zr7Mw3" }),
        &["Xk29fLq8Zr7Mw3"],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "split-array",
        json!({ "parts": ["gh", split_rest] }),
        &[split_rest],
    )
    .await;
    assert_refused(
        &client,
        &base,
        "split-assignment",
        json!({ "text": "password=correct-horse-battery" }),
        &["correct-horse-battery"],
    )
    .await;

    // A token split across the key and the value is joined before scanning.
    let (status, body) = save(&client, &base, "gh", json!({ "text": split_rest })).await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(!body.to_string().contains(split_rest), "{body}");

    // A token split across tags is caught the same way.
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .json(&json!({
            "kind": "note",
            "key": "f",
            "value": { "text": "note" },
            "tags": ["gh", split_rest]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = response.json().await.unwrap();
    assert!(!body.to_string().contains(split_rest), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn benign_lookalikes_accepted() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let (config_path, _audit) = write_config(dir.path(), port);
    let _server = start_server(&config_path, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();

    let cases = [
        (
            "host",
            json!({ "text": "the staging database host is db01.internal" }),
        ),
        (
            "password-manager",
            json!({ "text": "password manager is 1Password" }),
        ),
        (
            "password-policy",
            json!({ "text": "set the password policy to twelve characters" }),
        ),
        ("max-tokens", json!({ "maxTokens": 4096 })),
        (
            "uuid",
            json!({ "id": "550e8400-e29b-41d4-a716-446655440000" }),
        ),
        (
            "commit",
            json!({ "commit": "0123456789abcdef0123456789abcdef01234567" }),
        ),
        (
            "task-list",
            json!({ "text": "task-list and desk-top notes" }),
        ),
        (
            "meeting",
            json!({ "text": "meeting at 10:30 with the team" }),
        ),
    ];

    for (index, (label, value)) in cases.into_iter().enumerate() {
        let key = format!("ok-{index}");
        let (status, body) = save(&client, &base, &key, value.clone()).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{label}: {body}");
        assert_eq!(body["ok"], true, "{label}: {body}");
        assert_eq!(body["memory"]["key"], key, "{label}: {body}");
        assert_eq!(body["memory"]["value"], value, "{label}: {body}");
    }

    let list = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(TOKEN)
        .query(&[("namespace", "default")])
        .send()
        .await
        .unwrap();
    let body: Value = list.json().await.unwrap();
    assert_eq!(body["count"], 8);
}
