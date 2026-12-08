//! Black-box security hardening tests for `coffer-memory`.
//!
//! Every test drives the compiled binary only: the HTTP API for memory
//! operations and the CLI for export, import, and audit verification. Files
//! are inspected from disk. Each test uses its own temporary directory.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use coffer::memory::{auth::hash_token, crypto::Cipher};
use rand::distributions::{Alphanumeric, DistString};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "sec-token-alex-7c1e";
const OTHER_TOKEN: &str = "sec-token-other-9b2d";
const MARKER: &str = "MARKER-7f3a-hosts-db01";
const EXPORT_PREFIX: &str = "coffer:v2:mlkem768-x25519+aes-256-gcm:";

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn base_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

/// Paths of one installation written by `write_config`.
struct Paths {
    config: PathBuf,
    db: PathBuf,
    key: PathBuf,
    audit: PathBuf,
}

/// Writes a key file and a config with agents `alex` (default namespace) and
/// `other` (all namespaces) under `dir`. Only token hashes go in the config.
fn write_config(dir: &Path, port: u16, limits: Option<Value>) -> Paths {
    std::fs::create_dir_all(dir).unwrap();
    let key = dir.join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let db = dir.join("memory.db");
    let audit = dir.join("audit.log");

    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": db,
        "trusted_host": true,
        "key_file": key,
        "audit_log": audit,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": { "token_hash": hash_token(TOKEN), "namespaces": ["default"] },
            "other": { "token_hash": hash_token(OTHER_TOKEN), "namespaces": [] }
        }
    });
    if let Some(limits) = limits {
        config["limits"] = limits;
    }

    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    Paths {
        config: config_path,
        db,
        key,
        audit,
    }
}

struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[allow(clippy::zombie_processes)]
async fn start_server(config: &Path, port: u16) -> Server {
    // Guarded at once, so a failed health probe below kills the process on panic.
    let server = Server(
        std::process::Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
            .arg("--config")
            .arg(config)
            .env("RUST_LOG", "error")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coffer-memory"),
    );

    let client = reqwest::Client::new();
    for _ in 0..200 {
        let healthy = client
            .get(format!("{}/v1/health", base_url(port)))
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false);
        if healthy {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("coffer-memory did not become healthy");
}

/// POST a memory and return the status and the raw response body.
async fn post_memory(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    body: &Value,
) -> (StatusCode, String) {
    let response = client
        .post(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .json(body)
        .send()
        .await
        .expect("post memory");
    let status = response.status();
    (status, response.text().await.unwrap())
}

/// GET the memory list with optional query parameters.
async fn list_memories(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    query: &[(&str, &str)],
) -> (StatusCode, String) {
    let response = client
        .get(format!("{base}/v1/memories"))
        .bearer_auth(token)
        .query(query)
        .send()
        .await
        .expect("list memories");
    let status = response.status();
    (status, response.text().await.unwrap())
}

async fn get_memory(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    id: &str,
) -> (StatusCode, String) {
    let response = client
        .get(format!("{base}/v1/memories/{id}"))
        .bearer_auth(token)
        .send()
        .await
        .expect("get memory");
    let status = response.status();
    (status, response.text().await.unwrap())
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// Save a note through the API and return its id. Panics unless it succeeds.
async fn save_note(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    key: &str,
    text: &str,
) -> String {
    let body = json!({
        "kind": "note",
        "key": key,
        "value": { "text": text },
        "tags": ["ops"]
    });
    let (status, response) = post_memory(client, base, token, &body).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    parse(&response)["memory"]["id"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Run the binary with `--config` and return (status, stdout, stderr).
fn cli(config: &Path, args: &[&str]) -> (ExitStatus, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("RUST_LOG", "error")
        .output()
        .expect("run coffer-memory");
    (
        output.status,
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn cli_ok(config: &Path, args: &[&str]) -> String {
    let (status, stdout, stderr) = cli(config, args);
    assert!(status.success(), "{args:?} failed: {stderr}");
    stdout
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Recipient and sender key material written by `export-keygen`.
struct KeySet {
    secret: PathBuf,
    public: PathBuf,
    sign_secret: PathBuf,
    sign_public: PathBuf,
}

fn export_keygen(config: &Path, dir: &Path) -> KeySet {
    std::fs::create_dir_all(dir).unwrap();
    let keys = KeySet {
        secret: dir.join("recipient.sk"),
        public: dir.join("recipient.pk"),
        sign_secret: dir.join("sender.sk"),
        sign_public: dir.join("sender.pk"),
    };
    cli_ok(
        config,
        &[
            "export-keygen",
            "--secret-out",
            keys.secret.to_str().unwrap(),
            "--public-out",
            keys.public.to_str().unwrap(),
            "--sign-secret-out",
            keys.sign_secret.to_str().unwrap(),
            "--sign-public-out",
            keys.sign_public.to_str().unwrap(),
        ],
    );
    keys
}

fn os_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_rest_values_are_not_plaintext_on_disk() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();

    let id = save_note(
        &client,
        &base,
        TOKEN,
        "db01-hosts",
        &format!("hosts for the db01 cluster: {MARKER}"),
    )
    .await;

    // Positive control: the marker is stored and readable through the API, so
    // its absence from disk below means something.
    let (status, text) = get_memory(&client, &base, TOKEN, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains(MARKER), "{text}");
    drop(server);

    assert!(paths.db.exists());
    let key_line = std::fs::read_to_string(&paths.key)
        .unwrap()
        .trim()
        .to_string();
    let key_b64 = key_line.rsplit(':').next().unwrap();
    let key_raw = URL_SAFE_NO_PAD.decode(key_b64).unwrap();
    assert_eq!(key_raw.len(), 32);

    let files = files_in(dir.path());
    assert!(files.iter().any(|file| file.ends_with("memory.db")));
    for file in &files {
        let bytes = std::fs::read(file).unwrap();
        let name = file.display();
        assert!(
            !contains(&bytes, MARKER.as_bytes()),
            "marker found in {name}"
        );
        assert!(
            !contains(&bytes, TOKEN.as_bytes()),
            "agent token found in {name}"
        );
        if file != &paths.key {
            assert!(
                !contains(&bytes, key_line.as_bytes()),
                "key file content found in {name}"
            );
            assert!(!contains(&bytes, &key_raw), "raw key bytes found in {name}");
        }
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_and_key_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();
    save_note(&client, &base, TOKEN, "mode-check", "a note").await;

    let mut checked = vec![&paths.db, &paths.key, &paths.audit];
    let wal = PathBuf::from(format!("{}-wal", paths.db.display()));
    let shm = PathBuf::from(format!("{}-shm", paths.db.display()));
    for extra in [&wal, &shm] {
        if extra.exists() {
            checked.push(extra);
        }
    }
    for path in checked {
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode & 0o077,
            0,
            "{} is accessible to group or others (mode {mode:o})",
            path.display()
        );
    }
    drop(server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_token_not_stored_plaintext() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();
    let id = save_note(&client, &base, TOKEN, "token-check", "a note").await;
    let (status, _) = list_memories(&client, &base, TOKEN, &[("namespace", "default")]).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get_memory(&client, &base, TOKEN, &id).await;
    assert_eq!(status, StatusCode::OK);
    drop(server);

    // The config holds a digest per agent and nothing else credential-shaped.
    let config_text = std::fs::read_to_string(&paths.config).unwrap();
    assert!(!config_text.contains(TOKEN), "raw token in config");
    assert!(
        !config_text.contains(OTHER_TOKEN),
        "raw other token in config"
    );
    assert!(config_text.contains(&hash_token(TOKEN)));
    let config: Value = serde_json::from_str(&config_text).unwrap();
    let alex = config["agents"]["alex"].as_object().unwrap();
    assert!(alex
        .keys()
        .all(|key| key == "token_hash" || key == "namespaces"));

    for path in [
        &paths.audit,
        &paths.db,
        &PathBuf::from(format!("{}-wal", paths.db.display())),
    ] {
        if let Ok(bytes) = std::fs::read(path) {
            assert!(
                !contains(&bytes, TOKEN.as_bytes()),
                "raw token in {}",
                path.display()
            );
        }
    }
}

#[test]
fn audit_log_tamper_is_detected() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let server = start_server(&paths.config, port).await;
        let base = base_url(port);
        let client = reqwest::Client::new();
        for index in 1..=4 {
            save_note(
                &client,
                &base,
                TOKEN,
                &format!("k{index}"),
                &format!("note {index}"),
            )
            .await;
        }
        drop(server);
    });

    let original = std::fs::read_to_string(&paths.audit).unwrap();
    let lines: Vec<String> = original.lines().map(str::to_string).collect();
    assert!(lines.len() >= 4, "expected several audit entries");

    // Positive control: the untouched log verifies and covers every entry.
    let verified = parse(&cli_ok(&paths.config, &["audit", "verify"]));
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["entries"], lines.len());

    let join =
        |lines: &[String]| -> String { lines.iter().map(|line| format!("{line}\n")).collect() };

    // A field value edited in place.
    let edited_index = lines
        .iter()
        .position(|line| line.contains("\"key\":\"k2\""))
        .unwrap();
    let mut edited = lines.clone();
    edited[edited_index] = edited[edited_index].replacen("\"key\":\"k2\"", "\"key\":\"k9\"", 1);

    // A middle line removed.
    let mut deleted = lines.clone();
    deleted.remove(2);

    // Two adjacent lines swapped.
    let mut reordered = lines.clone();
    reordered.swap(1, 2);

    let scenarios = [
        ("edited field", join(&edited), "hash mismatch"),
        ("deleted middle line", join(&deleted), "chain break"),
        ("reordered lines", join(&reordered), "chain break"),
    ];
    for (name, contents, expected) in scenarios {
        std::fs::write(&paths.audit, contents).unwrap();
        let (status, stdout, stderr) = cli(&paths.config, &["audit", "verify"]);
        assert!(!status.success(), "{name} was not detected: {stdout}");
        assert!(
            stderr.contains(expected),
            "{name}: unexpected error: {stderr}"
        );
        std::fs::write(&paths.audit, &original).unwrap();
    }

    // Restored log verifies again.
    cli_ok(&paths.config, &["audit", "verify"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_agent_is_refused_over_http() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let _server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();

    let id = save_note(&client, &base, TOKEN, "pre-revocation", "alex wrote this").await;

    // Remove alex from the config. Wait past coarse mtime granularity so the
    // config store notices the change.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut config: Value =
        serde_json::from_str(&std::fs::read_to_string(&paths.config).unwrap()).unwrap();
    config["agents"].as_object_mut().unwrap().remove("alex");
    std::fs::write(&paths.config, serde_json::to_vec_pretty(&config).unwrap()).unwrap();

    let (status, _) = list_memories(&client, &base, TOKEN, &[("namespace", "default")]).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "revoked token listed memories: {status}"
    );
    let (status, _) = post_memory(
        &client,
        &base,
        TOKEN,
        &json!({ "kind": "note", "key": "after", "value": { "text": "still here" } }),
    )
    .await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "revoked token saved a memory: {status}"
    );
    let (status, _) = get_memory(&client, &base, TOKEN, &id).await;
    assert!(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN,
        "revoked token read a memory: {status}"
    );

    // The data alex wrote is not returned to the remaining agent.
    let (status, text) = list_memories(&client, &base, OTHER_TOKEN, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parse(&text)["count"], 0, "{text}");
    assert!(!text.contains(&id));
    assert!(!text.contains("alex wrote this"));
    let (status, text) = get_memory(&client, &base, OTHER_TOKEN, &id).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
    assert!(!text.contains("alex wrote this"));
}

#[test]
fn stale_sender_key_is_refused_on_import() {
    let dir = TempDir::new().unwrap();
    let src = write_config(&dir.path().join("src"), free_port(), None);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let server = start_server(&src.config, port_of(&src.config)).await;
        let client = reqwest::Client::new();
        let base = base_url(port_of(&src.config));
        save_note(&client, &base, TOKEN, "notes-a", "first note").await;
        save_note(&client, &base, TOKEN, "notes-b", "second note").await;
        drop(server);
    });

    let s1 = export_keygen(&src.config, &dir.path().join("keys-s1"));
    let s2 = export_keygen(&src.config, &dir.path().join("keys-s2"));
    let export = dir.path().join("alex.export");
    cli_ok(
        &src.config,
        &[
            "export",
            "--agent",
            "alex",
            "--recipient",
            os_str(&s1.public),
            "--sign-key",
            os_str(&s1.sign_secret),
            "--out",
            os_str(&export),
        ],
    );

    // Positive control: the export imports under its own sender key.
    let dst_ok = write_config(&dir.path().join("dst-ok"), free_port(), None);
    cli_ok(
        &dst_ok.config,
        &[
            "import",
            "--agent",
            "alex",
            "--key",
            os_str(&s1.secret),
            "--sender",
            os_str(&s1.sign_public),
            "--from",
            os_str(&export),
        ],
    );
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let port = port_of(&dst_ok.config);
        let server = start_server(&dst_ok.config, port).await;
        let client = reqwest::Client::new();
        let (status, text) =
            list_memories(&client, &base_url(port), TOKEN, &[("namespace", "default")]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse(&text)["count"], 2, "{text}");
        drop(server);
    });

    // Rotated sender key: the stale-key import must be refused and write nothing.
    let dst = write_config(&dir.path().join("dst-stale"), free_port(), None);
    let (status, _, _) = cli(
        &dst.config,
        &[
            "import",
            "--agent",
            "alex",
            "--key",
            os_str(&s1.secret),
            "--sender",
            os_str(&s2.sign_public),
            "--from",
            os_str(&export),
        ],
    );
    assert!(!status.success(), "stale sender key was accepted");

    rt.block_on(async {
        let port = port_of(&dst.config);
        let server = start_server(&dst.config, port).await;
        let client = reqwest::Client::new();
        let (status, text) =
            list_memories(&client, &base_url(port), TOKEN, &[("namespace", "default")]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            parse(&text)["count"],
            0,
            "refused import wrote records: {text}"
        );
        drop(server);
    });
}

#[test]
fn export_file_does_not_leak_plaintext() {
    let dir = TempDir::new().unwrap();
    let src = write_config(&dir.path().join("src"), free_port(), None);
    let port = port_of(&src.config);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let server = start_server(&src.config, port).await;
        let client = reqwest::Client::new();
        save_note(
            &client,
            &base_url(port),
            TOKEN,
            "db01-hosts",
            &format!("primary hosts: {MARKER}"),
        )
        .await;
        drop(server);
    });

    let keys = export_keygen(&src.config, &dir.path().join("keys"));
    let export = dir.path().join("alex.export");
    cli_ok(
        &src.config,
        &[
            "export",
            "--agent",
            "alex",
            "--recipient",
            os_str(&keys.public),
            "--sign-key",
            os_str(&keys.sign_secret),
            "--out",
            os_str(&export),
        ],
    );

    let envelope = std::fs::read_to_string(&export).unwrap();
    assert!(
        envelope.starts_with(EXPORT_PREFIX),
        "unexpected export format"
    );
    assert!(
        !envelope.contains(MARKER),
        "plaintext marker in export file"
    );
    assert!(
        !envelope.contains("db01-hosts"),
        "plaintext key name in export file"
    );

    // Positive control: the marker is in the export, sealed, and imports back.
    let dst = write_config(&dir.path().join("dst"), free_port(), None);
    cli_ok(
        &dst.config,
        &[
            "import",
            "--agent",
            "alex",
            "--key",
            os_str(&keys.secret),
            "--sender",
            os_str(&keys.sign_public),
            "--from",
            os_str(&export),
        ],
    );
    rt.block_on(async {
        let port = port_of(&dst.config);
        let server = start_server(&dst.config, port).await;
        let client = reqwest::Client::new();
        let (status, text) =
            list_memories(&client, &base_url(port), TOKEN, &[("namespace", "default")]).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            text.contains(MARKER),
            "imported export lost the marker: {text}"
        );
        drop(server);
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guard_blocks_secret_over_http_and_it_never_lists() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let _server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();

    let token = format!(
        "ghp_{}",
        Alphanumeric.sample_string(&mut rand::thread_rng(), 36)
    );
    let (status, text) = post_memory(
        &client,
        &base,
        TOKEN,
        &json!({
            "kind": "note",
            "key": "deploy-note",
            "value": { "text": format!("use {token} for deploys") }
        }),
    )
    .await;
    assert!(
        !status.is_success(),
        "GitHub-shaped token was stored: {text}"
    );
    assert!(!text.contains(&token), "token echoed in refusal: {text}");

    // A legitimate memory so the list has content to return.
    save_note(
        &client,
        &base,
        TOKEN,
        "commit-style",
        "conventional commits",
    )
    .await;

    let mut responses = Vec::new();
    responses.push(
        list_memories(&client, &base, TOKEN, &[("namespace", "default")])
            .await
            .1,
    );
    responses.push(
        list_memories(
            &client,
            &base,
            TOKEN,
            &[("q", "ghp_"), ("namespace", "default")],
        )
        .await
        .1,
    );
    responses.push(
        list_memories(
            &client,
            &base,
            TOKEN,
            &[("q", "deploy"), ("namespace", "default")],
        )
        .await
        .1,
    );
    for response in &responses {
        assert!(!response.contains(&token), "token listed: {response}");
    }
    let listed = parse(&responses[0]);
    assert_eq!(listed["count"], 1, "{}", responses[0]);

    let audit = std::fs::read_to_string(&paths.audit).unwrap();
    assert!(!audit.contains(&token), "token written to audit log");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_responses_do_not_echo_input() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let paths = write_config(dir.path(), port, None);
    let _server = start_server(&paths.config, port).await;
    let base = base_url(port);
    let client = reqwest::Client::new();

    let raw = "<script>alert('x')</script>".repeat(20);

    // Invalid kind.
    let (status, text) = post_memory(
        &client,
        &base,
        TOKEN,
        &json!({ "kind": raw, "key": "probe", "value": { "text": "hi" } }),
    )
    .await;
    assert!(status.is_client_error(), "{status}: {text}");
    assert!(!text.contains(&raw), "invalid kind echoed back: {text}");

    // Invalid namespace.
    let (status, text) = post_memory(
        &client,
        &base,
        TOKEN,
        &json!({ "namespace": raw, "kind": "note", "key": "probe", "value": { "text": "hi" } }),
    )
    .await;
    assert!(status.is_client_error(), "{status}: {text}");
    assert!(
        !text.contains(&raw),
        "invalid namespace echoed back: {text}"
    );

    // Wrong JSON type for a field: serde's own message can quote the value.
    let (status, text) = post_memory(
        &client,
        &base,
        TOKEN,
        &json!({ "kind": "note", "key": "probe", "value": { "text": "hi" }, "ttl_seconds": raw }),
    )
    .await;
    assert!(status.is_client_error(), "{status}: {text}");
    assert!(
        !text.contains(&raw),
        "wrong-type ttl_seconds echoed back: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_size_and_depth_limits_hold_after_restart() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    // Lower the per-value cap from the default 64 KiB so it is observable with a small body.
    let paths = write_config(dir.path(), port, Some(json!({ "max_value_bytes": 4096 })));
    let client = reqwest::Client::new();

    let oversized_body =
        json!({ "kind": "note", "key": "big", "value": { "text": "a".repeat(300 * 1024) } });
    let large_value =
        json!({ "kind": "note", "key": "large", "value": { "text": "b".repeat(8 * 1024) } });
    let mut deep = json!("leaf");
    for _ in 0..200 {
        deep = json!([deep]);
    }
    let deep_body = json!({ "kind": "note", "key": "deep", "value": { "text": deep } });

    async fn assert_limits(
        client: &reqwest::Client,
        base: &str,
        oversized: &Value,
        large: &Value,
        deep: &Value,
    ) {
        let (status, text) = post_memory(client, base, TOKEN, oversized).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "oversized body: {text}"
        );

        let (status, text) = post_memory(client, base, TOKEN, large).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "value above max_value_bytes: {text}"
        );
        assert_eq!(parse(&text)["error"], "payload_too_large");

        let (status, text) = post_memory(client, base, TOKEN, deep).await;
        assert!(
            status.is_client_error(),
            "deeply nested body accepted: {status} {text}"
        );
    }

    let server = start_server(&paths.config, port).await;
    let base = base_url(port);
    assert_limits(&client, &base, &oversized_body, &large_value, &deep_body).await;
    drop(server);

    // Restart on the same port and config. The limits must still hold.
    let server = start_server(&paths.config, port).await;
    assert_limits(&client, &base, &oversized_body, &large_value, &deep_body).await;
    // Positive control: small saves still succeed after restart.
    save_note(&client, &base, TOKEN, "small", "a small note").await;
    drop(server);
}

/// Port recorded in a config file, so helper installs can be started on it.
fn port_of(config: &Path) -> u16 {
    let value: Value = serde_json::from_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    value["port"].as_u64().unwrap() as u16
}
