//! Adversarial tests for the MCP stdio server, token-file handling, and
//! configuration loading. Every test drives the real `coffer-memory` binary.
//! A refusal is asserted as a non-zero exit with no panic and no secret in
//! the output.
#![cfg(unix)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use coffer::memory::{auth::hash_token, crypto::Cipher};
use serde_json::{json, Value};
use std::fs::File;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const TOKEN: &str = "agent-token-alex";
const OTHER_TOKEN: &str = "agent-token-other";
const ROTATED_TOKEN: &str = "rotated-token-alex";
const PROBE_ID: i64 = 999;
/// Per-message deadline. The binary runs its tests in parallel and each test
/// spawns child processes, so a loaded machine can delay a reply well past the
/// sub-second times seen alone. This stays a deadline: a real hang still fails.
const TIMEOUT: Duration = Duration::from_secs(30);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_coffer-memory")
}

fn next_n() -> usize {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn path_arg(path: &Path) -> String {
    path.to_str().unwrap().to_string()
}

fn token_flag(path: &Path) -> Vec<String> {
    vec!["--token-file".to_string(), path_arg(path)]
}

/// A temporary directory holding a key file, a config, and the paths the
/// config points at.
struct Fixture {
    dir: TempDir,
    config: PathBuf,
    key: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let key = dir.path().join("memory.key");
        Cipher::generate_key_file(&key, false).unwrap();
        let config = dir.path().join("config.json");
        let fixture = Self { dir, config, key };
        fixture.write_config(|_| {});
        fixture
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn config_value(&self) -> Value {
        json!({
            "listen": "127.0.0.1",
            "port": 8301,
            "db_path": self.path("memory.db"),
            "trusted_host": true,
            "key_file": self.key,
            "audit_log": self.path("audit.log"),
            "crypto": { "algorithm": "aes-256-gcm" },
            "agents": {
                "alex": { "token_hash": hash_token(TOKEN), "namespaces": ["default"] },
                "other": { "token_hash": hash_token(OTHER_TOKEN), "namespaces": [] }
            }
        })
    }

    fn config_bytes(&self, mutate: impl FnOnce(&mut Value)) -> Vec<u8> {
        let mut value = self.config_value();
        mutate(&mut value);
        serde_json::to_vec_pretty(&value).unwrap()
    }

    fn write_config(&self, mutate: impl FnOnce(&mut Value)) {
        std::fs::write(&self.config, self.config_bytes(mutate)).unwrap();
    }

    /// Replace the config by rename, so a reader never sees a partial file.
    fn write_config_atomic(&self, bytes: &[u8]) {
        let tmp = self.path("config.json.tmp");
        std::fs::write(&tmp, bytes).unwrap();
        std::fs::rename(&tmp, &self.config).unwrap();
    }

    fn token_file(&self, name: &str, contents: &[u8], mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn alex_token(&self) -> PathBuf {
        self.token_file("alex.token", format!("{TOKEN}\n").as_bytes(), 0o600)
    }

    fn other_token(&self) -> PathBuf {
        self.token_file("other.token", format!("{OTHER_TOKEN}\n").as_bytes(), 0o600)
    }

    /// Key material that must never appear in any output: the base64 body of
    /// the key file and the raw key bytes in base64 and hex.
    fn key_material(&self) -> Vec<String> {
        let raw = std::fs::read_to_string(&self.key).unwrap();
        let body = raw.trim().rsplit(':').next().unwrap().to_string();
        let bytes = URL_SAFE_NO_PAD.decode(&body).unwrap();
        vec![body, STANDARD.encode(&bytes), hex::encode(&bytes)]
    }
}

/// `coffer-memory` with credentials and config env cleared.
fn bin_cmd() -> StdCommand {
    let mut command = StdCommand::new(bin());
    command
        .env_remove("COFFER_MEMORY_CONFIG")
        .env_remove("COFFER_MEMORY_TOKEN")
        .env_remove("COFFER_MEMORY_AGENT")
        .env("RUST_LOG", "info");
    command
}

fn mcp_cmd(fx: &Fixture, agent: &str, auth: &[String]) -> StdCommand {
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(&fx.config)
        .arg("mcp")
        .arg("--agent")
        .arg(agent)
        .args(auth);
    command
}

fn check_cmd(fx: &Fixture) -> StdCommand {
    let mut command = bin_cmd();
    command.arg("--config").arg(&fx.config).arg("check");
    command
}

struct Run {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
    timed_out: bool,
}

/// Run a command to completion with stdin closed. Output goes to files so a
/// chatty process cannot block on a full pipe. A process still running after
/// 60 seconds is killed and reported as timed out; the deadline is generous
/// because the suite runs tests in parallel and this is a refusal, not a wait.
fn run(mut command: StdCommand, dir: &Path, stdin_file: Option<&Path>) -> Run {
    let n = next_n();
    let out_path = dir.join(format!("run-{n}.stdout"));
    let err_path = dir.join(format!("run-{n}.stderr"));
    let stdin = match stdin_file {
        Some(path) => Stdio::from(File::open(path).unwrap()),
        None => Stdio::null(),
    };
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::from(File::create(&out_path).unwrap()))
        .stderr(Stdio::from(File::create(&err_path).unwrap()))
        .spawn()
        .expect("spawn coffer-memory");

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    Run {
        success: !timed_out && status.is_some_and(|s| s.success()),
        code: status.and_then(|s| s.code()),
        stdout: std::fs::read_to_string(&out_path).unwrap_or_default(),
        stderr: std::fs::read_to_string(&err_path).unwrap_or_default(),
        timed_out,
    }
}

fn assert_refused(label: &str, result: &Run) {
    assert!(!result.timed_out, "{label}: timed out");
    assert!(
        result.code.is_some(),
        "{label}: killed by a signal: {}",
        result.stderr
    );
    assert!(!result.success, "{label}: expected refusal");
    assert_ne!(
        result.code,
        Some(101),
        "{label}: panicked: {}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("panicked"),
        "{label}: panic text in stderr: {}",
        result.stderr
    );
}

fn assert_no_leak(label: &str, text: &str, needles: &[String]) {
    for needle in needles {
        assert!(
            !needle.is_empty() && !text.contains(needle.as_str()),
            "{label}: secret material leaked into output"
        );
    }
}

fn text_of(reply: &Value) -> String {
    reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn is_error(reply: &Value) -> bool {
    reply["result"]["isError"] == json!(true)
}

/// A deliberate refusal: `isError` is set, the text is not the generic
/// internal-error text, and it carries no SQL, path, or panic detail.
fn assert_refused_call(label: &str, reply: &Value) {
    assert!(is_error(reply), "{label}: expected refusal, got {reply}");
    let text = text_of(reply);
    assert_ne!(text, "internal error", "{label}: unexpected internal error");
    // Absolute path prefixes and storage file names. A bare "/" is not
    // checked: the guard's own message legitimately says "Coffer/OpenBao".
    for banned in [
        "sql", "SQL", "rusqlite", "panicked", "/Users", "/home", "/var", "/tmp", "/private", ".db",
        ".key",
    ] {
        assert!(
            !text.contains(banned),
            "{label}: refusal text contains {banned:?}: {text}"
        );
    }
}

/// Parse the JSON carried in a successful tool result's text.
fn payload_of(reply: &Value) -> Value {
    serde_json::from_str(&text_of(reply)).unwrap_or(Value::Null)
}

fn record_of(reply: &Value) -> Value {
    payload_of(reply)["memory"].clone()
}

fn record_id(reply: &Value) -> String {
    record_of(reply)["id"].as_str().unwrap().to_string()
}

/// An MCP child with piped stdin and stdout. Stderr goes to a file.
struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Lines<BufReader<ChildStdout>>,
    stderr_path: PathBuf,
}

#[derive(Clone, Copy)]
enum Want {
    /// No response at all.
    Silent,
    /// Exactly one error response with a null id.
    AnyError,
    /// Exactly one error response with this code.
    Error(i64),
    /// Exactly one Invalid Request (-32600) response with a null id.
    InvalidRequest,
}

/// Outcome of a single tool call on a session.
enum Reply {
    Accepted,
    Refused,
    Closed,
}

fn check_extras(label: &str, extras: &[Value], want: Want) {
    match want {
        Want::Silent => assert!(
            extras.is_empty(),
            "{label}: expected no output, got {extras:?}"
        ),
        Want::AnyError => {
            assert_eq!(extras.len(), 1, "{label}: {extras:?}");
            assert!(extras[0].get("error").is_some(), "{label}: {extras:?}");
            assert_eq!(extras[0]["id"], Value::Null, "{label}: {extras:?}");
        }
        Want::Error(code) => {
            assert_eq!(extras.len(), 1, "{label}: {extras:?}");
            assert_eq!(
                extras[0]["error"]["code"],
                json!(code),
                "{label}: {extras:?}"
            );
        }
        Want::InvalidRequest => {
            assert_eq!(extras.len(), 1, "{label}: {extras:?}");
            assert_eq!(
                extras[0]["error"]["code"],
                json!(-32600),
                "{label}: {extras:?}"
            );
            assert_eq!(extras[0]["id"], Value::Null, "{label}: {extras:?}");
        }
    }
}

impl Session {
    async fn send_bytes(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        // Bounded so a child that stops reading fails the test instead of hanging it.
        tokio::time::timeout(TIMEOUT, async {
            stdin.write_all(bytes).await.expect("write to mcp stdin");
            stdin.flush().await.expect("flush mcp stdin");
        })
        .await
        .expect("mcp stopped reading stdin");
    }

    async fn send(&mut self, message: &Value) {
        let mut line = message.to_string();
        line.push('\n');
        self.send_bytes(line.as_bytes()).await;
    }

    async fn next_message(&mut self, label: &str) -> Option<Value> {
        let line = tokio::time::timeout(TIMEOUT, self.stdout.next_line())
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for mcp stdout"))
            .expect("read mcp stdout")?;
        Some(
            serde_json::from_str(&line)
                .unwrap_or_else(|error| panic!("{label}: stdout is not JSON: {line:?} ({error})")),
        )
    }

    /// Read until the response with `id` arrives. Anything before it is
    /// returned so the caller can check it.
    async fn until_id(&mut self, label: &str, id: &Value) -> (Value, Vec<Value>) {
        let mut extras = Vec::new();
        loop {
            let message = self
                .next_message(label)
                .await
                .unwrap_or_else(|| panic!("{label}: mcp exited before answering id {id}"));
            if message.get("id") == Some(id) {
                return (message, extras);
            }
            extras.push(message);
        }
    }

    async fn request(&mut self, id: i64, method: &str, params: Value) -> Value {
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await;
        let (message, extras) = self.until_id(method, &json!(id)).await;
        assert!(extras.is_empty(), "{method}: unexpected output {extras:?}");
        message
    }

    async fn call(&mut self, id: i64, name: &str, arguments: Value) -> Value {
        self.request(
            id,
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await
    }

    /// Send raw bytes, then a ping. Returns every response that came before
    /// the ping's, and asserts the ping itself was answered.
    async fn probe_raw(&mut self, label: &str, bytes: &[u8]) -> Vec<Value> {
        self.send_bytes(bytes).await;
        let ping = json!({ "jsonrpc": "2.0", "id": PROBE_ID, "method": "ping" }).to_string();
        self.send_bytes(format!("{ping}\n").as_bytes()).await;
        let (pong, extras) = self.until_id(label, &json!(PROBE_ID)).await;
        assert_eq!(
            pong["result"],
            json!({}),
            "{label}: ping not answered: {pong}"
        );
        extras
    }

    async fn probe(&mut self, label: &str, bytes: &[u8], want: Want) -> Vec<Value> {
        let extras = self.probe_raw(label, bytes).await;
        check_extras(label, &extras, want);
        extras
    }

    /// One tools/call of `memory_list` in the default namespace. A session
    /// that has been closed or whose process has exited reports `Closed`.
    async fn try_call(&mut self, id: i64) -> Reply {
        let mut line = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": "memory_list", "arguments": { "namespace": "default" } }
        })
        .to_string();
        line.push('\n');
        let Some(stdin) = self.stdin.as_mut() else {
            return Reply::Closed;
        };
        if stdin.write_all(line.as_bytes()).await.is_err() || stdin.flush().await.is_err() {
            return Reply::Closed;
        }
        match tokio::time::timeout(TIMEOUT, self.stdout.next_line()).await {
            Ok(Ok(Some(text))) => {
                let reply: Value = serde_json::from_str(&text).expect("json reply");
                if reply.get("error").is_none() && reply["result"]["isError"] == json!(false) {
                    Reply::Accepted
                } else {
                    Reply::Refused
                }
            }
            Ok(_) => Reply::Closed,
            Err(_) => panic!("mcp did not answer within the timeout"),
        }
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    /// Close stdin and wait for exit. Returns whether the exit was clean and
    /// the full stderr.
    async fn finish(mut self) -> (bool, String) {
        drop(self.stdin.take());
        let status = tokio::time::timeout(TIMEOUT, self.child.wait())
            .await
            .expect("mcp did not exit after stdin closed")
            .expect("wait for mcp");
        (status.success(), self.stderr())
    }
}

fn spawn_mcp(fx: &Fixture, agent: &str, auth: &[String], envs: &[(&str, &str)]) -> Session {
    let n = next_n();
    let stderr_path = fx.path(&format!("mcp-{n}.stderr"));
    let stderr = File::create(&stderr_path).unwrap();
    let mut command = Command::new(bin());
    command
        .arg("--config")
        .arg(&fx.config)
        .arg("mcp")
        .arg("--agent")
        .arg(agent)
        .args(auth)
        .env_remove("COFFER_MEMORY_TOKEN")
        .env_remove("COFFER_MEMORY_AGENT")
        .env("RUST_LOG", "warn")
        .envs(envs.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr))
        .kill_on_drop(true);
    let mut child = command.spawn().expect("spawn coffer-memory mcp");
    let stdin = child.stdin.take();
    let stdout = BufReader::new(child.stdout.take().unwrap()).lines();
    Session {
        child,
        stdin,
        stdout,
        stderr_path,
    }
}

// ---------------------------------------------------------------------------
// 1. Malformed JSON-RPC on the stdio transport
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_malformed_jsonrpc_never_kills_the_session() {
    let fx = Fixture::new();
    let mut s = spawn_mcp(
        &fx,
        "alex",
        &token_flag(&fx.alex_token()),
        &[("RUST_LOG", "trace")],
    );

    let deep_arrays = format!("{}{}\n", "[".repeat(100_000), "]".repeat(100_000));
    let deep_objects = format!("{}1{}\n", "{\"a\":".repeat(20_000), "}".repeat(20_000));

    let cases: Vec<(&str, Vec<u8>, Want)> = vec![
        ("invalid JSON", b"{\"jsonrpc\":\"2.0\",\n".to_vec(), Want::AnyError),
        ("plain text", b"hello world\n".to_vec(), Want::AnyError),
        ("blank line", b"\n".to_vec(), Want::Silent),
        ("whitespace line", b"   \t \n".to_vec(), Want::Silent),
        // Batches are not supported. Each non-object line gets one Invalid
        // Request, so a client that sent a batch does not wait forever.
        (
            "JSON array batch",
            b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}]\n".to_vec(),
            Want::InvalidRequest,
        ),
        ("JSON null", b"null\n".to_vec(), Want::InvalidRequest),
        ("JSON number", b"42\n".to_vec(), Want::InvalidRequest),
        ("JSON string", b"\"ping\"\n".to_vec(), Want::InvalidRequest),
        (
            "request without id",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n".to_vec(),
            Want::Silent,
        ),
        (
            "notifications/initialized",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n".to_vec(),
            Want::Silent,
        ),
        (
            "notifications/cancelled",
            b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":1}}\n".to_vec(),
            Want::Silent,
        ),
        (
            "unknown method",
            b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"no/such\"}\n".to_vec(),
            Want::Error(-32601),
        ),
        ("deep nested arrays", deep_arrays.into_bytes(), Want::AnyError),
        ("deep nested objects", deep_objects.into_bytes(), Want::AnyError),
        (
            "raw NUL inside a string",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"pi\0ng\"}\n".to_vec(),
            Want::AnyError,
        ),
        (
            "trailing NUL",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\0\n".to_vec(),
            Want::AnyError,
        ),
        (
            "invalid UTF-8 in a string",
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"x\":\"\xff\xfe\"}}\n".to_vec(),
            Want::AnyError,
        ),
        ("lone 0xff line", b"\xff\n".to_vec(), Want::AnyError),
    ];
    for (label, bytes, want) in &cases {
        let started = Instant::now();
        s.probe(label, bytes, *want).await;
        // The deadline above is a correctness bound; these shapes are the
        // expensive parses, so their latency is asserted separately. A
        // quadratic parser would miss this even with a 30-second deadline.
        if label.starts_with("deep nested") {
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(10),
                "{label} took {elapsed:?}, more than 10s"
            );
        }
    }

    // Duplicate ids: each request gets its own response with that id.
    let duplicate = "{\"jsonrpc\":\"2.0\",\"id\":50,\"method\":\"ping\"}\n".repeat(2);
    let extras = s.probe_raw("duplicate ids", duplicate.as_bytes()).await;
    assert_eq!(extras.len(), 2, "duplicate ids: {extras:?}");
    assert!(extras.iter().all(|reply| reply["id"] == json!(50)));

    // params as a string: the tool name is unreadable, so the call is refused
    // as an unknown tool rather than crashing.
    let extras = s
        .probe_raw(
            "tools/call with string params",
            b"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":\"memory_list\"}\n",
        )
        .await;
    assert_eq!(extras.len(), 1, "{extras:?}");
    assert!(is_error(&extras[0]), "{extras:?}");

    // arguments as a string: the namespace requirement is enforced, not skipped.
    let extras = s
        .probe_raw(
            "tools/call with string arguments",
            b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"memory_list\",\"arguments\":\"x\"}}\n",
        )
        .await;
    assert_eq!(extras.len(), 1, "{extras:?}");
    assert!(
        is_error(&extras[0]),
        "string arguments accepted: {extras:?}"
    );

    // A tools/call with no id is not a request, so it gets no reply. It is
    // also not run: a write whose outcome can never reach the client is
    // refused rather than executed. The memory must not exist afterwards.
    let side_effect = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "memory_save", "arguments": {
                "kind": "note", "key": "notification-write", "value": { "text": "via notification" }
            }}
        })
    );
    s.probe(
        "tools/call without id",
        side_effect.as_bytes(),
        Want::Silent,
    )
    .await;
    let listed = s
        .call(61, "memory_list", json!({ "namespace": "default" }))
        .await;
    assert!(!is_error(&listed), "memory_list failed: {listed}");
    let memories = payload_of(&listed)["memories"]
        .as_array()
        .cloned()
        .expect("memory_list returns a memories array");
    assert!(
        memories.iter().all(|m| m["key"] != "notification-write"),
        "tools/call without id was executed: {listed}"
    );

    let (ok, stderr) = s.finish().await;
    assert!(ok, "session did not exit cleanly after malformed input");
    assert!(!stderr.contains("panicked"), "panic in stderr: {stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_ten_megabyte_line_is_rejected_and_session_survives() {
    let fx = Fixture::new();
    let mut s = spawn_mcp(&fx, "alex", &token_flag(&fx.alex_token()), &[]);

    let mut line =
        b"{\"jsonrpc\":\"2.0\",\"id\":62,\"method\":\"ping\",\"params\":{\"pad\":\"".to_vec();
    line.resize(line.len() + 10 * 1024 * 1024, b'a');
    line.extend_from_slice(b"\"}}\n");

    let started = Instant::now();
    let extras = s.probe_raw("10 MiB line", &line).await;
    let elapsed = started.elapsed();
    check_extras("10 MiB line", &extras, Want::Error(-32600));
    assert_eq!(extras[0]["id"], Value::Null);
    // The 30-second deadline allows for scheduling; this bound is what would
    // fail if reading or rejecting a large line became slow.
    assert!(
        elapsed < Duration::from_secs(10),
        "10 MiB line took {elapsed:?}, more than 10s"
    );

    let (ok, stderr) = s.finish().await;
    assert!(ok, "session died after a 10 MiB line");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

// ---------------------------------------------------------------------------
// 2. Authentication
// ---------------------------------------------------------------------------

#[test]
fn mcp_refuses_a_token_that_belongs_to_another_agent() {
    let fx = Fixture::new();
    let alex = fx.alex_token();
    let other = fx.other_token();
    let needles = vec![TOKEN.to_string(), OTHER_TOKEN.to_string()];

    // alex's name with other's token.
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&other)), fx.root(), None);
    assert_refused("other token for alex", &result);
    assert!(
        result.stdout.is_empty(),
        "stdout had data: {}",
        result.stdout
    );
    assert_no_leak("other token for alex", &result.stderr, &needles);

    // other's name with alex's token.
    let result = run(mcp_cmd(&fx, "other", &token_flag(&alex)), fx.root(), None);
    assert_refused("alex token for other", &result);
    assert!(result.stdout.is_empty());
    assert_no_leak("alex token for other", &result.stderr, &needles);

    // A name that does not exist in the config.
    let result = run(mcp_cmd(&fx, "ghost", &token_flag(&alex)), fx.root(), None);
    assert_refused("unknown agent", &result);
    assert!(result.stdout.is_empty());

    // Positive control: the right pairing starts and exits cleanly.
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&alex)), fx.root(), None);
    assert!(result.success, "control failed: {}", result.stderr);
}

#[test]
fn mcp_refuses_an_empty_token_file() {
    let fx = Fixture::new();
    for (label, contents) in [("newline only", "\n"), ("zero bytes", "")] {
        let path = fx.token_file("empty.token", contents.as_bytes(), 0o600);
        let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
        assert_refused(label, &result);
        assert!(
            result.stderr.contains("empty"),
            "{label}: {}",
            result.stderr
        );
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn mcp_refuses_a_group_or_world_readable_token_file() {
    let fx = Fixture::new();
    for mode in [0o644, 0o640, 0o604, 0o666, 0o660] {
        let path = fx.token_file("shared.token", format!("{TOKEN}\n").as_bytes(), mode);
        let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
        assert_refused(&format!("mode {mode:o}"), &result);
        assert!(
            result.stderr.contains("chmod 600"),
            "mode {mode:o}: {}",
            result.stderr
        );
        assert!(
            !result.stderr.contains(TOKEN),
            "token printed for mode {mode:o}"
        );
    }
    // Owner read-only is still private, so it must be accepted.
    let path = fx.token_file("ro.token", format!("{TOKEN}\n").as_bytes(), 0o400);
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
    assert!(result.success, "mode 0400 refused: {}", result.stderr);
}

#[test]
fn mcp_env_token_for_revoked_or_unknown_agent_is_refused() {
    let fx = Fixture::new();
    let needles = vec![TOKEN.to_string(), hash_token(TOKEN)];

    // Revoked: alex's hash now belongs to a different token.
    fx.write_config(|v| v["agents"]["alex"]["token_hash"] = json!(hash_token(ROTATED_TOKEN)));
    let mut command = mcp_cmd(&fx, "alex", &[]);
    command.env("COFFER_MEMORY_TOKEN", TOKEN);
    let result = run(command, fx.root(), None);
    assert_refused("revoked env token", &result);
    assert!(result.stdout.is_empty());
    assert_no_leak("revoked env token", &result.stderr, &needles);

    // Removed: alex is no longer in the config at all.
    fx.write_config(|v| {
        v["agents"].as_object_mut().unwrap().remove("alex");
    });
    let mut command = mcp_cmd(&fx, "alex", &[]);
    command.env("COFFER_MEMORY_TOKEN", TOKEN);
    let result = run(command, fx.root(), None);
    assert_refused("removed agent", &result);
    assert!(result.stdout.is_empty());

    // Unknown agent name with a real token value.
    fx.write_config(|_| {});
    let mut command = mcp_cmd(&fx, "ghost", &[]);
    command.env("COFFER_MEMORY_TOKEN", TOKEN);
    let result = run(command, fx.root(), None);
    assert_refused("unknown agent env token", &result);

    // Empty env var and no file: refused with the missing-token message.
    let mut command = mcp_cmd(&fx, "alex", &[]);
    command.env("COFFER_MEMORY_TOKEN", "");
    let result = run(command, fx.root(), None);
    assert_refused("empty env token", &result);
    assert!(
        result.stderr.contains("no agent token"),
        "{}",
        result.stderr
    );

    // Both a file and the deprecated argv flag: clap refuses the conflict.
    let alex = fx.alex_token();
    let mut auth = token_flag(&alex);
    auth.push("--token".to_string());
    auth.push(TOKEN.to_string());
    let result = run(mcp_cmd(&fx, "alex", &auth), fx.root(), None);
    assert_refused("conflicting token flags", &result);

    // Positive control.
    let mut command = mcp_cmd(&fx, "alex", &[]);
    command.env("COFFER_MEMORY_TOKEN", TOKEN);
    let result = run(command, fx.root(), None);
    assert!(
        result.success,
        "env token control failed: {}",
        result.stderr
    );
}

// ---------------------------------------------------------------------------
// 3. Tool-argument injection and scope
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_tool_arguments_cannot_escape_namespace_or_agent_scope() {
    let fx = Fixture::new();

    // The other agent (no namespace allowlist) plants a memory in "shared".
    let mut other = spawn_mcp(&fx, "other", &token_flag(&fx.other_token()), &[]);
    let planted = other
        .call(
            1,
            "memory_save",
            json!({
                "namespace": "shared", "kind": "note", "key": "other-private",
                "value": { "text": "other agent private note" }
            }),
        )
        .await;
    assert!(!is_error(&planted), "plant failed: {planted}");
    let other_id = record_id(&planted);
    let _ = other.finish().await;

    let mut alex = spawn_mcp(&fx, "alex", &token_flag(&fx.alex_token()), &[]);
    let mut id = 10;

    // Namespace values with separators, NUL, newline, SQL, and length abuse.
    let mut namespaces: Vec<String> = [
        "../etc",
        "a/b",
        "/etc/passwd",
        "default/../shared",
        "default\u{0}",
        "default\n",
        "default' OR '1'='1",
        "shared",
        "DEFAULT",
        "",
    ]
    .iter()
    .map(|value| value.to_string())
    .collect();
    namespaces.push("n".repeat(65));
    for namespace in &namespaces {
        id += 1;
        let reply = alex
            .call(
                id,
                "memory_save",
                json!({ "namespace": namespace, "kind": "note", "key": "probe", "value": { "text": "x" } }),
            )
            .await;
        assert_refused_call(&format!("save namespace {namespace:?}"), &reply);
    }
    for namespace in ["default' OR '1'='1", "../shared", "shared"] {
        id += 1;
        let reply = alex
            .call(id, "memory_list", json!({ "namespace": namespace }))
            .await;
        assert_refused_call(&format!("list namespace {namespace:?}"), &reply);
        id += 1;
        let reply = alex
            .call(
                id,
                "memory_search",
                json!({ "query": "x", "namespace": namespace }),
            )
            .await;
        assert_refused_call(&format!("search namespace {namespace:?}"), &reply);
    }

    // Keys with control characters or whitespace padding are refused.
    let mut keys: Vec<String> = ["k\u{0}", "k\nline", "k\rline", "  padded", "trailing  ", ""]
        .iter()
        .map(|value| value.to_string())
        .collect();
    keys.push("x".repeat(201));
    for key in &keys {
        id += 1;
        let reply = alex
            .call(
                id,
                "memory_save",
                json!({ "kind": "note", "key": key, "value": { "text": "x" } }),
            )
            .await;
        assert_refused_call(&format!("save key {key:?}"), &reply);
    }

    // A path-like key is stored as opaque text. It must round-trip unchanged.
    id += 1;
    let stored = alex
        .call(
            id,
            "memory_save",
            json!({ "kind": "note", "key": "../../../tmp/coffer-probe", "value": { "text": "path-like key" } }),
        )
        .await;
    assert!(!is_error(&stored), "{stored}");
    let path_id = record_id(&stored);
    id += 1;
    let fetched = alex.call(id, "memory_get", json!({ "id": path_id })).await;
    assert_eq!(record_of(&fetched)["key"], "../../../tmp/coffer-probe");

    // A SQL-shaped key must not alter the table.
    id += 1;
    let sql_key = alex
        .call(
            id,
            "memory_save",
            json!({ "kind": "note", "key": "x'); DROP TABLE memories;--", "value": { "text": "sql key" } }),
        )
        .await;
    assert!(!is_error(&sql_key), "{sql_key}");
    id += 1;
    let listed = alex
        .call(id, "memory_list", json!({ "namespace": "default" }))
        .await;
    assert!(!is_error(&listed), "{listed}");
    assert!(payload_of(&listed)["count"].as_u64().unwrap_or(0) >= 2);

    // A SQL-shaped search query matches only literally.
    id += 1;
    let search = alex
        .call(
            id,
            "memory_search",
            json!({ "namespace": "default", "query": "' OR 1=1 --" }),
        )
        .await;
    assert!(!is_error(&search), "{search}");
    assert_eq!(payload_of(&search)["count"], 0);

    // Omitting the namespace is refused for a scoped agent.
    id += 1;
    let unscoped = alex
        .call(id, "memory_search", json!({ "query": "x" }))
        .await;
    assert_refused_call("search without namespace", &unscoped);
    assert_eq!(text_of(&unscoped), "namespace is required for this agent");

    // Other agent's record id: every access path reports not found.
    let mut ids: Vec<Value> = vec![
        json!("../x"),
        json!("a\u{0}b"),
        json!("x' OR '1'='1"),
        json!(""),
        json!(other_id.clone()),
    ];
    ids.push(json!(5));
    for id_value in &ids {
        id += 1;
        let reply = alex.call(id, "memory_get", json!({ "id": id_value })).await;
        assert_refused_call(&format!("get id {id_value}"), &reply);
        id += 1;
        let reply = alex
            .call(id, "memory_forget", json!({ "id": id_value }))
            .await;
        assert_refused_call(&format!("forget id {id_value}"), &reply);
    }
    id += 1;
    let cross = alex
        .call(id, "memory_get", json!({ "id": other_id.clone() }))
        .await;
    assert_eq!(text_of(&cross), "memory not found", "{cross}");

    // Missing required fields are refused rather than defaulted.
    id += 1;
    let missing = alex.call(id, "memory_get", json!({})).await;
    assert_refused_call("get without id", &missing);

    // Listing is confined to alex's namespace and never shows other's record.
    id += 1;
    let confined = alex
        .call(id, "memory_list", json!({ "namespace": "default" }))
        .await;
    let body = text_of(&confined);
    assert!(
        !body.contains(&other_id),
        "other agent's id visible to alex"
    );
    assert!(
        !body.contains("other agent private"),
        "other agent's value visible to alex"
    );
    for memory in payload_of(&confined)["memories"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        assert_eq!(memory["namespace"], "default", "namespace leak: {memory}");
    }

    let (ok, stderr) = alex.finish().await;
    assert!(ok, "alex session did not exit cleanly");
    assert!(!stderr.contains("panicked"), "{stderr}");

    // The other agent's record survived every alex attempt.
    let mut other = spawn_mcp(&fx, "other", &token_flag(&fx.other_token()), &[]);
    let still_there = other.call(2, "memory_get", json!({ "id": other_id })).await;
    assert!(
        !is_error(&still_there),
        "other agent's record was altered: {still_there}"
    );
    let _ = other.finish().await;
}

// ---------------------------------------------------------------------------
// 4. Secret leakage in responses and logs
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_errors_and_logs_never_contain_token_or_key_material() {
    let fx = Fixture::new();
    let token_file = fx.alex_token();
    let probe_secret = "ghp_LEAKPROBEabcdefghijklmnopqrstuvwxyz01";
    let mut needles = vec![
        TOKEN.to_string(),
        hash_token(TOKEN),
        ROTATED_TOKEN.to_string(),
        probe_secret.to_string(),
        "hunter2-leak-probe".to_string(),
    ];
    needles.extend(fx.key_material());

    let mut transcript = String::new();
    let mut s = spawn_mcp(
        &fx,
        "alex",
        &token_flag(&token_file),
        &[("RUST_LOG", "trace")],
    );

    let reply = s
        .call(
            1,
            "memory_save",
            json!({ "kind": "note", "key": "leak-1", "value": { "password": "hunter2-leak-probe" } }),
        )
        .await;
    assert_refused_call("password field", &reply);
    transcript.push_str(&reply.to_string());

    let reply = s
        .call(
            2,
            "memory_save",
            json!({ "kind": "note", "key": probe_secret, "value": { "text": "x" } }),
        )
        .await;
    assert!(is_error(&reply), "{reply}");
    transcript.push_str(&reply.to_string());

    let reply = s
        .call(
            3,
            "memory_save",
            json!({ "kind": "note", "key": "leak-3", "value": { "text": probe_secret } }),
        )
        .await;
    assert!(is_error(&reply), "{reply}");
    transcript.push_str(&reply.to_string());

    // Invalid JSON that contains the secret: the parser must not echo it.
    let extras = s
        .probe_raw(
            "invalid JSON with secret",
            format!("{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"{probe_secret}\n").as_bytes(),
        )
        .await;
    for extra in &extras {
        transcript.push_str(&extra.to_string());
    }

    // Revoke alex at runtime. The mtime wait avoids the coarse-timestamp cache.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    fx.write_config(|v| v["agents"]["alex"]["token_hash"] = json!(hash_token(ROTATED_TOKEN)));
    let revoked = s
        .call(5, "memory_list", json!({ "namespace": "default" }))
        .await;
    assert_eq!(revoked["error"]["code"], -32001, "{revoked}");
    transcript.push_str(&revoked.to_string());

    let (_, session_stderr) = s.finish().await;
    transcript.push_str(&session_stderr);
    let audit = std::fs::read_to_string(fx.path("audit.log")).unwrap_or_default();
    assert_no_leak(
        "session transcript, stderr, and audit",
        &transcript,
        &needles,
    );
    assert_no_leak("audit log", &audit, &needles);

    // Startup with a wrong token. RUST_LOG=trace.
    fx.write_config(|_| {});
    let wrong = fx.token_file(
        "wrong.token",
        format!("{ROTATED_TOKEN}\n").as_bytes(),
        0o600,
    );
    let mut command = mcp_cmd(&fx, "alex", &token_flag(&wrong));
    command.env("RUST_LOG", "trace");
    let result = run(command, fx.root(), None);
    assert_refused("wrong token at startup", &result);
    assert_no_leak(
        "wrong token startup",
        &format!("{}{}", result.stdout, result.stderr),
        &needles,
    );

    // Deprecated argv token: a warning is printed, and the token is not.
    let mut command = mcp_cmd(&fx, "alex", &["--token".to_string(), TOKEN.to_string()]);
    command.env("RUST_LOG", "trace");
    let result = run(command, fx.root(), None);
    assert!(
        result.success,
        "argv token control failed: {}",
        result.stderr
    );
    assert!(result.stderr.contains("deprecated"), "{}", result.stderr);
    assert_no_leak(
        "argv token warning",
        &format!("{}{}", result.stdout, result.stderr),
        &needles,
    );

    // A wrong token from the environment.
    let mut command = mcp_cmd(&fx, "alex", &[]);
    command.env("COFFER_MEMORY_TOKEN", ROTATED_TOKEN);
    command.env("RUST_LOG", "trace");
    let result = run(command, fx.root(), None);
    assert_refused("wrong env token", &result);
    assert_no_leak(
        "wrong env token",
        &format!("{}{}", result.stdout, result.stderr),
        &needles,
    );
}

// ---------------------------------------------------------------------------
// 5. Configuration attacks
// ---------------------------------------------------------------------------

/// Write `mutate` into a fresh config and run `check` against it.
fn check_with(fx: &Fixture, mutate: impl FnOnce(&mut Value)) -> Run {
    fx.write_config(mutate);
    run(check_cmd(fx), fx.root(), None)
}

#[test]
fn config_unknown_fields_are_refused() {
    let fx = Fixture::new();
    let cases: Vec<(&str, Run)> = vec![
        ("top-level", check_with(&fx, |v| v["bogus"] = json!(true))),
        (
            "agent entry",
            check_with(&fx, |v| v["agents"]["alex"]["extra"] = json!(1)),
        ),
        (
            "limits",
            check_with(&fx, |v| {
                v["limits"] = json!({ "max_value_bytes": 1024, "unknown": 1 })
            }),
        ),
        (
            "crypto",
            check_with(&fx, |v| {
                v["crypto"] = json!({ "algorithm": "aes-256-gcm", "unknown": 1 })
            }),
        ),
        (
            "tls",
            check_with(&fx, |v| {
                v["tls"] = json!({ "cert_file": "c.pem", "key_file": "k.pem", "bogus": true })
            }),
        ),
    ];
    for (label, result) in &cases {
        assert_refused(label, result);
        assert!(
            result.stderr.contains("unknown field"),
            "{label}: {}",
            result.stderr
        );
    }
}

#[test]
fn config_public_listen_without_allow_remote_is_refused() {
    let fx = Fixture::new();
    let listens = [
        "0.0.0.0",
        "::",
        "[::]",
        "0.0.0.0:80",
        "::0",
        "0.0.0.0 ",
        "127.0.0.2",
        "::ffff:127.0.0.1",
        "192.0.2.1",
        "example.com",
        "*",
        "",
    ];
    for listen in listens {
        let result = check_with(&fx, |v| v["listen"] = json!(listen));
        assert_refused(&format!("listen {listen:?}"), &result);
        if !listen.is_empty() {
            assert!(
                result.stderr.contains("allow_remote"),
                "listen {listen:?}: {}",
                result.stderr
            );
        }
    }
    // "::1" and "localhost" are loopback but cannot be bound from the config
    // (listen plus port is not a socket address). They are covered by
    // check_and_serve_agree_on_listen_form, which requires check to refuse them.
    let result = check_with(&fx, |v| v["listen"] = json!("127.0.0.1"));
    assert!(
        result.success,
        "loopback 127.0.0.1 refused: {}",
        result.stderr
    );

    // With allow_remote, check accepts the wider binds. It does not bind, so
    // these are recorded rather than asserted.
    for listen in ["0.0.0.0", "::", "[::]", "0.0.0.0:80"] {
        let result = check_with(&fx, |v| {
            v["listen"] = json!(listen);
            v["allow_remote"] = json!(true);
        });
        eprintln!(
            "allow_remote=true listen={listen:?}: check success={} stderr={:?}",
            result.success,
            result.stderr.lines().last().unwrap_or_default()
        );
        assert!(!result.stderr.contains("panicked"));
    }
}

/// `check` must refuse exactly what `serve` cannot bind from the config's
/// listen and port. `serve` is run only on refused inputs, so it never binds.
#[test]
fn check_and_serve_agree_on_listen_form() {
    let fx = Fixture::new();
    for listen in ["0.0.0.0:80", "127.0.0.1:8301", "localhost", "::1"] {
        let check = check_with(&fx, |v| {
            v["listen"] = json!(listen);
            v["allow_remote"] = json!(true);
        });
        let serve = run(
            {
                let mut command = bin_cmd();
                command.arg("--config").arg(&fx.config).arg("serve");
                command
            },
            fx.root(),
            None,
        );
        assert_refused(&format!("check listen {listen:?}"), &check);
        assert_refused(&format!("serve listen {listen:?}"), &serve);
        for (tool, result) in [("check", &check), ("serve", &serve)] {
            assert!(
                result.stderr.contains("not a bare IP address"),
                "{tool} listen {listen:?} refused for another reason: {}",
                result.stderr
            );
        }
    }

    // A bare IPv4 address is accepted by check. serve is not run because it
    // would bind the address.
    let check = check_with(&fx, |v| {
        v["listen"] = json!("0.0.0.0");
        v["allow_remote"] = json!(true);
    });
    assert!(check.success, "check refused 0.0.0.0: {}", check.stderr);
}

#[test]
fn allow_remote_without_tls_is_accepted_and_warned() {
    let fx = Fixture::new();
    let check = check_with(&fx, |v| {
        v["listen"] = json!("192.0.2.1");
        v["allow_remote"] = json!(true);
    });
    assert!(
        check.success,
        "check refused allow_remote: {}",
        check.stderr
    );

    // serve logs the warning before binding. 192.0.2.1 is not a local
    // address, so the bind fails and nothing is exposed.
    let result = run(
        {
            let mut command = bin_cmd();
            command.arg("--config").arg(&fx.config).arg("serve");
            command
        },
        fx.root(),
        None,
    );
    assert!(
        result.stderr.contains("without \"tls\""),
        "no warning for plain HTTP on a remote bind: {}",
        result.stderr
    );
    assert!(
        !result.success,
        "serve should fail to bind a non-local address"
    );
    assert_refused("serve remote bind", &result);
}

#[test]
fn config_path_symlinks_and_directories() {
    let fx = Fixture::new();

    symlink(&fx.config, fx.path("link.json")).unwrap();
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(fx.path("link.json"))
        .arg("check");
    let result = run(command, fx.root(), None);
    assert!(result.success, "valid symlink refused: {}", result.stderr);

    symlink(fx.path("missing.json"), fx.path("dangling.json")).unwrap();
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(fx.path("dangling.json"))
        .arg("check");
    assert_refused("dangling symlink", &run(command, fx.root(), None));

    symlink(fx.path("loop.json"), fx.path("loop.json")).unwrap();
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(fx.path("loop.json"))
        .arg("check");
    assert_refused("self-referential symlink", &run(command, fx.root(), None));

    std::fs::create_dir(fx.path("dir.json")).unwrap();
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(fx.path("dir.json"))
        .arg("check");
    assert_refused("config is a directory", &run(command, fx.root(), None));

    symlink("/dev/null", fx.path("null.json")).unwrap();
    let mut command = bin_cmd();
    command
        .arg("--config")
        .arg(fx.path("null.json"))
        .arg("check");
    assert_refused("symlink to /dev/null", &run(command, fx.root(), None));
}

#[test]
fn config_limits_are_bounded_and_negative_values_refused() {
    let fx = Fixture::new();

    // Refused: above the caps, zero or negative, or not an integer in range.
    let refused: Vec<(&str, Run)> = vec![
        (
            "max_value_bytes 0",
            check_with(&fx, |v| v["limits"]["max_value_bytes"] = json!(0)),
        ),
        (
            "max_value_bytes 1 MiB + 1",
            check_with(&fx, |v| v["limits"]["max_value_bytes"] = json!(1_048_577)),
        ),
        (
            "max_value_bytes u64::MAX",
            check_with(&fx, |v| v["limits"]["max_value_bytes"] = json!(u64::MAX)),
        ),
        (
            "max_value_bytes -1",
            check_with(&fx, |v| v["limits"]["max_value_bytes"] = json!(-1)),
        ),
        (
            "max_value_bytes 1e30",
            check_with(&fx, |v| v["limits"]["max_value_bytes"] = json!(1e30)),
        ),
        (
            "max_memories_per_agent 0",
            check_with(&fx, |v| v["limits"]["max_memories_per_agent"] = json!(0)),
        ),
        (
            "max_memories_per_agent -1",
            check_with(&fx, |v| v["limits"]["max_memories_per_agent"] = json!(-1)),
        ),
        (
            "max_memories_per_agent 100001",
            check_with(&fx, |v| {
                v["limits"]["max_memories_per_agent"] = json!(100_001)
            }),
        ),
        (
            "max_memories_per_agent i64::MAX",
            check_with(&fx, |v| {
                v["limits"]["max_memories_per_agent"] = json!(i64::MAX)
            }),
        ),
        (
            "scan_limit 0",
            check_with(&fx, |v| v["limits"]["scan_limit"] = json!(0)),
        ),
        (
            "scan_limit -1",
            check_with(&fx, |v| v["limits"]["scan_limit"] = json!(-1)),
        ),
        (
            "scan_limit 100001",
            check_with(&fx, |v| v["limits"]["scan_limit"] = json!(100_001)),
        ),
        (
            "scan_limit i64::MAX",
            check_with(&fx, |v| v["limits"]["scan_limit"] = json!(i64::MAX)),
        ),
        ("port -1", check_with(&fx, |v| v["port"] = json!(-1))),
        ("port 70000", check_with(&fx, |v| v["port"] = json!(70_000))),
    ];
    for (label, result) in &refused {
        assert_refused(label, result);
    }

    // Accepted at the boundary.
    let accepted = check_with(&fx, |v| {
        v["limits"]["max_value_bytes"] = json!(1_048_576);
        v["limits"]["max_memories_per_agent"] = json!(100_000);
        v["limits"]["scan_limit"] = json!(100_000);
    });
    assert!(
        accepted.success,
        "boundary values refused: {}",
        accepted.stderr
    );
}

#[test]
fn config_agent_entries_are_validated() {
    let fx = Fixture::new();
    let cases: Vec<(&str, Run)> = vec![
        (
            "empty agent name",
            check_with(&fx, |v| {
                v["agents"][""] = json!({ "token_hash": hash_token(TOKEN), "namespaces": [] })
            }),
        ),
        (
            "63-char token hash",
            check_with(&fx, |v| {
                v["agents"]["alex"]["token_hash"] = json!("a".repeat(63))
            }),
        ),
        (
            "non-hex token hash",
            check_with(&fx, |v| {
                v["agents"]["alex"]["token_hash"] = json!("z".repeat(64))
            }),
        ),
        (
            "traversal namespace",
            check_with(&fx, |v| {
                v["agents"]["alex"]["namespaces"] = json!(["../etc"])
            }),
        ),
        (
            "empty namespace entry",
            check_with(&fx, |v| v["agents"]["alex"]["namespaces"] = json!([""])),
        ),
    ];
    for (label, result) in &cases {
        assert_refused(label, result);
    }
}

#[test]
fn db_path_into_missing_or_blocked_directory() {
    let fx = Fixture::new();

    // A missing parent directory is created by the store, not refused.
    // Recorded here: the directory tree appears after check.
    let missing = fx.path("does/not/exist/memory.db");
    let result = check_with(&fx, |v| v["db_path"] = json!(missing.clone()));
    eprintln!(
        "db_path under missing dirs: check success={} created_dir={}",
        result.success,
        missing.parent().unwrap().exists()
    );
    assert!(result.code.is_some() && !result.stderr.contains("panicked"));

    // A parent that is a regular file cannot become a directory: refused.
    std::fs::write(fx.path("blocker"), b"x").unwrap();
    let blocked = fx.path("blocker/memory.db");
    let result = check_with(&fx, |v| v["db_path"] = json!(blocked.clone()));
    assert_refused("db_path under a regular file", &result);

    // A missing key file is refused cleanly.
    let result = check_with(&fx, |v| v["key_file"] = json!(fx.path("no-such.key")));
    assert_refused("missing key file", &result);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn hot_reload_never_accepts_a_revoked_token() {
    let fx = Fixture::new();
    let token = fx.alex_token();
    let valid = fx.config_bytes(|_| {});
    let revoked =
        fx.config_bytes(|v| v["agents"]["alex"]["token_hash"] = json!(hash_token(ROTATED_TOKEN)));

    // Phase 1, churn: a writer toggles alex between valid and revoked with
    // plain (non-atomic) writes while fresh sessions with the valid token try
    // to connect. Partial reads may fail closed. The counts are recorded.
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let stop = stop.clone();
        let path = fx.config.clone();
        let valid = valid.clone();
        let revoked = revoked.clone();
        std::thread::spawn(move || {
            let mut writes: u64 = 0;
            while !stop.load(Ordering::Relaxed) {
                let bytes = if writes.is_multiple_of(2) {
                    &revoked
                } else {
                    &valid
                };
                std::fs::write(&path, bytes).unwrap();
                writes += 1;
                std::thread::sleep(Duration::from_millis(3));
            }
            writes
        })
    };
    let started = Instant::now();
    let (mut accepted, mut refused, mut closed) = (0u32, 0u32, 0u32);
    let mut id = 1;
    while started.elapsed() < Duration::from_secs(2) {
        let mut session = spawn_mcp(&fx, "alex", &token_flag(&token), &[]);
        id += 1;
        match session.try_call(id).await {
            Reply::Accepted => accepted += 1,
            Reply::Refused => refused += 1,
            Reply::Closed => closed += 1,
        }
        let _ = session.finish().await;
    }
    stop.store(true, Ordering::Relaxed);
    let writes = writer.join().unwrap();
    eprintln!(
        "churn over {:?}: writes={writes} accepted={accepted} refused={refused} closed_or_startup_refused={closed}",
        started.elapsed()
    );

    // Phase 2: the final state is revoked. After the reload has had time to
    // settle, a new session must not be accepted.
    fx.write_config_atomic(&revoked);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut session = spawn_mcp(&fx, "alex", &token_flag(&token), &[]);
    let reply = session.try_call(100).await;
    assert!(
        !matches!(reply, Reply::Accepted),
        "revoked token accepted after the reload settled"
    );
    let _ = session.finish().await;

    // Phase 3: same-session reload. The config is rewritten to revoked with no
    // wait. A live session that was just accepted must refuse the next call.
    let mut timings_us = Vec::new();
    for round in 0..10 {
        fx.write_config_atomic(&valid);
        let mut session = spawn_mcp(&fx, "alex", &token_flag(&token), &[]);
        assert!(
            matches!(session.try_call(2).await, Reply::Accepted),
            "round {round}: valid token refused before revocation"
        );
        // Wait past mtime granularity so the revoked write is seen by the live
        // session's config cache, as the other revocation tests do.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        fx.write_config_atomic(&revoked);
        let written = Instant::now();
        let reply = session
            .call(3, "memory_list", json!({ "namespace": "default" }))
            .await;
        timings_us.push(written.elapsed().as_micros());
        // Revocation is a -32001 answer. A child that crashed would not give it.
        assert_eq!(
            reply["error"]["code"], -32001,
            "round {round}: revoked token not refused with -32001: {reply}"
        );
        let (exited_cleanly, stderr) = session.finish().await;
        assert!(
            exited_cleanly,
            "round {round}: session did not exit cleanly: {stderr}"
        );
        assert!(!stderr.contains("panicked"), "round {round}: {stderr}");
    }
    eprintln!("same-session revoke to refusal, microseconds per round: {timings_us:?}");
}

// ---------------------------------------------------------------------------
// 6. Token file handling
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_file_formats_are_parsed_strictly() {
    let fx = Fixture::new();
    let cases: Vec<(&str, String, bool)> = vec![
        ("LF", format!("{TOKEN}\n"), true),
        ("no newline", TOKEN.to_string(), true),
        ("CRLF", format!("{TOKEN}\r\n"), true),
        ("two trailing newlines", format!("{TOKEN}\n\n"), true),
        ("leading space", format!(" {TOKEN}\n"), false),
        ("leading tab", format!("\t{TOKEN}\n"), false),
        ("trailing space", format!("{TOKEN} \n"), false),
        ("UTF-8 BOM", format!("\u{feff}{TOKEN}\n"), false),
        ("two tokens", format!("{TOKEN}\n{OTHER_TOKEN}\n"), false),
        (
            "other token first",
            format!("{OTHER_TOKEN}\n{TOKEN}\n"),
            false,
        ),
        ("newline only", "\n".to_string(), false),
    ];
    for (label, contents, should_accept) in &cases {
        let path = fx.token_file("format.token", contents.as_bytes(), 0o600);
        let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
        assert!(!result.timed_out, "{label}: timed out");
        assert!(
            !result.stderr.contains("panicked"),
            "{label}: {}",
            result.stderr
        );
        if *should_accept {
            assert!(result.success, "{label}: refused: {}", result.stderr);
        } else {
            assert_refused(label, &result);
            assert!(result.stdout.is_empty(), "{label}: stdout had data");
            assert_no_leak(
                label,
                &result.stderr,
                &[TOKEN.to_string(), OTHER_TOKEN.to_string()],
            );
        }
    }

    // Tool authorisation with CRLF, not only startup.
    let crlf = fx.token_file("crlf.token", format!("{TOKEN}\r\n").as_bytes(), 0o600);
    let mut session = spawn_mcp(&fx, "alex", &token_flag(&crlf), &[]);
    assert!(
        matches!(session.try_call(1).await, Reply::Accepted),
        "CRLF token rejected for tool calls"
    );
    let _ = session.finish().await;
}

#[test]
fn token_file_of_one_megabyte_is_read_and_refused() {
    let fx = Fixture::new();
    let mut contents = "a".repeat(1 << 20);
    contents.push('\n');
    let path = fx.token_file("big.token", contents.as_bytes(), 0o600);
    let started = Instant::now();
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
    eprintln!(
        "1 MiB token file: refused in {:?}, stderr={:?}",
        started.elapsed(),
        result.stderr.lines().last().unwrap_or_default()
    );
    assert_refused("1 MiB token file", &result);
    assert!(
        result.stderr.contains("may be at most 4096 bytes"),
        "1 MiB token file not refused for size: {}",
        result.stderr
    );
    assert_no_leak("1 MiB token file", &result.stderr, &[TOKEN.to_string()]);
}

#[test]
fn token_file_size_boundary_is_4096_bytes() {
    let fx = Fixture::new();
    // 4096 bytes passes the size check. The content is not a valid token, so
    // the refusal is the authentication error, not the size error.
    let mut at_cap = "a".repeat(4095);
    at_cap.push('\n');
    let path = fx.token_file("cap.token", at_cap.as_bytes(), 0o600);
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
    assert_refused("4096-byte token file", &result);
    assert!(
        result.stderr.contains("invalid agent name or token"),
        "4096-byte token file hit the size check: {}",
        result.stderr
    );

    let mut over_cap = "a".repeat(4096);
    over_cap.push('\n');
    let path = fx.token_file("over.token", over_cap.as_bytes(), 0o600);
    let result = run(mcp_cmd(&fx, "alex", &token_flag(&path)), fx.root(), None);
    assert_refused("4097-byte token file", &result);
    assert!(
        result.stderr.contains("may be at most 4096 bytes"),
        "{}",
        result.stderr
    );
}

// ---------------------------------------------------------------------------
// 7. Environment, config path, and tilde expansion
// ---------------------------------------------------------------------------

#[test]
fn config_path_env_and_tilde_expansion() {
    let fx = Fixture::new();
    let home = path_arg(fx.root());

    // A relative COFFER_MEMORY_CONFIG resolves against the working directory.
    let mut command = bin_cmd();
    command
        .env("COFFER_MEMORY_CONFIG", "config.json")
        .current_dir(fx.root())
        .arg("check");
    let result = run(command, fx.root(), None);
    assert!(
        result.success,
        "relative env config refused: {}",
        result.stderr
    );

    // /dev/stdin with a regular file on stdin. Recorded, not asserted, since
    // the result depends on how the platform opens /dev/stdin.
    let stdin_file = fx.path("stdin-config.json");
    std::fs::copy(&fx.config, &stdin_file).unwrap();
    let mut command = bin_cmd();
    command
        .env("COFFER_MEMORY_CONFIG", "/dev/stdin")
        .arg("check");
    let result = run(command, fx.root(), Some(&stdin_file));
    eprintln!(
        "COFFER_MEMORY_CONFIG=/dev/stdin: success={} code={:?}",
        result.success, result.code
    );
    assert!(result.code.is_some() && !result.stderr.contains("panicked"));

    // A leading ~ in --config expands to HOME, from any working directory.
    let elsewhere = fx.path("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let mut command = bin_cmd();
    command
        .env("HOME", &home)
        .current_dir(&elsewhere)
        .arg("--config")
        .arg("~/config.json")
        .arg("check");
    let result = run(command, &elsewhere, None);
    assert!(result.success, "--config ~ not expanded: {}", result.stderr);

    // The same expansion applies to COFFER_MEMORY_CONFIG.
    let mut command = bin_cmd();
    command
        .env("HOME", &home)
        .env("COFFER_MEMORY_CONFIG", "~/config.json")
        .arg("check");
    let result = run(command, fx.root(), None);
    assert!(result.success, "env ~ not expanded: {}", result.stderr);

    // ~user is not expanded to another user's home.
    let mut command = bin_cmd();
    command
        .env("HOME", &home)
        .arg("--config")
        .arg("~nosuchuser/config.json")
        .arg("check");
    assert_refused("~user", &run(command, fx.root(), None));

    // $HOME is not expanded: the command runs without a shell.
    let mut command = bin_cmd();
    command
        .env("HOME", &home)
        .arg("--config")
        .arg("$HOME/config.json")
        .arg("check");
    assert_refused("literal $HOME", &run(command, fx.root(), None));

    // Only a leading ~ expands. ./~/config.json names a literal "~" directory.
    std::fs::create_dir(fx.path("~")).unwrap();
    std::fs::copy(&fx.config, fx.path("~/config.json")).unwrap();
    let mut command = bin_cmd();
    command
        .env("HOME", fx.path("nowhere"))
        .current_dir(fx.root())
        .arg("--config")
        .arg("./~/config.json")
        .arg("check");
    let result = run(command, fx.root(), None);
    assert!(
        result.success,
        "literal ~ directory refused: {}",
        result.stderr
    );

    // --token-file ~/ expands to HOME for the MCP token.
    fx.alex_token();
    let mut command = mcp_cmd(
        &fx,
        "alex",
        &["--token-file".to_string(), "~/alex.token".to_string()],
    );
    command.env("HOME", &home);
    let result = run(command, fx.root(), None);
    assert!(
        result.success,
        "--token-file ~ not expanded: {}",
        result.stderr
    );
}
