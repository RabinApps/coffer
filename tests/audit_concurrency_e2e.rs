//! Concurrency test for the memory audit chain.
//!
//! Many memory writes run in parallel against one in-process memory service
//! that shares one `AuditLog`. Afterwards the audit chain must verify with the
//! library's `audit::verify`, and its entries must match the writes that
//! succeeded. Each successful save appends two entries: `attempt` and `ok`.

use coffer::memory::{self, audit, auth::hash_token, crypto::Cipher, server::MemoryState};
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tempfile::TempDir;

const TOKEN: &str = "audit-concurrency-token-alex";
const WRITES: usize = 200;
/// Concurrent requests allowed in flight; kept under the 128-entry macOS accept queue.
const MAX_IN_FLIGHT: usize = 64;

fn write_config(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let key = dir.join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    let audit_log = dir.join("audit.log");
    let config = json!({
        "listen": "127.0.0.1",
        "port": 0,
        "db_path": dir.join("memory.db"),
        "trusted_host": true,
        "key_file": key,
        "audit_log": audit_log,
        "crypto": { "algorithm": "aes-256-gcm" },
        "agents": {
            "alex": { "token_hash": hash_token(TOKEN), "namespaces": ["default"] }
        }
    });
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    (config_path, audit_log)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn parallel_memory_writes_keep_audit_chain_intact() {
    let dir = TempDir::new().unwrap();
    let (config_path, audit_path) = write_config(dir.path());

    // Serve on an ephemeral listener that this test keeps, so no port is raced.
    let build = memory::build(&config_path).unwrap();
    let state = MemoryState::new(build.config_store, build.store, build.audit);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(memory::server::serve_listener(
        listener,
        state,
        None,
        std::future::pending::<()>(),
    ));

    // Every append runs two fsyncs under one process-wide lock, so the 200
    // writes complete in order at disk speed. A busy CI disk can stall that
    // well past 30 seconds; the deadline only exists so a real hang fails.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap();
    // Cap requests in flight so the connect burst fits the kernel accept queue.
    // macOS clamps the listen backlog to kern.ipc.somaxconn (128), and a larger
    // burst is reset during connect. All WRITES still run and are asserted.
    let in_flight = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_IN_FLIGHT));
    let writes: Vec<_> = (0..WRITES)
        .map(|index| {
            let client = client.clone();
            let base = base.clone();
            let in_flight = in_flight.clone();
            tokio::spawn(async move {
                let _slot = in_flight.acquire_owned().await.unwrap();
                client
                    .post(format!("{base}/v1/memories"))
                    .bearer_auth(TOKEN)
                    .json(&json!({
                        "kind": "note",
                        "key": format!("concurrent-{index}"),
                        "value": { "text": format!("parallel note {index}") },
                    }))
                    .send()
                    .await
                    .map(|response| response.status())
            })
        })
        .collect();

    let mut successes = 0usize;
    for write in writes {
        match write.await.unwrap() {
            Ok(StatusCode::OK) => successes += 1,
            Ok(other) => panic!("unexpected status {other}"),
            Err(error) => panic!("request failed: {error}"),
        }
    }
    assert_eq!(successes, WRITES, "every write must succeed");
    server.abort();

    // The chain verifies against the anchor, and every write left its entries.
    let verified = audit::verify(&audit_path).expect("audit chain must verify");
    assert_eq!(verified.entries, 2 * successes, "attempt + ok per write");

    let contents = std::fs::read_to_string(&audit_path).unwrap();
    let ok_saves = contents
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["event"] == "memory_save" && entry["status"] == "ok")
        .count();
    assert_eq!(
        ok_saves, successes,
        "ok entries must equal successful writes"
    );
}

/// `verify` runs while appends are in flight. Each call must succeed, because
/// the chain is intact at every moment a verify can observe.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_during_appends_never_fails_an_intact_chain() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("audit.log");
    let audit = audit::AuditLog::open(&audit_path).unwrap();

    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // The verifier signals its first completed pass. Without that handshake,
    // a loaded machine could run every append before the verifier thread is
    // scheduled, which is not the property under test.
    let (first_pass, verified_once) = std::sync::mpsc::channel::<()>();
    let verifier = {
        let done = done.clone();
        let path = audit_path.clone();
        std::thread::spawn(move || {
            let mut runs = 0usize;
            let mut failures = Vec::new();
            let mut signalled = false;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if let Err(error) = audit::verify(&path) {
                    failures.push(format!("{error:#}"));
                }
                runs += 1;
                if !signalled {
                    let _ = first_pass.send(());
                    signalled = true;
                }
            }
            (runs, failures)
        })
    };
    verified_once
        .recv_timeout(Duration::from_secs(30))
        .expect("the verifier must complete a pass before the appends start");

    let appends: Vec<_> = (0..WRITES)
        .map(|index| {
            let audit = audit.clone();
            tokio::spawn(async move {
                audit
                    .append(json!({"event": "save", "index": index}))
                    .await
                    .unwrap();
            })
        })
        .collect();
    for append in appends {
        append.await.unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);

    let (runs, failures) = verifier.join().unwrap();
    assert!(runs > 0, "the verifier must have run");
    assert!(
        failures.is_empty(),
        "verify failed {} of {runs} times, first: {:?}",
        failures.len(),
        failures.first()
    );
    assert_eq!(audit::verify(&audit_path).unwrap().entries, WRITES);
}
