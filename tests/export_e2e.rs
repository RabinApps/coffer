//! Black-box end-to-end tests for `coffer-memory export-keygen`, `export`,
//! and `import`. The binary is driven as a subprocess; the memory database is
//! seeded and inspected through the library store API.

use coffer::memory::{
    auth::hash_token,
    config::Limits,
    crypto::Cipher,
    store::{ListFilter, MemoryStore, SaveInput},
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use tempfile::TempDir;

const AGENT_A: &str = "alex";
const AGENT_B: &str = "other";
const EXPORT_PREFIX: &str = "coffer:v2:mlkem768-x25519+aes-256-gcm:";

/// One coffer-memory installation: its config file and the paths it names.
struct Install {
    config: PathBuf,
    db: PathBuf,
    key: PathBuf,
}

/// Run the binary with `--config` set and return (status, stdout, stderr).
fn run(config: &Path, args: &[&str]) -> (ExitStatus, String, String) {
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

fn run_ok(config: &Path, args: &[&str]) -> String {
    let (status, stdout, stderr) = run(config, args);
    assert!(status.success(), "{args:?} failed: {stderr}");
    stdout
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Create a fresh install (own key, database, audit log) under `dir/name`.
fn install(dir: &Path, name: &str) -> Install {
    let root = dir.join(name);
    std::fs::create_dir_all(&root).unwrap();
    let key = root.join("memory.key");
    Cipher::generate_key_file(&key, false).unwrap();
    #[cfg(unix)]
    set_mode(&key, 0o600);
    let db = root.join("memory.db");
    let audit = root.join("audit.log");

    let config = json!({
        "listen": "127.0.0.1",
        "port": 8301,
        "db_path": db,
        "trusted_host": true,
        "key_file": key,
        "audit_log": audit,
        "crypto": { "algorithm": "aes-256-gcm" },
        "limits": { "max_value_bytes": 65536, "max_memories_per_agent": 10000, "scan_limit": 5000 },
        "agents": {
            AGENT_A: { "token_hash": hash_token("token-a"), "namespaces": ["default"] },
            AGENT_B: { "token_hash": hash_token("token-b"), "namespaces": [] }
        }
    });
    let config_path = root.join("config.json");
    std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    Install {
        config: config_path,
        db,
        key,
    }
}

fn open_store(install: &Install) -> MemoryStore {
    let cipher = Cipher::load(&install.key).unwrap();
    MemoryStore::open(&install.db, cipher, Limits::default()).unwrap()
}

fn seed(install: &Install, agent: &str, key: &str, kind: &str, value: Value, tags: &[&str]) {
    let store = open_store(install);
    store
        .save(
            agent,
            &SaveInput {
                namespace: "default".to_string(),
                kind: kind.to_string(),
                key: key.to_string(),
                value,
                tags: tags.iter().map(|t| t.to_string()).collect(),
                ttl_seconds: None,
            },
        )
        .unwrap();
}

fn seed_source(install: &Install) {
    seed(
        install,
        AGENT_A,
        "commit-style",
        "note",
        json!({ "text": "conventional commits" }),
        &["git"],
    );
    seed(
        install,
        AGENT_A,
        "github-work",
        "credential_ref",
        json!({ "credential": "github", "action": "whoami", "service": "github.com" }),
        &["ops", "git"],
    );
    seed(
        install,
        AGENT_A,
        "review-policy",
        "note",
        json!({ "text": "two approvals for main" }),
        &[],
    );
}

/// Sorted (namespace, kind, key, value, tags) rows for an agent.
fn snapshot(install: &Install, agent: &str) -> Vec<(String, String, String, Value, Vec<String>)> {
    let store = open_store(install);
    let mut rows: Vec<_> = store
        .list(
            agent,
            &ListFilter {
                limit: 1000,
                ..Default::default()
            },
        )
        .unwrap()
        .into_iter()
        .map(|r| (r.namespace, r.kind, r.key, r.value, r.tags))
        .collect();
    rows.sort_by(|a, b| (&a.0, &a.2).cmp(&(&b.0, &b.2)));
    rows
}

fn count(install: &Install, agent: &str) -> i64 {
    open_store(install).count(agent).unwrap()
}

/// The four files written by `export-keygen`.
struct KeyFiles {
    secret: PathBuf,
    public: PathBuf,
    sign_secret: PathBuf,
    sign_public: PathBuf,
}

/// Generate a recipient key pair and a sender signing key pair with the CLI.
fn key_files(dir: &Path, name: &str, config: &Path) -> KeyFiles {
    let keys = KeyFiles {
        secret: dir.join(format!("{name}.secret")),
        public: dir.join(format!("{name}.public")),
        sign_secret: dir.join(format!("{name}.sign-secret")),
        sign_public: dir.join(format!("{name}.sign-public")),
    };
    run_ok(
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
    // export-keygen must create the secret files private. Check that; do not
    // correct it here.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for secret in [&keys.secret, &keys.sign_secret] {
            let mode = std::fs::metadata(secret).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "{} must be created mode 0600",
                secret.display()
            );
        }
    }
    keys
}

fn export_agent(source: &Install, agent: &str, recipient: &Path, sign_key: &Path, out: &Path) {
    run_ok(
        &source.config,
        &[
            "export",
            "--agent",
            agent,
            "--recipient",
            recipient.to_str().unwrap(),
            "--sign-key",
            sign_key.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
    );
}

fn import_args<'a>(
    agent: &'a str,
    secret: &'a str,
    sender: &'a str,
    from: &'a str,
) -> [&'a str; 9] {
    [
        "import", "--agent", agent, "--key", secret, "--sender", sender, "--from", from,
    ]
}

/// Flip one character in the middle of the `which` segment (0 = enc,
/// 1 = ciphertext, 2 = signature). The middle character is never the final,
/// partially-filled base64 character, so the decoded bytes always change.
fn tamper_segment(export: &str, which: usize) -> String {
    let body = export.trim().strip_prefix(EXPORT_PREFIX).unwrap();
    let mut segments: Vec<Vec<u8>> = body.split(':').map(|s| s.as_bytes().to_vec()).collect();
    assert_eq!(segments.len(), 3, "export has three segments");
    let target = &mut segments[which];
    let index = target.len() / 2;
    target[index] = if target[index] == b'A' { b'B' } else { b'A' };
    let joined: Vec<String> = segments
        .into_iter()
        .map(|s| String::from_utf8(s).unwrap())
        .collect();
    format!("{EXPORT_PREFIX}{}\n", joined.join(":"))
}

#[test]
fn round_trip_via_cli() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(status.success(), "import failed: {stderr}");

    let source_rows = snapshot(&source, AGENT_A);
    assert_eq!(source_rows.len(), 3);
    assert_eq!(snapshot(&dest, AGENT_A), source_rows);
}

#[test]
fn tampered_ciphertext_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    let original = std::fs::read_to_string(&export_file).unwrap();
    let tampered_file = dir.path().join("tampered.export");
    std::fs::write(&tampered_file, tamper_segment(&original, 1)).unwrap();

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            tampered_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "tampered ciphertext was accepted");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn tampered_enc_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    let original = std::fs::read_to_string(&export_file).unwrap();
    let tampered_file = dir.path().join("tampered.export");
    std::fs::write(&tampered_file, tamper_segment(&original, 0)).unwrap();

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            tampered_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "tampered enc was accepted");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn truncated_export_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    let original = std::fs::read_to_string(&export_file).unwrap();
    let truncated_file = dir.path().join("truncated.export");
    std::fs::write(&truncated_file, &original[..original.len() / 2]).unwrap();

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            truncated_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "truncated export was accepted");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn wrong_prefix_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    let original = std::fs::read_to_string(&export_file).unwrap();
    let body = original.trim().strip_prefix(EXPORT_PREFIX).unwrap();
    let wrong_file = dir.path().join("wrong-prefix.export");
    std::fs::write(
        &wrong_file,
        format!("coffer:v1:mlkem768-x25519+aes-256-gcm:{body}\n"),
    )
    .unwrap();

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            wrong_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "wrong prefix was accepted");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn wrong_agent_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_B,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "export was imported under another agent");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_B), 0);
}

#[test]
fn wrong_recipient_key_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let first = key_files(dir.path(), "recipient-1", &dest.config);
    let second = key_files(dir.path(), "recipient-2", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(
        &source,
        AGENT_A,
        &first.public,
        &first.sign_secret,
        &export_file,
    );

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            second.secret.to_str().unwrap(),
            first.sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "export opened with the wrong key");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
#[cfg(unix)]
fn world_readable_secret_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    set_mode(&secret, 0o644);

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            secret.to_str().unwrap(),
            sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "world-readable secret was accepted");
    assert!(
        stderr.contains("chmod 600") || stderr.contains("group or others"),
        "{stderr}"
    );
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn keygen_refuses_overwrite() {
    let dir = TempDir::new().unwrap();
    let dest = install(dir.path(), "dest");
    let secret = dir.path().join("recipient.secret");
    let public = dir.path().join("recipient.public");
    let sign_secret = dir.path().join("recipient.sign-secret");
    let sign_public = dir.path().join("recipient.sign-public");
    let keygen = |force: bool| {
        let mut args = vec![
            "export-keygen",
            "--secret-out",
            secret.to_str().unwrap(),
            "--public-out",
            public.to_str().unwrap(),
            "--sign-secret-out",
            sign_secret.to_str().unwrap(),
            "--sign-public-out",
            sign_public.to_str().unwrap(),
        ];
        if force {
            args.push("--force");
        }
        run(&dest.config, &args)
    };

    run_ok(
        &dest.config,
        &[
            "export-keygen",
            "--secret-out",
            secret.to_str().unwrap(),
            "--public-out",
            public.to_str().unwrap(),
            "--sign-secret-out",
            sign_secret.to_str().unwrap(),
            "--sign-public-out",
            sign_public.to_str().unwrap(),
        ],
    );
    let public_before = std::fs::read(&public).unwrap();
    let sign_public_before = std::fs::read(&sign_public).unwrap();

    let (status, _stdout, stderr) = keygen(false);
    assert!(!status.success(), "second keygen overwrote existing keys");
    assert!(stderr.contains("already exists"), "{stderr}");
    assert_eq!(std::fs::read(&public).unwrap(), public_before);
    assert_eq!(std::fs::read(&sign_public).unwrap(), sign_public_before);

    let (status, _stdout, stderr) = keygen(true);
    assert!(status.success(), "forced keygen failed: {stderr}");
    assert_ne!(std::fs::read(&public).unwrap(), public_before);
    assert_ne!(std::fs::read(&sign_public).unwrap(), sign_public_before);
}

#[test]
fn replay_is_idempotent_or_clean() {
    // Observed: the store saves by (namespace, key), so a replayed import
    // updates the existing rows in place rather than adding duplicates. Both
    // runs are expected to succeed and the row count stays at the source count.
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let KeyFiles {
        secret,
        public,
        sign_secret,
        sign_public,
    } = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(&source, AGENT_A, &public, &sign_secret, &export_file);
    let args = import_args(
        AGENT_A,
        secret.to_str().unwrap(),
        sign_public.to_str().unwrap(),
        export_file.to_str().unwrap(),
    );

    for attempt in 1..=2 {
        let (status, _stdout, stderr) = run(&dest.config, &args);
        assert!(
            status.success(),
            "import attempt {attempt} failed: {stderr}"
        );
        assert_eq!(
            count(&dest, AGENT_A),
            count(&source, AGENT_A),
            "attempt {attempt} changed the record count"
        );
    }
    assert_eq!(snapshot(&dest, AGENT_A), snapshot(&source, AGENT_A));
}

#[test]
fn export_signed_by_another_sender_is_refused_with_zero_records() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let real = key_files(dir.path(), "real-sender", &dest.config);
    let mallory = key_files(dir.path(), "mallory", &dest.config);
    let recipient = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("forged.export");
    // Sealed to the right recipient, but signed by a key the importer does not trust.
    export_agent(
        &source,
        AGENT_A,
        &recipient.public,
        &mallory.sign_secret,
        &export_file,
    );

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            recipient.secret.to_str().unwrap(),
            real.sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(
        !status.success(),
        "export signed by another sender was accepted"
    );
    assert!(stderr.contains("signature"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn tampered_signature_is_refused() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let keys = key_files(dir.path(), "recipient", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(
        &source,
        AGENT_A,
        &keys.public,
        &keys.sign_secret,
        &export_file,
    );
    let original = std::fs::read_to_string(&export_file).unwrap();
    let tampered_file = dir.path().join("tampered-sig.export");
    std::fs::write(&tampered_file, tamper_segment(&original, 2)).unwrap();

    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            keys.secret.to_str().unwrap(),
            keys.sign_public.to_str().unwrap(),
            tampered_file.to_str().unwrap(),
        ),
    );
    assert!(!status.success(), "tampered signature was accepted");
    assert!(stderr.contains("signature"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}

#[test]
fn import_without_the_correct_sender_key_fails() {
    let dir = TempDir::new().unwrap();
    let source = install(dir.path(), "source");
    let dest = install(dir.path(), "dest");
    seed_source(&source);

    let keys = key_files(dir.path(), "recipient", &dest.config);
    let other_sender = key_files(dir.path(), "other-sender", &dest.config);
    let export_file = dir.path().join("alex.export");
    export_agent(
        &source,
        AGENT_A,
        &keys.public,
        &keys.sign_secret,
        &export_file,
    );

    // The right recipient secret, but the wrong sender public key.
    let (status, _stdout, stderr) = run(
        &dest.config,
        &import_args(
            AGENT_A,
            keys.secret.to_str().unwrap(),
            other_sender.sign_public.to_str().unwrap(),
            export_file.to_str().unwrap(),
        ),
    );
    assert!(
        !status.success(),
        "import succeeded under the wrong sender key"
    );
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);

    // --sender is required: omitting it is a usage error, not a default.
    let (status, _stdout, stderr) = run(
        &dest.config,
        &[
            "import",
            "--agent",
            AGENT_A,
            "--key",
            keys.secret.to_str().unwrap(),
            "--from",
            export_file.to_str().unwrap(),
        ],
    );
    assert!(!status.success(), "import ran without --sender");
    assert!(stderr.contains("--sender"), "{stderr}");
    assert_eq!(count(&dest, AGENT_A), 0);
}
