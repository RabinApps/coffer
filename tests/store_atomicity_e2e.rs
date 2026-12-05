//! End-to-end checks for the store's batch write, consistent snapshot read, and
//! bounded search. Export and import are driven through the library API against
//! temporary files and databases. Rows are corrupted through a second SQLite
//! connection to the same database file, as an out-of-band edit would be.

use coffer::memory::{
    config::Limits,
    crypto::Cipher,
    export,
    store::{ListFilter, MemoryStore, SaveInput},
};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const AGENT: &str = "alex";
const OTHER: &str = "other";
/// A value the store cannot decrypt: it parses as a v1 envelope with bad bytes.
const UNDECRYPTABLE: &str = "coffer:v1:aes-256-gcm:AAAA:AAAA";

struct Db {
    store: MemoryStore,
    path: PathBuf,
}

fn open_db(dir: &Path, name: &str, limits: Limits) -> Db {
    let key = dir.join(format!("{name}.key"));
    Cipher::generate_key_file(&key, false).unwrap();
    let path = dir.join(format!("{name}.db"));
    let store = MemoryStore::open(&path, Cipher::load(&key).unwrap(), limits).unwrap();
    Db { store, path }
}

fn note(key: &str, text: &str) -> SaveInput {
    SaveInput {
        namespace: "default".to_string(),
        kind: "note".to_string(),
        key: key.to_string(),
        value: json!({ "text": text }),
        tags: vec!["ops".to_string()],
        ttl_seconds: None,
    }
}

/// Rejected by the secrets guard: a credential-shaped value.
fn secret(key: &str) -> SaveInput {
    SaveInput {
        value: json!({ "api_key": "abc123" }),
        ..note(key, "")
    }
}

/// Rejected by namespace validation.
fn bad_namespace(key: &str) -> SaveInput {
    SaveInput {
        namespace: "bad namespace!".to_string(),
        ..note(key, "x")
    }
}

/// Every readable memory for `agent`, keyed by key name.
fn keys_of(store: &MemoryStore, agent: &str) -> Vec<(String, Value)> {
    let mut rows: Vec<_> = store
        .snapshot_agent(agent)
        .unwrap()
        .records
        .into_iter()
        .map(|r| (r.key, r.value))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

/// Run an out-of-band SQL statement against the database file.
fn tamper(path: &Path, sql: &str) {
    Connection::open(path).unwrap().execute(sql, []).unwrap();
}

/// Key paths for one recipient and one sender.
struct Keys {
    recipient_secret: PathBuf,
    recipient_public: PathBuf,
    sender_secret: PathBuf,
    sender_public: PathBuf,
}

fn keys(dir: &Path) -> Keys {
    let k = Keys {
        recipient_secret: dir.join("r.key"),
        recipient_public: dir.join("r.pub"),
        sender_secret: dir.join("s.sign-sk"),
        sender_public: dir.join("s.sign-pub"),
    };
    export::generate_recipient_keys(
        &k.recipient_secret,
        &k.recipient_public,
        &k.sender_secret,
        &k.sender_public,
        false,
    )
    .unwrap();
    k
}

/// Export `agent` from `db` to a file in `dir` and return its path.
fn export_file(dir: &Path, db: &Db, agent: &str, k: &Keys) -> PathBuf {
    let envelope =
        export::export_agent(&db.store, agent, &k.recipient_public, &k.sender_secret).unwrap();
    let file = dir.join(format!("{agent}.export"));
    std::fs::write(&file, envelope).unwrap();
    file
}

/// (a) A batch with one invalid record among valid ones writes nothing, and
/// rows that already exist keep their values.
#[test]
fn save_many_with_one_invalid_record_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let db = open_db(dir.path(), "a", Limits::default());
    db.store.save(AGENT, &note("keep", "original")).unwrap();

    // Secret-shaped record in the middle of the batch.
    let mut batch: Vec<SaveInput> = (0..10).map(|i| note(&format!("k-{i}"), "new")).collect();
    batch[4] = secret("k-4");
    // The batch also tries to overwrite an existing row before the failure.
    batch.insert(0, note("keep", "overwritten"));
    assert!(db.store.save_many(AGENT, &batch).is_err());
    assert_eq!(
        db.store.count(AGENT).unwrap(),
        1,
        "rows leaked from failed batch"
    );
    assert_eq!(
        keys_of(&db.store, AGENT),
        vec![("keep".to_string(), json!({ "text": "original" }))],
        "existing row changed by failed batch"
    );

    // Invalid namespace at the very end of the batch.
    let mut batch: Vec<SaveInput> = (0..10).map(|i| note(&format!("n-{i}"), "new")).collect();
    batch.push(bad_namespace("late"));
    assert!(db.store.save_many(AGENT, &batch).is_err());
    assert_eq!(db.store.count(AGENT).unwrap(), 1);
}

/// (b) A batch of valid records writes every row, and each row reads back.
#[test]
fn save_many_with_all_valid_records_writes_every_row() {
    let dir = TempDir::new().unwrap();
    let db = open_db(dir.path(), "b", Limits::default());
    let batch: Vec<SaveInput> = (0..60)
        .map(|i| note(&format!("k-{i:03}"), &format!("value {i}")))
        .collect();

    let saved = db.store.save_many(AGENT, &batch).unwrap();
    assert_eq!(saved.len(), 60);
    assert_eq!(db.store.count(AGENT).unwrap(), 60);
    for record in &saved {
        let fetched = db
            .store
            .get(AGENT, &record.id)
            .unwrap()
            .expect("batch row missing");
        assert_eq!(fetched.key, record.key);
        assert_eq!(fetched.value, record.value);
    }
    assert_eq!(keys_of(&db.store, AGENT).len(), 60);
}

/// (c) An import that fails partway (here, on the memory quota at record three)
/// leaves zero new rows. The row that was there before the import is intact.
#[test]
fn failing_import_leaves_no_new_rows() {
    let dir = TempDir::new().unwrap();
    let k = keys(dir.path());

    let source = open_db(dir.path(), "src", Limits::default());
    for i in 0..4 {
        source
            .store
            .save(AGENT, &note(&format!("in-{i}"), "from export"))
            .unwrap();
    }
    let file = export_file(dir.path(), &source, AGENT, &k);

    let limits = Limits {
        max_memories_per_agent: 2,
        ..Limits::default()
    };
    let dest = open_db(dir.path(), "dst", limits);
    dest.store
        .save(AGENT, &note("pre", "already here"))
        .unwrap();

    let err = export::import_agent(
        &dest.store,
        AGENT,
        &k.recipient_secret,
        &file,
        &k.sender_public,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("rolled back"), "{err:#}");
    assert_eq!(
        dest.store.count(AGENT).unwrap(),
        1,
        "partial import left rows"
    );
    assert_eq!(
        keys_of(&dest.store, AGENT),
        vec![("pre".to_string(), json!({ "text": "already here" }))]
    );
}

/// (d) A healthy database snapshots every row with a skipped count of zero, and
/// the export carries the full set through to an import.
#[test]
fn snapshot_export_returns_full_set_with_zero_skipped() {
    let dir = TempDir::new().unwrap();
    let k = keys(dir.path());
    let source = open_db(dir.path(), "src", Limits::default());
    let batch: Vec<SaveInput> = (0..250)
        .map(|i| note(&format!("k-{i:03}"), &format!("value {i}")))
        .collect();
    source.store.save_many(AGENT, &batch).unwrap();
    source
        .store
        .save(OTHER, &note("elsewhere", "not exported"))
        .unwrap();

    let snapshot = source.store.snapshot_agent(AGENT).unwrap();
    assert_eq!(snapshot.records.len(), 250);
    assert_eq!(snapshot.skipped, 0);
    assert!(snapshot.records.iter().all(|r| r.agent == AGENT));

    let file = export_file(dir.path(), &source, AGENT, &k);
    let dest = open_db(dir.path(), "dst", Limits::default());
    let imported = export::import_agent(
        &dest.store,
        AGENT,
        &k.recipient_secret,
        &file,
        &k.sender_public,
    )
    .unwrap();
    assert_eq!(imported, 250);
    assert_eq!(keys_of(&dest.store, AGENT), keys_of(&source.store, AGENT));
    assert_eq!(dest.store.count(OTHER).unwrap(), 0);
}

/// (e) A corrupted row makes the snapshot report it as skipped, and export fails
/// rather than producing a partial envelope.
#[test]
fn corrupted_row_makes_export_fail() {
    let dir = TempDir::new().unwrap();
    let k = keys(dir.path());
    let source = open_db(dir.path(), "src", Limits::default());
    for key in ["k-0", "k-1", "k-2"] {
        source.store.save(AGENT, &note(key, "text")).unwrap();
    }
    tamper(
        &source.path,
        &format!("UPDATE memories SET value_enc = '{UNDECRYPTABLE}' WHERE key = 'k-1'"),
    );

    let snapshot = source.store.snapshot_agent(AGENT).unwrap();
    assert_eq!(snapshot.skipped, 1);
    assert_eq!(snapshot.records.len(), 2);

    let err = export::export_agent(&source.store, AGENT, &k.recipient_public, &k.sender_secret)
        .unwrap_err();
    assert!(format!("{err:#}").contains("could not be read"), "{err:#}");
}

/// (f) A text search with a configured scan limit decrypts no more than that
/// many rows and reports truncation. A larger limit on the same file finds the
/// match, which shows the limit is the only reason for the miss.
#[test]
fn search_honors_scan_limit() {
    const SCAN_LIMIT: i64 = 100;
    let dir = TempDir::new().unwrap();
    let limits = Limits {
        scan_limit: SCAN_LIMIT,
        ..Limits::default()
    };
    let db = open_db(dir.path(), "scan", limits);

    // The only match is the oldest row, behind 150 newer rows that cannot be
    // decrypted. Each of those would be skipped if the scan reached them.
    db.store
        .save(AGENT, &note("needle", "the buried reference"))
        .unwrap();
    tamper(
        &db.path,
        "UPDATE memories SET updated_at = '2001-01-01T00:00:00Z' WHERE key = 'needle'",
    );
    for i in 0..150 {
        db.store
            .save(AGENT, &note(&format!("filler-{i:03}"), "filler"))
            .unwrap();
    }
    tamper(
        &db.path,
        &format!("UPDATE memories SET value_enc = '{UNDECRYPTABLE}' WHERE key LIKE 'filler-%'"),
    );

    let filter = ListFilter {
        query: Some("buried".to_string()),
        limit: 10,
        ..Default::default()
    };
    let page = db.store.search(AGENT, &filter).unwrap();
    assert!(page.records.is_empty());
    assert!(page.truncated, "scan limit hit but not reported");
    assert_eq!(
        page.skipped, SCAN_LIMIT as usize,
        "decrypted beyond scan_limit"
    );
    assert!(db.store.list(AGENT, &filter).unwrap().is_empty());

    // The same file with a bound that covers the match.
    let wide = MemoryStore::open(
        &db.path,
        Cipher::load(&dir.path().join("scan.key")).unwrap(),
        Limits {
            scan_limit: 1_000,
            ..Limits::default()
        },
    )
    .unwrap();
    let page = wide.search(AGENT, &filter).unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].key, "needle");
    assert!(!page.truncated);
    assert_eq!(page.skipped, 150);
}
