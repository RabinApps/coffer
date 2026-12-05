use super::config::{validate_namespace, Limits};
use super::crypto::Cipher;
use super::guard;
use anyhow::{bail, Context, Result};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Refusals a caller can map to a specific HTTP status. Everything else is an
/// internal error and is reported without detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The agent already holds `limit` live memories.
    QuotaExceeded { limit: i64 },
    /// The request is well-formed but not acceptable; the message is safe to show.
    Invalid(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QuotaExceeded { limit } => write!(f, "memory limit reached ({limit} per agent)"),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for StoreError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveInput {
    #[serde(default = "default_namespace")]
    pub namespace: String,
    pub kind: String,
    pub key: String,
    pub value: Value,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

fn default_namespace() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryRecord {
    pub id: String,
    pub agent: String,
    pub namespace: String,
    pub kind: String,
    pub key: String,
    pub value: Value,
    pub tags: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Default)]
pub struct ListFilter {
    pub namespace: Option<String>,
    pub kind: Option<String>,
    pub query: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

struct RawRow {
    id: String,
    agent_id: String,
    namespace: String,
    kind: String,
    key: String,
    value_enc: String,
    tags: String,
    created_at: String,
    updated_at: String,
    expires_at: Option<String>,
}

const SELECT_COLUMNS: &str =
    "id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at";

#[derive(Clone)]
pub struct MemoryStore {
    inner: Arc<Inner>,
}

struct Inner {
    conn: Mutex<Connection>,
    cipher: Cipher,
    limits: Limits,
}

impl MemoryStore {
    pub fn open(path: &Path, cipher: Cipher, limits: Limits) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
                restrict_dir(parent);
            }
        }

        ensure_db_file(path)?;
        let conn = Connection::open(path)
            .with_context(|| format!("open memory database: {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS memories (
                id          TEXT PRIMARY KEY,
                agent_id    TEXT NOT NULL,
                namespace   TEXT NOT NULL,
                kind        TEXT NOT NULL,
                key         TEXT NOT NULL,
                value_enc   TEXT NOT NULL,
                tags        TEXT NOT NULL DEFAULT '[]',
                created_at  TEXT NOT NULL,
                updated_at  TEXT NOT NULL,
                expires_at  TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS memories_scope
                ON memories (agent_id, namespace, key);
            CREATE INDEX IF NOT EXISTS memories_agent_updated
                ON memories (agent_id, updated_at DESC);
            "#,
        )
        .context("migrate memory database")?;

        restrict_file(path);

        Ok(Self {
            inner: Arc::new(Inner {
                conn: Mutex::new(conn),
                cipher,
                limits,
            }),
        })
    }

    pub fn save(&self, agent: &str, input: &SaveInput) -> Result<MemoryRecord> {
        validate_namespace(&input.namespace)?;
        guard::validate(
            &input.kind,
            &input.key,
            &input.value,
            &input.tags,
            self.inner.limits.max_value_bytes,
        )?;

        let ttl = match input.ttl_seconds {
            Some(ttl) if ttl <= 0 => {
                return Err(StoreError::Invalid("ttl_seconds must be positive".into()).into())
            }
            Some(ttl) => Some(ttl),
            None => None,
        };

        let now = now_string();
        let expires_at = ttl.map(|ttl| {
            (Utc::now() + ChronoDuration::seconds(ttl)).to_rfc3339_opts(SecondsFormat::Secs, true)
        });
        let aad = associated_data(agent, &input.namespace, &input.key);
        let plaintext = serde_json::to_string(&input.value).context("encode memory value")?;
        let value_enc = self
            .inner
            .cipher
            .seal(plaintext.as_bytes(), aad.as_bytes())?;
        let tags = serde_json::to_string(&input.tags).context("encode tags")?;

        let mut conn = self.inner.conn.lock().expect("memory database poisoned");
        let tx = conn.transaction().context("begin memory transaction")?;

        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT id, created_at FROM memories WHERE agent_id = ?1 AND namespace = ?2 AND key = ?3",
                params![agent, input.namespace, input.key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .context("look up existing memory")?;

        let (id, created_at, existed) = match existing {
            Some((id, created_at)) => (id, created_at, true),
            None => {
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM memories WHERE agent_id = ?1",
                        params![agent],
                        |row| row.get(0),
                    )
                    .context("count memories")?;
                if count >= self.inner.limits.max_memories_per_agent {
                    return Err(StoreError::QuotaExceeded {
                        limit: self.inner.limits.max_memories_per_agent,
                    }
                    .into());
                }
                (Uuid::new_v4().to_string(), now.clone(), false)
            }
        };

        if existed {
            tx.execute(
                "UPDATE memories SET kind = ?2, value_enc = ?3, tags = ?4, updated_at = ?5, expires_at = ?6 WHERE id = ?1",
                params![id, input.kind, value_enc, tags, now, expires_at],
            )
            .context("update memory")?;
        } else {
            tx.execute(
                "INSERT INTO memories (id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id,
                    agent,
                    input.namespace,
                    input.kind,
                    input.key,
                    value_enc,
                    tags,
                    created_at,
                    now,
                    expires_at
                ],
            )
            .context("insert memory")?;
        }
        tx.commit().context("commit memory")?;

        Ok(MemoryRecord {
            id,
            agent: agent.to_string(),
            namespace: input.namespace.clone(),
            kind: input.kind.clone(),
            key: input.key.clone(),
            value: input.value.clone(),
            tags: input.tags.clone(),
            created_at,
            updated_at: now,
            expires_at,
        })
    }

    pub fn get(&self, agent: &str, id: &str) -> Result<Option<MemoryRecord>> {
        let conn = self.inner.conn.lock().expect("memory database poisoned");
        let raw = conn
            .query_row(
                &format!("SELECT {SELECT_COLUMNS} FROM memories WHERE id = ?1 AND agent_id = ?2"),
                params![id, agent],
                raw_from_row,
            )
            .optional()
            .context("read memory")?;
        drop(conn);

        match raw {
            Some(raw) if !is_expired(&raw, &now_string()) => Ok(Some(self.decode(raw)?)),
            _ => Ok(None),
        }
    }

    pub fn list(&self, agent: &str, filter: &ListFilter) -> Result<Vec<MemoryRecord>> {
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset.min(100_000);
        let scan = self.inner.limits.scan_limit.max((limit + offset) as i64);

        let mut sql = format!("SELECT {SELECT_COLUMNS} FROM memories WHERE agent_id = ?1");
        let mut args: Vec<String> = vec![agent.to_string()];
        if let Some(namespace) = &filter.namespace {
            args.push(namespace.clone());
            sql.push_str(&format!(" AND namespace = ?{}", args.len()));
        }
        if let Some(kind) = &filter.kind {
            args.push(kind.clone());
            sql.push_str(&format!(" AND kind = ?{}", args.len()));
        }
        args.push(scan.to_string());
        sql.push_str(&format!(
            " ORDER BY updated_at DESC, id LIMIT ?{}",
            args.len()
        ));

        let conn = self.inner.conn.lock().expect("memory database poisoned");
        let mut statement = conn.prepare(&sql).context("prepare memory list")?;
        let rows = statement
            .query_map(
                params_from_iter(args.iter().map(|value| value.as_str())),
                raw_from_row,
            )
            .context("query memories")?;

        let now = now_string();
        let needle = filter
            .query
            .as_ref()
            .map(|query| query.to_lowercase())
            .filter(|query| !query.is_empty());

        let mut records = Vec::new();
        for row in rows {
            let raw = row.context("read memory row")?;
            if is_expired(&raw, &now) {
                continue;
            }
            let record = self.decode(raw)?;
            if let Some(needle) = &needle {
                let mut haystack = format!(
                    "{} {} {}",
                    record.key,
                    record.tags.join(" "),
                    serde_json::to_string(&record.value).unwrap_or_default()
                )
                .to_lowercase();
                haystack.push(' ');
                haystack.push_str(&record.kind.to_lowercase());
                haystack.push(' ');
                haystack.push_str(&record.namespace.to_lowercase());
                if !haystack.contains(needle) {
                    continue;
                }
            }
            records.push(record);
        }

        Ok(records.into_iter().skip(offset).take(limit).collect())
    }

    pub fn forget(&self, agent: &str, id: &str) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("memory database poisoned");
        let deleted = conn
            .execute(
                "DELETE FROM memories WHERE id = ?1 AND agent_id = ?2",
                params![id, agent],
            )
            .context("delete memory")?;
        Ok(deleted > 0)
    }

    pub fn count(&self, agent: &str) -> Result<i64> {
        let conn = self.inner.conn.lock().expect("memory database poisoned");
        conn.query_row(
            "SELECT COUNT(*) FROM memories WHERE agent_id = ?1",
            params![agent],
            |row| row.get(0),
        )
        .context("count memories")
    }

    fn decode(&self, raw: RawRow) -> Result<MemoryRecord> {
        let aad = associated_data(&raw.agent_id, &raw.namespace, &raw.key);
        let plaintext = self
            .inner
            .cipher
            .open(&raw.value_enc, aad.as_bytes())
            .with_context(|| format!("decrypt memory {}", raw.id))?;
        let value: Value = serde_json::from_slice(&plaintext).context("decode memory JSON")?;
        let tags: Vec<String> = serde_json::from_str(&raw.tags).context("decode memory tags")?;

        Ok(MemoryRecord {
            id: raw.id,
            agent: raw.agent_id,
            namespace: raw.namespace,
            kind: raw.kind,
            key: raw.key,
            value,
            tags,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
            expires_at: raw.expires_at,
        })
    }
}

fn associated_data(agent: &str, namespace: &str, key: &str) -> String {
    format!("{agent}\u{1f}{namespace}\u{1f}{key}")
}

fn now_string() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn is_expired(raw: &RawRow, now: &str) -> bool {
    raw.expires_at
        .as_deref()
        .is_some_and(|expires| expires < now)
}

fn raw_from_row(row: &Row<'_>) -> rusqlite::Result<RawRow> {
    Ok(RawRow {
        id: row.get(0)?,
        agent_id: row.get(1)?,
        namespace: row.get(2)?,
        kind: row.get(3)?,
        key: row.get(4)?,
        value_enc: row.get(5)?,
        tags: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        expires_at: row.get(9)?,
    })
}

/// Create the database with private permissions before SQLite opens it. On a
/// mounted volume the file may already exist or the directory may be owned by
/// another user; in either case SQLite's open still works.
fn ensure_db_file(path: &Path) -> Result<()> {
    if path.as_os_str() == ":memory:" || path.exists() {
        return Ok(());
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("create memory database: {}", path.display()))?;
    Ok(())
}

/// Tighten permissions when possible. This is defence in depth: a container
/// volume or shared directory may not be owned by the service user, and a
/// failed `chmod` must not prevent the service from starting.
fn restrict_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not chmod 600 the memory database; check its permissions"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn restrict_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not chmod 700 the memory directory; check its permissions"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    fn store() -> (TempDir, MemoryStore) {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("memory.key");
        Cipher::generate_key_file(&key_path, false).unwrap();
        let store = MemoryStore::open(
            &dir.path().join("memory.db"),
            Cipher::load(&key_path).unwrap(),
            Limits::default(),
        )
        .unwrap();
        (dir, store)
    }

    fn note(key: &str, text: &str) -> SaveInput {
        SaveInput {
            namespace: "default".to_string(),
            kind: "note".to_string(),
            key: key.to_string(),
            value: json!({ "text": text }),
            tags: vec!["test".to_string()],
            ttl_seconds: None,
        }
    }

    #[test]
    fn saves_and_gets() {
        let (_dir, store) = store();
        let saved = store
            .save("alex", &note("commit", "conventional commits"))
            .unwrap();
        let loaded = store.get("alex", &saved.id).unwrap().unwrap();
        assert_eq!(loaded.value["text"], "conventional commits");
        assert_eq!(loaded.agent, "alex");
    }

    #[test]
    fn scopes_memories_by_agent() {
        let (_dir, store) = store();
        let saved = store
            .save("alex", &note("commit", "conventional commits"))
            .unwrap();
        assert!(store.get("other", &saved.id).unwrap().is_none());
        assert!(store
            .list("other", &ListFilter::default())
            .unwrap()
            .is_empty());
        assert!(!store.forget("other", &saved.id).unwrap());
    }

    #[test]
    fn upserts_by_namespace_and_key() {
        let (_dir, store) = store();
        let first = store.save("alex", &note("commit", "old")).unwrap();
        let second = store.save("alex", &note("commit", "new")).unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(store.count("alex").unwrap(), 1);
        assert_eq!(
            store.get("alex", &first.id).unwrap().unwrap().value["text"],
            "new"
        );
    }

    #[test]
    fn searches_and_filters() {
        let (_dir, store) = store();
        store
            .save("alex", &note("commit", "conventional commits"))
            .unwrap();
        store
            .save("alex", &note("editor", "vim keybindings"))
            .unwrap();
        let mut filter = ListFilter {
            query: Some("VIM".to_string()),
            ..ListFilter::default()
        };
        filter.limit = 10;
        let found = store.list("alex", &filter).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, "editor");

        let mut filter = ListFilter {
            kind: Some("note".to_string()),
            limit: 10,
            ..ListFilter::default()
        };
        assert_eq!(store.list("alex", &filter).unwrap().len(), 2);
        filter.kind = Some("preference".to_string());
        assert!(store.list("alex", &filter).unwrap().is_empty());
    }

    #[test]
    fn expires_memories() {
        let (_dir, store) = store();
        let mut input = note("temp", "soon gone");
        input.ttl_seconds = Some(1);
        let saved = store.save("alex", &input).unwrap();
        assert!(store.get("alex", &saved.id).unwrap().is_some());

        // Rewrite the clock by inserting an already-expired row directly.
        let expired = SaveInput {
            ttl_seconds: Some(1),
            ..note("expired", "gone")
        };
        let record = store.save("alex", &expired).unwrap();
        {
            let conn = store.inner.conn.lock().unwrap();
            conn.execute(
                "UPDATE memories SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
                params![record.id],
            )
            .unwrap();
        }
        assert!(store.get("alex", &record.id).unwrap().is_none());
        assert!(!store
            .list("alex", &ListFilter::default())
            .unwrap()
            .iter()
            .any(|item| item.id == record.id));
    }

    #[test]
    fn rejects_secrets() {
        let (_dir, store) = store();
        let mut input = note("bad", "x");
        input.value = json!({"password": "hunter2"});
        assert!(store.save("alex", &input).is_err());

        let mut input = note("bad", "x");
        input.value = json!({"text": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"});
        assert!(store.save("alex", &input).is_err());
    }

    #[test]
    fn ignores_tampered_rows() {
        let (_dir, store) = store();
        let saved = store
            .save("alex", &note("commit", "conventional commits"))
            .unwrap();
        {
            let conn = store.inner.conn.lock().unwrap();
            conn.execute(
                "UPDATE memories SET value_enc = 'coffer:v1:aes-256-gcm:AAAA:AAAA' WHERE id = ?1",
                params![saved.id],
            )
            .unwrap();
        }
        assert!(store.get("alex", &saved.id).is_err());
    }
}
