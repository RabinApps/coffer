use super::config::{validate_namespace, Limits};
use super::crypto::Cipher;
use super::guard;
use super::server::MAX_SEARCH_SCAN;
use anyhow::{bail, Context, Result};
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, Row, Transaction, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Longest accepted TTL: ten years.
const MAX_TTL_SECONDS: i64 = 315_360_000;
/// Rows fetched per keyset page while scanning for list and search results.
const SCAN_BATCH: usize = 200;
/// Schema version of rows sealed with the legacy `agent\x1fnamespace\x1fkey` AAD.
const SCHEMA_LEGACY: i64 = 1;
/// Schema version of rows sealed with the metadata-binding AAD.
const SCHEMA_CURRENT: i64 = 2;
const AAD_V2_TAG: &str = "coffer-memory:aad:v2";

/// Errors caused by the caller's input rather than by storage or crypto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The agent already holds `limit` live memories.
    QuotaExceeded { limit: i64 },
    /// The request is well-formed but not acceptable; the message is safe to show.
    Invalid(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QuotaExceeded { limit } => {
                write!(formatter, "memory limit reached ({limit} per agent)")
            }
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for StoreError {}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(StoreError::Invalid(message.into()).into())
}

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

/// One page of results from [`MemoryStore::search`].
#[derive(Debug)]
pub struct SearchPage {
    pub records: Vec<MemoryRecord>,
    /// Rows examined and skipped because they failed to decrypt or decode.
    pub skipped: usize,
    /// True when a text query reached `limits.scan_limit`; matches may be missing.
    pub truncated: bool,
}

/// Every live memory for one agent, from [`MemoryStore::snapshot_agent`].
#[derive(Debug)]
pub struct AgentSnapshot {
    pub records: Vec<MemoryRecord>,
    /// Rows left out because they failed to decrypt or decode.
    pub skipped: usize,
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
    schema_version: i64,
}

/// Largest serialized size of one list page. Stays under the 4 MiB the MCP
/// proxy accepts from the service, with room for the response envelope.
const MAX_PAGE_BYTES: usize = 3 * 1024 * 1024;

const SELECT_COLUMNS: &str = "id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at, schema_version";

#[derive(Clone)]
pub struct MemoryStore {
    inner: Arc<Inner>,
}

struct Inner {
    conn: Mutex<Connection>,
    cipher: Cipher,
    limits: Limits,
    /// The key source and KDF salt this process opened with. Writes check
    /// them against the database, so a process still holding an old key
    /// cannot write after a rekey or a key-source change.
    epoch: KeyEpoch,
}

/// The stored key identity: the key source and the KDF salt. Both are `None`
/// for a database that has no key metadata (tests that open with a raw cipher).
/// A store is bound to the epoch its cipher was chosen under, so a change
/// between choosing the cipher and opening the store is caught.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEpoch {
    source: Option<String>,
    salt: Option<String>,
}

impl KeyEpoch {
    /// The KDF salt in this epoch, when the database is passphrase-protected.
    pub fn salt(&self) -> Option<&str> {
        self.salt.as_deref()
    }
}

/// Reads the stored key identity on `conn` in one statement, so both values
/// come from the same snapshot.
fn read_key_epoch(conn: &Connection) -> Result<KeyEpoch> {
    let mut statement = conn
        .prepare("SELECT key, value FROM coffer_meta WHERE key IN (?1, ?2)")
        .context("prepare key metadata read")?;
    let rows = statement
        .query_map(params![META_KEY_SOURCE, META_KDF_SALT], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .context("read key metadata")?
        .collect::<rusqlite::Result<Vec<(String, String)>>>()
        .context("read key metadata")?;
    let find = |key: &str| {
        rows.iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    };
    Ok(KeyEpoch {
        source: find(META_KEY_SOURCE),
        salt: find(META_KDF_SALT),
    })
}

/// Reads the key identity of the database at `path`. Used when choosing a
/// cipher, so the cipher and the epoch are taken from one snapshot.
pub fn read_key_epoch_at(path: &Path) -> Result<KeyEpoch> {
    let conn = open_meta_connection(path)?;
    read_key_epoch(&conn)
}

/// Refuses a write when the key identity changed after this process opened the
/// database. Such a write would be sealed under a key the stored metadata no
/// longer describes. The caller must restart with the current key source.
fn check_key_epoch(conn: &Connection, opened: &KeyEpoch) -> Result<()> {
    if read_key_epoch(conn)? != *opened {
        bail!("the memory database key changed while this service was running; restart it with the current key source");
    }
    Ok(())
}

impl MemoryStore {
    pub fn open(path: &Path, cipher: Cipher, limits: Limits) -> Result<Self> {
        Self::open_inner(path, cipher, limits, None)
    }

    /// Opens a store bound to the `epoch` its cipher was chosen under. Writes
    /// are refused if the database's key identity has changed since.
    pub fn open_bound(
        path: &Path,
        cipher: Cipher,
        limits: Limits,
        epoch: KeyEpoch,
    ) -> Result<Self> {
        Self::open_inner(path, cipher, limits, Some(epoch))
    }

    fn open_inner(
        path: &Path,
        cipher: Cipher,
        limits: Limits,
        epoch: Option<KeyEpoch>,
    ) -> Result<Self> {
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
            CREATE INDEX IF NOT EXISTS memories_agent_namespace_kind
                ON memories (agent_id, namespace, kind);
            "#,
        )
        .context("migrate memory database")?;
        ensure_schema_version_column(&conn).context("migrate memory database")?;
        conn.execute_batch(META_TABLE_SQL)
            .context("create metadata table")?;
        let epoch = match epoch {
            Some(epoch) => epoch,
            None => read_key_epoch(&conn)?,
        };

        restrict_file(path);

        Ok(Self {
            inner: Arc::new(Inner {
                conn: Mutex::new(conn),
                cipher,
                limits,
                epoch,
            }),
        })
    }

    /// Validate one input without touching the database. Returns the absolute
    /// expiry for its TTL, if any.
    fn check_input(&self, input: &SaveInput) -> Result<Option<String>> {
        validate_namespace(&input.namespace)?;
        guard::validate(
            &input.kind,
            &input.key,
            &input.value,
            &input.tags,
            self.inner.limits.max_value_bytes,
        )?;
        expiry_for(input.ttl_seconds)
    }

    /// Insert or update one memory inside an open transaction. The input must
    /// already have passed [`MemoryStore::check_input`].
    fn write_one(
        &self,
        tx: &Transaction<'_>,
        agent: &str,
        input: &SaveInput,
        now: &str,
        expires_at: Option<String>,
    ) -> Result<MemoryRecord> {
        let plaintext = serde_json::to_string(&input.value).context("encode memory value")?;
        let tags = serde_json::to_string(&input.tags).context("encode tags")?;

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
                let count = live_count(tx, agent, now)?;
                if count >= self.inner.limits.max_memories_per_agent {
                    return Err(StoreError::QuotaExceeded {
                        limit: self.inner.limits.max_memories_per_agent,
                    }
                    .into());
                }
                (Uuid::new_v4().to_string(), now.to_string(), false)
            }
        };

        // The id and created_at are final here, so the AAD matches the row
        // that is about to be written, field for field.
        let aad = aad_v2(&AadV2 {
            id: &id,
            agent,
            namespace: &input.namespace,
            key: &input.key,
            kind: &input.kind,
            tags: &tags,
            created_at: &created_at,
            expires_at: expires_at.as_deref(),
        });
        let value_enc = self
            .inner
            .cipher
            .seal(plaintext.as_bytes(), aad.as_bytes())?;

        if existed {
            tx.execute(
                "UPDATE memories SET kind = ?2, value_enc = ?3, tags = ?4, updated_at = ?5, expires_at = ?6, schema_version = ?7 WHERE id = ?1",
                params![id, input.kind, value_enc, tags, now, expires_at.clone(), SCHEMA_CURRENT],
            )
            .context("update memory")?;
        } else {
            tx.execute(
                "INSERT INTO memories (id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at, schema_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
                    expires_at.clone(),
                    SCHEMA_CURRENT
                ],
            )
            .context("insert memory")?;
        }

        Ok(MemoryRecord {
            id,
            agent: agent.to_string(),
            namespace: input.namespace.clone(),
            kind: input.kind.clone(),
            key: input.key.clone(),
            value: input.value.clone(),
            tags: input.tags.clone(),
            created_at,
            updated_at: now.to_string(),
            expires_at,
        })
    }

    /// Insert or update one memory (upsert keyed by namespace and key).
    pub fn save(&self, agent: &str, input: &SaveInput) -> Result<MemoryRecord> {
        let expires_at = self.check_input(input)?;
        let now = now_string();

        let mut conn = self.inner.conn.lock().expect("memory database poisoned");
        let tx = conn.transaction().context("begin memory transaction")?;
        check_key_epoch(&tx, &self.inner.epoch)?;
        purge_expired(&tx, &now)?;
        let record = self.write_one(&tx, agent, input, &now, expires_at)?;
        tx.commit().context("commit memory")?;
        Ok(record)
    }

    /// Insert or update several memories in ONE transaction. Every input is
    /// validated before anything is written. The batch commits only if every
    /// row succeeds, so any failure (including the quota) leaves the database
    /// exactly as it was. Later inputs see earlier ones in the same batch, so a
    /// repeated key updates the row written earlier in the batch.
    pub fn save_many(&self, agent: &str, inputs: &[SaveInput]) -> Result<Vec<MemoryRecord>> {
        let mut expiries = Vec::with_capacity(inputs.len());
        for input in inputs {
            expiries.push(self.check_input(input)?);
        }
        let now = now_string();

        let mut conn = self.inner.conn.lock().expect("memory database poisoned");
        let tx = conn.transaction().context("begin memory batch")?;
        check_key_epoch(&tx, &self.inner.epoch)?;
        purge_expired(&tx, &now)?;
        let mut saved = Vec::with_capacity(inputs.len());
        for (input, expires_at) in inputs.iter().zip(expiries) {
            saved.push(self.write_one(&tx, agent, input, &now, expires_at)?);
        }
        tx.commit().context("commit memory batch")?;
        Ok(saved)
    }

    /// Read every live memory for `agent` in ONE read transaction, so the rows
    /// form a consistent snapshot. Rows that cannot be decrypted or decoded are
    /// left out and counted in `skipped`.
    pub fn snapshot_agent(&self, agent: &str) -> Result<AgentSnapshot> {
        let now = now_string();
        let rows: Vec<RawRow> = {
            let mut conn = self.inner.conn.lock().expect("memory database poisoned");
            let tx = conn.transaction().context("begin memory snapshot")?;
            let rows: Vec<RawRow> = {
                let mut statement = tx
                    .prepare(&format!(
                        "SELECT {SELECT_COLUMNS} FROM memories WHERE agent_id = ?1 ORDER BY updated_at DESC, id ASC"
                    ))
                    .context("prepare memory snapshot")?;
                let rows = statement
                    .query_map(params![agent], raw_from_row)
                    .context("query memory snapshot")?
                    .collect::<rusqlite::Result<Vec<RawRow>>>()
                    .context("read memory snapshot")?;
                rows
            };
            tx.commit().context("end memory snapshot")?;
            rows
        };

        // Decryption runs after the lock is released; the rows are already fixed.
        let mut records = Vec::with_capacity(rows.len());
        let mut skipped = 0usize;
        for raw in rows {
            if is_expired(&raw, &now) {
                continue;
            }
            let id = raw.id.clone();
            match self.decode(raw) {
                Ok(record) => records.push(record),
                Err(error) => {
                    skipped += 1;
                    tracing::warn!(
                        memory_id = %id,
                        error = %format!("{error:#}"),
                        "skipping unreadable memory row"
                    );
                }
            }
        }
        Ok(AgentSnapshot { records, skipped })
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

    /// Return matching memories. Rows that cannot be decrypted are skipped and
    /// logged; use [`MemoryStore::list_with_skips`] to learn how many.
    pub fn list(&self, agent: &str, filter: &ListFilter) -> Result<Vec<MemoryRecord>> {
        Ok(self.list_with_skips(agent, filter)?.0)
    }

    /// Return matching memories plus the number of rows skipped because they
    /// failed to decrypt or decode. Only rows examined before the page filled
    /// are counted. Use [`MemoryStore::search`] to learn whether a text query
    /// was cut short by `limits.scan_limit`.
    pub fn list_with_skips(
        &self,
        agent: &str,
        filter: &ListFilter,
    ) -> Result<(Vec<MemoryRecord>, usize)> {
        let page = self.search(agent, filter)?;
        Ok((page.records, page.skipped))
    }

    /// Search one page of memories. A text query must decrypt each candidate
    /// row, so it examines at most `limits.scan_limit` rows per call. The
    /// `truncated` flag is set when that bound was reached; matches beyond it
    /// may be missing. The flag can also be set when the candidates end exactly
    /// at the bound. Namespace and kind filters run in SQL and do not count
    /// against the bound.
    pub fn search(&self, agent: &str, filter: &ListFilter) -> Result<SearchPage> {
        let limit = filter.limit.clamp(1, 500);
        let offset = filter.offset.min(100_000);
        if offset >= MAX_SEARCH_SCAN {
            // Past the window every caller gets the same answer. Matches may
            // exist there, so the page is reported as truncated.
            return Ok(SearchPage {
                records: Vec::new(),
                skipped: 0,
                truncated: true,
            });
        }
        // A page that straddles the window end is served up to the window
        // edge, and reported as truncated because matches may lie beyond it.
        let (wanted, clipped) = window_end(offset, limit);
        let now = now_string();
        {
            let conn = self.inner.conn.lock().expect("memory database poisoned");
            purge_expired(&conn, &now)?;
        }

        let needle = filter
            .query
            .as_ref()
            .map(|query| query.to_lowercase())
            .filter(|query| !query.is_empty());
        let scan_budget = if needle.is_some() {
            usize::try_from(self.inner.limits.scan_limit.max(1)).unwrap_or(usize::MAX)
        } else {
            usize::MAX
        };

        let mut cursor: Option<(String, String)> = None;
        let mut matched = 0usize;
        let mut examined = 0usize;
        let mut skipped = 0usize;
        let mut truncated = false;
        let mut records = Vec::new();
        let mut page_bytes = 0usize;

        'scan: loop {
            let remaining = scan_budget - examined;
            if remaining == 0 {
                truncated = true;
                break;
            }
            let page_rows = remaining.min(SCAN_BATCH);
            let batch = self.fetch_batch(agent, filter, &now, cursor.as_ref(), page_rows)?;
            let batch_len = batch.len();
            examined += batch_len;
            if let Some(last) = batch.last() {
                cursor = Some((last.updated_at.clone(), last.id.clone()));
            }

            // Decryption runs here, outside the database mutex.
            for raw in batch {
                if is_expired(&raw, &now) {
                    continue;
                }
                let id = raw.id.clone();
                let record = match self.decode(raw) {
                    Ok(record) => record,
                    Err(error) => {
                        skipped += 1;
                        tracing::warn!(
                            memory_id = %id,
                            error = %format!("{error:#}"),
                            "skipping unreadable memory row"
                        );
                        continue;
                    }
                };
                if let Some(needle) = &needle {
                    if !matches_needle(&record, needle) {
                        continue;
                    }
                }
                if matched >= offset {
                    page_bytes += serde_json::to_vec(&record).map_or(0, |bytes| bytes.len());
                    if page_bytes > MAX_PAGE_BYTES {
                        return invalid("list page would exceed 3 MiB; request a smaller limit");
                    }
                    records.push(record);
                }
                matched += 1;
                if matched >= wanted {
                    break 'scan;
                }
            }

            if batch_len < page_rows {
                break;
            }
        }

        if truncated {
            tracing::warn!(
                scan_limit = scan_budget,
                "memory search reached limits.scan_limit; results may be incomplete"
            );
        }
        truncated |= clipped;
        Ok(SearchPage {
            records,
            skipped,
            truncated,
        })
    }

    /// Fetch one keyset page ordered by (updated_at DESC, id ASC). Namespace,
    /// kind, liveness, and the cursor are all applied in SQL.
    fn fetch_batch(
        &self,
        agent: &str,
        filter: &ListFilter,
        now: &str,
        cursor: Option<&(String, String)>,
        page_rows: usize,
    ) -> Result<Vec<RawRow>> {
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
        args.push(now.to_string());
        sql.push_str(&format!(
            " AND (expires_at IS NULL OR expires_at >= ?{})",
            args.len()
        ));
        if let Some((updated_at, id)) = cursor {
            args.push(updated_at.clone());
            let updated = args.len();
            args.push(id.clone());
            let id_index = args.len();
            sql.push_str(&format!(
                " AND (updated_at < ?{updated} OR (updated_at = ?{updated} AND id > ?{id_index}))"
            ));
        }
        sql.push_str(&format!(
            " ORDER BY updated_at DESC, id ASC LIMIT {page_rows}"
        ));

        let conn = self.inner.conn.lock().expect("memory database poisoned");
        let mut statement = conn.prepare(&sql).context("prepare memory scan")?;
        let rows = statement
            .query_map(
                params_from_iter(args.iter().map(|value| value.as_str())),
                raw_from_row,
            )
            .context("query memories")?
            .collect::<rusqlite::Result<Vec<RawRow>>>()
            .context("read memory rows")?;
        Ok(rows)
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

    /// Count live (unexpired) memories for an agent.
    pub fn count(&self, agent: &str) -> Result<i64> {
        let conn = self.inner.conn.lock().expect("memory database poisoned");
        live_count(&conn, agent, &now_string())
    }

    /// Count rows still sealed with the legacy AAD.
    pub fn legacy_count(&self) -> Result<i64> {
        let conn = self.inner.conn.lock().expect("memory database poisoned");
        conn.query_row(
            "SELECT COUNT(*) FROM memories WHERE schema_version = ?1",
            params![SCHEMA_LEGACY],
            |row| row.get(0),
        )
        .context("count legacy memories")
    }

    /// Re-seal every legacy row under the v2 AAD in one transaction. If any
    /// legacy row fails to decrypt, nothing is changed and the error names the
    /// row. Returns the number of rows rewritten.
    pub fn migrate_legacy(&self) -> Result<usize> {
        let mut conn = self.inner.conn.lock().expect("memory database poisoned");
        let tx = conn.transaction().context("begin legacy migration")?;
        check_key_epoch(&tx, &self.inner.epoch)?;

        let rows = tx
            .prepare(&format!(
                "SELECT {SELECT_COLUMNS} FROM memories WHERE schema_version = ?1"
            ))
            .context("prepare legacy migration")?
            .query_map(params![SCHEMA_LEGACY], raw_from_row)
            .context("query legacy memories")?
            .collect::<rusqlite::Result<Vec<RawRow>>>()
            .context("read legacy memories")?;

        let mut rewritten = 0usize;
        for raw in &rows {
            let legacy = legacy_associated_data(&raw.agent_id, &raw.namespace, &raw.key);
            let plaintext = self
                .inner
                .cipher
                .open(&raw.value_enc, legacy.as_bytes())
                .with_context(|| {
                    format!(
                        "legacy memory {} failed to decrypt; migration rolled back",
                        raw.id
                    )
                })?;

            let aad = aad_v2(&AadV2 {
                id: &raw.id,
                agent: &raw.agent_id,
                namespace: &raw.namespace,
                key: &raw.key,
                kind: &raw.kind,
                tags: &raw.tags,
                created_at: &raw.created_at,
                expires_at: raw.expires_at.as_deref(),
            });
            let value_enc = self.inner.cipher.seal(&plaintext, aad.as_bytes())?;
            rewritten += tx
                .execute(
                    "UPDATE memories SET value_enc = ?2, schema_version = ?3 WHERE id = ?1 AND schema_version = ?4",
                    params![raw.id, value_enc, SCHEMA_CURRENT, SCHEMA_LEGACY],
                )
                .context("rewrite legacy memory")?;
        }

        tx.commit().context("commit legacy migration")?;
        Ok(rewritten)
    }

    fn decode(&self, raw: RawRow) -> Result<MemoryRecord> {
        let aad = raw_aad(&raw)?;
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

/// The associated data a row was sealed with, chosen by its schema version.
fn raw_aad(raw: &RawRow) -> Result<String> {
    Ok(match raw.schema_version {
        SCHEMA_LEGACY => legacy_associated_data(&raw.agent_id, &raw.namespace, &raw.key),
        SCHEMA_CURRENT => aad_v2(&AadV2 {
            id: &raw.id,
            agent: &raw.agent_id,
            namespace: &raw.namespace,
            key: &raw.key,
            kind: &raw.kind,
            tags: &raw.tags,
            created_at: &raw.created_at,
            expires_at: raw.expires_at.as_deref(),
        }),
        other => bail!("memory {} has unsupported schema version {other}", raw.id),
    })
}

/// Metadata that must be readable before the encryption key exists: the
/// passphrase KDF salt and a passphrase check value. Kept in its own table.
/// None of it is secret; the check value is a ciphertext of a fixed string.
const META_TABLE_SQL: &str =
    "CREATE TABLE IF NOT EXISTS coffer_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)";
pub const META_KDF_SALT: &str = "kdf_salt";
pub const META_PASSPHRASE_CHECK: &str = "passphrase_check";
/// Which key source sealed this database: "key_file" or "passphrase". Absent in
/// databases created before the row existed; those are claimed on next open.
pub const META_KEY_SOURCE: &str = "key_source";

/// The key source a database is bound to. A database is opened only by the
/// source it was first sealed with, or by a rekey to passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    KeyFile,
    Passphrase,
}

impl KeySource {
    pub fn as_str(self) -> &'static str {
        match self {
            KeySource::KeyFile => "key_file",
            KeySource::Passphrase => "passphrase",
        }
    }
}

/// Opens the database for metadata access, creating it privately if needed.
/// Does not create the memories table; that happens in `MemoryStore::open`.
fn open_meta_connection(path: &Path) -> Result<Connection> {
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
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    conn.execute_batch(META_TABLE_SQL)
        .context("create metadata table")?;
    Ok(conn)
}

pub fn meta_get(path: &Path, key: &str) -> Result<Option<String>> {
    let conn = open_meta_connection(path)?;
    conn.query_row(
        "SELECT value FROM coffer_meta WHERE key = ?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .context("read metadata")
}

/// Records which key source a database uses, and writes `meta` entries that
/// keep any value already present. Runs in one Immediate transaction, so the
/// checks and the writes are atomic with respect to any other process.
///
/// Refuses when the database already records the other key source. A key file
/// cannot claim a database that has a passphrase salt, since rekey is the only
/// supported way from key file to passphrase. Init writes the salt, check and
/// source together, so a crash cannot leave one without the others.
/// Binds the database to `source` and writes `meta`, in one transaction.
/// Returns the key identity read inside that transaction, after the writes.
pub fn meta_claim_key_source(
    path: &Path,
    source: KeySource,
    meta: &[(&str, String)],
) -> Result<KeyEpoch> {
    let mut conn = open_meta_connection(path)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("begin key source claim")?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT value FROM coffer_meta WHERE key = ?1",
            params![META_KEY_SOURCE],
            |row| row.get(0),
        )
        .optional()
        .context("read key source")?;
    if let Some(existing) = existing.as_deref() {
        if existing != source.as_str() {
            bail!(
                "database key source is {existing}; a {} cannot open it. Start with the \
                 matching key source, or run `coffer-memory rekey --to-passphrase` first",
                source.as_str()
            );
        }
    }
    if source == KeySource::KeyFile {
        let salt: Option<String> = tx
            .query_row(
                "SELECT value FROM coffer_meta WHERE key = ?1",
                params![META_KDF_SALT],
                |row| row.get(0),
            )
            .optional()
            .context("read KDF salt")?;
        if salt.is_some() {
            bail!(
                "the database is passphrase-protected; remove key_file from the config and \
                 start with --passphrase-stdin"
            );
        }
    }
    for (key, value) in meta {
        tx.execute(
            "INSERT OR IGNORE INTO coffer_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )
        .context("write metadata")?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO coffer_meta (key, value) VALUES (?1, ?2)",
        params![META_KEY_SOURCE, source.as_str()],
    )
    .context("write key source")?;
    let epoch = read_key_epoch(&tx)?;
    tx.commit().context("commit key source claim")?;
    Ok(epoch)
}

/// Stores a metadata value only if none exists yet. Returns whether it wrote.
pub fn meta_put_if_absent(path: &Path, key: &str, value: &str) -> Result<bool> {
    let conn = open_meta_connection(path)?;
    let written = conn
        .execute(
            "INSERT OR IGNORE INTO coffer_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )
        .context("write metadata")?;
    Ok(written == 1)
}

/// Number of memory rows, counting rows whose schema is unknown too. Zero when
/// the table has not been created yet.
pub fn row_count(path: &Path) -> Result<i64> {
    let conn = open_meta_connection(path)?;
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'memories'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    conn.query_row("SELECT COUNT(*) FROM memories", [], |row| row.get(0))
        .context("count memories")
}

/// Re-seals every memory from `old` to `new` and writes `meta` entries in one
/// transaction. Either every row and the metadata change, or nothing does.
/// Returns the number of rows re-sealed.
pub fn reseal_database(
    path: &Path,
    old: &Cipher,
    new: &Cipher,
    meta: &[(&str, String)],
) -> Result<usize> {
    let mut conn = open_meta_connection(path)?;
    // Immediate takes the write lock now, so two concurrent re-seals cannot
    // both pass the "not yet protected" check below.
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .context("begin re-seal")?;
    let already: Option<String> = tx
        .query_row(
            "SELECT value FROM coffer_meta WHERE key = ?1",
            params![META_KDF_SALT],
            |row| row.get(0),
        )
        .optional()
        .context("read metadata")?;
    if already.is_some() {
        bail!("the database is already passphrase-protected");
    }
    // A database with no memories table yet has nothing to re-seal.
    let table_exists: i64 = tx.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'memories'",
        [],
        |row| row.get(0),
    )?;
    let rows = if table_exists == 0 {
        Vec::new()
    } else {
        // A database from before schema_version existed needs the column before it is read.
        ensure_schema_version_column(&tx).context("migrate memory database")?;
        tx.prepare(&format!("SELECT {SELECT_COLUMNS} FROM memories"))
            .context("prepare re-seal")?
            .query_map([], raw_from_row)
            .context("query memories for re-seal")?
            .collect::<rusqlite::Result<Vec<RawRow>>>()
            .context("read memories for re-seal")?
    };

    let mut resealed = 0usize;
    for raw in &rows {
        let aad = raw_aad(raw)?;
        let plaintext = old
            .open(&raw.value_enc, aad.as_bytes())
            .with_context(|| format!("memory {} failed to decrypt; re-seal rolled back", raw.id))?;
        let value_enc = new.seal(&plaintext, aad.as_bytes())?;
        resealed += tx
            .execute(
                "UPDATE memories SET value_enc = ?2 WHERE id = ?1",
                params![raw.id, value_enc],
            )
            .context("write re-sealed memory")?;
    }
    for (key, value) in meta {
        tx.execute(
            "INSERT OR REPLACE INTO coffer_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )
        .context("write metadata")?;
    }
    // Rekey is the supported move from key file to passphrase, so the source
    // is switched in the same transaction as the salt and check.
    tx.execute(
        "INSERT OR REPLACE INTO coffer_meta (key, value) VALUES (?1, ?2)",
        params![META_KEY_SOURCE, KeySource::Passphrase.as_str()],
    )
    .context("write key source")?;
    tx.commit().context("commit re-seal")?;
    Ok(resealed)
}

/// Legacy (schema 1) associated data. Kept only to read and migrate old rows.
fn legacy_associated_data(agent: &str, namespace: &str, key: &str) -> String {
    format!("{agent}\u{1f}{namespace}\u{1f}{key}")
}

struct AadV2<'a> {
    id: &'a str,
    agent: &'a str,
    namespace: &'a str,
    key: &'a str,
    kind: &'a str,
    /// The tags column exactly as stored.
    tags: &'a str,
    created_at: &'a str,
    expires_at: Option<&'a str>,
}

/// Schema 2 associated data: a JSON array binding every stored metadata field,
/// so editing any column in the database breaks authentication.
fn aad_v2(fields: &AadV2<'_>) -> String {
    json!([
        AAD_V2_TAG,
        fields.id,
        fields.agent,
        fields.namespace,
        fields.key,
        fields.kind,
        fields.tags,
        fields.created_at,
        fields.expires_at,
    ])
    .to_string()
}

/// Validate a TTL and return its absolute expiry time, if any.
fn expiry_for(ttl_seconds: Option<i64>) -> Result<Option<String>> {
    let Some(ttl) = ttl_seconds else {
        return Ok(None);
    };
    if ttl <= 0 || ttl > MAX_TTL_SECONDS {
        return invalid(format!(
            "ttl_seconds must be between 1 and {MAX_TTL_SECONDS}"
        ));
    }
    let expires = Utc::now()
        .checked_add_signed(ChronoDuration::seconds(ttl))
        .ok_or_else(|| StoreError::Invalid("ttl_seconds is out of range".to_string()))?;
    Ok(Some(expires.to_rfc3339_opts(SecondsFormat::Secs, true)))
}

fn purge_expired(conn: &Connection, now: &str) -> Result<usize> {
    conn.execute(
        "DELETE FROM memories WHERE expires_at IS NOT NULL AND expires_at < ?1",
        params![now],
    )
    .context("purge expired memories")
}

fn live_count(conn: &Connection, agent: &str, now: &str) -> Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM memories WHERE agent_id = ?1 AND (expires_at IS NULL OR expires_at >= ?2)",
        params![agent, now],
        |row| row.get(0),
    )
    .context("count memories")
}

/// Add `schema_version` to databases created before it existed. Existing rows
/// take the default of 1, which marks them as legacy-AAD rows.
fn ensure_schema_version_column(conn: &Connection) -> Result<()> {
    let columns: Vec<String> = conn
        .prepare("PRAGMA table_info(memories)")?
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<_>>()?;
    if !columns.iter().any(|column| column == "schema_version") {
        conn.execute_batch(
            "ALTER TABLE memories ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1;",
        )?;
    }
    Ok(())
}

/// Return the exclusive end of a search window, clipped to `MAX_SEARCH_SCAN`,
/// and whether the requested end was clipped.
fn window_end(offset: usize, limit: usize) -> (usize, bool) {
    let requested = offset.saturating_add(limit);
    if requested > MAX_SEARCH_SCAN {
        (MAX_SEARCH_SCAN, true)
    } else {
        (requested, false)
    }
}

fn matches_needle(record: &MemoryRecord, needle: &str) -> bool {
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
    haystack.contains(needle)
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
        schema_version: row.get(10)?,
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
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn store() -> (TempDir, MemoryStore) {
        store_with_limits(Limits::default())
    }

    fn store_with_limits(limits: Limits) -> (TempDir, MemoryStore) {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("memory.key");
        Cipher::generate_key_file(&key_path, false).unwrap();
        let store = MemoryStore::open(
            &dir.path().join("memory.db"),
            Cipher::load(&key_path).unwrap(),
            limits,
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

    fn execute(store: &MemoryStore, sql: &str, id: &str) {
        let conn = store.inner.conn.lock().unwrap();
        conn.execute(sql, params![id]).unwrap();
    }

    /// Insert a row the way schema 0.1.0 sealed it.
    fn insert_legacy(store: &MemoryStore, agent: &str, key: &str, text: &str) -> String {
        let id = Uuid::new_v4().to_string();
        let now = now_string();
        let plaintext = serde_json::to_string(&json!({ "text": text })).unwrap();
        let aad = legacy_associated_data(agent, "default", key);
        let value_enc = store
            .inner
            .cipher
            .seal(plaintext.as_bytes(), aad.as_bytes())
            .unwrap();
        let conn = store.inner.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO memories (id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at, schema_version)
             VALUES (?1, ?2, 'default', 'note', ?3, ?4, '[\"test\"]', ?5, ?5, NULL, 1)",
            params![id, agent, key, value_enc, now],
        )
        .unwrap();
        id
    }

    /// Bulk-insert live rows with valid v2 envelopes, bypassing save() for speed.
    fn insert_filler(store: &MemoryStore, agent: &str, count: usize, updated_at: &str) {
        let mut conn = store.inner.conn.lock().unwrap();
        let tx = conn.transaction().unwrap();
        for index in 0..count {
            let id = Uuid::new_v4().to_string();
            let key = format!("filler-{index}");
            let plaintext = serde_json::to_string(&json!({ "text": "filler" })).unwrap();
            let aad = aad_v2(&AadV2 {
                id: &id,
                agent,
                namespace: "default",
                key: &key,
                kind: "note",
                tags: "[]",
                created_at: updated_at,
                expires_at: None,
            });
            let value_enc = store
                .inner
                .cipher
                .seal(plaintext.as_bytes(), aad.as_bytes())
                .unwrap();
            tx.execute(
                "INSERT INTO memories (id, agent_id, namespace, kind, key, value_enc, tags, created_at, updated_at, expires_at, schema_version)
                 VALUES (?1, ?2, 'default', 'note', ?3, ?4, '[]', ?5, ?5, NULL, 2)",
                params![id, agent, key, value_enc, updated_at],
            )
            .unwrap();
        }
        tx.commit().unwrap();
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
        assert_eq!(store.legacy_count().unwrap(), 0);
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
        assert_eq!(first.created_at, second.created_at);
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
    fn search_reports_truncation_beyond_default_scan_limit() {
        let (_dir, store) = store_with_limits(Limits::default());
        // The target is the oldest row, so it sits past 5,000 newer rows in
        // the updated_at DESC order and lies beyond the default scan_limit.
        let target = store
            .save("alex", &note("needle", "the buried reference"))
            .unwrap();
        execute(
            &store,
            "UPDATE memories SET updated_at = '2001-01-01T00:00:00Z' WHERE id = ?1",
            &target.id,
        );
        insert_filler(&store, "alex", 5_100, "2024-06-01T00:00:00Z");

        let filter = ListFilter {
            query: Some("buried".to_string()),
            limit: 10,
            ..ListFilter::default()
        };
        let page = store.search("alex", &filter).unwrap();
        // The match is not returned, but the caller is told results may be
        // incomplete rather than being shown an empty, complete-looking page.
        assert!(page.records.is_empty());
        assert!(page.truncated);
    }

    #[test]
    fn window_end_clips_to_scan_window() {
        assert_eq!(window_end(0, 50), (50, false));
        assert_eq!(window_end(9950, 100), (MAX_SEARCH_SCAN, true));
        assert_eq!(window_end(9950, 50), (MAX_SEARCH_SCAN, false));
        // At or past the window the end is not beyond the offset, so the page
        // is empty; search() returns early for this case.
        assert_eq!(window_end(10_000, 50), (MAX_SEARCH_SCAN, true));
        assert_eq!(window_end(usize::MAX, 500), (MAX_SEARCH_SCAN, true));
    }

    #[test]
    fn search_finds_match_beyond_default_scan_limit_when_configured() {
        let (_dir, store) = store_with_limits(Limits {
            scan_limit: 10_000,
            ..Limits::default()
        });
        let target = store
            .save("alex", &note("needle", "the buried reference"))
            .unwrap();
        execute(
            &store,
            "UPDATE memories SET updated_at = '2001-01-01T00:00:00Z' WHERE id = ?1",
            &target.id,
        );
        insert_filler(&store, "alex", 5_100, "2024-06-01T00:00:00Z");

        let filter = ListFilter {
            query: Some("buried".to_string()),
            limit: 10,
            ..ListFilter::default()
        };
        let page = store.search("alex", &filter).unwrap();
        assert_eq!(page.records.len(), 1);
        assert_eq!(page.records[0].id, target.id);
        assert!(!page.truncated);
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
        execute(
            &store,
            "UPDATE memories SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
            &record.id,
        );
        assert!(store.get("alex", &record.id).unwrap().is_none());
        assert!(!store
            .list("alex", &ListFilter::default())
            .unwrap()
            .iter()
            .any(|item| item.id == record.id));
    }

    #[test]
    fn expired_rows_do_not_count_against_quota() {
        let limits = Limits {
            max_memories_per_agent: 2,
            ..Limits::default()
        };
        let (_dir, store) = store_with_limits(limits);
        let mut temp = note("temp-a", "a");
        temp.ttl_seconds = Some(3600);
        let a = store.save("alex", &temp).unwrap();
        temp.key = "temp-b".to_string();
        let b = store.save("alex", &temp).unwrap();
        for id in [&a.id, &b.id] {
            execute(
                &store,
                "UPDATE memories SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?1",
                id,
            );
        }

        store.save("alex", &note("one", "1")).unwrap();
        store.save("alex", &note("two", "2")).unwrap();
        assert_eq!(store.count("alex").unwrap(), 2);
        assert!(store.save("alex", &note("three", "3")).is_err());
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
    fn rejects_out_of_range_ttl() {
        let (_dir, store) = store();
        for ttl in [0, -1, MAX_TTL_SECONDS + 1, i64::MAX] {
            let mut input = note("ttl", "x");
            input.ttl_seconds = Some(ttl);
            let error = store.save("alex", &input).unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref::<StoreError>(),
                    Some(StoreError::Invalid(_))
                ),
                "ttl {ttl} should be StoreError::Invalid"
            );
        }
        let mut input = note("ttl", "x");
        input.ttl_seconds = Some(MAX_TTL_SECONDS);
        assert!(store.save("alex", &input).is_ok());
    }

    #[test]
    fn tampered_metadata_fails_authentication() {
        let cases = [
            "UPDATE memories SET key = 'forged' WHERE id = ?1",
            "UPDATE memories SET kind = 'preference' WHERE id = ?1",
            "UPDATE memories SET tags = '[\"forged\"]' WHERE id = ?1",
            "UPDATE memories SET created_at = '2001-01-01T00:00:00Z' WHERE id = ?1",
            "UPDATE memories SET expires_at = '2999-01-01T00:00:00Z' WHERE id = ?1",
        ];
        for sql in cases {
            let (_dir, store) = store();
            let mut input = note("commit", "conventional commits");
            input.ttl_seconds = Some(3600);
            let saved = store.save("alex", &input).unwrap();
            execute(&store, sql, &saved.id);
            assert!(
                store.get("alex", &saved.id).is_err(),
                "tampering should fail: {sql}"
            );
        }
    }

    #[test]
    fn list_with_skips_skips_and_counts_corrupt_rows() {
        let (_dir, store) = store();
        let good = store.save("alex", &note("good", "still readable")).unwrap();
        let bad = store.save("alex", &note("bad", "will break")).unwrap();
        {
            let conn = store.inner.conn.lock().unwrap();
            conn.execute(
                "UPDATE memories SET value_enc = 'coffer:v1:aes-256-gcm:AAAA:AAAA' WHERE id = ?1",
                params![bad.id],
            )
            .unwrap();
        }

        let (records, skipped) = store
            .list_with_skips(
                "alex",
                &ListFilter {
                    limit: 10,
                    ..ListFilter::default()
                },
            )
            .unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, good.id);
        assert_eq!(
            store
                .list(
                    "alex",
                    &ListFilter {
                        limit: 10,
                        ..ListFilter::default()
                    }
                )
                .unwrap()
                .len(),
            1
        );
        // get() still reports the corrupt row as an error.
        assert!(store.get("alex", &bad.id).is_err());
    }

    fn legacy_rows(store: &MemoryStore) -> Vec<(String, String, i64)> {
        let conn = store.inner.conn.lock().unwrap();
        let mut statement = conn
            .prepare("SELECT id, value_enc, schema_version FROM memories ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn migrates_legacy_rows_once() {
        let (_dir, store) = store();
        let first = insert_legacy(&store, "alex", "commit", "legacy one");
        let second = insert_legacy(&store, "alex", "editor", "legacy two");
        assert_eq!(store.legacy_count().unwrap(), 2);
        assert_eq!(
            store.get("alex", &first).unwrap().unwrap().value["text"],
            "legacy one"
        );

        assert_eq!(store.migrate_legacy().unwrap(), 2);
        assert_eq!(store.legacy_count().unwrap(), 0);
        assert_eq!(
            store.get("alex", &second).unwrap().unwrap().value["text"],
            "legacy two"
        );
        assert_eq!(store.migrate_legacy().unwrap(), 0);
    }

    #[test]
    fn migration_fails_closed_and_leaves_db_unchanged() {
        let (_dir, store) = store();
        insert_legacy(&store, "alex", "good", "fine");
        let corrupt = insert_legacy(&store, "alex", "corrupt", "broken");
        {
            let conn = store.inner.conn.lock().unwrap();
            conn.execute(
                "UPDATE memories SET value_enc = 'coffer:v1:aes-256-gcm:AAAA:AAAA' WHERE id = ?1",
                params![corrupt],
            )
            .unwrap();
        }
        let before = legacy_rows(&store);

        let error = store.migrate_legacy().unwrap_err();
        assert!(format!("{error:#}").contains(&corrupt));
        assert_eq!(legacy_rows(&store), before);
        assert_eq!(store.legacy_count().unwrap(), 2);
    }

    #[test]
    fn opens_fixture_written_by_0_1_0() {
        let fixture: PathBuf =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/memory-0.1.0");
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("memory.db");
        let key = dir.path().join("memory.key");
        std::fs::copy(fixture.join("memory.db"), &db).unwrap();
        std::fs::copy(fixture.join("memory.key"), &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(fixture.join("expected.json")).unwrap())
                .unwrap();
        let memories = expected["memories"].as_array().unwrap();

        let store = MemoryStore::open(&db, Cipher::load(&key).unwrap(), Limits::default()).unwrap();
        assert_eq!(
            store.legacy_count().unwrap(),
            expected["legacy_count"].as_i64().unwrap()
        );
        for memory in memories {
            let id = memory["id"].as_str().unwrap();
            let agent = memory["agent"].as_str().unwrap();
            let loaded = store.get(agent, id).unwrap().unwrap();
            assert_eq!(loaded.key, memory["key"].as_str().unwrap());
            assert_eq!(loaded.value, memory["value"]);
        }

        assert_eq!(store.migrate_legacy().unwrap(), memories.len());
        assert_eq!(store.legacy_count().unwrap(), 0);
        for memory in memories {
            let id = memory["id"].as_str().unwrap();
            let agent = memory["agent"].as_str().unwrap();
            assert_eq!(
                store.get(agent, id).unwrap().unwrap().value,
                memory["value"]
            );
        }
    }

    #[test]
    fn list_with_skips_handles_tampered_row_in_list() {
        // A row whose metadata was edited must be skipped, not returned.
        let (_dir, store) = store();
        let saved = store.save("alex", &note("commit", "x")).unwrap();
        execute(
            &store,
            "UPDATE memories SET kind = 'forged' WHERE id = ?1",
            &saved.id,
        );
        let (records, skipped) = store
            .list_with_skips(
                "alex",
                &ListFilter {
                    limit: 10,
                    ..ListFilter::default()
                },
            )
            .unwrap();
        assert!(records.is_empty());
        assert_eq!(skipped, 1);
    }
}
