use anyhow::{anyhow, bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

const GENESIS: &str = "genesis";

/// Hash-chained JSON-lines audit log.
///
/// Each entry includes the previous entry's SHA-512 hash, so removing,
/// reordering, or editing lines is detectable. The current head hash is also
/// written to a sidecar anchor file (`<audit_log>.head`) after every append.
/// Truncating the log from the end is therefore detectable too, since the
/// anchor still names the hash that was removed.
///
/// The log is fail-closed: an append that cannot be made durable returns an
/// error, and the caller must not perform the action it was recording.
/// Only one process may hold the log open for writing; a second open fails.
///
/// Entries contain names and keys, never values.
///
/// Concurrency: every clone shares one `Mutex<Writer>`, and `append` holds it
/// for the whole append: reading the head, writing and syncing the entry,
/// updating the anchor, and rolling back on failure. Two appends therefore
/// never read the same tail, and the chain cannot fork within the process.
/// The `Writer` is private and only built by `open`, which takes the
/// cross-process `flock`, so no caller can append without the lock.
#[derive(Clone)]
pub struct AuditLog {
    writer: Arc<Mutex<Writer>>,
}

struct Writer {
    anchor: PathBuf,
    head: String,
    file: File,
    /// Set when an append could not be undone. The file may then hold an
    /// entry the head does not name, so every later append is refused.
    poisoned: bool,
}

/// The result of checking a log's hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub entries: usize,
    pub head: String,
}

impl AuditLog {
    /// Open the log for appending. Verifies the existing chain against the
    /// anchor, and refuses to open a log that is corrupt, truncated, or in use.
    pub fn open(path: &Path) -> Result<Self> {
        let file = lock_file(path)?;
        let contents = read_contents(path)?;
        let verified = verify_contents(&contents)
            .with_context(|| format!("audit log {} failed verification", path.display()))?;

        let anchor = anchor_path(path);
        match read_anchor(&anchor)? {
            Some(sealed) if sealed == verified.head => {}
            Some(_) => bail!(
                "audit log {} does not match its anchor {}: it was truncated or altered",
                path.display(),
                anchor.display()
            ),
            None if verified.entries == 0 => {}
            None => bail!(
                "audit anchor {} is missing; verify the log, then run `coffer-memory audit seal`",
                anchor.display()
            ),
        }

        let writer = Arc::new(Mutex::new(Writer {
            anchor,
            head: verified.head,
            file,
            poisoned: false,
        }));
        register(path, &writer);
        Ok(Self { writer })
    }

    /// Append one event. Returns an error if the event is not durable; the
    /// caller must then refuse the action being recorded. Concurrent calls
    /// are serialized by the writer mutex (see the type docs).
    pub async fn append(&self, event: Value) -> Result<()> {
        let writer = self.writer.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = writer
                .lock()
                .map_err(|_| anyhow!("audit writer is poisoned"))?;
            guard.write(event)
        })
        .await
        .context("audit task did not complete")?
    }
}

impl Writer {
    /// Caller must hold the writer mutex. The head read here is the tail the
    /// new entry chains from, and the head is advanced only after the entry
    /// and the anchor are both durable.
    fn write(&mut self, mut event: Value) -> Result<()> {
        if self.poisoned {
            bail!("audit log is inconsistent after a failed write; restart and verify it");
        }
        event["ts"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));
        let canonical = serde_json::to_string(&event)?;
        let hash = chain_hash(&self.head, &canonical);

        event["prev"] = json!(self.head);
        event["hash"] = json!(hash);
        let mut line = serde_json::to_string(&event)?;
        line.push('\n');

        // Record the length first so a failure at any later step can be undone.
        let previous_len = self.file.metadata()?.len();
        let written = self
            .file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(anyhow::Error::from)
            .and_then(|()| write_anchor(&self.anchor, &hash));
        if let Err(error) = written {
            return Err(self.roll_back(previous_len, error));
        }
        self.head = hash;
        Ok(())
    }

    /// Truncate the log back to `length` after a failed append. The head was
    /// not advanced, so the chain stays consistent with the anchor. If the
    /// truncation itself fails, the writer is poisoned instead.
    fn roll_back(&mut self, length: u64, error: anyhow::Error) -> anyhow::Error {
        let rolled = self
            .file
            .set_len(length)
            .and_then(|()| self.file.sync_data());
        match rolled {
            Ok(()) => error.context("audit entry was not recorded; the log was rolled back"),
            Err(rollback) => {
                self.poisoned = true;
                error.context(format!(
                    "audit entry could not be rolled back ({rollback}); the log is refused until it is verified"
                ))
            }
        }
    }
}

/// Check the chain of an audit log file and its anchor, without writing.
/// Runs under the in-process writer mutex, so it never sees an append that is
/// half done (a partial line, or a log ahead of its anchor).
pub fn verify(path: &Path) -> Result<Verified> {
    with_writer_gate(path, || {
        let contents = read_contents(path)?;
        let verified = verify_contents(&contents)?;
        match read_anchor(&anchor_path(path))? {
            Some(sealed) if sealed == verified.head => Ok(verified),
            Some(_) => bail!("log does not match its anchor: it was truncated or altered"),
            None if verified.entries == 0 => Ok(verified),
            None => bail!("anchor is missing"),
        }
    })
}

/// Write the anchor from the current head of a verified log. Used to bring a
/// log written before anchors existed under anchor protection. Refuses to
/// seal a log whose chain does not verify.
pub fn seal(path: &Path) -> Result<Verified> {
    let _file = lock_file(path)?;
    with_writer_gate(path, || {
        let contents = read_contents(path)?;
        let verified = verify_contents(&contents)?;
        write_anchor(&anchor_path(path), &verified.head)?;
        Ok(verified)
    })
}

/// Writers open in this process, keyed by canonical log path. `verify` and
/// `seal` use them to take the same mutex as `append`.
static WRITERS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<Writer>>>>> = OnceLock::new();

fn writers() -> &'static Mutex<HashMap<PathBuf, Weak<Mutex<Writer>>>> {
    WRITERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn registry_key(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Record the writer for `path`. Called only after `open` has taken the flock.
fn register(path: &Path, writer: &Arc<Mutex<Writer>>) {
    let mut map = writers()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    map.insert(registry_key(path), Arc::downgrade(writer));
}

/// Run `read` while holding the writer mutex for `path`, if this process has
/// a writer open for it. A poisoned mutex is still safe to read under, since
/// reads do not change the writer's state.
fn with_writer_gate<T>(path: &Path, read: impl FnOnce() -> Result<T>) -> Result<T> {
    let shared = writers()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&registry_key(path))
        .and_then(Weak::upgrade);
    match shared {
        Some(writer) => {
            let _guard = writer.lock().unwrap_or_else(|poison| poison.into_inner());
            read()
        }
        None => read(),
    }
}

/// Walk every line, checking that each `prev` matches the running head and
/// that each `hash` recomputes from the rest of the entry.
pub fn verify_contents(contents: &str) -> Result<Verified> {
    let mut head = GENESIS.to_string();
    let mut entries = 0;
    for (index, line) in contents.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() {
            bail!("line {number} is blank");
        }
        let mut event: Value = serde_json::from_str(line)
            .with_context(|| format!("line {number} is not valid JSON"))?;
        let object = event
            .as_object_mut()
            .with_context(|| format!("line {number} is not an object"))?;
        let prev = take_string(object, "prev", number)?;
        let stored = take_string(object, "hash", number)?;

        if prev != head {
            bail!("line {number}: chain break, prev does not match the previous hash");
        }
        let canonical = serde_json::to_string(&event)?;
        if chain_hash(&prev, &canonical) != stored {
            bail!("line {number}: hash mismatch, entry was altered");
        }
        head = stored;
        entries += 1;
    }
    Ok(Verified { entries, head })
}

fn take_string(
    object: &mut serde_json::Map<String, Value>,
    field: &str,
    number: usize,
) -> Result<String> {
    object
        .remove(field)
        .and_then(|value| value.as_str().map(str::to_string))
        .with_context(|| format!("line {number} has no {field} field"))
}

fn chain_hash(prev: &str, canonical: &str) -> String {
    hex::encode(Sha512::digest(format!("{prev}\n{canonical}").as_bytes()))
}

fn anchor_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.head", path.display()))
}

fn read_contents(path: &Path) -> Result<String> {
    let mut contents = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("open audit log {}", path.display()))?
        .read_to_string(&mut contents)
        .with_context(|| format!("read audit log {}", path.display()))?;
    Ok(contents)
}

fn read_anchor(anchor: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(anchor) {
        Ok(text) => Ok(Some(text.trim().to_string())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read anchor {}", anchor.display())),
    }
}

fn write_anchor(anchor: &Path, head: &str) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", anchor.display()));
    let mut file = private_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    file.write_all(format!("{head}\n").as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, anchor)?;
    Ok(())
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Open the log read/write, create it if needed, and take an exclusive lock.
fn lock_file(path: &Path) -> Result<File> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let file = private_options()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open audit log {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: the descriptor is valid for the lifetime of `file`, and
        // flock has no memory-safety preconditions.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!(
                "audit log {} is in use by another coffer-memory process",
                path.display()
            );
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    async fn append_n(audit: &AuditLog, count: usize) {
        for index in 0..count {
            audit
                .append(json!({"event": "save", "index": index}))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn chains_entries() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        let audit = AuditLog::open(&path).unwrap();

        audit
            .append(json!({"event": "save", "agent": "alex", "key": "commit"}))
            .await
            .unwrap();
        audit
            .append(json!({"event": "get", "agent": "alex", "id": "x"}))
            .await
            .unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["prev"], "genesis");
        assert_eq!(lines[1]["prev"], lines[0]["hash"]);
        assert!(!contents.contains("password"));
    }

    #[tokio::test]
    async fn resumes_chain_and_verifies() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 2).await;
        }
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 1).await;
        }
        let verified = verify(&path).unwrap();
        assert_eq!(verified.entries, 3);
    }

    #[tokio::test]
    async fn detects_truncation_from_the_end() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 3).await;
        }
        let contents = std::fs::read_to_string(&path).unwrap();
        let kept: String = contents
            .lines()
            .take(2)
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, kept).unwrap();

        // The chain still verifies, but the anchor names the removed third entry.
        assert!(verify(&path).is_err());
        assert!(AuditLog::open(&path).is_err());
    }

    #[tokio::test]
    async fn detects_edited_entry() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 2).await;
        }
        let contents = std::fs::read_to_string(&path).unwrap();
        let edited = contents.replacen("\"index\":0", "\"index\":9", 1);
        std::fs::write(&path, edited).unwrap();

        let error = verify(&path).unwrap_err().to_string();
        assert!(error.contains("hash mismatch"), "{error}");
    }

    #[tokio::test]
    async fn corrupt_last_line_is_refused_not_reset_to_genesis() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 1).await;
        }
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"event\":\"half").unwrap();
        drop(file);

        assert!(AuditLog::open(&path).is_err());
    }

    #[tokio::test]
    async fn missing_anchor_refuses_open_until_sealed() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::open(&path).unwrap();
            append_n(&audit, 2).await;
        }
        std::fs::remove_file(anchor_path(&path)).unwrap();
        assert!(AuditLog::open(&path).is_err());

        seal(&path).unwrap();
        AuditLog::open(&path).unwrap();
    }

    #[tokio::test]
    async fn second_writer_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        let _first = AuditLog::open(&path).unwrap();
        let error = AuditLog::open(&path).err().expect("second open must fail");
        assert!(error.to_string().contains("in use"), "{error}");
    }

    #[tokio::test]
    async fn failed_anchor_write_rolls_back_and_chain_still_verifies() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        let audit = AuditLog::open(&path).unwrap();
        append_n(&audit, 1).await;

        // A directory at the anchor's temp path makes the anchor write fail.
        let blocker = PathBuf::from(format!("{}.head.tmp", path.display()));
        std::fs::create_dir(&blocker).unwrap();
        let error = audit
            .append(json!({"event": "save", "index": 1}))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("rolled back"), "{error:#}");

        // The refused entry is gone and the chain still matches the anchor.
        assert_eq!(verify(&path).unwrap().entries, 1);
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("\"index\":1"));

        // Once the path is usable again, the next append chains correctly.
        std::fs::remove_dir(&blocker).unwrap();
        audit
            .append(json!({"event": "save", "index": 2}))
            .await
            .unwrap();
        assert_eq!(verify(&path).unwrap().entries, 2);
    }

    #[tokio::test]
    async fn concurrent_appends_keep_one_chain() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        let audit = AuditLog::open(&path).unwrap();

        let tasks: Vec<_> = (0..64)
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
        for task in tasks {
            task.await.unwrap();
        }

        assert_eq!(verify(&path).unwrap().entries, 64);
    }

    #[test]
    fn blank_line_is_refused() {
        let contents = "\n";
        assert!(verify_contents(contents).is_err());
    }
}
