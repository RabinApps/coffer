use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Hash-chained JSON-lines audit log.
///
/// Each entry includes the previous entry's SHA-512 hash, so removing or
/// reordering lines is detectable. SHA-512 retains 256 bits of security under
/// Grover's algorithm, matching the post-quantum posture of the value cipher.
/// Entries contain names and keys, never values.
#[derive(Clone)]
pub struct AuditLog {
    path: Option<Arc<PathBuf>>,
    chain: Arc<Mutex<String>>,
}

impl AuditLog {
    pub fn new(path: Option<PathBuf>) -> Self {
        let chain = path
            .as_deref()
            .and_then(last_hash)
            .unwrap_or_else(|| "genesis".to_string());
        Self {
            path: path.map(Arc::new),
            chain: Arc::new(Mutex::new(chain)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.path.is_some()
    }

    pub async fn append(&self, event: Value) {
        let Some(path) = self.path.clone() else {
            return;
        };
        let chain = self.chain.clone();
        let result = tokio::task::spawn_blocking(move || write_event(&path, &chain, event)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "memory audit write failed"),
            Err(error) => tracing::warn!(%error, "memory audit task failed"),
        }
    }
}

fn write_event(path: &Path, chain: &Mutex<String>, mut event: Value) -> std::io::Result<()> {
    event["ts"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true));

    let mut guard = chain.lock().expect("audit chain poisoned");
    let prev = guard.clone();
    let canonical = serde_json::to_string(&event).map_err(std::io::Error::other)?;
    let hash = hex::encode(Sha512::digest(format!("{prev}\n{canonical}").as_bytes()));

    event["prev"] = json!(prev);
    event["hash"] = json!(hash);
    let line = serde_json::to_string(&event).map_err(std::io::Error::other)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;

    *guard = hash;
    Ok(())
}

fn last_hash(path: &Path) -> Option<String> {
    let contents = std::fs::read_to_string(path).ok()?;
    let last = contents
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())?;
    let value: Value = serde_json::from_str(last).ok()?;
    value.get("hash")?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn chains_entries() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        let audit = AuditLog::new(Some(path.clone()));

        audit
            .append(json!({"event": "save", "agent": "alex", "key": "commit"}))
            .await;
        audit
            .append(json!({"event": "get", "agent": "alex", "id": "x"}))
            .await;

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

    #[test]
    fn resumes_chain_from_last_line() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.log");
        {
            let audit = AuditLog::new(Some(path.clone()));
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(audit.append(json!({"event": "first"})));
        }
        let audit = AuditLog::new(Some(path.clone()));
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(audit.append(json!({"event": "second"})));

        let contents = std::fs::read_to_string(path).unwrap();
        let lines: Vec<Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_ne!(lines[1]["prev"], "genesis");
        assert_eq!(lines[1]["prev"], lines[0]["hash"]);
    }
}
