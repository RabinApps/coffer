use crate::config::Config;
use anyhow::{Context, Result};
use chrono::Local;
use serde_json::{json, Value};
use std::path::Path;

/// Append one JSON line to the audit log.
///
/// Events contain agent/secret/action names and parameter *keys*, never
/// parameter values or secret values.
///
/// An error means the event was not recorded. Callers must refuse the request
/// in that case (fail closed) rather than run an action unlogged.
pub async fn append(config: &Config, mut event: Value) -> Result<()> {
    let Some(path) = config.audit_log.clone() else {
        return Ok(());
    };

    event["ts"] = json!(Local::now().to_rfc3339());
    let line = serde_json::to_string(&event).context("encode audit event")?;

    tokio::task::spawn_blocking(move || write_line(&path, &line))
        .await
        .context("audit task failed")?
        .context("write audit log")?;
    Ok(())
}

fn write_line(path: &Path, line: &str) -> std::io::Result<()> {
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
    let mut file = options.open(path)?;
    use std::io::Write;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")
}
