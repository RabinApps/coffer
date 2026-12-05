use crate::config::Config;
use anyhow::{Context, Result};
use chrono::Local;
use serde_json::{json, Value};
use std::io::Write;

/// Append one JSON line to the audit log and fsync it before returning.
///
/// Events contain agent, secret and action names and parameter *keys*, never
/// parameter or secret values. A failure is returned to the caller, which must
/// fail the request: an action that cannot be audited must not run.
pub async fn append(config: &Config, mut event: Value) -> Result<()> {
    event["ts"] = json!(Local::now().to_rfc3339());
    let line = serde_json::to_string(&event).context("serialise audit event")?;
    let path = config.audit_log.clone();

    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create audit directory {}", parent.display()))?;
            }
        }

        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .with_context(|| format!("open audit log {}", path.display()))?;
        file.write_all(line.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_data())
            .with_context(|| format!("write audit log {}", path.display()))?;
        Ok(())
    })
    .await
    .context("audit task failed")?
}
