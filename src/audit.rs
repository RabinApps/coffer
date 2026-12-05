use crate::config::Config;
use chrono::Local;
use serde_json::{json, Value};

/// Append one JSON line to the audit log. Events contain agent/secret/action
/// names and parameter *keys*, never parameter values or secret values.
pub async fn append(config: &Config, mut event: Value) {
    let Some(path) = config.audit_log.clone() else {
        return;
    };

    event["ts"] = json!(Local::now().to_rfc3339());
    let line = match serde_json::to_string(&event) {
        Ok(line) => line,
        Err(_) => return,
    };

    let result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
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
        let mut file = options.open(&path)?;
        use std::io::Write;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")
    })
    .await;

    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::warn!(%error, "audit write failed"),
        Err(error) => tracing::warn!(%error, "audit task failed"),
    }
}
