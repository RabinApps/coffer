//! `coffer-memory`: encrypted, per-agent memory for non-secret references.
//!
//! Values are encrypted at rest with AES-256-GCM, scoped by agent with
//! associated data, and every change is written to a SHA-512 hash-chained
//! audit log. The service refuses obvious secrets so agents remember *which*
//! credential to use, not the credential itself.

pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod guard;
pub mod mcp;
pub mod server;
pub mod store;

use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;

pub struct Build {
    pub config_store: Arc<config::MemoryConfigStore>,
    pub config: Arc<config::MemoryConfig>,
    pub store: Arc<store::MemoryStore>,
    pub audit: audit::AuditLog,
}

/// Load the configuration, key, database, and audit log.
pub fn build(config_path: &Path) -> Result<Build> {
    let config_store = Arc::new(config::MemoryConfigStore::new(config_path.to_path_buf()));
    let config = config_store.get().context("load memory configuration")?;
    let cipher = crypto::Cipher::load(&config.key_file)
        .with_context(|| format!("load key file: {}", config.key_file.display()))?;
    let store = Arc::new(
        store::MemoryStore::open(&config.db_path, cipher, config.limits.clone())
            .with_context(|| format!("open memory database: {}", config.db_path.display()))?,
    );
    let audit = audit::AuditLog::new(config.audit_log.clone());

    Ok(Build {
        config_store,
        config,
        store,
        audit,
    })
}
