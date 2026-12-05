use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const SUPPORTED_SUITE: &str = "aes-256-gcm";
/// Largest allowed `limits.max_value_bytes` (1 MiB).
pub const MAX_VALUE_BYTES_CAP: usize = 1_048_576;
/// Largest allowed `limits.max_memories_per_agent`.
pub const MAX_MEMORIES_PER_AGENT_CAP: i64 = 100_000;

fn default_listen() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8301
}

fn default_suite() -> String {
    SUPPORTED_SUITE.to_string()
}

fn default_max_value_bytes() -> usize {
    64 * 1024
}

fn default_max_memories() -> i64 {
    10_000
}

fn default_scan_limit() -> i64 {
    5_000
}

/// Post-quantum posture.
///
/// The only supported suite is AES-256-GCM, a symmetric cipher whose effective
/// security under Grover's algorithm remains 128 bits with a 256-bit key. The
/// suite identifier is stored in every envelope so a future hybrid
/// (ML-KEM + X25519) or signature (ML-DSA) suite can be introduced without
/// breaking existing data.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    #[serde(default = "default_suite")]
    pub algorithm: String,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            algorithm: default_suite(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_max_value_bytes")]
    pub max_value_bytes: usize,
    #[serde(default = "default_max_memories")]
    pub max_memories_per_agent: i64,
    #[serde(default = "default_scan_limit")]
    pub scan_limit: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_value_bytes: default_max_value_bytes(),
            max_memories_per_agent: default_max_memories(),
            scan_limit: default_scan_limit(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAgent {
    /// SHA-512/256 digest of the agent's bearer token. Generate it with
    /// `coffer-memory hash-token`.
    pub token_hash: String,
    /// Empty means every namespace is allowed. When non-empty, the agent may
    /// only read and write the listed namespaces.
    #[serde(default)]
    pub namespaces: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub db_path: PathBuf,
    /// 32-byte key file. Generate it with `coffer-memory keygen`.
    pub key_file: PathBuf,
    /// Hash-chained audit log. Required: the service refuses to run without it.
    pub audit_log: PathBuf,
    #[serde(default)]
    pub crypto: CryptoConfig,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub agents: BTreeMap<String, MemoryAgent>,
    /// Refuse to bind a non-loopback address unless this is explicitly set.
    #[serde(default)]
    pub allow_remote: bool,
}

impl MemoryConfig {
    pub fn validate(&self) -> Result<()> {
        if self.listen.is_empty() {
            bail!("listen cannot be empty");
        }
        if self.crypto.algorithm != SUPPORTED_SUITE {
            bail!(
                "unsupported crypto suite {:?}; only {:?} is implemented",
                self.crypto.algorithm,
                SUPPORTED_SUITE
            );
        }
        if self.limits.max_value_bytes == 0 {
            bail!("limits.max_value_bytes must be positive");
        }
        if self.limits.max_value_bytes > MAX_VALUE_BYTES_CAP {
            bail!(
                "limits.max_value_bytes is {} but may be at most {MAX_VALUE_BYTES_CAP} (1 MiB)",
                self.limits.max_value_bytes
            );
        }
        if self.limits.max_memories_per_agent <= 0 {
            bail!("limits.max_memories_per_agent must be positive");
        }
        if self.limits.max_memories_per_agent > MAX_MEMORIES_PER_AGENT_CAP {
            bail!(
                "limits.max_memories_per_agent is {} but may be at most {MAX_MEMORIES_PER_AGENT_CAP}",
                self.limits.max_memories_per_agent
            );
        }
        if self.limits.scan_limit <= 0 {
            bail!("limits.scan_limit must be positive");
        }
        if !self.allow_remote && !is_loopback(&self.listen) {
            bail!(
                "listen is {:?} but allow_remote is false; bind 127.0.0.1 or set allow_remote",
                self.listen
            );
        }
        for (name, agent) in &self.agents {
            if name.is_empty() {
                bail!("agent names cannot be empty");
            }
            let hash = &agent.token_hash;
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("agent {name}: token_hash must be 64 hexadecimal characters");
            }
            for namespace in &agent.namespaces {
                validate_namespace(namespace)
                    .with_context(|| format!("agent {name}: invalid namespace"))?;
            }
        }
        Ok(())
    }
}

pub fn is_loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty() || namespace.len() > 64 {
        bail!("namespace must be 1-64 characters");
    }
    if !namespace
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("namespace may only contain letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

/// Loads the configuration once and reloads it when the file changes, so an
/// operator can add an agent without restarting the service.
pub struct MemoryConfigStore {
    path: PathBuf,
    cache: Mutex<Option<(SystemTime, Arc<MemoryConfig>)>>,
}

impl MemoryConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
        }
    }

    pub fn get(&self) -> Result<Arc<MemoryConfig>> {
        let metadata = std::fs::metadata(&self.path)
            .with_context(|| format!("read config metadata: {}", self.path.display()))?;
        let mtime = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);

        {
            let guard = self.cache.lock().expect("config cache poisoned");
            if let Some((cached_mtime, config)) = guard.as_ref() {
                if *cached_mtime == mtime {
                    return Ok(config.clone());
                }
            }
        }

        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("read config: {}", self.path.display()))?;
        let config: MemoryConfig =
            serde_json::from_str(&raw).context("parse memory config JSON")?;
        config.validate()?;
        let config = Arc::new(config);

        let mut guard = self.cache.lock().expect("config cache poisoned");
        *guard = Some((mtime, config.clone()));
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> MemoryConfig {
        MemoryConfig {
            listen: "127.0.0.1".to_string(),
            port: 8301,
            db_path: "/tmp/memory.db".into(),
            key_file: "/tmp/memory.key".into(),
            audit_log: "/tmp/memory-audit.log".into(),
            crypto: CryptoConfig::default(),
            limits: Limits::default(),
            agents: BTreeMap::from([(
                "agent".to_string(),
                MemoryAgent {
                    token_hash: "a".repeat(64),
                    namespaces: vec!["default".to_string()],
                },
            )]),
            allow_remote: false,
        }
    }

    #[test]
    fn accepts_valid_config() {
        config().validate().unwrap();
    }

    #[test]
    fn rejects_unknown_suite() {
        let mut config = config();
        config.crypto.algorithm = "rot13".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_public_bind_without_opt_in() {
        let mut config = config();
        config.listen = "0.0.0.0".to_string();
        assert!(config.validate().is_err());
        config.allow_remote = true;
        config.validate().unwrap();
    }

    #[test]
    fn rejects_max_value_bytes_above_one_mib() {
        let mut config = config();
        config.limits.max_value_bytes = MAX_VALUE_BYTES_CAP + 1;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("max_value_bytes"), "{error}");
        config.limits.max_value_bytes = MAX_VALUE_BYTES_CAP;
        config.validate().unwrap();
    }

    #[test]
    fn rejects_max_memories_above_cap() {
        let mut config = config();
        config.limits.max_memories_per_agent = MAX_MEMORIES_PER_AGENT_CAP + 1;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("max_memories_per_agent"), "{error}");
        config.limits.max_memories_per_agent = MAX_MEMORIES_PER_AGENT_CAP;
        config.validate().unwrap();
    }

    #[test]
    fn rejects_bad_namespace() {
        assert!(validate_namespace("ok.namespace_1").is_ok());
        assert!(validate_namespace("../etc").is_err());
        assert!(validate_namespace("").is_err());
    }
}
