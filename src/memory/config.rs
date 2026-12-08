use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const SUPPORTED_SUITE: &str = "aes-256-gcm";
/// Largest allowed `limits.max_value_bytes` (1 MiB).
pub const MAX_VALUE_BYTES_CAP: usize = 1_048_576;
/// Largest allowed `limits.max_memories_per_agent`.
pub const MAX_MEMORIES_PER_AGENT_CAP: i64 = 100_000;
/// Largest allowed `limits.scan_limit`.
pub const MAX_SCAN_LIMIT: i64 = 100_000;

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

fn default_require_pq_group() -> bool {
    true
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

/// Optional HTTPS listener. When present, the service serves TLS 1.3 only with
/// the aws-lc-rs provider. Without it the service speaks plain HTTP.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain.
    pub cert_file: PathBuf,
    /// PEM private key. On unix it must not be readable by group or others.
    pub key_file: PathBuf,
    /// When true, the only key-exchange group offered is X25519MLKEM768 (RFC
    /// 10024 hybrid), so a client without it cannot connect. When false, the
    /// hybrid group is preferred and X25519 and the NIST curves remain allowed.
    #[serde(default = "default_require_pq_group")]
    pub require_pq_group: bool,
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

fn default_passphrase_field() -> String {
    "passphrase".to_string()
}

/// Where the memory passphrase comes from at startup: one field of an OpenBao
/// KV v2 secret. The OpenBao token that reads it is given on stdin with
/// `--openbao-token-stdin`, held in memory only, and never written to disk.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseOpenBao {
    /// Base URL of OpenBao. https is required unless `trusted_host` is true and
    /// the address is loopback.
    pub addr: String,
    /// KV v2 read path, for example `secret/data/coffer/memory`.
    pub path: String,
    /// The field in the secret's data that holds the passphrase.
    #[serde(default = "default_passphrase_field")]
    pub field: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub db_path: PathBuf,
    /// 32-byte key file, made with `coffer-memory keygen`. Only honoured when
    /// `trusted_host` is true: a key file on the same host as the database
    /// lets anyone with host access read every value. When it is absent, the
    /// key is derived from a passphrase given at startup (`--passphrase-stdin`).
    #[serde(default)]
    pub key_file: Option<PathBuf>,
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
    /// The service assumes the machine it runs on is hostile unless this is
    /// true. When false, `key_file` is refused and the encryption key must come
    /// from a passphrase at startup, so the host never holds it.
    #[serde(default)]
    pub trusted_host: bool,
    /// Fetch the passphrase from OpenBao at startup instead of stdin. Requires
    /// `--openbao-token-stdin`. Cannot be combined with `key_file`.
    #[serde(default)]
    pub passphrase_openbao: Option<PassphraseOpenBao>,
    /// Serve HTTPS with a hybrid post-quantum key exchange instead of plain HTTP.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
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
        if self.limits.scan_limit > MAX_SCAN_LIMIT {
            bail!(
                "limits.scan_limit is {} but may be at most {MAX_SCAN_LIMIT}",
                self.limits.scan_limit
            );
        }
        if let Some(source) = &self.passphrase_openbao {
            if self.key_file.is_some() {
                bail!(
                    "passphrase_openbao and key_file are both set; the key is either a key \
                     file or an OpenBao passphrase, not both"
                );
            }
            validate_openbao_source(source, self.trusted_host)?;
        }
        if self.key_file.is_some() && !self.trusted_host {
            bail!(
                "key_file keeps the encryption key on this host; remove it and use a passphrase \
                 (--passphrase-stdin), or set trusted_host to true"
            );
        }
        if !self.allow_remote && !is_loopback(&self.listen) {
            bail!(
                "listen is {:?} but allow_remote is false; bind 127.0.0.1 or set allow_remote",
                self.listen
            );
        }
        // `serve` binds `listen:port` from the config with the same parse, so
        // refuse here whatever it would refuse to bind.
        let bind = format!("{}:{}", self.listen, self.port);
        if bind.parse::<std::net::SocketAddr>().is_err() {
            bail!(
                "listen {:?} with port {} is not a bare IP address; serve cannot bind {bind:?}. \
                 Put only the address in listen, for example 0.0.0.0, and the port in port",
                self.listen,
                self.port
            );
        }
        if let Some(tls) = &self.tls {
            validate_tls(tls)?;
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

/// Checks the OpenBao passphrase source. The address follows the same rule as
/// Coffer's `openbao_addr`: https, or plain http to loopback on a trusted host.
/// The path must be a KV v2 data path with plain segments, so it cannot be
/// steered with `..`, a query, or percent-encoding.
pub fn validate_openbao_source(source: &PassphraseOpenBao, trusted_host: bool) -> Result<()> {
    let url =
        url::Url::parse(&source.addr).context("passphrase_openbao.addr is not a valid URL")?;
    // Url keeps the brackets around an IPv6 literal; is_loopback does not expect them.
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let plain_loopback = trusted_host && url.scheme() == "http" && is_loopback(host);
    if url.scheme() != "https" && !plain_loopback {
        bail!(
            "passphrase_openbao.addr must use https (plain http is allowed only for loopback, \
             and only while trusted_host is true)"
        );
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        bail!("passphrase_openbao.addr must be a bare base URL");
    }
    let rest = source
        .path
        .strip_prefix("secret/data/")
        .context("passphrase_openbao.path must start with secret/data/ (a KV v2 read path)")?;
    if rest.is_empty() {
        bail!("passphrase_openbao.path must name a secret below secret/data/");
    }
    for segment in rest.split('/') {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("passphrase_openbao.path has a segment that is empty or not allowed");
        }
    }
    if source.field.is_empty() {
        bail!("passphrase_openbao.field cannot be empty");
    }
    Ok(())
}

/// Checks that the TLS files exist, are readable, and that the key is private.
/// PEM parsing happens when the listener is built, before it binds.
pub fn validate_tls(tls: &TlsConfig) -> Result<()> {
    std::fs::File::open(&tls.cert_file)
        .with_context(|| format!("tls.cert_file {} is not readable", tls.cert_file.display()))?;
    let key = std::fs::File::open(&tls.key_file)
        .with_context(|| format!("tls.key_file {} is not readable", tls.key_file.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = key
            .metadata()
            .with_context(|| format!("stat tls.key_file {}", tls.key_file.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "tls.key_file {} has mode {mode:o} and is accessible to other users; run: chmod 600 {}",
                tls.key_file.display(),
                tls.key_file.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = key;
    Ok(())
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
    /// The last raw text that parsed, with its config. Compared by content, not
    /// mtime: a rewrite in the same timestamp tick must still take effect,
    /// because the trust flags depend on it.
    cache: Mutex<Option<(String, Arc<MemoryConfig>)>>,
}

impl MemoryConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
        }
    }

    pub fn get(&self) -> Result<Arc<MemoryConfig>> {
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("read config: {}", self.path.display()))?;
        {
            let guard = self.cache.lock().expect("config cache poisoned");
            if let Some((cached_raw, config)) = guard.as_ref() {
                if *cached_raw == raw {
                    return Ok(config.clone());
                }
            }
        }

        let config: MemoryConfig =
            serde_json::from_str(&raw).context("parse memory config JSON")?;
        config.validate()?;
        let config = Arc::new(config);

        let mut guard = self.cache.lock().expect("config cache poisoned");
        *guard = Some((raw, config.clone()));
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
            key_file: Some("/tmp/memory.key".into()),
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
            trusted_host: true,
            passphrase_openbao: None,
            tls: None,
        }
    }

    fn source(addr: &str, path: &str) -> PassphraseOpenBao {
        PassphraseOpenBao {
            addr: addr.to_string(),
            path: path.to_string(),
            field: default_passphrase_field(),
        }
    }

    #[test]
    fn openbao_source_requires_https_unless_trusted_loopback() {
        let path = "secret/data/coffer/memory";
        assert!(validate_openbao_source(&source("https://bao.example.com", path), false).is_ok());
        assert!(validate_openbao_source(&source("http://127.0.0.1:8200", path), true).is_ok());
        assert!(validate_openbao_source(&source("http://[::1]:8200", path), true).is_ok());
        assert!(validate_openbao_source(&source("http://127.0.0.1:8200", path), false).is_err());
        assert!(validate_openbao_source(&source("http://bao.internal", path), true).is_err());
        assert!(validate_openbao_source(&source("not a url", path), true).is_err());
    }

    #[test]
    fn openbao_source_path_must_be_a_plain_kv_v2_read_path() {
        let addr = "https://bao.example.com";
        for bad in [
            "coffer/memory",
            "secret/data/",
            "secret/data/../sys/policies",
            "secret/data/a//b",
            "secret/data/a?x=1",
            "secret/data/%2e%2e",
        ] {
            assert!(
                validate_openbao_source(&source(addr, bad), false).is_err(),
                "{bad} must be refused"
            );
        }
        assert!(validate_openbao_source(&source(addr, "secret/data/a/b-c_d"), false).is_ok());
    }

    #[test]
    fn openbao_source_refuses_an_empty_field() {
        let mut empty = source("https://bao.example.com", "secret/data/coffer/memory");
        empty.field = String::new();
        assert!(validate_openbao_source(&empty, false).is_err());
    }

    #[test]
    fn openbao_source_and_key_file_cannot_both_be_set() {
        let mut both = config();
        both.passphrase_openbao = Some(source(
            "https://bao.example.com",
            "secret/data/coffer/memory",
        ));
        let error = both.validate().unwrap_err().to_string();
        assert!(error.contains("both set"), "{error}");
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
    fn rejects_scan_limit_above_cap() {
        let mut config = config();
        config.limits.scan_limit = MAX_SCAN_LIMIT + 1;
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("scan_limit"), "{error}");
        config.limits.scan_limit = i64::MAX;
        assert!(config.validate().is_err());
        config.limits.scan_limit = MAX_SCAN_LIMIT;
        config.validate().unwrap();
        // The default and the shipped example value stay valid.
        config.limits = Limits::default();
        config.validate().unwrap();
    }

    #[test]
    fn listen_must_be_a_bare_address_that_serve_can_bind() {
        let mut config = config();
        config.allow_remote = true;
        config.listen = "0.0.0.0:80".to_string();
        let error = config.validate().unwrap_err().to_string();
        assert!(error.contains("not a bare IP address"), "{error}");
        config.listen = "0.0.0.0".to_string();
        config.validate().unwrap();
    }

    fn tls_fixture(mode: u32) -> (tempfile::TempDir, TlsConfig) {
        let dir = tempfile::TempDir::new().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, "not parsed here").unwrap();
        std::fs::write(&key, "not parsed here").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = mode;
        let tls = TlsConfig {
            cert_file: cert,
            key_file: key,
            require_pq_group: true,
        };
        (dir, tls)
    }

    #[test]
    fn accepts_tls_with_private_key() {
        let (_dir, tls) = tls_fixture(0o600);
        let mut config = config();
        config.tls = Some(tls);
        config.validate().unwrap();
    }

    #[test]
    fn rejects_missing_tls_cert() {
        let (_dir, mut tls) = tls_fixture(0o600);
        tls.cert_file = tls.key_file.with_file_name("missing-cert.pem");
        let mut config = config();
        config.tls = Some(tls);
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("tls.cert_file"), "{error}");
    }

    #[test]
    fn rejects_missing_tls_key() {
        let (_dir, mut tls) = tls_fixture(0o600);
        tls.key_file = tls.cert_file.with_file_name("missing-key.pem");
        let mut config = config();
        config.tls = Some(tls);
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("tls.key_file"), "{error}");
    }

    #[test]
    #[cfg(unix)]
    fn rejects_group_or_world_readable_tls_key() {
        for mode in [0o644, 0o640, 0o604] {
            let (_dir, tls) = tls_fixture(mode);
            let mut config = config();
            config.tls = Some(tls);
            let error = config.validate().unwrap_err().to_string();
            assert!(error.contains("chmod 600"), "mode {mode:o}: {error}");
        }
    }

    #[test]
    fn tls_section_rejects_unknown_fields() {
        let raw = r#"{"cert_file":"c.pem","key_file":"k.pem","bogus":true}"#;
        assert!(serde_json::from_str::<TlsConfig>(raw).is_err());
    }

    #[test]
    fn tls_require_pq_group_defaults_to_true() {
        let raw = r#"{"cert_file":"c.pem","key_file":"k.pem"}"#;
        let tls: TlsConfig = serde_json::from_str(raw).unwrap();
        assert!(tls.require_pq_group);
    }

    #[test]
    fn rejects_bad_namespace() {
        assert!(validate_namespace("ok.namespace_1").is_ok());
        assert!(validate_namespace("../etc").is_err());
        assert!(validate_namespace("").is_err());
    }
}
