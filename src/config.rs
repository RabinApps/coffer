use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use url::Url;

/// Same shape as the placeholder syntax `render` accepts.
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}").unwrap());

fn default_listen() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8300
}

fn default_openbao_addr() -> String {
    "http://127.0.0.1:8200".to_string()
}

fn default_method() -> String {
    "GET".to_string()
}

fn default_timeout() -> f64 {
    30.0
}

/// Longest timeout an action may request. Bounds how long one request can
/// hold a worker and keeps `Duration` conversion well inside its range.
pub const MAX_TIMEOUT_SECS: f64 = 300.0;

/// Shortest secret value that will be used. Shorter values are too easy to
/// match inside unrelated output, so they are refused rather than redacted.
pub const MIN_SECRET_LEN: usize = 4;

/// Prefix every KV path must start with.
pub const SECRET_PATH_PREFIX: &str = "secret/data/agents/";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_openbao_addr")]
    pub openbao_addr: String,
    /// Plaintext file holding Coffer's OpenBao token. Only honoured when
    /// `trusted_host` is true. On an untrusted host, pass the token at startup
    /// with `--openbao-token-stdin` instead, so it is never stored on disk.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Required. Every decision is written here, and a write failure fails
    /// the request, so an unaudited action can never run.
    pub audit_log: PathBuf,
    /// Must be true to bind a non-loopback address.
    #[serde(default)]
    pub allow_remote: bool,
    /// Coffer assumes the machine it runs on is hostile unless this is true.
    /// When false: no token file, OpenBao must be reached over https (even on
    /// loopback), and `exec` actions are refused unless the action sets
    /// `allow_on_untrusted_host`. Set true only on a machine you control.
    #[serde(default)]
    pub trusted_host: bool,
    #[serde(default)]
    pub agents: BTreeMap<String, Agent>,
}

/// True for addresses that only accept local connections.
pub fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Validates a KV v2 path. It must start with the agents prefix, and every
/// segment after it must be plain: letters, digits, `_` or `-`. That rules
/// out `.`, `..`, empty segments, percent-encoding, and query or fragment
/// characters, so a path cannot be steered to another part of OpenBao.
pub fn validate_secret_path(path: &str) -> Result<()> {
    let rest = path
        .strip_prefix(SECRET_PATH_PREFIX)
        .context("path must start with secret/data/agents/")?;
    if rest.is_empty() {
        bail!("path must name a secret below secret/data/agents/");
    }
    for segment in rest.split('/') {
        if segment.is_empty() {
            bail!("path contains an empty segment");
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            bail!("path segment {segment:?} contains characters that are not allowed");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub token_sha256: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSpec>,
    #[serde(default)]
    pub process_limits: ProcessLimits,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessLimits {
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    #[serde(default = "default_cpu_seconds")]
    pub cpu_seconds: u64,
    #[serde(default = "default_memory_bytes")]
    pub memory_bytes: u64,
    #[serde(default = "default_startup_timeout_ms")]
    pub startup_timeout_ms: u64,
}

fn default_max_processes() -> u32 {
    4
}

fn default_cpu_seconds() -> u64 {
    60
}

fn default_memory_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_startup_timeout_ms() -> u64 {
    250
}

impl Default for ProcessLimits {
    fn default() -> Self {
        Self {
            max_processes: default_max_processes(),
            cpu_seconds: default_cpu_seconds(),
            memory_bytes: default_memory_bytes(),
            startup_timeout_ms: default_startup_timeout_ms(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub path: String,
    #[serde(default)]
    pub description: String,
    /// Human/agent-facing account label (for example `alex@rabinapps.com`).
    /// This is metadata only; it is never used as the secret value.
    #[serde(default)]
    pub account: Option<String>,
    /// Stable alternative names an agent's memory may reference.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub actions: BTreeMap<String, ActionSpec>,
}

/// A config-authored, secret-sourced environment entry for `exec` actions.
///
/// The name is the environment variable name. The template is rendered from
/// secret fields only, for example `"{{value}}"` or `"{{field.FOO}}"`. The
/// broker fills these entries after `env_clear`. The rendered value becomes a
/// real environment variable in the child process and is readable through
/// `/proc` and similar mechanisms by the same user or root; Coffer only keeps
/// the raw secret out of its own logs and results.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvEntry {
    /// Environment variable name, for example `"APP_TOKEN"`.
    pub name: String,
    /// Secret-sourced template, for example `"{{value}}"`.
    pub template: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ActionSpec {
    Http {
        #[serde(default = "default_method")]
        method: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default = "default_timeout")]
        timeout: f64,
    },
    Exec {
        command: Vec<String>,
        #[serde(default)]
        stdin: Option<String>,
        #[serde(default)]
        allow_params: bool,
        #[serde(default = "default_timeout")]
        timeout: f64,
        /// Named, per-action opt-in for running this `exec` on an untrusted
        /// host. Without it, `exec` is refused unless `trusted_host` is true.
        #[serde(default)]
        allow_on_untrusted_host: bool,
        /// When true, the action launches a long-lived child process instead of
        /// running to completion. The process keeps running until stopped.
        #[serde(default)]
        long_lived: bool,
        /// Maximum number of automatic or manual restarts allowed.
        #[serde(default = "default_max_restarts")]
        max_restarts: u32,
        /// Initial backoff between restarts, in milliseconds.
        #[serde(default = "default_restart_backoff_ms")]
        restart_backoff_ms: u64,
        /// Config-authored, secret-sourced environment entries.
        ///
        /// Each entry is rendered from secret fields only and applied after
        /// `env_clear`. The rendered value becomes a real environment variable
        /// in the child and is readable through `/proc` and similar mechanisms
        /// by the same user or root; Coffer only keeps it out of its own logs
        /// and results.
        #[serde(default)]
        env: Vec<EnvEntry>,
    },
}

/// Refuses a non-loopback listen address unless `allow_remote` is set. This is
/// applied to the final bind address, so a `COFFER_LISTEN` override is checked
/// the same way as the config file.
pub fn check_listen_allowed(addr: &SocketAddr, allow_remote: bool) -> Result<()> {
    if allow_remote || addr.ip().to_canonical().is_loopback() {
        return Ok(());
    }
    bail!("listen address {addr} is not a loopback address; set allow_remote to true to bind it")
}

/// Refuses an exec action that puts a secret placeholder and an agent-chosen
/// `{{param.*}}` placeholder in the same action. The agent could then pick
/// text that lands next to the secret in argv or stdin.
fn reject_secret_with_param(arguments: &[&String]) -> Result<()> {
    let mut has_secret = false;
    let mut has_param = false;
    for text in arguments {
        for captures in PLACEHOLDER.captures_iter(text) {
            let key = &captures[1];
            if key.starts_with("param.") {
                has_param = true;
            } else if key == "value" || key == "username" || key.starts_with("field.") {
                has_secret = true;
            }
        }
    }
    if has_secret && has_param {
        bail!(
            "exec action combines a secret placeholder with a parameter placeholder; \
             an agent-chosen parameter could sit next to the secret in argv or stdin"
        );
    }
    Ok(())
}

/// Checks a configured timeout: finite, positive, and at most the maximum.
/// Validates a single exec environment variable name. Names must not be empty,
/// contain `=`, a newline, a carriage return, or NUL, and must not contain
/// placeholders. Duplicate names are checked by the caller, because that is a
/// property of the whole entry list.
fn validate_env_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("exec env entry name cannot be empty");
    }
    if name.contains('=') || name.contains('\n') || name.contains('\r') || name.contains('\0') {
        bail!("exec env entry name is malformed (may not contain '=', newline, or NUL): {name}");
    }
    if name.contains("{{") {
        bail!("exec env entry name may not contain placeholders: {name}");
    }
    Ok(())
}

/// Validates a complete exec environment entry list: every name and template,
/// plus uniqueness of names. This is the single source of truth used by both
/// configuration loading and action execution.
pub fn validate_env_entries(entries: &[EnvEntry]) -> Result<()> {
    let mut names = BTreeSet::new();
    for entry in entries {
        validate_env_name(&entry.name)?;
        if !names.insert(&entry.name) {
            bail!("exec env entry names must be unique: {}", entry.name);
        }
        if entry.template.is_empty() {
            bail!("exec env entry template cannot be empty");
        }
        for captures in PLACEHOLDER.captures_iter(&entry.template) {
            let key = &captures[1];
            if key.starts_with("param.") {
                bail!("exec env entry may not depend on a parameter: {key}");
            }
        }
    }
    Ok(())
}

fn default_max_restarts() -> u32 {
    5
}

fn default_restart_backoff_ms() -> u64 {
    1000
}

pub fn validate_timeout(timeout: f64) -> Result<()> {
    if !timeout.is_finite() || timeout <= 0.0 {
        bail!("timeout must be a positive number");
    }
    if timeout > MAX_TIMEOUT_SECS {
        bail!("timeout must be at most {MAX_TIMEOUT_SECS} seconds");
    }
    Ok(())
}

impl ActionSpec {
    fn validate(&self, trusted_host: bool) -> Result<()> {
        match self {
            ActionSpec::Http {
                method,
                url,
                headers,
                timeout,
                ..
            } => {
                validate_timeout(*timeout)?;
                reqwest::Method::from_bytes(method.as_bytes())
                    .with_context(|| format!("invalid HTTP method: {method}"))?;

                let authority = crate::render::authority_of(url)?;
                if authority.contains("{{") {
                    bail!("the URL host may not contain placeholders");
                }
                let parsed =
                    Url::parse(&crate::render::strip_placeholders(url)).context("invalid URL")?;
                if parsed.scheme() != "http" && parsed.scheme() != "https" {
                    bail!("URL must use http or https");
                }
                if parsed.host_str().is_none() {
                    bail!("URL must include a host");
                }

                for (name, value) in headers {
                    reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .with_context(|| format!("invalid header name: {name}"))?;
                    reqwest::header::HeaderValue::from_str(value)
                        .with_context(|| format!("invalid header value for {name}"))?;
                }
            }
            ActionSpec::Exec {
                command,
                stdin,
                timeout,
                allow_on_untrusted_host,
                long_lived,
                max_restarts: _,
                restart_backoff_ms: _,
                env,
                ..
            } => {
                // `exec` runs a program on the Coffer host with the secret in
                // argv or stdin, so it needs a trusted host or a named opt-in.
                if !trusted_host && !allow_on_untrusted_host {
                    bail!(
                        "exec actions run on this host; set trusted_host to true, or set \
                         allow_on_untrusted_host on this action"
                    );
                }
                let program = command.first().context("command cannot be empty")?;
                // Parameters may fill arguments, never the program itself.
                // Otherwise an agent could choose which binary runs.
                if program.contains("{{") {
                    bail!("command[0] may not contain placeholders");
                }
                if program.is_empty() {
                    bail!("command[0] cannot be empty");
                }
                let mut templates: Vec<&String> = command[1..].iter().collect();
                templates.extend(stdin.iter());
                reject_secret_with_param(&templates)?;
                validate_timeout(*timeout)?;
                if *long_lived && stdin.is_some() {
                    bail!("long_lived exec actions cannot use stdin");
                }
                // Reject when an env entry is secret-sourced while a parameter
                // placeholder appears in command or stdin.
                let mut env_has_secret = false;
                for entry in env {
                    for captures in PLACEHOLDER.captures_iter(&entry.template) {
                        let key = &captures[1];
                        if key == "value" || key == "username" || key.starts_with("field.") {
                            env_has_secret = true;
                        }
                    }
                }
                let mut cmd_has_param = false;
                for text in &templates {
                    for captures in PLACEHOLDER.captures_iter(text) {
                        if captures[1].starts_with("param.") {
                            cmd_has_param = true;
                        }
                    }
                }
                if env_has_secret && cmd_has_param {
                    bail!(
                        "exec action combines a secret-sourced env entry with a parameter \
                         placeholder in command or stdin"
                    );
                }

                // Environment entries are config-authored secret-sourced values.
                // They must not be chosen by the agent, and they must be rendered
                // from secret fields, not treated as raw environment values.
                validate_env_entries(env)?;
            }
        }
        Ok(())
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.listen.is_empty() {
            bail!("listen cannot be empty");
        }
        if self.openbao_addr.is_empty() {
            bail!("openbao_addr cannot be empty");
        }
        // The OpenBao token travels in every request. On a trusted host, plain
        // HTTP is allowed to loopback only. On an untrusted host, nothing
        // local is trusted, so https is required everywhere.
        let openbao = Url::parse(&self.openbao_addr).context("openbao_addr is not a valid URL")?;
        let host = openbao.host_str().unwrap_or_default();
        let plain_loopback = self.trusted_host && openbao.scheme() == "http" && is_loopback(host);
        if openbao.scheme() != "https" && !plain_loopback {
            if self.trusted_host {
                bail!("openbao_addr must use https (plain http is allowed only for loopback)");
            }
            bail!(
                "openbao_addr must use https while trusted_host is false; \
                 set trusted_host to true to allow plain http on loopback"
            );
        }
        if self.token_file.is_some() && !self.trusted_host {
            bail!(
                "token_file stores the OpenBao token in plaintext on this host; remove it and \
                 pass the token with --openbao-token-stdin, or set trusted_host to true"
            );
        }
        if !is_loopback(&self.listen) && !self.allow_remote {
            bail!(
                "listen {} is not a loopback address; set allow_remote to true to bind it",
                self.listen
            );
        }
        for (agent_name, agent) in &self.agents {
            if agent_name.is_empty() {
                bail!("agent names cannot be empty");
            }
            let hash = &agent.token_sha256;
            // Lowercase only: the auth check compares against lowercase hex,
            // so an uppercase digest would lock the agent out silently.
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                bail!(
                    "agent {agent_name}: token_sha256 must be 64 lowercase hexadecimal characters"
                );
            }
            for (secret_name, secret) in &agent.secrets {
                if secret_name.is_empty() {
                    bail!("agent {agent_name}: secret names cannot be empty");
                }
                validate_secret_path(&secret.path)
                    .with_context(|| format!("agent {agent_name} secret {secret_name}"))?;
                for (action_name, action) in &secret.actions {
                    action.validate(self.trusted_host).with_context(|| {
                        format!("agent {agent_name} secret {secret_name} action {action_name}")
                    })?;
                }
            }
        }
        Ok(())
    }
}

/// Loads the configuration file once and re-reads it when its mtime changes.
/// This keeps `coffer` usable while an operator adds an agent without a restart.
pub struct ConfigStore {
    path: PathBuf,
    /// The last raw text that parsed, with its config. Compared by content, not
    /// mtime: a rewrite in the same timestamp tick must still take effect,
    /// because the trust flags depend on it.
    cache: Mutex<Option<(String, Arc<Config>)>>,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
        }
    }

    pub fn get(&self) -> Result<Arc<Config>> {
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

        let config: Config = serde_json::from_str(&raw).context("parse config JSON")?;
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

    fn valid_config() -> Config {
        let mut agents = BTreeMap::new();
        agents.insert(
            "agent".to_string(),
            Agent {
                token_sha256: "a".repeat(64),
                process_limits: ProcessLimits::default(),
                secrets: BTreeMap::from([(
                    "demo".to_string(),
                    SecretSpec {
                        path: "secret/data/agents/agent/demo".to_string(),
                        description: String::new(),
                        account: None,
                        aliases: Vec::new(),
                        tags: Vec::new(),
                        actions: BTreeMap::from([(
                            "echo".to_string(),
                            ActionSpec::Exec {
                                command: vec!["/bin/echo".to_string(), "hi".to_string()],
                                stdin: None,
                                allow_params: false,
                                timeout: 30.0,
                                allow_on_untrusted_host: false,
                                long_lived: false,
                                max_restarts: 5,
                                restart_backoff_ms: 1000,
                                env: Vec::new(),
                            },
                        )]),
                    },
                )]),
            },
        );
        Config {
            listen: "127.0.0.1".to_string(),
            port: 8300,
            openbao_addr: "http://127.0.0.1:8200".to_string(),
            token_file: Some(PathBuf::from("/tmp/token")),
            audit_log: PathBuf::from("/tmp/coffer-test-audit.log"),
            allow_remote: false,
            trusted_host: true,
            agents,
        }
    }

    fn with_action(action: ActionSpec) -> Config {
        let mut config = valid_config();
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .actions
            .insert("probe".to_string(), action);
        config
    }

    fn exec(command: &[&str], timeout: f64) -> ActionSpec {
        ActionSpec::Exec {
            command: command.iter().map(|s| s.to_string()).collect(),
            stdin: None,
            allow_params: true,
            timeout,
            allow_on_untrusted_host: false,
            long_lived: false,
            max_restarts: 5,
            restart_backoff_ms: 1000,
            env: Vec::new(),
        }
    }

    #[test]
    fn rejects_placeholder_in_exec_program() {
        let config = with_action(exec(&["{{param.bin}}"], 30.0));
        assert!(config.validate().is_err());
    }

    #[test]
    fn accepts_placeholder_in_exec_argument() {
        let config = with_action(exec(&["/bin/echo", "{{param.msg}}"], 30.0));
        config.validate().unwrap();
    }

    #[test]
    fn rejects_empty_exec_program() {
        assert!(with_action(exec(&[""], 30.0)).validate().is_err());
        assert!(with_action(exec(&[], 30.0)).validate().is_err());
    }

    #[test]
    fn rejects_timeouts_out_of_range() {
        for bad in [
            0.0,
            -1.0,
            f64::NAN,
            f64::INFINITY,
            1e30,
            MAX_TIMEOUT_SECS + 1.0,
        ] {
            assert!(
                with_action(exec(&["/bin/echo"], bad)).validate().is_err(),
                "timeout {bad} should be refused"
            );
        }
        with_action(exec(&["/bin/echo"], MAX_TIMEOUT_SECS))
            .validate()
            .unwrap();
    }

    #[test]
    fn rejects_path_traversal_and_special_characters() {
        for bad in [
            "secret/data/agents/agent/../../../sys/policy",
            "secret/data/agents/agent/./demo",
            "secret/data/agents/agent//demo",
            "secret/data/agents/agent/demo?x=1",
            "secret/data/agents/agent/demo#frag",
            "secret/data/agents/agent/%2e%2e",
            "secret/data/agents/agent/de mo",
            "secret/data/agents/",
            "secret/data/agents",
        ] {
            assert!(
                validate_secret_path(bad).is_err(),
                "{bad} should be refused"
            );
        }
        validate_secret_path("secret/data/agents/agent/demo-1_x").unwrap();
    }

    #[test]
    fn rejects_uppercase_token_hash() {
        let mut config = valid_config();
        config.agents.get_mut("agent").unwrap().token_sha256 = "A".repeat(64);
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_remote_listen_without_allow_remote() {
        let mut config = valid_config();
        config.listen = "0.0.0.0".to_string();
        assert!(config.validate().is_err());
        config.allow_remote = true;
        config.validate().unwrap();
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("::1"));
        assert!(is_loopback("[::1]"));
        assert!(is_loopback("localhost"));
        assert!(!is_loopback("0.0.0.0"));
        assert!(!is_loopback("192.168.1.10"));
        assert!(!is_loopback("example.com"));
    }

    #[test]
    fn rejects_unknown_action_fields() {
        let json = r#"{"type":"http","url":"http://127.0.0.1/x","headres":{}}"#;
        assert!(serde_json::from_str::<ActionSpec>(json).is_err());
    }

    #[test]
    fn openbao_addr_requires_https_unless_trusted_loopback() {
        let mut config = valid_config();
        config.openbao_addr = "http://bao.internal:8200".to_string();
        assert!(config.validate().is_err());
        config.openbao_addr = "https://bao.internal:8200".to_string();
        config.validate().unwrap();
        config.openbao_addr = "http://127.0.0.1:8200".to_string();
        config.validate().unwrap();
        config.trusted_host = false;
        assert!(
            config.validate().is_err(),
            "loopback http needs trusted_host"
        );
    }

    #[test]
    fn untrusted_host_is_the_default_and_refuses_token_file() {
        let json = r#"{"openbao_addr":"https://bao.internal:8200","token_file":"/tmp/t","audit_log":"/tmp/a","agents":{}}"#;
        let config: Config = serde_json::from_str(json).unwrap();
        assert!(!config.trusted_host);
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("token_file"), "{error}");
    }

    #[test]
    fn untrusted_host_accepts_config_without_token_file() {
        let mut config = valid_config();
        config.trusted_host = false;
        config.token_file = None;
        config.openbao_addr = "https://bao.internal:8200".to_string();
        config.agents.get_mut("agent").unwrap().secrets.clear();
        config.validate().unwrap();
    }

    #[test]
    fn exec_refused_on_untrusted_host_unless_action_opts_in() {
        let mut config = with_action(exec(&["/bin/echo", "hi"], 30.0));
        config.trusted_host = false;
        config.token_file = None;
        config.openbao_addr = "https://bao.internal:8200".to_string();
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("allow_on_untrusted_host"), "{error}");

        let mut opted_in = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec {
            allow_on_untrusted_host,
            ..
        } = &mut opted_in
        {
            *allow_on_untrusted_host = true;
        }
        let mut config = with_action(opted_in);
        // Keep only the opted-in action: valid_config's own `echo` exec is not opted in.
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .actions
            .retain(|name, _| name == "probe");
        config.trusted_host = false;
        config.token_file = None;
        config.openbao_addr = "https://bao.internal:8200".to_string();
        config.validate().unwrap();
    }

    #[test]
    fn http_actions_allowed_on_untrusted_host() {
        let mut config = valid_config();
        config.trusted_host = false;
        config.token_file = None;
        config.openbao_addr = "https://bao.internal:8200".to_string();
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .actions = BTreeMap::from([(
            "whoami".to_string(),
            ActionSpec::Http {
                method: "GET".to_string(),
                url: "https://api.example.com/user".to_string(),
                headers: BTreeMap::new(),
                body: None,
                timeout: 30.0,
            },
        )]);
        config.validate().unwrap();
    }

    #[test]
    fn requires_audit_log() {
        let json = r#"{"token_file":"/tmp/t","agents":{}}"#;
        assert!(serde_json::from_str::<Config>(json).is_err());
    }

    #[test]
    fn accepts_valid_config() {
        valid_config().validate().unwrap();
    }

    #[test]
    fn rejects_bad_token_hash() {
        let mut config = valid_config();
        config.agents.get_mut("agent").unwrap().token_sha256 = "nope".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_secret_outside_agent_prefix() {
        let mut config = valid_config();
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .path = "secret/data/other/demo".to_string();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_placeholder_in_host() {
        let mut config = valid_config();
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .actions
            .insert(
                "http".to_string(),
                ActionSpec::Http {
                    method: "GET".to_string(),
                    url: "http://{{param.host}}/x".to_string(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout: 30.0,
                },
            );
        assert!(config.validate().is_err());
    }

    #[test]
    fn accepts_placeholder_in_path() {
        let mut config = valid_config();
        config
            .agents
            .get_mut("agent")
            .unwrap()
            .secrets
            .get_mut("demo")
            .unwrap()
            .actions
            .insert(
                "http".to_string(),
                ActionSpec::Http {
                    method: "GET".to_string(),
                    url: "http://127.0.0.1/x/{{param.id}}".to_string(),
                    headers: BTreeMap::new(),
                    body: None,
                    timeout: 30.0,
                },
            );
        config.validate().unwrap();
    }

    #[test]
    fn rejects_secret_and_param_placeholders_in_one_exec_argv() {
        let config = with_action(exec(&["/bin/echo", "{{value}}", "{{param.x}}"], 30.0));
        let error = format!("{:#}", config.validate().unwrap_err());
        assert!(error.contains("secret placeholder"), "{error}");
    }

    #[test]
    fn rejects_secret_and_param_placeholders_across_argv_and_stdin() {
        let mut action = exec(&["/bin/cat", "{{field.account}}"], 30.0);
        if let ActionSpec::Exec { stdin, .. } = &mut action {
            *stdin = Some("{{param.msg}}".to_string());
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn accepts_secret_only_or_param_only_exec_actions() {
        with_action(exec(&["/bin/echo", "{{value}}"], 30.0))
            .validate()
            .unwrap();
        with_action(exec(&["/bin/echo", "{{param.x}}"], 30.0))
            .validate()
            .unwrap();
    }

    #[test]
    fn rejects_empty_exec_env_entry_name() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: String::new(),
                template: "{{value}}".to_string(),
            }];
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn rejects_placeholder_exec_env_entry_name() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "{{value}}".to_string(),
                template: "{{value}}".to_string(),
            }];
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn rejects_empty_exec_env_entry_template() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: String::new(),
            }];
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn rejects_param_placeholder_in_exec_env_entry_template() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{param.x}}".to_string(),
            }];
        }
        let error = format!("{:#}", with_action(action).validate().unwrap_err());
        assert!(error.contains("parameter"), "{error}");
    }

    #[test]
    fn accepts_valid_exec_env_entry() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{value}}".to_string(),
            }];
        }
        with_action(action).validate().unwrap();
    }

    #[test]
    fn rejects_secret_env_with_param_in_argv() {
        // A parameter can never render next to a secret-sourced env entry: the
        // two channels would meet in the same child process.
        let mut action = exec(&["/bin/sh", "-c", "{{param.x}}"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{value}}".to_string(),
            }];
        }
        let error = format!("{:#}", with_action(action).validate().unwrap_err());
        assert!(error.contains("secret-sourced env entry"), "{error}");
    }

    #[test]
    fn rejects_secret_env_with_param_in_stdin() {
        let mut action = exec(&["/bin/cat"], 30.0);
        if let ActionSpec::Exec { stdin, env, .. } = &mut action {
            *stdin = Some("{{param.x}}".to_string());
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{field.token}}".to_string(),
            }];
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn accepts_secret_env_with_secret_only_argv() {
        // Args that read only the secret are fine: no agent-chosen text is
        // involved, so no parameter can be steered next to the secret.
        let mut action = exec(&["/bin/echo", "{{value}}"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{value}}".to_string(),
            }];
        }
        with_action(action).validate().unwrap();
    }

    #[test]
    fn accepts_param_argv_with_non_secret_env() {
        let mut action = exec(&["/bin/echo", "{{param.x}}"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![EnvEntry {
                name: "APP_MODE".to_string(),
                template: "literal".to_string(),
            }];
        }
        with_action(action).validate().unwrap();
    }

    #[test]
    fn rejects_duplicate_exec_env_entry_names() {
        let mut action = exec(&["/bin/echo", "hi"], 30.0);
        if let ActionSpec::Exec { env, .. } = &mut action {
            *env = vec![
                EnvEntry {
                    name: "APP_TOKEN".to_string(),
                    template: "{{value}}".to_string(),
                },
                EnvEntry {
                    name: "APP_TOKEN".to_string(),
                    template: "{{field.other}}".to_string(),
                },
            ];
        }
        assert!(with_action(action).validate().is_err());
    }

    #[test]
    fn rejects_malformed_exec_env_entry_name() {
        for name in ["APP=TOKEN", "APP\nTOKEN", "APP\rTOKEN", "APP\0TOKEN"] {
            let mut action = exec(&["/bin/echo", "hi"], 30.0);
            if let ActionSpec::Exec { env, .. } = &mut action {
                *env = vec![EnvEntry {
                    name: name.to_string(),
                    template: "{{value}}".to_string(),
                }];
            }
            assert!(
                with_action(action).validate().is_err(),
                "name {name:?} should be rejected"
            );
        }
    }

    #[test]
    fn check_listen_allowed_refuses_non_loopback_without_allow_remote() {
        let any: SocketAddr = "0.0.0.0:8300".parse().unwrap();
        assert!(check_listen_allowed(&any, false).is_err());
        check_listen_allowed(&any, true).unwrap();
        let loopback: SocketAddr = "127.0.0.1:8300".parse().unwrap();
        check_listen_allowed(&loopback, false).unwrap();
        let v6_loopback: SocketAddr = "[::1]:8300".parse().unwrap();
        check_listen_allowed(&v6_loopback, false).unwrap();
    }
}
