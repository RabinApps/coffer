use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use url::Url;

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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_openbao_addr")]
    pub openbao_addr: String,
    pub token_file: PathBuf,
    #[serde(default)]
    pub audit_log: Option<PathBuf>,
    #[serde(default)]
    pub agents: BTreeMap<String, Agent>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub token_sha256: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSpec>,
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

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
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
    },
}

impl ActionSpec {
    fn validate(&self) -> Result<()> {
        match self {
            ActionSpec::Http {
                method,
                url,
                headers,
                timeout,
                ..
            } => {
                if !timeout.is_finite() || *timeout <= 0.0 {
                    bail!("timeout must be a positive number");
                }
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
                command, timeout, ..
            } => {
                if command.is_empty() {
                    bail!("command cannot be empty");
                }
                if *timeout <= 0.0 || !timeout.is_finite() {
                    bail!("timeout must be a positive number");
                }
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
        for (agent_name, agent) in &self.agents {
            if agent_name.is_empty() {
                bail!("agent names cannot be empty");
            }
            let hash = &agent.token_sha256;
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("agent {agent_name}: token_sha256 must be 64 hexadecimal characters");
            }
            for (secret_name, secret) in &agent.secrets {
                if secret_name.is_empty() {
                    bail!("agent {agent_name}: secret names cannot be empty");
                }
                if !secret.path.starts_with("secret/data/agents/") {
                    bail!(
                        "agent {agent_name} secret {secret_name}: path must start with secret/data/agents/"
                    );
                }
                for (action_name, action) in &secret.actions {
                    action.validate().with_context(|| {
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
    cache: Mutex<Option<(SystemTime, Arc<Config>)>>,
}

impl ConfigStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
        }
    }

    pub fn get(&self) -> Result<Arc<Config>> {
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
        let config: Config = serde_json::from_str(&raw).context("parse config JSON")?;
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

    fn valid_config() -> Config {
        let mut agents = BTreeMap::new();
        agents.insert(
            "agent".to_string(),
            Agent {
                token_sha256: "a".repeat(64),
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
            token_file: PathBuf::from("/tmp/token"),
            audit_log: None,
            agents,
        }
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
}
