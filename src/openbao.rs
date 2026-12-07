use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Where Coffer's OpenBao token comes from.
///
/// `File` is a plaintext token on disk, for trusted hosts only. `Memory` is a
/// token handed to the process at startup and kept only in memory, so an
/// untrusted host never stores it.
#[derive(Clone)]
pub enum TokenSource {
    File(PathBuf),
    Memory(Arc<Zeroizing<String>>),
}

impl TokenSource {
    /// Wraps a token read at startup. Surrounding whitespace is removed.
    pub fn memory(token: &str) -> anyhow::Result<Self> {
        let token = token.trim();
        if token.is_empty() {
            bail!("OpenBao token is empty");
        }
        Ok(Self::Memory(Arc::new(Zeroizing::new(token.to_string()))))
    }

    /// Short label for logs. Never includes the token or its path.
    pub fn label(&self) -> &'static str {
        match self {
            Self::File(_) => "file",
            Self::Memory(_) => "startup",
        }
    }
}

/// Minimal OpenBao KV v2 client. It only reads secrets and renews its own
/// periodic token; it has no write or delete operations.
#[derive(Clone)]
pub struct OpenBaoClient {
    client: reqwest::Client,
    addr: String,
    token: TokenSource,
}

#[derive(Deserialize)]
struct KvResponse {
    data: KvData,
}

#[derive(Deserialize)]
struct KvData {
    data: BTreeMap<String, Value>,
}

impl OpenBaoClient {
    pub fn new(addr: &str, token: TokenSource) -> Result<Self> {
        let client = reqwest::Client::builder()
            // Never route the local OpenBao API through a proxy.
            .no_proxy()
            // The client sends the OpenBao token on every request. Following a
            // redirect could hand that token to another origin.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .context("build OpenBao HTTP client")?;
        Ok(Self {
            client,
            addr: addr.trim_end_matches('/').to_string(),
            token,
        })
    }

    async fn token(&self) -> Result<Zeroizing<String>> {
        match &self.token {
            TokenSource::File(path) => {
                let raw = Zeroizing::new(
                    tokio::fs::read_to_string(path)
                        .await
                        .with_context(|| format!("read token file: {}", path.display()))?,
                );
                Ok(Zeroizing::new(raw.trim().to_string()))
            }
            TokenSource::Memory(token) => Ok(Zeroizing::new(token.as_str().to_string())),
        }
    }

    pub async fn read_secret(&self, path: &str) -> Result<BTreeMap<String, Value>> {
        let token = self.token().await?;
        let url = format!("{}/v1/{}", self.addr, path.trim_start_matches('/'));
        let response = self
            .client
            .get(&url)
            .header("X-Vault-Token", token.as_str())
            .send()
            .await
            .context("OpenBao request failed")?;

        let status = response.status();
        if !status.is_success() {
            bail!("OpenBao returned HTTP {status}");
        }

        let body: KvResponse = response
            .json()
            .await
            .context("decode OpenBao KV response")?;
        Ok(body.data.data)
    }

    /// True when the token is read from a file on each request. A config
    /// reload can turn trust off after startup, so callers must check that.
    pub fn uses_token_file(&self) -> bool {
        matches!(self.token, TokenSource::File(_))
    }

    pub async fn renew_self(&self) -> Result<()> {
        let token = self.token().await?;
        let url = format!("{}/v1/auth/token/renew-self", self.addr);
        let response = self
            .client
            .post(&url)
            .header("X-Vault-Token", token.as_str())
            .json(&serde_json::json!({}))
            .send()
            .await
            .context("OpenBao token renewal failed")?;
        if !response.status().is_success() {
            bail!("OpenBao token renewal returned HTTP {}", response.status());
        }
        Ok(())
    }
}
