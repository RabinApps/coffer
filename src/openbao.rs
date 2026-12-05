use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// Minimal OpenBao KV v2 client. It only reads secrets and renews its own
/// periodic token; it has no write or delete operations.
#[derive(Clone)]
pub struct OpenBaoClient {
    client: reqwest::Client,
    addr: String,
    token_file: PathBuf,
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
    pub fn new(addr: &str, token_file: PathBuf) -> Result<Self> {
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
            token_file,
        })
    }

    async fn token(&self) -> Result<String> {
        let token = tokio::fs::read_to_string(&self.token_file)
            .await
            .with_context(|| format!("read token file: {}", self.token_file.display()))?;
        Ok(token.trim().to_string())
    }

    pub async fn read_secret(&self, path: &str) -> Result<BTreeMap<String, Value>> {
        let token = self.token().await?;
        let url = format!("{}/v1/{}", self.addr, path.trim_start_matches('/'));
        let response = self
            .client
            .get(&url)
            .header("X-Vault-Token", token)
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

    pub async fn renew_self(&self) -> Result<()> {
        let token = self.token().await?;
        let url = format!("{}/v1/auth/token/renew-self", self.addr);
        let response = self
            .client
            .post(&url)
            .header("X-Vault-Token", token)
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
