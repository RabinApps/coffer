//! Proxy mode for `coffer-memory mcp`: each tool call is forwarded to a running
//! `coffer-memory serve`, which holds the encryption key. The MCP process then
//! needs only the agent token, never the passphrase or key file.
//!
//! The agent token travels as a bearer token, so the upstream must be https,
//! or plain http to a loopback address. Redirects are not followed, and proxy
//! environment variables are ignored, so the token goes only to the address
//! the operator named.

use anyhow::{bail, Context, Result};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use reqwest::StatusCode;
use serde_json::Value;
use std::time::Duration;
use url::Url;

use super::config::is_loopback;

/// Header that tells `serve` the request came through MCP, so the audit log
/// keeps `"transport": "mcp"` for proxied calls.
pub const TRANSPORT_HEADER: &str = "x-coffer-transport";
pub const TRANSPORT_VALUE: &str = "mcp";

/// Largest response body accepted from `serve`. Searches are capped well below
/// this by the service itself.
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum UpstreamError {
    /// The service refused the agent token. The MCP session must end.
    Unauthorized,
    /// A deliberate refusal from the service. Its detail is client-facing.
    Refused(String),
    /// The service could not be reached or failed in a way it does not explain.
    Unavailable,
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("agent token refused by the memory service"),
            Self::Refused(detail) => f.write_str(detail),
            Self::Unavailable => f.write_str("memory service unavailable"),
        }
    }
}

impl std::error::Error for UpstreamError {}

/// A Cloudflare Access service token. Sent as headers so a non-browser client
/// can pass an Access policy that allows the service token.
#[derive(Clone)]
pub struct AccessToken {
    client_id: String,
    client_secret: String,
}

impl AccessToken {
    /// Both values are required. A single value is refused, so a half-set
    /// configuration cannot silently skip Access.
    pub fn new(client_id: &str, client_secret: &str) -> Result<Self> {
        if client_id.trim().is_empty() || client_secret.trim().is_empty() {
            bail!("Access service token needs both a client id and a client secret");
        }
        Ok(Self {
            client_id: client_id.trim().to_string(),
            client_secret: client_secret.trim().to_string(),
        })
    }
}

#[derive(Clone)]
pub struct Upstream {
    client: reqwest::Client,
    base: String,
    token: String,
    access: Option<AccessToken>,
}

impl Upstream {
    /// Checks the address before any token is sent to it.
    pub fn new(base: &str, token: &str) -> Result<Self> {
        Self::with_access(base, token, None)
    }

    /// As [`Upstream::new`], also sending Cloudflare Access service-token
    /// headers with every request when `access` is given.
    pub fn with_access(base: &str, token: &str, access: Option<AccessToken>) -> Result<Self> {
        let url = Url::parse(base).context("upstream is not a valid URL")?;
        // Url keeps the brackets around an IPv6 literal; is_loopback does not expect them.
        let host = url
            .host_str()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let allowed = match url.scheme() {
            "https" => true,
            "http" => is_loopback(host),
            _ => false,
        };
        if !allowed {
            bail!("upstream must use https, or http to a loopback address");
        }
        if url.query().is_some() || url.fragment().is_some() {
            bail!("upstream must be a bare base URL without a query or fragment");
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .context("build upstream HTTP client")?;
        Ok(Self {
            client,
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
            access,
        })
    }

    /// Confirms the service answers. Health needs no agent token, so this does
    /// not touch the audit log. It still carries the Access service-token
    /// headers, because an Access policy can cover every route.
    pub async fn health(&self) -> Result<()> {
        let request = self
            .with_access_headers(self.client.get(format!("{}/v1/health", self.base)))
            .bearer_auth(&self.token);
        let response = request
            .send()
            .await
            .with_context(|| format!("cannot reach the memory service at {}", self.base))?;
        if !response.status().is_success() {
            bail!(
                "memory service at {} is not healthy: HTTP {}",
                self.base,
                response.status()
            );
        }
        Ok(())
    }

    /// Asks the service which agent the token belongs to. Fails with
    /// `Unavailable` if the reply has no `agent` string.
    pub async fn whoami(&self) -> Result<String, UpstreamError> {
        let request = self.client.get(format!("{}/v1/whoami", self.base));
        let body = self.send(request).await?;
        body.get("agent")
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or(UpstreamError::Unavailable)
    }

    pub async fn save(&self, input: &Value) -> Result<Value, UpstreamError> {
        let request = self
            .client
            .post(format!("{}/v1/memories", self.base))
            .json(input);
        self.send(request).await
    }

    /// `query` holds the `/v1/memories` parameters, already validated locally.
    pub async fn list(&self, query: &[(&str, String)]) -> Result<Value, UpstreamError> {
        let request = self
            .client
            .get(format!("{}/v1/memories", self.base))
            .query(query);
        self.send(request).await
    }

    pub async fn get(&self, id: &str) -> Result<Value, UpstreamError> {
        let request = self.client.get(self.item_url(id));
        self.send(request).await
    }

    pub async fn forget(&self, id: &str) -> Result<Value, UpstreamError> {
        let request = self.client.delete(self.item_url(id));
        self.send(request).await
    }

    fn item_url(&self, id: &str) -> String {
        let encoded = utf8_percent_encode(id, NON_ALPHANUMERIC).to_string();
        format!("{}/v1/memories/{encoded}", self.base)
    }

    /// Applies the Cloudflare Access service-token headers, when configured.
    /// Health and every proxied call go through this, so an Access policy that
    /// protects all routes cannot tell them apart.
    fn with_access_headers(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.access {
            Some(access) => request
                .header("CF-Access-Client-Id", access.client_id.as_str())
                .header("CF-Access-Client-Secret", access.client_secret.as_str()),
            None => request,
        }
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<Value, UpstreamError> {
        let request = self.with_access_headers(
            request
                .bearer_auth(&self.token)
                .header(TRANSPORT_HEADER, TRANSPORT_VALUE),
        );
        let response = request
            .send()
            .await
            .map_err(|_| UpstreamError::Unavailable)?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            // Decided from the status alone, so a stalled body cannot keep the session open.
            return Err(UpstreamError::Unauthorized);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(UpstreamError::Unavailable);
        }
        // Stream with a running limit, so a body without Content-Length
        // cannot grow the buffer past the cap.
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| UpstreamError::Unavailable)?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(UpstreamError::Unavailable);
            }
            body.extend_from_slice(&chunk);
        }
        let bytes = body;

        if status.is_success() {
            return serde_json::from_slice(&bytes).map_err(|_| UpstreamError::Unavailable);
        }
        match status {
            StatusCode::UNAUTHORIZED => Err(UpstreamError::Unauthorized),
            StatusCode::NOT_FOUND => Err(UpstreamError::Refused("memory not found".to_string())),
            s if s.is_client_error() => {
                let detail = serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|body| body.get("detail").and_then(Value::as_str).map(String::from));
                Err(UpstreamError::Refused(detail.unwrap_or_else(|| {
                    "request refused by the memory service".to_string()
                })))
            }
            _ => Err(UpstreamError::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Upstream;

    #[test]
    fn loopback_upstreams_are_accepted_over_plain_http() {
        for base in [
            "http://127.0.0.1:8301",
            "http://localhost:8301",
            "http://[::1]:8301",
        ] {
            Upstream::new(base, "token").unwrap_or_else(|error| panic!("{base}: {error:#}"));
        }
    }

    #[test]
    fn remote_plain_http_upstream_is_refused() {
        assert!(Upstream::new("http://memory.example.com", "token").is_err());
        assert!(Upstream::new("http://[2001:db8::1]:8301", "token").is_err());
    }
}
