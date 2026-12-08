use crate::config::{Agent, Config};
use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Return the authenticated agent name and its configuration.
///
/// Agent tokens are compared by SHA-256 in constant time. The broker never
/// stores the plaintext token, and agents never receive an OpenBao token.
pub fn authenticate<'a>(config: &'a Config, headers: &HeaderMap) -> Option<(String, &'a Agent)> {
    let authorization = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = authorization.strip_prefix("Bearer ")?;
    if token.is_empty() {
        return None;
    }

    let digest = hash_token(token);
    for (name, agent) in &config.agents {
        if agent.token_sha256.len() == digest.len()
            && bool::from(agent.token_sha256.as_bytes().ct_eq(digest.as_bytes()))
        {
            return Some((name.clone(), agent));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::collections::BTreeMap;

    fn config_with_token(token: &str) -> Config {
        Config {
            listen: "127.0.0.1".to_string(),
            port: 8300,
            openbao_addr: "http://127.0.0.1:8200".to_string(),
            token_file: Some("/tmp/token".into()),
            audit_log: "/tmp/coffer-test-audit.log".into(),
            allow_remote: false,
            trusted_host: true,
            agents: BTreeMap::from([(
                "agent".to_string(),
                Agent {
                    token_sha256: hash_token(token),
                    secrets: BTreeMap::new(),
                    process_limits: crate::config::ProcessLimits::default(),
                },
            )]),
        }
    }

    #[test]
    fn hashes_are_stable() {
        assert_eq!(
            hash_token("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn accepts_valid_bearer_token() {
        let config = config_with_token("agent-token");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer agent-token"),
        );
        assert_eq!(authenticate(&config, &headers).unwrap().0, "agent");
    }

    #[test]
    fn rejects_wrong_token_and_missing_header() {
        let config = config_with_token("agent-token");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert!(authenticate(&config, &headers).is_none());
        assert!(authenticate(&config, &HeaderMap::new()).is_none());
    }
}
