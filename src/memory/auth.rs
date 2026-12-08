use super::config::{MemoryAgent, MemoryConfig};
use axum::http::{header, HeaderMap};
use sha2::{Digest, Sha512_256};
use subtle::ConstantTimeEq;

/// Hash an agent token with SHA-512/256.
///
/// Tokens are 256-bit random values, so even Grover's algorithm leaves ample
/// margin. SHA-512/256 is used instead of SHA-256 to keep a 256-bit classical
/// and 128-bit post-quantum preimage margin.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha512_256::digest(token.as_bytes()))
}

pub fn authenticate<'a>(
    config: &'a MemoryConfig,
    headers: &HeaderMap,
) -> Option<(String, &'a MemoryAgent)> {
    let authorization = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = authorization.strip_prefix("Bearer ")?;
    if token.is_empty() {
        return None;
    }
    let digest = hash_token(token);

    for (name, agent) in &config.agents {
        if constant_time_eq(&agent.token_hash, &digest) {
            return Some((name.clone(), agent));
        }
    }
    None
}

/// Authenticate a named agent for the stdio/MCP transport, where the agent
/// identity comes from the process environment rather than a header.
pub fn authenticate_named<'a>(
    config: &'a MemoryConfig,
    agent_name: &str,
    token: &str,
) -> Option<&'a MemoryAgent> {
    authenticate_digest(config, agent_name, &hash_token(token))
}

/// Like [`authenticate_named`], but compares against an already computed
/// token digest. The MCP session keeps only the digest of its startup token
/// and uses this to re-check the agent against the current config.
pub fn authenticate_digest<'a>(
    config: &'a MemoryConfig,
    agent_name: &str,
    digest: &str,
) -> Option<&'a MemoryAgent> {
    let agent = config.agents.get(agent_name)?;
    if constant_time_eq(&agent.token_hash, digest) {
        Some(agent)
    } else {
        None
    }
}

pub fn allows_namespace(agent: &MemoryAgent, namespace: &str) -> bool {
    agent.namespaces.is_empty() || agent.namespaces.iter().any(|allowed| allowed == namespace)
}

fn constant_time_eq(expected: &str, actual: &str) -> bool {
    expected.len() == actual.len() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::collections::BTreeMap;

    fn config() -> MemoryConfig {
        MemoryConfig {
            listen: "127.0.0.1".to_string(),
            port: 8301,
            db_path: "/tmp/memory.db".into(),
            key_file: Some("/tmp/memory.key".into()),
            audit_log: "/tmp/memory-audit.log".into(),
            crypto: Default::default(),
            limits: Default::default(),
            agents: BTreeMap::from([(
                "alex".to_string(),
                MemoryAgent {
                    token_hash: hash_token("agent-token"),
                    namespaces: vec!["default".to_string()],
                },
            )]),
            allow_remote: false,
            trusted_host: true,
            passphrase_openbao: None,
            tls: None,
        }
    }

    #[test]
    fn hashes_are_stable_and_32_bytes() {
        assert_eq!(hash_token("hello").len(), 64);
        assert_eq!(hash_token("hello"), hash_token("hello"));
        assert_ne!(hash_token("hello"), hash_token("world"));
    }

    #[test]
    fn accepts_valid_bearer_token() {
        let config = config();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer agent-token"),
        );
        assert_eq!(authenticate(&config, &headers).unwrap().0, "alex");
    }

    #[test]
    fn rejects_wrong_token_and_missing_header() {
        let config = config();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong"),
        );
        assert!(authenticate(&config, &headers).is_none());
        assert!(authenticate(&config, &HeaderMap::new()).is_none());
    }

    #[test]
    fn authenticates_named_agent() {
        let config = config();
        assert!(authenticate_named(&config, "alex", "agent-token").is_some());
        assert!(authenticate_named(&config, "alex", "nope").is_none());
        assert!(authenticate_named(&config, "missing", "agent-token").is_none());
    }

    #[test]
    fn authenticates_by_digest() {
        let config = config();
        assert!(authenticate_digest(&config, "alex", &hash_token("agent-token")).is_some());
        assert!(authenticate_digest(&config, "alex", &hash_token("rotated")).is_none());
        assert!(authenticate_digest(&config, "gone", &hash_token("agent-token")).is_none());
    }

    #[test]
    fn enforces_namespace_allowlist() {
        let config = config();
        let agent = config.agents.get("alex").unwrap();
        assert!(allows_namespace(agent, "default"));
        assert!(!allows_namespace(agent, "shared"));
    }
}
