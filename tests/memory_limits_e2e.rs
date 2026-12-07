//! Public-API checks for memory limits, key file safety, and refusal status codes.

use axum::http::StatusCode;
use coffer::memory::config::{
    Limits, MemoryConfig, MAX_MEMORIES_PER_AGENT_CAP, MAX_VALUE_BYTES_CAP,
};
use coffer::memory::crypto::Cipher;
use coffer::memory::server::{check_value_size, status_for_store_error};
use coffer::memory::store::StoreError;
use serde_json::json;
use tempfile::TempDir;

#[test]
fn quota_refusal_is_conflict_for_clients() {
    let error = anyhow::Error::from(StoreError::QuotaExceeded { limit: 10 });
    let mapped = status_for_store_error(&error);
    assert_eq!(mapped.status, StatusCode::CONFLICT);
    assert_eq!(mapped.code, "memory_limit_reached");
}

#[test]
fn oversized_value_is_payload_too_large() {
    let value = json!({ "text": "x".repeat(1024) });
    let error = check_value_size(&value, 128).unwrap_err();
    assert_eq!(error.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn key_file_must_be_private_to_owner() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        Cipher::generate_key_file(&path, false).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = Cipher::load(&path)
            .err()
            .expect("world-readable key must be refused");
        assert!(error.to_string().contains("chmod 600"));
    }
}

#[test]
fn config_caps_are_enforced() {
    let mut config = MemoryConfig {
        listen: "127.0.0.1".to_string(),
        port: 8301,
        db_path: "/tmp/memory.db".into(),
        key_file: Some("/tmp/memory.key".into()),
        audit_log: "/tmp/memory-audit.log".into(),
        crypto: Default::default(),
        limits: Limits::default(),
        agents: Default::default(),
        allow_remote: false,
        trusted_host: true,
        passphrase_openbao: None,
        tls: None,
    };
    config.validate().unwrap();

    config.limits.max_value_bytes = MAX_VALUE_BYTES_CAP + 1;
    assert!(config.validate().is_err());
    config.limits.max_value_bytes = Limits::default().max_value_bytes;

    config.limits.max_memories_per_agent = MAX_MEMORIES_PER_AGENT_CAP + 1;
    assert!(config.validate().is_err());
}
