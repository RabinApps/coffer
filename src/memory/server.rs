use super::auth::{allows_namespace, authenticate};
use super::config::{validate_namespace, MemoryConfig, MemoryConfigStore};
use super::store::{ListFilter, MemoryStore, SaveInput};
use crate::error::ApiError;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct MemoryState {
    pub config: Arc<MemoryConfigStore>,
    pub store: Arc<MemoryStore>,
    pub audit: super::audit::AuditLog,
    pub started: Instant,
}

impl MemoryState {
    pub fn new(
        config: Arc<MemoryConfigStore>,
        store: Arc<MemoryStore>,
        audit: super::audit::AuditLog,
    ) -> Self {
        Self {
            config,
            store,
            audit,
            started: Instant::now(),
        }
    }
}

pub async fn health(State(state): State<MemoryState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "coffer-memory",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": state.started.elapsed().as_secs(),
        "crypto": {
            "at_rest": super::crypto::SUITE,
            "post_quantum": true,
            "token_hash": "sha-512/256",
            "audit_chain": "sha-512",
            "note": "AES-256 retains 128-bit security under Grover; suites are versioned for a future ML-KEM hybrid."
        }
    }))
}

fn require_agent(
    state: &MemoryState,
    headers: &HeaderMap,
) -> Result<(Arc<MemoryConfig>, String, super::config::MemoryAgent), ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let (name, agent) = authenticate(&config, headers).ok_or_else(ApiError::unauthorized)?;
    let agent = agent.clone();
    Ok((config, name, agent))
}

/// An audit write that fails must fail the request. The action it records
/// is then refused, so nothing happens that is not in the log.
fn audit_failed(error: anyhow::Error) -> ApiError {
    tracing::error!(%error, "memory audit write failed; refusing the action");
    ApiError::internal()
}

fn ensure_namespace(agent: &super::config::MemoryAgent, namespace: &str) -> Result<(), ApiError> {
    validate_namespace(namespace).map_err(|error| ApiError::bad_request(error.to_string()))?;
    if !allows_namespace(agent, namespace) {
        return Err(ApiError::forbidden("namespace not allowed"));
    }
    Ok(())
}

pub async fn list(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Result<Json<Value>, ApiError> {
    let (_config, agent_name, agent) = require_agent(&state, &headers)?;

    if let Some(namespace) = &params.namespace {
        ensure_namespace(&agent, namespace)?;
    } else if !agent.namespaces.is_empty() {
        return Err(ApiError::bad_request(
            "namespace is required for this agent",
        ));
    }

    if let Some(kind) = &params.kind {
        if !super::guard::KINDS.contains(&kind.as_str()) {
            return Err(ApiError::bad_request("unknown kind"));
        }
    }

    let filter = ListFilter {
        namespace: params.namespace.clone(),
        kind: params.kind.clone(),
        query: params.q.clone(),
        limit: params.limit.unwrap_or(50),
        offset: params.offset.unwrap_or(0),
    };
    let memories = state
        .store
        .list(&agent_name, &filter)
        .map_err(|_| ApiError::internal())?;

    state
        .audit
        .append(json!({
            "event": "memory_list",
            "agent": agent_name,
            "namespace": params.namespace,
            "kind": params.kind,
            "query": params.q,
            "count": memories.len(),
            "status": "ok",
        }))
        .await
        .map_err(audit_failed)?;

    Ok(Json(json!({
        "ok": true,
        "agent": agent_name,
        "count": memories.len(),
        "memories": memories,
    })))
}

pub async fn save(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    Json(input): Json<SaveInput>,
) -> Result<Json<Value>, ApiError> {
    let (config, agent_name, agent) = require_agent(&state, &headers)?;
    ensure_namespace(&agent, &input.namespace)?;

    super::guard::validate(
        &input.kind,
        &input.key,
        &input.value,
        &input.tags,
        config.limits.max_value_bytes,
    )
    .map_err(|error| ApiError::bad_request(error.to_string()))?;

    state
        .audit
        .append(json!({
            "event": "memory_save",
            "agent": agent_name,
            "namespace": input.namespace,
            "kind": input.kind,
            "key": input.key,
            "status": "attempt",
        }))
        .await
        .map_err(audit_failed)?;

    let record = state
        .store
        .save(&agent_name, &input)
        .map_err(|_| ApiError::internal())?;

    state
        .audit
        .append(json!({
            "event": "memory_save",
            "agent": agent_name,
            "id": record.id,
            "namespace": record.namespace,
            "kind": record.kind,
            "key": record.key,
            "tags": record.tags,
            "status": "ok",
        }))
        .await
        .map_err(audit_failed)?;

    Ok(Json(json!({
        "ok": true,
        "agent": agent_name,
        "memory": record,
    })))
}

pub async fn get_one(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_config, agent_name, agent) = require_agent(&state, &headers)?;
    let record = state
        .store
        .get(&agent_name, &id)
        .map_err(|_| ApiError::internal())?
        .filter(|record| allows_namespace(&agent, &record.namespace))
        .ok_or_else(ApiError::not_found)?;

    state
        .audit
        .append(json!({
            "event": "memory_get",
            "agent": agent_name,
            "id": id,
            "namespace": record.namespace,
            "key": record.key,
            "status": "ok",
        }))
        .await
        .map_err(audit_failed)?;

    Ok(Json(json!({
        "ok": true,
        "agent": agent_name,
        "memory": record,
    })))
}

pub async fn forget(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_config, agent_name, agent) = require_agent(&state, &headers)?;

    let record = state
        .store
        .get(&agent_name, &id)
        .map_err(|_| ApiError::internal())?;
    if let Some(record) = &record {
        if !allows_namespace(&agent, &record.namespace) {
            return Err(ApiError::not_found());
        }
    }
    state
        .audit
        .append(json!({
            "event": "memory_forget",
            "agent": agent_name,
            "id": id,
            "status": "attempt",
        }))
        .await
        .map_err(audit_failed)?;

    let forgotten = state
        .store
        .forget(&agent_name, &id)
        .map_err(|_| ApiError::internal())?;
    if !forgotten {
        return Err(ApiError::not_found());
    }

    state
        .audit
        .append(json!({
            "event": "memory_forget",
            "agent": agent_name,
            "id": id,
            "key": record.map(|record| record.key),
            "status": "ok",
        }))
        .await
        .map_err(audit_failed)?;

    Ok(Json(json!({
        "ok": true,
        "agent": agent_name,
        "id": id,
        "forgotten": true,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ListParams {
    pub q: Option<String>,
    pub kind: Option<String>,
    pub namespace: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

pub async fn serve(addr: SocketAddr, state: MemoryState) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/v1/health", get(health))
        .route("/v1/memories", get(list).post(save))
        .route("/v1/memories/{id}", get(get_one).delete(forget))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(state);

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "coffer-memory listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
