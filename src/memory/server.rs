use super::auth::{allows_namespace, authenticate};
use super::config::{validate_namespace, MemoryConfig, MemoryConfigStore};
use super::store::{ListFilter, MemoryStore, SaveInput, StoreError};
use crate::error::ApiError;
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct MemoryState {
    pub config: Arc<MemoryConfigStore>,
    pub store: Arc<MemoryStore>,
    pub audit: super::audit::AuditLog,
    pub started: Instant,
    /// True when the listener serves HTTPS with a hybrid key exchange.
    pub https: bool,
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
            https: false,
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
            "at_rest_security_bits_pq": 128,
            "transport": if state.https { "https-hybrid" } else { "http" },
            "export_kem": "mlkem768-x25519",
            "token_hash": "sha-512/256",
            "audit_chain": "sha-512",
            "note": "At-rest AES-256 retains 128-bit security under Grover. Transport is plaintext HTTP and is not post-quantum TLS; terminate TLS at a hybrid-PQ proxy. Memory exports are sealed with HPKE (X25519 + ML-KEM-768); the export KEM is a hybrid, not audited."
        }
    }))
}

/// Logs a failure with its full cause chain and returns a generic 500. The
/// error text can name paths or SQL details, so it never reaches the client.
fn internal(context: &'static str, error: &anyhow::Error) -> ApiError {
    tracing::error!(error = %format!("{error:#}"), "{context}");
    ApiError::internal()
}

/// Maps a store failure to a client-safe response. Typed refusals become
/// 409 (quota) or 400 (invalid); anything else is logged and returned as 500.
pub fn status_for_store_error(error: &anyhow::Error) -> ApiError {
    match error.downcast_ref::<StoreError>() {
        Some(StoreError::QuotaExceeded { .. }) => ApiError::conflict(error_message(error)),
        Some(StoreError::Invalid(message)) => ApiError::bad_request(message.clone()),
        None => internal("memory store operation failed", error),
    }
}

fn error_message(error: &anyhow::Error) -> String {
    error
        .downcast_ref::<StoreError>()
        .map(ToString::to_string)
        .unwrap_or_default()
}

/// Maps a JSON extractor failure to this server's error shape. The status
/// axum chose is kept (413, 415, 400 or 422). axum's own message is dropped
/// because serde quotes the offending value in it, and the value must not be
/// echoed back or logged.
fn json_rejection(rejection: JsonRejection) -> ApiError {
    let status = rejection.status();
    tracing::debug!(%status, "request body rejected");
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => ApiError::payload_too_large(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => ApiError {
            status,
            code: "unsupported_media_type",
            detail: Some("content-type must be application/json".to_string()),
        },
        _ => ApiError {
            status,
            code: "bad_request",
            detail: Some("request body is not valid JSON for this endpoint".to_string()),
        },
    }
}

/// Rejects a value whose serialized JSON exceeds `max_bytes` with 413.
pub fn check_value_size(value: &Value, max_bytes: usize) -> Result<(), ApiError> {
    let size = serde_json::to_vec(value)
        .map_err(|error| internal("serialize memory value", &error.into()))?
        .len();
    if size > max_bytes {
        return Err(ApiError::payload_too_large());
    }
    Ok(())
}

fn require_agent(
    state: &MemoryState,
    headers: &HeaderMap,
) -> Result<(Arc<MemoryConfig>, String, super::config::MemoryAgent), ApiError> {
    let config = state
        .config
        .get()
        .map_err(|error| internal("load memory config", &error))?;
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
        .map_err(|error| internal("memory list failed", &error))?;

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
    body: Result<Json<SaveInput>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(input) = body.map_err(json_rejection)?;
    let (config, agent_name, agent) = require_agent(&state, &headers)?;
    ensure_namespace(&agent, &input.namespace)?;

    check_value_size(&input.value, config.limits.max_value_bytes)?;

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
        .map_err(|error| status_for_store_error(&error))?;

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
        .map_err(|error| internal("memory get failed", &error))?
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
        .map_err(|error| internal("memory lookup for forget failed", &error))?;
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
        .map_err(|error| internal("memory forget failed", &error))?;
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

fn router(state: MemoryState) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/memories", get(list).post(save))
        .route("/v1/memories/{id}", get(get_one).delete(forget))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(state)
}

/// Binds `addr` and serves until a shutdown signal. With `tls`, every
/// connection is a TLS 1.3 session; without it, plain HTTP.
pub async fn serve(
    addr: SocketAddr,
    state: MemoryState,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    serve_listener(listener, state, tls, shutdown_signal()).await
}

/// Serves on an already-bound listener until `shutdown` resolves. Split out
/// from `serve` so tests can bind an ephemeral port.
pub async fn serve_listener(
    listener: TcpListener,
    mut state: MemoryState,
    tls: Option<Arc<rustls::ServerConfig>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    state.https = tls.is_some();
    let app = router(state);

    match tls {
        None => {
            tracing::info!(%addr, "coffer-memory listening (http)");
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown)
                .await?;
        }
        Some(config) => {
            tracing::info!(%addr, "coffer-memory listening (https, tls 1.3 hybrid)");
            serve_tls(listener, TlsAcceptor::from(config), app, shutdown).await?;
        }
    }
    Ok(())
}

/// Longest a client may take to complete the TLS handshake before it is dropped.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a client may take to send request headers. Hyper also arms this
/// before each request, so it closes idle keep-alive connections.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest graceful shutdown waits for open connections to drain.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after a failed accept so exhaustion (e.g. out of file descriptors) does not spin the CPU.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

async fn serve_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "accept failed");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                // The handshake runs in the task so a slow client cannot stall accepts.
                let acceptor = acceptor.clone();
                let service = TowerToHyperService::new(app.clone());
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                    let stream = match handshake.await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(error)) => {
                            tracing::debug!(%peer, %error, "tls handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(%peer, "tls handshake timed out");
                            return;
                        }
                    };
                    let mut builder = ConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_READ_TIMEOUT);
                    let connection = builder
                        .serve_connection_with_upgrades(TokioIo::new(stream), service)
                        .into_owned();
                    if let Err(error) = watcher.watch(connection).await {
                        tracing::debug!(%peer, %error, "connection closed with error");
                    }
                });
            }
        }
    }
    tracing::info!("coffer-memory shutting down; draining connections");
    if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
            "connections still open after drain timeout; exiting anyway"
        );
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    use serde_json::json;

    #[test]
    fn quota_refusal_maps_to_409_with_message() {
        let error = anyhow::Error::from(StoreError::QuotaExceeded { limit: 3 });
        let mapped = status_for_store_error(&error);
        assert_eq!(mapped.status, StatusCode::CONFLICT);
        assert_eq!(mapped.code, "memory_limit_reached");
        assert_eq!(
            mapped.detail.as_deref(),
            Some("memory limit reached (3 per agent)")
        );
    }

    #[test]
    fn quota_refusal_survives_added_context() {
        let error = anyhow::Error::from(StoreError::QuotaExceeded { limit: 7 }).context("save");
        let mapped = status_for_store_error(&error);
        assert_eq!(mapped.status, StatusCode::CONFLICT);
    }

    #[test]
    fn invalid_maps_to_400_with_message() {
        let error = anyhow::Error::from(StoreError::Invalid("ttl_seconds must be positive".into()));
        let mapped = status_for_store_error(&error);
        assert_eq!(mapped.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            mapped.detail.as_deref(),
            Some("ttl_seconds must be positive")
        );
    }

    #[test]
    fn other_errors_map_to_500_without_detail() {
        let error = anyhow::anyhow!("sqlite failed at /var/lib/coffer/secret.db");
        let mapped = status_for_store_error(&error);
        assert_eq!(mapped.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(mapped.code, "internal_error");
        assert!(mapped.detail.is_none());
    }

    #[test]
    fn oversized_value_maps_to_413() {
        let value = json!({ "text": "x".repeat(200) });
        let error = check_value_size(&value, 64).unwrap_err();
        assert_eq!(error.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(error.code, "payload_too_large");
    }

    #[test]
    fn value_at_limit_is_accepted() {
        let value = json!("abc");
        let size = serde_json::to_vec(&value).unwrap().len();
        assert!(check_value_size(&value, size).is_ok());
        assert!(check_value_size(&value, size - 1).is_err());
    }
}
