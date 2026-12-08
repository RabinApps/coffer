use super::auth::{allows_namespace, authenticate};
use super::config::{validate_namespace, MemoryConfig, MemoryConfigStore};
use super::store::{ListFilter, MemoryStore, SaveInput, StoreError};
use crate::error::ApiError;
use crate::server::PeerAddr;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use hyper_util::service::TowerToHyperService;
use rustls::NamedGroup;
use serde::Deserialize;
use serde_json::{json, Value};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

/// Longest search query written to the audit log, in characters. The same cap
/// the broker applies to agent-supplied names. Longer queries still search;
/// only the audit copy is cut short.
const AUDIT_FIELD_CHARS: usize = 128;

/// Largest `offset + limit` a list request may ask for: how many matching rows
/// one search may pass over or return. Bounds how deep a single request pages
/// into the store. It does not bound rows examined when a query matches
/// sparsely; that needs a limit inside the store.
pub const MAX_SEARCH_SCAN: usize = 10_000;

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

/// The key-exchange group a TLS connection negotiated. Added to each HTTPS
/// connection's requests after its handshake. Plain HTTP connections carry no
/// value, so their absence means the transport is not TLS.
#[derive(Clone, Copy, Debug)]
pub struct TlsGroup(pub Option<NamedGroup>);

/// Transport label for one connection: `http` without TLS, `https-hybrid` when
/// this connection negotiated X25519MLKEM768, and `https` for a classical group.
fn transport_of(tls: Option<TlsGroup>) -> &'static str {
    match tls {
        None => "http",
        Some(TlsGroup(Some(NamedGroup::X25519MLKEM768))) => "https-hybrid",
        Some(_) => "https",
    }
}

pub async fn health(
    State(state): State<MemoryState>,
    tls: Option<Extension<TlsGroup>>,
) -> Json<Value> {
    let transport = transport_of(tls.map(|Extension(group)| group));
    let transport_note = match transport {
        "http" => "Transport is plaintext HTTP and is not post-quantum TLS; terminate TLS at a hybrid-PQ proxy.",
        "https-hybrid" => "This connection negotiated TLS 1.3 with X25519MLKEM768.",
        _ => "This connection negotiated TLS 1.3 with a classical key exchange, not post-quantum.",
    };
    Json(json!({
        "ok": true,
        "service": "coffer-memory",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": state.started.elapsed().as_secs(),
        "crypto": {
            "at_rest": super::crypto::SUITE,
            "at_rest_security_bits_pq": 128,
            "transport": transport,
            "export_kem": "mlkem768-x25519",
            "token_hash": "sha-512/256",
            "audit_chain": "sha-512",
            "note": format!("At-rest AES-256 retains 128-bit security under Grover. {transport_note} Memory exports are sealed with HPKE (X25519 + ML-KEM-768); the export KEM is a hybrid, not audited.")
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
            retry_after: None,
        },
        _ => ApiError {
            status,
            code: "bad_request",
            detail: Some("request body is not valid JSON for this endpoint".to_string()),
            retry_after: None,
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

/// The category of a refused request. The token is never recorded, only
/// whether it was absent, malformed, or not one the server knows.
fn auth_reason(headers: &HeaderMap) -> &'static str {
    match headers.get(header::AUTHORIZATION) {
        None => "missing",
        Some(value) => match value
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "))
        {
            Some(token) if !token.is_empty() => "unknown",
            _ => "malformed",
        },
    }
}

/// Records a refusal (401 or 403) before it is returned. A failed write is
/// logged but does not change the answer: the request is refused either way.
async fn audit_refusal(
    state: &MemoryState,
    route: &'static str,
    reason: &'static str,
    status: StatusCode,
    agent: Option<&str>,
    peer: Option<SocketAddr>,
) {
    let event = json!({
        "event": "refused",
        "route": route,
        "reason": reason,
        "agent": agent,
        "peer": peer.map(|addr| addr.to_string()),
        "http_status": status.as_u16(),
        "status": "refused",
    });
    if let Err(error) = state.audit.append(event).await {
        tracing::error!(%error, "memory audit write failed for refused request");
    }
}

async fn require_agent(
    state: &MemoryState,
    headers: &HeaderMap,
    route: &'static str,
    peer: Option<SocketAddr>,
) -> Result<(Arc<MemoryConfig>, String, super::config::MemoryAgent), ApiError> {
    let config = state
        .config
        .get()
        .map_err(|error| internal("load memory config", &error))?;
    let found = authenticate(&config, headers).map(|(name, agent)| (name, agent.clone()));
    match found {
        Some((name, agent)) => Ok((config, name, agent)),
        None => {
            audit_refusal(
                state,
                route,
                auth_reason(headers),
                StatusCode::UNAUTHORIZED,
                None,
                peer,
            )
            .await;
            Err(ApiError::unauthorized())
        }
    }
}

/// An audit write that fails must fail the request. The action it records
/// is then refused, so nothing happens that is not in the log.
fn audit_failed(error: anyhow::Error) -> ApiError {
    tracing::error!(%error, "memory audit write failed; refusing the action");
    ApiError::internal()
}

async fn ensure_namespace(
    state: &MemoryState,
    agent_name: &str,
    agent: &super::config::MemoryAgent,
    namespace: &str,
    route: &'static str,
    peer: Option<SocketAddr>,
) -> Result<(), ApiError> {
    validate_namespace(namespace).map_err(|error| ApiError::bad_request(error.to_string()))?;
    if !allows_namespace(agent, namespace) {
        audit_refusal(
            state,
            route,
            "forbidden",
            StatusCode::FORBIDDEN,
            Some(agent_name),
            peer,
        )
        .await;
        return Err(ApiError::forbidden("namespace not allowed"));
    }
    Ok(())
}

/// Applies the default and cap to a list request's limit. The offset is passed
/// through unchanged, so HTTP and MCP return the same page. When `offset + limit`
/// exceeds [`MAX_SEARCH_SCAN`], the store returns the in-window part of the page
/// and marks it truncated. An offset at or past the window gives an empty,
/// truncated page. Returns `(limit, offset)`.
fn search_window(limit: Option<usize>, offset: Option<usize>) -> (usize, usize) {
    let limit = limit.unwrap_or(50).clamp(1, 500);
    let offset = offset.unwrap_or(0);
    (limit, offset)
}

/// Cuts an agent-supplied string to the audit cap, on a character boundary.
fn audit_field(input: &str) -> String {
    input.chars().take(AUDIT_FIELD_CHARS).collect()
}

/// Which front end made a request, for the audit log. The MCP proxy sends
/// `X-Coffer-Transport: mcp`. The header is not authenticated: it labels the
/// audit line and grants nothing, so any other value is recorded as `http`.
fn front_end_of(headers: &HeaderMap) -> &'static str {
    match headers
        .get(super::upstream::TRANSPORT_HEADER)
        .and_then(|value| value.to_str().ok())
    {
        Some(value) if value == super::upstream::TRANSPORT_VALUE => "mcp",
        _ => "http",
    }
}

/// Names the agent that owns the bearer token. The MCP proxy calls this at
/// startup to check its `--agent` label against the token. It reads identity
/// only, so it writes no audit line, and it never logs the token.
pub async fn whoami(
    State(state): State<MemoryState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let config = state
        .config
        .get()
        .map_err(|error| internal("load memory config", &error))?;
    match authenticate(&config, &headers) {
        Some((name, _)) => Ok(Json(json!({ "agent": name }))),
        None => Err(ApiError::unauthorized()),
    }
}

pub async fn list(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Query(params): Query<ListParams>,
) -> Result<Json<Value>, ApiError> {
    const ROUTE: &str = "/v1/memories";
    let peer = peer.0;
    let (_config, agent_name, agent) = require_agent(&state, &headers, ROUTE, peer).await?;

    if let Some(namespace) = &params.namespace {
        ensure_namespace(&state, &agent_name, &agent, namespace, ROUTE, peer).await?;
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

    let (limit, offset) = search_window(params.limit, params.offset);
    let filter = ListFilter {
        namespace: params.namespace.clone(),
        kind: params.kind.clone(),
        query: params.q.clone(),
        limit,
        offset,
    };
    let page = state
        .store
        .search(&agent_name, &filter)
        .map_err(|error| status_for_store_error(&error))?;
    let truncated = page.truncated;
    let memories = page.records;

    state
        .audit
        .append(json!({
            "event": "memory_list",
            "transport": front_end_of(&headers),
            "agent": agent_name,
            "namespace": params.namespace,
            "kind": params.kind,
            "query": params.q.as_deref().map(audit_field),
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
        "truncated": truncated,
    })))
}

pub async fn save(
    State(state): State<MemoryState>,
    headers: HeaderMap,
    peer: PeerAddr,
    body: Result<Json<SaveInput>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(input) = body.map_err(json_rejection)?;
    let peer = peer.0;
    let (config, agent_name, agent) = require_agent(&state, &headers, "/v1/memories", peer).await?;
    ensure_namespace(
        &state,
        &agent_name,
        &agent,
        &input.namespace,
        "/v1/memories",
        peer,
    )
    .await?;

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
            "transport": front_end_of(&headers),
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
            "transport": front_end_of(&headers),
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
    peer: PeerAddr,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_config, agent_name, agent) =
        require_agent(&state, &headers, "/v1/memories/{id}", peer.0).await?;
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
            "transport": front_end_of(&headers),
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
    peer: PeerAddr,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (_config, agent_name, agent) =
        require_agent(&state, &headers, "/v1/memories/{id}", peer.0).await?;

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
            "transport": front_end_of(&headers),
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
            "transport": front_end_of(&headers),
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
        .route("/v1/whoami", get(whoami))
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
    state: MemoryState,
    tls: Option<Arc<rustls::ServerConfig>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    let app = router(state);

    match tls {
        None => {
            tracing::info!(%addr, "coffer-memory listening (http)");
            serve_connections(listener, None, app, shutdown).await?;
        }
        Some(config) => {
            tracing::info!(%addr, "coffer-memory listening (https, tls 1.3 hybrid)");
            serve_connections(listener, Some(TlsAcceptor::from(config)), app, shutdown).await?;
        }
    }
    Ok(())
}

/// Longest a client may take to complete the TLS handshake before it is dropped.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest a client may take to send request headers, on both listeners. Hyper
/// also arms this before each request, so it closes idle keep-alive connections.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Most connections served at once on one listener. A socket accepted beyond
/// this is closed immediately, so a flood of idle sockets cannot create
/// unbounded tasks.
pub const MAX_TLS_CONNECTIONS: usize = 256;
/// Longest graceful shutdown waits for open connections to drain.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after a failed accept so exhaustion (e.g. out of file descriptors) does not spin the CPU.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
/// Longest a connection may stay open, from the start of protocol detection to
/// its close. Each connection holds one of `MAX_TLS_CONNECTIONS` permits, so
/// this bounds how long a silent socket, an idle HTTP/2 connection, or a stalled
/// request body can hold one. Clients that need longer reconnect.
const CONNECTION_MAX_LIFETIME: Duration = Duration::from_secs(60);

/// Accepts connections until `shutdown`, serving each with the hyper HTTP/1
/// builder so the header-read timeout applies on both plain and TLS listeners.
/// With `acceptor`, each socket first completes a TLS handshake.
async fn serve_connections(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    app: Router,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let graceful = GracefulShutdown::new();
    let slots = Arc::new(Semaphore::new(MAX_TLS_CONNECTIONS));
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
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    tracing::debug!(%peer, "connection cap reached; closing socket");
                    drop(stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    // Held until the connection ends, so the cap counts handshakes too.
                    let _permit = permit;
                    match acceptor {
                        // The handshake runs in the task so a slow client cannot stall accepts.
                        Some(acceptor) => {
                            let handshake =
                                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream));
                            match handshake.await {
                                Ok(Ok(tls)) => {
                                    // The group is known only after the handshake, so it is
                                    // attached per connection rather than per listener.
                                    let group = tls
                                        .get_ref()
                                        .1
                                        .negotiated_key_exchange_group()
                                        .map(|group| group.name());
                                    let service = connection_service(&app, peer, Some(TlsGroup(group)));
                                    serve_one(watcher, TokioIo::new(tls), service, peer).await;
                                }
                                Ok(Err(error)) => {
                                    tracing::debug!(%peer, %error, "tls handshake failed");
                                }
                                Err(_) => tracing::debug!(%peer, "tls handshake timed out"),
                            }
                        }
                        None => {
                            let service = connection_service(&app, peer, None);
                            serve_one(watcher, TokioIo::new(stream), service, peer).await;
                        }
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

/// The router for one connection: the peer address, plus the TLS group when the
/// connection is HTTPS.
fn connection_service(
    app: &Router,
    peer: SocketAddr,
    tls: Option<TlsGroup>,
) -> TowerToHyperService<Router> {
    let mut router = app.clone().layer(Extension(ConnectInfo(peer)));
    if let Some(group) = tls {
        router = router.layer(Extension(group));
    }
    TowerToHyperService::new(router)
}

async fn serve_one<I>(
    watcher: Watcher,
    io: TokioIo<I>,
    service: TowerToHyperService<Router>,
    peer: SocketAddr,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = ConnBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let connection = builder
        .serve_connection_with_upgrades(io, service)
        .into_owned();
    // The lifetime bound covers protocol detection, HTTP/2 idle time and body
    // stalls, which the HTTP/1 header timeout does not reach.
    match tokio::time::timeout(CONNECTION_MAX_LIFETIME, watcher.watch(connection)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::debug!(%peer, %error, "connection closed with error"),
        Err(_) => tracing::debug!(%peer, "connection exceeded its lifetime; closed"),
    }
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
    fn search_window_caps_limit_and_passes_offset_through() {
        assert_eq!(search_window(None, None), (50, 0));
        assert_eq!(search_window(Some(0), None), (1, 0));
        assert_eq!(search_window(Some(9_999), None), (500, 0));
        let (limit, offset) = search_window(Some(50), Some(usize::MAX));
        assert_eq!(limit, 50);
        assert_eq!(offset, usize::MAX);
    }

    #[test]
    fn audit_query_is_cut_to_the_broker_cap() {
        let long = "q".repeat(10_000);
        let audited = audit_field(&long);
        assert_eq!(audited.chars().count(), AUDIT_FIELD_CHARS);
        assert_eq!(audit_field("short"), "short");
        // Cuts on a character boundary rather than in the middle of a code point.
        let accented = "é".repeat(200);
        assert_eq!(audit_field(&accented).chars().count(), AUDIT_FIELD_CHARS);
    }

    #[test]
    fn refusal_reason_names_the_category_only() {
        let mut headers = HeaderMap::new();
        assert_eq!(auth_reason(&headers), "missing");
        headers.insert(header::AUTHORIZATION, "Bearer ".parse().unwrap());
        assert_eq!(auth_reason(&headers), "malformed");
        headers.insert(
            header::AUTHORIZATION,
            "Bearer s3cr3t-token".parse().unwrap(),
        );
        assert_eq!(auth_reason(&headers), "unknown");
    }

    #[test]
    fn value_at_limit_is_accepted() {
        let value = json!("abc");
        let size = serde_json::to_vec(&value).unwrap().len();
        assert!(check_value_size(&value, size).is_ok());
        assert!(check_value_size(&value, size - 1).is_err());
    }
}
