use crate::actions::{run_exec, run_http};
use crate::audit;
use crate::auth::authenticate;
use crate::config::{ActionSpec, ConfigStore};
use crate::error::ApiError;
use crate::openbao::{OpenBaoClient, TokenSource};
use crate::process::RestartError;
use crate::redact::Redactor;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::unfold;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Most `/v1/use` requests that may run an action at once. Each one can hold
/// a child process or an upstream connection for minutes, so further requests
/// are refused with 503 rather than queued without bound.
pub const MAX_CONCURRENT_USES: usize = 32;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ConfigStore>,
    pub openbao: Arc<OpenBaoClient>,
    pub action_client: reqwest::Client,
    pub started: Instant,
    /// Slots for running actions; see [`MAX_CONCURRENT_USES`].
    pub uses: Arc<Semaphore>,
    /// Supervisor for long-lived child processes.
    pub processes: Arc<crate::process::ProcessManager>,
}

impl AppState {
    /// Whether the OpenBao token may be used under the current config. A token
    /// file is read on each request, so once trust is withdrawn by a reload it
    /// must stop being used. Fails closed when the config cannot be read.
    pub fn openbao_allowed(&self, config: &crate::config::Config) -> bool {
        !self.openbao.uses_token_file() || config.trusted_host
    }

    /// `token` is resolved once at startup (see `main`), never re-read from
    /// the config file, so a config reload cannot switch the token source.
    pub fn new(config: Arc<ConfigStore>, token: TokenSource) -> anyhow::Result<Self> {
        let loaded = config.get()?;
        let openbao = OpenBaoClient::new(&loaded.openbao_addr, token)?;
        let action_client = reqwest::Client::builder()
            // Never follow redirects: an authenticated action must not be
            // bounced to an attacker-controlled origin.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let processes = Arc::new(crate::process::ProcessManager::new(
            std::env::temp_dir().join(format!("coffer-processes-{}.json", std::process::id())),
        ));
        Ok(Self {
            config,
            openbao: Arc::new(openbao),
            action_client,
            started: Instant::now(),
            uses: Arc::new(Semaphore::new(MAX_CONCURRENT_USES)),
            processes,
        })
    }
}

/// The category of a refused request. The token is never recorded, only
/// whether it was absent, malformed, or not one the broker knows.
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

/// Serializes every broker audit append. `audit::append` writes a record's body
/// and its newline as separate calls, so concurrent appends could interleave
/// into a corrupt JSON-lines log. Refusals are reachable without a token, so
/// this lock is needed on every append, not only the refusal path.
static AUDIT_APPEND: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn append_audit(config: &crate::config::Config, event: Value) -> anyhow::Result<()> {
    let _guard = AUDIT_APPEND.lock().await;
    audit::append(config, event).await
}

/// Records a 401 before it is returned, so refused requests appear in the
/// audit log. A failed write is logged but does not change the answer: the
/// request is refused either way.
async fn refuse_unauthenticated(
    config: &crate::config::Config,
    route: &'static str,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> ApiError {
    let event = json!({
        "event": "refused",
        "route": route,
        "reason": auth_reason(headers),
        "peer": peer.map(|addr| addr.to_string()),
        "http_status": StatusCode::UNAUTHORIZED.as_u16(),
        "status": "refused",
    });
    if let Err(error) = append_audit(config, event).await {
        tracing::error!(%error, "audit write failed for refused request");
    }
    ApiError::unauthorized()
}

/// The peer address of a request, when the listener recorded one. Read from
/// the `ConnectInfo` extension, so a missing value is `None`, not a rejection.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0),
        ))
    }
}

/// Returned when every action slot is in use. Nothing ran, so nothing is audited.
fn busy() -> ApiError {
    ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "busy",
        detail: Some(format!(
            "too many concurrent uses (limit {MAX_CONCURRENT_USES}); retry shortly"
        )),
        retry_after: None,
    }
}

pub async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "service": "coffer",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": state.started.elapsed().as_secs(),
    }))
}

pub async fn secrets(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, agent)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(&config, "/v1/secrets", &headers, peer.0).await);
    };

    let items: Vec<Value> = agent
        .secrets
        .iter()
        .map(|(name, spec)| {
            json!({
                "name": name,
                "description": spec.description,
                "account": spec.account,
                "aliases": spec.aliases,
                "tags": spec.tags,
                "actions": spec.actions.keys().collect::<Vec<_>>(),
            })
        })
        .collect();

    Ok(Json(json!({
        "ok": true,
        "agent": agent_name,
        "secrets": items,
    })))
}

/// Metadata only. This endpoint never reads or returns the secret value, so an
/// agent's memory can safely remember a credential reference.
pub async fn secret_meta(
    State(state): State<AppState>,
    Path(name): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((_, agent)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(&config, "/v1/secrets/{name}", &headers, peer.0).await);
    };
    let spec = agent.secrets.get(&name).ok_or_else(ApiError::not_found)?;

    Ok(Json(json!({
        "ok": true,
        "name": name,
        "description": spec.description,
        "account": spec.account,
        "aliases": spec.aliases,
        "tags": spec.tags,
        "actions": spec.actions.keys().collect::<Vec<_>>(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct UseRequest {
    pub secret: String,
    pub action: String,
    #[serde(default)]
    pub params: BTreeMap<String, Value>,
}

/// Agent-supplied names are echoed into the audit log, so cap their length.
/// One request then cannot grow the log without bound.
fn audit_field(input: &str) -> String {
    input.chars().take(128).collect()
}

/// Writes one audit event. A write failure fails the request.
async fn audit_or_fail(config: &crate::config::Config, event: Value) -> Result<(), ApiError> {
    append_audit(config, event).await.map_err(|error| {
        tracing::error!(%error, "audit write failed; request refused");
        ApiError::internal()
    })
}

pub async fn use_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
    Json(request): Json<UseRequest>,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, agent)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(&config, "/v1/use", &headers, peer.0).await);
    };
    let secret_field = audit_field(&request.secret);
    let action_field = audit_field(&request.action);

    let spec = match agent.secrets.get(&request.secret) {
        Some(spec) => spec,
        None => {
            audit_or_fail(
                &config,
                json!({
                    "event": "denied",
                    "agent": agent_name,
                    "secret": secret_field,
                    "action": action_field,
                    "reason": "not_allowed",
                    "status": "denied",
                }),
            )
            .await?;
            return Err(ApiError::forbidden("secret not allowed"));
        }
    };

    let action = match spec.actions.get(&request.action) {
        Some(action) => action,
        None => {
            audit_or_fail(
                &config,
                json!({
                    "event": "denied",
                    "agent": agent_name,
                    "secret": secret_field,
                    "action": action_field,
                    "reason": "unknown_action",
                    "status": "denied",
                }),
            )
            .await?;
            return Err(ApiError::forbidden("action not allowed"));
        }
    };

    // Take a slot only once the request is known to be allowed, and hold it
    // until the action finishes. A full pool refuses at once.
    let _slot = state.uses.clone().try_acquire_owned().map_err(|_| busy())?;

    // Record the attempt before anything runs. If it cannot be written, the
    // action does not run.
    let started = Instant::now();
    let param_keys: Vec<String> = request.params.keys().cloned().collect();
    audit_or_fail(
        &config,
        json!({
            "event": "attempt",
            "agent": agent_name,
            "secret": secret_field,
            "action": action_field,
            "param_keys": param_keys,
            "status": "started",
        }),
    )
    .await?;

    if !state.openbao_allowed(&config) {
        tracing::error!("token file in use but trusted_host is now false; refusing OpenBao read");
        return Err(ApiError::internal());
    }
    let fields = match state.openbao.read_secret(&spec.path).await {
        Ok(fields) => fields,
        Err(error) => {
            tracing::warn!(%error, "openbao read failed");
            audit_or_fail(
                &config,
                json!({
                    "event": "error",
                    "agent": agent_name,
                    "secret": secret_field,
                    "action": action_field,
                    "reason": "openbao_read",
                    "status": "error",
                }),
            )
            .await?;
            return Err(ApiError::upstream());
        }
    };
    // Only the fields this action reads are checked for length. Output is
    // still redacted for every field.
    let used = crate::actions::exposed_fields(action);
    if let Err(reason) = crate::redact::check_fields(&fields, &used) {
        tracing::warn!(%reason, "secret refused");
        audit_or_fail(
            &config,
            json!({
                "event": "error",
                "agent": agent_name,
                "secret": secret_field,
                "action": action_field,
                "reason": "secret_too_short",
                "status": "error",
            }),
        )
        .await?;
        return Err(ApiError::upstream());
    }
    let redactor = Redactor::from_fields(&fields);

    // Each outcome carries whether the value is child or upstream text. Only
    // that text goes through the redactor. Broker-generated fields (the
    // process ID, PID, and status) are built by Coffer itself and are never
    // passed to `redact_value`, so a secret value can never damage an
    // identifier the caller needs to reach the process.
    let mut started_launch_generation = None;
    let outcome = if let ActionSpec::Exec {
        long_lived: true, ..
    } = action
    {
        match state
            .processes
            .start(
                &agent_name,
                action.clone(),
                fields.clone(),
                request.params.clone(),
                agent.process_limits,
                &request.secret,
                &request.action,
            )
            .await
        {
            Ok(info) => {
                started_launch_generation = Some(info.launch_generation);
                Ok((
                    json!({
                        "process_id": info.id,
                        "pid": info.pid,
                        "status": info.status,
                    }),
                    false,
                ))
            }
            Err(error) => {
                tracing::warn!(%error, "long-lived process start failed");
                // A per-agent process limit refusal is a 409, not a generic
                // upstream error, so the agent can tell the two apart. Match on
                // the typed error rather than its display text.
                let is_process_limit = error
                    .downcast_ref::<crate::process::RestartError>()
                    .map(|e| matches!(e, crate::process::RestartError::ProcessLimitReached))
                    .unwrap_or(false);
                let kind = if is_process_limit {
                    "process_limit"
                } else {
                    "process_start"
                };
                Err(crate::actions::ActionFailure {
                    forbidden: false,
                    kind,
                })
            }
        }
    } else {
        let run = match action {
            ActionSpec::Http { .. } => {
                run_http(
                    &state.action_client,
                    action,
                    &fields,
                    &request.params,
                    &redactor,
                )
                .await
            }
            ActionSpec::Exec { .. } => run_exec(action, &fields, &request.params, &redactor).await,
        };
        run.map(|value| (value, true))
    };

    match outcome {
        Ok((mut result, redact)) => {
            if redact {
                redactor.redact_value(&mut result);
            }
            // The action has already run, so if this record cannot be written,
            // the result is withheld rather than returned unaudited. For a
            // long-lived child, stop it if the audit record cannot be written.
            let audit_outcome = audit_or_fail(
                &config,
                json!({
                    "event": "use",
                    "agent": agent_name,
                    "secret": secret_field,
                    "action": action_field,
                    "param_keys": param_keys,
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "status": "ok",
                }),
            )
            .await;
            if audit_outcome.is_err() {
                if let Some(process_id) = result.get("process_id").and_then(|value| value.as_str())
                {
                    let _ = state
                        .processes
                        .stop_if_launch_generation(
                            &agent_name,
                            process_id,
                            started_launch_generation.unwrap_or(0),
                        )
                        .await;
                }
            }
            audit_outcome?;

            Ok(Json(json!({
                "ok": true,
                "secret": request.secret,
                "action": request.action,
                "result": result,
            })))
        }
        Err(failure) => {
            audit_or_fail(
                &config,
                json!({
                    "event": if failure.forbidden { "denied" } else { "error" },
                    "agent": agent_name,
                    "secret": secret_field,
                    "action": action_field,
                    "reason": failure.kind,
                    "status": if failure.forbidden { "denied" } else { "error" },
                }),
            )
            .await?;

            if failure.forbidden {
                Err(ApiError::forbidden(failure.kind))
            } else if failure.kind == "process_limit" {
                Err(ApiError::process_limit_reached())
            } else {
                // Never relay the underlying error text: URLs can contain
                // substituted secret values.
                Err(ApiError::upstream())
            }
        }
    }
}

pub async fn process_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, _)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(&config, "/v1/processes/{id}", &headers, peer.0).await);
    };
    let info = state
        .processes
        .status(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    Ok(Json(serde_json::json!({ "ok": true, "process": info })))
}

pub async fn process_ready(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, _)) = authenticate(&config, &headers) else {
        return Err(
            refuse_unauthenticated(&config, "/v1/processes/{id}/ready", &headers, peer.0).await,
        );
    };
    let ready = state
        .processes
        .ready(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    Ok(Json(serde_json::json!({ "ok": true, "ready": ready })))
}

pub async fn process_logs(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, _)) = authenticate(&config, &headers) else {
        return Err(
            refuse_unauthenticated(&config, "/v1/processes/{id}/logs", &headers, peer.0).await,
        );
    };
    let lines = state
        .processes
        .logs(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    Ok(Json(serde_json::json!({ "ok": true, "lines": lines })))
}

pub async fn process_logs_stream(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Sse<impl futures_core::Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError>
{
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, _)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(
            &config,
            "/v1/processes/{id}/logs/stream",
            &headers,
            peer.0,
        )
        .await);
    };
    let (buffer, total, rx) = state
        .processes
        .output_stream_handles(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;

    // pending: lines queued to send; next_idx: monotonic index of next line to send.
    let initial = (buffer, total, rx, VecDeque::<String>::new(), 0usize, false);
    let stream = unfold(initial, |mut st| async move {
        let (buffer, total, rx, pending, next_idx, snapshot_done) = &mut st;
        // Drain queued lines first.
        if !pending.is_empty() {
            let line = pending.pop_front().unwrap();
            return Some((Ok(Event::default().data(line)), st));
        }
        if !*snapshot_done {
            // Snapshot current buffer and enqueue all of it.
            let (snap, total_now) = {
                let guard = buffer.lock().await;
                let snap: Vec<_> = guard.iter().cloned().collect();
                let t = total.load(std::sync::atomic::Ordering::SeqCst);
                (snap, t)
            };
            let base = total_now.saturating_sub(snap.len());
            for line in snap {
                pending.push_back(line);
            }
            *next_idx = base + pending.len();
            *snapshot_done = true;
            if !pending.is_empty() {
                let line = pending.pop_front().unwrap();
                return Some((Ok(Event::default().data(line)), st));
            }
        }
        // Wait for new lines.
        match rx.recv().await {
            Ok((idx, line)) => {
                if idx < *next_idx {
                    // Already sent; skip ahead.
                    let mut cur = (idx, line);
                    while cur.0 < *next_idx {
                        match rx.recv().await {
                            Ok(x) => cur = x,
                            Err(_) => return None,
                        }
                    }
                    *next_idx = cur.0 + 1;
                    Some((Ok(Event::default().data(cur.1)), st))
                } else {
                    *next_idx = idx + 1;
                    Some((Ok(Event::default().data(line)), st))
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                // Re-sync from buffer, sending only lines not yet sent.
                let (snap, total_now) = {
                    let guard = buffer.lock().await;
                    let snap: Vec<_> = guard.iter().cloned().collect();
                    let t = total.load(std::sync::atomic::Ordering::SeqCst);
                    (snap, t)
                };
                let base = total_now.saturating_sub(snap.len());
                let first_new = (*next_idx).saturating_sub(base);
                for (i, line) in snap.into_iter().enumerate() {
                    if i >= first_new {
                        pending.push_back(line);
                    }
                }
                if !pending.is_empty() {
                    let line = pending.pop_front().unwrap();
                    *next_idx = base + first_new + 1;
                    return Some((Ok(Event::default().data(line)), st));
                }
                // Nothing new yet; wait for the next broadcast.
                loop {
                    match rx.recv().await {
                        Ok((idx, line)) => {
                            if idx >= *next_idx {
                                *next_idx = idx + 1;
                                return Some((Ok(Event::default().data(line)), st));
                            }
                        }
                        Err(_) => return None,
                    }
                }
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => None,
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

pub async fn process_stop(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, _)) = authenticate(&config, &headers) else {
        return Err(
            refuse_unauthenticated(&config, "/v1/processes/{id}/stop", &headers, peer.0).await,
        );
    };
    state
        .processes
        .stop(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn process_restart(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let Some((agent_name, agent)) = authenticate(&config, &headers) else {
        return Err(refuse_unauthenticated(
            &config,
            "/v1/processes/{id}/restart",
            &headers,
            peer.0,
        )
        .await);
    };
    let (secret_name, action_name) = state
        .processes
        .action_identity(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    // Re-check the current policy: a removed or changed action must not
    // relaunch with the saved definition, even if the agent's token is still
    // valid.
    let saved_action = state
        .processes
        .action_spec(&agent_name, &id)
        .await
        .map_err(|_| ApiError::not_found())?;
    let current_action = agent
        .secrets
        .get(&secret_name)
        .and_then(|spec| spec.actions.get(&action_name));
    let permitted = current_action == Some(&saved_action);
    if !permitted {
        audit_or_fail(
            &config,
            json!({
                "event": "denied",
                "agent": agent_name,
                "secret": audit_field(&secret_name),
                "action": audit_field(&action_name),
                "reason": "unknown_action",
                "status": "denied",
                "route": "restart",
            }),
        )
        .await?;
        return Err(ApiError::forbidden("action not allowed"));
    }
    // Record a value-free attempt before the saved secret fields are reused.
    audit_or_fail(
        &config,
        json!({
            "event": "attempt",
            "agent": agent_name,
            "secret": audit_field(&secret_name),
            "action": audit_field(&action_name),
            "param_keys": Vec::<String>::new(),
            "status": "started",
            "route": "restart",
        }),
    )
    .await?;
    let started = Instant::now();
    match state.processes.restart(&agent_name, &id).await {
        Ok(info) => {
            let launch_generation = info.launch_generation;
            let outcome = audit_or_fail(
                &config,
                json!({
                    "event": "restart",
                    "agent": agent_name,
                    "secret": audit_field(&secret_name),
                    "action": audit_field(&action_name),
                    "duration_ms": started.elapsed().as_millis() as u64,
                    "status": "ok",
                    "route": "restart",
                }),
            )
            .await;
            if outcome.is_err() {
                // Do not leave a replacement running without an outcome record,
                // but only stop the replacement this request started.
                let _ = state
                    .processes
                    .stop_if_launch_generation(&agent_name, &id, launch_generation)
                    .await;
                outcome?;
            }
            Ok(Json(serde_json::json!({ "ok": true, "process": info })))
        }
        Err(error) => {
            let reason = error
                .downcast_ref::<RestartError>()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "restart_failed".to_string());
            let _ = audit_or_fail(
                &config,
                json!({
                    "event": "error",
                    "agent": agent_name,
                    "secret": audit_field(&secret_name),
                    "action": audit_field(&action_name),
                    "reason": reason,
                    "status": "error",
                    "route": "restart",
                }),
            )
            .await;
            if let Some(restart_error) = error.downcast_ref::<RestartError>() {
                match restart_error {
                    RestartError::BackoffNotElapsed { remaining_ms } => {
                        let seconds = remaining_ms.div_ceil(1000);
                        Err(ApiError::restart_backoff(seconds.max(1)))
                    }
                    RestartError::RestartLimitReached => Err(ApiError::restart_limit_reached()),
                    RestartError::ProcessLimitReached => Err(ApiError::process_limit_reached()),
                    RestartError::Busy | RestartError::NotExited | RestartError::Stopped => {
                        Err(ApiError::process_conflict())
                    }
                    RestartError::NotFound => Err(ApiError::not_found()),
                }
            } else {
                Err(ApiError::upstream())
            }
        }
    }
}

pub async fn renew(
    State(state): State<AppState>,
    headers: HeaderMap,
    peer: PeerAddr,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    if authenticate(&config, &headers).is_none() {
        return Err(refuse_unauthenticated(&config, "/v1/token/renew", &headers, peer.0).await);
    }
    if !state.openbao_allowed(&config) {
        return Err(ApiError::internal());
    }
    state
        .openbao
        .renew_self()
        .await
        .map_err(|_| ApiError::upstream())?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn renewal_loop(state: AppState, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;
        let config = match state.config.get() {
            Ok(config) => config,
            Err(error) => {
                tracing::error!(error = ?error, "config unreadable; skipping token renewal");
                continue;
            }
        };
        if !state.openbao_allowed(&config) {
            tracing::error!("token file in use but trusted_host is now false; skipping renewal");
            continue;
        }
        if let Err(error) = state.openbao.renew_self().await {
            tracing::warn!(%error, "broker token renewal failed");
        }
    }
}

pub async fn serve(addr: SocketAddr, state: AppState) -> anyhow::Result<()> {
    let app = Router::new()
        .route("/v1/health", get(health))
        .route("/v1/secrets", get(secrets))
        .route("/v1/secrets/{name}", get(secret_meta))
        .route("/v1/use", post(use_secret))
        .route("/v1/processes/{id}", get(process_status))
        .route("/v1/processes/{id}/ready", get(process_ready))
        .route("/v1/processes/{id}/logs", get(process_logs))
        .route("/v1/processes/{id}/logs/stream", get(process_logs_stream))
        .route("/v1/processes/{id}/stop", post(process_stop))
        .route("/v1/processes/{id}/restart", post(process_restart))
        .route("/v1/token/renew", post(renew))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "coffer listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot install Ctrl-C handler; shutdown waits for SIGTERM");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                // Do not complete on a registration error: that would shut the
                // broker down at startup.
                tracing::error!(%error, "cannot install SIGTERM handler; shutdown waits for Ctrl-C");
                std::future::pending::<()>().await;
            }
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
    use axum::http::HeaderValue;

    fn headers_with(value: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn auth_reason_names_the_refusal_category_only() {
        assert_eq!(auth_reason(&headers_with(None)), "missing");
        assert_eq!(
            auth_reason(&headers_with(Some("Basic dXNlcjpwYXNz"))),
            "malformed"
        );
        assert_eq!(auth_reason(&headers_with(Some("Bearer "))), "malformed");
        assert_eq!(auth_reason(&headers_with(Some("bearer abc"))), "malformed");
        assert_eq!(auth_reason(&headers_with(Some("Bearer abc123"))), "unknown");
    }
}
