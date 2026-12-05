use crate::actions::{run_exec, run_http};
use crate::audit;
use crate::auth::authenticate;
use crate::config::{ActionSpec, ConfigStore};
use crate::error::ApiError;
use crate::openbao::OpenBaoClient;
use crate::redact::Redactor;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ConfigStore>,
    pub openbao: Arc<OpenBaoClient>,
    pub action_client: reqwest::Client,
    pub started: Instant,
}

impl AppState {
    pub fn new(config: Arc<ConfigStore>) -> anyhow::Result<Self> {
        let loaded = config.get()?;
        let openbao = OpenBaoClient::new(&loaded.openbao_addr, loaded.token_file.clone())?;
        let action_client = reqwest::Client::builder()
            // Never follow redirects: an authenticated action must not be
            // bounced to an attacker-controlled origin.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            config,
            openbao: Arc::new(openbao),
            action_client,
            started: Instant::now(),
        })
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
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let (agent_name, agent) = authenticate(&config, &headers).ok_or_else(ApiError::unauthorized)?;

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
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let (_, agent) = authenticate(&config, &headers).ok_or_else(ApiError::unauthorized)?;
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
    audit::append(config, event).await.map_err(|error| {
        tracing::error!(%error, "audit write failed; request refused");
        ApiError::internal()
    })
}

pub async fn use_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<UseRequest>,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    let (agent_name, agent) = authenticate(&config, &headers).ok_or_else(ApiError::unauthorized)?;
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
    if let Err(reason) = crate::redact::check_fields(&fields) {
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

    let outcome = match action {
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

    match outcome {
        Ok(mut result) => {
            redactor.redact_value(&mut result);
            // The action has already run, so if this record cannot be written,
            // the result is withheld rather than returned unaudited.
            audit_or_fail(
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
            .await?;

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
            } else {
                // Never relay the underlying error text: URLs can contain
                // substituted secret values.
                Err(ApiError::upstream())
            }
        }
    }
}

pub async fn renew(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let config = state.config.get().map_err(|_| ApiError::internal())?;
    authenticate(&config, &headers).ok_or_else(ApiError::unauthorized)?;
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
        .route("/v1/token/renew", post(renew))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state);

    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "coffer listening");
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
