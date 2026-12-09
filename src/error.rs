use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// An error returned to the agent. `detail` is always a short, safe string;
/// it must never include a secret value or a URL that contains one.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub detail: Option<String>,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            detail: None,
            retry_after: None,
        }
    }

    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            detail: Some(detail.into()),
            retry_after: None,
        }
    }

    pub fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            detail: None,
            retry_after: None,
        }
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            detail: Some(detail.into()),
            retry_after: None,
        }
    }

    /// The request body or value is larger than the configured limit.
    pub fn payload_too_large() -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            detail: None,
            retry_after: None,
        }
    }

    /// The agent has reached its memory quota (code `memory_limit_reached`).
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "memory_limit_reached",
            detail: Some(detail.into()),
            retry_after: None,
        }
    }

    pub fn restart_backoff(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "restart_backoff",
            detail: Some("restart backoff not elapsed".to_string()),
            retry_after: Some(retry_after),
        }
    }

    pub fn restart_limit_reached() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "restart_limit_reached",
            detail: Some("restart limit reached".to_string()),
            retry_after: None,
        }
    }

    /// A restart would exceed the agent's `max_processes` limit.
    pub fn process_limit_reached() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "process_limit_reached",
            detail: Some("per-agent process limit reached".to_string()),
            retry_after: None,
        }
    }

    /// A process is starting or restarting, or a restart was stopped.
    pub fn process_conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "process_conflict",
            detail: Some("process is not ready to restart".to_string()),
            retry_after: None,
        }
    }

    pub fn upstream() -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            code: "upstream_error",
            detail: None,
            retry_after: None,
        }
    }

    pub fn internal() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            detail: None,
            retry_after: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({
            "ok": false,
            "error": self.code,
            "detail": self.detail,
        });
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after {
            if let Ok(value) = axum::http::HeaderValue::from_str(&seconds.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}
