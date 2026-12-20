//! HTTP surface: `POST /v1/screen` and `GET /healthz`.

use std::sync::Arc;
use std::time::Instant;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::Error;
use crate::gate::Gate;
use crate::verdict::Verdict;

/// Request body of `POST /v1/screen`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenRequest {
    /// The user prompt to screen.
    pub prompt: String,
    /// Optional untrusted context (retrieved documents, tool output...).
    #[serde(default)]
    pub context: Option<String>,
}

/// Build the router. The body limit is derived from the gate's input limit.
pub fn router(gate: Arc<Gate>) -> Router {
    let body_limit = gate
        .config()
        .max_input_bytes
        .saturating_mul(2)
        .saturating_add(1024);
    Router::new()
        .route("/v1/screen", post(screen))
        .route("/healthz", get(healthz))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(gate)
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn screen(
    State(gate): State<Arc<Gate>>,
    body: Result<Json<ScreenRequest>, JsonRejection>,
) -> Result<Json<Verdict>, ApiError> {
    let Json(req) = body.map_err(|e| ApiError(e.status(), e.body_text()))?;
    let started = Instant::now();
    let s = gate
        .screen(&req.prompt, req.context.as_deref())
        .await
        .map_err(|e| match e {
            Error::InputTooLarge { .. } => ApiError(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()),
            other => ApiError(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
    // One structured audit line per decision. The prompt is never logged,
    // only the hash of its normalised form.
    tracing::info!(
        target: "promptgate::audit",
        input_sha256 = %s.input_sha256,
        action = s.verdict.action.as_str(),
        score = %format_args!("{:.3}", s.verdict.score),
        categories = %s
            .verdict
            .categories
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(","),
        prompt_bytes = req.prompt.len(),
        context_bytes = req.context.as_ref().map_or(0, String::len),
        cache_hit = s.cache_hit,
        judge = s.judge_consulted,
        latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        "decision"
    );
    Ok(Json(s.verdict))
}

/// JSON error response.
#[derive(Debug)]
pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}
