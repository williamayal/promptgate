//! `promptgate-server`: HTTP front-end for the prompt firewall.
//!
//! Configuration (environment):
//! - `PROMPTGATE_ADDR` (default `0.0.0.0:8080`)
//! - `PROMPTGATE_REVIEW_THRESHOLD` / `PROMPTGATE_BLOCK_THRESHOLD` (0.4 / 0.7)
//! - `PROMPTGATE_MAX_INPUT_BYTES` (65536), `PROMPTGATE_CACHE_CAPACITY` (10000)
//! - `PROMPTGATE_FAIL_MODE` = `open` | `closed` (judge failures; default `open`)
//! - `PROMPTGATE_JUDGE_URL`, `PROMPTGATE_JUDGE_MODEL`, `PROMPTGATE_JUDGE_KEY`,
//!   `PROMPTGATE_JUDGE_TIMEOUT_MS` (optional OpenAI-compatible judge)
//! - `RUST_LOG` (default `info`)
#![forbid(unsafe_code)]

use std::str::FromStr;
use std::sync::Arc;

use promptgate::server::router;
use promptgate::{Error, FailMode, Gate, GateConfig, Judge, OpenAiJudge};
use tracing_subscriber::EnvFilter;

fn env_or<T: FromStr>(name: &str, default: T) -> Result<T, Error> {
    match std::env::var(name) {
        Ok(v) => v
            .parse()
            .map_err(|_| Error::Config(format!("{name}: cannot parse `{v}`"))),
        Err(_) => Ok(default),
    }
}

fn config_from_env() -> Result<GateConfig, Error> {
    let d = GateConfig::default();
    let fail_mode = match env_or("PROMPTGATE_FAIL_MODE", "open".to_owned())?.as_str() {
        "open" => FailMode::Open,
        "closed" => FailMode::Closed,
        other => return Err(Error::Config(format!("PROMPTGATE_FAIL_MODE: `{other}`"))),
    };
    Ok(GateConfig {
        review_threshold: env_or("PROMPTGATE_REVIEW_THRESHOLD", d.review_threshold)?,
        block_threshold: env_or("PROMPTGATE_BLOCK_THRESHOLD", d.block_threshold)?,
        max_input_bytes: env_or("PROMPTGATE_MAX_INPUT_BYTES", d.max_input_bytes)?,
        cache_capacity: env_or("PROMPTGATE_CACHE_CAPACITY", d.cache_capacity)?,
        fail_mode,
    })
}

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error(transparent)]
    Gate(#[from] Error),
    #[error("server I/O: {0}")]
    Io(#[from] std::io::Error),
}

async fn run() -> Result<(), StartupError> {
    let mut builder = Gate::builder().config(config_from_env()?);
    if let Some(judge) = OpenAiJudge::from_env()? {
        tracing::info!(
            judge = judge.name(),
            "LLM judge enabled for review verdicts"
        );
        builder = builder.judge(Arc::new(judge));
    }
    let gate = Arc::new(builder.build()?);
    let addr = env_or("PROMPTGATE_ADDR", "0.0.0.0:8080".to_owned())?;
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!(%addr, config = ?gate.config(), "promptgate listening");
    axum::serve(listener, router(gate))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

/// Resolve on Ctrl-C or (on Unix) SIGTERM, as sent by `docker stop`.
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutting down");
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(false)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            std::process::ExitCode::FAILURE
        }
    }
}
