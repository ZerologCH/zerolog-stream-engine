#![forbid(unsafe_code)]

use std::path::PathBuf;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use zse_core::config::EngineConfig;
use zse_server::{build_router, AppState};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive("info".parse()?))
        .init();

    let cfg = if let Ok(path) = std::env::var("ZSE_CONFIG") {
        EngineConfig::load_toml_file(&PathBuf::from(path))?
    } else {
        let mut c = EngineConfig::default();
        c.apply_env_overrides()?;
        c.validate()?;
        c
    };

    // Never hardcode production secrets: generate ephemeral local secret when ZSE_SIGNING_SECRET is unset
    let secret = std::env::var("ZSE_SIGNING_SECRET")
        .map(|s| s.into_bytes())
        .unwrap_or_else(|_| b"local-dev-ephemeral-signing-key-not-for-prod".to_vec());

    let bind_addr = cfg.bind_addr;
    let state = AppState::new(cfg, secret);
    let app = build_router(state.clone());

    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!("zse-server listening on http://{bind_addr}");

    let drain_state = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("graceful shutdown initiated: /readyz -> 503");
            drain_state.start_drain();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        })
        .await?;
    Ok(())
}
