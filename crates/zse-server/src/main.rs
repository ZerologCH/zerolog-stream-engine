#![forbid(unsafe_code)]
#![deny(clippy::all)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use zse_core::auth::os_random_bytes;
use zse_core::config::EngineConfig;
use zse_server::{build_ops_router, build_router, AppState};

fn run_healthcheck(addr: &str) -> i32 {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return 1;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET /readyz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return 1;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return 1;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        0
    } else {
        1
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--healthcheck") {
        let addr = std::env::var("ZSE_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8090".into());
        std::process::exit(run_healthcheck(&addr));
    }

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

    // Fail-closed secret policy (fixes Sonnet B5!): NEVER fall back to a hardcoded public secret!
    let secret = match std::env::var("ZSE_SIGNING_SECRET") {
        Ok(s) => {
            let bytes = s.into_bytes();
            if bytes.len() < 32 {
                return Err("ZSE_SIGNING_SECRET must be at least 32 bytes".into());
            }
            bytes
        }
        Err(_) => {
            let allow_ephemeral = std::env::var("ZSE_DEV_EPHEMERAL_SECRET")
                .map(|v| matches!(v.as_str(), "1" | "true" | "yes"))
                .unwrap_or(false);
            if !allow_ephemeral {
                return Err(
                    "ZSE_SIGNING_SECRET (>= 32 bytes) is required. Set ZSE_DEV_EPHEMERAL_SECRET=1 only for local dev."
                        .into(),
                );
            }
            tracing::warn!(
                "ZSE_DEV_EPHEMERAL_SECRET=1: generated CSPRNG 32-byte ephemeral signing secret (local dev only)"
            );
            os_random_bytes(32)
        }
    };

    let bind_addr = cfg.bind_addr;
    let ops_addr = cfg.ops_bind_addr;
    let state = AppState::new(cfg, secret);
    state.spawn_background_tasks();

    if let Some(ops_bind) = ops_addr {
        let ops_listener = TcpListener::bind(ops_bind).await?;
        let ops_app = build_ops_router(state.clone());
        let mut ops_drain_rx = state.drain_tx.subscribe();
        tracing::info!("zse-server ops/metrics listening on http://{ops_bind}");
        tokio::spawn(async move {
            let _ = axum::serve(ops_listener, ops_app)
                .with_graceful_shutdown(async move {
                    let _ = ops_drain_rx.recv().await;
                })
                .await;
        });
    }

    let app = build_router(state.clone());
    let listener = TcpListener::bind(bind_addr).await?;
    tracing::info!("zse-server listening on http://{bind_addr}");

    let drain_state = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            tracing::info!(
                "graceful shutdown initiated: /readyz -> 503, draining live connections"
            );
            drain_state.start_drain();
            tokio::time::sleep(Duration::from_secs(2)).await;
        })
        .await?;
    Ok(())
}
