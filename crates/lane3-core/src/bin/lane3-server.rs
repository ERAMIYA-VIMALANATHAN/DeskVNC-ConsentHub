//! Separate deployable backend service for DeskVNC Lane 3:
//! multi-worker auth, mobile QR signing pages, Lane 1/2 recorder control API,
//! and Lane 4 deletion confirmation callbacks.
//!
//! Environment configuration (no hardcoded secrets):
//! - `LANE3_BIND`            (default: `0.0.0.0:8787`)
//! - `LANE3_DB_PATH`         (default: `./lane3-server.db`)
//! - `LANE3_PUBLIC_BASE_URL` (optional HTTPS base URL embedded into QR codes; never localhost)
//! - `LANE3_SERVICE_TOKEN`   (required for Lane 1/2 recorder control & Lane 4 callbacks)

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use lane3_core::{build_router, ApiState, Lane3Controller, Lane3Settings, Lane3Store};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind_raw = std::env::var("LANE3_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_string());
    let addr: SocketAddr = bind_raw.parse()?;
    let db_path = std::env::var("LANE3_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./lane3-server.db"));
    let service_token = std::env::var("LANE3_SERVICE_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if service_token.is_none() {
        tracing::warn!(
            "LANE3_SERVICE_TOKEN is unset: recorder control and Lane 4 callback endpoints will fail closed (503)"
        );
    }

    let store = Arc::new(Lane3Store::open(&db_path)?);
    let controller = Arc::new(Lane3Controller::new(store));

    if let Ok(public_url) = std::env::var("LANE3_PUBLIC_BASE_URL") {
        let trimmed = public_url.trim().to_string();
        if !trimmed.is_empty() {
            let mut settings: Lane3Settings = controller.get_settings()?;
            settings.public_qr_base_url = Some(trimmed);
            controller.save_settings(None, &settings)?;
        }
    }

    let app = build_router(ApiState {
        controller,
        service_token,
    });

    tracing::info!(%addr, db = %db_path.display(), "lane3-server listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("lane3-server shutting down");
        })
        .await?;
    Ok(())
}
