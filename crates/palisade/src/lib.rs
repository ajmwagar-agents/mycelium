use tracing_subscriber::fmt::time::SystemTime;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

mod util {
    pub fn error(err: String) -> std::io::Error {
        std::io::Error::other(err)
    }
}

pub fn init() {
    // Default crypto (fips)
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let fmt_layer = fmt::layer()
        .json()
        .with_timer(SystemTime)
        .with_ansi(false)
        .with_target(true)
        .with_current_span(false)
        .with_thread_ids(false)
        .with_thread_names(false);

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(fmt_layer)
        .with(env_filter) // Reads RUST_LOG from the environment when provided
        .init();
}

pub mod admin;
pub mod auth;
mod backend_activity;
mod certs;
pub mod config;
pub mod config_manager;
pub mod discovery;
pub mod dns;
pub mod docker;
pub mod failover;
mod forward;
pub mod gateway;
pub mod logging;
pub mod metrics;
mod oidc;
pub mod origin;

pub mod resolver;
pub mod route_receiver;

pub mod metrics_server {
    // src/metrics_server.rs
    use crate::metrics::metrics_endpoint;
    use hyper::{server::conn::http1, service::service_fn, Request};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    pub async fn run_metrics_server() -> anyhow::Result<()> {
        let addr = "0.0.0.0:9100";
        let listener = TcpListener::bind(addr).await?;
        tracing::info!("Prometheus metrics listening on http://{}", addr);

        loop {
            let (stream, _) = listener.accept().await?;
            tokio::task::spawn(async move {
                if let Err(err) = http1::Builder::new()
                    .serve_connection(
                        TokioIo::new(stream),
                        service_fn(|_req: Request<_>| async move { metrics_endpoint().await }),
                    )
                    .await
                {
                    tracing::error!("Metrics server error: {:?}", err);
                }
            });
        }
    }
}

/// Reload the configuration on `SIGHUP`.
///
/// A supervisor or an operator can roll a file without a control API, and a
/// broken file is refused: the running configuration stays. The reload wakes
/// the listener, which rebuilds its TLS acceptor from the new configuration.
pub fn reload_on_sighup(config: crate::config_manager::ConfigManager) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut hangup = match signal(SignalKind::hangup()) {
                Ok(hangup) => hangup,
                Err(error) => {
                    tracing::error!(%error, "cannot install the SIGHUP handler");
                    return;
                }
            };
            while hangup.recv().await.is_some() {
                match config.reload() {
                    Ok(_) => tracing::info!(
                        generation = config.generation(),
                        revision = %config.revision(),
                        "config reloaded on SIGHUP"
                    ),
                    Err(error) => {
                        tracing::error!(%error, "SIGHUP reload refused; keeping the running config")
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = config;
        }
    });
}
