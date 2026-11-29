use anyhow::Context;
use std::future::Future;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::task::TaskTracker;

pub mod args;
pub use args::Args;

mod cache;
mod proxy;

pub async fn run(
    args: Args,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(args.listen_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {}", args.listen_addr))?;
    run_with_listener(listener, args, shutdown).await
}

pub async fn run_with_listener(
    listener: TcpListener,
    args: Args,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    tracing::info!(
        listen_addr = %listener.local_addr()?,
        upstream_url = %args.upstream_url,
        cache_ttl = %args.cache_ttl,
        "starting oauth2-refresh-coalescer"
    );

    let tracker = TaskTracker::new();
    let drain_timeout = *args.upstream_timeout + Duration::from_secs(2);
    let app = proxy::build_router(&args, tracker.clone())?;

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("HTTP server error")?;

    tracker.close();
    match tokio::time::timeout(drain_timeout, tracker.wait()).await {
        Ok(()) => tracing::info!("graceful shutdown complete"),
        Err(_) => tracing::warn!(
            remaining = tracker.len(),
            drain_timeout = %humantime::format_duration(drain_timeout),
            "graceful shutdown timed out with in-flight tasks remaining"
        ),
    }
    Ok(())
}
