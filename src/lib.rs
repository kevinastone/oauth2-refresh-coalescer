use anyhow::Context;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::task::TaskTracker;

pub mod args;
pub use args::Args;

pub mod proxy;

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
        cache_ttl_secs = args.cache_ttl_secs,
        "Starting oauth2-refresh-coalescer"
    );

    let tracker = TaskTracker::new();
    let drain_timeout = args.upstream_timeout() + Duration::from_secs(2);
    let state = Arc::new(proxy::AppState::new(&args, tracker.clone())?);
    let app = proxy::build_router(state);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("HTTP server error")?;

    tracker.close();
    let _ = tokio::time::timeout(drain_timeout, tracker.wait()).await;
    Ok(())
}
