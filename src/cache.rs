use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::time::Duration;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

#[derive(Clone)]
pub(crate) struct TokenCache {
    cache: Cache<CacheKey, axum::http::Response<Bytes>>,
    tracker: TaskTracker,
}

impl TokenCache {
    pub(crate) fn new(max_entries: u64, ttl: Duration, tracker: TaskTracker) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_entries)
            .time_to_live(ttl)
            .build();
        Self { cache, tracker }
    }

    pub(crate) async fn get_or_fetch<F>(
        &self,
        key: CacheKey,
        fetch: F,
    ) -> Option<(&'static str, axum::http::Response<Bytes>)>
    where
        F: Future<Output = axum::http::Response<Bytes>> + Send + 'static,
    {
        let cache = self.cache.clone();

        // Detach into TaskTracker so a mid-flight client disconnect cannot cancel an in-flight
        // single-use Kanidm refresh token rotation or trigger a duplicate upstream replay.
        let join = self.tracker.clone().spawn(
            async move {
                match cache
                    .entry(key)
                    .or_try_insert_with(async move {
                        let resp = fetch.await;
                        if resp.status() == StatusCode::OK {
                            Ok(resp)
                        } else {
                            Err(resp)
                        }
                    })
                    .await
                {
                    Ok(entry) => {
                        let status = if entry.is_fresh() { "MISS" } else { "HIT" };
                        (status, entry.into_value())
                    }
                    Err(err) => ("MISS", err.as_ref().clone()),
                }
            }
            .in_current_span(),
        );

        match join.await {
            Ok(res) => Some(res),
            Err(err) => {
                tracing::error!(error = %err, "detached refresh task failed");
                None
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey([u8; 32]);

impl CacheKey {
    pub(crate) fn new(headers: &HeaderMap, body: &str) -> Self {
        let header = |name| {
            headers
                .get(name)
                .map(HeaderValue::as_bytes)
                .unwrap_or_default()
        };
        let mut hasher = Sha256::new();
        for part in [
            header(header::ORIGIN),
            header(header::AUTHORIZATION),
            body.as_bytes(),
        ] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        Self(hasher.finalize().into())
    }
}

impl std::fmt::Display for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, ..] = self.0;
        write!(f, "{:08x}", u32::from_be_bytes([a, b, c, d]))
    }
}
