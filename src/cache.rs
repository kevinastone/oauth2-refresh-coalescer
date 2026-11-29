use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponseParts, ResponseParts};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::future::Future;
use std::time::Duration;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

pub(crate) const X_TOKEN_CACHE: HeaderName = HeaderName::from_static("x-token-cache");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheStatus {
    Hit,
    Miss,
    Bypass,
}

impl From<CacheStatus> for HeaderValue {
    fn from(status: CacheStatus) -> Self {
        match status {
            CacheStatus::Hit => Self::from_static("HIT"),
            CacheStatus::Miss => Self::from_static("MISS"),
            CacheStatus::Bypass => Self::from_static("BYPASS"),
        }
    }
}

impl IntoResponseParts for CacheStatus {
    type Error = Infallible;

    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
        res.headers_mut().insert(X_TOKEN_CACHE, self.into());
        Ok(res)
    }
}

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
    ) -> Option<(CacheStatus, axum::http::Response<Bytes>)>
    where
        F: Future<Output = axum::http::Response<Bytes>> + Send + 'static,
    {
        let cache = self.cache.clone();
        let fut = async move {
            let res = cache
                .entry(key)
                .or_try_insert_with(cache_if_ok(fetch))
                .await;
            match res {
                Ok(e) if !e.is_fresh() => (CacheStatus::Hit, e.into_value()),
                Ok(e) => (CacheStatus::Miss, e.into_value()),
                Err(err) => (CacheStatus::Miss, err.as_ref().clone()),
            }
        };

        // Detach into TaskTracker so a mid-flight client disconnect cannot cancel an in-flight
        // single-use Kanidm refresh token rotation or trigger a duplicate upstream replay.
        self.tracker
            .spawn(fut.in_current_span())
            .await
            .inspect_err(|err| tracing::error!(error = %err, "detached refresh task failed"))
            .ok()
    }
}

async fn cache_if_ok<F>(
    fetch: F,
) -> Result<axum::http::Response<Bytes>, axum::http::Response<Bytes>>
where
    F: Future<Output = axum::http::Response<Bytes>>,
{
    let resp = fetch.await;
    if resp.status() == StatusCode::OK {
        Ok(resp)
    } else {
        Err(resp)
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
