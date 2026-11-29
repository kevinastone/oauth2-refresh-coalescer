use crate::args::Args;
use anyhow::Context;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::task::TaskTracker;
use tracing::{Instrument, Span, field};
use url::Url;

const X_TOKEN_CACHE: HeaderName = HeaderName::from_static("x-token-cache");

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

struct AppState {
    upstream_client: reqwest::Client,
    token_url: Url,
    cache: Cache<CacheKey, axum::http::Response<Bytes>>,
    tracker: TaskTracker,
}

impl AppState {
    fn new(args: &Args, tracker: TaskTracker) -> anyhow::Result<Self> {
        let mut token_url = args.upstream_url.clone();
        token_url
            .path_segments_mut()
            .map_err(|()| anyhow::anyhow!("upstream URL cannot be a base"))?
            .pop_if_empty()
            .extend(["oauth2", "token"]);

        let mut builder = reqwest::Client::builder()
            .https_only(args.upstream_url.scheme() == "https")
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(30))
            .timeout(*args.upstream_timeout);

        if let Some(ref host) = args.upstream_host {
            builder = builder.default_headers(HeaderMap::from_iter([(header::HOST, host.clone())]));
        }

        if let Some(ref certs) = args.ca_certs {
            builder = builder.tls_certs_only(certs.clone());
        }

        let cache = Cache::builder()
            .max_capacity(args.cache_max_entries)
            .time_to_live(*args.cache_ttl)
            .build();

        Ok(Self {
            upstream_client: builder.build().context("failed to build upstream client")?,
            token_url,
            cache,
            tracker,
        })
    }

    async fn forward_bypass(&self, method: Method, headers: HeaderMap, body: String) -> Response {
        let req = self.build_upstream_request(method, headers, body);
        let resp = forward_upstream(&self.upstream_client, req).await;
        ([(X_TOKEN_CACHE, "BYPASS")], resp.map(Body::from)).into_response()
    }

    async fn fetch_refresh_token(
        &self,
        headers: HeaderMap,
        body: String,
    ) -> Result<axum::http::Response<Bytes>, axum::http::Response<Bytes>> {
        let req = self.build_upstream_request(Method::POST, headers, body);
        let resp = forward_upstream(&self.upstream_client, req).await;
        if resp.status() == StatusCode::OK {
            Ok(resp)
        } else {
            Err(resp)
        }
    }

    fn build_upstream_request(
        &self,
        method: Method,
        mut headers: HeaderMap,
        body: String,
    ) -> reqwest::Request {
        for &h in HOP_BY_HOP {
            headers.remove(h);
        }
        headers.remove(header::HOST);
        headers.remove(header::ACCEPT_ENCODING);

        let mut req = reqwest::Request::new(method, self.token_url.clone());
        *req.headers_mut() = headers;
        if !body.is_empty() {
            *req.body_mut() = Some(body.into());
        }
        req
    }
}

pub fn build_router(args: &Args, tracker: TaskTracker) -> anyhow::Result<Router> {
    let state = Arc::new(AppState::new(args, tracker)?);
    let token_router = Router::new()
        .route("/oauth2/token", post(post_token).options(options_token))
        .layer(DefaultBodyLimit::max(args.max_body_bytes))
        .layer(middleware::from_fn(trace_request))
        .with_state(state);

    Ok(Router::new()
        .route("/healthz", get(async || "ok\n"))
        .merge(token_router))
}

#[tracing::instrument(
    name = "http.request",
    skip_all,
    fields(method = %req.method(), path = %req.uri().path(), key = field::Empty)
)]
async fn trace_request(req: Request, next: Next) -> Response {
    let start = Instant::now();
    let resp = next.run(req).await;
    let status = resp.status().as_u16();
    let latency_ms = start.elapsed().as_millis();
    let cache = resp
        .headers()
        .get(&X_TOKEN_CACHE)
        .and_then(|v| v.to_str().ok());
    tracing::info!(status, cache, latency_ms, "request completed");
    resp
}

async fn options_token(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    state
        .forward_bypass(Method::OPTIONS, headers, String::new())
        .await
}

async fn post_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(params): Form<BTreeMap<String, String>>,
) -> Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&params)
        .finish();

    if !is_refresh_grant(&params) {
        return state.forward_bypass(Method::POST, headers, body).await;
    }

    let key = CacheKey::new(&headers, &body);
    Span::current().record("key", field::display(key));

    // Detach into TaskTracker so a mid-flight client disconnect cannot cancel an in-flight
    // single-use Kanidm refresh token rotation or trigger a duplicate upstream replay.
    let join = state.tracker.clone().spawn(
        async move {
            match state
                .cache
                .entry(key)
                .or_try_insert_with(state.fetch_refresh_token(headers, body))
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

    let (cache_status, resp) = match join.await {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(error = %err, "detached refresh task failed");
            ("MISS", bad_gateway())
        }
    };
    ([(X_TOKEN_CACHE, cache_status)], resp.map(Body::from)).into_response()
}

#[tracing::instrument(name = "upstream.token", level = "debug", skip_all)]
async fn forward_upstream(
    client: &reqwest::Client,
    req: reqwest::Request,
) -> axum::http::Response<Bytes> {
    let mut resp = match client.execute(req).await {
        Ok(resp) => resp,
        Err(err) => {
            let err = err.without_url();
            tracing::error!(
                error = ?err,
                is_timeout = err.is_timeout(),
                is_connect = err.is_connect(),
                "upstream request failed"
            );
            return bad_gateway();
        }
    };

    let status = resp.status();
    for &h in HOP_BY_HOP {
        resp.headers_mut().remove(h);
    }
    resp.headers_mut().remove(X_TOKEN_CACHE);
    let headers = std::mem::take(resp.headers_mut());

    let Ok(body) = resp.bytes().await.map_err(|err| {
        let err = err.without_url();
        tracing::error!(
            upstream_status = status.as_u16(),
            error = ?err,
            "upstream body read failed"
        );
    }) else {
        return bad_gateway();
    };

    if status.is_server_error() {
        tracing::warn!(
            upstream_status = status.as_u16(),
            "upstream returned server error"
        );
    } else if status.is_client_error() {
        tracing::warn!(
            upstream_status = status.as_u16(),
            "upstream returned client error"
        );
    } else {
        tracing::debug!(
            upstream_status = status.as_u16(),
            "upstream response received"
        );
    }

    let mut out = axum::http::Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

fn bad_gateway() -> axum::http::Response<Bytes> {
    let mut resp = axum::http::Response::new(Bytes::from_static(b"Bad Gateway\n"));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey([u8; 32]);

impl CacheKey {
    fn new(headers: &HeaderMap, body: &str) -> Self {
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

fn is_refresh_grant(params: &BTreeMap<String, String>) -> bool {
    params
        .get("grant_type")
        .is_some_and(|g| g == "refresh_token")
        && params.get("refresh_token").is_some_and(|t| !t.is_empty())
}
