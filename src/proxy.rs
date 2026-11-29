use crate::args::Args;
use anyhow::Context;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Form, Router};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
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

pub struct AppState {
    upstream_client: reqwest::Client,
    token_url: Url,
    upstream_host: Option<HeaderValue>,
    max_body_bytes: usize,
    cache: Cache<CacheKey, axum::http::Response<Bytes>>,
    tracker: TaskTracker,
}

impl AppState {
    pub fn new(args: &Args, tracker: TaskTracker) -> anyhow::Result<Self> {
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
            upstream_host: args.upstream_host.clone(),
            max_body_bytes: args.max_body_bytes,
            cache,
            tracker,
        })
    }

    async fn forward_bypass(&self, method: Method, headers: HeaderMap, body: String) -> Response {
        let req = self.build_upstream_request(method, headers, body);
        let resp = forward_upstream(&self.upstream_client, req).await;
        finish_response(resp, "BYPASS")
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

        if let Some(ref host) = self.upstream_host {
            headers.insert(header::HOST, host.clone());
        }

        let mut req = reqwest::Request::new(method, self.token_url.clone());
        *req.headers_mut() = headers;
        if !body.is_empty() {
            *req.body_mut() = Some(body.into());
        }
        req
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.max_body_bytes;
    Router::new()
        .route(
            "/healthz",
            get(|| async { ([(header::CONTENT_TYPE, "text/plain")], "ok\n") }),
        )
        .route("/oauth2/token", post(post_token).options(options_token))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

#[tracing::instrument(
    name = "oauth2.token",
    skip_all,
    fields(method = "OPTIONS", cache = field::Empty, status = field::Empty)
)]
async fn options_token(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    state
        .forward_bypass(Method::OPTIONS, headers, String::new())
        .await
}

#[tracing::instrument(
    name = "oauth2.token",
    skip_all,
    fields(method = "POST", key = field::Empty, cache = field::Empty, status = field::Empty)
)]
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

    let (cache_status, resp) = join.await.unwrap_or_else(|_| ("MISS", bad_gateway()));
    finish_response(resp, cache_status)
}

#[tracing::instrument(name = "upstream.token", skip_all, fields(status = field::Empty))]
async fn forward_upstream(
    client: &reqwest::Client,
    req: reqwest::Request,
) -> axum::http::Response<Bytes> {
    let mut resp = match client.execute(req).await {
        Ok(resp) => resp,
        Err(err) => {
            tracing::error!(error = %err.without_url(), "Upstream request failed");
            return bad_gateway();
        }
    };

    let status = resp.status();
    Span::current().record("status", status.as_u16());
    for &h in HOP_BY_HOP {
        resp.headers_mut().remove(h);
    }
    resp.headers_mut().remove(X_TOKEN_CACHE);
    let headers = std::mem::take(resp.headers_mut());

    let Ok(body) = resp.bytes().await.map_err(|err| {
        tracing::error!(error = %err.without_url(), "Upstream body read failed");
    }) else {
        return bad_gateway();
    };

    let mut out = axum::http::Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

fn finish_response(mut resp: axum::http::Response<Bytes>, cache_status: &'static str) -> Response {
    let span = Span::current();
    span.record("cache", cache_status);
    span.record("status", resp.status().as_u16());
    resp.headers_mut()
        .insert(X_TOKEN_CACHE, HeaderValue::from_static(cache_status));
    resp.map(Body::from)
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
