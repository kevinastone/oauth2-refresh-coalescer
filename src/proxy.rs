use crate::args::Args;
use crate::cache::{CacheKey, CacheStatus, TokenCache, X_TOKEN_CACHE};
use anyhow::Context;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::task::TaskTracker;
use tracing::{Span, field};
use url::Url;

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

#[derive(Clone)]
struct TokenProxy {
    client: reqwest::Client,
    token_url: Arc<Url>,
    cache: TokenCache,
}

impl TokenProxy {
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

        Ok(Self {
            client: builder.build().context("failed to build upstream client")?,
            token_url: Arc::new(token_url),
            cache: TokenCache::new(args.cache_max_entries, *args.cache_ttl, tracker),
        })
    }

    async fn forward_bypass(&self, method: Method, headers: HeaderMap, body: String) -> Response {
        let resp = self.forward_upstream(method, headers, body).await;
        (CacheStatus::Bypass, resp.map(Body::from)).into_response()
    }

    async fn coalesce_refresh(&self, headers: HeaderMap, body: String) -> Response {
        let key = CacheKey::new(&headers, &body);
        Span::current().record("key", field::display(key));

        let proxy = self.clone();
        let (cache_status, resp) = self
            .cache
            .get_or_fetch(key, async move {
                proxy.forward_upstream(Method::POST, headers, body).await
            })
            .await
            .unwrap_or_else(|| (CacheStatus::Miss, bad_gateway()));

        (cache_status, resp.map(Body::from)).into_response()
    }

    #[tracing::instrument(name = "upstream.token", level = "debug", skip_all)]
    async fn forward_upstream(
        &self,
        method: Method,
        headers: HeaderMap,
        body: String,
    ) -> axum::http::Response<Bytes> {
        let req = self.build_upstream_request(method, headers, body);
        let mut resp = match self.client.execute(req).await {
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
        strip_hop_by_hop(resp.headers_mut());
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

    fn build_upstream_request(
        &self,
        method: Method,
        mut headers: HeaderMap,
        body: String,
    ) -> reqwest::Request {
        strip_hop_by_hop(&mut headers);
        headers.remove(header::HOST);
        headers.remove(header::ACCEPT_ENCODING);

        let mut req = reqwest::Request::new(method, self.token_url.as_ref().clone());
        *req.headers_mut() = headers;
        if !body.is_empty() {
            *req.body_mut() = Some(body.into());
        }
        req
    }
}

pub fn build_router(args: &Args, tracker: TaskTracker) -> anyhow::Result<Router> {
    let proxy = TokenProxy::new(args, tracker)?;
    let token_router = Router::new()
        .route("/oauth2/token", post(post_token).options(options_token))
        .layer(DefaultBodyLimit::max(args.max_body_bytes))
        .layer(middleware::from_fn(trace_request))
        .with_state(proxy);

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

async fn options_token(State(proxy): State<TokenProxy>, headers: HeaderMap) -> Response {
    proxy
        .forward_bypass(Method::OPTIONS, headers, String::new())
        .await
}

async fn post_token(
    State(proxy): State<TokenProxy>,
    headers: HeaderMap,
    Form(params): Form<BTreeMap<String, String>>,
) -> Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&params)
        .finish();

    if is_refresh_grant(&params) {
        proxy.coalesce_refresh(headers, body).await
    } else {
        proxy.forward_bypass(Method::POST, headers, body).await
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    if let Some(val) = headers.remove(header::CONNECTION) {
        for name in val.to_str().unwrap_or_default().split(',') {
            headers.remove(name.trim());
        }
    }
    for &name in HOP_BY_HOP {
        headers.remove(name);
    }
}

fn bad_gateway() -> axum::http::Response<Bytes> {
    let mut resp = axum::http::Response::new(Bytes::from_static(b"Bad Gateway\n"));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp
}

fn is_refresh_grant(params: &BTreeMap<String, String>) -> bool {
    params
        .get("grant_type")
        .is_some_and(|g| g == "refresh_token")
        && params.get("refresh_token").is_some_and(|t| !t.is_empty())
}
