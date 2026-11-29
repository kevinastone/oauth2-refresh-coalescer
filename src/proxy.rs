use crate::args::Args;
use anyhow::Context;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::task::TaskTracker;
use url::Url;

const X_TOKEN_CACHE: HeaderName = HeaderName::from_static("x-token-cache");

#[derive(Clone)]
struct CachedResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl CachedResponse {
    fn to_response(&self, cache_status: &'static str) -> Response {
        let mut resp = Response::new(Body::from(self.body.clone()));
        *resp.status_mut() = self.status;
        *resp.headers_mut() = self.headers.clone();
        resp.headers_mut()
            .insert(X_TOKEN_CACHE, HeaderValue::from_static(cache_status));
        resp
    }
}

enum UpstreamFailure {
    Status(CachedResponse),
    Transport,
}

pub struct AppState {
    upstream_client: reqwest::Client,
    token_endpoint: Url,
    upstream_host: Option<HeaderValue>,
    max_body_bytes: usize,
    cache: Cache<[u8; 32], Arc<CachedResponse>>,
    tracker: TaskTracker,
}

impl AppState {
    pub fn new(args: &Args, tracker: TaskTracker) -> anyhow::Result<Self> {
        let token_endpoint = args.token_endpoint_url()?;
        let upstream_host = args
            .upstream_host
            .as_deref()
            .map(HeaderValue::from_str)
            .transpose()
            .context("invalid UPSTREAM_HOST header value")?;

        let mut builder = reqwest::Client::builder()
            .https_only(args.upstream_url.scheme() == "https")
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(30))
            .timeout(args.upstream_timeout());

        if let Some(ref ca_path) = args.ca_cert_path {
            let pem = std::fs::read(ca_path)
                .with_context(|| format!("failed to read CA bundle at {ca_path:?}"))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("failed to parse CA bundle at {ca_path:?}"))?;
            anyhow::ensure!(!certs.is_empty(), "CA bundle at {ca_path:?} is empty");
            builder = builder.tls_certs_only(certs);
        }

        let cache = Cache::builder()
            .max_capacity(args.cache_max_entries)
            .time_to_live(args.cache_ttl())
            .build();

        Ok(Self {
            upstream_client: builder.build().context("failed to build upstream client")?,
            token_endpoint,
            upstream_host,
            max_body_bytes: args.max_body_bytes,
            cache,
            tracker,
        })
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.max_body_bytes;
    Router::new()
        .route(
            "/healthz",
            get(|| async { ([(header::CONTENT_TYPE, "text/plain")], "ok\n") }),
        )
        .route("/oauth2/token", post(handle_token).options(handle_token))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

async fn handle_token(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let start = Instant::now();
    let upstream_headers =
        build_upstream_headers(&headers, state.upstream_host.as_ref(), peer.ip());

    if method != Method::POST || !is_refresh_grant(&headers, &body) {
        let resp =
            match forward_upstream(&state, method.clone(), upstream_headers, body, None).await {
                Ok(resp) => resp.to_response("BYPASS"),
                Err(()) => bad_gateway("BYPASS"),
            };
        tracing::info!(
            %method,
            cache = "BYPASS",
            status = resp.status().as_u16(),
            elapsed_ms = start.elapsed().as_millis() as u64,
            "Handled token request"
        );
        return resp;
    }

    let origin = headers
        .get(header::ORIGIN)
        .map_or(&[][..], HeaderValue::as_bytes);
    let auth = headers
        .get(header::AUTHORIZATION)
        .map_or(&[][..], HeaderValue::as_bytes);
    let key = compute_cache_key(origin, auth, &body);
    let key_id = format!("{:02x}{:02x}{:02x}{:02x}", key[0], key[1], key[2], key[3]);

    // Detach into TaskTracker so a mid-flight client disconnect cannot cancel an in-flight
    // single-use Kanidm refresh token rotation or trigger a duplicate upstream replay.
    let task_state = Arc::clone(&state);
    let task_key = key_id.clone();
    let join = state.tracker.spawn(async move {
        task_state
            .cache
            .entry(key)
            .or_try_insert_with(async {
                match forward_upstream(
                    &task_state,
                    Method::POST,
                    upstream_headers,
                    body,
                    Some(&task_key),
                )
                .await
                {
                    Ok(resp) if resp.status == StatusCode::OK => Ok(Arc::new(resp)),
                    Ok(non_ok) => Err(UpstreamFailure::Status(non_ok)),
                    Err(()) => Err(UpstreamFailure::Transport),
                }
            })
            .await
    });

    let (cache_status, resp) = match join.await {
        Ok(Ok(entry)) => {
            let status = if entry.is_fresh() { "MISS" } else { "HIT" };
            (status, entry.into_value().to_response(status))
        }
        Ok(Err(err)) => match err.as_ref() {
            UpstreamFailure::Status(resp) => ("MISS", resp.to_response("MISS")),
            UpstreamFailure::Transport => ("MISS", bad_gateway("MISS")),
        },
        Err(_) => ("MISS", bad_gateway("MISS")),
    };

    let status = resp.status().as_u16();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    if resp.status().is_success() {
        tracing::info!(
            %method,
            key = %key_id,
            cache = cache_status,
            status,
            elapsed_ms,
            "Handled refresh_token request"
        );
    } else {
        tracing::warn!(
            %method,
            key = %key_id,
            cache = cache_status,
            status,
            elapsed_ms,
            "Handled failed refresh_token request"
        );
    }
    resp
}

async fn forward_upstream(
    state: &AppState,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    key_id: Option<&str>,
) -> Result<CachedResponse, ()> {
    let resp = state
        .upstream_client
        .request(method, state.token_endpoint.clone())
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|err| {
            tracing::error!(key = key_id.unwrap_or("-"), error = %err.without_url(), "Upstream request failed");
        })?;

    let status = resp.status();
    let headers = sanitize_response_headers(resp.headers());
    let body = resp.bytes().await.map_err(|err| {
        tracing::error!(key = key_id.unwrap_or("-"), error = %err.without_url(), "Upstream body read failed");
    })?;

    Ok(CachedResponse {
        status,
        headers,
        body,
    })
}

fn bad_gateway(cache_status: &'static str) -> Response {
    let mut resp = Response::new(Body::from("Bad Gateway\n"));
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp.headers_mut()
        .insert(X_TOKEN_CACHE, HeaderValue::from_static(cache_status));
    resp
}

fn compute_cache_key(origin: &[u8], authorization: &[u8], body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in [origin, authorization, body] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn is_refresh_grant(headers: &HeaderMap, body: &[u8]) -> bool {
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        let media = ct
            .as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        if !media.is_empty() && !media.eq_ignore_ascii_case(b"application/x-www-form-urlencoded") {
            return false;
        }
    }

    let mut is_refresh = false;
    let mut grant_count = 0;
    let mut has_token = false;
    let mut token_count = 0;

    for (k, v) in url::form_urlencoded::parse(body) {
        match &*k {
            "grant_type" => {
                grant_count += 1;
                is_refresh = v == "refresh_token";
            }
            "refresh_token" => {
                token_count += 1;
                has_token = !v.is_empty();
            }
            _ => {}
        }
    }

    grant_count == 1 && is_refresh && token_count == 1 && has_token
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn build_upstream_headers(
    incoming: &HeaderMap,
    upstream_host: Option<&HeaderValue>,
    peer_ip: IpAddr,
) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(incoming.len() + 3);
    let mut xff = String::new();

    for (name, val) in incoming {
        if is_hop_by_hop(name)
            || matches!(name.as_str(), "host" | "content-length" | "accept-encoding")
        {
            continue;
        }
        if name == "x-forwarded-for" {
            if let Ok(s) = val.to_str()
                && !s.trim().is_empty()
            {
                if !xff.is_empty() {
                    xff.push_str(", ");
                }
                xff.push_str(s.trim());
            }
            continue;
        }
        out.append(name.clone(), val.clone());
    }

    if let Some(host) = upstream_host {
        out.insert(header::HOST, host.clone());
    }
    if !xff.is_empty() {
        xff.push_str(", ");
    }
    xff.push_str(&peer_ip.to_string());
    if let Ok(v) = HeaderValue::from_str(&xff) {
        out.insert("x-forwarded-for", v);
    }
    out.entry("x-forwarded-proto")
        .or_insert_with(|| HeaderValue::from_static("https"));
    out
}

fn sanitize_response_headers(upstream: &HeaderMap) -> HeaderMap {
    upstream
        .iter()
        .filter(|(name, _)| {
            !is_hop_by_hop(name) && *name != header::CONTENT_LENGTH && *name != X_TOKEN_CACHE
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
