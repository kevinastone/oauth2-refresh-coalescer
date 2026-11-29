use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use oauth2_refresh_coalescer::{Args, run_with_listener};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

struct MockUpstream {
    call_count: AtomicUsize,
    session_destroyed: AtomicBool,
    delay: Duration,
    spent_tokens: Mutex<HashSet<(String, String, String)>>,
    mint_seq: AtomicUsize,
    last_headers: Mutex<Option<HeaderMap>>,
}

impl MockUpstream {
    fn new(delay: Duration) -> Self {
        Self {
            call_count: AtomicUsize::new(0),
            session_destroyed: AtomicBool::new(false),
            delay,
            spent_tokens: Mutex::new(HashSet::new()),
            mint_seq: AtomicUsize::new(0),
            last_headers: Mutex::new(None),
        }
    }
}

async fn mock_post_token(
    State(state): State<Arc<MockUpstream>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.call_count.fetch_add(1, Ordering::SeqCst);
    *state.last_headers.lock().unwrap() = Some(headers.clone());

    if !state.delay.is_zero() {
        tokio::time::sleep(state.delay).await;
    }

    let params: HashMap<String, String> = url::form_urlencoded::parse(&body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if params.get("grant_type").map(String::as_str) != Some("refresh_token") {
        let seq = state.mint_seq.fetch_add(1, Ordering::SeqCst) + 1;
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "access_token": format!("code_at_{seq}") }).to_string(),
        )
            .into_response();
    }

    let rt = params.get("refresh_token").map_or("", String::as_str);
    if rt.is_empty() || rt == "revoked" {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "error": "invalid_grant" }).to_string(),
        )
            .into_response();
    }

    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if !state
        .spent_tokens
        .lock()
        .unwrap()
        .insert((auth, origin, rt.to_string()))
    {
        state.session_destroyed.store(true, Ordering::SeqCst);
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "application/json")],
            json!({ "error": "invalid_grant", "detail": "replay detected" }).to_string(),
        )
            .into_response();
    }

    let seq = state.mint_seq.fetch_add(1, Ordering::SeqCst) + 1;
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        json!({
            "access_token": format!("at_{seq}"),
            "refresh_token": format!("rt_rot_{seq}"),
        })
        .to_string(),
    )
        .into_response()
}

async fn mock_options_token(headers: HeaderMap) -> Response {
    let mut resp = HeaderMap::new();
    if let Some(origin) = headers.get(header::ORIGIN) {
        resp.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }
    resp.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST, OPTIONS"),
    );
    (StatusCode::NO_CONTENT, resp).into_response()
}

struct Harness {
    addr: SocketAddr,
    upstream: Arc<MockUpstream>,
    shutdown: Option<oneshot::Sender<()>>,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Harness {
    async fn start(delay: Duration, ttl_secs: u64, max_body_bytes: usize) -> Self {
        let upstream = Arc::new(MockUpstream::new(delay));
        let app = Router::new()
            .route(
                "/oauth2/token",
                post(mock_post_token).options(mock_options_token),
            )
            .with_state(Arc::clone(&upstream));

        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(up_listener, app).await;
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let args = Args {
            listen_addr: addr,
            upstream_url: format!("http://{up_addr}").parse().unwrap(),
            upstream_host: Some(HeaderValue::from_static("idm.k8s.kevinastone.com")),
            ca_certs: None,
            cache_ttl_secs: ttl_secs,
            cache_max_entries: 1024,
            max_body_bytes,
            upstream_timeout_secs: 5,
        };

        let (tx, rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            run_with_listener(listener, args, async {
                let _ = rx.await;
            })
            .await
        });

        Self {
            addr,
            upstream,
            shutdown: Some(tx),
            handle,
        }
    }

    fn token_url(&self) -> String {
        format!("http://{}/oauth2/token", self.addr)
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.handle.await.unwrap().unwrap();
    }
}

fn form_client() -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

#[tokio::test]
async fn test_10_way_concurrent_stampede() {
    let h = Harness::start(Duration::from_millis(25), 10, 65536).await;
    let client = form_client();
    let url = h.token_url();

    let start = Instant::now();
    let tasks: Vec<_> = (0..10)
        .map(|_| {
            let client = client.clone();
            let url = url.clone();
            tokio::spawn(async move {
                let r = client
                    .post(&url)
                    .body("grant_type=refresh_token&refresh_token=rt_1")
                    .send()
                    .await
                    .unwrap();
                (r.status(), r.headers().clone(), r.text().await.unwrap())
            })
        })
        .collect();

    let mut results = Vec::new();
    for t in tasks {
        results.push(t.await.unwrap());
    }

    assert!(start.elapsed() < Duration::from_millis(300));
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 1);
    assert!(!h.upstream.session_destroyed.load(Ordering::SeqCst));

    let mut misses = 0;
    let mut hits = 0;
    let expected_body = &results[0].2;

    for (status, headers, body) in &results {
        assert_eq!(*status, StatusCode::OK);
        assert_eq!(body, expected_body);
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(headers.get(header::PRAGMA).unwrap(), "no-cache");
        match headers.get("x-token-cache").unwrap().to_str().unwrap() {
            "MISS" => misses += 1,
            "HIT" => hits += 1,
            other => panic!("unexpected cache status: {other}"),
        }
    }
    assert_eq!((misses, hits), (1, 9));
    h.stop().await;
}

#[tokio::test]
async fn test_trailing_hit_and_ttl_expiration() {
    let h = Harness::start(Duration::ZERO, 1, 65536).await;
    let client = form_client();
    let url = h.token_url();

    let r1 = client
        .post(&url)
        .body("grant_type=refresh_token&refresh_token=rt_1")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-token-cache").unwrap(), "MISS");
    let body1 = r1.text().await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let r2 = client
        .post(&url)
        .body("grant_type=refresh_token&refresh_token=rt_1")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-token-cache").unwrap(), "HIT");
    assert_eq!(r2.text().await.unwrap(), body1);
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let r3 = client
        .post(&url)
        .body("grant_type=refresh_token&refresh_token=rt_1")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r3.headers().get("x-token-cache").unwrap(), "MISS");
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 2);
    assert!(h.upstream.session_destroyed.load(Ordering::SeqCst));

    h.stop().await;
}

#[tokio::test]
async fn test_grant_bypass() {
    let h = Harness::start(Duration::from_millis(15), 10, 65536).await;
    let client = form_client();
    let url = h.token_url();

    let (r1, r2, r3) = tokio::join!(
        client
            .post(&url)
            .body("grant_type=authorization_code&code=abc")
            .send(),
        client
            .post(&url)
            .body("grant_type=authorization_code&code=abc")
            .send(),
        reqwest::Client::new()
            .post(&url)
            .body("grant_type=refresh_token&refresh_token=missing_ct")
            .send(),
    );
    let (r1, r2, r3) = (r1.unwrap(), r2.unwrap(), r3.unwrap());
    assert_eq!(r1.headers().get("x-token-cache").unwrap(), "BYPASS");
    assert_eq!(r2.headers().get("x-token-cache").unwrap(), "BYPASS");
    assert_eq!(r3.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 2);

    h.stop().await;
}

#[tokio::test]
async fn test_credential_and_origin_isolation() {
    let h = Harness::start(Duration::from_millis(15), 10, 65536).await;
    let client = form_client();
    let url = h.token_url();

    let (r1, r2, r3) = tokio::join!(
        client
            .post(&url)
            .header(header::AUTHORIZATION, "Basic client_a")
            .header(header::ORIGIN, "https://a.example.com")
            .body("grant_type=refresh_token&refresh_token=rt_iso")
            .send(),
        client
            .post(&url)
            .header(header::AUTHORIZATION, "Basic client_b")
            .header(header::ORIGIN, "https://a.example.com")
            .body("grant_type=refresh_token&refresh_token=rt_iso")
            .send(),
        client
            .post(&url)
            .header(header::AUTHORIZATION, "Basic client_a")
            .header(header::ORIGIN, "https://b.example.com")
            .body("grant_type=refresh_token&refresh_token=rt_iso")
            .send(),
    );

    for r in [r1.unwrap(), r2.unwrap(), r3.unwrap()] {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers().get("x-token-cache").unwrap(), "MISS");
    }
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 3);

    h.stop().await;
}

#[tokio::test]
async fn test_error_non_caching() {
    let h = Harness::start(Duration::ZERO, 10, 65536).await;
    let client = form_client();
    let url = h.token_url();

    for expected_calls in [1, 2] {
        let r = client
            .post(&url)
            .body("grant_type=refresh_token&refresh_token=revoked")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(r.headers().get("x-token-cache").unwrap(), "MISS");
        assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), expected_calls);
    }

    h.stop().await;
}

#[tokio::test]
async fn test_client_abort_resilience() {
    let h = Harness::start(Duration::from_millis(50), 10, 65536).await;
    let url = h.token_url();

    let mut default_headers = HeaderMap::new();
    default_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
    );
    let aborting = reqwest::Client::builder()
        .default_headers(default_headers)
        .timeout(Duration::from_millis(10))
        .build()
        .unwrap();
    let client = form_client();

    let u1 = url.clone();
    let c1 = tokio::spawn(async move {
        aborting
            .post(&u1)
            .body("grant_type=refresh_token&refresh_token=rt_abort")
            .send()
            .await
    });

    tokio::time::sleep(Duration::from_millis(3)).await;

    let u2 = url.clone();
    let client2 = client.clone();
    let c2 = tokio::spawn(async move {
        client2
            .post(&u2)
            .body("grant_type=refresh_token&refresh_token=rt_abort")
            .send()
            .await
            .unwrap()
    });

    assert!(c1.await.unwrap().is_err());

    let r2 = c2.await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let body2 = r2.text().await.unwrap();
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 1);

    tokio::time::sleep(Duration::from_millis(20)).await;
    let r3 = client
        .post(&url)
        .body("grant_type=refresh_token&refresh_token=rt_abort")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.headers().get("x-token-cache").unwrap(), "HIT");
    assert_eq!(r3.text().await.unwrap(), body2);
    assert_eq!(h.upstream.call_count.load(Ordering::SeqCst), 1);

    h.stop().await;
}

#[tokio::test]
async fn test_routes_limits_and_headers() {
    let h = Harness::start(Duration::ZERO, 10, 128).await;
    let client = reqwest::Client::new();
    let base = format!("http://{}", h.addr);

    let health = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(health.text().await.unwrap(), "ok\n");
    assert_eq!(
        client
            .head(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let opt = client
        .request(reqwest::Method::OPTIONS, h.token_url())
        .header(header::ORIGIN, "https://home.k8s.kevinastone.com")
        .send()
        .await
        .unwrap();
    assert_eq!(opt.status(), StatusCode::NO_CONTENT);
    assert_eq!(opt.headers().get("x-token-cache").unwrap(), "BYPASS");

    let ok = client
        .post(h.token_url())
        .header(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .header(header::ACCEPT_ENCODING, "gzip")
        .header("x-forwarded-for", "198.51.100.1")
        .body("grant_type=refresh_token&refresh_token=rt_hdr")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    {
        let seen = h.upstream.last_headers.lock().unwrap().clone().unwrap();
        assert_eq!(seen.get(header::HOST).unwrap(), "idm.k8s.kevinastone.com");
        assert!(!seen.contains_key(header::ACCEPT_ENCODING));
        assert_eq!(seen.get("x-forwarded-proto").unwrap(), "https");
        assert!(
            seen.get("x-forwarded-for")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("198.51.100.1, 127.0.0.1")
        );
    }

    let big = form_client()
        .post(h.token_url())
        .body("x".repeat(256))
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        client.get(h.token_url()).send().await.unwrap().status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        client
            .get(format!("{base}/nope"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    h.stop().await;
}
