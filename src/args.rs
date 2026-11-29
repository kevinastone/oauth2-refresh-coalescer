use axum::http::{HeaderValue, Uri};
use clap::Parser;
use std::net::SocketAddr;
use url::Url;

#[derive(Parser, Debug, Clone)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Bind address for HTTP traffic and /healthz
    #[arg(long, env = "LISTEN_ADDR", default_value = "0.0.0.0:8080")]
    pub listen_addr: SocketAddr,

    /// Base upstream URL, e.g. https://kanidm.kanidm.svc.cluster.local:8443
    #[arg(long, env = "UPSTREAM_URL", value_parser = parse_upstream_url)]
    pub upstream_url: Url,

    /// Override upstream Host header, e.g. idm.k8s.kevinastone.com
    #[arg(long, env = "UPSTREAM_HOST")]
    pub upstream_host: Option<HeaderValue>,

    /// Path to PEM CA bundle verifying upstream TLS, e.g. /etc/kanidm-ca/ca.crt
    #[arg(long = "ca-cert-path", env = "CA_CERT_PATH", value_parser = parse_ca_bundle)]
    pub ca_certs: Option<std::vec::Vec<reqwest::Certificate>>,

    /// TTL for cached 200 OK refresh_token responses (e.g. 10s, 500ms)
    #[arg(long, env = "CACHE_TTL", default_value = "10s")]
    pub cache_ttl: humantime::Duration,

    /// Maximum concurrent/cached entries in moka::future::Cache
    #[arg(long, env = "CACHE_MAX_ENTRIES", default_value_t = 1024)]
    pub cache_max_entries: u64,

    /// Max request body size (64 KiB); return 413 Payload Too Large above this
    #[arg(long, env = "MAX_BODY_BYTES", default_value_t = 65536)]
    pub max_body_bytes: usize,

    /// Per-request upstream timeout (e.g. 10s, 2s)
    #[arg(long, env = "UPSTREAM_TIMEOUT", default_value = "10s")]
    pub upstream_timeout: humantime::Duration,
}

impl Args {
    pub fn token_uri(&self) -> anyhow::Result<Uri> {
        let mut url = self.upstream_url.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("upstream URL cannot be a base"))?
            .pop_if_empty()
            .extend(["oauth2", "token"]);
        Ok(url.as_str().parse()?)
    }
}

fn parse_upstream_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(format!("expected http(s) URL, got '{raw}'"));
    }
    Ok(url)
}

fn parse_ca_bundle(path: &str) -> Result<Vec<reqwest::Certificate>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("failed to read CA bundle '{path}': {e}"))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .map_err(|e| format!("failed to parse CA bundle '{path}': {e}"))?;
    if certs.is_empty() {
        return Err(format!("CA bundle '{path}' contained no certificates"));
    }
    Ok(certs)
}
