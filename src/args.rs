use axum::http::HeaderValue;
use clap::Parser;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use url::Url;

const DEFAULT_LISTEN_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080));

#[derive(Parser, Debug, Clone)]
#[command(author, version, about, long_about = None)]
pub struct Args {
    /// Bind address for HTTP traffic and /healthz
    #[arg(long, env = "LISTEN_ADDR", default_value_t = DEFAULT_LISTEN_ADDR)]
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

    /// TTL in seconds for cached 200 OK refresh_token responses
    #[arg(long, env = "CACHE_TTL_SECS", default_value_t = 10)]
    pub cache_ttl_secs: u64,

    /// Maximum concurrent/cached entries in moka::future::Cache
    #[arg(long, env = "CACHE_MAX_ENTRIES", default_value_t = 1024)]
    pub cache_max_entries: u64,

    /// Max request body size (64 KiB); return 413 Payload Too Large above this
    #[arg(long, env = "MAX_BODY_BYTES", default_value_t = 65536)]
    pub max_body_bytes: usize,

    /// Per-request upstream timeout in seconds
    #[arg(long, env = "UPSTREAM_TIMEOUT_SECS", default_value_t = 10)]
    pub upstream_timeout_secs: u64,
}

impl Args {
    pub fn cache_ttl(&self) -> Duration {
        Duration::from_secs(self.cache_ttl_secs)
    }

    pub fn upstream_timeout(&self) -> Duration {
        Duration::from_secs(self.upstream_timeout_secs)
    }

    pub fn token_endpoint_url(&self) -> anyhow::Result<Url> {
        let mut base = self.upstream_url.clone();
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        Ok(base.join("oauth2/token")?)
    }
}

fn parse_upstream_url(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
    if !matches!(url.scheme(), "https" | "http") || !url.has_host() {
        return Err(format!("expected http(s) URL with host, got '{raw}'"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("upstream URL must not embed credentials".to_string());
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
