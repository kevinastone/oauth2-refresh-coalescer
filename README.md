# `oauth2-refresh-coalescer`

`oauth2-refresh-coalescer` is a lightweight, static, pure-Rust reverse proxy for `/oauth2/token` endpoints that eliminates concurrent refresh token stampedes against OAuth2/OIDC Identity Providers enforcing **zero-leeway single-use Refresh Token Rotation** (such as [Kanidm](https://kanidm.com/)).

When stateless OAuth2 gateways (such as Envoy Gateway's `envoy.filters.http.oauth2`) handle parallel browser XHRs right as an access token cookie expires, multiple worker threads or pods concurrently submit `POST /oauth2/token` with the same `refresh_token`. Without coalescing, Request #1 rotates the token (`200 OK`) and Request #2 arrives milliseconds later with the now-spent token—triggering replay detection and destroying the user's session (`400 Bad Request`).

`oauth2-refresh-coalescer` coalesces concurrent and trailing `grant_type=refresh_token` requests in memory via [`moka`](https://github.com/moka-rs/moka) singleflight channels, waking waiting callers immediately (~0ms polling overhead) without requiring writable volumes or external caches.

---

## Request Pipeline

```mermaid
flowchart TD
    Req["Incoming HTTP Request"] --> Route{"Route & Method"}
    Route -->|"GET/HEAD /healthz"| Health["200 OK ('ok\\n', no access log)"]
    Route -->|"OPTIONS /oauth2/token"| BypassOpt["Forward Upstream (X-Token-Cache: BYPASS)"]
    Route -->|"POST /oauth2/token"| BodyLimit{"Body <= MAX_BODY_BYTES?"}
    BodyLimit -->|No| TooLarge["413 Payload Too Large"]
    BodyLimit -->|Yes| Inspect{"grant_type == refresh_token & non-empty token?"}
    Inspect -->|No| BypassPost["Forward Upstream (X-Token-Cache: BYPASS)"]
    Inspect -->|Yes| Hash["Length-Prefixed SHA-256(Origin, Authorization, Body)"]
    Hash --> Detach["Detached Tokio Task -> moka::future::Cache::or_try_insert_with"]
    Detach --> CacheHit{"Cached or Coalesced?"}
    CacheHit -->|"Leader (200 OK)"| Miss["Cache for CACHE_TTL_SECS & Wake Waiters (X-Token-Cache: MISS)"]
    CacheHit -->|"Waiter / Within TTL"| Hit["Immediate Return (X-Token-Cache: HIT)"]
    CacheHit -->|"Upstream 4xx/5xx"| ErrStatus["Do Not Cache -> Return Status (X-Token-Cache: MISS)"]
    CacheHit -->|"Transport / Timeout"| BadGw["Do Not Cache -> 502 Bad Gateway (X-Token-Cache: MISS)"]
```

## Key Features

- **Zero-Delay Singleflight Coalescing**: Uses `moka::future::Cache` async channels to wake coalesced callers the instant the upstream response arrives (replacing NGINX `proxy_cache_lock`'s 500ms sleep timer).
- **Client-Abort Safety**: Detaches singleflight upstream rotations via `TaskTracker::spawn` so a disconnecting browser tab never drops an in-flight token rotation or causes a duplicate replay against the IdP.
- **Strict Grant & Error Hygiene**:
  - Only `grant_type=refresh_token` requests with a non-empty `refresh_token` touch the cache; `authorization_code`, `client_credentials`, `device_code`, and `OPTIONS` CORS preflights pass straight through (`X-Token-Cache: BYPASS`).
  - Only `200 OK` responses are cached; `4xx`/`5xx` and transport errors are never cached so IdP logout/session revocation remains immediate.
  - Preserves downstream `Cache-Control: no-store` and `Pragma: no-cache` headers while stripping hop-by-hop framing headers and `Accept-Encoding`.
- **Zero Secret Leakage**: Cache keys are length-prefixed SHA-256 digests (`[u8; 32]`) over `(Origin, Authorization, body)`. Raw tokens, credentials, and JSON bodies are never stored as map keys or written to logs.
- **Pure-Rust & Static `rustls` TLS**: Supports custom internal CA bundles (`CA_CERT_PATH`) and `Host` header overrides (`UPSTREAM_HOST`), cross-compiling cleanly to static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` OCI images running as `65532:65532` with a read-only root filesystem.

---

## Configuration

All options can be configured via CLI flags or environment variables:

| Env Var | CLI Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `LISTEN_ADDR` | `--listen-addr` | `0.0.0.0:8080` | Bind address for HTTP traffic and `/healthz` |
| `UPSTREAM_URL` | `--upstream-url` | *(required)* | Base upstream URL, e.g. `https://kanidm.kanidm.svc.cluster.local:8443` |
| `UPSTREAM_HOST` | `--upstream-host` | *(optional)* | Override upstream `Host` header, e.g. `idm.k8s.kevinastone.com` |
| `CA_CERT_PATH` | `--ca-cert-path` | *(optional)* | Path to PEM CA bundle verifying upstream TLS, e.g. `/etc/kanidm-ca/ca.crt` |
| `CACHE_TTL_SECS` | `--cache-ttl-secs` | `10` | TTL in seconds for cached `200 OK` `refresh_token` responses |
| `CACHE_MAX_ENTRIES` | `--cache-max-entries` | `1024` | Maximum concurrent/cached entries in `moka::future::Cache` |
| `MAX_BODY_BYTES` | `--max-body-bytes` | `65536` | Max request body size (`64 KiB`); returns `413 Payload Too Large` above this |
| `UPSTREAM_TIMEOUT_SECS` | `--upstream-timeout-secs` | `10` | Per-request upstream timeout in seconds |

---

## Development & Nix Builds

This repository uses **Nix Flakes** (`buildRustPackage`, `dockerTools`, and `treefmt-nix`) for hermetic builds, linting, formatting, and OCI container images:

- **Enter Development Shell**:
  ```bash
  nix develop
  ```
- **Format Code** (`rustfmt`, `nixfmt`, `statix`, `deadnix`):
  ```bash
  nix fmt
  ```
- **Run Full Flake Checks** (build, integration tests, clippy `--deny warnings`, formatting):
  ```bash
  nix flake check -L
  ```
- **Build OCI Container Image**:
  ```bash
  nix build .#image
  ```
