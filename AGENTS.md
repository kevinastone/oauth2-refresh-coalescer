# Developer & AI Agent Guidelines (AGENTS.md)

Welcome! If you are an AI coding assistant (like Antigravity) or a developer onboarding to this repository, please read these instructions to understand the architecture, tooling, and coding standards of `oauth2-refresh-coalescer`.

---

## 🛠️ Tooling & Commands

### 1. Code Formatting
`oauth2-refresh-coalescer` is fully Nix-integrated. To format the entire codebase (including Rust files via `rustfmt` and Nix files via `nixfmt`/`statix`/`deadnix`), always run:
```bash
nix fmt
```
Do not run `cargo fmt` directly, as `nix fmt` is the single source of truth for repository formatting.

### 2. Building & Testing
To verify code correctness inside `nix develop` (or via `nix flake check`):
- Run all checks (build, clippy `--deny warnings`, tests, treefmt): `nix flake check -L`
- Run cargo check: `cargo check`
- Run the test suite: `cargo test`
- Build the binary in release: `cargo build --release`

### 3. Container Images (Nix)
This project builds minimal non-root (`65532:65532`) OCI container images using `rustPlatform.buildRustPackage` and `dockerTools.buildLayeredImage` (built natively per architecture in CI):
- Build the binary: `nix build`
- Build the OCI container tarball: `nix build .#image`

### 4. Git Commits
Do **not** commit any code changes using `git commit` without explicitly asking and obtaining confirmation from the user first.

---

## 🔒 Security & Architecture Invariants

### 1. Zero Secret Leakage
- **Never** store or log raw `Authorization` headers, `refresh_token` values, request bodies, or response JSON payloads.
- Cache keys use collision-free length-prefixed SHA-256 digests (`[u8; 32]`) over `(Origin, Authorization, body)`.
- When logging a correlation identifier, emit **only** the first 8 hex characters (`4` bytes) of the SHA-256 digest.

### 2. Singleflight Coalescing & Client-Abort Safety
- Only `POST /oauth2/token` requests with `grant_type=refresh_token` and a single non-empty `refresh_token` parameter enter `moka::future::Cache`. All other grants and `OPTIONS /oauth2/token` preflights bypass the cache (`X-Token-Cache: BYPASS`).
- Singleflight lookups + upstream calls **must** run inside a detached `TaskTracker` task (`state.tracker.spawn`) so that if Caller #1 disconnects mid-flight, Kanidm's single-use rotated refresh token response still completes, lands in the short-lived `moka` cache (`CACHE_TTL`), and wakes concurrent waiters without firing a duplicate upstream rotation.
- **Only `200 OK` responses are cached.** Upstream `4xx`/`5xx` responses and transport failures are never cached (`X-Token-Cache: MISS`), preserving immediate IdP session revocation semantics.

---

## 📁 Repository Structure

- `src/main.rs`: Binary entry point, `tracing` initialization, and `SIGINT`/`SIGTERM` signal handling.
- `src/lib.rs`: Server bootstrap (`run` / `run_with_listener`) and `TaskTracker`-backed graceful drain.
- `src/args.rs`: CLI flags and environment variable configuration (`clap` derive; uses `humantime::Duration` without `_secs` / `_duration` suffixes).
- `src/cache.rs`: SHA-256 `CacheKey` framing, `CacheStatus` (`HIT`/`MISS`/`BYPASS`), and `TokenCache` singleflight `moka` + `TaskTracker` pipeline.
- `src/proxy.rs`: Axum router (`/oauth2/token`, `/healthz`), request tracing middleware, `TokenProxy` `reqwest` rustls client setup, and hop-by-hop header hygiene.
- `tests/coalescer.rs`: Integration test suite covering 10-way stampedes, TTL expiry, grant bypass, credential/origin isolation, error non-caching, client-abort resilience, body limits, and header hygiene.
- `flake.nix`: Nix package (`buildRustPackage`), OCI image (`dockerTools.buildLayeredImage`), formatting (`treefmt-nix`), and `devShell`.
- `.github/workflows/ci.yaml`: CI/CD pipeline running `nix flake check` and native `amd64`/`arm64` GHCR image builds.
