# MiraServe

**A web server and edge gateway written in memory-safe Rust, with post-quantum HTTPS and protections for the AI-era web.**

---

## Core Design Pillars

1. **Rust source checks**
   - The 15 shipped MiraServe workspace crates forbid unsafe Rust and deny the Clippy `unwrap_used`, `expect_used` and `panic` lints. The 16th workspace member (`miraserve-alloc-tests`, tests-only) contains one `unsafe impl GlobalAlloc` for allocation measurement, and third-party dependencies — including the vendored `h2` crate and the `aws-lc-rs` cryptography library — contain `unsafe` Rust or C/assembly code.
   - Composes established Rust libraries (`rustls`, `aws-lc-rs`, `hyper`, `quinn`, `h3`, `cap-std`, `wasmtime`).
2. **Latest HTTPS, Dual-Stack IPv4+IPv6 & Cryptographic Isolation**
   - **TLS 1.3 only by default** with **Post-Quantum Hybrid Key Exchange (`X25519MLKEM768` / RFC 10024)** prioritized out of the box.
   - **Dual-stack IPv4 + IPv6 by default** on bare `":port"` listeners (`IPV6_V6ONLY = true` on TCP & QUIC UDP with automatic IPv4-only fallback when kernel IPv6 is disabled).
   - Automatic ACME v2 + short-lived certificates + RFC 9773 ARI.
   - **Split-privilege `miraserve-keyd` mode:** In split-daemon mode, the worker's inbound TLS resolver obtains public certificate chains from `miraserve-keyd` and delegates handshake signatures to it without loading configured signing keys (`server.tls.key`, `site[N].tls.key`), and the worker's credential inventory skips configured signing keys and any other inventory entry that is the same file by name or, on Unix, by `(device, inode)` read from metadata. Outbound mTLS client keys are loaded by the worker. Store signing keys using the layout in [Production Deployment Guide](docs/DEPLOYMENT.md#23-split-privilege-miraserve-keyd-mode-threat-model-t2). In `split-daemon` mode, reserve each inbound signing key for that purpose. `E109` identifies an `owner-dir` site with its own TLS certificate or key, a configured key path equal to or beneath a `read-tree`, `socket-tree` or `acme-webroot`, or a lexical match with a configured certificate, client CA, upstream TLS file or basic-auth users file.
3. **Defense-in-Depth Isolation**
   - Static serving resolves files relative to an opened document root. Linux uses `openat2` where available and a component walk where required.
   - Linux workers support Landlock and seccomp. MiraServe also runs on macOS and Windows.
   - Sandboxed **WebAssembly (`wasi:http`)** plugins running in Wasmtime.
4. **Transition Bridge for Existing Sites**
   - Pure-Rust async **FastCGI** client for isolated PHP-FPM / WordPress hosting (PHP runs in a separate PHP-FPM process) + `wordpress-hardened` security preset.
   - Automated **`miraserve import`** configuration importer for Nginx, Caddy, Apache, and OpenLiteSpeed configs.
5. **AI-Native & Future-Web Ready**
   - **Atomic Self-Updating AI Website Publisher (`miraserve-publish`):** MiraServe stores versioned releases, verifies the configured Ed25519 bundle signature, runs the site's configured preflight checks, and atomically selects the active release. Rollback selects a retained release after verification. The MCP endpoint supports Ed25519, JWT and site-scoped mTLS authentication.
   - **RFC 9421 / Web Bot Auth** cryptographic agent verification with atomic key-registry reload.
   - **MCP Security Gateway:** The MCP gateway can publish protected-resource metadata, validate configured JWT claims, and apply its route's tool allow and deny rules, with redacted audit logs.
   - Streamed SSE responses for LLM endpoints + `llms.txt` / Markdown content negotiation.

---

## Project status

Version 0.1.13. Binaries for Linux, macOS and Windows, a Debian package and a container image are listed at
<https://miraserve.org/download/>; what changed in each version is at <https://miraserve.org/releases/>.
Configuration and command-line interfaces may still change before 1.0.

MiraServe has not been audited by an outside security firm.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Documentation

- [Architecture & Specification](docs/SPEC.md)
- [Threat Model & Trust Boundaries](docs/THREAT_MODEL.md)
- [Production Deployment Guide](docs/DEPLOYMENT.md) (`systemd`, `.deb`/`.rpm`, distroless OCI, Homebrew/`launchd`, Windows boot-time Scheduled Task)
- [Migration Guide](docs/MIGRATION.md) (Nginx, Caddy, Apache, OpenLiteSpeed → KDL)
- [Measuring MiraServe yourself](docs/BENCHMARKS.md)
- [Security Design Overview](docs/SECURITY_AUDIT_PREP.md)
- [Example Configuration](examples/miraserve.kdl)
- [Setup guide for AI assistants](skills/miraserve-setup/SKILL.md) (also at <https://miraserve.org/ai-setup.txt>; see [AGENTS.md](AGENTS.md))

## Quickstart

```bash
# 1. Validate configurations (human-readable or JSON + strict checks)
cargo run --bin miraserve -- check examples/miraserve.kdl
cargo run --bin miraserve -- check --strict --dev-tls --fs examples/dev-local.kdl

# 2. Boot a live local HTTPS server (TLS 1.3 + X25519MLKEM768 PQC, HTTP/3 + HTTP/2 + HTTP/1.1)
cargo run --bin miraserve -- run examples/dev-local.kdl --dev-tls

# 3. Generate hardened OS service definitions (systemd, systemd-keyd, launchd, Windows boot-time Scheduled Task)
cargo run --bin miraserve -- service generate --target systemd
cargo run --bin miraserve -- service generate --target systemd-keyd

# 4. Run the split-privilege TLS signing daemon (inbound TLS handshake signing in miraserve-keyd)
cargo run --bin miraserve -- keyd --socket /tmp/miraserve-keyd.sock --dev-tls --hosts localhost

# 5. Atomic signed AI website publishing (Ed25519 keygen, pre-flight secret/CSP checks, deploy & rollback)
# Configure this site's storage, signing public key and preflight checks in miraserve.kdl first.
cargo run --bin miraserve -- publish keygen --secret deploy.key --public deploy.pub
cargo run --bin miraserve -- publish deploy ./public --config ./miraserve.kdl --site "${SITE_ID:?set SITE_ID to the configured site ID}" --key deploy.key
cargo run --bin miraserve -- publish list --storage "${STORAGE_DIR:?set STORAGE_DIR to the configured release store}"
# After publishing a second release, run the following command to roll back:
# cargo run --bin miraserve -- publish rollback --config ./miraserve.kdl --site "$SITE_ID"

# 6. Import legacy Nginx / Caddy / Apache / OpenLiteSpeed configs into validated KDL
cargo run --bin miraserve -- import /etc/nginx/sites-enabled/default --from auto --output miraserve.kdl

# 7. Run workspace lints, tests, docs, and dependency checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
```

## Status

- **Milestone 0 (Foundation — Complete):** Workspace + Rust source checks (the 15 shipped MiraServe workspace crates forbid unsafe Rust and deny the Clippy `unwrap_used`, `expect_used` and `panic` lints), `deny.toml`, `THREAT_MODEL.md`, `miraserve-config` KDL schema/validator + `ArcSwap` store, `miraserve check`, cross-platform CI.
- **Milestone 1 (Core HTTP and TLS — Complete):** `miraserve-tls` (TLS 1.3 + `X25519MLKEM768` PQC, per-site `compat-tls-1-2` & per-site client CA mTLS, dev TLS, X.509 inspect, ACME v2/TLS-ALPN-01/HTTP-01/ARI), `miraserve-static` (`cap-std` confined static server, ETag/304, Range, precompressed & pure-Rust `br`/`gzip`, `try-files`), `miraserve-proxy` (weighted LB, active health checks, streamed SSE responses, WebSocket upgrades, upstream mTLS), `miraserve-http` (HTTP/1.1, HTTP/2, HTTP/3 over QUIC, router, security headers, HTTP→HTTPS 308), `miraserve-core` (dual-stack IPv4+IPv6 TCP/QUIC listeners, lazy per-SNI TLS acceptor, atomic hot reload, graceful drain), and `miraserve run` / `cert` / `reload` CLI.
- **Milestone 2 (Hardening & Transition Bridge — Complete):** `miraserve-security` (RFC 9110/9112 request framing normalizer, H2/H3 stream-reset and body-rate guards, sharded bounded-memory GCRA rate limiter, `wordpress-hardened`/`static-strict`/`api-gateway` presets), `miraserve-fastcgi` (pure-Rust async FastCGI v1.0 client with `Proxy` header stripping + live WordPress test harness), `miraserve-sandbox` (Linux workers support Landlock and seccomp; MiraServe also runs on macOS and Windows), and `miraserve-migrate` (`miraserve import` configuration importer for Nginx, Caddy, Apache, and OpenLiteSpeed).
- **Milestone 3 (AI-Native Edge & Publish — Complete):** `miraserve-publish` (MiraServe stores versioned releases, verifies the configured Ed25519 bundle signature, runs the site's configured preflight checks, and atomically selects the active release; rollback selects a retained release after verification; the MCP endpoint at `/_miraserve/publish` supports Ed25519, JWT and site-scoped mTLS authentication; `miraserve publish` CLI) and `miraserve-ai` (RFC 9421 / Web Bot Auth Ed25519 agent verification with atomic key reload, unverified AI UA throttle/challenge/block, MCP Security Gateway — the MCP gateway can publish protected-resource metadata, validate configured JWT claims, and apply its route's tool allow and deny rules, with JSON-RPC nesting/size bounds, `tools/list` filtering, and secret-redacted audit logs — and `llms.txt` / `Accept: text/markdown` negotiation).
- **Milestone 4 (WASM & Split-Key — Complete):** `miraserve-wasm` (`wasmtime 48` + `wasi:http/proxy` & core module sandbox with deterministic CPU fuel limits, linear memory caps, timeouts, and no ambient FS/env/network capabilities), `miraserve-keyd` (split-privilege TLS signing daemon over a Unix socket with kernel `SO_PEERCRED` — direct same-UID mode creates a missing private socket directory with mode `0700` and uses a `0600` socket; with `--allow-peer-user` or `--allow-group-peers`, direct invocation creates a missing parent with mode `0750` subject to umask and uses a `0660` socket; the packaged tmpfiles rule provisions `/run/miraserve-keyd` as `2750 miraserve-keyd:miraserve` — or HMAC-SHA256 loopback TCP, with RFC 8446 anti-oracle guard), and `miraserve-telemetry` (lock-free Prometheus exposition server, OTLP/HTTP v1 JSON exporter, and configurable access-log redaction).
- **Milestone 5 (Packaging & Release Supply Chain — Complete):** `miraserve service generate` (`systemd`, `systemd-keyd`, `launchd`, Windows Scheduled Task), `.deb`/`.rpm` (`nFPM`) + `sysusers.d`/`tmpfiles.d`, rootless distroless OCI `Containerfile`, Homebrew formula, WinGet manifest, SHA-pinned cross-platform `.github/workflows/release.yml` (CycloneDX SBOM, Sigstore Cosign keyless signing, SLSA Build Level 2 provenance), reproducible smoke-baseline harness (`scripts/bench.sh` + `docs/BENCHMARKS.md`), production deployment/migration guides, and 8 `cargo-fuzz` targets. Verify the selected 0.1.x download against the `SHA256SUMS` file in its release directory.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option. Third-party components and their licenses are listed in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md);
the vendored `h2` crate keeps its own license in `vendor/h2/LICENSE`.
