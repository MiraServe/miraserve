# MiraServe Security Design Overview

This document summarizes MiraServe's security design, crate responsibilities, fuzzing targets, and repository verification commands. MiraServe has not been audited by an outside security firm.

---

## 1. Security Design Summary

| Property | Enforcement Mechanism |
| :--- | :--- |
| **Memory Safety** | `#![forbid(unsafe_code)]` enforced on all 15 shipped MiraServe crates (of 16 workspace members; the tests-only `miraserve-alloc-tests` crate holds one `unsafe impl GlobalAlloc`); third-party dependencies — including the vendored `h2` crate and the `aws-lc-rs` cryptography library — contain `unsafe` Rust or C/assembly; zero OpenSSL C linkage (`deny.toml` bans `openssl` / `openssl-sys`). |
| **Rust source checks** | The 15 shipped MiraServe workspace crates forbid unsafe Rust and deny the Clippy `unwrap_used`, `expect_used` and `panic` lints. |
| **Modern Cryptography** | TLS uses rustls with the aws-lc-rs provider: TLS 1.3 only by default, `X25519MLKEM768` (RFC 10024) PQC hybrid KEX prioritized, optional split-privilege `miraserve-keyd` over a Unix socket with kernel `SO_PEERCRED` (direct same-UID mode creates a missing private socket directory with mode `0700` and uses a `0600` socket; with `--allow-peer-user` or `--allow-group-peers`, direct invocation creates a missing parent with mode `0750` subject to umask and uses a `0660` socket; the packaged tmpfiles rule provisions `/run/miraserve-keyd` as `2750 miraserve-keyd:miraserve`) or HMAC-SHA256 `LoopbackTcp`, RFC 8446 anti-oracle guard, and the TLS file loader wraps raw private-key bytes in `Zeroizing`. In `split-daemon` mode, the worker's inbound TLS resolver obtains public chains from `miraserve-keyd` and delegates inbound handshake signatures to it without loading configured signing keys (`server.tls.key`, `site[N].tls.key`), and the worker's credential inventory skips configured signing keys and matching inventory entries (by name or, on Unix, by metadata `(device, inode)`); outbound mTLS client keys are loaded by the worker. In `split-daemon` mode, reserve each inbound signing key for that purpose. `E109` identifies an `owner-dir` site with its own TLS certificate or key, a configured key path equal to or beneath a `read-tree`, `socket-tree` or `acme-webroot`, or a lexical match with a configured certificate, client CA, upstream TLS file or basic-auth users file; see `docs/DEPLOYMENT.md` §2.3 for the key-storage layout. |
| **Filesystem Confinement** | Static serving resolves files relative to an opened document root. Linux uses `openat2` where available and a component walk where required. Linux workers support Landlock and seccomp. MiraServe also runs on macOS and Windows. |
| **Plugin Isolation** | WebAssembly (`wasmtime 48` + `wasi:http/proxy`) with deterministic CPU fuel budgets, linear memory caps, wall-clock timeouts, and zero ambient FS/env/network capabilities. |
| **Supply Chain** | Locked `Cargo.lock` builds (`--locked`), pinned Rust toolchain in release CI, uncached release builds with cross-job SHA-256 verification, `cargo-deny` license/advisory/ban gates, release-blocking vendored-`h2` provenance/graph/advisory gates (`scripts/verify-vendor-h2.sh`, `scripts/verify-h2-graph.sh`, `scripts/audit-vendor-h2.sh`, dependency owner: maintainer; see `vendor/README.md`), and 40-char SHA-pinned GitHub Actions. For the 0.1.8 downloads, obtain `SHA256SUMS` from the download directory and run `sha256sum --ignore-missing -c SHA256SUMS`. For a release published by `.github/workflows/release.yml`, use the assets attached to that release. Run the Cosign and attestation commands when their corresponding artifacts are present. Use the Homebrew commands when the release includes a stamped formula. |

---

## 2. Crate Responsibilities

| Crate | Trust Boundary | Primary Security Responsibilities |
| :--- | :--- | :--- |
| `miraserve-config` | Operator input / reload | KDL parser, strict security validator, `ArcSwap` atomic config store, fails closed on unimplemented/insecure claim policies. |
| `miraserve-tls` | TB-1, TB-2 | TLS 1.3 + PQC config, per-site SNI & per-site client CA verification (TCP + QUIC), ACME v2 (`instant-acme`) with reload preservation, `miraserve-keyd` IPC server/client. |
| `miraserve-security` | TB-1 | RFC 9110/9112 anti-smuggling normalizer, canonical path normalization, H2/H3 flood & Slowloris guards, sharded bounded-memory GCRA rate limiter, `wordpress-hardened`/`static-strict`/`api-gateway` presets. |
| `miraserve-http` | TB-1, TB-4, TB-6 | HTTP/1.1, HTTP/2, HTTP/3 (QUIC) servers, unified router, script-extension source-disclosure guard, atomic bot-key registry reload, HTTP→HTTPS 308 redirector. |
| `miraserve-static` | TB-4 | Static serving resolves files relative to an opened document root (Linux uses `openat2` where available and a component walk where required), symlink/traversal rejection, `try-files` path/query separation & script-extension guard, ETag/Range/br/gzip. |
| `miraserve-fastcgi` | TB-6 | Pure-Rust async FastCGI v1.0 client, HTTPoxy `HTTP_PROXY` stripping, response header validation, out-of-process PHP-FPM boundary. |
| `miraserve-proxy` | TB-6 | Reverse proxy pool, upstream mTLS, hop-by-hop header stripping, WebSocket upgrade handling, streamed SSE responses. |
| `miraserve-publish` | TB-5 | MiraServe stores versioned releases, verifies the configured Ed25519 bundle signature, runs the site's configured preflight checks, and atomically selects the active release. Rollback selects a retained release after verification. The MCP endpoint supports Ed25519, JWT and site-scoped mTLS authentication. |
| `miraserve-ai` | TB-1, TB-6 | RFC 9421 / Web Bot Auth Ed25519 verification, MCP Security Gateway (OAuth RFC 9728, mandatory JWT verifier when claim policies are set, JSON-RPC batch/depth/size bounds, tool-level RBAC + `tools/list` filtering), `llms.txt` & Markdown negotiation. |
| `miraserve-wasm` | TB-3 | Wasmtime `wasi:http` sandbox, CPU fuel, memory ceiling, timeouts, explicit host allow-list enforcement. |
| `miraserve-sandbox` | OS Boundary | Linux Landlock LSM + seccomp-bpf dangerous-syscall denylist worker policy, exact UID/GID privilege-state verification against `sandbox.user`/`sandbox.group`, cross-platform confinement report. |
| `miraserve-migrate` | Operator CLI | Nginx, Caddy, Apache, OpenLiteSpeed → KDL importers with security-downgrade fail-closed gate for recognized auth, Lua, matcher, and access directives (`--allow-insecure` required when unsupported security rules or scoped binds cannot be translated 1:1). |
| `miraserve-telemetry` | Observability | Secret-redacting access/audit logs, Prometheus exposition, OTLP/HTTP v1 JSON exporter. |
| `miraserve-core` | Process Lifecycle | Dual-stack IPv4+IPv6 TCP/QUIC listeners (`IPV6_V6ONLY`), lazy SNI TLS acceptor, per-connection supervisor, SIGHUP atomic hot reload, graceful drain. |
| `miraserve-bin` | Operator CLI | CLI dispatch (`run`, `check`, `reload`, `cert`, `import`, `publish`, `keyd`, `service`, `version`), anti-injection service unit generator. |

---

## 3. Continuous Fuzzing Coverage (Threat Model T1)

Standalone `fuzz/` workspace provides 8 `cargo-fuzz` (`libFuzzer`) targets covering untrusted parser boundaries (compile-checked on every PR and smoke-fuzzed weekly in `.github/workflows/ci.yml`):

1. `fuzz_kdl_config` — KDL parser & validator (`miraserve-config`)
2. `fuzz_http_smuggling` — RFC 9110/9112/9113/9114 request normalizer across H1/H2/H3 & preset guards (`miraserve-security`)
3. `fuzz_fastcgi_codec` — FastCGI v1.0 header/record/params & CGI response parser (`miraserve-fastcgi`)
4. `fuzz_rfc9421_bot_auth` — RFC 9421 `Signature-Input` / `Signature` header parser (with a pre-registered test key for Ed25519 verification when inputs supply matching valid headers; `miraserve-ai`)
5. `fuzz_mcp_jsonrpc` — MCP Gateway duplicate-key JSON parser, depth bounds, tool RBAC & `tools/list` filter (`miraserve-ai`)
6. `fuzz_telemetry_redact` — Secret redaction & structured log formatter (`miraserve-telemetry`)
7. `fuzz_migrate_parsers` — Nginx/Caddy/Apache/OLS config importers (`miraserve-migrate`)
8. `fuzz_publish_preflight` — Publish HTML inline-script, CSP, secret, and filename preflight scanner (`miraserve-publish`)

Run locally (requires nightly Rust + `cargo-fuzz`):

```bash
cd fuzz
cargo +nightly fuzz run fuzz_http_smuggling -- -max_total_time=60
```

---

## 4. Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-targets --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo deny check
./scripts/verify-vendor-h2.sh
./scripts/verify-h2-graph.sh
./scripts/audit-vendor-h2.sh
cargo check --manifest-path fuzz/Cargo.toml --bins
```

The three vendored-`h2` verification scripts above run in CI (`.github/workflows/ci.yml`) and the release workflow (`.github/workflows/release.yml`). When building from source, run `./scripts/verify-vendor-h2.sh` before `cargo +1.95.0 build --release --locked --bin miraserve`, and run `./scripts/test-vendor-h2.sh` on every upstream refresh.
