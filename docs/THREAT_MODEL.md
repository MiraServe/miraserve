# MiraServe — Threat Model & Security Architecture

This document defines the assets, trust boundaries, adversary classes, and concrete security invariants that govern every design and code change in MiraServe.

---

## 1. Protected Assets

| Asset | Sensitivity |
| :--- | :--- |
| **TLS Private Keys & ACME Account Keys** | Critical |
| **Upstream Credentials (mTLS keys, OAuth secrets, API tokens)** | Critical |
| **AI Deployment Signing Keys & Release Store** | Critical |
| **Host Filesystem outside Configured Document Roots** | High |
| **Worker Process Availability & Memory** | High |
| **MCP Tool Access Policies (RBAC)** | High |
| **Request / Response Confidentiality & Privacy** | Medium–High |

---

## 2. Trust Boundaries

```text
[ Untrusted Internet Clients / Bots ]
        │
        ▼  TB-1: Network Edge (TCP/UDP, TLS 1.3 + PQC, QUIC anti-amplification)
[ Worker Process (Linux Landlock + seccomp; optional keyd inbound signing) ]
        │
        ├──► TB-2: IPC to miraserve-keyd (Restricted Unix socket / loopback TCP HMAC: public chains + handshake signing)
        ├──► TB-3: WASM Plugin Sandbox (Wasmtime wasi:http: strict fuel + RAM + capability caps)
        ├──► TB-4: Filesystem Boundary (opened document root; Linux openat2 or component walk)
        ├──► TB-5: AI Publish Gate (Ed25519 signature + pre-flight checks -> Atomic Release Swap)
        └──► TB-6: Backend Boundary (mTLS Reverse Proxy / Isolated PHP-FPM FastCGI / MCP Server)
```

---

## 3. Threat Analysis & Mitigations

### T1. Rust runtime and parser testing
- **Mitigations:**
  - The 15 shipped MiraServe workspace crates forbid unsafe Rust and deny the Clippy `unwrap_used`, `expect_used` and `panic` lints. The tests-only 16th workspace member (`miraserve-alloc-tests`) contains one `unsafe impl GlobalAlloc`, and third-party dependencies — including the vendored `h2` crate and the `aws-lc-rs` cryptography library — contain `unsafe` Rust or C/assembly code.
  - No OpenSSL C linkage (`cargo-deny` explicitly bans `openssl` / `openssl-sys`); TLS uses rustls with the aws-lc-rs provider.
  - CI compile-checks eight fuzz targets and schedules weekly smoke runs.

### T2. Inbound TLS Signing-Key Isolation
- **Design & Behaviour:**
  - In split-daemon mode, the worker's TLS set-up (inbound TLS resolver) obtains public certificate chains from `miraserve-keyd` and delegates handshake signatures to it without loading configured signing keys (`server.tls.key`, `site[N].tls.key`), and the worker's credential inventory does not open a configured signing key nor another inventory entry that is the same file by name or, on Unix, by `(device, inode)` read from metadata. Outbound mTLS client keys are loaded by the worker. Reloading the worker refreshes its view of the running `keyd` certificate table.
  - In `split-daemon` mode, reserve each inbound signing key for that purpose. `E109` identifies an `owner-dir` site with its own TLS certificate or key, a configured key path equal to or beneath a `read-tree`, `socket-tree` or `acme-webroot`, or a lexical match with a configured certificate, client CA, upstream TLS file or basic-auth users file. Store signing keys according to the layout in `docs/DEPLOYMENT.md` §2.3.
  - Run `miraserve keyd` under a dedicated non-root account. `miraserve keyd --key-storage enforce` checks opened descriptors and reads both PEM inputs from the checked descriptors before binding (on Linux and macOS; on Windows and other unsupported platforms, use compat mode as enforce is unavailable), and `miraserve keyd --check-storage` runs the startup enforcement loader without binding the keyd endpoint. See `docs/DEPLOYMENT.md` §2.3 for platform details, preflight usage, and key rotation and recovery steps.
  - In in-process mode, MiraServe can request the CA's `shortlived` profile and use RFC 9773 ARI to schedule renewal.
  - The TLS file loader wraps raw private-key bytes in `Zeroizing`.

### T3. TLS key exchange and ECH configuration
- **Mitigations:**
  - TLS 1.3 only by default; `X25519MLKEM768` (RFC 10024) post-quantum hybrid key exchange prioritized by default.
  - Omit `ech`, `ech-public-name` and `ech-rotate` from the TLS configuration.

### T4. HTTP framing and connection limits
- **Mitigations:**
  - Strict RFC 9110/9112 normalizer rejecting duplicate `Content-Length`, simultaneous `CL`+`TE`, obs-fold lines, and invalid header bytes.
  - Hard per-connection caps on H2 `RST_STREAM` rate, `CONTINUATION` bursts, HPACK memory, and concurrent streams.
  - Timeout and minimum-rate settings are defined in `server.timeouts`.
  - QUIC 3x anti-amplification and cryptographic retry tokens enforced via `quinn`.

### T5. Static files and PHP-FPM
- **Mitigations:**
  - Static serving resolves files relative to an opened document root. Linux uses `openat2` where available and a component walk where required. Linux workers support Landlock and seccomp. MiraServe also runs on macOS and Windows.
  - FastCGI runs PHP strictly out-of-process (`php-fpm`), never in MiraServe's process.
  - `preset "wordpress-hardened"` denies dotfile access (`.git`, `.env`), blocks `xmlrpc.php`, blocks `.php` execution under uploads, and applies GCRA rate limits on `wp-login.php`.

### T6. Publishing and MCP authorization
- **Mitigations:**
  - MiraServe stores versioned releases, verifies the configured Ed25519 bundle signature, runs the site's configured preflight checks, and atomically selects the active release. Rollback selects a retained release after verification. The MCP endpoint supports Ed25519, JWT and site-scoped mTLS authentication.
  - `no-inline-scripts` checks active markup during publish preflight. Set the site's `Content-Security-Policy` header to `script-src 'none'` when scripts must be disabled.
  - The MCP gateway can publish protected-resource metadata, validate configured JWT claims, and apply its route's tool allow and deny rules.
  - RFC 9421 / Web Bot Auth cryptographically verifies bot identity.

### T7. WebAssembly plugins
- **Mitigations:**
  - The plugin runtime supports WebAssembly core modules and `wasi:http` components.

---

## 4. Explicit Security Non-Goals
- Backend application logic is outside MiraServe’s scope.
- MiraServe does **not** protect against a compromised host root user or compromised kernel.
- MiraServe does **not** eliminate L3/L4 volumetric network DDoS that saturates physical NIC bandwidth (requires upstream BGP/anycast scrubbing).
