# MiraServe Production Deployment Guide

This guide covers hardened production deployments across Linux (`systemd` + `.deb`/`.rpm`), rootless distroless OCI containers, macOS (`launchd` + Homebrew), and development/non-production Windows setups (boot-time Scheduled Task under `NT AUTHORITY\LOCAL SERVICE`).

---

## 1. Security Defaults Checklist

Before deploying to production, verify that your deployment preserves MiraServe's hardened defaults:

- **TLS 1.3 only + Post-Quantum Hybrid KEX (`X25519MLKEM768`)** by default. Only enable `compat-tls-1-2 #true` on legacy sites that explicitly require TLS 1.2.
- **Dual-Stack IPv4 + IPv6 by default:** Bare `":443"` and `":80"` listeners automatically bind both `0.0.0.0:<port>` and `[::]:<port>` (`IPV6_V6ONLY = true`) on TCP and QUIC UDP, with graceful fallback to IPv4-only if the host kernel has IPv6 disabled.
- **Never run as `root`:** Bind `:80`/`:443` via Linux `AmbientCapabilities=CAP_NET_BIND_SERVICE` under a dedicated unprivileged `miraserve` service account.
- **Always pre-validate configs and on-disk files as the worker user:** Run `sudo -u miraserve miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl` in CI and before `systemctl reload miraserve`.
- **Connection Caps, Trusted Proxies & Timeouts:** By default MiraServe enforces `max-connections 16384` globally, `max-connections-per-ip 128` per IPv4 / IPv6 `/64` (with an automatic `4x` IPv6 `/48` aggregate cap), `max-body-duration "1h"`, and global upstream timeouts (`upstream-connect-timeout "10s"`, `upstream-response-timeout "60s"`, `upstream-body-idle-timeout "60s"`). When deployed behind a CDN or load balancer, configure `server { limits { trusted-proxies "127.0.0.1/32" "10.0.1.10/32" } }` with your exact front proxy IPs (or narrow CIDRs `>= /24` IPv4 / `>= /64` IPv6) so trusted proxies are exempt from per-IP connection caps and rate limiting derives the client IP via right-to-left `X-Forwarded-For` peeling. For long-lived SSE routes, override `upstream-body-idle-timeout` directly inside the route's `reverse-proxy { ... }` block (up to `24h`), and for shared NAT API-key rate limits tune `ip-ceiling-multiplier` (default `10`) and `max-keys-per-ip` (default `64`) on `rate-limit`.
- **Upstream Connection Sizing with `server { workers ... }` (Linux):** Shared mode uses the multi-thread Tokio runtime. Dedicated mode adds one single-thread loop per worker. Each reverse-proxy route has a request client and an HTTP/1.1 upgrade/`preserve-host` client per worker, plus shared clients. Size backend connection and descriptor limits for the worker count. Keep `max-streamed-answers-per-backend` below the PHP pool's `pm.max_children`.
- **Verifying Release Artifacts:** For the 0.1.14 downloads, obtain `SHA256SUMS` from the download directory and run `sha256sum --ignore-missing -c SHA256SUMS`. For a release published by `.github/workflows/release.yml`, use the assets attached to that release. Run the Cosign and attestation commands when their corresponding artifacts are present. Use the Homebrew commands when the release includes a stamped formula. When building from a source checkout or source archive (`Cargo.toml`, `Cargo.lock`, `crates/`, and `vendor/` are all required), run `./scripts/verify-vendor-h2.sh` and `./scripts/verify-h2-graph.sh` before `cargo +1.95.0 build --release --locked --bin miraserve` to authenticate the vendored `h2` patch.

### 1.1 Release Checklist (Tag & Formula Verification)

Before tagging or publishing a release, confirm every gate passes on the extracted source archive:

1. **Tag ancestry & ownership:** The tag commit is reachable from `origin/main`, any changes under `vendor/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `scripts/*h2*.sh`, `packaging/homebrew/miraserve.rb`, `.github/workflows/{ci,release}.yml`, or `.github/CODEOWNERS` have been reviewed by the owner designated in `.github/CODEOWNERS`, and required Code Owners review is enabled in the repository's branch-protection or ruleset settings.
2. **Pre-compile archive freeze & provenance/graph/integrity gates:** `.github/workflows/release.yml` creates and uploads `miraserve-<tag>-src.tar.gz` and records its SHA-256 as a job output *before* compiling any project code, then runs `./scripts/verify-vendor-h2.sh`, `./scripts/verify-h2-graph.sh` (all five release targets), `./scripts/audit-vendor-h2.sh` (actual RustSec advisory-db revision + crates.io sparse index check), and `./scripts/test-verify-vendor-h2.sh` on the extracted archive; every downstream job (and a post-build re-check in `verify`) verifies the archive against that frozen job-output digest rather than trusting a digest file that travelled with it.
3. **Exact source build from extracted archive root:** `cargo +1.95.0 build --release --locked --bin miraserve` succeeds from the extracted `miraserve-<tag>-src.tar.gz` root.
4. **Homebrew formula check:** Keep the repository formula template valid (`packaging/homebrew/miraserve.rb`, including installing `vendor/h2/LICENSE` as `LICENSE-h2-MIT`). `.github/workflows/release.yml` validates the template in `verify`, stamps the exact `github.repository` into `homepage`, `url`, and `head` alongside the tag and frozen source-archive SHA-256 into the published `miraserve.rb` release asset, and checks that no placeholder remains and every field matches the publishing repository and frozen digest. Use the stamped `miraserve.rb` release asset for the Homebrew tap.

```bash
# For the 0.1.14 downloads, obtain SHA256SUMS from the download directory:
sha256sum --ignore-missing -c SHA256SUMS

# For a release published by .github/workflows/release.yml, use the assets attached to that
# release. Run the Cosign and attestation commands when their corresponding artifacts are present.
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp "^https://github\.com/miraserve/miraserve/\.github/workflows/release\.yml@" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

sha256sum -c SHA256SUMS.txt --ignore-missing

# Or verify SLSA Build Level 2 provenance via GitHub CLI when present
gh attestation verify "${ARTIFACT:?set ARTIFACT to the downloaded archive}" --repo miraserve/miraserve
```

---

## 2. Hardened Linux Deployment (`systemd`)

### 2.1 Package Installation (`.deb` / `.rpm`)

```bash
# Debian / Ubuntu
sudo apt install ./miraserve_*_amd64.deb

# RHEL / Fedora / AlmaLinux / Rocky Linux
sudo dnf install ./miraserve-*.x86_64.rpm
```

The packages automatically create the unprivileged `miraserve` and `miraserve-keyd` accounts (`sysusers.d`), restricted state/runtime/key directories (`tmpfiles.d`: `/run/miraserve`, `/run/miraserve-keyd` `2750 miraserve-keyd:miraserve`, `/var/lib/miraserve/acme` `0700`, `/var/lib/miraserve/releases`, `/etc/miraserve/conf`, `/etc/miraserve/certs`, `/etc/miraserve/keys` `0700 miraserve-keyd:miraserve-keyd`, `/etc/miraserve/lists` `0750 root:miraserve`), install the starter KDL config at `/etc/miraserve/conf/miraserve.kdl` (migrating any legacy `/etc/miraserve/miraserve.kdl`), generate a per-host localhost starter certificate under `/etc/miraserve/certs/starter.{crt,key}` for the first service start, and install hardened systemd unit files under `/usr/lib/systemd/system/`.

### 2.2 Generating Custom Hardened Units (`miraserve service`)

You can regenerate customized unit files at any time:

```bash
# Unprivileged HTTP/QUIC worker (with Wasmtime JIT support)
sudo miraserve service generate --target systemd \
  --binary /usr/bin/miraserve \
  --config /etc/miraserve/conf/miraserve.kdl \
  --acme-dir /var/lib/miraserve/acme \
  --output /etc/systemd/system/miraserve.service --force

# If WASM plugins are NOT used, pass --no-wasm to enforce MemoryDenyWriteExecute=yes:
sudo miraserve service generate --target systemd --no-wasm \
  --output /etc/systemd/system/miraserve.service --force

# Opt-in: `--allow-openat2` omits `RestrictSUIDSGID=yes` from the generated worker unit.
# Check the effective unit, kernel, and outer policy.
# Before enabling `--allow-openat2`, keep in-process seccomp enabled. Require `nosuid` on every
# mount through which a service-writable file can be executed. Check the service and host views,
# bind aliases, and separately mounted descendants. Include service-private `/tmp`, `/var/tmp`,
# and `ReadWritePaths`. When Landlock is inactive, also include `/dev/shm` and every directory
# writable under the unit and its Unix permissions. If the system manager sets
# DefaultRestrictSUIDSGID=yes, set RestrictSUIDSGID=no in this worker unit's drop-in:
sudo miraserve service generate --target systemd --allow-openat2 \
  --output /etc/systemd/system/miraserve.service --force

# Inspect writable paths before enabling --allow-openat2 (pass the EXACT same grant-affecting
# flags, working directory, user, and LimitNOFILE as the service's ExecStart: --acme-dir,
# --log-file, --access-log, --security-log, --log-max-bytes, --log-keep,
# --keyd-auth-secret-file, --no-sandbox; `miraserve version` advertises `writable-set`):
miraserve check --writable-set --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl
miraserve service generate --target systemd --allow-openat2 --print-writable-set
```

**Writable-set record grammar in 0.1.8 (available on every platform):**

- Run the report as the service user with the service's working directory, grant-affecting flags and `LimitNOFILE`. Correct an ACME ownership error or a descriptor-exhaustion error and rerun the report. Use the output only after exit status zero.
- One record per line; fields are separated by a single ASCII space; the path is everything after the second space (paths may contain spaces in Landlock records). Write/flush errors on the report's stdout exit non-zero.
- **`miraserve check --writable-set <config>` reports MiraServe's Landlock writable policy.** It runs an inspection startup classification and policy preparation pass mirroring `miraserve run`'s quarantine, policy, and CLI log-binding steps (run it with the exact same `--acme-dir`, `--log-file`, `--access-log`, `--security-log`, `--log-max-bytes`, `--log-keep`, `--keyd-auth-secret-file`, and `--no-sandbox` flags, working directory, user, and `LimitNOFILE` as `ExecStart`; relative log destinations resolve against the process working directory) and reports every directory `run` would ask Landlock to make writable.
  - **State line (first line):** `landlock enforced abi=<n>` (ABI 5+, Linux 6.10+), `landlock partial abi=<n>` (ABI 1–4, Linux 5.13–6.9), `landlock disabled` (Linux only, no ABI probe), or `landlock unavailable`. `landlock unavailable` means the check is running off Linux or its Linux version query did not establish ABI 1 or later. On Linux with Landlock enabled, use the ABI reported in the service environment. Use ABI 2 or later for cross-directory rename and link operations, ABI 3 or later for truncation controls, and ABI 5 or later for the full target policy. The state line reflects the checking environment; `miraserve run` fails closed if Landlock enforcement fails at startup.
  - **Superset rule:** when enforcing, `check --writable-set` may list a candidate path that `run` ultimately does not grant (for example, a quarantined tenant site's publish store or FastCGI socket, or an absent directory that `run` cannot create), and **never** omits a directory that `run` can grant, including directories startup itself creates (such as an initially absent `socket-tree` whose parent is created for a non-rotating log):
    - `writable landlock <path>` for existing pinned directories/sockets: on Linux, `<path>` is derived from the pinned descriptor (`/proc/self/fd`) and verified by `(st_dev, st_ino)` against the current pathname. If `/proc/self/fd` is unavailable or the pinned descriptor's name lookup cannot be resolved, the command fails (non-zero exit, empty stdout) — an unresolvable name lookup is an inspection failure, not a `writable-missing` record.
    - `writable-missing landlock <path>` strictly for absent or unopenable candidate writable grants (`ENOENT`, `EACCES`, `ELOOP`, `ENOTDIR`) and candidate writable paths of sites quarantined during classification (printed as their absolute lexical paths; no candidate is ever dropped silently or filtered by the inspecting account's permissions).
  - **ACME directory validation, resource failures, and hard errors:** `check --writable-set` validates the effective `--acme-dir` unconditionally (refusing forbidden directories such as `/etc` with the inspection's own diagnostic, and refusing symlinked leaves/ancestors, unsafe group/world-writable ancestors, and wrong ownership via read-only private-directory checks; on Unix the ACME inspection checks directory type, ownership, mode and ancestors; on other platforms it checks directory type). Documented hard rejections — unsafe non-tenant docroot, rotating-log overlap (when the overlapped document root belongs to an `owner-dir` tenant, that tenant can be quarantined instead and the inspection completes), forbidden `--acme-dir`, forbidden `read-tree`/`socket-tree`, a forbidden `ai-publish.storage` target (including a symlink to a forbidden directory) on a site that is **not** quarantined (read the quarantine report alongside the writable-set report), pin identity mismatch, unavailable `/proc/self/fd` name lookup, non-UTF-8 paths, or control characters in path-valued CLI options or writable-candidate config paths — exit non-zero with empty stdout. The report never omits a candidate writable path because of a resource failure it detects; a detected resource failure (`EMFILE`/`ENFILE`/`ENOMEM`) while building the reported policy fails the inspection (non-zero exit, empty stdout). Inspection may also fail under a low descriptor limit where `run` would succeed, so run the inspection with the service's `LimitNOFILE`. Every line written by the two report command handlers to stderr and stdout escapes all C0, DEL, and C1 control characters.
- **`miraserve service generate --target systemd` (and `--target systemd-keyd`) `--print-writable-set` lists rendered unit directives (and takes the report branch before reading `--config`, so a FIFO `--config` does not block it). Inspect the effective mounts separately.** Plain `miraserve service generate` (without `--print-writable-set`, across every target) is unaffected: it runs the same validation and rendering as before the report mode existed (every input 0.1.4 accepted is accepted and rendered as in 0.1.4). When `--print-writable-set` is given, the report refuses path spellings it cannot represent exactly, including some systemd would normalise, such as a trailing slash, duplicate slashes, or `.` segments, and also `..` segments, which systemd refuses as well (non-zero exit, empty stdout; plain generation is unaffected): `--binary`, `--config`, `--auth-secret-file`, and the full `--keyd-socket` endpoint in `ExecStart` accept quoted spaces; `--acme-dir` on `systemd` is quoted in every directive (`ExecStart*` and `ReadWritePaths=-"..."`) so spaced normalized absolute paths (such as `"/var/lib/custom acme/state"`) are accepted while relative paths, `/`, trailing/`//` slashes, and `.`/`..` segments are refused; strict unquoted path validation (additionally refusing whitespace including non-ASCII whitespace, quotes, backslashes, and globs `*`, `?`, `[`, `]`) applies only to the **parent directory** of Unix `--keyd-socket` on `systemd-keyd` (so a space confined to the socket filename under a clean parent such as `"/run/miraserve-keyd/signer A.sock"` is accepted, and `/`, `/run`, or `/var/run` parents are refused — dedicate the `--keyd-socket` parent directory to `miraserve-keyd`, as `tmpfiles.d` sets mode `2750` and ownership of `--user`, default `miraserve-keyd`, on it); loopback `tcp://...` endpoints are validated with `KeydEndpoint::parse` without whitespace, quotes, or backslashes. With `--print-writable-set`, it prints `writable unit <path>` for every rendered unit writable directive and `writable unit-private-tmp /tmp` and `writable unit-private-tmp /var/tmp` when `PrivateTmp=yes` (note: systemd normally bind-mounts service-private directories for `PrivateTmp=yes`, not always a tmpfs, and its backing differs from host `/tmp` and `/var/tmp`). An unused `--log-dir` on `--target systemd` is omitted, and the default main worker unit does not list `/run/php` (passing `--acme-dir /run/php` explicitly adds `/run/php` to `ReadWritePaths=`).
- **Mount verification checklist before enabling `--allow-openat2`:**
  - Before enabling `--allow-openat2`, keep in-process seccomp enabled. Require `nosuid` on every mount through which a service-writable file can be executed. Check the service and host views, bind aliases, and separately mounted descendants. Include service-private `/tmp`, `/var/tmp`, and `ReadWritePaths`. When Landlock is inactive, also include `/dev/shm` and every directory writable under the unit and its Unix permissions.
  - Resolve each `writable-missing` entry before accepting the inventory. Check the path's type, accessibility and quarantine status. Create an absent directory or let the designated producer create an absent socket, then rerun both the configuration check and writable-set report.
  - For a custom publish store or rotating-log directory outside the unit's existing writable directories, provision the directory with service-user write access and add its absolute path to the worker unit's `ReadWritePaths=`. Regenerate or update the unit, then run `systemctl daemon-reload` before restarting.
  - When decoding mount paths, remember that `findmnt -r` uses **hexadecimal** `\xHH` escapes (e.g. `\x20` for space), whereas Linux kernel `/proc/self/mountinfo` uses **octal** `\NNN` escapes (e.g. `\040` for space); decode escaped output before comparing against literal paths.

**Opt-in static file cache (`file-cache "<window>"`) notes:**

- File-cache admission requires an eligible lookup using `openat2`. Check `openat2` availability in the service environment.
- Use `file-cache` only on document roots whose trees are replaced atomically as immutable release directories rather than renamed in place.

```bash
# Optional: Split-privilege TLS signing vault (Threat Model T2; runs under distinct UID/GID `miraserve-keyd`)
sudo miraserve service generate --target systemd-keyd \
  --config /etc/miraserve/conf/miraserve.kdl \
  --keyd-socket /run/miraserve-keyd/keyd.sock \
  --output /etc/systemd/system/miraserve-keyd.service --force

sudo systemctl daemon-reload
```

On hosts with many CPU cores, the service unit can set `Environment=MALLOC_ARENA_MAX=2` in a systemd drop-in.

### 2.3 Split-Privilege `miraserve-keyd` Mode (Threat Model T2)

In split-daemon mode, the worker's TLS set-up (inbound TLS resolver) obtains public certificate chains from `miraserve-keyd` and delegates handshake signatures to it without loading any configured signing key (`server.tls.key`, `site[N].tls.key`), and the worker's credential inventory does not open a configured signing key, nor another inventory entry that is the same file by name or, on Unix, by `(device, inode)` read from metadata. Outbound mTLS client keys are loaded by the worker. Reloading the worker refreshes its view of the running `keyd` certificate table.

**Key-storage layout:** Store each signing key in a directory used only for keys, owned by the `miraserve-keyd` account, mode `0700`, with key files mode `0600`, outside every directory the worker may read, and keep each signing key at a single hard link. Keep public certificate chains separate in a worker-readable directory (such as `/etc/miraserve/certs/`). Do not configure a signing key as another file input: configuration load rejects (`E109`) a signing key lexically inside `server.sandbox.read-tree`, `server.sandbox.socket-tree`, or `server.acme-webroot`, or sharing a lexical path with `server.tls.cert`, `site[N].tls.cert`, `server.tls.client-ca`, `site[N].tls.client-ca`, `upstream-tls.ca-cert`, `upstream-tls.client-cert`, `upstream-tls.client-key`, or `basic-auth` (users file).

**Transport and unit settings** (`packaging/systemd/miraserve-keyd.service`, `packaging/systemd/miraserve.tmpfiles`, `crates/miraserve-bin/src/service.rs`, `crates/miraserve-tls/src/keyd.rs`):

- **Unix socket transport (packaged default):** `miraserve-keyd` runs under distinct OS UID & primary GID `miraserve-keyd` (`SupplementaryGroups=miraserve`) with no capabilities, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `UMask=0027`, and `MemoryDenyWriteExecute=yes`. Systemd tmpfiles (`packaging/systemd/miraserve.tmpfiles`) provisions `/run/miraserve-keyd` with mode `2750` (setgid `miraserve-keyd:miraserve`), while `miraserve keyd` runs with `--allow-peer-user miraserve`, creating a `0660` Unix socket where kernel `SO_PEERCRED` authorizes only the exact `miraserve` worker UID (and `keyd`'s own UID). Running `miraserve keyd --socket <path>` directly with `--allow-peer-user` or `--allow-group-peers` creates a missing parent directory with mode `0750` subject to umask (`crates/miraserve-tls/src/keyd.rs`); running `miraserve keyd --socket <path>` directly without those flags uses socket mode `0600` (same UID only).
- **Loopback TCP transport:** Direct invocation runs `miraserve keyd --socket tcp://127.0.0.1:9444 --config /etc/miraserve/conf/miraserve.kdl --auth-secret-file /etc/miraserve/auth/keyd.secret`. Unit generation uses `miraserve service generate --target systemd-keyd --keyd-socket tcp://127.0.0.1:9444 --auth-secret-file /etc/miraserve/auth/keyd.secret ...`, which emits `PrivateNetwork=no`, `RestrictAddressFamilies=AF_INET AF_INET6`, `UMask=0077`, `SupplementaryGroups=miraserve`, no capabilities, and `MemoryDenyWriteExecute=yes`. The auth secret file holds UTF-8 text encoding a 32-byte HMAC-SHA256 secret (standard Base64 or 64 hex digits; read by `load_keyd_auth_secret_file` / `parse_keyd_auth_secret` in `crates/miraserve-tls/src/keyd.rs`), passed via `--auth-secret-file` to `miraserve keyd` and `--keyd-auth-secret-file` to `miraserve run` and `miraserve check --fs`.

For `/etc/miraserve/keys`, the package and service configuration set:

- **OS DAC:** Packaging sets `/etc/miraserve/keys` to `0700 miraserve-keyd:miraserve-keyd` and key files to `0600` (worker runs as UID `miraserve`).
- **systemd mount namespace:** The shipped `miraserve.service` unit unconditionally sets `InaccessiblePaths=-/etc/miraserve/keys` (starter/in-process certs live under `/etc/miraserve/certs/` instead).
- **Linux Landlock LSM:** MiraServe stores its default config under `/etc/miraserve/conf/miraserve.kdl` (not an ancestor of `/etc/miraserve/keys`) so atomic-rename `SIGHUP` reloads work cleanly under Landlock. In `split-daemon` mode, MiraServe refuses to widen any parent directory rule that is an ancestor of `/etc/miraserve/keys` or any configured `tls.key`, logs a startup advisory whenever a reloadable file falls back to an exact-file rule, and requires a restart before switching `server.tls.key-isolation` on reload. (When pairing Certbot with `split-daemon` mode, use a Certbot `--deploy-hook` to copy `fullchain.pem` into `/etc/miraserve/certs/` and `privkey.pem` into `/etc/miraserve/keys/` with `0600 miraserve-keyd:miraserve-keyd`, rather than pointing both `cert` and `key` at the same `/etc/letsencrypt/live/<site>/` directory.)

> **Static serving, file cache, and custom error pages in `split-daemon` mode:** When the inventory skips a configured signing key, the worker logs a warning for that compilation, refuses multi-linked static files, skips file-cache use, and uses fresh Linux static lookups. For an absolute error page outside the site root, the worker uses the built-in page if any configured signing key lacks a metadata identity or if the candidate page matches a signing key.

> **Per-tenant key pairs in `split-daemon` mode:** In this release, an `owner-dir` tenant site that declares its own `site.tls` certificate or key is rejected at configuration load (`E109`) when `key-isolation "split-daemon"` is enabled. Tenant sites using the server certificate pair stay available.

> **Upgrade note for pre-0.1.0 split-daemon installs:** The package `postinstall` script automatically migrates `/etc/miraserve/miraserve.kdl` → `/etc/miraserve/conf/miraserve.kdl` and re-owns `/etc/miraserve/keys` to `miraserve-keyd:miraserve-keyd` (`0700` dir, `0600` files). If your config still references the legacy `/run/miraserve/keyd.sock` path, update `keyd-socket` to `/run/miraserve-keyd/keyd.sock` and restart both `miraserve-keyd` and `miraserve`.

Before switching to `split-daemon`, provision a certificate and signing key for every site through the server pair or a supported site pair. Use an external issuer for renewals. If `E106` reports that split-daemon mode requires manual certificate and key pairs, provision them and remove the built-in `acme` block. Remove unused ACME state after the transition.

1. Place private keys in `/etc/miraserve/keys/` per the key-storage layout above and public certificate chains in `/etc/miraserve/certs/`.
2. Configure `key-isolation "split-daemon"` and `keyd-socket "/run/miraserve-keyd/keyd.sock"` in `server { tls { ... } }`.
3. Regenerate the worker unit with `--split-keyd` (for `Wants=miraserve-keyd.service`), start `miraserve-keyd.service` first so `check --fs` can reach it, validate the configuration as `miraserve`, and then enable and start `miraserve.service`:

```bash
sudo miraserve service generate --target systemd --split-keyd \
  --output /etc/systemd/system/miraserve.service --force
sudo systemctl daemon-reload
sudo systemctl enable --now miraserve-keyd.service
sudo -u miraserve miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl
sudo systemctl enable --now miraserve.service
```

> **Optional Loopback TCP Mode:** On platforms without Unix socket `SO_PEERCRED` or across containers sharing a network namespace, run `miraserve keyd` directly with `--socket tcp://127.0.0.1:9444 --config /etc/miraserve/conf/miraserve.kdl --auth-secret-file /etc/miraserve/auth/keyd.secret`, or generate systemd units with `miraserve service generate --target systemd-keyd --keyd-socket tcp://127.0.0.1:9444 --user miraserve-keyd --auth-secret-file /etc/miraserve/auth/keyd.secret` (and `--target systemd --split-keyd --auth-secret-file /etc/miraserve/auth/keyd.secret` for the worker, which passes `--keyd-auth-secret-file` to `miraserve run` and `miraserve check --fs`). The auth secret file holds UTF-8 text encoding a 32-byte HMAC-SHA256 secret (standard Base64 or 64 hex digits; parsed by `load_keyd_auth_secret_file` / `parse_keyd_auth_secret` in `crates/miraserve-tls/src/keyd.rs`). The generated loopback-TCP unit sets `PrivateNetwork=no`, `RestrictAddressFamilies=AF_INET AF_INET6`, `UMask=0077`, and `SupplementaryGroups=miraserve`. Because two different users read the secret file (`miraserve-keyd` and `miraserve`), a `0600` file cannot work: create it as `0640 root:miraserve`, keep it outside every document root, and never make it world-readable.

#### Key-Storage Check (`--key-storage`, `--log-format`, `--check-storage`)

By default, keyd uses the existing loader. To see how the configured keys would fare under enforcement, run `miraserve keyd --check-storage`. The key-storage option applies to `miraserve keyd`. Existing `miraserve check` reports and exit statuses are unchanged by this option.

Run `miraserve keyd` under a dedicated non-root account. With `--key-storage enforce` on Linux, keyd checks each file-backed key and its immediate directory through opened descriptors before loading the pair. It checks their observed owner and modes, the key’s single link, filesystem and mount identity, the directory’s access and default ACLs, the file’s access ACL, the key-path ancestors, and the distinct immediate certificate directory. It reads both PEM inputs from the checked descriptors.

On macOS, `--key-storage enforce` walks path components without following symlinks (descending through `/private/etc` and `/private/var` for the root `etc` and `var` links), checks opened directory and regular-file descriptors for observed owner and exact modes on the key and its immediate directory (`0400`/`0600` file, `0500`/`0700` directory), key-path ancestor owner and directories without group or other write permission, one hard link, same device, and distinct immediate certificate directory and file, and reads both PEM inputs from the checked descriptors. Verify Darwin ACLs, filesystem type, and mounts separately.

On Windows, use compat mode. Use `--key-storage enforce` on Linux or macOS. Verify key permissions, Windows ACLs, owner SIDs, and service account separation separately. On platforms other than Linux and macOS, use compat mode (enforce is available on Linux and macOS).

Pass `--log-format text` (default) or `--log-format json` to select the format for enforce-mode key-storage records (enforce refusals and enforce summaries) while keeping existing daemon logs on their original streams.

`miraserve keyd --check-storage` uses the startup enforcement loader without binding the keyd endpoint. It reports a process or configuration failure, or the results for the candidate slots, on stdout (`--format text` by default, or `--format json`) while writing ancillary warnings to stderr. Run it with the deployed service settings before enabling enforcement.

The example below reproduces the packaged Unix unit’s settings in a transient unit. Check the effective unit and all drop-ins. Use its binary, root, working directory, identity, groups, mount restrictions, credentials, environment, endpoint and complete key-selection arguments. An unprefixed `ExecStartPre=` runs with the unit’s configured execution settings. Each result describes the checking process and the files it opened at that time. Startup repeats enforcement. Install a gating precheck only on an explicitly enforced service.

```bash
sudo systemd-run --wait --pipe --collect --quiet \
  -p User=miraserve-keyd -p Group=miraserve-keyd -p SupplementaryGroups=miraserve \
  -p PrivateNetwork=yes -p RestrictAddressFamilies=AF_UNIX \
  -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes \
  -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectKernelLogs=yes \
  -p ProtectControlGroups=yes -p ProtectClock=yes -p ProtectHostname=yes \
  -p RestrictNamespaces=yes -p RestrictRealtime=yes -p RestrictSUIDSGID=yes \
  -p LockPersonality=yes -p MemoryDenyWriteExecute=yes -p SystemCallArchitectures=native \
  -p CapabilityBoundingSet= -p AmbientCapabilities= -p NoNewPrivileges=yes \
  -p ReadOnlyPaths=/etc/miraserve -p ReadWritePaths=-/run/miraserve-keyd -p UMask=0027 \
  /usr/bin/miraserve keyd --check-storage \
    --socket /run/miraserve-keyd/keyd.sock \
    --config /etc/miraserve/conf/miraserve.kdl \
    --allow-peer-user miraserve
```

#### Rotating Keys and Recovering Split-Daemon Services

Rotate keys during a controlled maintenance interval. Restart keyd, verify readiness, then restart the worker and verify its live certificates.

For a split service using enforcement, follow these steps. For a compat service, use the same maintenance hold, restart, live verification and recovery steps. A storage preflight is optional for compat.

1. **Stage a complete generation.** Write the replacement keys and public chains to new immutable paths in their respective directories. Preserve the active files. Stage the candidate KDL at its intended configuration directory, retain the last-good KDL and service arguments, and record the expected public chain for each affected hostname and default certificate.
2. **Check candidates.** For an enforced service, run `miraserve keyd --check-storage` with the candidate inputs and keyd service settings. Run `miraserve check --fs --strict` with the worker’s deployed check arguments, including `--acme-dir`, `--keyd-auth-secret-file` and warning allowlist where applicable, against the candidate KDL. For split mode, this worker check contacts the currently running endpoint. Proceed after the applicable checks pass. For an enforced deployment, confirm that the effective keyd `ExecStart` includes `--key-storage enforce`.
3. **Take the node out of service.** Hold external traffic off the affected listeners, including QUIC where enabled. Wait for in-progress handshakes to drain and stop the worker. Keep a local verification path available and keep the traffic hold until the intended live result is verified. Atomically install the candidate KDL at the path the services actually use. Activate changed unit arguments with the service manager (`systemctl daemon-reload`) before restarting.
4. **Restart keyd and wait for readiness.** Restart the keyd service. Within a bounded maintenance deadline, confirm that the intended service is running and repeat the split worker’s `miraserve check --fs --strict` with the worker’s deployed arguments against the activated config until it succeeds. On timeout or a persistent validation error, enter recovery.
5. **Start and verify the worker.** Start the worker under its deployed unit. Against this node, perform a fresh, non-resumed handshake for each affected SNI and default selection. Compare the served leaf and chain with the staged public material. Include sites affected by reordering, removal or default inheritance. Check the intended site response. Return traffic and retire superseded files after verification succeeds.
6. **Recover both services together.** Keep the traffic hold in place. For an ordinary rollback, stop the worker, restore the complete last-good inputs and arguments, activate changed unit arguments with the service manager before restarting, repeat the applicable checks, restart and probe keyd, then start and verify the worker. If restoring service with keyd down, restore approved inputs, perform the available offline checks, restart keyd, then require the worker’s live `check --fs --strict` before starting the worker. For revocation, keep the affected service withdrawn until a replacement or removal configuration passes the same checks. Use only material approved for continued service.

A worker reload remains an available alternative for an operator who has established that the running worker can reach the replacement socket and all required paths under its startup grants. Require a committed acknowledgement for the intended KDL, no outstanding restart requirement, the expected quarantine result, and the same live verification. If acknowledgement is lost, keep traffic withdrawn and verify the active configuration and served certificates. The simpler packaged procedure above avoids depending on that distinction. Traffic control, immutable publication, selecting the expected chain, rollback eligibility and any termination of established or resumable sessions belong to the operator.

### 2.3a Hosting-Panel Layout (many sites under `/home`, added without restart)

Two defaults fit a single-site server and need changing when a panel manages many accounts:

- **`/home` is hidden.** The generated unit sets `ProtectHome=yes`. `miraserve service generate --target systemd` now emits `ProtectHome=read-only` when the config on disk has a site root or sandbox `read-tree` under `/home`, or when `--home-docroots` is passed. The `miraserve` user still needs ordinary Unix access (group or ACL) to each account's home.
- **Landlock rules are fixed at startup.** A site added by a reload whose document root, PHP socket or certificate is outside the startup policy cannot be served until a restart. An uncovered path needed only by a tenant (`owner-dir`) site quarantines that tenant site (it answers `503` while the rest of the reload succeeds); an uncovered server-wide or non-tenant path refuses the reload (`restart required: path(s) outside the startup Landlock policy: ...`) and the previous configuration keeps serving. List the parent directories once:

```kdl
server {
    sandbox {
        landlock #true
        seccomp "strict"
        read-tree "/home" "/opt/panel/ssl/certs"   // document roots and certificate files
        socket-tree "/run/php"                      // per-account PHP-FPM sockets
    }
}
```

After adding a site, reload and check the reported outcome, quarantined sites and restart requirement. A tree may not be `/`, and may not equal, contain or sit inside `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, `/var/lib/miraserve`, `/run/miraserve*`, `/run/secrets`, `/run/credentials`, `/var/backups`, `/var/mail` or `/var/spool` (`E202`); `check --fs` and startup also refuse a tree that is a symlink into one of them. The trees widen what Landlock permits, not what Unix permissions permit: the worker can open only what its user and groups can.

**Keep granted directories and their parent directories restricted.** Protect every component from `/` down to each configured grant. Keep publish, ACME and rotating-log directories under operator control. Keep the ancestors of exact FastCGI and `keyd` sockets and of each `socket-tree` outside tenant control. Let the designated socket producer create its socket with the configured owner, group and mode.

**Opt-in trusted-path diagnostic (`miraserve check --fs --trusted-paths`, Linux only).** On Linux, `--fs --trusted-paths` walks the configured paths listed here: `server.sandbox` `socket-tree` roots, exact `fastcgi-pass` Unix sockets, `server.tls.keyd-socket`, the ACME directory (`--acme-dir` or default `.miraserve-acme`), rotating log parent directories (`--log-file` and `--access-log` when `--log-max-bytes > 0`, and `--security-log` whenever set), and each site's configured `ai-publish.storage` directory (stopping at the store directory itself). For keyd, specify a Unix endpoint for this check. The ACME path is checked when `--acme-dir` or server ACME is configured. `W034` reports the first trust or inspection problem encountered on a path, including a missing publish-store directory. Use the component, owner and mode when supplied. An absent exact socket beneath a trusted existing parent can produce an informational note. Run the check again after its producer creates the socket. Run it as the service account, or as root with `server.sandbox.user` set, against the same mount view the service uses. Use a dedicated service account, the service's root and mount namespace, and ordinary local filesystems with identity UID mapping. Keep mounts unchanged during the check. Inspect alternate writable views separately. Verify service-user write access to the publish store and check the ownership and permissions of its contents. `W034` counts as a warning for `--strict` unless allowed with `--allow-warning W034`, and existing `--fs` probes run as usual. The additional trusted-path walk reads metadata on configured paths (reading a symbolic link can update its access time) and reads system files for UID mapping, symlink protection, and `server.sandbox.user` lookup. Named producer accounts are looked up in `/etc/passwd` when ownership requires a lookup. Numeric UIDs are used directly.

**Declaring a dedicated socket producer for `--fs --trusted-paths` (Linux only).** `trust-socket-producer` affects only the `miraserve check --fs --trusted-paths` diagnostic. When `miraserve check --fs --trusted-paths` reports `W034` on a socket directory owned by its dedicated service account (such as `/run/php` owned by `www-data` or `/run/miraserve-keyd` owned by `miraserve-keyd`), first verify the reported component, owner, and mode (a real directory with mode `0755`, `0750`, or `2750` and no group or other write permission, under root-owned or service-owned non-sticky parents, with exact Unix endpoints inside it configured as Unix sockets rather than symbolic links). Upgrade every MiraServe program that reads the same configuration file (including `miraserve keyd`, `miraserve publish`, and `miraserve service`) before adding the line. Then add one `trust-socket-producer` line inside the existing `server { sandbox { ... } }` block using the real, symlink-free directory path and an account listed in `/etc/passwd` (for example `/run/php` rather than `/var/run/php`):

```kdl
server {
    sandbox {
        // ... existing sandbox directives ...
        trust-socket-producer dir="/run/php" user="www-data"
    }
}
```

For a split-daemon setup whose keyd socket directory is owned by `miraserve-keyd`, add `trust-socket-producer dir="/run/miraserve-keyd" user="miraserve-keyd"` in the same `sandbox` block. Rerun `miraserve check --fs --trusted-paths` as the service account (or as root with `server.sandbox.user` set).

**Exact Unix socket paths must be sockets (Linux only).** On Linux, a real Unix socket at an exact `fastcgi-pass "unix:..."` or `server.tls.keyd-socket` endpoint (and an explicitly configured `socket-tree` directory) is granted `ReadFile | WriteFile` quietly. Give each exact FastCGI or keyd endpoint its own Unix socket path. Use `socket-tree` for socket directories. Correct every wrong-type endpoint warning. Restart when the corrected path needs a new grant or the keyd socket changes.

**Two start conditions packagers meet.** The ACME state directory (`--acme-dir`) must sit under parents that only root or the service user can write: a group- or world-writable parent without the sticky bit is refused (`private state path ... has unsafe ancestor component`). With log rotation enabled (`--log-max-bytes` above 0) the log directory gets a write grant, so it must not overlap the ACME state directory, a document root, or a directory holding keys, certificates or the config (`resolved log rotation directory ... overlaps ...`); give logs their own directory.

**Do not replace the configuration directory while the server runs.** The sandbox grant for it is bound to the directory that existed at startup. After `rm -rf /etc/miraserve` and a restore, every reload fails with `failed to read configuration file ...: Permission denied` until the service is restarted. Replace files inside the directory (write a new file and rename it over the old one) instead of the directory itself.

**Access log timing.** The access writer normally flushes at 64 KiB or on its 100 ms timer. Monitor the dropped-record counters, drain warnings and final-flush status. If the file cannot be written (a full disk, a quota), up to 1 MiB of lines is kept and retried in the background (100 ms, doubling to every 5 s), older whole lines beyond that are dropped, and the failure and later recovery with the dropped count are reported on stderr (at most once a minute). A line interrupted by a failed write is completed in the same file before anything else. If lines remain unwritten on shutdown, the server reports the unwritten count and exits with a failure status. With rotation, a batch is split between complete lines, and an empty file is never rotated. The runtime log (`--log-file`) is not batched.

**Per-site access-log tags (`log-tag`).** A hosting panel that splits one shared access log across accounts can assign an opaque tag to each `site` block:

```kdl
site "shop.example.com" {
    log-tag "550e8400-e29b-41d4-a716-446655440000"
    owner-dir "/home/usr_shop"
    root "/home/usr_shop/public_html"
}
```

The value must be 1 to 64 printable ASCII bytes (`0x21`–`0x7E`) excluding double quotes (`"`) and backslashes (`\`); spaces, control characters, and non-ASCII bytes are rejected with `E007`. Multiple `site` blocks may share the same `log-tag` value; assign a fresh identifier when a site is recreated if its records must be distinguished. Each `miraserve::access` record emitted for that `site` block appends `log_tag="<value>"` as the final field (after `redacted=<bool>`, optional `deny="<value>"`, and `scheme="http"` on plain HTTP). Access records emitted when no `site` block produced the response (such as pre-site framing or path rejections, unknown-host or TLS mismatch `421` responses, server-level ACME HTTP-01 answers, and server-level deny-list refusals on the redirect branch or Welcome path) and records for sites without `log-tag` omit `log_tag`; by default, ordinary redirects and unknown-host `421` responses handled by the `redirect-https=#true` responder emit no access record. On Unix, reload the configuration to apply a tag change. On Windows, restart the service. Each access record uses the tag from the site configuration that served its request. Upgrade every MiraServe program that reads the same configuration file (such as `miraserve keyd`) before writing `log-tag` into it.

**Opt-in redirect access logs (`log-redirects`).** Set `log-redirects #true` inside `server` to record ordinary `308` responses and unknown-host `421` responses from the HTTP-to-HTTPS redirect responder. Each record includes `scheme="http"` and, for a matched site, that site's `log_tag` when configured. Built-in ACME answers from this responder remain unlogged. Deny-list refusals keep their existing record. The option leaves request and security-block metrics unchanged. On Unix, reload the configuration to apply changes (no restart required); on Windows, restart the service. Upgrade every MiraServe binary installation that reads the same configuration file, or probe each installation with `miraserve version` for `log-redirects` on the `features:` line, before adding `log-redirects`.

**Security event log (`--security-log <path>`, 0.1.14).** Pass `--security-log <path>` to `miraserve run` (and pass `--security-log` together with `--log-max-bytes` and `--log-keep` to `miraserve check --writable-set` / `miraserve check --fs --trusted-paths`) to write structured JSON-lines security events to a dedicated file separate from `--access-log` and `--log-file`.

- **Directory, single writer, and rotation:** Use a log directory separate from document roots, configuration, keys and ACME state. Access, runtime and security logs may share that directory. Give each log a distinct filename and keep its active file, rotated backups and the security-log lock file separate from the other output destinations. Only one process may write a security log at a time: before opening or repairing the log, MiraServe opens `<security-log>.lock` beside the log in the pinned parent directory (read-write, without following symbolic links), verifies on Unix that its link count (`st_nlink`) is at most `1` (exiting `1` at stage `prepare` otherwise) and that its mode is `0600` or `0640` (exiting `1` at stage `permissions` otherwise), acquires an exclusive non-blocking OS lock (`File::try_lock`), and holds it across rotations until process exit (after security-log shutdown, final access-log flush, and PID cleanup). On Unix, an active security-log file with a link count (`st_nlink`) greater than `1` is refused at startup before repair (exiting `1` at stage `prepare`) and at every rotation open (dropping the record under `reason="rotation"`). Startup compares `--access-log`, `--log-file`, `--pid-file`, `<pid-file>.reload`, and Unix regular-file `stdout`/`stderr` by OS file identity against the security log's active file, `.1`–`.N` backups, and `<security-log>.lock`, exiting `1` at stage `prepare` on any overlap; stdio probing and diagnostic suppression apply only when `--security-log` is set (when omitted, startup diagnostics go to `stderr` unchanged from `0.1.13`). With `--security-log`, startup uses the same streaming pinned directory scan and destination verification for all-or-nothing clearance (`NotFound` of the parent directory alone counts as no destination files, while any other error — including a mid-scan iterator error, identity lookup error, destination verification failure, or a symbolic link at a scanned backup or sidecar name — leaves every regular-file stream uncleared), writing refusal diagnostics only to a positively cleared stream and suppressing the diagnostic with exit status `1` when neither stream is cleared. On Windows, the active security log is opened with read and delete sharing only (no write sharing). Unlike `--access-log` and `--log-file`, `--security-log` always rotates: when `--log-max-bytes` is `0` (default), it rotates at **64 MiB**; when `--log-max-bytes` is non-zero, that size cap applies to every append. `--log-keep` defaults to 5. Values 0 and 1 both retain one backup. Normal appends below the cap write directly to the open file without accessing the directory; the directory is used only for rotation (when the cap would be exceeded, or after an `active -> .1` rename succeeded and reopening the active file failed). If the active security log is removed while the server runs, the next record recreates it (Unix). Rotation is stateless and driven by what is on disk: if no active file is open or the active entry is absent (or no longer matches the open handle), rotation only creates, opens, and validates a new active file (no-follow regular open, Unix `0600`/`0640` permissions, Unix link count at most `1`, and file-length query); otherwise it finds the smallest missing backup `m` in `1..=keep` via pinned lookups (or `m = keep` when all exist), shifts `.i` to `.(i+1)` from `m - 1` down to `1`, renames the active file to `.1` (clearing the open handle before reopening), and creates, opens, and validates the new active file. On any failure (including a `NotFound` rename error during shifting), the record is dropped under `reason="rotation"` with no rotation state retained: an interrupted shift leaves a gap at the index where it stopped, and the next rotation (even after a restart) rediscovers the gap from disk and fills only below it without overwriting a retained generation. On open (at startup after lock, link-count, alias, and permission checks, and after rotation open) and when a partial write is abandoned, any trailing partial line is truncated back to just after the last newline (or to `0` if none exists). Its parent directory is always validated, pinned, and included in Landlock preparation and `check --fs --trusted-paths` even when `--log-max-bytes=0`. The security-log parent is a writable candidate at either size setting. `check --writable-set` prints grant records when its Landlock state is `enforced` or `partial`.
- **Unix permissions and startup failure stages:** On Unix, active log and lock file creation requests mode `0640`, and every open (the lock file at startup, and the active file at startup and after rotation) verifies that the file's effective permissions (`mode & 0o7777`) are `0600` or `0640` and that `st_nlink` is at most `1`. Provision reader access (for example, group membership or a default ACL on the parent directory) externally in the host setup. Security-log startup failures exit with status `1`. When a diagnostic stream is available, the message gives the stage, path and reason. The stage is `prepare`, `pin`, `lock`, `open`, `permissions`, or `confinement` (no `E`-code). If `<security-log>.lock` is held by another process, startup fails at stage `lock` for the lock file path.
- **Queue, bounds, and metrics:** Records are UTF-8 JSON objects (one per line, capped at **8 KiB** before enqueue) queued via nonblocking admission on a dedicated background writer bounded to **4,096 records and 1 MiB**, with a **1 MiB** retry buffer (100 ms–5 s exponential backoff). When the queue or retry buffer is full, or when rotation, size-cap, or post-rotation permission verification fails, records are dropped and counted in `miraserve_security_log_dropped_total{reason="queue|oversized|retry|rotation"}`. At the shutdown deadline, a write still in progress is reported as `in_flight`. The worker counts queued records it discards under `reason="queue"`. Only when `--security-log` is set do Prometheus scrapes export `miraserve_security_events_total{kind,action}` and `miraserve_security_log_dropped_total{reason}` (starting at zero); `miraserve_security_blocks_total` remains unchanged. Each event correlates with the access log via the 26-character ULID `request_id`. When `--security-log` is omitted, no security-log files, queues, threads, events, or metric families are created.

**Per-site security mode (`site.security-mode`, 0.1.14) and GCRA `deny` field.** Each `site` accepts `security-mode "on" | "detect" | "off"` (default `"on"` when omitted) to control deterministic preset blocks and explicit rewrite `deny` actions:

```kdl
site "example.com" {
    preset "wordpress-hardened"
    security-mode "detect"
    root "/var/www/example"
}
```

- Under `detect`, deterministic preset blocks and explicit rewrite `deny` rules are skipped (rewrite evaluation continues to the next applicable rule) and the first would-block cause is written as `detect="<value>"` in the access-log `deny` slot (`redacted [deny|detect] [scheme] [log_tag]`), unless a later enforced refusal takes precedence on the same request. Under `--security-log`, `detect` records `action:"detected"` with the status that would have been answered.
- Under `off`, deterministic preset blocks and explicit rewrite `deny` rules are skipped without emitting `detect=` or security events, and `miraserve check` emits warning `W037` (`"site N security-mode off"`, accepted under `--strict` via `--allow-warning W037`).
- In every mode (`on`, `detect`, and `off`), `wp-login.php` login throttling, unknown-client fail-closed refusals (`*-unknown-client`), rewrite expansion `400`/`414` errors, deny lists, allow lists, `access`, `basic-auth`, framing checks, connection caps, and flood guards remain enforced. Configured rate limits follow `server.rate-limit-mode`.
- Configured server, site, and route GCRA `rate-limit` `429` refusals emit `deny="rate-limit:server"`, `deny="rate-limit:site"`, or `deny="rate-limit:route"` in access logs by default (other `429` responses remain unchanged). Deterministic preset blocks emit `deny="preset:<rule-id>"` only when `--security-log` is set or the site includes an explicit `security-mode` line (so an explicit `security-mode "on"` is preserved in `--dump-normalized`, whereas an omitted `security-mode` is omitted from normalized output). Probe `miraserve version` for `security-log`, `security-mode`, `allow-list`, `server-rate-limit`, and `rate-limit-deny-field` on the `features:` line before enabling these options.

**Per-site allow-only lists (`site.allow-list`, 0.1.14).** Each `site` accepts up to 4 `allow-list "<path>" label="<label>"` directives (a 5th gives `E312`; no server-level allow list in `0.1.14`):

```kdl
site "example.com" {
    root "/var/www/example"
    allow-list "/etc/miraserve/lists/edge.txt" label="edge"
}
```

- **Files, shared budget, and `E322`:** Allow-list files follow the deny-list format, trust checks (`E321`), Landlock parent grants (`E320`), stability checks (`E317`), and reload re-reads, sharing one activation budget (`E319`) with `deny-list`, `deny-list-exempt`, and `rate-limit-exempt`. Labels must be unique within the site across deny and allow lists, and an allow-list path key cannot match any deny-list or exempt path key (`E313`). Each allow list is capped at 4,096 raw entries (`E319`) and must contain at least one valid entry after ordinary validation (`E322`), checked even when reusing a compiled set by path or file identity. `miraserve check --fs` prints `allow-list "<label>": <N> entries (<path>)` and `--format json` includes `allow_lists` (`[{ref, site_index, site, label, path, entries}]`).
- **Matching and request flow:** Allow lists match ONLY the canonicalized validated transport peer address (no `trusted-proxies` or `X-Forwarded-For` resolution; `deny-list-exempt` does not grant exemption; loopback is not automatic). A configured allow list alone activates the `0.1.11` steps 1–6 (including HTTP/3 QUIC IP or port migration `421` with list refusal headers and no `deny`, built-in ACME exemption, and eligible challenge-route deferral). On non-exempt requests and deferred transitions, allow lists run first (`403` with `deny="allow-list:<first label>"`, `Cache-Control: no-store, private`, stripped CDN cache headers, and `kind:"allow-list"` security events), and deny lists run second only if applicable deny lists have entries. Both async and synchronous redirect APIs keep built-in ACME handling, ACME `405`, invalid-host (`400`), and unknown-host (`421`) handling unchanged when no server deny lists are active and apply the matched site's allow list (then any server rate limit) immediately before an ordinary `308`; when server deny lists are active, the matched site's allow list runs first and server deny lists second before deferred ACME `405`, any server rate limit, and `308` (a missing peer fails a configured allow list, and a refusal writes one access record with `scheme="http"` and no `log_tag` even when `log-redirects` is off).

**Server-wide rate limit (`server.rate-limit`, `server.rate-limit-exempt`, `server.rate-limit-mode`, 0.1.14).** Configure one server-wide per-address GCRA limiter shared across all sites and listeners:

```kdl
server {
    rate-limit requests=1200 per="1m" burst=300 key="client-ip"
    rate-limit-exempt "/etc/miraserve/lists/ratelimit-exempt.txt"
    rate-limit-mode "on"   // "on" (default) | "detect"
}
```

- **Keying, diagnostics, and exempt file:** `server.rate-limit` supports only `key="client-ip"` (unsupported key strings give `E204`; wrong argument types give `E004`; duplicates give `E005`), keyed by the canonical strict policy address (IPv4 `/32`, IPv6 `/64`, and the bounded `/48` tracker) with bounded eviction on full shards so new addresses are never refused for table capacity. `rate-limit-exempt` shares the list budget (4,096 raw entries cap, `E319`), prints `rate-limit-exempt: <N> entries (<path>)` in `check --fs` and `rate_limit_exempt: {ref, path, entries}` in JSON, and matches the canonical strict policy address ONLY (a direct loopback peer outside `trusted-proxies` matches itself; behind a trusted proxy, listing the proxy's address does not exempt clients). When the client address cannot be resolved, the request receives no exemption. The limiter uses the transport peer’s bucket when a peer address is available, or the shared unknown-address bucket otherwise, and applies its usual decision. The exempt file skips only the server limit.
- **Order, ACME, redirect, Welcome, detect mode, and reload:** Evaluation runs after list checks, deferred ACME `405`, and step-2 guards (`access`, `basic-auth`, `preset`, `bot-auth`), and before `site.rate-limit`, rewrites, built-ins, `route.rate-limit`, and content, charging at most once per external request (including across internal destinations). For the server limiter only, built-in ACME hits are exempt and eligible challenge routes defer the server limiter until the first non-exempt transition (running applicable list checks first, then the server limiter once). The server limiter also runs before ordinary `308` redirects on both redirect APIs and before zero-site Welcome responses. `server.rate-limit-mode "detect"` applies to all three GCRA levels (`server`, `site`, `route`) following the `detect` and precedence rules above. Across reloads, server GCRA state survives when `server.rate-limit` settings are unchanged, and `rate-limit-exempt` is re-read on every reload.

**Validators.** The `ETag` of a static file includes its inode change time as well as its size and modification time, so a file rewritten with the same size and its old modification time put back (`rsync -t`, `tar`) gets a new tag and clients do not keep the old copy. `If-Range` with a date is never honoured (the full file is sent); resuming works with the entity tag. All `ETag`s change once with this version, so clients fetch each file once more. Where the platform gives no inode change time (Windows) no `ETag` is sent: clients revalidate by date or fetch the file again, and `If-None-Match`/`If-Range` with an entity tag never match.

### 2.3b Redirects

A route can answer with a redirect instead of serving content:

```kdl
site "www.example.com" {
    route "/*" { redirect "https://example.com{uri}" }          // www to bare domain, 301
}
site "example.com" {
    route "/old-page" { redirect "/new-page" status=302 }
    route "/blog/*"   { redirect "https://blog.example.com{path}" status=308 }
}
```

`status` is 301 (default), 302, 307 or 308. The target is an absolute `http://`/`https://` URL with the host written out, or a path starting with a single `/`. After the host or the literal path prefix it may use `{path}` (request path), `{query}` (query string without `?`) and `{uri}` (path plus `?query` when present). `{path}` is always the **full** request path, also on a prefix route: `route "/old/*" { redirect "https://new.example.com{path}" }` sends `/old/a/b` to `https://new.example.com/old/a/b`. On a prefix route, `{rest}` is the part after the prefix without its leading `/`: `route "/old/*" { redirect "/new/{rest}" }` sends `/old/a/b` to `/new/a/b` (and `/old` to `/new/`). `{rest}` on a route that is not a prefix route is rejected (`E306`). A target without `{uri}` or `{query}` **drops** the query string (like Nginx `return`, unlike Apache `Redirect`); write `{uri}`, or `?{query}`, to keep it. Targets where the request could choose the destination host (`//...`, `/{path}`, a placeholder in the host) are rejected (`E306`).

How the target is built:

- The template is split into path, query and fragment **before** anything from the request is inserted, and it is read once: text in the request that looks like a placeholder is never expanded.
- `{query}` must come after a `?` (`E306` otherwise). A query item that is only `{query}` disappears together with its separator when the request has no query: `"/new?{query}&a=1"` gives `/new?a=1`, never `/new?&a=1` or `/new&a=1`.
- `{path}`, `{rest}` and `{uri}` used inside the query or fragment are percent-encoded so they stay one value: `"/login?next={uri}"` gives `/login?next=/a%3Fx%3D1`.
- A target longer than 8192 bytes is answered with `414`.

### 2.3c Suspended sites and tools under a path

```kdl
site "suspended.example.com" {
    root "/var/panel/suspended"
    error-pages { page 503 "suspended.html" }
    route "/*" { respond 503 }                      // every path, including *.php
}
site "panel.example.com" {
    route "/code/*" {
        reverse-proxy {
            upstream "http://127.0.0.1:8080"
            strip-prefix #true                       // /code/a/b?x=1 is forwarded as /a/b?x=1
        }
    }
}
```

`respond` takes a status from 400 to 599 and answers with the site's error page for it (or the built-in page). `401`, `405`, `407` and `426` are rejected (`E306`): HTTP requires a header with them (`WWW-Authenticate`, `Allow`, `Proxy-Authenticate`, `Upgrade`) that a fixed response cannot send. Use `403` to refuse, `404` to hide, `503` for a suspended site. `strip-prefix` needs a prefix route (`"/code/*"`); `/code` and `/code/` are forwarded as `/`. A request whose path, as sent, does not literally start with the prefix gets 400.

FastCGI retries (a graceful PHP-FPM reload refuses and drops connections for a moment):

- A connection that **cannot be made** is tried once more, for every method. PHP never saw the request, so nothing can run twice.
- A connection that is **lost after the request was handed over** is answered with 502 by default, because PHP may already have run the request. `fastcgi-pass "unix:/run/php/php8.3-fpm.sock" replay-safe-methods=#true` sends a `GET`, `HEAD` or `OPTIONS` request once more in that case. Other methods are never sent twice. Leave it off for applications that change something on `GET` (one-time download links, for example).

### 2.3e Rewrite rules

A site may have one `rewrite` block. Rules are checked in order, once per request, **after** the site's security preset, bot policy and rate limit and before its routes; the first rule whose pattern and conditions match is applied, and its result is not run through the rules again (no loops).

```kdl
site "example.com" {
    root "/home/user/public_html"
    rewrite {
        rule "\\.(bak|sql|env)$" deny=404                        // refuse
        rule "^/blog/(\\d+)$" to="/blog.php?id=$1"                // internal, address unchanged
        rule "^/old/(.*)$" redirect="/new/$1" status=301          // redirect
        rule "^/(.*)$" to="/index.php" if-not-file=#true          // front controller
        rule "^/m/(.*)$" to="/mobile/$1" header="User-Agent=Mobile"
    }
}
```

- **Pattern:** a regular expression matched against the request path after normalisation (decoded, duplicate slashes collapsed), the same form routes match. At most 512 bytes; at most 200 rules per site.
- **Actions (exactly one):** `to="<path>"` serves another path of the same site; `redirect="<path or http(s) URL>"` with `status` 301 (default), 302, 303, 307 or 308; `deny=403|404|410`; `pass=#true` stops the list and leaves the request unchanged (use it for exceptions placed before a broader rule). `status` is only valid with `redirect`.
- **Targets** may use `$0`..`$9`. An internal target must start with `/` and a literal character and must not contain `#`. A redirect to another site needs its host written out. Text taken from the request is percent-encoded when inserted. An internal target has to pass the same checks as a request a visitor sends (length, `.`/`..` segments in any spelling, control characters), and a redirect whose path would contain a `.` or `..` segment is refused; both are answered with 400. A target longer than 8192 bytes is answered with 414.
- **Query string:** kept and appended by default; `keep-query=#false` drops it. A fragment in a redirect target stays last: `redirect="/help#intro"` with `?lang=lo` gives `/help?lang=lo#intro`.
- **Limits:** a target is at most 2048 bytes. A condition line takes no properties and no child block (`E306`).
- **Rule label:** any `rule` may carry an optional `label="<label>"` matching `[a-z0-9][a-z0-9_-]{0,31}`, unique within the site's `rewrite` block (`E313` on invalid or duplicate label). Access-log `deny` records report labeled rules as `rewrite:<label>` (or `rewrite-unknown-client:<label>`) and unlabeled rules by their 1-based position `#<n>` in rule order within that block.
- **Conditions (all optional):** `if-not-file=#true` (nothing exists at the request path under the site root), `host="name"`, `method="GET"`, `query="<regex>"`, `header="Name=<regex>"`.
- **File tests:** `if-not-file=#true` holds when neither a file nor a directory exists (Apache `!-f` together with `!-d`); `if-not-regular-file=#true` holds when no regular file exists, so a directory is rewritten too (Apache `!-f` alone). The positive forms: `if-file=#true` holds when a file or a directory exists, `if-regular-file=#true` when a regular file exists (Apache `-f`). A regular file named with a trailing slash (`/a.txt/`) counts as absent, as it is never served.
- **More conditions, negation:** a rule may have a child block with any number (up to 16) of `header "Name" "<regex>"`, `query "<regex>"`, `host "<regex>"` and `client-ip "<ip or cidr>"` lines, each also as `not-header`, `not-query`, `not-host`, `not-client-ip`. `client-ip` is the visitor's address after `trusted-proxies`. All must hold. `not-header` holds when no value of that header matches, including when the header is absent. Hotlink protection: `rule "(?i)\\.(png|jpe?g|gif)$" deny=403 { header "Referer" "."; not-header "Referer" "^https://(www\\.)?example\\.com/" }`.
- **Case:** patterns are case-sensitive; start one with `(?i)` to ignore case.
- **Differs from Apache:** rules are NOT run again after an internal rewrite (Apache re-runs them in per-directory context). A converted rule set that relies on a second pass behaves differently.
- **ACME:** the built-in HTTP-01 responder answers `/.well-known/acme-challenge/` before rewrite rules run. Built-in ACME orders use an ECDSA P-384 leaf key. For a certificate authority or clients that require P-256, configure a `cert`/`key` pair issued elsewhere. For an external webroot client (certbot, lego), set `server { acme-webroot "/var/lib/acme-webroot" }` instead of a per-site route: MiraServe then answers `GET`/`HEAD /.well-known/acme-challenge/<token>` from `<dir>/.well-known/acme-challenge/<token>` (the layout certbot and lego write; nothing else under the directory is served) for every configured host, before the site check, `owner-dir` and routes (so tenant sites need no root outside their `owner-dir`). The token must be base64url characters only; the token file must be a small regular file reached without links; it and the directory must belong to root or the MiraServe user and not be writable by group or others. MiraServe's own ACME challenges take precedence. The directory is granted read-only in the sandbox, so create it before MiraServe starts (`check --fs` reports a missing one as W028). Every parent directory of the challenge directory (and of each users file) must be root-owned and not writable by group or others (sticky directories excepted); `check --fs` reports such a parent as W029 and MiraServe logs it at start-up. Tokens are opened component by component without following links. A token file is answered only when its content is the HTTP-01 key authorization for that token (`<token>.<43-character base64url thumbprint>`, an optional trailing newline is dropped), as certbot and lego write it; any other content is never returned. A configured credential file (key, users file) must not sit directly in the challenge directory under a token-style name: validation refuses an absolute path there (E202), and the name of any credential that resolves there (relative paths, a file still missing) is never answered (`check --fs` W030).
- **Order of checks:** the security preset, Web Bot Auth and the site rate limit see the address the visitor sent (a bot's signature is verified against that address). Rules run after them, so a rule's redirect or file test is never free of those controls.
- **After an internal rewrite** the request is handled like a direct request for the new path: the security preset is applied to the new path as well, a route that protects it still applies, and **a `deny` rule that matches the new path refuses the request**. A `deny` rule also applies to destinations the server dispatches again: a rewrite alias, a script chosen as directory index or `try-files` fallback (`/admin/` does not run a denied `/admin/index.php`), and the script of a PHP request with extra path (`/admin/index.php/x` is refused when `/admin/index.php` is). To keep static files private, store them outside the document root or on a protected site (`access` or `basic-auth`) rather than relying on a rewrite `deny` rule. To publish one file from a denied directory, copy or link it outside that directory; an alias into it will not work. Path problems in the visitor's own address (an encoded `/`, invalid UTF-8) still count after the rewrite. PHP still receives the visitor's original address in `REQUEST_URI`.
- **Scope:** `.htaccess` files are not read; translate them at import. Rule chaining, environment variables, and backreferences to conditions are omitted.

Invalid rules are rejected at load with `E308`.

### 2.3f Response headers

A site, and a route, may change the headers of its responses:

```kdl
site "example.com" {
    headers {
        set "Cache-Control" "public, max-age=600"     // replace (Apache Header set)
        add "Vary" "Cookie"                           // add a value (Apache Header append)
        remove "X-Powered-By"                         // remove (Apache Header unset)
    }
    route "/admin/*" {
        fastcgi-pass "unix:/run/php/php8.3-fpm.sock"
        headers { set "Cache-Control" "no-store" }
    }
}
```

- Site header rules run before route header rules. Use `status=` to select responses.
- Not allowed (`E309`): headers that describe the message framing or the connection (`Content-Length`, `Content-Encoding`, `Content-Range`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`, `Proxy-Connection`), invalid names, values with control characters or longer than 4096 bytes, more than 64 changes in one block.
- Use `status=` to select response codes or classes. Translate Apache `env=`, `expr=`, `Header edit` and `Header merge` rules individually.

### 2.3g Visitor address allow/deny

```kdl
site "admin.example.com" {
    access {
        allow "198.51.100.0/24"
        allow "2001:db8::/32"
        deny "all"
    }
}
```

- Within normal site dispatch, site-level `access` and `basic-auth` run before rewrites and route handlers. HTTP-01 challenges are handled by the ACME responder. Route-level lists are refused (E311). To restrict access to a subset of content, place it on its own site (subdomain) with a site-level `access` list rather than a rewrite `deny` rule.
- Each line is `allow` or `deny` with an IP address, a CIDR range or `"all"`. The first line that matches the visitor decides; a visitor no line matches is allowed (as in Nginx), so a closed list ends with `deny "all"`. Refused visitors get 403 with the built-in error page (never the site's own pages).
- The visitor's address is the one after `trusted-proxies` (an `X-Forwarded-For` from an untrusted peer is ignored). If a trusted proxy names no usable client address, a list that names addresses refuses the request.
- At most 256 lines per block; invalid lines are `E310`.

### 2.3h Password-protected sites

```kdl
site "staging.example.com" {
    basic-auth "/etc/miraserve/auth/staging.htpasswd" realm="Staging"
}
```

- Within normal site dispatch, site-level `access` and `basic-auth` run before rewrites and route handlers. HTTP-01 challenges are handled by the ACME responder. Route-level (per-directory) protection is refused by the configuration (E311).
- HTTP Basic authentication against an htpasswd file (`user:hash` per line, `#` comments). Only complete **bcrypt** records are accepted (`$2y$`, `$2b$`, `$2a$`; `htpasswd -B`), cost 4 to 12, the same cost for every user of a file, each user once.
- Use a root-owned users file readable by `miraserve`, for example `root:miraserve` mode `0640` in a `0750` directory. Run `check --fs` as `miraserve`. On Linux, set and verify `fs.protected_hardlinks=1`. Keep every users file and every link to it outside all document roots. Reload after replacement. An unusable users file makes that site answer 503 and `check --fs` reports `W024`; a configured path inside a document root is refused (`E301`). A custom error page that points at a users file or into its directory is not used (that site gets the built-in page for that status). The file is read at start and on reload, never through a symbolic link, and granted read-only in the sandbox; create its directory before referencing it. A users file outside the startup sandbox makes only its own site answer 503 until a restart; the reload still applies to every other site.
- `/etc/miraserve/auth` is granted read-only whenever it exists when MiraServe starts, so the first protected site added later loads on reload. A users file that cannot be used (missing, unreadable, malformed, changed again and again while it is loaded, or the same file as one configured under another name, such as a hard link or another case: use one name for a file in every site) does not stop the server or a reload: that site answers **503** until the file is fixed and the configuration reloaded; every other site keeps working. `check --fs` reports it as warning **W024** (an error with `--strict`).
- A request that fails the site check (401, 403, 429, 503 from `access` or `basic-auth`) gets the built-in error page, never the site's custom error pages; after it passes, the site's own error pages apply as usual. ACME challenges and the HTTP-to-HTTPS redirect are answered before the site check (they carry no site content). Wrong or missing credentials get 401 with `WWW-Authenticate: Basic realm="...", charset="UTF-8"` (configured header rules cannot remove it). Each attempt that carries credentials counts before the password check and is given back when the password is right or got no answer in time (full queue, no bcrypt slot: 503), and the throttle uses the resulting counter estimate; a request held back only by checks of its address that still run waits for one to end (within its own 5 s). A comparison with the remembered logins that ends in such a 503 is counted separately: an address that has used its attempts between failures and these comparisons is no longer compared with the remembered logins (its requests go through bcrypt, and get 503 while the queue is full, a password just proved right included) until they expire (a request without credentials gets the 401 challenge without counting; MiraServe caches successful credential checks, and throttled addresses receive 429); after 10 counted failures that address gets 429, before any check, a remembered login included (an IPv6 address counts by its /64, and its /48 also counts, up to 50; addresses that cannot be established share one bucket). A failure counts until its minute and the next are over (one to two minutes); the 429's `Retry-After` gives the time until the block lifts if nothing else is counted (1 second when only checks still running hold it). Failures (and, apart from them, the unanswered comparisons) are kept per protected area in fixed-size counting sketches (four rows of 32 768 counters, keyed at random per area; at most 256 KiB a minute each, a small map while few addresses fail): nothing is ever evicted, so a block is never lifted early and memory stays bounded. The throttle uses the minimum of the four counters. A successful check is remembered for 10 minutes after its last use (each use renews it). Requests with the same credentials that arrive while their check runs (a page's parallel requests, one HTTP/2 connection's streams) from the same address wait for that one check, which counts once; each address has its own checks, and one that another address's check has proved right before its own bcrypt starts needs none (at most 512 waiting requests per area, each within its own 5 s; if the check runs out of its own time, one of them runs it). The failure counts, the waiting limits, the bcrypt slots and the remembered logins carry over a reload (an area is the path of its users file: no host-name edit and no replacing of the file resets it, and sites sharing a users file share it all; a restart, or configuring another path, starts anew); a remembered login is bound to the user's stored hash, so a user removed or given another hash by the reload gets 401 at once. bcrypt work is bounded: at most 16 requests of a site wait for a check (more get 503 at once), two checks run at once per site and four for the server, and a request waits at most 5 s for the check (then 503).
- The `Authorization` header the site's check consumed stays available to MiraServe's own rewrite rules, bot signatures and limiters, and is removed at the hand-off to PHP, the MCP gateway, a proxied application or a WebAssembly component.
- Site-policy responses receive the applicable private-cache or refusal headers.
- Behind a trusted proxy that sends no usable `X-Forwarded-For`, the visitor's address is unknown: `access` lists that name addresses refuse the request, and a rewrite rule whose result depends on the address refuses it (403, or a `deny` rule's own status).
- Over HTTP/3 every request is attributed to the address the connection's handshake validated, as before this release (applications, rate limits, logs and visitor lists see it). QUIC connection migration stays on. On a site with `access`, `client-ip` rewrite rules, or an applicable non-empty deny list, a request on a connection that has since moved to another address gets 421 Misdirected Request and the browser retries it on a new connection; other sites serve it as before.
- Send credentials only over HTTPS.

### 2.3i Site ownership (`owner-dir`) and unsafe document roots

```kdl
site "shop.example.com" {
    owner-dir "/home/usr_shop"
    root "/home/usr_shop/public_html/shop.example.com/current/public"
}
```

- `owner-dir` names the account directory that owns the site. When the configuration is loaded, every document root of the site (the site root and route roots) is opened and the location of the opened directory itself is checked: it must be inside `owner-dir`. Links inside the account (for example `current -> releases/v2`) keep working; a root that really leads elsewhere, such as another account's web root, makes **only this site** answer 503 (logged), and every other site loads normally. Panels should set `owner-dir` on every tenant site, and should grant `/home` as a sandbox `read-tree` so tenant roots and pages are always covered by the startup policy. Give each tenant account a distinct `owner-dir`. On an `owner-dir` site an absolute custom error page must also be inside the account (otherwise the built-in page is used), and PHP is given the real location of the directory MiraServe opened and checked.
- On a tenant site, every credential file the configuration names (in `in-process` mode, its TLS certificate, key and client CA, upstream TLS files, and bot key file; under `split-daemon`, per-tenant TLS cert/key pairs on `owner-dir` sites are rejected at configuration load with `E109`, while tenant sites using the server pair remain supported) must be the server's, like the users files: owned by root or the MiraServe user, not writable by others, not a link; otherwise the site answers 503. `W026` identifies a quarantined tenant.
- On a tenant site (one with `owner-dir`), a forbidden document root (it resolves into a forbidden system directory, the configuration, TLS keys, ACME state, publish stores or log directories), that exists but cannot be opened (permissions, a link loop), or any sandbox grant inside the site's `owner-dir` that fails or lies outside the sandbox granted at start (document roots, error pages), quarantines **only that account's sites**: it answers 503, its roots are not opened or granted, and the start or reload applies to all other sites (a root outside the startup sandbox stays quarantined until a restart). `check --fs` reports it as warning **W026** (an error with `--strict`). Sites without `owner-dir` keep the previous behaviour: such a root refuses the start or reload (E301). A server log file placed (as configured) inside any document root always refuses it.
- With `--config`, reload classifies tenant sites during preflight. Text mode writes a `quarantined:` line to stderr for each preflight quarantine. JSON mode writes the reload result to stdout, including `reloaded`, `quarantined_source`, `quarantined` and `errors`. Pass `--dry-run` to run the same preflight and quarantine classification without signaling a running daemon (useful for panels and tests).

#### Trust boundary: the configuration is the operator's

MiraServe trusts its configuration file: every path in it (certificates, keys, CA bundles,
users files, sockets, roots) must be chosen and controlled by the operator, never by a tenant.
Keep the kernel setting `fs.protected_hardlinks=1` (MiraServe warns at start-up when it is 0),
and do not create links to credential files inside document roots.

#### Availability isolation

For shared hosting, configure `owner-dir` for each tenant, use one PHP-FPM pool per account, and keep credentials and log rotation under operator control. Keep publishing and MCP verification keys on operator-managed sites. `W026` identifies a quarantined tenant. `W024` identifies an unusable users file. Check `outcome`, `quarantined_source` and `restart_required` after reload. A valid users file without users is `W027` (the site asks everyone for a password and nobody can sign in). `miraserve reload --format json` prints
`outcome` (`committed`, `committed_running_config` when the server committed its own file whose
content differs from `--config`, `refused`, `unknown` when it did not acknowledge in time,
`dry_run_passed`, `dry_run_refused`), `reloaded` (`true`, `false` or `null`), the `quarantined`
sites with `quarantined_source` (`server`: what the committed configuration actually serves as a
503, reported by the server itself; `preflight`: a prediction from `--config`), and every
per-site `warnings` entry, and `restart_required`: settings of the committed configuration
(`server.listen`, `server.sandbox`, `server.limits.max-connections`, ...) that the running
process applies only after a restart; restart MiraServe when it is not empty. `--dry-run --config <file>` predicts without signaling;
`check --fs --format json` lists the same issues.

### 2.3j IP/CIDR deny lists and access-log `deny` field

MiraServe supports server-wide and per-site IP/CIDR deny-list files, plus an optional server-wide exemption file:

```kdl
server {
    deny-list-exempt "/etc/miraserve/lists/exempt.txt"
    deny-list "/etc/miraserve/lists/feed-a.txt" label="feed-a"
    deny-list "/etc/miraserve/lists/bots.txt"   label="bots"
}

site "example.com" {
    root "/home/user/public_html"
    deny-list "/etc/miraserve/lists/example-block.txt" label="site-block"
    rewrite {
        rule "^/blocked" deny=403 label="block-path"
    }
}
```

- **Directives, limits, and labels:** `server` accepts at most one `deny-list-exempt` (a second gives `E005`) and up to 16 `deny-list` entries (a 17th gives `E312`); each `site` accepts up to 4 `deny-list` entries (a 5th gives `E312`). Labels must match `[a-z0-9][a-z0-9_-]{0,31}` and be unique within `server`, unique within each `site`, and distinct from every `server` label (labels may repeat across different sites). Paths must be absolute, free of control characters, `.`/`..` components, leading/trailing whitespace (`E202`), and trailing `/`, with no duplicate path key in the same scope and no path key shared between `deny-list-exempt` and any deny list (`E313`). On Windows, list paths use a drive (`C:\lists\feed.txt`) or UNC (`\\server\share\feed.txt`) form, or the `\\?\` form of either. Give the exemption file its own file identity. Deny-list references that resolve to the same file share one compiled set per activation. Upgrade every MiraServe program reading the same KDL file before adding these directives, or probe `miraserve version` for the `deny-list` token on the `features:` line.
- **File format and budgets:** Each file is UTF-8 without a leading BOM (`E318` on invalid UTF-8, BOM, or syntax, reporting the 1-based line without quoting file content). Lines end at `\n` (optional preceding `\r`), strip surrounding spaces/tabs, ignore blank lines and `#` comment lines, and allow inline `#` comments preceded by whitespace. Remaining lines hold one IPv4/IPv6 address or CIDR prefix per line with zero host bits (`::ffff:a.b.c.d/p` for `p` in `96..=128` is converted to IPv4; empty or comment-only files are valid with `0` entries; duplicates and overlaps are merged). Per-activation caps (`E319`): 4,096 distinct configured path keys, 64 MiB per file, 512 MiB aggregate bytes read across distinct files, 4,000,000 raw valid entries across distinct files, and 4,096 raw valid entries in `deny-list-exempt`.
- **Directory layout, permissions, and atomic replacement:** Place list files in `/etc/miraserve/lists` (`0750 root:miraserve`, created by the package's `tmpfiles.d` and `postinstall.sh` fallback and removed when empty on purge) with file mode `0640 root:miraserve`. Update a file by writing a temporary file in the same directory, calling `rename(2)` over the target path, running `miraserve check --fs` as the service user, and running `miraserve reload`. Every activation opens and reads each distinct file without following symlinks and checks metadata before and after reading (`E317` if the file changes while being read, is a symlink, or is not a regular file).
- **Platform trust checks (`E321`) and Linux Landlock (`E320`):**
  - On Unix (independent of Landlock and `--no-sandbox`), each list and exempt file must be a regular file owned by `root` or the process's effective UID and not group- or world-writable, and every ancestor directory up to `/` must be owned by `root` or the effective UID and not group- or world-writable unless sticky and root-owned (`E321`). On Linux, a POSIX access ACL granting write permission to a named user or group raises the ACL mask (showing as group-write) and is rejected with `E321`. On macOS, MiraServe verifies ownership and mode bits. Configure list files and their ancestors with ACLs that reserve write and delete permissions for the owning accounts. On Windows, administrators manage list-file ownership and permissions. Restart the service to activate changes.
  - On Linux with Landlock enabled, MiraServe optionally pre-grants `/etc/miraserve/lists` read-only at startup if it exists as a real root-owned directory not group- or world-writable. When upgrading from `0.1.10` or earlier, create `/etc/miraserve/lists` before restarting onto `0.1.11`; if the directory is created after startup, adding the first list in it requires one restart (`restart required: E320 ...`). Every configured list or exempt path requires a validated identity-bound parent-directory grant (`E320`). On reload, parent-directory coverage is checked against the installed startup Landlock policy even if the candidate's `server.sandbox` settings differ.
- **Activation, `check --fs`, and `W036`:** All configured list and exempt files are server-wide activation prerequisites evaluated outside tenant quarantine and recovery (including lists on `owner-dir` sites; list errors never become `W026`). Any list error aborts startup or refuses the entire reload while keeping the active configuration, router, and lists serving. Per-file precedence stops at the first error: `E320` -> `E321` -> `E317` -> `E319` (file size) -> `E318` -> `E319` (entry/aggregate cap). `miraserve check --fs` prints entry counts in report order (exempt, server lists, then sites in order) before the success line (suppressed on failure, `--quiet`, or `--writable-set`), populates `deny_lists` (including `ref`, `scope`, `site_index`, `site`, `label`, `path`, `entries`) in `--format json`, and emits check-only warning `W036` once per distinct file containing any canonical prefix shorter than `/8` (IPv4) or `/16` (IPv6), including `/0` (`--strict` and `--allow-warning W036` apply as with other warnings). Run `miraserve check --fs` as the `miraserve` service user with the daemon's filesystem view so `E321` ownership checks match the daemon; installed startup Landlock coverage is determined only by the running daemon on reload. `reload --dry-run` evaluates list directory grants from the configuration file; the running server also checks them against its command-line log directories when it reloads.
- **Request handling, trusted proxies, ACME exemption, and caching:**
  - Server lists apply to every site, the plain-HTTP `redirect-https` redirect branch, and the zero-site Welcome path; site lists apply after server lists on HTTPS and plain-HTTP `http "serve"` sites. `deny-list-exempt` is checked before every deny list; loopback addresses are exempt only when listed in `deny-list-exempt`.
  - When a non-empty deny list applies to a request arriving through a trusted proxy, MiraServe evaluates its forwarded chain (`403` `deny-list-unknown-client` on refusal). MiraServe refuses the request if the chain is absent or empty, if every hop is trusted, or if the right-to-left walk reaches a malformed, empty, or `unknown` hop before the first untrusted address.
  - ACME HTTP-01 requests are exempt from deny lists when answered by the built-in challenge store or `acme-webroot`, or when a `GET`/`HEAD` request with exact wire path `/.well-known/acme-challenge/<token>` (base64url token, 1–255 characters) and no query selects a site `route "/.well-known/acme-challenge/*"` before any rewrite and is served by a `Static` or `ReverseProxy` handler (`TryFiles`, `FastCGI`, and other handlers are not exempt, and any rewrite, fallback, index, or internal destination leaving that route evaluates the deny lists first).
  - Deny-list refusals (`403` using the built-in error page, and list-triggered HTTP/3 migration `421`) set `Cache-Control: no-store, private` and strip `Surrogate-Control`, `X-Accel-Expires`, and headers ending in `cdn-cache-control` after site header rules, for caches that honor the origin's cache directives. MiraServe evaluates deny lists on requests it receives. On sites using only deny lists, allowed responses retain their configured cache policy. Use `access` or `basic-auth` for confidential content.
- **Access-log `deny` field and metric:** Refusals emit `deny="<value>"` in text access logs after `redacted=<bool>` and before optional `scheme="http"` and `log_tag="<value>"` (key `deny` in `miraserve::access` tracing events): `deny-list:<label>`, `deny-list-unknown-client`, `access`, `access-unknown-client`, `rewrite:<label>` / `rewrite:#<n>`, and `rewrite-unknown-client:<label>` / `rewrite-unknown-client:#<n>`. `deny` is omitted for rewrite `400`/`414` expansion errors, `basic-auth` `401`, `421`, and non-deny responses. Deny-list, `access`, and rewrite deny records populate `client_ip` from the strict policy address resolver on the deciding router snapshot (empty `client_ip` with populated `peer_ip` when unknown, including on IP-independent rewrite denies). A configured rate-limit refusal includes `deny="rate-limit:<level>"`, where `<level>` is `server`, `site` or `route`. The field follows `redacted` and precedes optional `scheme` and `log_tag`. Rate-limit refusals retain the effective access-log client address. A recorded detection uses the optional `detect` field in the same position. List refusals on the redirect branch and Welcome path write one standard `miraserve::access` record (no `log_tag`, `scheme="http"` on plain HTTP), while ordinary redirects and unknown-host `421` responses on the redirect responder remain unlogged unless `server.log-redirects #true` is set. Each list refusal increments `miraserve_security_blocks_total{reason="deny_list"}` once.
- **Coordinated batch updates, reload recovery, and error-reference resolution (automation and hosting panels):**
  - Hold a single configuration lock that serializes every list file writer and every `miraserve reload` invocation through the terminal reload acknowledgement.
  - Before sending `SIGHUP` for a batch, record the running daemon's PID and its reload status file `seq` baseline. On a confirmed reload refusal, roll back the batch (including any list files replaced before signalling).
  - If `miraserve reload` times out without a terminal acknowledgement (`outcome: "unknown"`), send no further `SIGHUP` and change no files while waiting. Poll the daemon's reload status record for a terminal record from that same PID with `seq > baseline` for a bounded wait of 120 seconds beyond the CLI window. If no terminal record arrives: keep the lock held, run `miraserve check --fs` as the service user against the on-disk state, restore the previous files and re-run `miraserve check --fs` if it fails, restart MiraServe (ending the old PID), and verify the new PID's start status before releasing the lock (if startup is refused, keep the lock and alert).
  - If reload reports `committed_running_config`, reconcile against the configuration file the running daemon actually loads rather than a separate `--config` path.
  - Daemon refusal messages format list errors as `E3xx <ref> [line <n>:] <path>: <reason>` (truncated at 512 characters, with `restart required: ` prefixed for Landlock coverage refusals), where `<ref>` is `server.deny_list_exempt`, `server.deny_lists[i]`, or `sites[N].deny_lists[i]`. Resolve `<ref>` only against `miraserve check --fs --format json` (`deny_lists[].ref`) produced from the KDL file whose digest equals the terminal status record's `config_sha256`; if the preflight digest differs, obtain the reference map from the daemon's actual configuration file under the lock before rollback, and treat the reference as unresolved if no digest matches.

### 2.3d AI publishing: what is trusted, and upgrades

- **Protect the release store directory.** Keep `ai-publish.storage` writable by the MiraServe service user only, never by site owners or other services.
- **Startup and reload use the same strict rule.** MiraServe applies the configured signature and preflight checks. There is no exception for a release that "was verified before": after an upgrade that tightens the scanner, or after adding a `preflight-checks` entry, a release that no longer passes is not served. MiraServe checks distinct releases in reverse history order and selects the first one that passes. If none passes, the release store has no active release. The log names the release and the reason (`Active release could not be loaded. Checking release history.`).
- **Before upgrading a server with live AI-published sites**, check the releases against the new version on a copy of the store, and republish any that fail.
- **Padded filesystem paths (0.1.8):** Configuration load rejects leading or trailing Unicode whitespace in host-filesystem path directives (and file-relative `root` or `ai-publish.storage` values such as `"app /."` whose resolved directory name ends in whitespace) with `E202`. E202 is emitted for a padded in-scope value when the value is read AND its enclosing site or route is retained by the loader. If an existing 0.1.7 installation has a padded path (for example `storage "/srv/publish/app "`), **do not** edit the directive or unconditionally rename directories before inspecting disk: identify which directory (padded or unpadded sibling) holds the live releases and `active.json`, stop or coordinate publishers writing to that store, and reconcile or move the live store cleanly before removing the whitespace from the configuration. A one-line path edit or unconditional rename is insufficient when both siblings exist.

### 2.4 Configuration reload

```bash
# Pre-validates KDL, sends SIGHUP, and waits for the server to report reload success or failure
sudo systemctl reload miraserve.service
# Or invoke directly:
sudo miraserve reload --pid-file /run/miraserve/miraserve.pid --config /etc/miraserve/conf/miraserve.kdl
```

On standard Debian and Ubuntu installations with `SSL_CERT_FILE` and `SSL_CERT_DIR` unset, replacing the package-manager-only CA manifest no longer forces a MiraServe restart.

On Linux with the sandbox enabled, restart MiraServe as soon as a tool replaces `/etc/hosts`, `/etc/resolv.conf`, or the file that `/etc/resolv.conf` points to. Also restart MiraServe if the tool changes which file `/etc/resolv.conf` points to. If a reload reports `restart required:`, restart MiraServe.

If `/etc/resolv.conf` points into `/run/systemd/resolve` and the worker may read and list that entire tree, include `"/run/systemd/resolve"` in the `read-tree` directive in `server.sandbox`. Keep socket and writable grants disjoint from that tree, run `miraserve check --fs --strict <file>`, and restart MiraServe with the directory present. After that restart, leave MiraServe running when only the target file is replaced, and restart MiraServe if `/run/systemd/resolve` itself is recreated. Run `miraserve check --fs` for a note when no configured `read-tree` covers this directory.

**Configuration load errors during reload vs. cold start (hosting panels):** Because a KDL load error (including `E202` for leading or trailing path whitespace) runs before tenant isolation and before applying any change, one load error rejects the entire candidate configuration:

- **Refused candidate:** `miraserve check` and `miraserve reload --config` (preflight, before signaling `SIGHUP`) refuse the candidate, display its load errors (including the white-space `E202` when emitted, naming the directive and, for site or route directives, its site or route), and exit non-zero; no post-load filesystem checks, runtime provisioning, or activation run.
- **Still-serving old generation:** If `reload --config` rejects the candidate before signaling, the CLI reports the errors and the current generation keeps serving. If the daemon receives `SIGHUP` and rejects its candidate, it logs the refusal and keeps the current generation.
- **Failed cold start:** Stopping the old process before validating (or restarting onto an unvalidated configuration after upgrading to 0.1.8) causes `miraserve run` to refuse startup for the whole process (affecting every site) and print the load errors until the configuration is fixed. Panels should run `miraserve check --fs` with the target version before replacing the active config or restarting, and keep the last accepted configuration on disk.

### 2.4a HTTP handling and reload reference

- **Timeouts and QUIC limits:** `header-read` and `idle-keepalive` apply to HTTP/3 connections as well; QUIC flow-control credit is 256 KiB per stream and 4 MiB per connection, and QUIC datagrams are disabled.
- **Request targets:** HTTP/1.1 requests require a `Host` header in absolute form too (`GET http://site/ HTTP/1.1`); authorities with userinfo (`user@site`) or a non-numeric port return `400`.
- **FastCGI and WASM limits:** Since 0.1.2, FastCGI answers up to 32 MiB are buffered. Larger answers use the configured streaming limits. Buffered request bodies and WASM responses share per-client (`128 MiB` or `2 x max-body-bytes`) and server (`4x`) memory caps, returning `503` with `Retry-After` when exceeded; up to `64` WASM executions run concurrently.
- **Rate limits across reload:** Server, site, and route `rate-limit` blocks and preset login limits preserve their state across reloads when their settings are unchanged (while `server.rate-limit-exempt` is re-read on every reload); `max-h2-rst-stream-per-sec` governs counted stream resets. `max-connections-per-ip` sets the active connection limit and a separate drain allowance of the same size.
- **`miraserve reload`:** The reload status file uses `format=2` and ends with `end=1`. Use `miraserve reload` 0.1.1 or newer with a 0.1.1+ server (an older `reload` binary still reads the new file).

### 2.5 Linux Firewall & Kernel Tuning (HTTP/3 + Dual-Stack)

- Allow **TCP 80**, **TCP 443**, and **UDP 443** (HTTP/3 QUIC) on both IPv4 and IPv6.
- Increase kernel UDP socket buffers for QUIC:

```bash
sudo sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000
```

---

## 3. Rootless Distroless OCI Container

MiraServe ships a multi-stage `Containerfile` built onto `gcr.io/distroless/cc-debian12:nonroot` (UID/GID `65532:65532`, without a shell or package manager), and publishes prebuilt `linux/amd64` and `linux/arm64` images on Docker Hub as `miraserve/miraserve`. Replace `0.1.x` below with the current release tag.

```bash
# Build locally
docker build -f Containerfile -t miraserve:local .

# Run rootless out of the box (default CMD generates an ephemeral development TLS certificate;
# port 8080 redirects to HTTPS on port 8443, so publish 8443 unchanged)
docker run --rm -p 8443:8443/tcp -p 8443:8443/udp -p 8080:8080/tcp miraserve/miraserve:0.1.x
```

For production, the redirect from HTTP to HTTPS points at the port the server listens on inside the container. Let your configuration listen on `:443` and `:80` with `redirect-https` and publish `443:443` (TCP and UDP) and `80:80` unchanged:

```kdl
server {
    listen ":443" protocols="h3,h2,h1"
    listen ":80" redirect-https=#true
    // tls and sandbox as in the documentation
}
// site blocks are top-level (outside server { ... })
```

```bash
# Production container with read-only rootfs, dropped capabilities, and persistent state volumes
docker run -d --name miraserve \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 443:443/tcp -p 443:443/udp -p 80:80/tcp \
  -v /etc/miraserve/miraserve.kdl:/etc/miraserve/miraserve.kdl:ro \
  -v miraserve-acme:/var/lib/miraserve/acme \
  -v miraserve-releases:/var/lib/miraserve/releases \
  miraserve/miraserve:0.1.x \
  run /etc/miraserve/miraserve.kdl --acme-dir /var/lib/miraserve/acme
```

With this example configuration and without `--dev-tls`, the server refuses to start unless a certificate, an ACME block, or split-daemon `miraserve-keyd` is configured. Mount any host certificate, outbound mTLS client key, or site files that the worker itself reads read-only and readable by UID `65532`; with `key-isolation "split-daemon"`, keep inbound TLS signing keys accessible only to `miraserve-keyd` (see §2.3) and give the worker access to the `keyd` endpoint. Binding `:80` and `:443` as UID `65532` with `--cap-drop=ALL` requires the container network namespace to permit unprivileged binding to port 80 and above (for example, `net.ipv4.ip_unprivileged_port_start=80` or `0`). The `miraserve-acme` volume holds ACME state at `/var/lib/miraserve/acme`, and `miraserve-releases` persists `ai-publish` release stores configured under `/var/lib/miraserve/releases`. Verify the selected 0.1.x download against the `SHA256SUMS` file in its release directory. Select the release image by its published digest.

---

## 4. WordPress / PHP-FPM Production Hardening

MiraServe runs PHP strictly out-of-process over FastCGI (`php-fpm`) and pairs with `preset "wordpress-hardened"`:

1. Keep `php-fpm` under its own OS user with its Unix socket mode `0660` and group access granted only to `miraserve`. On shared hosting (sites with `owner-dir`), configure **one PHP-FPM pool per account, running as that account's user**; use a shared `www-data` pool only on single-tenant servers. Run `miraserve check --fs --strict` as the service account. Verify that the configured path names a Unix socket, that the account can search its parent directories, and that it can read and write the socket. Resolve any `W033` or indeterminate-access note before deployment.
2. Ensure `site` includes `preset "wordpress-hardened"` (blocks dotfiles like `.git`/`.env`, blocks `wp-config.php`, blocks `xmlrpc.php`, blocks PHP execution inside `wp-content/uploads/`, and applies GCRA rate limiting to `wp-login.php`).
3. Ensure `try-files` passes PHP script resolution through the `*.php` FastCGI route. Static routing rejects names matching the listed script and backup patterns. Configure `fastcgi-pass` for executable PHP routes, preserve upload restrictions, and keep private source outside document roots.

---

## 5. AI-Native Edge: Atomic Publish, MCP Gateway & Per-Site mTLS

- **Atomic publishing with Ed25519 (`miraserve-publish`):**
  1. Generate an offline Ed25519 keypair: `miraserve publish keygen --secret deploy.key --public deploy.pub`.
  2. Configure an explicit immutable `site-id "<unique-id>"` and `require-signature "ed25519:/etc/miraserve/deploy.pub"` in `ai-publish { ... }` so host list reordering or wildcard hosts never break signatures or JWT audiences. When adding or changing `site-id` on an existing site holding v3 releases with Ed25519 signatures, either set `site-id` equal to the site's current primary host (lowercased), OR update `site-id` in `miraserve.kdl` first and then rebind the stored releases BEFORE reloading/restarting with `miraserve publish resign --config /etc/miraserve/conf/miraserve.kdl --site <NEW_SITE_ID> --rebind-site-id --from-site-id <OLD_SITE_ID> --old-pubkey <PUBKEY> --key <SECRET_KEY>`.
  3. **Separated auth policies:** In `auth="oauth-jwt"` mode, configure dedicated `jwt-public-key "ed25519:/etc/miraserve/publish-jwt.pub"` and `jwt-issuer "https://auth.example.com"` so Bearer JWTs are verified independently of the bundle signing key. In `auth="mtls"` mode, configure a per-site `client-ca` under `site.tls` AND restrict authorized client certificates via `allowed-subjects` using the full certificate Subject DN in **ASN.1 RDN sequence order** (the order encoded in the certificate, e.g. `O=Corp, CN=deploy-agent`, matching `openssl x509 -noout -subject -nameopt sep_multiline` rather than reversed RFC 2253 order; RFC 4514 escaping, `emailAddress`/`E`, and `#HEX` values are supported).
  4. **Upgrading v2 release stores & key rotation:** For a legacy v2 store, migrate retained releases with `miraserve publish resign`. To migrate stored releases to v3 or rotate Ed25519 keys, run `miraserve publish resign --config /etc/miraserve/conf/miraserve.kdl --site <SITE> --old-pubkey <OLD_PUBKEY> --key <NEW_SECRET_KEY>`. For CLI deployments pass `--config <KDL> --site <SITE>` (pass `--allow-timestamp-reset` if recovering from forward clock skew).
  5. **Anti-replay cache (`<storage>/replay-cache.json`) & recovery:** MCP publish requests with verified signatures persist SHA-256 signature fingerprints in `<storage>/replay-cache.json` (bounded to 8,192 entries, 2 MiB max file size, and 720 s max entry TTL; abnormally distant timestamps are automatically clamped on load). Genuine duplicate requests receive HTTP `401 Unauthorized`; corrupt, oversized, locked, or saturated caches fail closed with HTTP `503 Service Unavailable` and log an error/warning. If `<storage>/replay-cache.json` is corrupted on disk (or you need to clear a saturated cache immediately rather than waiting up to 720 s for entries to expire), stop or restart `miraserve` after removing the file (`rm <storage>/replay-cache.json && systemctl restart miraserve` — restarting is required to clear in-memory fingerprints).
- **MCP Security Gateway (`miraserve-ai`):**
  - Always configure `jwt-public-key "ed25519:/path/to/pub"` (or `oauth-resource-metadata #true` + verifier) alongside `allow-tools` / `deny-tools`.
  - Keep `audit-log "structured-json"` enabled.
- **RFC 9421 Web Bot Auth:**
  - After a committed reload, the new bot-key registry contains the configured key IDs.

---

## 6. macOS (`Homebrew` + `launchd`)

```bash
# Use the Homebrew commands when the release includes a stamped formula:
brew install --build-from-source ./miraserve.rb

# Or, to install from HEAD of the publishing repository using that stamped formula:
brew install --HEAD --build-from-source ./miraserve.rb

# Run as a user agent via Homebrew services (non-privileged ports, e.g. :8443)
brew services start miraserve

# Or install as a system LaunchDaemon for ports 80/443
sudo miraserve service generate --target launchd \
  --binary /opt/homebrew/bin/miraserve \
  --config /opt/homebrew/etc/miraserve/miraserve.kdl \
  --output /Library/LaunchDaemons/app.miraserve.server.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/app.miraserve.server.plist
```

---

## 7. Windows (`WinGet` + Boot-Time Scheduled Task — Development / Non-Production)

> **Non-production notice:** Stopping a Windows Scheduled Task performs a hard process termination rather than graceful Win32 SCM drain. Store credential files (users files, keys) in a directory writable only by Administrators and the service account. Treat the Windows Scheduled Task installer as a **development / non-production** option until native Windows Server SCM support is added (or wrap `miraserve.exe run ...` with NSSM/WinSW if you need graceful service stop semantics on Windows).

Because every shipped MiraServe crate enforces `#![forbid(unsafe_code)]` (and therefore does not embed unsafe Win32 Service Control Manager FFI macros), Windows background operation runs as a boot-time **Scheduled Task** under `NT AUTHORITY\LOCAL SERVICE` (`*S-1-5-19`), avoiding Win32 SCM Error 1053 without third-party wrappers:

```powershell
# Install the binary into a machine-readable directory accessible to NT AUTHORITY\LOCAL SERVICE
New-Item -ItemType Directory -Force -Path 'C:\Program Files\MiraServe' | Out-Null
Copy-Item -Force "$((Get-Command miraserve).Source)" 'C:\Program Files\MiraServe\miraserve.exe'

# Generate and execute the hardened boot-time task installer (Administrator PowerShell)
& 'C:\Program Files\MiraServe\miraserve.exe' service generate --target windows --binary 'C:\Program Files\MiraServe\miraserve.exe' --output .\install-miraserve-service.ps1
.\install-miraserve-service.ps1
```

The installer:
1. Pre-validates `C:\ProgramData\MiraServe\miraserve.kdl` via `miraserve.exe check`.
2. Attempts to stop and delete the legacy MiraServe SCM service.
3. Creates `acme`, `releases` and `logs`, removes inherited ACEs from the state directory, and grants inheritable access to SYSTEM, Administrators and LOCAL SERVICE. Inspect the effective ACLs on existing children.
4. Registers an `AtStartup` Scheduled Task (`MiraServe`) running as `NT AUTHORITY\LOCAL SERVICE` with limited run level, unlimited execution time, log persistence (`--log-file C:\ProgramData\MiraServe\logs\miraserve.log`), and automatic restart on failure (`-RestartCount 999`). (If you specifically need native Win32 SCM integration, wrap `miraserve.exe run ...` with NSSM or WinSW.)
