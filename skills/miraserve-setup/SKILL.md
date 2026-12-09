---
name: miraserve-setup
description: Install, configure and operate the MiraServe web server (static sites, reverse proxy, PHP through PHP-FPM, certificates, reloads, migration from Nginx, Apache, Caddy or OpenLiteSpeed). Use when a user asks to set up, deploy, migrate to or troubleshoot MiraServe.
---

# Setting up MiraServe

This guide is written for AI assistants that install or operate MiraServe for a user.
It gives step-by-step instructions only for the `.deb` package on Debian and Ubuntu (for other
installation methods, see section 8). References to `docs/DEPLOYMENT.md` mean the file in the matching
release source archive. For anything not covered here, read the documentation at
<https://miraserve.org/docs/introduction/> (index for machines: <https://miraserve.org/llms.txt>)
instead of guessing.

## Safety rules

1. **Tell the user and back up first.** Before any step that replaces, moves or deletes a file, or
   restarts or removes the service, tell the user what will change and copy the file to a private
   directory outside the paths being changed first (mode `0700` for anything that may hold secrets).
   Never purge or delete data without the user saying so for that data.
2. **Stop on the first failure.** Stop at the first failed command or check. Never continue an install
   after a failed checksum, and never put a configuration in place that the strict check rejected.
3. **Never print secret contents.** Never print the contents of keys, private parts of certificates,
   `.env` files, dumps or unit files that may hold secrets; test readability and show metadata instead.
   For customer configurations, capture `check` and `import` output privately on the host and preserve
   the command's exit status. Do not paste full `check` or `import` output into chat when it contains
   customer values; summarize only the diagnostic code, line number (location), and redacted explanation.
   If local redaction is unavailable, ask the owner to inspect the output.
4. **Keep the working server until the new one answers.** Do not stop or replace a working web server
   until the new one has answered correctly for each site.
5. **Stop and ask when the host differs.** This guide cannot cover every server: when the server differs
   from what a step assumes (another web server, a control panel, custom units, shared PHP pools, a key
   daemon), stop and ask the user.

## Rules

1. **Never invent configuration.** MiraServe's configuration is KDL, not Nginx or Apache syntax. Only use
   directives shown here or in the documentation. `miraserve check` names the allowed directives when it
   meets an unknown one; read that list.
2. **Validate before every start or reload:** `miraserve check --fs --strict <file>`. Do not start or
   reload with a file that does not pass.
3. **Keep the configured sandbox, TLS minimum and security headers in place while diagnosing an error.**
   Explain the failing check and stop if the host cannot run the intended policy. For an owner-requested
   offline migration draft, follow section 7.
4. **`.htaccess` files are not read.** Rewrite and access rules must be written into the configuration.
5. **Leave the opt-in features off** unless the user asks for them and you have read the conditions in the
   deployment guide: `file-cache`, `workers`, and `service generate --allow-openat2`.
6. **Do not cut over a live site blindly.** Keep the old server running until MiraServe answers
   correctly on every site on a staged listener (test with `curl --noproxy '*' --connect-to`,
   section 5), and ask the user before changing DNS, ports 80/443 on a machine that already serves
   traffic, or firewall rules.
7. **State what is true.** MiraServe is pre-1.0. Verify the selected 0.1.x download against the
   `SHA256SUMS` file in its release directory. It has not been audited by an outside security firm.
   Do not promise speed.

## 1. Install

Downloads and checksums: <https://miraserve.org/download/> (the same packages and the same `SHA256SUMS`
file are attached to the GitHub release).

Open a dedicated `sh` session. At each applicable step, run the whole block in that same session. Keep it
open between steps so later blocks retain the variables and working directory.

This guide covers `miraserve_<version>_amd64.deb` on Debian 11+/Ubuntu 20.04+ (`x86_64`) with Linux
5.13+ and Landlock enabled. Verify the selected binary's glibc requirements on the target host before
installation. For release archives, macOS, Windows, containers, or `.rpm` packages, see section 8.

On Linux, the packaged configuration enables the sandbox (`landlock #true`), which requires Linux 5.13
or newer with Landlock active (ABI 1 or newer; ABI 5+ on Linux 6.10+ for the full policy). `miraserve
run` refuses to start when Landlock is unavailable. After installation, check availability in the service
environment before starting or scheduling a switch: `--fs --strict` emits warning `W035` (failing
`--strict`) if Landlock ABI 1 or newer cannot be confirmed, and `--writable-set` prints `landlock
enforced abi=<n>`, `landlock partial abi=<n>`, or `landlock unavailable` as its first line.

Download into a new private working directory. Verify the exact package filename against `SHA256SUMS`
from the same v0.1.14 release before installing:

```sh
V=0.1.14
set -e
workdir=$(mktemp -d)
chmod 0700 "$workdir"
cd "$workdir"
pkg="miraserve_${V}_amd64.deb"
curl -fLO "https://miraserve.org/dl/v$V/$pkg"
curl -fLO "https://miraserve.org/dl/v$V/SHA256SUMS"
awk -v f="$pkg" '$2 == f || $2 == "*" f' SHA256SUMS | sha256sum --check --strict -
```

Run package and filesystem discovery as separate conditional checks. Record the installed package
version and status, or the explicit no-matching-package result. Inspect each path with privilege and
distinguish a missing path from a permission or I/O error. Continue discovery after confirmed absence.
Stop on an unexplained error. After installation, run the two service-account checks below with the
installed 0.1.14 binary before starting the service.

```sh
if out=$(LC_ALL=C dpkg-query -W -f='${Status}\t${Version}\n' miraserve 2>&1); then
    printf 'package: %s\n' "$out"
elif printf '%s\n' "$out" | grep -q 'no packages found matching miraserve'; then
    printf 'package: not installed (%s)\n' "$out"
else
    printf 'dpkg-query error: %s\n' "$out" >&2
    exit 1
fi

if bin=$(command -v miraserve 2>/dev/null); then printf 'binary on PATH: %s\n' "$bin"; else printf 'binary on PATH: none\n'; fi

for p in /usr/bin/miraserve /usr/local/bin/miraserve /etc/miraserve /etc/miraserve/conf /etc/miraserve/certs /etc/miraserve/keys /var/lib/miraserve /var/www/miraserve /etc/systemd/system/miraserve.service.d /etc/systemd/system/miraserve-keyd.service.d; do
    if err=$(sudo env LC_ALL=C stat "$p" 2>&1); then sudo ls -ld "$p"
    elif printf '%s\n' "$err" | grep -q 'No such file or directory'; then printf 'absent: %s\n' "$p"
    else printf 'inspection error on %s: %s\n' "$p" "$err" >&2; exit 1; fi
done

for acct in miraserve miraserve-keyd; do
    for db in passwd group; do
        rc=0; out=$(LC_ALL=C getent "$db" "$acct" 2>&1) || rc=$?
        if [ "$rc" -eq 0 ]; then printf '%s present: %s\n' "$db" "$acct"
        elif [ "$rc" -eq 2 ] && [ -z "$out" ]; then printf '%s absent: %s\n' "$db" "$acct"
        else printf 'getent %s error (%s, exit %s): %s\n' "$db" "$acct" "$rc" "$out" >&2; exit 1; fi
    done
done

if out=$(sudo ss -ltnup 2>&1); then
    printf '%s\n' "$out" | grep -F 'miraserve' || printf 'listeners: no miraserve listener found\n'
else
    printf 'ss error: %s\n' "$out" >&2
    exit 1
fi
```

For `miraserve.service` and `miraserve-keyd.service`, inspect only `LoadState`, `FragmentPath`, and
`DropInPaths` with `systemctl show`. Stop and ask the owner if either unit exists or its absence cannot
be confirmed:

```sh
systemctl show -p LoadState -p FragmentPath -p DropInPaths miraserve.service miraserve-keyd.service
```

Stop on a backup error. The package
sets `/etc/miraserve` to `0750 root:miraserve`, sets `/etc/miraserve/keys` (if present) to
`0700 miraserve-keyd:miraserve-keyd` with `0600` files, and regenerates both
`/etc/miraserve/certs/starter.crt` and `/etc/miraserve/certs/starter.key` if either is missing. If prior
files exist, make a root-owned `0700` backup outside the installation and every document root. Verify
that the backed-up configuration and each surviving credential resolve to readable copies before
installing. On an existing service, record its active and enabled state and identify the configuration
it actually uses.

Before installing, also inspect the destination executable (`/usr/bin/miraserve`), any `miraserve`
binary on `PATH` or in `/usr/local/bin`, existing MiraServe units and drop-ins (using the unit-property
check above), service accounts, `/var/lib/miraserve`, and `/var/www/miraserve`. If discovery finds an
existing installation, retained state, or a destination already in use, stop and ask the owner for the
upgrade or recovery plan, including the current executable, effective units, boot state and rollback.
For live published sites, follow "2.3d AI publishing: what is trusted, and upgrades" in
`docs/DEPLOYMENT.md` before installation. Use the starter procedure only for a confirmed fresh
installation. Start it after validation and enable it at boot only with the owner's approval.

Then install the package:

```sh
sudo dpkg -i "./$pkg"
```

What the package sets up:

- binary `/usr/bin/miraserve`; service `miraserve.service` (the package installs the unit; its
  post-install hook reloads systemd; check the existing active and enabled states separately);
- service account `miraserve` (the packaged unit runs as `miraserve`), and a second account `miraserve-keyd`
  that is only used by the optional separate key-signing daemon;
- configuration `/etc/miraserve/conf/miraserve.kdl` (owner `root:miraserve`, mode `0640`);
- a self-signed starter certificate in `/etc/miraserve/certs/` so the service can start at once;
- a starter site served from `/var/www/miraserve`;
- certificate state in `/var/lib/miraserve/acme`; also `/etc/miraserve/auth`, `/etc/miraserve/keys`,
  `/var/lib/miraserve/releases`, and `/var/log/miraserve` once the service has run.

After installation, run the two service-account checks with the installed 0.1.14 binary before starting
or switching:

```sh
sudo -u miraserve /usr/bin/miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl
```

For the policy report, run:

```sh
sudo -u miraserve /usr/bin/miraserve check --writable-set --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl
```

Require exit zero before using the policy report output. Match the effective service's paths, options
and mount environment when they differ. For `--writable-set`, also match the service working directory
and `LimitNOFILE`. When validating a candidate, pass that candidate's absolute path. For customer
configurations, capture check output privately on the host per safety rule 3.

Check whether another web server is already using ports 80 or 443 (`sudo ss -ltnup '( sport = :80 or sport = :443 )'`).

- **If ports 80 (TCP) and 443 (TCP and UDP) are free on a confirmed fresh installation**, start the
  service after validation and verify the starter site:

  ```sh
  sudo -u miraserve /usr/bin/miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl && sudo systemctl start miraserve
  systemctl is-active miraserve                 # active
  curl -sk --noproxy '*' -o /dev/null -w '%{http_code}\n' https://localhost/     # 200
  curl -s  --noproxy '*' -o /dev/null -w '%{http_code}\n' http://localhost/      # 308 (redirect to HTTPS)
  ```

  Ask the owner before enabling the service at boot (`sudo systemctl enable miraserve`). If startup
  fails or returns an unexpected status, inspect diagnostics locally for the affected unit, operation
  and time window, and return only the redacted diagnostic and relevant status (section 9).

- **If another web server is already listening on ports 80 or 443**, do **not** stop or move it yet.
  Stage MiraServe on a separate loopback port or unused address (for example
  `listen "127.0.0.1:8443" protocols="h3,h2,h1"` and `listen "127.0.0.1:8080" redirect-https=#true`)
  using the first-start procedure in sections 4 and 5 while the existing web server keeps serving live
  traffic. Verify every site against the staged listener first (section 5), then ask the user to
  approve the cutover to ports 80 and 443.

These `WARN` lines may appear at start-up with the packaged unit and are not errors: `running
unprivileged (UID ..., GID ...); OS user/group isolation verified`, and, on kernels older than Linux
6.10, `Landlock partially enforced`. The notice `openat2 is refused in this process` (usually caused
by the default unit's `RestrictSUIDSGID=yes`, an outer seccomp filter, or a kernel older than Linux
5.6 behind an outer filter; a kernel older than Linux 5.6 without an outer filter prints a different
message, `openat2 is not supported by this kernel`) may also appear: it is logged at `WARN` only when
a site `file-cache` is enabled (not `"off"`) with a non-zero `server.limits.file-cache-bytes` budget,
or when `workers` is not `"shared"`; otherwise it is logged at `INFO`, and it may not appear at all
when nothing configured depends on `openat2`.

## 2. The configuration file

One file, in KDL. Booleans are written `#true` / `#false`. Strings are quoted. Comments start with `//`.

The `server` block that the package installs (keep the block; add sites below it):

```kdl
server {
    listen ":443" protocols="h3,h2,h1"
    listen ":80" redirect-https=#true

    tls {
        min-version "1.3"
        pqc-hybrid #true
        key-isolation "in-process"
        cert "/etc/miraserve/certs/starter.crt"
        key "/etc/miraserve/certs/starter.key"
    }

    sandbox {
        user "miraserve"
        landlock #true
        seccomp "strict"
    }
}
```

On Linux, MiraServe grants Landlock access at startup to the configured site roots, certificates, and
exact FastCGI sockets present in the file. Adding a site or socket outside the startup policy later
requires a **restart** unless covered by an optional `read-tree` or `socket-tree` grant. Check installed
read coverage for document roots and socket coverage for Unix endpoints. `read-tree` grants file reads
and directory listing. Check overlapping grants, Unix permissions and the reported Landlock ABI when
assessing effective access, and check the reload outcome and quarantined-site list before deciding
whether to restart (section 5). The installed file also contains a starter `site "localhost"` block.
Keep the starter site until the intended replacement sites are configured and verified. With at least
one site configured, an unmatched hostname normally receives `421`. With zero sites, an eligible `GET`
or `HEAD` can receive the built-in Welcome page. Several hostnames can share one site block (for example
`site "example.com" "www.example.com" { ... }`).

Preserve the site's existing header requirements. Use `security-headers "strict"` when the owner
controls the descendant names, all of them support HTTPS, and the application can disallow framing. For a
new site requiring HSTS for this hostname and same-origin framing, use `security-headers "standard"`.
Check the effective response headers before cutover. Before selecting `strict`, also confirm that the
application supports same-origin opener isolation and can disable camera, microphone and geolocation.
Verify any affected browser workflow.

### Static site

```kdl
site "www.example.com" {
    security-headers "strict"
    root "/var/www/example"
}
```

For a single-page app, add a fallback route. By default `try-files "{path}" "/index.html"` also answers
missing asset paths with `index.html` (status 200); add `fallback-unless-extension=#true` when missing
assets should answer 404 instead of the HTML shell. Existing assets are still matched by the earlier
`"{path}"` candidate (served on `GET`/`HEAD`, or `405` on other methods); only when evaluation reaches
the last candidate and the normalized request path (ignoring the query string, with at most one
trailing line feed removed) ends in `.` plus 1 to 8 ASCII letters or digits does the route refuse the
fallback and answer its own 404:

```kdl
site "spa.example.com" {
    security-headers "strict"
    root "/var/www/spa"

    route "/*" {
        try-files "{path}" "/index.html" fallback-unless-extension=#true
    }
}
```

### Application behind the reverse proxy (Node, Python, Go, anything that speaks HTTP)

```kdl
site "app.example.com" {
    security-headers "strict"
    route "/*" {
        reverse-proxy {
            upstream "http://127.0.0.1:3000"
        }
    }
}
```

- Several `upstream` lines in one `reverse-proxy` block are load-balanced.
- WebSocket upgrades are ON by default on every `reverse-proxy` route. For a backend that must never
  receive an upgraded connection, add `allow-upgrades #false` inside its `reverse-proxy` block.
- Static files and proxied paths can live in one site: give the site a `root` and add routes such as
  `route "/api/*" { reverse-proxy { ... } }`.

### PHP through PHP-FPM (Laravel and WordPress)

PHP runs in PHP-FPM, a separate process; MiraServe talks to it over FastCGI. Use separate patterns for
front-controller frameworks such as Laravel and multi-script applications such as WordPress.

**Laravel** (point `root` at the project's `public/` directory so `storage/`, `.env` and application
source stay outside the document root, and route only the `/index.php` front controller to PHP-FPM):

```kdl
site "app.example.com" {
    security-headers "strict"
    root "/var/www/app/public"

    route "/index.php" {
        fastcgi-pass "unix:/run/php/php8.3-fpm.sock"
    }

    route "/*" {
        try-files "{path}" "{path}/" "/index.php?{query}"
    }
}
```

**WordPress.** `preset "wordpress-hardened"` enforces six rules: rejects `.`/`..` traversal and NUL
bytes (`400`); returns `404` for dotfile segments such as `.git`, `.env`, and `.htaccess` (allowing
only a root `/.well-known` prefix with no further dotfile segments); returns `403` for `xmlrpc.php` on
any path segment; returns `404` for `wp-config.php*`, `wp-config-sample.php`, `readme.html`,
`license.txt`, `debug.log`, and backup extensions (`*~`, `*.bak`, `*.old`, `*.orig`, `*.swp`, `*.sql`)
on any path segment; returns `403` for direct PHP requests (`.php`, `.phtml`, `.phar`, `.php5`,
`.php7`, `.php8`) under `wp-content/uploads` or `wp-includes`; and rate-limits `wp-login.php` per
client IP (10 requests per minute, burst 5). For an existing WordPress site, verify that required
workflows tolerate the XML-RPC block, login rate limit, sensitive-file blocks, and block on direct PHP
requests under `wp-includes` and `wp-content/uploads`. If a restricted path or required workflow is in
use, keep the existing frontend serving and ask the owner before applying the preset:

```kdl
site "blog.example.com" {
    preset "wordpress-hardened"
    security-headers "strict"
    root "/var/www/wordpress"

    route "*.php" {
        fastcgi-pass "unix:/run/php/php8.3-fpm.sock"
    }

    route "/*" {
        try-files "{path}" "{path}/" "/index.php?{query}"
    }
}
```

- Identify the intended pool from the existing frontend and its `listen` setting. On tenant hosting
  (sites with `owner-dir`), verify a separate pool running as the owning account even when the socket
  check passes (use a shared `www-data` pool only on single-tenant servers). If that cannot be
  confirmed, stop and ask the owner. Verify existing consumers and follow "WordPress / PHP-FPM
  Production Hardening" in `docs/DEPLOYMENT.md` before changing a pool or shared parent. Give each exact
  FastCGI or keyd endpoint its own Unix socket path. Use `socket-tree` for socket directories. Correct
  every wrong-type endpoint warning. Restart when the corrected path needs a new grant or the keyd
  socket changes.
- **The `miraserve` account must be allowed to reach and open that socket.** A default Ubuntu pool
  creates it as `www-data:www-data` with mode `0660`. Running the service-account check as the
  `miraserve` account catches access problems with warning `W033` (which fails `--strict`). If left
  unfixed, PHP requests can then fail with `502` and `FastCGI transport I/O error: Permission denied` in
  the journal. `W033` has two different diagnostics with two different fixes:
  - **Message naming the socket's owner and mode** (`(owner ..., mode ...) requires read and write
    permission on the socket`): the account can reach the path, but lacks read/write permission on the
    socket itself. Identify the application's intended pool from the existing frontend mapping and the
    pool's `listen` setting. Verify its worker identity, socket and existing consumers. Preserve access
    for existing consumers, and ask the owner before changing a shared parent or pool. On tenant hosting,
    follow "WordPress / PHP-FPM Production Hardening" in `docs/DEPLOYMENT.md` and verify a separate pool
    running as the owning account. After any socket recreation or group change, run the service-account
    check and verify a harmless PHP route through MiraServe and each affected frontend.
  - **Message saying `could not be reached (type and owner unknown)`**: a parent directory cannot be
    searched by the checking account. Identify the first inaccessible component in the effective service
    environment (for example with `sudo -u miraserve test -x <parent> && echo ok` and
    `namei -l <socket path>`). Ask the owner before changing a shared parent or pool. On tenant hosting,
    follow "WordPress / PHP-FPM Production Hardening" in `docs/DEPLOYMENT.md` and verify a separate pool
    running as the owning account. Do **not** change `listen.group` or add `miraserve` to a socket group
    for this diagnostic.

  Run the service-account strict check from section 4 (matching the effective service's paths, options
  and mount environment when they differ; pass a candidate's absolute path when validating a candidate,
  and capture output privately on the host per safety rule 3).

  Verify that the configured path names a Unix socket, that the account can search its parent
  directories, and that it can read and write the socket. Resolve any `W033` or indeterminate-access note
  before deployment.
- For additional WordPress details and `preset "wordpress-hardened"` rules, read
  <https://miraserve.org/docs/php-wordpress/>. For other PHP applications, keep private files (logs,
  configuration, vendor trees) outside `root` and restrict `fastcgi-pass` routes to the scripts that
  must execute.
- Files must be readable by the `miraserve` account (static files) and by the PHP-FPM pool's user (PHP).

### Other things you can configure

Redirects (`route "/old" { redirect "/new" }`), header rules, access lists, password protection, rate
limits, error pages, compression and precompressed files are described at
<https://miraserve.org/docs/sites-static/>; proxy health checks, timeouts and upstream TLS at
<https://miraserve.org/docs/reverse-proxy/>. Copy syntax from those pages, then validate the
configuration file (section 4).

To attach an opaque per-site identifier to access-log records, add `log-tag "<value>"` inside a
`site` block (1 to 64 printable ASCII bytes without spaces, double quotes, backslashes, or control
characters; emitted as `log_tag="<value>"` as the final field of each access record emitted for
that site, and omitted when unset or when no site block produced the response). Multiple sites may
share a tag; assign a fresh identifier when a site is recreated if its records must be
distinguished. Reload the configuration to apply a tag change.

## 3. Certificates

Pick one.

**Automatic certificates (ACME, for example Let's Encrypt).** Add an `acme` block inside
`server { tls { ... } }` while keeping a valid server `cert` and `key` pair serving while any name
depends on it:

```kdl
    tls {
        min-version "1.3"
        pqc-hybrid #true
        key-isolation "in-process"
        // Keep this server pair while any name depends on it.
        cert "/etc/miraserve/certs/existing.crt"
        key "/etc/miraserve/certs/existing.key"
        acme {
            email "admin@example.com"
            challenge "tls-alpn-01"
        }
    }
```

Built-in ACME selects names from sites without a per-site certificate. If a site has its own pair,
first verify an alternative that covers every alias while preserving coverage for all other sites. If
that cannot be staged, stop and ask the owner. Enable challenge delivery for the intended names, verify
the issued or cached certificate on the intended listener, and retain any server pair still needed by
another name.

Use the owner's real contact address. Inventory every hostname and alias, its currently served
certificate, any cached ACME certificate, and every site that inherits the server pair. Preserve valid
coverage for all of them at each change. Keep manual coverage for wildcard names and for any retained
localhost TLS site. Before removing a site pair, stage and verify every affected SNI, including other
users of the fallback. For `tls-alpn-01`, confirm that public TCP 443 for each name delivers the
challenge handshake to this MiraServe instance. While the old server owns that endpoint, use an existing
valid pair for staging, or ask the owner before arranging challenge delivery.

Confirm persistence for the intended hostname and CA directory. Under `/var/lib/miraserve/acme`, each CA
directory is stored in `dir-<16-hex-sha256>` (the first 16 hex characters of the SHA-256 digest of the
normalized ACME directory URL, which trims whitespace, strips trailing `/` and lowercases scheme and
authority; the default Let's Encrypt URL is `https://acme-v02.api.letsencrypt.org/directory`) and each
persisted bundle is `<safe-hostname>_<16-hex-sha256>.bundle.pem` inside its `certs/` subdirectory. The
command below is for the default CA. For another CA, hash its normalized configured URL. Match the
hostname suffix against the first 16 hex characters of SHA-256 of the complete ASCII-lowercased
hostname. The readable prefix is limited to 48 characters. List that directory as `miraserve` to find
the matching bundle for the hostname, then obtain the leaf fingerprint without printing the bundle:

```sh
dir_hash=$(printf '%s' 'https://acme-v02.api.letsencrypt.org/directory' | sha256sum | cut -c1-16)
host_hash=$(printf '%s' 'www.example.com' | sha256sum | cut -c1-16)
sudo -u miraserve ls -la "/var/lib/miraserve/acme/dir-${dir_hash}/certs/"
sudo -u miraserve openssl x509 -in "/var/lib/miraserve/acme/dir-${dir_hash}/certs/www.example.com_${host_hash}.bundle.pem" -noout -fingerprint -sha256
```

Compare it with the leaf fingerprint from a fresh, hostname- and chain-verified handshake to the
intended listener. Repeat for each issued name. Retire the old fallback only after every dependent name
has verified coverage. If issuance fails, inspect scoped journal diagnostics for the unit, operation
and time window (section 9) and <https://miraserve.org/docs/tls/>.

**Your own certificate files**, for all sites in the `server` `tls` block (as the starter does) or per site:

```kdl
site "www.example.com" {
    tls {
        cert "/etc/miraserve/certs/www.example.com.crt"
        key "/etc/miraserve/certs/www.example.com.key"
    }
    root "/var/www/example"
}
```

For `key-isolation "in-process"` on the packaged Linux service, install the inbound key under
`/etc/miraserve/certs/` as `root:miraserve` mode `0640`, or as `miraserve:miraserve` mode `0600`.
Restrict read access to root and the service account. If the installation uses `split-daemon`, stop
here and ask the owner before changing credentials or key isolation. Use an external issuer and follow
"Rotating Keys and Recovering Split-Daemon Services" in `docs/DEPLOYMENT.md` for staging, checks,
service order, live certificate verification and recovery. `miraserve cert inspect <file>` prints names
and validity.

The self-signed starter certificate is for the first start only. Browsers will not trust it; replace it
before real traffic.

## 4. Validate

Run the check as the service account, with the same options the service uses, so file permissions are
tested too. For customer configurations, capture the output in a private (`0700`) directory on the host
and preserve the exit status (safety rule 3):

```sh
out_dir=$(mktemp -d) || exit 1
chmod 0700 "$out_dir" || exit 1
rc=0
sudo -u miraserve /usr/bin/miraserve check --fs --strict \
    --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl \
    >"$out_dir/check.out" 2>&1 || rc=$?
printf 'check exit: %s (%s)\n' "$rc" "$out_dir/check.out"
[ "$rc" -eq 0 ] || exit "$rc"
```

Inspect `"$out_dir/check.out"` locally and summarize only diagnostic codes, line numbers, and redacted
explanations (safety rule 3). Match the effective service's paths, options and mount environment when
they differ. When validating a candidate, pass that candidate's absolute path.

Success looks like:

```text
OK: '/etc/miraserve/conf/miraserve.kdl' is valid (2 listener(s), 3 site(s), 3 route(s), TLS >= 1.3, PQC: X25519MLKEM768 enabled, 0 warning(s))
```

A KDL parse diagnostic can look like this. Filesystem errors and strict-warning failures have different
summaries. Check the exit status. A parse or schema failure exits 1 and reports the actual error and
warning counts. Abbreviated example:

```text
miraserve::E002
  × unknown directive 'gzip' inside 'site'
    ╭─[/etc/miraserve/conf/miraserve.kdl.XXXXXX:59:5]
  help: allowed directives in 'site' are: preset, security-headers, security-mode, http, rate-limit, tls, root, owner-dir, index, precompressed, file-cache, bot-auth, ai-publish, error-pages, access, basic-auth, headers, rewrite, deny-list, allow-list, route
```

`--strict` turns warnings into failures. Fix the cause; do not silence a warning unless you understand
it and the user agrees. Use `miraserve check --fs --strict --format json <file>` for the strict
filesystem check in JSON.

For a first start, validate the intended KDL at its service path (`/etc/miraserve/conf/miraserve.kdl`,
backing up the starter file outside `/etc/miraserve` per safety rule 1 and atomically moving a fresh
validated candidate into place), start MiraServe on the approved free staging listeners, and verify the
hostnames in section 5. Leave the existing frontend serving. For a change to a running instance, use the
following coordinated reload procedure only when its PID and acknowledgement record are available.
Otherwise stop and ask the owner. Before staging or replacing any input, follow "Coordinated batch
updates, reload recovery, and error-reference resolution" in `docs/DEPLOYMENT.md` for this release.
Acquire the configuration lock shared by all writers and reloaders. Identify the running configuration
path, preserve the last-good inputs (back up to a private directory outside `/etc/miraserve`; safety
rule 1), and use a fresh candidate in the same directory. Under the lock, validate the candidate, record
the running PID and reload-status sequence before signalling, and keep the lock through terminal
acknowledgement or the documented bounded recovery. If the required lock or baseline cannot be
established, stop and ask the owner.

```sh
set -e
new_kdl=/absolute/path/to/new.kdl   # the edited configuration, kept in a private directory
out_dir=$(mktemp -d) || exit 1
chmod 0700 "$out_dir" || exit 1
cand=$(sudo mktemp /etc/miraserve/conf/miraserve.kdl.XXXXXX)
sudo cp -- "$new_kdl" "$cand"
sudo chown root:miraserve "$cand"
sudo chmod 0640 "$cand"
rc=0
sudo -u miraserve /usr/bin/miraserve check --fs --strict \
    --acme-dir /var/lib/miraserve/acme "$cand" \
    >"$out_dir/check.out" 2>&1 || rc=$?
printf 'check exit: %s (%s)\n' "$rc" "$out_dir/check.out"
if [ "$rc" -ne 0 ]; then sudo rm -f "$cand"; exit "$rc"; fi
sudo mv "$cand" /etc/miraserve/conf/miraserve.kdl
```

## 5. Apply: reload or restart

**First start.** When MiraServe is not yet running (including a staged first start while another server
owns ports 80/443), start the service after the strict check passes (`sudo systemctl start miraserve`)
instead of reloading, verify the hostnames below, and ask the owner before enabling the service at boot
(`sudo systemctl enable miraserve`).

**Live reload (running instance).** Still under the shared configuration lock, after recording the
running PID and reload-status sequence baseline (section 4):

```sh
sudo systemctl reload miraserve
```

Inspect the reload outcome in the CLI output or scoped journal diagnostics for the unit, operation and
time window (section 9), and keep the lock through terminal acknowledgement or the documented bounded
recovery:

- On a confirmed refusal, keep the previous generation serving and restore the verified last-good
  inputs. Never restart after a refused reload without the owner's approval.
- On `unknown`, keep the lock and files in place, send no further reload, and follow "Coordinated batch
  updates, reload recovery, and error-reference resolution" in `docs/DEPLOYMENT.md`.
- On `committed_running_config`, reconcile the path and digest the daemon actually loaded.
- On commit, check quarantined sites, outstanding restart settings and live hostname results.

Apply this recovery rule even when the initiating shell stopped on an error (safety rule 2).

**When a reload is not enough.** On Linux the sandbox (Landlock) is fixed when the server starts. Check
the reload outcome and quarantined-site list before deciding whether to restart. When a reload is
refused for a path outside the startup policy, the journal line ends with:

```text
reload failed: restart required: path(s) outside the startup Landlock policy: /var/www/new-site; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered
```

After a confirmed refusal that requires a restart, stop and ask the owner to approve the interruption
and identify the configuration to activate. Strict-check that configuration at the service's actual
path (`/etc/miraserve/conf/miraserve.kdl`) before the approved restart
(`sudo systemctl restart miraserve`). On Linux, MiraServe can grant read access to the parent directory
of a reloadable file. Keep only files the service may read there. Alternatively, when you plan to add new sites or sockets under a shared
parent directory via reload without restarting each time, add the specific grant needed inside
`server { sandbox { ... } }`, strict-check the configuration at the service's actual path, and ask the
owner to approve a restart once (on a shared host, a broad tree opens sibling directories under it
wherever Unix permissions allow). Check installed read coverage for document roots and socket coverage
for Unix endpoints:

- **`read-tree "<dir>"`**: needed when adding new site document roots or read-only files under `<dir>`
  on reload without restarting (or for `/run/systemd/resolve`, below). On Linux, `read-tree` grants file
  reads and directory listing throughout `<dir>`. Check overlapping grants, Unix permissions and the
  reported Landlock ABI when assessing effective access. Only grant a directory whose entire contents
  the web server may read.
- **`socket-tree "<dir>"`**: needed when connecting to FastCGI Unix sockets under `<dir>` created after
  startup or added on reload without restarting. On Linux, it allows connecting to Unix sockets under
  `<dir>` and also allows reading and writing **existing regular files** under `<dir>` wherever Unix
  permissions allow (it does not allow listing directories or creating new files). Use a dedicated
  socket directory controlled by the designated producer. Protect the directory itself and every parent
  from tenant replacement or writes. Grant it only when the service may access every endpoint and the
  existing regular files covered by the grant.

After adding a site, reload and check the reported outcome, quarantined sites and restart requirement.

On Linux with the sandbox enabled, restart MiraServe as soon as a tool replaces `/etc/hosts`,
`/etc/resolv.conf`, or the file that `/etc/resolv.conf` points to, or changes which file
`/etc/resolv.conf` points to — except when `read-tree "/run/systemd/resolve"` is installed and
`/etc/resolv.conf` points into `/run/systemd/resolve`, in which case replacing only the target file
under `/run/systemd/resolve` does not need a restart (still restart MiraServe if `/run/systemd/resolve`
itself is recreated, if `/etc/hosts` or `/etc/resolv.conf` is replaced, or if `/etc/resolv.conf` is
repointed outside that tree). On a reload refusal, distinguish a verified new path requiring a startup
grant from an inaccessible or wrong-type path. Correct the latter in the service environment before
considering a restart.

For the optional `read-tree "/run/systemd/resolve"` setting and its conditions when `/etc/resolv.conf`
points into `/run/systemd/resolve` (disjoint from socket and writable grants, activated by a restart
while the directory exists), see `docs/DEPLOYMENT.md` (Section 2.4). Run the service-account check
(section 4) for a note when no configured `read-tree` covers this directory.

**After an approved restart, inspect the result of that restart.** Confirm that the intended new
process remains active, owns the expected listeners and answers the hostname checks below within the
maintenance window. If startup fails or verification times out, follow the agreed recovery plan and
tell the owner which sites are affected.

A folder that was deleted and created again is a different folder to the sandbox even under the same
name; replace a site's files inside the folder, or restart after replacing the folder itself.

**Stage and verify every hostname before cutover.** When another web server is serving ports 80/443 on
this host, leave it running and stage MiraServe on a free loopback port or separate address (for example
`listen "127.0.0.1:8443" protocols="h3,h2,h1"` and `listen "127.0.0.1:8080" redirect-https=#true`).
The staging configuration may emit `W021`. If it does, confirm it describes this staging listener and
ask the owner before allowing that warning for this check (section 4); remove `--allow-warning W021`
before checking the final `:443`/`:80` configuration.

For each hostname, verify TLS against the staged listener with proxies bypassed. For `www.example.com`
staged on `127.0.0.1:8443`, use `--noproxy '*' --connect-to www.example.com:443:127.0.0.1:8443` with
the original `https://www.example.com/` URL. Verification must pass without `-k`. The starter
certificate covers only `localhost`, `127.0.0.1` and `::1`; install the site's own certificate pair, or
have ACME issue one (section 3), before this check. If no certificate for the hostname is available yet,
stop and ask the owner, and do not ask for cutover. Confirm the listener
belongs to the intended MiraServe process. Test a known read-only URL for each distinct backend or
document root and compare a non-secret application identifier or known content digest with the expected
value. Check the status and, for redirects, the destination: a redirect from a staged HTTP port points
to the staged HTTPS port (for example `https://www.example.com:8443/`); on the final listeners it points
to port 443. Keep response bodies, cookies and other
response headers out of the transcript. Ask the owner before cutover, and only after these checks pass.
Repeat them on the final listener and through the intended client ingress.

Before the approved switch, record the current port owners, boot settings and rollback steps.
Strict-check the final KDL. For a same-host port transfer, release the intended ports, restart MiraServe
to apply the new listeners, and verify ownership, certificates and applications. Restore the former
service and routing if verification fails. Ask the owner before changing boot activation so only the
intended service claims those ports. For a DNS-only switch, retain the old endpoint during the
transition. Perform a further restart only when needed or when the owner requests a restart test.

## 6. Sites under /home

The packaged service unit hides `/home` (`ProtectHome=yes`). A site root there passes `miraserve check`
run from a shell, but the running service cannot open it.

- On a **reload**, check the reload outcome and quarantined-site list before deciding whether to
  restart. When a reload is refused, the journal shows:
  `reload failed: OS sandbox error: Landlock LSM confinement failed: reload refused: sandbox grant(s) invalid in the new configuration: '/home/user/site': cannot open grant target: Permission denied (os error 13)`.
  Do not restart to get past this message.
- After **restart**, verify service state and test each hostname. When startup refuses an inaccessible
  grant, the server logs:
  `error: refusing to start: Landlock LSM confinement failed: cannot finalize sandbox grants: '/home/user/site': cannot open grant target: Permission denied (os error 13)`.

Prefer an approved site directory under `/var/www`. If the content must stay under `/home`, inspect the
effective unit and its drop-ins, and ask the owner before exposing any path to agree on the exact site
paths the service may see. Prefer a read-only bind of the approved site directory at a dedicated path
outside `/home`, and point `root` there. For a tenant site, preserve its `owner-dir` boundary. For PHP,
verify that the worker and intended pool resolve the script path to the same approved file. Preserve
existing drop-ins. Use a new dedicated drop-in or merge the approved settings into a backed-up file.
After changing a unit drop-in, validate it, run `systemctl daemon-reload`, and verify the effective
settings before the approved restart. Validate the resulting KDL before restarting, then test every
affected hostname.

The `miraserve` account also needs Unix permission to traverse the approved path and read the files.

## 7. Migrating from Nginx, Apache, Caddy or OpenLiteSpeed

Start from the effective Nginx main configuration and its includes in a private (`0700`) working
directory, capturing `import` output privately on the host while preserving its exit status (safety
rule 3):

```sh
workdir=$(mktemp -d) || exit 1
chmod 0700 "$workdir" || exit 1
rc=0
miraserve import /etc/nginx/nginx.conf --from nginx --output "$workdir/draft.kdl" \
    >"$workdir/import.out" 2>&1 || rc=$?
printf 'import exit: %s (%s)\n' "$rc" "$workdir/import.out"
[ "$rc" -eq 0 ] || exit "$rc"
```

Inspect `"$workdir/import.out"` locally and summarize only diagnostic codes, line numbers, and redacted
explanations (safety rule 3). If only a fragment is available, obtain its enclosing configuration before
accepting the draft. `--from` accepts `nginx`, `caddy`, `apache`, `openlitespeed` or `auto` (the
default). On success the exit status is 0. The result is a **draft**: read the "Manual review notes" in
the captured output, compare inherited access controls, proxy behavior, listeners and host mappings with
the old configuration, and set `user` in its `sandbox` block to the service account from section 2. Add
a `read-tree` or
`socket-tree` line only when reloads must cover new paths under that directory (section 5); MiraServe
already grants access to configured site roots and exact FastCGI sockets. Keep the import directory private. Copy
only the draft to a fresh `root:miraserve` candidate with mode `0640` beside the service configuration
and check it there. This step only checks the draft; it does not install it:

```sh
set -e
cand=$(sudo mktemp /etc/miraserve/conf/import-draft.kdl.XXXXXX)
sudo cp -- "$workdir/draft.kdl" "$cand"
sudo chown root:miraserve "$cand"
sudo chmod 0640 "$cand"
rc=0
sudo -u miraserve /usr/bin/miraserve check --fs --strict \
    --acme-dir /var/lib/miraserve/acme "$cand" \
    >"$workdir/draft-check.out" 2>&1 || rc=$?
printf 'draft check exit: %s (%s); candidate: %s\n' "$rc" "$workdir/draft-check.out" "$cand"
[ "$rc" -eq 0 ] || exit "$rc"
```

Do not move the draft over `/etc/miraserve/conf/miraserve.kdl`. Show the owner the check result and the
differences from the old configuration, and install it only with the section 4 procedure after the owner
agrees. Remove the draft candidate when it is no longer needed.

Check the certificate and key paths in the generated configuration. For an HTTPS draft, `W015` at `server.tls`
means the draft has no server or site certificate pair, no server ACME block and no split-daemon key
configuration. Check the source for the certificate used by each hostname.
Compare each generated `listen` address, port and protocol with the old configuration. If a site served
over plain HTTP would redirect to HTTPS or require TLS on its existing port, ask the owner to approve
that change before continuing. Ask the owner which certificate to use (an existing pair, or ACME as in
section 3) before continuing; do not use the starter certificate for a public hostname. For OpenLiteSpeed listener-level certificates, configure the pair in MiraServe before
cutover. Check every proxied route in the draft for `allow-upgrades`: the importer writes
`allow-upgrades #false` on some routes and leaves the line out on others (a route without the line
allows WebSocket upgrades). Set it to what the original server did for that route. Test representative
allowed and denied routes before cutover.

By default, the CLI withholds output when migration items require manual porting:

```text
SECURITY ERROR: 1 migration item(s) require manual porting in nginx config. Configure the listed items before deployment.
  ! line 7 (lua_code_cache): Server-level Nginx directive 'lua_code_cache': Port this directive's access policy before deployment.
```

That is the intended result. Tell the user which line it is, work out what that rule did, and write the
equivalent by hand from the documentation. Ask the owner before using `--allow-insecure`; treat any
`--allow-insecure` output as an offline draft until every withheld policy has been ported and checked.
On a successful import, review every manual note and compare inherited access controls, proxy behavior,
listeners and host mappings with the source configuration. Rules in `.htaccess` files are never
imported.

## 8. Other installation methods

This guide gives step-by-step instructions only for the `.deb` package on Debian and Ubuntu. For `.rpm`
packages, see `2.1 Package Installation (.deb / .rpm)` in `docs/DEPLOYMENT.md`; show the owner that
section and ask before installing or starting anything with this method. For the other installation
methods below, do not improvise installation or service commands from this guide:

- **Release archive / tarball with a custom service:** see `2.2 Generating Custom Hardened Units
  (miraserve service)` in `docs/DEPLOYMENT.md` (and `Project status` in `README.md` for release
  downloads). Show the owner that section and ask before installing or starting anything with this
  method.
- **macOS (`launchd` / Homebrew):** see `6. macOS (Homebrew + launchd)` in `docs/DEPLOYMENT.md`. Show
  the owner that section and ask before installing or starting anything with this method.
- **Windows:** see `7. Windows (WinGet + Boot-Time Scheduled Task — Development / Non-Production)` in
  `docs/DEPLOYMENT.md`. Show the owner that section and ask before installing or starting anything with
  this method.
- **Containers (Docker / Podman):** see `3. Rootless Distroless OCI Container` in `docs/DEPLOYMENT.md`.
  Show the owner that section and ask before installing or starting anything with this method.

## 9. Troubleshooting

| Symptom | Cause and what to do |
|---|---|
| `421 Misdirected Request` | For `421`, verify the intended hostname, SNI, selected site, TLS policy and any HTTP/3 address change before editing site names. |
| `404` for a file that exists | Can mean: (a) `miraserve` cannot read the file or search a parent directory; (b) symlink outside `root`; (c) a dotfile (refused by default); or (d) an unconditionally blocked static type (`*.bak`, `*.sql`, `*.key`, `*.pem`, `*~`, PHP scripts, etc.). Keep private dotfiles outside the document root. An intended public file under `/.well-known/` can be served with the default dotfile policy when its remaining path has no dotfile component. Check access **without printing file contents**: `sudo -u miraserve test -r <file> && echo readable`, `ls -l <file>`, and `namei -l <file>`. |
| `systemctl reload` fails or exits nonzero | Follow the coordinated lock, pre-signal PID/sequence baseline, and recovery procedure in sections 4 and 5. Inspect the reload outcome locally (section 5 and diagnostics below). On a confirmed refusal, keep the previous generation serving, restore the verified last-good inputs, and never restart without the owner's approval (section 5). For an unclear outcome (`unknown`), keep the lock and files in place, send no further reload, and follow "Coordinated batch updates, reload recovery, and error-reference resolution" in `docs/DEPLOYMENT.md`. Apply this recovery rule even when the initiating shell stopped on an error (safety rule 2). |
| Reload says "restart required: path(s) outside the startup Landlock policy" | See section 5. |
| Service does not start after adding a site under `/home` | See section 6. |
| `502` on a proxied route | Inspect diagnostics locally for the affected unit, operation and time window. Return only the redacted diagnostic and relevant status. Probe an owner-approved read-only upstream URL from the intended network context, using the intended hostname and TLS trust, bypassing unrelated proxies and discarding the response body. If the diagnostic cannot be isolated without exposing customer data, ask the owner to inspect it locally. |
| `502` on PHP | PHP-FPM is not running, the socket path is wrong, or the `miraserve` account may not reach or open the socket. Identify the intended pool from the existing frontend and its `listen` setting; on tenant hosting, verify a separate pool running as the owning account (section 2), verify existing consumers, and run the service-account strict check from section 4 (capturing output privately on the host per safety rule 3). Permission problems on the socket or a parent directory log `FastCGI transport I/O error: Permission denied` in the journal and are reported as `W033` (see the PHP part of section 2). |
| `warning[W033]` naming a PHP socket's owner and mode (`requires read and write permission on the socket`) | The checking account reached the socket but lacks read/write permission on it (fails `--strict`). Identify the intended pool from the existing frontend and its `listen` setting, and verify its worker identity, socket and existing consumers. Preserve access for existing consumers, and ask the owner before changing a shared parent or pool. On tenant hosting, follow "WordPress / PHP-FPM Production Hardening" in `docs/DEPLOYMENT.md` and verify a separate pool running as the owning account. After any socket recreation or group change, run the service-account strict check from section 4 (capturing output privately per safety rule 3), verify that the configured path names a Unix socket, that the account can search its parent directories, and that it can read and write the socket, resolve any `W033` or indeterminate-access note before deployment, and verify a harmless PHP route through MiraServe and each affected frontend (section 2). |
| `warning[W033]` saying a PHP socket `could not be reached (type and owner unknown)` | A parent directory cannot be searched by the checking account. Identify the first inaccessible component in the effective service environment (for example with `sudo -u miraserve test -x <parent> && echo ok` and `namei -l <socket path>`). Ask the owner before changing a shared parent or pool. On tenant hosting, follow "WordPress / PHP-FPM Production Hardening" in `docs/DEPLOYMENT.md` and verify a separate pool running as the owning account. Do **not** change `listen.group` or add `miraserve` to a socket group for this diagnostic (section 2). |
| `warning[W034]` on a dedicated socket directory (such as `/run/php` or `/run/miraserve-keyd`) under `check --fs --trusted-paths` | On Linux, `trust-socket-producer` affects only the `miraserve check --fs --trusted-paths` diagnostic. Verify the reported component, owner, and mode (a real directory with mode `0755`, `0750`, or `2750` and no group or other write permission, under root-owned or service-owned non-sticky parents, with exact Unix endpoints inside it configured as Unix sockets rather than symbolic links). Declare the producer only after confirming that the named account is authorized to control every endpoint in that directory. Upgrade every MiraServe program that reads the same configuration file and add `trust-socket-producer dir="<real directory>" user="<account>"` (using the real, symlink-free path and an account listed in `/etc/passwd`) to the existing `server { sandbox { ... } }` block. Rerun the trusted-paths check in section 10 with the effective service settings, capturing output privately per safety rule 3. On Linux, pass `--security-log <path>` to `check --fs --trusted-paths` whenever the service uses it, including at `--log-max-bytes 0`. For `--access-log` and `--log-file`, pass the configured paths and positive `--log-max-bytes` value when rotation is enabled. Require exit zero and confirm the reported path has no remaining `W034`. |
| `warning[W035]` under `check --fs` | On Linux, `miraserve check --fs` could not confirm Landlock ABI 1 or newer in the checking process (for example a kernel older than Linux 5.13, Landlock disabled, or an outer filter refusing the version query). `miraserve run` refuses to start when Landlock is unavailable. Run the service-account strict check (section 4) and `--writable-set` check (section 1) in the service environment, matching the effective service's paths, options and mount environment (for `--writable-set`, also match the service working directory and `LimitNOFILE`; require exit zero before using the policy report; capture output privately per safety rule 3 for customer configurations); move to a Linux 5.13+ kernel with Landlock active before scheduling a switch, or stop and ask the user (rule 3). |
| `WARN` naming a Unix socket path as not a socket at start | On Linux, an exact `fastcgi-pass "unix:..."` or `keyd-socket` path exists at start-up and is not a Unix socket. Give each exact FastCGI or keyd endpoint its own Unix socket path. Use `socket-tree` for socket directories. Correct every wrong-type endpoint warning. Restart when the corrected path needs a new grant or the keyd socket changes. |
| `systemctl restart` succeeded but nothing answers | After an approved restart, inspect the result of that restart (section 5) and inspect scoped diagnostics locally for the affected unit, operation and time window (below). |
| `404` on `.php` files | Can mean: (a) the script is missing or unreadable inside `root` (check with `sudo -u miraserve test -r <script>` and `ls -l`, never `cat`); (b) `preset "wordpress-hardened"` deliberately returns `404` for sensitive files like `wp-config.php`; or (c) no FastCGI route matches that script (static routing rejects names matching the listed script and backup patterns; configure `fastcgi-pass` for executable PHP routes, preserve upload restrictions, and keep private source outside document roots). Inspect existing routes, preset, and script path first; do **not** blindly add a site-wide `route "*.php"` handler, and preserve narrow allow-lists and upload execution blocks. |
| Browser warns about the certificate | For a certificate warning, inspect the served chain, SANs and dates on the intended listener and compare them with the expected certificate before changing credentials (see section 3 and the diagnostic rules below). |
| `openat2 is refused in this process` at start (`INFO`, or `WARN` with enabled `file-cache` / non-`"shared"` `workers`) | Usually caused by the default unit's `RestrictSUIDSGID=yes`, an outer seccomp filter, or a kernel older than Linux 5.6 behind an outer filter; a kernel older than Linux 5.6 without an outer filter prints a different message, `openat2 is not supported by this kernel` (neither appears when nothing configured depends on `openat2`). Logged at `WARN` only when a site `file-cache` is enabled with a non-zero `file-cache-bytes` budget or `workers` is not `"shared"`, and at `INFO` otherwise; not an error unless you rely on those features. |
| `miraserve check` passes from a root shell but the service fails | Check as the service account (section 4); the unit also hides `/home` and makes most of the system read-only. |

Diagnostics: inspect diagnostics locally for the affected unit, operation and time window. Capture
`check` and `import` output privately on the host for customer configurations (safety rule 3). Return
only the diagnostic code, line number (location), redacted explanation and relevant status; do not paste
full `check` or `import` output into chat when it contains customer values. If the diagnostic cannot be
isolated without exposing customer data, ask the owner to inspect it locally. Version and build
features: `miraserve version` (0.1.14 prints `features: precompressed, header-rule-status,
service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects,
security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field`).

## 10. Before you say it is done

- The service-account strict check from section 4 passes (exit zero, matching the effective service's
  paths, options and mount environment when they differ; pass the candidate's absolute path when
  validating a candidate, and capture output privately per safety rule 3).
  Use the command below for the packaged service. On Linux, pass `--security-log <path>` to
  `check --fs --trusted-paths` whenever the service uses it, including at `--log-max-bytes 0`. For
  `--access-log` and `--log-file`, pass the configured paths and positive `--log-max-bytes` value
  when rotation is enabled. Require exit zero and resolve every `W034` on the intended paths
  (capturing output privately per safety rule 3):

  ```sh
  out_dir=$(mktemp -d) || exit 1
  chmod 0700 "$out_dir" || exit 1
  rc=0
  sudo -u miraserve /usr/bin/miraserve check --fs --strict --trusted-paths \
      --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl \
      >"$out_dir/trusted-paths.out" 2>&1 || rc=$?
  printf 'check exit: %s (%s)\n' "$rc" "$out_dir/trusted-paths.out"
  [ "$rc" -eq 0 ] || exit "$rc"
  ```
- For each hostname, TLS is verified against the staged listener with proxies bypassed, listener
  ownership by the intended MiraServe process is confirmed, a known read-only URL for each distinct
  backend or document root matches a non-secret application identifier or known content digest with the
  expected status and redirect destination (keeping response bodies, cookies and other response headers
  out of the transcript), and the checks pass again on the final listener and through the intended
  client ingress. Expect HTTP redirection on sites configured for `http "redirect"`.
- Current port owners, boot settings and rollback steps are recorded, the final KDL passes strict
  validation, listener ownership and active service state are verified, boot activation is set only
  after asking the owner so only the intended service claims those ports, and a further restart is
  performed only when needed or when the owner requests a restart test.
- The starter certificate is replaced for any public host name.
- The user knows what you changed, what you could not translate, and that the old server is still
  available until they decide to remove it.

## Removing MiraServe

**Ask the user whether they want to remove the package and keep its files, or purge.**

`sudo dpkg --remove miraserve` removes the program; the package attempts to stop and disable both units
(`miraserve.service` and `miraserve-keyd.service`) and ignores a failure of either step. Afterwards,
verify both MiraServe units individually and confirm that no MiraServe process owns the retired
listeners. Where a replacement service is expected, verify its listener ownership and hostname
responses. Removal keeps `/etc/miraserve/conf/miraserve.kdl`, the starter certificate and key, and
`/var/www/miraserve/index.html`.

Inspect the resolved parent directories and mounts for every purge target, including the configuration
and starter credentials. If a target is shared, redirected or outside the expected installation, stop
and ask the owner to confirm the exact files before purging. Verify private, recoverable copies outside
every affected path and document root.

`sudo dpkg --purge miraserve` additionally deletes those four files and backup copies next to the home
page (names such as `index.html.bak`, `index.html~`, `index.html.dpkg-old`). Before purging, back up
the current configuration, starter certificate and key, home page, and any backup copies you need. Use a
private directory outside `/etc/miraserve`, `/var/www/miraserve`, and every resolved target directory
and document root. Verify the copies before purging.

Both remove the files the package itself installed (its units under `/usr/lib/systemd/system`, its
sysusers and tmpfiles files under `/usr/lib`, and files under `/usr/share/miraserve` and
`/usr/share/doc/miraserve`), so local edits made inside those files are lost; regular local units and
drop-ins under `/etc/systemd/system` stay.

Left behind in both cases: other files under `/etc/miraserve`, `/var/lib/miraserve` (certificates, ACME
account, published releases), `/var/log/miraserve`, and the accounts and groups `miraserve` and
`miraserve-keyd`. List what is there and ask the user about each kind of data before deleting any of
it.

Security problems in MiraServe itself are reported privately to <support@miraserve.org>
(see `SECURITY.md`), not in public issues.
