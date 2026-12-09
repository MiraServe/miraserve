---
name: miraserve-setup
description: Install, configure and operate the MiraServe web server (static sites, reverse proxy, PHP through PHP-FPM, certificates, reloads, migration from Nginx, Apache, Caddy or OpenLiteSpeed). Use when a user asks to set up, deploy, migrate to or troubleshoot MiraServe.
---

# Setting up MiraServe

This guide is written for AI assistants that install or operate MiraServe for a user.
For anything not covered here, read the documentation at <https://miraserve.org/docs/introduction/>
(index for machines: <https://miraserve.org/llms.txt>) instead of guessing.

## Safety rules

1. **Tell the user and back up first.** Before any step that replaces, moves or deletes a file, or
   restarts or removes the service, tell the user what will change and copy the file to a private
   directory outside the paths being changed first (mode `0700` for anything that may hold secrets).
   Never purge or delete data without the user saying so for that data.
2. **Stop on the first failure.** Stop at the first failed command or check. Never continue an install
   after a failed checksum, and never put a configuration in place that the strict check rejected.
3. **Never print secret contents.** Never print the contents of keys, private parts of certificates,
   `.env` files, dumps or unit files that may hold secrets; test readability and show metadata instead.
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
3. **Never weaken security to make an error go away.** Do not add `--no-sandbox`, do not set
   `landlock #false` or `seccomp "off"`, do not lower `min-version`, do not remove `security-headers`,
   and do not pass `--allow-insecure` to `miraserve import`, unless the user asks for exactly that after you
   explained what it disables. Explain the error instead.
4. **`.htaccess` files are not read.** Rewrite and access rules must be written into the configuration.
5. **Leave the opt-in features off** unless the user asks for them and you have read the conditions in the
   deployment guide: `file-cache`, `workers`, and `service generate --allow-openat2`.
6. **Do not cut over a live site blindly.** Keep the old server until the new one answers correctly on
   every site (test with `curl --resolve`), and ask the user before changing DNS, ports 80/443 on a
   machine that already serves traffic, or firewall rules.
7. **State what is true.** MiraServe is pre-1.0. Verify the selected 0.1.x download against the
   `SHA256SUMS` file in its release directory. It has not been audited by an outside security firm.
   Do not promise speed.

## 1. Install

Downloads and checksums: <https://miraserve.org/download/> (same files on the GitHub release page).

| Platform | File |
|---|---|
| Debian 11+/Ubuntu 20.04+ on x86_64 (recommended for servers) | `miraserve_<version>_amd64.deb` |
| Other Linux x86_64 with glibc 2.30 or newer | `miraserve-v<version>-x86_64-unknown-linux-gnu.tar.gz` |
| macOS on Apple Silicon | `miraserve-v<version>-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 (development use) | `miraserve-v<version>-x86_64-pc-windows-msvc.zip` |
| Container | `miraserve/miraserve:<version>` on Docker Hub (x86_64 and arm64) |

Always verify the download against `SHA256SUMS` from the same folder before installing:

```sh
V=0.1.12
set -e
pkg="miraserve_${V}_amd64.deb"
curl -fLO "https://miraserve.org/dl/v$V/$pkg"
curl -fLO "https://miraserve.org/dl/v$V/SHA256SUMS"
awk -v f="$pkg" '$2 == f || $2 == "*" f' SHA256SUMS | sha256sum --check --strict -
sudo dpkg -i "./$pkg"
```

What the package sets up:

- binary `/usr/bin/miraserve`; service `miraserve.service` (installed, **not enabled, not started**);
- service account `miraserve` (the packaged unit runs as `miraserve`), and a second account `miraserve-keyd`
  that is only used by the optional separate key-signing daemon;
- configuration `/etc/miraserve/conf/miraserve.kdl` (owner `root:miraserve`, mode `0640`);
- a self-signed starter certificate in `/etc/miraserve/certs/` so the service can start at once;
- a starter site served from `/var/www/miraserve`;
- certificate state in `/var/lib/miraserve/acme`; also `/etc/miraserve/auth`, `/etc/miraserve/keys`,
  `/var/lib/miraserve/releases`, and `/var/log/miraserve` once the service has run.

The package sets `/etc/miraserve` itself to owner `root:miraserve`, mode `0750`. If that folder already
existed and holds files other accounts read, they lose access; check before installing.

Start it and check:

```sh
sudo -u miraserve miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl && sudo systemctl enable --now miraserve
systemctl is-active miraserve                 # active
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost/     # 200
curl -s  -o /dev/null -w '%{http_code}\n' http://localhost/      # 308 (redirect to HTTPS)
journalctl -u miraserve -n 30 --no-pager
```

Ports 80 and 443 (TCP) and 443 (UDP, for HTTP/3) must be free; stop or move another web server first,
with the user's agreement.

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

The `server` block that the package installs, with two lines added to the `sandbox` block (keep the
block; add sites below it):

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
        // Folder trees the server may read, and trees that hold FastCGI sockets. Listing them here
        // lets you add sites under them later with a reload instead of a restart (see section 5).
        read-tree "/var/www"
        socket-tree "/run/php"
    }
}
```

Adding the `read-tree` and `socket-tree` lines, or the first site outside `/var/www/miraserve`, may
require a **restart**; check the reload outcome and quarantined-site list before deciding whether to
restart (section 5). The installed file also contains a starter `site "localhost"` block; keep it for
local checks or delete it.

A request whose host name matches no `site` gets `421 Misdirected Request`. Each site needs its own
`site "<host name>" { ... }` block; several names can share one block: `site "example.com" "www.example.com"`.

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

### PHP through PHP-FPM (WordPress, Laravel and similar)

PHP runs in PHP-FPM, a separate process; MiraServe talks to it over FastCGI.

```kdl
site "blog.example.com" {
    security-headers "strict"
    root "/var/www/blog"

    route "*.php" {
        fastcgi-pass "unix:/run/php/php8.3-fpm.sock"
    }

    route "/*" {
        try-files "{path}" "{path}/" "/index.php?{query}"
    }
}
```

- Use the socket path of the PHP-FPM pool that is really installed (`ls -l /run/php/`). Give each
  exact FastCGI or keyd endpoint its own Unix socket path. Use `socket-tree` for socket directories.
  Correct every wrong-type endpoint warning. Restart when the corrected path needs a new grant or the
  keyd socket changes.
- **The `miraserve` account must be allowed to reach and open that socket.** A default Ubuntu pool
  creates it as `www-data:www-data` with mode `0660`. Running `miraserve check --fs` as the `miraserve`
  account catches access problems with warning `W033` (which fails `--strict`). If left unfixed, PHP
  requests can then fail with `502` and `FastCGI transport I/O error: Permission denied` in the
  journal. `W033` has two different diagnostics with two different fixes:
  - **Message naming the socket's owner and mode** (`(owner ..., mode ...) requires read and write
    permission on the socket`): the account can reach the path, but lacks read/write permission on the
    socket itself. Fix it in the pool file (for example `/etc/php/8.3/fpm/pool.d/www.conf`) by setting
    `listen.group = miraserve` and restarting PHP-FPM (`sudo systemctl restart php8.3-fpm`); or, if the
    pool file must not change, add the server to the socket's group
    (`sudo usermod -aG www-data miraserve`, then `sudo systemctl restart miraserve`), which also lets
    the server read other files of that group.
  - **Message saying `could not be reached (type and owner unknown)`**: a parent directory cannot be
    searched by the checking account. Test search permission on each parent directory with
    `sudo -u miraserve test -x <parent> && echo ok`, use `namei -l <socket path>` to see owners and
    modes along the path, and fix the directory permission; do **not** change `listen.group` or add
    `miraserve` to a socket group for this diagnostic.
  Run `miraserve check --fs --strict` as the service account. Verify that the configured path names
  a Unix socket, that the account can search its parent directories, and that it can read and write
  the socket. Resolve any `W033` or indeterminate-access note before deployment.
- For WordPress there is a `preset "wordpress-hardened"` directive; read
  <https://miraserve.org/docs/php-wordpress/> before using it.
- Files must be readable by the `miraserve` account (static files) and by the PHP-FPM pool's user (PHP).

### Other things you can configure

Redirects (`route "/old" { redirect "/new" }`), header rules, access lists, password protection, rate
limits, error pages, compression and precompressed files are described at
<https://miraserve.org/docs/sites-static/>; proxy health checks, timeouts and upstream TLS at
<https://miraserve.org/docs/reverse-proxy/>. Copy syntax from those pages, then run `miraserve check`.

To attach an opaque per-site identifier to access-log records, add `log-tag "<value>"` inside a
`site` block (1 to 64 printable ASCII bytes without spaces, double quotes, backslashes, or control
characters; emitted as `log_tag="<value>"` as the final field of each access record emitted for
that site, and omitted when unset or when no site block produced the response). Multiple sites may
share a tag; assign a fresh identifier when a site is recreated if its records must be
distinguished. On Unix, reload the configuration to apply a tag change; on Windows, restart the
service.

## 3. Certificates

Pick one.

**Automatic certificates (ACME, for example Let's Encrypt).** Replace the `cert` and `key` lines in the
`server { tls { ... } }` block with:

```kdl
        acme {
            email "admin@example.com"
            challenge "tls-alpn-01"
        }
```

The host names must already point to this server, and port 443 must be reachable from the internet.
Use the user's real contact address. Issuance happens after start; watch `journalctl -u miraserve`.
If issuance fails, read the journal and <https://miraserve.org/docs/tls/>.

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
Restrict read access to root and the service account. For `split-daemon`, install the signing key as
`0600 miraserve-keyd:miraserve-keyd` in the dedicated `0700` key directory and place the public chain
in the worker-readable certificate directory. `miraserve cert inspect <file>` prints names and validity.

The self-signed starter certificate is for the first start only. Browsers will not trust it; replace it
before real traffic.

## 4. Validate

Run the check as the service account, with the same options the service uses, so file permissions are
tested too:

```sh
sudo -u miraserve miraserve check --fs --strict \
    --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl
```

Success looks like:

```text
OK: '/etc/miraserve/conf/miraserve.kdl' is valid (2 listener(s), 3 site(s), 3 route(s), TLS >= 1.3, PQC: X25519MLKEM768 enabled, 0 warning(s))
```

An error shows the file, line and column with an excerpt, and the allowed alternatives; the command
ends with `FAILED: '<file>' has 1 error(s) and 0 warning(s)` and exit status 1. Abbreviated example:

```text
miraserve::E002
  × unknown directive 'gzip' inside 'site'
    ╭─[/etc/miraserve/conf/miraserve.kdl.new:59:5]
  help: allowed directives in 'site' are: preset, security-headers, http, rate-limit, tls, root, owner-dir, index, precompressed, file-cache, bot-auth, ai-publish, error-pages, access, basic-auth, headers, rewrite, route
```

`--strict` turns warnings into failures. Fix the cause; do not silence a warning unless you understand
it and the user agrees. Use `miraserve check --fs --strict --format json <file>` for the strict
filesystem check in JSON.

Stage and validate the configuration before replacing the active file: write the new file next to the
active one, check it, then move it into place, keeping the owner and mode:

```sh
set -e
sudo install -o root -g miraserve -m 0640 new.kdl /etc/miraserve/conf/miraserve.kdl.new
sudo -u miraserve miraserve check --fs --strict --acme-dir /var/lib/miraserve/acme /etc/miraserve/conf/miraserve.kdl.new
sudo mv /etc/miraserve/conf/miraserve.kdl.new /etc/miraserve/conf/miraserve.kdl
```

## 5. Apply: reload or restart

```sh
sudo systemctl reload miraserve
```

A reload re-validates the file first. If the new file is invalid, the reload fails and **the previous
configuration keeps serving**; fix the file and reload again. When a reload fails, `systemctl reload`
itself prints only `Job for miraserve.service failed.`; the reason is in
`journalctl -u miraserve -n 20`, in a line that starts `error: MiraServe PID <n> reload failed:`.

**When a reload is not enough.** On Linux the sandbox (Landlock) is fixed when the server starts. Check
the reload outcome and quarantined-site list before deciding whether to restart. When a reload is
refused for a path outside the startup policy, the journal line ends with:

```text
reload failed: restart required: path(s) outside the startup Landlock policy: /var/www/new-site; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered
```

Then either restart (`sudo systemctl restart miraserve`, a short interruption), or, better, list the
parent folders once in the `sandbox` block (`read-tree "/var/www"`, `socket-tree "/run/php"`), restart
once. After adding a site, reload and check the reported outcome, quarantined sites and restart
requirement. Only list trees whose whole content the web server may read.

On Linux with the sandbox enabled, restart MiraServe as soon as a tool replaces `/etc/hosts`, `/etc/resolv.conf`, or the file that `/etc/resolv.conf` points to. Also restart MiraServe if the tool changes which file `/etc/resolv.conf` points to. If a reload reports `restart required:`, restart MiraServe.

For the optional `read-tree "/run/systemd/resolve"` setting and its conditions when `/etc/resolv.conf` points into `/run/systemd/resolve`, see `docs/DEPLOYMENT.md` (Section 2.4). Run `miraserve check --fs` for a note when no configured `read-tree` covers this directory.

**After every restart, check that the server really came up.** `systemctl restart` returns 0 even when
the server then refuses to start, and the unit keeps retrying every few seconds:

```sh
sudo systemctl restart miraserve; sleep 2
systemctl is-active miraserve        # must print: active   (not "activating" or "failed")
```

If it is not `active`, read `journalctl -u miraserve -n 20`, fix the cause, and repeat. All sites are
down while it is not active.

A folder that was deleted and created again is a different folder to the sandbox even under the same
name; replace a site's files inside the folder, or restart after replacing the folder itself.

Test each site before DNS points to the server. Use one command per hostname; it must verify the certificate:

```sh
curl -sS --resolve www.example.com:443:127.0.0.1 -o /dev/null -w '%{http_code}\n' https://www.example.com/
```

Expect the status the site should return (for example `200`). A certificate error means the site is not ready: fix the certificate before asking for the DNS change. For a private CA, add `--cacert /path/to/ca.pem`.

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

Prefer a folder outside `/home`, such as `/var/www/<site>`. If the site must stay under `/home`, allow the
service to read `/home`, with the user's agreement. Either add a drop-in:

```sh
sudo mkdir -p /etc/systemd/system/miraserve.service.d
printf '[Service]\nProtectHome=read-only\n' | sudo tee /etc/systemd/system/miraserve.service.d/home.conf
sudo systemctl daemon-reload
sudo systemctl restart miraserve; sleep 2; systemctl is-active miraserve
```

or generate a complete unit and save it as
`/etc/systemd/system/miraserve.service` (it overrides the packaged unit), then run the same
`daemon-reload` and restart:

```sh
sudo miraserve service generate --target systemd --config /etc/miraserve/conf/miraserve.kdl --home-docroots --output /etc/systemd/system/miraserve.service
```

The `miraserve` account also needs permission to enter the home directory and read the files.

## 7. Migrating from Nginx, Apache, Caddy or OpenLiteSpeed

```sh
miraserve import /etc/nginx/sites-enabled/example.conf --from nginx --output draft.kdl
```

`--from` accepts `nginx`, `caddy`, `apache`, `openlitespeed` or `auto` (the default). On success the
exit status is 0. The result is a **draft**: read the "Manual review notes" it prints, compare it with
the old configuration, and set `user` in its `sandbox` block to the service account from section 2.
Add a `read-tree` or `socket-tree` line only when the site needs access throughout that directory;
MiraServe already grants access to configured site roots and FastCGI sockets. Run `miraserve check`
on the draft. Check the certificate and key paths in the generated
configuration. For OpenLiteSpeed listener-level certificates, configure the pair in MiraServe before
cutover. Check every proxied route in the draft for `allow-upgrades`: the importer writes
`allow-upgrades #false` on some routes and leaves the line out on others (a route without the line
allows WebSocket upgrades). Set it to what the original server did for that route.

By default, the CLI withholds output when migration items require manual porting:

```text
SECURITY ERROR: 1 migration item(s) require manual porting in nginx config. Configure the listed items before deployment.
  ! line 7 (lua_code_cache): Server-level Nginx directive 'lua_code_cache': Port this directive's access policy before deployment.
```

That is the intended result. Tell the user which line it is, work out what that rule did, and write the
equivalent by hand from the documentation. Do not use `--allow-insecure` to get past it without the
user's explicit decision. On a successful import, review every manual note and compare routes, listeners
and access controls with the source configuration. Rules in `.htaccess` files are never imported.

## 8. Without the package

- **Binary archive:** unpack, put `miraserve` on the `PATH`, and write a configuration. Before starting
  from a binary archive, run `miraserve check --fs --strict <file>` as the intended service user with
  the service's ACME and credential options. For local development TLS, pass `--dev-tls` to both `check`
  and `run`.
  To run as a service, generate a unit: `miraserve service generate --target systemd --config <file>`
  (also `launchd` on macOS). Create the service account and folders the unit names.
- **Container:** Throw-away demo (state is lost when the container stops; for real use mount volumes as in
  `docs/DEPLOYMENT.md`): `docker run --rm -p 8443:8443/tcp -p 8443:8443/udp -p 8080:8080/tcp miraserve/miraserve:0.1.12`
  serves a starter page on <https://localhost:8443/>. Its configuration is `/etc/miraserve/miraserve.kdl`
  and its site folder `/var/www/html`; mount your own over them, read-only
  (`-v ./site.kdl:/etc/miraserve/miraserve.kdl:ro -v ./public:/var/www/html:ro`). The server runs as user 65532, so that user must be able to read the mounted files. The
  image starts with `--dev-tls`: with no certificate in your configuration it serves a self-signed
  one. Port 8080 redirects to HTTPS on port 8443, whatever host port you published. With a single
  mounted configuration file the log carries a sandbox note about exact-file access; serving is not
  affected. In Docker Compose, another service is reached by its service name:
  `reverse-proxy { upstream "http://app:8000" }`; the log then shows warning W005 for plain HTTP to a host that is not loopback,
  which is expected inside a private Compose network. The image has
  no shell or other tools inside. The sandbox needs a Linux kernel with Landlock (5.13 or newer); on a
  kernel without it the server stops at start and says so.

## 9. Troubleshooting

| Symptom | Cause and what to do |
|---|---|
| `421 Misdirected Request` | For `421`, check host selection and HTTP/3 address changes. Add any missing host name, check, and reload. |
| `404` for a file that exists | Can mean: (a) `miraserve` cannot read the file or search a parent directory; (b) symlink outside `root`; (c) a dotfile (dotfiles such as `.env`, except non-dotfile paths under `/.well-known/`, are refused by default and can be allowed only by `static { dotfiles "allow" }`); or (d) an unconditionally blocked static type (`*.bak`, `*.sql`, `*.key`, `*.pem`, `*~`, PHP scripts, etc.). Check access **without printing file contents**: `sudo -u miraserve test -r <file> && echo readable`, `ls -l <file>`, and `namei -l <file>`. |
| `systemctl reload` fails, site still works | Check the reload outcome and quarantined-site list before deciding whether to restart. Read `journalctl -u miraserve -n 20`; fix and reload. |
| Reload says "restart required: path(s) outside the startup Landlock policy" | See section 5. |
| Service does not start after adding a site under `/home` | See section 6. |
| `502` on a proxied route | For `502`, check backend connectivity and the transport or response error in the journal. Test the upstream directly with `curl`. |
| `502` on PHP | PHP-FPM is not running, the socket path is wrong, or the `miraserve` account may not reach or open the socket. Run `miraserve check --fs --strict` as the service account, verify the socket path and parent directory permissions, and check `systemctl status php8.3-fpm` and `ls -l /run/php/`. Permission problems on the socket or a parent directory log `FastCGI transport I/O error: Permission denied` in the journal and are reported as `W033` (see the PHP part of section 2). |
| `warning[W033]` naming a PHP socket's owner and mode (`requires read and write permission on the socket`) | The checking account reached the socket but lacks read/write permission on it (fails `--strict`). Run `miraserve check --fs --strict` as the service account. Verify that the configured path names a Unix socket, that the account can search its parent directories, and that it can read and write the socket. Resolve any `W033` or indeterminate-access note before deployment. Set `listen.group = miraserve` in the PHP-FPM pool and restart PHP-FPM, or add `miraserve` to the socket's group and restart MiraServe (section 2). |
| `warning[W033]` saying a PHP socket `could not be reached (type and owner unknown)` | A parent directory cannot be searched by the checking account. Test search permission on each parent directory with `sudo -u miraserve test -x <parent> && echo ok`, use `namei -l <socket path>` to see owners and modes, and fix the directory permission; do **not** change `listen.group` or add `miraserve` to a socket group for this diagnostic (section 2). |
| `warning[W034]` on a dedicated socket directory (such as `/run/php` or `/run/miraserve-keyd`) under `check --fs --trusted-paths` | Linux only: `trust-socket-producer` affects only the `miraserve check --fs --trusted-paths` diagnostic. Verify the reported component, owner, and mode (a real directory with mode `0755`, `0750`, or `2750` and no group or other write permission, under root-owned or service-owned non-sticky parents, with exact Unix endpoints inside it configured as Unix sockets rather than symbolic links). Upgrade every MiraServe program that reads the same configuration file, add `trust-socket-producer dir="<real directory>" user="<account>"` (using the real, symlink-free path and an account listed in `/etc/passwd`) to the existing `server { sandbox { ... } }` block, and rerun `miraserve check --fs --trusted-paths` as the service account. |
| `WARN` naming a Unix socket path as not a socket at start | Linux only: an exact `fastcgi-pass "unix:..."` or `keyd-socket` path exists at start-up and is not a Unix socket. Give each exact FastCGI or keyd endpoint its own Unix socket path. Use `socket-tree` for socket directories. Correct every wrong-type endpoint warning. Restart when the corrected path needs a new grant or the keyd socket changes. |
| `systemctl restart` succeeded but nothing answers | After restart, verify service state and test each hostname. If `systemctl is-active miraserve` is not `active`, read the journal (section 5). |
| `404` on `.php` files | Can mean: (a) the script is missing or unreadable inside `root` (check with `sudo -u miraserve test -r <script>` and `ls -l`, never `cat`); (b) `preset "wordpress-hardened"` deliberately returns `404` for sensitive files like `wp-config.php`; or (c) no FastCGI route matches that script (static routing rejects names matching the listed script and backup patterns; configure `fastcgi-pass` for executable PHP routes, preserve upload restrictions, and keep private source outside document roots). Inspect existing routes, preset, and script path first; do **not** blindly add a site-wide `route "*.php"` handler, and preserve narrow allow-lists and upload execution blocks. |
| Browser warns about the certificate | The self-signed starter certificate is still in use, or ACME has not issued yet. See section 3 and the journal. |
| `openat2 is refused in this process` at start (`INFO`, or `WARN` with enabled `file-cache` / non-`"shared"` `workers`) | Usually caused by the default unit's `RestrictSUIDSGID=yes`, an outer seccomp filter, or a kernel older than Linux 5.6 behind an outer filter; a kernel older than Linux 5.6 without an outer filter prints a different message, `openat2 is not supported by this kernel` (neither appears when nothing configured depends on `openat2`). Logged at `WARN` only when a site `file-cache` is enabled with a non-zero `file-cache-bytes` budget or `workers` is not `"shared"`, and at `INFO` otherwise; not an error unless you rely on those features. |
| `miraserve check` passes from a root shell but the service fails | Check as the service account (section 4); the unit also hides `/home` and makes most of the system read-only. |

Logs: `journalctl -u miraserve`. Version and build features: `miraserve version` (0.1.12 prints `features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects`).

## 10. Before you say it is done

- `miraserve check --fs --strict` passes when run as the `miraserve` account.
- Every site answers with the expected status over HTTPS (`curl --resolve`). Expect HTTP redirection on sites configured for `http "redirect"`.
- The service is enabled, and after `sudo systemctl restart miraserve; sleep 2` the command
  `systemctl is-active miraserve` prints `active`.
- The starter certificate is replaced for any public host name.
- The user knows what you changed, what you could not translate, and that the old server is still
  available until they decide to remove it.

## Removing MiraServe

**Ask the user whether they want to remove the package and keep its files, or purge.**

`sudo dpkg --remove miraserve` removes the program; the package attempts to stop and disable both units
(`miraserve.service` and `miraserve-keyd.service`) and ignores a failure of either step, so afterwards
verify with `systemctl is-active miraserve miraserve-keyd` and by checking that nothing listens on the
ports any more before declaring the server retired. It keeps `/etc/miraserve/conf/miraserve.kdl`, the
starter certificate and key, and `/var/www/miraserve/index.html`.

`sudo dpkg --purge miraserve` additionally deletes those four files and backup copies next to the home
page (names such as `index.html.bak`, `index.html~`, `index.html.dpkg-old`). Before purging, back up
the current configuration, starter certificate and key, home page, and any backup copies you need. Use a
private directory outside `/etc/miraserve`, `/var/www/miraserve`, and the resolved home page's
directory. Verify the copies before purging.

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
