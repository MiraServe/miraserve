//! Runtime integration tests for deny-list enforcement (§3.4-§3.6, A3, A4, A6, A9, A10,
//! A14 item 1), ACME exemption, all six typed `deny` access-log values (§4.1-§4.2), A4 denial
//! headers, snapshot consistency across reloads, and the `deny_list` security block metric.

mod common;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use std::time::Duration;

use bytes::Bytes;
use common::kdl_path;
use http::header::{
    CACHE_CONTROL, ETAG, HOST, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION,
    STRICT_TRANSPORT_SECURITY, WWW_AUTHENTICATE,
};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use http_body_util::BodyExt as _;
#[cfg(unix)]
use miraserve_config::deny_list_path_key;
use miraserve_config::parse_kdl;
#[cfg(unix)]
use miraserve_http::load_deny_lists;
use miraserve_http::{
    CompiledRouter, HttpEngine, RequestContext, TlsConnectionInfo, empty_http_body,
    mark_peer_migrated_if_changed, serve_https_redirect, serve_https_redirect_with_telemetry,
};
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::instrument::WithSubscriber as _;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("ms-dl-rt-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        set_mode(&path, 0o750)?;
        Ok(Self { path })
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, std::io::Error> {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            set_mode(parent, 0o750)?;
        }
        fs::write(&p, bytes)?;
        #[cfg(unix)]
        set_mode(&p, 0o640)?;
        Ok(p)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[derive(Clone, Default)]
struct LineBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LineBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut guard) = self.0.lock() {
            guard.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LineBuffer {
    fn take_access_lines(&self) -> Vec<String> {
        let raw = self
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        String::from_utf8_lossy(&raw)
            .lines()
            .filter(|l| l.contains(" INFO http request "))
            .map(str::to_owned)
            .collect()
    }
}

fn access_subscriber(buf: &LineBuffer) -> impl tracing::Subscriber + Send + Sync {
    let writer = buf.clone();
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_target(false)
        .with_max_level(tracing::Level::INFO)
        .finish()
}

fn ctx_with_ip(ip: Option<IpAddr>, is_https: bool, sni: Option<&str>) -> RequestContext {
    RequestContext {
        client_ip: ip,
        remote_port: Some(50_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: if is_https { 8443 } else { 8080 },
        is_https,
        tls: if is_https {
            sni.map(|name| TlsConnectionInfo {
                sni: Some(Arc::from(name)),
                is_tls13: true,
                ..TlsConnectionInfo::default()
            })
        } else {
            None
        },
    }
}

fn build_engine(
    kdl: &str,
) -> Result<(HttpEngine, Arc<AcmeChallengeStore>), Box<dyn std::error::Error>> {
    let (cfg, _) = parse_kdl("test.kdl", kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    let engine = HttpEngine::from_config(&cfg, Arc::clone(&acme), None, 8443)?;
    Ok((engine, acme))
}

async fn send_req(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
    buf: &LineBuffer,
) -> Result<(StatusCode, HeaderMap, Bytes, Vec<String>), Box<dyn std::error::Error>> {
    let sub = access_subscriber(buf);
    let (status, headers, body) = async {
        let resp = engine.handle_request(req, ctx).await;
        let status = resp.status();
        let headers = resp.headers().clone();
        let collected = resp.into_body().collect().await?.to_bytes();
        Ok::<_, Box<dyn std::error::Error>>((status, headers, collected))
    }
    .with_subscriber(sub)
    .await?;
    let lines = buf.take_access_lines();
    Ok((status, headers, body, lines))
}

async fn send_redirect_req(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
    buf: &LineBuffer,
) -> Result<(StatusCode, HeaderMap, Bytes, Vec<String>), Box<dyn std::error::Error>> {
    let sub = access_subscriber(buf);
    let (status, headers, body) = async {
        let resp = engine.handle_redirect_listener_request(req, ctx).await;
        let status = resp.status();
        let headers = resp.headers().clone();
        let collected = resp.into_body().collect().await?.to_bytes();
        Ok::<_, Box<dyn std::error::Error>>((status, headers, collected))
    }
    .with_subscriber(sub)
    .await?;
    let lines = buf.take_access_lines();
    Ok((status, headers, body, lines))
}

fn security_block_metric_count(engine: &HttpEngine, reason: &str) -> u64 {
    let prefix = format!("miraserve_security_blocks_total{{reason=\"{reason}\"}} ");
    let prom = engine.telemetry().render_prometheus();
    for line in prom.lines() {
        if let Some(rest) = line.strip_prefix(&prefix) {
            return rest.trim().parse().unwrap_or(0);
        }
    }
    0
}

fn deny_list_metric_count(engine: &HttpEngine) -> u64 {
    security_block_metric_count(engine, "deny_list")
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn enforcement_order_exempt_empty_lists_headers_and_metric() -> TestResult {
    let dir = TestDir::new("order")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    set_mode(&root, 0o750)?;
    dir.write_file("www/index.html", b"hello-site\n")?;
    let custom_403 = dir.write_file("www/custom403.html", b"CUSTOM_403_SHOULD_NOT_SHOW\n")?;

    let exempt = dir.write_file("lists/exempt.txt", b"198.51.100.5\n")?;
    let srv1 = dir.write_file(
        "lists/srv1.txt",
        b"127.0.0.1\n198.51.100.0/24\n203.0.113.0/24\n",
    )?;
    let srv2 = dir.write_file("lists/srv2.txt", b"203.0.113.10\n192.0.2.10\n")?;
    let site1 = dir.write_file("lists/site1.txt", b"192.0.2.10\n192.0.2.20\n")?;
    let empty_list = dir.write_file("lists/empty.txt", b"# only comments\n\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
    deny-list-exempt "{}"
    deny-list "{}" label="srv-first"
    deny-list "{}" label="srv-second"
}}
site "list.test" {{
    root "{}"
    log-tag "tenant-list"
    deny-list "{}" label="site-first"
    error-pages {{
        page 403 "{}"
    }}
    headers {{
        set "Cache-Control" "public, max-age=3600"
        set "Surrogate-Control" "max-age=600"
        set "X-Accel-Expires" "600"
        set "CDN-Cache-Control" "max-age=600"
        set "Cloudflare-CDN-Cache-Control" "max-age=600"
    }}
}}
"#,
        kdl_path(&exempt),
        kdl_path(&srv1),
        kdl_path(&srv2),
        kdl_path(&root),
        kdl_path(&site1),
        kdl_path(&custom_403),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    assert_eq!(deny_list_metric_count(&engine), 0);

    // 1. Loopback 127.0.0.1 is NOT implicitly exempt when in a deny list.
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "list.test")
        .body(empty_http_body())?;
    let (status, headers, body, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            true,
            Some("list.test"),
        ),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        !String::from_utf8_lossy(&body).contains("CUSTOM_403_SHOULD_NOT_SHOW"),
        "list denial must use built-in 403 page, not site custom error page"
    );
    // A4 denial headers: exact Cache-Control and stripped CDN override headers.
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(headers.get("surrogate-control").is_none());
    assert!(headers.get("x-accel-expires").is_none());
    assert!(headers.get("cdn-cache-control").is_none());
    assert!(headers.get("cloudflare-cdn-cache-control").is_none());
    let line = lines.first().ok_or("missing access log")?;
    assert!(
        line.contains(" deny=\"deny-list:srv-first\" log_tag=\"tenant-list\""),
        "line: {line}"
    );
    assert_eq!(deny_list_metric_count(&engine), 1);

    // 2. Order: srv-first wins over srv-second, srv-second wins over site-first, site-first denies site-only IP.
    // Also check IPv4-mapped IPv6 matching IPv4 CIDR in srv-first.
    let v4_mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x710a)); // ::ffff:203.0.113.10
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "list.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(v4_mapped), true, Some("list.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:srv-first\"")),
        "lines: {lines:?}"
    );

    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "list.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some("192.0.2.10".parse()?), true, Some("list.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:srv-second\"")),
        "server list must beat site list: {lines:?}"
    );

    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "list.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some("192.0.2.20".parse()?), true, Some("list.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:site-first\"")),
        "site list must match: {lines:?}"
    );
    assert_eq!(deny_list_metric_count(&engine), 4);

    // 3. Exempt address skips deny lists; allowed response on list-only site is NOT forced private (§4.3).
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "list.test")
        .body(empty_http_body())?;
    let (status, headers, body, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some("198.51.100.5".parse()?), true, Some("list.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"hello-site\n");
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("public, max-age=3600"),
        "allowed responses on list-only site must NOT be forced private"
    );
    assert!(
        lines.first().is_some_and(|l| !l.contains(" deny=")),
        "allowed request must omit deny=: {lines:?}"
    );
    assert_eq!(deny_list_metric_count(&engine), 4);

    // 4. Empty lists only -> lists_active == false -> unknown client is NOT refused (0.1.10 behavior).
    let empty_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
    deny-list "{}" label="empty-srv"
}}
site "empty.test" {{
    root "{}"
}}
"#,
        kdl_path(&empty_list),
        kdl_path(&root),
    );
    let (empty_engine, _) = build_engine(&empty_kdl)?;
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "empty.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &empty_engine,
        req,
        &ctx_with_ip(Some("10.0.0.1".parse()?), true, Some("empty.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "empty list must keep 0.1.10 behavior"
    );
    assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unknown_client_k1_and_http3_migration_421() -> TestResult {
    let dir = TestDir::new("k1")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    set_mode(&root, 0o750)?;
    dir.write_file("www/index.html", b"ok\n")?;
    let list = dir.write_file("lists/block.txt", b"203.0.113.99\n")?;
    let exempt = dir.write_file("lists/exempt.txt", b"198.51.100.1\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.0/8"
    }}
    deny-list-exempt "{}"
    deny-list "{}" label="feed"
}}
site "app.test" {{
    root "{}"
    headers {{
        set "Cache-Control" "public, max-age=60"
        set "Surrogate-Control" "max-age=60"
        set "X-Accel-Expires" "60"
        set "Fastly-CDN-Cache-Control" "max-age=60"
    }}
}}
"#,
        kdl_path(&exempt),
        kdl_path(&list),
        kdl_path(&root),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let proxy_peer: IpAddr = "10.0.0.5".parse()?;

    // Every K1 unknown-client shape: missing, empty, malformed, `unknown`, all-trusted.
    for xff in [
        None,
        Some(""),
        Some("not-an-ip"),
        Some("unknown"),
        Some("10.0.0.1, 10.0.0.2"),
        Some("198.51.100.1, unknown, 10.0.0.2"),
    ] {
        let mut builder = Request::builder()
            .uri("/index.html")
            .header(HOST, "app.test");
        if let Some(val) = xff {
            builder = builder.header("x-forwarded-for", val);
        }
        let req = builder.body(empty_http_body())?;
        let (status, headers, _, lines) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(proxy_peer), true, Some("app.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "xff={xff:?}");
        assert_eq!(
            headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let line = lines.first().ok_or("missing log")?;
        assert!(
            line.contains(" client_ip= peer_ip=10.0.0.5 "),
            "unknown client must have empty client_ip and populated peer_ip: {line}"
        );
        assert!(
            line.contains(" deny=\"deny-list-unknown-client\""),
            "xff={xff:?} line={line}"
        );
    }
    assert_eq!(deny_list_metric_count(&engine), 6);

    // Valid client behind trusted proxy -> uses client IP (exempt allowed, blocked denied).
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "app.test")
        .header("x-forwarded-for", "203.0.113.99, 10.0.0.2")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy_peer), true, Some("app.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let line = lines.first().ok_or("missing log")?;
    assert!(
        line.contains(" client_ip=203.0.113.99 peer_ip=10.0.0.5 "),
        "line={line}"
    );
    assert!(line.contains(" deny=\"deny-list:feed\""), "line={line}");

    // HTTP/3 migration 421 via production `mark_peer_migrated_if_changed` (finding #26)
    // and site security headers including HSTS on strict HTTPS (finding #10).
    let metric_before = deny_list_metric_count(&engine);
    let handshake_peer = SocketAddr::new("198.51.100.1".parse()?, 40_000);

    // Case 1: IP address change -> marked migrated -> 421 + HSTS + A4 headers, no deny=, metric unchanged.
    let changed_ip = SocketAddr::new("198.51.100.2".parse()?, 40_000);
    let mut req = Request::builder()
        .version(Version::HTTP_3)
        .uri("/index.html")
        .header(HOST, "app.test")
        .body(empty_http_body())?;
    mark_peer_migrated_if_changed(&mut req, handshake_peer, changed_ip);
    let (status, headers, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(changed_ip.ip()), true, Some("app.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(
        headers.get(STRICT_TRANSPORT_SECURITY).is_some(),
        "list-triggered migration 421 on strict HTTPS site must include HSTS (finding #10)"
    );
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private"),
        "list-triggered migration 421 must have A4 Cache-Control"
    );
    assert!(headers.get("surrogate-control").is_none());
    assert!(headers.get("x-accel-expires").is_none());
    assert!(headers.get("fastly-cdn-cache-control").is_none());
    assert!(
        lines.first().is_some_and(|l| !l.contains(" deny=")),
        "421 must not write deny= field: {lines:?}"
    );
    assert_eq!(deny_list_metric_count(&engine), metric_before);

    // Case 2: Port-only change -> marked migrated -> 421 + HSTS + A4 headers, no deny=.
    let changed_port = SocketAddr::new("198.51.100.1".parse()?, 40_001);
    let mut req = Request::builder()
        .version(Version::HTTP_3)
        .uri("/index.html")
        .header(HOST, "app.test")
        .body(empty_http_body())?;
    mark_peer_migrated_if_changed(&mut req, handshake_peer, changed_port);
    let (status, headers, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(changed_port.ip()), true, Some("app.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(headers.get(STRICT_TRANSPORT_SECURITY).is_some());
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));
    assert_eq!(deny_list_metric_count(&engine), metric_before);

    // Case 3: Unchanged endpoint (and canonical IPv4-mapped IPv6 equivalent) -> NOT marked migrated.
    let same_v4_mapped = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6401)),
        40_000,
    );
    for unchanged in [handshake_peer, same_v4_mapped] {
        let mut req = Request::builder()
            .version(Version::HTTP_3)
            .uri("/index.html")
            .header(HOST, "app.test")
            .body(empty_http_body())?;
        mark_peer_migrated_if_changed(&mut req, handshake_peer, unchanged);
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(unchanged.ip()), true, Some("app.test")),
            &buf,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "unchanged endpoint {unchanged} must not trigger 421"
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn redirect_branch_welcome_hostless_http10_and_peerless_api() -> TestResult {
    let dir = TestDir::new("redir-welcome")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    set_mode(&root, 0o750)?;
    dir.write_file("www/index.html", b"ok\n")?;
    let list = dir.write_file("lists/block.txt", b"203.0.113.5\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
    deny-list "{}" label="edge"
}}
site "redir.test" {{
    root "{}"
    log-tag "should-not-appear-on-redirect"
}}
site "[2001:db8::1]" {{
    root "{}"
}}
"#,
        kdl_path(&list),
        kdl_path(&root),
        kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
    let (engine, acme) = build_engine(&kdl)?;
    let agent_keys = Arc::new(miraserve_ai::AgentKeyRegistry::default());
    let router = CompiledRouter::compile(&cfg, &agent_keys)?;
    acme.set_http01_token(
        "redir.test",
        "tok_valid_123",
        "tok_valid_123.thumbprint".to_owned(),
    );
    acme.set_http01_token(
        "2001:db8::1",
        "v6_tok_123",
        "v6_tok_123.thumbprint".to_owned(),
    );
    let buf = LineBuffer::default();
    let blocked: IpAddr = "203.0.113.5".parse()?;
    let allowed: IpAddr = "198.51.100.9".parse()?;

    // 1. Unknown host on redirect branch beats deny lists -> 421, no access log.
    let req = Request::builder()
        .uri("/hello")
        .header(HOST, "unknown.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert!(
        lines.is_empty(),
        "unknown host redirect must not log: {lines:?}"
    );

    // 2. Built-in ACME hit on redirect branch is exempt for blocked IP -> 200 OK.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/tok_valid_123")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let (status, _, body, _) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"tok_valid_123.thumbprint");

    // 3. Blocked IP on POST ACME challenge -> 403 (lists beat deferred ACME 405).
    let req = Request::builder()
        .method(Method::POST)
        .uri("/.well-known/acme-challenge/tok_valid_123")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let (status, _, _, _) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Allowed IP on POST ACME challenge -> deferred ACME 405!
    let req = Request::builder()
        .method(Method::POST)
        .uri("/.well-known/acme-challenge/tok_valid_123")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let (status, _, _, _) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(allowed), false, None), &buf).await?;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    // 5. Blocked IP on ordinary redirect path -> 403 + A4 headers + ONE ordinary access log
    //    with scheme="http", validated host, deny="deny-list:edge", NO log_tag!
    let req = Request::builder()
        .uri("/page")
        .header(HOST, "REDIR.TEST")
        .body(empty_http_body())?;
    let (status, headers, _, lines) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert_eq!(lines.len(), 1, "must log exactly one record: {lines:?}");
    let line = lines.first().ok_or("missing line")?;
    assert!(line.contains(" host=\"redir.test\" "), "line={line}");
    assert!(
        line.contains(" client_ip=203.0.113.5 peer_ip=203.0.113.5 "),
        "line={line}"
    );
    assert!(
        line.ends_with(" deny=\"deny-list:edge\" scheme=\"http\""),
        "redirect denial must omit log_tag and include scheme=\"http\": {line}"
    );

    // 6. Allowed IP on ordinary redirect path -> 308 redirect, NO access log!
    let req = Request::builder()
        .uri("/page")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let (status, headers, _, lines) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(allowed), false, None), &buf).await?;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://redir.test:8443/page")
    );
    assert!(
        lines.is_empty(),
        "ordinary redirect must not log: {lines:?}"
    );

    // 6b. Finding #8: IPv6-literal configured host with active server lists must NOT get 400
    //     on valid ACME challenge, denial, or ordinary redirect.
    for v6_host in ["[2001:db8::1]", "[2001:db8::1]:8080"] {
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/v6_tok_123")
            .header(HOST, v6_host)
            .body(empty_http_body())?;
        let (status, _, body, _) =
            send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
        assert_eq!(
            status,
            StatusCode::OK,
            "IPv6-literal ACME challenge on {v6_host} must return 200, not 400 (finding #8)"
        );
        assert_eq!(body.as_ref(), b"v6_tok_123.thumbprint");
    }
    let req = Request::builder()
        .uri("/v6-page")
        .header(HOST, "[2001:db8::1]:8080")
        .body(empty_http_body())?;
    let (status, _, _, lines) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(blocked), false, None), &buf).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:edge\" scheme=\"http\"")),
        "v6 deny line: {lines:?}"
    );
    let req = Request::builder()
        .uri("/v6-page")
        .header(HOST, "[2001:db8::1]:8080")
        .body(empty_http_body())?;
    let (status, headers, _, _) =
        send_redirect_req(&engine, req, &ctx_with_ip(Some(allowed), false, None), &buf).await?;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        headers.get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://[2001:db8::1]:8443/v6-page")
    );
    // Sync peerless path also handles IPv6-literal ACME challenge without 400.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/v6_tok_123")
        .header(HOST, "[2001:db8::1]:8080")
        .body(empty_http_body())?;
    let sync_resp = engine.handle_redirect(&req);
    assert_eq!(sync_resp.status(), StatusCode::OK);

    // 7. Finding #11: Peerless synchronous `handle_redirect` and exported `serve_https_redirect`
    //    use the ordinary tracked response body and share one metric + one access-log record.
    let metric_before = deny_list_metric_count(&engine);
    let req = Request::builder()
        .uri("/peerless-read")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let sub = access_subscriber(&buf);
    let (status, headers, body_len) = async {
        let resp = engine.handle_redirect(&req);
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await?.to_bytes();
        Ok::<_, Box<dyn std::error::Error>>((status, headers, bytes.len()))
    }
    .with_subscriber(sub)
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert_eq!(deny_list_metric_count(&engine), metric_before + 1);
    let peerless_lines = buf.take_access_lines();
    assert_eq!(
        peerless_lines.len(),
        1,
        "peerless read lines: {peerless_lines:?}"
    );
    let pline = peerless_lines.first().ok_or("missing peerless line")?;
    assert!(
        pline.contains(&format!(
            " bytes_sent={body_len} body_complete=true transport_delivery=\"confirmed\" completed=true "
        )),
        "read-to-completion peerless record must track sent bytes: {pline}"
    );
    assert!(pline.contains(" client_ip= peer_ip= "), "pline={pline}");
    assert!(
        pline.ends_with(" deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "pline={pline}"
    );

    // Dropping an unread `handle_redirect` 403 logs bytes_sent=0, body_complete=false, completed=false.
    let req = Request::builder()
        .uri("/peerless-drop")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let sub = access_subscriber(&buf);
    tracing::subscriber::with_default(sub, || {
        let resp = engine.handle_redirect(&req);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        drop(resp);
    });
    assert_eq!(deny_list_metric_count(&engine), metric_before + 2);
    let drop_lines = buf.take_access_lines();
    assert_eq!(drop_lines.len(), 1, "peerless drop lines: {drop_lines:?}");
    let dline = drop_lines.first().ok_or("missing drop line")?;
    assert!(
        dline.contains(" bytes_sent=0 body_complete=false ") && dline.contains(" completed=false "),
        "unread-drop peerless record must reflect incomplete body: {dline}"
    );
    assert!(
        dline.ends_with(" deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "dline={dline}"
    );

    // Restored 5-argument `serve_https_redirect` keeps backwards compatibility for existing callers
    // while wrapping active-list refusals in the tracked access-log body (P2-6).
    let req_compat = Request::builder()
        .uri("/compat-redirect")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let sub_compat = access_subscriber(&buf);
    let (compat_status, compat_len) = async {
        let resp = serve_https_redirect(&req_compat, 8443, &cfg.server.limits, &router, &acme);
        let status = resp.status();
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let bytes = resp.into_body().collect().await?.to_bytes();
        Ok::<_, Box<dyn std::error::Error>>((status, bytes.len()))
    }
    .with_subscriber(sub_compat)
    .await?;
    assert_eq!(compat_status, StatusCode::FORBIDDEN);
    assert_eq!(deny_list_metric_count(&engine), metric_before + 2);
    let compat_lines = buf.take_access_lines();
    assert_eq!(
        compat_lines.len(),
        1,
        "compat redirect lines: {compat_lines:?}"
    );
    let cline = compat_lines.first().ok_or("missing compat line")?;
    assert!(
        cline.contains(&format!(
            " bytes_sent={compat_len} body_complete=true transport_delivery=\"confirmed\" completed=true "
        )) && cline.ends_with(" deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "cline={cline}"
    );

    // Registry-aware `serve_https_redirect_with_telemetry` records both the metric and tracked record.
    let req = Request::builder()
        .uri("/exported-redirect")
        .header(HOST, "redir.test")
        .body(empty_http_body())?;
    let sub = access_subscriber(&buf);
    let (exp_status, exp_len) = async {
        let resp = serve_https_redirect_with_telemetry(
            &req,
            8443,
            &cfg.server.limits,
            &router,
            &acme,
            engine.telemetry(),
        );
        let status = resp.status();
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let bytes = resp.into_body().collect().await?.to_bytes();
        Ok::<_, Box<dyn std::error::Error>>((status, bytes.len()))
    }
    .with_subscriber(sub)
    .await?;
    assert_eq!(exp_status, StatusCode::FORBIDDEN);
    assert_eq!(deny_list_metric_count(&engine), metric_before + 3);
    let exp_lines = buf.take_access_lines();
    assert_eq!(exp_lines.len(), 1, "exported redirect lines: {exp_lines:?}");
    let eline = exp_lines.first().ok_or("missing exported line")?;
    assert!(
        eline.contains(&format!(
            " bytes_sent={exp_len} body_complete=true transport_delivery=\"confirmed\" completed=true "
        )),
        "eline={eline}"
    );
    assert!(
        eline.ends_with(" deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "eline={eline}"
    );

    // 8. Welcome server (zero sites) with server deny list:
    //    - Finding #12: `Host: Example.Test:8443` logs validated host `"example.test"`,
    //      and hostless HTTP/1.0 denial logs empty `host=""`.
    //    - `mark_peer_migrated_if_changed` returns 421 with A4 headers.
    let welcome_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="welcome-edge"
}}
"#,
        kdl_path(&list),
    );
    let (welcome_engine, _) = build_engine(&welcome_kdl)?;
    let req = Request::builder()
        .uri("/")
        .header(HOST, "Example.Test:8443")
        .body(empty_http_body())?;
    let (status, headers, _, lines) = send_req(
        &welcome_engine,
        req,
        &ctx_with_ip(Some(blocked), true, None),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let wline_host = lines.first().ok_or("missing welcome host line")?;
    assert!(
        wline_host.contains(" host=\"example.test\" "),
        "Welcome denial with port/mixed-case Host must log validated lowercase host (finding #12): {wline_host}"
    );
    assert!(
        wline_host.ends_with(" deny=\"deny-list:welcome-edge\""),
        "wline_host={wline_host}"
    );

    let req = Request::builder()
        .version(Version::HTTP_10)
        .uri("/")
        .body(empty_http_body())?;
    let (status, headers, _, lines) = send_req(
        &welcome_engine,
        req,
        &ctx_with_ip(Some(blocked), true, None),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let wline = lines.first().ok_or("missing welcome line")?;
    assert!(
        wline.contains(" host=\"\" "),
        "hostless HTTP/1.0 Welcome denial must log empty host (A10 / finding #12): {wline}"
    );
    assert!(
        wline.ends_with(" deny=\"deny-list:welcome-edge\""),
        "wline={wline}"
    );

    // Welcome PeerMigrated via production marker -> 421 with A4 headers, no deny= field.
    let mut req = Request::builder()
        .version(Version::HTTP_3)
        .uri("/")
        .header(HOST, "any.test")
        .body(empty_http_body())?;
    mark_peer_migrated_if_changed(
        &mut req,
        SocketAddr::new(allowed, 50_000),
        SocketAddr::new(allowed, 50_001),
    );
    let (status, headers, _, lines) = send_req(
        &welcome_engine,
        req,
        &ctx_with_ip(Some(allowed), true, None),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_exemption_built_in_two_hosts_and_site_routes_a3_a14() -> TestResult {
    let dir = TestDir::new("acme")?;
    let webroot = dir.path.join("acme-webroot");
    let first_root = dir.path.join("site_a");
    let proxy_root = dir.path.join("site_b");
    let try_root = dir.path.join("site_try");
    for d in [&webroot, &first_root, &proxy_root, &try_root] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        set_mode(d, 0o750)?;
    }

    // Valid RFC 8555 webroot key authorization (<token>.<43-char base64url thumbprint>)
    let thumb = "0123456789abcdefABCDEF_-0123456789abcdefABC";
    assert_eq!(thumb.len(), 43);
    dir.write_file(
        "acme-webroot/.well-known/acme-challenge/webroot_tok",
        format!("webroot_tok.{thumb}\n").as_bytes(),
    )?;
    dir.write_file(
        "site_a/.well-known/acme-challenge/site_tok_1",
        b"site-a-challenge-body",
    )?;
    // A directory inside the challenge route so Static emits a 301 redirect (leaving single-segment token).
    fs::create_dir_all(first_root.join(".well-known/acme-challenge/dir_tok"))?;
    #[cfg(unix)]
    set_mode(
        &first_root.join(".well-known/acme-challenge/dir_tok"),
        0o750,
    )?;
    dir.write_file(
        "site_a/.well-known/acme-challenge/dir_tok/index.html",
        b"dir-index",
    )?;
    dir.write_file("site_a/other.txt", b"secret-other")?;
    dir.write_file(
        "site_try/.well-known/acme-challenge/try_tok",
        b"try-files-body",
    )?;
    dir.write_file("site_try/fallback.txt", b"fallback")?;

    // Start a tiny mock upstream HTTP server for the ReverseProxy ACME challenge route test.
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = upstream.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nproxied-chall",
                )
                .await;
        }
    });

    let list = dir.write_file("lists/block.txt", b"203.0.113.7\n")?;
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    acme-webroot "{}"
    deny-list "{}" label="global"
}}
site "a.test" {{
    root "{}"
    rewrite {{
        rule "^/\\.well-known/acme-challenge/redir_tok$" redirect="/elsewhere" status=302
        rule "^/\\.well-known/acme-challenge/internal_tok$" to="/other.txt"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "b.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        reverse-proxy {{
            upstream "http://{upstream_addr}"
        }}
    }}
}}
site "try.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        try-files "$uri" "/fallback.txt"
    }}
}}
site "wide.test" {{
    root "{}"
    route "/.well-known/*" {{
        static {{}}
    }}
}}
site "fcgi.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        fastcgi-pass "127.0.0.1:9000"
    }}
}}
"#,
        kdl_path(&webroot),
        kdl_path(&list),
        kdl_path(&first_root),
        kdl_path(&proxy_root),
        kdl_path(&try_root),
        kdl_path(&first_root),
        kdl_path(&first_root),
    );
    let (engine, acme) = build_engine(&kdl)?;
    acme.set_http01_token(
        "a.test",
        "mem_tok_only_a",
        format!("mem_tok_only_a.{thumb}"),
    );
    let buf = LineBuffer::default();
    let blocked: IpAddr = "203.0.113.7".parse()?;

    // 1. Memory store binds (host, token): a.test hits (200), b.test misses -> denied (403, since
    //    b.test challenge route is ReverseProxy — wait: test b.test miss on wide.test where route
    //    is ineligible so miss hits deny list!).
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/mem_tok_only_a")
        .header(HOST, "a.test")
        .body(empty_http_body())?;
    let (status, _, body, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("a.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), format!("mem_tok_only_a.{thumb}").as_bytes());

    // Wrong host (`wide.test`) misses memory store AND has ineligible route (`/.well-known/*`) -> 403!
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/mem_tok_only_a")
        .header(HOST, "wide.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("wide.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 2. `acme-webroot` serves configured hosts (`a.test` and `wide.test`), even for blocked IP,
    //    and unknown host gets 421, and SNI mismatch gets 421!
    for host in ["a.test", "wide.test"] {
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/webroot_tok")
            .header(HOST, host)
            .body(empty_http_body())?;
        let (status, _, body, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(blocked), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "webroot token must pass for {host}");
        assert_eq!(body.as_ref(), format!("webroot_tok.{thumb}").as_bytes());
    }
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/webroot_tok")
        .header(HOST, "unknown.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("unknown.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::MISDIRECTED_REQUEST,
        "unknown host beats ACME"
    );

    let req = Request::builder()
        .uri("/.well-known/acme-challenge/mem_tok_only_a")
        .header(HOST, "a.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("b.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::MISDIRECTED_REQUEST,
        "SNI mismatch beats ACME"
    );

    // 3. Site challenge route (b) with `Static` (inheriting site root): GET & HEAD pass for blocked IP.
    for method in [Method::GET, Method::HEAD] {
        let req = Request::builder()
            .method(method)
            .uri("/.well-known/acme-challenge/site_tok_1")
            .header(HOST, "a.test")
            .body(empty_http_body())?;
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(blocked), true, Some("a.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
    }

    // Query string, bare `?`, percent-encoded wire path, double slash, dot token, POST -> ALL 403!
    let long_tok = format!("/.well-known/acme-challenge/{}", "a".repeat(256));
    for (method, uri) in [
        (Method::GET, "/.well-known/acme-challenge/site_tok_1?x=1"),
        (Method::GET, "/.well-known/acme-challenge/site_tok_1?"),
        (Method::GET, "/.well-known/acme-challenge/%73ite_tok_1"),
        (Method::GET, "//.well-known/acme-challenge/site_tok_1"),
        (Method::GET, "/.well-known/acme-challenge/bad.tok"),
        (Method::GET, long_tok.as_str()),
        (Method::POST, "/.well-known/acme-challenge/site_tok_1"),
    ] {
        let req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header(HOST, "a.test")
            .body(empty_http_body())?;
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(blocked), true, Some("a.test")),
            &buf,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "non-qualifying ACME request {method} {uri} must be denied"
        );
    }

    // 4. Leaving the challenge route (rewrite redirect, rewrite internal to `/other.txt`,
    //    or directory 301 redirect) evaluates deferred deny lists -> 403!
    for uri in [
        "/.well-known/acme-challenge/redir_tok",
        "/.well-known/acme-challenge/internal_tok",
        "/.well-known/acme-challenge/dir_tok",
    ] {
        let req = Request::builder()
            .uri(uri)
            .header(HOST, "a.test")
            .body(empty_http_body())?;
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(blocked), true, Some("a.test")),
            &buf,
        )
        .await?;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "leaving challenge route on {uri} must trigger deferred deny list"
        );
    }

    // 5. Eligible `ReverseProxy` challenge route on `b.test`: exempt -> 200 proxied body!
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/proxy_tok")
        .header(HOST, "b.test")
        .body(empty_http_body())?;
    let (status, _, body, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("b.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"proxied-chall");
    let _ = upstream_task.await;

    // 6. Ineligible `TryFiles` and `FastCgi` challenge routes (A14 item 1): NOT exempt -> 403!
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/try_tok")
        .header(HOST, "try.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("try.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "TryFiles route must NOT be eligible for ACME exemption (A14 item 1)"
    );
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/fcgi_tok")
        .header(HOST, "fcgi.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("fcgi.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "FastCgi route must NOT be eligible for ACME exemption (A14 item 1)"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn all_six_deny_values_a6_client_ip_rewrites_cached_and_snapshot_reload() -> TestResult {
    let dir = TestDir::new("six-values")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    set_mode(&root, 0o750)?;
    dir.write_file("www/ok.txt", b"ok\n")?;
    dir.write_file("www/target.txt", b"target\n")?;
    dir.write_file("www/dir/index.php", b"<?php echo 'dir';")?;
    dir.write_file("www/admin.php", b"<?php echo 'admin';")?;
    dir.write_file("www/geo.php", b"<?php echo 'geo';")?;
    let users_file = dir.write_file(
        "auth/users.htpasswd",
        format!("alice:{}\n", bcrypt::hash("secret", 4)?).as_bytes(),
    )?;
    let srv_list = dir.write_file("lists/srv.txt", b"203.0.113.1\n")?;
    let site_list = dir.write_file("lists/site.txt", b"198.51.100.1\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
        file-cache-bytes "1 MiB"
    }}
}}
site "acc-deny-all.test" {{
    root "{}"
    access {{
        deny "all"
    }}
}}
site "acc-ip.test" {{
    root "{}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
site "rw.test" {{
    root "{}"
    file-cache "60s"
    index "index.php" "index.html"
    rewrite {{
        rule "^/blocked-labeled$" deny=404 label="block-lab"
        rule "^/blocked-unlabeled$" deny=403
        rule "^/geo-deny$" deny=410 label="geo-rule" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/geo-rewrite$" to="/ok.txt" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/alias-to-blocked$" to="/blocked-labeled"
        rule "^/expand-dot/(\\.)a$" to="/p/$1$1"
        rule "^/expand-long/(.*)$" to="/p/$1/$1/$1/$1/$1/$1/$1/$1/$1/$1"
        rule "^/dir/index\\.php$" deny=403 label="dir-idx"
        rule "^/admin\\.php$" deny=403 label="php-block"
        rule "^/geo\\.php$" deny=403 label="php-geo" {{
            client-ip "192.0.2.0/24"
        }}
    }}
    route "/try/*" {{
        try-files "$uri" "/blocked-unlabeled"
    }}
    route "*.php" {{
        fastcgi-pass "tcp://127.0.0.1:9"
    }}
}}
site "auth.test" {{
    root "{}"
    basic-auth "{}" realm="Admin"
}}
site "dl.test" {{
    root "{}"
    deny-list "{}" label="site-feed"
}}
site "rl.test" {{
    root "{}"
    rate-limit requests=1 per="1s" burst=1
}}
"#,
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&users_file),
        kdl_path(&root),
        kdl_path(&site_list),
        kdl_path(&root),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let proxy: IpAddr = "10.0.0.1".parse()?;
    let client: IpAddr = "198.51.100.42".parse()?;

    // 1. `deny-list:<label>` and `deny-list-unknown-client`
    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "dl.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some("198.51.100.1".parse()?), true, Some("dl.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:site-feed\""))
    );

    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "dl.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("dl.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ")
            && l.contains(" deny=\"deny-list-unknown-client\"")
    }));

    // 2. `access` (including `deny all` with unknown client -> `access`, NOT `access-unknown-client`!)
    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "acc-deny-all.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("acc-deny-all.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ") && l.contains(" deny=\"access\"")
    }));

    // 3. `access-unknown-client` (reached address-specific line with unknown client)
    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "acc-ip.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("acc-ip.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ") && l.contains(" deny=\"access-unknown-client\"")
    }));

    // 4. `rewrite:<label>` (404) AND A6: IP-independent rewrite deny with unknown client logs
    //    empty `client_ip=` and populated `peer_ip=10.0.0.1`!
    let req = Request::builder()
        .uri("/blocked-labeled")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ") && l.contains(" deny=\"rewrite:block-lab\"")
    }));

    // 5. `rewrite:#<n>` (unlabeled rule #2) + preserved across internal rewrite & `try-files` fallback!
    let req = Request::builder()
        .uri("/alias-to-blocked")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"rewrite:block-lab\"")),
        "internal rewrite target deny must preserve cause: {lines:?}"
    );

    let req = Request::builder()
        .uri("/try/missing")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"rewrite:#2\"")),
        "try-files fallback deny must preserve cause: {lines:?}"
    );

    // 6. `rewrite-unknown-client:<label>` (explicit deny=410 keeps 410) &
    //    `rewrite-unknown-client:#4` (1-based position within the site's rewrite block, synthesized 403)
    //    plus directory index and FastCGI script recheck (finding #13 & finding #29).
    let req = Request::builder()
        .uri("/geo-deny")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::GONE);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ")
            && l.contains(" deny=\"rewrite-unknown-client:geo-rule\"")
    }));

    let req = Request::builder()
        .uri("/geo-rewrite")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip= peer_ip=10.0.0.1 ")
            && l.contains(" deny=\"rewrite-unknown-client:#4\"")
    }));

    // Directory index recheck (`/dir/` -> `/dir/index.php` denied by rule `dir-idx`).
    let req = Request::builder()
        .uri("/dir/")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"rewrite:dir-idx\"")),
        "directory index rewrite deny must preserve cause: {lines:?}"
    );

    // FastCGI script recheck with PATH_INFO (`/admin.php/extra` -> `rewrite:php-block`,
    // and `/geo.php/extra` with unknown client -> `rewrite-unknown-client:php-geo`).
    let req = Request::builder()
        .uri("/admin.php/extra")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"rewrite:php-block\"")),
        "FastCGI PATH_INFO script recheck must preserve rewrite cause: {lines:?}"
    );

    let req = Request::builder()
        .uri("/geo.php/extra")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        lines.first().is_some_and(|l| {
            l.contains(" client_ip= peer_ip=10.0.0.1 ")
                && l.contains(" deny=\"rewrite-unknown-client:php-geo\"")
        }),
        "FastCGI PATH_INFO unknown-client recheck must preserve cause & strict client_ip: {lines:?}"
    );

    // 7. Non-deny refusals MUST omit `deny=`:
    //    Finding #28: valid incoming target `/expand-dot/.a` whose rewrite expansion `/..` is invalid -> 400.
    //    Verify non-matching sibling `/expand-dot/.b` reaches 404 (not early 400).
    let req = Request::builder()
        .uri("/expand-dot/.b")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "incoming `.b` is valid and must not be rejected by early path validation"
    );

    let req = Request::builder()
        .uri("/expand-dot/.a")
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        lines.first().is_some_and(|l| !l.contains(" deny=")),
        "rewrite expansion 400 must not emit deny=: {lines:?}"
    );

    let long_seg = "a".repeat(1_000);
    let req = Request::builder()
        .uri(format!("/expand-long/{long_seg}"))
        .header(HOST, "rw.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("rw.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::URI_TOO_LONG);
    assert!(
        lines.first().is_some_and(|l| !l.contains(" deny=")),
        "rewrite 414 must not emit deny=: {lines:?}"
    );

    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "auth.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(client), true, Some("auth.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        lines.first().is_some_and(|l| !l.contains(" deny=")),
        "basic-auth 401 must not emit deny=: {lines:?}"
    );

    // Trigger configured site GCRA rate limit 429 on second request (0.1.14: emits deny="rate-limit:site").
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let req = Request::builder()
            .uri("/ok.txt")
            .header(HOST, "rl.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(client), true, Some("rl.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert!(
                lines
                    .first()
                    .is_some_and(|l| l.contains(r#" deny="rate-limit:site""#)),
                "site GCRA 429 must emit deny=\"rate-limit:site\": {lines:?}"
            );
        } else {
            assert!(
                lines.first().is_some_and(|l| !l.contains(" deny=")),
                "200 must not emit deny=: {lines:?}"
            );
        }
    }

    // 8. Reload changing BOTH `trusted-proxies` and deny lists in one reload (§8):
    //    new generation sees both new proxy trust and new deny list consistently.
    let next_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.99"
    }}
    deny-list "{}" label="srv-new"
}}
site "dl.test" {{
    root "{}"
}}
"#,
        kdl_path(&srv_list),
        kdl_path(&root),
    );
    let (next_cfg, _) = parse_kdl("next.kdl", &next_kdl)?;
    engine.reload(&next_cfg)?;
    // Old proxy `10.0.0.1` is NO LONGER trusted -> its XFF `203.0.113.1` is ignored and peer 10.0.0.1 is allowed!
    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "dl.test")
        .header("x-forwarded-for", "203.0.113.1")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(proxy), true, Some("dl.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    // New proxy `10.0.0.99` IS trusted -> its XFF `203.0.113.1` is denied by `srv-new`!
    let req = Request::builder()
        .uri("/ok.txt")
        .header(HOST, "dl.test")
        .header("x-forwarded-for", "203.0.113.1")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some("10.0.0.99".parse()?), true, Some("dl.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(lines.first().is_some_and(|l| {
        l.contains(" client_ip=203.0.113.1 peer_ip=10.0.0.99 ")
            && l.contains(" deny=\"deny-list:srv-new\"")
    }));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_deferred_check_error_pages_304_and_ai_publish_pre_route() -> TestResult {
    let dir = TestDir::new("acme-defer")?;
    let www = dir.path.join("www");
    let pub_dir = dir.path.join("pub");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&pub_dir)?;
    #[cfg(unix)]
    {
        set_mode(&www, 0o750)?;
        set_mode(&pub_dir, 0o750)?;
    }

    dir.write_file(
        "www/.well-known/acme-challenge/present_tok",
        b"present-challenge-body",
    )?;
    let custom_404 = dir.write_file("www/custom404.html", b"TENANT_CUSTOM_404_PAGE")?;
    let custom_405 = dir.write_file("www/custom405.html", b"TENANT_CUSTOM_405_PAGE")?;
    let custom_502 = dir.write_file("www/custom502.html", b"TENANT_CUSTOM_502_PAGE")?;
    let ed_key = miraserve_publish::Ed25519SigningKey::generate()?;
    let ed_pub = dir.write_file(
        "keys/ed25519.pub",
        ed_key.verifying_key().to_encoded().as_bytes(),
    )?;
    let list = dir.write_file("lists/block.txt", b"203.0.113.44\n")?;

    // Controlled failing upstream (P3-5): stays bound for the entire test and immediately closes
    // accepted sockets without an HTTP response so `miraserve-proxy` deterministically produces a
    // 502 gateway error without relying on a released port staying free.
    let failing_listener = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = failing_listener.local_addr()?;
    let failing_upstream_task = tokio::spawn(async move {
        while let Ok((stream, _)) = failing_listener.accept().await {
            drop(stream);
        }
    });

    // Live upstream that returns its own 404 response (NOT a proxy gateway error).
    let upstream = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = upstream.accept().await {
            let mut req_buf = [0_u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 17\r\nConnection: close\r\n\r\nUPSTREAM_404_BODY",
                )
                .await;
        }
    });

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        file-cache-bytes "1 MiB"
    }}
    deny-list "{}" label="acme-guard"
}}
site "uncached-acme.test" {{
    root "{}"
    error-pages {{
        page 404 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "cached-acme.test" {{
    root "{}"
    file-cache "60s"
    error-pages {{
        page 404 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "proxy-err-acme.test" {{
    root "{}"
    error-pages {{
        page 502 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        reverse-proxy {{
            upstream "http://{closed_addr}"
        }}
    }}
}}
site "proxy-up-acme.test" {{
    root "{}"
    error-pages {{
        page 502 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        reverse-proxy {{
            upstream "http://{upstream_addr}"
        }}
    }}
}}
site "publish-acme.test" {{
    root "{}"
    ai-publish {{
        storage "{}"
        require-signature "ed25519:{}"
        mcp-endpoint "/.well-known/acme-challenge/mcp_pub" auth="ed25519"
    }}
    error-pages {{
        page 405 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
"#,
        kdl_path(&list),
        kdl_path(&www),
        kdl_path(&custom_404),
        kdl_path(&www),
        kdl_path(&custom_404),
        kdl_path(&www),
        kdl_path(&custom_502),
        kdl_path(&www),
        kdl_path(&custom_502),
        kdl_path(&www),
        kdl_path(&pub_dir),
        kdl_path(&ed_pub),
        kdl_path(&custom_405),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let blocked: IpAddr = "203.0.113.44".parse()?;
    let allowed: IpAddr = "198.51.100.44".parse()?;

    // Finding #1 (static 404) & Finding #7 (static 304) on BOTH uncached and cached paths.
    for host in ["uncached-acme.test", "cached-acme.test"] {
        // 1a. Missing challenge token: allowed client gets tenant custom 404;
        //     listed client gets built-in list 403 (never tenant custom 404), both uncached & cached.
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, host)
            .body(empty_http_body())?;
        let (status, _, body, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(allowed), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "host={host}");
        assert_eq!(body.as_ref(), b"TENANT_CUSTOM_404_PAGE", "host={host}");

        for attempt in 0..2 {
            let req = Request::builder()
                .uri("/.well-known/acme-challenge/missing_tok")
                .header(HOST, host)
                .body(empty_http_body())?;
            let (status, headers, body, lines) = send_req(
                &engine,
                req,
                &ctx_with_ip(Some(blocked), true, Some(host)),
                &buf,
            )
            .await?;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "listed missing ACME static file must return list 403 (finding #1) host={host} attempt={attempt}"
            );
            assert!(
                !String::from_utf8_lossy(&body).contains("TENANT_CUSTOM_404_PAGE"),
                "tenant 404 body must never leak to listed client: host={host}"
            );
            assert_eq!(
                headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
                Some("no-store, private")
            );
            assert!(
                lines
                    .first()
                    .is_some_and(|l| l.contains(" deny=\"deny-list:acme-guard\"")),
                "lines={lines:?}"
            );
        }

        // 1b. Finding #7: 304 Not Modified on an existing challenge file is NOT leaving the route.
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/present_tok")
            .header(HOST, host)
            .body(empty_http_body())?;
        let (status, headers, body, _) = send_req(
            &engine,
            req,
            &ctx_with_ip(Some(blocked), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "host={host}");
        assert_eq!(body.as_ref(), b"present-challenge-body");
        let (cond_hdr_name, cond_hdr_val) = if let Some(etag) = headers.get(ETAG).cloned() {
            (IF_NONE_MATCH, etag)
        } else {
            // Non-Unix platforms (including Windows) intentionally omit ETag; validate 304 via
            // `Last-Modified` / `If-Modified-Since` as in `router.rs` (P2-8).
            let lm = headers
                .get(LAST_MODIFIED)
                .cloned()
                .ok_or("missing ETag and Last-Modified on static challenge file")?;
            (IF_MODIFIED_SINCE, lm)
        };

        for attempt in 0..2 {
            let req = Request::builder()
                .uri("/.well-known/acme-challenge/present_tok")
                .header(HOST, host)
                .header(cond_hdr_name.clone(), cond_hdr_val.clone())
                .body(empty_http_body())?;
            let (status, _, _, lines) = send_req(
                &engine,
                req,
                &ctx_with_ip(Some(blocked), true, Some(host)),
                &buf,
            )
            .await?;
            assert_eq!(
                status,
                StatusCode::NOT_MODIFIED,
                "conditional 304 on eligible ACME static file must stay 304, not 403 (finding #7): host={host} attempt={attempt}"
            );
            assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));
        }
    }

    // Finding #1 (ReverseProxy gateway error 502 vs proxy's own upstream response):
    // Allowed client gets tenant custom 502; listed client gets built-in list 403.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/proxy_dead_tok")
        .header(HOST, "proxy-err-acme.test")
        .body(empty_http_body())?;
    let (status, _, body, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(allowed), true, Some("proxy-err-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body.as_ref(), b"TENANT_CUSTOM_502_PAGE");

    let req = Request::builder()
        .uri("/.well-known/acme-challenge/proxy_dead_tok")
        .header(HOST, "proxy-err-acme.test")
        .body(empty_http_body())?;
    let (status, headers, body, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("proxy-err-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "listed proxy gateway error must return list 403 before tenant 502 page (finding #1)"
    );
    assert!(!String::from_utf8_lossy(&body).contains("TENANT_CUSTOM_502_PAGE"));
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:acme-guard\""))
    );

    // Real upstream 404 response from the ACME proxy route remains exempt for a listed client.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/proxy_up_tok")
        .header(HOST, "proxy-up-acme.test")
        .body(empty_http_body())?;
    let (status, _, body, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("proxy-up-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body.as_ref(), b"UPSTREAM_404_BODY");
    assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));
    let _ = upstream_task.await;

    // Finding #2: `ai-publish.mcp-endpoint` on an ACME challenge path never inherits the
    // route's ACME deferral. Allowed client gets custom 405; listed client gets list 403.
    let req = Request::builder()
        .uri("/.well-known/acme-challenge/mcp_pub")
        .header(HOST, "publish-acme.test")
        .body(empty_http_body())?;
    let (status, _, body, _) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(allowed), true, Some("publish-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body.as_ref(), b"TENANT_CUSTOM_405_PAGE");

    let req = Request::builder()
        .uri("/.well-known/acme-challenge/mcp_pub")
        .header(HOST, "publish-acme.test")
        .body(empty_http_body())?;
    let (status, headers, body, lines) = send_req(
        &engine,
        req,
        &ctx_with_ip(Some(blocked), true, Some("publish-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "ai-publish.mcp-endpoint must not inherit ACME deferral (finding #2)"
    );
    assert!(!String::from_utf8_lossy(&body).contains("TENANT_CUSTOM_405_PAGE"));
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:acme-guard\""))
    );
    failing_upstream_task.abort();
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn held_request_across_reload_commit_uses_deciding_generation_cause_and_strict_ip()
-> TestResult {
    // Finding #27: hold an in-flight request across a reload commit with a peer (`10.0.0.1`)
    // that is trusted (and therefore unknown when XFF is absent) ONLY in its deciding generation
    // (gen 1). Gen 2 removes `10.0.0.1` from `trusted-proxies` and changes the list label.
    let dir = TestDir::new("hold-reload")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    #[cfg(unix)]
    set_mode(&root, 0o750)?;
    dir.write_file("www/index.html", b"hello\n")?;
    let list_gen1 = dir.write_file("lists/gen1.txt", b"203.0.113.10\n")?;
    let list_gen2 = dir.write_file("lists/gen2.txt", b"203.0.113.20\n")?;

    // Barrier upstream: accepts the deferred-ACME request on gen 1, signals `arrived`,
    // waits for `release` (after gen 2 has committed), then closes cleanly without an HTTP
    // response so gen 1's deferred deny check executes AFTER gen 2's reload commit.
    let barrier_listener = TcpListener::bind("127.0.0.1:0").await?;
    let barrier_addr = barrier_listener.local_addr()?;
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let arrived_srv = Arc::clone(&arrived);
    let release_srv = Arc::clone(&release);
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = barrier_listener.accept().await {
            let mut req_buf = [0_u8; 512];
            let _ = stream.read(&mut req_buf).await;
            arrived_srv.notify_one();
            release_srv.notified().await;
            drop(stream);
        }
    });

    let gen1_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
    deny-list "{}" label="gen1-list"
}}
site "hold.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        reverse-proxy {{
            upstream "http://{barrier_addr}"
        }}
    }}
}}
"#,
        kdl_path(&list_gen1),
        kdl_path(&root),
    );
    let gen2_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.99"
    }}
    deny-list "{}" label="gen2-list"
}}
site "hold.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        reverse-proxy {{
            upstream "http://{barrier_addr}"
        }}
    }}
}}
"#,
        kdl_path(&list_gen2),
        kdl_path(&root),
    );

    let (engine, _) = build_engine(&gen1_kdl)?;
    let engine = Arc::new(engine);
    let buf = LineBuffer::default();
    let gen1_proxy_peer: IpAddr = "10.0.0.1".parse()?;

    // Hold a second already-decided gen-1 response body across the reload commit too.
    let sub_held = access_subscriber(&buf);
    let held_resp = {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "hold.test")
            .body(empty_http_body())?;
        engine
            .handle_request(
                req,
                &ctx_with_ip(Some(gen1_proxy_peer), true, Some("hold.test")),
            )
            .with_subscriber(sub_held)
            .await
    };
    assert_eq!(held_resp.status(), StatusCode::FORBIDDEN);

    // Start the in-flight request on gen 1 and wait until it reaches the upstream barrier.
    // Bound the wait and report an early-returning request task as a failure (P3-4).
    let engine_inflight = Arc::clone(&engine);
    let buf_inflight = buf.clone();
    let mut inflight_task = tokio::spawn(async move {
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/hold_tok_1")
            .header(HOST, "hold.test")
            .body(empty_http_body())
            .map_err(|e| e.to_string())?;
        send_req(
            &engine_inflight,
            req,
            &ctx_with_ip(Some(gen1_proxy_peer), true, Some("hold.test")),
            &buf_inflight,
        )
        .await
        .map_err(|e| e.to_string())
    });

    let arrived_fut = arrived.notified();
    tokio::pin!(arrived_fut);
    tokio::select! {
        () = &mut arrived_fut => {}
        early = &mut inflight_task => {
            release.notify_one();
            upstream_task.abort();
            return Err(format!(
                "in-flight request returned early before reaching upstream barrier: {early:?}"
            ).into());
        }
        () = tokio::time::sleep(Duration::from_secs(5)) => {
            inflight_task.abort();
            release.notify_one();
            upstream_task.abort();
            return Err("timed out waiting for in-flight request to reach upstream barrier".into());
        }
    }

    // Commit generation 2 while BOTH gen-1 requests are still in flight / uncollected!
    let (gen2_cfg, _) = parse_kdl("gen2.kdl", &gen2_kdl)?;
    engine.reload(&gen2_cfg)?;

    // Verify gen 2 immediately allows `10.0.0.1` (no longer a trusted proxy and not listed).
    let req_gen2 = Request::builder()
        .uri("/index.html")
        .header(HOST, "hold.test")
        .body(empty_http_body())?;
    let (status_gen2, _, _, _) = send_req(
        &engine,
        req_gen2,
        &ctx_with_ip(Some(gen1_proxy_peer), true, Some("hold.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        status_gen2,
        StatusCode::OK,
        "after reload commit, gen 2 must treat 10.0.0.1 as an ordinary allowed peer"
    );

    // Release the upstream barrier so the in-flight gen-1 request finishes AFTER reload commit.
    release.notify_one();
    let (inflight_status, _, _, inflight_lines) =
        tokio::time::timeout(Duration::from_secs(5), inflight_task)
            .await
            .map_err(
                |_| "timed out waiting for in-flight request to finish after barrier release",
            )??
            .map_err(|e| format!("inflight request failed: {e}"))?;
    let _ = upstream_task.await;
    assert_eq!(inflight_status, StatusCode::FORBIDDEN);
    let inflight_line = inflight_lines
        .iter()
        .find(|l| l.contains("target=\"/.well-known/acme-challenge/hold_tok_1\""))
        .ok_or_else(|| format!("missing inflight access line: {inflight_lines:?}"))?;
    assert!(
        inflight_line.contains(" client_ip= peer_ip=10.0.0.1 ")
            && inflight_line.contains(" deny=\"deny-list-unknown-client\""),
        "in-flight gen-1 request finishing after reload commit must keep gen-1 cause, empty client_ip, and actual peer_ip (finding #27): {inflight_line}"
    );

    // Collect the held gen-1 response body AFTER reload commit and verify its log record.
    let sub_drain = access_subscriber(&buf);
    let _ = async { held_resp.into_body().collect().await }
        .with_subscriber(sub_drain)
        .await?;
    let held_lines = buf.take_access_lines();
    let held_line = held_lines
        .iter()
        .find(|l| l.contains("target=\"/index.html\""))
        .ok_or_else(|| format!("missing held response access line: {held_lines:?}"))?;
    assert!(
        held_line.contains(" client_ip= peer_ip=10.0.0.1 ")
            && held_line.contains(" deny=\"deny-list-unknown-client\""),
        "held gen-1 response finishing after reload commit must keep gen-1 cause, empty client_ip, and actual peer_ip: {held_line}"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn unix_backslash_filenames_under_double_slash_produce_distinct_sets_and_site_lookups()
-> TestResult {
    // P1-1: On Unix, backslash is an ordinary filename byte and leading `//` is NOT a UNC root.
    // Two files beneath `//<dir>/` differing only by 1 vs 2 literal backslashes must produce two
    // distinct keys, two distinct compiled sets, and two independent per-site lookups.
    let dir = TestDir::new("unix-bs")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    set_mode(&root, 0o750)?;
    dir.write_file("www/index.html", b"ok\n")?;

    let f_one = dir.write_file(r"lists/feed\a.txt", b"203.0.113.1\n")?;
    let f_two = dir.write_file(r"lists/feed\\a.txt", b"203.0.113.2\n")?;

    // Prefix both absolute Unix paths with a second leading `/` (`//...`) to exercise the exact
    // regression where the unconditional UNC branch previously collapsed backslashes.
    let raw_one = format!("/{}", f_one.display());
    let raw_two = format!("/{}", f_two.display());
    assert!(raw_one.starts_with("//") && raw_two.starts_with("//"));
    assert_ne!(
        deny_list_path_key(&raw_one),
        deny_list_path_key(&raw_two),
        "Unix files differing by 1 vs 2 backslashes must yield distinct path keys"
    );

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "one.test" {{
    root "{}"
    deny-list "{}" label="s-one"
}}
site "two.test" {{
    root "{}"
    deny-list "{}" label="s-two"
}}
"#,
        kdl_path(&root),
        kdl_path(Path::new(&raw_one)),
        kdl_path(&root),
        kdl_path(Path::new(&raw_two)),
    );
    let (cfg, _) = parse_kdl("unix-bs.kdl", &kdl)?;
    let loaded = load_deny_lists(&cfg)
        .result
        .map_err(|e| format!("unexpected deny-list load error: {e:?}"))?;
    let set_one = loaded
        .sites
        .first()
        .and_then(|v| v.first())
        .ok_or("missing site 0 list")?;
    let set_two = loaded
        .sites
        .get(1)
        .and_then(|v| v.first())
        .ok_or("missing site 1 list")?;
    assert!(
        !Arc::ptr_eq(&set_one.set, &set_two.set),
        "two distinct Unix backslash filenames must compile into two distinct sets"
    );

    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let ip1: IpAddr = "203.0.113.1".parse()?;
    let ip2: IpAddr = "203.0.113.2".parse()?;

    // ip1 is listed ONLY on one.test
    let (st, _, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "one.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(ip1), true, Some("one.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:s-one\""))
    );

    let (st, _, _, _) = send_req(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "two.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(ip1), true, Some("two.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    // ip2 is listed ONLY on two.test
    let (st, _, _, _) = send_req(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "one.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(ip2), true, Some("one.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "two.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(ip2), true, Some("two.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:s-two\""))
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_deferred_check_consumed_before_access_basic_auth_and_rewrite_expansion_400()
-> TestResult {
    // P2-1: Consume the deferred ACME list decision before every terminal refusal that did not
    // come from the challenge file or its proxy (`access`, Basic auth 401, rewrite-expansion 400
    // on both cached and uncached paths). Listed client gets list 403; allowed client keeps the
    // ordinary access, auth, or rewrite result.
    let dir = TestDir::new("acme-term")?;
    let www = dir.path.join("www");
    fs::create_dir_all(&www)?;
    #[cfg(unix)]
    set_mode(&www, 0o750)?;
    let list = dir.write_file("lists/block.txt", b"203.0.113.88\n")?;
    let users_file = dir.write_file(
        "auth/users.htpasswd",
        format!("alice:{}\n", bcrypt::hash("secret", 4)?).as_bytes(),
    )?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        file-cache-bytes "1 MiB"
    }}
    deny-list "{}" label="acme-term"
}}
site "access-acme.test" {{
    root "{}"
    access {{
        deny "all"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "auth-acme.test" {{
    root "{}"
    basic-auth "{}" realm="Admin"
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "rw400-uncached.test" {{
    root "{}"
    rewrite {{
        rule "^/(\\.)well-known/acme-challenge/tok_bad$" to="/p/$1$1"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
site "rw400-cached.test" {{
    root "{}"
    file-cache "60s"
    rewrite {{
        rule "^/(\\.)well-known/acme-challenge/tok_bad$" to="/p/$1$1"
    }}
    route "/.well-known/acme-challenge/*" {{
        static {{}}
    }}
}}
"#,
        kdl_path(&list),
        kdl_path(&www),
        kdl_path(&www),
        kdl_path(&users_file),
        kdl_path(&www),
        kdl_path(&www),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let blocked: IpAddr = "203.0.113.88".parse()?;
    let allowed: IpAddr = "198.51.100.88".parse()?;

    // 1. `access` exit: listed client -> list 403 (`deny_list` +1, `site_preset` +0);
    //    allowed client -> ordinary `access` 403 (`site_preset` +1, `deny_list` +0).
    let dl_before = deny_list_metric_count(&engine);
    let preset_before = security_block_metric_count(&engine, "site_preset");
    let (st, hdrs, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "access-acme.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(blocked), true, Some("access-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:acme-term\"")),
        "lines={lines:?}"
    );
    assert_eq!(deny_list_metric_count(&engine), dl_before + 1);
    assert_eq!(
        security_block_metric_count(&engine, "site_preset"),
        preset_before,
        "listed access refusal must not also increment site_preset"
    );

    let (st, _, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "access-acme.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(allowed), true, Some("access-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"access\"")),
        "allowed client must keep ordinary access denial: {lines:?}"
    );
    assert_eq!(deny_list_metric_count(&engine), dl_before + 1);
    assert_eq!(
        security_block_metric_count(&engine, "site_preset"),
        preset_before + 1
    );

    // 2. Basic auth 401: listed client without credentials -> list 403 (no WWW-Authenticate);
    //    allowed client without credentials -> ordinary 401 with WWW-Authenticate.
    let (st, hdrs, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "auth-acme.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(blocked), true, Some("auth-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        hdrs.get(WWW_AUTHENTICATE).is_none(),
        "list 403 must not emit WWW-Authenticate"
    );
    assert_eq!(
        hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(
        lines
            .first()
            .is_some_and(|l| l.contains(" deny=\"deny-list:acme-term\"")),
        "lines={lines:?}"
    );

    let (st, hdrs, _, lines) = send_req(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "auth-acme.test")
            .body(empty_http_body())?,
        &ctx_with_ip(Some(allowed), true, Some("auth-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(hdrs.get(WWW_AUTHENTICATE).is_some());
    assert!(lines.first().is_some_and(|l| !l.contains(" deny=")));

    // 3. Rewrite-expansion 400 on BOTH uncached and cached paths:
    //    listed client -> list 403; allowed client -> ordinary 400 without `deny=`.
    for host in ["rw400-uncached.test", "rw400-cached.test"] {
        let (st, hdrs, _, lines) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/tok_bad")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(blocked), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN, "host={host}");
        assert_eq!(
            hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private"),
            "host={host}"
        );
        assert!(
            lines
                .first()
                .is_some_and(|l| l.contains(" deny=\"deny-list:acme-term\"")),
            "host={host} lines={lines:?}"
        );

        let (st, _, _, lines) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/tok_bad")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(allowed), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st, StatusCode::BAD_REQUEST, "host={host}");
        assert!(
            lines.first().is_some_and(|l| !l.contains(" deny=")),
            "host={host} lines={lines:?}"
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_deferred_rate_limit_chooses_final_reason_before_metrics_on_both_dispatch_paths()
-> TestResult {
    // P2-2: A listed challenge request with an exhausted route rate limiter increments ONLY
    // `deny_list` (not `rate_limit`) and never emits the tenant custom 429 page, on both uncached
    // and cached dispatch paths. An allowed client keeps the ordinary 429 and `rate_limit` counter.
    let dir = TestDir::new("acme-rl-metric")?;
    let www = dir.path.join("www");
    fs::create_dir_all(&www)?;
    #[cfg(unix)]
    set_mode(&www, 0o750)?;
    dir.write_file(
        "www/.well-known/acme-challenge/present_tok",
        b"challenge-ok",
    )?;
    let custom_429 = dir.write_file("www/custom429.html", b"TENANT_CUSTOM_429")?;
    let list = dir.write_file("lists/block.txt", b"203.0.113.99\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        file-cache-bytes "1 MiB"
    }}
    deny-list "{}" label="rl-guard"
}}
site "rl-uncached.test" {{
    root "{}"
    error-pages {{
        page 429 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        rate-limit requests=1 per="60s" burst=1
        static {{}}
    }}
}}
site "rl-cached.test" {{
    root "{}"
    file-cache "60s"
    error-pages {{
        page 429 "{}"
    }}
    route "/.well-known/acme-challenge/*" {{
        rate-limit requests=1 per="60s" burst=1
        static {{}}
    }}
}}
"#,
        kdl_path(&list),
        kdl_path(&www),
        kdl_path(&custom_429),
        kdl_path(&www),
        kdl_path(&custom_429),
    );
    let (engine, _) = build_engine(&kdl)?;
    let buf = LineBuffer::default();
    let blocked: IpAddr = "203.0.113.99".parse()?;
    let allowed: IpAddr = "198.51.100.99".parse()?;

    for host in ["rl-uncached.test", "rl-cached.test"] {
        // 1. Exhaust the route limiter for the listed client via a valid challenge file hit.
        let (st1, _, body1, _) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/present_tok")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(blocked), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st1, StatusCode::OK, "host={host}");
        assert_eq!(body1.as_ref(), b"challenge-ok");

        // 2. Second request hits the exhausted route limiter -> final refusal is the deny list
        //    (403), incrementing ONLY `deny_list` (+1), NEVER `rate_limit` (+0), and NEVER
        //    selecting a 429 error page (P2-2, P3-2).
        let dl_before = deny_list_metric_count(&engine);
        let rl_before = security_block_metric_count(&engine, "rate_limit");
        #[cfg(feature = "test-h2-hooks")]
        miraserve_http::test_reset_rate_limit_site_page_selection_calls();
        let (st2, hdrs2, body2, lines2) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/present_tok")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(blocked), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st2, StatusCode::FORBIDDEN, "host={host}");
        assert!(!String::from_utf8_lossy(&body2).contains("TENANT_CUSTOM_429"));
        #[cfg(feature = "test-h2-hooks")]
        assert_eq!(
            miraserve_http::test_rate_limit_site_page_selection_calls(),
            0,
            "host={host}: listed client must never select a 429 page (P3-2)"
        );
        assert_eq!(
            hdrs2.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        assert!(
            lines2
                .first()
                .is_some_and(|l| l.contains(" deny=\"deny-list:rl-guard\"")),
            "host={host} lines={lines2:?}"
        );
        assert_eq!(
            deny_list_metric_count(&engine),
            dl_before + 1,
            "host={host}: deny_list counter must increment by 1"
        );
        assert_eq!(
            security_block_metric_count(&engine, "rate_limit"),
            rl_before,
            "host={host}: rate_limit counter must stay unchanged when deny_list decides the refusal (P2-2)"
        );

        // 3. Allowed client control: 1st request 200, 2nd request 429 with custom page and
        //    `rate_limit` +1 (`deny_list` +0).
        let (st_ok1, _, _, _) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/present_tok")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(allowed), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st_ok1, StatusCode::OK, "host={host}");

        let dl_before_ok = deny_list_metric_count(&engine);
        let rl_before_ok = security_block_metric_count(&engine, "rate_limit");
        #[cfg(feature = "test-h2-hooks")]
        miraserve_http::test_reset_rate_limit_site_page_selection_calls();
        let (st_ok2, _, body_ok2, lines_ok2) = send_req(
            &engine,
            Request::builder()
                .uri("/.well-known/acme-challenge/present_tok")
                .header(HOST, host)
                .body(empty_http_body())?,
            &ctx_with_ip(Some(allowed), true, Some(host)),
            &buf,
        )
        .await?;
        assert_eq!(st_ok2, StatusCode::TOO_MANY_REQUESTS, "host={host}");
        assert_eq!(body_ok2.as_ref(), b"TENANT_CUSTOM_429", "host={host}");
        #[cfg(feature = "test-h2-hooks")]
        assert_eq!(
            miraserve_http::test_rate_limit_site_page_selection_calls(),
            1,
            "host={host}: allowed control must select the tenant 429 page once (P3-2)"
        );
        assert!(
            lines_ok2
                .first()
                .is_some_and(|l| l.contains(r#" deny="rate-limit:route""#)),
            "host={host}: route GCRA 429 must emit deny=\"rate-limit:route\": {lines_ok2:?}"
        );
        assert_eq!(deny_list_metric_count(&engine), dl_before_ok);
        assert_eq!(
            security_block_metric_count(&engine, "rate_limit"),
            rl_before_ok + 1
        );
    }
    Ok(())
}

#[cfg(windows)]
#[tokio::test]
async fn windows_no_list_site_out_of_root_verbatim_slash_custom_404_is_served() -> TestResult {
    let dir = TestDir::new("win-nolist-404")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    dir.write_file("www/index.html", b"hello-site\n")?;
    let expected_body = b"<!doctype html><html><body>CUSTOM_VERBATIM_SLASH_404</body></html>\n";
    let custom_404 = dir.write_file("assets/errors/404.html", expected_body)?;
    assert!(custom_404.is_file());

    let canonical_base = fs::canonicalize(&dir.path)?;
    let base_str = canonical_base
        .to_str()
        .ok_or("non-utf8 canonical temp dir")?
        .trim_end_matches('\\');
    let verbatim_base = if base_str.starts_with(r"\\?\") {
        base_str.to_owned()
    } else {
        format!(r"\\?\{base_str}")
    };
    let leaf_slash_404 = format!(r"{verbatim_base}\assets\errors/404.html");
    let parent_slash_404 = format!(r"{verbatim_base}\assets/errors\404.html");
    let kdl_escape = |s: &str| s.replace('\\', r"\\").replace('"', "\\\"");

    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "nolist-404-leaf.example.test" {{
    root "{root}"
    error-pages {{ page 404 "{leaf}" }}
}}
site "nolist-404-parent.example.test" {{
    root "{root}"
    error-pages {{ page 404 "{parent}" }}
}}
"#,
        root = kdl_path(&root),
        leaf = kdl_escape(&leaf_slash_404),
        parent = kdl_escape(&parent_slash_404),
    );
    let (cfg, _) = parse_kdl("win-nolist-404.kdl", &kdl)?;
    assert!(cfg.server.deny_lists.is_empty() && cfg.server.deny_list_exempt.is_none());
    for (idx, expected_raw) in [leaf_slash_404.as_str(), parent_slash_404.as_str()]
        .into_iter()
        .enumerate()
    {
        let site = cfg.sites.get(idx).ok_or("missing expected site")?;
        assert!(site.deny_lists.is_empty());
        let decoded = site
            .error_pages
            .as_ref()
            .and_then(|ep| ep.pages.get(&404))
            .map(String::as_str);
        assert_eq!(decoded, Some(expected_raw));
    }

    let build_buf = LineBuffer::default();
    let engine = tracing::subscriber::with_default(access_subscriber(&build_buf), || {
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)
    })?;
    let build_logs = build_buf.0.lock().map_or_else(
        |_| String::new(),
        |g| String::from_utf8_lossy(&g).into_owned(),
    );
    assert!(
        !build_logs.contains("custom error page could not be loaded"),
        "no-list site must load out-of-root verbatim-slash custom 404 without warning: {build_logs}"
    );

    let req_buf = LineBuffer::default();
    let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    for host in [
        "nolist-404-leaf.example.test",
        "nolist-404-parent.example.test",
    ] {
        let (status, _, body, _) = send_req(
            &engine,
            Request::builder()
                .uri("/missing.html")
                .header(HOST, host)
                .header("accept", "text/html")
                .body(empty_http_body())?,
            &ctx_with_ip(Some(client_ip), true, Some(host)),
            &req_buf,
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "host={host}");
        assert_eq!(body.as_ref(), expected_body, "host={host}");
    }
    Ok(())
}
