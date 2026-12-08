//! Comprehensive runtime integration tests for `server.log-redirects`:
//! - Ordinary `308` redirects (tagged, untagged, wildcard, single-site loopback, absolute-form
//!   HTTP/1.0 without `Host`, original host spelling in `Location`).
//! - Unknown-host `421` body accounting (`GET` collected, `HEAD` 0 with non-zero `Content-Length`,
//!   peerless `GET` dropped unread, failed flush retaining full byte count) and 255/256-byte +
//!   embedded-quote host boundary checks.
//! - Silent outcomes: built-in ACME memory & webroot `GET`/`HEAD` (`200`) and `POST` (`405`),
//!   `400`/`413`/`414`/`431`, path canonicalisation `400`, hostless HTTP/1.0 `400`, and `http "serve"`
//!   ACME logging unchanged.
//! - Check ordering in both async and sync responders (inactive vs active deny lists, IPv6 `[::1]`).
//! - Trusted peer with missing `X-Forwarded-For` (inactive lists -> peer IP `308`; active lists ->
//!   unknown-client `403` once).
//! - Peerless synchronous APIs (`handle_redirect`, `serve_https_redirect`,
//!   `serve_https_redirect_with_telemetry`) and public async writerless helper
//!   (`handle_redirect_listener_request`).
//! - One deciding router snapshot on H1 keep-alive and cleartext `h2c` across live reload with a
//!   held pending `308` flush, plus pending transport failure and full Prometheus metric-delta checks.

mod common;

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use common::kdl_path;
use http::header::{CONTENT_LENGTH, HOST, LOCATION, USER_AGENT};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use miraserve_config::parse_kdl;
use miraserve_http::{
    CompiledRouter, HttpEngine, RequestContext, empty_http_body, serve_https_redirect,
    serve_https_redirect_with_telemetry,
};
use miraserve_telemetry::TelemetryRegistry;
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{Notify, watch};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static GLOBAL_BUF: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
static SERIAL: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

#[derive(Clone)]
struct GlobalWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for GlobalWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut g) = self.0.lock() {
            g.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn ensure_global_sub() -> &'static Arc<Mutex<Vec<u8>>> {
    GLOBAL_BUF.get_or_init(|| {
        let store = Arc::new(Mutex::new(Vec::new()));
        let w = GlobalWriter(Arc::clone(&store));
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _ = tracing::subscriber::set_global_default(sub);
        store
    })
}

async fn lock_access_log() -> tokio::sync::MutexGuard<'static, ()> {
    let buf = ensure_global_sub();
    let guard = SERIAL
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    if let Ok(mut g) = buf.lock() {
        g.clear();
    }
    guard
}

fn take_access_lines() -> Vec<String> {
    let raw = ensure_global_sub()
        .lock()
        .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
    String::from_utf8_lossy(&raw)
        .lines()
        .filter(|l| l.contains(" INFO http request "))
        .map(str::to_owned)
        .collect()
}

async fn wait_for_access_lines(expected: usize) -> Vec<String> {
    for _ in 0..100 {
        let count = ensure_global_sub().lock().map_or(0, |g| {
            String::from_utf8_lossy(&g)
                .lines()
                .filter(|l| l.contains(" INFO http request "))
                .count()
        });
        if count >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    take_access_lines()
}

fn take_single_line(ctx: &str) -> Result<String, Box<dyn std::error::Error>> {
    let lines = take_access_lines();
    assert_eq!(lines.len(), 1, "{ctx}: expected 1 line, got {lines:?}");
    lines
        .into_iter()
        .next()
        .ok_or_else(|| format!("{ctx}: missing line").into())
}

async fn wait_single_line(ctx: &str) -> Result<String, Box<dyn std::error::Error>> {
    let lines = wait_for_access_lines(1).await;
    assert_eq!(lines.len(), 1, "{ctx}: expected 1 line, got {lines:?}");
    lines
        .into_iter()
        .next()
        .ok_or_else(|| format!("{ctx}: missing line").into())
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(tag: &str) -> Result<Self, io::Error> {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("ms-redir-rt-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        set_mode(&path, 0o750)?;
        Ok(Self { path })
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, io::Error> {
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
fn set_mode(path: &std::path::Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn ctx_with_peer(peer_ip: Option<IpAddr>) -> RequestContext {
    RequestContext {
        client_ip: peer_ip,
        remote_port: peer_ip.map(|_| 41_234),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 80,
        is_https: false,
        tls: None,
    }
}

fn normalize_dynamic_fields(line: &str) -> Result<String, Box<dyn std::error::Error>> {
    let (_, after_ts) = line
        .split_once("Z  INFO ")
        .ok_or_else(|| format!("missing RFC3339 timestamp prefix in: {line}"))?;
    let (before_id, rest_after_id_key) = after_ts
        .split_once("request_id=")
        .ok_or_else(|| format!("missing request_id in: {line}"))?;
    let (_, after_id) = rest_after_id_key
        .split_once(' ')
        .ok_or_else(|| format!("missing space after request_id in: {line}"))?;
    let (before_lat, rest_after_lat_key) = after_id
        .split_once("latency_us=")
        .ok_or_else(|| format!("missing latency_us in: {line}"))?;
    let (_, after_lat) = rest_after_lat_key
        .split_once(' ')
        .ok_or_else(|| format!("missing space after latency_us in: {line}"))?;
    Ok(format!(
        "INFO {before_id}request_id=<ID> {before_lat}latency_us=<US> {after_lat}"
    ))
}

/// Captures every HTTP request counter, histogram bucket/sum/count, and security-block counter.
fn metrics_snapshot(telemetry: &TelemetryRegistry) -> (u64, Vec<String>) {
    let lines = telemetry
        .render_prometheus()
        .lines()
        .filter(|l| {
            !l.starts_with('#')
                && (l.starts_with("miraserve_http_requests_total")
                    || l.starts_with("miraserve_http_request_duration_seconds")
                    || l.starts_with("miraserve_security_blocks_total"))
        })
        .map(str::to_owned)
        .collect();
    (telemetry.total_http_requests(), lines)
}

fn deny_list_blocks(telemetry: &TelemetryRegistry) -> u64 {
    telemetry
        .render_prometheus()
        .lines()
        .find_map(|line| {
            line.strip_prefix(r#"miraserve_security_blocks_total{reason="deny_list"} "#)
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

#[derive(Default)]
struct FlushGateState {
    gate_flush: AtomicBool,
    wrote_since_armed: AtomicBool,
    fail_flush: AtomicBool,
    paused: Notify,
    waker: Mutex<Option<Waker>>,
}

impl FlushGateState {
    fn arm_pause(&self) {
        self.wrote_since_armed.store(false, Ordering::Release);
        self.gate_flush.store(true, Ordering::Release);
    }

    fn release_pause(&self) {
        self.gate_flush.store(false, Ordering::Release);
        if let Ok(mut slot) = self.waker.lock()
            && let Some(w) = slot.take()
        {
            w.wake();
        }
    }

    fn arm_fail(&self) {
        self.wrote_since_armed.store(false, Ordering::Release);
        self.fail_flush.store(true, Ordering::Release);
    }
}

struct GatedFlushIo {
    inner: DuplexStream,
    state: Arc<FlushGateState>,
}

impl AsyncRead for GatedFlushIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedFlushIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res
            && *n > 0
        {
            self.state.wrote_since_armed.store(true, Ordering::Release);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.state.fail_flush.load(Ordering::Acquire)
            && self.state.wrote_since_armed.load(Ordering::Acquire)
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated flush failure",
            )));
        }
        if self.state.gate_flush.load(Ordering::Acquire)
            && self.state.wrote_since_armed.load(Ordering::Acquire)
        {
            if let Ok(mut slot) = self.state.waker.lock() {
                *slot = Some(cx.waker().clone());
            }
            if self.state.gate_flush.load(Ordering::Acquire) {
                self.state.paused.notify_waiters();
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn redirect_308_tagged_untagged_wildcard_loopback_and_absolute_http10() -> TestResult {
    let _serial = lock_access_log().await;
    let tmp = TestDir::new("308-shapes")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "redir.example.test" {{
    log-tag "acct-42"
    root "{root}"
}}
site "*.wild.example.test" {{
    log-tag "wild-tag"
    root "{root}"
}}
site "untagged.example.test" {{
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("308.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let metrics_before = metrics_snapshot(engine.telemetry());
    let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));

    // 1. Public async peer-aware helper without connection writer: tagged site, uppercase Host:80,
    //    redacted query, trusted proxy XFF. Location preserves original host spelling; log lowercases.
    let req = Request::builder()
        .uri("/docs?token=secret&q=1")
        .header(HOST, "REDIR.EXAMPLE.TEST:80")
        .header(USER_AGENT, "curl/8.5.0")
        .header("x-forwarded-for", "198.51.100.9")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(proxy_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://REDIR.EXAMPLE.TEST:8443/docs?token=secret&q=1"),
        "Location must keep client's original host spelling"
    );
    let body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(body.len(), 0);
    let line = take_single_line("tagged 308")?;
    assert_eq!(
        normalize_dynamic_fields(&line)?,
        "INFO http request completed request_id=<ID> proto=\"h1\" host=\"redir.example.test\" method=\"GET\" target=\"/docs?token=[REDACTED]&q=1\" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=<US> client_ip=198.51.100.9 peer_ip=10.0.0.1 user_agent=\"curl/8.5.0\" referer=\"\" redacted=true scheme=\"http\" log_tag=\"acct-42\""
    );

    // 2. Wildcard site with untrusted peer sending spoofed XFF -> spoofed XFF ignored.
    let req = Request::builder()
        .uri("/w")
        .header(HOST, "APP.WILD.EXAMPLE.TEST")
        .header("x-forwarded-for", "203.0.113.99")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(untrusted_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://APP.WILD.EXAMPLE.TEST:8443/w")
    );
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("wildcard 308")?;
    assert_eq!(
        normalize_dynamic_fields(&line)?,
        "INFO http request completed request_id=<ID> proto=\"h1\" host=\"app.wild.example.test\" method=\"GET\" target=\"/w\" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=<US> client_ip=198.51.100.77 peer_ip=198.51.100.77 user_agent=\"\" referer=\"\" redacted=true scheme=\"http\" log_tag=\"wild-tag\""
    );

    // 3. Configured untagged site -> log_tag omitted completely.
    let req = Request::builder()
        .uri("/plain")
        .header(HOST, "untagged.example.test")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(untrusted_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("untagged 308")?;
    assert_eq!(
        normalize_dynamic_fields(&line)?,
        "INFO http request completed request_id=<ID> proto=\"h1\" host=\"untagged.example.test\" method=\"GET\" target=\"/plain\" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=<US> client_ip=198.51.100.77 peer_ip=198.51.100.77 user_agent=\"\" referer=\"\" redacted=true scheme=\"http\""
    );

    // 4. Absolute-form HTTP/1.0 without `Host` header supplies a matched authority -> logged 308!
    let req = Request::builder()
        .version(Version::HTTP_10)
        .uri("http://REDIR.EXAMPLE.TEST:80/abs?k=1")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(untrusted_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
        Some("https://REDIR.EXAMPLE.TEST:8443/abs?k=1")
    );
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("absolute HTTP/1.0 308")?;
    assert!(
        line.contains(" host=\"redir.example.test\" ")
            && line.contains(" status=308 ")
            && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"acct-42\""),
        "unexpected absolute-form HTTP/1.0 line: {line}"
    );

    // 5. Single-site loopback (`localhost`, `127.0.0.1`) matches single site and inherits its tag.
    let single_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
}}
site "only.example.test" {{
    log-tag "solo-tag"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (single_cfg, _) = parse_kdl("single.kdl", &single_kdl)?;
    let single_engine =
        HttpEngine::from_config(&single_cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    for loop_host in ["localhost", "127.0.0.1"] {
        let req = Request::builder()
            .uri("/loop")
            .header(HOST, loop_host)
            .body(empty_http_body())?;
        let resp = single_engine
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(untrusted_peer)))
            .await;
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = resp.into_body().collect().await?;
        let line = take_single_line("single-site loopback")?;
        assert!(
            line.contains(&format!(" host=\"{loop_host}\" "))
                && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"solo-tag\""),
            "loopback line mismatch for {loop_host}: {line}"
        );
    }

    assert_eq!(
        metrics_snapshot(engine.telemetry()),
        metrics_before,
        "308 redirect logs must leave all HTTP and security-block metrics unchanged"
    );
    assert_eq!(single_engine.telemetry().total_http_requests(), 0);
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn redirect_421_body_accounting_host_boundary_and_silent_rejections() -> TestResult {
    let _serial = lock_access_log().await;
    let tmp = TestDir::new("421-and-silent")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    limits {{
        max-header-bytes "1KiB"
        max-body-bytes "128B"
    }}
}}
site "known.example.test" {{
    log-tag "known-tag"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("421.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let metrics_before = metrics_snapshot(engine.telemetry());
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));

    // 1. 421 GET collected: bytes_sent equals actual collected body length, no deny, no log_tag.
    let req = Request::builder()
        .uri("/missing?secret=xyz")
        .header(HOST, "UNKNOWN.EXAMPLE.TEST:80")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    let body = resp.into_body().collect().await?.to_bytes();
    assert!(!body.is_empty(), "421 GET must render an error body");
    let line = take_single_line("421 GET")?;
    let expected_get = format!(
        "INFO http request completed request_id=<ID> proto=\"h1\" host=\"unknown.example.test\" method=\"GET\" target=\"/missing?secret=[REDACTED]\" status=421 bytes_sent={} body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=<US> client_ip=198.51.100.12 peer_ip=198.51.100.12 user_agent=\"\" referer=\"\" redacted=true scheme=\"http\"",
        body.len()
    );
    assert_eq!(normalize_dynamic_fields(&line)?, expected_get);

    // 2. 421 HEAD: Content-Length > 0, but bytes_sent == 0!
    let req = Request::builder()
        .method(Method::HEAD)
        .uri("/head-probe")
        .header(HOST, "unknown.example.test")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    let cl: usize = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Content-Length on 421 HEAD")?
        .parse()?;
    assert!(
        cl > 0,
        "421 HEAD Content-Length should describe rendered representation"
    );
    let head_body = resp.into_body().collect().await?.to_bytes();
    assert_eq!(head_body.len(), 0);
    let line = take_single_line("421 HEAD")?;
    assert!(
        line.contains(" method=\"HEAD\" ")
            && line.contains(" status=421 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true ")
            && line.ends_with(" redacted=true scheme=\"http\""),
        "unexpected 421 HEAD line: {line}"
    );

    // 3. Peerless 421 GET dropped unread -> bytes_sent=0, body_complete=false, completed=false.
    let req = Request::builder()
        .uri("/drop-unread")
        .header(HOST, "unknown.example.test")
        .body(empty_http_body())?;
    let resp = engine.handle_redirect(&req);
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    drop(resp);
    let line = take_single_line("421 peerless drop")?;
    assert!(
        line.contains("INFO http request interrupted ")
            && line.contains(" status=421 bytes_sent=0 body_complete=false transport_delivery=\"failed\" completed=false ")
            && line.contains(" client_ip= peer_ip= ")
            && line.ends_with(" redacted=true scheme=\"http\""),
        "unexpected unread-drop 421 line: {line}"
    );

    // 4. Host boundary: unmatched 255-byte uppercase ASCII host with `:80` -> 1 logged 421 with
    //    all 255 bytes lowercased, port stripped, scheme="http", no deny, no log_tag.
    let host_255_upper = "A".repeat(255);
    let host_255_lower = "a".repeat(255);
    let req = Request::builder()
        .uri("/boundary")
        .header(HOST, format!("{host_255_upper}:80"))
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
    let b255 = resp.into_body().collect().await?.to_bytes();
    let line = take_single_line("255-byte 421")?;
    assert!(
        line.contains(&format!(" host=\"{host_255_lower}\" "))
            && line.contains(&format!(" status=421 bytes_sent={} ", b255.len()))
            && !line.contains(" deny=")
            && line.ends_with(" redacted=true scheme=\"http\""),
        "unexpected 255-byte 421 line: {line}"
    );

    // 5. Silent rejection cases: 256-byte host (400), embedded quote (400), invalid host (400),
    //    hostless HTTP/1.0 with no Host and no URI authority (400), framing dot-segment
    //    traversal (400; `validate_request_framing` strictly subsumes every `None` return in
    //    `canonicalize_request_path_with_flags` for all valid `http::Uri` inputs), 413
    //    (Content-Length > max-body-bytes), 414 (URI > 8192 bytes), 431 (headers > 1KiB).
    let host_256 = "B".repeat(256);
    let uri_414 = format!("/{}", "x".repeat(8_200));
    let header_431 = "h".repeat(1_200);
    let framing_dot_req = Request::builder()
        .uri("/a/../b")
        .header(HOST, "known.example.test")
        .body(empty_http_body())?;
    assert!(
        miraserve_security::validate_request_framing(&framing_dot_req, &cfg.server.limits).is_err(),
        "/a/../b must be rejected by validate_request_framing before path canonicalisation"
    );
    let silent_cases: Vec<(&str, Request<miraserve_http::HttpBody>, StatusCode)> = vec![
        (
            "256-byte host",
            Request::builder()
                .uri("/")
                .header(HOST, host_256.as_str())
                .body(empty_http_body())?,
            StatusCode::BAD_REQUEST,
        ),
        (
            "embedded quote host",
            Request::builder()
                .uri("/")
                .header(HOST, "bad\"host.test")
                .body(empty_http_body())?,
            StatusCode::BAD_REQUEST,
        ),
        (
            "double-dot invalid host",
            Request::builder()
                .uri("/")
                .header(HOST, "bad..host")
                .body(empty_http_body())?,
            StatusCode::BAD_REQUEST,
        ),
        (
            "hostless HTTP/1.0",
            Request::builder()
                .version(Version::HTTP_10)
                .uri("/no-host")
                .body(empty_http_body())?,
            StatusCode::BAD_REQUEST,
        ),
        (
            "framing dot-segment traversal",
            framing_dot_req,
            StatusCode::BAD_REQUEST,
        ),
        (
            "413 payload too large",
            Request::builder()
                .method(Method::POST)
                .uri("/upload")
                .header(HOST, "known.example.test")
                .header(CONTENT_LENGTH, "1024")
                .body(empty_http_body())?,
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "414 URI too long",
            Request::builder()
                .uri(uri_414.as_str())
                .header(HOST, "known.example.test")
                .body(empty_http_body())?,
            StatusCode::URI_TOO_LONG,
        ),
        (
            "431 header fields too large",
            Request::builder()
                .uri("/")
                .header(HOST, "known.example.test")
                .header("x-big", header_431.as_str())
                .body(empty_http_body())?,
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        ),
    ];

    for (label, req, expected_status) in silent_cases {
        let resp = engine
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(peer)))
            .await;
        assert_eq!(resp.status(), expected_status, "wrong status for {label}");
        let _ = resp.into_body().collect().await?;
        let lines = take_access_lines();
        assert!(
            lines.is_empty(),
            "{label} must remain silent even with log-redirects #true, got: {lines:?}"
        );
    }

    assert_eq!(
        metrics_snapshot(engine.telemetry()),
        metrics_before,
        "421 logs and silent rejections must not change HTTP or security-block metrics"
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn ordering_acme_silence_ipv6_and_deny_unchanged_in_async_and_sync_responders() -> TestResult
{
    let _serial = lock_access_log().await;
    let tmp = TestDir::new("ordering-acme")?;
    let root = tmp.path.join("www");
    let webroot = tmp.path.join("acme-webroot");
    let challenge_dir = webroot.join(".well-known").join("acme-challenge");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&challenge_dir)?;
    fs::write(root.join("ok.txt"), b"serve-ok")?;
    let webroot_tok = challenge_dir.join("Tok_webroot-01");
    fs::write(
        &webroot_tok,
        b"Tok_webroot-01.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE\n",
    )?;
    #[cfg(unix)]
    {
        set_mode(&challenge_dir, 0o755)?;
        set_mode(&webroot_tok, 0o644)?;
    }

    let list_file = tmp.write_file("lists/edge.txt", b"203.0.113.5/32\n")?;
    let blocked = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let allowed = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token("redir.example.test", "tok-known", "known-proof".to_owned());
    acme.set_http01_token("serve.example.test", "tok-known", "known-proof".to_owned());
    acme.set_http01_token(
        "unmatched.example.test",
        "tok-unmatched",
        "unmatched-proof".to_owned(),
    );

    // Part A: Lists INACTIVE, log-redirects #true.
    let kdl_inactive = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    acme-webroot "{webroot}"
}}
site "redir.example.test" {{
    log-tag "redir-tag"
    root "{root}"
}}
site "serve.example.test" {{
    http "serve"
    log-tag "serve-tag"
    root "{root}"
}}
"#,
        webroot = kdl_path(&webroot),
        root = kdl_path(&root),
    );
    let (cfg_inact, _) = parse_kdl("inactive.kdl", &kdl_inactive)?;
    let engine = HttpEngine::from_config(&cfg_inact, Arc::clone(&acme), None, 8443)?;

    // 1. Built-in ACME memory + webroot GET/HEAD hits and ACME POST (matched AND unmatched host)
    //    are ALL silent in both async and sync responders when lists are inactive.
    for (method, host, path, expected) in [
        (
            Method::GET,
            "redir.example.test",
            "/.well-known/acme-challenge/tok-known",
            StatusCode::OK,
        ),
        (
            Method::HEAD,
            "redir.example.test",
            "/.well-known/acme-challenge/tok-known",
            StatusCode::OK,
        ),
        (
            Method::GET,
            "redir.example.test",
            "/.well-known/acme-challenge/Tok_webroot-01",
            StatusCode::OK,
        ),
        (
            Method::HEAD,
            "redir.example.test",
            "/.well-known/acme-challenge/Tok_webroot-01",
            StatusCode::OK,
        ),
        (
            Method::POST,
            "redir.example.test",
            "/.well-known/acme-challenge/tok-known",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::POST,
            "unmatched.example.test",
            "/.well-known/acme-challenge/tok-unmatched",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::GET,
            "unmatched.example.test",
            "/.well-known/acme-challenge/tok-unmatched",
            StatusCode::OK,
        ),
    ] {
        // Async responder
        let req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, host)
            .body(empty_http_body())?;
        let resp = engine
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(blocked)))
            .await;
        assert_eq!(
            resp.status(),
            expected,
            "async inactive {method} {host} {path}"
        );
        let _ = resp.into_body().collect().await?;
        assert!(
            take_access_lines().is_empty(),
            "async inactive ACME must be silent for {method} {host} {path}"
        );

        // Sync responder
        let req_sync = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, host)
            .body(empty_http_body())?;
        let resp_sync = engine.handle_redirect(&req_sync);
        assert_eq!(
            resp_sync.status(),
            expected,
            "sync inactive {method} {host} {path}"
        );
        let _ = resp_sync.into_body().collect().await?;
        assert!(
            take_access_lines().is_empty(),
            "sync inactive ACME must be silent for {method} {host} {path}"
        );
    }

    // 2. ACME miss falling through to 308 logs 1 tagged 308 record (async + sync).
    for is_async in [true, false] {
        let req = Request::builder()
            .uri("/.well-known/acme-challenge/missing-token")
            .header(HOST, "redir.example.test")
            .body(empty_http_body())?;
        let resp = if is_async {
            engine
                .handle_redirect_listener_request(req, &ctx_with_peer(Some(allowed)))
                .await
        } else {
            engine.handle_redirect(&req)
        };
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = resp.into_body().collect().await?;
        let line = take_single_line("ACME miss 308")?;
        assert!(
            line.contains(" status=308 ")
                && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"redir-tag\""),
            "line (async={is_async}): {line}"
        );
    }

    // 3. `http "serve"` site ACME GET keeps its existing logged 200 (scheme="http", no log_tag).
    let serve_acme = Request::builder()
        .uri("/.well-known/acme-challenge/tok-known")
        .header(HOST, "serve.example.test")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(serve_acme, &ctx_with_peer(Some(allowed)))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("http serve ACME")?;
    assert!(
        line.contains(" status=200 ") && line.ends_with(" redacted=true scheme=\"http\""),
        "serve ACME line: {line}"
    );

    // Part B: Lists ACTIVE, log-redirects #true.
    let kdl_active = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    acme-webroot "{webroot}"
    deny-list "{list}" label="edge"
}}
site "redir.example.test" {{
    log-tag "redir-tag"
    root "{root}"
}}
"#,
        webroot = kdl_path(&webroot),
        list = kdl_path(&list_file),
        root = kdl_path(&root),
    );
    let (cfg_act, _) = parse_kdl("active.kdl", &kdl_active)?;
    let engine_act = HttpEngine::from_config(&cfg_act, Arc::clone(&acme), None, 8443)?;

    // 4. With active lists: unmatched host on ACME POST and host-scoped memory-token GET gets
    //    exactly ONE logged 421 even from a listed/blocked peer, with ZERO security-block delta!
    let blocks_before = deny_list_blocks(engine_act.telemetry());
    let http_before = engine_act.telemetry().total_http_requests();
    for (method, path) in [
        (Method::POST, "/.well-known/acme-challenge/tok-unmatched"),
        (Method::GET, "/.well-known/acme-challenge/tok-unmatched"),
    ] {
        // Async (blocked peer)
        let req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, "unmatched.example.test")
            .body(empty_http_body())?;
        let resp = engine_act
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(blocked)))
            .await;
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
        let bytes = resp.into_body().collect().await?.to_bytes();
        let line = take_single_line("active async unmatched 421")?;
        assert!(
            line.contains(&format!(" status=421 bytes_sent={} ", bytes.len()))
                && !line.contains(" deny=")
                && line.ends_with(" redacted=true scheme=\"http\""),
            "line: {line}"
        );

        // Sync (peerless)
        let req_s = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, "unmatched.example.test")
            .body(empty_http_body())?;
        let resp_s = engine_act.handle_redirect(&req_s);
        assert_eq!(resp_s.status(), StatusCode::MISDIRECTED_REQUEST);
        let bytes_s = resp_s.into_body().collect().await?.to_bytes();
        let line_s = take_single_line("active sync unmatched 421")?;
        assert!(
            line_s.contains(&format!(" status=421 bytes_sent={} ", bytes_s.len()))
                && !line_s.contains(" deny=")
                && line_s.ends_with(" redacted=true scheme=\"http\""),
            "line: {line_s}"
        );
    }
    assert_eq!(deny_list_blocks(engine_act.telemetry()), blocks_before);
    assert_eq!(engine_act.telemetry().total_http_requests(), http_before);

    // 5. Known host with active lists:
    //    - ACME memory & webroot GET/HEAD from blocked peer -> silent 200 (async & sync).
    //    - ACME POST from allowed peer -> silent deferred 405.
    //    - ACME POST, token miss, and ordinary path from blocked peer (async) -> logged 403 once
    //      (+1 security block, +1 HTTP request).
    //    - ACME POST, token miss, and ordinary path from peerless sync caller -> logged
    //      unknown-client 403 once (+1 security block, +1 HTTP request).
    //    - ACME token miss from allowed peer -> logged tagged 308 once (0 metric delta).
    for method in [Method::GET, Method::HEAD] {
        for path in [
            "/.well-known/acme-challenge/tok-known",
            "/.well-known/acme-challenge/Tok_webroot-01",
        ] {
            let req = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(HOST, "redir.example.test")
                .body(empty_http_body())?;
            let resp = engine_act
                .handle_redirect_listener_request(req, &ctx_with_peer(Some(blocked)))
                .await;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "async active ACME hit {method} {path}"
            );
            let body = resp.into_body().collect().await?.to_bytes();
            assert_eq!(
                body.is_empty(),
                method == Method::HEAD,
                "async active ACME body length mismatch for {method} {path}"
            );
            assert_eq!(
                take_access_lines().len(),
                0,
                "async active ACME hit must be silent for {method} {path}"
            );

            let req_s = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(HOST, "redir.example.test")
                .body(empty_http_body())?;
            let resp_s = engine_act.handle_redirect(&req_s);
            assert_eq!(
                resp_s.status(),
                StatusCode::OK,
                "sync active ACME hit {method} {path}"
            );
            let body_s = resp_s.into_body().collect().await?.to_bytes();
            assert_eq!(
                body_s.is_empty(),
                method == Method::HEAD,
                "sync active ACME body length mismatch for {method} {path}"
            );
            assert_eq!(
                take_access_lines().len(),
                0,
                "sync active ACME hit must be silent for {method} {path}"
            );
        }
    }

    let req_post_ok = Request::builder()
        .method(Method::POST)
        .uri("/.well-known/acme-challenge/tok-known")
        .header(HOST, "redir.example.test")
        .body(empty_http_body())?;
    let resp_post_ok = engine_act
        .handle_redirect_listener_request(req_post_ok, &ctx_with_peer(Some(allowed)))
        .await;
    assert_eq!(resp_post_ok.status(), StatusCode::METHOD_NOT_ALLOWED);
    let _ = resp_post_ok.into_body().collect().await?;
    assert_eq!(take_access_lines().len(), 0);

    for (label, method, path) in [
        (
            "blocked ACME POST",
            Method::POST,
            "/.well-known/acme-challenge/tok-known",
        ),
        (
            "blocked ACME miss",
            Method::GET,
            "/.well-known/acme-challenge/missing-tok",
        ),
        ("blocked ordinary path", Method::GET, "/page"),
    ] {
        // Async responder with listed peer -> 403 deny-list:edge.
        let b_before = deny_list_blocks(engine_act.telemetry());
        let h_before = engine_act.telemetry().total_http_requests();
        let req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, "redir.example.test")
            .body(empty_http_body())?;
        let resp = engine_act
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(blocked)))
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "async {label}");
        let body = resp.into_body().collect().await?.to_bytes();
        let line = take_single_line(&format!("async {label}"))?;
        assert!(
            line.contains(&format!(" status=403 bytes_sent={} ", body.len()))
                && line.ends_with(" redacted=true deny=\"deny-list:edge\" scheme=\"http\""),
            "async {label} line: {line}"
        );
        assert_eq!(deny_list_blocks(engine_act.telemetry()), b_before + 1);
        assert_eq!(engine_act.telemetry().total_http_requests(), h_before + 1);

        // Sync peerless responder -> exactly one unknown-client 403.
        let b_sync_before = deny_list_blocks(engine_act.telemetry());
        let h_sync_before = engine_act.telemetry().total_http_requests();
        let req_sync = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "redir.example.test")
            .body(empty_http_body())?;
        let resp_sync = engine_act.handle_redirect(&req_sync);
        assert_eq!(resp_sync.status(), StatusCode::FORBIDDEN, "sync {label}");
        let body_sync = resp_sync.into_body().collect().await?.to_bytes();
        let line_sync = take_single_line(&format!("sync {label}"))?;
        assert!(
            line_sync.contains(&format!(" status=403 bytes_sent={} ", body_sync.len()))
                && line_sync.contains(" client_ip= peer_ip= ")
                && !line_sync.contains(" log_tag=")
                && line_sync
                    .ends_with(" redacted=true deny=\"deny-list-unknown-client\" scheme=\"http\""),
            "sync {label} line: {line_sync}"
        );
        assert_eq!(deny_list_blocks(engine_act.telemetry()), b_sync_before + 1);
        assert_eq!(
            engine_act.telemetry().total_http_requests(),
            h_sync_before + 1
        );
    }

    // Allowed peer on ACME miss and ordinary path -> logged tagged 308 with 0 metric delta.
    let snap_before_308 = metrics_snapshot(engine_act.telemetry());
    for path in ["/.well-known/acme-challenge/missing-tok", "/page"] {
        let req = Request::builder()
            .uri(path)
            .header(HOST, "redir.example.test")
            .body(empty_http_body())?;
        let resp = engine_act
            .handle_redirect_listener_request(req, &ctx_with_peer(Some(allowed)))
            .await;
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = resp.into_body().collect().await?;
        let line = take_single_line("allowed 308")?;
        assert!(
            line.contains(" status=308 bytes_sent=0 ")
                && !line.contains(" deny=")
                && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"redir-tag\""),
            "allowed 308 line: {line}"
        );
    }
    assert_eq!(metrics_snapshot(engine_act.telemetry()), snap_before_308);

    // 6. IPv6 `[::1]` pair:
    //    - Single-site router with NO active lists: `[::1]` gives 400 (silent).
    //    - Single-site router WITH active lists and allowed peer: `[::1]` gives 308 (logged).
    let single_no_list = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
}}
site "v6solo.example.test" {{
    log-tag "v6-tag"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg_v6_off, _) = parse_kdl("v6-nolist.kdl", &single_no_list)?;
    let eng_v6_off = HttpEngine::from_config(&cfg_v6_off, Arc::clone(&acme), None, 8443)?;
    let req_v6 = Request::builder()
        .uri("/v6")
        .header(HOST, "[::1]")
        .body(empty_http_body())?;
    let resp_v6 = eng_v6_off
        .handle_redirect_listener_request(req_v6, &ctx_with_peer(Some(allowed)))
        .await;
    assert_eq!(resp_v6.status(), StatusCode::BAD_REQUEST);
    let _ = resp_v6.into_body().collect().await?;
    assert!(
        take_access_lines().is_empty(),
        "[::1] with no lists must return silent 400"
    );

    let single_with_list = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    deny-list "{list}" label="edge"
}}
site "v6solo.example.test" {{
    log-tag "v6-tag"
    root "{root}"
}}
"#,
        list = kdl_path(&list_file),
        root = kdl_path(&root),
    );
    let (cfg_v6_on, _) = parse_kdl("v6-list.kdl", &single_with_list)?;
    let eng_v6_on = HttpEngine::from_config(&cfg_v6_on, Arc::clone(&acme), None, 8443)?;
    let req_v6_ok = Request::builder()
        .uri("/v6")
        .header(HOST, "[::1]")
        .body(empty_http_body())?;
    let resp_v6_ok = eng_v6_on
        .handle_redirect_listener_request(req_v6_ok, &ctx_with_peer(Some(allowed)))
        .await;
    assert_eq!(resp_v6_ok.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp_v6_ok
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("https://[::1]:8443/v6")
    );
    let _ = resp_v6_ok.into_body().collect().await?;
    let line = take_single_line("[::1] with active lists")?;
    assert!(
        line.contains(" host=\"::1\" ")
            && line.contains(" status=308 ")
            && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"v6-tag\""),
        "v6 308 line: {line}"
    );

    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn trusted_peer_missing_xff_ordinary_vs_deny_and_peerless_sync_apis() -> TestResult {
    let _serial = lock_access_log().await;
    let tmp = TestDir::new("missing-xff-peerless")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;
    let list = tmp.write_file("lists/edge.txt", b"203.0.113.5/32\n")?;
    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    // Trusted peer with missing XFF:
    // 1. Lists inactive -> 308 logs peer as client_ip.
    let kdl_inactive = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "redir.example.test" {{
    log-tag "acct-1"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg_inact, _) = parse_kdl("xff-inact.kdl", &kdl_inactive)?;
    let eng_inact =
        HttpEngine::from_config(&cfg_inact, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let req = Request::builder()
        .uri("/no-xff")
        .header(HOST, "redir.example.test")
        .body(empty_http_body())?;
    let resp = eng_inact
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(trusted_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("missing-XFF inactive")?;
    assert!(
        line.contains(" status=308 ")
            && line.contains(" client_ip=10.0.0.1 peer_ip=10.0.0.1 ")
            && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"acct-1\""),
        "missing-XFF inactive line: {line}"
    );

    // 2. Applicable active list -> unknown-client 403 logs empty client_ip and real peer_ip, once.
    let kdl_active = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #true
    deny-list "{list}" label="edge"
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "redir.example.test" {{
    log-tag "acct-1"
    root "{root}"
}}
"#,
        list = kdl_path(&list),
        root = kdl_path(&root),
    );
    let (cfg_act, _) = parse_kdl("xff-act.kdl", &kdl_active)?;
    let eng_act =
        HttpEngine::from_config(&cfg_act, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let req = Request::builder()
        .uri("/no-xff")
        .header(HOST, "redir.example.test")
        .body(empty_http_body())?;
    let resp = eng_act
        .handle_redirect_listener_request(req, &ctx_with_peer(Some(trusted_peer)))
        .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let _ = resp.into_body().collect().await?;
    let line = take_single_line("missing-XFF active deny")?;
    assert!(
        line.contains(" status=403 ")
            && line.contains(" client_ip= peer_ip=10.0.0.1 ")
            && line.ends_with(" redacted=true deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "missing-XFF active deny line: {line}"
    );

    // 3. Peerless sync APIs: `handle_redirect`, 5-arg `serve_https_redirect`, and 6-arg
    //    `serve_https_redirect_with_telemetry` (both ON and OFF, 308 and 421, collect and drop).
    let acme = Arc::new(AcmeChallengeStore::new());
    let router_on = CompiledRouter::compile(&cfg_inact, eng_inact.agent_keys())?;
    let tel = Arc::new(TelemetryRegistry::new());
    let tel_before = metrics_snapshot(&tel);
    let eng_inact_before = metrics_snapshot(eng_inact.telemetry());

    for api in [
        "handle_redirect",
        "serve_https_redirect",
        "serve_https_redirect_with_telemetry",
    ] {
        for (host, expected_status) in [
            ("redir.example.test", StatusCode::PERMANENT_REDIRECT),
            ("unknown.example.test", StatusCode::MISDIRECTED_REQUEST),
        ] {
            for collect_body in [true, false] {
                let label = format!(
                    "{api} ON {} {}",
                    expected_status.as_u16(),
                    if collect_body { "collect" } else { "drop" }
                );
                let req = Request::builder()
                    .uri("/sync")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let resp = match api {
                    "handle_redirect" => eng_inact.handle_redirect(&req),
                    "serve_https_redirect" => serve_https_redirect(
                        &req,
                        8443,
                        &cfg_inact.server.limits,
                        &router_on,
                        &acme,
                    ),
                    _ => serve_https_redirect_with_telemetry(
                        &req,
                        8443,
                        &cfg_inact.server.limits,
                        &router_on,
                        &acme,
                        &tel,
                    ),
                };
                assert_eq!(resp.status(), expected_status, "{label}");
                let collected_len = if collect_body {
                    Some(resp.into_body().collect().await?.to_bytes().len())
                } else {
                    drop(resp);
                    None
                };
                let line = take_single_line(&label)?;
                assert!(
                    line.contains(" client_ip= peer_ip= ") && !line.contains(" deny="),
                    "{label} line: {line}"
                );
                if expected_status == StatusCode::PERMANENT_REDIRECT {
                    assert!(
                        line.contains(" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true ")
                            && line.ends_with(" redacted=true scheme=\"http\" log_tag=\"acct-1\""),
                        "{label} line: {line}"
                    );
                } else if let Some(len) = collected_len {
                    assert!(len > 0, "{label}: 421 body must be non-empty");
                    assert!(
                        line.contains(&format!(
                            " status=421 bytes_sent={len} body_complete=true transport_delivery=\"confirmed\" completed=true "
                        )) && line.ends_with(" redacted=true scheme=\"http\""),
                        "{label} line: {line}"
                    );
                } else {
                    assert!(
                        line.contains("INFO http request interrupted ")
                            && line.contains(" status=421 bytes_sent=0 body_complete=false transport_delivery=\"failed\" completed=false ")
                            && line.ends_with(" redacted=true scheme=\"http\""),
                        "{label} line: {line}"
                    );
                }
            }
        }
    }
    assert_eq!(metrics_snapshot(&tel), tel_before);
    assert_eq!(metrics_snapshot(eng_inact.telemetry()), eng_inact_before);

    // Peerless sync APIs with log-redirects #false: 0 records and 0 metric delta for all three
    // public entry points across 308 and 421, collect and drop.
    let kdl_off = kdl_inactive.replace("log-redirects #true", "log-redirects #false");
    let (cfg_off, _) = parse_kdl("xff-off.kdl", &kdl_off)?;
    let eng_off = HttpEngine::from_config(&cfg_off, Arc::clone(&acme), None, 8443)?;
    let router_off = CompiledRouter::compile(&cfg_off, eng_off.agent_keys())?;
    let tel_off = Arc::new(TelemetryRegistry::new());
    let tel_off_before = metrics_snapshot(&tel_off);
    let eng_off_before = metrics_snapshot(eng_off.telemetry());
    for api in [
        "handle_redirect",
        "serve_https_redirect",
        "serve_https_redirect_with_telemetry",
    ] {
        for (host, expected_status) in [
            ("redir.example.test", StatusCode::PERMANENT_REDIRECT),
            ("unknown.example.test", StatusCode::MISDIRECTED_REQUEST),
        ] {
            for collect_body in [true, false] {
                let label = format!(
                    "{api} OFF {} {}",
                    expected_status.as_u16(),
                    if collect_body { "collect" } else { "drop" }
                );
                let req = Request::builder()
                    .uri("/sync-off")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let resp = match api {
                    "handle_redirect" => eng_off.handle_redirect(&req),
                    "serve_https_redirect" => {
                        serve_https_redirect(&req, 8443, &cfg_off.server.limits, &router_off, &acme)
                    }
                    _ => serve_https_redirect_with_telemetry(
                        &req,
                        8443,
                        &cfg_off.server.limits,
                        &router_off,
                        &acme,
                        &tel_off,
                    ),
                };
                assert_eq!(resp.status(), expected_status, "{label}");
                if collect_body {
                    let _ = resp.into_body().collect().await?;
                } else {
                    drop(resp);
                }
                assert_eq!(
                    take_access_lines().len(),
                    0,
                    "{label} must emit 0 access records"
                );
            }
        }
    }
    assert_eq!(metrics_snapshot(&tel_off), tel_off_before);
    assert_eq!(metrics_snapshot(eng_off.telemetry()), eng_off_before);

    Ok(())
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn h1_and_h2c_pending_reload_snapshot_and_failed_flush_metrics() -> TestResult {
    let _serial = lock_access_log().await;
    let tmp = TestDir::new("h1-h2c-gated")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;

    let make_kdl = |log_redirects: bool, redact: bool, trust_proxy: bool, tag: &str| -> String {
        let proxy_line = if trust_proxy {
            r#"trusted-proxies "10.0.0.1/32""#
        } else {
            ""
        };
        let lr = if log_redirects { "#true" } else { "#false" };
        let rd = if redact { "#true" } else { "#false" };
        format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects {lr}
    limits {{
        {proxy_line}
    }}
    telemetry {{
        redact-logs {rd}
    }}
}}
site "redir.example.test" {{
    log-tag "{tag}"
    root "{root}"
}}
site "serve.example.test" {{
    http "serve"
    log-tag "serve-h2c-tag"
    root "{root}"
}}
"#,
            root = kdl_path(&root),
        )
    };

    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token(
        "redir.example.test",
        "warmup-tok",
        "warmup-proof".to_owned(),
    );

    let peer: SocketAddr = "10.0.0.1:41000".parse()?;
    let local: SocketAddr = "127.0.0.1:80".parse()?;

    // Run the pending-reload + off->on->off test on BOTH H1 keep-alive AND cleartext h2c!
    for is_h2 in [false, true] {
        let (cfg_a, _) = parse_kdl("a.kdl", &make_kdl(true, true, true, "old-tag"))?;
        let (cfg_b, _) = parse_kdl("b.kdl", &make_kdl(true, false, false, "new-tag"))?;
        let (cfg_off, _) = parse_kdl("off.kdl", &make_kdl(false, false, false, "new-tag"))?;
        let engine = Arc::new(HttpEngine::from_config(
            &cfg_a,
            Arc::clone(&acme),
            None,
            8443,
        )?);
        let metrics_before = metrics_snapshot(engine.telemetry());

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let gate = Arc::new(FlushGateState::default());
        let gated_io = GatedFlushIo {
            inner: server_io,
            state: Arc::clone(&gate),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv_engine = Arc::clone(&engine);
        let srv_task = tokio::spawn(async move {
            srv_engine
                .serve_hyper_connection(gated_io, peer, local, false, true, None, shutdown_rx)
                .await;
        });

        let expected_proto = if is_h2 { "h2" } else { "h1" };
        let expected_delivery = if is_h2 {
            "unconfirmed_multiplexed"
        } else {
            "confirmed"
        };

        if is_h2 {
            let (mut sender, conn) =
                h2_client::handshake(TokioExecutor::new(), TokioIo::new(client_io)).await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            // Warm-up silent ACME GET so H2 SETTINGS/ACK frames settle before arming flush gate.
            let warm = sender
                .send_request(
                    Request::builder()
                        .uri("http://redir.example.test/.well-known/acme-challenge/warmup-tok")
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(warm.status(), StatusCode::OK);
            let _ = warm.into_body().collect().await?;
            assert_eq!(take_access_lines().len(), 0);

            // Arm flush pause before Request 1 on h2c.
            gate.arm_pause();
            let paused_fut = gate.paused.notified();
            let req1 = Request::builder()
                .uri("http://REDIR.EXAMPLE.TEST/docs?token=secret1")
                .header("x-forwarded-for", "198.51.100.9")
                .body(Empty::<Bytes>::new())?;
            let resp1_fut = sender.send_request(req1);
            tokio::pin!(resp1_fut);

            tokio::time::timeout(Duration::from_secs(3), paused_fut).await?;
            assert!(
                take_access_lines().is_empty(),
                "pending h2c 308 must not emit before flush"
            );

            // Reload while Request 1 is pending!
            engine.reload(&cfg_b)?;
            gate.release_pause();

            let resp1 = tokio::time::timeout(Duration::from_secs(3), resp1_fut).await??;
            assert_eq!(resp1.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp1.into_body().collect().await?;
            let line1 = wait_single_line("h2c flushed after reload").await?;
            assert!(
                line1.contains(&format!(" proto=\"{expected_proto}\" "))
                    && line1.contains(" target=\"/docs?token=[REDACTED]\" ")
                    && line1.contains(&format!(" transport_delivery=\"{expected_delivery}\" "))
                    && line1.contains(" client_ip=198.51.100.9 peer_ip=10.0.0.1 ")
                    && line1.ends_with(" redacted=true scheme=\"http\" log_tag=\"old-tag\""),
                "h2c flushed-after-reload record must preserve old router snapshot: {line1}"
            );

            // Request 2 on the SAME open h2c connection uses the NEW router snapshot.
            let req2 = Request::builder()
                .uri("http://redir.example.test/docs?token=secret2")
                .header("x-forwarded-for", "198.51.100.9")
                .body(Empty::<Bytes>::new())?;
            let resp2 = sender.send_request(req2).await?;
            assert_eq!(resp2.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp2.into_body().collect().await?;
            let line2 = wait_single_line("h2c next request").await?;
            assert!(
                line2.contains(" proto=\"h2\" ")
                    && line2.contains(" target=\"/docs?token=secret2\" ")
                    && line2.contains(" client_ip=10.0.0.1 peer_ip=10.0.0.1 ")
                    && line2.ends_with(" redacted=false scheme=\"http\" log_tag=\"new-tag\""),
                "h2c next request must use new router snapshot: {line2}"
            );

            // h2c for an `http "serve"` site never enters serve mode -> logged 308 with serve site's tag!
            let req_serve = Request::builder()
                .uri("http://serve.example.test/from-h2c")
                .body(Empty::<Bytes>::new())?;
            let resp_serve = sender.send_request(req_serve).await?;
            assert_eq!(resp_serve.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp_serve.into_body().collect().await?;
            let line_s = wait_single_line("h2c serve-site redirect").await?;
            assert!(
                line_s.contains(" proto=\"h2\" ")
                    && line_s.contains(" status=308 bytes_sent=0 ")
                    && line_s.contains(" transport_delivery=\"unconfirmed_multiplexed\" ")
                    && line_s.ends_with(" scheme=\"http\" log_tag=\"serve-h2c-tag\""),
                "h2c redirect for http \"serve\" site line: {line_s}"
            );

            // Toggle OFF on the SAME open h2c connection -> silent.
            engine.reload(&cfg_off)?;
            let req3 = Request::builder()
                .uri("http://redir.example.test/off")
                .body(Empty::<Bytes>::new())?;
            let resp3 = sender.send_request(req3).await?;
            assert_eq!(resp3.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp3.into_body().collect().await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(take_access_lines().len(), 0);

            drop(sender);
            conn_task.abort();
        } else {
            let (mut sender, conn) = h1_client::handshake(TokioIo::new(client_io)).await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            // Arm flush pause before Request 1.
            gate.arm_pause();
            let paused_fut = gate.paused.notified();
            let req1 = Request::builder()
                .uri("/docs?token=secret1")
                .header(HOST, "REDIR.EXAMPLE.TEST")
                .header("x-forwarded-for", "198.51.100.9")
                .body(Empty::<Bytes>::new())?;
            let resp1_fut = sender.send_request(req1);
            tokio::pin!(resp1_fut);

            // Wait until the server has written Request 1 and paused in poll_flush.
            tokio::time::timeout(Duration::from_secs(3), paused_fut).await?;
            assert!(
                take_access_lines().is_empty(),
                "pending H1 308 must not emit before flush"
            );

            // Reload while Request 1 is still pending!
            engine.reload(&cfg_b)?;
            gate.release_pause();

            let resp1 = tokio::time::timeout(Duration::from_secs(3), resp1_fut).await??;
            assert_eq!(resp1.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp1.into_body().collect().await?;
            let line1 = wait_single_line("H1 flushed after reload").await?;
            assert!(
                line1.contains(&format!(" proto=\"{expected_proto}\" "))
                    && line1.contains(" target=\"/docs?token=[REDACTED]\" ")
                    && line1.contains(&format!(" transport_delivery=\"{expected_delivery}\" "))
                    && line1.contains(" client_ip=198.51.100.9 peer_ip=10.0.0.1 ")
                    && line1.ends_with(" redacted=true scheme=\"http\" log_tag=\"old-tag\""),
                "H1 flushed-after-reload record must preserve old router snapshot: {line1}"
            );

            // Request 2 on the SAME open H1 keep-alive connection uses the NEW router snapshot.
            let req2 = Request::builder()
                .uri("/docs?token=secret2")
                .header(HOST, "redir.example.test")
                .header("x-forwarded-for", "198.51.100.9")
                .body(Empty::<Bytes>::new())?;
            let resp2 = sender.send_request(req2).await?;
            assert_eq!(resp2.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp2.into_body().collect().await?;
            let line2 = wait_single_line("H1 next request").await?;
            assert!(
                line2.contains(" target=\"/docs?token=secret2\" ")
                    && line2.contains(" client_ip=10.0.0.1 peer_ip=10.0.0.1 ")
                    && line2.ends_with(" redacted=false scheme=\"http\" log_tag=\"new-tag\""),
                "H1 next request must use new router snapshot: {line2}"
            );

            // Toggle OFF on the SAME open H1 connection -> silent.
            engine.reload(&cfg_off)?;
            let req3 = Request::builder()
                .uri("/off")
                .header(HOST, "redir.example.test")
                .body(Empty::<Bytes>::new())?;
            let resp3 = sender.send_request(req3).await?;
            assert_eq!(resp3.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp3.into_body().collect().await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(take_access_lines().len(), 0);

            // Toggle ON again on the SAME open H1 connection -> logged.
            engine.reload(&cfg_b)?;
            let req4 = Request::builder()
                .uri("/on-again")
                .header(HOST, "redir.example.test")
                .body(Empty::<Bytes>::new())?;
            let resp4 = sender.send_request(req4).await?;
            assert_eq!(resp4.status(), StatusCode::PERMANENT_REDIRECT);
            let _ = resp4.into_body().collect().await?;
            let _ = wait_single_line("H1 back on").await?;

            drop(sender);
            conn_task.abort();
        }

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
        assert_eq!(
            metrics_snapshot(engine.telemetry()),
            metrics_before,
            "H1/h2c redirect logging must not alter any HTTP or security-block metric"
        );
    }

    // Pending transport failure on flush: BOTH 421 (exact full body byte count retained,
    // body_complete=true, completed=false) AND 308 (bytes_sent=0, body_complete=true,
    // completed=false), ZERO metrics!
    for (host, expected_status, expect_nonzero_bytes) in [
        ("unknown.example.test", 421_u16, true),
        ("redir.example.test", 308_u16, false),
    ] {
        let (cfg_fail, _) = parse_kdl("fail.kdl", &make_kdl(true, true, false, "fail-tag"))?;
        let engine = Arc::new(HttpEngine::from_config(
            &cfg_fail,
            Arc::clone(&acme),
            None,
            8443,
        )?);
        let metrics_before = metrics_snapshot(engine.telemetry());

        // Use the control response body length as the expected `bytes_sent` value for the failed-flush record.
        let control_req = Request::builder()
            .uri("/fail-flush")
            .header(HOST, host)
            .body(empty_http_body())?;
        let control_resp = engine
            .handle_redirect_listener_request(control_req, &ctx_with_peer(Some(peer.ip())))
            .await;
        assert_eq!(control_resp.status().as_u16(), expected_status);
        let expected_bytes =
            u64::try_from(control_resp.into_body().collect().await?.to_bytes().len())?;
        if expect_nonzero_bytes {
            assert!(
                expected_bytes > 0,
                "control {expected_status} fixture for {host} must have non-empty body"
            );
        } else {
            assert_eq!(expected_bytes, 0);
        }
        let control_line = take_single_line("failed-flush control")?;
        assert!(
            control_line.contains(&format!(
                " status={expected_status} bytes_sent={expected_bytes} "
            )),
            "unexpected control line for {host}: {control_line}"
        );

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let gate = Arc::new(FlushGateState::default());
        gate.arm_fail();
        let gated_io = GatedFlushIo {
            inner: server_io,
            state: Arc::clone(&gate),
        };
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv_engine = Arc::clone(&engine);
        let srv_task = tokio::spawn(async move {
            srv_engine
                .serve_hyper_connection(gated_io, peer, local, false, true, None, shutdown_rx)
                .await;
        });

        let (mut sender, conn) = h1_client::handshake(TokioIo::new(client_io)).await?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .uri("/fail-flush")
            .header(HOST, host)
            .body(Empty::<Bytes>::new())?;
        let _ = sender.send_request(req).await;

        let line = wait_single_line("failed flush").await?;
        assert!(
            line.contains("INFO http request interrupted ")
                && line.contains(&format!(" status={expected_status} "))
                && line
                    .contains(" body_complete=true transport_delivery=\"failed\" completed=false "),
            "failed flush line for {host}: {line}"
        );
        let bytes_sent: u64 = line
            .split(" bytes_sent=")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .ok_or("missing bytes_sent")?
            .parse()?;
        assert_eq!(
            bytes_sent, expected_bytes,
            "failed flush after body yield must retain exact full body byte count for {host}: {line}"
        );

        drop(sender);
        conn_task.abort();
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv_task).await;
        assert_eq!(
            metrics_snapshot(engine.telemetry()),
            metrics_before,
            "failed-flush redirect/421 record must not alter HTTP or security-block metrics"
        );
    }

    Ok(())
}
