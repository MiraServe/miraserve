//! Integration tests for 0.1.14 phase A:
//! - Access-log tail compatibility (`deny`, `detect`, `rate-limit:site|route`, `preset:<rule-id>`)
//!   with non-empty referer values and precedence rules;
//! - `site.security-mode` (`on`, `detect`, `off`) across cached, uncached, internal-destination,
//!   `try-files`, and FastCGI `PATH_INFO` paths;
//! - Security event log emission for all phase A event kinds and Prometheus metrics.

mod common;

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::Bytes;
use http::header::{AUTHORIZATION, HOST, REFERER, USER_AGENT};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use miraserve_config::parse_kdl;
use miraserve_fastcgi::protocol::{
    EndRequestBody, RecordType, read_record, write_record, write_stream_records,
};
use miraserve_http::{HttpEngine, RequestContext, TlsConnectionInfo, empty_http_body};
use miraserve_telemetry::{
    SecurityEventAction, SecurityEventKind, SecurityLogHandle, SecurityLogTarget,
    SecurityLogWriteOutcome, TelemetryRegistry,
};
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tracing::subscriber::with_default;

use common::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NON_EMPTY_REFERER: &str = "https://ref.example/origin?page=2&token=secret";
const EXPECTED_REDACTED_REFERER: &str = "https://ref.example/origin?page=2&token=[REDACTED]";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> io::Result<Self> {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "miraserve-sec0114-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn write_file(&self, rel: &str, data: &[u8]) -> io::Result<PathBuf> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, data)?;
        Ok(full)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Default)]
struct LineBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LineBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut guard) = self.0.lock() {
            guard.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl LineBuffer {
    fn take_lines(&self) -> Vec<String> {
        let raw = self
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        String::from_utf8_lossy(&raw)
            .lines()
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

#[derive(Clone, Default)]
struct MemorySecuritySink {
    lines: Arc<Mutex<Vec<String>>>,
}

impl MemorySecuritySink {
    fn take_json(&self) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        let raw = self
            .lines
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        let mut out = Vec::with_capacity(raw.len());
        for line in raw {
            out.push(serde_json::from_str(&line)?);
        }
        Ok(out)
    }
}

struct MemorySecurityTarget {
    lines: Arc<Mutex<Vec<String>>>,
}

impl SecurityLogTarget for MemorySecurityTarget {
    fn write_record(&mut self, line: &[u8]) -> SecurityLogWriteOutcome {
        let text = String::from_utf8_lossy(line).into_owned();
        if let Ok(mut guard) = self.lines.lock() {
            guard.push(text);
        }
        SecurityLogWriteOutcome::Written
    }
}

fn start_memory_security_log() -> io::Result<(Arc<SecurityLogHandle>, MemorySecuritySink)> {
    let sink = MemorySecuritySink::default();
    let target = MemorySecurityTarget {
        lines: Arc::clone(&sink.lines),
    };
    let handle = SecurityLogHandle::start(Box::new(target), None)?;
    Ok((Arc::new(handle), sink))
}

fn https_ctx(peer: IpAddr, sni: Option<&str>) -> RequestContext {
    RequestContext {
        client_ip: Some(peer),
        remote_port: Some(50_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: sni.map(|name| TlsConnectionInfo {
            sni: Some(Arc::from(name)),
            is_tls13: true,
            ..TlsConnectionInfo::default()
        }),
    }
}

fn http_ctx(peer: IpAddr) -> RequestContext {
    RequestContext {
        client_ip: Some(peer),
        remote_port: Some(50_001),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8080,
        is_https: false,
        tls: None,
    }
}

fn build_engine(
    kdl: &str,
    sec_log: Option<Arc<SecurityLogHandle>>,
) -> Result<HttpEngine, Box<dyn std::error::Error>> {
    let (cfg, _report) = parse_kdl("test.kdl", kdl)?;
    let mut engine =
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    if let Some(handle) = sec_log {
        engine.set_security_log(handle)?;
    }
    Ok(engine)
}

async fn send_req(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
    buf: &LineBuffer,
) -> Result<(StatusCode, HeaderMap, Bytes, Vec<String>), Box<dyn std::error::Error>> {
    let sub = access_subscriber(buf);
    let resp = {
        let _guard = tracing::subscriber::set_default(sub);
        engine.handle_request(req, ctx).await
    };
    let status = resp.status();
    let headers = resp.headers().clone();
    let sub2 = access_subscriber(buf);
    let body = {
        let _guard = tracing::subscriber::set_default(sub2);
        resp.into_body().collect().await?.to_bytes()
    };
    let lines: Vec<String> = buf
        .take_lines()
        .into_iter()
        .filter(|l| l.contains("http request ") && l.contains("request_id="))
        .collect();
    Ok((status, headers, body, lines))
}

fn extract_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let quoted_prefix = format!(" {key}=\"");
    if let Some((_, rest)) = line.split_once(&quoted_prefix) {
        return rest.split('"').next();
    }
    let bare_prefix = format!(" {key}=");
    if let Some((_, rest)) = line.split_once(&bare_prefix) {
        return rest.split(' ').next();
    }
    None
}

fn security_event_count_from_prom(
    telemetry: &TelemetryRegistry,
    kind: SecurityEventKind,
    action: SecurityEventAction,
) -> Option<u64> {
    let prefix = format!(
        "miraserve_security_events_total{{kind=\"{}\",action=\"{}\"}} ",
        kind.as_str(),
        action.as_str()
    );
    telemetry
        .render_prometheus()
        .lines()
        .find_map(|line| line.strip_prefix(&prefix)?.trim().parse::<u64>().ok())
}

fn security_blocks_snapshot(telemetry: &TelemetryRegistry) -> Vec<String> {
    telemetry
        .render_prometheus()
        .lines()
        .filter(|l| l.starts_with("miraserve_security_blocks_total{"))
        .map(str::to_owned)
        .collect()
}

fn make_users_file(dir: &TempDir) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let hash = bcrypt::hash("correct-pass", 4)?;
    Ok(dir.write_file("auth/users.htpasswd", format!("alice:{hash}\n").as_bytes())?)
}

fn basic_auth_header(user: &str, pass: &str) -> String {
    let raw = format!("{user}:{pass}");
    let enc = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    format!("Basic {enc}")
}

fn write_test_docroot(dir: &TempDir) -> io::Result<PathBuf> {
    let root = dir.path.join("www");
    fs::create_dir_all(root.join("wp-content/uploads"))?;
    fs::write(root.join("index.html"), b"home-ok\n")?;
    fs::write(root.join("readme.html"), b"readme-content\n")?;
    fs::write(root.join("xmlrpc.php"), b"xmlrpc-content\n")?;
    fs::write(root.join("wp-login.php"), b"login-content\n")?;
    fs::write(
        root.join("wp-content/uploads/wp-login.php"),
        b"uploads-login\n",
    )?;
    fs::write(root.join("continued.html"), b"continued-ok\n")?;
    fs::write(root.join("blocked.txt"), b"blocked-content\n")?;
    fs::write(root.join("app.php"), b"<?php echo 'ok';")?;
    fs::write(
        root.join("guide.html"),
        b"<html><body><h1>Guide HTML</h1></body></html>\n",
    )?;
    fs::write(root.join("guide.md"), b"# Authored Guide Markdown\n")?;
    Ok(root)
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn preset_deny_label_opt_in_and_non_empty_referer_access_lines() -> TestResult {
    let dir = TempDir::new("preset-optin")?;
    let root = write_test_docroot(&dir)?;
    let root_kdl = kdl_path(&root);

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "default-wp.test" {{
    preset "wordpress-hardened"
    log-tag "tag-def"
    root "{root_kdl}"
}}
site "explicit-on.test" {{
    preset "wordpress-hardened"
    security-mode "on"
    log-tag "tag-on"
    root "{root_kdl}"
}}
site "detect-wp.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    log-tag "tag-det"
    root "{root_kdl}"
}}
site "off-wp.test" {{
    preset "wordpress-hardened"
    security-mode "off"
    log-tag "tag-off"
    root "{root_kdl}"
}}
"#
    );

    let peer: IpAddr = "198.51.100.10".parse()?;
    let buf = LineBuffer::default();

    // A. Without --security-log:
    let engine_plain = build_engine(&kdl, None)?;

    // 1. Default omitted security-mode without --security-log: NO deny= label on preset block.
    let req = Request::builder()
        .uri("/xmlrpc.php")
        .header(HOST, "default-wp.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine_plain,
        req,
        &https_ctx(peer, Some("default-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let line = lines.first().ok_or("missing access line")?;
    assert_eq!(
        extract_field(line, "referer"),
        Some(EXPECTED_REDACTED_REFERER)
    );
    assert!(
        !line.contains(" deny="),
        "default preset must omit deny=: {line}"
    );
    assert!(
        !line.contains(" detect="),
        "default preset must omit detect=: {line}"
    );
    assert!(
        line.ends_with(" redacted=true log_tag=\"tag-def\""),
        "unexpected tail: {line}"
    );

    // 2. Explicit `security-mode "on"` without --security-log: emits `deny="preset:WP_BLOCK_XMLRPC"`.
    let req = Request::builder()
        .uri("/xmlrpc.php")
        .header(HOST, "explicit-on.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine_plain,
        req,
        &https_ctx(peer, Some("explicit-on.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let line = lines.first().ok_or("missing access line")?;
    assert_eq!(
        extract_field(line, "referer"),
        Some(EXPECTED_REDACTED_REFERER)
    );
    assert!(
        line.ends_with(" redacted=true deny=\"preset:WP_BLOCK_XMLRPC\" log_tag=\"tag-on\""),
        "explicit security-mode on must emit preset deny label: {line}"
    );
    assert!(!line.contains(" detect="));

    // 3. `security-mode "detect"` without --security-log: `/readme.html` serves 200 with
    //    `detect="preset:WP_BLOCK_SENSITIVE_FILES"`.
    let req = Request::builder()
        .uri("/readme.html")
        .header(HOST, "detect-wp.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, body, lines) = send_req(
        &engine_plain,
        req,
        &https_ctx(peer, Some("detect-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"readme-content\n");
    let line = lines.first().ok_or("missing access line")?;
    assert_eq!(
        extract_field(line, "referer"),
        Some(EXPECTED_REDACTED_REFERER)
    );
    assert!(
        line.ends_with(
            " redacted=true detect=\"preset:WP_BLOCK_SENSITIVE_FILES\" log_tag=\"tag-det\""
        ),
        "detect mode must emit detect in deny slot: {line}"
    );
    assert!(!line.contains(" deny="));

    // 4. `security-mode "off"` without --security-log: `/readme.html` serves 200 with neither deny nor detect.
    let req = Request::builder()
        .uri("/readme.html")
        .header(HOST, "off-wp.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine_plain,
        req,
        &https_ctx(peer, Some("off-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let line = lines.first().ok_or("missing access line")?;
    assert!(!line.contains(" deny="));
    assert!(!line.contains(" detect="));
    assert!(line.ends_with(" redacted=true log_tag=\"tag-off\""));

    // Without --security-log, both new metric families are absent from Prometheus output.
    let plain_prom = engine_plain.telemetry().render_prometheus();
    assert!(!plain_prom.contains("miraserve_security_events_total"));
    assert!(!plain_prom.contains("miraserve_security_log_dropped_total"));
    assert_eq!(
        security_event_count_from_prom(
            engine_plain.telemetry(),
            SecurityEventKind::Preset,
            SecurityEventAction::Blocked,
        ),
        None
    );

    // B. With --security-log attached: omitted security-mode NOW emits `deny="preset:WP_BLOCK_XMLRPC"`
    //    AND emits JSON security events.
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine_logged = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;

    let req = Request::builder()
        .uri("/xmlrpc.php?token=secret")
        .header(HOST, "default-wp.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine_logged,
        req,
        &https_ctx(peer, Some("default-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let access_line = lines.first().ok_or("missing access line")?;
    let access_req_id = extract_field(access_line, "request_id").ok_or("missing request_id")?;
    assert_eq!(access_req_id.len(), 26);
    assert!(
        access_line.ends_with(" redacted=true deny=\"preset:WP_BLOCK_XMLRPC\" log_tag=\"tag-def\""),
        "omitted security-mode with --security-log must emit preset deny label: {access_line}"
    );

    // Detect mode with security log emits `detected` event with would-have-answered status 404.
    let req = Request::builder()
        .uri("/readme.html")
        .header(HOST, "detect-wp.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine_logged,
        req,
        &https_ctx(peer, Some("detect-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let det_req_id = extract_field(lines.first().ok_or("missing line")?, "request_id")
        .ok_or("missing req id")?;

    // Off mode with security log emits NO event.
    let req = Request::builder()
        .uri("/readme.html")
        .header(HOST, "off-wp.test")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine_logged,
        req,
        &https_ctx(peer, Some("off-wp.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(events.len(), 2, "expected 2 preset events, got {events:?}");

    let ev0 = events.first().ok_or("missing event 0")?;
    assert_eq!(
        ev0.get("request_id").and_then(|v| v.as_str()),
        Some(access_req_id)
    );
    assert_eq!(ev0.get("kind").and_then(|v| v.as_str()), Some("preset"));
    assert_eq!(ev0.get("action").and_then(|v| v.as_str()), Some("blocked"));
    assert_eq!(
        ev0.get("rule").and_then(|v| v.as_str()),
        Some("preset:WP_BLOCK_XMLRPC")
    );
    assert_eq!(ev0.get("variable").and_then(|v| v.as_str()), Some("path"));
    assert_eq!(
        ev0.get("site").and_then(|v| v.as_str()),
        Some("default-wp.test")
    );
    assert_eq!(ev0.get("log_tag").and_then(|v| v.as_str()), Some("tag-def"));
    assert_eq!(
        ev0.get("path").and_then(|v| v.as_str()),
        Some("/xmlrpc.php?token=[REDACTED]")
    );
    assert_eq!(
        ev0.get("status").and_then(serde_json::Value::as_u64),
        Some(403)
    );

    let ev1 = events.get(1).ok_or("missing event 1")?;
    assert_eq!(
        ev1.get("request_id").and_then(|v| v.as_str()),
        Some(det_req_id)
    );
    assert_eq!(ev1.get("kind").and_then(|v| v.as_str()), Some("preset"));
    assert_eq!(ev1.get("action").and_then(|v| v.as_str()), Some("detected"));
    assert_eq!(
        ev1.get("rule").and_then(|v| v.as_str()),
        Some("preset:WP_BLOCK_SENSITIVE_FILES")
    );
    assert_eq!(
        ev1.get("status").and_then(serde_json::Value::as_u64),
        Some(404)
    );

    assert_eq!(
        security_event_count_from_prom(
            engine_logged.telemetry(),
            SecurityEventKind::Preset,
            SecurityEventAction::Blocked,
        ),
        Some(1)
    );
    assert_eq!(
        security_event_count_from_prom(
            engine_logged.telemetry(),
            SecurityEventKind::Preset,
            SecurityEventAction::Detected,
        ),
        Some(1)
    );
    // `miraserve_security_blocks_total` is unchanged for the same workload.
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn gcra_rate_limit_deny_labels_and_other_429s_unchanged() -> TestResult {
    let dir = TempDir::new("rl-429s")?;
    let root = write_test_docroot(&dir)?;
    let users = make_users_file(&dir)?;

    // Upstream server that always answers 429 Too Many Requests.
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = up_listener.local_addr()?;
    let up_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = up_listener.accept().await {
            let mut req_buf = [0_u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 8\r\nRetry-After: 9\r\nConnection: close\r\n\r\nup-limit",
                )
                .await;
        }
    });

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "site-rl.test" {{
    root "{root}"
    rate-limit requests=1 per="1m" burst=1
}}
site "route-rl.test" {{
    root "{root}"
    route "/api/*" {{
        rate-limit requests=1 per="1m" burst=1 key="header:X-Api-Key"
        respond 404
    }}
}}
site "wp-login.test" {{
    preset "wordpress-hardened"
    root "{root}"
}}
site "auth-lock.test" {{
    root "{root}"
    basic-auth "{users}" realm="Admin"
}}
site "bot-throttle.test" {{
    root "{root}"
    bot-auth {{
        verify-rfc9421 #true
        on-unverified-ai-ua "throttle"
    }}
}}
site "upstream-429.test" {{
    root "{root}"
    route "/up/*" {{
        reverse-proxy {{
            upstream "http://{up_addr}"
        }}
    }}
}}
"#,
        root = kdl_path(&root),
        users = kdl_path(&users),
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.20".parse()?;

    // 1. Site GCRA 429 -> deny="rate-limit:site" + rate-limit event with client-ip.
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "site-rl.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(peer, Some("site-rl.test")), &buf).await?;
        assert_eq!(status, expected);
        let line = lines.first().ok_or("missing line")?;
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(extract_field(line, "deny"), Some("rate-limit:site"));
            assert!(!line.contains(" detect="));
        } else {
            assert!(!line.contains(" deny="));
        }
    }

    // 2. Route GCRA 429 with header key -> deny="rate-limit:route" + variable="header:x-api-key".
    for expected in [StatusCode::NOT_FOUND, StatusCode::TOO_MANY_REQUESTS] {
        let req = Request::builder()
            .uri("/api/items")
            .header(HOST, "route-rl.test")
            .header("x-api-key", "k-123")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(peer, Some("route-rl.test")), &buf).await?;
        assert_eq!(status, expected);
        let line = lines.first().ok_or("missing line")?;
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(extract_field(line, "deny"), Some("rate-limit:route"));
        }
    }

    // Drain the 2 GCRA events before testing non-GCRA 429s.
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let gcra_events = sec_sink.take_json()?;
    assert_eq!(gcra_events.len(), 2);
    assert_eq!(
        gcra_events
            .first()
            .and_then(|v| v.get("rule"))
            .and_then(|v| v.as_str()),
        Some("rate-limit:site")
    );
    assert_eq!(
        gcra_events
            .first()
            .and_then(|v| v.get("variable"))
            .and_then(|v| v.as_str()),
        Some("client-ip")
    );
    assert_eq!(
        gcra_events
            .get(1)
            .and_then(|v| v.get("rule"))
            .and_then(|v| v.as_str()),
        Some("rate-limit:route")
    );
    assert_eq!(
        gcra_events
            .get(1)
            .and_then(|v| v.get("variable"))
            .and_then(|v| v.as_str()),
        Some("header:x-api-key")
    );

    // 3. Preset wp-login.php throttle 429 -> NO deny= and NO security event.
    let mut saw_wp_429 = false;
    for _ in 0..12 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/wp-login.php")
            .header(HOST, "wp-login.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(peer, Some("wp-login.test")), &buf).await?;
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_wp_429 = true;
            let line = lines.first().ok_or("missing line")?;
            assert!(
                !line.contains(" deny="),
                "wp-login 429 must omit deny=: {line}"
            );
            assert!(!line.contains(" detect="));
            break;
        }
    }
    assert!(saw_wp_429, "expected wp-login.php throttle 429");
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "wp-login throttle must emit no security event"
    );

    // 4. basic-auth lockout 429 -> NO deny= and NO security event for the 429 itself.
    let bad_hdr = basic_auth_header("alice", "wrong-pass");
    let mut saw_lockout_429 = false;
    for _ in 0..15 {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "auth-lock.test")
            .header(AUTHORIZATION, bad_hdr.as_str())
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(peer, Some("auth-lock.test")), &buf).await?;
        let line = lines.first().ok_or("missing line")?;
        assert!(
            !line.contains(" deny="),
            "basic-auth must omit deny=: {line}"
        );
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_lockout_429 = true;
            break;
        }
    }
    assert!(saw_lockout_429, "expected basic-auth lockout 429");
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let auth_events = sec_sink.take_json()?;
    assert!(
        auth_events
            .iter()
            .all(
                |ev| ev.get("status").and_then(serde_json::Value::as_u64) == Some(401)
                    && ev.get("rule").and_then(serde_json::Value::as_str)
                        == Some("basic-auth:bad-credentials")
            ),
        "only 401 bad-credentials should emit events (never 429 lockout): {auth_events:?}"
    );

    // 5. bot-auth throttle 429 -> NO deny= and NO security event.
    let mut saw_bot_429 = false;
    for _ in 0..20 {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "bot-throttle.test")
            .header(USER_AGENT, "GPTBot/1.0")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req,
            &https_ctx(peer, Some("bot-throttle.test")),
            &buf,
        )
        .await?;
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_bot_429 = true;
            let line = lines.first().ok_or("missing line")?;
            assert!(
                !line.contains(" deny="),
                "bot-auth 429 must omit deny=: {line}"
            );
            break;
        }
    }
    assert!(saw_bot_429, "expected bot-auth throttle 429");
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "bot-auth 429 must emit no security event"
    );

    // 6. Upstream reverse-proxy 429 -> NO deny= and NO security event.
    let req = Request::builder()
        .uri("/up/test")
        .header(HOST, "upstream-429.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &https_ctx(peer, Some("upstream-429.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let line = lines.first().ok_or("missing line")?;
    assert!(
        !line.contains(" deny="),
        "upstream 429 must omit deny=: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "upstream 429 must emit no security event"
    );

    let _ = up_task.await;
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn detect_mode_precedence_and_first_cause_retention() -> TestResult {
    let dir = TempDir::new("detect-prec")?;
    let root = write_test_docroot(&dir)?;
    let root_kdl = kdl_path(&root);

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
}}
site "prec-first.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    log-tag "p1"
    root "{root_kdl}"
    rewrite {{
        rule "^/readme\\.html$" deny=403 label="rw-readme"
        rule "^/missing\\.txt$" deny=403 label="rw-missing"
    }}
}}
site "prec-rl.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    root "{root_kdl}"
    rate-limit requests=1 per="1m" burst=1
}}
site "prec-bot.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    root "{root_kdl}"
    bot-auth {{
        verify-rfc9421 #true
        on-unverified-ai-ua "block"
    }}
}}
site "prec-rw-enforced.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    root "{root_kdl}"
    rewrite {{
        rule "^/xmlrpc\\.php$" deny=403 label="geo-rule" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/wp-content/uploads/(.*)$" to="/p/$1/$1/$1/$1/$1/$1/$1/$1/$1/$1"
    }}
}}
"#
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.30".parse()?;
    let proxy: IpAddr = "10.0.0.1".parse()?;

    // 1. Preset would-block AND rewrite would-block on same request: FIRST cause
    //    (`preset:WP_BLOCK_SENSITIVE_FILES`) is retained.
    let req = Request::builder()
        .uri("/readme.html")
        .header(HOST, "prec-first.test")
        .header(REFERER, NON_EMPTY_REFERER)
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &https_ctx(peer, Some("prec-first.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let line = lines.first().ok_or("missing line")?;
    assert_eq!(
        extract_field(line, "detect"),
        Some("preset:WP_BLOCK_SENSITIVE_FILES")
    );
    assert!(!line.contains(" deny="));

    // 2. Ordinary static 404 after a rewrite detect STILL retains detect="rewrite:rw-missing".
    let req = Request::builder()
        .uri("/missing.txt")
        .header(HOST, "prec-first.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &https_ctx(peer, Some("prec-first.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let line = lines.first().ok_or("missing line")?;
    assert_eq!(extract_field(line, "detect"), Some("rewrite:rw-missing"));
    assert!(!line.contains(" deny="));

    // 3. Preset detect followed by enforced wp-login.php throttle 429 on `/wp-content/uploads/wp-login.php`:
    //    Before throttle, detects `preset:WP_BLOCK_UPLOADS_PHP`; once throttled, 429 omits both deny and detect!
    let mut saw_throttle = false;
    for attempt in 0..12 {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/wp-content/uploads/wp-login.php")
            .header(HOST, "prec-first.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req,
            &https_ctx(peer, Some("prec-first.test")),
            &buf,
        )
        .await?;
        let line = lines.first().ok_or("missing line")?;
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_throttle = true;
            assert!(
                !line.contains(" deny="),
                "enforced wp-login 429 omits deny: {line}"
            );
            assert!(
                !line.contains(" detect="),
                "enforced wp-login 429 overrides detect: {line}"
            );
            break;
        }
        assert_ne!(
            status,
            StatusCode::FORBIDDEN,
            "attempt {attempt} should skip deterministic preset block before throttle"
        );
        assert_eq!(
            extract_field(line, "detect"),
            Some("preset:WP_BLOCK_UPLOADS_PHP")
        );
    }
    assert!(
        saw_throttle,
        "expected wp-login.php throttle on /wp-content/uploads/wp-login.php"
    );

    // 4. Preset detect followed by enforced site GCRA 429 -> deny="rate-limit:site", NO detect=.
    let req1 = Request::builder()
        .uri("/readme.html")
        .header(HOST, "prec-rl.test")
        .body(empty_http_body())?;
    let (s1, _, _, l1) =
        send_req(&engine, req1, &https_ctx(peer, Some("prec-rl.test")), &buf).await?;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(
        extract_field(l1.first().ok_or("l1")?, "detect"),
        Some("preset:WP_BLOCK_SENSITIVE_FILES")
    );

    let req2 = Request::builder()
        .uri("/readme.html")
        .header(HOST, "prec-rl.test")
        .body(empty_http_body())?;
    let (s2, _, _, l2) =
        send_req(&engine, req2, &https_ctx(peer, Some("prec-rl.test")), &buf).await?;
    assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);
    let rl_line = l2.first().ok_or("l2")?;
    assert_eq!(extract_field(rl_line, "deny"), Some("rate-limit:site"));
    assert!(!rl_line.contains(" detect="));

    // 5. Preset detect followed by enforced bot-auth 403 -> omits BOTH deny and detect.
    let req = Request::builder()
        .uri("/xmlrpc.php")
        .header(HOST, "prec-bot.test")
        .header(USER_AGENT, "GPTBot/1.0")
        .body(empty_http_body())?;
    let (status, _, _, lines) =
        send_req(&engine, req, &https_ctx(peer, Some("prec-bot.test")), &buf).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let line = lines.first().ok_or("missing line")?;
    assert!(!line.contains(" deny="));
    assert!(!line.contains(" detect="));

    // 6. Preset detect followed by enforced rewrite-unknown-client (trusted proxy, bad XFF) ->
    //    deny="rewrite-unknown-client:geo-rule", NO detect=.
    let req = Request::builder()
        .uri("/xmlrpc.php")
        .header(HOST, "prec-rw-enforced.test")
        .header("x-forwarded-for", "not-an-ip")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &https_ctx(proxy, Some("prec-rw-enforced.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let line = lines.first().ok_or("missing line")?;
    assert_eq!(
        extract_field(line, "deny"),
        Some("rewrite-unknown-client:geo-rule")
    );
    assert!(!line.contains(" detect="));

    // 7. Preset detect (`/wp-content/uploads/<long>.php`) followed by enforced rewrite expansion
    //    414 -> omits BOTH deny and detect.
    let long_seg = format!("{}.php", "a".repeat(900));
    let req = Request::builder()
        .uri(format!("/wp-content/uploads/{long_seg}"))
        .header(HOST, "prec-rw-enforced.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req,
        &https_ctx(peer, Some("prec-rw-enforced.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::URI_TOO_LONG);
    let line = lines.first().ok_or("missing line")?;
    assert!(!line.contains(" deny="));
    assert!(!line.contains(" detect="));

    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let _ = sec_sink.take_json()?;
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn security_mode_detect_and_off_enforcement_and_rule_continuation() -> TestResult {
    let dir = TempDir::new("mode-cont")?;
    let root = write_test_docroot(&dir)?;
    let users = make_users_file(&dir)?;
    let deny_file = dir.write_file("lists/deny.txt", b"198.51.100.99\n")?;

    for mode in ["detect", "off"] {
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
}}
site "cont.test" {{
    preset "wordpress-hardened"
    security-mode "{mode}"
    deny-list "{deny_file}" label="site-dl"
    root "{root}"
    rewrite {{
        rule "^/go$" deny=403 label="skip-me"
        rule "^/go$" to="/continued.html"
        rule "^/expand/(.*)$" to="/p/$1/$1/$1/$1/$1/$1/$1/$1/$1/$1"
        rule "^/redir-dot/" deny=403 label="skip-redir"
        rule "^/redir-dot/x(.*)$" redirect="/target/.$1" status=302
    }}
}}
site "rw-unknown.test" {{
    security-mode "{mode}"
    root "{root}"
    rewrite {{
        rule "^/geo$" deny=403 label="geo-check" {{
            client-ip "192.0.2.0/24"
        }}
    }}
}}
site "acc.test" {{
    security-mode "{mode}"
    root "{root}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
site "auth.test" {{
    security-mode "{mode}"
    root "{root}"
    basic-auth "{users}" realm="Admin"
}}
"#,
            deny_file = kdl_path(&deny_file),
            root = kdl_path(&root),
            users = kdl_path(&users),
        );

        let engine = build_engine(&kdl, None)?;
        let buf = LineBuffer::default();
        let ok_peer: IpAddr = "198.51.100.40".parse()?;
        let blocked_peer: IpAddr = "198.51.100.99".parse()?;
        let proxy: IpAddr = "10.0.0.1".parse()?;

        // 1. Continuation to next applicable rewrite rule as if skipped deny rule had not matched.
        let req = Request::builder()
            .uri("/go")
            .header(HOST, "cont.test")
            .body(empty_http_body())?;
        let (status, _, body, lines) =
            send_req(&engine, req, &https_ctx(ok_peer, Some("cont.test")), &buf).await?;
        assert_eq!(status, StatusCode::OK, "mode={mode}");
        assert_eq!(body.as_ref(), b"continued-ok\n", "mode={mode}");
        let line = lines.first().ok_or("missing line")?;
        if mode == "detect" {
            assert_eq!(extract_field(line, "detect"), Some("rewrite:skip-me"));
        } else {
            assert!(!line.contains(" detect="));
        }
        assert!(!line.contains(" deny="));

        // 2. wp-login.php throttle stays enforced in both detect and off (even on uploads path).
        let mut throttled = false;
        for _ in 0..12 {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/wp-content/uploads/wp-login.php")
                .header(HOST, "cont.test")
                .body(empty_http_body())?;
            let (status, _, _, _) =
                send_req(&engine, req, &https_ctx(ok_peer, Some("cont.test")), &buf).await?;
            if status == StatusCode::TOO_MANY_REQUESTS {
                throttled = true;
                break;
            }
        }
        assert!(
            throttled,
            "wp-login.php throttle must stay enforced in mode={mode}"
        );

        // 3. rewrite-unknown-client stays enforced in both detect and off.
        let req = Request::builder()
            .uri("/geo")
            .header(HOST, "rw-unknown.test")
            .header("x-forwarded-for", "bad-ip")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req,
            &https_ctx(proxy, Some("rw-unknown.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "mode={mode}");
        assert_eq!(
            extract_field(lines.first().ok_or("line")?, "deny"),
            Some("rewrite-unknown-client:geo-check")
        );

        // 4. Rewrite expansion errors (414 and redirect dot-segment 400) stay enforced in both
        //    detect and off (and suppress any earlier skipped deny rule).
        let req = Request::builder()
            .uri(format!("/expand/{}", "z".repeat(900)))
            .header(HOST, "cont.test")
            .body(empty_http_body())?;
        let (status, _, _, _) =
            send_req(&engine, req, &https_ctx(ok_peer, Some("cont.test")), &buf).await?;
        assert_eq!(status, StatusCode::URI_TOO_LONG, "mode={mode}");

        let req = Request::builder()
            .uri("/redir-dot/x.")
            .header(HOST, "cont.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(ok_peer, Some("cont.test")), &buf).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "mode={mode}");
        let line = lines.first().ok_or("missing line")?;
        assert!(
            !line.contains(" deny=") && !line.contains(" detect="),
            "redirect expansion 400 must remain enforced without deny/detect in mode={mode}: {line}"
        );

        // 5. deny-list stays enforced in both detect and off.
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "cont.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req,
            &https_ctx(blocked_peer, Some("cont.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "mode={mode}");
        assert_eq!(
            extract_field(lines.first().ok_or("line")?, "deny"),
            Some("deny-list:site-dl")
        );

        // 6. access (including access-unknown-client) stays enforced in both detect and off.
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "acc.test")
            .header("x-forwarded-for", "bad-ip")
            .body(empty_http_body())?;
        let (status, _, _, lines) =
            send_req(&engine, req, &https_ctx(proxy, Some("acc.test")), &buf).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "mode={mode}");
        assert_eq!(
            extract_field(lines.first().ok_or("line")?, "deny"),
            Some("access-unknown-client")
        );

        // 7. basic-auth stays enforced in both detect and off.
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "auth.test")
            .body(empty_http_body())?;
        let (status, _, _, _) =
            send_req(&engine, req, &https_ctx(ok_peer, Some("auth.test")), &buf).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "mode={mode}");
    }
    Ok(())
}

async fn serve_mock_fastcgi<S>(
    mut stream: S,
    hits: Arc<AtomicUsize>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    hits.fetch_add(1, Ordering::AcqRel);
    let req_id;
    loop {
        let rec = read_record(&mut stream).await?;
        if rec.record_type == RecordType::Stdin && rec.content.is_empty() {
            req_id = rec.request_id;
            break;
        }
    }
    let payload = b"Content-Type: text/plain\r\n\r\nFCGI-OK";
    write_stream_records(&mut stream, RecordType::Stdout, req_id, payload, true).await?;
    let end = EndRequestBody {
        app_status: 0,
        protocol_status: 0,
    }
    .encode();
    write_record(&mut stream, RecordType::EndRequest, req_id, &end).await?;
    stream.flush().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn security_mode_consistent_across_cached_uncached_internal_and_fastcgi_paths() -> TestResult
{
    let dir = TempDir::new("mode-paths")?;
    let root = write_test_docroot(&dir)?;
    let root_kdl = kdl_path(&root);

    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = fcgi_listener.local_addr()?;
    let fcgi_hits = Arc::new(AtomicUsize::new(0));
    let fcgi_hits_bg = Arc::clone(&fcgi_hits);
    let fcgi_task = tokio::spawn(async move {
        while let Ok((stream, _)) = fcgi_listener.accept().await {
            let hits = Arc::clone(&fcgi_hits_bg);
            tokio::spawn(async move {
                let _ = serve_mock_fastcgi(stream, hits).await;
            });
        }
    });

    for mode in ["on", "detect", "off"] {
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        file-cache-bytes "2 MiB"
    }}
}}
site "uncached.test" {{
    preset "wordpress-hardened"
    security-mode "{mode}"
    root "{root_kdl}"
    rewrite {{
        rule "^/alias-readme$" to="/readme.html"
        rule "^/alias-blocked$" to="/blocked.txt"
        rule "^/blocked\\.txt$" deny=403 label="dest-deny"
        rule "^/app\\.php$" deny=403 label="php-script"
        rule "^/guide\\.md$" deny=403 label="md-sibling"
    }}
    route "/try/*" {{
        try-files "$uri" "/xmlrpc.php"
    }}
    route "*.php" {{
        fastcgi-pass "tcp://{fcgi_addr}"
    }}
}}
site "cached.test" {{
    preset "wordpress-hardened"
    security-mode "{mode}"
    file-cache "60s"
    root "{root_kdl}"
    rewrite {{
        rule "^/alias-readme$" to="/readme.html"
        rule "^/alias-blocked$" to="/blocked.txt"
        rule "^/blocked\\.txt$" deny=403 label="dest-deny"
        rule "^/app\\.php$" deny=403 label="php-script"
        rule "^/guide\\.md$" deny=403 label="md-sibling"
    }}
    route "/try/*" {{
        try-files "$uri" "/xmlrpc.php"
    }}
    route "*.php" {{
        fastcgi-pass "tcp://{fcgi_addr}"
    }}
}}
"#
        );

        let engine = build_engine(&kdl, None)?;
        let buf = LineBuffer::default();
        let peer: IpAddr = "198.51.100.50".parse()?;

        for host in ["uncached.test", "cached.test"] {
            // Run twice so cached.test exercises both cache miss (cold fill) and warm cache hit.
            for pass in 0..2 {
                // 1. Direct preset path (`/readme.html`).
                let req = Request::builder()
                    .uri("/readme.html")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let (status, _, _, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::NOT_FOUND, "{host} pass={pass}");
                        assert_eq!(
                            extract_field(line, "deny"),
                            Some("preset:WP_BLOCK_SENSITIVE_FILES")
                        );
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} pass={pass}");
                        assert_eq!(
                            extract_field(line, "detect"),
                            Some("preset:WP_BLOCK_SENSITIVE_FILES")
                        );
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} pass={pass}");
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }

                // 2. Internal rewrite destination hitting preset recheck (`/alias-readme` -> `/readme.html`).
                let req = Request::builder()
                    .uri("/alias-readme")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let (status, _, _, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::NOT_FOUND, "{host} alias-readme");
                        assert_eq!(
                            extract_field(line, "deny"),
                            Some("preset:WP_BLOCK_SENSITIVE_FILES")
                        );
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} alias-readme");
                        assert_eq!(
                            extract_field(line, "detect"),
                            Some("preset:WP_BLOCK_SENSITIVE_FILES")
                        );
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} alias-readme");
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }

                // 3. Internal rewrite destination hitting rewrite `denied_status` recheck (`/alias-blocked` -> `/blocked.txt`).
                let req = Request::builder()
                    .uri("/alias-blocked")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let (status, _, _, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::FORBIDDEN, "{host} alias-blocked");
                        assert_eq!(extract_field(line, "deny"), Some("rewrite:dest-deny"));
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} alias-blocked");
                        assert_eq!(extract_field(line, "detect"), Some("rewrite:dest-deny"));
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} alias-blocked");
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }

                // 4. `try-files` internal rewrite hitting preset recheck (`/try/none` -> `/xmlrpc.php`).
                let req = Request::builder()
                    .uri("/try/none")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let (status, _, body, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::FORBIDDEN, "{host} try-files");
                        assert_eq!(extract_field(line, "deny"), Some("preset:WP_BLOCK_XMLRPC"));
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} try-files");
                        assert_eq!(body.as_ref(), b"FCGI-OK");
                        assert_eq!(
                            extract_field(line, "detect"),
                            Some("preset:WP_BLOCK_XMLRPC")
                        );
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} try-files");
                        assert_eq!(body.as_ref(), b"FCGI-OK");
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }

                // 5. FastCGI PATH_INFO script recheck (`/app.php/extra` against `^/app\.php$` deny rule).
                let req = Request::builder()
                    .uri("/app.php/extra")
                    .header(HOST, host)
                    .body(empty_http_body())?;
                let (status, _, body, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::FORBIDDEN, "{host} fastcgi PATH_INFO");
                        assert_eq!(extract_field(line, "deny"), Some("rewrite:php-script"));
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} fastcgi PATH_INFO");
                        assert_eq!(body.as_ref(), b"FCGI-OK");
                        assert_eq!(extract_field(line, "detect"), Some("rewrite:php-script"));
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} fastcgi PATH_INFO");
                        assert_eq!(body.as_ref(), b"FCGI-OK");
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }

                // 6. Authored Markdown sibling negotiation (`/guide.html` with `Accept: text/markdown`
                //    against `^/guide\.md$` deny rule) on both uncached and cached sites.
                let req = Request::builder()
                    .uri("/guide.html")
                    .header(HOST, host)
                    .header("accept", "text/markdown")
                    .body(empty_http_body())?;
                let (status, headers, body, lines) =
                    send_req(&engine, req, &https_ctx(peer, Some(host)), &buf).await?;
                let line = lines.first().ok_or("missing line")?;
                let body_str = String::from_utf8_lossy(&body);
                match mode {
                    "on" => {
                        assert_eq!(status, StatusCode::OK, "{host} md-sibling pass={pass}");
                        assert!(
                            !body_str.contains("Authored Guide Markdown"),
                            "on mode must not serve denied authored Markdown sibling ({host}): {body_str}"
                        );
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                    "detect" => {
                        assert_eq!(status, StatusCode::OK, "{host} md-sibling pass={pass}");
                        assert_eq!(
                            headers
                                .get(http::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok()),
                            Some("text/markdown; charset=utf-8"),
                            "{host} md-sibling content-type"
                        );
                        assert!(
                            body_str.contains("Authored Guide Markdown"),
                            "detect mode must serve authored Markdown sibling ({host}): {body_str}"
                        );
                        assert_eq!(
                            extract_field(line, "detect"),
                            Some("rewrite:md-sibling"),
                            "detect mode must log detect for authored Markdown sibling ({host}): {line}"
                        );
                        assert!(!line.contains(" deny="));
                    }
                    _ => {
                        assert_eq!(status, StatusCode::OK, "{host} md-sibling pass={pass}");
                        assert_eq!(
                            headers
                                .get(http::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok()),
                            Some("text/markdown; charset=utf-8"),
                            "{host} md-sibling content-type"
                        );
                        assert!(
                            body_str.contains("Authored Guide Markdown"),
                            "off mode must serve authored Markdown sibling ({host}): {body_str}"
                        );
                        assert!(!line.contains(" deny=") && !line.contains(" detect="));
                    }
                }
            }
        }
    }

    assert!(fcgi_hits.load(Ordering::Acquire) >= 8);
    fcgi_task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn security_event_log_emits_all_phase_a_kinds_and_metrics() -> TestResult {
    let dir = TempDir::new("all-kinds")?;
    let root = write_test_docroot(&dir)?;
    let users = make_users_file(&dir)?;
    let srv_deny = dir.write_file("lists/srv.txt", b"203.0.113.10\n")?;
    let site_deny = dir.write_file("lists/site.txt", b"198.51.100.77\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    deny-list "{srv_deny}" label="srv-feed"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
}}
site "main.test" {{
    log-tag "acct-1"
    deny-list "{site_deny}" label="site-feed"
    preset "static-strict"
    rate-limit requests=100 per="1m" burst=100
    root "{root}"
    rewrite {{
        rule "^/rw-ua$" deny=403 label="bad-ua" {{
            header "User-Agent" "BadBot"
        }}
        rule "^/rw-idx$" deny=403 {{
            query "debug=1"
        }}
        rule "^/rw-host$" deny=403 label="bad-host" {{
            host "^main\\.test$"
        }}
        rule "^/rw-ip$" deny=403 label="bad-ip" {{
            client-ip "198.51.100.0/24"
        }}
        rule "^/rw-path$" deny=403 label="bad-path"
    }}
}}
site "acc.test" {{
    root "{root}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
site "auth.test" {{
    root "{root}"
    basic-auth "{users}" realm="Admin"
}}
site "rl.test" {{
    root "{root}"
    rate-limit requests=1 per="1m" burst=1
}}
"#,
        srv_deny = kdl_path(&srv_deny),
        site_deny = kdl_path(&site_deny),
        root = kdl_path(&root),
        users = kdl_path(&users),
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let engine_plain = build_engine(&kdl, None)?;
    let buf = LineBuffer::default();
    let ok_peer: IpAddr = "198.51.100.12".parse()?;
    let site_blocked_peer: IpAddr = "198.51.100.77".parse()?;
    let srv_blocked_peer: IpAddr = "203.0.113.10".parse()?;
    let proxy: IpAddr = "10.0.0.1".parse()?;

    // 1. deny-list (site)
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let (s, _, _, _) = send_req(
        &engine,
        req,
        &https_ctx(site_blocked_peer, Some("main.test")),
        &buf,
    )
    .await?;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let req_p = Request::builder()
        .uri("/index.html")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let _ = send_req(
        &engine_plain,
        req_p,
        &https_ctx(site_blocked_peer, Some("main.test")),
        &buf,
    )
    .await?;

    // 2. access (access + access-unknown-client) on a dedicated engine without server deny-list
    //    so unknown clients reach site.access instead of being caught by server.deny-list first.
    let acc_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
}}
site "acc.test" {{
    root "{root}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
"#,
        root = kdl_path(&root),
    );
    let (acc_handle, acc_sink) = start_memory_security_log()?;
    let acc_engine = build_engine(&acc_kdl, Some(Arc::clone(&acc_handle)))?;
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "acc.test")
        .body(empty_http_body())?;
    let (s, _, _, _) = send_req(
        &acc_engine,
        req,
        &https_ctx(ok_peer, Some("acc.test")),
        &buf,
    )
    .await?;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "acc.test")
        .header("x-forwarded-for", "not-an-ip")
        .body(empty_http_body())?;
    let (s, _, _, _) =
        send_req(&acc_engine, req, &https_ctx(proxy, Some("acc.test")), &buf).await?;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(acc_handle.wait_queue_drained(Duration::from_secs(2)));
    let acc_events = acc_sink.take_json()?;
    assert_eq!(
        acc_events.len(),
        2,
        "expected 2 access events: {acc_events:?}"
    );
    assert_eq!(
        acc_events
            .first()
            .and_then(|v| v.get("kind"))
            .and_then(|v| v.as_str()),
        Some("access")
    );
    assert_eq!(
        acc_events
            .first()
            .and_then(|v| v.get("rule"))
            .and_then(|v| v.as_str()),
        Some("access")
    );
    let unknown_acc = acc_events
        .get(1)
        .ok_or("missing access-unknown-client event")?;
    assert_eq!(
        unknown_acc.get("kind").and_then(|v| v.as_str()),
        Some("access")
    );
    assert_eq!(
        unknown_acc.get("rule").and_then(|v| v.as_str()),
        Some("access-unknown-client")
    );
    assert_eq!(unknown_acc.get("client").and_then(|v| v.as_str()), Some(""));
    assert_eq!(
        unknown_acc.get("peer").and_then(|v| v.as_str()),
        Some("10.0.0.1")
    );
    assert_eq!(
        security_event_count_from_prom(
            acc_engine.telemetry(),
            SecurityEventKind::Access,
            SecurityEventAction::Blocked,
        ),
        Some(2)
    );
    let _ = acc_handle.shutdown_and_flush(Duration::from_secs(2));

    // 3. basic-auth: missing creds (401, NO event), plain HTTP (403, NO event), valid creds (200, NO event),
    //    bad creds (401, emits `basic-auth:bad-credentials` with `variable:"header:authorization"`, NO deny=).
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "auth.test")
        .body(empty_http_body())?;
    assert_eq!(
        send_req(&engine, req, &https_ctx(ok_peer, Some("auth.test")), &buf)
            .await?
            .0,
        StatusCode::UNAUTHORIZED
    );
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "auth.test")
        .header(AUTHORIZATION, basic_auth_header("alice", "wrong"))
        .body(empty_http_body())?;
    assert_eq!(
        send_req(&engine, req, &http_ctx(ok_peer), &buf).await?.0,
        StatusCode::FORBIDDEN
    );
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "auth.test")
        .header(AUTHORIZATION, basic_auth_header("alice", "correct-pass"))
        .body(empty_http_body())?;
    assert_eq!(
        send_req(&engine, req, &https_ctx(ok_peer, Some("auth.test")), &buf)
            .await?
            .0,
        StatusCode::OK
    );
    let req = Request::builder()
        .uri("/index.html")
        .header(HOST, "auth.test")
        .header(AUTHORIZATION, basic_auth_header("alice", "wrong-pass"))
        .body(empty_http_body())?;
    let (s, _, _, lines) =
        send_req(&engine, req, &https_ctx(ok_peer, Some("auth.test")), &buf).await?;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!lines.first().ok_or("line")?.contains(" deny="));

    // 4. rewrite across all variable names: header:user-agent, query, host, method, client-ip, path.
    let rw_cases = [
        (
            Method::GET,
            "/rw-ua",
            Some("BadBot/2.0"),
            "rewrite:bad-ua",
            "header:user-agent",
        ),
        (Method::GET, "/rw-idx?debug=1", None, "rewrite:#2", "query"),
        (Method::GET, "/rw-host", None, "rewrite:bad-host", "host"),
        (Method::GET, "/rw-ip", None, "rewrite:bad-ip", "client-ip"),
        (Method::GET, "/rw-path", None, "rewrite:bad-path", "path"),
    ];
    for (method, uri, ua, _, _) in &rw_cases {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(*uri)
            .header(HOST, "main.test");
        if let Some(u) = *ua {
            b = b.header(USER_AGENT, u);
        }
        let (s, _, _, _) = send_req(
            &engine,
            b.body(empty_http_body())?,
            &https_ctx(ok_peer, Some("main.test")),
            &buf,
        )
        .await?;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }

    // 5. preset (static-site read-only method block -> variable:"method", status:405).
    let req = Request::builder()
        .method(Method::POST)
        .uri("/index.html")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let (s, _, _, _) = send_req(&engine, req, &https_ctx(ok_peer, Some("main.test")), &buf).await?;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    let req_p = Request::builder()
        .method(Method::POST)
        .uri("/index.html")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let _ = send_req(
        &engine_plain,
        req_p,
        &https_ctx(ok_peer, Some("main.test")),
        &buf,
    )
    .await?;

    // 6. rate-limit (site).
    for _ in 0..2 {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "rl.test")
            .body(empty_http_body())?;
        let _ = send_req(&engine, req, &https_ctx(ok_peer, Some("rl.test")), &buf).await?;
        let req_p = Request::builder()
            .uri("/index.html")
            .header(HOST, "rl.test")
            .body(empty_http_body())?;
        let _ = send_req(
            &engine_plain,
            req_p,
            &https_ctx(ok_peer, Some("rl.test")),
            &buf,
        )
        .await?;
    }

    // 7. Redirect branch (async and sync) -> deny-list event with site:""!
    let async_redir_req = Request::builder()
        .uri("/redir?token=secret")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let sub = access_subscriber(&buf);
    let async_resp = {
        let _g = tracing::subscriber::set_default(sub);
        engine
            .handle_redirect_listener_request(async_redir_req, &http_ctx(srv_blocked_peer))
            .await
    };
    assert_eq!(async_resp.status(), StatusCode::FORBIDDEN);
    let _ = async_resp.into_body().collect().await?;

    let sync_redir_req = Request::builder()
        .uri("/sync-redir")
        .header(HOST, "main.test")
        .body(empty_http_body())?;
    let sync_resp = with_default(access_subscriber(&buf), || {
        engine.handle_redirect(&sync_redir_req)
    });
    assert_eq!(sync_resp.status(), StatusCode::FORBIDDEN);
    let _ = sync_resp.into_body().collect().await?;

    // 8. Zero-site Welcome branch -> deny-list event with site:""!
    let welcome_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{srv_deny}" label="welcome-feed"
}}
"#,
        srv_deny = kdl_path(&srv_deny),
    );
    let (w_handle, w_sink) = start_memory_security_log()?;
    let w_engine = build_engine(&welcome_kdl, Some(Arc::clone(&w_handle)))?;
    let w_req = Request::builder()
        .uri("/")
        .header(HOST, "localhost")
        .body(empty_http_body())?;
    let (ws, _, _, _) =
        send_req(&w_engine, w_req, &https_ctx(srv_blocked_peer, None), &buf).await?;
    assert_eq!(ws, StatusCode::FORBIDDEN);
    assert!(w_handle.wait_queue_drained(Duration::from_secs(2)));
    let w_events = w_sink.take_json()?;
    assert_eq!(w_events.len(), 1);
    let wev = w_events.first().ok_or("missing welcome event")?;
    assert_eq!(wev.get("kind").and_then(|v| v.as_str()), Some("deny-list"));
    assert_eq!(
        wev.get("rule").and_then(|v| v.as_str()),
        Some("deny-list:welcome-feed")
    );
    assert_eq!(wev.get("site").and_then(|v| v.as_str()), Some(""));
    assert!(wev.get("log_tag").is_none());
    let _ = w_handle.shutdown_and_flush(Duration::from_secs(2));

    // Verify all main engine security events.
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    // 1 site deny-list + 1 basic-auth + 5 rewrite + 1 preset + 1 rate-limit + 2 redirect deny-list = 11
    assert_eq!(events.len(), 11, "unexpected event list: {events:?}");

    let has = |kind: &str, rule: &str, var: &str, site: &str| {
        events.iter().any(|ev| {
            ev.get("kind").and_then(|v| v.as_str()) == Some(kind)
                && ev.get("rule").and_then(|v| v.as_str()) == Some(rule)
                && ev.get("variable").and_then(|v| v.as_str()) == Some(var)
                && ev.get("site").and_then(|v| v.as_str()) == Some(site)
        })
    };
    assert!(has(
        "deny-list",
        "deny-list:site-feed",
        "client-ip",
        "main.test"
    ));
    assert!(has(
        "basic-auth",
        "basic-auth:bad-credentials",
        "header:authorization",
        "auth.test"
    ));
    for &(_, _, _, rule, var) in &rw_cases {
        assert!(
            has("rewrite", rule, var, "main.test"),
            "missing {rule}/{var}"
        );
    }
    assert!(has(
        "preset",
        "preset:STATIC_READ_ONLY_METHODS",
        "method",
        "main.test"
    ));
    assert!(has("rate-limit", "rate-limit:site", "client-ip", "rl.test"));
    assert!(has("deny-list", "deny-list:srv-feed", "client-ip", ""));
    assert!(has(
        "deny-list",
        "deny-list-unknown-client",
        "client-ip",
        ""
    ));

    // Verify redirect event redacted query parameter.
    let redir_ev = events
        .iter()
        .find(|ev| ev.get("rule").and_then(|v| v.as_str()) == Some("deny-list:srv-feed"))
        .ok_or("missing redirect deny-list event")?;
    assert_eq!(
        redir_ev.get("path").and_then(|v| v.as_str()),
        Some("/redir?token=[REDACTED]")
    );

    // Verify Prometheus exposition: absent on `engine_plain` (no --security-log), present on
    // `engine` (with --security-log attached).
    let plain_prom = engine_plain.telemetry().render_prometheus();
    assert!(
        !plain_prom.contains("miraserve_security_events_total"),
        "miraserve_security_events_total must be absent without --security-log:\n{plain_prom}"
    );
    assert!(
        !plain_prom.contains("miraserve_security_log_dropped_total"),
        "miraserve_security_log_dropped_total must be absent without --security-log:\n{plain_prom}"
    );
    assert_eq!(
        security_event_count_from_prom(
            engine_plain.telemetry(),
            SecurityEventKind::RateLimit,
            SecurityEventAction::Blocked,
        ),
        None
    );

    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::DenyList,
            SecurityEventAction::Blocked,
        ),
        Some(3)
    );
    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::BasicAuth,
            SecurityEventAction::Blocked,
        ),
        Some(1)
    );
    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::Rewrite,
            SecurityEventAction::Blocked,
        ),
        Some(5)
    );
    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::Preset,
            SecurityEventAction::Blocked,
        ),
        Some(1)
    );
    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::RateLimit,
            SecurityEventAction::Blocked,
        ),
        Some(1)
    );
    // Zero-valued series are also present on the logged engine.
    assert_eq!(
        security_event_count_from_prom(
            engine.telemetry(),
            SecurityEventKind::AllowList,
            SecurityEventAction::Detected,
        ),
        Some(0)
    );
    let logged_prom = engine.telemetry().render_prometheus();
    assert!(logged_prom.contains(r#"miraserve_security_log_dropped_total{reason="queue"} 0"#));
    assert!(logged_prom.contains(r#"miraserve_security_log_dropped_total{reason="oversized"} 0"#));
    assert!(logged_prom.contains(r#"miraserve_security_log_dropped_total{reason="retry"} 0"#));
    assert!(logged_prom.contains(r#"miraserve_security_log_dropped_total{reason="rotation"} 0"#));

    // Verify `miraserve_security_blocks_total` is unchanged for shared site/access/preset/rl traffic
    // (redirect requests only ran on `engine`, so check rate_limit and site_preset match exactly).
    let logged_blocks = security_blocks_snapshot(engine.telemetry());
    let plain_blocks = security_blocks_snapshot(engine_plain.telemetry());
    assert_eq!(
        logged_blocks.iter().find(|l| l.contains("rate_limit")),
        plain_blocks.iter().find(|l| l.contains("rate_limit"))
    );
    assert_eq!(
        logged_blocks.iter().find(|l| l.contains("site_preset")),
        plain_blocks.iter().find(|l| l.contains("site_preset"))
    );

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn enforced_publish_auth_and_static_strict_path_suppress_detect_while_404_keeps_it()
-> TestResult {
    let dir = TempDir::new("publish-suppress")?;
    let root = write_test_docroot(&dir)?;
    let pub_storage = dir.path.join("publish-store");
    fs::create_dir_all(&pub_storage)?;
    let ed_key = miraserve_publish::Ed25519SigningKey::generate()?;
    let ed_pub = dir.write_file(
        "keys/ed25519.pub",
        ed_key.verifying_key().to_encoded().as_bytes(),
    )?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "pub.test" {{
    security-mode "detect"
    root "{root}"
    ai-publish {{
        storage "{storage}"
        require-signature "ed25519:{ed_pub}"
        mcp-endpoint "/_publish" auth="ed25519"
    }}
    rewrite {{
        rule "^/.*" deny=403 label="detect-all"
    }}
}}
"#,
        root = kdl_path(&root),
        storage = kdl_path(&pub_storage),
        ed_pub = kdl_path(&ed_pub),
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.61".parse()?;

    // 1. Publish endpoint auth precheck (401) suppresses the earlier detect-mode rewrite.
    let req_pub_401 = Request::builder()
        .method(Method::POST)
        .uri("/_publish")
        .header(HOST, "pub.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_pub_401,
        &https_ctx(peer, Some("pub.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let line = lines.first().ok_or("missing line")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "publish auth 401 must suppress earlier detection: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "publish auth 401 must not emit a detected security event"
    );

    // 2. `ai-publish` static branch strict-path 400 (encoded slash `%2F`) suppresses earlier detect.
    let req_pub_400 = Request::builder()
        .uri("/bad%2Fpath")
        .header(HOST, "pub.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_pub_400,
        &https_ctx(peer, Some("pub.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let line = lines.first().ok_or("missing line")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "ai-publish strict-path 400 must suppress earlier detection: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "ai-publish strict-path 400 must not emit a detected security event"
    );

    // 3. Plain missing-file 404 still retains the earlier detection in both access and security log.
    let req_404 = Request::builder()
        .uri("/does-not-exist.html")
        .header(HOST, "pub.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) =
        send_req(&engine, req_404, &https_ctx(peer, Some("pub.test")), &buf).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let line = lines.first().ok_or("missing line")?;
    assert_eq!(
        extract_field(line, "detect"),
        Some("rewrite:detect-all"),
        "missing-file 404 must retain earlier detect: {line}"
    );
    assert!(!line.contains(" deny="));
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(events.len(), 1);
    let ev = events.first().ok_or("missing detected event")?;
    assert_eq!(ev.get("action").and_then(|v| v.as_str()), Some("detected"));
    assert_eq!(
        ev.get("rule").and_then(|v| v.as_str()),
        Some("rewrite:detect-all")
    );
    assert_eq!(
        ev.get("status").and_then(serde_json::Value::as_u64),
        Some(403)
    );

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn header_keyed_rate_limit_reports_deciding_key_variable_in_security_log() -> TestResult {
    let dir = TempDir::new("hdr-rl")?;
    let root = write_test_docroot(&dir)?;
    fs::create_dir_all(root.join("api"))?;
    fs::write(root.join("api/items"), b"items-ok\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "hdr-rl.test" {{
    root "{root}"
    route "/api/*" {{
        rate-limit requests=1 per="1m" burst=1 key="header:X-Api-Key"
        static {{}}
    }}
}}
"#,
        root = kdl_path(&root),
    );
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let ip_fallback: IpAddr = "198.51.100.70".parse()?;
    let ip_header: IpAddr = "198.51.100.71".parse()?;

    // 1. Header absent -> per-IP fallback refuses on 2nd request with variable="client-ip".
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let req = Request::builder()
            .uri("/api/items")
            .header(HOST, "hdr-rl.test")
            .body(empty_http_body())?;
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &https_ctx(ip_fallback, Some("hdr-rl.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
    }

    // 2. Header present -> per-header bucket refuses on 2nd request with variable="header:x-api-key".
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let req = Request::builder()
            .uri("/api/items")
            .header(HOST, "hdr-rl.test")
            .header("x-api-key", "key-alpha")
            .body(empty_http_body())?;
        let (status, _, _, _) = send_req(
            &engine,
            req,
            &https_ctx(ip_header, Some("hdr-rl.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
    }

    // 3. Brand-new distinct header key from same IP exhausts per-IP new-key admission -> variable="client-ip".
    let req_new_key = Request::builder()
        .uri("/api/items")
        .header(HOST, "hdr-rl.test")
        .header("x-api-key", "key-beta")
        .body(empty_http_body())?;
    let (status, _, _, _) = send_req(
        &engine,
        req_new_key,
        &https_ctx(ip_header, Some("hdr-rl.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(events.len(), 3, "expected 3 rate-limit events: {events:?}");
    let vars: Vec<Option<&str>> = events
        .iter()
        .map(|ev| ev.get("variable").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(
        vars,
        vec![
            Some("client-ip"),
            Some("header:x-api-key"),
            Some("client-ip")
        ]
    );
    for ev in &events {
        assert_eq!(ev.get("kind").and_then(|v| v.as_str()), Some("rate-limit"));
        assert_eq!(
            ev.get("rule").and_then(|v| v.as_str()),
            Some("rate-limit:route")
        );
    }

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn publish_replay_cache_503_suppresses_detect_while_ordinary_404_keeps_it() -> TestResult {
    let dir = TempDir::new("publish-replay-503")?;
    let root = write_test_docroot(&dir)?;
    let pub_storage = dir.path.join("publish-store");
    fs::create_dir_all(&pub_storage)?;
    let ed_key = miraserve_publish::Ed25519SigningKey::generate()?;
    let ed_pub = dir.write_file(
        "keys/ed25519.pub",
        ed_key.verifying_key().to_encoded().as_bytes(),
    )?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "pub503.test" {{
    security-mode "detect"
    root "{root}"
    ai-publish {{
        storage "{storage}"
        require-signature "ed25519:{ed_pub}"
        mcp-endpoint "/_publish" auth="ed25519"
    }}
    rewrite {{
        rule "^/.*" deny=403 label="detect-all"
    }}
}}
"#,
        root = kdl_path(&root),
        storage = kdl_path(&pub_storage),
        ed_pub = kdl_path(&ed_pub),
    );

    // Corrupt replay-cache.json so Ed25519 signature verification succeeds and the replay check
    // fails closed with HTTP 503.
    fs::write(pub_storage.join("replay-cache.json"), b"{corrupt-json")?;

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.62".parse()?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let sig_b64 = ed_key.sign_mcp_request(
        "pub503.test",
        "/_publish",
        now_unix,
        Some("nonce-503"),
        body,
    );

    let req_503 = Request::builder()
        .method(Method::POST)
        .uri("/_publish")
        .header(HOST, "pub503.test")
        .header("x-miraserve-timestamp", now_unix.to_string())
        .header("x-miraserve-nonce", "nonce-503")
        .header("x-miraserve-signature", sig_b64)
        .body(miraserve_http::full_http_body(Bytes::from_static(body)))?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_503,
        &https_ctx(peer, Some("pub503.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let line = lines.first().ok_or("missing access-log line")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "publish replay-cache 503 must suppress earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "publish replay-cache 503 must not emit a detected security event"
    );

    // Ordinary missing-file 404 still retains the earlier detection in both access and security log.
    let req_404 = Request::builder()
        .uri("/missing.html")
        .header(HOST, "pub503.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_404,
        &https_ctx(peer, Some("pub503.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let line = lines.first().ok_or("missing access-log line")?;
    assert_eq!(
        extract_field(line, "detect"),
        Some("rewrite:detect-all"),
        "ordinary 404 must retain earlier detect: {line}"
    );
    assert!(!line.contains(" deny="));
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(events.len(), 1);
    let ev = events.first().ok_or("missing detected event")?;
    assert_eq!(ev.get("action").and_then(|v| v.as_str()), Some("detected"));
    assert_eq!(
        ev.get("rule").and_then(|v| v.as_str()),
        Some("rewrite:detect-all")
    );

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[test]
fn http_engine_rejects_rebinding_security_log_to_different_engine() -> TestResult {
    let dir = TempDir::new("rebind-engine")?;
    let root = write_test_docroot(&dir)?;
    let kdl = format!(
        "server {{ listen \"127.0.0.1:8443\" }}\nsite \"a.test\" {{ root \"{}\" }}\n",
        kdl_path(&root)
    );
    let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
    let (sec_handle, _sink) = start_memory_security_log()?;

    let mut engine_a =
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let mut engine_b =
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    engine_a.set_security_log(Arc::clone(&sec_handle))?;
    assert!(engine_a.telemetry().security_log_metrics_enabled());

    assert_eq!(
        engine_b.set_security_log(Arc::clone(&sec_handle)),
        Err(miraserve_telemetry::SecurityLogBindError)
    );
    assert!(
        !engine_b.telemetry().security_log_metrics_enabled(),
        "rejected second engine must not expose security-log metric families"
    );

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

struct FailingReqBody {
    err: Option<miraserve_http::HttpError>,
}

impl http_body::Body for FailingReqBody {
    type Data = Bytes;
    type Error = miraserve_http::HttpError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if let Some(err) = self.err.take() {
            std::task::Poll::Ready(Some(Err(err)))
        } else {
            std::task::Poll::Ready(None)
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn proxy_local_upload_refusals_suppress_detect_while_backend_502_and_404_keep_it()
-> TestResult {
    // Local mock HTTP/1.1 backend: answers 502 on `/backend-502`, 404 on `/backend-404`, and
    // accepts connections on `/upload` so upload-limit 413 and slow-upload 408 trigger locally.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend_addr = listener.local_addr()?;
    let backend_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req_buf = [0_u8; 4096];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(req_buf.get(..n).unwrap_or(&[]));
                let first_line = head.lines().next().unwrap_or("");
                if first_line.contains(" /backend-502 ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbackend-502",
                        )
                        .await;
                } else if first_line.contains(" /backend-404 ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbackend-404",
                        )
                        .await;
                } else {
                    // Drain any upload bytes until the proxy aborts the client upload.
                    let mut drain = [0_u8; 1024];
                    while let Ok(read_n) = sock.read(&mut drain).await {
                        if read_n == 0 {
                            break;
                        }
                    }
                }
            });
        }
    });

    let dir = TempDir::new("proxy-local-refusal")?;
    let root = write_test_docroot(&dir)?;
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "proxy-det.test" {{
    security-mode "detect"
    root "{root}"
    rewrite {{
        rule "^/.*" deny=403 label="detect-proxy"
    }}
    route "/upload" {{
        reverse-proxy {{
            upstream "http://{backend_addr}"
        }}
    }}
    route "/backend-502" {{
        reverse-proxy {{
            upstream "http://{backend_addr}"
        }}
    }}
    route "/backend-404" {{
        reverse-proxy {{
            upstream "http://{backend_addr}"
        }}
    }}
}}
"#,
        root = kdl_path(&root),
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.77".parse()?;

    // 1. Locally generated reverse-proxy upload limit 413 suppresses earlier detect.
    let body_413 = FailingReqBody {
        err: Some(miraserve_http::HttpError::PayloadTooLarge(128)),
    }
    .boxed();
    let req_413 = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(HOST, "proxy-det.test")
        .body(body_413)?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_413,
        &https_ctx(peer, Some("proxy-det.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let line = lines.first().ok_or("missing access-log line for 413")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "reverse-proxy local 413 must suppress earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "reverse-proxy local 413 must not emit a detected security event"
    );

    // 2. Locally generated reverse-proxy slow-upload timeout 408 suppresses earlier detect.
    let body_408 = FailingReqBody {
        err: Some(miraserve_http::HttpError::SlowBodyRate(100)),
    }
    .boxed();
    let req_408 = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header(HOST, "proxy-det.test")
        .body(body_408)?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_408,
        &https_ctx(peer, Some("proxy-det.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT);
    let line = lines.first().ok_or("missing access-log line for 408")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "reverse-proxy local 408 must suppress earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "reverse-proxy local 408 must not emit a detected security event"
    );

    // 3. Ordinary backend 502 keeps earlier detect.
    let req_502 = Request::builder()
        .uri("/backend-502")
        .header(HOST, "proxy-det.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_502,
        &https_ctx(peer, Some("proxy-det.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    let line = lines.first().ok_or("missing access-log line for 502")?;
    assert_eq!(
        extract_field(line, "detect"),
        Some("rewrite:detect-proxy"),
        "ordinary backend 502 must retain earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    let events_502 = sec_sink.take_json()?;
    assert_eq!(events_502.len(), 1);
    assert_eq!(
        events_502
            .first()
            .and_then(|v| v.get("action"))
            .and_then(|v| v.as_str()),
        Some("detected")
    );

    // 4. Ordinary 404 (both backend and static) keeps earlier detect.
    for uri in ["/backend-404", "/missing-static.html"] {
        let req_404 = Request::builder()
            .uri(uri)
            .header(HOST, "proxy-det.test")
            .body(empty_http_body())?;
        let (status, _, _, lines) = send_req(
            &engine,
            req_404,
            &https_ctx(peer, Some("proxy-det.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let line = lines.first().ok_or("missing access-log line for 404")?;
        assert_eq!(
            extract_field(line, "detect"),
            Some("rewrite:detect-proxy"),
            "ordinary 404 ({uri}) must retain earlier detect: {line}"
        );
        assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
        let events_404 = sec_sink.take_json()?;
        assert_eq!(events_404.len(), 1);
    }

    backend_task.abort();
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn publish_bundle_signature_rejection_suppresses_detect_and_keeps_http_200_jsonrpc_error()
-> TestResult {
    let dir = TempDir::new("publish-bundle-sig")?;
    let root = write_test_docroot(&dir)?;
    let pub_storage = dir.path.join("publish-store");
    fs::create_dir_all(&pub_storage)?;
    let ed_key = miraserve_publish::Ed25519SigningKey::generate()?;
    let ed_pub = dir.write_file(
        "keys/ed25519.pub",
        ed_key.verifying_key().to_encoded().as_bytes(),
    )?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "pubsig.test" {{
    security-mode "detect"
    root "{root}"
    ai-publish {{
        storage "{storage}"
        require-signature "ed25519:{ed_pub}"
        mcp-endpoint "/_publish" auth="ed25519"
    }}
    rewrite {{
        rule "^/.*" deny=403 label="detect-pub"
    }}
}}
"#,
        root = kdl_path(&root),
        storage = kdl_path(&pub_storage),
        ed_pub = kdl_path(&ed_pub),
    );

    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = build_engine(&kdl, Some(Arc::clone(&sec_handle)))?;
    let buf = LineBuffer::default();
    let peer: IpAddr = "198.51.100.64".parse()?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let bad_bundle_sig = base64::engine::general_purpose::STANDARD.encode([0_u8; 64]);
    let rpc_body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "site_publish",
            "arguments": {
                "site_id": "pubsig.test",
                "files": { "index.html": "<h1>rejected</h1>" },
                "signature_b64": bad_bundle_sig
            }
        }
    }))?;
    let sig_b64 = ed_key.sign_mcp_request(
        "pubsig.test",
        "/_publish",
        now_unix,
        Some("nonce-bad-bundle"),
        &rpc_body,
    );

    let req_bad_bundle = Request::builder()
        .method(Method::POST)
        .uri("/_publish")
        .header(HOST, "pubsig.test")
        .header("x-miraserve-timestamp", now_unix.to_string())
        .header("x-miraserve-nonce", "nonce-bad-bundle")
        .header("x-miraserve-signature", sig_b64)
        .body(miraserve_http::full_http_body(Bytes::from(rpc_body)))?;
    let (status, _, body_bytes, lines) = send_req(
        &engine,
        req_bad_bundle,
        &https_ctx(peer, Some("pubsig.test")),
        &buf,
    )
    .await?;
    // Released response contract: HTTP 200 with JSON-RPC error code -32001.
    assert_eq!(status, StatusCode::OK);
    let parsed_rpc: serde_json::Value = serde_json::from_slice(&body_bytes)?;
    assert_eq!(
        parsed_rpc
            .get("jsonrpc")
            .and_then(serde_json::Value::as_str),
        Some("2.0")
    );
    assert_eq!(
        parsed_rpc.get("id").and_then(serde_json::Value::as_i64),
        Some(7)
    );
    assert_eq!(
        parsed_rpc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(serde_json::Value::as_i64),
        Some(-32001)
    );
    let line = lines.first().ok_or("missing access-log line")?;
    assert!(
        !line.contains(" detect=") && !line.contains(" deny="),
        "rejected bundle signature must suppress earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert!(
        sec_sink.take_json()?.is_empty(),
        "rejected bundle signature must not emit a detected security event"
    );

    // Ordinary missing-file 404 still keeps the earlier detection.
    let req_404 = Request::builder()
        .uri("/nope.html")
        .header(HOST, "pubsig.test")
        .body(empty_http_body())?;
    let (status, _, _, lines) = send_req(
        &engine,
        req_404,
        &https_ctx(peer, Some("pubsig.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let line = lines.first().ok_or("missing access-log line")?;
    assert_eq!(
        extract_field(line, "detect"),
        Some("rewrite:detect-pub"),
        "ordinary 404 must retain earlier detect: {line}"
    );
    assert!(sec_handle.wait_queue_drained(Duration::from_secs(2)));
    assert_eq!(sec_sink.take_json()?.len(), 1);

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}
