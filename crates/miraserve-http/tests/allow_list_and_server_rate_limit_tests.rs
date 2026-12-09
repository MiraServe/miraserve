//! Integration tests for 0.1.14 `site.allow-list` and `server.rate-limit` /
//! `server.rate-limit-exempt` / `server.rate-limit-mode`:
//! - Per-site allow-list peer matching, canonicalization, forwarded-header independence,
//!   other-site isolation, QUIC IP/port migration 421, ACME built-in and challenge-route
//!   exemption, deferred checks on internal destinations and fallbacks, redirect APIs (async and
//!   sync including missing peer), Welcome path, shared loader budget, role entry caps, and E322
//!   (including reused sets);
//! - Server-wide GCRA rate limiter order against the released pipeline, single charge across
//!   internal destinations, `rate-limit-exempt` strict policy-address matching (direct loopback,
//!   trusted proxy forwarded address, proxy address listed in exempt file, unknown/unusable chain
//!   charged to peer bucket), ACME exemption and deferral, redirect and Welcome paths without
//!   lists configured, `rate-limit-mode "detect"` across server/site/route levels (cached,
//!   uncached, internal rewrite, FastCGI, redirect, Welcome, deferred ACME) with precedence rules,
//!   and reload state preservation with exempt-file re-reading.

mod common;

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use http::header::{
    ACCEPT, ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG, HOST, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, RANGE, REFERER, RETRY_AFTER, USER_AGENT,
};
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use miraserve_config::parse_kdl;
use miraserve_fastcgi::protocol::{
    EndRequestBody, RecordType, read_record, write_record, write_stream_records,
};
use miraserve_http::{
    CompiledRouter, HttpEngine, RequestContext, TlsConnectionInfo, empty_http_body,
    load_deny_lists, load_deny_lists_with_limits, mark_peer_migrated_if_changed,
    serve_https_redirect, serve_https_redirect_with_telemetry,
};
use miraserve_telemetry::{
    SecurityLogHandle, SecurityLogTarget, SecurityLogWriteOutcome, TelemetryRegistry,
};
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tracing::subscriber::set_default;

use common::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NON_EMPTY_REFERER: &str = "https://ref.example/origin?page=3&token=secret";
const EXPECTED_REDACTED_REFERER: &str = "https://ref.example/origin?page=3&token=[REDACTED]";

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
            "miraserve-phaseb-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path)?;
        set_trusted_dir_mode(&path)?;
        Ok(Self { path })
    }

    fn write_file(&self, rel: &str, data: &[u8]) -> io::Result<PathBuf> {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
            set_trusted_dir_mode(parent)?;
        }
        fs::write(&full, data)?;
        set_trusted_file_mode(&full)?;
        Ok(full)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_trusted_dir_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn set_trusted_dir_mode(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_trusted_file_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn set_trusted_file_mode(_path: &Path) -> io::Result<()> {
    Ok(())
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
        if let Ok(mut guard) = self.lines.lock() {
            guard.push(String::from_utf8_lossy(line).trim_end().to_owned());
        }
        SecurityLogWriteOutcome::Written
    }
}

fn start_memory_security_log() -> Result<(Arc<SecurityLogHandle>, MemorySecuritySink), io::Error> {
    let sink = MemorySecuritySink::default();
    let handle = SecurityLogHandle::start(
        Box::new(MemorySecurityTarget {
            lines: Arc::clone(&sink.lines),
        }),
        None,
    )?;
    Ok((Arc::new(handle), sink))
}

fn https_ctx(peer: IpAddr, sni: Option<&str>) -> RequestContext {
    RequestContext {
        client_ip: Some(peer),
        remote_port: Some(41_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: Some(TlsConnectionInfo {
            sni: sni.map(Arc::from),
            is_tls13: true,
            ..TlsConnectionInfo::default()
        }),
    }
}

fn http_ctx(peer: IpAddr) -> RequestContext {
    RequestContext {
        client_ip: Some(peer),
        remote_port: Some(41_001),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8080,
        is_https: false,
        tls: None,
    }
}

fn metric_value(metrics: &str, needle: &str) -> u64 {
    metrics
        .lines()
        .find_map(|line| {
            line.strip_prefix(needle)
                .and_then(|rest| rest.trim().parse::<u64>().ok())
        })
        .unwrap_or(0)
}

async fn send_logged(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
    buf: &LineBuffer,
) -> Result<(StatusCode, http::HeaderMap, bytes::Bytes), Box<dyn std::error::Error>> {
    let resp = {
        let _guard = set_default(access_subscriber(buf));
        engine.handle_request(req, ctx).await
    };
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = {
        let _guard = set_default(access_subscriber(buf));
        resp.into_body().collect().await?.to_bytes()
    };
    Ok((status, headers, body))
}

async fn send_redirect_logged(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
    buf: &LineBuffer,
) -> Result<(StatusCode, http::HeaderMap, bytes::Bytes), Box<dyn std::error::Error>> {
    let resp = {
        let _guard = set_default(access_subscriber(buf));
        engine.handle_redirect_listener_request(req, ctx).await
    };
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = {
        let _guard = set_default(access_subscriber(buf));
        resp.into_body().collect().await?.to_bytes()
    };
    Ok((status, headers, body))
}

async fn serve_fake_fastcgi_once<S>(
    mut stream: S,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut script_filename = String::new();
    let mut path_info = String::new();
    let mut request_id;
    loop {
        let rec = read_record(&mut stream).await?;
        request_id = rec.request_id;
        match rec.record_type {
            RecordType::Params if !rec.content.is_empty() => {
                let mut slice = rec.content.as_slice();
                while let Some((k, v, rest)) = decode_nvp(slice) {
                    if k == "SCRIPT_FILENAME" {
                        script_filename = v;
                    } else if k == "PATH_INFO" {
                        path_info = v;
                    }
                    slice = rest;
                }
            }
            RecordType::Stdin if rec.content.is_empty() => break,
            _ => {}
        }
    }
    let body = format!(
        "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nfcgi:{script_filename}|{path_info}"
    );
    write_stream_records(
        &mut stream,
        RecordType::Stdout,
        request_id,
        body.as_bytes(),
        true,
    )
    .await?;
    let end = EndRequestBody {
        app_status: 0,
        protocol_status: 0,
    };
    write_record(
        &mut stream,
        RecordType::EndRequest,
        request_id,
        &end.encode(),
    )
    .await?;
    stream.flush().await?;
    Ok(())
}

fn decode_nvp(buf: &[u8]) -> Option<(String, String, &[u8])> {
    let (name_len, rest) = decode_len(buf)?;
    let (val_len, rest) = decode_len(rest)?;
    let name = rest.get(..name_len)?;
    let rest = rest.get(name_len..)?;
    let val = rest.get(..val_len)?;
    let rest = rest.get(val_len..)?;
    Some((
        String::from_utf8_lossy(name).into_owned(),
        String::from_utf8_lossy(val).into_owned(),
        rest,
    ))
}

fn decode_len(buf: &[u8]) -> Option<(usize, &[u8])> {
    let first = *buf.first()?;
    if first & 0x80 == 0 {
        Some((usize::from(first), buf.get(1..)?))
    } else {
        let b: [u8; 4] = buf.get(..4)?.try_into().ok()?;
        let n = u32::from_be_bytes(b) & 0x7FFF_FFFF;
        Some((usize::try_from(n).ok()?, buf.get(4..)?))
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn allow_list_forwarded_header_does_not_change_peer_match_and_other_sites() -> TestResult {
    let dir = TempDir::new("allow-basic")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"allowed-ok")?;

    let edge_a = dir.write_file("edge-a.txt", b"203.0.113.0/24\n")?;
    let edge_b = dir.write_file("edge-b.txt", b"198.51.100.10/32\n")?;
    let exempt = dir.write_file("exempt.txt", b"192.0.2.50/32\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list-exempt "{}"
    limits {{
        trusted-proxies "192.0.2.50/32"
    }}
}}
site "protected.test" {{
    root "{}"
    log-tag "s-allow"
    headers {{
        set "CDN-Cache-Control" "public, max-age=60"
        set "Surrogate-Control" "max-age=60"
    }}
    allow-list "{}" label="edge-a"
    allow-list "{}" label="edge-b"
}}
site "open.test" {{
    root "{}"
}}
"#,
        kdl_path(&exempt),
        kdl_path(&root),
        kdl_path(&edge_a),
        kdl_path(&edge_b),
        kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("allow.kdl", &kdl)?;
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?
        .with_security_log(Arc::clone(&sec_handle))?;
    let buf = LineBuffer::default();

    // 1. Peer matching second allow list (`edge-b`) passes.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "protected.test")
            .body(empty_http_body())?,
        &https_ctx("198.51.100.10".parse()?, Some("protected.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let _ = buf.take_lines();

    // 2. IPv4-mapped IPv6 peer matches canonical IPv4 CIDR in `edge-a`.
    let mapped_peer = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xcb00, 0x7105));
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "protected.test")
            .body(empty_http_body())?,
        &https_ctx(mapped_peer, Some("protected.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let _ = buf.take_lines();

    // 3. Untrusted peer carrying X-Forwarded-For inside allow list still gets 403 allow-list:edge-a.
    let (status, headers, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "protected.test")
            .header("x-forwarded-for", "203.0.113.5")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?,
        &https_ctx("192.0.2.99".parse()?, Some("protected.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    assert!(headers.get("cdn-cache-control").is_none());
    assert!(headers.get("surrogate-control").is_none());
    let lines = buf.take_lines();
    let line = lines.first().ok_or("missing access line")?;
    assert!(
        line.contains(&format!("referer=\"{EXPECTED_REDACTED_REFERER}\""))
            && line.ends_with(" redacted=true deny=\"allow-list:edge-a\" log_tag=\"s-allow\""),
        "unexpected access line: {line}"
    );

    // 4. Trusted proxy listed in `deny-list-exempt` sending X-Forwarded-For inside allow list
    //    STILL fails allow list (peer is outside allow lists; `deny-list-exempt` does not apply).
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "protected.test")
            .header("x-forwarded-for", "203.0.113.5")
            .body(empty_http_body())?,
        &https_ctx("192.0.2.50".parse()?, Some("protected.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"allow-list:edge-a\""))
    );

    // 5. Loopback is NOT automatically allowed.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "protected.test")
            .body(empty_http_body())?,
        &https_ctx(IpAddr::V4(Ipv4Addr::LOCALHOST), Some("protected.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let _ = buf.take_lines();

    // 6. Other site without allow-list serves 200 OK to the same unlisted peer.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "open.test")
            .body(empty_http_body())?,
        &https_ctx("192.0.2.99".parse()?, Some("open.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    assert!(sec_handle.flush(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(
        events.len(),
        3,
        "expected 3 allow-list blocked events: {events:?}"
    );
    let ev0 = events.first().ok_or("missing event 0")?;
    assert_eq!(
        ev0.get("kind").and_then(serde_json::Value::as_str),
        Some("allow-list")
    );
    assert_eq!(
        ev0.get("action").and_then(serde_json::Value::as_str),
        Some("blocked")
    );
    assert_eq!(
        ev0.get("rule").and_then(serde_json::Value::as_str),
        Some("allow-list:edge-a")
    );
    assert_eq!(
        ev0.get("variable").and_then(serde_json::Value::as_str),
        Some("client-ip")
    );
    assert_eq!(
        ev0.get("site").and_then(serde_json::Value::as_str),
        Some("protected.test")
    );
    assert_eq!(
        ev0.get("log_tag").and_then(serde_json::Value::as_str),
        Some("s-allow")
    );
    assert_eq!(
        ev0.get("client").and_then(serde_json::Value::as_str),
        Some("192.0.2.99")
    );
    assert_eq!(
        ev0.get("peer").and_then(serde_json::Value::as_str),
        Some("192.0.2.99")
    );
    assert_eq!(
        ev0.get("status").and_then(serde_json::Value::as_u64),
        Some(403)
    );

    let metrics = engine.telemetry().render_prometheus();
    assert_eq!(
        metric_value(
            &metrics,
            "miraserve_security_events_total{kind=\"allow-list\",action=\"blocked\"}",
        ),
        3,
        "allow-list event counter must increment:\n{metrics}"
    );
    assert_eq!(
        metric_value(
            &metrics,
            "miraserve_security_blocks_total{reason=\"deny_list\"}"
        ),
        0,
        "allow-list refusal must not increment deny_list block counter:\n{metrics}"
    );
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn allow_list_activation_without_deny_lists_migration_421_and_allow_then_deny_order()
-> TestResult {
    let dir = TempDir::new("allow-migrate")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"ok")?;
    let allow_file = dir.write_file("allow.txt", b"10.0.0.1/32\n203.0.113.0/24\n")?;
    let allow_file_2 = dir.write_file("allow2.txt", b"198.51.100.200/32\n")?;
    let deny_file = dir.write_file("deny.txt", b"203.0.113.7/32\n198.51.100.88/32\n")?;

    // Part A: allow-list ONLY (no deny lists) with trusted proxy sending no X-Forwarded-For.
    let kdl_only_allow = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "only-allow.test" {{
    root "{}"
    headers {{
        set "CDN-Cache-Control" "public, max-age=30"
    }}
    allow-list "{}" label="edge"
}}
"#,
        kdl_path(&root),
        kdl_path(&allow_file),
    );
    let (cfg, _) = parse_kdl("only-allow.kdl", &kdl_only_allow)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token("only-allow.test", "acme_tok", "acme_tok.auth".to_owned());
    let engine = HttpEngine::from_config(&cfg, Arc::clone(&acme), None, 8443)?;
    let buf = LineBuffer::default();

    // Trusted proxy peer is in allow list and sends no XFF -> passes allow list and does NOT
    // trigger deny-list-unknown-client because no deny lists are active.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "only-allow.test")
            .body(empty_http_body())?,
        &https_ctx("10.0.0.1".parse()?, Some("only-allow.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let _ = buf.take_lines();

    // QUIC IP migration -> 421 BEFORE ACME and BEFORE list matching, with list headers & no deny=.
    let handshake_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 44_000);
    let changed_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)), 44_000);
    let changed_port = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 44_001);

    for (label, current_peer) in [("ip change", changed_ip), ("port change", changed_port)] {
        let mut req = Request::builder()
            .uri("/.well-known/acme-challenge/acme_tok")
            .header(HOST, "only-allow.test")
            .body(empty_http_body())?;
        mark_peer_migrated_if_changed(&mut req, handshake_peer, current_peer);
        let (status, headers, _) = send_logged(
            &engine,
            req,
            &https_ctx(current_peer.ip(), Some("only-allow.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "{label}");
        assert_eq!(
            headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private"),
            "{label}"
        );
        assert!(headers.get("cdn-cache-control").is_none(), "{label}");
        let lines = buf.take_lines();
        assert!(
            lines.iter().all(|l| !l.contains("deny=")),
            "{label} migration 421 must omit deny=: {lines:?}"
        );
    }

    // Part B: allow-list + server deny-list -> allow runs first, then deny second.
    let kdl_both = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="bad"
}}
site "both.test" {{
    root "{}"
    allow-list "{}" label="edge"
    allow-list "{}" label="secondary"
}}
"#,
        kdl_path(&deny_file),
        kdl_path(&root),
        kdl_path(&allow_file),
        kdl_path(&allow_file_2),
    );
    let (cfg_both, _) = parse_kdl("both.kdl", &kdl_both)?;
    let engine_both =
        HttpEngine::from_config(&cfg_both, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    // Peer refused by BOTH allow-lists AND deny-list -> allow runs first, yielding first allow label.
    let deny_blocks_before = metric_value(
        &engine_both.telemetry().render_prometheus(),
        "miraserve_security_blocks_total{reason=\"deny_list\"}",
    );
    let (status, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "both.test")
            .body(empty_http_body())?,
        &https_ctx("198.51.100.88".parse()?, Some("both.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")),
        "peer refused by both policies must yield first allow label: {lines:?}"
    );
    assert_eq!(
        metric_value(
            &engine_both.telemetry().render_prometheus(),
            "miraserve_security_blocks_total{reason=\"deny_list\"}",
        ),
        deny_blocks_before,
        "allow-list refusal before deny-list must not increment deny_list block counter"
    );

    // Peer in allow-list AND in deny-list -> passes allow, refused by deny-list:bad.
    let (status, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "both.test")
            .body(empty_http_body())?,
        &https_ctx("203.0.113.7".parse()?, Some("both.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"deny-list:bad\"")));

    // Peer in NEITHER allow-list NOR deny-list -> refused by allow-list:edge.
    let (status, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "both.test")
            .body(empty_http_body())?,
        &https_ctx("198.51.100.77".parse()?, Some("both.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn allow_list_acme_exemption_deferred_internal_destinations_and_fallbacks() -> TestResult {
    let dir = TempDir::new("allow-acme")?;
    let root = dir.path.join("www");
    let acme_dir = dir.path.join("acme-files");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(acme_dir.join(".well-known/acme-challenge"))?;
    fs::write(root.join("index.html"), b"site-home")?;
    fs::write(root.join("custom404.html"), b"TENANT_CUSTOM_404")?;
    fs::write(
        acme_dir.join(".well-known/acme-challenge/route_tok"),
        b"route_tok.thumbprint",
    )?;
    let allow_file = dir.write_file("allow.txt", b"203.0.113.0/24\n")?;
    let deny_file = dir.write_file("deny.txt", b"203.0.113.99/32\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="blocked"
}}
site "acme.test" {{
    root "{}"
    allow-list "{}" label="cdn"
    error-pages {{
        page 404 "custom404.html"
    }}
    rewrite {{
        rule "^/\\.well-known/acme-challenge/rewrite_out$" to="/index.html" label="leave-acme"
    }}
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
"#,
        kdl_path(&deny_file),
        kdl_path(&root),
        kdl_path(&allow_file),
        kdl_path(&acme_dir),
    );
    let (cfg, _) = parse_kdl("acme.kdl", &kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token("acme.test", "builtin_tok", "builtin_tok.keyauth".to_owned());
    let engine = HttpEngine::from_config(&cfg, Arc::clone(&acme), None, 8443)?;
    let buf = LineBuffer::default();
    let unlisted: IpAddr = "198.51.100.5".parse()?;
    let allowed_but_denied: IpAddr = "203.0.113.99".parse()?;
    let allowed_clean: IpAddr = "203.0.113.5".parse()?;

    // 1. Built-in ACME hit is exempt for unlisted peer.
    let (status, _, body) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/builtin_tok")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(unlisted, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"builtin_tok.keyauth");

    // 2. Eligible challenge route hit is exempt for unlisted peer.
    let (status, _, body) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/route_tok")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(unlisted, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"route_tok.thumbprint");
    let _ = buf.take_lines();

    // 3. Challenge route missing file (404) runs deferred allow-list BEFORE tenant 404 page.
    let (status, _, body) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/absent_tok")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(unlisted, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!String::from_utf8_lossy(&body).contains("TENANT_CUSTOM_404"));
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:cdn\"")));

    // 4. Internal rewrite leaving challenge route runs allow first, then deny second.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/rewrite_out")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(unlisted, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:cdn\"")));

    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/rewrite_out")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(allowed_but_denied, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"deny-list:blocked\""))
    );

    // 5. Non-GET/HEAD on ACME path: allow-list 403 runs before deferred 405; allowed peer gets 405.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/builtin_tok")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(unlisted, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let _ = buf.take_lines();

    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/builtin_tok")
            .header(HOST, "acme.test")
            .body(empty_http_body())?,
        &https_ctx(allowed_clean, Some("acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn allow_list_redirect_both_apis_missing_peer_and_welcome_unaffected() -> TestResult {
    let dir = TempDir::new("allow-redirect")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"ok")?;
    let allow_file = dir.write_file("allow.txt", b"203.0.113.10/32\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
}}
site "guarded.test" {{
    root "{}"
    log-tag "g-tag"
    allow-list "{}" label="only-edge"
}}
site "public.test" {{
    root "{}"
}}
"#,
        kdl_path(&root),
        kdl_path(&allow_file),
        kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("redir.kdl", &kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token("guarded.test", "redir_tok", "redir_tok.auth".to_owned());
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine = HttpEngine::from_config(&cfg, Arc::clone(&acme), Some(8443), 8443)?
        .with_security_log(Arc::clone(&sec_handle))?;
    let buf = LineBuffer::default();
    let unlisted: IpAddr = "198.51.100.20".parse()?;
    let listed: IpAddr = "203.0.113.10".parse()?;

    // Async redirect: unlisted peer -> 403 allow-list:only-edge, writes 1 access record with
    // scheme="http" and NO log_tag even with log-redirects off.
    let (status, headers, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/hello")
            .header(HOST, "guarded.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let lines = buf.take_lines();
    assert_eq!(
        lines.len(),
        1,
        "expected 1 redirect refusal access line: {lines:?}"
    );
    let l0 = lines.first().ok_or("missing line")?;
    assert!(
        l0.contains(&format!("referer=\"{EXPECTED_REDACTED_REFERER}\""))
            && l0.ends_with(" redacted=true deny=\"allow-list:only-edge\" scheme=\"http\""),
        "unexpected redirect refusal line: {l0}"
    );
    assert!(
        !l0.contains("log_tag="),
        "redirect refusal must omit log_tag: {l0}"
    );

    // Async redirect: listed peer -> 308 Permanent Redirect.
    let (status, _, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/hello")
            .header(HOST, "guarded.test")
            .body(empty_http_body())?,
        &http_ctx(listed),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert!(
        buf.take_lines().is_empty(),
        "log-redirects off keeps 308 silent"
    );

    // Async redirect: built-in ACME hit exempt for unlisted peer; unknown host preserved (421);
    // other site without allow-list redirects (308).
    let (status, _, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/redir_tok")
            .header(HOST, "guarded.test")
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/")
            .header(HOST, "unknown.test")
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);

    let (status, _, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/")
            .header(HOST, "public.test")
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);

    // Synchronous peerless redirect API (`handle_redirect` + `serve_https_redirect`):
    // missing peer fails configured allow list and writes 1 access record with scheme="http".
    let sync_req = Request::builder()
        .uri("/sync-path")
        .header(HOST, "guarded.test")
        .body(empty_http_body())?;
    let sync_resp = {
        let _guard = set_default(access_subscriber(&buf));
        engine.handle_redirect(&sync_req)
    };
    assert_eq!(sync_resp.status(), StatusCode::FORBIDDEN);
    {
        let _guard = set_default(access_subscriber(&buf));
        let _ = sync_resp.into_body().collect().await?;
    }
    let sync_lines = buf.take_lines();
    assert_eq!(
        sync_lines.len(),
        1,
        "sync redirect refusal must log once: {sync_lines:?}"
    );
    let sl = sync_lines.first().ok_or("missing sync line")?;
    assert!(
        sl.ends_with(" redacted=true deny=\"allow-list:only-edge\" scheme=\"http\""),
        "unexpected sync refusal line: {sl}"
    );

    let router =
        CompiledRouter::compile(&cfg, &Arc::new(miraserve_ai::AgentKeyRegistry::default()))?;
    let sync_fn_resp = serve_https_redirect(&sync_req, 8443, &cfg.server.limits, &router, &acme);
    assert_eq!(sync_fn_resp.status(), StatusCode::FORBIDDEN);

    let pub_sync_req = Request::builder()
        .uri("/sync-path")
        .header(HOST, "public.test")
        .body(empty_http_body())?;
    let pub_sync_resp = engine.handle_redirect(&pub_sync_req);
    assert_eq!(pub_sync_resp.status(), StatusCode::PERMANENT_REDIRECT);

    assert!(sec_handle.flush(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert_eq!(
        events.len(),
        2,
        "expected 2 redirect allow-list events (async + sync): {events:?}"
    );
    for ev in &events {
        assert_eq!(
            ev.get("kind").and_then(serde_json::Value::as_str),
            Some("allow-list")
        );
        assert_eq!(
            ev.get("action").and_then(serde_json::Value::as_str),
            Some("blocked")
        );
        assert_eq!(
            ev.get("rule").and_then(serde_json::Value::as_str),
            Some("allow-list:only-edge")
        );
        assert_eq!(ev.get("site").and_then(serde_json::Value::as_str), Some(""));
        assert_eq!(
            ev.get("status").and_then(serde_json::Value::as_u64),
            Some(403)
        );
    }
    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn allow_list_loader_shared_budget_role_cap_and_e322_including_reused_sets() -> TestResult {
    let dir = TempDir::new("loader-budget")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    let root_kdl = kdl_path(&root);
    let empty_file = dir.write_file("empty.txt", b"# only comments\n\n")?;
    let f1 = dir.write_file("f1.txt", b"192.0.2.1/32\n")?;
    let f2 = dir.write_file("f2.txt", b"192.0.2.2/32\n")?;
    let f3 = dir.write_file("f3.txt", b"192.0.2.3/32\n")?;
    let f4 = dir.write_file("f4.txt", b"192.0.2.4/32\n")?;

    // 1. Fresh empty allow-list -> E322.
    let kdl_empty = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "e.test" {{
    root "{root_kdl}"
    allow-list "{}" label="empty-allow"
}}
"#,
        kdl_path(&empty_file),
    );
    let (cfg_empty, _) = parse_kdl("empty.kdl", &kdl_empty)?;
    let err = load_deny_lists(&cfg_empty)
        .result
        .err()
        .ok_or("expected E322 for empty allow list")?;
    assert_eq!(err.code, "E322");

    // 2. Shared distinct-file budget counts deny-list-exempt + rate-limit-exempt + deny-list +
    //    allow-list together (cap 3 -> 4th distinct file fails E319).
    let kdl_budget = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list-exempt "{}"
    rate-limit-exempt "{}"
    deny-list "{}" label="d"
}}
site "b.test" {{
    root "{root_kdl}"
    allow-list "{}" label="a"
}}
"#,
        kdl_path(&f1),
        kdl_path(&f2),
        kdl_path(&f3),
        kdl_path(&f4),
    );
    let (cfg_budget, _) = parse_kdl("budget.kdl", &kdl_budget)?;
    let err = load_deny_lists_with_limits(
        &cfg_budget,
        None,
        3,
        64 * 1024 * 1024,
        512 * 1024 * 1024,
        4_000_000,
    )
    .result
    .err()
    .ok_or("expected E319 on shared distinct-file cap")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.ref_name, "sites[0].allow_lists[0]");

    // 3. Hard-link reuse by (dev, ino):
    //    (a) Empty file first loaded as valid server deny-list (0 entries), then reused via hard
    //        link as site allow-list -> E322.
    let empty_link = dir.path.join("empty-link.txt");
    fs::hard_link(&empty_file, &empty_link)?;
    let kdl_reused_empty = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="empty-deny"
}}
site "r.test" {{
    root "{root_kdl}"
    allow-list "{}" label="reused-allow"
}}
"#,
        kdl_path(&empty_file),
        kdl_path(&empty_link),
    );
    let (cfg_reused_empty, _) = parse_kdl("reused-empty.kdl", &kdl_reused_empty)?;
    let err = load_deny_lists(&cfg_reused_empty)
        .result
        .err()
        .ok_or("expected E322 on reused empty set")?;
    assert_eq!(err.code, "E322");
    assert_eq!(err.ref_name, "sites[0].allow_lists[0]");

    //    (b) 4,097-entry file first loaded as valid server deny-list, then reused via hard link as
    //        site allow-list OR server rate-limit-exempt -> E319 with exact overflow line 4097.
    let mut big = String::new();
    for i in 0_u32..4_097 {
        use std::fmt::Write as _;
        let a = 10 + (i >> 16);
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        let _ = writeln!(big, "{a}.{b}.{c}.1/32");
    }
    let big_file = dir.write_file("big.txt", big.as_bytes())?;
    let big_allow_link = dir.path.join("big-allow.txt");
    fs::hard_link(&big_file, &big_allow_link)?;
    let kdl_reused_big_allow = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="big-deny"
}}
site "r.test" {{
    root "{root_kdl}"
    allow-list "{}" label="big-allow"
}}
"#,
        kdl_path(&big_file),
        kdl_path(&big_allow_link),
    );
    let (cfg_big_allow, _) = parse_kdl("big-allow.kdl", &kdl_reused_big_allow)?;
    let err = load_deny_lists(&cfg_big_allow)
        .result
        .err()
        .ok_or("expected E319 on reused allow list over 4096 entries")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.line, Some(4_097));
    assert_eq!(err.ref_name, "sites[0].allow_lists[0]");

    let big_rl_exempt_link = dir.path.join("big-rl-exempt.txt");
    fs::hard_link(&big_file, &big_rl_exempt_link)?;
    let kdl_reused_big_exempt = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit-exempt "{}"
    deny-list "{}" label="big-deny"
}}
"#,
        kdl_path(&big_rl_exempt_link),
        kdl_path(&big_file),
    );
    let (cfg_big_exempt, _) = parse_kdl("big-exempt.kdl", &kdl_reused_big_exempt)?;
    let err = load_deny_lists(&cfg_big_exempt)
        .result
        .err()
        .ok_or("expected E319 on rate-limit-exempt over 4096 entries")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.line, Some(4_097));
    assert_eq!(err.ref_name, "server.rate_limit_exempt");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn server_rate_limit_order_shared_instance_and_single_charge_on_internal_destinations()
-> TestResult {
    let dir = TempDir::new("rl-order")?;
    let root = dir.path.join("www");
    fs::create_dir_all(root.join("sub"))?;
    fs::write(root.join("index.html"), b"home")?;
    fs::write(root.join("fallback.html"), b"fallback-ok")?;
    fs::write(root.join("sub/index.html"), b"sub-index")?;
    fs::write(root.join("app.php"), b"<?php echo 'ok';")?;

    let password_hash = bcrypt::hash("secret", 4)?;
    let users_file = dir.write_file(
        "users.htpasswd",
        format!("alice:{password_hash}\n").as_bytes(),
    )?;

    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = fcgi_listener.local_addr()?;
    let fcgi_task = tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((stream, _)) = fcgi_listener.accept().await {
                let _ = serve_fake_fastcgi_once(stream).await;
            }
        }
    });

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}}
site "order.test" {{
    root "{}"
    access {{
        deny "198.51.100.1/32"
        allow "all"
    }}
    basic-auth "{}" realm="area"
    preset "wordpress-hardened"
    bot-auth {{
        on-unverified-ai-ua "block"
    }}
    rate-limit requests=60 per="1m" burst=10
    rewrite {{
        rule "^/go-internal$" to="/missing-for-try-files" label="to-fallback"
    }}
    route "/missing-for-try-files" {{
        root "{}"
        try-files "$uri" "/fallback.html"
    }}
    route "/fallback.html" {{
        root "{}"
        static
        rate-limit requests=60 per="1m" burst=1
    }}
    route "/app.php" {{
        root "{}"
        fastcgi-pass "{}"
        rate-limit requests=60 per="1m" burst=1
    }}
    route "*.php" {{
        root "{}"
        fastcgi-pass "{}"
    }}
}}
site "other.test" {{
    root "{}"
}}
"#,
        kdl_path(&root),
        kdl_path(&users_file),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        fcgi_addr,
        kdl_path(&root),
        fcgi_addr,
        kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("order.kdl", &kdl)?;
    let engine =
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), Some(8443), 8443)?;
    let buf = LineBuffer::default();
    let basic_auth_hdr = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:secret")
    );

    // 1. Step 2 refusals (access, basic-auth, preset) run BEFORE step 3 server rate limit and
    //    do NOT charge the server limiter.
    let ip_step2: IpAddr = "198.51.100.1".parse()?;
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "order.test")
            .body(empty_http_body())?,
        &https_ctx(ip_step2, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Same IP hits `other.test` (no access deny): burst=1 was NOT consumed by the step-2 refusal!
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "other.test")
            .body(empty_http_body())?,
        &https_ctx(ip_step2, Some("other.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // Missing basic-auth and preset refusal also run BEFORE step 3 and do not consume burst=1.
    let ip_auth: IpAddr = "198.51.100.2".parse()?;
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "order.test")
            .body(empty_http_body())?,
        &https_ctx(ip_auth, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/xmlrpc.php")
            .header(HOST, "order.test")
            .header(AUTHORIZATION, basic_auth_hdr.as_str())
            .body(empty_http_body())?,
        &https_ctx(ip_auth, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Unverified AI User-Agent rejected by bot-auth also runs BEFORE step 3 without charging.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "order.test")
            .header(AUTHORIZATION, basic_auth_hdr.as_str())
            .header(USER_AGENT, "GPTBot/1.0")
            .body(empty_http_body())?,
        &https_ctx(ip_auth, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // First real passing request still succeeds (200 OK), proving neither 401, preset, nor
    // bot-auth charged the server limiter!
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "order.test")
            .header(AUTHORIZATION, basic_auth_hdr.as_str())
            .body(empty_http_body())?,
        &https_ctx(ip_auth, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let _ = buf.take_lines();

    // 2. Single shared server limiter across sites AND listeners: ip_auth already used burst=1 on
    //    `order.test`, so an immediate request to `other.test` returns 429 rate-limit:server!
    let (status, headers, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "other.test")
            .body(empty_http_body())?,
        &https_ctx(ip_auth, Some("other.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\""))
    );

    // Same shared server limiter across HTTPS and HTTP redirect listeners: consume a fresh peer's
    // burst=1 bucket on HTTPS, then check the same peer on the HTTP redirect listener -> 429.
    let ip_cross_listener: IpAddr = "198.51.100.20".parse()?;
    let (st_https, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "other.test")
            .body(empty_http_body())?,
        &https_ctx(ip_cross_listener, Some("other.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_https, StatusCode::OK);
    let _ = buf.take_lines();

    let (st_http_redir, redir_hdrs, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/after-https")
            .header(HOST, "other.test")
            .body(empty_http_body())?,
        &http_ctx(ip_cross_listener),
        &buf,
    )
    .await?;
    assert_eq!(st_http_redir, StatusCode::TOO_MANY_REQUESTS);
    assert!(redir_hdrs.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"") && l.contains("scheme=\"http\"")),
        "HTTP redirect listener must share the bucket consumed on HTTPS: {lines:?}"
    );

    // 3. Single charge across internal rewrite + try-files fallback: burst=1 must ALLOW the full
    //    single external request `/go-internal -> /missing-for-try-files -> /fallback.html`!
    let ip_internal: IpAddr = "198.51.100.3".parse()?;
    let (status, _, body) = send_logged(
        &engine,
        Request::builder()
            .uri("/go-internal")
            .header(HOST, "order.test")
            .header(AUTHORIZATION, basic_auth_hdr.as_str())
            .body(empty_http_body())?,
        &https_ctx(ip_internal, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"fallback-ok");
    // Second external request from the same IP hits server limiter 429.
    let (status, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/go-internal")
            .header(HOST, "order.test")
            .header(AUTHORIZATION, basic_auth_hdr.as_str())
            .body(empty_http_body())?,
        &https_ctx(ip_internal, Some("order.test")),
        &buf,
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let _ = buf.take_lines();

    // 4. FastCGI PATH_INFO script-owner route recheck preserved (with burst=10 server limiter on a
    //    separate engine so route recheck triggers 429 rate-limit:route).
    let kdl_fcgi = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=10 key="client-ip"
}}
site "fcgi.test" {{
    root "{}"
    route "/app.php" {{
        root "{}"
        fastcgi-pass "{}"
        rate-limit requests=60 per="1m" burst=1
    }}
    route "*.php" {{
        root "{}"
        fastcgi-pass "{}"
    }}
}}
"#,
        kdl_path(&root),
        kdl_path(&root),
        fcgi_addr,
        kdl_path(&root),
        fcgi_addr,
    );
    let (cfg_fcgi, _) = parse_kdl("fcgi.kdl", &kdl_fcgi)?;
    let engine_fcgi =
        HttpEngine::from_config(&cfg_fcgi, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let ip_fcgi: IpAddr = "198.51.100.4".parse()?;
    let (s1, _, _) = send_logged(
        &engine_fcgi,
        Request::builder()
            .uri("/app.php/extra")
            .header(HOST, "fcgi.test")
            .body(empty_http_body())?,
        &https_ctx(ip_fcgi, Some("fcgi.test")),
        &buf,
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    let _ = buf.take_lines();
    let (s2, _, _) = send_logged(
        &engine_fcgi,
        Request::builder()
            .uri("/app.php/extra")
            .header(HOST, "fcgi.test")
            .body(empty_http_body())?,
        &https_ctx(ip_fcgi, Some("fcgi.test")),
        &buf,
    )
    .await?;
    assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:route\""))
    );
    fcgi_task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn server_rate_limit_exempt_strict_policy_address_and_unusable_chain() -> TestResult {
    let dir = TempDir::new("rl-exempt")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"ok")?;

    // Part A: Direct loopback outside trusted-proxies matches its own address; untrusted XFF ignored.
    let exempt_direct = dir.write_file("exempt-direct.txt", b"127.0.0.1/32\n")?;
    let kdl_direct = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-exempt "{}"
}}
site "direct.test" {{
    root "{}"
    rate-limit requests=60 per="1m" burst=2
}}
"#,
        kdl_path(&exempt_direct),
        kdl_path(&root),
    );
    let (cfg_direct, _) = parse_kdl("direct.kdl", &kdl_direct)?;
    let engine_direct =
        HttpEngine::from_config(&cfg_direct, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let buf = LineBuffer::default();

    // Direct 127.0.0.1 skips server limiter (burst=1), but STILL hits site limiter (burst=2)!
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (status, _, _) = send_logged(
            &engine_direct,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "direct.test")
                .body(empty_http_body())?,
            &https_ctx(IpAddr::V4(Ipv4Addr::LOCALHOST), Some("direct.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
    }
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| l.contains("deny=\"rate-limit:site\"")),
        "rate-limit-exempt must skip only server limit, not site limit: {lines:?}"
    );

    // Untrusted peer sending X-Forwarded-For: 127.0.0.1 gets NO exemption.
    let untrusted: IpAddr = "198.51.100.25".parse()?;
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let (status, _, _) = send_logged(
            &engine_direct,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "direct.test")
                .header("x-forwarded-for", "127.0.0.1")
                .body(empty_http_body())?,
            &https_ctx(untrusted, Some("direct.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
    }
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\""))
    );

    // Part B: Trusted loopback proxy: exempt lists BOTH the proxy address `127.0.0.1` AND probe
    // address `192.0.2.1`. Listing the proxy address MUST NOT exempt forwarded clients OR
    // requests with an unknown/unusable forwarded chain!
    let exempt_proxy = dir.write_file("exempt-proxy.txt", b"127.0.0.1/32\n192.0.2.1/32\n")?;
    let kdl_proxy = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-exempt "{}"
}}
site "proxy.test" {{
    root "{}"
}}
"#,
        kdl_path(&exempt_proxy),
        kdl_path(&root),
    );
    let (cfg_proxy, _) = parse_kdl("proxy.kdl", &kdl_proxy)?;
    let engine_proxy =
        HttpEngine::from_config(&cfg_proxy, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let proxy_peer = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Forwarded probe `192.0.2.1` matches exempt file -> unlimited 200 OK.
    for _ in 0..3 {
        let (status, _, _) = send_logged(
            &engine_proxy,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "proxy.test")
                .header("x-forwarded-for", "192.0.2.1")
                .body(empty_http_body())?,
            &https_ctx(proxy_peer, Some("proxy.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
    }

    // 2. Client `198.51.100.30` behind trusted proxy `127.0.0.1` is NOT exempt even though
    //    `127.0.0.1` is in `rate-limit-exempt`.
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let (status, _, _) = send_logged(
            &engine_proxy,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "proxy.test")
                .header("x-forwarded-for", "198.51.100.30")
                .body(empty_http_body())?,
            &https_ctx(proxy_peer, Some("proxy.test")),
            &buf,
        )
        .await?;
        assert_eq!(status, expected);
    }
    let _ = buf.take_lines();

    // 3. Unusable forwarded chain (`not-an-ip`) AND missing X-Forwarded-For from trusted proxy
    //    `127.0.0.1` receive NO exemption (even though `127.0.0.1` is in `rate-limit-exempt`),
    //    are NOT refused for being unusable, and charge the peer bucket (`127.0.0.1`):
    //    1st request (unusable XFF) -> 200 OK (consumes peer bucket burst=1);
    //    2nd request (missing XFF) -> 429 rate-limit:server (same peer bucket `127.0.0.1`!).
    let (s1, _, _) = send_logged(
        &engine_proxy,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "proxy.test")
            .header("x-forwarded-for", "not-an-ip")
            .body(empty_http_body())?,
        &https_ctx(proxy_peer, Some("proxy.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        s1,
        StatusCode::OK,
        "unusable chain must never be refused for being unusable"
    );

    let (s2, _, _) = send_logged(
        &engine_proxy,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "proxy.test")
            .body(empty_http_body())?,
        &https_ctx(proxy_peer, Some("proxy.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        s2,
        StatusCode::TOO_MANY_REQUESTS,
        "unknown/unusable forwarded chains must share peer bucket without exemption"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\""))
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn server_rate_limit_acme_deferral_redirect_and_welcome_without_lists() -> TestResult {
    let dir = TempDir::new("rl-acme-redir-welcome")?;
    let root = dir.path.join("www");
    let acme_root = dir.path.join("acme");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(acme_root.join(".well-known/acme-challenge"))?;
    fs::write(root.join("index.html"), b"ok")?;
    fs::write(root.join("custom404.html"), b"TENANT_404_PAGE")?;
    fs::write(
        acme_root.join(".well-known/acme-challenge/good_tok"),
        b"good_tok.thumbprint",
    )?;
    let allow_file = dir.write_file("allow.txt", b"203.0.113.0/24\n")?;

    let buf = LineBuffer::default();
    let client: IpAddr = "198.51.100.60".parse()?;

    // Part A: Zero-site Welcome path with NO lists configured.
    let (cfg_welcome, _) = parse_kdl(
        "welcome-rl.kdl",
        r#"
server {
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}
"#,
    )?;
    let welcome_acme = Arc::new(AcmeChallengeStore::new());
    welcome_acme.set_http01_token("welcome.test", "w_tok", "w_tok.auth".to_owned());
    let (sec_w, sink_w) = start_memory_security_log()?;
    let engine_welcome =
        HttpEngine::from_config(&cfg_welcome, Arc::clone(&welcome_acme), None, 8443)?
            .with_security_log(Arc::clone(&sec_w))?;

    // Built-in ACME hit is exempt; POST ACME returns 405 before server limiter.
    for _ in 0..3 {
        let (st, _, _) = send_logged(
            &engine_welcome,
            Request::builder()
                .uri("/.well-known/acme-challenge/w_tok")
                .header(HOST, "welcome.test")
                .body(empty_http_body())?,
            &https_ctx(client, None),
            &buf,
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }
    let (st_405, _, _) = send_logged(
        &engine_welcome,
        Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/w_tok")
            .header(HOST, "welcome.test")
            .body(empty_http_body())?,
        &https_ctx(client, None),
        &buf,
    )
    .await?;
    assert_eq!(st_405, StatusCode::METHOD_NOT_ALLOWED);
    let _ = buf.take_lines();

    // Welcome page: 1st 200 OK, 2nd 429 rate-limit:server with Retry-After & security event.
    let (st1, _, _) = send_logged(
        &engine_welcome,
        Request::builder()
            .uri("/")
            .header(HOST, "welcome.test")
            .body(empty_http_body())?,
        &https_ctx(client, None),
        &buf,
    )
    .await?;
    assert_eq!(st1, StatusCode::OK);
    let _ = buf.take_lines();

    let (st2, hdrs2, _) = send_logged(
        &engine_welcome,
        Request::builder()
            .uri("/")
            .header(HOST, "welcome.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?,
        &https_ctx(client, None),
        &buf,
    )
    .await?;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs2.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| {
            l.contains(&format!("referer=\"{EXPECTED_REDACTED_REFERER}\""))
                && l.ends_with(" redacted=true deny=\"rate-limit:server\"")
        }),
        "unexpected Welcome 429 access line: {lines:?}"
    );
    assert!(sec_w.flush(Duration::from_secs(2)));
    let w_events = sink_w.take_json()?;
    assert_eq!(w_events.len(), 1);
    let wev = w_events.first().ok_or("missing welcome event")?;
    assert_eq!(
        wev.get("kind").and_then(serde_json::Value::as_str),
        Some("rate-limit")
    );
    assert_eq!(
        wev.get("action").and_then(serde_json::Value::as_str),
        Some("blocked")
    );
    assert_eq!(
        wev.get("rule").and_then(serde_json::Value::as_str),
        Some("rate-limit:server")
    );
    assert_eq!(
        wev.get("site").and_then(serde_json::Value::as_str),
        Some("")
    );
    assert_eq!(
        wev.get("status").and_then(serde_json::Value::as_u64),
        Some(429)
    );
    let _ = sec_w.shutdown_and_flush(Duration::from_secs(2));

    // Part B: Redirect (both async & sync) and ACME challenge route with NO lists configured.
    let kdl_no_lists = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}}
site "nolists.test" {{
    root "{}"
    log-tag "nl-tag"
    error-pages {{
        page 404 "custom404.html"
    }}
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
"#,
        kdl_path(&root),
        kdl_path(&acme_root),
    );
    let (cfg_nl, _) = parse_kdl("nolists.kdl", &kdl_no_lists)?;
    let nl_acme = Arc::new(AcmeChallengeStore::new());
    nl_acme.set_http01_token("nolists.test", "r_tok", "r_tok.auth".to_owned());
    let (sec_nl, sink_nl) = start_memory_security_log()?;
    let engine_nl = HttpEngine::from_config(&cfg_nl, Arc::clone(&nl_acme), Some(8443), 8443)?
        .with_security_log(Arc::clone(&sec_nl))?;

    // Eligible ACME challenge route hitting existing file never charges server limiter.
    for _ in 0..3 {
        let (st, _, _) = send_logged(
            &engine_nl,
            Request::builder()
                .uri("/.well-known/acme-challenge/good_tok")
                .header(HOST, "nolists.test")
                .body(empty_http_body())?,
            &https_ctx(client, Some("nolists.test")),
            &buf,
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }

    // Eligible ACME challenge route missing file transitions to non-exempt response:
    // 1st miss -> 404 (charges server limiter once); 2nd miss -> 429 BEFORE tenant 404 page!
    let (m1, _, _) = send_logged(
        &engine_nl,
        Request::builder()
            .uri("/.well-known/acme-challenge/absent_tok")
            .header(HOST, "nolists.test")
            .body(empty_http_body())?,
        &https_ctx(client, Some("nolists.test")),
        &buf,
    )
    .await?;
    assert_eq!(m1, StatusCode::NOT_FOUND);
    let (m2, hdrs_m2, body_m2) = send_logged(
        &engine_nl,
        Request::builder()
            .uri("/.well-known/acme-challenge/absent_tok")
            .header(HOST, "nolists.test")
            .body(empty_http_body())?,
        &https_ctx(client, Some("nolists.test")),
        &buf,
    )
    .await?;
    assert_eq!(m2, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs_m2.get(RETRY_AFTER).is_some());
    assert!(!String::from_utf8_lossy(&body_m2).contains("TENANT_404_PAGE"));
    let _ = buf.take_lines();

    // Async redirect with NO lists configured: built-in ACME exempt, POST ACME 405 before RL,
    // ordinary redirect charges server limiter (1st 308, 2nd 429 rate-limit:server with
    // scheme="http" and no log_tag).
    let redir_ip: IpAddr = "198.51.100.61".parse()?;
    let (st, _, _) = send_redirect_logged(
        &engine_nl,
        Request::builder()
            .uri("/.well-known/acme-challenge/r_tok")
            .header(HOST, "nolists.test")
            .body(empty_http_body())?,
        &http_ctx(redir_ip),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_redirect_logged(
        &engine_nl,
        Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/r_tok")
            .header(HOST, "nolists.test")
            .body(empty_http_body())?,
        &http_ctx(redir_ip),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    let (st, _, _) = send_redirect_logged(
        &engine_nl,
        Request::builder()
            .uri("/page")
            .header(HOST, "nolists.test")
            .body(empty_http_body())?,
        &http_ctx(redir_ip),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::PERMANENT_REDIRECT);
    let _ = buf.take_lines();

    let (st, hdrs, _) = send_redirect_logged(
        &engine_nl,
        Request::builder()
            .uri("/page")
            .header(HOST, "nolists.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?,
        &http_ctx(redir_ip),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert_eq!(lines.len(), 1);
    let rline = lines.first().ok_or("missing redirect 429 line")?;
    assert!(
        rline.ends_with(" redacted=true deny=\"rate-limit:server\" scheme=\"http\""),
        "unexpected redirect 429 line: {rline}"
    );
    assert!(!rline.contains("log_tag="));

    // Sync redirect API (`serve_https_redirect_with_telemetry`): 1st 308, 2nd 429 rate-limit:server.
    let router = CompiledRouter::compile(
        &cfg_nl,
        &Arc::new(miraserve_ai::AgentKeyRegistry::default()),
    )?;
    let tel = Arc::new(TelemetryRegistry::new());
    let sync_req = Request::builder()
        .uri("/sync")
        .header(HOST, "nolists.test")
        .body(empty_http_body())?;
    let r1 = serve_https_redirect_with_telemetry(
        &sync_req,
        8443,
        &cfg_nl.server.limits,
        &router,
        &nl_acme,
        &tel,
    );
    assert_eq!(r1.status(), StatusCode::PERMANENT_REDIRECT);
    let r2 = serve_https_redirect_with_telemetry(
        &sync_req,
        8443,
        &cfg_nl.server.limits,
        &router,
        &nl_acme,
        &tel,
    );
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r2.headers().get(RETRY_AFTER).is_some());

    // Part C: Deferred ACME transition with BOTH allow-list and server rate-limit -> allow runs
    // first (unlisted peer gets 403 allow-list:edge, NOT 429) without charging the server limiter.
    let kdl_both = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}}
site "both-acme.test" {{
    root "{}"
    allow-list "{}" label="edge"
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
site "open.test" {{
    root "{}"
}}
"#,
        kdl_path(&root),
        kdl_path(&allow_file),
        kdl_path(&acme_root),
        kdl_path(&root),
    );
    let (cfg_both, _) = parse_kdl("both-acme.kdl", &kdl_both)?;
    let engine_both =
        HttpEngine::from_config(&cfg_both, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let (st, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/.well-known/acme-challenge/absent_tok")
            .header(HOST, "both-acme.test")
            .body(empty_http_body())?,
        &https_ctx(client, Some("both-acme.test")),
        &buf,
    )
    .await?;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")));

    // After the deferred 403, the same peer still has its one allowed request on an unrestricted
    // site, and only the subsequent request hits 429 rate-limit:server.
    let (st_open_1, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "open.test")
            .body(empty_http_body())?,
        &https_ctx(client, Some("open.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        st_open_1,
        StatusCode::OK,
        "deferred allow-list 403 must not consume the peer's server rate-limit bucket"
    );
    let _ = buf.take_lines();
    let (st_open_2, _, _) = send_logged(
        &engine_both,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "open.test")
            .body(empty_http_body())?,
        &https_ctx(client, Some("open.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_open_2, StatusCode::TOO_MANY_REQUESTS);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\""))
    );

    assert!(sec_nl.flush(Duration::from_secs(2)));
    let nl_events = sink_nl.take_json()?;
    assert!(
        nl_events.iter().any(|e| {
            e.get("kind").and_then(serde_json::Value::as_str) == Some("rate-limit")
                && e.get("rule").and_then(serde_json::Value::as_str) == Some("rate-limit:server")
                && e.get("site").and_then(serde_json::Value::as_str) == Some("")
        }),
        "expected redirect rate-limit:server event: {nl_events:?}"
    );
    let _ = sec_nl.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn rate_limit_mode_detect_all_three_levels_paths_and_precedence() -> TestResult {
    let dir = TempDir::new("rl-detect")?;
    let root = dir.path.join("www");
    let acme_root = dir.path.join("acme");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(acme_root.join(".well-known/acme-challenge"))?;
    fs::write(root.join("index.html"), b"detect-ok")?;
    fs::write(root.join("fallback.html"), b"fb-ok")?;
    fs::write(root.join("script.php"), b"<?php echo 1;")?;

    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = fcgi_listener.local_addr()?;
    let fcgi_task = tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((stream, _)) = fcgi_listener.accept().await {
                let _ = serve_fake_fastcgi_once(stream).await;
            }
        }
    });

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-mode "detect"
}}
site "srv.test" {{
    root "{}"
    log-tag "t-srv"
    rate-limit requests=60 per="1m" burst=1
    rewrite {{
        rule "^/blocked$" deny=403 label="deny-me"
    }}
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
site "levels.test" {{
    root "{}"
    log-tag "t-lvl"
    file-cache "30s"
    rate-limit requests=60 per="1m" burst=1
    route "/limited" {{
        root "{}"
        static
        rate-limit requests=60 per="1m" burst=1
    }}
    route "/script.php" {{
        root "{}"
        fastcgi-pass "{}"
        rate-limit requests=60 per="1m" burst=1
    }}
    route "*.php" {{
        root "{}"
        fastcgi-pass "{}"
    }}
}}
"#,
        kdl_path(&root),
        kdl_path(&acme_root),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        fcgi_addr,
        kdl_path(&root),
        fcgi_addr,
    );
    let (cfg, _) = parse_kdl("detect.kdl", &kdl)?;
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine =
        HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), Some(8443), 8443)?
            .with_security_log(Arc::clone(&sec_handle))?;
    let buf = LineBuffer::default();

    let rl_detected_count = |eng: &HttpEngine| {
        metric_value(
            &eng.telemetry().render_prometheus(),
            "miraserve_security_events_total{kind=\"rate-limit\",action=\"detected\"}",
        )
    };
    let rl_block_count = |eng: &HttpEngine| {
        metric_value(
            &eng.telemetry().render_prometheus(),
            "miraserve_security_blocks_total{reason=\"rate_limit\"}",
        )
    };

    // 1. Server + site both over burst -> first cause (`rate-limit:server`) retained, 200 OK!
    let ip1: IpAddr = "198.51.100.70".parse()?;
    let (s1, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "srv.test")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("srv.test")),
        &buf,
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);
    let _ = buf.take_lines();

    let srv_det_before = rl_detected_count(&engine);
    let srv_blk_before = rl_block_count(&engine);
    let (s2, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "srv.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .header(USER_AGENT, "TestAgent/1.0")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("srv.test")),
        &buf,
    )
    .await?;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(
        rl_detected_count(&engine),
        srv_det_before + 1,
        "server-level detect must increment detected event counter by exactly 1"
    );
    assert_eq!(
        rl_block_count(&engine),
        srv_blk_before,
        "server-level detect must leave rate_limit block counter unchanged"
    );
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| {
            l.contains(&format!("referer=\"{EXPECTED_REDACTED_REFERER}\""))
                && l.ends_with(" redacted=true detect=\"rate-limit:server\" log_tag=\"t-srv\"")
        }),
        "expected detect=rate-limit:server on 200 OK: {lines:?}"
    );

    // 2. Later ENFORCED refusal (`rewrite deny`) takes precedence over earlier server RL detect!
    let (s3, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/blocked")
            .header(HOST, "srv.test")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("srv.test")),
        &buf,
    )
    .await?;
    assert_eq!(s3, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rewrite:deny-me\"") && !l.contains("detect=")),
        "enforced refusal must supersede rate-limit detect: {lines:?}"
    );

    // 3. Deferred ACME miss in detect mode:
    //    - On `srv.test` (where `site.rate-limit` is also over burst and not ACME-exempt),
    //      step 4 records `rate-limit:site` first while server RL is still deferred.
    let (s_acme_site, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "srv.test")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("srv.test")),
        &buf,
    )
    .await?;
    assert_eq!(s_acme_site, StatusCode::NOT_FOUND);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:site\"")),
        "site RL detect before deferred ACME miss keeps first cause rate-limit:site: {lines:?}"
    );

    //    - On a site without `site.rate-limit`, a deferred ACME miss transitions to 404 and
    //      emits `detect="rate-limit:server"`.
    let kdl_acme_srv = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-mode "detect"
}}
site "acme-det.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
"#,
        kdl_path(&root),
        kdl_path(&acme_root),
    );
    let (cfg_acme_srv, _) = parse_kdl("acme-det.kdl", &kdl_acme_srv)?;
    let engine_acme_srv = HttpEngine::from_config(
        &cfg_acme_srv,
        Arc::new(AcmeChallengeStore::new()),
        None,
        8443,
    )?;
    // Exhaust server burst=1 via ordinary request, then hit missing ACME challenge file.
    let _ = send_logged(
        &engine_acme_srv,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "acme-det.test")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("acme-det.test")),
        &buf,
    )
    .await?;
    let _ = buf.take_lines();
    let (s_acme, _, _) = send_logged(
        &engine_acme_srv,
        Request::builder()
            .uri("/.well-known/acme-challenge/missing_tok")
            .header(HOST, "acme-det.test")
            .body(empty_http_body())?,
        &https_ctx(ip1, Some("acme-det.test")),
        &buf,
    )
    .await?;
    assert_eq!(s_acme, StatusCode::NOT_FOUND);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:server\"")),
        "deferred ACME miss in detect mode must emit detect=rate-limit:server: {lines:?}"
    );

    // 4. Redirect path in detect mode returns 308 with detect="rate-limit:server".
    let (s_redir, _, _) = send_redirect_logged(
        &engine,
        Request::builder()
            .uri("/go")
            .header(HOST, "srv.test")
            .body(empty_http_body())?,
        &http_ctx(ip1),
        &buf,
    )
    .await?;
    assert_eq!(s_redir, StatusCode::PERMANENT_REDIRECT);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.ends_with(" redacted=true detect=\"rate-limit:server\" scheme=\"http\"")),
        "redirect in detect mode must emit detect=rate-limit:server: {lines:?}"
    );

    // 5. Site-only and route-only detect (without server rate-limit): cached route + FastCGI PATH_INFO!
    let kdl_site_route = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit-mode "detect"
}}
site "site-only.test" {{
    root "{}"
    rate-limit requests=60 per="1m" burst=1
}}
site "route-only.test" {{
    root "{}"
    file-cache "30s"
    route "/index.html" {{
        root "{}"
        static
        rate-limit requests=60 per="1m" burst=1
    }}
    route "/try-to-redir" {{
        root "{}"
        try-files "$uri" "/dest-redir"
    }}
    route "/dest-redir" {{
        redirect "/final" status=302
        rate-limit requests=60 per="1m" burst=1
    }}
    route "/script.php" {{
        root "{}"
        fastcgi-pass "{}"
        rate-limit requests=60 per="1m" burst=1
    }}
    route "*.php" {{
        root "{}"
        fastcgi-pass "{}"
    }}
}}
"#,
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        kdl_path(&root),
        fcgi_addr,
        kdl_path(&root),
        fcgi_addr,
    );
    let (cfg_sr, _) = parse_kdl("sr-detect.kdl", &kdl_site_route)?;
    let (sec_sr, sink_sr) = start_memory_security_log()?;
    let engine_sr =
        HttpEngine::from_config(&cfg_sr, Arc::new(AcmeChallengeStore::new()), None, 8443)?
            .with_security_log(Arc::clone(&sec_sr))?;

    let ip2: IpAddr = "198.51.100.71".parse()?;
    let (st_site_1, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "site-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("site-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_site_1, StatusCode::OK);
    let site_det_before = rl_detected_count(&engine_sr);
    let site_blk_before = rl_block_count(&engine_sr);
    let (st_site_2, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "site-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("site-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_site_2, StatusCode::OK);
    assert_eq!(
        rl_detected_count(&engine_sr),
        site_det_before + 1,
        "site-level detect must increment detected event counter by exactly 1"
    );
    assert_eq!(
        rl_block_count(&engine_sr),
        site_blk_before,
        "site-level detect must leave rate_limit block counter unchanged"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:site\""))
    );

    // Cached route-level detect.
    let (st_route_1, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_route_1, StatusCode::OK);
    let route_det_before = rl_detected_count(&engine_sr);
    let route_blk_before = rl_block_count(&engine_sr);
    let (st_route_2, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_route_2, StatusCode::OK);
    assert_eq!(
        rl_detected_count(&engine_sr),
        route_det_before + 1,
        "route-level cached detect must increment detected event counter by exactly 1"
    );
    assert_eq!(
        rl_block_count(&engine_sr),
        route_blk_before,
        "route-level cached detect must leave rate_limit block counter unchanged"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:route\""))
    );

    // FastCGI PATH_INFO route-level detect.
    let (st_fcgi_1, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/script.php/info")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_fcgi_1, StatusCode::OK);
    let fcgi_det_before = rl_detected_count(&engine_sr);
    let fcgi_blk_before = rl_block_count(&engine_sr);
    let (st_fcgi_2, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/script.php/info")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_fcgi_2, StatusCode::OK);
    assert_eq!(
        rl_detected_count(&engine_sr),
        fcgi_det_before + 1,
        "FastCGI route-level detect must increment detected event counter by exactly 1"
    );
    assert_eq!(
        rl_block_count(&engine_sr),
        fcgi_blk_before,
        "FastCGI route-level detect must leave rate_limit block counter unchanged"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:route\""))
    );

    // Internal destination (`try-files` -> redirect route) route-level detect.
    let (st_try_1, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/try-to-redir")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_try_1, StatusCode::FOUND);
    let try_det_before = rl_detected_count(&engine_sr);
    let try_blk_before = rl_block_count(&engine_sr);
    let (st_try_2, _, _) = send_logged(
        &engine_sr,
        Request::builder()
            .uri("/try-to-redir")
            .header(HOST, "route-only.test")
            .body(empty_http_body())?,
        &https_ctx(ip2, Some("route-only.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_try_2, StatusCode::FOUND);
    assert_eq!(
        rl_detected_count(&engine_sr),
        try_det_before + 1,
        "internal-destination route-level detect must increment detected event counter by exactly 1"
    );
    assert_eq!(
        rl_block_count(&engine_sr),
        try_blk_before,
        "internal-destination route-level detect must leave rate_limit block counter unchanged"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:route\""))
    );

    // Welcome detect mode.
    let (cfg_w_det, _) = parse_kdl(
        "welcome-detect.kdl",
        r#"
server {
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-mode "detect"
}
"#,
    )?;
    let engine_w_det =
        HttpEngine::from_config(&cfg_w_det, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    for _ in 0..2 {
        let (st, _, _) = send_logged(
            &engine_w_det,
            Request::builder()
                .uri("/")
                .header(HOST, "w.test")
                .body(empty_http_body())?,
            &https_ctx(ip2, None),
            &buf,
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
    }
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:server\""))
    );

    // Verify detect events never increment miraserve_security_blocks_total{reason="rate_limit"}.
    assert_eq!(
        metric_value(
            &engine.telemetry().render_prometheus(),
            "miraserve_security_blocks_total{reason=\"rate_limit\"}"
        ),
        0
    );
    assert!(sec_handle.flush(Duration::from_secs(2)));
    let evs = sec_sink.take_json()?;
    assert!(
        evs.iter().any(|e| {
            e.get("kind").and_then(serde_json::Value::as_str) == Some("rate-limit")
                && e.get("action").and_then(serde_json::Value::as_str) == Some("detected")
                && e.get("rule").and_then(serde_json::Value::as_str) == Some("rate-limit:server")
                && e.get("status").and_then(serde_json::Value::as_u64) == Some(429)
        }),
        "expected detected rate-limit:server event: {evs:?}"
    );
    assert!(sec_sr.flush(Duration::from_secs(2)));
    let sr_evs = sink_sr.take_json()?;
    assert!(sr_evs.iter().any(|e| {
        e.get("rule").and_then(serde_json::Value::as_str) == Some("rate-limit:site")
            && e.get("action").and_then(serde_json::Value::as_str) == Some("detected")
    }));
    assert!(sr_evs.iter().any(|e| {
        e.get("rule").and_then(serde_json::Value::as_str) == Some("rate-limit:route")
            && e.get("action").and_then(serde_json::Value::as_str) == Some("detected")
    }));

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    let _ = sec_sr.shutdown_and_flush(Duration::from_secs(2));
    fcgi_task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn server_rate_limit_reload_preserves_state_and_rereads_exempt_file() -> TestResult {
    let dir = TempDir::new("rl-reload")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"reload-ok")?;
    let exempt_file = dir.write_file("exempt.txt", b"192.0.2.1/32\n")?;
    let exempt_candidate = dir.write_file("exempt-candidate.txt", b"203.0.113.51/32\n")?;
    let allow_file = dir.write_file("allow.txt", b"203.0.113.0/24\n")?;
    let empty_allow_file = dir.write_file("allow-empty.txt", b"# empty allow list\n")?;

    let make_kdl = |requests: u32, burst: u32, exempt: &Path, allow: &Path| {
        format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests={requests} per="1m" burst={burst} key="client-ip"
    rate-limit-exempt "{}"
}}
site "reload.test" {{
    root "{}"
    allow-list "{}" label="edge"
}}
"#,
            kdl_path(exempt),
            kdl_path(&root),
            kdl_path(allow),
        )
    };
    let (cfg1, _) = parse_kdl("r1.kdl", &make_kdl(60, 1, &exempt_file, &allow_file))?;
    let engine = HttpEngine::from_config(&cfg1, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let buf = LineBuffer::default();
    let ip_a: IpAddr = "203.0.113.50".parse()?;
    let ip_b: IpAddr = "203.0.113.51".parse()?;
    let ip_unlisted: IpAddr = "198.51.100.99".parse()?;

    // Unlisted peer is refused by the initial allow list.
    let (su_init, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_unlisted, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(su_init, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")));

    // Exhaust burst=1 for both ip_a and ip_b.
    for ip in [ip_a, ip_b] {
        let (s1, _, _) = send_logged(
            &engine,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "reload.test")
                .body(empty_http_body())?,
            &https_ctx(ip, Some("reload.test")),
            &buf,
        )
        .await?;
        assert_eq!(s1, StatusCode::OK);
        let (s2, _, _) = send_logged(
            &engine,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "reload.test")
                .body(empty_http_body())?,
            &https_ctx(ip, Some("reload.test")),
            &buf,
        )
        .await?;
        assert_eq!(s2, StatusCode::TOO_MANY_REQUESTS);
    }

    // Update exempt file on disk to add ip_a, then reload with UNCHANGED server.rate-limit settings.
    dir.write_file("exempt.txt", b"192.0.2.1/32\n203.0.113.50/32\n")?;
    let (cfg2, _) = parse_kdl("r2.kdl", &make_kdl(60, 1, &exempt_file, &allow_file))?;
    engine.reload(&cfg2)?;

    // ip_a is now exempt because the exempt file was re-read on reload.
    let (sa, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_a, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        sa,
        StatusCode::OK,
        "updated rate-limit-exempt must take effect on reload"
    );

    // ip_b is STILL throttled because server GCRA state survived the unchanged-settings reload!
    let (sb, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_b, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        sb,
        StatusCode::TOO_MANY_REQUESTS,
        "GCRA state must survive unchanged reload"
    );
    let _ = buf.take_lines();

    // Failed reload candidate: changed limiter settings (requests=600, burst=5), changed exemption
    // (exempts ip_b and drops ip_a), and an empty allow list -> rejected with E322, leaving the
    // serving engine's allow decision, exemption, and exhausted bucket completely unchanged.
    let (cfg_bad, _) = parse_kdl(
        "r-bad.kdl",
        &make_kdl(600, 5, &exempt_candidate, &empty_allow_file),
    )?;
    let Err(reload_err) = engine.reload(&cfg_bad) else {
        return Err("expected empty allow list reload candidate to fail with E322".into());
    };
    assert!(
        reload_err.to_string().contains("E322"),
        "expected E322 on failed reload, got: {reload_err}"
    );

    // Old allow decision unchanged.
    let (unlisted_after_fail, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_unlisted, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(unlisted_after_fail, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")),
        "failed reload must keep the old allow-list decision: {lines:?}"
    );

    // Old exemption unchanged (ip_a stays exempt across repeated requests).
    for _ in 0..2 {
        let (exempt_after_fail, _, _) = send_logged(
            &engine,
            Request::builder()
                .uri("/index.html")
                .header(HOST, "reload.test")
                .body(empty_http_body())?,
            &https_ctx(ip_a, Some("reload.test")),
            &buf,
        )
        .await?;
        assert_eq!(
            exempt_after_fail,
            StatusCode::OK,
            "failed reload must keep the old rate-limit-exempt set"
        );
    }
    let _ = buf.take_lines();

    // Old exhausted bucket unchanged (ip_b stays throttled despite candidate burst=5 and candidate exempt).
    let (throttled_after_fail, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_b, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        throttled_after_fail,
        StatusCode::TOO_MANY_REQUESTS,
        "failed reload must keep the old exhausted bucket"
    );
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"")),
        "expected rate-limit:server refusal after failed reload: {lines:?}"
    );

    // Reload with CHANGED burst=2 -> fresh GCRA state allows ip_b again!
    let (cfg3, _) = parse_kdl("r3.kdl", &make_kdl(60, 2, &exempt_file, &allow_file))?;
    engine.reload(&cfg3)?;
    let (sb_fresh, _, _) = send_logged(
        &engine,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "reload.test")
            .body(empty_http_body())?,
        &https_ctx(ip_b, Some("reload.test")),
        &buf,
    )
    .await?;
    assert_eq!(
        sb_fresh,
        StatusCode::OK,
        "changed rate-limit settings must reset state"
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn acme_route_markdown_sibling_resolves_server_rate_limit_while_token_stays_exempt()
-> TestResult {
    let dir = TempDir::new("acme-md-sibling")?;
    let root = dir.path.join("www");
    let acme_root = dir.path.join("acme");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(acme_root.join(".well-known/acme-challenge"))?;
    fs::write(root.join("index.html"), b"home")?;
    let token_bytes = b"sib_tok.keyauth";
    let md_bytes = b"# Authored Markdown sibling\n0123456789abcdef\n";
    let plain_token_bytes = b"plain_tok.keyauth";
    fs::write(
        acme_root.join(".well-known/acme-challenge/sib_tok"),
        token_bytes,
    )?;
    fs::write(
        acme_root.join(".well-known/acme-challenge/sib_tok.md"),
        md_bytes,
    )?;
    fs::write(
        acme_root.join(".well-known/acme-challenge/plain_tok"),
        plain_token_bytes,
    )?;

    let make_kdl = |mode: &str| {
        format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-mode "{mode}"
}}
site "acme-md.test" {{
    root "{}"
    route "/.well-known/acme-challenge/*" {{
        root "{}"
        static
    }}
}}
"#,
            kdl_path(&root),
            kdl_path(&acme_root),
        )
    };

    // Part A: Enforced mode — probe valid 200, 206, and 304 sibling responses with an unexhausted
    // client first, then verify an exhausted client gets 429 for all three while the token file
    // itself stays exempt.
    let (cfg_on, _) = parse_kdl("acme-md-on.kdl", &make_kdl("on"))?;
    let engine_on =
        HttpEngine::from_config(&cfg_on, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let buf = LineBuffer::default();

    let probe_200: IpAddr = "198.51.100.11".parse()?;
    let (probe_ok_status, probe_ok_headers, probe_ok_body) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .body(empty_http_body())?,
        &https_ctx(probe_200, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(probe_ok_status, StatusCode::OK);
    assert_eq!(
        probe_ok_headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(probe_ok_body.as_ref(), md_bytes);
    let sibling_etag = probe_ok_headers.get(ETAG).cloned();

    let probe_206: IpAddr = "198.51.100.12".parse()?;
    let (probe_partial_status, _, probe_partial_body) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .header(RANGE, "bytes=0-7")
            .body(empty_http_body())?,
        &https_ctx(probe_206, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(probe_partial_status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(probe_partial_body.as_ref(), &md_bytes[..8]);

    let probe_304: IpAddr = "198.51.100.13".parse()?;
    let mut probe_cond_req = Request::builder()
        .uri("/.well-known/acme-challenge/sib_tok")
        .header(HOST, "acme-md.test")
        .header(ACCEPT, "text/markdown");
    if let Some(etag) = &sibling_etag {
        probe_cond_req = probe_cond_req.header(IF_NONE_MATCH, etag.clone());
    } else {
        probe_cond_req = probe_cond_req.header(IF_MODIFIED_SINCE, "Wed, 21 Oct 2099 07:28:00 GMT");
    }
    let (probe_not_mod_status, _, _) = send_logged(
        &engine_on,
        probe_cond_req.body(empty_http_body())?,
        &https_ctx(probe_304, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(probe_not_mod_status, StatusCode::NOT_MODIFIED);
    let _ = buf.take_lines();

    // Exhaust client burst=1 on an ordinary path.
    let exhausted: IpAddr = "198.51.100.14".parse()?;
    let (st_use, _, _) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "acme-md.test")
            .body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_use, StatusCode::OK);
    let _ = buf.take_lines();

    // Exhausted client asking the ACME-route .md sibling gets 429 for 200, 206, and 304.
    let (st_200, hdr_200, _) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_200, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdr_200.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"")),
        "expected rate-limit:server 429 for sibling 200: {lines:?}"
    );

    let (st_206, hdr_206, _) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .header(RANGE, "bytes=0-7")
            .body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_206, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdr_206.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"")),
        "expected rate-limit:server 429 for sibling 206: {lines:?}"
    );

    let mut req_304 = Request::builder()
        .uri("/.well-known/acme-challenge/sib_tok")
        .header(HOST, "acme-md.test")
        .header(ACCEPT, "text/markdown");
    if let Some(etag) = &sibling_etag {
        req_304 = req_304.header(IF_NONE_MATCH, etag.clone());
    } else {
        req_304 = req_304.header(IF_MODIFIED_SINCE, "Wed, 21 Oct 2099 07:28:00 GMT");
    }
    let (st_304, hdr_304, _) = send_logged(
        &engine_on,
        req_304.body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_304, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdr_304.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"")),
        "expected rate-limit:server 429 for sibling 304: {lines:?}"
    );

    // The token file itself is still served to the exhausted client.
    let (st_tok, _, body_tok) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_tok, StatusCode::OK);
    assert_eq!(body_tok.as_ref(), token_bytes);

    let (st_plain, _, body_plain) = send_logged(
        &engine_on,
        Request::builder()
            .uri("/.well-known/acme-challenge/plain_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .body(empty_http_body())?,
        &https_ctx(exhausted, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_plain, StatusCode::OK);
    assert_eq!(body_plain.as_ref(), plain_token_bytes);
    let _ = buf.take_lines();

    // Part B: Detect mode — event is emitted and sibling is served; token file emits no detect.
    let (cfg_det, _) = parse_kdl("acme-md-det.kdl", &make_kdl("detect"))?;
    let (sec_handle, sec_sink) = start_memory_security_log()?;
    let engine_det =
        HttpEngine::from_config(&cfg_det, Arc::new(AcmeChallengeStore::new()), None, 8443)?
            .with_security_log(Arc::clone(&sec_handle))?;
    let det_ip: IpAddr = "198.51.100.15".parse()?;
    let (st_warm, _, _) = send_logged(
        &engine_det,
        Request::builder()
            .uri("/index.html")
            .header(HOST, "acme-md.test")
            .body(empty_http_body())?,
        &https_ctx(det_ip, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_warm, StatusCode::OK);
    let _ = buf.take_lines();

    let det_before = metric_value(
        &engine_det.telemetry().render_prometheus(),
        "miraserve_security_events_total{kind=\"rate-limit\",action=\"detected\"}",
    );
    let blk_before = metric_value(
        &engine_det.telemetry().render_prometheus(),
        "miraserve_security_blocks_total{reason=\"rate_limit\"}",
    );
    let (st_sib_det, hdr_sib_det, body_sib_det) = send_logged(
        &engine_det,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .header(ACCEPT, "text/markdown")
            .body(empty_http_body())?,
        &https_ctx(det_ip, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_sib_det, StatusCode::OK);
    assert_eq!(
        hdr_sib_det.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("text/markdown; charset=utf-8")
    );
    assert_eq!(body_sib_det.as_ref(), md_bytes);
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("detect=\"rate-limit:server\"")),
        "expected detect=rate-limit:server when serving ACME-route .md sibling: {lines:?}"
    );
    assert_eq!(
        metric_value(
            &engine_det.telemetry().render_prometheus(),
            "miraserve_security_events_total{kind=\"rate-limit\",action=\"detected\"}",
        ),
        det_before + 1
    );
    assert_eq!(
        metric_value(
            &engine_det.telemetry().render_prometheus(),
            "miraserve_security_blocks_total{reason=\"rate_limit\"}",
        ),
        blk_before
    );
    assert!(sec_handle.flush(Duration::from_secs(2)));
    let events = sec_sink.take_json()?;
    assert!(
        events.iter().any(|e| {
            e.get("kind").and_then(serde_json::Value::as_str) == Some("rate-limit")
                && e.get("action").and_then(serde_json::Value::as_str) == Some("detected")
                && e.get("rule").and_then(serde_json::Value::as_str) == Some("rate-limit:server")
                && e.get("status").and_then(serde_json::Value::as_u64) == Some(429)
        }),
        "expected rate-limit:server detected event for .md sibling: {events:?}"
    );

    // Token file itself stays exempt in detect mode as well (no detect event emitted).
    let det_before_tok = metric_value(
        &engine_det.telemetry().render_prometheus(),
        "miraserve_security_events_total{kind=\"rate-limit\",action=\"detected\"}",
    );
    let (st_tok_det, _, body_tok_det) = send_logged(
        &engine_det,
        Request::builder()
            .uri("/.well-known/acme-challenge/sib_tok")
            .header(HOST, "acme-md.test")
            .body(empty_http_body())?,
        &https_ctx(det_ip, Some("acme-md.test")),
        &buf,
    )
    .await?;
    assert_eq!(st_tok_det, StatusCode::OK);
    assert_eq!(body_tok_det.as_ref(), token_bytes);
    let lines = buf.take_lines();
    assert!(
        lines.iter().all(|l| !l.contains("detect=")),
        "token file itself must remain exempt in detect mode: {lines:?}"
    );
    assert_eq!(
        metric_value(
            &engine_det.telemetry().render_prometheus(),
            "miraserve_security_events_total{kind=\"rate-limit\",action=\"detected\"}",
        ),
        det_before_tok
    );

    let _ = sec_handle.shutdown_and_flush(Duration::from_secs(2));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn redirect_ordering_without_server_deny_lists_preserves_acme_and_enforces_before_308()
-> TestResult {
    let dir = TempDir::new("redir-order")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"ok")?;
    let allow_file = dir.write_file("allow.txt", b"203.0.113.10/32\n")?;
    let buf = LineBuffer::default();

    // 1. Zero-site server with ONLY server.rate-limit serves a pending in-memory ACME token on
    //    both async and sync redirect APIs (even for an exhausted peer).
    let (cfg_zero, _) = parse_kdl(
        "zero-rl.kdl",
        r#"
server {
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}
"#,
    )?;
    let acme_zero = Arc::new(AcmeChallengeStore::new());
    acme_zero.set_http01_token("zero.test", "pending_tok", "pending_tok.keyauth".to_owned());
    let engine_zero = HttpEngine::from_config(&cfg_zero, Arc::clone(&acme_zero), Some(8443), 8443)?;
    let peer: IpAddr = "198.51.100.31".parse()?;
    // Exhaust bucket on Welcome first.
    let (sw1, _, _) = send_logged(
        &engine_zero,
        Request::builder()
            .uri("/")
            .header(HOST, "zero.test")
            .body(empty_http_body())?,
        &https_ctx(peer, None),
        &buf,
    )
    .await?;
    assert_eq!(sw1, StatusCode::OK);
    let _ = buf.take_lines();

    // Async redirect API serves the pending in-memory token.
    let (async_zero_status, _, async_zero_body) = send_redirect_logged(
        &engine_zero,
        Request::builder()
            .uri("/.well-known/acme-challenge/pending_tok")
            .header(HOST, "zero.test")
            .body(empty_http_body())?,
        &http_ctx(peer),
        &buf,
    )
    .await?;
    assert_eq!(async_zero_status, StatusCode::OK);
    assert_eq!(async_zero_body.as_ref(), b"pending_tok.keyauth");

    // Sync redirect APIs (`handle_redirect` + `serve_https_redirect_with_telemetry`) serve it too.
    let sync_acme_req = Request::builder()
        .uri("/.well-known/acme-challenge/pending_tok")
        .header(HOST, "zero.test")
        .body(empty_http_body())?;
    let sync_engine_resp = engine_zero.handle_redirect(&sync_acme_req);
    assert_eq!(sync_engine_resp.status(), StatusCode::OK);
    let sync_engine_body = sync_engine_resp.into_body().collect().await?.to_bytes();
    assert_eq!(sync_engine_body.as_ref(), b"pending_tok.keyauth");

    let router_zero = CompiledRouter::compile(
        &cfg_zero,
        &Arc::new(miraserve_ai::AgentKeyRegistry::default()),
    )?;
    let tel_zero = Arc::new(TelemetryRegistry::new());
    let resp_z_fn = serve_https_redirect_with_telemetry(
        &sync_acme_req,
        8443,
        &cfg_zero.server.limits,
        &router_zero,
        &acme_zero,
        &tel_zero,
    );
    assert_eq!(resp_z_fn.status(), StatusCode::OK);
    let body_z_fn = resp_z_fn.into_body().collect().await?.to_bytes();
    assert_eq!(body_z_fn.as_ref(), b"pending_tok.keyauth");

    // 2. Unrelated site's allow list does not change the released ACME 405 for an unknown host,
    //    while a matched allow-listed site refuses an unlisted peer's ordinary 308 and an
    //    exhausted peer gets 429 instead of 308 (both async and sync redirect APIs).
    let kdl_policy = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}}
site "guarded.test" {{
    root "{}"
    allow-list "{}" label="edge"
}}
site "open.test" {{
    root "{}"
}}
"#,
        kdl_path(&root),
        kdl_path(&allow_file),
        kdl_path(&root),
    );
    let (cfg_pol, _) = parse_kdl("pol-redir.kdl", &kdl_policy)?;
    let acme_pol = Arc::new(AcmeChallengeStore::new());
    let engine_pol = HttpEngine::from_config(&cfg_pol, Arc::clone(&acme_pol), Some(8443), 8443)?;
    let listed: IpAddr = "203.0.113.10".parse()?;
    let unlisted: IpAddr = "198.51.100.32".parse()?;

    // Async + sync: unknown host POST on ACME challenge path keeps released 405 Method Not Allowed.
    let (st_405_async, hdr_405_async, _) = send_redirect_logged(
        &engine_pol,
        Request::builder()
            .method(Method::POST)
            .uri("/.well-known/acme-challenge/any_tok")
            .header(HOST, "unknown.test")
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(st_405_async, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        hdr_405_async.get(ALLOW).and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    let req_405_sync = Request::builder()
        .method(Method::POST)
        .uri("/.well-known/acme-challenge/any_tok")
        .header(HOST, "unknown.test")
        .body(empty_http_body())?;
    let resp_405_sync = engine_pol.handle_redirect(&req_405_sync);
    assert_eq!(resp_405_sync.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        resp_405_sync
            .headers()
            .get(ALLOW)
            .and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    let router_pol = CompiledRouter::compile(
        &cfg_pol,
        &Arc::new(miraserve_ai::AgentKeyRegistry::default()),
    )?;
    let tel_pol = Arc::new(TelemetryRegistry::new());
    let resp_405_fn = serve_https_redirect_with_telemetry(
        &req_405_sync,
        8443,
        &cfg_pol.server.limits,
        &router_pol,
        &acme_pol,
        &tel_pol,
    );
    assert_eq!(resp_405_fn.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        resp_405_fn
            .headers()
            .get(ALLOW)
            .and_then(|v| v.to_str().ok()),
        Some("GET, HEAD")
    );

    // Async + sync: matched allow-listed site refuses unlisted/peerless ordinary 308 with 403.
    let _ = buf.take_lines();
    let (st_al_async, _, _) = send_redirect_logged(
        &engine_pol,
        Request::builder()
            .uri("/docs")
            .header(HOST, "guarded.test")
            .body(empty_http_body())?,
        &http_ctx(unlisted),
        &buf,
    )
    .await?;
    assert_eq!(st_al_async, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    assert!(lines.iter().any(|l| l.contains("deny=\"allow-list:edge\"")));

    // Listed peer on guarded.test gets 308 first, then 429 on 2nd request (rate limit after allow).
    let (st_ok_async, _, _) = send_redirect_logged(
        &engine_pol,
        Request::builder()
            .uri("/docs")
            .header(HOST, "guarded.test")
            .body(empty_http_body())?,
        &http_ctx(listed),
        &buf,
    )
    .await?;
    assert_eq!(st_ok_async, StatusCode::PERMANENT_REDIRECT);

    let (st_429_async, hdr_429_async, _) = send_redirect_logged(
        &engine_pol,
        Request::builder()
            .uri("/docs")
            .header(HOST, "guarded.test")
            .body(empty_http_body())?,
        &http_ctx(listed),
        &buf,
    )
    .await?;
    assert_eq!(st_429_async, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdr_429_async.get(RETRY_AFTER).is_some());
    let lines = buf.take_lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("deny=\"rate-limit:server\"") && l.contains("scheme=\"http\""))
    );

    // Sync redirect APIs: matched allow-listed site refuses peerless 308 with 403.
    let sync_allow_req = Request::builder()
        .uri("/docs")
        .header(HOST, "guarded.test")
        .body(empty_http_body())?;
    assert_eq!(
        engine_pol.handle_redirect(&sync_allow_req).status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        serve_https_redirect_with_telemetry(
            &sync_allow_req,
            8443,
            &cfg_pol.server.limits,
            &router_pol,
            &acme_pol,
            &tel_pol,
        )
        .status(),
        StatusCode::FORBIDDEN
    );

    // Sync redirect APIs: exhausted peer gets 429 instead of 308 on unrestricted site.
    let sync_limit_req = Request::builder()
        .uri("/docs")
        .header(HOST, "open.test")
        .body(empty_http_body())?;
    let r_eng_1 = engine_pol.handle_redirect(&sync_limit_req);
    assert_eq!(r_eng_1.status(), StatusCode::PERMANENT_REDIRECT);
    let r_eng_2 = engine_pol.handle_redirect(&sync_limit_req);
    assert_eq!(r_eng_2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_eng_2.headers().get(RETRY_AFTER).is_some());

    let r_fn_1 = serve_https_redirect_with_telemetry(
        &sync_limit_req,
        8443,
        &cfg_pol.server.limits,
        &router_pol,
        &acme_pol,
        &tel_pol,
    );
    assert_eq!(r_fn_1.status(), StatusCode::PERMANENT_REDIRECT);
    let r_fn_2 = serve_https_redirect_with_telemetry(
        &sync_limit_req,
        8443,
        &cfg_pol.server.limits,
        &router_pol,
        &acme_pol,
        &tel_pol,
    );
    assert_eq!(r_fn_2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r_fn_2.headers().get(RETRY_AFTER).is_some());

    Ok(())
}
