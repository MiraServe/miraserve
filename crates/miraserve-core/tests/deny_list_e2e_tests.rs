//! End-to-end protocol tests (H2, H3, plain-HTTP `http "serve"`, `OPTIONS *`, `CONNECT`)
//! for deny lists (finding #25), both-sink (direct text + tracing) fixed-input access-log
//! verification across all six deny causes, directory index, FastCGI script recheck, and
//! `(scheme, log_tag)` combinations (finding #29), plus startup/reload 4,097-key cap (finding #15).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf as _, Bytes};
use http::header::{CACHE_CONTROL, HOST};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use miraserve_config::{ConfigStore, parse_kdl};
use miraserve_core::{ListenerKind, MiraServeServer, ServerOptions};
use miraserve_http::{
    HttpEngine, RequestContext, TlsConnectionInfo, empty_http_body, handle_h3_request,
    test_access_log_sink_override_guard,
};
use miraserve_tls::{AcmeChallengeStore, build_crypto_provider};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
struct CapturedAccess {
    fields: BTreeMap<String, String>,
    as_str: BTreeSet<String>,
}

#[derive(Default)]
struct AccessVisitor {
    fields: BTreeMap<String, String>,
    as_str: BTreeSet<String>,
}

impl Visit for AccessVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
        self.as_str.insert(field.name().to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

static EVENTS: Mutex<Vec<CapturedAccess>> = Mutex::new(Vec::new());

struct GlobalAccessSub;

impl Subscriber for GlobalAccessSub {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "miraserve::access" && *metadata.level() <= Level::INFO
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() != "miraserve::access" {
            return;
        }
        let mut visitor = AccessVisitor::default();
        event.record(&mut visitor);
        EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedAccess {
                fields: visitor.fields,
                as_str: visitor.as_str,
            });
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

fn serial_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn clear_events() {
    EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

fn snapshot_events() -> Vec<CapturedAccess> {
    EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn run_e2e<F>(f: F) -> TestResult
where
    F: std::future::Future<Output = TestResult>,
{
    let _guard = serial_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = tracing::subscriber::set_global_default(GlobalAccessSub);
    clear_events();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let res = rt.block_on(f);
    drop(rt);
    res
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "ms-dl-e2e-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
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

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn kdl_escape_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            other => out.push(other),
        }
    }
    out
}

fn build_tls_client(
    cert_pem: &str,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    roots.add_parsable_certificates(certs);
    let mut cfg = ClientConfig::builder_with_provider(build_crypto_provider(true))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(cfg))
}

async fn spawn_counting_backend()
-> Result<(u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nBACKEND_OK",
                    )
                    .await;
                let _ = sock.flush().await;
            });
        }
    });
    Ok((port, hits, handle))
}

async fn h3_send(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    req: Request<()>,
) -> Result<(StatusCode, http::HeaderMap, Vec<u8>), Box<dyn std::error::Error>> {
    let mut stream = send.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            body.extend_from_slice(slice);
            let n = slice.len();
            chunk.advance(n);
        }
    }
    Ok((status, headers, body))
}

/// Normalizes ONLY the dynamic ISO-8601 timestamp prefix, 26-char `request_id`, and numeric
/// `latency_us` from a direct text access-log line so the entire fixed record is compared
/// byte-for-byte, requiring exactly one trailing LF (P2-11, P2-7).
fn normalize_direct_access_line(raw: &str) -> Result<String, String> {
    let trimmed = raw
        .strip_suffix('\n')
        .ok_or_else(|| format!("direct access-log line missing trailing LF: {raw:?}"))?;
    let (ts, rest) = trimmed
        .split_once("  INFO http request ")
        .ok_or_else(|| format!("missing access-log header: {trimmed}"))?;
    if !ts.ends_with('Z')
        || !ts.contains('T')
        || !ts
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b'T' | b'Z'))
    {
        return Err(format!("unexpected timestamp `{ts}` in {trimmed}"));
    }
    let (prefix_and_id, after_proto_marker) = rest
        .split_once(" proto=")
        .ok_or_else(|| format!("missing proto= in line: {trimmed}"))?;
    let (msg_part, req_id) = prefix_and_id
        .split_once(" request_id=")
        .ok_or_else(|| format!("missing request_id= in line: {trimmed}"))?;
    if req_id.len() != 26 || !req_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!(
            "unexpected request_id format `{req_id}` in {trimmed}"
        ));
    }
    let (before_latency, after_latency_key) = after_proto_marker
        .split_once(" latency_us=")
        .ok_or_else(|| format!("missing latency_us= in line: {trimmed}"))?;
    let (latency_digits, after_latency) = after_latency_key
        .split_once(' ')
        .ok_or_else(|| format!("missing space after latency_us in line: {trimmed}"))?;
    if latency_digits.is_empty() || !latency_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "unexpected latency_us `{latency_digits}` in {trimmed}"
        ));
    }
    Ok(format!(
        "<TIME>  INFO http request {msg_part} request_id=<ID> proto={before_latency} latency_us=<US> {after_latency}"
    ))
}

/// Normalizes ONLY the dynamic `request_id` and `latency_us` fields of a captured
/// `miraserve::access` tracing event so the entire fixed record map can be compared (P2-11).
fn normalize_tracing_access_fields(
    raw: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut norm = raw.clone();
    let req_id = norm
        .get("request_id")
        .ok_or_else(|| format!("missing request_id in tracing event: {raw:?}"))?;
    if req_id.len() != 26 || !req_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(format!("unexpected tracing request_id `{req_id}`"));
    }
    norm.insert("request_id".to_owned(), "<ID>".to_owned());

    let latency = norm
        .get("latency_us")
        .ok_or_else(|| format!("missing latency_us in tracing event: {raw:?}"))?;
    if latency.is_empty() || !latency.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("unexpected tracing latency_us `{latency}`"));
    }
    norm.insert("latency_us".to_owned(), "<US>".to_owned());
    Ok(norm)
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_h2_h3_and_plain_http_serve_block_listed_clients_before_backend() -> TestResult {
    // Finding #25: real HTTP/2, ordinary HTTP/3, and plain-listener `http "serve"` tests,
    // each with listed request + allowed control + `OPTIONS *` (+ `CONNECT` where allowed),
    // asserting that the blocked backend receives zero requests for every denied call.
    run_e2e(async {
        let dir = TempDir::new("proto25")?;
        let www = dir.path.join("www");
        fs::create_dir_all(&www)?;
        #[cfg(unix)]
        set_mode(&www, 0o750)?;
        let list = dir.write_file("lists/block.txt", b"203.0.113.55\n")?;
        let (backend_port, backend_hits, backend_task) = spawn_counting_backend().await?;

        // Bind ephemeral ports directly inside `MiraServeServer::start` (port 0) so this test
        // never releases a reserved port and depends on it staying free (P3-5).
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443" protocols="h3,h2,h1"
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    deny-list "{}" label="edge-proto"
}}
site "proto.example.test" {{
    http "serve"
    root "{}"
    route "/*" {{
        reverse-proxy {{
            upstream "http://127.0.0.1:{backend_port}"
        }}
    }}
}}
"#,
            kdl_escape_path(&list),
            kdl_escape_path(&www),
        );
        let (mut cfg, _) = parse_kdl("proto25.kdl", &kdl)?;
        for listen in &mut cfg.server.listeners {
            listen.addr.port = 0;
        }
        let server = MiraServeServer::start(
            Arc::new(ConfigStore::new(cfg)),
            ServerOptions {
                dev_tls: true,
                ..ServerOptions::default()
            },
        )
        .await?;
        let cert_pem = server.dev_cert_pem().ok_or("missing dev cert")?.to_owned();
        let tls_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::HttpsTcp)
            .ok_or("missing HTTPS listener")?
            .local_addr;
        let h3_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::Http3Udp)
            .ok_or("missing HTTP/3 listener")?
            .local_addr;
        let plain_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::HttpRedirect)
            .ok_or("missing plain HTTP listener")?
            .local_addr;

        // --- 1. Real HTTP/2 (ALPN h2) ---
        let h2_tls = build_tls_client(&cert_pem, b"h2")?;
        let tcp = TcpStream::connect(tls_addr).await?;
        let tls = TlsConnector::from(h2_tls)
            .connect(ServerName::try_from("proto.example.test".to_owned())?, tcp)
            .await?;
        let (mut h2_send, h2_conn) =
            h2_client::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
        let h2_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // 1a. Listed GET over H2 -> 403, backend receives 0 requests.
        h2_send.ready().await?;
        let resp = h2_send
            .send_request(
                Request::builder()
                    .uri("https://proto.example.test/api/h2-blocked")
                    .header("x-forwarded-for", "203.0.113.55")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

        // 1b. Listed `OPTIONS *` over H2 -> 403, backend receives 0 requests.
        let options_uri = Uri::builder()
            .scheme("https")
            .authority("proto.example.test")
            .path_and_query("*")
            .build()?;
        h2_send.ready().await?;
        let resp = h2_send
            .send_request(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri(options_uri)
                    .header("x-forwarded-for", "203.0.113.55")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

        // 1c. Listed `CONNECT` over H2 -> blocked before backend (403), backend receives 0 requests.
        h2_send.ready().await?;
        let resp = h2_send
            .send_request(
                Request::builder()
                    .method(Method::CONNECT)
                    .uri("proto.example.test:443")
                    .header("x-forwarded-for", "203.0.113.55")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 0);

        // 1d. Allowed control over H2 -> 200, backend receives 1 request.
        h2_send.ready().await?;
        let resp = h2_send
            .send_request(
                Request::builder()
                    .uri("https://proto.example.test/api/h2-ok")
                    .header("x-forwarded-for", "198.51.100.10")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(body.as_ref(), b"BACKEND_OK");
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);
        h2_task.abort();

        // --- 2. Real ordinary HTTP/3 (QUIC UDP) ---
        let h3_tls = (*build_tls_client(&cert_pem, b"h3")?).clone();
        let quic_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(h3_tls)?));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quic_cfg);
        let qconn = endpoint.connect(h3_addr, "proto.example.test")?.await?;
        let (mut h3_driver, mut h3_tx) = h3::client::new(h3_quinn::Connection::new(qconn)).await?;
        let h3_driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await;
        });

        // 2a. Listed GET over H3 -> 403, backend hits stay at 1.
        let (st, hdrs, _) = h3_send(
            &mut h3_tx,
            Request::builder()
                .uri("https://proto.example.test/api/h3-blocked")
                .header("x-forwarded-for", "203.0.113.55")
                .body(())?,
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(
            hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

        // 2b. Listed `OPTIONS *` over H3 -> 403, backend hits stay at 1.
        let h3_options_uri = Uri::builder()
            .scheme("https")
            .authority("proto.example.test")
            .path_and_query("*")
            .build()?;
        let (st, _, _) = h3_send(
            &mut h3_tx,
            Request::builder()
                .method(Method::OPTIONS)
                .uri(h3_options_uri)
                .header("x-forwarded-for", "203.0.113.55")
                .body(())?,
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

        // 2c. Listed `CONNECT` over the real H3 listener -> 403, backend hits stay at 1 (P2-10).
        let (st, hdrs, _) = h3_send(
            &mut h3_tx,
            Request::builder()
                .method(Method::CONNECT)
                .uri("proto.example.test:443")
                .header("x-forwarded-for", "203.0.113.55")
                .body(())?,
        )
        .await?;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(
            hdrs.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

        // 2c-ii. Authority-only HTTP/3 `CONNECT` without `:scheme` or `:path` (RFC 9114 §4.4,
        // P2-6). Pinned `h3` 0.0.8's client encoder injects `:scheme = https` and `:path = /`
        // unconditionally, so we pass an authority-only `http::Request` directly to
        // `handle_h3_request` — the exact H3 request-handling entry point used by the real
        // listener (`serve_h3_connection_with_control`).
        let live_cfg = server.config_store().snapshot();
        let h3_engine = HttpEngine::from_config(
            &live_cfg,
            Arc::clone(server.acme_store()),
            Some(h3_addr.port()),
            tls_addr.port(),
        )?;
        let connect_uri = Uri::builder().authority("proto.example.test:443").build()?;
        assert!(connect_uri.scheme().is_none());
        assert!(connect_uri.path_and_query().is_none());
        assert_eq!(
            connect_uri.authority().map(http::uri::Authority::as_str),
            Some("proto.example.test:443")
        );
        let connect_req = Request::builder()
            .method(Method::CONNECT)
            .uri(connect_uri)
            .version(http::Version::HTTP_3)
            .header("x-forwarded-for", "203.0.113.55")
            .body(empty_http_body())?;
        let peer: std::net::SocketAddr = "127.0.0.1:50443".parse()?;
        let resp = handle_h3_request(
            &h3_engine,
            connect_req,
            peer,
            peer,
            h3_addr,
            TlsConnectionInfo {
                sni: Some(Arc::from("proto.example.test")),
                is_tls13: true,
                ..TlsConnectionInfo::default()
            },
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 1);

        // 2d. Allowed control over H3 -> 200, backend hits become 2.
        let (st, _, body) = h3_send(
            &mut h3_tx,
            Request::builder()
                .uri("https://proto.example.test/api/h3-ok")
                .header("x-forwarded-for", "198.51.100.10")
                .body(())?,
        )
        .await?;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body.as_slice(), b"BACKEND_OK");
        assert_eq!(backend_hits.load(Ordering::SeqCst), 2);
        h3_driver_task.abort();
        endpoint.close(0_u32.into(), b"done");

        // --- 3. Real plain-HTTP listener `http "serve"` (TCP H1) ---
        // 3a. Listed GET over plain HTTP -> 403, backend hits stay at 2.
        let tcp = TcpStream::connect(plain_addr).await?;
        let (mut h1_send, h1_conn) = h1_client::handshake(TokioIo::new(tcp)).await?;
        let h1_task = tokio::spawn(async move {
            let _ = h1_conn.await;
        });
        h1_send.ready().await?;
        let resp = h1_send
            .send_request(
                Request::builder()
                    .uri("/api/http-blocked")
                    .header(HOST, "proto.example.test")
                    .header("x-forwarded-for", "203.0.113.55")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, private")
        );
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 2);

        // 3b. Listed `OPTIONS *` over plain HTTP -> 403, backend hits stay at 2.
        h1_send.ready().await?;
        let resp = h1_send
            .send_request(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("*")
                    .header(HOST, "proto.example.test")
                    .header("x-forwarded-for", "203.0.113.55")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let _ = resp.into_body().collect().await?;
        assert_eq!(backend_hits.load(Ordering::SeqCst), 2);

        // 3c. Allowed control over plain HTTP -> 200, backend hits become 3.
        h1_send.ready().await?;
        let resp = h1_send
            .send_request(
                Request::builder()
                    .uri("/api/http-ok")
                    .header(HOST, "proto.example.test")
                    .header("x-forwarded-for", "198.51.100.10")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await?.to_bytes();
        assert_eq!(body.as_ref(), b"BACKEND_OK");
        assert_eq!(backend_hits.load(Ordering::SeqCst), 3);
        h1_task.abort();

        // 3d. Listed raw `CONNECT` over plain HTTP -> 403 before backend, backend hits stay at 3.
        let mut raw_sock = TcpStream::connect(plain_addr).await?;
        raw_sock
            .write_all(
                b"CONNECT proto.example.test:80 HTTP/1.1\r\nHost: proto.example.test:80\r\nX-Forwarded-For: 203.0.113.55\r\nConnection: close\r\n\r\n",
            )
            .await?;
        raw_sock.flush().await?;
        let mut raw_resp = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_secs(3), raw_sock.read_to_end(&mut raw_resp)).await;
        let raw_text = String::from_utf8_lossy(&raw_resp);
        assert!(
            raw_text.starts_with("HTTP/1.1 403 "),
            "plain HTTP CONNECT from listed client must return 403: {raw_text}"
        );
        assert_eq!(backend_hits.load(Ordering::SeqCst), 3);

        server.shutdown().await;
        backend_task.abort();
        Ok(())
    })
}

struct SinkCase {
    host: &'static str,
    target: &'static str,
    is_https: bool,
    peer: &'static str,
    expected_status: StatusCode,
    expected_client_ip: &'static str,
    expected_deny: &'static str,
    expected_scheme: Option<&'static str>,
    expected_tag: Option<&'static str>,
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_deny_causes_and_scheme_tag_matrix_match_across_direct_file_and_tracing_sinks() -> TestResult
{
    // Finding #29: drive every deny cause through its real deciding handler (including directory
    // index and FastCGI PATH_INFO script recheck), and assert COMPLETE fixed-input lines on BOTH
    // sinks (direct text file sink and `miraserve::access` tracing events) across all four
    // `(scheme, log_tag)` combinations.
    run_e2e(async {
        let dir = TempDir::new("sink29")?;
        let www = dir.path.join("www");
        fs::create_dir_all(&www)?;
        #[cfg(unix)]
        set_mode(&www, 0o750)?;
        dir.write_file("www/ok.txt", b"ok\n")?;
        dir.write_file("www/dir/index.php", b"<?php echo 1;")?;
        dir.write_file("www/admin.php", b"<?php echo 2;")?;
        dir.write_file("www/geo.php", b"<?php echo 3;")?;
        let srv_list = dir.write_file("lists/srv.txt", b"203.0.113.10\n")?;

        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
    deny-list "{}" label="srv-feed"
}}
site "untagged.test" {{
    http "serve"
    root "{}"
}}
site "tagged.test" {{
    http "serve"
    root "{}"
    log-tag "tenant-tag"
}}
site "access-all.test" {{
    root "{}"
    access {{
        deny "all"
    }}
}}
site "access-ip.test" {{
    root "{}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
site "rw.test" {{
    root "{}"
    index "index.php" "index.html"
    rewrite {{
        rule "^/lab$" deny=404 label="rw-lab"
        rule "^/unlab$" deny=403
        rule "^/geo-lab$" deny=410 label="geo-lab" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/geo-unlab$" to="/ok.txt" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/dir/index\\.php$" deny=403 label="dir-idx"
        rule "^/admin\\.php$" deny=403 label="php-block"
        rule "^/geo\\.php$" deny=403 label="php-geo" {{
            client-ip "192.0.2.0/24"
        }}
    }}
    route "*.php" {{
        fastcgi-pass "tcp://127.0.0.1:9"
    }}
}}
"#,
            kdl_escape_path(&srv_list),
            kdl_escape_path(&www),
            kdl_escape_path(&www),
            kdl_escape_path(&www),
            kdl_escape_path(&www),
            kdl_escape_path(&www),
        );
        let (cfg, _) = parse_kdl("sink29.kdl", &kdl)?;
        let acme = Arc::new(AcmeChallengeStore::new());
        let engine = HttpEngine::from_config(&cfg, acme, None, 8443)?;

        let cases = [
            // Four (scheme, log_tag) combinations for `deny-list:srv-feed`:
            SinkCase {
                host: "untagged.test",
                target: "/ok.txt",
                is_https: true,
                peer: "203.0.113.10",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "203.0.113.10",
                expected_deny: "deny-list:srv-feed",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "tagged.test",
                target: "/ok.txt",
                is_https: true,
                peer: "203.0.113.10",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "203.0.113.10",
                expected_deny: "deny-list:srv-feed",
                expected_scheme: None,
                expected_tag: Some("tenant-tag"),
            },
            SinkCase {
                host: "untagged.test",
                target: "/ok.txt",
                is_https: false,
                peer: "203.0.113.10",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "203.0.113.10",
                expected_deny: "deny-list:srv-feed",
                expected_scheme: Some("http"),
                expected_tag: None,
            },
            SinkCase {
                host: "tagged.test",
                target: "/ok.txt",
                is_https: false,
                peer: "203.0.113.10",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "203.0.113.10",
                expected_deny: "deny-list:srv-feed",
                expected_scheme: Some("http"),
                expected_tag: Some("tenant-tag"),
            },
            // `deny-list-unknown-client` (both scheme & tag present)
            SinkCase {
                host: "tagged.test",
                target: "/unknown-dl",
                is_https: false,
                peer: "10.0.0.1",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "",
                expected_deny: "deny-list-unknown-client",
                expected_scheme: Some("http"),
                expected_tag: Some("tenant-tag"),
            },
            // `access` & `access-unknown-client` (with allowed client IP `198.51.100.7` so deny-list passes!)
            SinkCase {
                host: "access-all.test",
                target: "/ok.txt",
                is_https: true,
                peer: "198.51.100.7",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "198.51.100.7",
                expected_deny: "access",
                expected_scheme: None,
                expected_tag: None,
            },
            // Rewrite causes (labeled, unlabeled, directory index, FastCGI PATH_INFO recheck):
            SinkCase {
                host: "rw.test",
                target: "/lab",
                is_https: true,
                peer: "198.51.100.7",
                expected_status: StatusCode::NOT_FOUND,
                expected_client_ip: "198.51.100.7",
                expected_deny: "rewrite:rw-lab",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/unlab",
                is_https: true,
                peer: "198.51.100.7",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "198.51.100.7",
                expected_deny: "rewrite:#2",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/dir/",
                is_https: true,
                peer: "198.51.100.7",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "198.51.100.7",
                expected_deny: "rewrite:dir-idx",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/admin.php/extra",
                is_https: true,
                peer: "198.51.100.7",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "198.51.100.7",
                expected_deny: "rewrite:php-block",
                expected_scheme: None,
                expected_tag: None,
            },
        ];

        // Also build an engine with NO server deny list so `access-unknown-client` and
        // `rewrite-unknown-client:*` (including FastCGI script recheck) reach their real deciding handlers!
        let kdl_no_list = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    limits {{
        trusted-proxies "10.0.0.1"
    }}
}}
site "access-ip.test" {{
    root "{}"
    access {{
        allow "192.0.2.0/24"
        deny "all"
    }}
}}
site "rw.test" {{
    root "{}"
    index "index.php" "index.html"
    rewrite {{
        rule "^/lab$" deny=404 label="rw-lab"
        rule "^/unlab$" deny=403
        rule "^/geo-lab$" deny=410 label="geo-lab" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/geo-unlab$" to="/ok.txt" {{
            client-ip "192.0.2.0/24"
        }}
        rule "^/geo\\.php$" deny=403 label="php-geo" {{
            client-ip "192.0.2.0/24"
        }}
    }}
    route "*.php" {{
        fastcgi-pass "tcp://127.0.0.1:9"
    }}
}}
"#,
            kdl_escape_path(&www),
            kdl_escape_path(&www),
        );
        let (cfg_nl, _) = parse_kdl("sink29-nl.kdl", &kdl_no_list)?;
        let engine_nl =
            HttpEngine::from_config(&cfg_nl, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

        let nl_cases = [
            SinkCase {
                host: "access-ip.test",
                target: "/ok.txt",
                is_https: true,
                peer: "10.0.0.1",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "",
                expected_deny: "access-unknown-client",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/geo-lab",
                is_https: true,
                peer: "10.0.0.1",
                expected_status: StatusCode::GONE,
                expected_client_ip: "",
                expected_deny: "rewrite-unknown-client:geo-lab",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/geo-unlab",
                is_https: true,
                peer: "10.0.0.1",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "",
                expected_deny: "rewrite-unknown-client:#4",
                expected_scheme: None,
                expected_tag: None,
            },
            SinkCase {
                host: "rw.test",
                target: "/geo.php/extra",
                is_https: true,
                peer: "10.0.0.1",
                expected_status: StatusCode::FORBIDDEN,
                expected_client_ip: "",
                expected_deny: "rewrite-unknown-client:php-geo",
                expected_scheme: None,
                expected_tag: None,
            },
        ];

        // --- Pass 1: Direct text file sink (`test_access_log_sink_override_guard`) ---
        let direct_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let direct_sink = Arc::clone(&direct_lines);
        {
            let _guard = test_access_log_sink_override_guard(Arc::new(move |bytes: &[u8]| {
                direct_sink
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(String::from_utf8_lossy(bytes).into_owned());
            }));

            for (eng, group) in [
                (&engine, cases.as_slice()),
                (&engine_nl, nl_cases.as_slice()),
            ] {
                for case in group {
                    direct_lines
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear();
                    let req = Request::builder()
                        .uri(case.target)
                        .header(HOST, case.host)
                        .body(empty_http_body())?;
                    let peer: IpAddr = case.peer.parse()?;
                    let ctx = RequestContext {
                        client_ip: Some(peer),
                        remote_port: Some(50_000),
                        server_addr: Some("127.0.0.1".parse()?),
                        server_port: if case.is_https { 8443 } else { 8080 },
                        is_https: case.is_https,
                        tls: case.is_https.then(|| TlsConnectionInfo {
                            sni: Some(Arc::from(case.host)),
                            is_tls13: true,
                            ..TlsConnectionInfo::default()
                        }),
                    };
                    let resp = if case.is_https {
                        eng.handle_request(req, &ctx).await
                    } else {
                        eng.handle_redirect_listener_request(req, &ctx).await
                    };
                    assert_eq!(resp.status(), case.expected_status);
                    let body_len = resp.into_body().collect().await?.to_bytes().len();

                    let emitted = std::mem::take(
                        &mut *direct_lines
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    );
                    assert_eq!(
                        emitted.len(),
                        1,
                        "expected exactly 1 direct access-log line for {} {}: {:?}",
                        case.host,
                        case.target,
                        emitted
                    );
                    let raw = emitted.first().ok_or("missing direct access log line")?;
                    let norm = normalize_direct_access_line(raw)?;
                    let mut expected = format!(
                        "<TIME>  INFO http request completed request_id=<ID> proto=\"h1\" host=\"{}\" method=\"GET\" target=\"{}\" status={} bytes_sent={} body_complete=true transport_delivery=\"confirmed\" completed=true latency_us=<US> client_ip={} peer_ip={} user_agent=\"\" referer=\"\" redacted=true deny=\"{}\"",
                        case.host,
                        case.target,
                        case.expected_status.as_u16(),
                        body_len,
                        case.expected_client_ip,
                        case.peer,
                        case.expected_deny,
                    );
                    if let Some(scheme) = case.expected_scheme {
                        let _ = write!(expected, " scheme=\"{scheme}\"");
                    }
                    if let Some(tag) = case.expected_tag {
                        let _ = write!(expected, " log_tag=\"{tag}\"");
                    }
                    assert_eq!(
                        norm, expected,
                        "direct text access-log line mismatch for host={} target={}",
                        case.host, case.target
                    );
                    // P2-7: missing LF must fail normalization and an extra trailing LF must
                    // remain in the normalized output so comparison rejects duplicated terminators.
                    let without_lf = raw
                        .strip_suffix('\n')
                        .ok_or("expected single trailing LF")?;
                    assert!(
                        normalize_direct_access_line(without_lf).is_err(),
                        "normalizer must reject line without trailing LF"
                    );
                    let with_extra_lf = normalize_direct_access_line(&format!("{raw}\n"))?;
                    assert_ne!(
                        with_extra_lf, expected,
                        "normalizer must retain extra trailing LF so comparison fails"
                    );
                }
            }
        }

        // --- Pass 2: `miraserve::access` tracing sink ---
        clear_events();
        for (eng, group) in [
            (&engine, cases.as_slice()),
            (&engine_nl, nl_cases.as_slice()),
        ] {
            for case in group {
                clear_events();
                let req = Request::builder()
                    .uri(case.target)
                    .header(HOST, case.host)
                    .body(empty_http_body())?;
                let peer: IpAddr = case.peer.parse()?;
                let ctx = RequestContext {
                    client_ip: Some(peer),
                    remote_port: Some(50_000),
                    server_addr: Some("127.0.0.1".parse()?),
                    server_port: if case.is_https { 8443 } else { 8080 },
                    is_https: case.is_https,
                    tls: case.is_https.then(|| TlsConnectionInfo {
                        sni: Some(Arc::from(case.host)),
                        is_tls13: true,
                        ..TlsConnectionInfo::default()
                    }),
                };
                let resp = if case.is_https {
                    eng.handle_request(req, &ctx).await
                } else {
                    eng.handle_redirect_listener_request(req, &ctx).await
                };
                assert_eq!(resp.status(), case.expected_status);
                let body_len = resp.into_body().collect().await?.to_bytes().len();

                let events = snapshot_events();
                assert_eq!(
                    events.len(),
                    1,
                    "expected 1 tracing access event for {} {}: {:?}",
                    case.host,
                    case.target,
                    events
                );
                let ev = events.first().ok_or("missing tracing access event")?;
                let norm_fields = normalize_tracing_access_fields(&ev.fields)?;
                let mut expected_fields: BTreeMap<String, String> = BTreeMap::from([
                    ("message".to_owned(), "http request completed".to_owned()),
                    ("request_id".to_owned(), "<ID>".to_owned()),
                    ("proto".to_owned(), "h1".to_owned()),
                    ("host".to_owned(), case.host.to_owned()),
                    ("method".to_owned(), "GET".to_owned()),
                    ("target".to_owned(), case.target.to_owned()),
                    (
                        "status".to_owned(),
                        case.expected_status.as_u16().to_string(),
                    ),
                    ("bytes_sent".to_owned(), body_len.to_string()),
                    ("body_complete".to_owned(), "true".to_owned()),
                    ("transport_delivery".to_owned(), "confirmed".to_owned()),
                    ("completed".to_owned(), "true".to_owned()),
                    ("latency_us".to_owned(), "<US>".to_owned()),
                    ("client_ip".to_owned(), case.expected_client_ip.to_owned()),
                    ("peer_ip".to_owned(), case.peer.to_owned()),
                    ("user_agent".to_owned(), String::new()),
                    ("referer".to_owned(), String::new()),
                    ("redacted".to_owned(), "true".to_owned()),
                    ("deny".to_owned(), case.expected_deny.to_owned()),
                ]);
                let mut expected_as_str: BTreeSet<String> = [
                    "proto",
                    "host",
                    "method",
                    "target",
                    "transport_delivery",
                    "user_agent",
                    "referer",
                    "deny",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect();
                if let Some(scheme) = case.expected_scheme {
                    expected_fields.insert("scheme".to_owned(), scheme.to_owned());
                    expected_as_str.insert("scheme".to_owned());
                }
                if let Some(tag) = case.expected_tag {
                    expected_fields.insert("log_tag".to_owned(), tag.to_owned());
                    expected_as_str.insert("log_tag".to_owned());
                }
                assert_eq!(
                    norm_fields, expected_fields,
                    "complete tracing access record mismatch for host={} target={}",
                    case.host, case.target
                );
                assert_eq!(
                    ev.as_str, expected_as_str,
                    "tracing string-typed fields mismatch for host={} target={}",
                    case.host, case.target
                );
            }
        }
        Ok(())
    })
}

#[test]
fn startup_and_reload_reject_4097_distinct_path_keys_with_e319_before_grants() -> TestResult {
    // Finding #15 / P3-2: counting distinct path keys (cap 4,096 -> E319) runs BEFORE building any
    // list grant or opening files, at both startup (with active sandbox policy) and reload.
    run_e2e(async {
        let dir = TempDir::new("cap4097")?;
        let www = dir.path.join("www");
        fs::create_dir_all(&www)?;
        #[cfg(unix)]
        set_mode(&www, 0o750)?;
        let root_escaped = kdl_escape_path(&www);

        let build_overflow_kdl = |listen_port: u16| -> String {
            let mut overflow_kdl = format!(
                "server {{\n    listen \"127.0.0.1:{listen_port}\" protocols=\"h1\"\n    sandbox {{ landlock #true; seccomp \"off\" }}\n}}\n"
            );
            // 1,025 sites * 4 lists = 4,100 distinct path keys under distinct nonexistent parents.
            // On the old late ordering, startup with `apply_sandbox: true` would open list parents
            // and return E320 instead of E319, and reload would record >0 list-grant opens!
            for site_idx in 0..1_025 {
                let _ = writeln!(
                    overflow_kdl,
                    "site \"s{site_idx}.example.test\" {{\n    root \"{root_escaped}\""
                );
                for list_idx in 0..4 {
                    #[cfg(unix)]
                    let p = format!("/etc/miraserve/nope_{site_idx}_{list_idx}/f.txt");
                    #[cfg(windows)]
                    let p = format!("C:\\\\miraserve-nope-{site_idx}-{list_idx}\\\\f.txt");
                    let _ = writeln!(overflow_kdl, "    deny-list \"{p}\" label=\"l{list_idx}\"");
                }
                overflow_kdl.push_str("}\n");
            }
            overflow_kdl
        };

        // 1. Startup with active sandbox policy (`apply_sandbox: true`) must fail with E319 (not
        //    E320) and perform 0 list-grant opens (returning before Phase B installs any sandbox).
        let startup_overflow_kdl = build_overflow_kdl(8443);
        let (mut overflow_cfg, _) = parse_kdl("overflow.kdl", &startup_overflow_kdl)?;
        for listen in &mut overflow_cfg.server.listeners {
            listen.addr.port = 0;
        }
        #[cfg(target_os = "linux")]
        let opens_before_start = miraserve_sandbox::test_deny_list_grant_open_calls();
        let start_err = MiraServeServer::start(
            Arc::new(ConfigStore::new(overflow_cfg)),
            ServerOptions {
                dev_tls: true,
                apply_sandbox: true,
                ..ServerOptions::default()
            },
        )
        .await
        .err()
        .ok_or("expected startup failure on 4,097+ distinct path keys")?;
        let start_msg = start_err.to_string();
        assert!(
            start_msg.contains("E319 "),
            "startup overflow with apply_sandbox=true must report E319 before E320/grants (P3-2): {start_msg}"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            miraserve_sandbox::test_deny_list_grant_open_calls() - opens_before_start,
            0,
            "startup E319 overflow must perform 0 deny-list grant opens (P3-2)"
        );

        // 2. Live reload must also fail with E319 and perform 0 list-grant opens, binding the base
        //    server directly on ephemeral port 0 (P3-5).
        let base_kdl = format!(
            "server {{\n    listen \"127.0.0.1:8443\" protocols=\"h1\"\n}}\nsite \"base.example.test\" {{\n    root \"{root_escaped}\"\n}}\n"
        );
        let (mut base_cfg, _) = parse_kdl("base.kdl", &base_kdl)?;
        for listen in &mut base_cfg.server.listeners {
            listen.addr.port = 0;
        }
        let server = MiraServeServer::start(
            Arc::new(ConfigStore::new(base_cfg)),
            ServerOptions {
                dev_tls: true,
                ..ServerOptions::default()
            },
        )
        .await?;
        let bound_port = server
            .bound_listeners()
            .first()
            .ok_or("missing bound listener")?
            .local_addr
            .port();
        let reload_overflow_kdl = build_overflow_kdl(bound_port);
        #[cfg(target_os = "linux")]
        let opens_before_reload = miraserve_sandbox::test_deny_list_grant_open_calls();
        let reload_err = server
            .reload_from_str("overflow-reload.kdl", &reload_overflow_kdl)
            .err()
            .ok_or("expected reload failure on 4,097+ distinct path keys")?;
        let reload_msg = reload_err.to_string();
        assert!(
            reload_msg.contains("E319 "),
            "reload overflow must report E319 before grants/opens (P3-2): {reload_msg}"
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            miraserve_sandbox::test_deny_list_grant_open_calls() - opens_before_reload,
            0,
            "reload E319 overflow must perform 0 deny-list grant opens (P3-2)"
        );
        server.shutdown().await;
        Ok(())
    })
}
