//! End-to-end H1, H2, H3, plain-HTTP, and live-reload reassignment tests for `site.log-tag`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf as _, Bytes};
use http::header::HOST;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use miraserve_config::{ConfigStore, parse_kdl};
use miraserve_core::{ListenerKind, MiraServeServer, RunningServer, ServerOptions};
use miraserve_tls::build_crypto_provider;
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TAG_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TAG_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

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
        let path = std::env::temp_dir().join(format!(
            "miraserve-e2e-tag-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn reserve_free_port() -> Result<u16, std::io::Error> {
    let sock = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(sock.local_addr()?.port())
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
            c if c.is_control()
                || matches!(
                    c,
                    '\u{0085}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                ) =>
            {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            other => out.push(other),
        }
    }
    out
}

struct UpstreamGate {
    release_tx: Option<oneshot::Sender<()>>,
    expired: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

impl UpstreamGate {
    fn release(&mut self) -> TestResult {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "upstream response gate expired before release"
        );
        let tx = self
            .release_tx
            .take()
            .ok_or("upstream response gate already released")?;
        tx.send(())
            .map_err(|()| "upstream response gate closed before release")?;
        Ok(())
    }

    fn assert_released_cleanly(&self) {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "upstream response gate expired"
        );
        assert!(
            self.released.load(Ordering::SeqCst),
            "upstream response gate was not released"
        );
    }
}

async fn spawn_gated_upstream(
    prefix: &'static [u8],
    suffix: &'static [u8],
) -> Result<(u16, UpstreamGate, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let gate_rx = Arc::new(Mutex::new(Some(release_rx)));
    let expired = Arc::new(AtomicBool::new(false));
    let released = Arc::new(AtomicBool::new(false));
    let expired_srv = Arc::clone(&expired);
    let released_srv = Arc::clone(&released);
    let total_len = prefix.len() + suffix.len();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let gate_rx = Arc::clone(&gate_rx);
            let expired = Arc::clone(&expired_srv);
            let released = Arc::clone(&released_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(prefix).await;
                let _ = sock.flush().await;
                if req.contains("/gated") {
                    let rx = gate_rx
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    let Some(rx) = rx else {
                        expired.store(true, Ordering::SeqCst);
                        return;
                    };
                    if let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(10), rx).await {
                        released.store(true, Ordering::SeqCst);
                    } else {
                        expired.store(true, Ordering::SeqCst);
                        return;
                    }
                }
                let _ = sock.write_all(suffix).await;
                let _ = sock.flush().await;
            });
        }
    });
    let gate = UpstreamGate {
        release_tx: Some(release_tx),
        expired,
        released,
    };
    Ok((port, gate, handle))
}

async fn wait_for_event_target(target: &str) -> Result<CapturedAccess, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let found = snapshot_events()
            .into_iter()
            .find(|e| e.fields.get("target").map(String::as_str) == Some(target));
        if let Some(ev) = found {
            return Ok(ev);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for access record target={target}; saw: {:?}",
                snapshot_events()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn reassign_kdl(
    tls_port: u16,
    protocols: &str,
    up_port: u16,
    tag: Option<&str>,
    sibling_root: &TempDir,
) -> String {
    let tag_line = tag.map_or_else(String::new, |t| format!("log-tag \"{t}\""));
    format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="{protocols}"
}}
site "reassign.example.test" {{
    {tag_line}
    route "/*" {{
        reverse-proxy {{ upstream "http://127.0.0.1:{up_port}" }}
    }}
}}
site "plain.example.test" {{
    root "{root}"
}}
"#,
        root = kdl_escape_path(&sibling_root.path),
    )
}

async fn start_dev_server(
    kdl: &str,
) -> Result<(RunningServer, SocketAddr), Box<dyn std::error::Error>> {
    let (cfg, _) = parse_kdl("e2e-tag.kdl", kdl)?;
    let server = MiraServeServer::start(
        Arc::new(ConfigStore::new(cfg)),
        ServerOptions {
            dev_tls: true,
            ..ServerOptions::default()
        },
    )
    .await?;
    let addr = server
        .bound_listeners()
        .iter()
        .find(|b| b.kind == ListenerKind::HttpsTcp)
        .ok_or("missing HTTPS listener")?
        .local_addr;
    Ok((server, addr))
}

#[test]
fn h1_keepalive_domain_reassignment_gated_response_and_sibling() -> TestResult {
    run_e2e(async {
        let sib = TempDir::new("h1-sib")?;
        fs::write(sib.path.join("sibling"), b"SIBLING-OK")?;
        let (up_a, mut gate_a, task_a) = spawn_gated_upstream(b"FROM-", b"SITE-A").await?;
        let (up_b, _gate_b, task_b) = spawn_gated_upstream(b"FROM-", b"SITE-B").await?;

        let port = reserve_free_port()?;
        let kdl_a = reassign_kdl(port, "h1", up_a, Some(TAG_A), &sib);
        let (server, addr) = start_dev_server(&kdl_a).await?;
        let tls_cfg = build_tls_client(
            server.dev_cert_pem().ok_or("missing dev cert")?,
            b"http/1.1",
        )?;

        // Open ONE persistent HTTP/1.1 TLS connection for both pre- and post-reload requests.
        let tcp = TcpStream::connect(addr).await?;
        let tls = TlsConnector::from(Arc::clone(&tls_cfg))
            .connect(
                ServerName::try_from("reassign.example.test".to_owned())?,
                tcp,
            )
            .await?;
        let (mut sender, conn) = h1_client::handshake(TokioIo::new(tls)).await?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut resp1 = sender
            .send_request(
                Request::builder()
                    .uri("/gated-h1")
                    .header(HOST, "reassign.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp1.status(), StatusCode::OK);
        let first = tokio::time::timeout(Duration::from_secs(3), resp1.body_mut().frame())
            .await?
            .ok_or("missing first chunk")??
            .into_data()
            .map_err(|_| "expected data frame")?;
        assert_eq!(first.as_ref(), b"FROM-");

        // Reassign hostname from TAG_A -> TAG_B while response 1 is still gated.
        let kdl_b = reassign_kdl(port, "h1", up_b, Some(TAG_B), &sib);
        server.reload_from_str("reload-b.kdl", &kdl_b)?;
        assert_eq!(server.restart_required().len(), 0);

        gate_a.release()?;
        let rest = tokio::time::timeout(Duration::from_secs(3), resp1.into_body().collect())
            .await??
            .to_bytes();
        let mut full1 = first.to_vec();
        full1.extend_from_slice(&rest);
        assert_eq!(full1.as_slice(), b"FROM-SITE-A");
        gate_a.assert_released_cleanly();

        // Second request on the SAME keep-alive connection hits generation B.
        let resp2 = sender
            .send_request(
                Request::builder()
                    .uri("/after-h1")
                    .header(HOST, "reassign.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = resp2.into_body().collect().await?.to_bytes();
        assert_eq!(body2.as_ref(), b"FROM-SITE-B");

        // Untagged sibling site omits log_tag.
        let tcp_sib = TcpStream::connect(addr).await?;
        let tls_sib = TlsConnector::from(tls_cfg)
            .connect(
                ServerName::try_from("plain.example.test".to_owned())?,
                tcp_sib,
            )
            .await?;
        let (mut sib_sender, sib_conn) = h1_client::handshake(TokioIo::new(tls_sib)).await?;
        let sib_task = tokio::spawn(async move {
            let _ = sib_conn.await;
        });
        let sib_resp = sib_sender
            .send_request(
                Request::builder()
                    .uri("/sibling")
                    .header(HOST, "plain.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(sib_resp.status(), StatusCode::OK);
        assert_eq!(
            sib_resp.into_body().collect().await?.to_bytes().as_ref(),
            b"SIBLING-OK"
        );

        let ev1 = wait_for_event_target("/gated-h1").await?;
        assert_eq!(ev1.fields.get("proto").map(String::as_str), Some("h1"));
        assert_eq!(ev1.fields.get("log_tag").map(String::as_str), Some(TAG_A));
        assert!(ev1.as_str.contains("log_tag"));

        let ev2 = wait_for_event_target("/after-h1").await?;
        assert_eq!(ev2.fields.get("proto").map(String::as_str), Some("h1"));
        assert_eq!(ev2.fields.get("log_tag").map(String::as_str), Some(TAG_B));

        let ev_sib = wait_for_event_target("/sibling").await?;
        assert_eq!(ev_sib.fields.get("log_tag"), None);

        conn_task.abort();
        sib_task.abort();
        server.shutdown().await;
        task_a.abort();
        task_b.abort();
        Ok(())
    })
}

#[test]
fn h2_overlapping_streams_domain_reassignment_on_reused_connection() -> TestResult {
    run_e2e(async {
        let sib = TempDir::new("h2-sib")?;
        let (up_a, mut gate_a, task_a) = spawn_gated_upstream(b"FROM-", b"SITE-A").await?;
        let (up_b, _gate_b, task_b) = spawn_gated_upstream(b"FROM-", b"SITE-B").await?;

        let port = reserve_free_port()?;
        let kdl_a = reassign_kdl(port, "h2,h1", up_a, Some(TAG_A), &sib);
        let (server, addr) = start_dev_server(&kdl_a).await?;
        let tls_cfg = build_tls_client(server.dev_cert_pem().ok_or("missing dev cert")?, b"h2")?;

        let tcp = TcpStream::connect(addr).await?;
        let tls = TlsConnector::from(tls_cfg)
            .connect(
                ServerName::try_from("reassign.example.test".to_owned())?,
                tcp,
            )
            .await?;
        let (mut sender, conn) = h2_client::Builder::new(TokioExecutor::new())
            .handshake(TokioIo::new(tls))
            .await?;
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // Stream 1 opens before reload and is gated after headers + first chunk.
        sender.ready().await?;
        let mut s1 = sender
            .send_request(
                Request::builder()
                    .uri("https://reassign.example.test/gated-h2")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(s1.status(), StatusCode::OK);
        let s1_first = tokio::time::timeout(Duration::from_secs(3), s1.body_mut().frame())
            .await?
            .ok_or("missing s1 first chunk")??
            .into_data()
            .map_err(|_| "expected data")?;
        assert_eq!(s1_first.as_ref(), b"FROM-");

        // Reload commits while stream 1 is STILL open.
        let kdl_b = reassign_kdl(port, "h2,h1", up_b, Some(TAG_B), &sib);
        server.reload_from_str("reload-h2-b.kdl", &kdl_b)?;

        // Stream 2 opens on the SAME H2 connection while stream 1 is still gated and must
        // complete well before the 10-second gate timeout.
        sender.ready().await?;
        let s2_body = tokio::time::timeout(Duration::from_secs(3), async {
            let s2 = sender
                .send_request(
                    Request::builder()
                        .uri("https://reassign.example.test/new-h2")
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(s2.status(), StatusCode::OK);
            Ok::<Bytes, Box<dyn std::error::Error>>(s2.into_body().collect().await?.to_bytes())
        })
        .await??;
        assert_eq!(s2_body.as_ref(), b"FROM-SITE-B");

        // Now release stream 1 and verify it finishes with old content AND old tag.
        gate_a.release()?;
        let s1_rest = tokio::time::timeout(Duration::from_secs(3), s1.into_body().collect())
            .await??
            .to_bytes();
        let mut s1_full = s1_first.to_vec();
        s1_full.extend_from_slice(&s1_rest);
        assert_eq!(s1_full.as_slice(), b"FROM-SITE-A");
        gate_a.assert_released_cleanly();

        let ev1 = wait_for_event_target("/gated-h2").await?;
        assert_eq!(ev1.fields.get("proto").map(String::as_str), Some("h2"));
        assert_eq!(ev1.fields.get("log_tag").map(String::as_str), Some(TAG_A));

        let ev2 = wait_for_event_target("/new-h2").await?;
        assert_eq!(ev2.fields.get("proto").map(String::as_str), Some("h2"));
        assert_eq!(ev2.fields.get("log_tag").map(String::as_str), Some(TAG_B));

        conn_task.abort();
        server.shutdown().await;
        task_a.abort();
        task_b.abort();
        Ok(())
    })
}

async fn h3_get_text(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: &str,
) -> Result<(StatusCode, Vec<u8>), Box<dyn std::error::Error>> {
    let req = Request::builder().uri(uri).body(())?;
    let mut stream = send.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            body.extend_from_slice(slice);
            let n = slice.len();
            chunk.advance(n);
        }
    }
    Ok((status, body))
}

#[test]
fn h3_reused_quic_connection_domain_reassignment() -> TestResult {
    run_e2e(async {
        let sib = TempDir::new("h3-sib")?;
        let (up_a, _rel_a, task_a) = spawn_gated_upstream(b"FROM-", b"SITE-A").await?;
        let (up_b, _rel_b, task_b) = spawn_gated_upstream(b"FROM-", b"SITE-B").await?;

        let port = reserve_free_port()?;
        let kdl_a = reassign_kdl(port, "h3,h2,h1", up_a, Some(TAG_A), &sib);
        let (server, _) = start_dev_server(&kdl_a).await?;
        let h3_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::Http3Udp)
            .ok_or("missing HTTP/3 listener")?
            .local_addr;

        let h3_tls =
            (*build_tls_client(server.dev_cert_pem().ok_or("missing dev cert")?, b"h3")?).clone();
        let quic_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(h3_tls)?));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quic_cfg);

        let conn = endpoint.connect(h3_addr, "reassign.example.test")?.await?;
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let (st1, body1) = h3_get_text(&mut send, "https://reassign.example.test/h3-v1").await?;
        assert_eq!(st1, StatusCode::OK);
        assert_eq!(body1.as_slice(), b"FROM-SITE-A");

        // Reload reassigning the same hostname from TAG_A -> TAG_B.
        let kdl_b = reassign_kdl(port, "h3,h2,h1", up_b, Some(TAG_B), &sib);
        server.reload_from_str("reload-h3-b.kdl", &kdl_b)?;

        // Subsequent request on the SAME open HTTP/3 QUIC connection gets content B + TAG_B.
        let (st2, body2) = h3_get_text(&mut send, "https://reassign.example.test/h3-v2").await?;
        assert_eq!(st2, StatusCode::OK);
        assert_eq!(body2.as_slice(), b"FROM-SITE-B");

        let ev1 = wait_for_event_target("/h3-v1").await?;
        assert_eq!(ev1.fields.get("proto").map(String::as_str), Some("h3"));
        assert_eq!(ev1.fields.get("log_tag").map(String::as_str), Some(TAG_A));

        let ev2 = wait_for_event_target("/h3-v2").await?;
        assert_eq!(ev2.fields.get("proto").map(String::as_str), Some("h3"));
        assert_eq!(ev2.fields.get("log_tag").map(String::as_str), Some(TAG_B));

        driver_task.abort();
        endpoint.close(0_u32.into(), b"done");
        server.shutdown().await;
        task_a.abort();
        task_b.abort();
        Ok(())
    })
}

async fn h1_one_get(
    addr: SocketAddr,
    tls_cfg: &Arc<ClientConfig>,
    host: &str,
    path: &str,
) -> Result<StatusCode, Box<dyn std::error::Error>> {
    let tcp = TcpStream::connect(addr).await?;
    let tls = TlsConnector::from(Arc::clone(tls_cfg))
        .connect(ServerName::try_from(host.to_owned())?, tcp)
        .await?;
    let (mut sender, conn) = h1_client::handshake(TokioIo::new(tls)).await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(
            Request::builder()
                .uri(path)
                .header(HOST, host)
                .body(Empty::<Bytes>::new())?,
        )
        .await?;
    let status = resp.status();
    let _ = resp.into_body().collect().await?;
    task.abort();
    Ok(status)
}

async fn assert_h1_get_tag(
    addr: SocketAddr,
    tls_cfg: &Arc<ClientConfig>,
    host: &str,
    path: &str,
    expected_tag: Option<&str>,
) -> TestResult {
    assert_eq!(h1_one_get(addr, tls_cfg, host, path).await?, StatusCode::OK);
    assert_eq!(
        wait_for_event_target(path)
            .await?
            .fields
            .get("log_tag")
            .map(String::as_str),
        expected_tag
    );
    Ok(())
}

#[test]
fn reload_add_remove_invalid_keeps_old_tag_and_preserves_pending_restart() -> TestResult {
    run_e2e(async {
        let root = TempDir::new("lifecycle")?;
        fs::write(root.path.join("p"), b"ok")?;
        let port = reserve_free_port()?;
        let make_kdl = |max_conns: u32, tag_line: &str| {
            format!(
                r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{ max-connections {max_conns} }}
}}
site "life.example.test" {{
    {tag_line}
    root "{}"
}}
"#,
                kdl_escape_path(&root.path)
            )
        };

        let (server, addr) = start_dev_server(&make_kdl(100, "")).await?;
        let tls_cfg = build_tls_client(
            server.dev_cert_pem().ok_or("missing dev cert")?,
            b"http/1.1",
        )?;

        // 1. Initially untagged.
        assert_h1_get_tag(addr, &tls_cfg, "life.example.test", "/p?s=1", None).await?;

        // 2. Add log-tag via reload.
        let gen_initial = server.config_store().generation();
        server.reload_from_str("add.kdl", &make_kdl(100, r#"log-tag "tag-added""#))?;
        assert!(
            server.config_store().generation() > gen_initial,
            "valid reload must advance live config generation"
        );
        assert_eq!(server.restart_required().len(), 0);
        assert_h1_get_tag(
            addr,
            &tls_cfg,
            "life.example.test",
            "/p?s=2",
            Some("tag-added"),
        )
        .await?;

        // 3. Invalid reload fails and keeps old generation and tag active.
        let gen_before_invalid = server.config_store().generation();
        assert!(
            server
                .reload_from_str("bad.kdl", &make_kdl(100, r#"log-tag "invalid space""#))
                .is_err()
        );
        assert_eq!(
            server.config_store().generation(),
            gen_before_invalid,
            "invalid reload must leave live config generation unchanged"
        );
        assert_h1_get_tag(
            addr,
            &tls_cfg,
            "life.example.test",
            "/p?s=3",
            Some("tag-added"),
        )
        .await?;

        // 4. Introduce pending restart setting, then do a tag-only reload; pending item stays.
        server.reload_from_str("pend.kdl", &make_kdl(200, r#"log-tag "tag-added""#))?;
        assert_eq!(
            server.restart_required(),
            vec!["server.limits.max-connections"]
        );
        server.reload_from_str("tagonly.kdl", &make_kdl(200, r#"log-tag "tag-updated""#))?;
        assert_eq!(
            server.restart_required(),
            vec!["server.limits.max-connections"]
        );
        assert_h1_get_tag(
            addr,
            &tls_cfg,
            "life.example.test",
            "/p?s=4",
            Some("tag-updated"),
        )
        .await?;

        // 5. Remove log-tag via reload -> tag omitted again.
        server.reload_from_str("rm.kdl", &make_kdl(100, ""))?;
        assert_eq!(server.restart_required().len(), 0);
        assert_h1_get_tag(addr, &tls_cfg, "life.example.test", "/p?s=5", None).await?;

        server.shutdown().await;
        Ok(())
    })
}

#[test]
fn plain_http_serve_vs_redirect_listener_log_tag_e2e() -> TestResult {
    run_e2e(async {
        let root = TempDir::new("http80")?;
        fs::write(root.path.join("ok.txt"), b"plain-ok")?;
        let tls_port = reserve_free_port()?;
        let http_port = reserve_free_port()?;
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{http_port}" redirect-https=#true
}}
site "redir.plain.test" {{
    log-tag "redir-tag"
    root "{root}"
}}
site "serve.plain.test" {{
    log-tag "plain-serve-tag"
    http "serve"
    root "{root}"
}}
"#,
            root = kdl_escape_path(&root.path),
        );
        let (server, tls_addr) = start_dev_server(&kdl).await?;
        let http_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::HttpRedirect)
            .ok_or("missing redirect listener")?
            .local_addr;
        let tls_cfg = build_tls_client(
            server.dev_cert_pem().ok_or("missing dev cert")?,
            b"http/1.1",
        )?;

        // Redirect responder emits 308 and ZERO access-log records.
        let mut tcp = TcpStream::connect(http_addr).await?;
        tcp.write_all(
            b"GET /redir-only HTTP/1.1\r\nHost: redir.plain.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut resp_buf = Vec::new();
        tcp.read_to_end(&mut resp_buf).await?;
        assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 308"));

        // Plain-HTTP serve mode emits scheme="http" + log_tag.
        let mut tcp2 = TcpStream::connect(http_addr).await?;
        tcp2.write_all(
            b"GET /ok.txt HTTP/1.1\r\nHost: serve.plain.test\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut resp2 = Vec::new();
        tcp2.read_to_end(&mut resp2).await?;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200"));

        let ev_http = wait_for_event_target("/ok.txt").await?;
        assert_eq!(
            ev_http.fields.get("scheme").map(String::as_str),
            Some("http")
        );
        assert_eq!(
            ev_http.fields.get("log_tag").map(String::as_str),
            Some("plain-serve-tag")
        );
        assert!(
            snapshot_events()
                .iter()
                .all(|e| e.fields.get("target").map(String::as_str) != Some("/redir-only")),
            "redirect responder must emit no access record"
        );

        // Same serve site over HTTPS emits log_tag without scheme.
        assert_eq!(
            h1_one_get(tls_addr, &tls_cfg, "serve.plain.test", "/ok.txt?tls=1").await?,
            StatusCode::OK
        );
        let ev_https = wait_for_event_target("/ok.txt?tls=1").await?;
        assert_eq!(ev_https.fields.get("scheme"), None);
        assert_eq!(
            ev_https.fields.get("log_tag").map(String::as_str),
            Some("plain-serve-tag")
        );

        server.shutdown().await;
        Ok(())
    })
}

async fn spawn_h3_reset_upstream() -> Result<(u16, tokio::task::JoinHandle<()>), std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let line = std::str::from_utf8(buf.get(..n).unwrap_or(&[]))
                    .unwrap_or("")
                    .lines()
                    .next()
                    .unwrap_or("");
                if line.contains("/clean") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nclean-ok",
                        )
                        .await;
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nfirst\n\r\n",
                    )
                    .await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(350)).await;
                let _ = stream.write_all(b"7\r\nsecond\n\r\n0\r\n\r\n").await;
            });
        }
    });
    Ok((port, task))
}

async fn h3_read_until_reset(
    send: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: &str,
) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let mut stream = send
        .send_request(Request::builder().uri(uri).body(())?)
        .await?;
    stream.finish().await?;
    let head = stream.recv_response().await?;
    assert_eq!(head.status(), StatusCode::OK);
    let mut saw_first = false;
    let mut saw_reset = false;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .map_err(|_| "timed out waiting for HTTP/3 reset stream")?
        {
            Ok(Some(mut chunk)) => {
                let mut bytes = Vec::new();
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    bytes.extend_from_slice(s);
                    let n = s.len();
                    chunk.advance(n);
                }
                if bytes == b"first\n" {
                    saw_first = true;
                }
            }
            Ok(None) => break,
            Err(_) => {
                saw_reset = true;
                break;
            }
        }
    }
    Ok((saw_first, saw_reset))
}

#[test]
fn h3_stream_reset_records_interrupted_with_log_tag() -> TestResult {
    run_e2e(async {
        let (up_port, up_task) = spawn_h3_reset_upstream().await?;
        let port = reserve_free_port()?;
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:{port}" protocols="h3,h2,h1"
    timeouts {{
        upstream-body-idle-timeout "120ms"
    }}
}}
site "h3-reset.example.test" {{
    log-tag "h3-reset-tag-01"
    route "/*" {{
        reverse-proxy {{
            upstream "http://127.0.0.1:{up_port}"
            streaming-flush "immediate"
        }}
    }}
}}
"#
        );
        let (server, _) = start_dev_server(&kdl).await?;
        let h3_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::Http3Udp)
            .ok_or("missing HTTP/3 listener")?
            .local_addr;
        let h3_tls =
            (*build_tls_client(server.dev_cert_pem().ok_or("missing dev cert")?, b"h3")?).clone();
        let quic_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(h3_tls)?));
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quic_cfg);

        let conn = endpoint.connect(h3_addr, "h3-reset.example.test")?.await?;
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let (saw_first, saw_reset) =
            h3_read_until_reset(&mut send, "https://h3-reset.example.test/short-idle/stream")
                .await?;
        assert!(saw_first, "expected initial chunk before idle reset");
        assert!(
            saw_reset,
            "truncated HTTP/3 stream must reset with error instead of clean EOF"
        );

        let (clean_st, clean_body) =
            h3_get_text(&mut send, "https://h3-reset.example.test/clean").await?;
        assert_eq!(clean_st, StatusCode::OK);
        assert_eq!(clean_body.as_slice(), b"clean-ok");

        let ev_reset = wait_for_event_target("/short-idle/stream").await?;
        assert_eq!(ev_reset.fields.get("proto").map(String::as_str), Some("h3"));
        assert_eq!(
            ev_reset.fields.get("completed").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            ev_reset.fields.get("body_complete").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            ev_reset
                .fields
                .get("transport_delivery")
                .map(String::as_str),
            Some("failed")
        );
        assert!(
            ev_reset
                .fields
                .get("message")
                .is_some_and(|m| m.contains("http request interrupted")),
            "expected interrupted message: {:?}",
            ev_reset.fields
        );
        assert_eq!(
            ev_reset.fields.get("log_tag").map(String::as_str),
            Some("h3-reset-tag-01")
        );
        assert!(ev_reset.as_str.contains("log_tag"));

        let ev_clean = wait_for_event_target("/clean").await?;
        assert_eq!(ev_clean.fields.get("proto").map(String::as_str), Some("h3"));
        assert_eq!(
            ev_clean.fields.get("completed").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ev_clean
                .fields
                .get("transport_delivery")
                .map(String::as_str),
            Some("confirmed")
        );
        assert_eq!(
            ev_clean.fields.get("log_tag").map(String::as_str),
            Some("h3-reset-tag-01")
        );

        driver_task.abort();
        endpoint.close(0_u32.into(), b"done");
        server.shutdown().await;
        up_task.abort();
        Ok(())
    })
}
