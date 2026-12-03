//! Isolated-process tests verifying both offloaded interrupted HTTP/2 access-log queue variants
//! (`TracingRecord` via a real global tracing subscriber on the drainer thread, and
//! `FormattedLine` via the direct sink) with max-length `log-tag` values retained across reload.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::http2 as h2_client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use miraserve_config::{ConfigStore, MAX_LOG_TAG_BYTES, parse_kdl};
use miraserve_core::{ListenerKind, MiraServeServer, RunningServer, ServerOptions};
use miraserve_http::{TestOffloadAccessLogDrained, TestOffloadAccessLogKind};
use miraserve_tls::build_crypto_provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio_rustls::TlsConnector;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const GATE_TIMEOUT: Duration = Duration::from_secs(10);
const SIBLING_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
struct CapturedAccess {
    fields: BTreeMap<String, String>,
    as_str: BTreeSet<String>,
    in_inline_context: bool,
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

struct BlockingGate {
    blocked: Arc<Notify>,
    release_rx: std::sync::mpsc::Receiver<()>,
    expired: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

struct BlockingGateHandle {
    blocked: Arc<Notify>,
    release_tx: Option<std::sync::mpsc::SyncSender<()>>,
    expired: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

impl BlockingGateHandle {
    fn new() -> (Self, BlockingGate) {
        let blocked = Arc::new(Notify::new());
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);
        let expired = Arc::new(AtomicBool::new(false));
        let released = Arc::new(AtomicBool::new(false));
        let gate = BlockingGate {
            blocked: Arc::clone(&blocked),
            release_rx,
            expired: Arc::clone(&expired),
            released: Arc::clone(&released),
        };
        let handle = Self {
            blocked,
            release_tx: Some(release_tx),
            expired,
            released,
        };
        (handle, gate)
    }

    async fn wait_entered(&self, label: &str) -> TestResult {
        tokio::time::timeout(Duration::from_secs(5), self.blocked.notified())
            .await
            .map_err(|_| format!("{label} did not enter gate"))?;
        Ok(())
    }

    fn release_after_sibling(&mut self, label: &str) -> TestResult {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "{label}: gate expired before sibling release"
        );
        let tx = self
            .release_tx
            .take()
            .ok_or_else(|| format!("{label}: gate already released"))?;
        tx.send(())
            .map_err(|_| format!("{label}: gate closed or expired before release"))?;
        Ok(())
    }

    fn assert_released_cleanly(&self, label: &str) {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "{label}: gate expired"
        );
        assert!(
            self.released.load(Ordering::SeqCst),
            "{label}: gate was not released"
        );
    }
}

impl BlockingGate {
    fn wait(self) -> bool {
        self.blocked.notify_one();
        if self.release_rx.recv_timeout(GATE_TIMEOUT).is_ok() {
            self.released.store(true, Ordering::SeqCst);
            true
        } else {
            self.expired.store(true, Ordering::SeqCst);
            false
        }
    }
}

static TRACING_EVENTS: Mutex<Vec<CapturedAccess>> = Mutex::new(Vec::new());
static DRAINER_GATE: Mutex<Option<BlockingGate>> = Mutex::new(None);

struct DrainerAccessSubscriber;

impl Subscriber for DrainerAccessSubscriber {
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
        let is_interrupted = visitor
            .fields
            .get("message")
            .is_some_and(|m| m.contains("http request interrupted"));
        if is_interrupted
            && let Some(gate) = DRAINER_GATE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            && !gate.wait()
        {
            return;
        }
        TRACING_EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedAccess {
                fields: visitor.fields,
                as_str: visitor.as_str,
                in_inline_context: miraserve_http::in_nonblocking_inline_context(),
            });
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

fn test_serial_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn clear_tracing_events() {
    TRACING_EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

fn snapshot_tracing_events() -> Vec<CapturedAccess> {
    TRACING_EVENTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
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
            "miraserve-offload-tag-{tag}-{}-{}-{nanos}",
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

fn reserve_free_port() -> Result<u16, std::io::Error> {
    let sock = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(sock.local_addr()?.port())
}

fn build_h2_tls_client(
    dev_cert_pem: &str,
) -> Result<Arc<ClientConfig>, Box<dyn std::error::Error>> {
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(dev_cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    roots.add_parsable_certificates(certs);
    let mut cfg = ClientConfig::builder_with_provider(build_crypto_provider(true))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

async fn connect_h2_tls(
    addr: SocketAddr,
    host: &str,
    tls_cfg: &Arc<ClientConfig>,
) -> Result<
    (
        h2_client::SendRequest<Empty<Bytes>>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let tcp = TcpStream::connect(addr).await?;
    let tls = TlsConnector::from(Arc::clone(tls_cfg))
        .connect(ServerName::try_from(host.to_owned())?, tcp)
        .await?;
    let (sender, conn) = h2_client::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, task))
}

struct TruncGate {
    release_tx: Option<oneshot::Sender<()>>,
    expired: Arc<AtomicBool>,
    released: Arc<AtomicBool>,
}

impl TruncGate {
    fn release(&mut self) -> TestResult {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "truncation upstream gate expired before release"
        );
        let tx = self
            .release_tx
            .take()
            .ok_or("truncation upstream gate already released")?;
        tx.send(())
            .map_err(|()| "truncation upstream gate closed before release")?;
        Ok(())
    }

    fn assert_released_cleanly(&self) {
        assert!(
            !self.expired.load(Ordering::SeqCst),
            "truncation upstream gate expired"
        );
        assert!(
            self.released.load(Ordering::SeqCst),
            "truncation upstream gate was not released"
        );
    }
}

async fn spawn_gated_interruption_upstream()
-> Result<(u16, TruncGate, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let up_listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_port = up_listener.local_addr()?.port();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let rx_slot = Arc::new(Mutex::new(Some(release_rx)));
    let expired = Arc::new(AtomicBool::new(false));
    let released = Arc::new(AtomicBool::new(false));
    let expired_srv = Arc::clone(&expired);
    let released_srv = Arc::clone(&released);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = up_listener.accept().await else {
                break;
            };
            let rx_slot = Arc::clone(&rx_slot);
            let expired = Arc::clone(&expired_srv);
            let released = Arc::clone(&released_srv);
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                if req.starts_with("GET /trunc ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\nConnection: close\r\n\r\npartial-16-bytes",
                        )
                        .await;
                    let _ = sock.flush().await;
                    let rx = rx_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    let Some(rx) = rx else {
                        expired.store(true, Ordering::SeqCst);
                        return;
                    };
                    if let Ok(Ok(())) = tokio::time::timeout(GATE_TIMEOUT, rx).await {
                        released.store(true, Ordering::SeqCst);
                        let _ = sock.shutdown().await;
                    } else {
                        expired.store(true, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                } else if req.starts_with("GET /stall ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\nConnection: close\r\n\r\nstalled-16-bytes",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
    });
    let gate = TruncGate {
        release_tx: Some(release_tx),
        expired,
        released,
    };
    Ok((up_port, gate, handle))
}

fn rewrite_proxy_kdl(tls_port: u16, root: &TempDir, up_port: u16, tag: &str) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h2,h1"
}}
site "offload.tag.test" {{
    log-tag "{tag}"
    root "{root}"
    rewrite {{
        rule "^/rw/(.*)$" to="/proxy/$1"
    }}
    route "/proxy/*" {{
        reverse-proxy {{
            upstream "http://127.0.0.1:{up_port}"
            strip-prefix #true
        }}
    }}
}}
"#,
        root = kdl_escape_path(&root.path),
    )
}

async fn start_offload_server(
    root: &TempDir,
    up_port: u16,
    tag: &str,
) -> Result<(RunningServer, u16, SocketAddr), Box<dyn std::error::Error>> {
    let tls_port = reserve_free_port()?;
    let kdl = rewrite_proxy_kdl(tls_port, root, up_port, tag);
    let (cfg, _) = parse_kdl("offload-tag.kdl", &kdl)?;
    let server = MiraServeServer::start(
        Arc::new(ConfigStore::new(cfg)),
        ServerOptions {
            dev_tls: true,
            ..ServerOptions::default()
        },
    )
    .await?;
    let https_addr = server
        .bound_listeners()
        .iter()
        .find(|b| b.kind == ListenerKind::HttpsTcp)
        .ok_or("missing HTTPS listener")?
        .local_addr;
    Ok((server, tls_port, https_addr))
}

async fn open_in_flight_pair(
    sender: &mut h2_client::SendRequest<Empty<Bytes>>,
) -> Result<
    (
        http::Response<hyper::body::Incoming>,
        http::Response<hyper::body::Incoming>,
    ),
    Box<dyn std::error::Error>,
> {
    sender.ready().await?;
    let mut trunc_resp = sender
        .send_request(
            Request::builder()
                .uri("https://offload.tag.test/rw/trunc")
                .body(Empty::new())?,
        )
        .await?;
    assert_eq!(trunc_resp.status(), StatusCode::OK);
    let trunc_first = tokio::time::timeout(Duration::from_secs(3), trunc_resp.body_mut().frame())
        .await?
        .ok_or("missing first frame from /rw/trunc")??;
    assert!(trunc_first.data_ref().is_some_and(|d| !d.is_empty()));

    sender.ready().await?;
    let mut stall_resp = sender
        .send_request(
            Request::builder()
                .uri("https://offload.tag.test/rw/stall")
                .body(Empty::new())?,
        )
        .await?;
    assert_eq!(stall_resp.status(), StatusCode::OK);
    let stall_first = tokio::time::timeout(Duration::from_secs(3), stall_resp.body_mut().frame())
        .await?
        .ok_or("missing first frame from /rw/stall")??;
    assert!(stall_first.data_ref().is_some_and(|d| !d.is_empty()));
    Ok((trunc_resp, stall_resp))
}

async fn fetch_sibling_before_deadline(
    sender: &mut h2_client::SendRequest<Empty<Bytes>>,
) -> TestResult {
    let body = tokio::time::timeout(SIBLING_DEADLINE, async {
        sender.ready().await?;
        let sib = sender
            .send_request(
                Request::builder()
                    .uri("https://offload.tag.test/fast.txt")
                    .body(Empty::new())?,
            )
            .await?;
        assert_eq!(sib.status(), StatusCode::OK);
        Ok::<Bytes, Box<dyn std::error::Error>>(sib.into_body().collect().await?.to_bytes())
    })
    .await
    .map_err(|_| "sibling /fast.txt did not finish before shorter deadline")??;
    assert_eq!(body.as_ref(), b"sibling-ok");
    Ok(())
}

fn assert_drained_interrupted_items(
    drained: &[TestOffloadAccessLogDrained],
    expected_kind: TestOffloadAccessLogKind,
    expected_tag: &str,
) -> TestResult {
    for target in ["/rw/trunc", "/rw/stall"] {
        let matching: Vec<&TestOffloadAccessLogDrained> = drained
            .iter()
            .filter(|item| item.target == target && !item.completed)
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "expected 1 drained interrupted item for {target} ({expected_kind:?}), saw: {drained:?}"
        );
        let item = matching.first().ok_or("missing drained item")?;
        assert_eq!(item.kind, expected_kind);
        assert_eq!(item.log_tag.as_deref(), Some(expected_tag));
    }
    Ok(())
}

fn run_serialized<F>(f: F) -> TestResult
where
    F: std::future::Future<Output = TestResult>,
{
    let _serial = test_serial_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = tracing::subscriber::set_global_default(DrainerAccessSubscriber);
    let _exec = miraserve_http::test_h2_exec_override_guard(Some(true));
    assert!(
        miraserve_http::flush_offloaded_logs_until_blocking(
            Instant::now() + Duration::from_secs(5)
        )
        .is_clean()
    );
    clear_tracing_events();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let res = rt.block_on(f);
    drop(rt);
    assert!(
        miraserve_http::flush_offloaded_logs_until_blocking(
            Instant::now() + Duration::from_secs(5)
        )
        .is_clean()
    );
    res
}

#[test]
fn offloaded_tracing_record_drainer_retains_old_max_length_tag_across_reload() -> TestResult {
    run_serialized(async {
        let tag_a = "A".repeat(MAX_LOG_TAG_BYTES);
        let tag_b = "B".repeat(MAX_LOG_TAG_BYTES);
        let root = TempDir::new("tracing-variant")?;
        fs::write(root.path.join("fast.txt"), b"sibling-ok")?;
        let (up_port, mut trunc_gate, up_task) = spawn_gated_interruption_upstream().await?;
        let (server, tls_port, https_addr) = start_offload_server(&root, up_port, &tag_a).await?;
        let tls_cfg = build_h2_tls_client(server.dev_cert_pem().ok_or("missing dev cert")?)?;
        let (mut sender, conn_task) =
            connect_h2_tls(https_addr, "offload.tag.test", &tls_cfg).await?;

        let drained: Arc<Mutex<Vec<TestOffloadAccessLogDrained>>> =
            Arc::new(Mutex::new(Vec::new()));
        let drained_c = Arc::clone(&drained);
        let _drain_guard =
            miraserve_http::test_offload_access_log_observer_guard(Arc::new(move |item| {
                drained_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(item);
            }));

        let (mut sub_gate_handle, sub_gate) = BlockingGateHandle::new();
        *DRAINER_GATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sub_gate);

        let (trunc_resp, stall_resp) = open_in_flight_pair(&mut sender).await?;
        let next_kdl = rewrite_proxy_kdl(tls_port, &root, up_port, &tag_b);
        server.reload_from_str("reload-b.kdl", &next_kdl)?;

        trunc_gate.release()?;
        let _ = trunc_resp.into_body().collect().await;
        trunc_gate.assert_released_cleanly();
        sub_gate_handle
            .wait_entered("TracingRecord subscriber")
            .await?;
        drop(stall_resp);

        fetch_sibling_before_deadline(&mut sender).await?;
        sub_gate_handle.release_after_sibling("TracingRecord subscriber")?;

        drop(sender);
        conn_task.abort();
        assert!(miraserve_core::flush_offloaded_access_logs(Duration::from_secs(5)).await);
        sub_gate_handle.assert_released_cleanly("TracingRecord subscriber");
        let report = server.shutdown_with_report().await;
        assert!(report.is_clean(), "drain report not clean: {report:?}");
        up_task.abort();

        let drained_snapshot = drained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_drained_interrupted_items(
            &drained_snapshot,
            TestOffloadAccessLogKind::TracingRecord,
            &tag_a,
        )?;

        let events = snapshot_tracing_events();
        for target in ["/rw/trunc", "/rw/stall"] {
            let matching: Vec<&CapturedAccess> = events
                .iter()
                .filter(|e| e.fields.get("target").map(String::as_str) == Some(target))
                .collect();
            assert_eq!(
                matching.len(),
                1,
                "expected 1 record for {target}: {events:?}"
            );
            let rec = matching.first().ok_or("missing record")?;
            assert_eq!(
                rec.fields.get("completed").map(String::as_str),
                Some("false")
            );
            assert_eq!(
                rec.fields.get("log_tag").map(String::as_str),
                Some(tag_a.as_str())
            );
            assert!(rec.as_str.contains("log_tag"));
            assert!(!rec.in_inline_context, "expected drainer thread emission");
        }
        let fast_events: Vec<&CapturedAccess> = events
            .iter()
            .filter(|e| e.fields.get("target").map(String::as_str) == Some("/fast.txt"))
            .collect();
        assert_eq!(fast_events.len(), 1);
        assert_eq!(
            fast_events
                .first()
                .and_then(|e| e.fields.get("log_tag"))
                .map(String::as_str),
            Some(tag_b.as_str())
        );
        Ok(())
    })
}

#[test]
fn offloaded_formatted_line_drainer_retains_old_max_length_tag_across_reload() -> TestResult {
    run_serialized(async {
        let tag_a = "C".repeat(MAX_LOG_TAG_BYTES);
        let tag_b = "D".repeat(MAX_LOG_TAG_BYTES);
        let root = TempDir::new("formatted-variant")?;
        fs::write(root.path.join("fast.txt"), b"sibling-ok")?;
        let (up_port, mut trunc_gate, up_task) = spawn_gated_interruption_upstream().await?;
        let (server, tls_port, https_addr) = start_offload_server(&root, up_port, &tag_a).await?;
        let tls_cfg = build_h2_tls_client(server.dev_cert_pem().ok_or("missing dev cert")?)?;
        let (mut sender, conn_task) =
            connect_h2_tls(https_addr, "offload.tag.test", &tls_cfg).await?;

        let drained: Arc<Mutex<Vec<TestOffloadAccessLogDrained>>> =
            Arc::new(Mutex::new(Vec::new()));
        let drained_c = Arc::clone(&drained);
        let _drain_guard =
            miraserve_http::test_offload_access_log_observer_guard(Arc::new(move |item| {
                drained_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(item);
            }));

        let (mut sink_gate_handle, sink_gate) = BlockingGateHandle::new();
        let sink_gate_slot = Arc::new(Mutex::new(Some(sink_gate)));
        let captured_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_c = Arc::clone(&captured_lines);
        let _sink_guard =
            miraserve_http::test_access_log_sink_override_guard(Arc::new(move |bytes| {
                let line = String::from_utf8_lossy(bytes).into_owned();
                if line.contains("http request interrupted")
                    && let Some(gate) = sink_gate_slot
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    && !gate.wait()
                {
                    return;
                }
                captured_c
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(line);
            }));

        let (trunc_resp, stall_resp) = open_in_flight_pair(&mut sender).await?;
        let next_kdl = rewrite_proxy_kdl(tls_port, &root, up_port, &tag_b);
        server.reload_from_str("reload-d.kdl", &next_kdl)?;

        trunc_gate.release()?;
        let _ = trunc_resp.into_body().collect().await;
        trunc_gate.assert_released_cleanly();
        sink_gate_handle
            .wait_entered("FormattedLine direct sink")
            .await?;
        drop(stall_resp);

        fetch_sibling_before_deadline(&mut sender).await?;
        sink_gate_handle.release_after_sibling("FormattedLine direct sink")?;

        drop(sender);
        conn_task.abort();
        assert!(miraserve_core::flush_offloaded_access_logs(Duration::from_secs(5)).await);
        sink_gate_handle.assert_released_cleanly("FormattedLine direct sink");
        let report = server.shutdown_with_report().await;
        assert!(report.is_clean(), "drain report not clean: {report:?}");
        up_task.abort();

        let drained_snapshot = drained
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_drained_interrupted_items(
            &drained_snapshot,
            TestOffloadAccessLogKind::FormattedLine,
            &tag_a,
        )?;

        let lines = captured_lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let suffix_a = format!(" log_tag=\"{tag_a}\"\n");
        let suffix_b = format!(" log_tag=\"{tag_b}\"\n");
        for target in ["target=\"/rw/trunc\"", "target=\"/rw/stall\""] {
            let matching: Vec<&String> = lines.iter().filter(|l| l.contains(target)).collect();
            assert_eq!(matching.len(), 1, "expected 1 line for {target}: {lines:?}");
            let line = matching.first().ok_or("missing line")?;
            assert!(line.contains("http request interrupted"), "line={line:?}");
            assert!(line.ends_with(&suffix_a), "wrong old tag suffix: {line:?}");
        }
        let fast_lines: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("target=\"/fast.txt\""))
            .collect();
        assert_eq!(fast_lines.len(), 1);
        assert!(
            fast_lines.first().is_some_and(|l| l.ends_with(&suffix_b)),
            "wrong new tag suffix: {fast_lines:?}"
        );
        Ok(())
    })
}
