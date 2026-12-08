//! End-to-end TCP server (`MiraServeServer::start`) tests for `server.log-redirects`:
//! live reload `off -> on -> off -> on` on already-open HTTP/1.1 keep-alive and cleartext `h2c`
//! connections, `restart_required()` invariance (empty and preserving unrelated pending restart
//! items), and full Prometheus metric-delta invariance (counters + histogram buckets/sum/count).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::HOST;
use http::{Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use miraserve_config::{ConfigStore, parse_kdl};
use miraserve_core::{CoreError, ListenerKind, MiraServeServer, RunningServer, ServerOptions};
use tokio::net::TcpStream;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, Clone)]
struct CapturedAccess {
    fields: BTreeMap<String, String>,
    declared: BTreeSet<String>,
}

#[derive(Default)]
struct AccessVisitor {
    fields: BTreeMap<String, String>,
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

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() != "miraserve::access" {
            return;
        }
        let mut vis = AccessVisitor::default();
        event.record(&mut vis);
        let declared = event
            .metadata()
            .fields()
            .iter()
            .map(|f| f.name().to_owned())
            .collect();
        EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(CapturedAccess {
                fields: vis.fields,
                declared,
            });
    }

    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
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

fn drain_events() -> Vec<CapturedAccess> {
    std::mem::take(
        &mut *EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

async fn wait_for_events(expected: usize) -> Vec<CapturedAccess> {
    for _ in 0..80 {
        let len = EVENTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        if len >= expected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drain_events()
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
            "miraserve-e2e-redirlog-{tag}-{}-{}-{nanos}",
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

fn reserve_two_free_ports() -> Result<(u16, u16), std::io::Error> {
    let s1 = StdTcpListener::bind("127.0.0.1:0")?;
    let s2 = StdTcpListener::bind("127.0.0.1:0")?;
    Ok((s1.local_addr()?.port(), s2.local_addr()?.port()))
}

fn render_kdl(
    tls_port: u16,
    http_port: u16,
    root: &str,
    log_redirects: bool,
    max_conns: u32,
) -> String {
    let lr = if log_redirects { "#true" } else { "#false" };
    format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{http_port}" redirect-https=#true
    log-redirects {lr}
    limits {{
        max-connections {max_conns}
    }}
}}
site "tagged.example.test" {{
    log-tag "acct-e2e"
    root "{root}"
}}
site "untagged.example.test" {{
    root "{root}"
}}
"#
    )
}

async fn start_server(root: &str) -> Result<(RunningServer, u16, u16), Box<dyn std::error::Error>> {
    let mut last_err: Option<Box<dyn std::error::Error>> = None;
    for _ in 0..8 {
        let (tls_port, http_port) = reserve_two_free_ports()?;
        let kdl = render_kdl(tls_port, http_port, root, false, 128);
        let (cfg, _) = match parse_kdl("e2e-redirlog.kdl", &kdl) {
            Ok(v) => v,
            Err(err) => {
                if err.validation_errors().iter().any(|e| e.code == "E102") {
                    last_err = Some(Box::new(err));
                    continue;
                }
                return Err(Box::new(err));
            }
        };
        match MiraServeServer::start(
            Arc::new(ConfigStore::new(cfg)),
            ServerOptions {
                dev_tls: true,
                ..ServerOptions::default()
            },
        )
        .await
        {
            Ok(server) => return Ok((server, tls_port, http_port)),
            Err(CoreError::Bind { source, .. })
                if source.kind() == std::io::ErrorKind::AddrInUse =>
            {
                last_err = Some(Box::new(source));
            }
            Err(err) => return Err(Box::new(err)),
        }
    }
    Err(last_err.unwrap_or_else(|| "exhausted port bind retries".into()))
}

fn metrics_snapshot(server: &RunningServer) -> (u64, Vec<String>) {
    let lines = server
        .telemetry()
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
    (server.telemetry().total_http_requests(), lines)
}

#[allow(clippy::too_many_lines)]
#[test]
fn live_reload_off_on_off_on_open_h1_and_h2c_preserves_restart_items_and_metrics() -> TestResult {
    let _guard = serial_lock()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = tracing::subscriber::set_global_default(GlobalAccessSub);
    clear_events();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let res: TestResult = rt.block_on(async {
        let tmp = TempDir::new("reload")?;
        let root_str = tmp.path.display().to_string().replace('\\', "/");
        let (server, tls_port, http_port) = start_server(&root_str).await?;
        let http_addr = server
            .bound_listeners()
            .iter()
            .find(|b| b.kind == ListenerKind::HttpRedirect)
            .ok_or("missing HttpRedirect listener")?
            .local_addr;

        let metrics_before = metrics_snapshot(&server);

        // Open BOTH an H1 keep-alive connection AND a cleartext h2c connection while OFF.
        let h1_tcp = TcpStream::connect(http_addr).await?;
        let (mut h1_sender, h1_conn) = h1_client::handshake(TokioIo::new(h1_tcp)).await?;
        let h1_task = tokio::spawn(async move {
            let _ = h1_conn.await;
        });

        let h2_tcp = TcpStream::connect(http_addr).await?;
        let (mut h2_sender, h2_conn) =
            h2_client::handshake(TokioExecutor::new(), TokioIo::new(h2_tcp)).await?;
        let h2_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        // 1. Initial OFF state: 308 and 421 on H1 and h2c emit zero access events.
        for (host, expected) in [
            ("tagged.example.test", StatusCode::PERMANENT_REDIRECT),
            ("unknown.example.test", StatusCode::MISDIRECTED_REQUEST),
        ] {
            h1_sender.ready().await?;
            let r1 = h1_sender
                .send_request(
                    Request::builder()
                        .uri("/phase-off")
                        .header(HOST, host)
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(r1.status(), expected);
            let _ = r1.into_body().collect().await?;

            h2_sender.ready().await?;
            let r2 = h2_sender
                .send_request(
                    Request::builder()
                        .uri(format!("http://{host}/phase-off"))
                        .body(Empty::<Bytes>::new())?,
                )
                .await?;
            assert_eq!(r2.status(), expected);
            let _ = r2.into_body().collect().await?;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(drain_events().is_empty(), "OFF state must emit zero access events");

        // 2. Reload OFF -> ON: restart_required() stays empty; same open H1 & h2c connections log!
        server.reload_from_str(
            "on.kdl",
            &render_kdl(tls_port, http_port, &root_str, true, 128),
        )?;
        assert!(
            server.restart_required().is_empty(),
            "enabling log-redirects must add no restart_required item: {:?}",
            server.restart_required()
        );

        // H1 tagged 308, untagged 308, unknown 421 on the SAME open H1 keep-alive connection.
        h1_sender.ready().await?;
        let r_h1_tag = h1_sender
            .send_request(
                Request::builder()
                    .uri("/on-h1-tag")
                    .header(HOST, "tagged.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h1_tag.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h1_tag.into_body().collect().await?;

        h1_sender.ready().await?;
        let r_h1_untag = h1_sender
            .send_request(
                Request::builder()
                    .uri("/on-h1-untag")
                    .header(HOST, "untagged.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h1_untag.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h1_untag.into_body().collect().await?;

        h1_sender.ready().await?;
        let r_h1_421 = h1_sender
            .send_request(
                Request::builder()
                    .uri("/on-h1-421")
                    .header(HOST, "unknown.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h1_421.status(), StatusCode::MISDIRECTED_REQUEST);
        let h1_421_len = r_h1_421.into_body().collect().await?.to_bytes().len();

        let h1_evs = wait_for_events(3).await;
        assert_eq!(h1_evs.len(), 3, "expected 3 H1 events: {h1_evs:?}");
        let ev0 = h1_evs.first().ok_or("missing h1 event 0")?;
        let ev1 = h1_evs.get(1).ok_or("missing h1 event 1")?;
        let ev2 = h1_evs.get(2).ok_or("missing h1 event 2")?;
        assert_eq!(ev0.fields.get("status").map(String::as_str), Some("308"));
        assert_eq!(ev0.fields.get("proto").map(String::as_str), Some("h1"));
        assert_eq!(ev0.fields.get("scheme").map(String::as_str), Some("http"));
        assert_eq!(
            ev0.fields.get("transport_delivery").map(String::as_str),
            Some("confirmed")
        );
        assert_eq!(
            ev0.fields.get("log_tag").map(String::as_str),
            Some("acct-e2e")
        );
        assert!(!ev0.declared.contains("deny"));

        assert_eq!(ev1.fields.get("status").map(String::as_str), Some("308"));
        assert!(!ev1.declared.contains("log_tag"));
        assert!(!ev1.declared.contains("deny"));

        assert_eq!(ev2.fields.get("status").map(String::as_str), Some("421"));
        assert_eq!(
            ev2.fields.get("bytes_sent").map(String::as_str),
            Some(h1_421_len.to_string().as_str())
        );
        assert!(!ev2.declared.contains("log_tag"));
        assert!(!ev2.declared.contains("deny"));

        // h2c tagged 308 & unknown 421 on the SAME open h2c connection.
        h2_sender.ready().await?;
        let r_h2_tag = h2_sender
            .send_request(
                Request::builder()
                    .uri("http://tagged.example.test/on-h2")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h2_tag.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h2_tag.into_body().collect().await?;

        h2_sender.ready().await?;
        let r_h2_421 = h2_sender
            .send_request(
                Request::builder()
                    .uri("http://unknown.example.test/on-h2-421")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h2_421.status(), StatusCode::MISDIRECTED_REQUEST);
        let h2_421_len = r_h2_421.into_body().collect().await?.to_bytes().len();

        let h2_evs = wait_for_events(2).await;
        assert_eq!(h2_evs.len(), 2, "expected 2 h2c events: {h2_evs:?}");
        let mux_first = h2_evs.first().ok_or("missing h2 event 0")?;
        let mux_second = h2_evs.get(1).ok_or("missing h2 event 1")?;
        assert_eq!(mux_first.fields.get("proto").map(String::as_str), Some("h2"));
        assert_eq!(
            mux_first
                .fields
                .get("transport_delivery")
                .map(String::as_str),
            Some("unconfirmed_multiplexed")
        );
        assert_eq!(
            mux_first.fields.get("log_tag").map(String::as_str),
            Some("acct-e2e")
        );
        assert_eq!(
            mux_second.fields.get("status").map(String::as_str),
            Some("421")
        );
        assert_eq!(
            mux_second.fields.get("bytes_sent").map(String::as_str),
            Some(h2_421_len.to_string().as_str())
        );
        assert_eq!(
            mux_second
                .fields
                .get("transport_delivery")
                .map(String::as_str),
            Some("unconfirmed_multiplexed")
        );

        // 3. Introduce an unrelated pending restart item (`server.limits.max-connections`), then
        //    toggle log-redirects ON -> OFF -> ON and confirm the pending item is preserved while
        //    no new restart item is added.
        server.reload_from_str(
            "pend-off.kdl",
            &render_kdl(tls_port, http_port, &root_str, false, 256),
        )?;
        assert_eq!(
            server.restart_required(),
            vec!["server.limits.max-connections"]
        );

        // Verify OFF on BOTH open H1 and h2c connections.
        h1_sender.ready().await?;
        let r_h1_off = h1_sender
            .send_request(
                Request::builder()
                    .uri("/off-again")
                    .header(HOST, "tagged.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h1_off.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h1_off.into_body().collect().await?;

        h2_sender.ready().await?;
        let r_h2_off = h2_sender
            .send_request(
                Request::builder()
                    .uri("http://tagged.example.test/off-again")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h2_off.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h2_off.into_body().collect().await?;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(drain_events().is_empty(), "toggling OFF must stop logging immediately");

        // Toggle back ON while keeping `max-connections 256`: pending item preserved, logging back!
        server.reload_from_str(
            "pend-on.kdl",
            &render_kdl(tls_port, http_port, &root_str, true, 256),
        )?;
        assert_eq!(
            server.restart_required(),
            vec!["server.limits.max-connections"]
        );

        h1_sender.ready().await?;
        let r_h1_back = h1_sender
            .send_request(
                Request::builder()
                    .uri("/back-on")
                    .header(HOST, "tagged.example.test")
                    .body(Empty::<Bytes>::new())?,
            )
            .await?;
        assert_eq!(r_h1_back.status(), StatusCode::PERMANENT_REDIRECT);
        let _ = r_h1_back.into_body().collect().await?;
        let back_evs = wait_for_events(1).await;
        assert_eq!(back_evs.len(), 1);
        let back0 = back_evs.first().ok_or("missing back-on event")?;
        assert_eq!(back0.fields.get("status").map(String::as_str), Some("308"));

        // Verify ZERO delta across ALL Prometheus HTTP request/histogram/security-block series.
        assert_eq!(
            metrics_snapshot(&server),
            metrics_before,
            "Prometheus HTTP request counters, histogram buckets/sum/count, and security blocks must be unchanged"
        );

        drop(h1_sender);
        drop(h2_sender);
        h1_task.abort();
        h2_task.abort();
        server.shutdown().await;
        Ok(())
    });
    drop(rt);
    res
}
