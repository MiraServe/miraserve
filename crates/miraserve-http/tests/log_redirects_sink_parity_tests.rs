//! Dedicated sink-delivery parity test binary for redirect access logs.
//!
//! Kept in its own integration-test binary so installing the process-global `ACCESS_LOG_SINK`
//! never affects other test binaries.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::kdl_path;
use http::header::{HOST, USER_AGENT};
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use miraserve_config::parse_kdl;
use miraserve_http::{HttpEngine, RequestContext, empty_http_body, set_access_log_sink};
use miraserve_tls::AcmeChallengeStore;
use tracing::field::{Field, Visit};
use tracing::instrument::WithSubscriber as _;
use tracing::{Event, Level, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("ms-redir-sink-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Default)]
struct FmtBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for FmtBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.lock() {
            g.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl FmtBuf {
    fn take_lines(&self) -> Vec<String> {
        let bytes = self
            .0
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

#[derive(Default)]
struct MetaVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for MetaVisitor {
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

#[derive(Clone, Default)]
struct CountingAccessSub {
    count: Arc<AtomicUsize>,
    declared_fields: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Subscriber for CountingAccessSub {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.target() == "miraserve::access" && *meta.level() <= Level::INFO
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
        self.count.fetch_add(1, Ordering::Relaxed);
        let mut vis = MetaVisitor::default();
        event.record(&mut vis);
        let names = event
            .metadata()
            .fields()
            .iter()
            .map(|f| f.name().to_owned())
            .collect();
        if let Ok(mut g) = self.declared_fields.lock() {
            g.push(names);
        }
    }

    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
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

fn http_ctx() -> RequestContext {
    RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        remote_port: Some(41_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 80,
        is_https: false,
        tls: None,
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn redirect_records_match_ordinary_serve_sink_selection_and_tracing_line_parity() -> TestResult
{
    let tmp = TempDir::new("sink-parity")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("ok.txt"), b"hello-serve")?;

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
site "tagged.example.test" {{
    log-tag "acct-42"
    root "{root}"
}}
site "untagged.example.test" {{
    root "{root}"
}}
site "serve.example.test" {{
    http "serve"
    log-tag "serve-42"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("sink-parity.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    let cases: &[(&str, &str, StatusCode, bool)] = &[
        (
            "TAGGED.EXAMPLE.TEST:80",
            "/docs?token=secret&q=1",
            StatusCode::PERMANENT_REDIRECT,
            true,
        ),
        (
            "untagged.example.test",
            "/docs?token=secret&q=1",
            StatusCode::PERMANENT_REDIRECT,
            false,
        ),
        (
            "UNKNOWN.EXAMPLE.TEST:80",
            "/probe",
            StatusCode::MISDIRECTED_REQUEST,
            false,
        ),
        ("serve.example.test", "/ok.txt", StatusCode::OK, true),
    ];

    // Phase 1: tracing-only mode (before direct sink is installed).
    // Capture both formatted tracing lines AND declared event metadata fields.
    let fmt_buf = FmtBuf::default();
    let fmt_writer = fmt_buf.clone();
    let fmt_sub = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || fmt_writer.clone())
            .with_ansi(false)
            .with_target(false)
            .with_max_level(Level::INFO)
            .finish(),
    );
    let meta_sub = CountingAccessSub::default();

    let mut tracing_lines = Vec::new();
    for &(host, path, expected_status, expect_tag) in cases {
        let req1 = Request::builder()
            .uri(path)
            .header(HOST, host)
            .header(USER_AGENT, "curl/8.5.0")
            .header("x-forwarded-for", "198.51.100.9")
            .body(empty_http_body())?;
        let status1 = async {
            let resp1 = engine
                .handle_redirect_listener_request(req1, &http_ctx())
                .await;
            let status = resp1.status();
            let _ = resp1.into_body().collect().await?;
            Ok::<_, Box<dyn std::error::Error>>(status)
        }
        .with_subscriber(fmt_sub.clone())
        .await?;
        assert_eq!(status1, expected_status);
        let lines = fmt_buf.take_lines();
        assert_eq!(
            lines.len(),
            1,
            "expected 1 tracing line for {host}: {lines:?}"
        );
        let first_line = lines.first().ok_or("missing tracing line")?;
        tracing_lines.push(first_line.clone());

        let req2 = Request::builder()
            .uri(path)
            .header(HOST, host)
            .header(USER_AGENT, "curl/8.5.0")
            .header("x-forwarded-for", "198.51.100.9")
            .body(empty_http_body())?;
        let status2 = async {
            let resp2 = engine
                .handle_redirect_listener_request(req2, &http_ctx())
                .await;
            let status = resp2.status();
            let _ = resp2.into_body().collect().await?;
            Ok::<_, Box<dyn std::error::Error>>(status)
        }
        .with_subscriber(meta_sub.clone())
        .await?;
        assert_eq!(status2, expected_status);
        let declared = meta_sub
            .declared_fields
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        assert_eq!(declared.len(), 1, "expected 1 metadata event for {host}");
        let declared_first = declared.first().ok_or("missing metadata event")?;
        assert!(
            !declared_first.iter().any(|f| f == "deny"),
            "ordinary record must not declare deny in metadata: {declared_first:?}"
        );
        assert!(
            declared_first.iter().any(|f| f == "scheme"),
            "plain-HTTP record must declare scheme in metadata: {declared_first:?}"
        );
        assert_eq!(
            declared_first.iter().any(|f| f == "log_tag"),
            expect_tag,
            "unexpected log_tag metadata presence for {host}: {declared_first:?}"
        );
    }

    // Phase 2: install process-global direct file sink (`--access-log` path) AND run with a
    // counting tracing subscriber in the same run.
    let direct_chunks: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let direct_stream: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let direct_cb = Arc::clone(&direct_chunks);
    let stream_cb = Arc::clone(&direct_stream);
    let installed = set_access_log_sink(Box::new(move |bytes: &[u8]| {
        if let Ok(mut g) = direct_cb.lock() {
            g.push(bytes.to_vec());
        }
        if let Ok(mut s) = stream_cb.lock() {
            s.extend_from_slice(bytes);
        }
    }));
    assert!(
        installed,
        "log_redirects_sink_parity_tests must own ACCESS_LOG_SINK"
    );

    let counting_sub = CountingAccessSub::default();
    let mut serve_tracing_delta = 0usize;
    let mut redirect_tracing_deltas = Vec::new();
    let mut direct_captured = Vec::new();

    for &(host, path, expected_status, _) in cases {
        let before_sub = counting_sub.count.load(Ordering::Relaxed);
        let req = Request::builder()
            .uri(path)
            .header(HOST, host)
            .header(USER_AGENT, "curl/8.5.0")
            .header("x-forwarded-for", "198.51.100.9")
            .body(empty_http_body())?;
        let status = async {
            let resp = engine
                .handle_redirect_listener_request(req, &http_ctx())
                .await;
            let status = resp.status();
            let _ = resp.into_body().collect().await?;
            Ok::<_, Box<dyn std::error::Error>>(status)
        }
        .with_subscriber(counting_sub.clone())
        .await?;
        assert_eq!(status, expected_status);
        let after_sub = counting_sub.count.load(Ordering::Relaxed);
        let delta = after_sub.saturating_sub(before_sub);

        let batch = direct_chunks
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        assert_eq!(
            batch.len(),
            1,
            "direct sink must receive exactly one payload for {host}: {batch:?}"
        );
        let first_batch_bytes = batch.first().ok_or("missing direct sink payload")?;
        let first_batch = std::str::from_utf8(first_batch_bytes)?;
        let file_line = first_batch.strip_suffix('\n').ok_or_else(|| {
            format!("direct sink record missing trailing newline for {host}: {first_batch:?}")
        })?;
        assert!(
            !file_line.is_empty() && !file_line.contains('\n'),
            "direct sink record must be exactly one non-empty newline-terminated line for {host}: {first_batch:?}"
        );
        direct_captured.push(file_line.to_owned());

        if expected_status == StatusCode::OK {
            serve_tracing_delta = delta;
        } else {
            redirect_tracing_deltas.push((host, delta));
        }
    }

    // Verify the complete concatenated sink byte stream has exact newline termination and no blank lines.
    let all_bytes = direct_stream
        .lock()
        .map_or_else(|_| Vec::new(), |g| g.clone());
    assert!(
        all_bytes.ends_with(b"\n")
            && !all_bytes.starts_with(b"\n")
            && !all_bytes.windows(2).any(|w| w == b"\n\n"),
        "direct sink stream must have strictly one trailing newline per record and no blank lines: {:?}",
        String::from_utf8_lossy(&all_bytes)
    );
    let stream_text = String::from_utf8(all_bytes)?;
    let raw_split: Vec<&str> = stream_text.split('\n').collect();
    assert_eq!(raw_split.last(), Some(&""));
    assert_eq!(
        raw_split.len().saturating_sub(1),
        cases.len(),
        "direct sink stream must contain exactly one line per request: {raw_split:?}"
    );

    // Redirect records must match ordinary `http "serve"` tracing behaviour when direct sink is set.
    for (host, delta) in redirect_tracing_deltas {
        assert_eq!(
            delta, serve_tracing_delta,
            "redirect tracing behaviour for {host} must match ordinary http \"serve\" record"
        );
    }
    assert_eq!(
        serve_tracing_delta, 0,
        "direct sink mode emits to file sink without duplicating tracing events"
    );

    // Byte-for-byte parity between direct file line and tracing_subscriber::fmt line
    // (after extracting timestamp, request_id, and latency_us).
    for (idx, (&(host, _, _, _), (traced, direct))) in cases
        .iter()
        .zip(tracing_lines.iter().zip(direct_captured.iter()))
        .enumerate()
    {
        assert_eq!(
            normalize_dynamic_fields(direct)?,
            normalize_dynamic_fields(traced)?,
            "direct vs tracing line mismatch on case #{idx} ({host})\ndirect: {direct}\ntraced: {traced}"
        );
    }

    Ok(())
}
