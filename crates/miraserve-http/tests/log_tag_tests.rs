//! Integration tests for per-site `log-tag` validation, attribution, provenance, and handlers.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, HOST, LOCATION, REFERER, RETRY_AFTER, USER_AGENT, WWW_AUTHENTICATE,
};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use http_body_util::BodyExt as _;
use miraserve_ai::AgentKeyRegistry;
use miraserve_config::{Config, parse_kdl};
use miraserve_fastcgi::protocol::{
    EndRequestBody, RecordType, read_record, write_record, write_stream_records,
};
use miraserve_http::{
    CompiledRouter, HttpEngine, HttpError, PeerMigrated, RequestContext, TlsConnectionInfo,
    empty_http_body,
};
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::field::{Field, Visit};
use tracing::{Event, Metadata, Subscriber, span};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "miraserve-logtag-http-{tag}-{}-{nanos}",
            std::process::id()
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

#[derive(Debug, Clone, Default)]
struct AccessEvent {
    fields: BTreeMap<String, String>,
    as_str: BTreeSet<String>,
}

#[derive(Default)]
struct FieldRecorder {
    event: AccessEvent,
}

impl Visit for FieldRecorder {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.event
            .fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.event
            .fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.event
            .fields
            .insert(field.name().to_owned(), value.to_owned());
        self.event.as_str.insert(field.name().to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.event
            .fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Default)]
struct AccessCapture {
    events: Arc<Mutex<Vec<AccessEvent>>>,
}

impl AccessCapture {
    fn drain(&self) -> Vec<AccessEvent> {
        self.events
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g))
    }
}

impl Subscriber for AccessCapture {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == "miraserve::access"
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
        let mut rec = FieldRecorder::default();
        event.record(&mut rec);
        if let Ok(mut guard) = self.events.lock() {
            guard.push(rec.event);
        }
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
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

fn https_ctx(sni: Option<&str>, is_tls13: bool) -> RequestContext {
    RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_port: Some(50_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: sni.map(|name| TlsConnectionInfo {
            sni: Some(Arc::from(name)),
            is_tls13,
            ..TlsConnectionInfo::default()
        }),
    }
}

fn http_ctx() -> RequestContext {
    RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_port: Some(50_001),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8080,
        is_https: false,
        tls: None,
    }
}

async fn send_https_with_headers(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
) -> Result<(StatusCode, HeaderMap, Bytes), Box<dyn std::error::Error>> {
    let resp = engine.handle_request(req, ctx).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await?.to_bytes();
    Ok((status, headers, body))
}

async fn send_https(
    engine: &HttpEngine,
    req: Request<miraserve_http::HttpBody>,
    ctx: &RequestContext,
) -> Result<(StatusCode, Bytes), Box<dyn std::error::Error>> {
    let (status, _headers, body) = send_https_with_headers(engine, req, ctx).await?;
    Ok((status, body))
}

fn assert_router_rejects_without_echo(
    cfg: &Config,
    raw_tag: &str,
    host: &str,
    live_engine: &HttpEngine,
) -> TestResult {
    let keys = Arc::new(AgentKeyRegistry::new());
    let checks: [(&str, Result<(), HttpError>); 4] = [
        (
            "CompiledRouter::compile",
            CompiledRouter::compile(cfg, &keys).map(|_| ()),
        ),
        (
            "CompiledRouter::compile_for_reload",
            CompiledRouter::compile_for_reload(cfg, &keys).map(|_| ()),
        ),
        (
            "HttpEngine::from_config",
            HttpEngine::from_config(cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)
                .map(|_| ()),
        ),
        (
            "HttpEngine::prepare_reload",
            live_engine.prepare_reload(cfg).map(|_| ()),
        ),
    ];
    for (entry, outcome) in checks {
        let Err(err) = outcome else {
            return Err(format!("{entry} accepted invalid in-memory log_tag {raw_tag:?}").into());
        };
        let msg = err.to_string();
        assert!(
            matches!(err, HttpError::Router(_)),
            "{entry} returned non-Router error: {err:?}"
        );
        if !raw_tag.is_empty() {
            assert!(!msg.contains(raw_tag), "{entry} echoed raw tag: {msg}");
        }
        assert!(!msg.contains(host), "{entry} echoed hostname: {msg}");
    }
    Ok(())
}

#[test]
fn direct_in_memory_invalid_config_rejected_before_quarantine() -> TestResult {
    let tmp = TempDir::new("direct-invalid")?;
    let owner = tmp.path.join("owner");
    let docroot = owner.join("www");
    fs::create_dir_all(&docroot)?;
    fs::write(docroot.join("index.html"), b"ok")?;

    let host = "direct-host-sentinel.example";
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "{host}" {{
    log-tag "valid-initial"
    root "{}"
}}
"#,
        common::kdl_path(&docroot)
    );
    let (base_cfg, _) = parse_kdl("direct.kdl", &kdl)?;
    let live_engine =
        HttpEngine::from_config(&base_cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    let overlong = "X".repeat(miraserve_config::MAX_LOG_TAG_BYTES + 1);
    for invalid in [
        "",
        "sentinel-bad space",
        "sentinel-bad\"quote",
        "sentinel-bad\\slash",
        "sentinel-bad\nctrl",
        overlong.as_str(),
    ] {
        let mut cfg = base_cfg.clone();
        if let Some(site) = cfg.sites.first_mut() {
            site.log_tag = Some(invalid.to_owned());
        }
        assert_router_rejects_without_echo(&cfg, invalid, host, &live_engine)?;
    }

    // Apostrophe (0x27) is allowed by the tag alphabet across both direct-config and KDL paths.
    let mut apostrophe_cfg = base_cfg.clone();
    if let Some(site) = apostrophe_cfg.sites.first_mut() {
        site.log_tag = Some("O'Brien".to_owned());
    }
    let keys = Arc::new(AgentKeyRegistry::new());
    CompiledRouter::compile(&apostrophe_cfg, &keys)?;
    CompiledRouter::compile_for_reload(&apostrophe_cfg, &keys)?;
    HttpEngine::from_config(
        &apostrophe_cfg,
        Arc::new(AcmeChallengeStore::new()),
        None,
        8443,
    )?;
    live_engine.prepare_reload(&apostrophe_cfg)?;

    // Even an owner-dir tenant site with an invalid log_tag must fail compilation before
    // tenant quarantine handling can isolate it to 503.
    let mut tenant_cfg = base_cfg;
    if let Some(site) = tenant_cfg.sites.first_mut() {
        site.owner_dir = Some(owner.display().to_string());
        site.root = Some(tmp.path.join("outside-missing").display().to_string());
        site.log_tag = Some("sentinel-tenant bad".to_owned());
    }
    assert_router_rejects_without_echo(&tenant_cfg, "sentinel-tenant bad", host, &live_engine)?;
    Ok(())
}

fn build_400_421_engine(tmp: &TempDir) -> Result<HttpEngine, Box<dyn std::error::Error>> {
    let root_a = tmp.path.join("a");
    let root_b = tmp.path.join("b");
    fs::create_dir_all(&root_a)?;
    fs::create_dir_all(&root_b)?;
    fs::write(root_a.join("hello.txt"), b"hello-a")?;
    fs::write(root_b.join("hello.txt"), b"hello-b")?;
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "site400.example.test" {{
    log-tag "tag-site-400"
    access {{ allow "127.0.0.0/8" }}
    root "{a}"
    route "/bad" {{ respond 400 }}
}}
site "plain.example.test" {{
    root "{b}"
}}
"#,
        a = common::kdl_path(&root_a),
        b = common::kdl_path(&root_b),
    );
    let (cfg, _) = parse_kdl("attr.kdl", &kdl)?;
    Ok(HttpEngine::from_config(
        &cfg,
        Arc::new(AcmeChallengeStore::new()),
        None,
        8443,
    )?)
}

#[tokio::test(flavor = "current_thread")]
async fn pre_site_vs_site_400_attribution() -> TestResult {
    let tmp = TempDir::new("400-attr")?;
    let engine = build_400_421_engine(&tmp)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    for (uri, expected_tag) in [
        ("/%2e%2e/etc/passwd", None),
        ("/bad", Some("tag-site-400")),
        ("/sub%2fhello.txt", Some("tag-site-400")),
    ] {
        let req = Request::builder()
            .uri(uri)
            .header(HOST, "site400.example.test")
            .body(empty_http_body())?;
        let (status, _) =
            send_https(&engine, req, &https_ctx(Some("site400.example.test"), true)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "uri={uri}");
        let ev = capture.drain();
        assert_eq!(ev.len(), 1);
        assert_eq!(
            ev.first()
                .and_then(|e| e.fields.get("log_tag"))
                .map(String::as_str),
            expected_tag,
            "uri={uri}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn pre_site_421_vs_h3_migration_421_and_untagged_sibling() -> TestResult {
    let tmp = TempDir::new("421-attr")?;
    let engine = build_400_421_engine(&tmp)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    for (host, sni, is_tls13) in [
        ("unknown.example.test", Some("unknown.example.test"), true),
        ("site400.example.test", Some("plain.example.test"), true),
        ("site400.example.test", Some("site400.example.test"), false),
    ] {
        let req = Request::builder()
            .uri("/hello.txt")
            .header(HOST, host)
            .body(empty_http_body())?;
        let (status, _) = send_https(&engine, req, &https_ctx(sni, is_tls13)).await?;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        let ev = capture.drain();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev.first().and_then(|e| e.fields.get("log_tag")), None);
    }

    let mut req = Request::builder()
        .uri("/hello.txt")
        .header(HOST, "site400.example.test")
        .body(empty_http_body())?;
    req.extensions_mut().insert(PeerMigrated);
    let (status, _) =
        send_https(&engine, req, &https_ctx(Some("site400.example.test"), true)).await?;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    let ev = capture.drain();
    assert_eq!(
        ev.first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("tag-site-400")
    );

    let req = Request::builder()
        .uri("/hello.txt")
        .header(HOST, "plain.example.test")
        .body(empty_http_body())?;
    let (status, _) =
        send_https(&engine, req, &https_ctx(Some("plain.example.test"), true)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capture
            .drain()
            .first()
            .and_then(|e| e.fields.get("log_tag")),
        None
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn single_site_fallback_and_zero_site_welcome() -> TestResult {
    let tmp = TempDir::new("fallback-welcome")?;
    let solo_root = tmp.path.join("solo");
    fs::create_dir_all(&solo_root)?;
    fs::write(solo_root.join("index.html"), b"solo-ok")?;

    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let solo_kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "solo.example.test" {{
    log-tag "solo-tag-01"
    root "{}"
}}
"#,
        common::kdl_path(&solo_root)
    );
    let (solo_cfg, _) = parse_kdl("solo.kdl", &solo_kdl)?;
    let solo_engine =
        HttpEngine::from_config(&solo_cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    let hostless_req = Request::builder()
        .version(Version::HTTP_10)
        .uri("/")
        .body(empty_http_body())?;
    let (status, _) = send_https(&solo_engine, hostless_req, &https_ctx(None, true)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capture
            .drain()
            .first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("solo-tag-01")
    );

    let loopback_req = Request::builder()
        .uri("/")
        .header(HOST, "127.0.0.1:8443")
        .body(empty_http_body())?;
    let (status, _) = send_https(&solo_engine, loopback_req, &https_ctx(None, true)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capture
            .drain()
            .first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("solo-tag-01")
    );

    let (zero_cfg, _) = parse_kdl("zero.kdl", r#"server { listen "127.0.0.1:8443" }"#)?;
    let zero_engine =
        HttpEngine::from_config(&zero_cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    for (method, expected) in [
        (Method::GET, StatusCode::OK),
        (Method::POST, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let req = Request::builder()
            .method(method)
            .uri("/")
            .header(HOST, "any.example.test")
            .body(empty_http_body())?;
        let (status, _) = send_https(&zero_engine, req, &https_ctx(None, true)).await?;
        assert_eq!(status, expected);
        let ev = capture.drain();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev.first().and_then(|e| e.fields.get("log_tag")), None);
    }

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn quarantined_owner_dir_site_carries_log_tag() -> TestResult {
    let tmp = TempDir::new("quarantine-tag")?;
    let solo_root = tmp.path.join("solo");
    let owner_dir = tmp.path.join("owner");
    let outside_root = tmp.path.join("outside");
    fs::create_dir_all(&solo_root)?;
    fs::create_dir_all(&owner_dir)?;
    fs::create_dir_all(&outside_root)?;
    fs::write(solo_root.join("index.html"), b"solo-ok")?;
    fs::write(outside_root.join("index.html"), b"outside")?;

    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let tenant_kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "healthy.example.test" {{
    log-tag "healthy-tag"
    root "{solo}"
}}
site "broken.tenant.test" {{
    log-tag "tenant-503-tag"
    owner-dir "{owner}"
    root "{outside}"
}}
"#,
        solo = common::kdl_path(&solo_root),
        owner = common::kdl_path(&owner_dir),
        outside = common::kdl_path(&outside_root),
    );
    let (tenant_cfg, _) = parse_kdl("tenant.kdl", &tenant_kdl)?;
    let tenant_engine =
        HttpEngine::from_config(&tenant_cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let req = Request::builder()
        .uri("/")
        .header(HOST, "broken.tenant.test")
        .body(empty_http_body())?;
    let (status, _) = send_https(
        &tenant_engine,
        req,
        &https_ctx(Some("broken.tenant.test"), true),
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        capture
            .drain()
            .first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("tenant-503-tag")
    );
    Ok(())
}

fn build_acme_fixture(tmp: &TempDir) -> Result<HttpEngine, Box<dyn std::error::Error>> {
    let webroot = tmp.path.join("acme-webroot");
    let challenge_dir = webroot.join(".well-known").join("acme-challenge");
    let site_root = tmp.path.join("site-root");
    fs::create_dir_all(&challenge_dir)?;
    fs::create_dir_all(&site_root)?;
    let webroot_file = challenge_dir.join("Tok_webroot-123");
    fs::write(
        &webroot_file,
        b"Tok_webroot-123.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE\n",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&challenge_dir, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&webroot_file, fs::Permissions::from_mode(0o644))?;
    }
    fs::write(site_root.join("hello.txt"), b"serve-ok")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    acme-webroot "{webroot}"
}}
site "redir.example.test" {{
    log-tag "redir-tag"
    root "{root}"
}}
site "serve.example.test" {{
    log-tag "serve-tag"
    http "serve"
    root "{root}"
}}
"#,
        webroot = common::kdl_path(&webroot),
        root = common::kdl_path(&site_root),
    );
    let (cfg, _) = parse_kdl("acme.kdl", &kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    acme.set_http01_token("serve.example.test", "tok-store", "store-proof".to_owned());
    acme.set_http01_token("redir.example.test", "tok-store", "store-proof".to_owned());
    Ok(HttpEngine::from_config(&cfg, acme, None, 8443)?)
}

#[tokio::test(flavor = "current_thread")]
async fn acme_https_store_webroot_and_fallthrough() -> TestResult {
    let tmp = TempDir::new("acme-https")?;
    let engine = build_acme_fixture(&tmp)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    for (method, path, expected) in [
        (
            Method::GET,
            "/.well-known/acme-challenge/tok-store",
            StatusCode::OK,
        ),
        (
            Method::POST,
            "/.well-known/acme-challenge/tok-store",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::GET,
            "/.well-known/acme-challenge/Tok_webroot-123",
            StatusCode::OK,
        ),
    ] {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "serve.example.test")
            .body(empty_http_body())?;
        let (status, _) =
            send_https(&engine, req, &https_ctx(Some("serve.example.test"), true)).await?;
        assert_eq!(status, expected);
        let ev = capture.drain();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev.first().and_then(|e| e.fields.get("log_tag")), None);
    }

    let miss_req = Request::builder()
        .uri("/.well-known/acme-challenge/not-present")
        .header(HOST, "serve.example.test")
        .body(empty_http_body())?;
    let (status, _) = send_https(
        &engine,
        miss_req,
        &https_ctx(Some("serve.example.test"), true),
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        capture
            .drain()
            .first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("serve-tag")
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn acme_redirect_responder_vs_serve_mode_listener() -> TestResult {
    let tmp = TempDir::new("acme-redir")?;
    let engine = build_acme_fixture(&tmp)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    for (path, expected) in [
        ("/.well-known/acme-challenge/tok-store", StatusCode::OK),
        ("/hello.txt", StatusCode::PERMANENT_REDIRECT),
    ] {
        let req = Request::builder()
            .uri(path)
            .header(HOST, "redir.example.test")
            .body(empty_http_body())?;
        let resp = engine
            .handle_redirect_listener_request(req, &http_ctx())
            .await;
        assert_eq!(resp.status(), expected);
        let _ = resp.into_body().collect().await?;
        assert_eq!(capture.drain().len(), 0);
    }

    let serve_acme = Request::builder()
        .uri("/.well-known/acme-challenge/tok-store")
        .header(HOST, "serve.example.test")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(serve_acme, &http_ctx())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await?;
    let ev = capture.drain();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        ev.first()
            .and_then(|e| e.fields.get("scheme"))
            .map(String::as_str),
        Some("http")
    );
    assert_eq!(ev.first().and_then(|e| e.fields.get("log_tag")), None);

    let serve_file = Request::builder()
        .uri("/hello.txt")
        .header(HOST, "serve.example.test")
        .body(empty_http_body())?;
    let resp = engine
        .handle_redirect_listener_request(serve_file, &http_ctx())
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await?;
    let ev = capture.drain();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        ev.first()
            .and_then(|e| e.fields.get("scheme"))
            .map(String::as_str),
        Some("http")
    );
    assert_eq!(
        ev.first()
            .and_then(|e| e.fields.get("log_tag"))
            .map(String::as_str),
        Some("serve-tag")
    );
    Ok(())
}

async fn spawn_tag_header_upstream() -> Result<(u16, tokio::task::JoinHandle<()>), io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Log-Tag: upstream-hdr-val\r\nLog-Tag: upstream-hdr-val\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    Ok((port, task))
}

#[tokio::test(flavor = "current_thread")]
async fn configured_log_tag_with_redaction_on_and_off() -> TestResult {
    let (up_port, up_task) = spawn_tag_header_upstream().await?;

    for redact in [true, false] {
        let redact_kdl = if redact { "#true" } else { "#false" };
        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    telemetry {{ redact-logs {redact_kdl} }}
}}
site "tagged.prov.test" {{
    log-tag "configured-tag-01"
    route "/*" {{ reverse-proxy {{ upstream "http://127.0.0.1:{up_port}" }} }}
}}
site "apostrophe.prov.test" {{
    log-tag "O'Brien"
    route "/*" {{ reverse-proxy {{ upstream "http://127.0.0.1:{up_port}" }} }}
}}
site "untagged.prov.test" {{
    route "/*" {{ reverse-proxy {{ upstream "http://127.0.0.1:{up_port}" }} }}
}}
"#
        );
        let (cfg, _) = parse_kdl("prov.kdl", &kdl)?;
        let engine =
            HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

        let line_buf = LineBuffer::default();
        let writer = line_buf.clone();
        let fmt_sub = Arc::new(
            tracing_subscriber::fmt()
                .with_target(false)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );
        let untagged_final = if redact {
            "redacted=true"
        } else {
            "redacted=false"
        };
        for (host, expected_final, expected_tag) in [
            (
                "tagged.prov.test",
                r#"log_tag="configured-tag-01""#,
                Some("configured-tag-01"),
            ),
            (
                "apostrophe.prov.test",
                r#"log_tag="O'Brien""#,
                Some("O'Brien"),
            ),
            ("untagged.prov.test", untagged_final, None),
        ] {
            let req = Request::builder()
                .uri("/p?log_tag=%22uri-query-val%22&token=secret123")
                .header(HOST, host)
                .header(USER_AGENT, "ua\" log_tag=\"user-agent-val")
                .header(
                    REFERER,
                    "https://ref.example/?log_tag=\"referer-val\"&token=secret123",
                )
                .header("x-log-tag", "request-hdr-val")
                .body(empty_http_body())?;
            let (status, _) = {
                let _g = tracing::subscriber::set_default(fmt_sub.clone());
                send_https(&engine, req, &https_ctx(Some(host), true)).await?
            };
            assert_eq!(status, StatusCode::OK);
            let lines = line_buf.take_lines();
            let line = lines.last().ok_or("missing formatted access line")?;
            let observed_final = line.rsplit(' ').next().unwrap_or("");
            assert_eq!(
                observed_final, expected_final,
                "redact={redact} host={host}: expected final field {expected_final:?}, observed {observed_final:?} in line {line:?}"
            );
            assert!(
                line.ends_with(&format!(" {expected_final}")),
                "redact={redact} host={host}: expected final field {expected_final:?}, observed {observed_final:?} in line {line:?}"
            );

            let capture = AccessCapture::default();
            let req_s = Request::builder()
                .uri("/p?log_tag=%22uri-query-val%22")
                .header(HOST, host)
                .header(USER_AGENT, "ua\" log_tag=\"user-agent-val")
                .header("x-log-tag", "request-hdr-val")
                .body(empty_http_body())?;
            let (status_s, _) = {
                let _g = tracing::subscriber::set_default(capture.clone());
                send_https(&engine, req_s, &https_ctx(Some(host), true)).await?
            };
            assert_eq!(status_s, StatusCode::OK);
            let ev = capture.drain();
            let rec = ev.first().ok_or("missing structured access event")?;
            assert_eq!(rec.fields.get("log_tag").map(String::as_str), expected_tag);
            assert_eq!(rec.as_str.contains("log_tag"), expected_tag.is_some());
        }
    }

    up_task.abort();
    Ok(())
}

fn host_allows_file_cache_admission() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        miraserve_static::test_host_allows_file_cache_admission()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        false
    }
}

struct HandlerCase {
    host: &'static str,
    path: &'static str,
    status: StatusCode,
    location: Option<&'static str>,
    body: Option<&'static [u8]>,
    tag: &'static str,
}

async fn assert_handler_cases(
    engine: &HttpEngine,
    capture: &AccessCapture,
    cases: &[HandlerCase],
) -> TestResult {
    for case in cases {
        let req = Request::builder()
            .uri(case.path)
            .header(HOST, case.host)
            .body(empty_http_body())?;
        let (status, headers, body) =
            send_https_with_headers(engine, req, &https_ctx(Some(case.host), true)).await?;
        assert_eq!(status, case.status, "{}{}", case.host, case.path);
        if let Some(loc) = case.location {
            assert_eq!(
                headers.get(LOCATION).and_then(|v| v.to_str().ok()),
                Some(loc),
                "{}{} Location",
                case.host,
                case.path
            );
        }
        if let Some(want_body) = case.body {
            assert_eq!(body.as_ref(), want_body, "{}{} body", case.host, case.path);
        }
        if case.path == "/rw-deny" {
            assert_ne!(
                body.as_ref(),
                b"not-served",
                "{}{} must be denied by rewrite before static file",
                case.host,
                case.path
            );
        }
        let ev = capture.drain();
        assert_eq!(ev.len(), 1, "{}{} access event count", case.host, case.path);
        assert_eq!(
            ev.first()
                .and_then(|e| e.fields.get("status"))
                .map(String::as_str),
            Some(case.status.as_str()),
            "{}{} access status",
            case.host,
            case.path
        );
        assert_eq!(
            ev.first()
                .and_then(|e| e.fields.get("log_tag"))
                .map(String::as_str),
            Some(case.tag),
            "{}{}",
            case.host,
            case.path
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn handlers_wildcard_multihost_and_shared_tags() -> TestResult {
    let tmp = TempDir::new("handlers")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(root.join("try"))?;
    fs::write(root.join("index.html"), b"hello-static")?;
    fs::write(root.join("try/direct.txt"), b"direct-try-hit")?;
    fs::write(root.join("rw-deny"), b"not-served")?;

    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "*.wild.example.test" {{
    log-tag "wild-tag"
    file-cache "5s"
    root "{root}"
    rewrite {{
        rule "^/rw-deny$" deny=403
        rule "^/rw-redir$" redirect="/rewritten-target" status=301
    }}
    route "/go" {{ redirect "/index.html" status=302 }}
    route "/deny" {{ respond 403 }}
    route "/try/*" {{ try-files "{{path}}" "/index.html" fallback-unless-extension=#true }}
}}
site "exact.wild.example.test" {{
    log-tag "exact-tag"
    root "{root}"
}}
site "a.shared.test" "b.shared.test" {{
    log-tag "shared-acct-99"
    root "{root}"
}}
site "c.shared.test" {{
    log-tag "shared-acct-99"
    access {{ deny "127.0.0.0/8" }}
    root "{root}"
}}
"#,
        root = common::kdl_path(&root)
    );
    let (cfg, _) = parse_kdl("handlers.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let cache_admission_available = host_allows_file_cache_admission();
    assert_eq!(engine.telemetry().file_cache_counts(), (0, 0, 0, 0));
    for attempt in 0_u8..2 {
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "sub.wild.example.test")
            .body(empty_http_body())?;
        let (status, body) = send_https(
            &engine,
            req,
            &https_ctx(Some("sub.wild.example.test"), true),
        )
        .await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), b"hello-static");
        let (hits, _misses, fills, _budget) = engine.telemetry().file_cache_counts();
        if cache_admission_available {
            assert_eq!(fills, 1, "attempt={attempt}");
            assert_eq!(hits, u64::from(attempt), "attempt={attempt}");
        } else {
            assert_eq!((hits, fills), (0, 0), "attempt={attempt}");
        }
        let ev = capture.drain();
        assert_eq!(
            ev.first()
                .and_then(|e| e.fields.get("log_tag"))
                .map(String::as_str),
            Some("wild-tag")
        );
    }

    let cases = [
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/go",
            status: StatusCode::FOUND,
            location: Some("/index.html"),
            body: None,
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/deny",
            status: StatusCode::FORBIDDEN,
            location: None,
            body: None,
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/rw-deny",
            status: StatusCode::FORBIDDEN,
            location: None,
            body: None,
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/rw-redir",
            status: StatusCode::MOVED_PERMANENTLY,
            location: Some("/rewritten-target"),
            body: None,
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/try/direct.txt",
            status: StatusCode::OK,
            location: None,
            body: Some(b"direct-try-hit"),
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/try/missing",
            status: StatusCode::OK,
            location: None,
            body: Some(b"hello-static"),
            tag: "wild-tag",
        },
        HandlerCase {
            host: "sub.wild.example.test",
            path: "/try/missing.js",
            status: StatusCode::NOT_FOUND,
            location: None,
            body: None,
            tag: "wild-tag",
        },
        HandlerCase {
            host: "exact.wild.example.test",
            path: "/index.html",
            status: StatusCode::OK,
            location: None,
            body: Some(b"hello-static"),
            tag: "exact-tag",
        },
        HandlerCase {
            host: "a.shared.test",
            path: "/index.html",
            status: StatusCode::OK,
            location: None,
            body: Some(b"hello-static"),
            tag: "shared-acct-99",
        },
        HandlerCase {
            host: "b.shared.test",
            path: "/index.html",
            status: StatusCode::OK,
            location: None,
            body: Some(b"hello-static"),
            tag: "shared-acct-99",
        },
        HandlerCase {
            host: "c.shared.test",
            path: "/index.html",
            status: StatusCode::FORBIDDEN,
            location: None,
            body: None,
            tag: "shared-acct-99",
        },
    ];
    assert_handler_cases(&engine, &capture, &cases).await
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
    let payload = b"Content-Type: text/plain\r\n\r\nFCGI-BODY-OK";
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
async fn fastcgi_and_framing_414_tag_attribution() -> TestResult {
    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = fcgi_listener.local_addr()?;
    let fcgi_hits = Arc::new(AtomicUsize::new(0));
    let fcgi_hits_srv = Arc::clone(&fcgi_hits);
    let fcgi_task = tokio::spawn(async move {
        while let Ok((stream, _)) = fcgi_listener.accept().await {
            let h = Arc::clone(&fcgi_hits_srv);
            tokio::spawn(async move {
                let _ = serve_mock_fastcgi(stream, h).await;
            });
        }
    });

    let tmp = TempDir::new("fcgi-414")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("info.php"), b"<?php echo 'ok'; ?>")?;

    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "fcgi.example.test" {{
    log-tag "fcgi-tag-01"
    root "{root}"
    route "*.php" {{
        fastcgi-pass "{fcgi_addr}"
    }}
}}
"#,
        root = common::kdl_path(&root),
    );
    let (cfg, _) = parse_kdl("fcgi-414.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let fcgi_req = Request::builder()
        .uri("/info.php")
        .header(HOST, "fcgi.example.test")
        .body(empty_http_body())?;
    let (fcgi_st, fcgi_body) = send_https(
        &engine,
        fcgi_req,
        &https_ctx(Some("fcgi.example.test"), true),
    )
    .await?;
    assert_eq!(fcgi_st, StatusCode::OK);
    assert_eq!(fcgi_body.as_ref(), b"FCGI-BODY-OK");
    assert_eq!(fcgi_hits.load(Ordering::Acquire), 1);
    let fcgi_ev = capture.drain();
    let fcgi_log = fcgi_ev.first().ok_or("missing FastCGI access record")?;
    assert_eq!(
        fcgi_log.fields.get("completed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        fcgi_log.fields.get("log_tag").map(String::as_str),
        Some("fcgi-tag-01")
    );

    let overlength_path = format!("/{}/%E0%80%AE", "a".repeat(8_300));
    let req_414 = Request::builder()
        .uri(overlength_path)
        .header(HOST, "fcgi.example.test")
        .body(empty_http_body())?;
    let (st_414, _) = send_https(
        &engine,
        req_414,
        &https_ctx(Some("fcgi.example.test"), true),
    )
    .await?;
    assert_eq!(st_414, StatusCode::URI_TOO_LONG);
    let ev_414 = capture.drain();
    let log_414 = ev_414.first().ok_or("missing 414 access record")?;
    assert_eq!(
        log_414.fields.get("status").map(String::as_str),
        Some("414")
    );
    assert_eq!(log_414.fields.get("log_tag"), None);

    fcgi_task.abort();
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn basic_auth_401_and_rate_limit_429_carry_log_tag() -> TestResult {
    let tmp = TempDir::new("auth-rl")?;
    let root = tmp.path.join("www");
    let auth_dir = tmp.path.join("auth");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&auth_dir)?;
    fs::write(root.join("index.html"), b"vault-ok")?;
    fs::write(root.join("limited"), b"limited-ok")?;
    let users = auth_dir.join("users");
    fs::write(&users, format!("alice:{}\n", bcrypt::hash("pw", 4)?))?;

    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "auth-rl.example.test" {{
    log-tag "auth-rl-tag-01"
    basic-auth "{users}" realm="Vault"
    root "{root}"
    route "/limited" {{
        rate-limit requests=1 per="1m" burst=1
        static
    }}
}}
"#,
        root = common::kdl_path(&root),
        users = common::kdl_path(&users),
    );
    let (cfg, _) = parse_kdl("auth-rl.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let req_401 = Request::builder()
        .uri("/index.html")
        .header(HOST, "auth-rl.example.test")
        .body(empty_http_body())?;
    let (st_401, hdr_401, _) = send_https_with_headers(
        &engine,
        req_401,
        &https_ctx(Some("auth-rl.example.test"), true),
    )
    .await?;
    assert_eq!(st_401, StatusCode::UNAUTHORIZED);
    assert_eq!(
        hdr_401.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
        Some("Basic realm=\"Vault\", charset=\"UTF-8\"")
    );
    let ev_401 = capture.drain();
    let log_401 = ev_401.first().ok_or("missing 401 access record")?;
    assert_eq!(
        log_401.fields.get("status").map(String::as_str),
        Some("401")
    );
    assert_eq!(
        log_401.fields.get("log_tag").map(String::as_str),
        Some("auth-rl-tag-01")
    );

    let token = base64::engine::general_purpose::STANDARD.encode("alice:pw");
    let auth_header = format!("Basic {token}");
    for (expected_st, require_retry_after) in [
        (StatusCode::OK, false),
        (StatusCode::TOO_MANY_REQUESTS, true),
    ] {
        let req = Request::builder()
            .uri("/limited")
            .header(HOST, "auth-rl.example.test")
            .header(AUTHORIZATION, &auth_header)
            .body(empty_http_body())?;
        let (st, hdr, _) =
            send_https_with_headers(&engine, req, &https_ctx(Some("auth-rl.example.test"), true))
                .await?;
        assert_eq!(st, expected_st);
        if require_retry_after {
            assert!(
                hdr.contains_key(RETRY_AFTER),
                "429 response must include Retry-After header"
            );
        }
        let ev = capture.drain();
        let rec = ev.first().ok_or("missing rate-limit access record")?;
        assert_eq!(
            rec.fields.get("status").map(String::as_str),
            Some(expected_st.as_str())
        );
        assert_eq!(
            rec.fields.get("log_tag").map(String::as_str),
            Some("auth-rl-tag-01")
        );
    }

    Ok(())
}

async fn spawn_ws_echo_upstream() -> Result<(SocketAddr, tokio::task::JoinHandle<()>), io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut req_buf = vec![0_u8; 4_096];
            let mut filled = 0_usize;
            while filled < req_buf.len() {
                let Ok(n) = stream
                    .read(req_buf.get_mut(filled..).unwrap_or(&mut []))
                    .await
                else {
                    return;
                };
                if n == 0 {
                    return;
                }
                filled = filled.saturating_add(n);
                if req_buf
                    .get(..filled)
                    .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
                {
                    break;
                }
            }
            let reply = concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            );
            if stream.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
            let _ = stream.flush().await;
            let mut msg = [0_u8; 7];
            if stream.read_exact(&mut msg).await.is_ok() {
                let mut echoed = b"echo:".to_vec();
                echoed.extend_from_slice(&msg);
                let _ = stream.write_all(&echoed).await;
                let _ = stream.flush().await;
            }
        }
    });
    Ok((addr, task))
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_101_upgrade_carries_log_tag_and_tunnels() -> TestResult {
    let (up_addr, up_task) = spawn_ws_echo_upstream().await?;
    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "ws.example.test" {{
    log-tag "ws-101-tag"
    route "/ws" {{
        reverse-proxy {{ upstream "http://{up_addr}" }}
    }}
}}
"#
    );
    let (cfg, _) = parse_kdl("ws-tag.kdl", &kdl)?;
    let engine = Arc::new(HttpEngine::from_config(
        &cfg,
        Arc::new(AcmeChallengeStore::new()),
        None,
        8443,
    )?);

    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let peer: SocketAddr = "198.51.100.88:52000".parse()?;
    let local: SocketAddr = "127.0.0.1:8443".parse()?;
    let (mut client, server) = tokio::io::duplex(32 * 1024);
    let (_shut_tx, shut_rx) = watch::channel(false);
    let srv_capture = capture.clone();
    let srv = tokio::spawn(async move {
        let _g = tracing::subscriber::set_default(srv_capture);
        Arc::clone(&engine)
            .serve_hyper_connection(server, peer, local, true, false, None, shut_rx)
            .await;
    });

    let upgrade_req = concat!(
        "GET /ws HTTP/1.1\r\n",
        "Host: ws.example.test\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n\r\n"
    );
    client.write_all(upgrade_req.as_bytes()).await?;
    client.flush().await?;

    let mut head = Vec::new();
    let mut tmp = [0_u8; 512];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp)).await??;
        assert!(n > 0, "EOF before 101 Switching Protocols");
        if let Some(part) = tmp.get(..n) {
            head.extend_from_slice(part);
        }
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head_str = String::from_utf8_lossy(&head);
    assert!(
        head_str.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "expected 101 Switching Protocols, got: {head_str}"
    );

    client.write_all(b"ping-ws").await?;
    client.flush().await?;
    let mut echoed = [0_u8; 12];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echoed)).await??;
    assert_eq!(&echoed, b"echo:ping-ws");
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), up_task).await;

    let ev = capture.drain();
    let rec = ev.first().ok_or("missing WebSocket 101 access record")?;
    assert_eq!(rec.fields.get("status").map(String::as_str), Some("101"));
    assert_eq!(
        rec.fields.get("completed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        rec.fields.get("transport_delivery").map(String::as_str),
        Some("confirmed")
    );
    assert_eq!(
        rec.fields.get("log_tag").map(String::as_str),
        Some("ws-101-tag")
    );
    assert!(rec.as_str.contains("log_tag"));
    Ok(())
}

struct ScriptedWriteIo {
    input: Vec<u8>,
    read_pos: usize,
    fail_after_bytes: Option<usize>,
    written_bytes: usize,
    output: Vec<u8>,
}

impl AsyncRead for ScriptedWriteIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_pos >= self.input.len() {
            return Poll::Pending;
        }
        let avail = self.input.len().saturating_sub(self.read_pos);
        let n = avail.min(buf.remaining());
        if let Some(slice) = self.input.get(self.read_pos..self.read_pos + n) {
            buf.put_slice(slice);
            self.read_pos = self.read_pos.saturating_add(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ScriptedWriteIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(limit) = self.fail_after_bytes
            && self.written_bytes.saturating_add(buf.len()) > limit
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated peer disconnect during final write",
            )));
        }
        self.output.extend_from_slice(buf);
        self.written_bytes = self.written_bytes.saturating_add(buf.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn run_scripted_h1_request(
    engine: &Arc<HttpEngine>,
    capture: &AccessCapture,
    req_wire: Vec<u8>,
    fail_after_bytes: Option<usize>,
) -> Result<AccessEvent, Box<dyn std::error::Error>> {
    let peer: SocketAddr = "198.51.100.99:51000".parse()?;
    let local: SocketAddr = "127.0.0.1:8443".parse()?;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let io = ScriptedWriteIo {
        input: req_wire,
        read_pos: 0,
        fail_after_bytes,
        written_bytes: 0,
        output: Vec::new(),
    };
    Arc::clone(engine)
        .serve_hyper_connection(io, peer, local, true, false, None, shutdown_rx)
        .await;
    capture
        .drain()
        .into_iter()
        .next()
        .ok_or_else(|| "missing access log from scripted H1 connection".into())
}

#[tokio::test(flavor = "current_thread")]
async fn h1_final_write_failure_and_clean_flush_carry_log_tag() -> TestResult {
    let tmp = TempDir::new("h1-final-write")?;
    fs::write(tmp.path.join("hello.txt"), b"hello-full-body")?;

    let kdl = format!(
        r#"
server {{ listen "127.0.0.1:8443" }}
site "h1-wire.example.test" {{
    log-tag "h1-wire-tag"
    root "{}"
}}
"#,
        common::kdl_path(&tmp.path)
    );
    let (cfg, _) = parse_kdl("h1-wire.kdl", &kdl)?;
    let engine = Arc::new(HttpEngine::from_config(
        &cfg,
        Arc::new(AcmeChallengeStore::new()),
        None,
        8443,
    )?);

    let capture = AccessCapture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());
    let req_wire =
        b"GET /hello.txt HTTP/1.1\r\nHost: h1-wire.example.test\r\nConnection: close\r\n\r\n"
            .to_vec();

    // 1. Failing final write (`BrokenPipe`) -> interrupted, failed delivery, carries log_tag.
    let fail_rec = run_scripted_h1_request(&engine, &capture, req_wire.clone(), Some(16)).await?;
    assert_eq!(
        fail_rec.fields.get("completed").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        fail_rec
            .fields
            .get("transport_delivery")
            .map(String::as_str),
        Some("failed")
    );
    assert!(
        fail_rec
            .fields
            .get("message")
            .is_some_and(|m| m.contains("http request interrupted")),
        "expected interrupted message: {:?}",
        fail_rec.fields
    );
    assert_eq!(
        fail_rec.fields.get("log_tag").map(String::as_str),
        Some("h1-wire-tag")
    );
    assert!(fail_rec.as_str.contains("log_tag"));

    // 2. Clean final write & flush -> completed, confirmed delivery, bytes_sent=15, carries log_tag.
    let ok_rec = run_scripted_h1_request(&engine, &capture, req_wire, None).await?;
    assert_eq!(
        ok_rec.fields.get("completed").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ok_rec.fields.get("transport_delivery").map(String::as_str),
        Some("confirmed")
    );
    assert_eq!(
        ok_rec.fields.get("bytes_sent").map(String::as_str),
        Some("15")
    );
    assert_eq!(
        ok_rec.fields.get("log_tag").map(String::as_str),
        Some("h1-wire-tag")
    );
    Ok(())
}
