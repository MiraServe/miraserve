//! Dedicated regression test binary for the off-path XFF resolver gate.
//!
//! Kept in its own integration-test binary so `miraserve_proxy`'s process-wide
//! `LAST_WARN_UNIX` rate limit starts at zero.

mod common;

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::kdl_path;
use http::header::HOST;
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use miraserve_config::parse_kdl;
use miraserve_http::{HttpEngine, RequestContext, empty_http_body};
use miraserve_tls::AcmeChallengeStore;
use tracing::instrument::WithSubscriber as _;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("ms-redir-xff-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
        }
        Ok(Self { path })
    }

    fn write_file(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf, std::io::Error> {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
            }
        }
        fs::write(&p, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o640))?;
        }
        Ok(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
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

impl LogBuf {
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

fn make_subscriber(buf: &LogBuf) -> tracing::Dispatch {
    let w = buf.clone();
    tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .with_target(true)
            .with_max_level(tracing::Level::INFO)
            .finish(),
    )
}

fn trusted_ctx() -> RequestContext {
    RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        remote_port: Some(40_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 80,
        is_https: false,
        tls: None,
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
async fn off_path_malformed_xff_emits_no_record_or_resolver_warning_while_deny_still_logs_once()
-> TestResult {
    let tmp = TempDir::new("off-xff")?;
    let root = tmp.path.join("www");
    fs::create_dir_all(&root)?;
    let list = tmp.write_file("lists/edge.txt", b"203.0.113.0/24\n")?;
    let buf = LogBuf::default();
    let sub = make_subscriber(&buf);

    // 1. Logging OFF, lists inactive: malformed XFF from trusted peer on 308 and 421 must emit
    //    neither an access record nor a resolver warning.
    let kdl_off = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #false
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "redir.example.test" {{
    log-tag "acct-off"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg_off, _) = parse_kdl("off.kdl", &kdl_off)?;
    let engine =
        HttpEngine::from_config(&cfg_off, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    for (host, expected_status) in [
        ("redir.example.test", StatusCode::PERMANENT_REDIRECT),
        ("unknown.example.test", StatusCode::MISDIRECTED_REQUEST),
    ] {
        let req = Request::builder()
            .uri("/check")
            .header(HOST, host)
            .header("x-forwarded-for", "unknown")
            .body(empty_http_body())?;
        let status = async {
            let resp = engine
                .handle_redirect_listener_request(req, &trusted_ctx())
                .await;
            let status = resp.status();
            let _ = resp.into_body().collect().await?;
            Ok::<_, Box<dyn std::error::Error>>(status)
        }
        .with_subscriber(sub.clone())
        .await?;
        assert_eq!(status, expected_status);
    }
    let lines = buf.take_lines();
    assert!(
        lines.is_empty(),
        "off-path malformed XFF must emit zero access records and zero resolver warnings: {lines:?}"
    );

    // 2. Logging OFF, active server deny list: known-host denial still logs exactly once with
    //    deny-list-unknown-client, and still does not trigger resolve_effective_client_ip warning.
    let kdl_off_deny = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #false
    deny-list "{list}" label="edge"
    limits {{
        trusted-proxies "10.0.0.1/32"
    }}
}}
site "redir.example.test" {{
    log-tag "acct-off"
    root "{root}"
}}
"#,
        list = kdl_path(&list),
        root = kdl_path(&root),
    );
    let (cfg_off_deny, _) = parse_kdl("off-deny.kdl", &kdl_off_deny)?;
    engine.reload(&cfg_off_deny)?;

    let req = Request::builder()
        .uri("/denied")
        .header(HOST, "redir.example.test")
        .header("x-forwarded-for", "unknown")
        .body(empty_http_body())?;
    let status = async {
        let resp = engine
            .handle_redirect_listener_request(req, &trusted_ctx())
            .await;
        let status = resp.status();
        let _ = resp.into_body().collect().await?;
        Ok::<_, Box<dyn std::error::Error>>(status)
    }
    .with_subscriber(sub.clone())
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let lines = buf.take_lines();
    let access_lines: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("miraserve::access"))
        .collect();
    assert_eq!(
        access_lines.len(),
        1,
        "known-host list denial must still log once: {lines:?}"
    );
    let deny_line = access_lines.first().ok_or("missing deny line")?;
    assert!(
        deny_line.contains("deny=\"deny-list-unknown-client\" scheme=\"http\""),
        "unexpected deny line: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("unparseable rightmost")),
        "strict policy resolver must not emit resolve_effective_client_ip warning: {lines:?}"
    );

    // 3. Control proof: turning `log-redirects #true` (lists inactive) runs the resolver on the
    //    exact same malformed XFF request and emits BOTH the 308 record and the resolver warning.
    let kdl_on = format!(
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
    log-tag "acct-on"
    root "{root}"
}}
"#,
        root = kdl_path(&root),
    );
    let (cfg_on, _) = parse_kdl("on.kdl", &kdl_on)?;
    engine.reload(&cfg_on)?;

    let req = Request::builder()
        .uri("/check")
        .header(HOST, "redir.example.test")
        .header("x-forwarded-for", "unknown")
        .body(empty_http_body())?;
    let status = async {
        let resp = engine
            .handle_redirect_listener_request(req, &trusted_ctx())
            .await;
        let status = resp.status();
        let _ = resp.into_body().collect().await?;
        Ok::<_, Box<dyn std::error::Error>>(status)
    }
    .with_subscriber(sub.clone())
    .await?;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    let lines = buf.take_lines();
    assert!(
        lines.iter().any(|l| l.contains("unparseable rightmost")),
        "enabled log-redirects should invoke resolve_effective_client_ip and emit warning: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| {
            l.contains("miraserve::access")
                && l.contains("status=308")
                && l.contains("client_ip=10.0.0.1 peer_ip=10.0.0.1")
                && l.ends_with("scheme=\"http\" log_tag=\"acct-on\"")
        }),
        "expected logged 308 fallback to proxy IP: {lines:?}"
    );

    Ok(())
}
