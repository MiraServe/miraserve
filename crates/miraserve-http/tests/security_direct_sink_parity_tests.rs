//! Direct access-log sink (`set_access_log_sink`) parity test for 0.1.14 phase A tail fields
//! (`deny`, `detect`, `rate-limit:site|route`, `preset:<rule-id>`) with a non-empty `referer`.
//!
//! Runs in its own integration test binary so the process-wide `OnceLock` access-log sink never
//! interferes with other test binaries.

mod common;

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use http::header::{HOST, REFERER};
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use miraserve_config::parse_kdl;
use miraserve_http::{
    HttpEngine, RequestContext, TlsConnectionInfo, empty_http_body, set_access_log_sink,
};
use miraserve_tls::AcmeChallengeStore;

use common::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NON_EMPTY_REFERER: &str = "https://ref.example/from?page=7&token=secret";
const EXPECTED_REDACTED_REFERER: &str = "https://ref.example/from?page=7&token=[REDACTED]";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "miraserve-sec0114-sink-{tag}-{}-{nanos}",
            std::process::id(),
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

fn https_ctx(peer: IpAddr, sni: &str) -> RequestContext {
    RequestContext {
        client_ip: Some(peer),
        remote_port: Some(51_000),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: Some(TlsConnectionInfo {
            sni: Some(Arc::from(sni)),
            is_tls13: true,
            ..TlsConnectionInfo::default()
        }),
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)]
async fn direct_sink_emits_released_compatible_lines_with_non_empty_referer() -> TestResult {
    let sink_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink_writer = Arc::clone(&sink_buf);
    let installed = set_access_log_sink(Box::new(move |bytes: &[u8]| {
        if let Ok(mut guard) = sink_writer.lock() {
            guard.extend_from_slice(bytes);
        }
    }));
    assert!(installed, "direct access-log sink must install once");

    let take_lines = || -> Vec<String> {
        let raw = sink_buf
            .lock()
            .map_or_else(|_| Vec::new(), |mut g| std::mem::take(&mut *g));
        String::from_utf8_lossy(&raw)
            .lines()
            .map(str::to_owned)
            .collect()
    };

    let dir = TempDir::new("direct-sink")?;
    let root = dir.path.join("www");
    fs::create_dir_all(&root)?;
    fs::write(root.join("index.html"), b"hello\n")?;
    fs::write(root.join("readme.html"), b"readme\n")?;
    fs::write(root.join("xmlrpc.php"), b"xmlrpc\n")?;
    let root_kdl = kdl_path(&root);

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "plain.test" {{
    preset "wordpress-hardened"
    log-tag "s1"
    root "{root_kdl}"
}}
site "on.test" {{
    preset "wordpress-hardened"
    security-mode "on"
    log-tag "s2"
    root "{root_kdl}"
}}
site "detect.test" {{
    preset "wordpress-hardened"
    security-mode "detect"
    log-tag "s3"
    root "{root_kdl}"
}}
site "rl.test" {{
    log-tag "s4"
    root "{root_kdl}"
    rate-limit requests=1 per="1m" burst=1
}}
"#
    );
    let (cfg, _) = parse_kdl("sink.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    let peer: IpAddr = "198.51.100.88".parse()?;

    let send = |host: &'static str, uri: &'static str| {
        let engine = &engine;
        async move {
            let sub = tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .with_max_level(tracing::Level::INFO)
                .finish();
            let _guard = tracing::subscriber::set_default(sub);
            let req = Request::builder()
                .uri(uri)
                .header(HOST, host)
                .header(REFERER, NON_EMPTY_REFERER)
                .body(empty_http_body())?;
            let resp = engine.handle_request(req, &https_ctx(peer, host)).await;
            let status = resp.status();
            let _ = resp.into_body().collect().await?;
            Ok::<StatusCode, Box<dyn std::error::Error>>(status)
        }
    };

    // 1. Plain 200 OK -> no deny, no detect, non-empty referer intact.
    assert_eq!(send("plain.test", "/index.html").await?, StatusCode::OK);
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 1")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(l.ends_with(" redacted=true log_tag=\"s1\""), "line 1: {l}");

    // 2. Default omitted security-mode preset block without --security-log -> NO deny=.
    assert_eq!(
        send("plain.test", "/xmlrpc.php").await?,
        StatusCode::FORBIDDEN
    );
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 2")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(l.ends_with(" redacted=true log_tag=\"s1\""), "line 2: {l}");

    // 3. Explicit security-mode "on" preset block -> deny="preset:WP_BLOCK_XMLRPC".
    assert_eq!(send("on.test", "/xmlrpc.php").await?, StatusCode::FORBIDDEN);
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 3")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true deny=\"preset:WP_BLOCK_XMLRPC\" log_tag=\"s2\""),
        "line 3: {l}"
    );

    // 4. security-mode "detect" -> detect="preset:WP_BLOCK_SENSITIVE_FILES" in deny slot.
    assert_eq!(send("detect.test", "/readme.html").await?, StatusCode::OK);
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 4")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true detect=\"preset:WP_BLOCK_SENSITIVE_FILES\" log_tag=\"s3\""),
        "line 4: {l}"
    );

    // 5. Configured GCRA site 429 -> deny="rate-limit:site".
    assert_eq!(send("rl.test", "/index.html").await?, StatusCode::OK);
    let _ = take_lines();
    assert_eq!(
        send("rl.test", "/index.html").await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 5")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true deny=\"rate-limit:site\" log_tag=\"s4\""),
        "line 5: {l}"
    );

    // 6. Allow-list 403, server rate-limit 429, and rate-limit-mode "detect" on direct sink.
    let allow_file = dir.path.join("allow.txt");
    fs::write(&allow_file, b"203.0.113.10/32\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&allow_file, fs::Permissions::from_mode(0o644))?;
    }
    let allow_kdl = kdl_path(&allow_file);
    let kdl_b = format!(
        r#"
server {{
    listen "127.0.0.1:8080" redirect-https=#true
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
}}
site "allow.test" {{
    log-tag "s5"
    root "{root_kdl}"
    allow-list "{allow_kdl}" label="edge"
}}
"#
    );
    let (cfg_b, _) = parse_kdl("sink-b.kdl", &kdl_b)?;
    let engine_b = HttpEngine::from_config(
        &cfg_b,
        Arc::new(AcmeChallengeStore::new()),
        Some(8443),
        8443,
    )?;

    let send_b = |ip: IpAddr, uri: &'static str| {
        let engine = &engine_b;
        async move {
            let sub = tracing_subscriber::fmt()
                .with_writer(std::io::sink)
                .with_max_level(tracing::Level::INFO)
                .finish();
            let _guard = tracing::subscriber::set_default(sub);
            let req = Request::builder()
                .uri(uri)
                .header(HOST, "allow.test")
                .header(REFERER, NON_EMPTY_REFERER)
                .body(empty_http_body())?;
            let resp = engine
                .handle_request(req, &https_ctx(ip, "allow.test"))
                .await;
            let status = resp.status();
            let _ = resp.into_body().collect().await?;
            Ok::<StatusCode, Box<dyn std::error::Error>>(status)
        }
    };

    // Unlisted peer -> deny="allow-list:edge".
    assert_eq!(send_b(peer, "/index.html").await?, StatusCode::FORBIDDEN);
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 6")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true deny=\"allow-list:edge\" log_tag=\"s5\""),
        "line 6: {l}"
    );

    // Allowed peer hits server rate-limit burst=1 -> 2nd request deny="rate-limit:server".
    let allowed_ip: IpAddr = "203.0.113.10".parse()?;
    assert_eq!(send_b(allowed_ip, "/index.html").await?, StatusCode::OK);
    let _ = take_lines();
    assert_eq!(
        send_b(allowed_ip, "/index.html").await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    let lines = take_lines();
    let l = lines.first().ok_or("missing line 7")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true deny=\"rate-limit:server\" log_tag=\"s5\""),
        "line 7: {l}"
    );

    // Detect mode on direct sink -> detect="rate-limit:server" with non-empty referer.
    let kdl_det = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=60 per="1m" burst=1 key="client-ip"
    rate-limit-mode "detect"
}}
site "det.test" {{
    log-tag "s6"
    root "{root_kdl}"
}}
"#
    );
    let (cfg_det, _) = parse_kdl("sink-det.kdl", &kdl_det)?;
    let engine_det =
        HttpEngine::from_config(&cfg_det, Arc::new(AcmeChallengeStore::new()), None, 8443)?;
    for _ in 0..2 {
        let sub = tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .with_max_level(tracing::Level::INFO)
            .finish();
        let _guard = tracing::subscriber::set_default(sub);
        let req = Request::builder()
            .uri("/index.html")
            .header(HOST, "det.test")
            .header(REFERER, NON_EMPTY_REFERER)
            .body(empty_http_body())?;
        let resp = engine_det
            .handle_request(req, &https_ctx(allowed_ip, "det.test"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await?;
    }
    let lines = take_lines();
    let l = lines.last().ok_or("missing line 8")?;
    assert!(l.contains(&format!(" referer=\"{EXPECTED_REDACTED_REFERER}\" ")));
    assert!(
        l.ends_with(" redacted=true detect=\"rate-limit:server\" log_tag=\"s6\""),
        "line 8: {l}"
    );
    Ok(())
}
