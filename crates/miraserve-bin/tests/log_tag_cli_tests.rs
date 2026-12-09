//! CLI compatibility, `bac03e6` parity, `keyd`, `service generate`, and `reload` tests for
//! per-site `log-tag`.

#[path = "../../miraserve-http/tests/common/mod.rs"]
mod kdl_test_util;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use kdl_test_util::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn miraserve_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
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
            "miraserve-cli-logtag-{tag}-{}-{}-{nanos}",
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

fn generate_dev_cert(
    dir: &Path,
    host: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let cert_dir = dir.join("certs");
    let key_dir = dir.join("keys");
    fs::create_dir_all(&cert_dir)?;
    fs::create_dir_all(&key_dir)?;
    let cert = cert_dir.join("server.crt");
    let key = key_dir.join("server.key");
    let out = Command::new(miraserve_bin())
        .args(["cert", "generate-dev", "--hosts", host, "--cert"])
        .arg(&cert)
        .arg("--key")
        .arg(&key)
        .output()?;
    assert!(
        out.status.success(),
        "cert generate-dev failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok((cert, key))
}

fn run_bin(bin: &Path, args: &[String], cwd: &Path) -> Result<Output, std::io::Error> {
    Command::new(bin).args(args).current_dir(cwd).output()
}

fn render_site_kdl(
    port: u16,
    cert: &Path,
    key: &Path,
    www: &Path,
    host: &str,
    max_conns: u32,
    extra_site_lines: &str,
) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{
        max-connections {max_conns}
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        min-version "1.3"
        pqc-hybrid #true
        cert "{cert}"
        key "{key}"
    }}
}}
site "{host}" {{
    {extra_site_lines}
    root "{www}"
}}
"#,
        cert = kdl_path(cert),
        key = kdl_path(key),
        www = kdl_path(www),
    )
}

fn assert_untagged_cli_invariants(label: &str, out: &Output) -> TestResult {
    match label {
        "version" => {
            let s = String::from_utf8_lossy(&out.stdout);
            assert!(
                s.lines().any(|l| {
                    l == "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
                }),
                "features line changed: {s}"
            );
        }
        "check" => {
            assert!(out.status.success());
            assert!(String::from_utf8_lossy(&out.stdout).contains("is valid"));
            assert_eq!(out.stderr.len(), 0);
        }
        "check --quiet" => {
            assert!(out.status.success());
            assert_eq!(out.stdout.len(), 0);
            assert_eq!(out.stderr.len(), 0);
        }
        "check --dump-normalized" => {
            assert!(out.status.success());
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                !text.contains("log_tag"),
                "untagged dump included log_tag: {text}"
            );
        }
        "typo json" => {
            assert!(!out.status.success());
            let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(
                report
                    .pointer("/errors/0/help")
                    .and_then(serde_json::Value::as_str),
                Some(
                    "allowed directives in 'site' are: preset, security-headers, security-mode, http, rate-limit, tls, root, owner-dir, index, precompressed, file-cache, bot-auth, ai-publish, error-pages, access, basic-auth, headers, rewrite, deny-list, allow-list, route"
                )
            );
        }
        _ => {}
    }
    Ok(())
}

#[test]
fn cli_parity_for_untagged_configs_and_optional_bac03e6_baseline() -> TestResult {
    let tmp = TempDir::new("parity")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"hello")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "parity.example.test")?;

    let valid_cfg = tmp.path.join("valid.kdl");
    fs::write(
        &valid_cfg,
        render_site_kdl(18443, &cert, &key, &www, "parity.example.test", 128, ""),
    )?;
    let typo_cfg = tmp.path.join("typo.kdl");
    fs::write(
        &typo_cfg,
        render_site_kdl(
            18443,
            &cert,
            &key,
            &www,
            "parity.example.test",
            128,
            "gzip #true",
        ),
    )?;

    let valid_s = valid_cfg.to_string_lossy().into_owned();
    let typo_s = typo_cfg.to_string_lossy().into_owned();
    let commands: Vec<(&str, Vec<String>)> = vec![
        ("version", vec!["version".into()]),
        ("check", vec!["check".into(), valid_s.clone()]),
        (
            "check --quiet",
            vec!["check".into(), "--quiet".into(), valid_s.clone()],
        ),
        (
            "check --dump-normalized",
            vec!["check".into(), "--dump-normalized".into(), valid_s.clone()],
        ),
        (
            "check --format json --dump-normalized",
            vec![
                "check".into(),
                "--format".into(),
                "json".into(),
                "--dump-normalized".into(),
                valid_s.clone(),
            ],
        ),
        (
            "check --fs --strict",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                valid_s.clone(),
            ],
        ),
        (
            "check --writable-set",
            vec!["check".into(), "--writable-set".into(), valid_s],
        ),
        ("typo text", vec!["check".into(), typo_s.clone()]),
        (
            "typo json",
            vec!["check".into(), "--format".into(), "json".into(), typo_s],
        ),
    ];

    let cand = miraserve_bin();
    let baseline = std::env::var_os("MIRASERVE_BASELINE_019_BIN").map(PathBuf::from);
    for (label, args) in &commands {
        let cand_out = run_bin(&cand, args, &tmp.path)?;
        if let Some(base_bin) = baseline.as_deref() {
            let base_out = run_bin(base_bin, args, &tmp.path)?;
            assert_eq!(
                cand_out.status.code(),
                base_out.status.code(),
                "{label} exit"
            );
            assert_eq!(
                cand_out.stdout, base_out.stdout,
                "{label} stdout mismatch vs bac03e6"
            );
            assert_eq!(
                cand_out.stderr, base_out.stderr,
                "{label} stderr mismatch vs bac03e6"
            );
        }
        assert_untagged_cli_invariants(label, &cand_out)?;
    }
    Ok(())
}

fn assert_canonical_writable_set(label: &str, out: &Output) -> TestResult {
    assert!(
        out.status.success(),
        "{label} failed (code={:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout.clone())?;
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| format!("{label}: empty stdout"))?;
    let is_canonical = first_line == "landlock unavailable"
        || first_line
            .strip_prefix("landlock enforced abi=")
            .or_else(|| first_line.strip_prefix("landlock partial abi="))
            .and_then(|abi| abi.parse::<u32>().ok())
            .is_some_and(|n| {
                first_line
                    == miraserve_core::classify_landlock_enforcement(true, Some(n)).state_line()
            });
    assert!(
        is_canonical,
        "{label}: unexpected first line {first_line:?} in stdout:\n{text}"
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        first_line, "landlock unavailable",
        "{label}: expected landlock unavailable on non-Linux"
    );
    Ok(())
}

#[test]
fn check_valid_log_tag_normalized_json_and_writable_set_invariance() -> TestResult {
    let tmp = TempDir::new("check-valid")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"ok")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "tagcheck.example.test")?;

    let untagged_cfg = tmp.path.join("untagged.kdl");
    let tagged_cfg = tmp.path.join("tagged.kdl");
    let pathlike_cfg = tmp.path.join("pathlike.kdl");
    fs::write(
        &untagged_cfg,
        render_site_kdl(18443, &cert, &key, &www, "tagcheck.example.test", 128, ""),
    )?;
    fs::write(
        &tagged_cfg,
        render_site_kdl(
            18443,
            &cert,
            &key,
            &www,
            "tagcheck.example.test",
            128,
            r#"log-tag "550e8400-e29b-41d4-a716-446655440000""#,
        ),
    )?;
    fs::write(
        &pathlike_cfg,
        render_site_kdl(
            18443,
            &cert,
            &key,
            &www,
            "tagcheck.example.test",
            128,
            r#"log-tag "/var/www/not-a-path""#,
        ),
    )?;

    let bin = miraserve_bin();
    let dump_plain = Command::new(&bin)
        .args(["check", "--dump-normalized"])
        .arg(&tagged_cfg)
        .output()?;
    assert!(dump_plain.status.success());
    let plain_text = String::from_utf8(dump_plain.stdout)?;
    assert!(plain_text.starts_with("OK: ") && plain_text.contains("is valid"));
    let json_start = plain_text.find('{').ok_or("missing normalized JSON")?;
    let plain_val: serde_json::Value =
        serde_json::from_str(plain_text.get(json_start..).ok_or("invalid JSON slice")?)?;
    assert_eq!(
        plain_val
            .pointer("/sites/0/log_tag")
            .and_then(serde_json::Value::as_str),
        Some("550e8400-e29b-41d4-a716-446655440000")
    );

    let dump_json = Command::new(&bin)
        .args(["check", "--format", "json", "--dump-normalized"])
        .arg(&tagged_cfg)
        .output()?;
    assert!(dump_json.status.success());
    let report_val: serde_json::Value = serde_json::from_slice(&dump_json.stdout)?;
    assert_eq!(
        report_val
            .pointer("/config/sites/0/log_tag")
            .and_then(serde_json::Value::as_str),
        Some("550e8400-e29b-41d4-a716-446655440000")
    );

    let strict_out = Command::new(&bin)
        .args(["check", "--fs", "--strict"])
        .arg(&tagged_cfg)
        .output()?;
    assert!(strict_out.status.success());

    let ws_untagged = Command::new(&bin)
        .args(["check", "--writable-set"])
        .arg(&untagged_cfg)
        .output()?;
    let ws_pathlike = Command::new(&bin)
        .args(["check", "--writable-set"])
        .arg(&pathlike_cfg)
        .output()?;
    assert_canonical_writable_set("untagged --writable-set", &ws_untagged)?;
    assert_canonical_writable_set("path-like log-tag --writable-set", &ws_pathlike)?;
    assert_eq!(ws_untagged.status.code(), ws_pathlike.status.code());
    assert_eq!(ws_untagged.stdout, ws_pathlike.stdout);
    assert_eq!(ws_untagged.stderr, ws_pathlike.stderr);
    Ok(())
}

#[test]
fn check_invalid_log_tag_json_diagnostic_omits_raw_tag_and_host() -> TestResult {
    let tmp = TempDir::new("check-bad")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    let (cert, key) = generate_dev_cert(&tmp.path, "host-sentinel.example.test")?;
    let bad_cfg = tmp.path.join("bad.kdl");
    fs::write(
        &bad_cfg,
        render_site_kdl(
            18443,
            &cert,
            &key,
            &www,
            "host-sentinel.example.test",
            128,
            r#"log-tag "tag-sentinel bad""#,
        ),
    )?;
    let bad_json = Command::new(miraserve_bin())
        .args(["check", "--format", "json"])
        .arg(&bad_cfg)
        .output()?;
    assert!(!bad_json.status.success());
    let bad_val: serde_json::Value = serde_json::from_slice(&bad_json.stdout)?;
    assert_eq!(
        bad_val
            .pointer("/errors/0/code")
            .and_then(serde_json::Value::as_str),
        Some("E007")
    );
    assert_eq!(
        bad_val
            .pointer("/errors/0/path")
            .and_then(serde_json::Value::as_str),
        Some("site[0].log-tag")
    );
    assert!(
        bad_val
            .pointer("/errors/0/location")
            .is_some_and(|v| !v.is_null())
    );
    let bad_msg = bad_val
        .pointer("/errors/0/message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    assert!(!bad_msg.contains("tag-sentinel"));
    assert!(!bad_msg.contains("host-sentinel.example.test"));
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn keyd_storage_skip_reason() -> Option<&'static str> {
    if rustix::process::geteuid().is_root() {
        Some("running as root (euid 0)")
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_keyd_config_slot(label: &str, out: &Output) -> TestResult {
    let report: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert!(
        report
            .get("global_error")
            .is_some_and(serde_json::Value::is_null),
        "{label}: expected null global_error, got: {report}"
    );
    let keys = report
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("{label}: missing keys array in {report}"))?;
    let has_config_slot = keys.iter().any(|entry| {
        entry.get("slot").and_then(serde_json::Value::as_str) == Some("server-default")
            && entry.get("origin").and_then(serde_json::Value::as_str) == Some("config")
    });
    assert!(
        has_config_slot,
        "{label}: expected config-derived server-default slot in {report}"
    );
    Ok(())
}

fn render_shared_cli_kdl(cert: &Path, key: &Path, www: &Path, extra_site_lines: &str) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:18443" protocols="h1"
    timeouts {{
        graceful-drain "42s"
    }}
    limits {{
        max-connections 128
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        min-version "1.3"
        pqc-hybrid #true
        cert "{cert}"
        key "{key}"
    }}
}}
site "svc.example.test" {{
    {extra_site_lines}
    root "{www}"
}}
"#,
        cert = kdl_path(cert),
        key = kdl_path(key),
        www = kdl_path(www),
    )
}

#[test]
fn keyd_and_service_generate_accept_tagged_config_unchanged() -> TestResult {
    let tmp = TempDir::new("keyd-svc")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"ok")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "svc.example.test")?;

    let cfg_path = tmp.path.join("miraserve.kdl");
    let untagged_kdl = render_shared_cli_kdl(&cert, &key, &www, "");
    let tagged_kdl = render_shared_cli_kdl(&cert, &key, &www, r#"log-tag "acct-panel-77""#);

    let bin = miraserve_bin();
    fs::write(&cfg_path, &untagged_kdl)?;
    let svc_u = Command::new(&bin)
        .args(["service", "generate", "--target", "systemd", "--config"])
        .arg(&cfg_path)
        .output()?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keyd_u = if keyd_storage_skip_reason().is_none() {
        Some(
            Command::new(&bin)
                .args(["keyd", "--check-storage", "--format", "json", "--config"])
                .arg(&cfg_path)
                .output()?,
        )
    } else {
        None
    };

    fs::write(&cfg_path, &tagged_kdl)?;
    let svc_t = Command::new(&bin)
        .args(["service", "generate", "--target", "systemd", "--config"])
        .arg(&cfg_path)
        .output()?;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let keyd_t = if let Some(reason) = keyd_storage_skip_reason() {
        eprintln!("not run on this host: {reason}");
        None
    } else {
        Some(
            Command::new(&bin)
                .args(["keyd", "--check-storage", "--format", "json", "--config"])
                .arg(&cfg_path)
                .output()?,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    eprintln!("not run on this host: keyd storage enforcement is unsupported on this platform");

    assert!(svc_u.status.success());
    assert!(svc_t.status.success());
    let untagged_unit = String::from_utf8_lossy(&svc_u.stdout);
    let tagged_unit = String::from_utf8_lossy(&svc_t.stdout);
    assert!(
        untagged_unit.contains("TimeoutStopSec=57s"),
        "expected non-default TimeoutStopSec=57s in untagged unit:\n{untagged_unit}"
    );
    assert!(
        tagged_unit.contains("TimeoutStopSec=57s"),
        "expected non-default TimeoutStopSec=57s in tagged unit:\n{tagged_unit}"
    );
    assert_eq!(svc_u.stdout, svc_t.stdout);
    assert_eq!(svc_u.stderr, svc_t.stderr);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let (Some(ku), Some(kt)) = (keyd_u, keyd_t) {
        assert_keyd_config_slot("untagged keyd", &ku)?;
        assert_keyd_config_slot("tagged keyd", &kt)?;
        assert_eq!(ku.status.code(), kt.status.code());
        assert_eq!(ku.stdout, kt.stdout);
        assert_eq!(ku.stderr, kt.stderr);
    }

    let dry_json = Command::new(&bin)
        .args(["reload", "--dry-run", "--format", "json", "--config"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        dry_json.status.success(),
        "reload --dry-run failed: {}",
        String::from_utf8_lossy(&dry_json.stderr)
    );
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_json.stdout)?;
    assert_eq!(
        dry_val.get("dry_run").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        dry_val
            .get("restart_required")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    Ok(())
}

#[cfg(unix)]
fn https_get_file(
    port: u16,
    cert_path: &Path,
    host: &str,
    path: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    use rustls::pki_types::pem::PemObject as _;
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    let mut roots = rustls::RootCertStore::empty();
    let cert_pem = fs::read(cert_path)?;
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem) {
        roots.add(cert?)?;
    }
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(miraserve_tls::build_crypto_provider(false))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let conn = rustls::ClientConnection::new(client_cfg, server_name)?;
    let tcp = std::net::TcpStream::connect(("127.0.0.1", port))?;
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    write!(
        tls,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    tls.flush()?;
    let mut resp = String::new();
    let _ = tls.read_to_string(&mut resp);
    Ok(resp)
}

#[cfg(unix)]
fn wait_until_ready(pid_file: &Path, pid_str: &str, port: u16) -> bool {
    for _ in 0..80 {
        if fs::read_to_string(pid_file).is_ok_and(|c| c.trim() == pid_str)
            && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[cfg(unix)]
fn run_reload_cmd(pid_file: &Path, config: Option<&Path>) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(miraserve_bin());
    cmd.args(["reload", "--pid-file"]).arg(pid_file);
    if let Some(cfg) = config {
        cmd.arg("--config").arg(cfg);
    }
    cmd.output()
}

#[cfg(unix)]
#[test]
fn cli_reload_updates_access_log_tag_handles_refusals_and_keeps_pending_restart() -> TestResult {
    use std::process::Stdio;

    let tmp = TempDir::new("cli-reload")?;
    let www = tmp.path.join("www");
    let log_dir = tmp.path.join("logs");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&log_dir)?;
    for name in ["r1", "r2", "r3", "r4", "r5"] {
        fs::write(www.join(name), name.as_bytes())?;
    }
    let host = "clireload.example.test";
    let (cert, key) = generate_dev_cert(&tmp.path, host)?;
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);

    let cfg_path = tmp.path.join("miraserve.kdl");
    let bad_preflight = tmp.path.join("bad-preflight.kdl");
    let access_log = log_dir.join("access.log");
    let pid_file = tmp.path.join("miraserve.pid");
    let write_cfg = |p: &Path, max_conns: u32, tag_line: &str| {
        fs::write(
            p,
            render_site_kdl(port, &cert, &key, &www, host, max_conns, tag_line),
        )
    };
    write_cfg(&cfg_path, 100, r#"log-tag "cli-tag-1""#)?;
    write_cfg(&bad_preflight, 100, r#"log-tag "bad preflight tag""#)?;

    let child = Command::new(miraserve_bin())
        .args(["run", "--no-sandbox", "--log-max-bytes", "0"])
        .arg(&cfg_path)
        .args(["--access-log"])
        .arg(&access_log)
        .args(["--pid-file"])
        .arg(&pid_file)
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid_str = child.id().to_string();
    assert!(
        wait_until_ready(&pid_file, &pid_str, port),
        "server not ready"
    );

    assert!(https_get_file(port, &cert, host, "/r1")?.contains("200 OK"));

    let preflight_fail = run_reload_cmd(&pid_file, Some(&bad_preflight))?;
    assert!(!preflight_fail.status.success());
    assert!(String::from_utf8_lossy(&preflight_fail.stderr).contains("E007"));
    assert!(https_get_file(port, &cert, host, "/r2")?.contains("200 OK"));

    write_cfg(&cfg_path, 200, r#"log-tag "cli-tag-2""#)?;
    let reload_2 = run_reload_cmd(&pid_file, Some(&cfg_path))?;
    assert!(reload_2.status.success());
    assert!(String::from_utf8_lossy(&reload_2.stdout).contains("restart required:"));
    assert!(https_get_file(port, &cert, host, "/r3")?.contains("200 OK"));

    write_cfg(&cfg_path, 200, r#"log-tag "bad ondisk tag""#)?;
    let ondisk_fail = run_reload_cmd(&pid_file, None)?;
    assert!(!ondisk_fail.status.success());
    assert!(String::from_utf8_lossy(&ondisk_fail.stderr).contains("reload failed"));
    assert!(https_get_file(port, &cert, host, "/r4")?.contains("200 OK"));

    write_cfg(&cfg_path, 200, r#"log-tag "cli-tag-3""#)?;
    let reload_3 = run_reload_cmd(&pid_file, Some(&cfg_path))?;
    assert!(reload_3.status.success());
    assert!(String::from_utf8_lossy(&reload_3.stdout).contains("restart required:"));
    assert!(https_get_file(port, &cert, host, "/r5")?.contains("200 OK"));

    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = Command::new("kill").args(["-TERM", &pid_str]).status();
    assert!(child.wait_with_output()?.status.success());

    let log_text = fs::read_to_string(&access_log)?;
    for (req_path, expected_tag) in [
        ("/r1", "cli-tag-1"),
        ("/r2", "cli-tag-1"),
        ("/r3", "cli-tag-2"),
        ("/r4", "cli-tag-2"),
        ("/r5", "cli-tag-3"),
    ] {
        let found = log_text
            .lines()
            .find(|l| l.contains(&format!("target=\"{req_path}\"")));
        let suffix = format!(" log_tag=\"{expected_tag}\"");
        assert!(
            found.is_some_and(|l| l.ends_with(&suffix)),
            "log:\n{log_text}"
        );
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_reload_refusal_text_unchanged_for_tagged_config() -> TestResult {
    use std::io::Write as _;

    let tmp = TempDir::new("win-reload")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    let (cert, key) = generate_dev_cert(&tmp.path, "win.example.test")?;
    let cfg_path = tmp.path.join("miraserve.kdl");
    fs::write(
        &cfg_path,
        render_site_kdl(
            18443,
            &cert,
            &key,
            &www,
            "win.example.test",
            128,
            r#"log-tag "win-tag-01""#,
        ),
    )?;
    let pid_file = tmp.path.join("miraserve.pid");
    let mut pid_handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&pid_file)?;
    pid_handle.write_all(b"4242\n")?;
    pid_handle.flush()?;
    pid_handle.lock_shared()?;
    let out = Command::new(miraserve_bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .args(["--config"])
        .arg(&cfg_path)
        .output()?;
    drop(pid_handle);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("only supported on Unix; restart the service on Windows"),
        "unexpected Windows reload refusal: {stderr}"
    );
    Ok(())
}
