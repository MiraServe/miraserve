//! Stage 4 integration tests for deny-list activation, start refusal, live SIGHUP reloads
//! (same-KDL atomic rename, tenant-site failure outside quarantine, Phase-1b TLS failure keeping
//! old lists), byte-exact fixtures (A10, A14 item 10), packaging (A11), features token (§7),
//! and Linux-only Landlock & POSIX ACL enforcement (§5, A5, A14 item 5).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn kdl_path(path: &Path) -> String {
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

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("ms-dl-rld-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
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
        #[cfg(unix)]
        let _ = set_mode(&self.path, 0o750);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(unix)]
struct ChildGuard(Child);

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn generate_dev_cert(
    dir: &Path,
    hosts: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let certs = dir.join("certs");
    fs::create_dir_all(&certs)?;
    #[cfg(unix)]
    set_mode(&certs, 0o750)?;
    let cert = certs.join("server.crt");
    let key = certs.join("server.key");
    let out = Command::new(bin())
        .args(["cert", "generate-dev", "--hosts", hosts, "--cert"])
        .arg(&cert)
        .arg("--key")
        .arg(&key)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "cert generate-dev failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    #[cfg(unix)]
    {
        set_mode(&cert, 0o640)?;
        set_mode(&key, 0o600)?;
    }
    Ok((cert, key))
}

#[cfg(unix)]
fn https_get_with_xff(
    port: u16,
    cert_path: &Path,
    host: &str,
    path: &str,
    xff: Option<&str>,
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
    if let Some(xff) = xff {
        write!(
            tls,
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {xff}\r\nConnection: close\r\n\r\n"
        )?;
    } else {
        write!(
            tls,
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
    }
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

#[test]
fn start_refused_on_missing_list_features_line_and_packaging_pins() -> TestResult {
    // 1. Features line pin (§7): exact ordered tokens with `deny-list` appended last.
    let ver_out = Command::new(bin()).arg("version").output()?;
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8(ver_out.stdout)?;
    assert!(
        ver_stdout.lines().any(|l| {
            l == "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
        }),
        "missing expected features line: {ver_stdout}"
    );

    // 2. Packaging files pin (A11).
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("repo root")?;
    let tmpfiles = fs::read_to_string(repo_root.join("packaging/systemd/miraserve.tmpfiles"))?;
    assert!(
        tmpfiles.contains("d     /etc/miraserve/lists        0750 root           miraserve      -"),
        "tmpfiles missing /etc/miraserve/lists: {tmpfiles}"
    );
    let postinstall = fs::read_to_string(repo_root.join("packaging/systemd/postinstall.sh"))?;
    assert!(
        postinstall.contains("install -d -m 0750 -o root -g miraserve /etc/miraserve/lists"),
        "postinstall fallback missing /etc/miraserve/lists"
    );
    let postremove = fs::read_to_string(repo_root.join("packaging/systemd/postremove.sh"))?;
    assert!(
        postremove.contains("/etc/miraserve/auth /etc/miraserve/lists /etc/miraserve/keys"),
        "postremove purge missing /etc/miraserve/lists"
    );
    #[cfg(unix)]
    for script in ["postinstall.sh", "postremove.sh"] {
        let sh = Command::new("sh")
            .arg("-n")
            .arg(repo_root.join("packaging/systemd").join(script))
            .output()?;
        assert!(
            sh.status.success(),
            "{script} failed sh -n: {}",
            String::from_utf8_lossy(&sh.stderr)
        );
    }

    // 3. Startup refused when a configured deny-list file is missing (even with --no-sandbox).
    let tmp = TempDir::new("missing-start")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "start.test")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    #[cfg(unix)]
    set_mode(&www, 0o750)?;
    let missing_path = tmp.path.join("lists/does-not-exist.txt");
    let cfg_path = tmp.write_file(
        "miraserve.kdl",
        format!(
            r#"
server {{
    listen "127.0.0.1:18499" protocols="h1"
    tls {{
        cert "{}"
        key "{}"
    }}
    deny-list "{}" label="missing-feed"
}}
site "start.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert),
            kdl_path(&key),
            kdl_path(&missing_path),
            kdl_path(&www),
        )
        .as_bytes(),
    )?;
    let out = Command::new(bin())
        .args(["run", "--no-sandbox"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        !out.status.success(),
        "start must fail on missing deny list"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("E317 server.deny_lists[0]"),
        "start output must report E317 server.deny_lists[0]: {combined}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn live_reload_same_kdl_atomic_rename_tenant_refusal_tls_phase1b_and_byte_exact_fixtures()
-> TestResult {
    let tmp = TempDir::new("live")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "tenant.test,healthy.test")?;
    let tenant_owner = tmp.path.join("tenant_a");
    let tenant_root = tenant_owner.join("www");
    let healthy_root = tmp.path.join("healthy_www");
    fs::create_dir_all(&tenant_root)?;
    fs::create_dir_all(&healthy_root)?;
    set_mode(&tenant_owner, 0o750)?;
    set_mode(&tenant_root, 0o750)?;
    set_mode(&healthy_root, 0o750)?;
    tmp.write_file("tenant_a/www/ok.txt", b"tenant-ok\n")?;
    tmp.write_file("healthy_www/hello.txt", b"HEALTHY_SIBLING_CONTENT_V1\n")?;

    let srv_list = tmp.write_file("lists/srv.txt", b"203.0.113.10\n")?;
    let site_list = tmp.write_file("lists/site.txt", b"198.51.100.10\n")?;
    let log_dir = tmp.path.join("logs");
    fs::create_dir_all(&log_dir)?;
    set_mode(&log_dir, 0o750)?;
    let access_log = log_dir.join("access.log");
    let pid_file = tmp.path.join("miraserve.pid");
    let status_file = tmp.path.join("miraserve.pid.reload");

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);

    let render_kdl = |cert_p: &Path| {
        format!(
            r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        cert "{}"
        key "{}"
    }}
    deny-list "{}" label="srv-feed"
}}
site "tenant.test" {{
    owner-dir "{}"
    root "{}"
    log-tag "tenant-tag"
    deny-list "{}" label="tenant-feed"
}}
site "healthy.test" {{
    root "{}"
    log-tag "healthy-tag"
}}
"#,
            kdl_path(cert_p),
            kdl_path(&key),
            kdl_path(&srv_list),
            kdl_path(&tenant_owner),
            kdl_path(&tenant_root),
            kdl_path(&site_list),
            kdl_path(&healthy_root),
        )
    };
    let cfg_path = tmp.write_file("miraserve.kdl", render_kdl(&cert).as_bytes())?;

    let child = Command::new(bin())
        .args(["run", "--no-sandbox", "--pid-file"])
        .arg(&pid_file)
        .arg("--access-log")
        .arg(&access_log)
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid_str = child.id().to_string();
    let _guard = ChildGuard(child);
    assert!(
        wait_until_ready(&pid_file, &pid_str, port),
        "daemon failed to start"
    );

    // 1. Initial traffic: 203.0.113.10 denied by srv-feed, 198.51.100.10 denied by tenant-feed,
    //    198.51.100.20 allowed (200), AND second healthy site serves its distinct content (finding #30).
    let r1 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("203.0.113.10"))?;
    assert!(r1.starts_with("HTTP/1.1 403"), "r1={r1}");
    let r2 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.10"))?;
    assert!(r2.starts_with("HTTP/1.1 403"), "r2={r2}");
    let r3 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.20"))?;
    assert!(r3.starts_with("HTTP/1.1 200"), "r3={r3}");
    let h_before = https_get_with_xff(
        port,
        &cert,
        "healthy.test",
        "/hello.txt",
        Some("198.51.100.20"),
    )?;
    assert!(
        h_before.starts_with("HTTP/1.1 200") && h_before.ends_with("HEALTHY_SIBLING_CONTENT_V1\n"),
        "healthy sibling must serve its distinct content before reload: {h_before}"
    );

    // 2. Same-KDL list-only atomic rename reload (A2, §6.2): replace srv.txt via rename(2) without
    //    modifying KDL; run two consecutive same-KDL reloads and confirm both acknowledge cleanly.
    let tmp_list1 = tmp.write_file("lists/srv.txt.tmp1", b"203.0.113.20\n")?;
    fs::rename(&tmp_list1, &srv_list)?;
    let rld1 = Command::new(bin())
        .args(["reload", "--format", "json", "--pid-file"])
        .arg(&pid_file)
        .arg("--config")
        .arg(&cfg_path)
        .output()?;
    assert!(
        rld1.status.success(),
        "reload 1 failed: {}",
        String::from_utf8_lossy(&rld1.stderr)
    );
    let rld1_json: serde_json::Value = serde_json::from_slice(&rld1.stdout)?;
    assert_eq!(rld1_json.get("reloaded"), Some(&serde_json::json!(true)));
    assert_eq!(
        rld1_json.get("outcome"),
        Some(&serde_json::json!("committed"))
    );
    let st1 = fs::read_to_string(&status_file)?;
    assert!(st1.lines().any(|l| l == "seq=1"), "st1={st1}");
    assert!(st1.lines().any(|l| l == "generation=2"), "st1={st1}");

    // Verify new IP blocked, old IP allowed.
    let r4 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("203.0.113.10"))?;
    assert!(
        r4.starts_with("HTTP/1.1 200"),
        "old IP should be allowed: {r4}"
    );
    let r5 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("203.0.113.20"))?;
    assert!(
        r5.starts_with("HTTP/1.1 403"),
        "new IP should be blocked: {r5}"
    );

    // Second same-KDL list-only reload immediately after.
    let tmp_list2 = tmp.write_file("lists/srv.txt.tmp2", b"203.0.113.30\n")?;
    fs::rename(&tmp_list2, &srv_list)?;
    let rld2 = Command::new(bin())
        .args(["reload", "--format", "json", "--pid-file"])
        .arg(&pid_file)
        .arg("--config")
        .arg(&cfg_path)
        .output()?;
    assert!(rld2.status.success());
    let rld2_json: serde_json::Value = serde_json::from_slice(&rld2.stdout)?;
    assert_eq!(rld2_json.get("reloaded"), Some(&serde_json::json!(true)));
    assert_eq!(
        rld2_json.get("outcome"),
        Some(&serde_json::json!("committed"))
    );
    let st2 = fs::read_to_string(&status_file)?;
    assert!(st2.lines().any(|l| l == "seq=2"), "st2={st2}");
    assert!(st2.lines().any(|l| l == "generation=3"), "st2={st2}");

    // 3. Broken tenant-site deny list refuses entire reload (never quarantines tenant to 503!)
    //    AND pin byte-exact daemon refusal status text & reload CLI stderr (A10, A14 item 10)!
    let tmp_bad = tmp.write_file("lists/site.txt.bad", b"198.51.100.10\nBAD_ENTRY_CONTENT\n")?;
    fs::rename(&tmp_bad, &site_list)?;

    // Send reload WITHOUT `--config` so the live daemon receives SIGHUP and writes the refusal!
    let rld_fail_txt = Command::new(bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .output()?;
    assert!(
        !rld_fail_txt.status.success(),
        "broken tenant list must refuse reload"
    );
    let expected_reason = format!(
        "E318 sites[0].deny_lists[0] line 2: {}: invalid IPv4 or IPv6 address literal",
        site_list.display()
    );
    let status_text = fs::read_to_string(&status_file)?;
    assert!(
        status_text
            .lines()
            .any(|l| l == format!("error={expected_reason}")),
        "daemon status record error line must be byte-exact (A10/A14 item 10):\nexpected: error={expected_reason}\nactual:\n{status_text}"
    );
    let cli_stderr = String::from_utf8(rld_fail_txt.stderr)?;
    let expected_cli_stderr =
        format!("error: MiraServe PID {pid_str} reload failed: {expected_reason}\n");
    assert_eq!(
        cli_stderr, expected_cli_stderr,
        "reload CLI stderr must be byte-exact (A10)"
    );

    // Also verify `--format json` reload refusal carries exact `errors[]` (A10).
    let rld_fail_json = Command::new(bin())
        .args(["reload", "--format", "json", "--pid-file"])
        .arg(&pid_file)
        .output()?;
    assert!(!rld_fail_json.status.success());
    let fail_val: serde_json::Value = serde_json::from_slice(&rld_fail_json.stdout)?;
    assert_eq!(fail_val.get("reloaded"), Some(&serde_json::json!(false)));
    assert_eq!(
        fail_val.get("errors"),
        Some(&serde_json::json!([format!(
            "MiraServe PID {pid_str} reload failed: {expected_reason}"
        )]))
    );

    // Verify PREVIOUS generation (gen 3: 203.0.113.30 blocked, tenant 198.51.100.10 blocked,
    // 198.51.100.20 still 200 OK — NOT quarantined to 503!).
    let r6 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("203.0.113.30"))?;
    assert!(
        r6.starts_with("HTTP/1.1 403"),
        "old srv list must stay active: {r6}"
    );
    let r7 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.10"))?;
    assert!(
        r7.starts_with("HTTP/1.1 403"),
        "old site list must stay active: {r7}"
    );
    let r8 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.20"))?;
    assert!(
        r8.starts_with("HTTP/1.1 200"),
        "tenant must NOT be quarantined to 503: {r8}"
    );
    // Finding #30: second healthy site continues serving its distinct content after refused reload.
    let h_after_list_refusal = https_get_with_xff(
        port,
        &cert,
        "healthy.test",
        "/hello.txt",
        Some("198.51.100.20"),
    )?;
    assert!(
        h_after_list_refusal.starts_with("HTTP/1.1 200")
            && h_after_list_refusal.ends_with("HEALTHY_SIBLING_CONTENT_V1\n"),
        "healthy sibling must keep serving after refused list reload: {h_after_list_refusal}"
    );

    // 4. Phase-1b TLS failure after Phase-1a deny lists prepared keeps old router & old lists active!
    let tmp_good_site = tmp.write_file("lists/site.txt.good", b"198.51.100.99\n")?;
    fs::rename(&tmp_good_site, &site_list)?;
    let missing_cert = tmp.path.join("certs/missing.crt");
    fs::write(&cfg_path, render_kdl(&missing_cert))?;
    let rld_tls_fail = Command::new(bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .output()?;
    assert!(
        !rld_tls_fail.status.success(),
        "missing cert must fail Phase 1b"
    );
    // Old site list (198.51.100.10 blocked, 198.51.100.99 allowed) MUST remain active!
    let r9 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.10"))?;
    assert!(
        r9.starts_with("HTTP/1.1 403"),
        "old list must survive Phase-1b TLS failure: {r9}"
    );
    let r10 = https_get_with_xff(port, &cert, "tenant.test", "/ok.txt", Some("198.51.100.99"))?;
    assert!(
        r10.starts_with("HTTP/1.1 200"),
        "uncommitted list must not take effect: {r10}"
    );
    let h_after_tls_refusal = https_get_with_xff(
        port,
        &cert,
        "healthy.test",
        "/hello.txt",
        Some("198.51.100.20"),
    )?;
    assert!(
        h_after_tls_refusal.starts_with("HTTP/1.1 200")
            && h_after_tls_refusal.ends_with("HEALTHY_SIBLING_CONTENT_V1\n"),
        "healthy sibling must keep serving after Phase-1b TLS refusal: {h_after_tls_refusal}"
    );

    // Finding #29: assert the live daemon's `--access-log` text file records.
    let mut log_contents = String::new();
    for _ in 0..30 {
        log_contents = fs::read_to_string(&access_log).unwrap_or_default();
        if log_contents.contains("deny=\"deny-list:srv-feed\"")
            && log_contents.contains("deny=\"deny-list:tenant-feed\"")
            && log_contents.contains("host=\"healthy.test\"")
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let log_lines: Vec<&str> = log_contents.lines().collect();
    assert!(
        log_lines.iter().any(|l| {
            l.contains("host=\"tenant.test\"")
                && l.contains("status=403")
                && l.contains("client_ip=203.0.113.10 peer_ip=127.0.0.1")
                && l.ends_with(" deny=\"deny-list:srv-feed\" log_tag=\"tenant-tag\"")
        }),
        "missing server deny-list line in access file:\n{log_contents}"
    );
    assert!(
        log_lines.iter().any(|l| {
            l.contains("host=\"tenant.test\"")
                && l.contains("status=403")
                && l.contains("client_ip=198.51.100.10 peer_ip=127.0.0.1")
                && l.ends_with(" deny=\"deny-list:tenant-feed\" log_tag=\"tenant-tag\"")
        }),
        "missing site deny-list line in access file:\n{log_contents}"
    );
    assert!(
        log_lines.iter().any(|l| {
            l.contains("host=\"healthy.test\"")
                && l.contains("target=\"/hello.txt\"")
                && l.contains("status=200")
                && !l.contains(" deny=")
                && l.ends_with(" log_tag=\"healthy-tag\"")
        }),
        "missing clean healthy-site line in access file:\n{log_contents}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn linux_landlock_live_reload_renamed_file_uncovered_refusal_and_posix_acl_e321() -> TestResult {
    let require_linux_caps = std::env::var("MIRASERVE_REQUIRE_LINUX_CAPS").is_ok_and(|v| v == "1");

    // 1. POSIX ACL write mask raises group-write bit -> E321 trust rejection (A14 item 5, finding #31).
    let acl_dir = TempDir::new("acl")?;
    let (cert_a, key_a) = generate_dev_cert(&acl_dir.path, "acl.test")?;
    let www_a = acl_dir.path.join("www");
    fs::create_dir_all(&www_a)?;
    set_mode(&www_a, 0o750)?;
    let acl_list = acl_dir.write_file("lists/acl.txt", b"192.0.2.1\n")?;
    let acl_cfg = acl_dir.write_file(
        "acl.kdl",
        format!(
            r#"
server {{
    listen "127.0.0.1:8443" protocols="h1"
    tls {{ cert "{}"; key "{}" }}
    deny-list "{}" label="acl-list"
}}
site "acl.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert_a),
            kdl_path(&key_a),
            kdl_path(&acl_list),
            kdl_path(&www_a),
        )
        .as_bytes(),
    )?;
    let ok_out = Command::new(bin())
        .args(["check", "--fs"])
        .arg(&acl_cfg)
        .output()?;
    assert!(
        ok_out.status.success(),
        "baseline check --fs failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    // Report `setfacl` capability separately; fail when `MIRASERVE_REQUIRE_LINUX_CAPS=1`.
    match Command::new("setfacl")
        .args(["-m", "u:nobody:rw"])
        .arg(&acl_list)
        .output()
    {
        Ok(setfacl_out) if setfacl_out.status.success() => {
            eprintln!("linux_capability: setfacl=available");
            let acl_fail = Command::new(bin())
                .args(["check", "--fs", "--format", "json"])
                .arg(&acl_cfg)
                .output()?;
            assert!(
                !acl_fail.status.success(),
                "POSIX ACL write mask must trigger E321"
            );
            let val: serde_json::Value = serde_json::from_slice(&acl_fail.stdout)?;
            assert_eq!(
                val.pointer("/errors/0/code"),
                Some(&serde_json::json!("E321"))
            );
        }
        Ok(setfacl_out) => {
            let reason = String::from_utf8_lossy(&setfacl_out.stderr);
            eprintln!(
                "linux_capability: setfacl=failed status={:?} stderr={}",
                setfacl_out.status.code(),
                reason.trim()
            );
            if require_linux_caps {
                return Err(format!(
                    "MIRASERVE_REQUIRE_LINUX_CAPS=1: setfacl failed ({:?}): {}",
                    setfacl_out.status.code(),
                    reason.trim()
                )
                .into());
            }
        }
        Err(err) => {
            eprintln!("linux_capability: setfacl=unavailable err={err}");
            if require_linux_caps {
                return Err(
                    format!("MIRASERVE_REQUIRE_LINUX_CAPS=1: setfacl unavailable: {err}").into(),
                );
            }
        }
    }

    // 2. Linux Landlock E320 on forbidden parent directory (`/etc/miraserve/bad.txt`) via check --fs,
    //    AND finding #17 parity: rotating `--access-log` directory rejects a list in that directory
    //    with E320 in both `check --fs` and `run`.
    let e320_cfg = acl_dir.write_file(
        "e320.kdl",
        format!(
            r#"
server {{
    listen "127.0.0.1:8443" protocols="h1"
    tls {{ cert "{}"; key "{}" }}
    deny-list "/etc/miraserve/bad.txt" label="bad-parent"
}}
site "acl.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert_a),
            kdl_path(&key_a),
            kdl_path(&www_a),
        )
        .as_bytes(),
    )?;
    let e320_out = Command::new(bin())
        .args(["check", "--fs", "--format", "json"])
        .arg(&e320_cfg)
        .output()?;
    assert!(!e320_out.status.success());
    let e320_val: serde_json::Value = serde_json::from_slice(&e320_out.stdout)?;
    assert_eq!(
        e320_val.pointer("/errors/0/code"),
        Some(&serde_json::json!("E320"))
    );
    assert_eq!(
        e320_val.pointer("/errors/0/path"),
        Some(&serde_json::json!("server.deny_lists[0]"))
    );
    // With `--no-sandbox`, E320 is skipped (A5) and missing file yields E317 instead!
    let nosbx_out = Command::new(bin())
        .args(["check", "--fs", "--no-sandbox", "--format", "json"])
        .arg(&e320_cfg)
        .output()?;
    assert!(!nosbx_out.status.success());
    let nosbx_val: serde_json::Value = serde_json::from_slice(&nosbx_out.stdout)?;
    assert_eq!(
        nosbx_val.pointer("/errors/0/code"),
        Some(&serde_json::json!("E317"))
    );

    // Finding #17: a deny-list inside a rotating `--access-log` parent directory is rejected with
    // E320 by BOTH `check --fs` and `run` startup!
    let rot_list = acl_dir.write_file("rot_logs/list.txt", b"192.0.2.5\n")?;
    let rot_access_log = acl_dir.path.join("rot_logs/access.log");
    let rot_cfg = acl_dir.write_file(
        "rot.kdl",
        format!(
            r#"
server {{
    listen "127.0.0.1:18498" protocols="h1"
    sandbox {{ landlock #true; seccomp "off" }}
    tls {{ cert "{}"; key "{}" }}
    deny-list "{}" label="in-log-dir"
}}
site "acl.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert_a),
            kdl_path(&key_a),
            kdl_path(&rot_list),
            kdl_path(&www_a),
        )
        .as_bytes(),
    )?;
    let rot_check = Command::new(bin())
        .args([
            "check",
            "--fs",
            "--format",
            "json",
            "--log-max-bytes",
            "1048576",
            "--access-log",
        ])
        .arg(&rot_access_log)
        .arg(&rot_cfg)
        .output()?;
    assert!(!rot_check.status.success());
    let rot_check_val: serde_json::Value = serde_json::from_slice(&rot_check.stdout)?;
    assert_eq!(
        rot_check_val.pointer("/errors/0/code"),
        Some(&serde_json::json!("E320")),
        "check --fs must reject list inside rotating log dir (finding #17): {rot_check_val}"
    );
    let rot_run = Command::new(bin())
        .args(["run", "--log-max-bytes", "1048576", "--access-log"])
        .arg(&rot_access_log)
        .arg(&rot_cfg)
        .output()?;
    assert!(
        !rot_run.status.success(),
        "run must reject list inside rotating log dir (finding #17)"
    );
    let rot_run_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&rot_run.stdout),
        String::from_utf8_lossy(&rot_run.stderr)
    );
    assert!(
        rot_run_combined.contains("E320"),
        "run output must report E320 for rotating log dir overlap: {rot_run_combined}"
    );

    // 3. Report Landlock ABI capability separately; fail when `MIRASERVE_REQUIRE_LINUX_CAPS=1`.
    let probe_ll = miraserve_core::probe_landlock_availability();
    let Some(abi) = probe_ll.available_abi() else {
        eprintln!("linux_capability: landlock_abi=unavailable");
        if require_linux_caps {
            return Err("MIRASERVE_REQUIRE_LINUX_CAPS=1: Landlock ABI unavailable".into());
        }
        return Ok(());
    };
    eprintln!("linux_capability: landlock_abi={abi}");

    let tmp = TempDir::new("ll-live")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "ll.test")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    set_mode(&www, 0o750)?;
    tmp.write_file("www/ok.txt", b"ll-ok\n")?;
    let list1 = tmp.write_file("lists/feed.txt", b"203.0.113.1\n")?;
    let other_list = tmp.write_file("other_lists/extra.txt", b"198.51.100.1\n")?;
    let pid_file = tmp.path.join("miraserve.pid");
    let status_file = tmp.path.join("miraserve.pid.reload");

    let tcp_probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = tcp_probe.local_addr()?.port();
    drop(tcp_probe);

    let cfg_path = tmp.write_file(
        "conf/miraserve.kdl",
        format!(
            r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{ trusted-proxies "127.0.0.1/32" }}
    sandbox {{ landlock #true; seccomp "off" }}
    tls {{ cert "{}"; key "{}" }}
    deny-list "{}" label="feed"
}}
site "ll.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert),
            kdl_path(&key),
            kdl_path(&list1),
            kdl_path(&www),
        )
        .as_bytes(),
    )?;

    let child = Command::new(bin())
        .args(["run", "--pid-file"])
        .arg(&pid_file)
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid_str = child.id().to_string();
    let _guard = ChildGuard(child);
    assert!(
        wait_until_ready(&pid_file, &pid_str, port),
        "landlock daemon failed to start"
    );

    // Atomic rename (new inode!) inside the startup-pinned parent directory succeeds under Landlock!
    let tmp_new = tmp.write_file("lists/feed.txt.new", b"203.0.113.2\n")?;
    fs::rename(&tmp_new, &list1)?;
    let rld_ok = Command::new(bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .output()?;
    assert!(
        rld_ok.status.success(),
        "renamed file reload under Landlock failed: {}",
        String::from_utf8_lossy(&rld_ok.stderr)
    );
    let r_old = https_get_with_xff(port, &cert, "ll.test", "/ok.txt", Some("203.0.113.1"))?;
    assert!(r_old.starts_with("HTTP/1.1 200"));
    let r_new = https_get_with_xff(port, &cert, "ll.test", "/ok.txt", Some("203.0.113.2"))?;
    assert!(r_new.starts_with("HTTP/1.1 403"));

    // Adding a list in an uncovered directory EVEN WITH `landlock #false` in candidate KDL (A5!)
    // MUST refuse with `restart required: E320 server.deny_lists[1] ...`!
    fs::write(
        &cfg_path,
        format!(
            r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{ trusted-proxies "127.0.0.1/32" }}
    sandbox {{ landlock #false; seccomp "off" }}
    tls {{ cert "{}"; key "{}" }}
    deny-list "{}" label="feed"
    deny-list "{}" label="extra"
}}
site "ll.test" {{
    root "{}"
}}
"#,
            kdl_path(&cert),
            kdl_path(&key),
            kdl_path(&list1),
            kdl_path(&other_list),
            kdl_path(&www),
        ),
    )?;
    let rld_uncov = Command::new(bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .output()?;
    assert!(
        !rld_uncov.status.success(),
        "uncovered deny-list parent must be refused even with candidate landlock #false (A5)"
    );
    let expected_uncov = format!(
        "restart required: E320 server.deny_lists[1] {}: parent directory '{}' is outside the startup Landlock policy",
        other_list.display(),
        other_list.parent().ok_or("parent")?.display(),
    );
    let st = fs::read_to_string(&status_file)?;
    assert!(
        st.lines().any(|l| l == format!("error={expected_uncov}")),
        "expected exact restart-required E320 status:\nexpected: error={expected_uncov}\nactual:\n{st}"
    );
    Ok(())
}
