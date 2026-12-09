//! CLI integration tests for 0.1.14 phase A:
//! - `miraserve version` capability tokens (`security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field`);
//! - `miraserve check` for `site.security-mode`, `W037`, `--allow-warning W037`, `--dump-normalized`,
//!   and `--writable-set --security-log`;
//! - `miraserve run --security-log` overlap/alias refusals, Unix permission checks, startup failure
//!   stages without E-codes, live JSON-lines emission, `request_id` correlation, and rotation.

#[path = "../../miraserve-http/tests/common/mod.rs"]
mod kdl_test_util;

use std::fs;
use std::io::Read as _;
#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kdl_test_util::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn miraserve_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "miraserve-sec0114-cli-{tag}-{}-{}-{nanos}",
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

fn has_e_code(msg: &str) -> bool {
    let bytes = msg.as_bytes();
    bytes.windows(4).any(|w| {
        w.first() == Some(&b'E')
            && w.get(1).is_some_and(u8::is_ascii_digit)
            && w.get(2).is_some_and(u8::is_ascii_digit)
            && w.get(3).is_some_and(u8::is_ascii_digit)
    })
}

#[cfg(unix)]
fn free_loopback_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Ensures a spawned child process is always terminated and reaped on early return or panic.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> Result<&mut Child, Box<dyn std::error::Error>> {
        self.child
            .as_mut()
            .ok_or_else(|| "child handle already taken".into())
    }

    fn disarm(&mut self) {
        self.child = None;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Runs `cmd` with a hard wall-clock deadline, draining stdout and stderr concurrently so pipe
/// buffers cannot block the child, and killing + reaping the child if the timeout expires.
fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let mut guard = ChildGuard::new(child);
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = guard.as_mut()?.try_wait()? {
            guard.disarm();
            break st;
        }
        if Instant::now() >= deadline {
            if let Some(mut c) = guard.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = stdout_reader.join();
            let err_bytes = stderr_reader.join().unwrap_or_default();
            return Err(format!(
                "child process exceeded timeout ({timeout:?}) and was killed; stderr: {}",
                String::from_utf8_lossy(&err_bytes)
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn write_basic_site_kdl(
    dir: &Path,
    extra_site_line: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let www = dir.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"ok\n")?;
    let cfg = dir.join("miraserve.kdl");
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
}}
site "example.test" {{
    {extra_site_line}
    root "{www}"
}}
"#,
        www = kdl_path(&www),
    );
    fs::write(&cfg, kdl)?;
    Ok(cfg)
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_security_mode_normalized_output_w037_and_version_features() -> TestResult {
    // 1. `miraserve version` features line appends the three phase A capability words in order.
    let ver = run_command_with_timeout(
        Command::new(miraserve_bin()).arg("version"),
        Duration::from_secs(10),
    )?;
    assert!(ver.status.success());
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert!(
        ver_out.lines().any(|l| {
            l == "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
        }),
        "unexpected version features line:\n{ver_out}"
    );

    let tmp = TempDir::new("check-mode")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"hello\n")?;

    let omitted_cfg = tmp.path.join("omitted.kdl");
    let on_cfg = tmp.path.join("on.kdl");
    let detect_cfg = tmp.path.join("detect.kdl");
    let off_cfg = tmp.path.join("off.kdl");

    let render = |line: &str| {
        format!(
            r#"
server {{
    listen "127.0.0.1:8443"
}}
site "mode.example.test" {{
    {line}
    root "{www}"
}}
"#,
            www = kdl_path(&www)
        )
    };
    fs::write(&omitted_cfg, render(""))?;
    fs::write(&on_cfg, render(r#"security-mode "on""#))?;
    fs::write(&detect_cfg, render(r#"security-mode "detect""#))?;
    fs::write(&off_cfg, render(r#"security-mode "off""#))?;

    // 2. `--dump-normalized` omits `security_mode` when omitted and preserves explicit `"on"`, `"detect"`, `"off"`.
    let out_omitted = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--format", "json", "--dump-normalized"])
            .arg(&omitted_cfg),
        Duration::from_secs(10),
    )?;
    assert!(out_omitted.status.success());
    let omitted_text = String::from_utf8_lossy(&out_omitted.stdout);
    assert!(
        !omitted_text.contains("security_mode"),
        "omitted security-mode must not appear in normalized output: {omitted_text}"
    );
    let omitted_json: serde_json::Value = serde_json::from_slice(&out_omitted.stdout)?;
    assert!(
        omitted_json
            .pointer("/config/sites/0/security_mode")
            .is_none()
    );

    for (cfg_path, expected_val) in [(&on_cfg, "on"), (&detect_cfg, "detect"), (&off_cfg, "off")] {
        let out = run_command_with_timeout(
            Command::new(miraserve_bin())
                .args(["check", "--format", "json", "--dump-normalized"])
                .arg(cfg_path),
            Duration::from_secs(10),
        )?;
        assert!(out.status.success(), "check failed for {expected_val}");
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(
            json.pointer("/config/sites/0/security_mode")
                .and_then(serde_json::Value::as_str),
            Some(expected_val),
            "normalized security_mode mismatch for {expected_val}"
        );
    }

    // 3. `security-mode "off"` emits W037 ("site 0 security-mode off"), fails `--strict`,
    //    and passes `--strict --allow-warning W037`.
    let strict_fail = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--dev-tls", "--strict"])
            .arg(&off_cfg),
        Duration::from_secs(10),
    )?;
    assert_eq!(strict_fail.status.code(), Some(1));
    let stderr_fail = String::from_utf8_lossy(&strict_fail.stderr);
    assert!(
        stderr_fail.contains("W037") && stderr_fail.contains("site 0 security-mode off"),
        "expected W037 diagnostic, got:\n{stderr_fail}"
    );

    let strict_allow = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args([
                "check",
                "--dev-tls",
                "--strict",
                "--allow-warning",
                "W037",
                "--format",
                "json",
            ])
            .arg(&off_cfg),
        Duration::from_secs(10),
    )?;
    assert!(
        strict_allow.status.success(),
        "expected --allow-warning W037 to pass, stderr: {}",
        String::from_utf8_lossy(&strict_allow.stderr)
    );
    let allow_json: serde_json::Value = serde_json::from_slice(&strict_allow.stdout)?;
    assert_eq!(
        allow_json.get("valid").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    let warnings = allow_json
        .get("warnings")
        .and_then(|v| v.as_array())
        .ok_or("missing warnings array")?;
    assert!(
        warnings.iter().any(|w| {
            w.get("code").and_then(|v| v.as_str()) == Some("W037")
                && w.get("message").and_then(|v| v.as_str()) == Some("site 0 security-mode off")
        }),
        "expected W037 in JSON warnings: {warnings:?}"
    );
    Ok(())
}

#[test]
fn check_writable_set_includes_security_log_parent_when_log_max_bytes_is_zero() -> TestResult {
    let tmp = TempDir::new("wset")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping writable-set test under restricted temp path: {reason}");
        return Ok(());
    }
    let cfg = write_basic_site_kdl(&tmp.path, "")?;
    let access_dir = tmp.path.join("access-logs");
    let sec_dir = tmp.path.join("sec-logs");
    fs::create_dir_all(&access_dir)?;
    fs::create_dir_all(&sec_dir)?;
    let access_log = access_dir.join("access.log");
    let sec_log = sec_dir.join("security.log");

    // With `--log-max-bytes=0` (default): `--security-log` parent MUST appear in `--writable-set`,
    // while non-rotating `--access-log` parent does NOT.
    let out = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--dev-tls", "--writable-set", "--access-log"])
            .arg(&access_log)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert!(
        out.status.success(),
        "check --writable-set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    #[cfg(target_os = "linux")]
    {
        let sec_dir_str = sec_dir.display().to_string();
        let access_dir_str = access_dir.display().to_string();
        assert!(
            stdout.lines().any(|l| l.contains(&sec_dir_str)),
            "expected security-log parent '{sec_dir_str}' in --writable-set:\n{stdout}"
        );
        assert!(
            !stdout.lines().any(|l| l.contains(&access_dir_str)),
            "non-rotating access-log parent '{access_dir_str}' must not appear with --log-max-bytes=0:\n{stdout}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(
            stdout.contains("landlock unavailable"),
            "unexpected non-Linux --writable-set output:\n{stdout}"
        );
    }

    // Overlap between --security-log and --access-log fails --writable-set cleanly without E-code.
    let overlap = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--dev-tls", "--writable-set", "--access-log"])
            .arg(&sec_log)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert_eq!(overlap.status.code(), Some(1));
    let err = String::from_utf8_lossy(&overlap.stderr);
    assert!(
        err.contains("stage 'prepare'"),
        "expected prepare stage: {err}"
    );
    assert!(!has_e_code(&err), "must not contain E-code: {err}");
    Ok(())
}

#[test]
fn check_writable_set_honors_log_keep_for_backup_overlap() -> TestResult {
    let tmp = TempDir::new("wset-keep")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping writable-set --log-keep test under restricted temp path: {reason}");
        return Ok(());
    }
    let cfg = write_basic_site_kdl(&tmp.path, "")?;
    let logs = tmp.path.join("logs");
    fs::create_dir_all(&logs)?;
    let sec_log = logs.join("events.log");
    let acc_bak_6 = logs.join("events.log.6");
    let acc_bak_2 = logs.join("events.log.2");

    // `events.log.6` passes with default `--log-keep` (5), and fails with `--log-keep 6`.
    let pass_default = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--dev-tls", "--writable-set", "--access-log"])
            .arg(&acc_bak_6)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert!(
        pass_default.status.success(),
        "events.log.6 should pass with default --log-keep=5: {}",
        String::from_utf8_lossy(&pass_default.stderr)
    );

    let fail_keep_6 = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args([
                "check",
                "--dev-tls",
                "--writable-set",
                "--log-keep",
                "6",
                "--access-log",
            ])
            .arg(&acc_bak_6)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert_eq!(fail_keep_6.status.code(), Some(1));
    let err_6 = String::from_utf8_lossy(&fail_keep_6.stderr);
    assert!(err_6.contains("stage 'prepare'"), "got: {err_6}");
    assert!(!has_e_code(&err_6), "must not contain E-code: {err_6}");

    // `events.log.2` fails with default `--log-keep` (5), and passes with `--log-keep 1`.
    let fail_default = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args(["check", "--dev-tls", "--writable-set", "--access-log"])
            .arg(&acc_bak_2)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert_eq!(fail_default.status.code(), Some(1));
    let err_2 = String::from_utf8_lossy(&fail_default.stderr);
    assert!(err_2.contains("stage 'prepare'"), "got: {err_2}");
    assert!(!has_e_code(&err_2), "must not contain E-code: {err_2}");

    let pass_keep_1 = run_command_with_timeout(
        Command::new(miraserve_bin())
            .args([
                "check",
                "--dev-tls",
                "--writable-set",
                "--log-keep",
                "1",
                "--access-log",
            ])
            .arg(&acc_bak_2)
            .arg("--security-log")
            .arg(&sec_log)
            .arg(&cfg),
        Duration::from_secs(10),
    )?;
    assert!(
        pass_keep_1.status.success(),
        "events.log.2 should pass with --log-keep=1: {}",
        String::from_utf8_lossy(&pass_keep_1.stderr)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn run_security_log_startup_overlap_and_permission_refusals_exit_1() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new("refusals")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping startup refusal test under restricted temp path: {reason}");
        return Ok(());
    }
    let cfg = write_basic_site_kdl(&tmp.path, "")?;
    let logs = tmp.path.join("logs");
    let other_logs = tmp.path.join("other-logs");
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(&other_logs)?;

    let run_fail = |extra_args: Vec<String>| -> Result<String, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(miraserve_bin());
        cmd.args(["run", "--dev-tls", "--no-sandbox"])
            .args(&extra_args)
            .arg(&cfg);
        let out = run_command_with_timeout(&mut cmd, Duration::from_secs(10))?;
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected exit status 1 for {extra_args:?}, got {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!has_e_code(&stderr), "must not emit E-code: {stderr}");
        Ok(stderr)
    };

    // 1. Same path as --access-log (both absent).
    let same_acc = logs.join("same.log");
    let err = run_fail(vec![
        "--access-log".into(),
        same_acc.display().to_string(),
        "--security-log".into(),
        same_acc.display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");
    assert!(err.contains(&same_acc.display().to_string()), "got: {err}");

    // 2. Same path as --log-file (both absent).
    let same_rt = logs.join("runtime.log");
    let err = run_fail(vec![
        "--log-file".into(),
        same_rt.display().to_string(),
        "--security-log".into(),
        same_rt.display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");

    // 3. Backup overlap: --access-log targets security log's `.1` backup (even with --log-max-bytes=0).
    let sec_a = logs.join("events.log");
    let acc_b = logs.join("events.log.1");
    let err = run_fail(vec![
        "--access-log".into(),
        acc_b.display().to_string(),
        "--security-log".into(),
        sec_a.display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");

    // 4. Backup overlap: --security-log targets rotating --access-log's `.1` backup.
    let acc_rot = logs.join("acc.log");
    let sec_bak = logs.join("acc.log.1");
    let err = run_fail(vec![
        "--log-max-bytes".into(),
        "4096".into(),
        "--access-log".into(),
        acc_rot.display().to_string(),
        "--security-log".into(),
        sec_bak.display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");

    // 5. Symlinked parent directory alias.
    let alias_dir = tmp.path.join("logs-alias");
    std::os::unix::fs::symlink(&logs, &alias_dir)?;
    let err = run_fail(vec![
        "--access-log".into(),
        logs.join("aliased.log").display().to_string(),
        "--security-log".into(),
        alias_dir.join("aliased.log").display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");

    // 6. Hard-linked existing file across different directories.
    let acc_hl = other_logs.join("hl-access.log");
    let sec_hl = logs.join("hl-security.log");
    fs::write(&acc_hl, b"")?;
    fs::hard_link(&acc_hl, &sec_hl)?;
    let err = run_fail(vec![
        "--access-log".into(),
        acc_hl.display().to_string(),
        "--security-log".into(),
        sec_hl.display().to_string(),
    ])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");

    // 7. Disallowed permissions (0644) on existing --security-log -> stage `permissions`.
    let bad_perm = logs.join("bad-perm.log");
    fs::write(&bad_perm, b"")?;
    fs::set_permissions(&bad_perm, fs::Permissions::from_mode(0o644))?;
    let err = run_fail(vec![
        "--security-log".into(),
        bad_perm.display().to_string(),
    ])?;
    assert!(err.contains("stage 'permissions'"), "got: {err}");
    assert!(err.contains(&bad_perm.display().to_string()), "got: {err}");

    // 8. Symbolic link leaf on --security-log -> refused at stage `prepare`.
    let sym_sec = logs.join("sym-sec.log");
    let real_file = logs.join("real-sec.log");
    fs::write(&real_file, b"")?;
    fs::set_permissions(&real_file, fs::Permissions::from_mode(0o640))?;
    std::os::unix::fs::symlink(&real_file, &sym_sec)?;
    let err = run_fail(vec!["--security-log".into(), sym_sec.display().to_string()])?;
    assert!(err.contains("stage 'prepare'"), "got: {err}");
    assert!(err.contains(&sym_sec.display().to_string()), "got: {err}");

    // 9. Path whose final component is an existing directory -> fails deterministically at stage
    //    `open` (EISDIR) even when tests run as root.
    let dir_leaf = logs.join("already-a-directory");
    fs::create_dir_all(&dir_leaf)?;
    let err = run_fail(vec![
        "--security-log".into(),
        dir_leaf.display().to_string(),
    ])?;
    assert!(err.contains("stage 'open'"), "got: {err}");
    assert!(err.contains(&dir_leaf.display().to_string()), "got: {err}");

    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn run_live_security_log_writes_correlated_json_events_and_rotates() -> TestResult {
    use std::os::unix::fs::MetadataExt as _;

    let tmp = TempDir::new("live-run")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping live run test under restricted temp path: {reason}");
        return Ok(());
    }
    let www = tmp.path.join("www");
    let logs = tmp.path.join("logs");
    let pid_dir = tmp.path.join("run");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(&pid_dir)?;
    fs::write(www.join("index.html"), b"live-ok\n")?;

    let plain_port = free_loopback_port()?;
    let tls_port = free_loopback_port()?;
    let cfg_path = tmp.path.join("live.kdl");
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{plain_port}" protocols="h1" redirect-https=#true
}}
site "live.example.test" {{
    http "serve"
    preset "wordpress-hardened"
    log-tag "live42"
    rate-limit requests=1 per="1m" burst=1
    root "{www}"
}}
"#,
        www = kdl_path(&www),
    );
    fs::write(&cfg_path, kdl)?;

    let access_log = logs.join("access.log");
    let sec_log = logs.join("security.log");
    let pid_file = pid_dir.join("miraserve.pid");

    let mut child_guard = ChildGuard::new(
        Command::new(miraserve_bin())
            .args([
                "run",
                "--dev-tls",
                "--no-sandbox",
                "--log-max-bytes",
                "500",
                "--log-keep",
                "5",
                "--access-log",
            ])
            .arg(&access_log)
            .arg("--security-log")
            .arg(&sec_log)
            .arg("--pid-file")
            .arg(&pid_file)
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    // Wait for the plain-HTTP listener to accept connections.
    let addr = format!("127.0.0.1:{plain_port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if TcpStream::connect(&addr).is_ok() {
            ready = true;
            break;
        }
        if let Some(status) = child_guard.as_mut()?.try_wait()? {
            let mut err_buf = String::new();
            if let Some(mut se) = child_guard.as_mut()?.stderr.take() {
                let _ = se.read_to_string(&mut err_buf);
            }
            child_guard.disarm();
            return Err(format!("miraserve exited early ({status}): {err_buf}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "miraserve did not start listening within 10s");

    let send_http = |path: &str| -> Result<String, Box<dyn std::error::Error>> {
        let mut stream = TcpStream::connect(&addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let raw = format!(
            "GET {path} HTTP/1.1\r\nHost: live.example.test\r\nReferer: https://ref.example/live?token=secret\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(raw.as_bytes())?;
        stream.flush()?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp)?;
        Ok(resp)
    };

    // Send 4 requests generating security events (preset + GCRA 429s) so the 500-byte cap rotates.
    let r1 = send_http("/xmlrpc.php?token=secret")?;
    assert!(r1.starts_with("HTTP/1.1 403 "), "r1: {r1}");
    let r2 = send_http("/index.html")?;
    assert!(r2.starts_with("HTTP/1.1 200 "), "r2: {r2}");
    let r3 = send_http("/index.html")?;
    assert!(r3.starts_with("HTTP/1.1 429 "), "r3: {r3}");
    let r4 = send_http("/xmlrpc.php")?;
    assert!(r4.starts_with("HTTP/1.1 403 "), "r4: {r4}");

    // Stop cleanly with SIGTERM so both access and security logs flush before exit.
    let pid_str = child_guard.as_mut()?.id().to_string();
    let _ = run_command_with_timeout(
        Command::new("kill").args(["-TERM", &pid_str]),
        Duration::from_secs(5),
    );
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    let exit_status = loop {
        if let Some(st) = child_guard.as_mut()?.try_wait()? {
            child_guard.disarm();
            break st;
        }
        if Instant::now() >= wait_deadline {
            if let Some(mut child) = child_guard.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            return Err("miraserve did not exit after SIGTERM".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        exit_status.success(),
        "expected clean exit, got {exit_status:?}"
    );

    // Verify Unix mode of the created security log is 0600 or 0640.
    let mode = fs::metadata(&sec_log)?.mode() & 0o7777;
    assert!(
        mode == 0o600 || mode == 0o640,
        "unexpected security-log mode {mode:04o}"
    );

    // Rotation must have produced `.1`.
    let sec_backup_1 = logs.join("security.log.1");
    assert!(
        sec_backup_1.is_file(),
        "expected rotated backup '{}' to exist",
        sec_backup_1.display()
    );

    // Collect all access-log text (active + rotated) and all security-log JSON lines.
    let mut access_all = String::new();
    for name in [
        "access.log.5",
        "access.log.4",
        "access.log.3",
        "access.log.2",
        "access.log.1",
        "access.log",
    ] {
        let p = logs.join(name);
        if p.is_file() {
            access_all.push_str(&fs::read_to_string(p)?);
        }
    }
    let mut sec_events = Vec::new();
    for name in [
        "security.log.5",
        "security.log.4",
        "security.log.3",
        "security.log.2",
        "security.log.1",
        "security.log",
    ] {
        let p = logs.join(name);
        if p.is_file() {
            for line in fs::read_to_string(p)?.lines() {
                if !line.trim().is_empty() {
                    sec_events.push(serde_json::from_str::<serde_json::Value>(line)?);
                }
            }
        }
    }
    assert!(
        sec_events.len() >= 3,
        "expected at least 3 security events across rotated files, got {}",
        sec_events.len()
    );
    for ev in &sec_events {
        let req_id = ev
            .get("request_id")
            .and_then(|v| v.as_str())
            .ok_or("missing request_id")?;
        assert_eq!(
            req_id.len(),
            26,
            "request_id must be 26-char ULID: {req_id}"
        );
        assert!(
            access_all.contains(&format!("request_id={req_id}")),
            "security event request_id={req_id} not found in access log:\n{access_all}"
        );
        assert_eq!(
            ev.get("site").and_then(|v| v.as_str()),
            Some("live.example.test")
        );
        assert_eq!(ev.get("log_tag").and_then(|v| v.as_str()), Some("live42"));
    }
    assert!(
        sec_events.iter().any(|ev| {
            ev.get("kind").and_then(|v| v.as_str()) == Some("preset")
                && ev.get("rule").and_then(|v| v.as_str()) == Some("preset:WP_BLOCK_XMLRPC")
                && ev.get("path").and_then(|v| v.as_str()) == Some("/xmlrpc.php?token=[REDACTED]")
        }),
        "missing redacted preset event in {sec_events:?}"
    );
    assert!(
        sec_events.iter().any(|ev| {
            ev.get("kind").and_then(|v| v.as_str()) == Some("rate-limit")
                && ev.get("rule").and_then(|v| v.as_str()) == Some("rate-limit:site")
        }),
        "missing rate-limit:site event in {sec_events:?}"
    );
    assert!(
        access_all.contains(r#"deny="preset:WP_BLOCK_XMLRPC""#),
        "expected deny=\"preset:WP_BLOCK_XMLRPC\" in access log:\n{access_all}"
    );
    assert!(
        access_all.contains(r#"deny="rate-limit:site""#),
        "expected deny=\"rate-limit:site\" in access log:\n{access_all}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn run_second_instance_gets_stage_lock_and_pid_and_stdio_aliases_get_prepare() -> TestResult {
    let tmp = TempDir::new("single-writer-cli")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping single-writer CLI test under restricted temp path: {reason}");
        return Ok(());
    }
    let www = tmp.path.join("www");
    let logs = tmp.path.join("logs");
    let pid_dir = tmp.path.join("run");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(&pid_dir)?;
    fs::write(www.join("index.html"), b"ok\n")?;

    let plain_port = free_loopback_port()?;
    let tls_port = free_loopback_port()?;
    let cfg_path = tmp.path.join("first.kdl");
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{plain_port}" protocols="h1"
}}
site "lock.example.test" {{
    http "serve"
    root "{www}"
}}
"#,
        www = kdl_path(&www),
    );
    fs::write(&cfg_path, kdl)?;

    let sec_log = logs.join("security.log");
    let lock_path = logs.join("security.log.lock");
    let pid_file = pid_dir.join("first.pid");

    // 1. `--pid-file` aliasing `--security-log` exits 1 at stage "prepare".
    let mut cmd_pid = Command::new(miraserve_bin());
    cmd_pid
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&sec_log)
        .arg("--pid-file")
        .arg(&sec_log)
        .arg(&cfg_path);
    let out_pid = run_command_with_timeout(&mut cmd_pid, Duration::from_secs(10))?;
    assert_eq!(out_pid.status.code(), Some(1));
    let stderr_pid = String::from_utf8_lossy(&out_pid.stderr);
    assert!(stderr_pid.contains("stage 'prepare'"), "got: {stderr_pid}");
    assert!(!has_e_code(&stderr_pid), "got: {stderr_pid}");

    // 2. Redirected regular-file stdout aliasing `--security-log` exits 1 at stage "prepare".
    let stdio_sec = logs.join("stdio-sec.log");
    let stdout_file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&stdio_sec)?;
    let mut cmd_stdio = Command::new(miraserve_bin());
    cmd_stdio
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&stdio_sec)
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::piped());
    let mut stdio_child = ChildGuard::new(cmd_stdio.spawn()?);
    let stdio_deadline = Instant::now() + Duration::from_secs(10);
    let mut stdio_status = None;
    while Instant::now() < stdio_deadline {
        if let Some(st) = stdio_child.as_mut()?.try_wait()? {
            stdio_status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let st = stdio_status.ok_or("stdout alias child did not exit within 10s")?;
    let mut stdio_err = String::new();
    if let Some(mut se) = stdio_child.as_mut()?.stderr.take() {
        let _ = se.read_to_string(&mut stdio_err);
    }
    stdio_child.disarm();
    assert_eq!(st.code(), Some(1), "stderr: {stdio_err}");
    assert!(stdio_err.contains("stage 'prepare'"), "got: {stdio_err}");
    assert!(stdio_err.contains("stdout"), "got: {stdio_err}");
    assert!(!has_e_code(&stdio_err), "got: {stdio_err}");

    // 3. Start a live first instance holding `<security-log>.lock`, then launch a second instance
    //    using the same `--security-log` (on different ports): the second instance must exit 1 at
    //    stage "lock" with the lock path.
    let mut first_guard = ChildGuard::new(
        Command::new(miraserve_bin())
            .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
            .arg(&sec_log)
            .arg("--pid-file")
            .arg(&pid_file)
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    let addr = format!("127.0.0.1:{plain_port}");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut ready = false;
    while Instant::now() < deadline {
        if TcpStream::connect(&addr).is_ok() {
            ready = true;
            break;
        }
        if let Some(status) = first_guard.as_mut()?.try_wait()? {
            let mut err_buf = String::new();
            if let Some(mut se) = first_guard.as_mut()?.stderr.take() {
                let _ = se.read_to_string(&mut err_buf);
            }
            first_guard.disarm();
            return Err(format!("first instance exited early ({status}): {err_buf}").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ready, "first instance did not start listening within 10s");
    assert!(
        lock_path.is_file(),
        "expected lock file beside security log"
    );

    let cfg2_path = tmp.path.join("second.kdl");
    let plain_port2 = free_loopback_port()?;
    let tls_port2 = free_loopback_port()?;
    let kdl2 = format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port2}" protocols="h1"
    listen "127.0.0.1:{plain_port2}" protocols="h1"
}}
site "lock.example.test" {{
    http "serve"
    root "{www}"
}}
"#,
        www = kdl_path(&www),
    );
    fs::write(&cfg2_path, kdl2)?;

    let mut cmd_second = Command::new(miraserve_bin());
    cmd_second
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&sec_log)
        .arg(&cfg2_path);
    let out_second = run_command_with_timeout(&mut cmd_second, Duration::from_secs(10))?;
    assert_eq!(out_second.status.code(), Some(1));
    let stderr_second = String::from_utf8_lossy(&out_second.stderr);
    assert!(
        stderr_second.contains("stage 'lock'"),
        "second instance must fail at stage 'lock': {stderr_second}"
    );
    assert!(
        stderr_second.contains(&lock_path.display().to_string()),
        "second instance error must include lock path '{}': {stderr_second}",
        lock_path.display()
    );
    assert!(!has_e_code(&stderr_second), "got: {stderr_second}");

    drop(first_guard);
    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn run_refuses_aliased_stderr_without_modifying_file_and_checks_lock_mode_and_nlink() -> TestResult
{
    use std::os::unix::fs::PermissionsExt as _;

    struct RestoreDirMode<'a>(&'a Path);
    impl Drop for RestoreDirMode<'_> {
        fn drop(&mut self) {
            let _ = fs::set_permissions(self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let tmp = TempDir::new("stderr-lock-nlink-cli")?;
    if let Some(reason) = miraserve_config::sandbox_tree_rejection(&tmp.path.to_string_lossy()) {
        eprintln!("skipping CLI test under restricted temp path: {reason}");
        return Ok(());
    }
    let www = tmp.path.join("www");
    let logs = tmp.path.join("logs");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&logs)?;
    fs::write(www.join("index.html"), b"ok\n")?;

    let plain_port = free_loopback_port()?;
    let tls_port = free_loopback_port()?;
    let cfg_path = tmp.path.join("server.kdl");
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{plain_port}" protocols="h1"
}}
site "cli-check.example.test" {{
    http "serve"
    root "{www}"
}}
"#,
        www = kdl_path(&www),
    );
    fs::write(&cfg_path, kdl)?;

    // 1. stderr redirected to a populated security log (both offset-0 non-truncating AND append):
    //    the file bytes MUST be unchanged after refusal, exit status MUST be 1, and the diagnostic
    //    MUST go to stdout (the non-aliased stream).
    let populated = b"{\"rule\":\"rewrite:existing-record-must-not-change\"}\n";
    for (tag, append_mode) in [("offset0", false), ("append", true)] {
        let sec_path = logs.join(format!("stderr-alias-{tag}.log"));
        fs::write(&sec_path, populated)?;
        fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o640))?;

        let mut opts = fs::OpenOptions::new();
        opts.write(true);
        if append_mode {
            opts.append(true);
        }
        let stderr_file = opts.open(&sec_path)?;

        let mut cmd = Command::new(miraserve_bin());
        cmd.args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
            .arg(&sec_path)
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr_file));
        let mut child = ChildGuard::new(cmd.spawn()?);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut status = None;
        while Instant::now() < deadline {
            if let Some(st) = child.as_mut()?.try_wait()? {
                status = Some(st);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let st = status.ok_or("stderr alias child did not exit within 10s")?;
        let mut captured_stdout = String::new();
        if let Some(mut so) = child.as_mut()?.stdout.take() {
            let _ = so.read_to_string(&mut captured_stdout);
        }
        child.disarm();

        assert_eq!(st.code(), Some(1), "tag={tag} stdout={captured_stdout}");
        assert_eq!(
            fs::read(&sec_path)?,
            populated,
            "populated security log aliased by stderr ({tag}) must remain byte-for-byte unchanged"
        );
        assert!(
            captured_stdout.contains("stage 'prepare'"),
            "diagnostic should be routed to non-aliased stdout ({tag}): {captured_stdout}"
        );
        assert!(
            captured_stdout.contains("stderr"),
            "stdout diagnostic should name stderr ({tag}): {captured_stdout}"
        );
        assert!(!has_e_code(&captured_stdout), "got: {captured_stdout}");
    }

    // 2. BOTH stdout and stderr aliased to security-log files (active + .1 backup): exit 1 with
    //    NO diagnostic written to either file.
    let dual_active = logs.join("dual-alias.log");
    let dual_bak1 = logs.join("dual-alias.log.1");
    let bak_bytes = b"{\"rule\":\"rewrite:backup-must-not-change\"}\n";
    fs::write(&dual_active, populated)?;
    fs::set_permissions(&dual_active, fs::Permissions::from_mode(0o640))?;
    fs::write(&dual_bak1, bak_bytes)?;
    fs::set_permissions(&dual_bak1, fs::Permissions::from_mode(0o640))?;
    let out_fd = fs::OpenOptions::new().write(true).open(&dual_active)?;
    let err_fd = fs::OpenOptions::new().append(true).open(&dual_bak1)?;
    let mut cmd_dual = Command::new(miraserve_bin());
    cmd_dual
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&dual_active)
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_fd))
        .stderr(Stdio::from(err_fd));
    let mut dual_child = ChildGuard::new(cmd_dual.spawn()?);
    let dual_deadline = Instant::now() + Duration::from_secs(10);
    let mut dual_status = None;
    while Instant::now() < dual_deadline {
        if let Some(st) = dual_child.as_mut()?.try_wait()? {
            dual_status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let dual_st = dual_status.ok_or("dual stdio alias child did not exit within 10s")?;
    dual_child.disarm();
    assert_eq!(dual_st.code(), Some(1));
    assert_eq!(
        fs::read(&dual_active)?,
        populated,
        "active file aliased by stdout must remain unchanged when both streams are aliased"
    );
    assert_eq!(
        fs::read(&dual_bak1)?,
        bak_bytes,
        "backup file aliased by stderr must remain unchanged when both streams are aliased"
    );

    // 2b. Unreadable-but-searchable directory (0o311 on non-root Unix) where `read_dir` fails
    //     with EACCES while `stderr` aliases active and `stdout` aliases `.1`: exit 1 and keep
    //     both files byte-identical (no diagnostic routed into `.1`).
    let unenum_dir = tmp.path.join("unreadable-logs");
    fs::create_dir_all(&unenum_dir)?;
    let unenum_active = unenum_dir.join("events.log");
    let unenum_bak1 = unenum_dir.join("events.log.1");
    fs::write(&unenum_active, populated)?;
    fs::set_permissions(&unenum_active, fs::Permissions::from_mode(0o640))?;
    fs::write(&unenum_bak1, bak_bytes)?;
    fs::set_permissions(&unenum_bak1, fs::Permissions::from_mode(0o640))?;
    let unenum_err_fd = fs::OpenOptions::new().write(true).open(&unenum_active)?;
    let unenum_out_fd = fs::OpenOptions::new().append(true).open(&unenum_bak1)?;
    fs::set_permissions(&unenum_dir, fs::Permissions::from_mode(0o311))?;
    let restore_unenum = RestoreDirMode(&unenum_dir);
    if fs::read_dir(&unenum_dir).is_err() {
        let mut cmd_unenum = Command::new(miraserve_bin());
        cmd_unenum
            .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
            .arg(&unenum_active)
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(unenum_out_fd))
            .stderr(Stdio::from(unenum_err_fd));
        let mut unenum_child = ChildGuard::new(cmd_unenum.spawn()?);
        let unenum_deadline = Instant::now() + Duration::from_secs(10);
        let mut unenum_status = None;
        while Instant::now() < unenum_deadline {
            if let Some(st) = unenum_child.as_mut()?.try_wait()? {
                unenum_status = Some(st);
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let unenum_st = unenum_status.ok_or("unreadable-dir child did not exit within 10s")?;
        unenum_child.disarm();
        assert_eq!(unenum_st.code(), Some(1));
        assert_eq!(
            fs::read(&unenum_active)?,
            populated,
            "active file aliased by stderr must stay unchanged when directory enumeration fails"
        );
        assert_eq!(
            fs::read(&unenum_bak1)?,
            bak_bytes,
            ".1 backup aliased by stdout must stay unchanged when directory enumeration fails"
        );
    }
    drop(restore_unenum);

    // 3. Existing 0666 lock file exits 1 at stage "permissions".
    let bad_lock_sec = logs.join("bad-lock-mode.log");
    let bad_lock_file = logs.join("bad-lock-mode.log.lock");
    fs::write(&bad_lock_sec, populated)?;
    fs::set_permissions(&bad_lock_sec, fs::Permissions::from_mode(0o640))?;
    fs::write(&bad_lock_file, b"")?;
    fs::set_permissions(&bad_lock_file, fs::Permissions::from_mode(0o666))?;

    let mut cmd_mode = Command::new(miraserve_bin());
    cmd_mode
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&bad_lock_sec)
        .arg(&cfg_path);
    let out_mode = run_command_with_timeout(&mut cmd_mode, Duration::from_secs(10))?;
    assert_eq!(out_mode.status.code(), Some(1));
    let stderr_mode = String::from_utf8_lossy(&out_mode.stderr);
    assert!(
        stderr_mode.contains("stage 'permissions'"),
        "0666 lock file must fail at stage 'permissions': {stderr_mode}"
    );
    assert!(
        stderr_mode.contains(&bad_lock_file.display().to_string()),
        "got: {stderr_mode}"
    );
    assert!(!has_e_code(&stderr_mode), "got: {stderr_mode}");

    // 4. Hard-linked active security log exits 1 at stage "prepare" before repair.
    let hl_sec = logs.join("hardlinked-active.log");
    let hl_other = logs.join("hardlinked-other.log");
    let with_frag = b"{\"rule\":\"rewrite:before-hl\"}\n{\"rule\":\"partial";
    fs::write(&hl_sec, with_frag)?;
    fs::set_permissions(&hl_sec, fs::Permissions::from_mode(0o640))?;
    fs::hard_link(&hl_sec, &hl_other)?;

    let mut cmd_hl = Command::new(miraserve_bin());
    cmd_hl
        .args(["run", "--dev-tls", "--no-sandbox", "--security-log"])
        .arg(&hl_sec)
        .arg(&cfg_path);
    let out_hl = run_command_with_timeout(&mut cmd_hl, Duration::from_secs(10))?;
    assert_eq!(out_hl.status.code(), Some(1));
    let stderr_hl = String::from_utf8_lossy(&out_hl.stderr);
    assert!(
        stderr_hl.contains("stage 'prepare'"),
        "hard-linked active file must fail at stage 'prepare': {stderr_hl}"
    );
    assert!(
        stderr_hl.contains(&hl_sec.display().to_string()),
        "got: {stderr_hl}"
    );
    assert!(!has_e_code(&stderr_hl), "got: {stderr_hl}");
    assert_eq!(
        fs::read(&hl_sec)?,
        with_frag,
        "hard-linked active file must not be repaired/truncated on refusal"
    );

    Ok(())
}
