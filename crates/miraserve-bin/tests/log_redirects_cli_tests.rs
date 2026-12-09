//! CLI parity, normalized dump, diagnostic, direct `--access-log` file, and `version`
//! feature-token tests for `server.log-redirects`.

#[path = "../../miraserve-http/tests/common/mod.rs"]
mod kdl_test_util;

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kdl_test_util::kdl_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Clean fixture with `log-redirects` omitted (20-byte comment placeholder matching
/// `log-redirects #false` so line/column/byte offsets stay identical).
const CLEAN_OMITTED_KDL: &str = r#"server {
    listen "127.0.0.1:8443" protocols="h1"
    listen "127.0.0.1:8080" redirect-https=#true
    // 12345678901234567
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "redir.example.test" {
    root "/srv/www"
}
"#;

const CLEAN_FALSE_KDL: &str = r#"server {
    listen "127.0.0.1:8443" protocols="h1"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #false
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "redir.example.test" {
    root "/srv/www"
}
"#;

/// Invalid control fixtures (`log-tag "bad tag"` at line 12, column 5 -> `E007`).
const INVALID_OMITTED_KDL: &str = r#"server {
    listen "127.0.0.1:8443" protocols="h1"
    listen "127.0.0.1:8080" redirect-https=#true
    // 12345678901234567
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "redir.example.test" {
    root "/srv/www"
    log-tag "bad tag"
}
"#;

const INVALID_FALSE_KDL: &str = r#"server {
    listen "127.0.0.1:8443" protocols="h1"
    listen "127.0.0.1:8080" redirect-https=#true
    log-redirects #false
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "redir.example.test" {
    root "/srv/www"
    log-tag "bad tag"
}
"#;

/// Fixed `v0.1.11` (`bd6a671`) `miraserve check` expectations recorded from a clean detached
/// worktree at `bd6a671` for `CLEAN_OMITTED_KDL` and `INVALID_OMITTED_KDL` using filename
/// `miraserve.kdl`.
const V0111_CLEAN_TEXT_STDOUT: &str = "OK: 'miraserve.kdl' is valid (2 listener(s), 1 site(s), 0 route(s), TLS >= 1.3, PQC: X25519MLKEM768 enabled, 0 warning(s))\n";

const V0111_CLEAN_TEXT_DUMP_STDOUT: &str = r#"OK: 'miraserve.kdl' is valid (2 listener(s), 1 site(s), 0 route(s), TLS >= 1.3, PQC: X25519MLKEM768 enabled, 0 warning(s))
{
  "server": {
    "listeners": [
      {
        "addr": "127.0.0.1:8443",
        "protocols": [
          "h1"
        ],
        "redirect_https": false
      },
      {
        "addr": "127.0.0.1:8080",
        "protocols": [
          "h1"
        ],
        "redirect_https": true
      }
    ],
    "tls": {
      "min_version": "1.3",
      "pqc_hybrid": true,
      "key_isolation": "in-process",
      "ech": false,
      "ech_rotate_interval_ms": 3600000,
      "cert": "/etc/miraserve/cert.pem",
      "key": "/etc/miraserve/key.pem"
    },
    "sandbox": {
      "landlock": true,
      "seccomp": "strict"
    },
    "timeouts": {
      "tls_handshake_ms": 10000,
      "header_read_ms": 10000,
      "idle_keepalive_ms": 60000,
      "graceful_drain_ms": 30000,
      "body_idle_timeout_ms": 30000,
      "max_body_duration_ms": 3600000,
      "min_body_rate_bps": 1024,
      "upstream_connect_ms": 10000,
      "upstream_response_ms": 60000,
      "upstream_body_idle_ms": 60000,
      "response_write_idle_ms": 30000,
      "min_response_rate_bps": 1024
    },
    "limits": {
      "max_header_bytes": 16384,
      "max_body_bytes": 10485760,
      "max_concurrent_streams": 128,
      "max_h2_rst_stream_per_sec": 50,
      "max_connections": 16384,
      "max_connections_per_ip": 128,
      "ipv6_prefix_conn_multiplier": 4,
      "max_streamed_answers_per_ip": 8,
      "max_streamed_answers_per_backend": 4
    },
    "telemetry": {
      "metrics_path": "/metrics",
      "service_name": "miraserve",
      "redact_logs": true
    }
  },
  "sites": [
    {
      "hosts": [
        "redir.example.test"
      ],
      "security_headers": "strict",
      "root": "/srv/www",
      "routes": []
    }
  ]
}
"#;

const V0111_CLEAN_JSON_STDOUT: &str = r#"{
  "valid": true,
  "strict": false,
  "source": "miraserve.kdl",
  "summary": {
    "listeners": 2,
    "sites": 1,
    "routes": 0,
    "tls_min_version": "1.3",
    "pqc_hybrid": true,
    "warnings": 0,
    "errors": 0
  },
  "errors": [],
  "warnings": [],
  "deny_lists": []
}
"#;

const V0111_CLEAN_JSON_STRICT_STDOUT: &str = r#"{
  "valid": true,
  "strict": true,
  "source": "miraserve.kdl",
  "summary": {
    "listeners": 2,
    "sites": 1,
    "routes": 0,
    "tls_min_version": "1.3",
    "pqc_hybrid": true,
    "warnings": 0,
    "errors": 0
  },
  "errors": [],
  "warnings": [],
  "deny_lists": []
}
"#;

const V0111_CLEAN_JSON_DUMP_STDOUT: &str = r#"{
  "valid": true,
  "strict": false,
  "source": "miraserve.kdl",
  "summary": {
    "listeners": 2,
    "sites": 1,
    "routes": 0,
    "tls_min_version": "1.3",
    "pqc_hybrid": true,
    "warnings": 0,
    "errors": 0
  },
  "errors": [],
  "warnings": [],
  "deny_lists": [],
  "config": {
    "server": {
      "listeners": [
        {
          "addr": "127.0.0.1:8443",
          "protocols": [
            "h1"
          ],
          "redirect_https": false
        },
        {
          "addr": "127.0.0.1:8080",
          "protocols": [
            "h1"
          ],
          "redirect_https": true
        }
      ],
      "tls": {
        "min_version": "1.3",
        "pqc_hybrid": true,
        "key_isolation": "in-process",
        "ech": false,
        "ech_rotate_interval_ms": 3600000,
        "cert": "/etc/miraserve/cert.pem",
        "key": "/etc/miraserve/key.pem"
      },
      "sandbox": {
        "landlock": true,
        "seccomp": "strict"
      },
      "timeouts": {
        "tls_handshake_ms": 10000,
        "header_read_ms": 10000,
        "idle_keepalive_ms": 60000,
        "graceful_drain_ms": 30000,
        "body_idle_timeout_ms": 30000,
        "max_body_duration_ms": 3600000,
        "min_body_rate_bps": 1024,
        "upstream_connect_ms": 10000,
        "upstream_response_ms": 60000,
        "upstream_body_idle_ms": 60000,
        "response_write_idle_ms": 30000,
        "min_response_rate_bps": 1024
      },
      "limits": {
        "max_header_bytes": 16384,
        "max_body_bytes": 10485760,
        "max_concurrent_streams": 128,
        "max_h2_rst_stream_per_sec": 50,
        "max_connections": 16384,
        "max_connections_per_ip": 128,
        "ipv6_prefix_conn_multiplier": 4,
        "max_streamed_answers_per_ip": 8,
        "max_streamed_answers_per_backend": 4
      },
      "telemetry": {
        "metrics_path": "/metrics",
        "service_name": "miraserve",
        "redact_logs": true
      }
    },
    "sites": [
      {
        "hosts": [
          "redir.example.test"
        ],
        "security_headers": "strict",
        "root": "/srv/www",
        "routes": []
      }
    ]
  }
}
"#;

const V0111_INVALID_TEXT_STDERR: &str = "miraserve::E007\n\n  \u{00d7} 'log-tag' must be 1 to 64 printable ASCII bytes without spaces, double quotes, backslashes, or control characters\n    \u{256d}\u{2500}[miraserve.kdl:12:5]\n 11 \u{2502}     root \"/srv/www\"\n 12 \u{2502}     log-tag \"bad tag\"\n    \u{00b7}     \u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{252c}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\n    \u{00b7}             \u{2570}\u{2500}\u{2500} here\n 13 \u{2502} }\n    \u{2570}\u{2500}\u{2500}\u{2500}\u{2500}\n  help: use 1 to 64 printable ASCII characters without spaces, double quotes, backslashes, or control characters (for example a UUID)\n\nFAILED: 'miraserve.kdl' has 1 error(s) and 0 warning(s)\n";

const V0111_INVALID_JSON_STDOUT: &str = r#"{
  "valid": false,
  "strict": false,
  "source": "miraserve.kdl",
  "errors": [
    {
      "code": "E007",
      "severity": "error",
      "message": "'log-tag' must be 1 to 64 printable ASCII bytes without spaces, double quotes, backslashes, or control characters",
      "path": "site[0].log-tag",
      "help": "use 1 to 64 printable ASCII characters without spaces, double quotes, backslashes, or control characters (for example a UUID)",
      "location": {
        "line": 12,
        "column": 5,
        "offset": 272,
        "length": 17
      }
    }
  ],
  "warnings": []
}
"#;

const V0111_INVALID_JSON_STRICT_STDOUT: &str = r#"{
  "valid": false,
  "strict": true,
  "source": "miraserve.kdl",
  "errors": [
    {
      "code": "E007",
      "severity": "error",
      "message": "'log-tag' must be 1 to 64 printable ASCII bytes without spaces, double quotes, backslashes, or control characters",
      "path": "site[0].log-tag",
      "help": "use 1 to 64 printable ASCII characters without spaces, double quotes, backslashes, or control characters (for example a UUID)",
      "location": {
        "line": 12,
        "column": 5,
        "offset": 272,
        "length": 17
      }
    }
  ],
  "warnings": []
}
"#;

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
            "miraserve-cli-redirlog-{tag}-{}-{}-{nanos}",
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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn format_stderr_detail(stderr_bytes: &[u8], read_res: Result<(), &std::io::Error>) -> String {
    match read_res {
        Ok(()) => format!("stderr:\n{}", String::from_utf8_lossy(stderr_bytes)),
        Err(err) => format!(
            "stderr read error: {err}\npartial stderr:\n{}",
            String::from_utf8_lossy(stderr_bytes)
        ),
    }
}

/// Delivers the shutdown signal while `child_guard` still owns the child, checks the signal
/// result, and polls `try_wait` up to `timeout` (killing the child and failing the test if the
/// deadline expires).
fn stop_child_and_collect_stderr(
    child_guard: &mut ChildGuard,
    timeout: Duration,
) -> Result<String, Box<dyn std::error::Error>> {
    let child = child_guard
        .0
        .as_mut()
        .ok_or("missing miraserve child handle")?;

    if let Some(status) = child.try_wait()? {
        let mut stderr_buf = Vec::new();
        let read_res = match child.stderr.take() {
            Some(mut pipe) => pipe.read_to_end(&mut stderr_buf).map(|_| ()),
            None => Ok(()),
        };
        child_guard.0 = None;
        let stderr_detail = format_stderr_detail(&stderr_buf, read_res.as_ref().copied());
        return Err(format!(
            "miraserve child exited prematurely with {status} before shutdown signal\n{stderr_detail}"
        )
        .into());
    }

    #[cfg(unix)]
    {
        let pid_u32 = child.id();
        let raw_pid = i32::try_from(pid_u32)
            .map_err(|e| format!("child PID {pid_u32} out of i32 range: {e}"))?;
        let pid = rustix::process::Pid::from_raw(raw_pid)
            .ok_or_else(|| format!("invalid child PID {pid_u32}"))?;
        rustix::process::kill_process(pid, rustix::process::Signal::TERM)
            .map_err(|e| format!("failed to deliver SIGTERM to child PID {pid_u32}: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::thread::sleep(Duration::from_millis(250));
        child
            .kill()
            .map_err(|e| format!("failed to terminate child PID {}: {e}", child.id()))?;
    }

    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or("missing piped stderr handle on miraserve child")?;
    let stderr_thread = std::thread::spawn(move || -> (Vec<u8>, std::io::Result<usize>) {
        let mut buf = Vec::new();
        let read_result = stderr_pipe.read_to_end(&mut buf);
        (buf, read_result)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        let poll = child_guard
            .0
            .as_mut()
            .ok_or("missing miraserve child handle")?
            .try_wait()?;
        if let Some(status) = poll {
            child_guard.0 = None;
            break status;
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(mut child) = child_guard.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let stderr_detail = match stderr_thread.join() {
                Ok((stderr_bytes, read_res)) => {
                    format_stderr_detail(&stderr_bytes, read_res.as_ref().map(|_| ()))
                }
                Err(_) => "stderr reader thread panicked".to_owned(),
            };
            return Err(format!(
                "miraserve child did not exit within {timeout:?} after shutdown signal; killed child\n{stderr_detail}"
            )
            .into());
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(20)),
        );
    };

    let (stderr_bytes, stderr_read_result) = stderr_thread
        .join()
        .map_err(|_| "stderr reader thread panicked")?;
    let stderr_text = String::from_utf8_lossy(&stderr_bytes).into_owned();
    stderr_read_result.map_err(|err| {
        format!(
            "failed to read miraserve child stderr (exit status={status}): {err}\npartial stderr:\n{stderr_text}"
        )
    })?;
    #[cfg(unix)]
    assert!(
        status.success(),
        "expected clean SIGTERM exit (status={status}), stderr: {stderr_text}"
    );
    #[cfg(not(unix))]
    let _ = status;
    Ok(stderr_text)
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

fn run_check_in_dir(dir: &Path, args: &[&str], filename: &str) -> Result<Output, std::io::Error> {
    Command::new(miraserve_bin())
        .current_dir(dir)
        .arg("check")
        .args(args)
        .arg(filename)
        .output()
}

fn run_check(args: &[&str], cfg_path: &Path) -> Result<Output, std::io::Error> {
    Command::new(miraserve_bin())
        .arg("check")
        .args(args)
        .arg(cfg_path)
        .output()
}

fn render_cfg(
    cert: &Path,
    key: &Path,
    www: &Path,
    redirect_line: &str,
    log_redirects_line: &str,
    extra_site_line: &str,
) -> String {
    format!(
        r#"server {{
    listen "127.0.0.1:8443" protocols="h1"
    {redirect_line}
    {log_redirects_line}
    tls {{
        cert "{cert}"
        key "{key}"
    }}
}}
site "redir.example.test" {{
    root "{www}"
    {extra_site_line}
}}
"#,
        cert = kdl_path(cert),
        key = kdl_path(key),
        www = kdl_path(www),
    )
}

#[allow(clippy::too_many_lines)]
#[test]
fn explicit_false_and_omitted_match_fixed_v0111_cli_outputs_across_modes() -> TestResult {
    let tmp = TempDir::new("explicit-false-parity")?;
    let cfg_path = tmp.path.join("miraserve.kdl");

    assert_eq!(CLEAN_OMITTED_KDL.len(), CLEAN_FALSE_KDL.len());
    assert_eq!(INVALID_OMITTED_KDL.len(), INVALID_FALSE_KDL.len());

    let clean_cases: &[(&str, &[&str], i32, &str, &str)] = &[
        ("text", &[], 0, V0111_CLEAN_TEXT_STDOUT, ""),
        ("text strict", &["--strict"], 0, V0111_CLEAN_TEXT_STDOUT, ""),
        ("quiet", &["--quiet"], 0, "", ""),
        (
            "text dump",
            &["--dump-normalized"],
            0,
            V0111_CLEAN_TEXT_DUMP_STDOUT,
            "",
        ),
        (
            "json",
            &["--format", "json"],
            0,
            V0111_CLEAN_JSON_STDOUT,
            "",
        ),
        (
            "json strict",
            &["--format", "json", "--strict"],
            0,
            V0111_CLEAN_JSON_STRICT_STDOUT,
            "",
        ),
        (
            "json dump",
            &["--format", "json", "--dump-normalized"],
            0,
            V0111_CLEAN_JSON_DUMP_STDOUT,
            "",
        ),
    ];

    for (variant, kdl) in [
        ("omitted", CLEAN_OMITTED_KDL),
        ("explicit #false", CLEAN_FALSE_KDL),
    ] {
        fs::write(&cfg_path, kdl)?;
        for &(mode, args, expected_code, expected_stdout, expected_stderr) in clean_cases {
            let actual = run_check_in_dir(&tmp.path, args, "miraserve.kdl")?;
            assert!(
                actual.status.success(),
                "{variant} {mode} must succeed; stderr: {}",
                String::from_utf8_lossy(&actual.stderr)
            );
            assert_eq!(
                actual.status.code(),
                Some(expected_code),
                "exit code mismatch for {variant} {mode}"
            );
            assert_eq!(
                actual.stdout,
                expected_stdout.as_bytes(),
                "stdout mismatch vs fixed v0.1.11 for {variant} {mode}"
            );
            assert_eq!(
                actual.stderr,
                expected_stderr.as_bytes(),
                "stderr mismatch vs fixed v0.1.11 for {variant} {mode}"
            );
            if mode == "text dump" {
                let text = std::str::from_utf8(&actual.stdout)?;
                assert!(
                    !text.contains("log_redirects"),
                    "{variant} text dump must omit log_redirects: {text}"
                );
                let json_start = text.find('{').ok_or("missing JSON object in text dump")?;
                let val: serde_json::Value =
                    serde_json::from_str(text.get(json_start..).ok_or("bad slice")?)?;
                assert!(
                    val.pointer("/server/log_redirects").is_none(),
                    "{variant} text dump must omit /server/log_redirects"
                );
            } else if mode == "json dump" {
                let text = std::str::from_utf8(&actual.stdout)?;
                assert!(
                    !text.contains("log_redirects"),
                    "{variant} json dump must omit log_redirects: {text}"
                );
                let val: serde_json::Value = serde_json::from_str(text)?;
                assert!(
                    val.pointer("/config/server/log_redirects").is_none(),
                    "{variant} json dump must omit /config/server/log_redirects"
                );
            }
        }
    }

    let invalid_cases: &[(&str, &[&str], i32, &str, &str)] = &[
        ("text", &[], 1, "", V0111_INVALID_TEXT_STDERR),
        (
            "text strict",
            &["--strict"],
            1,
            "",
            V0111_INVALID_TEXT_STDERR,
        ),
        (
            "json",
            &["--format", "json"],
            1,
            V0111_INVALID_JSON_STDOUT,
            "",
        ),
        (
            "json strict",
            &["--format", "json", "--strict"],
            1,
            V0111_INVALID_JSON_STRICT_STDOUT,
            "",
        ),
    ];

    for (variant, kdl) in [
        ("invalid omitted", INVALID_OMITTED_KDL),
        ("invalid explicit #false", INVALID_FALSE_KDL),
    ] {
        fs::write(&cfg_path, kdl)?;
        for &(mode, args, expected_code, expected_stdout, expected_stderr) in invalid_cases {
            let actual = run_check_in_dir(&tmp.path, args, "miraserve.kdl")?;
            assert!(
                !actual.status.success(),
                "{variant} {mode} must fail for invalid log-tag"
            );
            assert_eq!(
                actual.status.code(),
                Some(expected_code),
                "exit code mismatch for {variant} {mode}"
            );
            assert_eq!(
                actual.stdout,
                expected_stdout.as_bytes(),
                "stdout mismatch vs fixed v0.1.11 for {variant} {mode}"
            );
            assert_eq!(
                actual.stderr,
                expected_stderr.as_bytes(),
                "stderr mismatch vs fixed v0.1.11 for {variant} {mode}"
            );
            if mode.starts_with("json") {
                let val: serde_json::Value = serde_json::from_slice(&actual.stdout)?;
                assert_eq!(
                    val.pointer("/errors/0/code"),
                    Some(&serde_json::json!("E007"))
                );
                assert_eq!(
                    val.pointer("/errors/0/path"),
                    Some(&serde_json::json!("site[0].log-tag"))
                );
                assert_eq!(
                    val.pointer("/errors/0/location/line"),
                    Some(&serde_json::json!(12))
                );
                assert_eq!(
                    val.pointer("/errors/0/location/column"),
                    Some(&serde_json::json!(5))
                );
                assert_eq!(
                    val.pointer("/errors/0/location/offset"),
                    Some(&serde_json::json!(272))
                );
                assert_eq!(
                    val.pointer("/errors/0/location/length"),
                    Some(&serde_json::json!(17))
                );
            } else {
                let stderr_text = std::str::from_utf8(&actual.stderr)?;
                assert!(
                    stderr_text.contains("miraserve::E007")
                        && stderr_text.contains("[miraserve.kdl:12:5]"),
                    "{variant} {mode} must report E007 at miraserve.kdl:12:5: {stderr_text}"
                );
            }
        }
    }

    Ok(())
}

#[test]
fn log_redirects_true_dump_normalized_and_version_token() -> TestResult {
    let tmp = TempDir::new("true-dump")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    let (cert, key) = generate_dev_cert(&tmp.path, "redir.example.test")?;
    let cfg_path = tmp.path.join("miraserve.kdl");

    // `log-redirects #true` with NO redirect listener still passes `--strict` with 0 warnings.
    let true_kdl = render_cfg(&cert, &key, &www, "", "log-redirects #true", "");
    fs::write(&cfg_path, &true_kdl)?;

    let text_dump = run_check(&["--strict", "--dump-normalized"], &cfg_path)?;
    assert!(
        text_dump.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&text_dump.stderr)
    );
    let text_stdout = String::from_utf8(text_dump.stdout)?;
    assert!(text_stdout.contains("is valid"), "stdout: {text_stdout}");
    assert!(
        text_stdout.contains("0 warning(s)"),
        "expected 0 warnings without redirect listener: {text_stdout}"
    );
    let json_start = text_stdout.find('{').ok_or("missing JSON in text dump")?;
    let json_slice = text_stdout
        .get(json_start..)
        .ok_or("invalid JSON slice offset")?;
    let text_val: serde_json::Value = serde_json::from_str(json_slice)?;
    assert_eq!(
        text_val.pointer("/server/log_redirects"),
        Some(&serde_json::Value::Bool(true))
    );

    let json_dump = run_check(
        &["--strict", "--format", "json", "--dump-normalized"],
        &cfg_path,
    )?;
    assert!(
        json_dump.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_dump.stderr)
    );
    let json_val: serde_json::Value = serde_json::from_slice(&json_dump.stdout)?;
    assert_eq!(
        json_val.pointer("/config/server/log_redirects"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        json_val
            .pointer("/warnings")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // Exact capability token ordering in `miraserve version`.
    let ver = Command::new(miraserve_bin()).arg("version").output()?;
    assert!(ver.status.success());
    let ver_stdout = String::from_utf8(ver.stdout)?;
    assert!(
        ver_stdout.lines().any(|l| {
            l == "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
        }),
        "unexpected version output: {ver_stdout}"
    );

    Ok(())
}

fn reserve_two_ports() -> Result<(u16, u16), std::io::Error> {
    let s1 = TcpListener::bind("127.0.0.1:0")?;
    let s2 = TcpListener::bind("127.0.0.1:0")?;
    Ok((s1.local_addr()?.port(), s2.local_addr()?.port()))
}

fn raw_http_exchange(port: u16, req: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(req)?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf)?;
    Ok(String::from_utf8(buf)?)
}

/// Runs the real `miraserve run --access-log <file>` binary and verifies the raw bytes written to
/// the direct access-log file contain strictly one newline-terminated record per logged request
/// (no blank lines, no missing trailing newline, silent 400 omitted, and no duplicate access lines
/// on runtime stderr).
#[allow(clippy::too_many_lines)]
#[test]
fn direct_access_log_file_writes_one_newline_terminated_record_per_request() -> TestResult {
    let tmp = TempDir::new("cli-access-log")?;
    let root = tmp.path.join("www");
    let logs = tmp.path.join("logs");
    fs::create_dir_all(&root)?;
    fs::create_dir_all(&logs)?;
    fs::write(root.join("ok.txt"), b"hello-serve")?;
    let access_log = logs.join("access.log");
    let cfg_path = tmp.path.join("miraserve.kdl");

    let mut started: Option<(ChildGuard, u16)> = None;
    for _ in 0..8 {
        let (tls_port, http_port) = reserve_two_ports()?;
        let kdl = format!(
            r#"server {{
    listen "127.0.0.1:{tls_port}" protocols="h1"
    listen "127.0.0.1:{http_port}" redirect-https=#true
    log-redirects #true
    limits {{
        trusted-proxies "127.0.0.1/32"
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
        fs::write(&cfg_path, &kdl)?;
        let _ = fs::remove_file(&access_log);
        let child = Command::new(miraserve_bin())
            .args(["run", "--dev-tls", "--no-sandbox", "--access-log"])
            .arg(&access_log)
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut guard = ChildGuard(Some(child));

        let mut ready = false;
        for _ in 0..60 {
            if let Some(c) = guard.0.as_mut()
                && c.try_wait()?.is_some()
            {
                break;
            }
            if TcpStream::connect(("127.0.0.1", http_port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if ready {
            started = Some((guard, http_port));
            break;
        }
    }

    let (mut child_guard, http_port) =
        started.ok_or("failed to start miraserve for --access-log test")?;

    // Send 4 logged requests (tagged 308, untagged 308, unknown 421, serve 200) and 1 silent
    // hostless HTTP/1.0 400 request.
    let resp_tagged = raw_http_exchange(
        http_port,
        b"GET /docs?token=secret&q=1 HTTP/1.1\r\nHost: TAGGED.EXAMPLE.TEST:80\r\nUser-Agent: curl/8.5.0\r\nX-Forwarded-For: 198.51.100.9\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        resp_tagged.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"),
        "unexpected tagged response: {resp_tagged}"
    );

    let resp_untagged = raw_http_exchange(
        http_port,
        b"GET /docs?token=secret&q=1 HTTP/1.1\r\nHost: untagged.example.test\r\nUser-Agent: curl/8.5.0\r\nX-Forwarded-For: 198.51.100.9\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        resp_untagged.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"),
        "unexpected untagged response: {resp_untagged}"
    );

    let resp_421 = raw_http_exchange(
        http_port,
        b"GET /probe HTTP/1.1\r\nHost: UNKNOWN.EXAMPLE.TEST:80\r\nUser-Agent: curl/8.5.0\r\nX-Forwarded-For: 198.51.100.9\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        resp_421.starts_with("HTTP/1.1 421 Misdirected Request\r\n"),
        "unexpected 421 response: {resp_421}"
    );
    let body_421_len = resp_421
        .split_once("\r\n\r\n")
        .ok_or("missing header/body separator in 421 response")?
        .1
        .len();
    assert!(body_421_len > 0);

    let resp_400 = raw_http_exchange(http_port, b"GET /no-host HTTP/1.0\r\n\r\n")?;
    assert!(
        resp_400.starts_with("HTTP/1.0 400 Bad Request\r\n"),
        "unexpected 400 response: {resp_400}"
    );

    let resp_serve = raw_http_exchange(
        http_port,
        b"GET /ok.txt HTTP/1.1\r\nHost: serve.example.test\r\nUser-Agent: curl/8.5.0\r\nX-Forwarded-For: 198.51.100.9\r\nConnection: close\r\n\r\n",
    )?;
    assert!(
        resp_serve.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected serve response: {resp_serve}"
    );

    // Wait for the periodic access-log flusher (100 ms interval) to write all 4 lines, then
    // terminate cleanly so `final_access_log_flush()` drains any remaining buffer.
    for _ in 0..40 {
        let content = fs::read(&access_log).unwrap_or_default();
        if content.split(|&b| b == b'\n').count() >= 5 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let stderr_text = stop_child_and_collect_stderr(&mut child_guard, Duration::from_secs(10))?;

    let raw = fs::read(&access_log)?;
    assert!(
        raw.ends_with(b"\n"),
        "access-log file must end with a trailing newline: {:?}",
        String::from_utf8_lossy(&raw)
    );
    assert!(
        !raw.starts_with(b"\n") && !raw.windows(2).any(|w| w == b"\n\n"),
        "access-log file must not contain blank lines: {:?}",
        String::from_utf8_lossy(&raw)
    );
    let text = String::from_utf8(raw)?;
    let split: Vec<&str> = text.split('\n').collect();
    assert_eq!(split.last(), Some(&""));
    let lines = split
        .get(..split.len().saturating_sub(1))
        .ok_or("unexpected empty split")?;
    assert_eq!(
        lines.len(),
        4,
        "expected strictly 4 newline-terminated records (1 per logged request, 0 for silent 400): {lines:?}"
    );
    for line in lines {
        assert!(
            !line.is_empty() && !line.contains('\r'),
            "unexpected line formatting in --access-log file: {line:?}"
        );
    }

    let l0 = lines.first().copied().ok_or("missing line 0")?;
    let l1 = lines.get(1).copied().ok_or("missing line 1")?;
    let l2 = lines.get(2).copied().ok_or("missing line 2")?;
    let l3 = lines.get(3).copied().ok_or("missing line 3")?;

    assert!(
        l0.contains(" host=\"tagged.example.test\" method=\"GET\" target=\"/docs?token=[REDACTED]&q=1\" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true ")
            && l0.contains(" client_ip=198.51.100.9 peer_ip=127.0.0.1 ")
            && !l0.contains(" deny=")
            && l0.ends_with(" redacted=true scheme=\"http\" log_tag=\"acct-42\""),
        "unexpected tagged 308 line: {l0}"
    );
    assert!(
        l1.contains(" host=\"untagged.example.test\" method=\"GET\" target=\"/docs?token=[REDACTED]&q=1\" status=308 bytes_sent=0 body_complete=true transport_delivery=\"confirmed\" completed=true ")
            && l1.contains(" client_ip=198.51.100.9 peer_ip=127.0.0.1 ")
            && !l1.contains(" deny=")
            && l1.ends_with(" redacted=true scheme=\"http\""),
        "unexpected untagged 308 line: {l1}"
    );
    assert!(
        l2.contains(&format!(
            " host=\"unknown.example.test\" method=\"GET\" target=\"/probe\" status=421 bytes_sent={body_421_len} body_complete=true transport_delivery=\"confirmed\" completed=true "
        )) && l2.contains(" client_ip=198.51.100.9 peer_ip=127.0.0.1 ")
            && !l2.contains(" deny=")
            && l2.ends_with(" redacted=true scheme=\"http\""),
        "unexpected unknown 421 line: {l2}"
    );
    assert!(
        l3.contains(" host=\"serve.example.test\" method=\"GET\" target=\"/ok.txt\" status=200 bytes_sent=11 body_complete=true transport_delivery=\"confirmed\" completed=true ")
            && l3.contains(" client_ip=198.51.100.9 peer_ip=127.0.0.1 ")
            && !l3.contains(" deny=")
            && l3.ends_with(" redacted=true scheme=\"http\" log_tag=\"serve-42\""),
        "unexpected serve 200 line: {l3}"
    );
    assert!(
        !stderr_text.contains("http request completed")
            && !stderr_text.contains("http request interrupted"),
        "direct --access-log mode must not duplicate access records to runtime stderr:\n{stderr_text}"
    );

    Ok(())
}
