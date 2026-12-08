//! CLI tests for deny-list `miraserve check`, `miraserve check --fs`, `W036`, JSON `deny_lists`,
//! output modes (`--quiet`, `--writable-set`, `--strict`, `--allow-warning W036`,
//! `--dump-normalized`), byte-exact fixtures (A10), and reload preflight parity (A7).

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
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

struct TestWorkspace {
    dir: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    site_root: PathBuf,
}

impl TestWorkspace {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let dir = base.join(format!("ms-dl-cli-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        set_mode(&dir, 0o750)?;

        let certs = dir.join("certs");
        let site_root = dir.join("www");
        let lists = dir.join("lists");
        for d in [&certs, &site_root, &lists] {
            fs::create_dir_all(d)?;
            #[cfg(unix)]
            set_mode(d, 0o750)?;
        }
        fs::write(site_root.join("index.html"), b"ok\n")?;
        #[cfg(unix)]
        set_mode(&site_root.join("index.html"), 0o640)?;

        let cert = certs.join("server.crt");
        let key = certs.join("server.key");
        let out = Command::new(bin())
            .args(["cert", "generate-dev", "--hosts", "a.test,b.test", "--cert"])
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

        Ok(Self {
            dir,
            cert,
            key,
            site_root,
        })
    }

    fn lists_dir(&self) -> PathBuf {
        self.dir.join("lists")
    }

    fn write_list(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, std::io::Error> {
        let p = self.lists_dir().join(name);
        fs::write(&p, bytes)?;
        #[cfg(unix)]
        set_mode(&p, 0o640)?;
        Ok(p)
    }

    fn write_kdl(&self, name: &str, kdl: &str) -> Result<PathBuf, std::io::Error> {
        let p = self.dir.join(name);
        fs::write(&p, kdl)?;
        #[cfg(unix)]
        set_mode(&p, 0o640)?;
        Ok(p)
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = set_mode(&self.dir, 0o750);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn run_miraserve(
    args: &[&str],
) -> Result<(Option<i32>, String, String), Box<dyn std::error::Error>> {
    let out = Command::new(bin()).args(args).output()?;
    Ok((
        out.status.code(),
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?,
    ))
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_counts_json_refs_quiet_writable_set_and_byte_exact_success_line() -> TestResult {
    let ws = TestWorkspace::new("counts")?;
    let exempt = ws.write_list("exempt.txt", b"127.0.0.1\n::1\n")?;
    let srv_shared = ws.write_list(
        "shared.txt",
        b"# server feed\n192.0.2.1\n192.0.2.2\n192.0.2.1 # dup counted before merge\n",
    )?;
    let site_only = ws.write_list("site.txt", b"198.51.100.0/24\n")?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
    deny-list-exempt "{}"
    deny-list "{}" label="feed-a"
}}
site "a.test" {{
    root "{}"
    deny-list "{}" label="site-shared"
    deny-list "{}" label="site-local"
    rewrite {{
        rule "^/blocked$" deny=403 label="block-path"
    }}
}}
"#,
        kdl_path(&ws.cert),
        kdl_path(&ws.key),
        kdl_path(&exempt),
        kdl_path(&srv_shared),
        kdl_path(&ws.site_root),
        kdl_path(&srv_shared),
        kdl_path(&site_only),
    );
    let cfg = ws.write_kdl("ok.kdl", &kdl)?;
    let cfg_s = cfg.to_str().ok_or("non-utf8 cfg path")?;

    // 1. Without `--fs`: no count lines in text, unchanged success line; JSON entries are null.
    let (code, stdout, stderr) = run_miraserve(&["check", cfg_s])?;
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(stderr, "");
    let expected_success_line = format!(
        "OK: '{cfg_s}' is valid (1 listener(s), 1 site(s), 0 route(s), TLS >= 1.3, PQC: X25519MLKEM768 enabled, 0 warning(s))\n"
    );
    assert_eq!(stdout, expected_success_line);

    let (code, json_no_fs, stderr) = run_miraserve(&["check", "--format", "json", cfg_s])?;
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let val_no_fs: serde_json::Value = serde_json::from_str(&json_no_fs)?;
    assert_eq!(
        val_no_fs.get("deny_lists"),
        Some(&serde_json::json!([
            {
                "ref": "server.deny_list_exempt",
                "scope": "exempt",
                "site_index": null,
                "site": null,
                "label": null,
                "path": exempt.display().to_string(),
                "entries": null
            },
            {
                "ref": "server.deny_lists[0]",
                "scope": "server",
                "site_index": null,
                "site": null,
                "label": "feed-a",
                "path": srv_shared.display().to_string(),
                "entries": null
            },
            {
                "ref": "sites[0].deny_lists[0]",
                "scope": "site",
                "site_index": 0,
                "site": "a.test",
                "label": "site-shared",
                "path": srv_shared.display().to_string(),
                "entries": null
            },
            {
                "ref": "sites[0].deny_lists[1]",
                "scope": "site",
                "site_index": 0,
                "site": "a.test",
                "label": "site-local",
                "path": site_only.display().to_string(),
                "entries": null
            }
        ]))
    );

    // 2. With `--fs`: count lines in §6.3 order BEFORE byte-exact unchanged success line.
    let (code, stdout_fs, stderr_fs) = run_miraserve(&["check", "--fs", cfg_s])?;
    assert_eq!(code, Some(0), "stderr: {stderr_fs}");
    assert_eq!(stderr_fs, "");
    let expected_fs_stdout = format!(
        "deny-list-exempt: 2 entries ({})\ndeny-list \"feed-a\": 3 entries ({})\ndeny-list \"site-shared\": 3 entries ({})\ndeny-list \"site-local\": 1 entries ({})\n{expected_success_line}",
        exempt.display(),
        srv_shared.display(),
        srv_shared.display(),
        site_only.display(),
    );
    assert_eq!(stdout_fs, expected_fs_stdout);

    // 3. With `--fs --format json`: exact `deny_lists` counts and `--dump-normalized` fields.
    let (code, json_fs, _) = run_miraserve(&[
        "check",
        "--fs",
        "--format",
        "json",
        "--dump-normalized",
        cfg_s,
    ])?;
    assert_eq!(code, Some(0));
    let val_fs: serde_json::Value = serde_json::from_str(&json_fs)?;
    assert_eq!(
        val_fs.get("deny_lists"),
        Some(&serde_json::json!([
            {
                "ref": "server.deny_list_exempt",
                "scope": "exempt",
                "site_index": null,
                "site": null,
                "label": null,
                "path": exempt.display().to_string(),
                "entries": 2
            },
            {
                "ref": "server.deny_lists[0]",
                "scope": "server",
                "site_index": null,
                "site": null,
                "label": "feed-a",
                "path": srv_shared.display().to_string(),
                "entries": 3
            },
            {
                "ref": "sites[0].deny_lists[0]",
                "scope": "site",
                "site_index": 0,
                "site": "a.test",
                "label": "site-shared",
                "path": srv_shared.display().to_string(),
                "entries": 3
            },
            {
                "ref": "sites[0].deny_lists[1]",
                "scope": "site",
                "site_index": 0,
                "site": "a.test",
                "label": "site-local",
                "path": site_only.display().to_string(),
                "entries": 1
            }
        ]))
    );
    assert_eq!(
        val_fs.pointer("/config/server/deny_list_exempt"),
        Some(&serde_json::json!(exempt.display().to_string()))
    );
    assert_eq!(
        val_fs.pointer("/config/sites/0/rewrites/0/label"),
        Some(&serde_json::json!("block-path"))
    );

    // 4. `--quiet` suppresses count lines and success line.
    let (code, stdout_q, stderr_q) = run_miraserve(&["check", "--fs", "--quiet", cfg_s])?;
    assert_eq!(code, Some(0));
    assert_eq!(stdout_q, "");
    assert_eq!(stderr_q, "");

    // 5. `--writable-set` emits NO count lines on stdout.
    let (code, writable_out, _) = run_miraserve(&["check", "--fs", "--writable-set", cfg_s])?;
    assert_eq!(code, Some(0));
    assert!(
        !writable_out.contains("deny-list"),
        "writable-set stdout must not include deny-list count lines: {writable_out}"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_fs_errors_w036_no_count_lines_on_failure_and_reload_preflight_parity() -> TestResult {
    let ws = TestWorkspace::new("errors")?;
    let ok_file = ws.write_list("ok.txt", b"192.0.2.1\n")?;
    let bad_file = ws.write_list("bad.txt", b"192.0.2.1\nSECRET_CONTENT_DO_NOT_QUOTE\n")?;
    let unread_file = ws.write_list("unread.txt", b"203.0.113.1\n")?;

    // 1. Config load error -> JSON has NO `deny_lists` key (A10).
    let bad_cfg = ws.write_kdl(
        "bad_cfg.kdl",
        "server {\n  listen \"127.0.0.1:8443\"\n  deny-list \"relative.txt\" label=\"rel\"\n}\n",
    )?;
    let (code, json_bad_cfg, _) =
        run_miraserve(&["check", "--format", "json", bad_cfg.to_str().ok_or("utf8")?])?;
    assert_eq!(code, Some(1));
    let val_bad_cfg: serde_json::Value = serde_json::from_str(&json_bad_cfg)?;
    assert!(
        val_bad_cfg.get("deny_lists").is_none(),
        "failed config load JSON must omit deny_lists key: {json_bad_cfg}"
    );
    assert_eq!(
        val_bad_cfg.pointer("/errors/0/code"),
        Some(&serde_json::json!("E313"))
    );

    // 2. `--fs` failure on second file: every reference to a path key read completely before the
    //    error (including a later site reference to `ok_file`, finding #23) keeps its count `[2, null, 2, null]`,
    //    error message never quotes file content, and failed text check prints NO count lines!
    let ok_two = ws.write_list("ok_two.txt", b"192.0.2.1\n192.0.2.2\n")?;
    let kdl_fail = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
    deny-list "{}" label="first-ok"
    deny-list "{}" label="second-bad"
}}
site "a.test" {{
    root "{}"
    deny-list "{}" label="third-shared-ok"
    deny-list "{}" label="fourth-unread"
}}
"#,
        kdl_path(&ws.cert),
        kdl_path(&ws.key),
        kdl_path(&ok_two),
        kdl_path(&bad_file),
        kdl_path(&ws.site_root),
        kdl_path(&ok_two),
        kdl_path(&unread_file),
    );
    let _ = &ok_file;
    let fail_cfg = ws.write_kdl("fail.kdl", &kdl_fail)?;
    let fail_cfg_s = fail_cfg.to_str().ok_or("utf8")?;

    let (code, stdout_fail, stderr_fail) = run_miraserve(&["check", "--fs", fail_cfg_s])?;
    assert_eq!(code, Some(1));
    assert_eq!(
        stdout_fail, "",
        "failed text check must print no count lines"
    );
    assert!(
        stderr_fail.contains("error[E318]:"),
        "stderr: {stderr_fail}"
    );
    assert!(stderr_fail.contains("second-bad"), "stderr: {stderr_fail}");
    assert!(
        !stderr_fail.contains("SECRET_CONTENT_DO_NOT_QUOTE"),
        "error text must never quote file content: {stderr_fail}"
    );

    let (code, json_fail, _) = run_miraserve(&["check", "--fs", "--format", "json", fail_cfg_s])?;
    assert_eq!(code, Some(1));
    let val_fail: serde_json::Value = serde_json::from_str(&json_fail)?;
    assert_eq!(val_fail.get("valid"), Some(&serde_json::json!(false)));
    assert_eq!(
        val_fail.pointer("/errors/0/code"),
        Some(&serde_json::json!("E318"))
    );
    assert_eq!(
        val_fail.pointer("/errors/0/path"),
        Some(&serde_json::json!("server.deny_lists[1]"))
    );
    assert_eq!(
        val_fail.pointer("/errors/0/message"),
        Some(&serde_json::json!(format!(
            "deny-list \"second-bad\" ({}) line 2: invalid IPv4 or IPv6 address literal",
            bad_file.display()
        )))
    );
    assert_eq!(
        val_fail.pointer("/deny_lists/0/entries"),
        Some(&serde_json::json!(2))
    );
    assert_eq!(
        val_fail.pointer("/deny_lists/1/entries"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(
        val_fail.pointer("/deny_lists/2/entries"),
        Some(&serde_json::json!(2)),
        "later reference to already-read file must report its count (finding #23): {json_fail}"
    );
    assert_eq!(
        val_fail.pointer("/deny_lists/3/entries"),
        Some(&serde_json::Value::Null)
    );

    // 3. W036 on short prefixes (`/0` and v4-mapped `/96`): strict fails, --allow-warning W036 passes,
    //    shared file warns once on first reference, and `reload --dry-run` does NOT emit W036 (A7)!
    let broad_file = ws.write_list("broad.txt", b"192.0.2.1\n::ffff:0.0.0.0/96\n0.0.0.0/0\n")?;
    let kdl_w036 = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
    deny-list "{}" label="broad-srv"
}}
site "a.test" {{
    root "{}"
    deny-list "{}" label="broad-site"
}}
"#,
        kdl_path(&ws.cert),
        kdl_path(&ws.key),
        kdl_path(&broad_file),
        kdl_path(&ws.site_root),
        kdl_path(&broad_file),
    );
    let w036_cfg = ws.write_kdl("w036.kdl", &kdl_w036)?;
    let w036_s = w036_cfg.to_str().ok_or("utf8")?;

    let (code, stdout_s, stderr_s) = run_miraserve(&["check", "--fs", "--strict", w036_s])?;
    assert_eq!(code, Some(1), "W036 must fail --strict");
    assert_eq!(
        stdout_s, "",
        "failed --strict check must print no count lines"
    );
    assert!(stderr_s.contains("warning[W036]:"), "stderr: {stderr_s}");
    assert!(stderr_s.contains("broad-srv"), "stderr: {stderr_s}");
    assert!(
        stderr_s.contains("line 2"),
        "first short prefix is line 2: {stderr_s}"
    );

    let (code, json_w, _) = run_miraserve(&[
        "check",
        "--fs",
        "--strict",
        "--allow-warning",
        "W036",
        "--format",
        "json",
        w036_s,
    ])?;
    assert_eq!(code, Some(0), "--allow-warning W036 must pass --strict");
    let val_w: serde_json::Value = serde_json::from_str(&json_w)?;
    assert_eq!(val_w.get("valid"), Some(&serde_json::json!(true)));
    let matching_w036: Vec<&serde_json::Value> = val_w
        .get("warnings")
        .and_then(serde_json::Value::as_array)
        .ok_or("warnings array")?
        .iter()
        .filter(|w| w.get("code") == Some(&serde_json::json!("W036")))
        .collect();
    assert_eq!(
        matching_w036.len(),
        1,
        "shared file must emit W036 once: {matching_w036:?}"
    );
    assert_eq!(
        matching_w036.first().and_then(|w| w.get("path")),
        Some(&serde_json::json!("server.deny_lists[0]"))
    );

    let (code, reload_dry_json, _) = run_miraserve(&[
        "reload",
        "--dry-run",
        "--format",
        "json",
        "--config",
        w036_s,
    ])?;
    assert_eq!(
        code,
        Some(0),
        "reload --dry-run must pass without W036: {reload_dry_json}"
    );
    let val_dry: serde_json::Value = serde_json::from_str(&reload_dry_json)?;
    assert!(
        val_dry
            .get("warnings")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|ws| !ws
                .iter()
                .any(|w| w.get("code") == Some(&serde_json::json!("W036")))),
        "reload preflight must never emit W036: {reload_dry_json}"
    );

    // 4. Tenant `owner-dir` site with broken deny list: MUST remain a hard error (never W026)
    //    in both `check --fs` and `reload --dry-run` (A7)!
    let tenant_owner = ws.dir.join("tenant_a");
    let tenant_root = tenant_owner.join("public_html");
    fs::create_dir_all(&tenant_root)?;
    #[cfg(unix)]
    {
        set_mode(&tenant_owner, 0o750)?;
        set_mode(&tenant_root, 0o750)?;
    }
    let kdl_tenant_bad = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
site "tenant.test" {{
    owner-dir "{}"
    root "{}"
    deny-list "{}" label="broken-tenant"
}}
"#,
        kdl_path(&ws.cert),
        kdl_path(&ws.key),
        kdl_path(&tenant_owner),
        kdl_path(&tenant_root),
        kdl_path(&bad_file),
    );
    let tenant_cfg = ws.write_kdl("tenant_bad.kdl", &kdl_tenant_bad)?;
    let tenant_s = tenant_cfg.to_str().ok_or("utf8")?;

    let (code, json_tb, _) = run_miraserve(&["check", "--fs", "--format", "json", tenant_s])?;
    assert_eq!(code, Some(1));
    let val_tb: serde_json::Value = serde_json::from_str(&json_tb)?;
    assert_eq!(
        val_tb.pointer("/errors/0/code"),
        Some(&serde_json::json!("E318"))
    );
    assert_eq!(
        val_tb.pointer("/errors/0/path"),
        Some(&serde_json::json!("sites[0].deny_lists[0]"))
    );
    assert!(
        val_tb
            .get("warnings")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|ws| !ws
                .iter()
                .any(|w| w.get("code") == Some(&serde_json::json!("W026")))),
        "deny-list errors must never downgrade to W026: {json_tb}"
    );

    let (code, reload_tb, _) = run_miraserve(&[
        "reload",
        "--dry-run",
        "--format",
        "json",
        "--config",
        tenant_s,
    ])?;
    assert_eq!(
        code,
        Some(1),
        "reload --dry-run must refuse tenant deny-list error: {reload_tb}"
    );
    let reload_tenant_val: serde_json::Value = serde_json::from_str(&reload_tb)?;
    assert_eq!(
        reload_tenant_val.get("outcome"),
        Some(&serde_json::json!("dry_run_refused"))
    );
    Ok(())
}
