//! CLI tests for 0.1.14 `site.allow-list`, `server.rate-limit`, `server.rate-limit-exempt`,
//! `server.rate-limit-mode`, `check --fs` text and JSON reporting, diagnostics (`E004`, `E005`,
//! `E204`, `E312`, `E313`, `E319`, `E322`), `--dump-normalized` omission when unconfigured, and
//! `miraserve version` capability words.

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

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

struct CliTempDir {
    dir: PathBuf,
    site_root: PathBuf,
    lists: PathBuf,
}

impl CliTempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        #[cfg(unix)]
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let dir = base.join(format!("ms-phaseb-cli-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        set_mode(&dir, 0o750)?;
        let site_root = dir.join("www");
        let lists = dir.join("lists");
        for d in [&site_root, &lists] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        fs::write(site_root.join("index.html"), b"ok\n")?;
        Ok(Self {
            dir,
            site_root,
            lists,
        })
    }

    fn write_list(&self, name: &str, body: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = self.lists.join(name);
        fs::write(&path, body)?;
        set_mode(&path, 0o640)?;
        Ok(path)
    }

    fn write_config(&self, name: &str, body: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = self.dir.join(name);
        fs::write(&path, body)?;
        Ok(path)
    }
}

impl Drop for CliTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn miraserve_bin() -> &'static str {
    env!("CARGO_BIN_EXE_miraserve")
}

#[test]
fn version_features_line_ends_with_exact_0114_words() -> TestResult {
    let out = Command::new(miraserve_bin()).arg("version").output()?;
    assert!(out.status.success(), "miraserve version failed");
    let stdout = String::from_utf8(out.stdout)?;
    let features = stdout
        .lines()
        .find(|line| line.starts_with("features:"))
        .ok_or("missing features: line in version output")?;
    assert!(
        features.ends_with(
            "security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
        ),
        "unexpected features line: {features}"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_fs_reports_allow_lists_and_rate_limit_exempt_text_and_json_and_omits_when_unconfigured()
-> TestResult {
    let ws = CliTempDir::new("check-fs")?;
    let allow_a = ws.write_list("cf.txt", "203.0.113.0/24\n198.51.100.1/32\n")?;
    let rl_exempt = ws.write_list("rl-exempt.txt", "192.0.2.1/32\n")?;

    // 1. Configured allow-list + rate-limit + rate-limit-exempt + rate-limit-mode.
    let cfg_path = ws.write_config(
        "configured.kdl",
        &format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit requests=1200 per="1m" burst=300 key="client-ip"
    rate-limit-exempt "{}"
    rate-limit-mode "detect"
}}
site "example.test" {{
    root "{}"
    allow-list "{}" label="cloudflare"
}}
"#,
            kdl_path(&rl_exempt),
            kdl_path(&ws.site_root),
            kdl_path(&allow_a),
        ),
    )?;

    // `check --fs` text output.
    let out_text = Command::new(miraserve_bin())
        .args(["check", "--fs"])
        .arg(&cfg_path)
        .output()?;
    assert!(
        out_text.status.success(),
        "check --fs failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_text.stdout),
        String::from_utf8_lossy(&out_text.stderr)
    );
    let stdout = String::from_utf8(out_text.stdout)?;
    assert!(
        stdout.contains(&format!(
            "rate-limit-exempt: 1 entries ({})",
            rl_exempt.display()
        )),
        "missing rate-limit-exempt line in check --fs output:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "allow-list \"cloudflare\": 2 entries ({})",
            allow_a.display()
        )),
        "missing allow-list line in check --fs output:\n{stdout}"
    );

    // `check --fs --format json` output.
    let out_json = Command::new(miraserve_bin())
        .args(["check", "--fs", "--format", "json"])
        .arg(&cfg_path)
        .output()?;
    assert!(out_json.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out_json.stdout)?;
    assert_eq!(json.get("valid"), Some(&serde_json::Value::Bool(true)));
    let rle = json
        .get("rate_limit_exempt")
        .ok_or("missing rate_limit_exempt in JSON report")?;
    assert_eq!(
        rle.get("ref").and_then(serde_json::Value::as_str),
        Some("server.rate_limit_exempt")
    );
    assert_eq!(
        rle.get("path").and_then(serde_json::Value::as_str),
        Some(rl_exempt.to_string_lossy().as_ref())
    );
    assert_eq!(
        rle.get("entries").and_then(serde_json::Value::as_u64),
        Some(1)
    );
    let allow_lists = json
        .get("allow_lists")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing allow_lists array in JSON report")?;
    assert_eq!(allow_lists.len(), 1);
    let al0 = allow_lists.first().ok_or("missing allow_lists[0]")?;
    assert_eq!(
        al0.get("ref").and_then(serde_json::Value::as_str),
        Some("sites[0].allow_lists[0]")
    );
    assert_eq!(
        al0.get("site_index").and_then(serde_json::Value::as_u64),
        Some(0)
    );
    assert_eq!(
        al0.get("site").and_then(serde_json::Value::as_str),
        Some("example.test")
    );
    assert_eq!(
        al0.get("label").and_then(serde_json::Value::as_str),
        Some("cloudflare")
    );
    assert_eq!(
        al0.get("path").and_then(serde_json::Value::as_str),
        Some(allow_a.to_string_lossy().as_ref())
    );
    assert_eq!(
        al0.get("entries").and_then(serde_json::Value::as_u64),
        Some(2)
    );

    // Without `--fs`, JSON entries are null.
    let out_no_fs = Command::new(miraserve_bin())
        .args(["check", "--format", "json"])
        .arg(&cfg_path)
        .output()?;
    assert!(out_no_fs.status.success());
    let json_no_fs: serde_json::Value = serde_json::from_slice(&out_no_fs.stdout)?;
    assert!(
        json_no_fs
            .get("rate_limit_exempt")
            .and_then(|v| v.get("entries"))
            .is_some_and(serde_json::Value::is_null)
    );
    assert!(
        json_no_fs
            .get("allow_lists")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.first())
            .and_then(|v| v.get("entries"))
            .is_some_and(serde_json::Value::is_null)
    );

    // 2. Unconfigured config: JSON report omits `allow_lists` and `rate_limit_exempt`, and
    //    `--dump-normalized` omits `rate_limit`, `rate_limit_exempt`, `rate_limit_mode`, and
    //    `allow_lists` so normalized output stays byte-identical to released behavior.
    let plain_path = ws.write_config(
        "plain.kdl",
        &format!(
            r#"
server {{
    listen "127.0.0.1:8443"
}}
site "plain.test" {{
    root "{}"
}}
"#,
            kdl_path(&ws.site_root),
        ),
    )?;
    let out_plain = Command::new(miraserve_bin())
        .args(["check", "--fs", "--format", "json", "--dump-normalized"])
        .arg(&plain_path)
        .output()?;
    assert!(out_plain.status.success());
    let json_plain: serde_json::Value = serde_json::from_slice(&out_plain.stdout)?;
    assert!(json_plain.get("allow_lists").is_none());
    assert!(json_plain.get("rate_limit_exempt").is_none());
    let norm_server = json_plain
        .get("config")
        .and_then(|c| c.get("server"))
        .ok_or("missing config.server")?;
    assert!(norm_server.get("rate_limit").is_none());
    assert!(norm_server.get("rate_limit_exempt").is_none());
    assert!(norm_server.get("rate_limit_mode").is_none());
    let norm_site = json_plain
        .get("config")
        .and_then(|c| c.get("sites"))
        .and_then(serde_json::Value::as_array)
        .and_then(|s| s.first())
        .ok_or("missing config.sites[0]")?;
    assert!(norm_site.get("allow_lists").is_none());
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_diagnostics_cover_e004_e005_e204_e312_e313_e319_and_e322() -> TestResult {
    let ws = CliTempDir::new("diags")?;
    let empty_list = ws.write_list("empty.txt", "# no entries\n")?;
    let ok_list = ws.write_list("ok.txt", "203.0.113.1/32\n")?;

    let run_check_codes =
        |name: &str, kdl: &str, fs_flag: bool| -> Result<Vec<String>, Box<dyn std::error::Error>> {
            let path = ws.write_config(name, kdl)?;
            let mut cmd = Command::new(miraserve_bin());
            cmd.arg("check");
            if fs_flag {
                cmd.arg("--fs");
            }
            cmd.args(["--format", "json"]).arg(&path);
            let out = cmd.output()?;
            assert!(!out.status.success(), "{name} was expected to fail");
            let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            let codes = json
                .get("errors")
                .and_then(serde_json::Value::as_array)
                .ok_or("missing errors array")?
                .iter()
                .filter_map(|e| {
                    e.get("code")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
                .collect();
            Ok(codes)
        };

    // E204: unsupported server.rate-limit key string.
    let codes = run_check_codes(
        "e204.kdl",
        r#"
server {
    listen "127.0.0.1:8443"
    rate-limit requests=100 per="1m" burst=20 key="agent-id"
}
"#,
        false,
    )?;
    assert!(
        codes.iter().any(|c| c == "E204"),
        "expected E204, got {codes:?}"
    );

    // E004: wrong argument type on rate-limit-mode.
    let codes = run_check_codes(
        "e004.kdl",
        r#"
server {
    listen "127.0.0.1:8443"
    rate-limit-mode 123
}
"#,
        false,
    )?;
    assert!(
        codes.iter().any(|c| c == "E004"),
        "expected E004, got {codes:?}"
    );

    // E005: duplicate server.rate-limit-mode.
    let codes = run_check_codes(
        "e005.kdl",
        r#"
server {
    listen "127.0.0.1:8443"
    rate-limit-mode "on"
    rate-limit-mode "detect"
}
"#,
        false,
    )?;
    assert!(
        codes.iter().any(|c| c == "E005"),
        "expected E005, got {codes:?}"
    );

    // E312: 5th allow-list on one site.
    let codes = run_check_codes(
        "e312.kdl",
        &format!(
            r#"
server {{ listen "127.0.0.1:8443" }}
site "s.test" {{
    root "{}"
    allow-list "/tmp/a1.txt" label="a1"
    allow-list "/tmp/a2.txt" label="a2"
    allow-list "/tmp/a3.txt" label="a3"
    allow-list "/tmp/a4.txt" label="a4"
    allow-list "/tmp/a5.txt" label="a5"
}}
"#,
            kdl_path(&ws.site_root),
        ),
        false,
    )?;
    assert!(
        codes.iter().any(|c| c == "E312"),
        "expected E312, got {codes:?}"
    );

    // E313: allow-list path equal to rate-limit-exempt path.
    let codes = run_check_codes(
        "e313.kdl",
        &format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    rate-limit-exempt "{}"
}}
site "s.test" {{
    root "{}"
    allow-list "{}" label="dup"
}}
"#,
            kdl_path(&ok_list),
            kdl_path(&ws.site_root),
            kdl_path(&ok_list),
        ),
        false,
    )?;
    assert!(
        codes.iter().any(|c| c == "E313"),
        "expected E313, got {codes:?}"
    );

    // E322: empty allow-list file on `check --fs`.
    let codes = run_check_codes(
        "e322.kdl",
        &format!(
            r#"
server {{ listen "127.0.0.1:8443" }}
site "s.test" {{
    root "{}"
    allow-list "{}" label="empty"
}}
"#,
            kdl_path(&ws.site_root),
            kdl_path(&empty_list),
        ),
        true,
    )?;
    assert!(
        codes.iter().any(|c| c == "E322"),
        "expected E322, got {codes:?}"
    );

    // E322 on hard-link reused set: empty file loaded as server deny-list, reused as allow-list.
    let empty_link = ws.lists.join("empty-hardlink.txt");
    fs::hard_link(&empty_list, &empty_link)?;
    let codes = run_check_codes(
        "e322-reused.kdl",
        &format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    deny-list "{}" label="empty-deny"
}}
site "s.test" {{
    root "{}"
    allow-list "{}" label="empty-allow"
}}
"#,
            kdl_path(&empty_list),
            kdl_path(&ws.site_root),
            kdl_path(&empty_link),
        ),
        true,
    )?;
    assert!(
        codes.iter().any(|c| c == "E322"),
        "expected E322 on reused set, got {codes:?}"
    );

    // E319: allow-list exceeding 4,096 entries on `check --fs`.
    let mut over = String::new();
    for i in 0_u32..4_097 {
        let a = 10 + (i >> 16);
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        let _ = writeln!(over, "{a}.{b}.{c}.1/32");
    }
    let over_file = ws.write_list("over4096.txt", &over)?;
    let codes = run_check_codes(
        "e319.kdl",
        &format!(
            r#"
server {{ listen "127.0.0.1:8443" }}
site "s.test" {{
    root "{}"
    allow-list "{}" label="too-big"
}}
"#,
            kdl_path(&ws.site_root),
            kdl_path(&over_file),
        ),
        true,
    )?;
    assert!(
        codes.iter().any(|c| c == "E319"),
        "expected E319, got {codes:?}"
    );
    Ok(())
}
