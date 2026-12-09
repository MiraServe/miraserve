//! CLI normalized output, `f52beda` byte-parity, shared-config multi-subcommand,
//! and multi-step live reload tests for `server.sandbox.trust-socket-producer`.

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

fn host_expects_landlock_w035() -> bool {
    #[cfg(target_os = "linux")]
    {
        let probe = miraserve_core::probe_landlock_availability();
        let req = miraserve_core::LANDLOCK_MIN_REQUIRED_ABI_VERSION;
        !matches!(probe, miraserve_core::LandlockProbe::Available(a) if a >= req && a >= 1)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn expected_landlock_state_line() -> String {
    #[cfg(target_os = "linux")]
    {
        let host_abi = miraserve_core::probe_landlock_availability().available_abi();
        miraserve_core::classify_landlock_enforcement(true, host_abi).state_line()
    }
    #[cfg(not(target_os = "linux"))]
    {
        "landlock unavailable".to_owned()
    }
}

fn active_systemd_service_values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    let mut current_section: Option<&str> = None;
    let mut values = Vec::new();
    for raw in unit.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            current_section = line.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
            continue;
        }
        if current_section != Some("Service") {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim() == key
        {
            values.push(v.trim());
        }
    }
    values
}

#[test]
fn active_systemd_service_values_ignores_settings_outside_service_section() {
    let empty: [&str; 0] = [];
    let moved_to_install = "\
[Unit]
Description=MiraServe

[Service]
Type=simple

[Install]
WantedBy=multi-user.target
ProtectHome=read-only
TimeoutStopSec=62s
";
    assert_eq!(
        active_systemd_service_values(moved_to_install, "ProtectHome"),
        empty
    );
    assert_eq!(
        active_systemd_service_values(moved_to_install, "TimeoutStopSec"),
        empty
    );

    let mixed_sections = "\
ProtectHome=yes
[Unit]
TimeoutStopSec=15s
[Service]
# ProtectHome=yes
; TimeoutStopSec=30s
TimeoutStopSec=62s
ProtectHome=read-only
[Install]
WantedBy=multi-user.target
ProtectHome=no
TimeoutStopSec=99s
";
    assert_eq!(
        active_systemd_service_values(mixed_sections, "TimeoutStopSec"),
        ["62s"]
    );
    assert_eq!(
        active_systemd_service_values(mixed_sections, "ProtectHome"),
        ["read-only"]
    );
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
            "ms-tsp-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        set_mode(&path, 0o750)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn generate_dev_cert(
    dir: &Path,
    host: &str,
) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let cert_dir = dir.join("certs");
    let key_dir = dir.join("keys");
    fs::create_dir_all(&cert_dir)?;
    fs::create_dir_all(&key_dir)?;
    #[cfg(unix)]
    {
        set_mode(&cert_dir, 0o750)?;
        set_mode(&key_dir, 0o700)?;
    }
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
    #[cfg(unix)]
    {
        set_mode(&cert, 0o640)?;
        set_mode(&key, 0o600)?;
    }
    Ok((cert, key))
}

fn run_bin(bin: &Path, args: &[String], cwd: &Path) -> Result<Output, std::io::Error> {
    let mut cmd = Command::new(bin);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.arg0("miraserve");
    }
    cmd.args(args).current_dir(cwd).output()
}

fn resolve_external_baseline_bin(
    env_var: &str,
    require_env_var: Option<&str>,
    cand_canon: &Path,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    let required = require_env_var.is_some_and(|v| std::env::var(v).as_deref() == Ok("1"));
    let Some(raw) = std::env::var_os(env_var) else {
        if required {
            let req_name = require_env_var.unwrap_or("MIRASERVE_REQUIRE_BASELINE");
            return Err(format!(
                "{req_name}=1 requires {env_var} to be set to an external baseline executable"
            )
            .into());
        }
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(format!("{env_var} is set but empty").into());
    }
    let raw_path = PathBuf::from(&raw);
    let canon = fs::canonicalize(&raw_path)
        .or_else(|orig_err| {
            if raw_path.is_relative()
                && let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .and_then(Path::parent)
            {
                return fs::canonicalize(ws_root.join(&raw_path)).map_err(|_| orig_err);
            }
            Err(orig_err)
        })
        .map_err(|err| {
            format!(
                "{env_var} does not resolve to an existing binary ({}): {err}",
                raw_path.display()
            )
        })?;
    if !canon.is_file() {
        return Err(format!(
            "{env_var} does not point to an existing file: {}",
            canon.display()
        )
        .into());
    }
    if canon == cand_canon {
        return Err(format!(
            "{env_var} points to the candidate executable itself ({}); supply an external baseline binary",
            canon.display()
        )
        .into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let base_md = fs::metadata(&canon)?;
        let cand_md = fs::metadata(cand_canon)?;
        if base_md.dev() == cand_md.dev() && base_md.ino() == cand_md.ino() {
            return Err(format!(
                "{env_var} points to the same executable inode as the candidate ({}); supply an external baseline binary",
                canon.display()
            )
            .into());
        }
    }
    Ok(Some(canon))
}

#[cfg(target_os = "linux")]
fn is_local_posix_fs_magic(m: u32) -> bool {
    matches!(
        m,
        0xEF53
            | 0x5846_5342
            | 0x9123_683E
            | 0x0102_1994
            | 0x2FC1_2FC1
            | 0xF2F5_2010
            | 0xCA45_1A4E
            | 0x8584_58F6
            | 0x7371_7368
            | 0xE0F5_E1E2
            | 0x3153_464A
            | 0x5265_4973
            | 0x0001_1954
    )
}

/// Predicts the exact first untrusted component that `trusted_paths::check` will report for
/// a `0775` `socket-tree` directory `gw_tree` owned by `geteuid()` (with `server.sandbox.user`
/// unset), returning `(component_display, expect_group_writable_reason)`.
#[cfg(target_os = "linux")]
fn linux_expected_w034_component(gw_tree: &Path) -> Result<(String, bool), std::io::Error> {
    use rustix::fs::{CWD, Mode, OFlags, fstat, fstatfs, openat};

    let ov: Option<u32> = fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let uid_map_ok = ov.is_some()
        && fs::read_to_string("/proc/self/uid_map")
            .is_ok_and(|s| s.split_whitespace().eq(["0", "0", "4294967295"]));
    if !uid_map_ok {
        return Ok(("/".to_owned(), false));
    }

    let euid = rustix::process::geteuid().as_raw();
    let mut ancestors: Vec<&Path> = gw_tree
        .parent()
        .map_or_else(Vec::new, |p| p.ancestors().collect());
    ancestors.reverse();
    for anc in ancestors {
        let fd = openat(
            CWD,
            anc,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let st = fstat(&fd).map_err(std::io::Error::from)?;
        let sf = fstatfs(&fd).map_err(std::io::Error::from)?;
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let local_fs = is_local_posix_fs_magic(sf.f_type as u32);
        let bad_owner = st.st_uid != 0 && st.st_uid != euid;
        let bad_mode = (st.st_mode & 0o022) != 0 && (st.st_mode & 0o1000) == 0;
        if ov == Some(st.st_uid) || !local_fs || bad_owner || bad_mode {
            return Ok((anc.display().to_string(), false));
        }
    }
    Ok((gw_tree.display().to_string(), true))
}

#[allow(clippy::too_many_arguments)]
fn render_base_kdl(
    port: u16,
    cert: &Path,
    key: &Path,
    www: &Path,
    host: &str,
    seccomp_mode: &str,
    extra_sandbox_lines: &str,
    extra_sites: &str,
) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        min-version "1.3"
        pqc-hybrid #true
        cert "{cert}"
        key "{key}"
    }}
    sandbox {{
        landlock #true
        seccomp "{seccomp_mode}"
{extra_sandbox_lines}
    }}
}}
site "{host}" {{
    root "{www}"
}}
{extra_sites}
"#,
        cert = kdl_path(cert),
        key = kdl_path(key),
        www = kdl_path(www),
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn normalized_output_writable_set_and_non_linux_note_with_producers() -> TestResult {
    let tmp = TempDir::new("norm")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"ok")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "norm.example.test")?;

    let absent_cfg = tmp.path.join("absent.kdl");
    let present_cfg = tmp.path.join("present.kdl");
    fs::write(
        &absent_cfg,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "norm.example.test",
            "strict",
            "",
            "",
        ),
    )?;
    fs::write(
        &present_cfg,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "norm.example.test",
            "strict",
            "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"\n        trust-socket-producer dir=\"/run/miraserve-keyd\" user=\"miraserve-keyd\"",
            "",
        ),
    )?;

    let bin = miraserve_bin();
    let absent_dump = Command::new(&bin)
        .args(["check", "--format", "json", "--dump-normalized"])
        .arg(&absent_cfg)
        .output()?;
    assert_eq!(absent_dump.status.code(), Some(0));
    assert_eq!(absent_dump.stderr.len(), 0);
    let absent_val: serde_json::Value = serde_json::from_slice(&absent_dump.stdout)?;
    assert_eq!(
        absent_val.get("valid"),
        Some(&serde_json::Value::Bool(true))
    );
    assert!(
        absent_val
            .pointer("/config/server/sandbox/trusted_socket_producers")
            .is_none(),
        "absent directive must omit trusted_socket_producers: {absent_val}"
    );

    let present_plain = Command::new(&bin)
        .args(["check", "--dump-normalized"])
        .arg(&present_cfg)
        .output()?;
    assert_eq!(present_plain.status.code(), Some(0));
    assert_eq!(present_plain.stderr.len(), 0);
    let plain_text = String::from_utf8(present_plain.stdout)?;
    assert!(plain_text.starts_with("OK: ") && plain_text.contains("is valid"));
    let json_start = plain_text.find('{').ok_or("missing JSON in dump")?;
    let plain_val: serde_json::Value =
        serde_json::from_str(plain_text.get(json_start..).ok_or("bad slice")?)?;
    assert_eq!(
        plain_val.pointer("/server/sandbox/trusted_socket_producers"),
        Some(&serde_json::json!([
            { "dir": "/run/php", "user": "www-data" },
            { "dir": "/run/miraserve-keyd", "user": "miraserve-keyd" }
        ]))
    );

    let present_json = Command::new(&bin)
        .args(["check", "--format", "json", "--dump-normalized"])
        .arg(&present_cfg)
        .output()?;
    assert_eq!(present_json.status.code(), Some(0));
    assert_eq!(present_json.stderr.len(), 0);
    let report_val: serde_json::Value = serde_json::from_slice(&present_json.stdout)?;
    assert_eq!(
        report_val.get("valid"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        report_val.pointer("/config/server/sandbox/trusted_socket_producers"),
        Some(&serde_json::json!([
            { "dir": "/run/php", "user": "www-data" },
            { "dir": "/run/miraserve-keyd", "user": "miraserve-keyd" }
        ]))
    );

    let ws_absent = Command::new(&bin)
        .args(["check", "--fs", "--writable-set"])
        .arg(&absent_cfg)
        .output()?;
    let ws_present = Command::new(&bin)
        .args(["check", "--fs", "--writable-set"])
        .arg(&present_cfg)
        .output()?;
    assert_eq!(
        ws_absent.status.code(),
        Some(0),
        "writable-set absent failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ws_absent.stdout),
        String::from_utf8_lossy(&ws_absent.stderr),
    );
    assert_eq!(ws_present.status.code(), Some(0));
    assert_eq!(ws_absent.stdout, ws_present.stdout);
    assert_eq!(ws_absent.stderr, ws_present.stderr);

    #[cfg(not(target_os = "linux"))]
    {
        let tp_text = Command::new(&bin)
            .args(["check", "--fs", "--strict", "--trusted-paths"])
            .arg(&present_cfg)
            .output()?;
        assert_eq!(tp_text.status.code(), Some(0));
        let tp_stdout = String::from_utf8(tp_text.stdout)?;
        let tp_lines: Vec<&str> = tp_stdout.lines().collect();
        assert_eq!(
            tp_lines.len(),
            2,
            "expected OK line + non-Linux note line:\n{tp_stdout}"
        );
        assert!(
            tp_lines
                .first()
                .is_some_and(|l| l.starts_with("OK: ") && l.contains("is valid")),
            "unexpected OK line:\n{tp_stdout}"
        );
        assert_eq!(
            tp_lines.get(1).copied(),
            Some("note: Run `--fs --trusted-paths` on Linux."),
            "unexpected non-Linux note line:\n{tp_stdout}"
        );
        assert_eq!(tp_text.stderr.len(), 0);

        let tp_json = Command::new(&bin)
            .args([
                "check",
                "--fs",
                "--strict",
                "--trusted-paths",
                "--format",
                "json",
            ])
            .arg(&present_cfg)
            .output()?;
        assert_eq!(tp_json.status.code(), Some(0));
        assert_eq!(tp_json.stderr.len(), 0);
        let tp_val: serde_json::Value = serde_json::from_slice(&tp_json.stdout)?;
        assert_eq!(tp_val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert_eq!(tp_val.get("errors"), Some(&serde_json::json!([])));
        assert_eq!(tp_val.get("warnings"), Some(&serde_json::json!([])));
        assert_eq!(
            tp_val.get("notes"),
            Some(&serde_json::json!(["Run `--fs --trusted-paths` on Linux."]))
        );
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn same_path_old_input_parity_against_f52beda_baseline() -> TestResult {
    let tmp = TempDir::new("f52-parity")?;
    let www = tmp.path.join("www");
    let homes = tmp.path.join("homes");
    let tenant_dir = homes.join("tenant_a");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&tenant_dir)?;
    fs::write(www.join("index.html"), b"hello")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "parity.example.test")?;

    // 1. Clean config without trust-socket-producer.
    let clean_cfg = tmp.path.join("clean.kdl");
    fs::write(
        &clean_cfg,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "parity.example.test",
            "strict",
            "",
            "",
        ),
    )?;

    // 2. Warning-bearing panel config (W003 from `seccomp "off"` + W026 quarantined tenant
    //    with missing docroot).
    let missing_tenant_root = tenant_dir.join("missing_public_html");
    let warn_cfg = tmp.path.join("warn.kdl");
    fs::write(
        &warn_cfg,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "parity.example.test",
            "off",
            "",
            &format!(
                "site \"tenant.example.test\" {{\n    owner-dir \"{}\"\n    root \"{}\"\n}}\n",
                kdl_path(&tenant_dir),
                kdl_path(&missing_tenant_root),
            ),
        ),
    )?;

    // 3. Invalid KDL syntax (`E001`).
    let syntax_cfg = tmp.path.join("syntax_bad.kdl");
    fs::write(&syntax_cfg, "server { listen \":443\"\n")?;

    // 4. Invalid old sandbox directives (`strict-paths` -> E002, repeated unknown -> E002 + E005).
    let old_sbx_cfg = tmp.path.join("old_sandbox_bad.kdl");
    fs::write(
        &old_sbx_cfg,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "parity.example.test",
            "strict",
            "        strict-paths #true\n        legacy-unknown #true\n        legacy-unknown #true",
            "",
        ),
    )?;

    let clean_s = clean_cfg.to_string_lossy().into_owned();
    let warn_s = warn_cfg.to_string_lossy().into_owned();
    let syntax_s = syntax_cfg.to_string_lossy().into_owned();
    let old_sbx_s = old_sbx_cfg.to_string_lossy().into_owned();

    // 5. Linux W034 fixture without `trust-socket-producer`: a `0775` `socket-tree` directory
    //    visited by the trusted-path walker so W034 text, JSON, and `--allow-warning W034`
    //    parity are directly verified against `f52beda`.
    #[cfg(target_os = "linux")]
    let (w034_s, expected_w034_comp, expect_gw_reason) = {
        let gw_tree = tmp.path.join("gw_socket_tree");
        fs::create_dir_all(&gw_tree)?;
        set_mode(&gw_tree, 0o775)?;
        let w034_cfg = tmp.path.join("w034.kdl");
        fs::write(
            &w034_cfg,
            render_base_kdl(
                18443,
                &cert,
                &key,
                &www,
                "parity.example.test",
                "strict",
                &format!("        socket-tree \"{}\"", kdl_path(&gw_tree)),
                "",
            ),
        )?;
        let (comp, is_gw) = linux_expected_w034_component(&gw_tree)?;
        (w034_cfg.to_string_lossy().into_owned(), comp, is_gw)
    };

    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut commands: Vec<(&str, Vec<String>)> = vec![
        ("version", vec!["version".into()]),
        ("check --help", vec!["check".into(), "--help".into()]),
        ("clean check", vec!["check".into(), clean_s.clone()]),
        (
            "clean check --quiet",
            vec!["check".into(), "--quiet".into(), clean_s.clone()],
        ),
        (
            "clean check --strict",
            vec!["check".into(), "--strict".into(), clean_s.clone()],
        ),
        (
            "clean check --fs",
            vec!["check".into(), "--fs".into(), clean_s.clone()],
        ),
        (
            "clean check --fs --strict",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --strict json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--format".into(),
                "json".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --writable-set",
            vec![
                "check".into(),
                "--fs".into(),
                "--writable-set".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --writable-set --trusted-paths",
            vec![
                "check".into(),
                "--fs".into(),
                "--writable-set".into(),
                "--trusted-paths".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --trusted-paths",
            vec![
                "check".into(),
                "--fs".into(),
                "--trusted-paths".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --strict --trusted-paths",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --fs --strict --trusted-paths json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--format".into(),
                "json".into(),
                clean_s.clone(),
            ],
        ),
        (
            "clean check --dump-normalized",
            vec!["check".into(), "--dump-normalized".into(), clean_s.clone()],
        ),
        (
            "clean check json --dump-normalized",
            vec![
                "check".into(),
                "--format".into(),
                "json".into(),
                "--dump-normalized".into(),
                clean_s,
            ],
        ),
        (
            "warn check --fs --strict",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                warn_s.clone(),
            ],
        ),
        (
            "warn check --fs --strict json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--format".into(),
                "json".into(),
                warn_s.clone(),
            ],
        ),
        (
            "warn allow W003 W026 json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--allow-warning".into(),
                "W003".into(),
                "--allow-warning".into(),
                "W026".into(),
                "--format".into(),
                "json".into(),
                warn_s.clone(),
            ],
        ),
        (
            "warn allow W034 trusted-paths",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--allow-warning".into(),
                "W034".into(),
                warn_s,
            ],
        ),
        ("syntax E001 text", vec!["check".into(), syntax_s.clone()]),
        (
            "syntax E001 json",
            vec!["check".into(), "--format".into(), "json".into(), syntax_s],
        ),
        (
            "old sandbox E002+E005 text",
            vec!["check".into(), old_sbx_s.clone()],
        ),
        (
            "old sandbox E002+E005 json",
            vec!["check".into(), "--format".into(), "json".into(), old_sbx_s],
        ),
    ];

    #[cfg(target_os = "linux")]
    commands.extend([
        (
            "linux w034 text",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--no-sandbox".into(),
                w034_s.clone(),
            ],
        ),
        (
            "linux w034 json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--no-sandbox".into(),
                "--format".into(),
                "json".into(),
                w034_s.clone(),
            ],
        ),
        (
            "linux w034 allow text",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--no-sandbox".into(),
                "--allow-warning".into(),
                "W034".into(),
                w034_s.clone(),
            ],
        ),
        (
            "linux w034 allow json",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                "--trusted-paths".into(),
                "--no-sandbox".into(),
                "--allow-warning".into(),
                "W034".into(),
                "--format".into(),
                "json".into(),
                w034_s,
            ],
        ),
    ]);

    let cand = fs::canonicalize(miraserve_bin())?;
    // When `MIRASERVE_BASELINE_F52_BIN` is set (required when `MIRASERVE_REQUIRE_BASELINE_F52=1`),
    // canonicalize before launch and reject self-comparison against the candidate executable.
    let baseline = resolve_external_baseline_bin(
        "MIRASERVE_BASELINE_F52_BIN",
        Some("MIRASERVE_REQUIRE_BASELINE_F52"),
        &cand,
    )?;
    if let Some(base_bin) = baseline.as_deref() {
        eprintln!(
            "same_path_old_input_parity_against_f52beda_baseline: external f52beda parity active ({})",
            base_bin.display()
        );
        let probe_cfg = tmp.path.join("f52_rejects_tsp.kdl");
        fs::write(
            &probe_cfg,
            render_base_kdl(
                18443,
                &cert,
                &key,
                &www,
                "parity.example.test",
                "strict",
                "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
                "",
            ),
        )?;
        let probe_args = vec![
            "check".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
            probe_cfg.to_string_lossy().into_owned(),
        ];
        let probe_out = run_bin(base_bin, &probe_args, &tmp.path)?;
        let probe_rejected_tsp = probe_out.status.code() == Some(1)
            && probe_out.stderr.is_empty()
            && serde_json::from_slice::<serde_json::Value>(&probe_out.stdout).is_ok_and(|v| {
                v.get("valid") == Some(&serde_json::Value::Bool(false))
                    && v.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|errs| {
                            errs.len() == 1
                                && errs.first().is_some_and(|e| {
                                    e.get("code").and_then(serde_json::Value::as_str)
                                        == Some("E002")
                                        && e.get("message").and_then(serde_json::Value::as_str)
                                            == Some(
                                                "unknown directive 'trust-socket-producer' \
                                                 inside 'sandbox'",
                                            )
                                })
                        })
            });
        if !probe_rejected_tsp {
            return Err(format!(
                "MIRASERVE_BASELINE_F52_BIN ({}) did not reject trust-socket-producer with a \
                 single E002 naming 'trust-socket-producer' (status={:?}, stdout={}, stderr={}); \
                 supply a build from f52beda",
                base_bin.display(),
                probe_out.status.code(),
                String::from_utf8_lossy(&probe_out.stdout),
                String::from_utf8_lossy(&probe_out.stderr),
            )
            .into());
        }
    } else {
        eprintln!(
            "same_path_old_input_parity_against_f52beda_baseline: MIRASERVE_BASELINE_F52_BIN \
             unset; running candidate-only invariants (no external parity); set \
             MIRASERVE_REQUIRE_BASELINE_F52=1 to require external parity"
        );
    }

    let expect_w035 = host_expects_landlock_w035();
    let expected_state_line = expected_landlock_state_line();
    let clean_ok_line = format!(
        "OK: '{}' is valid (1 listener(s), 1 site(s), 0 route(s), TLS >= 1.3, PQC: \
         X25519MLKEM768 enabled, 0 warning(s))",
        clean_cfg.display()
    );

    for (label, args) in &commands {
        let cand_out = run_bin(&cand, args, &tmp.path)?;
        if let Some(base_bin) = baseline.as_deref() {
            let base_out = run_bin(base_bin, args, &tmp.path)?;
            assert_eq!(
                cand_out.status.code(),
                base_out.status.code(),
                "{label}: exit code mismatch vs f52beda"
            );
            assert_eq!(
                cand_out.stdout,
                base_out.stdout,
                "{label}: stdout byte mismatch vs f52beda\n--- BASELINE ---\n{}\n--- CANDIDATE ---\n{}",
                String::from_utf8_lossy(&base_out.stdout),
                String::from_utf8_lossy(&cand_out.stdout),
            );
            assert_eq!(
                cand_out.stderr,
                base_out.stderr,
                "{label}: stderr byte mismatch vs f52beda\n--- BASELINE ---\n{}\n--- CANDIDATE ---\n{}",
                String::from_utf8_lossy(&base_out.stderr),
                String::from_utf8_lossy(&cand_out.stderr),
            );
        }

        // Always assert candidate invariants for EVERY label even when external baseline is absent.
        match *label {
            "version" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stderr.len(), 0);
                let s = String::from_utf8_lossy(&cand_out.stdout);
                assert!(s.lines().any(|l| {
                    l == "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
                }));
            }
            "check --help" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stderr.len(), 0);
                let s = String::from_utf8_lossy(&cand_out.stdout);
                for flag in [
                    "--allow-warning",
                    "--fs",
                    "--trusted-paths",
                    "--writable-set",
                    "--access-log",
                ] {
                    assert!(
                        s.contains(flag),
                        "check --help missing expected flag {flag}:\n{s}"
                    );
                }
            }
            "clean check" | "clean check --strict" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stderr.len(), 0);
                let s = String::from_utf8(cand_out.stdout)?;
                assert_eq!(s.lines().collect::<Vec<_>>(), vec![clean_ok_line.as_str()]);
            }
            "clean check --quiet" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stdout.len(), 0);
                assert_eq!(cand_out.stderr.len(), 0);
            }
            "clean check --fs" => {
                assert_eq!(cand_out.status.code(), Some(0));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                if expect_w035 {
                    assert!(
                        out_s.starts_with(&format!("OK: '{}' is valid (", clean_cfg.display()))
                            && out_s.contains("1 warning(s))"),
                        "clean check --fs unexpected stdout with W035:\n{out_s}"
                    );
                    assert!(
                        err_s.contains("warning[W035]:"),
                        "clean check --fs expected W035 on stderr:\n{err_s}"
                    );
                } else {
                    assert_eq!(
                        out_s.lines().collect::<Vec<_>>(),
                        vec![clean_ok_line.as_str()]
                    );
                    assert_eq!(err_s.len(), 0);
                }
            }
            "clean check --fs --strict" => {
                assert_eq!(cand_out.status.code(), Some(i32::from(expect_w035)));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                if expect_w035 {
                    assert_eq!(out_s.len(), 0);
                    assert!(
                        err_s.contains("warning[W035]:") && err_s.contains("failed --strict check"),
                        "clean check --fs --strict expected W035 strict failure:\n{err_s}"
                    );
                } else {
                    assert_eq!(
                        out_s.lines().collect::<Vec<_>>(),
                        vec![clean_ok_line.as_str()]
                    );
                    assert_eq!(err_s.len(), 0);
                }
            }
            "clean check --fs --strict json" => {
                assert_eq!(cand_out.status.code(), Some(i32::from(expect_w035)));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(
                    val.get("valid"),
                    Some(&serde_json::Value::Bool(!expect_w035))
                );
                assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
                let warn_codes: Vec<Option<&str>> = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing warnings array")?
                    .iter()
                    .map(|w| w.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                let expected = if expect_w035 {
                    vec![Some("W035")]
                } else {
                    Vec::new()
                };
                assert_eq!(warn_codes, expected, "{label}: {val}");
            }
            "clean check --fs --writable-set" => {
                assert_eq!(cand_out.status.code(), Some(0));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                assert_eq!(
                    out_s.lines().collect::<Vec<_>>(),
                    vec![expected_state_line.as_str()],
                    "{label}: unexpected writable-set stdout:\n{out_s}"
                );
                if expect_w035 {
                    assert!(err_s.contains("warning[W035]:"), "{label}: {err_s}");
                } else {
                    assert_eq!(err_s.len(), 0);
                }
            }
            "clean check --fs --writable-set --trusted-paths" => {
                assert_eq!(cand_out.status.code(), Some(0));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                assert_eq!(
                    out_s.lines().collect::<Vec<_>>(),
                    vec![expected_state_line.as_str()],
                    "{label}: unexpected writable-set stdout:\n{out_s}"
                );
                #[cfg(not(target_os = "linux"))]
                assert_eq!(
                    err_s.lines().collect::<Vec<_>>(),
                    vec!["note: Run `--fs --trusted-paths` on Linux."],
                    "{label}: unexpected non-Linux stderr:\n{err_s}"
                );
                #[cfg(target_os = "linux")]
                {
                    assert!(
                        err_s.contains("note: trusted-paths: ")
                            && err_s.contains(
                                "note: trusted-paths: selected socket, ACME, rotating-log and publish-store paths"
                            ),
                        "{label}: expected Linux trusted-paths notes on stderr:\n{err_s}"
                    );
                    assert_eq!(err_s.contains("warning[W035]:"), expect_w035);
                }
            }
            "clean check --fs --trusted-paths" => {
                assert_eq!(cand_out.status.code(), Some(0));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                let out_lines: Vec<&str> = out_s.lines().collect();
                #[cfg(not(target_os = "linux"))]
                {
                    assert_eq!(err_s.len(), 0);
                    assert_eq!(
                        out_lines,
                        vec![
                            clean_ok_line.as_str(),
                            "note: Run `--fs --trusted-paths` on Linux.",
                        ]
                    );
                }
                #[cfg(target_os = "linux")]
                {
                    assert_eq!(err_s.contains("warning[W035]:"), expect_w035);
                    let expected_ok_line = format!(
                        "OK: '{}' is valid (1 listener(s), 1 site(s), 0 route(s), TLS >= 1.3, PQC: \
                         X25519MLKEM768 enabled, {} warning(s))",
                        clean_cfg.display(),
                        usize::from(expect_w035),
                    );
                    assert_eq!(out_lines.len(), 3, "{label}: {out_s}");
                    assert_eq!(out_lines.first().copied(), Some(expected_ok_line.as_str()));
                    assert!(
                        out_lines
                            .get(1)
                            .is_some_and(|l| l.starts_with("note: trusted-paths: "))
                    );
                    assert_eq!(
                        out_lines.get(2).copied(),
                        Some(
                            "note: trusted-paths: selected socket, ACME, rotating-log and publish-store paths"
                        )
                    );
                }
            }
            "clean check --fs --strict --trusted-paths" => {
                assert_eq!(cand_out.status.code(), Some(i32::from(expect_w035)));
                let out_s = String::from_utf8(cand_out.stdout)?;
                let err_s = String::from_utf8(cand_out.stderr)?;
                #[cfg(not(target_os = "linux"))]
                {
                    assert_eq!(err_s.len(), 0);
                    assert_eq!(
                        out_s.lines().collect::<Vec<_>>(),
                        vec![
                            clean_ok_line.as_str(),
                            "note: Run `--fs --trusted-paths` on Linux.",
                        ]
                    );
                }
                #[cfg(target_os = "linux")]
                if expect_w035 {
                    assert_eq!(out_s.len(), 0);
                    assert!(
                        err_s.contains("warning[W035]:")
                            && err_s.contains("note: trusted-paths: ")
                            && err_s.contains("failed --strict check"),
                        "{label}: {err_s}"
                    );
                } else {
                    assert_eq!(err_s.len(), 0);
                    let out_lines: Vec<&str> = out_s.lines().collect();
                    assert_eq!(out_lines.len(), 3, "{label}: {out_s}");
                    assert_eq!(out_lines.first().copied(), Some(clean_ok_line.as_str()));
                    assert!(
                        out_lines
                            .get(1)
                            .is_some_and(|l| l.starts_with("note: trusted-paths: "))
                    );
                    assert_eq!(
                        out_lines.get(2).copied(),
                        Some(
                            "note: trusted-paths: selected socket, ACME, rotating-log and publish-store paths"
                        )
                    );
                }
            }
            "clean check --fs --strict --trusted-paths json" => {
                assert_eq!(cand_out.status.code(), Some(i32::from(expect_w035)));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(
                    val.get("valid"),
                    Some(&serde_json::Value::Bool(!expect_w035))
                );
                assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
                let warn_codes: Vec<Option<&str>> = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing warnings array")?
                    .iter()
                    .map(|w| w.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                let expected_warns = if expect_w035 {
                    vec![Some("W035")]
                } else {
                    Vec::new()
                };
                assert_eq!(warn_codes, expected_warns, "{label}: {val}");
                #[cfg(not(target_os = "linux"))]
                assert_eq!(
                    val.get("notes"),
                    Some(&serde_json::json!(["Run `--fs --trusted-paths` on Linux."]))
                );
                #[cfg(target_os = "linux")]
                {
                    let notes = val
                        .get("notes")
                        .and_then(serde_json::Value::as_array)
                        .ok_or("missing notes array")?;
                    assert_eq!(notes.len(), 2, "{label}: {val}");
                    assert!(
                        notes
                            .first()
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|s| s.starts_with("trusted-paths: "))
                    );
                    assert_eq!(
                        notes.get(1).and_then(serde_json::Value::as_str),
                        Some(
                            "trusted-paths: selected socket, ACME, rotating-log and publish-store paths"
                        )
                    );
                }
            }
            "clean check --dump-normalized" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stderr.len(), 0);
                let out_s = String::from_utf8(cand_out.stdout)?;
                let (first_line, rest) = out_s
                    .split_once('\n')
                    .ok_or("expected OK line followed by normalized JSON")?;
                assert_eq!(first_line, clean_ok_line);
                let norm: serde_json::Value = serde_json::from_str(rest)?;
                assert!(
                    norm.pointer("/server/sandbox/trusted_socket_producers")
                        .is_none(),
                    "{label}: absent directive must omit trusted_socket_producers"
                );
            }
            "clean check json --dump-normalized" => {
                assert_eq!(cand_out.status.code(), Some(0));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(true)));
                assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
                assert_eq!(val.get("warnings"), Some(&serde_json::json!([])));
                assert!(
                    val.pointer("/config/server/sandbox/trusted_socket_producers")
                        .is_none(),
                    "{label}: absent directive must omit trusted_socket_producers"
                );
            }
            "warn check --fs --strict" | "warn allow W034 trusted-paths" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stdout.len(), 0);
                let err_s = String::from_utf8(cand_out.stderr)?;
                assert!(
                    err_s.contains("W003")
                        && err_s.contains("W026")
                        && err_s.contains("failed --strict check"),
                    "{label}: unexpected stderr:\n{err_s}"
                );
                assert_eq!(err_s.contains("W035"), expect_w035);
            }
            "warn check --fs --strict json" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(false)));
                assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
                let codes: Vec<Option<&str>> = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing warnings array")?
                    .iter()
                    .map(|w| w.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                let expected_codes = if expect_w035 {
                    vec![Some("W003"), Some("W026"), Some("W035")]
                } else {
                    vec![Some("W003"), Some("W026")]
                };
                assert_eq!(codes, expected_codes, "{label}: {val}");
            }
            "warn allow W003 W026 json" => {
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
                let warnings = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing warnings array")?;
                let codes: Vec<Option<&str>> = warnings
                    .iter()
                    .map(|w| w.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                let expected_codes = if expect_w035 {
                    vec![Some("W003"), Some("W026"), Some("W035")]
                } else {
                    vec![Some("W003"), Some("W026")]
                };
                assert_eq!(
                    codes, expected_codes,
                    "unexpected warnings for warn allow W003 W026 json: {val}"
                );
                assert_eq!(cand_out.status.code(), Some(i32::from(expect_w035)));
                assert_eq!(
                    val.get("valid"),
                    Some(&serde_json::Value::Bool(!expect_w035)),
                    "unexpected valid flag for warn allow W003 W026 json: {val}"
                );
            }
            "syntax E001 text" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stdout.len(), 0);
                let err_s = String::from_utf8(cand_out.stderr)?;
                assert!(err_s.contains("E001"), "{label}: {err_s}");
            }
            "syntax E001 json" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(false)));
                let errs = val
                    .get("errors")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing errors array")?;
                let codes: Vec<Option<&str>> = errs
                    .iter()
                    .map(|e| e.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                assert_eq!(
                    codes,
                    vec![Some("E001"), Some("E001"), Some("E006")],
                    "{label}: {val}"
                );
            }
            "old sandbox E002+E005 text" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stdout.len(), 0);
                let err_s = String::from_utf8(cand_out.stderr)?;
                for frag in [
                    "E002",
                    "E005",
                    "strict-paths",
                    "legacy-unknown",
                    "allowed directives in 'sandbox' are: user, group, landlock, seccomp, read-tree, socket-tree",
                ] {
                    assert!(
                        err_s.contains(frag),
                        "{label}: missing {frag:?} in stderr:\n{err_s}"
                    );
                }
            }
            "old sandbox E002+E005 json" => {
                assert_eq!(cand_out.status.code(), Some(1));
                assert_eq!(cand_out.stderr.len(), 0);
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(false)));
                let errs = val
                    .get("errors")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing errors array")?;
                let codes: Vec<Option<&str>> = errs
                    .iter()
                    .map(|e| e.get("code").and_then(serde_json::Value::as_str))
                    .collect();
                assert_eq!(
                    codes,
                    vec![Some("E002"), Some("E002"), Some("E005")],
                    "unexpected error codes for old sandbox directives: {val}"
                );
                assert_eq!(
                    val.pointer("/errors/0/help")
                        .and_then(serde_json::Value::as_str),
                    Some(
                        "allowed directives in 'sandbox' are: user, group, landlock, seccomp, read-tree, socket-tree"
                    )
                );
            }
            #[cfg(target_os = "linux")]
            "linux w034 text" | "linux w034 allow text" => {
                let allowed = *label == "linux w034 allow text";
                assert_eq!(cand_out.status.code(), Some(i32::from(!allowed)));
                let stdout_s = String::from_utf8_lossy(&cand_out.stdout);
                let stderr_s = String::from_utf8_lossy(&cand_out.stderr);
                if allowed {
                    assert!(
                        stdout_s.contains("is valid"),
                        "{label}: expected 'is valid' on stdout:\n{stdout_s}"
                    );
                } else {
                    assert_eq!(
                        cand_out.stdout.len(),
                        0,
                        "{label}: expected empty stdout:\n{stdout_s}"
                    );
                }
                let diag_headers: Vec<&str> = stderr_s
                    .lines()
                    .filter(|l| {
                        l.starts_with("warning[")
                            || l.starts_with("error[")
                            || l.starts_with("warning:")
                            || l.starts_with("  ×")
                            || l.starts_with("  ⚠")
                    })
                    .collect();
                assert_eq!(
                    diag_headers.len(),
                    1,
                    "{label}: expected exactly 1 diagnostic header on stderr:\n{stderr_s}"
                );
                let header = diag_headers
                    .first()
                    .copied()
                    .ok_or("missing W034 header line")?;
                assert!(
                    header.starts_with("warning[W034]: server.sandbox socket-tree root "),
                    "{label}: unexpected W034 header:\n{header}"
                );
                let expected_comp_frag =
                    format!("first untrusted component '{expected_w034_comp}'");
                assert!(
                    header.contains(&expected_comp_frag),
                    "{label}: expected {expected_comp_frag:?} in W034 header:\n{header}"
                );
                if expect_gw_reason {
                    assert!(
                        header.contains("group or other writable"),
                        "{label}: expected group-writable reason in W034 header:\n{header}"
                    );
                }
            }
            #[cfg(target_os = "linux")]
            "linux w034 json" | "linux w034 allow json" => {
                let allowed = *label == "linux w034 allow json";
                assert_eq!(cand_out.status.code(), Some(i32::from(!allowed)));
                assert!(
                    cand_out.stderr.is_empty(),
                    "{label}: expected empty stderr: {}",
                    String::from_utf8_lossy(&cand_out.stderr)
                );
                let val: serde_json::Value = serde_json::from_slice(&cand_out.stdout)?;
                assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(allowed)));
                let errors = val
                    .get("errors")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing errors array")?;
                assert!(errors.is_empty(), "{label}: unexpected errors: {val}");
                let warnings = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("missing warnings array")?;
                assert_eq!(
                    warnings.len(),
                    1,
                    "{label}: expected exactly 1 W034 warning: {val}"
                );
                let w0 = warnings.first().ok_or("missing W034 entry")?;
                assert_eq!(
                    w0.get("code").and_then(serde_json::Value::as_str),
                    Some("W034")
                );
                assert_eq!(
                    w0.get("path").and_then(serde_json::Value::as_str),
                    Some("server.sandbox.socket-tree")
                );
                let msg = w0
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .ok_or("missing W034 message")?;
                let expected_comp_frag =
                    format!("first untrusted component '{expected_w034_comp}'");
                assert!(
                    msg.contains(&expected_comp_frag),
                    "{label}: expected {expected_comp_frag:?} in W034 message: {msg:?}"
                );
                if expect_gw_reason {
                    assert!(
                        msg.contains("group or other writable"),
                        "{label}: expected group-writable reason in W034 message: {msg:?}"
                    );
                }
            }
            other => return Err(format!("unhandled parity command label: {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn plain_check_accepts_trust_socket_producer_and_018_baseline_rejects_it() -> TestResult {
    let tmp = TempDir::new("check-018")?;
    let base_kdl = r#"
server {
    listen ":443"
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
    sandbox {
        user "miraserve"
        landlock #true
        seccomp "strict"
    }
}
site "probe.example" {
    route "/" {
        respond 404
    }
}
"#;
    let with_tsp_kdl = r#"
server {
    listen ":443"
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
    sandbox {
        user "miraserve"
        landlock #true
        seccomp "strict"
        trust-socket-producer dir="/run/php" user="www-data"
    }
}
site "probe.example" {
    route "/" {
        respond 404
    }
}
"#;
    let base_cfg = tmp.path.join("tiny_base.kdl");
    let tsp_cfg = tmp.path.join("tiny_tsp.kdl");
    fs::write(&base_cfg, base_kdl)?;
    fs::write(&tsp_cfg, with_tsp_kdl)?;

    let cand = fs::canonicalize(miraserve_bin())?;
    let tsp_s = tsp_cfg.to_string_lossy().into_owned();
    let base_s = base_cfg.to_string_lossy().into_owned();

    // On this build, plain `miraserve check <cfg>` exits 0 with the usual "is valid" output.
    let cand_out = run_bin(&cand, &["check".to_owned(), tsp_s.clone()], &tmp.path)?;
    assert_eq!(
        cand_out.status.code(),
        Some(0),
        "expected exit 0 on candidate build:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&cand_out.stdout),
        String::from_utf8_lossy(&cand_out.stderr),
    );
    let cand_stdout = String::from_utf8(cand_out.stdout)?;
    assert!(
        cand_stdout.starts_with("OK: ") && cand_stdout.contains("is valid"),
        "expected usual 'OK: ... is valid' stdout, got:\n{cand_stdout}"
    );
    assert!(
        cand_out.stderr.is_empty(),
        "expected empty stderr on clean plain check, got:\n{}",
        String::from_utf8_lossy(&cand_out.stderr)
    );

    // When `MIRASERVE_BASELINE_018_BIN` is supplied (required when
    // `MIRASERVE_REQUIRE_BASELINE_018=1`, skipped cleanly when unset), verify that the 0.1.8
    // binary accepts the base config and rejects the config with `trust-socket-producer`
    // with a non-zero exit and an E-code error.
    let Some(base_018) = resolve_external_baseline_bin(
        "MIRASERVE_BASELINE_018_BIN",
        Some("MIRASERVE_REQUIRE_BASELINE_018"),
        &cand,
    )?
    else {
        return Ok(());
    };

    let base_ok = run_bin(&base_018, &["check".to_owned(), base_s], &tmp.path)?;
    assert_eq!(
        base_ok.status.code(),
        Some(0),
        "expected 0.1.8 baseline to accept base config without trust-socket-producer:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&base_ok.stdout),
        String::from_utf8_lossy(&base_ok.stderr),
    );
    assert_eq!(base_ok.stderr.len(), 0);
    assert!(
        String::from_utf8_lossy(&base_ok.stdout).contains("is valid"),
        "expected 0.1.8 baseline stdout to contain 'is valid':\n{}",
        String::from_utf8_lossy(&base_ok.stdout)
    );

    let text_rej = run_bin(&base_018, &["check".to_owned(), tsp_s.clone()], &tmp.path)?;
    assert_eq!(
        text_rej.status.code(),
        Some(1),
        "expected 0.1.8 baseline to reject trust-socket-producer with exit 1"
    );
    assert_eq!(text_rej.stdout.len(), 0);
    let text_stderr = String::from_utf8_lossy(&text_rej.stderr);
    assert!(
        text_stderr.contains("E002") && text_stderr.contains("trust-socket-producer"),
        "expected 0.1.8 plain check stderr to report E002 for trust-socket-producer, got:\n{text_stderr}"
    );

    let json_rej = run_bin(
        &base_018,
        &[
            "check".to_owned(),
            "--format".to_owned(),
            "json".to_owned(),
            tsp_s,
        ],
        &tmp.path,
    )?;
    assert_eq!(
        json_rej.status.code(),
        Some(1),
        "expected 0.1.8 JSON check to reject trust-socket-producer with exit 1"
    );
    assert_eq!(json_rej.stderr.len(), 0);
    let json_val: serde_json::Value = serde_json::from_slice(&json_rej.stdout)?;
    assert_eq!(json_val.get("valid"), Some(&serde_json::Value::Bool(false)));
    let errors = json_val
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing errors array in 0.1.8 JSON output")?;
    assert_eq!(
        errors.len(),
        1,
        "expected exactly 1 error in 0.1.8 JSON output: {json_val}"
    );
    let err0 = errors.first().ok_or("missing 0.1.8 error entry")?;
    assert_eq!(
        err0.get("code").and_then(serde_json::Value::as_str),
        Some("E002"),
        "expected E002 in 0.1.8 JSON output: {json_val}"
    );
    assert!(
        err0.get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m.contains("trust-socket-producer")),
        "expected E002 message to name trust-socket-producer: {json_val}"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn same_filename_producer_only_panel_check_preserves_bytes_and_span_lengths() -> TestResult {
    let tmp = TempDir::new("same-file")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    fs::write(www.join("index.html"), b"ok")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "panel.example.test")?;

    // Place a warning-bearing directive (`seccomp "off"`) followed by `landlock #true` and a
    // blank line before the appended line so earlier diagnostic line/column offsets, span lengths,
    // and miette's 1-line trailing context snippet stay identical.
    let cfg_path = tmp.path.join("panel.kdl");
    let make_panel = |extra_line: &str| {
        format!(
            r#"
server {{
    listen "127.0.0.1:18443" protocols="h1"
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        min-version "1.3"
        pqc-hybrid #true
        cert "{cert}"
        key "{key}"
    }}
    sandbox {{
        seccomp "off"
        landlock #true

{extra_line}
    }}
}}
site "panel.example.test" {{
    root "{www}"
}}
"#,
            cert = kdl_path(&cert),
            key = kdl_path(&key),
            www = kdl_path(&www),
        )
    };
    let baseline_kdl = make_panel("");
    let appended_kdl =
        make_panel("        trust-socket-producer dir=\"/run/php\" user=\"www-data\"");

    let bin = miraserve_bin();
    let modes: &[&[&str]] = &[
        &["check", "--fs", "--strict"],
        &["check", "--fs", "--strict", "--format", "json"],
        &["check", "--fs", "--strict", "--allow-warning", "W003"],
        &[
            "check",
            "--fs",
            "--strict",
            "--allow-warning",
            "W003",
            "--format",
            "json",
        ],
        &["check", "--fs", "--writable-set"],
    ];

    fs::write(&cfg_path, &baseline_kdl)?;
    let mut base_outs = Vec::new();
    for args in modes {
        let out = Command::new(&bin).args(*args).arg(&cfg_path).output()?;
        base_outs.push(out);
    }
    let base_strict_json: serde_json::Value = serde_json::from_slice(
        &base_outs
            .get(1)
            .ok_or("missing baseline strict json output")?
            .stdout,
    )?;
    let base_warn_codes: Vec<Option<&str>> = base_strict_json
        .get("warnings")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing warnings array")?
        .iter()
        .map(|w| w.get("code").and_then(serde_json::Value::as_str))
        .collect();
    let expect_w035 = host_expects_landlock_w035();
    let expected_warn_codes = if expect_w035 {
        vec![Some("W003"), Some("W035")]
    } else {
        vec![Some("W003")]
    };
    assert_eq!(
        base_warn_codes, expected_warn_codes,
        "unexpected baseline panel warnings: {base_strict_json}"
    );
    let expected_exits = [
        Some(1),
        Some(1),
        Some(i32::from(expect_w035)),
        Some(i32::from(expect_w035)),
        Some(0),
    ];
    let base_norm_out = Command::new(&bin)
        .args(["check", "--format", "json", "--dump-normalized"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(base_norm_out.status.code(), Some(0));
    assert_eq!(base_norm_out.stderr.len(), 0);
    let base_norm: serde_json::Value = serde_json::from_slice(&base_norm_out.stdout)?;

    fs::write(&cfg_path, &appended_kdl)?;
    for (idx, args) in modes.iter().enumerate() {
        let out = Command::new(&bin).args(*args).arg(&cfg_path).output()?;
        let base = base_outs.get(idx).ok_or("missing baseline output")?;
        let expected_exit = expected_exits
            .get(idx)
            .copied()
            .ok_or("missing expected exit code")?;
        assert_eq!(
            base.status.code(),
            expected_exit,
            "mode {args:?} baseline exit"
        );
        assert_eq!(out.status.code(), base.status.code(), "mode {args:?} exit");
        assert_eq!(out.stdout, base.stdout, "mode {args:?} stdout");
        assert_eq!(out.stderr, base.stderr, "mode {args:?} stderr");
        if args.contains(&"json") {
            assert_eq!(out.stderr.len(), 0, "mode {args:?} expected empty stderr");
            let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert_eq!(val.get("errors"), Some(&serde_json::json!([])));
            assert_eq!(
                val.pointer("/warnings/0/code")
                    .and_then(serde_json::Value::as_str),
                Some("W003")
            );
            let w0 = val
                .pointer("/warnings/0/location")
                .ok_or("missing W003 location")?;
            assert!(
                w0.get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .is_some()
            );
            assert!(
                w0.get("length")
                    .and_then(serde_json::Value::as_u64)
                    .is_some_and(|n| n > 0),
                "expected non-zero span length: {w0}"
            );
        }
    }

    let prod_norm_out = Command::new(&bin)
        .args(["check", "--format", "json", "--dump-normalized"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(prod_norm_out.status.code(), Some(0));
    assert_eq!(prod_norm_out.stderr.len(), 0);
    let mut prod_norm: serde_json::Value = serde_json::from_slice(&prod_norm_out.stdout)?;
    let removed = prod_norm
        .pointer_mut("/config/server/sandbox")
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|m| m.remove("trusted_socket_producers"));
    assert_eq!(
        removed,
        Some(serde_json::json!([{ "dir": "/run/php", "user": "www-data" }]))
    );
    assert_eq!(prod_norm, base_norm);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn shared_config_keyd_publish_deploy_and_service_generate() -> TestResult {
    let tmp = TempDir::new("shared-cli")?;
    let www = tmp.path.join("www");
    let pub_store = tmp.path.join("releases").join("app");
    let bundle_src = tmp.path.join("bundle_src");
    let pub_keys = tmp.path.join("pub_keys");
    for d in [&www, &pub_store, &bundle_src, &pub_keys] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        set_mode(d, 0o750)?;
    }
    fs::write(www.join("index.html"), b"ok")?;
    fs::write(bundle_src.join("index.html"), b"<h1>deployed</h1>\n")?;
    let (cert, key) = generate_dev_cert(&tmp.path, "shared.example.test")?;

    let bin = miraserve_bin();
    let pub_secret = pub_keys.join("publisher.key");
    let pub_public = pub_keys.join("publisher.pub");
    let kg = Command::new(&bin)
        .args(["publish", "keygen", "--secret"])
        .arg(&pub_secret)
        .arg("--public")
        .arg(&pub_public)
        .output()?;
    assert!(
        kg.status.success(),
        "publish keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );

    let render_shared = |producer_line: &str| {
        format!(
            r#"
server {{
    listen "127.0.0.1:18443" protocols="h1"
    timeouts {{
        graceful-drain "47s"
    }}
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
    tls {{
        min-version "1.3"
        pqc-hybrid #true
        cert "{cert}"
        key "{key}"
    }}
    sandbox {{
        landlock #true
        seccomp "strict"
        read-tree "/home"
{producer_line}
    }}
}}
site "shared.example.test" {{
    root "{www}"
}}
site "pub.example.test" {{
    ai-publish {{
        storage "{store}"
        site-id "fixture-pub-site"
        keep-versions 3
        require-signature "ed25519:{pub_key}"
    }}
}}
"#,
            cert = kdl_path(&cert),
            key = kdl_path(&key),
            www = kdl_path(&www),
            store = kdl_path(&pub_store),
            pub_key = kdl_path(&pub_public),
        )
    };

    let cfg_path = tmp.path.join("shared.kdl");
    fs::write(&cfg_path, render_shared(""))?;
    let svc_base = Command::new(&bin)
        .args(["service", "generate", "--target", "systemd", "--config"])
        .arg(&cfg_path)
        .output()?;

    fs::write(
        &cfg_path,
        render_shared("        trust-socket-producer dir=\"/run/php\" user=\"www-data\""),
    )?;
    let svc_prod = Command::new(&bin)
        .args(["service", "generate", "--target", "systemd", "--config"])
        .arg(&cfg_path)
        .output()?;

    assert_eq!(svc_base.status.code(), Some(0));
    assert_eq!(svc_prod.status.code(), Some(0));
    assert_eq!(svc_prod.stderr.len(), 0);
    let unit_text = String::from_utf8(svc_prod.stdout.clone())?;
    assert_eq!(
        active_systemd_service_values(&unit_text, "TimeoutStopSec"),
        vec!["62s"],
        "expected one active [Service] config-derived TimeoutStopSec=62s in unit:\n{unit_text}"
    );
    assert_eq!(
        active_systemd_service_values(&unit_text, "ProtectHome"),
        vec!["read-only"],
        "expected one active [Service] config-derived ProtectHome=read-only in unit:\n{unit_text}"
    );
    assert_eq!(svc_base.stdout, svc_prod.stdout);
    assert_eq!(svc_base.stderr, svc_prod.stderr);

    // `miraserve publish deploy <fixture-dir> --config <file> --site <fixture-site>`:
    // must load the config containing `trust-socket-producer` and apply the site's
    // `require-signature` policy.
    let deploy_unsigned = Command::new(&bin)
        .args(["publish", "deploy"])
        .arg(&bundle_src)
        .args(["--config"])
        .arg(&cfg_path)
        .args(["--site", "fixture-pub-site"])
        .output()?;
    assert_eq!(
        deploy_unsigned.status.code(),
        Some(1),
        "unsigned deploy must fail configured require-signature policy with exit 1"
    );
    assert_eq!(deploy_unsigned.stdout.len(), 0);
    let unsigned_stderr = String::from_utf8_lossy(&deploy_unsigned.stderr);
    assert!(
        unsigned_stderr.contains("bundle is missing required Ed25519 signature"),
        "expected unsigned deploy refusal due to require-signature policy, got:\n{unsigned_stderr}"
    );

    let deploy_signed = Command::new(&bin)
        .args(["publish", "deploy"])
        .arg(&bundle_src)
        .args(["--config"])
        .arg(&cfg_path)
        .args(["--site", "fixture-pub-site", "--key"])
        .arg(&pub_secret)
        .args(["--format", "json"])
        .output()?;
    assert_eq!(
        deploy_signed.status.code(),
        Some(0),
        "publish deploy failed: {}",
        String::from_utf8_lossy(&deploy_signed.stderr)
    );
    assert_eq!(deploy_signed.stderr.len(), 0);
    let deploy_meta: serde_json::Value = serde_json::from_slice(&deploy_signed.stdout)?;
    assert_eq!(
        deploy_meta
            .get("site_id")
            .and_then(serde_json::Value::as_str),
        Some("fixture-pub-site")
    );
    assert_eq!(
        deploy_meta
            .get("signature_verified")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "expected signature_verified=true from site policy: {deploy_meta}"
    );

    // `miraserve keyd --check-storage` (text and JSON, when non-root on Linux/macOS):
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if !rustix::process::geteuid().is_root() {
        let keyd_prod = Command::new(&bin)
            .args(["keyd", "--check-storage", "--format", "json", "--config"])
            .arg(&cfg_path)
            .output()?;
        let keyd_text_prod = Command::new(&bin)
            .args(["keyd", "--check-storage", "--format", "text", "--config"])
            .arg(&cfg_path)
            .output()?;
        fs::write(&cfg_path, render_shared(""))?;
        let keyd_base = Command::new(&bin)
            .args(["keyd", "--check-storage", "--format", "json", "--config"])
            .arg(&cfg_path)
            .output()?;
        let keyd_text_base = Command::new(&bin)
            .args(["keyd", "--check-storage", "--format", "text", "--config"])
            .arg(&cfg_path)
            .output()?;
        assert_eq!(keyd_prod.stderr.len(), 0);
        let report: serde_json::Value = serde_json::from_slice(&keyd_prod.stdout)?;
        let passed = report
            .get("passed")
            .and_then(serde_json::Value::as_bool)
            .ok_or("missing boolean 'passed' in keyd --check-storage report")?;
        assert_eq!(
            keyd_prod.status.code(),
            Some(i32::from(!passed)),
            "keyd --check-storage exit code disagrees with report 'passed': {report}"
        );
        assert!(
            report
                .get("global_error")
                .is_some_and(serde_json::Value::is_null),
            "unexpected keyd global_error: {report}"
        );
        let keys = report
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or("missing keys array in keyd --check-storage report")?;
        assert_eq!(
            keys.len(),
            1,
            "expected single configured server-default slot: {report}"
        );
        let slot0 = keys.first().ok_or("missing server-default slot")?;
        assert_eq!(
            slot0.get("slot").and_then(serde_json::Value::as_str),
            Some("server-default")
        );
        assert_eq!(
            slot0.get("origin").and_then(serde_json::Value::as_str),
            Some("config")
        );
        assert_eq!(
            slot0.get("passed").and_then(serde_json::Value::as_bool),
            Some(passed)
        );
        assert_eq!(
            slot0.get("reason").is_some_and(serde_json::Value::is_null),
            passed,
            "slot reason nullness must match slot passed flag: {report}"
        );
        assert_eq!(keyd_prod.status.code(), keyd_base.status.code());
        assert_eq!(keyd_prod.stdout, keyd_base.stdout);
        assert_eq!(keyd_prod.stderr, keyd_base.stderr);

        assert_eq!(keyd_text_prod.status.code(), Some(i32::from(!passed)));
        assert_eq!(keyd_text_prod.stderr.len(), 0);
        let text_report = String::from_utf8(keyd_text_prod.stdout.clone())?;
        let text_lines: Vec<&str> = text_report.lines().collect();
        assert_eq!(
            text_lines.len(),
            3,
            "expected environment + note + single slot line:\n{text_report}"
        );
        let expected_slot_prefix = if passed {
            "slot server-default: OK origin=config "
        } else {
            "slot server-default: FAIL origin=config "
        };
        assert!(
            text_lines
                .get(2)
                .is_some_and(|l| l.starts_with(expected_slot_prefix)),
            "expected single server-default origin=config slot line ({expected_slot_prefix:?}):\n{text_report}"
        );
        assert_eq!(keyd_text_prod.status.code(), keyd_text_base.status.code());
        assert_eq!(keyd_text_prod.stdout, keyd_text_base.stdout);
        assert_eq!(keyd_text_prod.stderr, keyd_text_base.stderr);
    }

    Ok(())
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
fn reload_status_sha(pid_file: &Path) -> Result<Option<String>, std::io::Error> {
    let mut os = pid_file.as_os_str().to_os_string();
    os.push(".reload");
    let text = fs::read_to_string(PathBuf::from(os))?;
    Ok(text
        .lines()
        .find_map(|l| l.strip_prefix("config_sha256=").map(str::to_owned)))
}

#[cfg(unix)]
fn count_confinement_warnings(log_path: &Path) -> Result<usize, std::io::Error> {
    let text = fs::read_to_string(log_path)?;
    Ok(text
        .lines()
        .filter(|l| l.contains("hot reload ignored changed `server.sandbox` confinement"))
        .count())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn four_state_live_reload_tracks_startup_restart_list_and_prev_warning() -> TestResult {
    use std::process::Stdio;

    let tmp = TempDir::new("live-reload")?;
    let www = tmp.path.join("www");
    let log_dir = tmp.path.join("logs");
    fs::create_dir_all(&www)?;
    fs::create_dir_all(&log_dir)?;
    fs::write(www.join("index.html"), b"ok")?;
    let host = "reload-tsp.example.test";
    let (cert, key) = generate_dev_cert(&tmp.path, host)?;

    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);

    let cfg_path = tmp.path.join("miraserve.kdl");
    let runtime_log = log_dir.join("runtime.log");
    let pid_file = tmp.path.join("miraserve.pid");

    let write_state = |seccomp: &str, producer_lines: &str| -> Result<String, std::io::Error> {
        let src = render_base_kdl(port, &cert, &key, &www, host, seccomp, producer_lines, "");
        fs::write(&cfg_path, &src)?;
        Ok(miraserve_tls::sha256_hex(src.as_bytes()))
    };

    // State 1: clean startup (`seccomp "strict"`, no trust-socket-producer).
    let _sha0 = write_state("strict", "")?;
    let child = Command::new(miraserve_bin())
        .args(["run", "--no-sandbox", "--log-max-bytes", "0"])
        .arg(&cfg_path)
        .args(["--log-file"])
        .arg(&runtime_log)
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
    assert_eq!(count_confinement_warnings(&runtime_log)?, 0);

    let run_reload_json = || -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let out = Command::new(miraserve_bin())
            .args(["reload", "--pid-file"])
            .arg(&pid_file)
            .args(["--config"])
            .arg(&cfg_path)
            .args(["--format", "json"])
            .output()?;
        assert_eq!(
            out.status.code(),
            Some(0),
            "reload failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(out.stderr.len(), 0);
        Ok(serde_json::from_slice(&out.stdout)?)
    };

    // Producer-only edit from clean startup: empty restart_required, 0 confinement warnings,
    // exact candidate source SHA-256 recorded.
    let sha1 = write_state(
        "strict",
        "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
    )?;
    let ack1 = run_reload_json()?;
    assert_eq!(ack1.get("outcome"), Some(&serde_json::json!("committed")));
    assert_eq!(ack1.get("restart_required"), Some(&serde_json::json!([])));
    assert_eq!(reload_status_sha(&pid_file)?, Some(sha1));
    assert_eq!(count_confinement_warnings(&runtime_log)?, 0);

    // State 2: committable runtime confinement edit (`seccomp "standard"`).
    // Pending restart list gains `server.sandbox` and 1 confinement warning is logged.
    let sha2 = write_state(
        "standard",
        "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
    )?;
    let ack2 = run_reload_json()?;
    assert_eq!(ack2.get("outcome"), Some(&serde_json::json!("committed")));
    assert_eq!(
        ack2.get("restart_required"),
        Some(&serde_json::json!(["server.sandbox"]))
    );
    assert_eq!(reload_status_sha(&pid_file)?, Some(sha2));
    assert_eq!(count_confinement_warnings(&runtime_log)?, 1);

    // State 3: producer-only edit while confinement restart is pending.
    // Must RETAIN `server.sandbox` against startup config while emitting NO fresh warning.
    let sha3 = write_state(
        "standard",
        "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"\n        trust-socket-producer dir=\"/run/miraserve-keyd\" user=\"miraserve-keyd\"",
    )?;
    let ack3 = run_reload_json()?;
    assert_eq!(ack3.get("outcome"), Some(&serde_json::json!("committed")));
    assert_eq!(
        ack3.get("restart_required"),
        Some(&serde_json::json!(["server.sandbox"]))
    );
    assert_eq!(reload_status_sha(&pid_file)?, Some(sha3));
    assert_eq!(
        count_confinement_warnings(&runtime_log)?,
        1,
        "producer-only edit must not emit a fresh confinement warning"
    );

    // Also verify exact text-mode wording for pending restart on another producer-only edit.
    let sha3b = write_state(
        "standard",
        "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
    )?;
    let text_out = Command::new(miraserve_bin())
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .args(["--config"])
        .arg(&cfg_path)
        .output()?;
    assert_eq!(text_out.status.code(), Some(0));
    assert_eq!(text_out.stderr.len(), 0);
    let text_stdout = String::from_utf8(text_out.stdout)?;
    let expected_ok_line =
        format!("OK: MiraServe PID {pid_str} reloaded successfully (generation 5)");
    assert_eq!(
        text_stdout.lines().collect::<Vec<_>>(),
        vec![
            expected_ok_line.as_str(),
            "restart required: server.sandbox changed; the running server keeps the previous value until MiraServe restarts",
        ],
        "unexpected restart-required reload text stdout:\n{text_stdout}"
    );
    assert_eq!(reload_status_sha(&pid_file)?, Some(sha3b));
    assert_eq!(count_confinement_warnings(&runtime_log)?, 1);

    // State 4: revert the runtime confinement edit back to `"strict"` while keeping
    // `trust-socket-producer`. Restart list clears against startup, and warning emits for
    // the prev->next confinement transition.
    let sha4 = write_state(
        "strict",
        "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
    )?;
    let ack4 = run_reload_json()?;
    assert_eq!(ack4.get("outcome"), Some(&serde_json::json!("committed")));
    assert_eq!(ack4.get("restart_required"), Some(&serde_json::json!([])));
    assert_eq!(reload_status_sha(&pid_file)?, Some(sha4));
    assert_eq!(count_confinement_warnings(&runtime_log)?, 2);

    let _ = Command::new("kill").args(["-TERM", &pid_str]).status();
    let child_out = child.wait_with_output()?;
    assert!(
        child_out.status.success(),
        "server exit failed: {}",
        String::from_utf8_lossy(&child_out.stderr)
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_reload_refusal_text_unchanged_with_trust_socket_producer() -> TestResult {
    use std::io::Write as _;

    let tmp = TempDir::new("win-reload")?;
    let www = tmp.path.join("www");
    fs::create_dir_all(&www)?;
    let (cert, key) = generate_dev_cert(&tmp.path, "win.example.test")?;
    let cfg_path = tmp.path.join("miraserve.kdl");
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

    let bin = miraserve_bin();
    fs::write(
        &cfg_path,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "win.example.test",
            "strict",
            "",
            "",
        ),
    )?;
    let base_out = Command::new(&bin)
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .args(["--config"])
        .arg(&cfg_path)
        .output()?;

    fs::write(
        &cfg_path,
        render_base_kdl(
            18443,
            &cert,
            &key,
            &www,
            "win.example.test",
            "strict",
            "        trust-socket-producer dir=\"/run/php\" user=\"www-data\"",
            "",
        ),
    )?;
    let prod_out = Command::new(&bin)
        .args(["reload", "--pid-file"])
        .arg(&pid_file)
        .args(["--config"])
        .arg(&cfg_path)
        .output()?;
    drop(pid_handle);

    assert_eq!(base_out.status.code(), Some(1));
    assert_eq!(base_out.stdout.len(), 0);
    assert_eq!(prod_out.status.code(), base_out.status.code());
    assert_eq!(prod_out.stdout, base_out.stdout);
    assert_eq!(prod_out.stderr, base_out.stderr);
    let stderr = String::from_utf8(prod_out.stderr)?;
    assert_eq!(
        stderr,
        "error: POSIX SIGHUP reload signaling for PID 4242 is only supported on Unix; restart the service on Windows\n",
        "unexpected Windows reload refusal: {stderr:?}"
    );
    Ok(())
}
