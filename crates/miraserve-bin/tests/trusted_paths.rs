//! Integration tests for `miraserve check --fs --trusted-paths` (`W034`).
//!
//! Covers CLI flag validation, `--help` wording, non-Linux note, Linux real-filesystem walker
//! semantics, filesystem/mount guard, JSON/text output, `--strict` / `--allow-warning W034`,
//! `openat2` refusal, frozen `W029`, and root-only real multi-UID ownership + socket-producer cases.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "../../miraserve-config/tests/common/mod.rs"]
mod kdl_test_util;

use kdl_test_util::kdl_escape_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn miraserve_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

fn make_temp_base(tag: &str) -> Result<PathBuf, std::io::Error> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = PathBuf::from(format!("/tmp/ms-tp-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    #[cfg(unix)]
    set_mode(&base, 0o750)?;
    Ok(base)
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

fn gen_dev_cert(dir: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let cert = dir.join("server.crt");
    let key = dir.join("server.key");
    let out = Command::new(miraserve_bin())
        .args(["cert", "generate-dev", "--hosts", "tp.example", "--cert"])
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

// ---------------------------------------------------------------------------
// Test F: CLI flag contract (cross-platform)
// ---------------------------------------------------------------------------

#[test]
fn flag_trusted_paths_without_fs_is_usage_error() -> TestResult {
    let base = make_temp_base("flag-no-fs")?;
    let cfg = base.join("min.kdl");
    fs::write(&cfg, "server { listen \":443\" }\n")?;

    let out = Command::new(miraserve_bin())
        .args(["check", "--trusted-paths"])
        .arg(&cfg)
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(String::from_utf8(out.stdout)?, "");
    assert_eq!(
        String::from_utf8(out.stderr)?,
        "error: --trusted-paths requires --fs\n"
    );

    // Same exit status style as neighbouring `--writable-set --format json` error.
    let neighbor = Command::new(miraserve_bin())
        .args(["check", "--writable-set", "--format", "json"])
        .arg(&cfg)
        .output()?;
    assert_eq!(out.status.code(), neighbor.status.code());

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[test]
fn check_help_describes_trusted_paths_flag() -> TestResult {
    let out = Command::new(miraserve_bin())
        .args(["check", "--help"])
        .output()?;
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8(out.stdout)?;
    let start = help
        .find("--trusted-paths")
        .ok_or("missing --trusted-paths in help")?;
    let rest = help.get(start..).unwrap_or("");
    let end = rest.find("  --acme-dir").unwrap_or(rest.len());
    let flag_help = rest.get(..end).unwrap_or(rest);
    let norm = flag_help.split_whitespace().collect::<Vec<_>>().join(" ");
    let expected = concat!(
        "--trusted-paths ",
        "Opt-in Linux-only check (requires `--fs`) that walks `server.sandbox` `socket-tree` roots, ",
        "exact `fastcgi-pass` Unix sockets, `server.tls.keyd-socket` (Unix endpoint), ",
        "the ACME directory when `--acme-dir` or `server.tls.acme` is configured (default `.miraserve-acme`), ",
        "rotating log parent directories (`--log-file` / `--access-log` when `--log-max-bytes > 0`, and `--security-log` when set), ",
        "and each site's configured `ai-publish.storage` directory (stopping at the store directory itself). ",
        "Reports `W034` for the first trust or inspection problem encountered on a path ",
        "(including a missing publish-store directory), with component, owner, and mode when supplied; ",
        "an absent exact socket beneath a trusted existing parent can produce an informational note—run ",
        "the check again after its producer creates the socket. ",
        "Run as the service account, or as root with `server.sandbox.user` set, against the same root ",
        "and mount namespace the service uses, using a dedicated service account and ordinary local ",
        "filesystems with identity UID mapping; keep mounts unchanged during the check, inspect ",
        "alternate writable views separately, and verify service-user write access to the publish store ",
        "and the ownership and permissions of its contents. ",
        "`W034` counts as a warning for `--strict` unless allowed with `--allow-warning W034`, ",
        "and existing `--fs` probes run as usual. ",
        "The additional trusted-path walk reads metadata on configured paths (reading a symbolic link can update its access time) ",
        "and reads system files for UID mapping, symlink protection, and `server.sandbox.user` lookup",
    );
    assert_eq!(norm, expected);
    let lower = norm.to_ascii_lowercase();
    for forbidden in [
        "never",
        "always",
        "every component",
        "cannot pass",
        "verified local filesystem",
        "established",
        "does not exist",
        "opens no file for reading",
        "absent prefixes",
        "race-free",
        "secure layout",
        "changes nothing",
        "outside this check",
        "not looked at yet",
        "guarantee",
        "safe",
        "secure",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden '{forbidden}' in help:\n{norm}"
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_trusted_paths_prints_plain_note_and_zero_w034() -> TestResult {
    let base = make_temp_base("nonlinux")?;
    let (cert, key) = gen_dev_cert(&base)?;
    let root = base.join("www");
    fs::create_dir_all(&root)?;
    let cfg = base.join("site.kdl");
    fs::write(
        &cfg,
        format!(
            "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
             site \"tp.example\" {{ root \"{}\" }}\n",
            kdl_escape_path(&cert),
            kdl_escape_path(&key),
            kdl_escape_path(&root),
        ),
    )?;
    let note_line = "note: Run `--fs --trusted-paths` on Linux.\n";

    let text = Command::new(miraserve_bin())
        .args(["check", "--fs", "--strict", "--trusted-paths"])
        .arg(&cfg)
        .output()?;
    assert_eq!(text.status.code(), Some(0));
    let stdout = String::from_utf8(text.stdout)?;
    let stderr = String::from_utf8(text.stderr)?;
    assert!(stdout.contains(note_line), "stdout:\n{stdout}");
    assert!(!stderr.contains("W034"), "stderr:\n{stderr}");

    let json_out = Command::new(miraserve_bin())
        .args([
            "check",
            "--fs",
            "--strict",
            "--trusted-paths",
            "--format",
            "json",
        ])
        .arg(&cfg)
        .output()?;
    assert_eq!(json_out.status.code(), Some(0));
    let val: serde_json::Value = serde_json::from_slice(&json_out.stdout)?;
    assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(true)));
    assert_eq!(
        val.get("warnings")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0),
        "warnings: {val}"
    );
    assert_eq!(
        val.get("notes"),
        Some(&serde_json::json!(["Run `--fs --trusted-paths` on Linux."]))
    );

    // `--writable-set` keeps stdout machine-readable and prints the note on stderr.
    let ws = Command::new(miraserve_bin())
        .args(["check", "--fs", "--trusted-paths", "--writable-set"])
        .arg(&cfg)
        .output()?;
    assert_eq!(ws.status.code(), Some(0));
    let ws_out = String::from_utf8(ws.stdout)?;
    let ws_err = String::from_utf8(ws.stderr)?;
    assert!(ws_out.starts_with("landlock "), "stdout:\n{ws_out}");
    assert!(!ws_out.contains("note:"), "stdout:\n{ws_out}");
    assert_eq!(ws_err, note_line);

    // `--quiet` keeps stdout empty and prints the note on stderr.
    let q = Command::new(miraserve_bin())
        .args(["check", "--fs", "--trusted-paths", "--quiet"])
        .arg(&cfg)
        .output()?;
    assert_eq!(q.status.code(), Some(0));
    assert_eq!(String::from_utf8(q.stdout)?, "");
    assert_eq!(String::from_utf8(q.stderr)?, note_line);

    // Invalid KDL with `--trusted-paths` still carries the Linux-only note.
    let bad_cfg = base.join("bad.kdl");
    fs::write(&bad_cfg, "not valid kdl {{{")?;
    let bad_json = Command::new(miraserve_bin())
        .args(["check", "--fs", "--trusted-paths", "--format", "json"])
        .arg(&bad_cfg)
        .output()?;
    assert_eq!(bad_json.status.code(), Some(1));
    let bad_val: serde_json::Value = serde_json::from_slice(&bad_json.stdout)?;
    assert_eq!(
        bad_val.get("notes"),
        Some(&serde_json::json!(["Run `--fs --trusted-paths` on Linux."]))
    );

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

// ---------------------------------------------------------------------------
// Test S & Linux F: real Linux filesystem trees, zero timing, literal asserts
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    const NARROWED_NOTE_LITERAL: &str =
        "trusted-paths: selected socket, ACME, rotating-log and publish-store paths";

    const TREE_WR_LITERAL: &str = "group or other writable";

    fn fs_magic_of(path: &str) -> Result<u32, std::io::Error> {
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        let sf = rustix::fs::fstatfs(&fd).map_err(std::io::Error::from)?;
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        Ok(sf.f_type as u32)
    }

    fn is_accepted_local_fs(m: u32) -> bool {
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

    /// Returns `true` when both `/` and `/tmp` sit on an accepted non-stacking local POSIX
    /// filesystem (e.g. ext4/xfs/btrfs/tmpfs, not overlayfs). When running inside an overlayfs
    /// container, CLI tests that must traverse past `/` report the environment and return early.
    fn require_local_root_fs(test_name: &str) -> Result<bool, std::io::Error> {
        for p in ["/", "/tmp"] {
            let m = fs_magic_of(p)?;
            if !is_accepted_local_fs(m) {
                eprintln!(
                    "skipping {test_name}: {p} is on filesystem 0x{m:x} (not an accepted non-stacking local POSIX filesystem)"
                );
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Asserts that both `/` and `/tmp` sit on an accepted non-stacking local POSIX filesystem.
    /// Used by `#[ignore]`d tests touched in 0.1.8 so they never report success without running.
    fn assert_local_root_fs() -> TestResult {
        for p in ["/", "/tmp"] {
            let m = fs_magic_of(p)?;
            assert!(
                is_accepted_local_fs(m),
                "precondition failed: {p} is on filesystem 0x{m:x} \
                 (requires an accepted non-stacking local POSIX filesystem such as tmpfs/ext4)"
            );
        }
        Ok(())
    }

    fn expected_default_observer_note() -> String {
        let euid = rustix::process::geteuid().as_raw();
        if euid == 0 {
            "trusted-paths: running as root; service uid is unknown, so only uid 0 is trusted (server.sandbox.user is unset)".to_owned()
        } else {
            format!(
                "trusted-paths: trusting uid 0 and service uid {euid} (effective uid of this check)"
            )
        }
    }

    fn run_json(
        args: &[&str],
        cfg: &Path,
    ) -> Result<(Option<i32>, serde_json::Value), Box<dyn std::error::Error>> {
        run_json_in(args, cfg, None)
    }

    fn run_json_in(
        args: &[&str],
        cfg: &Path,
        cwd: Option<&Path>,
    ) -> Result<(Option<i32>, serde_json::Value), Box<dyn std::error::Error>> {
        let mut cmd = Command::new(miraserve_bin());
        cmd.arg("check")
            .args(args)
            .arg("--format")
            .arg("json")
            .arg(cfg);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let out = cmd.output()?;
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            format!(
                "invalid json ({e}); stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            )
        })?;
        Ok((out.status.code(), val))
    }

    fn jstr<'a>(val: &'a serde_json::Value, key: &str) -> Option<&'a str> {
        val.get(key).and_then(serde_json::Value::as_str)
    }

    fn w034s(val: &serde_json::Value) -> Vec<&serde_json::Value> {
        val.get("warnings")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|w| jstr(w, "code") == Some("W034"))
            .collect()
    }

    fn json_array<'a>(
        val: &'a serde_json::Value,
        field: &str,
    ) -> Result<&'a [serde_json::Value], Box<dyn std::error::Error>> {
        val.get(field)
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .ok_or_else(|| format!("missing '{field}' array in JSON: {val}").into())
    }

    fn w029_of(val: &serde_json::Value) -> Vec<&serde_json::Value> {
        val.get("warnings")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|w| jstr(w, "code") == Some("W029"))
            .collect()
    }

    fn note_at(val: &serde_json::Value, idx: usize) -> Option<&str> {
        val.get("notes")
            .and_then(serde_json::Value::as_array)
            .and_then(|a| a.get(idx))
            .and_then(serde_json::Value::as_str)
    }

    #[test]
    fn linux_narrowed_scope_note_always_emitted_in_json_and_text() -> TestResult {
        let base = make_temp_base("narrowed-note")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        fs::create_dir_all(&docroot)?;
        set_mode(&docroot, 0o750)?;

        // Minimal config with no covered path classes: runs on every Linux filesystem (including
        // overlayfs) and every UID with zero W034 and always reaches the updated narrowed note.
        let clean_cfg = base.join("clean.kdl");
        fs::write(
            &clean_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"tp.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;

        let (code, val) = run_json(&["--fs", "--no-sandbox", "--trusted-paths"], &clean_cfg)?;
        assert_eq!(code, Some(0), "clean json: {val}");
        assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert!(w034s(&val).is_empty(), "expected 0 W034, got: {val}");
        assert_eq!(
            note_at(&val, 0),
            Some(expected_default_observer_note().as_str())
        );
        assert_eq!(note_at(&val, 1), Some(NARROWED_NOTE_LITERAL));

        let ok_txt = Command::new(miraserve_bin())
            .args(["check", "--fs", "--no-sandbox", "--trusted-paths"])
            .arg(&clean_cfg)
            .output()?;
        assert_eq!(ok_txt.status.code(), Some(0));
        let ok_stdout = String::from_utf8(ok_txt.stdout)?;
        assert!(
            ok_stdout.contains(&format!("note: {NARROWED_NOTE_LITERAL}\n")),
            "stdout:\n{ok_stdout}"
        );

        // Relative FastCGI socket triggers W034 before walking `/`, so failed `--strict` text
        // output reaches the updated narrowed note on stderr on every Linux filesystem.
        let rel_cfg = base.join("rel.kdl");
        fs::write(
            &rel_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"tp.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:rel/pool.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;
        let strict_txt = Command::new(miraserve_bin())
            .args([
                "check",
                "--fs",
                "--no-sandbox",
                "--strict",
                "--trusted-paths",
            ])
            .arg(&rel_cfg)
            .output()?;
        assert_eq!(strict_txt.status.code(), Some(1));
        assert_eq!(String::from_utf8(strict_txt.stdout)?, "");
        let strict_stderr = String::from_utf8(strict_txt.stderr)?;
        assert!(
            strict_stderr.contains(&format!("note: {NARROWED_NOTE_LITERAL}\n")),
            "stderr:\n{strict_stderr}"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[ignore = "requires an accepted local POSIX filesystem at / and /tmp (not overlayfs); run with --ignored in a tmpfs chroot or on a local-fs host"]
    #[allow(clippy::too_many_lines)]
    fn linux_trusted_chain_all_five_classes_and_narrowed_exclusions() -> TestResult {
        assert_local_root_fs()?;
        let base = make_temp_base("clean")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let sock_dir = base.join("php");
        let acme_dir = base.join("acme");
        let log_dir = base.join("logs");
        let uncov_bad = base.join("uncovered_bad");
        let docroot = uncov_bad.join("www");
        let read_tree = uncov_bad.join("rtree");
        for d in [
            &sock_dir, &acme_dir, &log_dir, &uncov_bad, &docroot, &read_tree,
        ] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&acme_dir, 0o700)?;
        // Set the mode on the independent site-root and read-tree fixture.
        set_mode(&uncov_bad, 0o777)?;

        // When running as root, set `sandbox.user "1000"` and chown `acme_dir` to uid 1000
        // because ACME requires service-uid ownership.
        let (sb_user_line, expected_obs) = if euid == 0 {
            rustix::fs::chown(
                &acme_dir,
                Some(rustix::fs::Uid::from_raw(1000)),
                Some(rustix::fs::Gid::from_raw(1000)),
            )?;
            (
                "user \"1000\"; ",
                "trusted-paths: running as root; trusting uid 0 and service uid 1000 (from server.sandbox.user '1000')".to_owned(),
            )
        } else {
            ("", expected_default_observer_note())
        };

        let sock = sock_dir.join("pool.sock");
        let _listener = UnixListener::bind(&sock)?;
        set_mode(&sock, 0o660)?;

        let cfg = base.join("clean.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ {sb_user_line}read-tree \"{}\"; socket-tree \"{}\" }}\n\
                 }}\n\
                 site \"tp.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&read_tree),
                kdl_escape_path(&sock_dir),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock),
            ),
        )?;

        let log_f = log_dir.join("server.log");
        let acc_f = log_dir.join("access.log");
        let (code, val) = run_json(
            &[
                "--fs",
                "--strict",
                "--trusted-paths",
                "--acme-dir",
                &acme_dir.to_string_lossy(),
                "--log-file",
                &log_f.to_string_lossy(),
                "--access-log",
                &acc_f.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;
        assert_eq!(code, Some(0), "clean json: {val}");
        assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert!(w034s(&val).is_empty(), "expected 0 W034, got: {val}");
        assert_eq!(note_at(&val, 0), Some(expected_obs.as_str()));
        assert_eq!(note_at(&val, 1), Some(NARROWED_NOTE_LITERAL));

        // Clean keyd-socket (split-daemon, absent socket in trusted parent) emits 0 W034
        // AND emits the verified-prefix note naming `sock_dir` and `keyd.sock`.
        let keyd_sock = sock_dir.join("keyd.sock");
        let keyd_cfg = base.join("keyd.kdl");
        fs::write(
            &keyd_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                 }}\n\
                 site \"tp.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&keyd_sock),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;
        let (_kcode, kval) = run_json(&["--fs", "--trusted-paths"], &keyd_cfg)?;
        assert!(
            w034s(&kval).is_empty(),
            "clean keyd must emit 0 W034: {kval}"
        );
        assert_eq!(
            note_at(&kval, 2),
            Some(
                format!(
                    "trusted-paths: server.tls.keyd-socket '{}': inspected existing prefix '{}' \
                     (stopped at 'keyd.sock', not found by this lookup)",
                    keyd_sock.display(),
                    sock_dir.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[ignore = "requires an accepted local POSIX filesystem at / and /tmp (not overlayfs); run with --ignored in a tmpfs chroot or on a local-fs host"]
    #[allow(clippy::too_many_lines)]
    fn linux_group_and_other_writable_first_component_strict_allow_and_writable_set() -> TestResult
    {
        assert_local_root_fs()?;
        let base = make_temp_base("writable")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let gw = base.join("gw");
        let ow = gw.join("ow");
        let sock_dir = ow.join("socks");
        fs::create_dir_all(&docroot)?;
        fs::create_dir_all(&sock_dir)?;
        set_mode(&docroot, 0o750)?;
        set_mode(&gw, 0o775)?;
        set_mode(&ow, 0o777)?;
        set_mode(&sock_dir, 0o750)?;
        let sock = sock_dir.join("pool.sock");

        let cfg = base.join("gw.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"tp.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}\" }} }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock),
            ),
        )?;

        // 1. `--strict` fails with exit 1, reporting FIRST untrusted component (`gw`, NOT `ow`!).
        let (code, val) = run_json(&["--fs", "--strict", "--trusted-paths"], &cfg)?;
        assert_eq!(code, Some(1), "strict must fail on W034: {val}");
        assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(false)));
        let ws = w034s(&val);
        assert_eq!(ws.len(), 1, "expected 1 W034: {val}");
        let w = ws.first().copied().ok_or("missing W034")?;
        assert_eq!(jstr(w, "path"), Some("site[0].route[0].fastcgi-pass"));
        assert_eq!(
            jstr(w, "message"),
            Some(
                format!(
                    "site 'tp.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0775): group or other writable",
                    sock.display(),
                    gw.display()
                )
                .as_str()
            )
        );

        // 2. `--allow-warning W034` passes `--strict` (exit 0) while STILL emitting W034!
        let (allow_code, allow_val) = run_json(
            &[
                "--fs",
                "--strict",
                "--trusted-paths",
                "--allow-warning",
                "W034",
            ],
            &cfg,
        )?;
        assert_eq!(
            allow_code,
            Some(0),
            "allow-warning W034 must pass: {allow_val}"
        );
        assert_eq!(allow_val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert_eq!(w034s(&allow_val).len(), 1);

        // 3. Text mode on failed `--strict` prints warning[W034], help, AND both notes on stderr.
        let txt = Command::new(miraserve_bin())
            .args(["check", "--fs", "--strict", "--trusted-paths"])
            .arg(&cfg)
            .output()?;
        assert_eq!(txt.status.code(), Some(1));
        assert_eq!(String::from_utf8(txt.stdout)?, "");
        let stderr = String::from_utf8(txt.stderr)?;
        let expected_warn = format!(
            "warning[W034]: site 'tp.example' FastCGI Unix socket '{}': first untrusted component '{}' \
             (uid {euid}, mode 0775): group or other writable\n",
            sock.display(),
            gw.display()
        );
        assert!(stderr.contains(&expected_warn), "stderr:\n{stderr}");
        assert!(
            stderr.contains("  help: keep every ancestor"),
            "stderr:\n{stderr}"
        );
        assert!(
            stderr.contains(&format!("note: {}\n", expected_default_observer_note())),
            "stderr:\n{stderr}"
        );
        assert!(
            stderr.contains(&format!("note: {NARROWED_NOTE_LITERAL}\n")),
            "stderr:\n{stderr}"
        );

        // 4. `--writable-set` keeps stdout strictly machine-readable (no `note:` lines on stdout)
        //    and emits W034 + trusted-paths notes on stderr.
        let ws_out = Command::new(miraserve_bin())
            .args(["check", "--fs", "--trusted-paths", "--writable-set"])
            .arg(&cfg)
            .output()?;
        assert_eq!(ws_out.status.code(), Some(0));
        let ws_stdout = String::from_utf8(ws_out.stdout)?;
        let ws_stderr = String::from_utf8(ws_out.stderr)?;
        assert!(ws_stdout.starts_with("landlock "), "stdout:\n{ws_stdout}");
        assert!(!ws_stdout.contains("note:"), "stdout:\n{ws_stdout}");
        assert!(ws_stderr.contains("warning[W034]:"), "stderr:\n{ws_stderr}");
        assert!(
            ws_stderr.contains(&format!("note: {}\n", expected_default_observer_note())),
            "stderr:\n{ws_stderr}"
        );

        // 5. `--quiet` keeps stdout empty and still emits W034 + trusted-paths notes on stderr.
        let q_out = Command::new(miraserve_bin())
            .args(["check", "--fs", "--trusted-paths", "--quiet"])
            .arg(&cfg)
            .output()?;
        assert_eq!(q_out.status.code(), Some(0));
        assert_eq!(String::from_utf8(q_out.stdout)?, "");
        let q_stderr = String::from_utf8(q_out.stderr)?;
        assert!(
            q_stderr.contains(&format!("note: {}\n", expected_default_observer_note())),
            "stderr:\n{q_stderr}"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_sticky_directory_existing_trusted_missing_child_and_sticky_leaf() -> TestResult {
        if !require_local_root_fs(
            "linux_sticky_directory_existing_trusted_missing_child_and_sticky_leaf",
        )? {
            return Ok(());
        }
        let base = make_temp_base("sticky")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let sticky = base.join("sticky");
        let existing_child = sticky.join("ok_logs");
        fs::create_dir_all(&docroot)?;
        fs::create_dir_all(&existing_child)?;
        set_mode(&docroot, 0o750)?;
        set_mode(&sticky, 0o1777)?;
        set_mode(&existing_child, 0o750)?;

        // 1. Existing trusted child inside sticky dir -> ACCEPTED (0 W034).
        let ok_log = existing_child.join("server.log");
        let ok_cfg = base.join("sticky_ok.kdl");
        fs::write(
            &ok_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"tp.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;
        let (code, val) = run_json(
            &[
                "--fs",
                "--strict",
                "--trusted-paths",
                "--log-file",
                &ok_log.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &ok_cfg,
        )?;
        assert_eq!(
            code,
            Some(0),
            "existing child in sticky dir must pass: {val}"
        );
        assert!(w034s(&val).is_empty(), "val: {val}");

        // 2. Absent direct child, deeper absent child, AND sticky dir itself as leaf -> REPORTED!
        let missing_direct = sticky.join("absent_acme");
        let missing_deep_dir = sticky.join("absent_mid/leaf_logs");
        let missing_deep_log = missing_deep_dir.join("server.log");
        let miss_cfg = base.join("sticky_miss.kdl");
        fs::write(
            &miss_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }}; sandbox {{ socket-tree \"{}\" }} }}\n\
                 site \"tp.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&sticky),
                kdl_escape_path(&docroot),
            ),
        )?;
        let (_code, mval) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &missing_direct.to_string_lossy(),
                "--log-file",
                &missing_deep_log.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &miss_cfg,
        )?;
        let ws = w034s(&mval);
        assert_eq!(ws.len(), 3, "expected 3 W034s: {mval}");
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("server.sandbox.socket-tree")
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid {euid}, mode 1777): {TREE_WR_LITERAL}",
                    sticky.display(),
                    sticky.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "path")),
            Some("server.tls.acme")
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid {euid}, mode 1777): missing component 'absent_acme' under a writable \
                     parent, and check the owner and mode after creation",
                    missing_direct.display(),
                    sticky.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "path")),
            Some("server.log-file")
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --log-file parent directory '{}': first untrusted component '{}' \
                     (uid {euid}, mode 1777): missing component 'absent_mid' under a writable \
                     parent, and check the owner and mode after creation",
                    missing_deep_dir.display(),
                    sticky.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_symlinks_relative_acme_loop_and_non_lexical_dotdot() -> TestResult {
        use std::os::unix::fs::symlink;

        if !require_local_root_fs("linux_symlinks_relative_acme_loop_and_non_lexical_dotdot")? {
            return Ok(());
        }

        let base = make_temp_base("symlinks")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();

        let good_dir = base.join("good_dir");
        let good_target_a = base.join("good_target_a");
        let good_target_b = base.join("good_target_b");
        let good_sub = good_target_a.join("sub");
        let docroot = base.join("www");
        let bad_dir = base.join("bad_dir");
        let bad_target = bad_dir.join("inner");
        for d in [
            &good_dir,
            &good_target_a,
            &good_target_b,
            &good_sub,
            &docroot,
            &bad_dir,
            &bad_target,
        ] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&bad_dir, 0o777)?;

        let abs_ok_link = good_dir.join("abs_ok");
        symlink(&good_target_a, &abs_ok_link)?;
        let rel_ok_link = good_dir.join("rel_ok");
        symlink("../good_target_b", &rel_ok_link)?;
        let sym_good_sub = good_dir.join("sym_sub");
        symlink(&good_sub, &sym_good_sub)?;
        let bad_tgt_link = good_dir.join("to_bad");
        symlink(&bad_target, &bad_tgt_link)?;
        let bad_dotdot_link = good_dir.join("to_bad_dotdot");
        symlink(bad_dir.join("../good_target_a"), &bad_dotdot_link)?;
        let bad_parent_link = bad_dir.join("to_good");
        symlink(&good_target_a, &bad_parent_link)?;
        let loop_a = good_dir.join("loop_a");
        let loop_b = good_dir.join("loop_b");
        symlink(&loop_b, &loop_a)?;
        symlink(&loop_a, &loop_b)?;

        // 1. Trusted absolute link, trusted relative link, and trusted `..` suffixes -> 0 W034!
        let ok_dotdot_log = good_dir.join("../good_target_a/server.log");
        let ok_sym_dotdot_acc = sym_good_sub.join("../access.log");
        let ok_cfg = base.join("sym_ok.kdl");
        fs::write(
            &ok_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" \"{}\" }}\n\
                 }}\n\
                 site \"a.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&abs_ok_link),
                kdl_escape_path(&rel_ok_link),
                kdl_escape_path(&docroot),
            ),
        )?;
        let (ok_code, ok_val) = run_json(
            &[
                "--fs",
                "--strict",
                "--trusted-paths",
                "--log-file",
                &ok_dotdot_log.to_string_lossy(),
                "--access-log",
                &ok_sym_dotdot_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &ok_cfg,
        )?;
        assert_eq!(
            ok_code,
            Some(0),
            "trusted symlinks & .. must pass: {ok_val}"
        );
        assert!(w034s(&ok_val).is_empty(), "ok_val: {ok_val}");

        // 2. Untrusted target, untrusted parent of link, loop, `..` in symlink target,
        //    ACME symlink, and direct non-lexical `..` on rotating log paths!
        let bad_dotdot_log = bad_dir.join("../good_target_a/app.log");
        let bad_sym_dotdot_acc = bad_tgt_link.join("../acc.log");
        let bad_cfg = base.join("sym_bad.kdl");
        fs::write(
            &bad_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"t.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}/p.sock\" }} }}\n\
                 site \"p.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}/p.sock\" }} }}\n\
                 site \"l.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}/p.sock\" }} }}\n\
                 site \"d.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}/p.sock\" }} }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&bad_tgt_link),
                kdl_escape_path(&docroot),
                kdl_escape_path(&bad_parent_link),
                kdl_escape_path(&docroot),
                kdl_escape_path(&loop_a),
                kdl_escape_path(&docroot),
                kdl_escape_path(&bad_dotdot_link),
            ),
        )?;
        let (_code, bval) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &abs_ok_link.to_string_lossy(),
                "--log-file",
                &bad_dotdot_log.to_string_lossy(),
                "--access-log",
                &bad_sym_dotdot_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &bad_cfg,
        )?;
        let ws = w034s(&bval);
        assert_eq!(ws.len(), 7, "expected 7 W034s: {bval}");

        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 't.example' FastCGI Unix socket '{}/p.sock': first untrusted component '{}' \
                     (uid {euid}, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (via '{}': group or other writable)",
                    bad_tgt_link.display(),
                    bad_dir.display(),
                    bad_tgt_link.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "path")),
            Some("site[1].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'p.example' FastCGI Unix socket '{}/p.sock': first untrusted component '{}' \
                     (uid {euid}, mode 0777): group or other writable",
                    bad_parent_link.display(),
                    bad_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "path")),
            Some("site[2].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'l.example' FastCGI Unix socket '{}/p.sock': first untrusted component '{}' \
                     (uid {euid}, mode 0777): could not be inspected \
                     (Too many levels of symbolic links (os error 40))",
                    loop_a.display(),
                    loop_a.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "path")),
            Some("site[3].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'd.example' FastCGI Unix socket '{}/p.sock': first untrusted component '{}' \
                     (uid {euid}, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (via '{}': group or other writable)",
                    bad_dotdot_link.display(),
                    bad_dir.display(),
                    bad_dotdot_link.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "path")),
            Some("server.tls.acme")
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (symbolic links are not allowed for this role)",
                    abs_ok_link.display(),
                    abs_ok_link.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(5).and_then(|w| jstr(w, "path")),
            Some("server.log-file")
        );
        assert_eq!(
            ws.get(5).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --log-file parent directory '{}/../good_target_a': first untrusted component '{}' \
                     (uid {euid}, mode 0777): group or other writable",
                    bad_dir.display(),
                    bad_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(6).and_then(|w| jstr(w, "path")),
            Some("server.access-log")
        );
        assert_eq!(
            ws.get(6).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --access-log parent directory '{}/..': first untrusted component '{}' \
                     (uid {euid}, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (via '{}': group or other writable)",
                    bad_tgt_link.display(),
                    bad_dir.display(),
                    bad_tgt_link.display()
                )
                .as_str()
            )
        );

        // Writable suffix AFTER a trusted symlink must NOT blame the symlink.
        let bad_later = good_target_a.join("bad_later");
        fs::create_dir_all(&bad_later)?;
        set_mode(&bad_later, 0o777)?;
        let suffix_cfg = base.join("sym_suffix.kdl");
        fs::write(
            &suffix_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"sf.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}/bad_later/p.sock\" }} }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&abs_ok_link),
            ),
        )?;
        let (_sc, sval) = run_json(&["--fs", "--trusted-paths"], &suffix_cfg)?;
        let sws = w034s(&sval);
        assert_eq!(sws.len(), 1, "writable suffix must emit 1 W034: {sval}");
        assert_eq!(
            sws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'sf.example' FastCGI Unix socket '{}/bad_later/p.sock': first untrusted \
                     component '{}' (uid {euid}, mode 0777): group or other writable",
                    abs_ok_link.display(),
                    bad_later.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_verified_prefix_newline_sanitization_and_invalid_kdl_note() -> TestResult {
        if !require_local_root_fs(
            "linux_verified_prefix_newline_sanitization_and_invalid_kdl_note",
        )? {
            return Ok(());
        }
        let base = make_temp_base("prefix-notes")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let trusted_parent = base.join("trusted_state");
        let nl_dir = base.join("nl\ndir");
        for d in [&docroot, &trusted_parent, &nl_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&nl_dir, 0o775)?;

        let cfg = base.join("prefix.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"prefix.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}/pool.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&trusted_parent),
            ),
        )?;

        // 1. Absent exact socket under existing trusted parent emits verified-prefix note.
        let (ok_code, ok_val) = run_json(&["--fs", "--strict", "--trusted-paths"], &cfg)?;
        assert_eq!(ok_code, Some(0), "absent under trusted must pass: {ok_val}");
        assert!(w034s(&ok_val).is_empty(), "ok_val: {ok_val}");
        assert_eq!(
            note_at(&ok_val, 2),
            Some(
                format!(
                    "trusted-paths: site 'prefix.example' FastCGI Unix socket '{}/pool.sock': \
                     inspected existing prefix '{}' (stopped at 'pool.sock', not found by this lookup)",
                    trusted_parent.display(),
                    trusted_parent.display()
                )
                .as_str()
            )
        );

        // 2. Rotating log parent containing `\n` stays on ONE single sanitized line in ordinary text mode!
        let nl_log = nl_dir.join("server.log");
        let txt = Command::new(miraserve_bin())
            .args(["check", "--fs", "--trusted-paths", "--log-file"])
            .arg(&nl_log)
            .args(["--log-max-bytes", "1024"])
            .arg(&cfg)
            .output()?;
        let stderr = String::from_utf8(txt.stderr)?;
        let w_lines: Vec<&str> = stderr
            .lines()
            .filter(|l| l.starts_with("warning[W034]:"))
            .collect();
        assert_eq!(
            w_lines.len(),
            1,
            "expected 1 W034 line on stderr:\n{stderr}"
        );
        let expected_esc = format!(
            "warning[W034]: rotating --log-file parent directory '{}/nl\\ndir': first untrusted \
             component '{}/nl\\ndir' (uid {euid}, mode 0775): group or other writable",
            base.display(),
            base.display()
        );
        assert_eq!(w_lines.first().copied(), Some(expected_esc.as_str()));

        // 3. Invalid KDL and missing config I/O error with
        // `--trusted-paths --format json` both emit the truthful load/validity diagnostic note.
        let bad_cfg = base.join("bad.kdl");
        fs::write(&bad_cfg, "broken {{{")?;
        let (bcode, bval) = run_json(&["--fs", "--trusted-paths"], &bad_cfg)?;
        assert_eq!(bcode, Some(1));
        assert_eq!(
            bval.get("notes"),
            Some(&serde_json::json!([
                "Correct the configuration and rerun `--fs --trusted-paths`."
            ]))
        );
        let missing_cfg = base.join("does_not_exist.kdl");
        let (mcode, mval) = run_json(&["--fs", "--trusted-paths"], &missing_cfg)?;
        assert_eq!(mcode, Some(1));
        assert_eq!(
            mval.get("notes"),
            Some(&serde_json::json!([
                "Correct the configuration and rerun `--fs --trusted-paths`."
            ]))
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_absent_uninspectable_fs_guard_two_sites_all_json_paths_and_w029_frozen() -> TestResult
    {
        use std::os::unix::fs::symlink;

        if !require_local_root_fs(
            "linux_absent_uninspectable_fs_guard_two_sites_all_json_paths_and_w029_frozen",
        )? {
            return Ok(());
        }

        let base = make_temp_base("matrix")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();

        let good = base.join("good");
        let docroot = good.join("www");
        let bad = base.join("bad");
        let not_a_dir = base.join("regular_file");
        let no_search = base.join("no_search");
        let webroot = bad.join("webroot");
        for d in [&good, &docroot, &bad, &no_search, &webroot] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        fs::write(&not_a_dir, b"x")?;
        set_mode(&not_a_dir, 0o644)?;
        let proc_link = good.join("proc_link");
        symlink("/proc/self", &proc_link)?;
        set_mode(&bad, 0o775)?;
        let keyd_sock = bad.join("keyd.sock");
        let shared_sock = bad.join("shared.sock");
        let absent_good = good.join("absent.sock");
        let bad_log = bad.join("app.log");
        let bad_acc = bad.join("acc.log");

        let cfg = base.join("matrix.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     acme-webroot \"{}\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" }}\n\
                 }}\n\
                 site \"s0.example\" {{\n\
                     root \"{}\"\n\
                     route \"/a/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/ok/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/proc/*\" {{ fastcgi-pass \"unix:{}/p.sock\" }}\n\
                 }}\n\
                 site \"s1.example\" {{\n\
                     root \"{}\"\n\
                     route \"/b/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/nd/*\" {{ fastcgi-pass \"unix:{}/child.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&webroot),
                kdl_escape_path(&keyd_sock),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&bad),
                kdl_escape_path(&docroot),
                kdl_escape_path(&shared_sock),
                kdl_escape_path(&absent_good),
                kdl_escape_path(&proc_link),
                kdl_escape_path(&docroot),
                kdl_escape_path(&shared_sock),
                kdl_escape_path(&not_a_dir),
            ),
        )?;

        let acme_bad = bad.join("acme");
        let (_, val_without) = run_json(
            &[
                "--fs",
                "--acme-dir",
                &acme_bad.to_string_lossy(),
                "--log-file",
                &bad_log.to_string_lossy(),
                "--access-log",
                &bad_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;
        let (_, val_with) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &acme_bad.to_string_lossy(),
                "--log-file",
                &bad_log.to_string_lossy(),
                "--access-log",
                &bad_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;

        // D5: W029 warnings must be identical with and without `--trusted-paths`!
        let w029_without = w029_of(&val_without);
        let w029_with = w029_of(&val_with);
        assert!(
            !w029_without.is_empty(),
            "expected W029 on bad webroot: {val_without}"
        );
        assert_eq!(w029_with, w029_without, "W029 must remain frozen");

        // Verify all 9 expected W034 paths in exact deterministic order (absent_good must NOT warn!)
        let ws = w034s(&val_with);
        let paths: Vec<Option<&str>> = ws.iter().map(|w| jstr(w, "path")).collect();
        assert_eq!(
            paths,
            vec![
                Some("server.sandbox.socket-tree"),
                Some("site[0].route[0].fastcgi-pass"),
                Some("site[0].route[2].fastcgi-pass"),
                Some("site[1].route[0].fastcgi-pass"),
                Some("site[1].route[1].fastcgi-pass"),
                Some("server.tls.keyd-socket"),
                Some("server.tls.acme"),
                Some("server.log-file"),
                Some("server.access-log"),
            ],
            "unexpected W034 paths: {ws:#?}"
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 's0.example' FastCGI Unix socket '{}/p.sock': first untrusted component \
                     '/proc' (uid 0, mode 0555): inspect ownership and mode on the service \
                     filesystem (filesystem 0x9fa0)",
                    proc_link.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 's1.example' FastCGI Unix socket '{}/child.sock': first untrusted component \
                     '{}' (uid {euid}, mode 0644): could not be inspected \
                     (Not a directory (os error 20))",
                    not_a_dir.display(),
                    not_a_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            note_at(&val_with, 2),
            Some(
                format!(
                    "trusted-paths: site 's0.example' FastCGI Unix socket '{}': inspected existing \
                     prefix '{}' (stopped at 'absent.sock', not found by this lookup)",
                    absent_good.display(),
                    good.display()
                )
                .as_str()
            )
        );

        // Non-root EACCES uninspectable component (`chmod 0000` on parent -> `openat` child fails!)
        if euid != 0 {
            let hidden = no_search.join("secret.sock");
            set_mode(&no_search, 0o000)?;
            let eacces_cfg = base.join("eacces.kdl");
            fs::write(
                &eacces_cfg,
                format!(
                    "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                     site \"x.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}\" }} }}\n",
                    kdl_escape_path(&cert),
                    kdl_escape_path(&key),
                    kdl_escape_path(&docroot),
                    kdl_escape_path(&hidden),
                ),
            )?;
            let (_c, eval) = run_json(&["--fs", "--trusted-paths"], &eacces_cfg)?;
            set_mode(&no_search, 0o750)?;
            let ews = w034s(&eval);
            assert_eq!(ews.len(), 1, "expected 1 W034 on EACCES: {eval}");
            assert_eq!(
                ews.first().and_then(|w| jstr(w, "message")),
                Some(
                    format!(
                        "site 'x.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                         (uid unknown, mode unknown): could not be inspected \
                         (Permission denied (os error 13))",
                        hidden.display(),
                        hidden.display()
                    )
                    .as_str()
                )
            );
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_cli_trusted_paths_succeeds_under_openat2_enosys_and_kill_process() -> TestResult {
        use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
        use std::collections::BTreeMap;

        const SYS_OPENAT2: i64 = 437;

        if !require_local_root_fs(
            "linux_cli_trusted_paths_succeeds_under_openat2_enosys_and_kill_process",
        )? {
            return Ok(());
        }
        let base = make_temp_base("openat2-cli")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let sock_dir = base.join("socks");
        let docroot = base.join("www");
        for d in [&sock_dir, &docroot] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }

        let cfg = base.join("o2.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" }}\n\
                 }}\n\
                 site \"o2.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}/pool.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&sock_dir),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock_dir),
            ),
        )?;

        for action in [SeccompAction::Errno(38), SeccompAction::KillProcess] {
            let arch = TargetArch::try_from(std::env::consts::ARCH)?;
            let mut rules = BTreeMap::new();
            rules.insert(SYS_OPENAT2, Vec::new());
            if arch == TargetArch::x86_64 {
                rules.insert(SYS_OPENAT2 | 0x4000_0000, Vec::new());
            }
            let bpf: seccompiler::BpfProgram =
                SeccompFilter::new(rules, SeccompAction::Allow, action.clone(), arch)?
                    .try_into()?;
            let cfg_c = cfg.clone();
            let out = std::thread::spawn(move || -> Result<std::process::Output, String> {
                seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
                Command::new(miraserve_bin())
                    .args([
                        "check",
                        "--fs",
                        "--strict",
                        "--trusted-paths",
                        "--format",
                        "json",
                    ])
                    .arg(&cfg_c)
                    .output()
                    .map_err(|e| e.to_string())
            })
            .join()
            .map_err(|_| "seccomp thread panicked")?
            .map_err(|e| format!("seccomp child failed: {e}"))?;
            assert_eq!(
                out.status.code(),
                Some(0),
                "check --fs --trusted-paths failed under openat2 filter ({action:?}); stderr:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let val: serde_json::Value = serde_json::from_slice(&out.stdout)?;
            assert!(w034s(&val).is_empty(), "val: {val}");
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_root_second_uid_ownership_socket_producer_and_sandbox_user() -> TestResult {
        use rustix::fs::{AtFlags, CWD, Gid, Uid, chown, chownat};
        use std::os::unix::fs::symlink;

        if !rustix::process::geteuid().is_root() {
            eprintln!(
                "skipping linux_root_second_uid_ownership_socket_producer_and_sandbox_user: requires root"
            );
            return Ok(());
        }
        if !require_local_root_fs(
            "linux_root_second_uid_ownership_socket_producer_and_sandbox_user",
        )? {
            return Ok(());
        }

        let base = make_temp_base("root-multiuid")?;
        let (cert, key) = gen_dev_cert(&base)?;

        let docroot = base.join("www");
        let php_dir = base.join("php_producer");
        let root_sock_dir = base.join("root_socks");
        let keyd_dir = base.join("keyd_dir");
        let sticky_dir = base.join("sticky_root");
        let sticky_u1000 = sticky_dir.join("u1000_logs");
        let sticky_sym_u1000 = sticky_dir.join("u1000_link");
        let u1000_dir = base.join("u1000_logs");
        let u1001_dir = base.join("u1001_logs");
        for d in [
            &docroot,
            &php_dir,
            &root_sock_dir,
            &keyd_dir,
            &sticky_dir,
            &sticky_u1000,
            &u1000_dir,
            &u1001_dir,
        ] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o755)?;
        }
        set_mode(&keyd_dir, 0o2750)?;
        set_mode(&sticky_dir, 0o1777)?;
        set_mode(&u1000_dir, 0o750)?;
        set_mode(&u1001_dir, 0o750)?;

        let php_sock = php_dir.join("pool.sock");
        let _l1 = UnixListener::bind(&php_sock)?;
        set_mode(&php_sock, 0o660)?;

        let root_parent_sock = root_sock_dir.join("pool.sock");
        let _l2 = UnixListener::bind(&root_parent_sock)?;
        set_mode(&root_parent_sock, 0o660)?;

        let keyd_sock = keyd_dir.join("keyd.sock");
        symlink(&root_sock_dir, &sticky_sym_u1000)?;

        let u1000 = Some(Uid::from_raw(1000));
        let g1000 = Some(Gid::from_raw(1000));
        let u1001 = Some(Uid::from_raw(1001));
        let g1001 = Some(Gid::from_raw(1001));
        chown(&php_dir, u1000, g1000)?;
        chown(&php_sock, u1000, g1000)?;
        chown(&root_parent_sock, u1000, g1000)?;
        chown(&keyd_dir, u1000, g1000)?;
        chown(&sticky_u1000, u1000, g1000)?;
        chownat(
            CWD,
            &sticky_sym_u1000,
            u1000,
            g1000,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        chown(&u1000_dir, u1000, g1000)?;
        chown(&u1001_dir, u1001, g1001)?;

        // 1. Running as root with `server.sandbox.user` UNSET: only uid 0 is trusted!
        let u1000_log = u1000_dir.join("app.log");
        let sticky_u1000_acc = sticky_u1000.join("acc.log");
        let cfg1 = base.join("root_unset.kdl");
        fs::write(
            &cfg1,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" \"{}\" }}\n\
                 }}\n\
                 site \"r0.example\" {{\n\
                     root \"{}\"\n\
                     route \"/bad/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/ok/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n\
                 site \"r1.example\" {{\n\
                     root \"{}\"\n\
                     route \"/sym/*\" {{ fastcgi-pass \"unix:{}/pool.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&keyd_sock),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&php_dir),
                kdl_escape_path(&root_sock_dir),
                kdl_escape_path(&docroot),
                kdl_escape_path(&php_sock),
                kdl_escape_path(&root_parent_sock),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sticky_sym_u1000),
            ),
        )?;
        let (_c1, val1) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--log-file",
                &u1000_log.to_string_lossy(),
                "--access-log",
                &sticky_u1000_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg1,
        )?;
        assert_eq!(
            note_at(&val1, 0),
            Some(
                "trusted-paths: running as root; service uid is unknown, so only uid 0 is trusted (server.sandbox.user is unset)"
            )
        );
        let ws1 = w034s(&val1);
        assert_eq!(ws1.len(), 6, "expected 6 W034s: {ws1:#?}");

        assert_eq!(
            ws1.first().and_then(|w| jstr(w, "path")),
            Some("server.sandbox.socket-tree")
        );
        assert_eq!(
            ws1.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid 1000, mode 0755): directory is controlled by uid 1000 (the socket producer)",
                    php_dir.display(),
                    php_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws1.first().and_then(|w| jstr(w, "help")),
            Some(
                "set the socket-tree directory owner to root or the service account, or \
                 pass --allow-warning W034 if you trust that socket producer (--allow-warning \
                 W034 applies to all W034 warnings under --strict)"
            )
        );
        assert_eq!(
            ws1.get(1).and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws1.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'r0.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid 1000, mode 0755): owner not trusted",
                    php_sock.display(),
                    php_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws1.get(2).and_then(|w| jstr(w, "path")),
            Some("site[1].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws1.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'r1.example' FastCGI Unix socket '{}/pool.sock': first untrusted component '{}' \
                     (uid 1000, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (owner not trusted in sticky directory)",
                    sticky_sym_u1000.display(),
                    sticky_sym_u1000.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws1.get(3).and_then(|w| jstr(w, "path")),
            Some("server.tls.keyd-socket")
        );
        assert_eq!(
            ws1.get(3).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.tls.keyd-socket '{}': first untrusted component '{}' \
                     (uid 1000, mode 2750): owner not trusted",
                    keyd_sock.display(),
                    keyd_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws1.get(4).and_then(|w| jstr(w, "path")),
            Some("server.log-file")
        );
        assert_eq!(
            ws1.get(4).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --log-file parent directory '{}': first untrusted component '{}' \
                     (uid 1000, mode 0750): owner not trusted",
                    u1000_dir.display(),
                    u1000_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws1.get(5).and_then(|w| jstr(w, "path")),
            Some("server.access-log")
        );
        assert_eq!(
            ws1.get(5).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --access-log parent directory '{}': first untrusted component '{}' \
                     (uid 1000, mode 0755): owner not trusted",
                    sticky_u1000.display(),
                    sticky_u1000.display()
                )
                .as_str()
            )
        );

        // 2. Running as root WITH `server.sandbox.user " 1000 "` (trimmed): uid 0 and 1000 trusted, 1001 fails!
        //    Also test producer-owned 0775 socket-tree AND sticky-dir producer-owned socket-tree
        //    must not mask the producer note!
        let php_gw = base.join("php_gw_u1001");
        let sticky_php = sticky_dir.join("php_sticky_u1001");
        fs::create_dir_all(&php_gw)?;
        fs::create_dir_all(&sticky_php)?;
        set_mode(&php_gw, 0o775)?;
        set_mode(&sticky_php, 0o755)?;
        chown(&php_gw, u1001, g1001)?;
        chown(&sticky_php, u1001, g1001)?;

        let u1001_acc = u1001_dir.join("acc.log");
        let cfg2 = base.join("root_user1000.kdl");
        fs::write(
            &cfg2,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ user \" 1000 \"; socket-tree \"{}\" \"{}\" \"{}\" }}\n\
                 }}\n\
                 site \"ok.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&php_dir),
                kdl_escape_path(&php_gw),
                kdl_escape_path(&sticky_php),
                kdl_escape_path(&docroot),
            ),
        )?;
        let (_c2, val2) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--log-file",
                &u1000_log.to_string_lossy(),
                "--access-log",
                &u1001_acc.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg2,
        )?;
        assert_eq!(
            note_at(&val2, 0),
            Some(
                "trusted-paths: running as root; trusting uid 0 and service uid 1000 (from server.sandbox.user '1000')"
            )
        );
        let ws2 = w034s(&val2);
        assert_eq!(
            ws2.len(),
            3,
            "expected 3 W034s (php_gw, sticky_php, u1001_dir): {ws2:#?}"
        );
        assert_eq!(
            ws2.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid 1001, mode 0775): {TREE_WR_LITERAL}; directory is controlled by uid 1001 \
                     (the socket producer)",
                    php_gw.display(),
                    php_gw.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws2.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid 1001, mode 0755): owner not trusted in sticky directory; directory is \
                     controlled by uid 1001 (the socket producer)",
                    sticky_php.display(),
                    sticky_php.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws2.get(2).and_then(|w| jstr(w, "path")),
            Some("server.access-log")
        );
        assert_eq!(
            ws2.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --access-log parent directory '{}': first untrusted component '{}' \
                     (uid 1001, mode 0750): owner not trusted",
                    u1001_dir.display(),
                    u1001_dir.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_keyd_leading_space_walks_trimmed_endpoint() -> TestResult {
        // Since 0.1.8, leading or trailing whitespace in KDL `server.tls.keyd-socket` is
        // rejected at configuration load with E202 before `--trusted-paths` runs (runs on
        // all Linux filesystems, including overlayfs).
        let base = make_temp_base("keyd-space")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let good_cwd = base.join("good_cwd");
        let bad_dir = base.join("bad_keyd_dir");
        for d in [&docroot, &good_cwd, &bad_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&bad_dir, 0o775)?;
        let keyd_sock = bad_dir.join("keyd.sock");

        let cfg = base.join("keyd_space.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \" {}\"; cert \"{}\"; key \"{}\" }}\n\
                 }}\n\
                 site \"ks.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&keyd_sock),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;

        let (code, val) = run_json_in(&["--fs", "--trusted-paths"], &cfg, Some(&good_cwd))?;
        // The configuration now fails to load, so `check` exits non-zero.
        assert_eq!(
            code,
            Some(1),
            "leading-space keyd-socket must exit 1: {val}"
        );
        // The configuration now fails to load, so the report marks it invalid.
        assert_eq!(val.get("valid"), Some(&serde_json::Value::Bool(false)));
        // The configuration now fails to load, so `--trusted-paths` does not run.
        assert_eq!(w034s(&val).len(), 0, "expected zero W034 on E202: {val}");
        // The configuration now fails to load with a single E202 load error.
        assert_eq!(
            val.get("errors")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1),
            "expected single E202 error: {val}"
        );
        // The configuration now fails to load with code E202.
        assert_eq!(
            val.pointer("/errors/0/code")
                .and_then(serde_json::Value::as_str),
            Some("E202")
        );
        // The configuration now fails to load on `server.tls.keyd-socket`.
        assert_eq!(
            val.pointer("/errors/0/path")
                .and_then(serde_json::Value::as_str),
            Some("server.tls.keyd-socket")
        );
        // The configuration now fails to load naming `keyd-socket` and its whitespace.
        assert_eq!(
            val.pointer("/errors/0/message")
                .and_then(serde_json::Value::as_str),
            Some("server.tls 'keyd-socket' path starts with whitespace (U+0020)")
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_overlayfs_root_reports_w034() -> TestResult {
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            "/",
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        let sf = rustix::fs::fstatfs(&fd)?;
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let magic = sf.f_type as u32;
        if magic != 0x794C_7630 {
            eprintln!(
                "skipping linux_overlayfs_root_reports_w034: / is 0x{magic:x}, not overlayfs"
            );
            return Ok(());
        }
        let base = make_temp_base("overlay")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let socks = base.join("socks");
        for d in [&docroot, &socks] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        let sock = socks.join("pool.sock");
        let cfg = base.join("ovl.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"ovl.example\" {{ root \"{}\"; route \"*.php\" {{ fastcgi-pass \"unix:{}\" }} }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock),
            ),
        )?;
        let (_code, val) = run_json(&["--fs", "--trusted-paths"], &cfg)?;
        let ws = w034s(&val);
        assert_eq!(ws.len(), 1, "overlayfs root must emit W034: {val}");
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'ovl.example' FastCGI Unix socket '{}': first untrusted component '/' \
                     (uid 0, mode 0755): inspect ownership and mode on the service filesystem \
                     (filesystem 0x794c7630)",
                    sock.display()
                )
                .as_str()
            )
        );
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_relative_paths_request_an_absolute_path() -> TestResult {
        let base = make_temp_base("rel")?;
        let docroot = base.join("www");
        let good_cwd = base.join("good_cwd");
        let good_acme = good_cwd.join(".miraserve-acme");
        let sock_dir = good_cwd.join("sockets");
        for d in [&docroot, &good_cwd, &good_acme, &sock_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&good_acme, 0o700)?;

        let cfg = base.join("rel.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ acme {{ email \"ops@example.com\"; challenge \"tls-alpn-01\" }} }}\n\
                 }}\n\
                 site \"rel.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:sockets/pool.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&docroot),
            ),
        )?;

        let (_code, val) = run_json_in(
            &[
                "--fs",
                "--trusted-paths",
                "--log-file",
                "app.log",
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
            Some(&good_cwd),
        )?;
        let ws = w034s(&val);
        assert_eq!(ws.len(), 3, "all 3 relative paths must report W034: {val}");
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                "site 'rel.example' FastCGI Unix socket 'sockets/pool.sock': first untrusted \
                 component 'sockets/pool.sock' (uid unknown, mode unknown): use an absolute path"
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                "ACME directory '.miraserve-acme': first untrusted component '.miraserve-acme' \
                 (uid unknown, mode unknown): use an absolute path"
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                "rotating --log-file parent directory 'app.log': first untrusted component \
                 'app.log' (uid unknown, mode unknown): use an absolute path"
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_wrong_leaf_types_reported_and_0660_socket_accepted() -> TestResult {
        if !require_local_root_fs("linux_wrong_leaf_types_reported_and_0660_socket_accepted")? {
            return Ok(());
        }
        let base = make_temp_base("leaves")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let good_dir = base.join("good_dir");
        for d in [&docroot, &good_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        let reg_tree = base.join("reg_tree");
        let reg_log_parent = base.join("reg_log_parent");
        let reg_acme = base.join("reg_acme");
        let reg_fcgi = base.join("reg_fcgi");
        let reg_keyd = base.join("reg_keyd");
        for f in [&reg_tree, &reg_log_parent, &reg_acme, &reg_fcgi, &reg_keyd] {
            fs::write(f, b"not-a-dir-or-sock")?;
            set_mode(f, 0o644)?;
        }
        let real_sock = good_dir.join("ok.sock");
        let _listener = UnixListener::bind(&real_sock)?;
        set_mode(&real_sock, 0o660)?;

        let cfg = base.join("leaves.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" }}\n\
                 }}\n\
                 site \"lf.example\" {{\n\
                     root \"{}\"\n\
                     route \"/ok/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/reg/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/dir/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&reg_keyd),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&reg_tree),
                kdl_escape_path(&docroot),
                kdl_escape_path(&real_sock),
                kdl_escape_path(&reg_fcgi),
                kdl_escape_path(&good_dir),
            ),
        )?;

        let log_under_reg = reg_log_parent.join("server.log");
        let (_code, val) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &reg_acme.to_string_lossy(),
                "--log-file",
                &log_under_reg.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;
        let ws = w034s(&val);
        assert_eq!(
            ws.len(),
            6,
            "all 6 wrong leaves must fail, 0660 sock must pass: {val}"
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0644): exists but is not a directory",
                    reg_tree.display(),
                    reg_tree.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'lf.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0644): exists but is not a socket",
                    reg_fcgi.display(),
                    reg_fcgi.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'lf.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0750): exists but is not a socket",
                    good_dir.display(),
                    good_dir.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.tls.keyd-socket '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0644): exists but is not a socket",
                    reg_keyd.display(),
                    reg_keyd.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0644): exists but is not a directory",
                    reg_acme.display(),
                    reg_acme.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(5).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --log-file parent directory '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0644): exists but is not a directory",
                    reg_log_parent.display(),
                    reg_log_parent.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_acme_dotdot_and_owner_rules() -> TestResult {
        let base = make_temp_base("acme-owner")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let a_dir = base.join("a");
        let state_dir = base.join("state");
        for d in [&docroot, &a_dir, &state_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&state_dir, 0o700)?;

        let cfg = base.join("acme.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"ac.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
            ),
        )?;

        // 1. Trusted path containing `..` MUST be reported for ACME!
        let dotdot = a_dir.join("../state");
        let (_c, val) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &dotdot.to_string_lossy(),
            ],
            &cfg,
        )?;
        let ws = w034s(&val);
        assert_eq!(ws.len(), 1, "ACME path with .. must emit W034: {val}");
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): private state path must not contain '..'",
                    dotdot.display(),
                    dotdot.display()
                )
                .as_str()
            )
        );

        // 1b. Root `/` MUST be refused as ACME dir!
        let (_cr, val_r) = run_json(&["--fs", "--trusted-paths", "--acme-dir", "/"], &cfg)?;
        let wsr = w034s(&val_r);
        assert_eq!(wsr.len(), 1, "ACME / must emit W034: {val_r}");
        assert_eq!(
            wsr.first().and_then(|w| jstr(w, "message")),
            Some(
                "ACME directory '/': first untrusted component '/' (uid unknown, mode unknown): \
                 refusing filesystem root as private state path"
            )
        );

        // 2. Root-owned 0700 ACME dir MUST fail when service uid is 1000 (or unknown),
        //    and uid-1000-owned 0700 ACME dir MUST pass when service uid is 1000!
        if rustix::process::geteuid().is_root()
            && require_local_root_fs("linux_acme_dotdot_and_owner_rules(owner)")?
        {
            let root_cfg = base.join("acme_u1000.kdl");
            fs::write(
                &root_cfg,
                format!(
                    "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }}; sandbox {{ user \"1000\" }} }}\n\
                     site \"ac.example\" {{ root \"{}\" }}\n",
                    kdl_escape_path(&cert),
                    kdl_escape_path(&key),
                    kdl_escape_path(&docroot),
                ),
            )?;
            let (_c2, val2) = run_json(
                &[
                    "--fs",
                    "--trusted-paths",
                    "--acme-dir",
                    &state_dir.to_string_lossy(),
                ],
                &root_cfg,
            )?;
            let ws2 = w034s(&val2);
            assert_eq!(
                ws2.len(),
                1,
                "root-owned ACME dir with service uid 1000 must emit W034: {val2}"
            );
            assert_eq!(
                ws2.first().and_then(|w| jstr(w, "message")),
                Some(
                    format!(
                        "ACME directory '{}': first untrusted component '{}' \
                         (uid 0, mode 0700): ACME directory must be owned by service uid 1000 (owned by uid 0)",
                        state_dir.display(),
                        state_dir.display()
                    )
                    .as_str()
                )
            );

            // Unknown service uid (root without sandbox.user) must also fail!
            let (_c3, val3) = run_json(
                &[
                    "--fs",
                    "--trusted-paths",
                    "--acme-dir",
                    &state_dir.to_string_lossy(),
                ],
                &cfg,
            )?;
            let ws3 = w034s(&val3);
            assert_eq!(
                ws3.len(),
                1,
                "ACME dir with unknown service uid must emit W034: {val3}"
            );
            assert_eq!(
                ws3.first().and_then(|w| jstr(w, "message")),
                Some(
                    format!(
                        "ACME directory '{}': first untrusted component '{}' \
                         (uid 0, mode 0700): service uid is unknown. Run as the configured service account",
                        state_dir.display(),
                        state_dir.display()
                    )
                    .as_str()
                )
            );

            // Service-uid-owned 0700 ACME dir MUST pass (0 W034)!
            rustix::fs::chown(
                &state_dir,
                Some(rustix::fs::Uid::from_raw(1000)),
                Some(rustix::fs::Gid::from_raw(1000)),
            )?;
            let (c4, val4) = run_json(
                &[
                    "--fs",
                    "--strict",
                    "--trusted-paths",
                    "--acme-dir",
                    &state_dir.to_string_lossy(),
                ],
                &root_cfg,
            )?;
            assert_eq!(
                c4,
                Some(0),
                "uid-1000 ACME dir with sandbox.user 1000 must pass: {val4}"
            );
            assert!(w034s(&val4).is_empty(), "val4: {val4}");
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_sticky_symlink_uses_service_uid_and_unknown_service_uid_fails() -> TestResult {
        use rustix::fs::{AtFlags, CWD, Gid, Uid, chown, chownat};
        use std::os::unix::fs::symlink;

        if !rustix::process::geteuid().is_root() {
            eprintln!(
                "skipping linux_sticky_symlink_uses_service_uid_and_unknown_service_uid_fails: requires root"
            );
            return Ok(());
        }
        if !require_local_root_fs(
            "linux_sticky_symlink_uses_service_uid_and_unknown_service_uid_fails",
        )? {
            return Ok(());
        }

        let base = make_temp_base("sticky-sym")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let sock_dir = base.join("socks");
        let sticky_u1000 = base.join("sticky_u1000");
        let sticky_root = base.join("sticky_root");
        for d in [&docroot, &sock_dir, &sticky_u1000, &sticky_root] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o755)?;
        }
        set_mode(&sticky_u1000, 0o1777)?;
        set_mode(&sticky_root, 0o1777)?;

        let sock = sock_dir.join("pool.sock");
        let _listener = UnixListener::bind(&sock)?;
        set_mode(&sock, 0o660)?;

        // 1. 1000-owned sticky dir with root-owned symlink -> blocked for service uid 1000!
        let root_sym_in_u1000 = sticky_u1000.join("root_link");
        symlink(&sock, &root_sym_in_u1000)?;
        // 2. root-owned sticky dir with 1000-owned symlink -> ALLOWED for service uid 1000!
        let u1000_sym_in_root = sticky_root.join("u1000_link");
        symlink(&sock, &u1000_sym_in_root)?;
        // Exercise a root-owned symlink in a root-owned sticky directory with an unknown service UID.
        let root_sym_in_root = sticky_root.join("root_link");
        symlink(&sock, &root_sym_in_root)?;

        let u1000 = Some(Uid::from_raw(1000));
        let g1000 = Some(Gid::from_raw(1000));
        chown(&sticky_u1000, u1000, g1000)?;
        chownat(
            CWD,
            &u1000_sym_in_root,
            u1000,
            g1000,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;

        let named_cfg = base.join("named.kdl");
        fs::write(
            &named_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }}; sandbox {{ user \"1000\" }} }}\n\
                 site \"s.example\" {{\n\
                     root \"{}\"\n\
                     route \"/blocked/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/allowed/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&root_sym_in_u1000),
                kdl_escape_path(&u1000_sym_in_root),
            ),
        )?;
        let (_c1, val1) = run_json(&["--fs", "--trusted-paths"], &named_cfg)?;
        let ws1 = w034s(&val1);
        assert_eq!(
            ws1.len(),
            1,
            "only root_sym_in_u1000 must warn, u1000_sym_in_root must pass: {val1}"
        );
        assert_eq!(
            ws1.first().and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws1.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 's.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid 0, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (blocked by fs.protected_symlinks for service uid)",
                    root_sym_in_u1000.display(),
                    root_sym_in_u1000.display()
                )
                .as_str()
            )
        );

        let unknown_cfg = base.join("unknown.kdl");
        fs::write(
            &unknown_cfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"u.example\" {{\n\
                     root \"{}\"\n\
                     route \"/unk/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&root_sym_in_root),
            ),
        )?;
        let (_c2, val2) = run_json(&["--fs", "--trusted-paths"], &unknown_cfg)?;
        let ws2 = w034s(&val2);
        assert_eq!(
            ws2.len(),
            1,
            "sticky symlink with unknown service uid must warn: {val2}"
        );
        assert_eq!(
            ws2.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'u.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid 0, mode 0777): symbolic link whose own parent or target chain is untrusted \
                     (service uid is unknown for this sticky directory)",
                    root_sym_in_root.display(),
                    root_sym_in_root.display()
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[ignore = "requires non-root (euid != 0) and an accepted local POSIX filesystem at / and /tmp; run with --ignored as uid 1000 in a tmpfs chroot or on a local-fs host"]
    #[allow(clippy::too_many_lines)]
    fn linux_service_uid_mismatch_reports_w034() -> TestResult {
        let euid = rustix::process::geteuid().as_raw();
        assert_ne!(
            euid, 0,
            "precondition failed: requires non-root (euid != 0)"
        );
        assert_local_root_fs()?;

        let other_uid = if euid == 1000 { 1001 } else { 1000 };
        let base = make_temp_base("uid-mismatch")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let pool_dir = base.join("pool");
        for d in [&docroot, &pool_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        let sock = pool_dir.join("app.sock");
        let _listener = UnixListener::bind(&sock)?;
        set_mode(&sock, 0o660)?;

        let cfg = base.join("uid-mismatch.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ user \"{other_uid}\" }}\n\
                 }}\n\
                 site \"uid-mismatch.example\" {{\n\
                     root \"{}\"\n\
                     route \"/owned/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/root/*\" {{ fastcgi-pass \"unix:/ms-tp-uid-mismatch-nonexistent.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock),
            ),
        )?;

        let (code, val) = run_json(&["--fs", "--strict", "--trusted-paths"], &cfg)?;
        let ws = w034s(&val);
        assert_eq!(
            ws.len(),
            3,
            "expected owner-not-trusted and two per-path mismatch W034 warnings: {ws:#?}"
        );
        assert_eq!(
            code,
            Some(1),
            "mismatched service uid must fail --strict: {val}"
        );
        assert_eq!(
            note_at(&val, 0),
            Some(
                format!(
                    "trusted-paths: checked as uid {euid}, but server.sandbox.user '{other_uid}' \
                     resolves to uid {other_uid}; trusting uid 0 and service uid {other_uid}"
                )
                .as_str()
            )
        );
        assert_eq!(note_at(&val, 1), Some(NARROWED_NOTE_LITERAL));
        assert_eq!(
            note_at(&val, 2),
            None,
            "mismatched check must not emit an inspected-prefix pass note: {val}"
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'uid-mismatch.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid {euid}, mode 0750): owner not trusted",
                    sock.display(),
                    base.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'uid-mismatch.example' FastCGI Unix socket '{}': checked as uid {euid} \
                     but the configured service account is uid {other_uid}",
                    sock.display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "path")),
            Some("site[0].route[1].fastcgi-pass")
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'uid-mismatch.example' FastCGI Unix socket '/ms-tp-uid-mismatch-nonexistent.sock': \
                     checked as uid {euid} but the configured service account is uid \
                     {other_uid}"
                )
                .as_str()
            )
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_cli_sourced_paths_have_no_kdl_location_and_documented_keys() -> TestResult {
        if !require_local_root_fs(
            "linux_cli_sourced_paths_have_no_kdl_location_and_documented_keys",
        )? {
            return Ok(());
        }
        let base = make_temp_base("cli-path-loc")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let docroot = base.join("www");
        let bad = base.join("bad");
        for d in [&docroot, &bad] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&bad, 0o775)?;
        let bad_sock = bad.join("pool.sock");

        // Explicit `server` and `server.tls` blocks exist in KDL; CLI-sourced warnings MUST NOT
        // inherit their source spans via `location_for` fallback.
        let cfg = base.join("cli-path.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                 }}\n\
                 site \"cli-path.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&bad_sock),
            ),
        )?;

        let acme_bad = bad.join("acme");
        let log_bad = bad.join("server.log");
        let acc_bad = bad.join("access.log");
        let (_code, val) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &acme_bad.to_string_lossy(),
                "--log-file",
                &log_bad.to_string_lossy(),
                "--access-log",
                &acc_bad.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;
        let ws = w034s(&val);
        assert_eq!(ws.len(), 4, "expected 4 W034s: {ws:#?}");

        // KDL-sourced fastcgi-pass retains its KDL location.
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert!(
            ws.first().and_then(|w| w.get("location")).is_some(),
            "KDL-sourced warning must retain location: {:?}",
            ws.first()
        );

        // CLI-sourced --acme-dir, --log-file, and --access-log use documented keys and omit `location`.
        for (idx, expected_key) in [
            (1_usize, "server.tls.acme"),
            (2, "server.log-file"),
            (3, "server.access-log"),
        ] {
            let w = ws.get(idx).copied().ok_or("missing CLI W034")?;
            assert_eq!(jstr(w, "path"), Some(expected_key), "w: {w}");
            assert!(
                w.get("location").is_none(),
                "CLI-sourced W034 '{expected_key}' must have no KDL location: {w}"
            );
        }

        // Even when KDL contains `server.tls.acme`, `--acme-dir` is CLI-sourced -> no location;
        // without `--acme-dir`, default `.miraserve-acme` is triggered by KDL -> has location.
        let acme_cfg = base.join("cli-path-acme.kdl");
        fs::write(
            &acme_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ acme {{ email \"ops@example.com\"; challenge \"tls-alpn-01\" }} }}\n\
                 }}\n\
                 site \"cli-acme.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&docroot),
            ),
        )?;
        let (_c_cli, val_cli) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &acme_bad.to_string_lossy(),
            ],
            &acme_cfg,
        )?;
        let w_cli = w034s(&val_cli);
        assert_eq!(w_cli.len(), 1, "val_cli: {val_cli}");
        assert_eq!(
            w_cli.first().and_then(|w| jstr(w, "path")),
            Some("server.tls.acme")
        );
        assert!(
            w_cli.first().and_then(|w| w.get("location")).is_none(),
            "--acme-dir W034 must omit location even with KDL acme block: {val_cli}"
        );

        let (_c_kdl, val_kdl) = run_json(&["--fs", "--trusted-paths"], &acme_cfg)?;
        let w_kdl = w034s(&val_kdl);
        assert_eq!(w_kdl.len(), 1, "val_kdl: {val_kdl}");
        assert_eq!(
            w_kdl.first().and_then(|w| jstr(w, "path")),
            Some("server.tls.acme")
        );
        assert!(
            w_kdl.first().and_then(|w| w.get("location")).is_some(),
            "KDL-triggered default ACME W034 must carry location: {val_kdl}"
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn linux_fastcgi_path_whitespace_and_socket_tree_trailing_slash() -> TestResult {
        let base = make_temp_base("runtime-match")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let sticky = base.join("sticky");
        let tree_ok = base.join("tree_ok");
        let tree_bad = base.join("tree_bad");
        for d in [&docroot, &sticky, &tree_ok, &tree_bad] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&sticky, 0o1777)?;
        set_mode(&tree_bad, 0o775)?;

        let sock = sticky.join("pool.sock");
        let _listener = UnixListener::bind(&sock)?;
        set_mode(&sock, 0o660)?;

        // 1. Since 0.1.8, leading/trailing whitespace after `unix:` on `fastcgi-pass` is
        //    rejected at KDL load with E202 before `--trusted-paths` runs.
        let padded_cfg = base.join("rt-padded.kdl");
        fs::write(
            &padded_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                 }}\n\
                 site \"rt.example\" {{\n\
                     root \"{}\"\n\
                     route \"/lead/*\" {{ fastcgi-pass \"unix: {}\" }}\n\
                     route \"/trail/*\" {{ fastcgi-pass \"unix:{} \" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sock),
                kdl_escape_path(&sock),
            ),
        )?;
        let (p_code, p_val) = run_json(&["--fs", "--trusted-paths"], &padded_cfg)?;
        // The configuration now fails to load, so `check` exits non-zero.
        assert_eq!(p_code, Some(1), "padded fastcgi-pass must exit 1: {p_val}");
        // The configuration now fails to load, so the report marks it invalid.
        assert_eq!(p_val.get("valid"), Some(&serde_json::Value::Bool(false)));
        // The configuration now fails to load, so `--trusted-paths` does not run.
        assert_eq!(w034s(&p_val).len(), 0, "expected 0 W034 on E202: {p_val}");
        // The configuration now fails to load with two E202 load errors.
        assert_eq!(
            p_val
                .get("errors")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(2),
            "expected 2 E202 errors: {p_val}"
        );
        // The configuration now fails to load with E202 on the leading-space route.
        assert_eq!(
            p_val
                .pointer("/errors/0/code")
                .and_then(serde_json::Value::as_str),
            Some("E202")
        );
        // The configuration now fails to load on `site[0].route[0].fastcgi-pass`.
        assert_eq!(
            p_val
                .pointer("/errors/0/path")
                .and_then(serde_json::Value::as_str),
            Some("site[0].route[0].fastcgi-pass")
        );
        // The configuration now fails to load naming `/lead/*` and its leading space.
        assert_eq!(
            p_val
                .pointer("/errors/0/message")
                .and_then(serde_json::Value::as_str),
            Some(
                "'fastcgi-pass' path on route '/lead/*' of site 'rt.example' starts with whitespace (U+0020)"
            )
        );
        // The configuration now fails to load with E202 on the trailing-space route.
        assert_eq!(
            p_val
                .pointer("/errors/1/code")
                .and_then(serde_json::Value::as_str),
            Some("E202")
        );
        // The configuration now fails to load on `site[0].route[1].fastcgi-pass`.
        assert_eq!(
            p_val
                .pointer("/errors/1/path")
                .and_then(serde_json::Value::as_str),
            Some("site[0].route[1].fastcgi-pass")
        );
        // The configuration now fails to load naming `/trail/*` and its trailing space.
        assert_eq!(
            p_val
                .pointer("/errors/1/message")
                .and_then(serde_json::Value::as_str),
            Some(
                "'fastcgi-pass' path on route '/trail/*' of site 'rt.example' ends with whitespace (U+0020)"
            )
        );

        // 2. Clean `socket-tree` trailing slash continues to load and match runtime normalization.
        if require_local_root_fs("linux_fastcgi_path_whitespace_and_socket_tree_trailing_slash")? {
            let cfg = base.join("rt.kdl");
            fs::write(
                &cfg,
                format!(
                    "server {{\n\
                         listen \":443\"\n\
                         tls {{ cert \"{}\"; key \"{}\" }}\n\
                         sandbox {{ socket-tree \"{}/\" \"{}/\" }}\n\
                     }}\n\
                     site \"rt.example\" {{\n\
                         root \"{}\"\n\
                     }}\n",
                    kdl_escape_path(&cert),
                    kdl_escape_path(&key),
                    kdl_escape_path(&tree_ok),
                    kdl_escape_path(&tree_bad),
                    kdl_escape_path(&docroot),
                ),
            )?;

            let (_code, val) = run_json(&["--fs", "--trusted-paths"], &cfg)?;
            let ws = w034s(&val);
            assert_eq!(ws.len(), 1, "expected 1 W034: {ws:#?}");
            assert_eq!(
                ws.first().and_then(|w| jstr(w, "path")),
                Some("server.sandbox.socket-tree")
            );
            assert_eq!(
                ws.first().and_then(|w| jstr(w, "message")),
                Some(
                    format!(
                        "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                         (uid {euid}, mode 0775): {TREE_WR_LITERAL}",
                        tree_bad.display(),
                        tree_bad.display()
                    )
                    .as_str()
                )
            );
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_missing_created_dirs_and_non_utf8_components() -> TestResult {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;
        use std::os::unix::fs::symlink;

        if !require_local_root_fs("linux_missing_created_dirs_and_non_utf8_components")? {
            return Ok(());
        }
        let base = make_temp_base("missing-nonutf8")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let trusted = base.join("trusted");
        for d in [&docroot, &trusted] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }

        // 1. Missing directory components across all directory roles (socket-tree, rotating log
        //    parent, ACME dir) MUST give W034 with the exact reason; absent final exact sockets
        //    (fastcgi-pass, keyd-socket) under existing trusted parents keep verified-prefix notes.
        let miss_tree = trusted.join("future_tree");
        let miss_fcgi = trusted.join("future_fcgi.sock");
        let miss_keyd = trusted.join("future_keyd.sock");
        let miss_log_mid = trusted.join("new/logs/server.log");
        let miss_acc_leaf = trusted.join("absent_acc/access.log");
        let miss_acme_mid = trusted.join("new_acme/state");
        let miss_acme_leaf = trusted.join("absent_acme");

        let cfg = base.join("missing_dirs.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" }}\n\
                 }}\n\
                 site \"m.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&miss_keyd),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&miss_tree),
                kdl_escape_path(&docroot),
                kdl_escape_path(&miss_fcgi),
            ),
        )?;

        let reason = "not found; check the owner and mode after creation";
        let (_code, val) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &miss_acme_mid.to_string_lossy(),
                "--log-file",
                &miss_log_mid.to_string_lossy(),
                "--access-log",
                &miss_acc_leaf.to_string_lossy(),
                "--log-max-bytes",
                "1024",
            ],
            &cfg,
        )?;
        let ws = w034s(&val);
        assert_eq!(
            ws.len(),
            4,
            "expected 4 W034s (socket-tree, acme, log, access): {ws:#?}"
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("server.sandbox.socket-tree")
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    miss_tree.display(),
                    miss_tree.display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "path")),
            Some("server.tls.acme")
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    miss_acme_mid.display(),
                    trusted.join("new_acme").display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "path")),
            Some("server.log-file")
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --log-file parent directory '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    trusted.join("new/logs").display(),
                    trusted.join("new").display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "path")),
            Some("server.access-log")
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "rotating --access-log parent directory '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    trusted.join("absent_acc").display(),
                    trusted.join("absent_acc").display(),
                )
                .as_str()
            )
        );
        // Only absent exact sockets under an existing trusted parent keep verified-prefix notes.
        assert_eq!(
            note_at(&val, 2),
            Some(
                format!(
                    "trusted-paths: site 'm.example' FastCGI Unix socket '{}': inspected existing \
                     prefix '{}' (stopped at 'future_fcgi.sock', not found by this lookup)",
                    miss_fcgi.display(),
                    trusted.display()
                )
                .as_str()
            )
        );
        assert_eq!(
            note_at(&val, 3),
            Some(
                format!(
                    "trusted-paths: server.tls.keyd-socket '{}': inspected existing prefix '{}' \
                     (stopped at 'future_keyd.sock', not found by this lookup)",
                    miss_keyd.display(),
                    trusted.display()
                )
                .as_str()
            )
        );

        // Missing leaf ACME directory also emits W034 with the same exact reason.
        let (_c_leaf, val_leaf) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                &miss_acme_leaf.to_string_lossy(),
            ],
            &cfg,
        )?;
        let ws_leaf = w034s(&val_leaf);
        assert_eq!(
            ws_leaf.len(),
            2,
            "expected 2 W034s (absent socket-tree and absent ACME leaf): {ws_leaf:#?}"
        );
        assert_eq!(
            ws_leaf.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "ACME directory '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    miss_acme_leaf.display(),
                    miss_acme_leaf.display(),
                )
                .as_str()
            )
        );

        // 2. Non-UTF-8 symlink target bytes vs U+FFFD vs literal `\xff`: four distinct byte
        //    strings MUST render to four distinct warning component names.
        let dir_high_ff = trusted.join(OsString::from_vec(b"bad_\xff".to_vec()));
        let dir_alt_fe = trusted.join(OsString::from_vec(b"bad_\xfe".to_vec()));
        let dir_fffd = trusted.join("bad_\u{FFFD}");
        let dir_esc = trusted.join("bad_\\xff");
        for d in [&dir_high_ff, &dir_alt_fe, &dir_fffd, &dir_esc] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o775)?;
        }
        let sym_high_ff = trusted.join("link_ff");
        let sym_alt_fe = trusted.join("link_fe");
        let sym_fffd = trusted.join("link_fffd");
        let sym_esc = trusted.join("link_esc");
        symlink(&dir_high_ff, &sym_high_ff)?;
        symlink(&dir_alt_fe, &sym_alt_fe)?;
        symlink(&dir_fffd, &sym_fffd)?;
        symlink(&dir_esc, &sym_esc)?;

        let ncfg = base.join("non_utf8.kdl");
        fs::write(
            &ncfg,
            format!(
                "server {{ listen \":443\"; tls {{ cert \"{}\"; key \"{}\" }} }}\n\
                 site \"u.example\" {{\n\
                     root \"{}\"\n\
                     route \"/a/*\" {{ fastcgi-pass \"unix:{}/p.sock\" }}\n\
                     route \"/b/*\" {{ fastcgi-pass \"unix:{}/p.sock\" }}\n\
                     route \"/c/*\" {{ fastcgi-pass \"unix:{}/p.sock\" }}\n\
                     route \"/d/*\" {{ fastcgi-pass \"unix:{}/p.sock\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&docroot),
                kdl_escape_path(&sym_high_ff),
                kdl_escape_path(&sym_alt_fe),
                kdl_escape_path(&sym_fffd),
                kdl_escape_path(&sym_esc),
            ),
        )?;
        let (_nc, nval) = run_json(&["--fs", "--trusted-paths"], &ncfg)?;
        let nws = w034s(&nval);
        assert_eq!(
            nws.len(),
            4,
            "expected 4 W034s for distinct byte targets: {nws:#?}"
        );
        let expected_msgs = [
            (&sym_high_ff, format!("{}/bad_\\xff", trusted.display())),
            (&sym_alt_fe, format!("{}/bad_\\xfe", trusted.display())),
            (&sym_fffd, format!("{}/bad_\u{FFFD}", trusted.display())),
            (&sym_esc, format!("{}/bad_\\\\xff", trusted.display())),
        ];
        for (idx, (lnk, rendered_comp)) in expected_msgs.iter().enumerate() {
            assert_eq!(
                nws.get(idx).and_then(|w| jstr(w, "message")),
                Some(
                    format!(
                        "site 'u.example' FastCGI Unix socket '{}/p.sock': first untrusted \
                         component '{rendered_comp}' (uid {euid}, mode 0775): symbolic link \
                         whose own parent or target chain is untrusted (via '{}': group or other \
                         writable)",
                        lnk.display(),
                        lnk.display(),
                    )
                    .as_str()
                )
            );
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_missing_dirs_all_classes_and_sticky_reason() -> TestResult {
        if !require_local_root_fs("linux_missing_dirs_all_classes_and_sticky_reason")? {
            return Ok(());
        }
        let base = make_temp_base("missing-classes")?;
        let (cert, key) = gen_dev_cert(&base)?;
        let euid = rustix::process::geteuid().as_raw();
        let docroot = base.join("www");
        let trusted = base.join("trusted");
        let sticky = base.join("sticky");
        for d in [&docroot, &trusted, &sticky] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o750)?;
        }
        set_mode(&sticky, 0o1777)?;

        // 1. Socket-tree with two missing components under a trusted prefix
        //    (including alongside a non-rotating --log-file) MUST give W034 at the FIRST missing
        //    component; missing intermediate dirs of fastcgi-pass and keyd-socket (and trailing /
        //    on an absent socket) MUST also give W034; ONLY an absent exact socket directly under
        //    an existing trusted parent gives no W034 (keeps verified-prefix note).
        let tree_two_miss = trusted.join("a/b");
        let nonrot_log = tree_two_miss.join("app.log");
        let fcgi_miss_mid = trusted.join("miss_fcgi/pool.sock");
        let fcgi_trailing_slash = format!("{}/trailing.sock/", trusted.display());
        let fcgi_unbound_ok = trusted.join("unbound.sock");
        let keyd_miss_mid = trusted.join("miss_keyd/keyd.sock");
        let sticky_miss_tree = sticky.join("miss_tree/sub");

        let cfg = base.join("missing_classes.kdl");
        fs::write(
            &cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ key-isolation \"split-daemon\"; keyd-socket \"{}\"; cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{ socket-tree \"{}\" \"{}\" }}\n\
                 }}\n\
                 site \"missing.example\" {{\n\
                     root \"{}\"\n\
                     route \"/mid/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/slash/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/ok/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(&keyd_miss_mid),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                kdl_escape_path(&tree_two_miss),
                kdl_escape_path(&sticky_miss_tree),
                kdl_escape_path(&docroot),
                kdl_escape_path(&fcgi_miss_mid),
                kdl_escape_path(Path::new(&fcgi_trailing_slash)),
                kdl_escape_path(&fcgi_unbound_ok),
            ),
        )?;

        let reason = "not found; check the owner and mode after creation";
        let (_code, val) = run_json(
            &[
                "--fs",
                "--trusted-paths",
                "--log-file",
                &nonrot_log.to_string_lossy(),
            ],
            &cfg,
        )?;
        let ws = w034s(&val);
        assert_eq!(ws.len(), 5, "expected 5 W034s: {ws:#?}");
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "path")),
            Some("server.sandbox.socket-tree")
        );
        assert_eq!(
            ws.first().and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    tree_two_miss.display(),
                    trusted.join("a").display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "path")),
            Some("server.sandbox.socket-tree")
        );
        assert_eq!(
            ws.get(1).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.sandbox socket-tree root '{}': first untrusted component '{}' \
                     (uid {euid}, mode 1777): missing component 'miss_tree' under a writable \
                     parent, and check the owner and mode after creation",
                    sticky_miss_tree.display(),
                    sticky.display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "path")),
            Some("site[0].route[0].fastcgi-pass")
        );
        assert_eq!(
            ws.get(2).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'missing.example' FastCGI Unix socket '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    fcgi_miss_mid.display(),
                    trusted.join("miss_fcgi").display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "path")),
            Some("site[0].route[1].fastcgi-pass")
        );
        assert_eq!(
            ws.get(3).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "site 'missing.example' FastCGI Unix socket '{fcgi_trailing_slash}': first untrusted \
                     component '{}' (uid unknown, mode unknown): {reason}",
                    trusted.join("trailing.sock").display(),
                )
                .as_str()
            )
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "path")),
            Some("server.tls.keyd-socket")
        );
        assert_eq!(
            ws.get(4).and_then(|w| jstr(w, "message")),
            Some(
                format!(
                    "server.tls.keyd-socket '{}': first untrusted component '{}' \
                     (uid unknown, mode unknown): {reason}",
                    keyd_miss_mid.display(),
                    trusted.join("miss_keyd").display(),
                )
                .as_str()
            )
        );
        // The absent exact socket under existing trusted parent keeps its note and gets no W034.
        assert_eq!(
            note_at(&val, 2),
            Some(
                format!(
                    "trusted-paths: site 'missing.example' FastCGI Unix socket '{}': inspected existing \
                     prefix '{}' (stopped at 'unbound.sock', not found by this lookup)",
                    fcgi_unbound_ok.display(),
                    trusted.display(),
                )
                .as_str()
            )
        );
        assert_eq!(note_at(&val, 3), None, "unexpected extra note: {val}");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[derive(Debug, Clone)]
    struct PasswdAccount {
        name: String,
        uid: u32,
        gid: u32,
    }

    struct FourAccounts {
        worker: PasswdAccount,
        php_prod: PasswdAccount,
        keyd_prod: PasswdAccount,
        third: PasswdAccount,
    }

    struct KeydChildGuard(Option<std::process::Child>);

    impl KeydChildGuard {
        fn assert_running(&mut self, context: &str) -> Result<(), Box<dyn std::error::Error>> {
            let child = self
                .0
                .as_mut()
                .ok_or("keyd child handle unexpectedly missing")?;
            if let Some(status) = child.try_wait()? {
                return Err(
                    format!("miraserve keyd exited prematurely ({context}): {status}").into(),
                );
            }
            Ok(())
        }
    }

    impl Drop for KeydChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    struct FixtureCleanupGuard {
        files: Vec<PathBuf>,
        dirs: Vec<PathBuf>,
    }

    impl Drop for FixtureCleanupGuard {
        fn drop(&mut self) {
            for f in self.files.iter().rev() {
                let _ = fs::remove_file(f);
            }
            for d in self.dirs.iter().rev() {
                let _ = fs::remove_dir_all(d);
            }
        }
    }

    fn assert_privileged_container_preconditions() -> TestResult {
        assert!(
            rustix::process::geteuid().is_root(),
            "precondition failed: privileged trusted-paths test must run as root (euid 0)"
        );
        assert_local_root_fs()?;
        fs::create_dir_all("/srv")?;
        for p in ["/run", "/srv"] {
            let m = fs_magic_of(p)?;
            assert!(
                is_accepted_local_fs(m),
                "precondition failed: {p} is on filesystem 0x{m:x} \
                 (requires an accepted non-stacking local POSIX filesystem)"
            );
        }
        let uid_map = fs::read_to_string("/proc/self/uid_map")?;
        assert!(
            uid_map.split_whitespace().eq(["0", "0", "4294967295"]),
            "precondition failed: /proc/self/uid_map is not full identity mapping: {uid_map:?}"
        );
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn select_four_passwd_accounts() -> Result<FourAccounts, Box<dyn std::error::Error>> {
        let overflow_uid: u32 = fs::read_to_string("/proc/sys/kernel/overflowuid")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(65_534);
        let content = fs::read_to_string("/etc/passwd")?;
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for line in content.lines() {
            if let Some(name) = line.split(':').next() {
                *counts.entry(name.to_owned()).or_insert(0) += 1;
            }
        }
        let mut valid: Vec<PasswdAccount> = Vec::new();
        for line in content.lines() {
            let mut fields = line.split(':');
            let (
                Some(name),
                Some(_pw),
                Some(uid_s),
                Some(gid_s),
                Some(_gecos),
                Some(_home),
                Some(_shell),
                None,
            ) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            )
            else {
                continue;
            };
            if counts.get(name).copied().unwrap_or(0) != 1 {
                continue;
            }
            if name.is_empty()
                || name.len() > 64
                || name.starts_with('-')
                || name.eq_ignore_ascii_case("root")
                || name.bytes().all(|b| b.is_ascii_digit())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                continue;
            }
            if uid_s.starts_with('0') || !uid_s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let (Ok(uid), Ok(gid)) = (uid_s.parse::<u32>(), gid_s.parse::<u32>()) else {
                continue;
            };
            if uid == 0 || uid == u32::MAX || uid == overflow_uid {
                continue;
            }
            valid.push(PasswdAccount {
                name: name.to_owned(),
                uid,
                gid,
            });
        }

        let mut used_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut take_preferred = |preferred: Option<&str>| -> Option<PasswdAccount> {
            if let Some(pref) = preferred
                && let Some(acc) = valid
                    .iter()
                    .find(|a| a.name == pref && !used_uids.contains(&a.uid))
                    .cloned()
            {
                used_uids.insert(acc.uid);
                return Some(acc);
            }
            let acc = valid
                .iter()
                .find(|a| !used_uids.contains(&a.uid))
                .cloned()?;
            used_uids.insert(acc.uid);
            Some(acc)
        };

        let worker = take_preferred(Some("miraserve"))
            .ok_or("need at least 4 distinct non-root accounts in /etc/passwd (worker)")?;
        let php_prod = take_preferred(Some("www-data"))
            .ok_or("need at least 4 distinct non-root accounts in /etc/passwd (php)")?;
        let keyd_prod = take_preferred(Some("miraserve-keyd"))
            .ok_or("need at least 4 distinct non-root accounts in /etc/passwd (keyd)")?;
        let third = take_preferred(None)
            .ok_or("need at least 4 distinct non-root accounts in /etc/passwd (third)")?;
        Ok(FourAccounts {
            worker,
            php_prod,
            keyd_prod,
            third,
        })
    }

    fn run_check_as(
        cred: Option<(u32, u32)>,
        args: &[&str],
        cfg: &Path,
    ) -> Result<std::process::Output, std::io::Error> {
        use std::os::unix::process::CommandExt as _;
        let mut cmd = Command::new(miraserve_bin());
        cmd.arg("check").args(args).arg(cfg);
        if let Some((uid, gid)) = cred {
            cmd.uid(uid).gid(gid);
        }
        cmd.output()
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

    fn verify_live_shared_config_keyd(
        mode: &str,
        shared_cfg: &Path,
        auth_secret_file: &Path,
        auth_secret: [u8; 32],
        keyd_prod: &PasswdAccount,
        expected_certs: &[rustls::pki_types::CertificateDer<'static>],
        log_path: &Path,
    ) -> TestResult {
        use std::os::unix::process::CommandExt as _;
        use std::process::Stdio;
        use std::time::Duration;

        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = probe_listener.local_addr()?;
        drop(probe_listener);

        let log_out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(log_path)?;
        let log_err = log_out.try_clone()?;
        set_mode(log_path, 0o644)?;

        let socket_arg = format!("tcp://{addr}");
        let child = Command::new(miraserve_bin())
            .args(["keyd", "--key-storage", mode, "--socket", &socket_arg])
            .args(["--auth-secret-file"])
            .arg(auth_secret_file)
            .args(["--config"])
            .arg(shared_cfg)
            .uid(keyd_prod.uid)
            .gid(keyd_prod.gid)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()?;
        let mut guard = KeydChildGuard(Some(child));

        let client = miraserve_tls::KeydClient::with_auth_secret(
            miraserve_tls::KeydEndpoint::LoopbackTcp(addr),
            auth_secret,
        )
        .with_io_timeout(Duration::from_secs(2));

        let mut bundle_opt = None;
        let mut last_err = String::new();
        for _ in 0..100 {
            if let Err(err) = guard.assert_running(&format!("shared-config {mode} startup")) {
                let dump = fs::read_to_string(log_path).unwrap_or_default();
                return Err(format!("{err}\nkeyd ({mode}) log:\n{dump}").into());
            }
            match client.load_remote_certified_keys() {
                Ok(bundle) => {
                    bundle_opt = Some(bundle);
                    break;
                }
                Err(err) => {
                    last_err = err.to_string();
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }

        let Some(bundle) = bundle_opt else {
            let dump = fs::read_to_string(log_path).unwrap_or_default();
            return Err(format!(
                "miraserve keyd ({mode}) did not serve shared-config certificates on {addr}: \
                 {last_err}\nkeyd ({mode}) log:\n{dump}"
            )
            .into());
        };
        assert_eq!(
            bundle.host_certs.len(),
            0,
            "shared-config keyd ({mode}) unexpectedly returned per-host certs alongside server-default"
        );
        let default_ck = bundle
            .default_cert
            .ok_or_else(|| format!("shared-config keyd ({mode}) returned no default cert"))?;
        assert_eq!(
            default_ck.cert.as_slice(),
            expected_certs,
            "shared-config keyd ({mode}) certificate chain did not match configured cert"
        );
        guard.assert_running(&format!("shared-config {mode} after ListCerts"))?;
        Ok(())
    }

    #[test]
    #[ignore = "requires privileged Linux container with accepted local POSIX root fs, full identity uid_map, working Landlock ABI query, and >=4 real /etc/passwd accounts"]
    #[allow(clippy::too_many_lines)]
    fn linux_privileged_php_and_keyd_producer_whole_command_success_and_peer_cases() -> TestResult {
        use rustix::fs::{Gid, Uid, chown};
        use std::os::unix::process::CommandExt as _;
        use std::process::Stdio;

        assert_privileged_container_preconditions()?;
        let FourAccounts {
            worker,
            php_prod,
            keyd_prod,
            ..
        } = select_four_passwd_accounts()?;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let fixture_root = PathBuf::from(format!("/srv/ms-tp-priv-{}-{nanos}", std::process::id()));
        let mut cleanup = FixtureCleanupGuard {
            files: Vec::new(),
            dirs: Vec::new(),
        };
        fs::create_dir(&fixture_root)?;
        cleanup.dirs.push(fixture_root.clone());
        set_mode(&fixture_root, 0o755)?;

        let www = fixture_root.join("www");
        let certs_dir = fixture_root.join("certs");
        let keys_dir = fixture_root.join("keys");
        let conf_dir = fixture_root.join("conf");
        for d in [&www, &certs_dir, &keys_dir, &conf_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o755)?;
        }
        fs::write(www.join("index.html"), b"ok\n")?;
        set_mode(&www.join("index.html"), 0o644)?;

        let cert = certs_dir.join("server.crt");
        let key = keys_dir.join("server.key");
        let cert_out = Command::new(miraserve_bin())
            .args(["cert", "generate-dev", "--hosts", "priv.example", "--cert"])
            .arg(&cert)
            .arg("--key")
            .arg(&key)
            .output()?;
        assert!(
            cert_out.status.success(),
            "cert generate-dev failed: {}",
            String::from_utf8_lossy(&cert_out.stderr)
        );
        set_mode(&cert, 0o644)?;
        set_mode(&keys_dir, 0o700)?;
        set_mode(&key, 0o600)?;
        chown(
            &keys_dir,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(keyd_prod.gid)),
        )?;
        chown(
            &key,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(keyd_prod.gid)),
        )?;

        let run_php = PathBuf::from("/run/php");
        fs::create_dir(&run_php).map_err(|err| {
            format!(
                "precondition failed: could not exclusively create '{}': {err}",
                run_php.display()
            )
        })?;
        cleanup.dirs.push(run_php.clone());
        set_mode(&run_php, 0o755)?;
        chown(
            &run_php,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(php_prod.gid)),
        )?;
        let fpm_sock = run_php.join("fpm.sock");
        let _fpm_listener = UnixListener::bind(&fpm_sock)?;
        cleanup.files.push(fpm_sock.clone());
        set_mode(&fpm_sock, 0o660)?;
        chown(
            &fpm_sock,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;

        let run_keyd = PathBuf::from("/run/miraserve-keyd");
        fs::create_dir(&run_keyd).map_err(|err| {
            format!(
                "precondition failed: could not exclusively create '{}': {err}",
                run_keyd.display()
            )
        })?;
        cleanup.dirs.push(run_keyd.clone());
        chown(
            &run_keyd,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;
        set_mode(&run_keyd, 0o2750)?;
        let keyd_sock = run_keyd.join("keyd.sock");

        // Start a real `miraserve keyd` process as `keyd_prod` with `--allow-peer-user <worker>`,
        // capturing its log output so the refused-peer check proves keyd stayed alive and made
        // an explicit peer-authorization decision.
        let keyd_log = fixture_root.join("keyd.log");
        let keyd_log_out = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&keyd_log)?;
        let keyd_log_err = keyd_log_out.try_clone()?;
        set_mode(&keyd_log, 0o644)?;
        let keyd_child = Command::new(miraserve_bin())
            .args(["keyd", "--socket"])
            .arg(&keyd_sock)
            .args(["--cert"])
            .arg(&cert)
            .args(["--key"])
            .arg(&key)
            .args(["--hosts", "priv.example", "--allow-peer-user", &worker.name])
            .uid(keyd_prod.uid)
            .gid(keyd_prod.gid)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::from(keyd_log_out))
            .stderr(Stdio::from(keyd_log_err))
            .spawn()?;
        let mut keyd_guard = KeydChildGuard(Some(keyd_child));
        let mut ready = false;
        for _ in 0..100 {
            if keyd_sock.exists() {
                ready = true;
                break;
            }
            if let Err(err) = keyd_guard.assert_running("startup") {
                let log_dump = fs::read_to_string(&keyd_log).unwrap_or_default();
                return Err(format!("{err}\nkeyd log:\n{log_dump}").into());
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            ready,
            "miraserve keyd did not bind {}\nkeyd log:\n{}",
            keyd_sock.display(),
            fs::read_to_string(&keyd_log).unwrap_or_default(),
        );
        cleanup.files.push(keyd_sock.clone());

        let render_full = |keyd_endpoint: &Path, producer_lines: &str| {
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{\n\
                         key-isolation \"split-daemon\"\n\
                         keyd-socket \"{}\"\n\
                         cert \"{}\"\n\
                         key \"{}\"\n\
                     }}\n\
                     sandbox {{\n\
                         user \"{}\"\n\
                         landlock #true\n\
                         seccomp \"strict\"\n\
                         socket-tree \"{}\"\n\
                         {producer_lines}\n\
                     }}\n\
                 }}\n\
                 site \"priv.example\" {{\n\
                     root \"{}\"\n\
                     route \"*.php\" {{ fastcgi-pass \"unix:{}\" }}\n\
                 }}\n",
                kdl_escape_path(keyd_endpoint),
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                worker.name,
                kdl_escape_path(&run_php),
                kdl_escape_path(&www),
                kdl_escape_path(&fpm_sock),
            )
        };

        let cfg_before = conf_dir.join("before.kdl");
        fs::write(&cfg_before, render_full(&keyd_sock, ""))?;
        set_mode(&cfg_before, 0o644)?;

        let empty_json: &[serde_json::Value] = &[];
        let expected_worker_observer_note = format!(
            "trusted-paths: trusting uid 0 and service uid {} (effective uid of this check)",
            worker.uid
        );
        let root_only_qual = ", except for declared trust-socket-producer directories";
        let expected_worker_json_notes = vec![
            Some(expected_worker_observer_note.as_str()),
            Some(NARROWED_NOTE_LITERAL),
        ];
        let expected_observer_text_line = format!("note: {expected_worker_observer_note}");
        let expected_narrowed_text_line = format!("note: {NARROWED_NOTE_LITERAL}");

        // 1. Run the ordinary panel check FIRST as the worker account and require a clean pass
        //    (confirms working Landlock ABI query without W035 and real keyd ListCerts).
        let panel_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--format", "json"],
            &cfg_before,
        )?;
        assert_eq!(
            panel_out.status.code(),
            Some(0),
            "ordinary panel check must pass cleanly (Landlock ABI + keyd ListCerts required):\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&panel_out.stdout),
            String::from_utf8_lossy(&panel_out.stderr),
        );
        assert_eq!(panel_out.stderr.len(), 0);
        let panel_val: serde_json::Value = serde_json::from_slice(&panel_out.stdout)?;
        assert_eq!(panel_val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert_eq!(
            json_array(&panel_val, "errors")?,
            empty_json,
            "expected 0 errors in ordinary panel check: {panel_val}"
        );
        assert_eq!(
            json_array(&panel_val, "warnings")?,
            empty_json,
            "expected 0 warnings in ordinary panel check: {panel_val}"
        );

        // 2. Opted-in check BEFORE declaration as worker: must emit 3 W034s (socket-tree,
        //    fastcgi-pass, keyd-socket), 0 E301, 0 W033, exit 1 (asserted in both text & JSON).
        let before_json_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &cfg_before,
        )?;
        assert_eq!(before_json_out.status.code(), Some(1));
        assert_eq!(before_json_out.stderr.len(), 0);
        let before_val: serde_json::Value = serde_json::from_slice(&before_json_out.stdout)?;
        assert_eq!(
            before_val.get("valid"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            json_array(&before_val, "errors")?,
            empty_json,
            "expected 0 errors before declaration: {before_val}"
        );
        let before_warns = json_array(&before_val, "warnings")?;
        let before_pairs: Vec<(Option<&str>, Option<&str>)> = before_warns
            .iter()
            .map(|w| (jstr(w, "code"), jstr(w, "path")))
            .collect();
        assert_eq!(
            before_pairs,
            vec![
                (Some("W034"), Some("server.sandbox.socket-tree")),
                (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
                (Some("W034"), Some("server.tls.keyd-socket")),
            ],
            "unexpected warnings before declaration: {before_val}"
        );
        let expected_before_msgs = [
            format!(
                "server.sandbox socket-tree root '/run/php': first untrusted component '/run/php' \
                 (uid {}, mode 0755): directory is controlled by uid {} (the socket producer)",
                php_prod.uid, php_prod.uid
            ),
            format!(
                "site 'priv.example' FastCGI Unix socket '/run/php/fpm.sock': first untrusted \
                 component '/run/php' (uid {}, mode 0755): owner not trusted",
                php_prod.uid
            ),
            format!(
                "server.tls.keyd-socket '/run/miraserve-keyd/keyd.sock': first untrusted \
                 component '/run/miraserve-keyd' (uid {}, mode 2750): owner not trusted",
                keyd_prod.uid
            ),
        ];
        let before_msgs: Vec<Option<&str>> =
            before_warns.iter().map(|w| jstr(w, "message")).collect();
        assert_eq!(
            before_msgs,
            expected_before_msgs
                .iter()
                .map(|m| Some(m.as_str()))
                .collect::<Vec<_>>(),
            "unexpected before-declaration JSON W034 messages: {before_val}"
        );
        let before_notes: Vec<Option<&str>> = json_array(&before_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            before_notes, expected_worker_json_notes,
            "unexpected before-declaration JSON notes: {before_val}"
        );

        let before_text_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths"],
            &cfg_before,
        )?;
        assert_eq!(before_text_out.status.code(), Some(1));
        assert_eq!(before_text_out.stdout.len(), 0);
        let before_text_stderr = String::from_utf8(before_text_out.stderr)?;
        let before_text_lines: Vec<&str> = before_text_stderr.lines().collect();
        let expected_before_headers: Vec<String> = expected_before_msgs
            .iter()
            .map(|msg| format!("warning[W034]: {msg}"))
            .collect();
        let expected_help_prod = "  help: set the socket-tree directory owner to root or the \
            service account, or pass --allow-warning W034 if you trust that socket producer \
            (--allow-warning W034 applies to all W034 warnings under --strict)";
        let expected_help_gen = "  help: keep every ancestor (and exclusive state directory) \
            owned by root or the service account, not group/other-writable, on an ordinary local \
            POSIX filesystem; use absolute paths";
        let expected_strict_summary = format!(
            "error: configuration '{}' failed --strict check due to 3 security warning(s) not \
             covered by --allow-warning",
            cfg_before.display()
        );
        assert_eq!(
            before_text_lines,
            vec![
                expected_before_headers
                    .first()
                    .ok_or("missing header 0")?
                    .as_str(),
                expected_help_prod,
                expected_before_headers
                    .get(1)
                    .ok_or("missing header 1")?
                    .as_str(),
                expected_help_gen,
                expected_before_headers
                    .get(2)
                    .ok_or("missing header 2")?
                    .as_str(),
                expected_help_gen,
                expected_observer_text_line.as_str(),
                expected_narrowed_text_line.as_str(),
                expected_strict_summary.as_str(),
            ],
            "unexpected ordered before-declaration text stderr:\n{before_text_stderr}"
        );

        // 3. Opted-in check AFTER declaration (both named accounts and numeric UID variant):
        //    0 W034, 0 W033, 0 E301, exit 0, and exact worker observer notes (with no root-only
        //    qualification appended) in both text and JSON.
        for (label, php_user_decl) in [
            ("named", php_prod.name.clone()),
            ("numeric", php_prod.uid.to_string()),
        ] {
            let cfg_after = conf_dir.join(format!("after_{label}.kdl"));
            fs::write(
                &cfg_after,
                render_full(
                    &keyd_sock,
                    &format!(
                        "trust-socket-producer dir=\"/run/php\" user=\"{php_user_decl}\"\n\
                         trust-socket-producer dir=\"/run/miraserve-keyd\" user=\"{}\"",
                        keyd_prod.name,
                    ),
                ),
            )?;
            set_mode(&cfg_after, 0o644)?;

            let after_json_out = run_check_as(
                Some((worker.uid, worker.gid)),
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &cfg_after,
            )?;
            assert_eq!(
                after_json_out.status.code(),
                Some(0),
                "{label} json failed: stdout={} stderr={}",
                String::from_utf8_lossy(&after_json_out.stdout),
                String::from_utf8_lossy(&after_json_out.stderr),
            );
            assert_eq!(after_json_out.stderr.len(), 0);
            let after_val: serde_json::Value = serde_json::from_slice(&after_json_out.stdout)?;
            assert_eq!(after_val.get("valid"), Some(&serde_json::Value::Bool(true)));
            assert_eq!(w034s(&after_val).len(), 0, "{label}: {after_val}");
            assert_eq!(
                json_array(&after_val, "warnings")?,
                empty_json,
                "{label} warnings: {after_val}"
            );
            assert_eq!(
                json_array(&after_val, "errors")?,
                empty_json,
                "{label} errors: {after_val}"
            );
            let after_notes: Vec<Option<&str>> = json_array(&after_val, "notes")?
                .iter()
                .map(serde_json::Value::as_str)
                .collect();
            assert_eq!(
                after_notes, expected_worker_json_notes,
                "{label} JSON notes mismatch: {after_val}"
            );
            assert!(
                after_notes
                    .iter()
                    .flatten()
                    .all(|note| !note.contains(root_only_qual)),
                "{label} JSON notes must not carry root-only qualification: {after_val}"
            );

            let after_text_out = run_check_as(
                Some((worker.uid, worker.gid)),
                &["--fs", "--strict", "--trusted-paths"],
                &cfg_after,
            )?;
            assert_eq!(after_text_out.status.code(), Some(0));
            let after_stdout = String::from_utf8(after_text_out.stdout)?;
            let after_lines: Vec<&str> = after_stdout.lines().collect();
            let expected_ok_line = format!(
                "OK: '{}' is valid (1 listener(s), 1 site(s), 1 route(s), TLS >= 1.3, PQC: \
                 X25519MLKEM768 enabled, 0 warning(s))",
                cfg_after.display()
            );
            assert_eq!(
                after_lines,
                vec![
                    expected_ok_line.as_str(),
                    expected_observer_text_line.as_str(),
                    expected_narrowed_text_line.as_str(),
                ],
                "{label} ordered text stdout mismatch:\n{after_stdout}"
            );
            assert!(
                !after_stdout.contains(root_only_qual),
                "{label} text output must not carry root-only qualification:\n{after_stdout}"
            );
            assert_eq!(after_text_out.stderr.len(), 0);
        }

        // 4. Check the root peer separately against keyd started with `--allow-peer-user <worker>`:
        //    prove keyd is alive, logs its unauthorized-peer WARN for root, emits 0 warnings +
        //    1 E301 on server.tls.keyd-socket (exit 1), and still answers the authorized worker.
        let keyd_reject_warn = "keyd rejected Unix peer with unauthorized UID/GID";
        keyd_guard.assert_running("before refused root peer check")?;
        let keyd_log_before = fs::read_to_string(&keyd_log)?;
        assert_eq!(
            keyd_log_before
                .lines()
                .filter(|line| line.contains(keyd_reject_warn))
                .count(),
            0,
            "unexpected unauthorized-peer WARN before root check:\n{keyd_log_before}"
        );
        let cfg_named = conf_dir.join("after_named.kdl");
        let root_refused = run_check_as(
            None,
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &cfg_named,
        )?;
        assert_eq!(root_refused.status.code(), Some(1));
        assert_eq!(root_refused.stderr.len(), 0);
        let root_refused_val: serde_json::Value = serde_json::from_slice(&root_refused.stdout)?;
        assert_eq!(
            root_refused_val.get("valid"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            json_array(&root_refused_val, "warnings")?,
            empty_json,
            "expected 0 warnings for refused keyd peer: {root_refused_val}"
        );
        let root_fastcgi_note =
            "FastCGI Unix socket access: run the check as the service account (current euid 0)";
        let expected_root_named_observer = format!(
            "trusted-paths: running as root; trusting uid 0 and service uid {} \
             (from server.sandbox.user '{}')",
            worker.uid, worker.name
        );
        let refused_notes: Vec<Option<&str>> = json_array(&root_refused_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            refused_notes,
            vec![
                Some(expected_root_named_observer.as_str()),
                Some(NARROWED_NOTE_LITERAL),
                Some(root_fastcgi_note),
            ],
            "unexpected notes on refused root peer check: {root_refused_val}"
        );
        let refused_errs = json_array(&root_refused_val, "errors")?;
        assert_eq!(
            refused_errs.len(),
            1,
            "expected exactly 1 E301 for refused keyd peer: {root_refused_val}"
        );
        let refused_err = refused_errs
            .first()
            .ok_or("missing refused-peer error entry")?;
        assert_eq!(jstr(refused_err, "code"), Some("E301"));
        assert_eq!(jstr(refused_err, "path"), Some("server.tls.keyd-socket"));
        let expected_refusal_prefix = format!(
            "server.tls.keyd-socket '{}' failed keyd protocol/peer authorization probe: ",
            keyd_sock.display()
        );
        assert!(
            jstr(refused_err, "message").is_some_and(|m| m.starts_with(&expected_refusal_prefix)),
            "expected protocol/peer refusal reason ({expected_refusal_prefix:?}): {root_refused_val}"
        );
        keyd_guard.assert_running("after refused root peer check")?;
        let mut keyd_log_after = String::new();
        let mut saw_reject_warn = false;
        for _ in 0..40 {
            keyd_log_after = fs::read_to_string(&keyd_log)?;
            let new_log = keyd_log_after.get(keyd_log_before.len()..).unwrap_or("");
            if new_log
                .lines()
                .any(|line| line.contains("WARN") && line.contains(keyd_reject_warn))
            {
                saw_reject_warn = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(
            saw_reject_warn,
            "expected keyd log to contain a new unauthorized-peer WARN for root:\n{keyd_log_after}"
        );
        // Confirm keyd is still alive and answers the authorized worker after refusing root.
        let worker_followup_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &cfg_named,
        )?;
        assert_eq!(
            worker_followup_out.status.code(),
            Some(0),
            "authorized worker check failed after root peer refusal: stdout={} stderr={}",
            String::from_utf8_lossy(&worker_followup_out.stdout),
            String::from_utf8_lossy(&worker_followup_out.stderr),
        );
        assert_eq!(worker_followup_out.stderr.len(), 0);
        let worker_followup_val: serde_json::Value =
            serde_json::from_slice(&worker_followup_out.stdout)?;
        assert_eq!(
            worker_followup_val.get("valid"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(json_array(&worker_followup_val, "warnings")?, empty_json);
        assert_eq!(json_array(&worker_followup_val, "errors")?, empty_json);
        let followup_notes: Vec<Option<&str>> = json_array(&worker_followup_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(followup_notes, expected_worker_json_notes);
        keyd_guard.assert_running("after follow-up worker check")?;

        // 5. Absent exact keyd-socket under producer-owned /run/miraserve-keyd:
        //    0 warnings + full verified-prefix note, 1 E301 on server.tls.keyd-socket (missing), exit 1.
        let absent_keyd = run_keyd.join("absent-keyd.sock");
        let cfg_absent_keyd = conf_dir.join("absent_keyd.kdl");
        fs::write(
            &cfg_absent_keyd,
            render_full(
                &absent_keyd,
                &format!(
                    "trust-socket-producer dir=\"/run/php\" user=\"{}\"\n\
                     trust-socket-producer dir=\"/run/miraserve-keyd\" user=\"{}\"",
                    php_prod.name, keyd_prod.name,
                ),
            ),
        )?;
        set_mode(&cfg_absent_keyd, 0o644)?;
        let abs_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &cfg_absent_keyd,
        )?;
        assert_eq!(abs_out.status.code(), Some(1));
        assert_eq!(abs_out.stderr.len(), 0);
        let abs_val: serde_json::Value = serde_json::from_slice(&abs_out.stdout)?;
        assert_eq!(abs_val.get("valid"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            json_array(&abs_val, "warnings")?,
            empty_json,
            "expected 0 warnings for absent keyd-socket: {abs_val}"
        );
        let expected_prefix_note = format!(
            "trusted-paths: server.tls.keyd-socket '{}': inspected existing prefix '{}' \
             (stopped at 'absent-keyd.sock', not found by this lookup)",
            absent_keyd.display(),
            run_keyd.display(),
        );
        let abs_notes: Vec<Option<&str>> = json_array(&abs_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            abs_notes,
            vec![
                Some(expected_worker_observer_note.as_str()),
                Some(NARROWED_NOTE_LITERAL),
                Some(expected_prefix_note.as_str()),
            ],
            "unexpected notes for absent keyd-socket: {abs_val}"
        );
        let abs_errs = json_array(&abs_val, "errors")?;
        assert_eq!(
            abs_errs.len(),
            1,
            "expected exactly 1 E301 for absent keyd-socket: {abs_val}"
        );
        let abs_err = abs_errs
            .first()
            .ok_or("missing absent-socket error entry")?;
        assert_eq!(jstr(abs_err, "code"), Some("E301"));
        assert_eq!(jstr(abs_err, "path"), Some("server.tls.keyd-socket"));
        let expected_missing_prefix = format!(
            "server.tls.keyd-socket '{}' is missing or inaccessible: ",
            absent_keyd.display()
        );
        assert!(
            jstr(abs_err, "message").is_some_and(|m| m.starts_with(&expected_missing_prefix)),
            "expected missing-socket reason ({expected_missing_prefix:?}): {abs_val}"
        );

        // 6. PHP-only (no keyd): clean pass as worker, and root-observer note qualification
        //    distinguishing declaration acceptance from declaration presence (unused declaration
        //    and failed-lookup declaration must both keep the exact declaration-free observer note
        //    for unset and unresolved `server.sandbox.user`, while actual acceptance appends
        //    `root_only_qual`).
        let php_key = fixture_root.join("php_only.key");
        fs::copy(&key, &php_key)?;
        set_mode(&php_key, 0o600)?;
        chown(
            &php_key,
            Some(Uid::from_raw(worker.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;
        let root_php = fixture_root.join("root_php");
        fs::create_dir(&root_php)?;
        set_mode(&root_php, 0o755)?;
        let root_fpm_sock = root_php.join("fpm.sock");
        let _root_fpm_listener = UnixListener::bind(&root_fpm_sock)?;
        cleanup.files.push(root_fpm_sock.clone());
        set_mode(&root_fpm_sock, 0o660)?;

        let render_php_only =
            |sandbox_user_line: &str, tree_dir: &Path, sock_path: &Path, prod_line: &str| {
                format!(
                    "server {{\n\
                         listen \":443\"\n\
                         tls {{ cert \"{}\"; key \"{}\" }}\n\
                         sandbox {{\n\
                             {sandbox_user_line}\n\
                             landlock #true\n\
                             seccomp \"strict\"\n\
                             socket-tree \"{}\"\n\
                             {prod_line}\n\
                         }}\n\
                     }}\n\
                     site \"php.example\" {{\n\
                         root \"{}\"\n\
                         route \"*.php\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     }}\n",
                    kdl_escape_path(&cert),
                    kdl_escape_path(&php_key),
                    kdl_escape_path(tree_dir),
                    kdl_escape_path(&www),
                    kdl_escape_path(sock_path),
                )
            };

        let cfg_php_only = conf_dir.join("php_only.kdl");
        fs::write(
            &cfg_php_only,
            render_php_only(
                "",
                &run_php,
                &fpm_sock,
                &format!(
                    "trust-socket-producer dir=\"/run/php\" user=\"{}\"",
                    php_prod.name
                ),
            ),
        )?;
        set_mode(&cfg_php_only, 0o644)?;
        let php_worker_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &cfg_php_only,
        )?;
        assert_eq!(php_worker_out.status.code(), Some(0));
        assert_eq!(php_worker_out.stderr.len(), 0);
        let php_worker_val: serde_json::Value = serde_json::from_slice(&php_worker_out.stdout)?;
        assert_eq!(
            php_worker_val.get("valid"),
            Some(&serde_json::Value::Bool(true))
        );
        assert_eq!(
            json_array(&php_worker_val, "warnings")?,
            empty_json,
            "php-only worker warnings: {php_worker_val}"
        );
        assert_eq!(
            json_array(&php_worker_val, "errors")?,
            empty_json,
            "php-only worker errors: {php_worker_val}"
        );
        let php_worker_notes: Vec<Option<&str>> = json_array(&php_worker_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            php_worker_notes, expected_worker_json_notes,
            "php-only worker JSON notes mismatch: {php_worker_val}"
        );

        let expected_php_failed_msgs = [
            format!(
                "server.sandbox socket-tree root '/run/php': first untrusted component '/run/php' \
                 (uid {}, mode 0755): directory is controlled by uid {} (the socket producer)",
                php_prod.uid, php_prod.uid
            ),
            format!(
                "site 'php.example' FastCGI Unix socket '/run/php/fpm.sock': first untrusted \
                 component '/run/php' (uid {}, mode 0755): owner not trusted",
                php_prod.uid
            ),
        ];

        for (tag, sandbox_user_line, expected_base_observer) in [
            (
                "unset",
                "",
                "trusted-paths: running as root; service uid is unknown, so only uid 0 is \
                 trusted (server.sandbox.user is unset)",
            ),
            (
                "unresolved",
                "user \"no-such-service-user-xyz\"",
                "trusted-paths: running as root; server.sandbox.user 'no-such-service-user-xyz' \
                 could not be resolved; service uid is unknown, so only uid 0 is trusted",
            ),
        ] {
            // (a) Declaration-free control on root-owned directory.
            let ctrl_cfg = conf_dir.join(format!("root_{tag}_control.kdl"));
            fs::write(
                &ctrl_cfg,
                render_php_only(sandbox_user_line, &root_php, &root_fpm_sock, ""),
            )?;
            set_mode(&ctrl_cfg, 0o644)?;
            let ctrl_out = run_check_as(
                None,
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &ctrl_cfg,
            )?;
            assert_eq!(ctrl_out.status.code(), Some(0));
            assert_eq!(ctrl_out.stderr.len(), 0);
            let ctrl_val: serde_json::Value = serde_json::from_slice(&ctrl_out.stdout)?;
            assert_eq!(ctrl_val.get("valid"), Some(&serde_json::Value::Bool(true)));
            assert_eq!(json_array(&ctrl_val, "warnings")?, empty_json);
            assert_eq!(json_array(&ctrl_val, "errors")?, empty_json);
            let ctrl_notes: Vec<Option<&str>> = json_array(&ctrl_val, "notes")?
                .iter()
                .map(serde_json::Value::as_str)
                .collect();
            assert_eq!(
                ctrl_notes,
                vec![
                    Some(expected_base_observer),
                    Some(NARROWED_NOTE_LITERAL),
                    Some(root_fastcgi_note),
                ],
                "unexpected root-{tag} declaration-free control notes: {ctrl_val}"
            );

            // (b) Unused declaration (resolvable account, unrelated directory) on root-owned
            //     directory: observer note must equal the declaration-free control exactly.
            let unused_cfg = conf_dir.join(format!("root_{tag}_unused.kdl"));
            fs::write(
                &unused_cfg,
                render_php_only(
                    sandbox_user_line,
                    &root_php,
                    &root_fpm_sock,
                    &format!(
                        "trust-socket-producer dir=\"/run/unused-producer\" user=\"{}\"",
                        php_prod.name
                    ),
                ),
            )?;
            set_mode(&unused_cfg, 0o644)?;
            let unused_out = run_check_as(
                None,
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &unused_cfg,
            )?;
            assert_eq!(unused_out.status.code(), Some(0));
            assert_eq!(unused_out.stderr.len(), 0);
            let unused_val: serde_json::Value = serde_json::from_slice(&unused_out.stdout)?;
            assert_eq!(
                unused_val.get("valid"),
                Some(&serde_json::Value::Bool(true))
            );
            assert_eq!(json_array(&unused_val, "warnings")?, empty_json);
            assert_eq!(json_array(&unused_val, "errors")?, empty_json);
            let unused_notes: Vec<Option<&str>> = json_array(&unused_val, "notes")?
                .iter()
                .map(serde_json::Value::as_str)
                .collect();
            assert_eq!(
                unused_notes, ctrl_notes,
                "root-{tag} unused declaration must keep exact declaration-free notes: {unused_val}"
            );

            // (c) Matching declaration whose producer lookup fails on producer-owned `/run/php`:
            //     must emit the ordinary W034 warnings AND keep the exact declaration-free note.
            let fail_cfg = conf_dir.join(format!("root_{tag}_failed_lookup.kdl"));
            fs::write(
                &fail_cfg,
                render_php_only(
                    sandbox_user_line,
                    &run_php,
                    &fpm_sock,
                    "trust-socket-producer dir=\"/run/php\" user=\"no-such-producer-xyz\"",
                ),
            )?;
            set_mode(&fail_cfg, 0o644)?;
            let fail_out = run_check_as(
                None,
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &fail_cfg,
            )?;
            assert_eq!(fail_out.status.code(), Some(1));
            assert_eq!(fail_out.stderr.len(), 0);
            let fail_val: serde_json::Value = serde_json::from_slice(&fail_out.stdout)?;
            assert_eq!(fail_val.get("valid"), Some(&serde_json::Value::Bool(false)));
            assert_eq!(json_array(&fail_val, "errors")?, empty_json);
            let fail_warns = json_array(&fail_val, "warnings")?;
            assert_eq!(
                fail_warns
                    .iter()
                    .map(|w| (jstr(w, "code"), jstr(w, "path")))
                    .collect::<Vec<_>>(),
                vec![
                    (Some("W034"), Some("server.sandbox.socket-tree")),
                    (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
                ],
                "root-{tag} failed lookup must emit ordinary W034 warnings: {fail_val}"
            );
            assert_eq!(
                fail_warns
                    .iter()
                    .map(|w| jstr(w, "message"))
                    .collect::<Vec<_>>(),
                expected_php_failed_msgs
                    .iter()
                    .map(|m| Some(m.as_str()))
                    .collect::<Vec<_>>(),
                "root-{tag} failed lookup W034 messages mismatch: {fail_val}"
            );
            let fail_notes: Vec<Option<&str>> = json_array(&fail_val, "notes")?
                .iter()
                .map(serde_json::Value::as_str)
                .collect();
            assert_eq!(
                fail_notes, ctrl_notes,
                "root-{tag} failed producer lookup must keep exact declaration-free notes: {fail_val}"
            );

            // (d) Matching declaration that actually accepts `/run/php`: appends `root_only_qual`.
            let acc_cfg = conf_dir.join(format!("root_{tag}_accepted.kdl"));
            fs::write(
                &acc_cfg,
                render_php_only(
                    sandbox_user_line,
                    &run_php,
                    &fpm_sock,
                    &format!(
                        "trust-socket-producer dir=\"/run/php\" user=\"{}\"",
                        php_prod.name
                    ),
                ),
            )?;
            set_mode(&acc_cfg, 0o644)?;
            let acc_out = run_check_as(
                None,
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &acc_cfg,
            )?;
            assert_eq!(acc_out.status.code(), Some(0));
            assert_eq!(acc_out.stderr.len(), 0);
            let acc_val: serde_json::Value = serde_json::from_slice(&acc_out.stdout)?;
            assert_eq!(acc_val.get("valid"), Some(&serde_json::Value::Bool(true)));
            assert_eq!(json_array(&acc_val, "warnings")?, empty_json);
            assert_eq!(json_array(&acc_val, "errors")?, empty_json);
            let expected_qualified_observer = format!("{expected_base_observer}{root_only_qual}");
            let acc_notes: Vec<Option<&str>> = json_array(&acc_val, "notes")?
                .iter()
                .map(serde_json::Value::as_str)
                .collect();
            assert_eq!(
                acc_notes,
                vec![
                    Some(expected_qualified_observer.as_str()),
                    Some(NARROWED_NOTE_LITERAL),
                    Some(root_fastcgi_note),
                ],
                "unexpected root-{tag} accepted JSON notes: {acc_val}"
            );
        }

        Ok(())
    }

    #[test]
    #[ignore = "requires privileged Linux container with accepted local POSIX root fs, full identity uid_map, and >=4 real /etc/passwd accounts"]
    #[allow(clippy::too_many_lines)]
    fn linux_privileged_producer_mutations_overlapping_roles_and_shared_commands() -> TestResult {
        use rustix::fs::{Gid, Uid, chown};
        use rustls::pki_types::pem::PemObject as _;
        use std::os::unix::fs::symlink;
        use std::os::unix::process::CommandExt as _;

        assert_privileged_container_preconditions()?;
        let FourAccounts {
            worker,
            php_prod,
            keyd_prod,
            third,
        } = select_four_passwd_accounts()?;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let fixture_root = PathBuf::from(format!("/srv/ms-tp-mut-{}-{nanos}", std::process::id()));
        let mut cleanup = FixtureCleanupGuard {
            files: Vec::new(),
            dirs: Vec::new(),
        };
        fs::create_dir(&fixture_root)?;
        cleanup.dirs.push(fixture_root.clone());
        set_mode(&fixture_root, 0o755)?;

        let www = fixture_root.join("www");
        let certs_dir = fixture_root.join("certs");
        let keys_dir = fixture_root.join("keys");
        let conf_dir = fixture_root.join("conf");
        let sticky_dir = fixture_root.join("sticky");
        let sticky_php = sticky_dir.join("php");
        let overlap_store = fixture_root.join("php_overlap_store");
        let bundle_src = fixture_root.join("bundle_src");
        let pub_store = fixture_root.join("releases").join("app");
        let pub_keys = fixture_root.join("pub_keys");
        for d in [
            &www,
            &certs_dir,
            &keys_dir,
            &conf_dir,
            &sticky_dir,
            &sticky_php,
            &overlap_store,
            &bundle_src,
            &pub_store,
            &pub_keys,
        ] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o755)?;
        }
        set_mode(&sticky_dir, 0o1777)?;
        chown(
            &sticky_php,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(php_prod.gid)),
        )?;
        chown(
            &overlap_store,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(php_prod.gid)),
        )?;
        fs::write(www.join("index.html"), b"ok\n")?;
        fs::write(bundle_src.join("index.html"), b"<h1>bundle</h1>\n")?;

        let cert = certs_dir.join("server.crt");
        let key = keys_dir.join("server.key");
        let cert_out = Command::new(miraserve_bin())
            .args(["cert", "generate-dev", "--hosts", "mut.example", "--cert"])
            .arg(&cert)
            .arg("--key")
            .arg(&key)
            .output()?;
        assert!(cert_out.status.success());
        set_mode(&cert, 0o644)?;
        set_mode(&keys_dir, 0o700)?;
        set_mode(&key, 0o600)?;
        chown(
            &keys_dir,
            Some(Uid::from_raw(worker.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;
        chown(
            &key,
            Some(Uid::from_raw(worker.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;

        let pub_sec = pub_keys.join("publisher.key");
        let pub_pub = pub_keys.join("publisher.pub");
        let kg = Command::new(miraserve_bin())
            .args(["publish", "keygen", "--secret"])
            .arg(&pub_sec)
            .arg("--public")
            .arg(&pub_pub)
            .output()?;
        assert!(kg.status.success());
        set_mode(&pub_pub, 0o644)?;

        // Keep all mutation paths inside this test's isolated fixture root so it never
        // interferes with parallel tests or any pre-existing `/run/php`.
        let run_php = fixture_root.join("run_php");
        fs::create_dir(&run_php)?;
        set_mode(&run_php, 0o755)?;
        chown(
            &run_php,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(php_prod.gid)),
        )?;
        let fpm_sock = run_php.join("fpm.sock");
        let _fpm_l = UnixListener::bind(&fpm_sock)?;
        cleanup.files.push(fpm_sock.clone());
        set_mode(&fpm_sock, 0o660)?;
        chown(
            &fpm_sock,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(worker.gid)),
        )?;

        let sym_sock = run_php.join("link.sock");
        symlink(&fpm_sock, &sym_sock)?;
        cleanup.files.push(sym_sock.clone());

        let base_cfg = conf_dir.join("mut.kdl");
        fs::write(
            &base_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{\n\
                         user \"{}\"\n\
                         landlock #true\n\
                         seccomp \"strict\"\n\
                         socket-tree \"{}\"\n\
                         trust-socket-producer dir=\"{}\" user=\"{}\"\n\
                         trust-socket-producer dir=\"/run/unused-ghost\" user=\"no-such-account-xyz\"\n\
                     }}\n\
                 }}\n\
                 site \"mut.example\" {{\n\
                     root \"{}\"\n\
                     route \"/php/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/tcp/*\" {{ fastcgi-pass \"127.0.0.1:9000\" }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                worker.name,
                kdl_escape_path(&run_php),
                kdl_escape_path(&run_php),
                php_prod.name,
                kdl_escape_path(&www),
                kdl_escape_path(&fpm_sock),
            ),
        )?;
        set_mode(&base_cfg, 0o644)?;

        let empty_json: &[serde_json::Value] = &[];
        let expected_worker_observer_note = format!(
            "trusted-paths: trusting uid 0 and service uid {} (effective uid of this check)",
            worker.uid
        );
        let expected_worker_json_notes = vec![
            Some(expected_worker_observer_note.as_str()),
            Some(NARROWED_NOTE_LITERAL),
        ];

        // 1. chmod 0775 fails with default writable/ownership reasons.
        set_mode(&run_php, 0o775)?;
        let gw_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &base_cfg,
        )?;
        assert_eq!(gw_out.status.code(), Some(1));
        assert_eq!(gw_out.stderr.len(), 0);
        let gw_val: serde_json::Value = serde_json::from_slice(&gw_out.stdout)?;
        assert_eq!(gw_val.get("valid"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(
            json_array(&gw_val, "errors")?,
            empty_json,
            "unexpected errors on 0775: {gw_val}"
        );
        let gw_w = json_array(&gw_val, "warnings")?;
        assert_eq!(
            gw_w.iter()
                .map(|w| (jstr(w, "code"), jstr(w, "path")))
                .collect::<Vec<_>>(),
            vec![
                (Some("W034"), Some("server.sandbox.socket-tree")),
                (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
            ],
            "0775 must emit exactly 2 W034s: {gw_val}"
        );
        let expected_gw_tree_msg = format!(
            "server.sandbox socket-tree root '{}': first untrusted component '{}' (uid {}, mode \
             0775): group or other writable; directory is controlled by uid {} (the socket \
             producer)",
            run_php.display(),
            run_php.display(),
            php_prod.uid,
            php_prod.uid,
        );
        let expected_gw_sock_msg = format!(
            "site 'mut.example' FastCGI Unix socket '{}': first untrusted component '{}' \
             (uid {}, mode 0775): owner not trusted",
            fpm_sock.display(),
            run_php.display(),
            php_prod.uid,
        );
        assert_eq!(
            gw_w.iter().map(|w| jstr(w, "message")).collect::<Vec<_>>(),
            vec![
                Some(expected_gw_tree_msg.as_str()),
                Some(expected_gw_sock_msg.as_str()),
            ],
            "unexpected 0775 W034 messages: {gw_val}"
        );
        set_mode(&run_php, 0o755)?;

        // 2. Real POSIX ACL write entry (`setfacl`): fails when
        //    `MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1` and ACL setup cannot run;
        //    prints an explicit skip note in optional runs.
        let require_privileged =
            std::env::var("MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS").as_deref() == Ok("1");
        let acl_setup = Command::new("setfacl")
            .args(["-m", &format!("u:{}:rwx", third.name)])
            .arg(&run_php)
            .output();
        let acl_installed = match acl_setup {
            Ok(out) if out.status.success() => true,
            Ok(out) => {
                let detail = format!(
                    "setfacl failed on '{}' (status={:?}): stdout={} stderr={}",
                    run_php.display(),
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr),
                );
                if require_privileged {
                    return Err(format!(
                        "MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 requires real POSIX ACL \
                         installation: {detail}"
                    )
                    .into());
                }
                eprintln!(
                    "skipping real POSIX ACL check in \
                     linux_privileged_producer_mutations_overlapping_roles_and_shared_commands: \
                     {detail}; set MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 to fail instead"
                );
                false
            }
            Err(err) => {
                if require_privileged {
                    return Err(format!(
                        "MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 requires `setfacl` \
                         (install the `acl` package): {err}"
                    )
                    .into());
                }
                eprintln!(
                    "skipping real POSIX ACL check in \
                     linux_privileged_producer_mutations_overlapping_roles_and_shared_commands: \
                     `setfacl` unavailable ({err}); set \
                     MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 to fail instead"
                );
                false
            }
        };
        if acl_installed {
            let acl_out = run_check_as(
                Some((worker.uid, worker.gid)),
                &["--fs", "--strict", "--trusted-paths", "--format", "json"],
                &base_cfg,
            )?;
            let acl_clear = Command::new("setfacl").arg("-b").arg(&run_php).output()?;
            assert!(
                acl_clear.status.success(),
                "setfacl -b cleanup failed: stdout={} stderr={}",
                String::from_utf8_lossy(&acl_clear.stdout),
                String::from_utf8_lossy(&acl_clear.stderr),
            );
            set_mode(&run_php, 0o755)?;
            assert_eq!(acl_out.status.code(), Some(1));
            assert_eq!(acl_out.stderr.len(), 0);
            let acl_val: serde_json::Value = serde_json::from_slice(&acl_out.stdout)?;
            assert_eq!(acl_val.get("valid"), Some(&serde_json::Value::Bool(false)));
            assert_eq!(
                json_array(&acl_val, "errors")?,
                empty_json,
                "unexpected errors on ACL write mask: {acl_val}"
            );
            let acl_w = json_array(&acl_val, "warnings")?;
            assert_eq!(
                acl_w
                    .iter()
                    .map(|w| (jstr(w, "code"), jstr(w, "path")))
                    .collect::<Vec<_>>(),
                vec![
                    (Some("W034"), Some("server.sandbox.socket-tree")),
                    (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
                ],
                "ACL write mask must emit exactly 2 W034s: {acl_val}"
            );
            assert_eq!(
                acl_w.iter().map(|w| jstr(w, "message")).collect::<Vec<_>>(),
                vec![
                    Some(expected_gw_tree_msg.as_str()),
                    Some(expected_gw_sock_msg.as_str()),
                ],
                "unexpected ACL write-mask W034 messages: {acl_val}"
            );
        }

        // 3. chown run_php to third UID fails.
        chown(
            &run_php,
            Some(Uid::from_raw(third.uid)),
            Some(Gid::from_raw(third.gid)),
        )?;
        let third_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &base_cfg,
        )?;
        assert_eq!(third_out.status.code(), Some(1));
        assert_eq!(third_out.stderr.len(), 0);
        let third_val: serde_json::Value = serde_json::from_slice(&third_out.stdout)?;
        assert_eq!(
            third_val.get("valid"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            json_array(&third_val, "errors")?,
            empty_json,
            "unexpected errors on third uid: {third_val}"
        );
        let third_w = json_array(&third_val, "warnings")?;
        assert_eq!(
            third_w
                .iter()
                .map(|w| (jstr(w, "code"), jstr(w, "path")))
                .collect::<Vec<_>>(),
            vec![
                (Some("W034"), Some("server.sandbox.socket-tree")),
                (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
            ],
            "third uid must fail with exactly 2 W034s: {third_val}"
        );
        let expected_third_tree_msg = format!(
            "server.sandbox socket-tree root '{}': first untrusted component '{}' (uid {}, mode \
             0755): directory is controlled by uid {} (the socket producer)",
            run_php.display(),
            run_php.display(),
            third.uid,
            third.uid,
        );
        let expected_third_sock_msg = format!(
            "site 'mut.example' FastCGI Unix socket '{}': first untrusted component '{}' \
             (uid {}, mode 0755): owner not trusted",
            fpm_sock.display(),
            run_php.display(),
            third.uid,
        );
        assert_eq!(
            third_w
                .iter()
                .map(|w| jstr(w, "message"))
                .collect::<Vec<_>>(),
            vec![
                Some(expected_third_tree_msg.as_str()),
                Some(expected_third_sock_msg.as_str()),
            ],
            "unexpected third-uid W034 messages: {third_val}"
        );
        chown(
            &run_php,
            Some(Uid::from_raw(php_prod.uid)),
            Some(Gid::from_raw(php_prod.gid)),
        )?;

        // 4. Overlapping role 3 (`--log-file <run_php>/app.log --log-max-bytes 1024`) emits W034
        //    on `server.log-file` while `run_php` socket roles pass (non-strict warning-only:
        //    exit 0, valid=true, empty stderr).
        let overlap_log = run_php.join("app.log");
        let overlap_log_s = overlap_log.to_string_lossy().into_owned();
        let log_overlap = run_check_as(
            Some((worker.uid, worker.gid)),
            &[
                "--fs",
                "--trusted-paths",
                "--log-file",
                &overlap_log_s,
                "--log-max-bytes",
                "1024",
                "--format",
                "json",
            ],
            &base_cfg,
        )?;
        assert_eq!(
            log_overlap.status.code(),
            Some(0),
            "non-strict warning-only log overlap must exit 0:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&log_overlap.stdout),
            String::from_utf8_lossy(&log_overlap.stderr),
        );
        assert_eq!(log_overlap.stderr.len(), 0);
        let log_val: serde_json::Value = serde_json::from_slice(&log_overlap.stdout)?;
        assert_eq!(log_val.get("valid"), Some(&serde_json::Value::Bool(true)));
        assert_eq!(
            json_array(&log_val, "errors")?,
            empty_json,
            "unexpected errors on log overlap: {log_val}"
        );
        let log_w = json_array(&log_val, "warnings")?;
        assert_eq!(
            log_w
                .iter()
                .map(|w| (jstr(w, "code"), jstr(w, "path")))
                .collect::<Vec<_>>(),
            vec![(Some("W034"), Some("server.log-file"))],
            "expected role-3 W034 on server.log-file only: {log_val}"
        );
        let expected_log_msg = format!(
            "rotating --log-file parent directory '{}': first untrusted component '{}' \
             (uid {}, mode 0755): owner not trusted",
            run_php.display(),
            run_php.display(),
            php_prod.uid,
        );
        assert_eq!(
            log_w.first().and_then(|w| jstr(w, "message")),
            Some(expected_log_msg.as_str()),
            "unexpected log-overlap W034 message: {log_val}"
        );
        let log_notes: Vec<Option<&str>> = json_array(&log_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            log_notes, expected_worker_json_notes,
            "unexpected log-overlap notes: {log_val}"
        );

        // 5. Symlink socket leaf inside run_php, sticky parent, and overlapping `ai-publish.storage`
        //    on an allowed `/srv/...` directory that is ALSO accepted as `socket-tree` via
        //    `trust-socket-producer` (zero warnings for `socket-tree`, while role-3 `W034` naming
        //    that directory and its independent store-write `E301` are still reported; exit 1).
        let combo_cfg = conf_dir.join("combo.kdl");
        fs::write(
            &combo_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{\n\
                         user \"{}\"\n\
                         landlock #true\n\
                         seccomp \"strict\"\n\
                         socket-tree \"{}\"\n\
                         trust-socket-producer dir=\"{}\" user=\"{}\"\n\
                         trust-socket-producer dir=\"{}\" user=\"{}\"\n\
                         trust-socket-producer dir=\"{}\" user=\"{}\"\n\
                     }}\n\
                 }}\n\
                 site \"combo.example\" {{\n\
                     root \"{}\"\n\
                     route \"/sym/*\" {{ fastcgi-pass \"unix:{}\" }}\n\
                     route \"/sticky/*\" {{ fastcgi-pass \"unix:{}/pool.sock\" }}\n\
                 }}\n\
                 site \"overlap-pub.example\" {{\n\
                     ai-publish {{\n\
                         storage \"{}\"\n\
                         require-signature \"ed25519:{}\"\n\
                     }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                worker.name,
                kdl_escape_path(&overlap_store),
                kdl_escape_path(&run_php),
                php_prod.name,
                kdl_escape_path(&sticky_php),
                php_prod.name,
                kdl_escape_path(&overlap_store),
                php_prod.name,
                kdl_escape_path(&www),
                kdl_escape_path(&sym_sock),
                kdl_escape_path(&sticky_php),
                kdl_escape_path(&overlap_store),
                kdl_escape_path(&pub_pub),
            ),
        )?;
        set_mode(&combo_cfg, 0o644)?;
        let combo_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--trusted-paths", "--format", "json"],
            &combo_cfg,
        )?;
        assert_eq!(
            combo_out.status.code(),
            Some(1),
            "store overlap with E301 must exit 1:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&combo_out.stdout),
            String::from_utf8_lossy(&combo_out.stderr),
        );
        assert_eq!(combo_out.stderr.len(), 0);
        let combo_val: serde_json::Value = serde_json::from_slice(&combo_out.stdout)?;
        assert_eq!(
            combo_val.get("valid"),
            Some(&serde_json::Value::Bool(false))
        );
        let combo_w = json_array(&combo_val, "warnings")?;
        let combo_pairs: Vec<(Option<&str>, Option<&str>)> = combo_w
            .iter()
            .map(|w| (jstr(w, "code"), jstr(w, "path")))
            .collect();
        assert_eq!(
            combo_pairs,
            vec![
                (Some("W034"), Some("site[0].route[0].fastcgi-pass")),
                (Some("W034"), Some("site[0].route[1].fastcgi-pass")),
                (Some("W034"), Some("site[1].ai-publish.storage")),
            ],
            "expected zero warnings for accepted socket-tree overlap_store and W034 on symlink leaf, sticky parent, and overlapping publish store only: {combo_val}"
        );
        let sym_meta = fs::symlink_metadata(&sym_sock)?;
        let sym_uid = std::os::unix::fs::MetadataExt::uid(&sym_meta);
        let sym_mode = std::os::unix::fs::MetadataExt::mode(&sym_meta) & 0o7777;
        assert_eq!(sym_uid, 0);
        assert_eq!(sym_mode, 0o777);
        let expected_sym_msg = format!(
            "site 'combo.example' FastCGI Unix socket '{}': first untrusted component '{}' \
             (uid {sym_uid}, mode {sym_mode:04o}): symbolic link whose own parent or target chain \
             is untrusted (symbolic links are not allowed inside a trusted socket-producer \
             directory)",
            sym_sock.display(),
            sym_sock.display(),
        );
        assert_eq!(
            combo_w.first().and_then(|w| jstr(w, "message")),
            Some(expected_sym_msg.as_str()),
            "unexpected symlink leaf W034 message: {combo_val}"
        );
        let expected_sticky_msg = format!(
            "site 'combo.example' FastCGI Unix socket '{}/pool.sock': first untrusted component \
             '{}' (uid {}, mode 0755): owner not trusted",
            sticky_php.display(),
            sticky_php.display(),
            php_prod.uid,
        );
        assert_eq!(
            combo_w.get(1).and_then(|w| jstr(w, "message")),
            Some(expected_sticky_msg.as_str()),
            "unexpected sticky-parent W034 message: {combo_val}"
        );
        let expected_overlap_msg = format!(
            "site 'overlap-pub.example' ai-publish storage '{}': first untrusted component '{}' \
             (uid {}, mode 0755): owner not trusted",
            overlap_store.display(),
            overlap_store.display(),
            php_prod.uid,
        );
        assert_eq!(
            combo_w.get(2).and_then(|w| jstr(w, "message")),
            Some(expected_overlap_msg.as_str()),
            "unexpected role-3 overlap_store W034 message: {combo_val}"
        );
        // Assert the complete error set is the single independent ordinary `--fs` publish-store write error.
        let combo_errs = json_array(&combo_val, "errors")?;
        assert_eq!(
            combo_errs
                .iter()
                .map(|e| (jstr(e, "code"), jstr(e, "path")))
                .collect::<Vec<_>>(),
            vec![(Some("E301"), Some("site[1].ai-publish.storage"))],
            "expected single independent E301 store-write error for worker on producer-owned store: {combo_val}"
        );
        let expected_store_e301_prefix = format!(
            "site 'overlap-pub.example' ai-publish.storage directory '{}' is not writable by the \
             current user: ",
            overlap_store.display(),
        );
        assert!(
            combo_errs
                .first()
                .and_then(|e| jstr(e, "message"))
                .is_some_and(|m| m.starts_with(&expected_store_e301_prefix)),
            "expected E301 store-write message starting with {expected_store_e301_prefix:?}: {combo_val}"
        );
        let combo_notes: Vec<Option<&str>> = json_array(&combo_val, "notes")?
            .iter()
            .map(serde_json::Value::as_str)
            .collect();
        assert_eq!(
            combo_notes, expected_worker_json_notes,
            "unexpected store-overlap notes: {combo_val}"
        );

        // 6. Unresolved producer account leaves ordinary W034 unchanged.
        let ghost_cfg = conf_dir.join("ghost.kdl");
        fs::write(
            &ghost_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{\n\
                         user \"{}\"\n\
                         landlock #true\n\
                         seccomp \"strict\"\n\
                         socket-tree \"{}\"\n\
                         trust-socket-producer dir=\"{}\" user=\"no-such-account-xyz\"\n\
                     }}\n\
                 }}\n\
                 site \"ghost.example\" {{ root \"{}\" }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&key),
                worker.name,
                kdl_escape_path(&run_php),
                kdl_escape_path(&run_php),
                kdl_escape_path(&www),
            ),
        )?;
        set_mode(&ghost_cfg, 0o644)?;
        let ghost_out = run_check_as(
            Some((worker.uid, worker.gid)),
            &["--fs", "--strict", "--trusted-paths", "--format", "json"],
            &ghost_cfg,
        )?;
        assert_eq!(ghost_out.status.code(), Some(1));
        assert_eq!(ghost_out.stderr.len(), 0);
        let ghost_val: serde_json::Value = serde_json::from_slice(&ghost_out.stdout)?;
        assert_eq!(
            ghost_val.get("valid"),
            Some(&serde_json::Value::Bool(false))
        );
        assert_eq!(
            json_array(&ghost_val, "errors")?,
            empty_json,
            "unexpected errors for unresolved user: {ghost_val}"
        );
        let ghost_w = json_array(&ghost_val, "warnings")?;
        assert_eq!(
            ghost_w
                .iter()
                .map(|w| (jstr(w, "code"), jstr(w, "path")))
                .collect::<Vec<_>>(),
            vec![(Some("W034"), Some("server.sandbox.socket-tree"))],
            "unresolved user must emit exactly 1 W034: {ghost_val}"
        );
        let expected_ghost_msg = format!(
            "server.sandbox socket-tree root '{}': first untrusted component '{}' (uid {}, mode \
             0755): directory is controlled by uid {} (the socket producer)",
            run_php.display(),
            run_php.display(),
            php_prod.uid,
            php_prod.uid,
        );
        assert_eq!(
            ghost_w.first().and_then(|w| jstr(w, "message")),
            Some(expected_ghost_msg.as_str()),
            "unexpected unresolved-user W034 message: {ghost_val}"
        );

        // 7. Shared-config multi-subcommand verification (`service generate`, `publish deploy`,
        //    and `keyd --check-storage`).
        let keyd_keys = fixture_root.join("keyd_keys");
        fs::create_dir_all(&keyd_keys)?;
        let keyd_key = keyd_keys.join("server.key");
        fs::copy(&key, &keyd_key)?;
        set_mode(&keyd_keys, 0o700)?;
        set_mode(&keyd_key, 0o600)?;
        chown(
            &keyd_keys,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(keyd_prod.gid)),
        )?;
        chown(
            &keyd_key,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(keyd_prod.gid)),
        )?;

        let shared_cfg = conf_dir.join("shared.kdl");
        fs::write(
            &shared_cfg,
            format!(
                "server {{\n\
                     listen \":443\"\n\
                     timeouts {{ graceful-drain \"47s\" }}\n\
                     tls {{ cert \"{}\"; key \"{}\" }}\n\
                     sandbox {{\n\
                         user \"{}\"\n\
                         landlock #true\n\
                         seccomp \"strict\"\n\
                         read-tree \"/home\"\n\
                         trust-socket-producer dir=\"{}\" user=\"{}\"\n\
                     }}\n\
                 }}\n\
                 site \"shared.example\" {{ root \"{}\" }}\n\
                 site \"pub.example\" {{\n\
                     ai-publish {{\n\
                         storage \"{}\"\n\
                         site-id \"priv-pub-site\"\n\
                         keep-versions 3\n\
                         require-signature \"ed25519:{}\"\n\
                     }}\n\
                 }}\n",
                kdl_escape_path(&cert),
                kdl_escape_path(&keyd_key),
                worker.name,
                kdl_escape_path(&run_php),
                php_prod.name,
                kdl_escape_path(&www),
                kdl_escape_path(&pub_store),
                kdl_escape_path(&pub_pub),
            ),
        )?;
        set_mode(&shared_cfg, 0o644)?;

        let svc_out = Command::new(miraserve_bin())
            .args(["service", "generate", "--target", "systemd", "--config"])
            .arg(&shared_cfg)
            .output()?;
        assert_eq!(svc_out.status.code(), Some(0));
        assert_eq!(svc_out.stderr.len(), 0);
        let unit = String::from_utf8(svc_out.stdout)?;
        assert_eq!(
            active_systemd_service_values(&unit, "TimeoutStopSec"),
            vec!["62s"],
            "expected one active [Service] TimeoutStopSec=62s in unit:\n{unit}"
        );
        assert_eq!(
            active_systemd_service_values(&unit, "ProtectHome"),
            vec!["read-only"],
            "expected one active [Service] ProtectHome=read-only in unit:\n{unit}"
        );

        let deploy_out = Command::new(miraserve_bin())
            .args(["publish", "deploy"])
            .arg(&bundle_src)
            .args(["--config"])
            .arg(&shared_cfg)
            .args(["--site", "priv-pub-site", "--key"])
            .arg(&pub_sec)
            .args(["--format", "json"])
            .output()?;
        assert_eq!(
            deploy_out.status.code(),
            Some(0),
            "publish deploy failed: {}",
            String::from_utf8_lossy(&deploy_out.stderr)
        );
        assert_eq!(deploy_out.stderr.len(), 0);
        let deploy_val: serde_json::Value = serde_json::from_slice(&deploy_out.stdout)?;
        assert_eq!(jstr(&deploy_val, "site_id"), Some("priv-pub-site"));
        assert_eq!(
            deploy_val
                .get("signature_verified")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );

        let keyd_check = Command::new(miraserve_bin())
            .args(["keyd", "--check-storage", "--format", "json", "--config"])
            .arg(&shared_cfg)
            .uid(keyd_prod.uid)
            .gid(keyd_prod.gid)
            .output()?;
        assert_eq!(
            keyd_check.status.code(),
            Some(0),
            "keyd --check-storage json failed: stdout={} stderr={}",
            String::from_utf8_lossy(&keyd_check.stdout),
            String::from_utf8_lossy(&keyd_check.stderr)
        );
        assert_eq!(keyd_check.stderr.len(), 0);
        let keyd_val: serde_json::Value = serde_json::from_slice(&keyd_check.stdout)?;
        assert_eq!(
            keyd_val.get("passed"),
            Some(&serde_json::Value::Bool(true)),
            "keyd_val: {keyd_val}"
        );
        assert!(
            keyd_val
                .get("global_error")
                .is_some_and(serde_json::Value::is_null),
            "keyd_val: {keyd_val}"
        );
        let keyd_keys_arr = json_array(&keyd_val, "keys")?;
        assert_eq!(
            keyd_keys_arr.len(),
            1,
            "expected single configured server-default slot: {keyd_val}"
        );
        let slot0 = keyd_keys_arr.first().ok_or("missing server-default slot")?;
        assert_eq!(jstr(slot0, "slot"), Some("server-default"));
        assert_eq!(jstr(slot0, "origin"), Some("config"));
        assert_eq!(slot0.get("passed"), Some(&serde_json::Value::Bool(true)));
        assert!(
            slot0.get("reason").is_some_and(serde_json::Value::is_null),
            "unexpected failure reason on passing slot: {keyd_val}"
        );

        let keyd_text_check = Command::new(miraserve_bin())
            .args(["keyd", "--check-storage", "--format", "text", "--config"])
            .arg(&shared_cfg)
            .uid(keyd_prod.uid)
            .gid(keyd_prod.gid)
            .output()?;
        assert_eq!(
            keyd_text_check.status.code(),
            Some(0),
            "keyd --check-storage text failed: stdout={} stderr={}",
            String::from_utf8_lossy(&keyd_text_check.stdout),
            String::from_utf8_lossy(&keyd_text_check.stderr)
        );
        assert_eq!(keyd_text_check.stderr.len(), 0);
        let keyd_text_stdout = String::from_utf8(keyd_text_check.stdout)?;
        let keyd_text_lines: Vec<&str> = keyd_text_stdout.lines().collect();
        assert_eq!(
            keyd_text_lines.len(),
            3,
            "expected environment + note + single slot line:\n{keyd_text_stdout}"
        );
        let expected_env_prefix = format!(
            "environment: euid={} egid={} ",
            keyd_prod.uid, keyd_prod.gid
        );
        assert!(
            keyd_text_lines
                .first()
                .is_some_and(|l| l.starts_with(&expected_env_prefix)),
            "unexpected environment line:\n{keyd_text_stdout}"
        );
        assert_eq!(
            keyd_text_lines.get(1).copied(),
            Some(
                "note: Run the check with the deployed service's identity, supplementary groups, \
                 and mount view. Enforce-mode startup repeats the storage checks."
            ),
            "unexpected check-storage note line:\n{keyd_text_stdout}"
        );
        assert!(
            keyd_text_lines
                .get(2)
                .is_some_and(|l| l.starts_with("slot server-default: OK origin=config ")),
            "expected single passing server-default origin=config slot line:\n{keyd_text_stdout}"
        );

        // Live shared-config `miraserve keyd` in BOTH compat and enforce modes (without
        // `--cert`/`--key` CLI flags): each must load `shared_cfg` and serve the exact configured
        // certificate chain from `cert`.
        let cert_pem = fs::read(&cert)?;
        let expected_certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<Vec<_>, _>>()?;
        assert_ne!(
            expected_certs.len(),
            0,
            "fixture certificate chain must not be empty"
        );
        let auth_secret = [0x42_u8; 32];
        let auth_secret_file = keyd_keys.join("auth.secret");
        fs::write(&auth_secret_file, "42".repeat(32))?;
        set_mode(&auth_secret_file, 0o600)?;
        chown(
            &auth_secret_file,
            Some(Uid::from_raw(keyd_prod.uid)),
            Some(Gid::from_raw(keyd_prod.gid)),
        )?;
        for mode in ["compat", "enforce"] {
            let log_path = fixture_root.join(format!("keyd_shared_{mode}.log"));
            verify_live_shared_config_keyd(
                mode,
                &shared_cfg,
                &auth_secret_file,
                auth_secret,
                &keyd_prod,
                &expected_certs,
                &log_path,
            )?;
        }

        Ok(())
    }
}
