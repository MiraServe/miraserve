//! CLI tests for host-filesystem path edge-whitespace rejection.
//!
//! The current-binary tests exercise `check` and `service generate` with clean inputs,
//! `reload --dry-run` with invalid inputs, and edge-whitespace rejection in `check`,
//! `reload --dry-run`, and `run`. The tests construct the expected W002 diagnostic and
//! trusted-paths notes. On Linux they derive expected W034 diagnostics from filesystem
//! observations. They compare any W035 text and complete JSON warning object between flag-off and
//! flag-on runs on the same host.
//!
//! Reference-binary mode (`MIRASERVE_BASELINE_BIN=/path/to/miraserve`): compares exit status,
//! stdout, and stderr byte-for-byte between the current binary and the supplied binary for every
//! clean CLI invocation and the `reload --dry-run` load-error check.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "../../miraserve-config/tests/common/mod.rs"]
mod kdl_test_util;

use kdl_test_util::kdl_escape_path;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type RunOutput = (Option<i32>, Vec<u8>, Vec<u8>);
type CliCase<'a> = (&'a str, Vec<&'a str>, Option<&'a [u8]>);

const EXPECTED_HELP: &str = "verify which directory or file currently holds live data before editing the path; remove leading or trailing whitespace from the configured path";
const EXPECTED_RESOLVED_HELP: &str = "verify which directory or file currently holds live data before editing the path; remove trailing whitespace from the final directory component before any trailing slash or '.'";

const EXPECTED_W002_MESSAGE: &str = "global TLS min-version is downgraded to 1.2";
const EXPECTED_W002_HELP: &str =
    "keep global min-version \"1.3\" and opt in per legacy site via 'tls { compat-tls-1-2 true }'";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const EXPECTED_SCOPE_NOTE: &str =
    "trusted-paths: selected socket, ACME, rotating-log and publish-store paths";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const EXPECTED_W034_HELP: &str = "keep every ancestor (and exclusive state directory) owned by root or the service account, not group/other-writable, on an ordinary local POSIX filesystem; use absolute paths";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const EXPECTED_W034_HELP_PROD: &str = "set the socket-tree directory owner to root or the service account, or pass --allow-warning W034 if you trust that socket producer (--allow-warning W034 applies to all W034 warnings under --strict)";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const EXPECTED_SYM_BAD: &str = "symbolic link whose own parent or target chain is untrusted";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedW034 {
    config_path: &'static str,
    message: String,
    help: &'static str,
    location: Option<serde_json::Value>,
}

fn expected_w002_json_object(location: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "code": "W002",
        "severity": "warning",
        "message": EXPECTED_W002_MESSAGE,
        "path": "server.tls.min-version",
        "help": EXPECTED_W002_HELP,
        "location": location,
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn expected_w034_json_object(exp: &ExpectedW034) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("code".to_owned(), serde_json::json!("W034"));
    obj.insert("severity".to_owned(), serde_json::json!("warning"));
    obj.insert("message".to_owned(), serde_json::json!(exp.message));
    obj.insert("path".to_owned(), serde_json::json!(exp.config_path));
    obj.insert("help".to_owned(), serde_json::json!(exp.help));
    if let Some(loc) = &exp.location {
        obj.insert("location".to_owned(), loc.clone());
    }
    serde_json::Value::Object(obj)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_local_posix_fs_magic(m: u32) -> bool {
    const A: [u32; 4] = [0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994];
    const B: [u32; 4] = [0x2FC1_2FC1, 0xF2F5_2010, 0xCA45_1A4E, 0x8584_58F6];
    const C: [u32; 4] = [0x7371_7368, 0xE0F5_E1E2, 0x3153_464A, 0x5265_4973];
    A.contains(&m) || B.contains(&m) || C.contains(&m) || m == 0x0001_1954
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_identity_uid_map_text(s: &str) -> bool {
    s.split_whitespace().eq(["0", "0", "4294967295"])
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn is_c0_del_c1_char(c: char) -> bool {
    ('\x00'..='\x1f').contains(&c) || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c)
}

#[cfg(target_os = "linux")]
fn fmt_os_for_oracle(s: impl AsRef<std::ffi::OsStr>) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt as _;
    let mut out = String::with_capacity(s.as_ref().len());
    for chunk in s.as_ref().as_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                c if is_c0_del_c1_char(c) => out.extend(c.escape_default()),
                _ => out.push(c),
            }
        }
        for &b in chunk.invalid() {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn split_path_segs_for_oracle(raw: &std::ffi::OsStr) -> (bool, Vec<std::ffi::OsString>) {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    let bytes = raw.as_bytes();
    let mut segs = Vec::new();
    for seg in bytes.split(|&b| b == b'/').filter(|s| !s.is_empty()) {
        segs.push(std::ffi::OsString::from_vec(seg.to_vec()));
    }
    if bytes.ends_with(b"/") && bytes.iter().any(|&b| b != b'/') {
        segs.push(std::ffi::OsString::from("."));
    }
    segs.reverse();
    (bytes.starts_with(b"/"), segs)
}

#[cfg(target_os = "linux")]
struct LinuxProbeEnv {
    suid: Option<u32>,
    id_ok: bool,
    overflow_uid: Option<u32>,
    protected_symlinks: bool,
}

#[cfg(target_os = "linux")]
impl LinuxProbeEnv {
    fn detect(euid: u32) -> Self {
        let suid = if euid == 0 { None } else { Some(euid) };
        let read_u32 = |p: &str| -> Option<u32> { fs::read_to_string(p).ok()?.trim().parse().ok() };
        let overflow_uid = read_u32("/proc/sys/kernel/overflowuid");
        let id_ok = overflow_uid.is_some()
            && fs::read_to_string("/proc/self/uid_map").is_ok_and(|s| is_identity_uid_map_text(&s));
        let protected_symlinks = read_u32("/proc/sys/fs/protected_symlinks").is_none_or(|v| v != 0);
        Self {
            suid,
            id_ok,
            overflow_uid,
            protected_symlinks,
        }
    }
}

#[cfg(target_os = "linux")]
struct ProbeFail {
    comp: PathBuf,
    meta: Option<(u32, u32)>,
    reason: String,
    flags: u8,
}

#[cfg(target_os = "linux")]
fn probe_fail_stat(path: &Path, st: &rustix::fs::Stat, reason: String, flags: u8) -> ProbeFail {
    ProbeFail {
        comp: path.to_path_buf(),
        meta: Some((st.st_uid, st.st_mode & 0o7777)),
        reason,
        flags,
    }
}

#[cfg(target_os = "linux")]
fn probe_inspect_fd(
    env: &LinuxProbeEnv,
    fd: &rustix::fd::OwnedFd,
    path: &Path,
) -> Result<(rustix::fs::Stat, bool), ProbeFail> {
    let st = rustix::fs::fstat(fd).map_err(|e| ProbeFail {
        comp: path.to_path_buf(),
        meta: None,
        reason: format!("could not be inspected ({e})"),
        flags: 1,
    })?;
    let fs_err = |detail: &str| {
        Err(probe_fail_stat(
            path,
            &st,
            format!("inspect ownership and mode on the service filesystem ({detail})"),
            1,
        ))
    };
    if !env.id_ok {
        return fs_err("identity mapping could not be established");
    }
    if env.overflow_uid == Some(st.st_uid) {
        return fs_err("unmapped overflow uid");
    }
    let sf = rustix::fs::fstatfs(fd)
        .map_err(|e| probe_fail_stat(path, &st, format!("could not be inspected ({e})"), 1))?;
    #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
    let magic = sf.f_type as u32;
    if !is_local_posix_fs_magic(magic) {
        return fs_err(&format!("filesystem 0x{magic:x}"));
    }
    Ok((st, (sf.f_flags & 0x2000) != 0))
}

#[cfg(target_os = "linux")]
fn probe_check_node(
    env: &LinuxProbeEnv,
    leaf_role: Option<u8>,
    path: &Path,
    st: &rustix::fs::Stat,
) -> Result<bool, ProbeFail> {
    let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
    match (leaf_role, ft) {
        (Some(1), rustix::fs::FileType::Socket) => return Ok(false),
        (Some(1), _) => {
            return Err(probe_fail_stat(
                path,
                st,
                "exists but is not a socket".to_owned(),
                0,
            ));
        }
        (Some(_), rustix::fs::FileType::Directory) | (None, _) => {}
        (Some(_), _) => {
            return Err(probe_fail_stat(
                path,
                st,
                "exists but is not a directory".to_owned(),
                0,
            ));
        }
    }
    let uid = st.st_uid;
    let writable = st.st_mode & 0o022 != 0;
    let sticky = st.st_mode & 0o1000 != 0;
    let untrusted = uid != 0 && env.suid != Some(uid);
    match (leaf_role, env.suid, untrusted, writable) {
        (Some(2), None, _, _) => Err(probe_fail_stat(
            path,
            st,
            "service uid is unknown. Run as the configured service account".to_owned(),
            0,
        )),
        (Some(2), Some(s), _, _) if uid != s => Err(probe_fail_stat(
            path,
            st,
            format!("ACME directory must be owned by service uid {s} (owned by uid {uid})"),
            0,
        )),
        (Some(0), _, true, false) => Err(probe_fail_stat(
            path,
            st,
            format!("directory is controlled by uid {uid} (the socket producer)"),
            2,
        )),
        (Some(0), _, true, true) => Err(probe_fail_stat(
            path,
            st,
            format!(
                "group or other writable; directory is controlled by uid {uid} (the socket producer)"
            ),
            0,
        )),
        (Some(0), _, false, true) => Err(probe_fail_stat(
            path,
            st,
            "group or other writable".to_owned(),
            0,
        )),
        (Some(0 | 2), _, _, false) => Ok(false),
        (_, _, true, _) => Err(probe_fail_stat(path, st, "owner not trusted".to_owned(), 0)),
        (_, _, _, true) if leaf_role.is_some() || !sticky => Err(probe_fail_stat(
            path,
            st,
            "group or other writable".to_owned(),
            0,
        )),
        _ => Ok(writable && sticky),
    }
}

#[cfg(target_os = "linux")]
fn probe_openat(
    dir: impl rustix::fd::AsFd,
    p: impl rustix::path::Arg,
    extra: rustix::fs::OFlags,
) -> Result<rustix::fd::OwnedFd, rustix::io::Errno> {
    rustix::fs::openat(
        dir,
        p,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC | extra,
        rustix::fs::Mode::empty(),
    )
}

#[cfg(target_os = "linux")]
fn wrap_probe_via(via: Option<&Path>, mut fail: ProbeFail) -> ProbeFail {
    if let Some(link) = via
        && fail.flags & 1 == 0
    {
        fail.reason = format!(
            "{EXPECTED_SYM_BAD} (via '{}': {})",
            fmt_os_for_oracle(link),
            fail.reason
        );
    }
    fail
}

#[cfg(target_os = "linux")]
fn build_expected_w034(
    config_path: &'static str,
    label: &str,
    target: &Path,
    location: Option<serde_json::Value>,
    fail: ProbeFail,
) -> ExpectedW034 {
    let ProbeFail {
        comp,
        meta,
        reason,
        flags,
    } = fail;
    let meta_str = meta.map_or_else(
        || "uid unknown, mode unknown".to_owned(),
        |(u, m)| format!("uid {u}, mode {m:04o}"),
    );
    let target_disp = fmt_os_for_oracle(target);
    let comp_disp = fmt_os_for_oracle(&comp);
    let message = format!(
        "{label} '{target_disp}': first untrusted component '{comp_disp}' ({meta_str}): {reason}"
    );
    let help = if flags & 2 != 0 {
        EXPECTED_W034_HELP_PROD
    } else {
        EXPECTED_W034_HELP
    };
    ExpectedW034 {
        config_path,
        message,
        help,
        location,
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)]
fn probe_linux_target_w034(
    env: &LinuxProbeEnv,
    config_path: &'static str,
    label: &str,
    target: &Path,
    role: u8,
    location: Option<serde_json::Value>,
) -> Option<ExpectedW034> {
    use rustix::fs::{CWD, FileType, OFlags, readlinkat};
    use rustix::io::Errno;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let (is_abs, mut pending) = split_path_segs_for_oracle(target.as_os_str());
    let has_dotdot = pending.iter().any(|s| s == "..");
    let is_root_only = pending.iter().all(|s| s == ".");
    let lexical_reason = match (
        target.as_os_str().is_empty(),
        is_abs,
        role == 2,
        has_dotdot,
        is_root_only,
    ) {
        (true, _, _, _, _) => Some("could not be inspected (empty path)"),
        (_, false, _, _, _) => Some("use an absolute path"),
        (_, _, true, true, _) => Some("private state path must not contain '..'"),
        (_, _, true, _, true) => Some("refusing filesystem root as private state path"),
        _ => None,
    };
    if let Some(reason) = lexical_reason {
        return Some(build_expected_w034(
            config_path,
            label,
            target,
            location,
            ProbeFail {
                comp: target.to_path_buf(),
                meta: None,
                reason: reason.to_owned(),
                flags: 1,
            },
        ));
    }
    let root = Path::new("/");
    let rfd = match probe_openat(CWD, root, OFlags::DIRECTORY) {
        Ok(fd) => fd,
        Err(e) => {
            return Some(build_expected_w034(
                config_path,
                label,
                target,
                location,
                ProbeFail {
                    comp: root.to_path_buf(),
                    meta: None,
                    reason: format!("could not be inspected ({e})"),
                    flags: 1,
                },
            ));
        }
    };
    let (rst, rns) = match probe_inspect_fd(env, &rfd, root) {
        Ok(v) => v,
        Err(f) => {
            return Some(build_expected_w034(config_path, label, target, location, f));
        }
    };
    let rsk = match probe_check_node(env, None, root, &rst) {
        Ok(v) => v,
        Err(f) => {
            return Some(build_expected_w034(config_path, label, target, location, f));
        }
    };

    let mut stack = vec![(rfd, root.to_path_buf(), rst, rsk, rns)];
    let mut hops = 0_usize;
    let mut via: Option<PathBuf> = None;
    let mut sym_rem = 0_usize;

    while let Some(seg) = pending.pop() {
        via = via.filter(|_| sym_rem > 0);
        sym_rem = sym_rem.saturating_sub(1);
        let Some((cur_fd, cur_path, cur_st, cur_sticky_wr, cur_nosym)) = stack.last() else {
            break;
        };
        if seg == "." {
            if let Err(e) = probe_openat(cur_fd, ".", OFlags::DIRECTORY) {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(cur_path, cur_st, format!("could not be inspected ({e})"), 1),
                ));
            }
            continue;
        }
        if seg == ".." {
            let dp = cur_path.join("..");
            let pfd = match probe_openat(cur_fd, "..", OFlags::NOFOLLOW) {
                Ok(fd) => fd,
                Err(e) => {
                    return Some(build_expected_w034(
                        config_path,
                        label,
                        target,
                        location,
                        ProbeFail {
                            comp: dp,
                            meta: None,
                            reason: format!("could not be inspected ({e})"),
                            flags: 1,
                        },
                    ));
                }
            };
            let (pst, _) = match probe_inspect_fd(env, &pfd, &dp) {
                Ok(v) => v,
                Err(f) => {
                    return Some(build_expected_w034(config_path, label, target, location, f));
                }
            };
            let exp = stack.get(stack.len().saturating_sub(2)).or(stack.first());
            if !exp.is_some_and(|e| e.2.st_dev == pst.st_dev && e.2.st_ino == pst.st_ino) {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(&dp, &pst, "parent changed during walk".to_owned(), 1),
                ));
            }
            stack.truncate(stack.len().saturating_sub(1).max(1));
            continue;
        }
        let cp = cur_path.join(&seg);
        let fd = match probe_openat(cur_fd, &seg, OFlags::NOFOLLOW) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if *cur_sticky_wr => {
                let reason = format!(
                    "missing component '{}' under a writable parent, and check the owner and mode after creation",
                    fmt_os_for_oracle(&seg)
                );
                let fail =
                    wrap_probe_via(via.as_deref(), probe_fail_stat(cur_path, cur_st, reason, 0));
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    fail,
                ));
            }
            Err(Errno::NOENT) => {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    ProbeFail {
                        comp: cp,
                        meta: None,
                        reason: "not found; check the owner and mode after creation".to_owned(),
                        flags: 1,
                    },
                ));
            }
            Err(e) => {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    ProbeFail {
                        comp: cp,
                        meta: None,
                        reason: format!("could not be inspected ({e})"),
                        flags: 1,
                    },
                ));
            }
        };
        let (st, nosym) = match probe_inspect_fd(env, &fd, &cp) {
            Ok(v) => v,
            Err(f) => {
                return Some(build_expected_w034(config_path, label, target, location, f));
            }
        };
        let ft = FileType::from_raw_mode(st.st_mode);
        let is_leaf = ft != FileType::Symlink && pending.iter().all(|s| s == ".");
        if *cur_sticky_wr && st.st_uid != 0 && env.suid != Some(st.st_uid) {
            let is_tr = is_leaf && role == 0 && ft == FileType::Directory;
            let (reason, flags) = match (ft == FileType::Symlink, is_tr, st.st_mode & 0o022 != 0) {
                (true, _, _) => (
                    format!("{EXPECTED_SYM_BAD} (owner not trusted in sticky directory)"),
                    0,
                ),
                (_, true, true) => (
                    format!(
                        "owner not trusted in sticky directory; group or other writable; directory is controlled by uid {} (the socket producer)",
                        st.st_uid
                    ),
                    0,
                ),
                (_, true, false) => (
                    format!(
                        "owner not trusted in sticky directory; directory is controlled by uid {} (the socket producer)",
                        st.st_uid
                    ),
                    2,
                ),
                _ => ("owner not trusted".to_owned(), 0),
            };
            let fail = wrap_probe_via(via.as_deref(), probe_fail_stat(&cp, &st, reason, flags));
            return Some(build_expected_w034(
                config_path,
                label,
                target,
                location,
                fail,
            ));
        }
        if ft == FileType::Symlink {
            let sw = cur_st.st_mode & 0o1002 == 0o1002;
            let pu = cur_st.st_uid;
            let sym_err = match (role == 2, *cur_nosym || nosym, sw, env.suid) {
                (true, _, _, _) => Some("symbolic links are not allowed for this role"),
                (_, true, _, _) => Some("mount has nosymfollow"),
                (_, _, true, None) => Some("service uid is unknown for this sticky directory"),
                (_, _, true, Some(su))
                    if env.protected_symlinks && st.st_uid != pu && st.st_uid != su =>
                {
                    Some("blocked by fs.protected_symlinks for service uid")
                }
                _ => None,
            };
            if let Some(why) = sym_err {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(&cp, &st, format!("{EXPECTED_SYM_BAD} ({why})"), 1),
                ));
            }
            hops += 1;
            if hops > 40 {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(
                        &cp,
                        &st,
                        format!("could not be inspected ({})", Errno::LOOP),
                        1,
                    ),
                ));
            }
            let tgt = match readlinkat(&fd, "", Vec::new()) {
                Ok(t) => t,
                Err(e) => {
                    return Some(build_expected_w034(
                        config_path,
                        label,
                        target,
                        location,
                        probe_fail_stat(&cp, &st, format!("could not be inspected ({e})"), 1),
                    ));
                }
            };
            if tgt.as_bytes().is_empty() {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(
                        &cp,
                        &st,
                        "could not be inspected (empty symbolic link target)".to_owned(),
                        1,
                    ),
                ));
            }
            via.get_or_insert(cp);
            let (abs, tsegs) = split_path_segs_for_oracle(OsStr::from_bytes(tgt.as_bytes()));
            stack.truncate(if abs { 1 } else { stack.len() });
            sym_rem += tsegs.len();
            pending.extend(tsegs);
            continue;
        }
        if is_leaf {
            if !pending.is_empty()
                && let Err(e) = probe_openat(&fd, ".", OFlags::DIRECTORY)
            {
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    probe_fail_stat(&cp, &st, format!("could not be inspected ({e})"), 1),
                ));
            }
            if let Err(f) = probe_check_node(env, Some(role), &cp, &st) {
                let fail = wrap_probe_via(via.as_deref(), f);
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    fail,
                ));
            }
            return None;
        }
        if ft != FileType::Directory {
            return Some(build_expected_w034(
                config_path,
                label,
                target,
                location,
                probe_fail_stat(
                    &cp,
                    &st,
                    format!("could not be inspected ({})", Errno::NOTDIR),
                    1,
                ),
            ));
        }
        let sticky = match probe_check_node(env, None, &cp, &st) {
            Ok(v) => v,
            Err(f) => {
                let fail = wrap_probe_via(via.as_deref(), f);
                return Some(build_expected_w034(
                    config_path,
                    label,
                    target,
                    location,
                    fail,
                ));
            }
        };
        stack.push((fd, cp, st, sticky, nosym));
    }
    if let Some((_, cur_path, cur_st, _, _)) = stack.last()
        && let Err(f) = probe_check_node(env, Some(role), cur_path, cur_st)
    {
        let fail = wrap_probe_via(via.as_deref(), f);
        return Some(build_expected_w034(
            config_path,
            label,
            target,
            location,
            fail,
        ));
    }
    None
}

#[cfg(target_os = "linux")]
fn observe_expected_linux_w034(
    euid: u32,
    sock_dir: &Path,
    acme_dir: &Path,
    expected_rel_store: &str,
    sock_loc: &serde_json::Value,
    storage_loc: &serde_json::Value,
) -> Vec<ExpectedW034> {
    let env = LinuxProbeEnv::detect(euid);
    let mut expected = Vec::new();
    let targets: [(&'static str, &str, &Path, u8, Option<serde_json::Value>); 3] = [
        (
            "server.sandbox.socket-tree",
            "server.sandbox socket-tree root",
            sock_dir,
            0,
            Some(sock_loc.clone()),
        ),
        ("server.tls.acme", "ACME directory", acme_dir, 2, None),
        (
            "site[1].ai-publish.storage",
            "site 'rel.example' ai-publish storage",
            Path::new(expected_rel_store),
            3,
            Some(storage_loc.clone()),
        ),
    ];
    for (cfg_path, label, target, role, loc) in targets {
        if let Some(item) = probe_linux_target_w034(&env, cfg_path, label, target, role, loc) {
            expected.push(item);
        }
    }
    expected
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_candidate_text_w034(
    stderr_text: &str,
    case_name: &str,
) -> (String, Vec<(String, Option<String>)>) {
    let mut non_w034 = String::new();
    let mut w034 = Vec::new();
    let mut seen_w034 = false;
    let mut lines = stderr_text.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(body) = line.strip_prefix("warning[W034]: ") {
            seen_w034 = true;
            let help = lines
                .peek()
                .and_then(|next| next.strip_prefix("  help: "))
                .map(str::to_owned);
            if help.is_some() {
                let _ = lines.next();
            }
            w034.push((body.to_owned(), help));
        } else {
            assert!(
                !seen_w034,
                "case '{case_name}' emitted non-W034 stderr line after W034: {line:?}"
            );
            non_w034.push_str(line);
            non_w034.push('\n');
        }
    }
    (non_w034, w034)
}

fn partition_candidate_json_warnings(
    warnings: &[serde_json::Value],
    case_name: &str,
) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), Box<dyn std::error::Error>> {
    let mut non_w034 = Vec::new();
    let mut w034 = Vec::new();
    let mut seen_w034 = false;
    for w in warnings {
        let code = w
            .get("code")
            .and_then(serde_json::Value::as_str)
            .ok_or("warning object missing code")?;
        if code == "W034" {
            seen_w034 = true;
            w034.push(w.clone());
        } else {
            assert!(
                !seen_w034,
                "case '{case_name}' emitted non-W034 JSON warning '{code}' after W034"
            );
            non_w034.push(w.clone());
        }
    }
    Ok((non_w034, w034))
}

#[derive(Debug)]
struct ExpectedW002Diagnostic {
    src: miette::NamedSource<String>,
    span: miette::SourceSpan,
}

impl std::fmt::Display for ExpectedW002Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(EXPECTED_W002_MESSAGE)
    }
}

impl std::error::Error for ExpectedW002Diagnostic {}

impl miette::Diagnostic for ExpectedW002Diagnostic {
    fn code<'a>(&'a self) -> Option<Box<dyn std::fmt::Display + 'a>> {
        Some(Box::new("miraserve::W002"))
    }

    fn severity(&self) -> Option<miette::Severity> {
        Some(miette::Severity::Warning)
    }

    fn help<'a>(&'a self) -> Option<Box<dyn std::fmt::Display + 'a>> {
        Some(Box::new(EXPECTED_W002_HELP))
    }

    fn source_code(&self) -> Option<&dyn miette::SourceCode> {
        Some(&self.src)
    }

    fn labels(&self) -> Option<Box<dyn Iterator<Item = miette::LabeledSpan> + '_>> {
        Some(Box::new(std::iter::once(
            miette::LabeledSpan::new_with_span(Some("here".to_owned()), self.span),
        )))
    }
}

fn render_expected_w002_block(
    source_name: &str,
    source_text: &str,
    offset: usize,
    len: usize,
) -> Result<String, Box<dyn std::error::Error>> {
    let diag = ExpectedW002Diagnostic {
        src: miette::NamedSource::new(source_name, source_text.to_owned()),
        span: miette::SourceSpan::new(offset.into(), len),
    };
    let handler =
        miette::GraphicalReportHandler::new_themed(miette::GraphicalTheme::unicode_nocolor());
    let mut rendered = String::new();
    handler.render_report(&mut rendered, &diag)?;
    rendered.push('\n');
    Ok(rendered)
}

#[cfg(not(target_os = "linux"))]
const EXPECTED_NON_LINUX_TP_NOTE: &str = "Run `--fs --trusted-paths` on Linux.";

#[cfg(target_os = "linux")]
fn expected_linux_observer_note() -> String {
    let euid = rustix::process::geteuid().as_raw();
    if euid == 0 {
        "trusted-paths: running as root; service uid is unknown, so only uid 0 is trusted (server.sandbox.user is unset)".to_owned()
    } else {
        format!(
            "trusted-paths: trusting uid 0 and service uid {euid} (effective uid of this check)"
        )
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn assert_current_linux_tp_notes(notes: &[&str], expected_observer: &str, case_name: &str) {
    let obs_positions: Vec<usize> = notes
        .iter()
        .enumerate()
        .filter_map(|(i, &n)| (n == expected_observer).then_some(i))
        .collect();
    let scope_positions: Vec<usize> = notes
        .iter()
        .enumerate()
        .filter_map(|(i, &n)| (n == EXPECTED_SCOPE_NOTE).then_some(i))
        .collect();
    assert_eq!(
        obs_positions.len(),
        1,
        "case '{case_name}' on Linux must emit exact observer note once: {notes:?}"
    );
    assert_eq!(
        scope_positions.len(),
        1,
        "case '{case_name}' on Linux must emit exact scope note once: {notes:?}"
    );
    assert!(
        matches!(
            (obs_positions.first(), scope_positions.first()),
            (Some(&obs_idx), Some(&scope_idx)) if obs_idx < scope_idx
        ),
        "case '{case_name}' on Linux must emit observer note before scope note: {notes:?}"
    );
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("ms-pws-cli-{tag}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn current_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

fn baseline_bin() -> Option<PathBuf> {
    std::env::var_os("MIRASERVE_BASELINE_BIN").map(PathBuf::from)
}

fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.into_owned()
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn run_bin(
    bin: &Path,
    cwd: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> Result<RunOutput, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd).args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(input)?;
    }
    let out = child.wait_with_output()?;
    Ok((out.status.code(), out.stdout, out.stderr))
}

fn run_bin_with_timeout(
    bin: &Path,
    cwd: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<RunOutput, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_thread.join();
            let _ = err_thread.join();
            return Err(format!(
                "command {:?} did not exit within {}s",
                args,
                timeout.as_secs()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = out_thread
        .join()
        .map_err(|_| "stdout reader thread panicked")?;
    let stderr = err_thread
        .join()
        .map_err(|_| "stderr reader thread panicked")?;
    Ok((status.code(), stdout, stderr))
}

#[test]
#[allow(clippy::too_many_lines)]
fn parity_clean_cli_modes_including_trusted_paths_and_service_generate() -> TestResult {
    let bin = current_bin();
    let tmp = TempDir::new("parity")?;
    let base = &tmp.path;

    let certs_dir = base.join("certs");
    let root_spaces = base.join("site root");
    let conf_dir = base.join("conf real");
    let link_dir = base.join("conf link");
    let rel_pub = conf_dir.join("public");
    let rel_store = conf_dir.join("releases");
    let acme_dir = base.join("acme state");
    for d in [
        &certs_dir,
        &root_spaces,
        &conf_dir,
        &link_dir,
        &rel_pub,
        &rel_store,
        &acme_dir,
    ] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        set_mode(d, 0o750)?;
    }
    #[cfg(unix)]
    let sock_dir = {
        let raw_sock_dir = base.join("php socks");
        fs::create_dir_all(&raw_sock_dir)?;
        set_mode(&raw_sock_dir, 0o750)?;
        // Canonicalize so `socket-tree` shares the exact symlink-free ancestor chain that
        // `miraserve-config` resolves for relative `ai-publish.storage` (preventing a `TMPDIR`
        // symlink under sticky `/tmp` from flagging `socket-tree` as root when storage is clean).
        fs::canonicalize(&raw_sock_dir)?
    };
    #[cfg(unix)]
    set_mode(&acme_dir, 0o700)?;
    fs::write(root_spaces.join(" index.html"), b"padded-index-ok")?;
    fs::write(rel_pub.join("index.html"), b"rel-pub-ok")?;

    let cert_path = certs_dir.join("srv.crt");
    let key_path = certs_dir.join("srv.key");
    let (cert_code, _, cert_err) = run_bin(
        &bin,
        base,
        &[
            "cert",
            "generate-dev",
            "--hosts",
            "clean.example,rel.example",
            "--cert",
            cert_path.to_str().ok_or("non-utf8 cert path")?,
            "--key",
            key_path.to_str().ok_or("non-utf8 key path")?,
        ],
        None,
    )?;
    assert_eq!(
        cert_code,
        Some(0),
        "cert generate-dev failed: {}",
        String::from_utf8_lossy(&cert_err)
    );
    #[cfg(unix)]
    {
        set_mode(&cert_path, 0o640)?;
        set_mode(&key_path, 0o600)?;
    }

    let pub_key = certs_dir.join("deploy.pub");
    fs::write(&pub_key, b"0123456789abcdef0123456789abcdef\n")?;
    #[cfg(unix)]
    set_mode(&pub_key, 0o640)?;

    let cert_esc = kdl_escape_path(&cert_path);
    let key_esc = kdl_escape_path(&key_path);
    let pub_esc = kdl_escape_path(&pub_key);
    let root_esc = kdl_escape_path(&root_spaces);
    // `sandbox.socket-tree` requires a leading `/` and forbids backslashes (`sandbox_tree_rejection`),
    // so use the temp socket dir on Unix and a clean POSIX path with an internal space on Windows.
    #[cfg(unix)]
    let socket_tree_kdl = kdl_escape_path(&sock_dir);
    #[cfg(not(unix))]
    let socket_tree_kdl = "/run/php pools".to_owned();

    // File-backed config with internal spaces, relative root/storage, padded index basename,
    // and a clean warning (`min-version "1.2"` -> W002) to exercise `--strict` & `--allow-warning`.
    let clean_cfg = conf_dir.join("clean.kdl");
    let clean_kdl = format!(
        "server {{\n\
             listen \":443\"\n\
             tls {{\n\
                 min-version \"1.2\"\n\
                 cert \"{cert_esc}\"\n\
                 key \"{key_esc}\"\n\
             }}\n\
             sandbox {{\n\
                 socket-tree \"{socket_tree_kdl}\"\n\
             }}\n\
         }}\n\
         site \"clean.example\" {{\n\
             root \"{root_esc}\"\n\
             index \" index.html\" \"index.html\"\n\
         }}\n\
         site \"rel.example\" {{\n\
             root \"public\"\n\
             ai-publish {{\n\
                 storage \"releases\"\n\
                 require-signature \"ed25519:{pub_esc}\"\n\
             }}\n\
         }}\n"
    );
    fs::write(&clean_cfg, &clean_kdl)?;

    // Absolute stdin config (no relative dirs).
    let stdin_kdl = format!(
        "server {{\n\
             listen \":443\"\n\
             tls {{ cert \"{cert_esc}\"; key \"{key_esc}\" }}\n\
         }}\n\
         site \"stdin.example\" {{\n\
             root \"{root_esc}\"\n\
             index \" index.html\"\n\
         }}\n"
    );

    #[cfg(unix)]
    let link_cfg = {
        let p = link_dir.join("clean-link.kdl");
        std::os::unix::fs::symlink(&clean_cfg, &p)?;
        p
    };

    let clean_cfg_str = clean_cfg.to_str().ok_or("non-utf8 cfg")?;
    let acme_str = acme_dir.to_str().ok_or("non-utf8 acme")?;

    #[cfg(unix)]
    let link_cfg_str = link_cfg.to_str().ok_or("non-utf8 link cfg")?;
    #[cfg(unix)]
    let unix_cases: [CliCase<'_>; 1] = [(
        "check_symlink_dump",
        vec!["check", "--dump-normalized", link_cfg_str],
        None,
    )];
    #[cfg(not(unix))]
    let unix_cases: [CliCase<'_>; 0] = [];

    let invocations: Vec<CliCase<'_>> = [
        ("check", vec!["check", clean_cfg_str], None),
        (
            "check_strict",
            vec!["check", "--strict", clean_cfg_str],
            None,
        ),
        (
            "check_allow_w002",
            vec![
                "check",
                "--strict",
                "--allow-warning",
                "W002",
                clean_cfg_str,
            ],
            None,
        ),
        (
            "check_json",
            vec!["check", "--format", "json", clean_cfg_str],
            None,
        ),
        (
            "check_dump_norm",
            vec!["check", "--dump-normalized", clean_cfg_str],
            None,
        ),
        (
            "check_fs",
            vec!["check", "--fs", "--acme-dir", acme_str, clean_cfg_str],
            None,
        ),
        (
            "check_fs_json",
            vec![
                "check",
                "--fs",
                "--strict",
                "--allow-warning",
                "W002",
                "--format",
                "json",
                "--acme-dir",
                acme_str,
                clean_cfg_str,
            ],
            None,
        ),
        (
            "check_fs_trusted_paths",
            vec![
                "check",
                "--fs",
                "--trusted-paths",
                "--acme-dir",
                acme_str,
                clean_cfg_str,
            ],
            None,
        ),
        (
            "check_fs_trusted_paths_json",
            vec![
                "check",
                "--fs",
                "--trusted-paths",
                "--format",
                "json",
                "--acme-dir",
                acme_str,
                clean_cfg_str,
            ],
            None,
        ),
        (
            "check_writable_set",
            vec![
                "check",
                "--fs",
                "--writable-set",
                "--acme-dir",
                acme_str,
                clean_cfg_str,
            ],
            None,
        ),
        (
            "check_stdin_json",
            vec!["check", "--format", "json", "--dump-normalized", "-"],
            Some(stdin_kdl.as_bytes()),
        ),
        (
            "service_generate_systemd",
            vec![
                "service",
                "generate",
                "--target",
                "systemd",
                "--config",
                clean_cfg_str,
                "--acme-dir",
                acme_str,
            ],
            None,
        ),
    ]
    .into_iter()
    .chain(unix_cases)
    .collect();

    let canon_conf_dir = fs::canonicalize(&conf_dir)?;
    let expected_conf_base = PathBuf::from(strip_windows_verbatim_prefix(&canon_conf_dir));
    let expected_rel_pub = expected_conf_base
        .join("public")
        .to_string_lossy()
        .into_owned();
    let expected_rel_store = expected_conf_base
        .join("releases")
        .to_string_lossy()
        .into_owned();
    let expected_root_spaces = root_spaces.to_string_lossy().into_owned();

    let baseline = baseline_bin();
    let mut dump_norm_json: Option<serde_json::Value> = None;
    let mut fs_w035_text: Option<String> = None;
    let mut fs_extra_notes: Vec<String> = Vec::new();
    let mut fs_json_w035: Option<Option<serde_json::Value>> = None;
    let (w002_offset, w002_len, w002_loc) = {
        let w002_node = "min-version \"1.2\"";
        let w002_offset = clean_kdl
            .find(w002_node)
            .ok_or("missing min-version node in clean_kdl")?;
        let w002_line = clean_kdl
            .get(..w002_offset)
            .ok_or("invalid min-version offset")?
            .chars()
            .filter(|&c| c == '\n')
            .count()
            + 1;
        assert_eq!(w002_line, 4, "unexpected line for min-version node");
        (
            w002_offset,
            w002_node.len(),
            serde_json::json!({
                "line": w002_line,
                "column": 1,
                "offset": w002_offset,
                "length": w002_node.len(),
            }),
        )
    };
    let expected_w002_json = expected_w002_json_object(&w002_loc);
    let expected_w002_block = render_expected_w002_block(
        &clean_cfg.display().to_string(),
        &clean_kdl,
        w002_offset,
        w002_len,
    )?;

    #[cfg(target_os = "linux")]
    let expected_observer_note = expected_linux_observer_note();
    #[cfg(target_os = "linux")]
    let (sock_loc, storage_loc) = {
        let sock_node = format!("socket-tree \"{socket_tree_kdl}\"");
        let sock_offset = clean_kdl
            .find(&sock_node)
            .ok_or("missing socket-tree node in clean_kdl")?;
        let sock_line = clean_kdl
            .get(..sock_offset)
            .ok_or("invalid socket-tree offset")?
            .chars()
            .filter(|&c| c == '\n')
            .count()
            + 1;
        assert_eq!(sock_line, 9, "unexpected line for socket-tree node");

        let storage_node = "storage \"releases\"";
        let storage_offset = clean_kdl
            .find(storage_node)
            .ok_or("missing storage node in clean_kdl")?;
        let storage_line = clean_kdl
            .get(..storage_offset)
            .ok_or("invalid storage offset")?
            .chars()
            .filter(|&c| c == '\n')
            .count()
            + 1;
        assert_eq!(storage_line, 19, "unexpected line for storage node");

        (
            serde_json::json!({
                "line": sock_line,
                "column": 1,
                "offset": sock_offset,
                "length": sock_node.len(),
            }),
            serde_json::json!({
                "line": storage_line,
                "column": 1,
                "offset": storage_offset,
                "length": storage_node.len(),
            }),
        )
    };
    #[cfg(target_os = "linux")]
    let expected_linux_w034 = {
        let euid = rustix::process::geteuid().as_raw();
        let expected = observe_expected_linux_w034(
            euid,
            &sock_dir,
            &acme_dir,
            &expected_rel_store,
            &sock_loc,
            &storage_loc,
        );
        let acme_is_canon = fs::canonicalize(&acme_dir).is_ok_and(|c| c == acme_dir);
        if euid == 0
            && acme_is_canon
            && !expected
                .iter()
                .any(|e| e.config_path == "server.sandbox.socket-tree")
        {
            let acme_disp = fmt_os_for_oracle(&acme_dir);
            let expected_root_acme = format!(
                "ACME directory '{acme_disp}': first untrusted component '{acme_disp}' (uid 0, mode 0700): service uid is unknown. Run as the configured service account",
            );
            assert_eq!(
                expected.len(),
                1,
                "root host with trusted ancestors must expect exactly 1 root-ACME W034: {expected:?}"
            );
            assert_eq!(
                expected.first().map(|e| e.message.as_str()),
                Some(expected_root_acme.as_str()),
                "root-ACME expected wording mismatch"
            );
        }
        // Verify ACME lexical '..' rejection mirrors production before probing '/'.
        let dotdot_env = LinuxProbeEnv::detect(euid);
        let dotdot_acme = Path::new("/tmp/parent/../acme state");
        let dotdot_exp = probe_linux_target_w034(
            &dotdot_env,
            "server.tls.acme",
            "ACME directory",
            dotdot_acme,
            2,
            None,
        );
        assert_eq!(
            dotdot_exp.as_ref().map(|e| e.message.as_str()),
            Some(
                "ACME directory '/tmp/parent/../acme state': first untrusted component '/tmp/parent/../acme state' (uid unknown, mode unknown): private state path must not contain '..'"
            )
        );
        assert_eq!(
            dotdot_exp.as_ref().map(|e| e.help),
            Some(EXPECTED_W034_HELP)
        );
        expected
    };

    for (name, args, stdin_data) in &invocations {
        let (code, stdout, stderr) = run_bin(&bin, base, args, *stdin_data)?;

        // Always assert clean semantic invariants for every invocation (no wildcard fallthrough;
        // must pass without assuming a Landlock-capable host).
        match *name {
            "check" | "check_allow_w002" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stderr={}",
                    String::from_utf8_lossy(&stderr)
                );
                let out_text = String::from_utf8_lossy(&stdout);
                assert!(
                    out_text.contains("OK:") && out_text.contains("2 site(s)"),
                    "case '{name}' stdout must contain OK summary for 2 sites: {out_text}"
                );
                assert!(
                    String::from_utf8_lossy(&stderr).contains("W002"),
                    "case '{name}' stderr must mention W002: {}",
                    String::from_utf8_lossy(&stderr)
                );
            }
            "check_dump_norm" | "check_symlink_dump" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stderr={}",
                    String::from_utf8_lossy(&stderr)
                );
                let out_text = String::from_utf8_lossy(&stdout);
                assert!(
                    out_text.contains("OK:") && out_text.contains("2 site(s)"),
                    "case '{name}' stdout must contain OK summary: {out_text}"
                );
                let json_start = out_text
                    .find('{')
                    .ok_or_else(|| format!("case '{name}' missing normalized JSON: {out_text}"))?;
                let cfg_val: serde_json::Value = serde_json::from_str(&out_text[json_start..])?;
                assert_eq!(
                    cfg_val
                        .get("sites")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len),
                    Some(2),
                    "case '{name}' must dump 2 sites: {cfg_val}"
                );
                assert_eq!(
                    cfg_val
                        .pointer("/sites/0/root")
                        .and_then(serde_json::Value::as_str),
                    Some(expected_root_spaces.as_str()),
                    "case '{name}' must preserve internal-space site[0].root: {cfg_val}"
                );
                assert_eq!(
                    cfg_val.pointer("/sites/0/index"),
                    Some(&serde_json::json!([" index.html", "index.html"])),
                    "case '{name}' must preserve padded site[0].index: {cfg_val}"
                );
                assert_eq!(
                    cfg_val
                        .pointer("/sites/1/root")
                        .and_then(serde_json::Value::as_str),
                    Some(expected_rel_pub.as_str()),
                    "case '{name}' must resolve relative site[1].root against canonical config dir: {cfg_val}"
                );
                assert_eq!(
                    cfg_val
                        .pointer("/sites/1/ai_publish/storage")
                        .and_then(serde_json::Value::as_str),
                    Some(expected_rel_store.as_str()),
                    "case '{name}' must resolve relative site[1].ai_publish.storage against canonical config dir: {cfg_val}"
                );
                if *name == "check_dump_norm" {
                    dump_norm_json = Some(cfg_val);
                } else {
                    assert_eq!(
                        Some(&cfg_val),
                        dump_norm_json.as_ref(),
                        "symlinked config dump must match real config dump"
                    );
                }
            }
            "service_generate_systemd" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stderr={}",
                    String::from_utf8_lossy(&stderr)
                );
                let unit = String::from_utf8_lossy(&stdout);
                for required in [
                    "[Unit]",
                    "[Service]",
                    "ExecStart=",
                    "clean.kdl",
                    "acme state",
                    "TimeoutStopSec=45",
                    "ProtectHome=",
                    "ReadWritePaths=",
                ] {
                    assert!(
                        unit.contains(required),
                        "service_generate_systemd missing '{required}' in unit:\n{unit}"
                    );
                }
            }
            "check_strict" => {
                // W002 causes --strict to fail with exit 1.
                assert_eq!(code, Some(1), "case '{name}' must fail on W002");
                assert!(
                    String::from_utf8_lossy(&stderr).contains("W002"),
                    "case '{name}' stderr must mention W002: {}",
                    String::from_utf8_lossy(&stderr)
                );
            }
            "check_json" => {
                assert_eq!(code, Some(0));
                let val: serde_json::Value = serde_json::from_slice(&stdout)?;
                assert_eq!(
                    val.get("valid").and_then(serde_json::Value::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len),
                    Some(0)
                );
                assert_eq!(
                    val.pointer("/warnings/0/code")
                        .and_then(serde_json::Value::as_str),
                    Some("W002")
                );
            }
            "check_stdin_json" => {
                assert_eq!(code, Some(0));
                let val: serde_json::Value = serde_json::from_slice(&stdout)?;
                assert_eq!(
                    val.get("valid").and_then(serde_json::Value::as_bool),
                    Some(true)
                );
                assert_eq!(
                    val.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len),
                    Some(0)
                );
                assert_eq!(
                    val.pointer("/config/sites/0/root")
                        .and_then(serde_json::Value::as_str),
                    Some(expected_root_spaces.as_str()),
                    "check_stdin_json must include normalized site[0].root: {val}"
                );
                assert_eq!(
                    val.pointer("/config/sites/0/index"),
                    Some(&serde_json::json!([" index.html"])),
                    "check_stdin_json must preserve padded index basename: {val}"
                );
            }
            "check_fs" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stdout={}, stderr={}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
                let out_text = String::from_utf8(stdout.clone())?;
                let err_text = String::from_utf8(stderr.clone())?;
                let w035_tail = err_text
                    .strip_prefix(&expected_w002_block)
                    .ok_or_else(|| {
                        format!(
                            "case '{name}' stderr did not start with expected W002 block:\n--- EXPECTED ---\n{expected_w002_block}\n--- ACTUAL ---\n{err_text}"
                        )
                    })?;
                if !cfg!(target_os = "linux") {
                    assert_eq!(
                        w035_tail, "",
                        "case '{name}' on non-Linux had unexpected stderr after W002: {w035_tail:?}"
                    );
                } else if !w035_tail.is_empty() {
                    let w035_lines: Vec<&str> = w035_tail.lines().collect();
                    assert!(
                        w035_lines.len() == 2
                            && w035_lines
                                .first()
                                .is_some_and(|l| l.starts_with("warning[W035]: "))
                            && w035_lines.get(1).is_some_and(|l| l.starts_with("  help: ")),
                        "case '{name}' unexpected stderr tail after W002: {w035_tail:?}"
                    );
                }
                let fs_warning_count = 1 + usize::from(!w035_tail.is_empty());
                let expected_ok_line = format!(
                    "OK: '{}' is valid (1 listener(s), 2 site(s), 0 route(s), TLS >= 1.2, PQC: X25519MLKEM768 enabled, {fs_warning_count} warning(s))",
                    clean_cfg.display()
                );
                let mut out_lines = out_text.lines();
                assert_eq!(
                    out_lines.next(),
                    Some(expected_ok_line.as_str()),
                    "case '{name}' stdout OK summary mismatch"
                );
                fs_extra_notes.clear();
                for line in out_lines {
                    let note = line.strip_prefix("note: ").ok_or_else(|| {
                        format!("case '{name}' unexpected stdout line after OK summary: {line:?}")
                    })?;
                    fs_extra_notes.push(note.to_owned());
                }
                fs_w035_text = Some(w035_tail.to_owned());
            }
            "check_fs_trusted_paths" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stdout={}, stderr={}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
                let out_text = String::from_utf8(stdout.clone())?;
                let err_text = String::from_utf8(stderr.clone())?;
                let (non_w034_stderr, cand_w034_text) = parse_candidate_text_w034(&err_text, name);
                let expected_w035_tail = fs_w035_text
                    .as_deref()
                    .ok_or("check_fs must run before check_fs_trusted_paths")?;
                let expected_non_w034_stderr = format!("{expected_w002_block}{expected_w035_tail}");
                assert_eq!(
                    non_w034_stderr, expected_non_w034_stderr,
                    "case '{name}' candidate non-W034 stderr (W002 + optional W035) mismatch"
                );
                #[cfg(target_os = "linux")]
                let expected_w034_count = {
                    let note_entries: Vec<&str> = out_text
                        .lines()
                        .filter_map(|line| line.strip_prefix("note: "))
                        .collect();
                    assert_current_linux_tp_notes(&note_entries, &expected_observer_note, name);
                    let expected_w034_text: Vec<(String, Option<String>)> = expected_linux_w034
                        .iter()
                        .map(|e| (e.message.clone(), Some(e.help.to_owned())))
                        .collect();
                    assert_eq!(
                        cand_w034_text, expected_w034_text,
                        "case '{name}' candidate Linux W034 text mismatch"
                    );
                    let mut expected_stderr = expected_non_w034_stderr;
                    for item in &expected_linux_w034 {
                        expected_stderr.push_str("warning[W034]: ");
                        expected_stderr.push_str(&item.message);
                        expected_stderr.push_str("\n  help: ");
                        expected_stderr.push_str(item.help);
                        expected_stderr.push('\n');
                    }
                    assert_eq!(
                        err_text, expected_stderr,
                        "case '{name}' candidate exact stderr mismatch"
                    );
                    expected_linux_w034.len()
                };
                #[cfg(not(target_os = "linux"))]
                let expected_w034_count = {
                    assert!(
                        cand_w034_text.is_empty(),
                        "case '{name}' on non-Linux must emit no W034: {cand_w034_text:?}"
                    );
                    assert_eq!(
                        err_text, expected_non_w034_stderr,
                        "case '{name}' candidate exact stderr mismatch"
                    );
                    0_usize
                };
                let expected_total_warnings =
                    1 + usize::from(!expected_w035_tail.is_empty()) + expected_w034_count;
                let mut expected_stdout = format!(
                    "OK: '{}' is valid (1 listener(s), 2 site(s), 0 route(s), TLS >= 1.2, PQC: X25519MLKEM768 enabled, {expected_total_warnings} warning(s))\n",
                    clean_cfg.display()
                );
                #[cfg(target_os = "linux")]
                {
                    expected_stdout.push_str("note: ");
                    expected_stdout.push_str(&expected_observer_note);
                    expected_stdout.push('\n');
                    expected_stdout.push_str("note: ");
                    expected_stdout.push_str(EXPECTED_SCOPE_NOTE);
                    expected_stdout.push('\n');
                }
                #[cfg(not(target_os = "linux"))]
                {
                    expected_stdout.push_str("note: ");
                    expected_stdout.push_str(EXPECTED_NON_LINUX_TP_NOTE);
                    expected_stdout.push('\n');
                }
                for extra_note in &fs_extra_notes {
                    expected_stdout.push_str("note: ");
                    expected_stdout.push_str(extra_note);
                    expected_stdout.push('\n');
                }
                assert_eq!(
                    out_text, expected_stdout,
                    "case '{name}' candidate exact stdout mismatch"
                );
            }
            "check_fs_json" => {
                let val: serde_json::Value = serde_json::from_slice(&stdout)?;
                assert_eq!(
                    val.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len),
                    Some(0),
                    "case '{name}' must report zero errors: {val}"
                );
                let warnings = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("check_fs_json missing warnings array")?;
                assert_eq!(
                    warnings.first(),
                    Some(&expected_w002_json),
                    "case '{name}' first warning must match expected W002 JSON object"
                );
                let w035_obj = match warnings.get(1..) {
                    Some([]) | None => None,
                    Some([second])
                        if cfg!(target_os = "linux")
                            && second.get("code").and_then(serde_json::Value::as_str)
                                == Some("W035") =>
                    {
                        assert_eq!(
                            second.get("severity").and_then(serde_json::Value::as_str),
                            Some("warning"),
                            "case '{name}' W035 severity must be warning: {second}"
                        );
                        assert!(
                            second
                                .get("help")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|h| !h.is_empty()),
                            "case '{name}' W035 must carry non-empty string help: {second}"
                        );
                        Some(second.clone())
                    }
                    other => {
                        return Err(format!(
                            "case '{name}' had unexpected trailing warnings: {other:?}"
                        )
                        .into());
                    }
                };
                let has_w035 = w035_obj.is_some();
                fs_json_w035 = Some(w035_obj);
                // Do not assume a Landlock-capable Linux host: when the sandbox probe emits W035,
                // `--strict --allow-warning W002` rejects with exit 1 and valid=false;
                // otherwise it exits 0 with valid=true.
                if cfg!(target_os = "linux") && has_w035 {
                    assert_eq!(
                        code,
                        Some(1),
                        "case '{name}' with W035 under --strict must exit 1: {val}"
                    );
                    assert_eq!(
                        val.get("valid").and_then(serde_json::Value::as_bool),
                        Some(false),
                        "case '{name}' with W035 under --strict must report valid=false: {val}"
                    );
                } else {
                    assert_eq!(
                        code,
                        Some(0),
                        "case '{name}' failed unexpectedly: stdout={}, stderr={}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr)
                    );
                    assert_eq!(
                        val.get("valid").and_then(serde_json::Value::as_bool),
                        Some(true),
                        "case '{name}' must report valid=true: {val}"
                    );
                }
            }
            "check_fs_trusted_paths_json" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stdout={}, stderr={}",
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
                let val: serde_json::Value = serde_json::from_slice(&stdout)?;
                assert_eq!(
                    val.get("valid").and_then(serde_json::Value::as_bool),
                    Some(true),
                    "case '{name}' must report valid=true: {val}"
                );
                assert_eq!(
                    val.get("errors")
                        .and_then(serde_json::Value::as_array)
                        .map(Vec::len),
                    Some(0),
                    "case '{name}' must report zero errors: {val}"
                );
                let warnings = val
                    .get("warnings")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("check_fs_trusted_paths_json missing warnings array")?;
                let (non_w034_objs, w034_objs) = partition_candidate_json_warnings(warnings, name)?;
                let mut expected_non_w034 = vec![expected_w002_json.clone()];
                if let Some(w035_obj) = fs_json_w035
                    .as_ref()
                    .ok_or("check_fs_json must run before check_fs_trusted_paths_json")?
                {
                    expected_non_w034.push(w035_obj.clone());
                }
                assert_eq!(
                    non_w034_objs, expected_non_w034,
                    "case '{name}' candidate non-W034 JSON warning objects (W002 + optional W035) mismatch"
                );
                let notes = val
                    .get("notes")
                    .and_then(serde_json::Value::as_array)
                    .ok_or("check_fs_trusted_paths_json missing notes array")?;
                let note_strs: Vec<&str> =
                    notes.iter().filter_map(serde_json::Value::as_str).collect();
                #[cfg(target_os = "linux")]
                {
                    assert_current_linux_tp_notes(&note_strs, &expected_observer_note, name);
                    let mut expected_json_notes: Vec<&str> =
                        vec![expected_observer_note.as_str(), EXPECTED_SCOPE_NOTE];
                    expected_json_notes.extend(fs_extra_notes.iter().map(String::as_str));
                    assert_eq!(
                        note_strs, expected_json_notes,
                        "case '{name}' candidate exact JSON notes mismatch"
                    );
                    let expected_w034_objs: Vec<serde_json::Value> = expected_linux_w034
                        .iter()
                        .map(expected_w034_json_object)
                        .collect();
                    assert_eq!(
                        w034_objs, expected_w034_objs,
                        "case '{name}' candidate complete W034 JSON objects mismatch"
                    );
                }
                #[cfg(not(target_os = "linux"))]
                {
                    assert!(
                        w034_objs.is_empty(),
                        "case '{name}' on non-Linux must emit no W034 JSON objects: {w034_objs:?}"
                    );
                    assert_eq!(
                        note_strs,
                        vec![EXPECTED_NON_LINUX_TP_NOTE],
                        "case '{name}' on non-Linux must include Linux-only trusted-paths note: {note_strs:?}"
                    );
                }
            }
            "check_writable_set" => {
                assert_eq!(
                    code,
                    Some(0),
                    "case '{name}' failed unexpectedly: stderr={}",
                    String::from_utf8_lossy(&stderr)
                );
                let ws_text = String::from_utf8_lossy(&stdout);
                #[cfg(target_os = "linux")]
                if fs_json_w035.as_ref().is_some_and(Option::is_none) {
                    assert!(
                        ws_text.contains("releases") && ws_text.contains("acme state"),
                        "writable-set on Landlock-capable Linux must list publish store and acme state dir: {ws_text}"
                    );
                } else {
                    assert!(
                        ws_text.trim() == "landlock unavailable"
                            || (ws_text.starts_with("landlock partial abi=")
                                && ws_text.contains("releases")
                                && ws_text.contains("acme state")),
                        "writable-set on Linux with W035 must report landlock unavailable or partial ABI grants: {ws_text}"
                    );
                }
                #[cfg(not(target_os = "linux"))]
                assert_eq!(
                    ws_text.as_ref(),
                    "landlock unavailable\n",
                    "writable-set on non-Linux must report landlock unavailable"
                );
            }
            other => {
                return Err(format!("unhandled CLI parity case '{other}'").into());
            }
        }

        // If MIRASERVE_BASELINE_BIN is provided, assert exact byte-for-byte identity of exit code,
        // stdout, and stderr for every case.
        if let Some(base_bin) = &baseline {
            let (b_code, b_stdout, b_stderr) = run_bin(base_bin, base, args, *stdin_data)?;
            assert_eq!(
                code, b_code,
                "exit status mismatch vs baseline for case '{name}'"
            );
            assert_eq!(
                stdout,
                b_stdout,
                "stdout byte mismatch vs baseline for case '{name}'\n--- BASELINE ---\n{}\n--- BRANCH ---\n{}",
                String::from_utf8_lossy(&b_stdout),
                String::from_utf8_lossy(&stdout),
            );
            assert_eq!(
                stderr,
                b_stderr,
                "stderr byte mismatch vs baseline for case '{name}'\n--- BASELINE ---\n{}\n--- BRANCH ---\n{}",
                String::from_utf8_lossy(&b_stderr),
                String::from_utf8_lossy(&stderr),
            );
        }
    }

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn security_rejected_padded_publish_and_root_siblings_neither_provisioned_granted_or_selected()
-> TestResult {
    let bin = current_bin();
    let tmp = TempDir::new("sec-cli")?;
    let base = &tmp.path;

    let certs_dir = base.join("certs");
    let releases_dir = base.join("releases");
    let unpadded_store = releases_dir.join("app");
    #[cfg(unix)]
    let padded_store = releases_dir.join("app ");
    let unpadded_fresh = releases_dir.join("fresh");
    let padded_fresh = releases_dir.join("fresh "); // intentionally NOT created!
    let unpadded_root = base.join("web");
    let padded_root = base.join("web ");
    let conf_dir = base.join("conf");

    for d in [
        &certs_dir,
        &unpadded_store,
        &unpadded_fresh,
        &unpadded_root,
        &conf_dir,
    ] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        set_mode(d, 0o750)?;
    }
    #[cfg(unix)]
    for d in [&padded_store, &padded_root] {
        fs::create_dir_all(d)?;
        set_mode(d, 0o750)?;
    }

    // Distinct harmless sentinel data in padded and unpadded siblings.
    fs::write(
        unpadded_store.join("sentinel.txt"),
        b"UNPADDED_STORE_SENTINEL",
    )?;
    fs::write(
        unpadded_fresh.join("sentinel.txt"),
        b"UNPADDED_FRESH_SENTINEL",
    )?;
    fs::write(unpadded_root.join("index.html"), b"UNPADDED_ROOT_SENTINEL")?;
    #[cfg(unix)]
    {
        fs::write(padded_store.join("sentinel.txt"), b"PADDED_STORE_SENTINEL")?;
        fs::write(padded_root.join("index.html"), b"PADDED_ROOT_SENTINEL")?;
    }

    let cert_path = certs_dir.join("srv.crt");
    let key_path = certs_dir.join("srv.key");
    let (cert_code, _, cert_err) = run_bin(
        &bin,
        base,
        &[
            "cert",
            "generate-dev",
            "--hosts",
            "pub.example,web.example",
            "--cert",
            cert_path.to_str().ok_or("non-utf8 cert")?,
            "--key",
            key_path.to_str().ok_or("non-utf8 key")?,
        ],
        None,
    )?;
    assert_eq!(
        cert_code,
        Some(0),
        "cert generate-dev failed: {}",
        String::from_utf8_lossy(&cert_err)
    );
    let pub_key = certs_dir.join("deploy.pub");
    fs::write(&pub_key, b"0123456789abcdef0123456789abcdef\n")?;

    let cert_esc = kdl_escape_path(&cert_path);
    let key_esc = kdl_escape_path(&key_path);
    let pub_esc = kdl_escape_path(&pub_key);
    let padded_fresh_esc = kdl_escape_path(&padded_fresh);
    let padded_root_esc = kdl_escape_path(&padded_root);

    // Candidate 1: trailing space on ai-publish.storage pointing at non-existent `fresh `
    // beside existing `fresh`.
    let cand_fresh = conf_dir.join("cand-fresh.kdl");
    fs::write(
        &cand_fresh,
        format!(
            "server {{\n\
                 listen \"127.0.0.1:18443\" protocols=\"h1\"\n\
                 tls {{ cert \"{cert_esc}\"; key \"{key_esc}\" }}\n\
             }}\n\
             site \"pub.example\" {{\n\
                 ai-publish {{\n\
                     storage \"{padded_fresh_esc}\"\n\
                     require-signature \"ed25519:{pub_esc}\"\n\
                 }}\n\
             }}\n"
        ),
    )?;
    let cand_fresh_str = cand_fresh.to_str().ok_or("non-utf8 path")?;

    // 1. `check --format json`: exact E202 code, semantic path, message, help, location, valid=false.
    let (code, stdout, _) = run_bin(
        &bin,
        base,
        &["check", "--format", "json", cand_fresh_str],
        None,
    )?;
    assert_eq!(code, Some(1), "padded storage must exit 1");
    let json: serde_json::Value = serde_json::from_slice(&stdout)?;
    assert_eq!(
        json.get("valid").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        json.get("errors")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert_eq!(
        json.pointer("/errors/0/code")
            .and_then(serde_json::Value::as_str),
        Some("E202")
    );
    assert_eq!(
        json.pointer("/errors/0/path")
            .and_then(serde_json::Value::as_str),
        Some("site[0].ai-publish.storage")
    );
    assert_eq!(
        json.pointer("/errors/0/message")
            .and_then(serde_json::Value::as_str),
        Some("ai-publish 'storage' path on site 'pub.example' ends with whitespace (U+0020)")
    );
    assert_eq!(
        json.pointer("/errors/0/help")
            .and_then(serde_json::Value::as_str),
        Some(EXPECTED_HELP)
    );
    assert_eq!(
        json.pointer("/errors/0/location/line")
            .and_then(serde_json::Value::as_u64),
        Some(7)
    );

    // 2. `check --fs --writable-set`: nonzero exit AND strictly EMPTY stdout!
    let (ws_code, ws_stdout, ws_stderr) = run_bin(
        &bin,
        base,
        &["check", "--fs", "--writable-set", cand_fresh_str],
        None,
    )?;
    assert_eq!(
        ws_code,
        Some(1),
        "writable-set must exit 1 on padded storage"
    );
    assert!(
        ws_stdout.is_empty(),
        "writable-set stdout MUST be empty on rejected config, got: {}",
        String::from_utf8_lossy(&ws_stdout)
    );
    let ws_err_text = String::from_utf8_lossy(&ws_stderr);
    assert!(
        ws_err_text.contains("E202")
            && ws_err_text.contains(
                "ai-publish 'storage' path on site 'pub.example' ends with whitespace (U+0020)"
            ),
        "writable-set stderr must report E202: {ws_err_text}"
    );

    // 3. `miraserve reload --dry-run --config <cand> --format json`: refused!
    let (rld_code, rld_stdout, _) = run_bin(
        &bin,
        base,
        &[
            "reload",
            "--dry-run",
            "--config",
            cand_fresh_str,
            "--format",
            "json",
        ],
        None,
    )?;
    assert_eq!(rld_code, Some(1), "reload --dry-run must exit 1");
    let rld_json: serde_json::Value = serde_json::from_slice(&rld_stdout)?;
    assert_eq!(
        rld_json.get("outcome").and_then(serde_json::Value::as_str),
        Some("dry_run_refused")
    );
    let rld_errors = rld_json
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected reload errors array")?;
    assert!(
        rld_errors
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|s| s.contains(
                "[E202] ai-publish 'storage' path on site 'pub.example' ends with whitespace (U+0020)"
            )),
        "expected E202 in reload preflight errors, got: {rld_json}"
    );

    // 4. `miraserve run <cand>`: fails at config load (bounded timeout so a
    //    regression that starts serving fails fast); NEVER creates `fresh `!
    let (run_code, _, run_stderr) = run_bin_with_timeout(
        &bin,
        base,
        &["run", "--no-sandbox", cand_fresh_str],
        Duration::from_secs(15),
    )?;
    assert_eq!(run_code, Some(1), "run must refuse padded storage");
    let run_err_text = String::from_utf8_lossy(&run_stderr);
    assert!(
        run_err_text.contains(
            "[E202] ai-publish 'storage' path on site 'pub.example' ends with whitespace (U+0020)"
        ),
        "run stderr must report E202: {run_err_text}"
    );
    #[cfg(unix)]
    assert!(
        !padded_fresh.exists(),
        "rejected candidate MUST NOT provision padded sibling '{}'",
        padded_fresh.display()
    );
    assert_eq!(
        fs::read(unpadded_fresh.join("sentinel.txt"))?,
        b"UNPADDED_FRESH_SENTINEL"
    );
    assert!(
        !unpadded_fresh.join("releases").exists(),
        "rejected candidate MUST NOT touch unpadded sibling '{}'",
        unpadded_fresh.display()
    );

    // 5. Candidate 2: trailing space on site.root + narrow `app /.` resolved directory exception.
    let cand_root = conf_dir.join("cand-root.kdl");
    fs::write(
        &cand_root,
        format!(
            "server {{\n\
                 listen \":443\"\n\
                 tls {{ cert \"{cert_esc}\"; key \"{key_esc}\" }}\n\
             }}\n\
             site \"web.example\" {{\n\
                 root \"{padded_root_esc}\"\n\
             }}\n\
             site \"rel-dot.example\" {{\n\
                 ai-publish {{\n\
                     storage \"app /.\"\n\
                     require-signature \"ed25519:{pub_esc}\"\n\
                 }}\n\
             }}\n"
        ),
    )?;
    let cand_root_str = cand_root.to_str().ok_or("non-utf8 path")?;
    let (c2_code, c2_stdout, _) = run_bin(
        &bin,
        base,
        &["check", "--format", "json", cand_root_str],
        None,
    )?;
    assert_eq!(c2_code, Some(1));
    let c2_json: serde_json::Value = serde_json::from_slice(&c2_stdout)?;
    assert_eq!(
        c2_json.get("valid").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        c2_json
            .get("errors")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert_eq!(
        c2_json
            .pointer("/errors/0/code")
            .and_then(serde_json::Value::as_str),
        Some("E202")
    );
    assert_eq!(
        c2_json
            .pointer("/errors/0/path")
            .and_then(serde_json::Value::as_str),
        Some("site[0].root")
    );
    assert_eq!(
        c2_json
            .pointer("/errors/0/message")
            .and_then(serde_json::Value::as_str),
        Some("site 'root' path on site 'web.example' ends with whitespace (U+0020)")
    );
    assert_eq!(
        c2_json
            .pointer("/errors/0/help")
            .and_then(serde_json::Value::as_str),
        Some(EXPECTED_HELP)
    );
    assert_eq!(
        c2_json
            .pointer("/errors/1/code")
            .and_then(serde_json::Value::as_str),
        Some("E202")
    );
    assert_eq!(
        c2_json
            .pointer("/errors/1/path")
            .and_then(serde_json::Value::as_str),
        Some("site[1].ai-publish.storage")
    );
    assert_eq!(
        c2_json
            .pointer("/errors/1/message")
            .and_then(serde_json::Value::as_str),
        Some(
            "ai-publish 'storage' resolved directory name on site 'rel-dot.example' ends with whitespace (U+0020)"
        )
    );
    assert_eq!(
        c2_json
            .pointer("/errors/1/help")
            .and_then(serde_json::Value::as_str),
        Some(EXPECTED_RESOLVED_HELP)
    );

    // Writable-set on cand-root also exits 1 with empty stdout.
    let (root_ws_code, root_ws_stdout, _) = run_bin(
        &bin,
        base,
        &["check", "--fs", "--writable-set", cand_root_str],
        None,
    )?;
    assert_eq!(root_ws_code, Some(1));
    assert_eq!(root_ws_stdout, b"");

    // Sentinels in both unpadded and padded siblings remain completely untouched.
    assert_eq!(
        fs::read(unpadded_store.join("sentinel.txt"))?,
        b"UNPADDED_STORE_SENTINEL"
    );
    assert_eq!(
        fs::read(unpadded_root.join("index.html"))?,
        b"UNPADDED_ROOT_SENTINEL"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            fs::read(padded_store.join("sentinel.txt"))?,
            b"PADDED_STORE_SENTINEL"
        );
        assert_eq!(
            fs::read(padded_root.join("index.html"))?,
            b"PADDED_ROOT_SENTINEL"
        );
        assert!(!conf_dir.join("app ").exists());
    }
    assert!(!conf_dir.join("app").exists());

    Ok(())
}

#[test]
fn parity_reload_dry_run_json_for_other_load_error_pins_empty_warnings() -> TestResult {
    // Baseline behaviour at 441a58d: on ANY load failure (here unknown directive E002),
    // `reload --dry-run --format json` prints an empty `warnings` array even when the loader
    // produced load-time warnings (W002, W015), while `check --format json` shows them.
    let bin = current_bin();
    let tmp = TempDir::new("reload-other-err")?;
    let cfg = tmp.path.join("other-err.kdl");
    fs::write(
        &cfg,
        r#"server {
    listen ":443"
    tls { min-version "1.2" }
    bogus "x"
}
site "shop.example" {
    root "/srv/www/shop"
}
"#,
    )?;
    let cfg_str = cfg.to_str().ok_or("non-utf8 path")?;

    let (rld_code, rld_stdout, rld_stderr) = run_bin(
        &bin,
        &tmp.path,
        &[
            "reload",
            "--dry-run",
            "--format",
            "json",
            "--config",
            cfg_str,
        ],
        None,
    )?;
    assert_eq!(rld_code, Some(1));
    assert_eq!(rld_stderr, b"");
    let rld_json: serde_json::Value = serde_json::from_slice(&rld_stdout)?;
    assert_eq!(rld_json.get("reloaded"), Some(&serde_json::Value::Null));
    assert_eq!(
        rld_json.get("outcome").and_then(serde_json::Value::as_str),
        Some("dry_run_refused")
    );
    assert_eq!(
        rld_json
            .get("quarantined_source")
            .and_then(serde_json::Value::as_str),
        Some("preflight")
    );
    assert_eq!(
        rld_json.get("dry_run").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        rld_json.get("warnings"),
        Some(&serde_json::json!([])),
        "reload load-error JSON prints empty warnings for every load error: {rld_json}"
    );
    assert_eq!(rld_json.get("quarantined"), Some(&serde_json::json!([])));
    assert_eq!(
        rld_json.get("restart_required"),
        Some(&serde_json::json!([]))
    );
    let expected_errors = vec![
        format!(
            "refusing to signal reload because '{}' is invalid: configuration validation failed with 1 error(s)",
            cfg.display()
        ),
        "[E002] unknown directive 'bogus' inside 'server' (line 4, col 5)".to_owned(),
    ];
    let actual_errors: Vec<&str> = rld_json
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected errors array")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(actual_errors, expected_errors);

    if let Some(base_bin) = baseline_bin() {
        let (base_code, base_stdout, base_stderr) = run_bin(
            &base_bin,
            &tmp.path,
            &[
                "reload",
                "--dry-run",
                "--format",
                "json",
                "--config",
                cfg_str,
            ],
            None,
        )?;
        assert_eq!(rld_code, base_code);
        assert_eq!(rld_stdout, base_stdout);
        assert_eq!(rld_stderr, base_stderr);
    }

    Ok(())
}

#[test]
fn security_reload_dry_run_json_for_padded_input_pins_errors_and_warnings() -> TestResult {
    // Pins the exact `reload --dry-run --format json` output for a padded input that also carries
    // load-time warnings (W002, W015). Each command shows warnings for a failed load
    // exactly as it does for any other load error: `reload --dry-run --format json` emits an
    // empty `warnings` array (pinned here so any later change is visible), while `check --format json`
    // emits the load-time warnings alongside `E202`.
    let bin = current_bin();
    let tmp = TempDir::new("reload-padded-json")?;
    let cfg = tmp.path.join("padded-w002.kdl");
    fs::write(
        &cfg,
        r#"server {
    listen ":443"
    tls { min-version "1.2" }
}
site "shop.example" {
    root "/srv/www/shop "
}
"#,
    )?;
    let cfg_str = cfg.to_str().ok_or("non-utf8 path")?;

    let (rld_code, rld_stdout, _) = run_bin(
        &bin,
        &tmp.path,
        &[
            "reload",
            "--dry-run",
            "--format",
            "json",
            "--config",
            cfg_str,
        ],
        None,
    )?;
    assert_eq!(rld_code, Some(1), "reload --dry-run must exit 1");
    let rld_json: serde_json::Value = serde_json::from_slice(&rld_stdout)?;
    assert_eq!(rld_json.get("reloaded"), Some(&serde_json::Value::Null));
    assert_eq!(
        rld_json.get("outcome").and_then(serde_json::Value::as_str),
        Some("dry_run_refused")
    );
    assert_eq!(
        rld_json
            .get("quarantined_source")
            .and_then(serde_json::Value::as_str),
        Some("preflight")
    );
    assert_eq!(
        rld_json.get("dry_run").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        rld_json.get("warnings"),
        Some(&serde_json::json!([])),
        "reload load-error branch emits empty warnings for every load error (pinned): {rld_json}"
    );
    assert_eq!(rld_json.get("quarantined"), Some(&serde_json::json!([])));
    assert_eq!(
        rld_json.get("restart_required"),
        Some(&serde_json::json!([]))
    );
    let expected_errors = vec![
        format!(
            "refusing to signal reload because '{}' is invalid: configuration validation failed with 1 error(s)",
            cfg.display()
        ),
        "[E202] site 'root' path on site 'shop.example' ends with whitespace (U+0020) (line 6, col 10)"
            .to_owned(),
    ];
    let actual_errors: Vec<&str> = rld_json
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected reload errors array")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert_eq!(actual_errors, expected_errors);

    // Cross-check `check --format json` on the identical file: `E202` plus ordered load-time
    // warnings [W002, W015] are preserved in `ConfigError::Validation`.
    let (chk_code, chk_stdout, _) = run_bin(
        &bin,
        &tmp.path,
        &["check", "--format", "json", cfg_str],
        None,
    )?;
    assert_eq!(chk_code, Some(1));
    let chk_json: serde_json::Value = serde_json::from_slice(&chk_stdout)?;
    assert_eq!(
        chk_json.get("valid").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    let chk_err_codes: Vec<&str> = chk_json
        .get("errors")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected check errors array")?
        .iter()
        .filter_map(|e| e.get("code").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(chk_err_codes, vec!["E202"]);
    let chk_warn_codes: Vec<&str> = chk_json
        .get("warnings")
        .and_then(serde_json::Value::as_array)
        .ok_or("expected check warnings array")?
        .iter()
        .filter_map(|w| w.get("code").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(chk_warn_codes, vec!["W002", "W015"]);

    Ok(())
}
