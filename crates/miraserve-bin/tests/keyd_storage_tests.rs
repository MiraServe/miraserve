//! Start-up parity and key-storage integration tests for `miraserve keyd`.
//!
//! Set MIRASERVE_BASELINE_018_BIN to run the release comparisons. Set
//! MIRASERVE_REQUIRE_BASELINE_018=1 to require the release binary. Set
//! `MIRASERVE_BASELINE_0BD3CBE_BIN` to the pre-change reference binary; it is required in the same
//! mode.

#![allow(clippy::too_many_lines, clippy::similar_names, clippy::doc_markdown)]

mod common {
    pub(crate) mod keyd_fixtures;
}

#[path = "../../miraserve-config/tests/common/mod.rs"]
mod kdl_test_util;

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
#[cfg(target_os = "linux")]
use std::io::Read as _;
#[cfg(target_os = "linux")]
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use common::keyd_fixtures::{CLI_ECDSA_P256_CERT_DER_B64, CLI_ECDSA_P256_KEY_DER_B64};
use common::keyd_fixtures::{
    SERVER_ECDSA_P256_CERT_DER_B64, SERVER_ECDSA_P256_KEY_DER_B64, SITE_ED25519_CERT_DER_B64,
    SITE_ED25519_KEY_DER_B64, SITE_RSA_TLS12_CERT_DER_B64, SITE_RSA_TLS12_KEY_DER_B64, write_pair,
};
#[cfg(unix)]
use common::keyd_fixtures::{SITE_ECDSA_P384_CERT_DER_B64, SITE_ECDSA_P384_KEY_DER_B64};
use kdl_test_util::kdl_escape_path;
#[cfg(unix)]
use miraserve_tls::KeydCertDescriptor;
use miraserve_tls::KeydEndpoint;
#[cfg(unix)]
use rustls::SignatureAlgorithm;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::sign::CertifiedKey;
#[cfg(unix)]
use rustls::sign::{Signer, SigningKey};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ServerConfig, ServerConnection,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static SEQ: AtomicU64 = AtomicU64::new(0);

// Exact historical v0.1.8 line descriptors (byte length and SHA-256 hex digest) for fixtures
// whose text already differed between v0.1.8 and 0bd3cbe.
const V018_SYSTEMD_KEYD_LINE_COUNT: usize = 56;
const V018_SYSTEMD_KEYD_DIFFS: &[(usize, usize, &str, &[u8])] = &[
    (
        2,
        105,
        "63f590d81e39984d40f7e51255458ff9e4af8cbb22727913191b037c38e4935c",
        b"# private keys under /etc/miraserve/keys (0700 miraserve-keyd:miraserve-keyd) are loaded by keyd)\n",
    ),
    (
        14,
        106,
        "1efca20d1e44cece43a459bcfdf7b774cf116b07a7d009c33586dde289bd8877",
        b"# Provision /run/miraserve-keyd via systemd-tmpfiles (2750 miraserve-keyd:miraserve)\n",
    ),
    (
        24,
        38,
        "fbcbfa95ed930ecaed71f18ece277e5addf04a789d24e94ddabcf3b054a20fc7",
        b"# Capabilities cleared (Threat Model T2)\n",
    ),
    (
        28,
        91,
        "b51edc6270eb784bcad26e51507d02b1054e5cc34743fb915324af85d40e7d84",
        b"# Private network namespace; communicates over the 0660 + exact-UID SO_PEERCRED Unix socket\n",
    ),
    (
        29,
        102,
        "5fe9bd4518456a5819c8a3f8e487fddd35ac84cf3e697e2087e7d8e2f5be2693",
        b"# inside /run/miraserve-keyd (2750 setgid miraserve-keyd:miraserve; authorized UIDs: the keyd UID and the configured worker UID).\n",
    ),
];
#[cfg(unix)]
const V018_GROUP_WARN_LEN: usize = 135;
#[cfg(unix)]
const V018_GROUP_WARN_SHA256: &str =
    "4ccdcd1cf13404b6f82b2f5618423147a8c824b23d7ebf2a8cf6a6140d480cd9";
#[cfg(not(target_os = "linux"))]
const V018_TRUSTED_PATHS_NOTE_LEN: usize = 53;
#[cfg(not(target_os = "linux"))]
const V018_TRUSTED_PATHS_NOTE_SHA256: &str =
    "380fb480c54e2f6277dc3a739ed918fd4d6eed9795585ba89f7f1f879cefdf07";

fn candidate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

fn sha256_hex(data: &[u8]) -> Result<String, String> {
    let cs = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .ok_or_else(|| "missing SHA-256 cipher suite".to_owned())?;
    let digest = cs.common.hash_provider.hash(data);
    let mut out = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn random_hex_16() -> Result<String, std::io::Error> {
    let mut raw = [0_u8; 16];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut raw)
        .map_err(|_| std::io::Error::other("CSPRNG fill failed"))?;
    let mut out = String::with_capacity(32);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

/// RAII child wrapper that kills and reaps the child process on drop if it was not already waited.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> Result<&mut Child, String> {
        self.child
            .as_mut()
            .ok_or_else(|| "child already consumed".to_owned())
    }

    #[cfg(unix)]
    fn as_ref(&self) -> Result<&Child, String> {
        self.child
            .as_ref()
            .ok_or_else(|| "child already consumed".to_owned())
    }

    fn take(&mut self) -> Result<Child, String> {
        self.child
            .take()
            .ok_or_else(|| "child already consumed".to_owned())
    }
}

/// Kills and reaps a child process and joins any unfinished pipe reader threads on a detached
/// background thread so callers and `Drop` implementations never block indefinitely.
fn detach_child_cleanup(
    mut child: Option<Child>,
    out_thread: Option<std::thread::JoinHandle<()>>,
    err_thread: Option<std::thread::JoinHandle<()>>,
) {
    if let Some(c) = child.as_mut() {
        let _ = c.kill();
        if matches!(c.try_wait(), Ok(Some(_))) {
            child = None;
        }
    }
    if child.is_none() && out_thread.is_none() && err_thread.is_none() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("test-child-reaper".to_owned())
        .spawn(move || {
            if let Some(mut c) = child {
                let _ = c.kill();
                let _ = c.wait();
            }
            if let Some(t) = out_thread {
                let _ = t.join();
            }
            if let Some(t) = err_thread {
                let _ = t.join();
            }
        });
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        detach_child_cleanup(self.child.take(), None, None);
    }
}

#[derive(Debug)]
struct PipeReadError {
    source: std::io::Error,
    partial: Vec<u8>,
}

impl std::fmt::Display for PipeReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (partial output: {:?})",
            self.source,
            String::from_utf8_lossy(&self.partial)
        )
    }
}

impl std::error::Error for PipeReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

fn pipe_read_error(source: std::io::Error, partial: Vec<u8>) -> std::io::Error {
    std::io::Error::new(source.kind(), PipeReadError { source, partial })
}

struct PipeReader {
    thread: std::thread::JoinHandle<()>,
    done_rx: std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    snapshot: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl PipeReader {
    fn snapshot_lossy(&self) -> String {
        self.snapshot.try_lock().map_or_else(
            |_| "<output lock busy>".to_owned(),
            |guard| String::from_utf8_lossy(&guard).into_owned(),
        )
    }
}

fn spawn_pipe_reader<R>(pipe: Option<R>) -> PipeReader
where
    R: std::io::Read + Send + 'static,
{
    let (done_tx, done_rx) = std::sync::mpsc::channel::<std::io::Result<Vec<u8>>>();
    let snapshot = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let snap_writer = std::sync::Arc::clone(&snapshot);
    let thread = std::thread::spawn(move || {
        let mut all = Vec::new();
        let res = if let Some(mut p) = pipe {
            let mut chunk = [0_u8; 4096];
            loop {
                match p.read(&mut chunk) {
                    Ok(0) => break Ok(all),
                    Ok(n) => {
                        if let Some(slice) = chunk.get(..n) {
                            all.extend_from_slice(slice);
                            if let Ok(mut guard) = snap_writer.lock() {
                                guard.extend_from_slice(slice);
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    Err(err) => break Err(pipe_read_error(err, all)),
                }
            }
        } else {
            Ok(all)
        };
        let _ = done_tx.send(res);
    });
    PipeReader {
        thread,
        done_rx,
        snapshot,
    }
}

enum ReaderFinish {
    Done {
        result: Result<std::io::Result<Vec<u8>>, &'static str>,
        thread: std::thread::JoinHandle<()>,
    },
    TimedOut(PipeReader),
}

fn finish_reader_until(reader: PipeReader, deadline: Instant) -> ReaderFinish {
    let now = Instant::now();
    if now >= deadline {
        return ReaderFinish::TimedOut(reader);
    }
    let remaining = deadline.saturating_duration_since(now);
    match reader.done_rx.recv_timeout(remaining) {
        Ok(io_res) => ReaderFinish::Done {
            result: Ok(io_res),
            thread: reader.thread,
        },
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => ReaderFinish::Done {
            result: Err("reader channel disconnected before completion"),
            thread: reader.thread,
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => ReaderFinish::TimedOut(reader),
    }
}

fn format_finished_stream(res: &Result<std::io::Result<Vec<u8>>, &'static str>) -> String {
    match res {
        Ok(Ok(bytes)) => String::from_utf8_lossy(bytes).into_owned(),
        Ok(Err(err)) => format!("<read error: {err}>"),
        Err(msg) => format!("<{msg}>"),
    }
}

/// Receives final results from pre-spawned `stdout` and `stderr` readers after `child` has
/// exited, bounded by `deadline`, requiring a clean EOF on both streams before returning
/// `Ok(Output)`. Reader thread joins are delegated to the detached supervisor.
fn collect_readers_until(
    status: ExitStatus,
    out_reader: PipeReader,
    err_reader: PipeReader,
    deadline: Instant,
    timeout: Duration,
) -> Result<Output, String> {
    let (out_done, out_thread) = match finish_reader_until(out_reader, deadline) {
        ReaderFinish::Done { result, thread } => (result, thread),
        ReaderFinish::TimedOut(out_reader) => {
            let out_snap = out_reader.snapshot_lossy();
            let err_snap = err_reader.snapshot_lossy();
            detach_child_cleanup(None, Some(out_reader.thread), Some(err_reader.thread));
            return Err(format!(
                "stdout pipe did not reach EOF within {timeout:?} after child exit {:?}\nstdout={out_snap}\nstderr={err_snap}",
                status.code(),
            ));
        }
    };
    let (err_done, err_thread) = match finish_reader_until(err_reader, deadline) {
        ReaderFinish::Done { result, thread } => (result, thread),
        ReaderFinish::TimedOut(err_reader) => {
            let out_fmt = format_finished_stream(&out_done);
            let err_snap = err_reader.snapshot_lossy();
            detach_child_cleanup(None, Some(out_thread), Some(err_reader.thread));
            return Err(format!(
                "stderr pipe did not reach EOF within {timeout:?} after child exit {:?}\nstdout={out_fmt}\nstderr={err_snap}",
                status.code(),
            ));
        }
    };

    detach_child_cleanup(None, Some(out_thread), Some(err_thread));

    match (out_done, err_done) {
        (Ok(Ok(stdout)), Ok(Ok(stderr))) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        (out_res, err_res) => {
            let out_fmt = format_finished_stream(&out_res);
            let err_fmt = format_finished_stream(&err_res);
            Err(format!(
                "child output capture failed (exit {:?})\nstdout={out_fmt}\nstderr={err_fmt}",
                status.code(),
            ))
        }
    }
}

/// Waits for `child` to exit and both pre-spawned pipe readers to reach EOF before `deadline`,
/// transferring child reaping and pipe cleanup to a detached supervisor on expiry or error.
fn wait_child_handles_until(
    guard: &mut ChildGuard,
    out_reader: PipeReader,
    err_reader: PipeReader,
    deadline: Instant,
    timeout: Duration,
) -> Result<Output, String> {
    let mut child = guard.take()?;
    let status: ExitStatus = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let out_snap = out_reader.snapshot_lossy();
                    let err_snap = err_reader.snapshot_lossy();
                    detach_child_cleanup(
                        Some(child),
                        Some(out_reader.thread),
                        Some(err_reader.thread),
                    );
                    return Err(format!(
                        "child process did not exit within {timeout:?}\nstdout={out_snap}\nstderr={err_snap}",
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(e) => {
                let out_snap = out_reader.snapshot_lossy();
                let err_snap = err_reader.snapshot_lossy();
                detach_child_cleanup(
                    Some(child),
                    Some(out_reader.thread),
                    Some(err_reader.thread),
                );
                return Err(format!(
                    "try_wait failed: {e}\nstdout={out_snap}\nstderr={err_snap}"
                ));
            }
        }
    };

    collect_readers_until(status, out_reader, err_reader, deadline, timeout)
}

/// Drains piped `stdout` and `stderr` concurrently and waits for `child` to exit within `timeout`,
/// transferring child reaping and pipe cleanup to a detached supervisor if the deadline expires.
fn wait_child_with_timeout(guard: &mut ChildGuard, timeout: Duration) -> Result<Output, String> {
    let stdout_pipe = guard.as_mut()?.stdout.take();
    let stderr_pipe = guard.as_mut()?.stderr.take();
    let out_reader = spawn_pipe_reader(stdout_pipe);
    let err_reader = spawn_pipe_reader(stderr_pipe);
    let deadline = Instant::now() + timeout;
    wait_child_handles_until(guard, out_reader, err_reader, deadline, timeout)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaselineKind {
    Release018,
    Clean0bd3cbe,
}

fn read_and_identify_baseline(
    var: &str,
    kind: BaselineKind,
    required: bool,
) -> Result<Option<PathBuf>, String> {
    match std::env::var_os(var) {
        Some(raw) if !raw.is_empty() => {
            let p = PathBuf::from(raw);
            if !p.is_file() {
                return Err(format!(
                    "{var} points to missing or non-file path '{}'",
                    p.display()
                ));
            }

            // 1. Identify exact version first line: "miraserve 0.1.8".
            let ver = run_oneshot_cmd(&p, Path::new("."), &["version".to_owned()], &[])?;
            if !ver.status.success() {
                return Err(format!(
                    "{var} '{}' exited with {:?} on `version`",
                    p.display(),
                    ver.status.code()
                ));
            }
            let first_line = ver
                .stdout
                .split(|&b| b == b'\n')
                .next()
                .unwrap_or(&[])
                .strip_suffix(b"\r")
                .unwrap_or_else(|| ver.stdout.split(|&b| b == b'\n').next().unwrap_or(&[]));
            if first_line != b"miraserve 0.1.8" {
                return Err(format!(
                    "{var} '{}' version first line must be exactly 'miraserve 0.1.8', got {:?}",
                    p.display(),
                    String::from_utf8_lossy(first_line)
                ));
            }

            // Check that the option probe exits with status 2.
            let ks_probe = run_oneshot_cmd(
                &p,
                Path::new("."),
                &[
                    "keyd".to_owned(),
                    "--key-storage".to_owned(),
                    "compat".to_owned(),
                ],
                &[],
            )?;
            if ks_probe.status.code() != Some(2) {
                return Err(format!(
                    "{var} '{}' option probe exited with {:?}; expected exit 2",
                    p.display(),
                    ks_probe.status.code()
                ));
            }

            // Compare the generated unit marker for the selected reference.
            let svc = run_oneshot_cmd(
                &p,
                Path::new("."),
                &[
                    "service".to_owned(),
                    "generate".to_owned(),
                    "--target".to_owned(),
                    "systemd-keyd".to_owned(),
                ],
                &[],
            )?;
            if !svc.status.success() {
                return Err(format!(
                    "{var} '{}' failed `service generate --target systemd-keyd`",
                    p.display()
                ));
            }
            let lines: Vec<&[u8]> = svc.stdout.split_inclusive(|&b| b == b'\n').collect();
            let marker = lines.get(24).copied().ok_or_else(|| {
                format!("{var} '{}' emitted short systemd-keyd unit", p.display())
            })?;
            match kind {
                BaselineKind::Release018 => {
                    let digest = sha256_hex(marker)?;
                    if marker.len() != 38
                        || digest
                            != "fbcbfa95ed930ecaed71f18ece277e5addf04a789d24e94ddabcf3b054a20fc7"
                    {
                        return Err(format!(
                            "{var} '{}' did not match the released v0.1.8 systemd-keyd identity marker",
                            p.display()
                        ));
                    }
                }
                BaselineKind::Clean0bd3cbe => {
                    if marker != b"# Capabilities cleared (Threat Model T2)\n" {
                        return Err(format!(
                            "{var} '{}' did not match the pre-change 0bd3cbe systemd-keyd identity marker",
                            p.display()
                        ));
                    }
                }
            }
            Ok(Some(p))
        }
        _ if required => Err(format!(
            "{var} is required (MIRASERVE_REQUIRE_BASELINE_018=1) but unset or empty"
        )),
        _ => Ok(None),
    }
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(_tag: &str) -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        loop {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let rand_hex = random_hex_16()?;
            let suffix = rand_hex.get(..12).unwrap_or(&rand_hex);
            let path = base.join(format!("mk-{n}-{suffix}"));
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt as _;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore_writable_tree(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn restore_writable_tree(dir: &Path) {
    let _ = set_mode(dir, 0o700);
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(md) = fs::symlink_metadata(&p)
                && md.is_dir()
            {
                restore_writable_tree(&p);
            }
        }
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_unwritable_dir_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

/// Screen the fixture root for UID, raw path segments, mode and filesystem prerequisites.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn host_enforce_fixture_check(base: &Path) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let euid = rustix::process::geteuid().as_raw();
    if euid == 0 {
        return Err("running as root (euid 0)".to_owned());
    }
    let raw = base.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(format!("temp dir '{}' is not a valid path", base.display()));
    }
    if !raw.starts_with(b"/") {
        return Err(format!("temp dir '{}' is not absolute", base.display()));
    }
    let raw_segments: Vec<&[u8]> = if raw == b"/" {
        Vec::new()
    } else {
        let trimmed = raw.strip_suffix(b"/").unwrap_or(raw);
        let rest = trimmed.get(1..).unwrap_or(&[]);
        rest.split(|&b| b == b'/').collect()
    };
    if raw_segments.iter().any(|seg| seg.is_empty()) {
        return Err(format!(
            "temp dir '{}' contains repeated path separators",
            base.display()
        ));
    }
    if raw_segments.iter().any(|seg| *seg == b"." || *seg == b"..") {
        return Err(format!(
            "temp dir '{}' contains relative path segments",
            base.display()
        ));
    }

    let check_dir_owner_mode = |dir: &Path, md: &fs::Metadata| -> Result<(), String> {
        if !md.is_dir() {
            return Err(format!(
                "temp dir ancestor '{}' is not a directory",
                dir.display()
            ));
        }
        let uid = md.uid();
        let mode = md.mode();
        if uid != 0 && uid != euid {
            return Err(format!(
                "temp dir ancestor '{}' owned by uid {uid} (expected 0 or {euid})",
                dir.display()
            ));
        }
        if (mode & 0o022) != 0 {
            return Err(format!(
                "temp dir ancestor '{}' is group/other-writable (mode {:04o}); set TMPDIR to a trusted non-writable directory",
                dir.display(),
                mode & 0o7777
            ));
        }
        Ok(())
    };

    let mut cur = PathBuf::from("/");
    let root_md = fs::symlink_metadata(&cur)
        .map_err(|e| format!("stat ancestor '{}' failed: {e}", cur.display()))?;
    if root_md.file_type().is_symlink() {
        return Err(format!(
            "temp dir ancestor '{}' is a symlink; set TMPDIR to a directory without symlinks",
            cur.display()
        ));
    }
    check_dir_owner_mode(&cur, &root_md)?;

    for seg in raw_segments {
        cur.push(OsStr::from_bytes(seg));
        let md = fs::symlink_metadata(&cur)
            .map_err(|e| format!("stat ancestor '{}' failed: {e}", cur.display()))?;
        if md.file_type().is_symlink() {
            #[cfg(target_os = "macos")]
            {
                let expected_target: Option<(&[u8], &str)> = if cur == Path::new("/var") {
                    Some((b"private/var", "/private/var"))
                } else if cur == Path::new("/etc") {
                    Some((b"private/etc", "/private/etc"))
                } else {
                    None
                };
                if let Some((target_rel, target_abs)) = expected_target
                    && md.uid() == 0
                    && fs::read_link(&cur)
                        .is_ok_and(|link| link.as_os_str().as_bytes() == target_rel)
                {
                    for resolved in [Path::new("/private"), Path::new(target_abs)] {
                        let rmd = fs::symlink_metadata(resolved).map_err(|e| {
                            format!("stat ancestor '{}' failed: {e}", resolved.display())
                        })?;
                        if rmd.file_type().is_symlink() {
                            return Err(format!(
                                "temp dir ancestor '{}' is a symlink",
                                resolved.display()
                            ));
                        }
                        check_dir_owner_mode(resolved, &rmd)?;
                    }
                    continue;
                }
            }
            return Err(format!(
                "temp dir ancestor '{}' is a symlink; set TMPDIR to a directory without symlinks",
                cur.display()
            ));
        }
        check_dir_owner_mode(&cur, &md)?;
    }

    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, Mode, OFlags, fstatfs, openat};
        let fd = openat(
            CWD,
            &cur,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| format!("open temp dir failed: {e}"))?;
        let sf = fstatfs(&fd).map_err(|e| format!("fstatfs temp dir failed: {e}"))?;
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let magic = sf.f_type as u32;
        let is_local_rw = matches!(
            magic,
            0xEF53
                | 0x5846_5342
                | 0x9123_683E
                | 0x0102_1994
                | 0x2FC1_2FC1
                | 0xF2F5_2010
                | 0xCA45_1A4E
                | 0x8584_58F6
                | 0x3153_464A
                | 0x5265_4973
                | 0x0001_1954
        );
        if !is_local_rw {
            return Err(format!(
                "temp dir '{}' is on unsupported filesystem magic 0x{magic:08x}; set TMPDIR to a local POSIX filesystem (e.g. tmpfs/ext4)",
                base.display()
            ));
        }
        let mut acl_buf = [0_u8; 64];
        if let Err(err) = rustix::fs::fgetxattr(&fd, "system.posix_acl_access", &mut acl_buf)
            && err != rustix::io::Errno::NODATA
            && err != rustix::io::Errno::RANGE
        {
            return Err(format!(
                "temp dir '{}' does not support POSIX ACL inspection ({err})",
                base.display()
            ));
        }
    }

    Ok(())
}

/// Decodes standard Base64 without external crate dependencies in `miraserve-bin` tests.
fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => 64,
            _ => return Err(format!("invalid base64 byte {b}")),
        };
        vals.push(v);
    }
    let (chunks, rem) = vals.as_chunks::<4>();
    if !rem.is_empty() {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for &[a, b, c, d] in chunks {
        if a == 64 || b == 64 {
            return Err("invalid base64 padding".to_owned());
        }
        out.push((a << 2) | (b >> 4));
        if c != 64 {
            out.push((b << 4) | (c >> 2));
            if d != 64 {
                out.push((c << 6) | d);
            }
        } else if d != 64 {
            return Err("invalid base64 trailing padding".to_owned());
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        for shift in [18, 12] {
            let idx = ((triple >> shift) & 0x3f) as usize;
            if let Some(&ch) = TABLE.get(idx) {
                out.push(char::from(ch));
            }
        }
        if chunk.len() > 1 {
            let idx = ((triple >> 6) & 0x3f) as usize;
            if let Some(&ch) = TABLE.get(idx) {
                out.push(char::from(ch));
            }
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            let idx = (triple & 0x3f) as usize;
            if let Some(&ch) = TABLE.get(idx) {
                out.push(char::from(ch));
            }
        } else {
            out.push('=');
        }
    }
    out
}

/// Normalizes timestamp-shaped line prefixes for the parity comparison.
/// Operates purely on raw bytes (no lossy UTF-8 conversion) and replaces ONLY the leading UTC
/// timestamp on lines matching an identified `tracing_subscriber::fmt` level token (` INFO `,
/// ` WARN `, `ERROR `, `DEBUG `, `TRACE `), plus optional identified port or temp-dir bytes.
fn normalize_tracing_bytes(
    raw: &[u8],
    port_bytes: Option<&[u8]>,
    tmpdir_bytes: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    for chunk in raw.split_inclusive(|&b| b == b'\n') {
        if let Some(rest) = strip_identified_tracing_ts_bytes(chunk) {
            out.extend_from_slice(b"<TS> ");
            out.extend_from_slice(rest);
        } else {
            out.extend_from_slice(chunk);
        }
    }
    if let Some(port) = port_bytes {
        let mut needle = Vec::with_capacity(10 + port.len());
        needle.extend_from_slice(b"127.0.0.1:");
        needle.extend_from_slice(port);
        out = replace_exact_bytes(&out, &needle, b"127.0.0.1:<PORT>");
    }
    if let Some(td) = tmpdir_bytes
        && !td.is_empty()
    {
        out = replace_exact_bytes(&out, td, b"<TMPDIR>");
    }
    out
}

fn replace_exact_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack.get(i..i + needle.len()) == Some(needle) {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else if let Some(&b) = haystack.get(i) {
            out.push(b);
            i += 1;
        } else {
            break;
        }
    }
    out
}

fn strip_identified_tracing_ts_bytes(line: &[u8]) -> Option<&[u8]> {
    if line.len() < 34 {
        return None;
    }
    let is_digit = |i: usize| line.get(i).is_some_and(u8::is_ascii_digit);
    let is_byte = |i: usize, ch: u8| line.get(i) == Some(&ch);
    let fixed_ok = is_digit(0)
        && is_digit(1)
        && is_digit(2)
        && is_digit(3)
        && is_byte(4, b'-')
        && is_digit(5)
        && is_digit(6)
        && is_byte(7, b'-')
        && is_digit(8)
        && is_digit(9)
        && is_byte(10, b'T')
        && is_digit(11)
        && is_digit(12)
        && is_byte(13, b':')
        && is_digit(14)
        && is_digit(15)
        && is_byte(16, b':')
        && is_digit(17)
        && is_digit(18)
        && is_byte(19, b'.');
    if !fixed_ok {
        return None;
    }
    let mut idx = 20;
    while is_digit(idx) {
        idx += 1;
    }
    if idx == 20 || !is_byte(idx, b'Z') || !is_byte(idx + 1, b' ') {
        return None;
    }
    let rest = line.get(idx + 2..)?;
    let has_level = rest.starts_with(b" INFO ")
        || rest.starts_with(b" WARN ")
        || rest.starts_with(b"ERROR ")
        || rest.starts_with(b"DEBUG ")
        || rest.starts_with(b"TRACE ");
    if has_level { Some(rest) } else { None }
}

#[cfg(unix)]
fn tls12_ecdhe_ske_message() -> Vec<u8> {
    let mut msg = Vec::with_capacity(133);
    msg.extend_from_slice(&[0x11_u8; 32]);
    msg.extend_from_slice(&[0x22_u8; 32]);
    msg.push(0x03);
    msg.extend_from_slice(&0x0017_u16.to_be_bytes());
    msg.push(65);
    msg.push(0x04);
    msg.extend_from_slice(&[0x33_u8; 64]);
    msg
}

#[cfg(unix)]
enum UnixRoundtripError {
    TimedOut,
    Io(String),
}

#[cfg(unix)]
fn build_ipc_runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| format!("build tokio runtime failed: {e}"))
}

#[cfg(unix)]
fn connect_unix_until(
    rt: &tokio::runtime::Runtime,
    sock: &Path,
    deadline: Instant,
) -> Result<std::io::Result<tokio::net::UnixStream>, ()> {
    if Instant::now() >= deadline {
        return Err(());
    }
    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    rt.block_on(async {
        tokio::time::timeout_at(tokio_deadline, tokio::net::UnixStream::connect(sock)).await
    })
    .map_err(|_| ())
}

#[cfg(unix)]
fn roundtrip_unix_stream_until(
    rt: &tokio::runtime::Runtime,
    mut stream: tokio::net::UnixStream,
    req_json: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, UnixRoundtripError> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    if Instant::now() >= deadline {
        return Err(UnixRoundtripError::TimedOut);
    }
    let len = u32::try_from(req_json.len()).map_err(|e| UnixRoundtripError::Io(e.to_string()))?;
    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    match rt.block_on(async {
        tokio::time::timeout_at(tokio_deadline, async {
            stream
                .write_all(&len.to_be_bytes())
                .await
                .map_err(|e| e.to_string())?;
            stream
                .write_all(req_json)
                .await
                .map_err(|e| e.to_string())?;
            stream.flush().await.map_err(|e| e.to_string())?;

            let mut hdr = [0_u8; 4];
            stream
                .read_exact(&mut hdr)
                .await
                .map_err(|e| e.to_string())?;
            let resp_len = u32::from_be_bytes(hdr) as usize;
            let mut body = vec![0_u8; resp_len];
            stream
                .read_exact(&mut body)
                .await
                .map_err(|e| e.to_string())?;
            let mut full_frame = Vec::with_capacity(4 + resp_len);
            full_frame.extend_from_slice(&hdr);
            full_frame.extend_from_slice(&body);
            Ok(full_frame)
        })
        .await
    }) {
        Ok(Ok(frame)) => Ok(frame),
        Ok(Err(err)) => Err(UnixRoundtripError::Io(err)),
        Err(_) => Err(UnixRoundtripError::TimedOut),
    }
}

#[cfg(unix)]
fn raw_unix_keyd_roundtrip_until(
    sock: &Path,
    req_json: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let rt = build_ipc_runtime()?;
    let stream = match connect_unix_until(&rt, sock, deadline) {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => return Err(format!("connect '{}' failed: {err}", sock.display())),
        Err(()) => {
            return Err(format!(
                "connect '{}' timed out before deadline",
                sock.display()
            ));
        }
    };
    match roundtrip_unix_stream_until(&rt, stream, req_json, deadline) {
        Ok(frame) => Ok(frame),
        Err(UnixRoundtripError::Io(err)) => Err(err),
        Err(UnixRoundtripError::TimedOut) => Err(format!(
            "keyd IPC roundtrip on '{}' timed out before deadline",
            sock.display()
        )),
    }
}

#[cfg(unix)]
fn raw_unix_keyd_roundtrip(sock: &Path, req_json: &[u8]) -> Result<Vec<u8>, String> {
    raw_unix_keyd_roundtrip_until(sock, req_json, Instant::now() + Duration::from_secs(5))
}

/// Connects to `sock`, sends a framed request, and verifies that the connected peer closes the
/// stream without returning response bytes before `timeout`. Runtime setup, connect, and timeout
/// errors are returned as failures.
#[cfg(target_os = "linux")]
fn probe_unix_keyd_peer_closure(
    sock: &Path,
    req_json: &[u8],
    timeout: Duration,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let deadline = Instant::now() + timeout;
    let rt = build_ipc_runtime()?;
    let mut stream = match connect_unix_until(&rt, sock, deadline) {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return Err(format!(
                "connect '{}' for unauthorized-peer probe failed: {err}",
                sock.display()
            ));
        }
        Err(()) => {
            return Err(format!(
                "connect '{}' for unauthorized-peer probe timed out within {timeout:?}",
                sock.display()
            ));
        }
    };
    if Instant::now() >= deadline {
        return Err(format!(
            "unauthorized-peer probe on '{}' timed out within {timeout:?}",
            sock.display()
        ));
    }
    let len = u32::try_from(req_json.len())
        .map_err(|err| format!("unauthorized-peer probe request length invalid: {err}"))?;
    let tokio_deadline = tokio::time::Instant::from_std(deadline);
    let outcome = rt.block_on(async {
        tokio::time::timeout_at(tokio_deadline, async {
            let write_res = async {
                stream.write_all(&len.to_be_bytes()).await?;
                stream.write_all(req_json).await?;
                stream.flush().await
            }
            .await;
            if let Err(err) = write_res
                && !matches!(
                    err.kind(),
                    ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                )
            {
                return Err(format!(
                    "unauthorized-peer probe write on '{}' failed ({:?}): {err}",
                    sock.display(),
                    err.kind()
                ));
            }
            let mut buf = [0_u8; 16];
            match stream.read(&mut buf).await {
                Ok(0) => Ok(()),
                Ok(n) => Err(format!(
                    "unauthorized peer unexpectedly received {n} response byte(s) over '{}'",
                    sock.display()
                )),
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                    ) =>
                {
                    Ok(())
                }
                Err(err) => Err(format!(
                    "unauthorized-peer probe read on '{}' failed ({:?}): {err}",
                    sock.display(),
                    err.kind()
                )),
            }
        })
        .await
    });
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(format!(
            "unauthorized-peer probe on '{}' timed out within {timeout:?} waiting for peer closure",
            sock.display()
        )),
    }
}

#[cfg(unix)]
const KEYD_READY_MESSAGE: &[u8] = b"miraserve-keyd ready; awaiting worker signing IPC";

#[cfg(unix)]
fn is_keyd_ready_record(line: &[u8]) -> bool {
    let Some(without_nl) = line.strip_suffix(b"\n") else {
        return false;
    };
    let trimmed = without_nl.strip_suffix(b"\r").unwrap_or(without_nl);
    let Some(rest) = strip_identified_tracing_ts_bytes(trimmed) else {
        return false;
    };
    let Some(after_level) = rest.strip_prefix(b" INFO ") else {
        return false;
    };
    let Some(after_msg) = after_level.strip_prefix(KEYD_READY_MESSAGE) else {
        return false;
    };
    after_msg
        .strip_prefix(b" endpoint=")
        .is_some_and(|tail| !tail.is_empty())
}

#[cfg(unix)]
enum ReadyEvent {
    Ready,
    Eof,
    ReadError(String),
}

/// Spawns a line-scanning pipe reader that signals `ReadyEvent::Ready` on the first line matching
/// `is_ready_line`, retains every byte verbatim, and sends the final `io::Result<Vec<u8>>` through
/// the `PipeReader` completion channel.
#[cfg(unix)]
fn spawn_ready_line_reader<R, F>(
    pipe: R,
    is_ready_line: F,
) -> (PipeReader, std::sync::mpsc::Receiver<ReadyEvent>)
where
    R: std::io::Read + Send + 'static,
    F: Fn(&[u8]) -> bool + Send + 'static,
{
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<ReadyEvent>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<std::io::Result<Vec<u8>>>();
    let snapshot = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let snap_writer = std::sync::Arc::clone(&snapshot);
    let thread = std::thread::spawn(move || {
        use std::io::{BufRead as _, BufReader};
        let mut reader = BufReader::new(pipe);
        let mut all = Vec::new();
        let mut signaled = false;
        let res = loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break Ok(all),
                Ok(_) => {
                    all.extend_from_slice(&line);
                    if let Ok(mut guard) = snap_writer.lock() {
                        guard.extend_from_slice(&line);
                    }
                    if !signaled && is_ready_line(&line) {
                        signaled = true;
                        let _ = ready_tx.send(ReadyEvent::Ready);
                    }
                }
                Err(err) => {
                    all.extend_from_slice(&line);
                    if let Ok(mut guard) = snap_writer.lock() {
                        guard.extend_from_slice(&line);
                    }
                    if !signaled {
                        signaled = true;
                        let _ = ready_tx.send(ReadyEvent::ReadError(err.to_string()));
                    }
                    break Err(pipe_read_error(err, all));
                }
            }
        };
        drop(reader);
        if !signaled {
            let _ = ready_tx.send(ReadyEvent::Eof);
        }
        let _ = done_tx.send(res);
    });
    (
        PipeReader {
            thread,
            done_rx,
            snapshot,
        },
        ready_rx,
    )
}

/// Manages a running `keyd` child process while incrementally reading its stdout on a helper
/// thread so readiness can be observed from the ready tracing record without probing the socket,
/// retaining every stdout and stderr byte for later checks.
#[cfg(unix)]
struct KeydProcess {
    guard: ChildGuard,
    out_reader: Option<PipeReader>,
    err_reader: Option<PipeReader>,
    ready_rx: std::sync::mpsc::Receiver<ReadyEvent>,
}

#[cfg(unix)]
impl KeydProcess {
    fn spawn(cmd: &mut Command, label: &str) -> Result<Self, String> {
        let mut guard = ChildGuard::new(
            cmd.spawn()
                .map_err(|e| format!("spawn '{label}' failed: {e}"))?,
        );
        let stdout_pipe = guard
            .as_mut()?
            .stdout
            .take()
            .ok_or_else(|| "missing keyd stdout pipe".to_owned())?;
        let stderr_pipe = guard
            .as_mut()?
            .stderr
            .take()
            .ok_or_else(|| "missing keyd stderr pipe".to_owned())?;

        let (out_reader, ready_rx) = spawn_ready_line_reader(stdout_pipe, is_keyd_ready_record);
        let err_reader = spawn_pipe_reader(Some(stderr_pipe));

        Ok(Self {
            guard,
            out_reader: Some(out_reader),
            err_reader: Some(err_reader),
            ready_rx,
        })
    }

    fn detach_and_snapshot(&mut self) -> String {
        let out_snap = self
            .out_reader
            .as_ref()
            .map_or_else(String::new, PipeReader::snapshot_lossy);
        let err_snap = self
            .err_reader
            .as_ref()
            .map_or_else(String::new, PipeReader::snapshot_lossy);
        let child = self.guard.take().ok();
        let out_thread = self.out_reader.take().map(|r| r.thread);
        let err_thread = self.err_reader.take().map(|r| r.thread);
        detach_child_cleanup(child, out_thread, err_thread);
        format!("\nstdout:\n{out_snap}\nstderr:\n{err_snap}")
    }

    fn exited_before_ready_error(
        &mut self,
        sock: &Path,
        status: ExitStatus,
        deadline: Instant,
        timeout: Duration,
    ) -> String {
        let _ = self.guard.take();
        let details = match (self.out_reader.take(), self.err_reader.take()) {
            (Some(out_reader), Some(err_reader)) => {
                match collect_readers_until(status, out_reader, err_reader, deadline, timeout) {
                    Ok(o) => format!(
                        "\nstdout:\n{}\nstderr:\n{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr),
                    ),
                    Err(err) => format!("\n({err})"),
                }
            }
            (out_opt, err_opt) => {
                detach_child_cleanup(None, out_opt.map(|r| r.thread), err_opt.map(|r| r.thread));
                String::new()
            }
        };
        format!(
            "keyd exited prematurely with status {:?} before socket '{}' became ready{details}",
            status.code(),
            sock.display()
        )
    }

    fn stdout_closed_before_ready_error(
        &mut self,
        sock: &Path,
        deadline: Instant,
        timeout: Duration,
    ) -> String {
        match self.wait_until_deadline(deadline, timeout) {
            Ok(o) => format!(
                "keyd exited prematurely with status {:?} before reporting ready for socket '{}'\nstdout:\n{}\nstderr:\n{}",
                o.status.code(),
                sock.display(),
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr),
            ),
            Err(wait_err) => format!(
                "keyd closed stdout before reporting ready for socket '{}': {wait_err}",
                sock.display()
            ),
        }
    }

    fn timeout_error(&mut self, timeout_msg: &str, sock: &Path) -> String {
        match self.guard.as_mut().map(Child::try_wait) {
            Ok(Ok(Some(status))) => {
                let _ = self.guard.take();
                let details = self.detach_and_snapshot();
                format!(
                    "keyd exited prematurely with status {:?} before reporting ready for socket '{}'{details}",
                    status.code(),
                    sock.display()
                )
            }
            Ok(Ok(None)) => {
                let details = self.detach_and_snapshot();
                format!("{timeout_msg}{details}")
            }
            Ok(Err(err)) => {
                let details = self.detach_and_snapshot();
                format!("{timeout_msg} (failed to inspect keyd status: {err}){details}")
            }
            Err(err) => {
                let details = self.detach_and_snapshot();
                format!("{timeout_msg} ({err}){details}")
            }
        }
    }

    /// Waits for `keyd` to emit a complete ready tracing record on stdout before `deadline`
    /// without connecting to the socket.
    fn wait_ready(
        &mut self,
        sock: &Path,
        deadline: Instant,
        timeout: Duration,
    ) -> Result<(), String> {
        let now = Instant::now();
        if now >= deadline {
            return Err(self.timeout_error(
                &format!(
                    "keyd did not report ready for socket '{}' within {timeout:?}",
                    sock.display()
                ),
                sock,
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        match self.ready_rx.recv_timeout(remaining) {
            Ok(ReadyEvent::Ready) => {
                if Instant::now() >= deadline {
                    return Err(self.timeout_error(
                        &format!(
                            "keyd did not report ready for socket '{}' within {timeout:?}",
                            sock.display()
                        ),
                        sock,
                    ));
                }
                match self.guard.as_mut()?.try_wait() {
                    Ok(None) => Ok(()),
                    Ok(Some(status)) => {
                        Err(self.exited_before_ready_error(sock, status, deadline, timeout))
                    }
                    Err(err) => {
                        let details = self.detach_and_snapshot();
                        Err(format!(
                            "failed to inspect keyd process status for socket '{}': {err}{details}",
                            sock.display()
                        ))
                    }
                }
            }
            Ok(ReadyEvent::Eof) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(self.stdout_closed_before_ready_error(sock, deadline, timeout))
            }
            Ok(ReadyEvent::ReadError(read_err)) => {
                let details = match self.guard.as_mut().map(Child::try_wait) {
                    Ok(Ok(Some(status))) => {
                        format!(
                            " ({})",
                            self.exited_before_ready_error(sock, status, deadline, timeout)
                        )
                    }
                    _ => self.detach_and_snapshot(),
                };
                Err(format!(
                    "stdout pipe read failed before keyd reported ready for socket '{}': {read_err}{details}",
                    sock.display()
                ))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(self.timeout_error(
                &format!(
                    "keyd did not report ready for socket '{}' within {timeout:?}",
                    sock.display()
                ),
                sock,
            )),
        }
    }

    /// Waits for `keyd` when `INFO` logs are suppressed by executing the initial request directly
    /// once the socket accepts connections, bounding retries, connection, request, response, and
    /// event receipt by one absolute deadline.
    fn roundtrip_when_ready(
        &mut self,
        sock: &Path,
        req_json: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + timeout;
        let rt = build_ipc_runtime()?;
        loop {
            match self.guard.as_mut()?.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => {
                    return Err(self.exited_before_ready_error(sock, status, deadline, timeout));
                }
                Err(err) => {
                    let details = self.detach_and_snapshot();
                    return Err(format!(
                        "failed to inspect keyd process status for socket '{}': {err}{details}",
                        sock.display()
                    ));
                }
            }

            match connect_unix_until(&rt, sock, deadline) {
                Ok(Ok(stream)) => {
                    return match roundtrip_unix_stream_until(&rt, stream, req_json, deadline) {
                        Ok(frame) => match self.guard.as_mut()?.try_wait() {
                            Ok(None) => Ok(frame),
                            Ok(Some(status)) => {
                                Err(self.exited_before_ready_error(sock, status, deadline, timeout))
                            }
                            Err(err) => {
                                let details = self.detach_and_snapshot();
                                Err(format!(
                                    "failed to inspect keyd process status for socket '{}': {err}{details}",
                                    sock.display()
                                ))
                            }
                        },
                        Err(UnixRoundtripError::TimedOut) => Err(self.timeout_error(
                            &format!(
                                "initial keyd request on '{}' did not complete within {timeout:?}",
                                sock.display()
                            ),
                            sock,
                        )),
                        Err(UnixRoundtripError::Io(io_err)) => {
                            let details = match self.guard.as_mut().map(Child::try_wait) {
                                Ok(Ok(Some(status))) => {
                                    format!(
                                        " ({})",
                                        self.exited_before_ready_error(
                                            sock, status, deadline, timeout
                                        )
                                    )
                                }
                                _ => self.detach_and_snapshot(),
                            };
                            Err(format!(
                                "initial keyd request on '{}' failed: {io_err}{details}",
                                sock.display()
                            ))
                        }
                    };
                }
                Ok(Err(err))
                    if matches!(
                        err.kind(),
                        ErrorKind::NotFound
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::Interrupted
                            | ErrorKind::WouldBlock
                    ) =>
                {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        return Err(self.timeout_error(
                            &format!(
                                "socket '{}' did not become ready within {timeout:?}",
                                sock.display()
                            ),
                            sock,
                        ));
                    };
                    let step = remaining.min(Duration::from_millis(15));
                    match self.ready_rx.recv_timeout(step) {
                        Ok(ReadyEvent::Ready) | Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        }
                        Ok(ReadyEvent::Eof)
                        | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            return Err(
                                self.stdout_closed_before_ready_error(sock, deadline, timeout)
                            );
                        }
                        Ok(ReadyEvent::ReadError(read_err)) => {
                            let details = match self.guard.as_mut().map(Child::try_wait) {
                                Ok(Ok(Some(status))) => {
                                    format!(
                                        " ({})",
                                        self.exited_before_ready_error(
                                            sock, status, deadline, timeout
                                        )
                                    )
                                }
                                _ => self.detach_and_snapshot(),
                            };
                            return Err(format!(
                                "stdout pipe read failed before socket '{}' became ready: {read_err}{details}",
                                sock.display()
                            ));
                        }
                    }
                }
                Ok(Err(err)) => {
                    let details = self.detach_and_snapshot();
                    return Err(format!(
                        "connect '{}' failed: {err}{details}",
                        sock.display()
                    ));
                }
                Err(()) => {
                    return Err(self.timeout_error(
                        &format!("connect '{}' timed out within {timeout:?}", sock.display()),
                        sock,
                    ));
                }
            }
        }
    }

    fn send_sigterm(&self) -> Result<(), String> {
        send_sigterm(&self.guard)
    }

    fn wait_until_deadline(
        &mut self,
        deadline: Instant,
        timeout: Duration,
    ) -> Result<Output, String> {
        let out_reader = self
            .out_reader
            .take()
            .ok_or_else(|| "keyd stdout reader already consumed".to_owned())?;
        let err_reader = self
            .err_reader
            .take()
            .ok_or_else(|| "keyd stderr reader already consumed".to_owned())?;
        wait_child_handles_until(&mut self.guard, out_reader, err_reader, deadline, timeout)
    }

    fn wait_with_timeout(&mut self, timeout: Duration) -> Result<Output, String> {
        self.wait_until_deadline(Instant::now() + timeout, timeout)
    }
}

#[cfg(unix)]
impl Drop for KeydProcess {
    fn drop(&mut self) {
        let child = self.guard.take().ok();
        let out_thread = self.out_reader.take().map(|r| r.thread);
        let err_thread = self.err_reader.take().map(|r| r.thread);
        detach_child_cleanup(child, out_thread, err_thread);
    }
}

#[cfg(unix)]
fn keyd_suppresses_info_logs(args: &[String], envs: &[(&str, &str)]) -> bool {
    let env_filter = envs
        .iter()
        .rev()
        .find(|&&(k, _)| k == "RUST_LOG")
        .map(|&(_, v)| v);
    let cli_filter = {
        let mut val = None;
        let mut i = 0;
        while i < args.len() {
            if let Some(arg) = args.get(i) {
                if arg == "--log-level" {
                    val = args.get(i + 1).map(String::as_str);
                    i += 2;
                    continue;
                } else if let Some(rest) = arg.strip_prefix("--log-level=") {
                    val = Some(rest);
                }
            }
            i += 1;
        }
        val
    };
    let effective = env_filter.or(cli_filter).unwrap_or("info");
    matches!(
        effective.trim().to_ascii_lowercase().as_str(),
        "warn" | "error" | "off"
    )
}

#[cfg(unix)]
fn send_sigterm(child: &ChildGuard) -> Result<(), String> {
    let raw_pid = i32::try_from(child.as_ref()?.id()).map_err(|e| e.to_string())?;
    let pid =
        rustix::process::Pid::from_raw(raw_pid).ok_or_else(|| "invalid child pid".to_owned())?;
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).map_err(|e| e.to_string())
}

#[cfg(unix)]
fn parse_list_certs_frame(frame: &[u8]) -> Result<Vec<KeydCertDescriptor>, String> {
    let body = frame
        .get(4..)
        .ok_or_else(|| "short ListCerts frame".to_owned())?;
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("bad JSON: {e}"))?;
    if val.get("status").and_then(Value::as_str) != Some("certs") {
        return Err(format!("unexpected ListCerts response: {val}"));
    }
    let entries_val = val
        .get("entries")
        .ok_or_else(|| "missing entries field".to_owned())?
        .clone();
    serde_json::from_value(entries_val).map_err(|e| format!("bad descriptors: {e}"))
}

#[cfg(unix)]
fn raw_sign_rpc(
    sock: &Path,
    key_id: &str,
    scheme: SignatureScheme,
    message: &[u8],
) -> Result<Result<Vec<u8>, String>, String> {
    let req = serde_json::json!({
        "op": "sign",
        "key_id": key_id,
        "scheme_u16": u16::from(scheme),
        "message_b64": b64_encode(message),
    });
    let req_bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let frame = raw_unix_keyd_roundtrip(sock, &req_bytes)?;
    let body = frame
        .get(4..)
        .ok_or_else(|| "short Sign frame".to_owned())?;
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("bad Sign JSON: {e}"))?;
    match val.get("status").and_then(Value::as_str) {
        Some("signature") => {
            let sig_b64 = val
                .get("signature_b64")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing signature_b64".to_owned())?;
            Ok(Ok(b64_decode(sig_b64)?))
        }
        Some("error") => {
            let msg = val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            Ok(Err(msg))
        }
        other => Err(format!("unexpected Sign status {other:?}: {val}")),
    }
}

#[derive(Debug)]
struct ExactLeafVerifier {
    expected_leaf_der: Vec<u8>,
}

impl ServerCertVerifier for ExactLeafVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() != self.expected_leaf_der.as_slice() {
            return Err(rustls::Error::General(
                "served leaf certificate does not match advertised descriptor".to_owned(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct FixedCertResolver(std::sync::Arc<CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<std::sync::Arc<CertifiedKey>> {
        Some(std::sync::Arc::clone(&self.0))
    }
}

fn run_in_memory_tls_handshake(
    ck: std::sync::Arc<CertifiedKey>,
    expected_leaf_der: Vec<u8>,
    version: &'static rustls::SupportedProtocolVersion,
) -> Result<(), String> {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(std::sync::Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .map_err(|e| format!("server config versions: {e}"))?
        .with_no_client_auth()
        .with_cert_resolver(std::sync::Arc::new(FixedCertResolver(ck)));
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .map_err(|e| format!("client config versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(ExactLeafVerifier {
            expected_leaf_der,
        }))
        .with_no_client_auth();

    let server_name = ServerName::try_from("localhost".to_owned()).map_err(|e| e.to_string())?;
    let mut client = ClientConnection::new(std::sync::Arc::new(client_cfg), server_name)
        .map_err(|e| e.to_string())?;
    let mut server =
        ServerConnection::new(std::sync::Arc::new(server_cfg)).map_err(|e| e.to_string())?;

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..32 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        c2s.clear();
        client.write_tls(&mut c2s).map_err(|e| e.to_string())?;
        if !c2s.is_empty() {
            let mut cur = c2s.as_slice();
            server.read_tls(&mut cur).map_err(|e| e.to_string())?;
            server.process_new_packets().map_err(|e| e.to_string())?;
        }
        s2c.clear();
        server.write_tls(&mut s2c).map_err(|e| e.to_string())?;
        if !s2c.is_empty() {
            let mut cur = s2c.as_slice();
            client.read_tls(&mut cur).map_err(|e| e.to_string())?;
            client.process_new_packets().map_err(|e| e.to_string())?;
        }
    }
    Err("TLS handshake did not complete within 32 turns".to_owned())
}

#[cfg(unix)]
#[derive(Debug)]
struct SlotSigningKey {
    sock: PathBuf,
    key_id: String,
    algorithm: SignatureAlgorithm,
    supported: Vec<SignatureScheme>,
}

#[cfg(unix)]
#[derive(Debug)]
struct SlotSigner {
    sock: PathBuf,
    key_id: String,
    scheme: SignatureScheme,
}

#[cfg(unix)]
impl Signer for SlotSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        raw_sign_rpc(&self.sock, &self.key_id, self.scheme, message)
            .map_err(rustls::Error::General)?
            .map_err(rustls::Error::General)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(unix)]
impl SigningKey for SlotSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = offered
            .iter()
            .copied()
            .find(|s| self.supported.contains(s))?;
        Some(Box::new(SlotSigner {
            sock: self.sock.clone(),
            key_id: self.key_id.clone(),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[cfg(unix)]
const EXPECTED_KEYD_NON_HANDSHAKE_REFUSAL: &str = "refused non-TLS-1.3-CertificateVerify / non-TLS-1.2-ECDHE signing request (anti-oracle guard T2)";

#[cfg(unix)]
fn verify_slot_signatures(
    sock: &Path,
    desc: &KeydCertDescriptor,
    expect_tls12_allowed: bool,
) -> Result<(), String> {
    let mut chain = Vec::with_capacity(desc.cert_chain_der_b64.len());
    for b64 in &desc.cert_chain_der_b64 {
        chain.push(CertificateDer::from(b64_decode(b64)?));
    }
    let leaf_der = chain
        .first()
        .ok_or_else(|| format!("slot '{}' has empty cert chain", desc.key_id))?
        .as_ref()
        .to_vec();
    let supported: Vec<SignatureScheme> = desc
        .supported_schemes_u16
        .iter()
        .copied()
        .map(SignatureScheme::from)
        .collect();
    let ck = std::sync::Arc::new(CertifiedKey::new(
        chain,
        std::sync::Arc::new(SlotSigningKey {
            sock: sock.to_path_buf(),
            key_id: desc.key_id.clone(),
            algorithm: SignatureAlgorithm::from(desc.algorithm_u8),
            supported: supported.clone(),
        }),
    ));

    run_in_memory_tls_handshake(
        std::sync::Arc::clone(&ck),
        leaf_der.clone(),
        &rustls::version::TLS13,
    )
    .map_err(|e| format!("TLS 1.3 handshake failed for '{}': {e}", desc.key_id))?;

    let msg12 = tls12_ecdhe_ske_message();
    let tls12_scheme = supported
        .iter()
        .copied()
        .find(|s| {
            matches!(
                s,
                SignatureScheme::RSA_PKCS1_SHA256
                    | SignatureScheme::ECDSA_NISTP256_SHA256
                    | SignatureScheme::ECDSA_NISTP384_SHA384
                    | SignatureScheme::ED25519
                    | SignatureScheme::RSA_PSS_SHA256
            )
        })
        .ok_or_else(|| format!("slot '{}' has no signature scheme", desc.key_id))?;

    if expect_tls12_allowed {
        run_in_memory_tls_handshake(ck, leaf_der, &rustls::version::TLS12)
            .map_err(|e| format!("TLS 1.2 handshake failed for '{}': {e}", desc.key_id))?;
    } else {
        let res12 = raw_sign_rpc(sock, &desc.key_id, tls12_scheme, &msg12)?;
        match res12 {
            Err(ref msg) if msg == EXPECTED_KEYD_NON_HANDSHAKE_REFUSAL => {}
            Err(other) => {
                return Err(format!(
                    "expected TLS 1.2 sign refusal '{EXPECTED_KEYD_NON_HANDSHAKE_REFUSAL}' for TLS 1.3-only slot '{}', got: {other:?}",
                    desc.key_id
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "expected TLS 1.2 sign refusal for TLS 1.3-only slot '{}'",
                    desc.key_id
                ));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
struct DaemonRunResult {
    exit_code: Option<i32>,
    stdout_norm: Vec<u8>,
    stderr_raw: Vec<u8>,
    list_certs_frame: Vec<u8>,
    descriptors: Vec<KeydCertDescriptor>,
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_keyd_daemon_case(
    bin: &Path,
    cwd: &Path,
    sock: &Path,
    args: &[String],
    envs: &[(&str, &str)],
    clear_envs: &[&str],
    tls12_expectations: &[(&str, bool)],
) -> Result<DaemonRunResult, String> {
    let _ = fs::remove_file(sock);
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("MIRASERVE_KEYD_AUTH_SECRET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in clear_envs {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut proc = KeydProcess::spawn(&mut cmd, &bin.display().to_string())?;
    let ready_timeout = Duration::from_secs(10);
    let frame = if keyd_suppresses_info_logs(args, envs) {
        proc.roundtrip_when_ready(sock, br#"{"op":"list_certs"}"#, ready_timeout)?
    } else {
        let ready_deadline = Instant::now() + ready_timeout;
        proc.wait_ready(sock, ready_deadline, ready_timeout)?;
        raw_unix_keyd_roundtrip_until(sock, br#"{"op":"list_certs"}"#, ready_deadline)?
    };
    let descriptors = parse_list_certs_frame(&frame)?;
    for &(slot_id, allow_tls12) in tls12_expectations {
        let desc = descriptors
            .iter()
            .find(|d| d.key_id == slot_id)
            .ok_or_else(|| format!("expected slot '{slot_id}' in ListCerts"))?;
        verify_slot_signatures(sock, desc, allow_tls12)?;
    }

    proc.send_sigterm()?;
    let out = proc.wait_with_timeout(Duration::from_secs(10))?;
    let socket_remained = match fs::symlink_metadata(sock) {
        Ok(_) => true,
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => {
            return Err(format!(
                "failed to inspect socket '{}' after shutdown: {err}",
                sock.display()
            ));
        }
    };
    let _ = fs::remove_file(sock);
    if out.status.code() == Some(0) && socket_remained {
        return Err(format!(
            "socket '{}' remained on disk after clean shutdown",
            sock.display()
        ));
    }

    Ok(DaemonRunResult {
        exit_code: out.status.code(),
        stdout_norm: normalize_tracing_bytes(&out.stdout, None, None),
        stderr_raw: out.stderr,
        list_certs_frame: frame,
        descriptors,
    })
}

#[cfg(unix)]
type InprocRunOutput = (Option<i32>, Vec<u8>, Vec<u8>);

/// Runs a `miraserve run` in-process case with supervising timeout and returns raw stdout (with
/// identified tracing timestamps and known port normalized) and raw stderr.
#[cfg(unix)]
fn run_inproc_server_case(
    bin: &Path,
    cwd: &Path,
    cfg: &Path,
    port: u16,
) -> Result<InprocRunOutput, String> {
    let pid_file = cwd.join("inproc.pid");
    let status_file = cwd.join("inproc.pid.reload");
    let _ = fs::remove_file(&pid_file);
    let _ = fs::remove_file(&status_file);
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args([
            "run",
            "--no-sandbox",
            "--pid-file",
            &pid_file.to_string_lossy(),
            &cfg.to_string_lossy(),
        ])
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = ChildGuard::new(
        cmd.spawn()
            .map_err(|e| format!("spawn run '{}' failed: {e}", bin.display()))?,
    );
    let stdout_pipe = guard
        .as_mut()?
        .stdout
        .take()
        .ok_or_else(|| "missing stdout pipe".to_owned())?;
    let stderr_pipe = guard
        .as_mut()?
        .stderr
        .take()
        .ok_or_else(|| "missing stderr pipe".to_owned())?;

    let (out_reader, ready_rx) = spawn_ready_line_reader(stdout_pipe, |line| {
        line.windows(b"MiraServe listening kind=Http3Udp".len())
            .any(|w| w == b"MiraServe listening kind=Http3Udp")
    });
    let err_reader = spawn_pipe_reader(Some(stderr_pipe));

    let detach_inproc =
        |guard: &mut ChildGuard, out_reader: PipeReader, err_reader: PipeReader| -> String {
            let out_snap = out_reader.snapshot_lossy();
            let err_snap = err_reader.snapshot_lossy();
            detach_child_cleanup(
                guard.take().ok(),
                Some(out_reader.thread),
                Some(err_reader.thread),
            );
            format!("\nstdout={out_snap}\nstderr={err_snap}")
        };

    let ready_timeout = Duration::from_secs(10);
    let ready_deadline = Instant::now() + ready_timeout;
    match ready_rx.recv_timeout(ready_timeout) {
        Ok(ReadyEvent::Ready) => {
            if Instant::now() >= ready_deadline {
                let details = detach_inproc(&mut guard, out_reader, err_reader);
                return Err(format!(
                    "in-process server did not report ready within {ready_timeout:?}{details}"
                ));
            }
            match guard.as_mut().map(Child::try_wait) {
                Ok(Ok(None)) => {}
                Ok(Ok(Some(st))) => {
                    let details = detach_inproc(&mut guard, out_reader, err_reader);
                    return Err(format!(
                        "in-process server exited early ({:?}) after reporting ready{details}",
                        st.code()
                    ));
                }
                Ok(Err(err)) => {
                    let details = detach_inproc(&mut guard, out_reader, err_reader);
                    return Err(format!(
                        "in-process try_wait failed after ready event: {err}{details}"
                    ));
                }
                Err(err) => {
                    let details = detach_inproc(&mut guard, out_reader, err_reader);
                    return Err(format!("{err}{details}"));
                }
            }
        }
        Ok(ReadyEvent::Eof) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return match wait_child_handles_until(
                &mut guard,
                out_reader,
                err_reader,
                ready_deadline,
                ready_timeout,
            ) {
                Ok(o) => Err(format!(
                    "in-process server exited prematurely ({:?}) before reporting ready\nstdout={}\nstderr={}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )),
                Err(wait_err) => Err(format!(
                    "in-process server closed stdout before reporting ready: {wait_err}"
                )),
            };
        }
        Ok(ReadyEvent::ReadError(read_err)) => {
            let details = detach_inproc(&mut guard, out_reader, err_reader);
            return Err(format!(
                "in-process server stdout read failed before ready: {read_err}{details}"
            ));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let details = detach_inproc(&mut guard, out_reader, err_reader);
            return Err(format!(
                "in-process server did not report ready within {ready_timeout:?}{details}"
            ));
        }
    }

    // Wait for the server's reload status file to report ready.
    let status_timeout = Duration::from_secs(10);
    let status_deadline = Instant::now() + status_timeout;
    loop {
        match guard.as_mut().map(Child::try_wait) {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(st))) => {
                let details = detach_inproc(&mut guard, out_reader, err_reader);
                return Err(format!(
                    "in-process server exited early ({:?}) before writing ready status{details}",
                    st.code()
                ));
            }
            Ok(Err(err)) => {
                let details = detach_inproc(&mut guard, out_reader, err_reader);
                return Err(format!(
                    "in-process try_wait failed while waiting for ready status: {err}{details}"
                ));
            }
            Err(err) => {
                let details = detach_inproc(&mut guard, out_reader, err_reader);
                return Err(format!("{err}{details}"));
            }
        }
        if let Ok(raw) = fs::read_to_string(&status_file)
            && raw.lines().any(|l| l == "status=ready")
        {
            break;
        }
        let now = Instant::now();
        if now >= status_deadline {
            let details = detach_inproc(&mut guard, out_reader, err_reader);
            return Err(format!(
                "in-process server did not write ready status within {status_timeout:?}{details}"
            ));
        }
        let remaining = status_deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }

    if let Err(err) = send_sigterm(&guard) {
        let details = detach_inproc(&mut guard, out_reader, err_reader);
        return Err(format!("{err}{details}"));
    }
    let exit_timeout = Duration::from_secs(10);
    let out = wait_child_handles_until(
        &mut guard,
        out_reader,
        err_reader,
        Instant::now() + exit_timeout,
        exit_timeout,
    )?;
    let port_str = port.to_string();
    Ok((
        out.status.code(),
        normalize_tracing_bytes(&out.stdout, Some(port_str.as_bytes()), None),
        out.stderr,
    ))
}

#[cfg(not(unix))]
enum TcpProbeAttempt {
    Ready,
    Retryable(String),
    TimedOut,
}

/// Runs a single authenticated loopback TCP `ListCerts` probe with I/O timeouts capped by the
/// remaining time before `deadline`, returning `TimedOut` as soon as `deadline` expires.
#[cfg(not(unix))]
fn probe_tcp_keyd_until(
    addr: std::net::SocketAddr,
    secret: [u8; 32],
    deadline: Instant,
) -> Result<TcpProbeAttempt, String> {
    let now = Instant::now();
    if now >= deadline {
        return Ok(TcpProbeAttempt::TimedOut);
    }
    let remaining = deadline.saturating_duration_since(now);
    let (tx, rx) = std::sync::mpsc::channel();
    let probe_client =
        miraserve_tls::KeydClient::with_auth_secret(KeydEndpoint::LoopbackTcp(addr), secret)
            .with_io_timeout(remaining);
    let _probe_thread = std::thread::Builder::new()
        .name("test-tcp-keyd-probe".to_owned())
        .spawn(move || {
            let res = probe_client
                .probe_access()
                .map(|_| ())
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        })
        .map_err(|e| format!("spawn TCP keyd probe thread failed: {e}"))?;
    let wait_now = Instant::now();
    if wait_now >= deadline {
        return Ok(TcpProbeAttempt::TimedOut);
    }
    let wait_remaining = deadline.saturating_duration_since(wait_now);
    match rx.recv_timeout(wait_remaining) {
        Ok(Ok(())) => {
            if Instant::now() >= deadline {
                Ok(TcpProbeAttempt::TimedOut)
            } else {
                Ok(TcpProbeAttempt::Ready)
            }
        }
        Ok(Err(err)) => {
            if Instant::now() >= deadline {
                Ok(TcpProbeAttempt::TimedOut)
            } else {
                Ok(TcpProbeAttempt::Retryable(err))
            }
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(TcpProbeAttempt::TimedOut),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("TCP keyd probe channel disconnected before completion".to_owned())
        }
    }
}

#[cfg(not(unix))]
fn run_tcp_keyd_daemon_case(
    bin: &Path,
    cwd: &Path,
    addr: std::net::SocketAddr,
    secret: [u8; 32],
    args: &[String],
    expected_leaf_b64: Option<&str>,
    expect_tls12: bool,
) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("MIRASERVE_KEYD_AUTH_SECRET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = ChildGuard::new(
        cmd.spawn()
            .map_err(|e| format!("spawn '{}' failed: {e}", bin.display()))?,
    );
    let client =
        miraserve_tls::KeydClient::with_auth_secret(KeydEndpoint::LoopbackTcp(addr), secret);
    let ready_timeout = Duration::from_secs(10);
    let deadline = Instant::now() + ready_timeout;
    let mut last_probe_err: Option<String> = None;
    loop {
        match guard.as_mut()?.try_wait() {
            Ok(None) => {}
            Ok(Some(st)) => {
                return Err(format!("keyd TCP exited early with {:?}", st.code()));
            }
            Err(err) => {
                return Err(format!("failed to inspect keyd TCP child status: {err}"));
            }
        }
        match probe_tcp_keyd_until(addr, secret, deadline)? {
            TcpProbeAttempt::Ready => match guard.as_mut()?.try_wait() {
                Ok(None) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "keyd TCP endpoint {addr} did not become ready within {ready_timeout:?}"
                        ));
                    }
                    break;
                }
                Ok(Some(st)) => {
                    return Err(format!(
                        "keyd TCP exited with {:?} during readiness check",
                        st.code()
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "failed to inspect keyd TCP child status after probe: {err}"
                    ));
                }
            },
            TcpProbeAttempt::Retryable(err) => {
                last_probe_err = Some(err);
            }
            TcpProbeAttempt::TimedOut => {
                let detail = last_probe_err
                    .as_deref()
                    .map_or_else(String::new, |e| format!(" (last probe error: {e})"));
                return Err(format!(
                    "keyd TCP endpoint {addr} did not become ready within {ready_timeout:?}{detail}"
                ));
            }
        }
        let now = Instant::now();
        if now >= deadline {
            let detail = last_probe_err
                .as_deref()
                .map_or_else(String::new, |e| format!(" (last probe error: {e})"));
            return Err(format!(
                "keyd TCP endpoint {addr} did not become ready within {ready_timeout:?}{detail}"
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(20)));
    }

    let bundle = client
        .load_remote_certified_keys()
        .map_err(|e| format!("load_remote_certified_keys failed: {e}"))?;
    let ck = bundle
        .default_cert
        .ok_or_else(|| "missing default_cert from TCP keyd".to_owned())?;
    let leaf_der = ck
        .cert
        .first()
        .ok_or_else(|| "empty cert chain from TCP keyd".to_owned())?
        .as_ref()
        .to_vec();
    if let Some(exp_b64) = expected_leaf_b64 {
        assert_eq!(leaf_der, b64_decode(exp_b64)?);
    }
    run_in_memory_tls_handshake(
        std::sync::Arc::clone(&ck),
        leaf_der.clone(),
        &rustls::version::TLS13,
    )?;
    if expect_tls12 {
        run_in_memory_tls_handshake(ck, leaf_der, &rustls::version::TLS12)?;
    }

    let _ = guard.as_mut()?.kill();
    let _ = wait_child_with_timeout(&mut guard, Duration::from_secs(5))?;
    Ok(())
}

fn run_oneshot_cmd(
    bin: &Path,
    cwd: &Path,
    args: &[String],
    envs: &[(&str, &str)],
) -> Result<Output, String> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_oneshot_os_cmd(bin, cwd, &os_args, envs)
}

fn run_oneshot_os_cmd(
    bin: &Path,
    cwd: &Path,
    args: &[OsString],
    envs: &[(&str, &str)],
) -> Result<Output, String> {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd)
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("MIRASERVE_KEYD_AUTH_SECRET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut guard = ChildGuard::new(
        cmd.spawn()
            .map_err(|e| format!("failed to spawn '{}': {e}", bin.display()))?,
    );
    wait_child_with_timeout(&mut guard, Duration::from_secs(30))
}

fn write_kdl(path: &Path, content: &str) -> std::io::Result<()> {
    fs::write(path, content)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StrictCheckClass {
    CleanValid,
    W035Only,
}

/// Parse a `check --strict --format json` report and classify it as clean (exit 0)
/// or W035-only (exit 1).
fn classify_strict_check_json(
    case_name: &str,
    label: &str,
    out: &std::process::Output,
) -> Result<(StrictCheckClass, Value), Box<dyn std::error::Error>> {
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|err| {
        format!(
            "{case_name}: {label} JSON parse failed: {err}; status={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
    })?;
    let no_io_error = v.get("io_error").is_none();
    let valid = v.get("valid").and_then(Value::as_bool);
    let strict = v.get("strict").and_then(Value::as_bool);
    let errors_empty = v
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    let warning_codes: Option<Vec<&str>> =
        v.get("warnings").and_then(Value::as_array).and_then(|arr| {
            arr.iter()
                .map(|w| w.get("code").and_then(Value::as_str))
                .collect()
        });
    if no_io_error
        && valid == Some(true)
        && strict == Some(true)
        && errors_empty
        && warning_codes.as_deref() == Some(&[])
    {
        assert_eq!(
            out.status.code(),
            Some(0),
            "{case_name}: {label} clean strict check exited with {:?}; expected status 0; stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        return Ok((StrictCheckClass::CleanValid, v));
    }
    if no_io_error
        && valid == Some(false)
        && strict == Some(true)
        && errors_empty
        && warning_codes.as_deref() == Some(&["W035"])
    {
        assert_eq!(
            out.status.code(),
            Some(1),
            "{case_name}: {label} W035 strict check exited with {:?}; expected status 1; stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        return Ok((StrictCheckClass::W035Only, v));
    }
    Err(format!(
        "{case_name}: {label} unexpected strict JSON report (status={:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    )
    .into())
}

#[test]
fn keyd_compat_corpus() -> TestResult {
    let require_baselines = std::env::var("MIRASERVE_REQUIRE_BASELINE_018").as_deref() == Ok("1");
    let baseline_018 = read_and_identify_baseline(
        "MIRASERVE_BASELINE_018_BIN",
        BaselineKind::Release018,
        require_baselines,
    )?;
    let baseline_0bd3cbe = read_and_identify_baseline(
        "MIRASERVE_BASELINE_0BD3CBE_BIN",
        BaselineKind::Clean0bd3cbe,
        require_baselines,
    )?;
    if baseline_018.is_none() || baseline_0bd3cbe.is_none() {
        eprintln!("baseline not supplied; comparison not run");
    }
    let cand = candidate_bin();

    let tmp = TempDir::new("parity")?;
    let base = tmp.path();

    let certs_dir = base.join("certs");
    let keys_dir = base.join("keys");
    let sibling_dir = base.join("sibling");
    let links_dir = base.join("links");
    let sock_dir = base.join("sock");
    let web_dir = base.join("www");
    for d in [
        &certs_dir,
        &keys_dir,
        &sibling_dir,
        &links_dir,
        &sock_dir,
        &web_dir,
    ] {
        fs::create_dir_all(d)?;
        #[cfg(unix)]
        set_mode(d, 0o755)?;
    }
    #[cfg(unix)]
    set_mode(&keys_dir, 0o700)?;
    fs::write(web_dir.join("index.html"), "ok")?;

    let srv_cert = certs_dir.join("server.crt");
    let srv_key = keys_dir.join("server.key");
    write_pair(
        &srv_cert,
        &srv_key,
        SERVER_ECDSA_P256_CERT_DER_B64,
        SERVER_ECDSA_P256_KEY_DER_B64,
    )?;

    let rsa_cert = certs_dir.join("site-rsa.crt");
    let rsa_key = keys_dir.join("site-rsa.key");
    write_pair(
        &rsa_cert,
        &rsa_key,
        SITE_RSA_TLS12_CERT_DER_B64,
        SITE_RSA_TLS12_KEY_DER_B64,
    )?;

    let ed_cert = certs_dir.join("site-ed.crt");
    let ed_key = keys_dir.join("site-ed.key");
    write_pair(
        &ed_cert,
        &ed_key,
        SITE_ED25519_CERT_DER_B64,
        SITE_ED25519_KEY_DER_B64,
    )?;

    #[cfg(unix)]
    let (cli_cert, cli_key) = {
        let cert = certs_dir.join("cli.crt");
        let key = keys_dir.join("cli.key");
        write_pair(
            &cert,
            &key,
            CLI_ECDSA_P256_CERT_DER_B64,
            CLI_ECDSA_P256_KEY_DER_B64,
        )?;
        (cert, key)
    };

    #[cfg(unix)]
    let sock_path = sock_dir.join("keyd.sock");
    #[cfg(unix)]
    let sock_str = sock_path.to_string_lossy().into_owned();

    #[cfg(not(unix))]
    let (tcp_addr, tcp_secret_bytes, tcp_secret_file, sock_str) = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;
        drop(l);
        let secret_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let secret_file = base.join("tcp-auth.secret");
        fs::write(&secret_file, format!("{secret_hex}\n"))?;
        let parsed = miraserve_tls::parse_keyd_auth_secret(secret_hex)?;
        (addr, *parsed, secret_file, format!("tcp://{addr}"))
    };

    // Case 1: Multi-slot (server.tls + site[0] without TLS + site[1] TLS 1.2 + site[2] TLS 1.3-only)
    let cfg_multi = base.join("multi.kdl");
    write_kdl(
        &cfg_multi,
        &format!(
            r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
site "plain.example.test" {{
    root "{}"
}}
site "legacy.example.test" {{
    root "{}"
    tls {{
        cert "{}"
        key "{}"
        compat-tls-1-2 #true
    }}
}}
site "modern.example.test" {{
    root "{}"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
"#,
            kdl_escape_path(&srv_cert),
            kdl_escape_path(&srv_key),
            kdl_escape_path(&web_dir),
            kdl_escape_path(&web_dir),
            kdl_escape_path(&rsa_cert),
            kdl_escape_path(&rsa_key),
            kdl_escape_path(&web_dir),
            kdl_escape_path(&ed_cert),
            kdl_escape_path(&ed_key),
        ),
    )?;

    // Sub-case 1b: server.tls.min-version "1.2"
    let cfg_min12 = base.join("min12.kdl");
    write_kdl(
        &cfg_min12,
        &format!(
            r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        min-version "1.2"
        cert "{}"
        key "{}"
    }}
}}
site "modern.example.test" {{
    root "{}"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
"#,
            kdl_escape_path(&srv_cert),
            kdl_escape_path(&srv_key),
            kdl_escape_path(&web_dir),
            kdl_escape_path(&ed_cert),
            kdl_escape_path(&ed_key),
        ),
    )?;

    #[cfg(not(unix))]
    {
        // Run candidate compat signing checks over loopback TCP.
        for extra in [
            Vec::<String>::new(),
            vec!["--key-storage".into(), "compat".into()],
        ] {
            let mut args = vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--auth-secret-file".into(),
                tcp_secret_file.to_string_lossy().into_owned(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
            ];
            args.extend(extra.clone());
            run_tcp_keyd_daemon_case(
                &cand,
                base,
                tcp_addr,
                tcp_secret_bytes,
                &args,
                Some(SERVER_ECDSA_P256_CERT_DER_B64),
                false,
            )?;

            let mut dev_args = vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--auth-secret-file".into(),
                tcp_secret_file.to_string_lossy().into_owned(),
                "--dev-tls".into(),
            ];
            dev_args.extend(extra.clone());
            run_tcp_keyd_daemon_case(
                &cand,
                base,
                tcp_addr,
                tcp_secret_bytes,
                &dev_args,
                None,
                false,
            )?;

            let mut min12_args = vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--auth-secret-file".into(),
                tcp_secret_file.to_string_lossy().into_owned(),
                "--config".into(),
                cfg_min12.to_string_lossy().into_owned(),
            ];
            min12_args.extend(extra);
            run_tcp_keyd_daemon_case(
                &cand,
                base,
                tcp_addr,
                tcp_secret_bytes,
                &min12_args,
                Some(SERVER_ECDSA_P256_CERT_DER_B64),
                true,
            )?;
        }
    }

    #[cfg(unix)]
    {
        let euid = rustix::process::geteuid().as_raw();

        let compare_daemon = |case_name: &str,
                              cwd: &Path,
                              args: Vec<String>,
                              envs: &[(&str, &str)],
                              tls12_exp: &[(&str, bool)],
                              fixed_certs: bool|
         -> TestResult {
            let mut explicit_args = args.clone();
            explicit_args.push("--key-storage".into());
            explicit_args.push("compat".into());

            let cand_implicit =
                run_keyd_daemon_case(&cand, cwd, &sock_path, &args, envs, &[], tls12_exp)?;
            let cand_explicit =
                run_keyd_daemon_case(&cand, cwd, &sock_path, &explicit_args, envs, &[], tls12_exp)?;

            assert_eq!(
                cand_implicit.exit_code,
                Some(0),
                "{case_name} (implicit-compat): exit non-zero"
            );
            assert_eq!(
                cand_explicit.exit_code,
                Some(0),
                "{case_name} (explicit-compat): exit non-zero"
            );
            assert_eq!(
                cand_explicit.stdout_norm, cand_implicit.stdout_norm,
                "{case_name}: explicit compat stdout differs from implicit"
            );
            assert_eq!(
                cand_explicit.stderr_raw, cand_implicit.stderr_raw,
                "{case_name}: explicit compat stderr differs from implicit"
            );
            assert_eq!(
                cand_implicit.stderr_raw,
                Vec::<u8>::new(),
                "{case_name}: compat mode must emit no stderr output"
            );
            if fixed_certs {
                assert_eq!(
                    cand_explicit.list_certs_frame, cand_implicit.list_certs_frame,
                    "{case_name}: explicit compat ListCerts frame differs from implicit"
                );
            }

            for (label, maybe_bin) in [("0bd3cbe", &baseline_0bd3cbe), ("v0.1.8", &baseline_018)] {
                if let Some(base_bin) = maybe_bin {
                    let base_res = run_keyd_daemon_case(
                        base_bin,
                        cwd,
                        &sock_path,
                        &args,
                        envs,
                        &[],
                        tls12_exp,
                    )?;
                    assert_eq!(
                        cand_implicit.exit_code, base_res.exit_code,
                        "{case_name}: exit code mismatch vs {label}"
                    );
                    assert_eq!(
                        cand_implicit.stdout_norm, base_res.stdout_norm,
                        "{case_name}: stdout mismatch vs {label}"
                    );
                    assert_eq!(
                        cand_implicit.stderr_raw, base_res.stderr_raw,
                        "{case_name}: stderr mismatch vs {label}"
                    );
                    if fixed_certs {
                        assert_eq!(
                            cand_implicit.list_certs_frame, base_res.list_certs_frame,
                            "{case_name}: exact framed ListCerts bytes mismatch vs {label}"
                        );
                    } else {
                        assert_eq!(
                            cand_implicit.descriptors.len(),
                            base_res.descriptors.len(),
                            "{case_name}: descriptor count mismatch vs {label}"
                        );
                        for (c_d, b_d) in cand_implicit
                            .descriptors
                            .iter()
                            .zip(base_res.descriptors.iter())
                        {
                            assert_eq!(c_d.key_id, b_d.key_id);
                            assert_eq!(c_d.hosts, b_d.hosts);
                            assert_eq!(c_d.is_default, b_d.is_default);
                            assert_eq!(c_d.algorithm_u8, b_d.algorithm_u8);
                            assert_eq!(c_d.supported_schemes_u16, b_d.supported_schemes_u16);
                        }
                    }
                }
            }
            Ok(())
        };

        // Case 1a: multi-slot (skipped site-0, TLS 1.2 on site-1, TLS 1.3-only on server-default & site-2)
        compare_daemon(
            "case01a_multi_slot",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--config".into(),
                cfg_multi.to_string_lossy().into_owned(),
            ],
            &[],
            &[
                ("server-default", false),
                ("site-1", true),
                ("site-2", false),
            ],
            true,
        )?;

        // Case 1b: server.tls.min-version "1.2"
        compare_daemon(
            "case01b_server_min_version_12",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--config".into(),
                cfg_min12.to_string_lossy().into_owned(),
            ],
            &[],
            &[("server-default", true), ("site-0", false)],
            true,
        )?;

        // Case 1c: global --allow-tls12
        compare_daemon(
            "case01c_global_allow_tls12",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--config".into(),
                cfg_multi.to_string_lossy().into_owned(),
                "--allow-tls12".into(),
            ],
            &[],
            &[("server-default", true), ("site-1", true), ("site-2", true)],
            true,
        )?;

        // Case 2: mixed server + site + CLI --cert/--key/--hosts
        compare_daemon(
            "case02_mixed_config_and_cli",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--config".into(),
                cfg_multi.to_string_lossy().into_owned(),
                "--cert".into(),
                cli_cert.to_string_lossy().into_owned(),
                "--key".into(),
                cli_key.to_string_lossy().into_owned(),
                "--hosts".into(),
                "cli.example.test".into(),
            ],
            &[],
            &[
                ("server-default", false),
                ("site-1", true),
                ("site-2", false),
                ("cli-default", false),
            ],
            true,
        )?;

        // Case 3: symlinked key
        let key_link = links_dir.join("srv.key.link");
        std::os::unix::fs::symlink(&srv_key, &key_link)?;
        compare_daemon(
            "case03_symlinked_key",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                key_link.to_string_lossy().into_owned(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 3b: symlinked key inside a 0700 key directory
        let key_link_in_keys = keys_dir.join("srv-in-keys.link");
        std::os::unix::fs::symlink(&srv_key, &key_link_in_keys)?;
        compare_daemon(
            "case03b_symlinked_key_in_0700_dir",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                key_link_in_keys.to_string_lossy().into_owned(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 4: symlinked cert
        let cert_link = links_dir.join("srv.crt.link");
        std::os::unix::fs::symlink(&srv_cert, &cert_link)?;
        compare_daemon(
            "case04_symlinked_cert",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                cert_link.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 5: relative paths
        compare_daemon(
            "case05_relative_paths",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                "certs/server.crt".into(),
                "--key".into(),
                "keys/server.key".into(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 6: sibling cert/key dir
        let sib_cert = sibling_dir.join("pair.crt");
        let sib_key = sibling_dir.join("pair.key");
        write_pair(
            &sib_cert,
            &sib_key,
            SERVER_ECDSA_P256_CERT_DER_B64,
            SERVER_ECDSA_P256_KEY_DER_B64,
        )?;
        set_mode(&sibling_dir, 0o700)?;
        compare_daemon(
            "case06_sibling_cert_and_key",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                sib_cert.to_string_lossy().into_owned(),
                "--key".into(),
                sib_key.to_string_lossy().into_owned(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;
        set_mode(&sibling_dir, 0o755)?;

        // Case 7: 0644 key + 0755 dir + nlink == 2
        let loose_dir = base.join("loose_keys");
        fs::create_dir_all(&loose_dir)?;
        set_mode(&loose_dir, 0o755)?;
        let loose_key = loose_dir.join("loose.key");
        let loose_key_hl = loose_dir.join("loose-hardlink.key");
        fs::copy(&srv_key, &loose_key)?;
        set_mode(&loose_key, 0o644)?;
        fs::hard_link(&loose_key, &loose_key_hl)?;
        compare_daemon(
            "case07_loose_mode_and_hardlink",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                loose_key.to_string_lossy().into_owned(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 8a: --allow-peer-user
        let peer_uid_str = if euid == 0 {
            "1000".to_owned()
        } else {
            euid.to_string()
        };
        compare_daemon(
            "case08a_allow_peer_user",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
                "--allow-peer-user".into(),
                peer_uid_str.clone(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;

        // Case 8b: --allow-group-peers (both implicit and explicit `--key-storage compat`,
        // exact byte match against 0bd3cbe and exact single-line historical check against v0.1.8).
        {
            let args = vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
                "--allow-group-peers".into(),
            ];
            let mut explicit_args = args.clone();
            explicit_args.push("--key-storage".into());
            explicit_args.push("compat".into());

            let cand_imp = run_keyd_daemon_case(
                &cand,
                base,
                &sock_path,
                &args,
                &[],
                &[],
                &[("cli-default", false)],
            )?;
            let cand_exp = run_keyd_daemon_case(
                &cand,
                base,
                &sock_path,
                &explicit_args,
                &[],
                &[],
                &[("cli-default", false)],
            )?;
            assert_eq!(cand_imp.exit_code, Some(0));
            assert_eq!(cand_exp.exit_code, Some(0));
            assert_eq!(cand_exp.stdout_norm, cand_imp.stdout_norm);
            assert_eq!(cand_exp.stderr_raw, cand_imp.stderr_raw);
            assert_eq!(cand_imp.stderr_raw, Vec::<u8>::new());
            assert_eq!(cand_exp.list_certs_frame, cand_imp.list_certs_frame);

            let cand_lines: Vec<&[u8]> = cand_imp
                .stdout_norm
                .split_inclusive(|&b| b == b'\n')
                .collect();
            let expected_curr_warn =
                b"<TS>  WARN --allow-group-peers is deprecated; prefer --allow-peer-user <worker-user>\n";
            assert_eq!(
                cand_lines.first().copied(),
                Some(expected_curr_warn.as_slice()),
                "unexpected candidate group-peers warning line"
            );

            if let Some(ref b0bd) = baseline_0bd3cbe {
                let b_res = run_keyd_daemon_case(
                    b0bd,
                    base,
                    &sock_path,
                    &args,
                    &[],
                    &[],
                    &[("cli-default", false)],
                )?;
                assert_eq!(cand_imp.exit_code, b_res.exit_code);
                assert_eq!(cand_imp.stdout_norm, b_res.stdout_norm);
                assert_eq!(cand_imp.stderr_raw, b_res.stderr_raw);
                assert_eq!(cand_imp.list_certs_frame, b_res.list_certs_frame);
            }
            if let Some(ref b018) = baseline_018 {
                let b_res = run_keyd_daemon_case(
                    b018,
                    base,
                    &sock_path,
                    &args,
                    &[],
                    &[],
                    &[("cli-default", false)],
                )?;
                assert_eq!(cand_imp.exit_code, b_res.exit_code);
                assert_eq!(cand_imp.stderr_raw, b_res.stderr_raw);
                assert_eq!(cand_imp.list_certs_frame, b_res.list_certs_frame);
                let b_lines: Vec<&[u8]> =
                    b_res.stdout_norm.split_inclusive(|&b| b == b'\n').collect();
                assert_eq!(cand_lines.len(), b_lines.len());
                let b_warn = b_lines
                    .first()
                    .and_then(|l| l.strip_prefix(b"<TS> "))
                    .ok_or("missing timestamped warning line in v0.1.8 group-peers output")?;
                assert_eq!(b_warn.len(), V018_GROUP_WARN_LEN);
                assert_eq!(sha256_hex(b_warn)?, V018_GROUP_WARN_SHA256);
                assert_eq!(
                    cand_lines.get(1..),
                    b_lines.get(1..),
                    "case08b: non-warning stdout lines must match v0.1.8 byte-for-byte"
                );
            }
        }

        // Case 9: --dev-tls only
        compare_daemon(
            "case09_dev_tls_only",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--dev-tls".into(),
                "--allow-peer-user".into(),
                peer_uid_str,
            ],
            &[],
            &[("dev-default", false)],
            false,
        )?;

        // Case 10a: slot under RUST_LOG=error
        compare_daemon(
            "case10a_rust_log_error",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
            ],
            &[("RUST_LOG", "error")],
            &[("cli-default", false)],
            true,
        )?;

        // Compare compat output with the WARN filter suppressed.
        compare_daemon(
            "case10b_log_level_error",
            base,
            vec![
                "keyd".into(),
                "--socket".into(),
                sock_str.clone(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                loose_key.to_string_lossy().into_owned(),
                "--log-level".into(),
                "error".into(),
            ],
            &[],
            &[("cli-default", false)],
            true,
        )?;
    }

    // One-shot failure and CLI parity helper (cases 11-17).
    // For keyd cases (`explicit_compat = true`), compares BOTH omitted `--key-storage` AND
    // explicit `--key-storage compat`. Host-dependent exit codes pass `expected_code = None`
    // and compare directly against the baselines on the same host.
    let compare_oneshot = |case_name: &str,
                           args: Vec<String>,
                           envs: &[(&str, &str)],
                           expected_code: Option<i32>,
                           norm_stdout: bool,
                           explicit_compat: bool|
     -> TestResult {
        let cand_out = run_oneshot_cmd(&cand, base, &args, envs)?;
        let cand_stdout_cmp = if norm_stdout {
            normalize_tracing_bytes(&cand_out.stdout, None, None)
        } else {
            cand_out.stdout.clone()
        };

        if explicit_compat {
            let mut exp_args = args.clone();
            exp_args.push("--key-storage".into());
            exp_args.push("compat".into());
            let exp_out = run_oneshot_cmd(&cand, base, &exp_args, envs)?;
            let exp_stdout_cmp = if norm_stdout {
                normalize_tracing_bytes(&exp_out.stdout, None, None)
            } else {
                exp_out.stdout
            };
            assert_eq!(
                exp_out.status, cand_out.status,
                "{case_name}: explicit compat exit status differs from implicit"
            );
            assert_eq!(
                exp_stdout_cmp, cand_stdout_cmp,
                "{case_name}: explicit compat stdout differs from implicit"
            );
            assert_eq!(
                exp_out.stderr, cand_out.stderr,
                "{case_name}: explicit compat stderr differs from implicit"
            );
        }

        let mut baseline_seen = false;
        for (label, maybe_bin) in [("0bd3cbe", &baseline_0bd3cbe), ("v0.1.8", &baseline_018)] {
            if let Some(base_bin) = maybe_bin {
                baseline_seen = true;
                let base_out = run_oneshot_cmd(base_bin, base, &args, envs)?;
                assert_eq!(
                    cand_out.status, base_out.status,
                    "{case_name}: exit status mismatch vs {label}"
                );
                let base_stdout_cmp = if norm_stdout {
                    normalize_tracing_bytes(&base_out.stdout, None, None)
                } else {
                    base_out.stdout.clone()
                };
                assert_eq!(
                    cand_stdout_cmp,
                    base_stdout_cmp,
                    "{case_name}: stdout bytes mismatch vs {label}\n--- BASE ---\n{}\n--- CAND ---\n{}",
                    String::from_utf8_lossy(&base_stdout_cmp),
                    String::from_utf8_lossy(&cand_stdout_cmp),
                );
                assert_eq!(
                    cand_out.stderr,
                    base_out.stderr,
                    "{case_name}: stderr bytes mismatch vs {label}\n--- BASE ---\n{}\n--- CAND ---\n{}",
                    String::from_utf8_lossy(&base_out.stderr),
                    String::from_utf8_lossy(&cand_out.stderr),
                );
                if let Some(exp) = expected_code
                    && base_out.status.code() == Some(exp)
                {
                    assert_eq!(cand_out.status.code(), Some(exp));
                }
            }
        }
        if !baseline_seen {
            if expected_code.is_none() {
                // Classify the strict filesystem check from JSON diagnostics.
                let is_json = args.windows(2).any(|w| {
                    w.first().map(String::as_str) == Some("--format")
                        && w.get(1).map(String::as_str) == Some("json")
                });
                let (class, json_val) = if is_json {
                    classify_strict_check_json(case_name, "candidate", &cand_out)?
                } else {
                    let (first, rest) = args
                        .split_first()
                        .ok_or("missing subcommand in strict check case")?;
                    let mut json_args = Vec::with_capacity(args.len() + 2);
                    json_args.push(first.clone());
                    json_args.push("--format".into());
                    json_args.push("json".into());
                    json_args.extend_from_slice(rest);
                    let probe_out = run_oneshot_cmd(&cand, base, &json_args, envs)?;
                    classify_strict_check_json(case_name, "JSON probe", &probe_out)?
                };
                match class {
                    StrictCheckClass::CleanValid => {
                        if !is_json {
                            assert_eq!(
                                cand_out.status.code(),
                                Some(0),
                                "{case_name}: candidate exit mismatch; stdout={} stderr={}",
                                String::from_utf8_lossy(&cand_out.stdout),
                                String::from_utf8_lossy(&cand_out.stderr),
                            );
                            assert_eq!(cand_out.stderr, [] as [u8; 0]);
                        }
                    }
                    StrictCheckClass::W035Only => {
                        if !is_json {
                            assert_eq!(
                                cand_out.status.code(),
                                Some(1),
                                "{case_name}: W035 strict check exited with {:?}; expected status 1; stdout={} stderr={}",
                                cand_out.status.code(),
                                String::from_utf8_lossy(&cand_out.stdout),
                                String::from_utf8_lossy(&cand_out.stderr),
                            );
                            let source = json_val
                                .get("source")
                                .and_then(Value::as_str)
                                .ok_or("missing source in W035 JSON report")?;
                            let w035 = json_val
                                .get("warnings")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .ok_or("missing W035 warning in JSON report")?;
                            let msg = w035
                                .get("message")
                                .and_then(Value::as_str)
                                .ok_or("missing W035 message in JSON report")?;
                            assert!(
                                msg.starts_with("Linux Landlock "),
                                "{case_name}: unexpected W035 message prefix: {msg}"
                            );
                            let help = w035.get("help").and_then(Value::as_str);
                            let mut expected_stderr = format!("warning[W035]: {msg}\n");
                            if let Some(h) = help {
                                use std::fmt::Write as _;
                                let _ = writeln!(expected_stderr, "  help: {h}");
                            }
                            {
                                use std::fmt::Write as _;
                                let _ = writeln!(
                                    expected_stderr,
                                    "error: configuration '{source}' failed --strict check due to 1 security warning(s) not covered by --allow-warning"
                                );
                            }
                            assert_eq!(
                                cand_out.stdout,
                                [] as [u8; 0],
                                "{case_name}: W035 text strict check produced unexpected stdout: {}",
                                String::from_utf8_lossy(&cand_out.stdout),
                            );
                            assert_eq!(
                                cand_out.stderr,
                                expected_stderr.as_bytes(),
                                "{case_name}: W035 text strict check stderr differed from structured diagnostic\n--- EXPECTED ---\n{expected_stderr}--- ACTUAL ---\n{}",
                                String::from_utf8_lossy(&cand_out.stderr),
                            );
                        }
                    }
                }
            } else if let Some(exp) = expected_code {
                assert_eq!(
                    cand_out.status.code(),
                    Some(exp),
                    "{case_name}: candidate exit mismatch; stdout={} stderr={}",
                    String::from_utf8_lossy(&cand_out.stdout),
                    String::from_utf8_lossy(&cand_out.stderr),
                );
            }
        }
        Ok(())
    };

    #[cfg(unix)]
    let auth_args: Vec<String> = Vec::new();
    #[cfg(not(unix))]
    let auth_args: Vec<String> = vec![
        "--auth-secret-file".into(),
        tcp_secret_file.to_string_lossy().into_owned(),
    ];

    let keyd_with_ep = |extra: &[String]| -> Vec<String> {
        let mut a = vec!["keyd".into(), "--socket".into(), sock_str.clone()];
        a.extend_from_slice(&auth_args);
        a.extend_from_slice(extra);
        a
    };

    // Case 11: missing key file
    compare_oneshot(
        "case11_missing_key",
        keyd_with_ep(&[
            "--cert".into(),
            srv_cert.to_string_lossy().into_owned(),
            "--key".into(),
            keys_dir.join("absent.key").to_string_lossy().into_owned(),
        ]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 12: mismatched cert/key
    compare_oneshot(
        "case12_mismatched_cert_key",
        keyd_with_ep(&[
            "--cert".into(),
            srv_cert.to_string_lossy().into_owned(),
            "--key".into(),
            ed_key.to_string_lossy().into_owned(),
        ]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 13: partial CLI --cert only
    compare_oneshot(
        "case13_partial_cert_only",
        keyd_with_ep(&["--cert".into(), srv_cert.to_string_lossy().into_owned()]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 14: empty store
    compare_oneshot(
        "case14_empty_store",
        keyd_with_ep(&[]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 15a: bad socket
    compare_oneshot(
        "case15a_bad_socket",
        vec![
            "keyd".into(),
            "--socket".into(),
            "tcp://192.0.2.1:9444".into(),
            "--dev-tls".into(),
        ],
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 15b: missing TCP auth secret
    compare_oneshot(
        "case15b_missing_tcp_secret",
        vec![
            "keyd".into(),
            "--socket".into(),
            "tcp://127.0.0.1:19444".into(),
            "--dev-tls".into(),
        ],
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 15c: bad --auth-secret-file
    let bad_secret = base.join("bad.secret");
    fs::write(&bad_secret, "not-a-valid-secret\n")?;
    compare_oneshot(
        "case15c_bad_auth_secret_file",
        vec![
            "keyd".into(),
            "--socket".into(),
            sock_str.clone(),
            "--auth-secret-file".into(),
            bad_secret.to_string_lossy().into_owned(),
            "--dev-tls".into(),
        ],
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 15d: simultaneous bad --config + invalid --allow-peer-user (config error wins first)
    let bad_cfg = base.join("bad.kdl");
    fs::write(&bad_cfg, "not valid {{{ kdl")?;
    compare_oneshot(
        "case15d_bad_config_beats_bad_peer_user",
        keyd_with_ep(&[
            "--config".into(),
            bad_cfg.to_string_lossy().into_owned(),
            "--allow-peer-user".into(),
            "root".into(),
        ]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 15e: invalid --allow-peer-user
    compare_oneshot(
        "case15e_invalid_peer_user",
        keyd_with_ep(&[
            "--dev-tls".into(),
            "--allow-peer-user".into(),
            "root".into(),
        ]),
        &[],
        Some(1),
        false,
        true,
    )?;

    // Case 16: non-socket bind failure (regular file already exists at socket path)
    #[cfg(unix)]
    {
        let regular_at_sock = sock_dir.join("not-a-socket");
        fs::write(&regular_at_sock, "occupied")?;
        compare_oneshot(
            "case16_non_socket_bind_failure",
            vec![
                "keyd".into(),
                "--socket".into(),
                regular_at_sock.to_string_lossy().into_owned(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
                "--key".into(),
                srv_key.to_string_lossy().into_owned(),
            ],
            &[],
            Some(1),
            true,
            true,
        )?;
    }

    // Case 17: check, check --fs, --strict, JSON, --quiet, --allow-warning, version, service generate
    let cfg_check_warn = base.join("check-warn.kdl");
    write_kdl(
        &cfg_check_warn,
        &format!(
            r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        min-version "1.2"
        cert "{}"
        key "{}"
    }}
}}
site "example.test" {{
    root "{}"
}}
"#,
            kdl_escape_path(&srv_cert),
            kdl_escape_path(&srv_key),
            kdl_escape_path(&web_dir),
        ),
    )?;

    let cfg_check_clean = base.join("check-clean.kdl");
    write_kdl(
        &cfg_check_clean,
        &format!(
            r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
site "example.test" {{
    root "{}"
}}
"#,
            kdl_escape_path(&srv_cert),
            kdl_escape_path(&srv_key),
            kdl_escape_path(&web_dir),
        ),
    )?;

    compare_oneshot(
        "case17a_check_plain",
        vec![
            "check".into(),
            cfg_check_clean.to_string_lossy().into_owned(),
        ],
        &[],
        Some(0),
        false,
        false,
    )?;
    // Compare the strict filesystem check with the supplied references on this host.
    compare_oneshot(
        "case17b_check_fs_strict_json",
        vec![
            "check".into(),
            "--fs".into(),
            "--strict".into(),
            "--format".into(),
            "json".into(),
            cfg_check_clean.to_string_lossy().into_owned(),
        ],
        &[],
        None,
        false,
        false,
    )?;
    compare_oneshot(
        "case17c_check_quiet",
        vec![
            "check".into(),
            "--quiet".into(),
            cfg_check_clean.to_string_lossy().into_owned(),
        ],
        &[],
        Some(0),
        false,
        false,
    )?;
    compare_oneshot(
        "case17d_check_strict_disallowed_warning",
        vec![
            "check".into(),
            "--strict".into(),
            cfg_check_warn.to_string_lossy().into_owned(),
        ],
        &[],
        Some(1),
        false,
        false,
    )?;
    compare_oneshot(
        "case17e_check_strict_allow_warning_w002",
        vec![
            "check".into(),
            "--strict".into(),
            "--allow-warning".into(),
            "W002".into(),
            cfg_check_warn.to_string_lossy().into_owned(),
        ],
        &[],
        Some(0),
        false,
        false,
    )?;
    // Case 17f: `version` output matches each 0.1.8 baseline byte-for-byte apart from the
    // first-line package version.
    {
        const BASELINE_VERSION_LINE: &[u8] = b"miraserve 0.1.8";
        let version_args = vec!["version".into()];
        let cand_ver = run_oneshot_cmd(&cand, base, &version_args, &[])?;
        assert_eq!(
            cand_ver.status.code(),
            Some(0),
            "case17f_version: candidate exit mismatch; stdout={} stderr={}",
            String::from_utf8_lossy(&cand_ver.stdout),
            String::from_utf8_lossy(&cand_ver.stderr),
        );
        let candidate_version_line = format!("miraserve {}", env!("CARGO_PKG_VERSION"));
        for (label, maybe_bin) in [("0bd3cbe", &baseline_0bd3cbe), ("v0.1.8", &baseline_018)] {
            if let Some(base_bin) = maybe_bin {
                let base_ver = run_oneshot_cmd(base_bin, base, &version_args, &[])?;
                assert_eq!(
                    cand_ver.status, base_ver.status,
                    "case17f_version: exit status mismatch vs {label}"
                );
                let (base_first_line, base_rest) =
                    match base_ver.stdout.iter().position(|&b| b == b'\n') {
                        Some(nl) => {
                            let head = base_ver.stdout.get(..nl).unwrap_or(&[]);
                            let stripped = head.strip_suffix(b"\r").unwrap_or(head);
                            (
                                stripped,
                                base_ver.stdout.get(stripped.len()..).unwrap_or(&[]),
                            )
                        }
                        None => (base_ver.stdout.as_slice(), [].as_slice()),
                    };
                assert_eq!(
                    base_first_line,
                    BASELINE_VERSION_LINE,
                    "case17f_version: baseline {label} first line must be exactly 'miraserve 0.1.8', got {:?}",
                    String::from_utf8_lossy(base_first_line),
                );
                let mut expected_stdout =
                    Vec::with_capacity(candidate_version_line.len() + base_rest.len());
                expected_stdout.extend_from_slice(candidate_version_line.as_bytes());
                expected_stdout.extend_from_slice(base_rest);
                assert_eq!(
                    cand_ver.stdout,
                    expected_stdout,
                    "case17f_version: stdout bytes mismatch vs {label}\n--- EXPECTED ---\n{}\n--- CAND ---\n{}",
                    String::from_utf8_lossy(&expected_stdout),
                    String::from_utf8_lossy(&cand_ver.stdout),
                );
                assert_eq!(
                    cand_ver.stderr,
                    base_ver.stderr,
                    "case17f_version: stderr bytes mismatch vs {label}\n--- BASE ---\n{}\n--- CAND ---\n{}",
                    String::from_utf8_lossy(&base_ver.stderr),
                    String::from_utf8_lossy(&cand_ver.stderr),
                );
            }
        }
    }

    // Compare generated systemd-keyd output with the supplied references.
    {
        let svc_args = vec![
            "service".into(),
            "generate".into(),
            "--target".into(),
            "systemd-keyd".into(),
        ];
        let cand_svc = run_oneshot_cmd(&cand, base, &svc_args, &[])?;
        assert_eq!(cand_svc.status.code(), Some(0));
        if let Some(ref b0bd) = baseline_0bd3cbe {
            let b_svc = run_oneshot_cmd(b0bd, base, &svc_args, &[])?;
            assert_eq!(cand_svc.status, b_svc.status);
            assert_eq!(cand_svc.stdout, b_svc.stdout);
            assert_eq!(cand_svc.stderr, b_svc.stderr);
        }
        if let Some(ref b018) = baseline_018 {
            let b_svc = run_oneshot_cmd(b018, base, &svc_args, &[])?;
            assert_eq!(cand_svc.status, b_svc.status);
            assert_eq!(cand_svc.stderr, b_svc.stderr);
            let cand_lines: Vec<&[u8]> = cand_svc.stdout.split_inclusive(|&b| b == b'\n').collect();
            let b_lines: Vec<&[u8]> = b_svc.stdout.split_inclusive(|&b| b == b'\n').collect();
            assert_eq!(cand_lines.len(), V018_SYSTEMD_KEYD_LINE_COUNT);
            assert_eq!(b_lines.len(), V018_SYSTEMD_KEYD_LINE_COUNT);
            for idx in 0..V018_SYSTEMD_KEYD_LINE_COUNT {
                let c_ln = cand_lines
                    .get(idx)
                    .copied()
                    .ok_or("missing candidate systemd-keyd line")?;
                let b_ln = b_lines
                    .get(idx)
                    .copied()
                    .ok_or("missing baseline systemd-keyd line")?;
                if let Some(&(_, exp_018_len, exp_018_sha, exp_curr)) = V018_SYSTEMD_KEYD_DIFFS
                    .iter()
                    .find(|&&(i, _, _, _)| i == idx)
                {
                    assert_eq!(
                        c_ln, exp_curr,
                        "systemd-keyd line {idx} differed from expected current literal"
                    );
                    assert_eq!(
                        b_ln.len(),
                        exp_018_len,
                        "systemd-keyd v0.1.8 line {idx} length differed"
                    );
                    assert_eq!(
                        sha256_hex(b_ln)?,
                        exp_018_sha,
                        "systemd-keyd v0.1.8 line {idx} digest differed"
                    );
                } else {
                    assert_eq!(
                        c_ln, b_ln,
                        "systemd-keyd line {idx} bytes differed from v0.1.8"
                    );
                }
            }
        }
    }

    // Case 17h: on non-Linux, check --fs --trusted-paths raw JSON comparison.
    #[cfg(not(target_os = "linux"))]
    {
        const CURRENT_TP_NOTE: &[u8] = b"Run `--fs --trusted-paths` on Linux.";
        const NOTES_PREFIX: &[u8] = b"  \"notes\": [\n    \"";
        const NOTES_SUFFIX: &[u8] = b"\"\n  ]";

        let tp_args = vec![
            "check".into(),
            "--fs".into(),
            "--trusted-paths".into(),
            "--format".into(),
            "json".into(),
            cfg_multi.to_string_lossy().into_owned(),
        ];
        let cand_tp = run_oneshot_cmd(&cand, base, &tp_args, &[])?;
        assert_eq!(cand_tp.status.code(), Some(0));
        let expected_cand_notes = [NOTES_PREFIX, CURRENT_TP_NOTE, NOTES_SUFFIX].concat();
        assert!(
            cand_tp
                .stdout
                .windows(expected_cand_notes.len())
                .any(|w| w == expected_cand_notes.as_slice()),
            "unexpected candidate non-Linux trusted-paths JSON notes: {}",
            String::from_utf8_lossy(&cand_tp.stdout)
        );
        if let Some(ref b0bd) = baseline_0bd3cbe {
            let b_tp = run_oneshot_cmd(b0bd, base, &tp_args, &[])?;
            assert_eq!(cand_tp.status, b_tp.status);
            assert_eq!(cand_tp.stdout, b_tp.stdout);
            assert_eq!(cand_tp.stderr, b_tp.stderr);
        }
        if let Some(ref b018) = baseline_018 {
            let b_tp = run_oneshot_cmd(b018, base, &tp_args, &[])?;
            assert_eq!(cand_tp.status, b_tp.status);
            assert_eq!(cand_tp.stderr, b_tp.stderr);
            let matches: Vec<usize> = b_tp
                .stdout
                .windows(NOTES_PREFIX.len())
                .enumerate()
                .filter_map(|(i, w)| (w == NOTES_PREFIX).then_some(i))
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "expected exactly one notes block in v0.1.8 trusted-paths JSON"
            );
            let note_start = matches
                .first()
                .copied()
                .ok_or("missing notes prefix in v0.1.8 trusted-paths JSON")?
                + NOTES_PREFIX.len();
            let note_end = note_start + V018_TRUSTED_PATHS_NOTE_LEN;
            let b_note = b_tp
                .stdout
                .get(note_start..note_end)
                .ok_or("short note slice in v0.1.8 trusted-paths JSON")?;
            assert_eq!(
                sha256_hex(b_note)?,
                V018_TRUSTED_PATHS_NOTE_SHA256,
                "v0.1.8 trusted-paths note digest mismatch"
            );
            assert_eq!(
                b_tp.stdout.get(note_end..note_end + NOTES_SUFFIX.len()),
                Some(NOTES_SUFFIX),
                "unexpected trailing bytes after v0.1.8 trusted-paths note"
            );
            let mut b_substituted = Vec::with_capacity(b_tp.stdout.len());
            b_substituted.extend_from_slice(
                b_tp.stdout
                    .get(..note_start)
                    .ok_or("invalid prefix slice")?,
            );
            b_substituted.extend_from_slice(CURRENT_TP_NOTE);
            b_substituted
                .extend_from_slice(b_tp.stdout.get(note_end..).ok_or("invalid suffix slice")?);
            assert_eq!(
                cand_tp.stdout,
                b_substituted,
                "case17h: raw JSON bytes must match v0.1.8 after substituting the identified note\n--- BASE ---\n{}\n--- CAND ---\n{}",
                String::from_utf8_lossy(&b_substituted),
                String::from_utf8_lossy(&cand_tp.stdout),
            );
        }
    }

    // Case 18: in-process miraserve run with sibling cert/key layout compared against baselines.
    #[cfg(unix)]
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let sib_cert = sibling_dir.join("pair.crt");
        let sib_key = sibling_dir.join("pair.key");
        let cfg_inproc = base.join("inproc-sibling.kdl");
        write_kdl(
            &cfg_inproc,
            &format!(
                r#"server {{
    listen "127.0.0.1:{port}"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
site "panel.example.test" {{
    root "{}"
}}
"#,
                kdl_escape_path(&sib_cert),
                kdl_escape_path(&sib_key),
                kdl_escape_path(&web_dir),
            ),
        )?;
        compare_oneshot(
            "case18a_inproc_sibling_check_fs",
            vec![
                "check".into(),
                "--fs".into(),
                "--strict".into(),
                cfg_inproc.to_string_lossy().into_owned(),
            ],
            &[],
            None,
            false,
            false,
        )?;
        let (cand_rc, cand_out, cand_err) = run_inproc_server_case(&cand, base, &cfg_inproc, port)?;
        assert_eq!(cand_rc, Some(0));
        assert_eq!(cand_err, Vec::<u8>::new());
        for (label, maybe_bin) in [("0bd3cbe", &baseline_0bd3cbe), ("v0.1.8", &baseline_018)] {
            if let Some(base_bin) = maybe_bin {
                let (b_rc, b_out, b_err) =
                    run_inproc_server_case(base_bin, base, &cfg_inproc, port)?;
                assert_eq!(
                    cand_rc, b_rc,
                    "case18b_inproc_run: exit mismatch vs {label}"
                );
                assert_eq!(
                    cand_out, b_out,
                    "case18b_inproc_run: stdout mismatch vs {label}"
                );
                assert_eq!(
                    cand_err, b_err,
                    "case18b_inproc_run: stderr mismatch vs {label}"
                );
            }
        }
    }

    Ok(())
}

#[test]
fn keyd_packaged_unit_settings_and_version_features() -> TestResult {
    let unit_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/systemd/miraserve-keyd.service");
    let unit = fs::read_to_string(&unit_path)?;
    assert!(unit.contains("RestrictSUIDSGID=yes"));
    assert!(!unit.contains("--key-storage enforce"));
    assert!(!unit.contains("--check-storage"));
    assert!(!unit.contains("ExecReload="));
    assert!(!unit.contains("LimitNOFILE="));

    let out = run_oneshot_cmd(
        &candidate_bin(),
        Path::new("."),
        &["version".to_owned()],
        &[],
    )?;
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout)?;
    let features = stdout
        .lines()
        .find(|l| l.starts_with("features:"))
        .ok_or("missing features line")?;
    assert_eq!(
        features,
        "features: precompressed, header-rule-status, service-allow-openat2, writable-set, try-files-extensionless, deny-list, log-redirects, security-log, security-mode, allow-list, server-rate-limit, rate-limit-deny-field"
    );
    let _ = KeydEndpoint::parse("tcp://127.0.0.1:9444")?;
    Ok(())
}

#[test]
fn keyd_key_storage_invalid_multiline_value_exits_two() -> TestResult {
    let out = run_oneshot_cmd(
        &candidate_bin(),
        Path::new("."),
        &[
            "keyd".into(),
            "--key-storage".into(),
            "bad\nsecond_line".into(),
        ],
        &[],
    )?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        stderr
            .lines()
            .all(|line| line.trim() != "second_line" && !line.starts_with("second_line")),
        "unexpected stderr line: {stderr:?}"
    );
    assert!(
        stderr.contains("bad\\nsecond_line"),
        "expected escaped value in stderr: {stderr:?}"
    );
    assert!(
        stderr.contains("compat") && stderr.contains("enforce"),
        "expected accepted values in stderr: {stderr:?}"
    );
    Ok(())
}

#[test]
fn keyd_log_format_invalid_multiline_value_exits_two() -> TestResult {
    let out = run_oneshot_cmd(
        &candidate_bin(),
        Path::new("."),
        &[
            "keyd".into(),
            "--log-format".into(),
            "bad\nsecond_line".into(),
        ],
        &[],
    )?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        stderr
            .lines()
            .all(|line| line.trim() != "second_line" && !line.starts_with("second_line")),
        "unexpected stderr line: {stderr:?}"
    );
    assert!(
        stderr.contains("bad\\nsecond_line"),
        "expected escaped value in stderr: {stderr:?}"
    );
    assert!(
        stderr.contains("text") && stderr.contains("json"),
        "expected accepted values in stderr: {stderr:?}"
    );
    Ok(())
}

#[test]
fn keyd_check_storage_format_invalid_multiline_value_exits_two() -> TestResult {
    let out = run_oneshot_cmd(
        &candidate_bin(),
        Path::new("."),
        &[
            "keyd".into(),
            "--check-storage".into(),
            "--format".into(),
            "bad\nsecond_line".into(),
        ],
        &[],
    )?;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(out.stdout, [] as [u8; 0]);
    let stderr = String::from_utf8(out.stderr)?;
    assert!(
        stderr
            .lines()
            .all(|line| line.trim() != "second_line" && !line.starts_with("second_line")),
        "unexpected stderr line: {stderr:?}"
    );
    assert!(
        stderr.contains("bad\\nsecond_line"),
        "expected escaped value in stderr: {stderr:?}"
    );
    assert!(
        stderr.contains("text") && stderr.contains("json"),
        "expected accepted values in stderr: {stderr:?}"
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn keyd_enforce_startup_refusals_and_log_format() -> TestResult {
    let tmp = TempDir::new("enforce-refuse")?;
    let base = tmp.path();
    let certs = base.join("certs");
    let keys = base.join("keys");
    let sock_dir = base.join("sock");
    let web_dir = base.join("www");
    for d in [&certs, &keys, &sock_dir, &web_dir] {
        fs::create_dir_all(d)?;
        set_mode(d, 0o755)?;
    }
    set_mode(&keys, 0o700)?;
    fs::write(web_dir.join("index.html"), "ok")?;

    let cert = certs.join("srv.crt");
    let key = keys.join("srv.key");
    write_pair(
        &cert,
        &key,
        SERVER_ECDSA_P256_CERT_DER_B64,
        SERVER_ECDSA_P256_KEY_DER_B64,
    )?;

    let sock = sock_dir.join("never-bound.sock");
    let euid = rustix::process::geteuid().as_raw();

    // Check both option names and the log-format description.
    let help_out = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &["keyd".into(), "--help".into()],
        &[],
    )?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_str = String::from_utf8(help_out.stdout)?;
    let help_flat = help_str.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(help_flat.contains("--key-storage"));
    assert!(help_flat.contains("--log-format"));
    assert!(help_flat.contains("Format for enforce-mode key-storage records (text or json)."));

    if euid == 0 {
        let out_dev = run_oneshot_cmd(
            &candidate_bin(),
            base,
            &[
                "keyd".into(),
                "--key-storage".into(),
                "enforce".into(),
                "--socket".into(),
                "tcp://192.0.2.1:9444".into(),
                "--dev-tls".into(),
            ],
            &[],
        )?;
        assert_eq!(out_dev.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&out_dev.stderr).contains("(reason=running_as_root)"),
            "expected running_as_root before endpoint error: {}",
            String::from_utf8_lossy(&out_dev.stderr)
        );
        let out_json = run_oneshot_cmd(
            &candidate_bin(),
            base,
            &[
                "keyd".into(),
                "--key-storage".into(),
                "enforce".into(),
                "--log-format".into(),
                "json".into(),
                "--socket".into(),
                sock.to_string_lossy().into_owned(),
                "--cert".into(),
                cert.to_string_lossy().into_owned(),
                "--key".into(),
                key.to_string_lossy().into_owned(),
            ],
            &[],
        )?;
        assert_eq!(out_json.status.code(), Some(1));
        let line = String::from_utf8(out_json.stderr)?;
        let v: Value = serde_json::from_str(line.trim())?;
        assert_eq!(
            v.get("event").and_then(Value::as_str),
            Some("key_storage_refused")
        );
        assert_eq!(
            v.get("reason").and_then(Value::as_str),
            Some("running_as_root")
        );
        assert!(v.get("slot").is_some_and(Value::is_null));
        assert!(!sock.exists());
        eprintln!(
            "not run on this host: running as root (euid 0); non-root enforce refusal cases skipped"
        );
        return Ok(());
    }

    // Check equal-UID refusal on Linux and macOS.
    let out_eq = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
            "--allow-peer-user".into(),
            euid.to_string(),
        ],
        &[],
    )?;
    assert_eq!(out_eq.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out_eq.stderr)?,
        "error: keyd enforce failed (reason=worker_uid_equals_keyd_uid): Run miraserve keyd under a Unix UID distinct from the configured worker UID (docs/DEPLOYMENT.md section 2.3).\n"
    );
    assert!(!sock.exists());

    // Equal server.sandbox.user refuses on loopback TCP.
    let secret_file = base.join("keyd.secret");
    fs::write(
        &secret_file,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )?;
    let cfg_eq = base.join("eq-sandbox.kdl");
    write_kdl(
        &cfg_eq,
        &format!(
            r#"server {{
    listen "127.0.0.1:8443"
    sandbox {{
        user "{euid}"
    }}
    tls {{
        cert "{}"
        key "{}"
    }}
}}
site "example.test" {{
    root "{}"
}}
"#,
            kdl_escape_path(&cert),
            kdl_escape_path(&key),
            kdl_escape_path(&web_dir),
        ),
    )?;
    let out_tcp_eq = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--log-format".into(),
            "json".into(),
            "--socket".into(),
            "tcp://127.0.0.1:19449".into(),
            "--auth-secret-file".into(),
            secret_file.to_string_lossy().into_owned(),
            "--config".into(),
            cfg_eq.to_string_lossy().into_owned(),
        ],
        &[],
    )?;
    assert_eq!(out_tcp_eq.status.code(), Some(1));
    let jv: Value = serde_json::from_str(String::from_utf8(out_tcp_eq.stderr)?.trim())?;
    assert_eq!(
        jv.get("event").and_then(Value::as_str),
        Some("key_storage_refused")
    );
    assert_eq!(
        jv.get("reason").and_then(Value::as_str),
        Some("worker_uid_equals_keyd_uid")
    );

    // Invalid --allow-peer-user -> allow_peer_user_invalid
    let out_bad_peer = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--dev-tls".into(),
            "--allow-peer-user".into(),
            "0".into(),
        ],
        &[],
    )?;
    assert_eq!(out_bad_peer.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out_bad_peer.stderr)?,
        "error: keyd enforce failed (reason=allow_peer_user_invalid): Pass a resolvable non-root Unix username or numeric UID to --allow-peer-user.\n"
    );

    // Multiline socket names in new enforce error and ready logs must be control-char sanitized.
    let occupied_nl = sock_dir.join("bind\nfail.sock");
    fs::write(&occupied_nl, "occupied")?;
    let out_nl_err = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--socket".into(),
            occupied_nl.to_string_lossy().into_owned(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    assert_eq!(out_nl_err.status.code(), Some(1));
    let nl_err_stderr = String::from_utf8(out_nl_err.stderr)?;
    assert_eq!(
        nl_err_stderr.lines().count(),
        1,
        "enforce bind error must stay on one physical line: {nl_err_stderr:?}"
    );
    assert!(nl_err_stderr.contains("\\nfail.sock"));
    let nl_err_stdout = String::from_utf8(out_nl_err.stdout)?;
    assert!(
        nl_err_stdout.lines().all(|l| !l.starts_with("fail.sock")),
        "enforce error log must escape interior newline: {nl_err_stdout:?}"
    );

    let ready_nl = sock_dir.join("ready\nline.sock");
    let nl_ready_res = run_keyd_daemon_case(
        &candidate_bin(),
        base,
        &ready_nl,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--socket".into(),
            ready_nl.to_string_lossy().into_owned(),
            "--dev-tls".into(),
        ],
        &[],
        &[],
        &[("dev-default", false)],
    )?;
    assert_eq!(nl_ready_res.exit_code, Some(0));
    let ready_out_str = String::from_utf8(nl_ready_res.stdout_norm)?;
    let stdout_lines: Vec<&str> = ready_out_str.lines().collect();
    assert!(
        stdout_lines.len() >= 4,
        "enforce multiline-socket run must emit listening, ready, signal, and shutdown lines: {stdout_lines:?}"
    );
    for line in &stdout_lines {
        assert!(
            line.starts_with("<TS> "),
            "every physical enforce stdout line must start with a timestamp prefix: {line:?}"
        );
        assert!(
            !line.starts_with("line.sock"),
            "physical enforce stdout line must not contain an unescaped continuation: {line:?}"
        );
        assert!(
            !line.chars().any(char::is_control),
            "physical enforce stdout line must not contain control characters: {line:?}"
        );
    }
    let listening_line = stdout_lines
        .iter()
        .copied()
        .find(|l| l.contains("miraserve-keyd listening"))
        .ok_or_else(|| format!("missing enforce listening log line in: {ready_out_str:?}"))?;
    assert!(
        listening_line.contains("\\nline.sock"),
        "enforce listening log must escape newline in socket path: {listening_line:?}"
    );
    assert!(
        listening_line.contains("uid="),
        "enforce listening log must stay on one physical line: {listening_line:?}"
    );
    let ready_line = stdout_lines
        .iter()
        .copied()
        .find(|l| l.contains("miraserve-keyd ready; awaiting worker signing IPC"))
        .ok_or_else(|| format!("missing enforce ready log line in: {ready_out_str:?}"))?;
    assert!(
        ready_line.contains("\\nline.sock"),
        "enforce ready log must escape newline in socket path: {ready_line:?}"
    );
    assert!(
        ready_line.contains("allow_tls12=false authenticated=false"),
        "enforce ready log must stay on one physical line: {ready_line:?}"
    );
    let ready_err_str = String::from_utf8(nl_ready_res.stderr_raw)?;
    let stderr_lines: Vec<&str> = ready_err_str.lines().collect();
    assert_eq!(
        stderr_lines.len(),
        1,
        "enforce multiline-socket run must emit 1 physical stderr line: {stderr_lines:?}"
    );
    assert!(
        stderr_lines
            .first()
            .is_some_and(|l| l.starts_with("INFO key_storage_enforced ")),
        "unexpected enforce summary stderr line: {stderr_lines:?}"
    );

    let bad_log_level = "foo=bad\nsecond_line";
    let out_bad_ll_enforce = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--log-level".into(),
            bad_log_level.into(),
            "--socket".into(),
            "tcp://192.0.2.1:9444".into(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    assert_eq!(out_bad_ll_enforce.status.code(), Some(1));
    let bad_ll_enf_err = String::from_utf8(out_bad_ll_enforce.stderr)?;
    assert!(
        bad_ll_enf_err
            .lines()
            .all(|l| !l.starts_with("second_line")),
        "enforce invalid --log-level must not split stderr lines: {bad_ll_enf_err:?}"
    );
    assert!(
        bad_ll_enf_err.contains("warning: ignoring invalid --log-level 'foo=bad\\nsecond_line'"),
        "enforce invalid --log-level must escape control chars: {bad_ll_enf_err:?}"
    );
    let bad_ll_enf_out = String::from_utf8(out_bad_ll_enforce.stdout)?;
    assert!(
        bad_ll_enf_out
            .lines()
            .all(|l| !l.starts_with("second_line")),
        "enforce invalid --log-level must not split stdout lines: {bad_ll_enf_out:?}"
    );

    let out_bad_ll_preflight = run_oneshot_cmd(
        &candidate_bin(),
        base,
        &[
            "keyd".into(),
            "--check-storage".into(),
            "--format".into(),
            "json".into(),
            "--log-level".into(),
            bad_log_level.into(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    let bad_ll_pre_err = String::from_utf8(out_bad_ll_preflight.stderr)?;
    assert!(
        bad_ll_pre_err
            .lines()
            .all(|l| !l.starts_with("second_line")),
        "preflight invalid --log-level must not split stderr lines: {bad_ll_pre_err:?}"
    );
    assert!(
        bad_ll_pre_err.contains("warning: ignoring invalid --log-level 'foo=bad\\nsecond_line'"),
        "preflight invalid --log-level must escape control chars: {bad_ll_pre_err:?}"
    );
    let pre_val: Value = serde_json::from_slice(&out_bad_ll_preflight.stdout)?;
    assert!(pre_val.is_object());

    // Per-slot mode refusal requires trusted non-writable temp ancestors on this host.
    match host_enforce_fixture_check(base) {
        Ok(()) => {
            set_mode(&key, 0o644)?;
            let out_slot_json = run_oneshot_cmd(
                &candidate_bin(),
                base,
                &[
                    "keyd".into(),
                    "--key-storage".into(),
                    "enforce".into(),
                    "--log-format".into(),
                    "json".into(),
                    "--socket".into(),
                    sock.to_string_lossy().into_owned(),
                    "--cert".into(),
                    cert.to_string_lossy().into_owned(),
                    "--key".into(),
                    key.to_string_lossy().into_owned(),
                ],
                &[],
            )?;
            assert_eq!(out_slot_json.status.code(), Some(1));
            let sv: Value = serde_json::from_str(String::from_utf8(out_slot_json.stderr)?.trim())?;
            assert_eq!(
                sv.get("event").and_then(Value::as_str),
                Some("key_storage_refused")
            );
            assert_eq!(sv.get("slot").and_then(Value::as_str), Some("cli-default"));
            assert_eq!(
                sv.get("reason").and_then(Value::as_str),
                Some("key_file_mode_invalid")
            );
            assert!(!sock.exists());
        }
        Err(reason) => {
            eprintln!("not run on this host: {reason}");
        }
    }

    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg_attr(
    target_os = "linux",
    ignore = "requires non-root user and trusted local-FS root outside /tmp on Linux; run with: docker run --rm --tmpfs /work:rw,mode=0755,uid=1000 -v \"$PWD:/src:ro\" -v miraserve-perf-target:/target -e CARGO_TARGET_DIR=/target/new -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 -e TMPDIR=/work -w /src rust:1-bookworm bash -c 'BIN=$(cargo test -p miraserve-bin --test keyd_storage_tests --no-run --locked --message-format=json | sed -n \"s/.*\\\"executable\\\":\\\"\\([^\\\"]*keyd_storage_tests[^\\\"]*\\)\\\".*/\\1/p\" | tail -n1) && test -n \"$BIN\" && setpriv --reuid=1000 --regid=1000 --clear-groups -- \"$BIN\" --ignored --nocapture keyd_enforce_live_daemon_serves_tls13_and_emits_summary'"
)]
#[test]
fn keyd_enforce_live_daemon_serves_tls13_and_emits_summary() -> TestResult {
    let temp_parent = std::env::temp_dir();
    if let Err(reason) = host_enforce_fixture_check(&temp_parent) {
        #[cfg(target_os = "macos")]
        {
            eprintln!("not run on this host: {reason}");
            return Ok(());
        }
        #[cfg(not(target_os = "macos"))]
        {
            return Err(
                format!("cannot run live enforce daemon fixture on this host: {reason}").into(),
            );
        }
    }
    let tmp = match TempDir::new("enforce-live") {
        Ok(t) => t,
        Err(err) => {
            #[cfg(target_os = "macos")]
            if is_unwritable_dir_error(&err) {
                eprintln!(
                    "not run on this host: temp dir '{}' is not writable: {err}",
                    temp_parent.display()
                );
                return Ok(());
            }
            return Err(format!(
                "cannot create live enforce daemon fixture in '{}': {err}",
                temp_parent.display()
            )
            .into());
        }
    };
    let base = tmp.path();
    let certs = base.join("certs");
    let keys = base.join("keys");
    let sock_dir = base.join("sock");
    for d in [&certs, &keys, &sock_dir] {
        fs::create_dir_all(d)?;
        set_mode(d, 0o755)?;
    }
    set_mode(&keys, 0o700)?;
    let cert = certs.join("srv.crt");
    let key = keys.join("srv.key");
    write_pair(
        &cert,
        &key,
        SERVER_ECDSA_P256_CERT_DER_B64,
        SERVER_ECDSA_P256_KEY_DER_B64,
    )?;
    let sock = sock_dir.join("keyd.sock");

    let text_res = run_keyd_daemon_case(
        &candidate_bin(),
        base,
        &sock,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
        ],
        &[],
        &[],
        &[("cli-default", false)],
    )?;
    assert_eq!(text_res.exit_code, Some(0));
    let stderr_text = String::from_utf8(text_res.stderr_raw)?;
    assert_eq!(
        stderr_text,
        "INFO key_storage_enforced mode=\"enforce\" socket_policy=\"unix_same_uid_only\" worker_uid_comparison=\"not_known\" slots=1\n"
    );

    let json_res = run_keyd_daemon_case(
        &candidate_bin(),
        base,
        &sock,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--log-format".into(),
            "json".into(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
        ],
        &[],
        &[],
        &[("cli-default", false)],
    )?;
    assert_eq!(json_res.exit_code, Some(0));
    let stderr_json = String::from_utf8(json_res.stderr_raw)?;
    let summary: Value = serde_json::from_str(stderr_json.trim())?;
    assert_eq!(
        summary.get("event").and_then(Value::as_str),
        Some("key_storage_enforced")
    );
    assert_eq!(summary.get("mode").and_then(Value::as_str), Some("enforce"));
    assert_eq!(summary.get("slots").and_then(Value::as_u64), Some(1));
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn run_live_p384_keyd_daemon_test(storage_mode: &str) -> TestResult {
    let temp_parent = std::env::temp_dir();
    let enforce = storage_mode == "enforce";
    if enforce {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Err(reason) = host_enforce_fixture_check(&temp_parent) {
            return Err(format!(
                "cannot run live enforce P-384 daemon fixture on this host: {reason}"
            )
            .into());
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        return Err("enforced keyd storage mode is not supported on this platform".into());
    }
    let tmp = TempDir::new(&format!("{storage_mode}-p384")).map_err(|err| {
        format!(
            "cannot create live {storage_mode} P-384 daemon fixture in '{}': {err}",
            temp_parent.display()
        )
    })?;
    let base = tmp.path();
    let certs = base.join("certs");
    let keys = base.join("keys");
    let sock_dir = base.join("sock");
    for d in [&certs, &keys, &sock_dir] {
        fs::create_dir_all(d)?;
        set_mode(d, 0o755)?;
    }
    set_mode(&keys, 0o700)?;
    let cert = certs.join("p384.crt");
    let key = keys.join("p384.key");
    let expected_leaf_der = b64_decode(SITE_ECDSA_P384_CERT_DER_B64)?;
    write_pair(
        &cert,
        &key,
        SITE_ECDSA_P384_CERT_DER_B64,
        SITE_ECDSA_P384_KEY_DER_B64,
    )?;
    let sock = sock_dir.join("keyd.sock");
    let _ = fs::remove_file(&sock);

    // 1. Run `miraserve keyd --key-storage <mode>` directly with the P-384 pair, check that
    //    `ListCerts` advertises `[0x0503]`, verify TLS 1.3 handshake + TLS 1.2 refusal via
    //    `verify_slot_signatures`, and confirm a non-handshake signing request is rejected.
    let mut cmd = Command::new(candidate_bin());
    cmd.current_dir(base)
        .args([
            "keyd",
            "--key-storage",
            storage_mode,
            "--socket",
            &sock.to_string_lossy(),
            "--cert",
            &cert.to_string_lossy(),
            "--key",
            &key.to_string_lossy(),
        ])
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .env_remove("MIRASERVE_KEYD_AUTH_SECRET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut proc = KeydProcess::spawn(&mut cmd, &format!("miraserve keyd {storage_mode} p384"))?;
    let ready_timeout = Duration::from_secs(10);
    let ready_deadline = Instant::now() + ready_timeout;
    proc.wait_ready(&sock, ready_deadline, ready_timeout)?;
    let frame = raw_unix_keyd_roundtrip_until(&sock, br#"{"op":"list_certs"}"#, ready_deadline)?;
    let descriptors = parse_list_certs_frame(&frame)?;
    assert_eq!(descriptors.len(), 1);
    let desc = descriptors
        .first()
        .ok_or("expected one P-384 descriptor from ListCerts")?;
    assert_eq!(desc.key_id, "cli-default");
    assert_eq!(desc.algorithm_u8, u8::from(SignatureAlgorithm::ECDSA));
    assert_eq!(
        desc.supported_schemes_u16,
        vec![u16::from(SignatureScheme::ECDSA_NISTP384_SHA384)],
        "P-384 keyd slot must advertise only [0x0503]"
    );
    assert_eq!(desc.cert_chain_der_b64.len(), 1);
    let desc_leaf_der = b64_decode(
        desc.cert_chain_der_b64
            .first()
            .ok_or("missing CLI P-384 descriptor certificate")?,
    )?;
    assert_eq!(
        desc_leaf_der, expected_leaf_der,
        "CLI keyd descriptor leaf DER must match SITE_ECDSA_P384_CERT_DER_B64"
    );

    verify_slot_signatures(&sock, desc, false)?;

    let non_handshake = raw_sign_rpc(
        &sock,
        &desc.key_id,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        b"arbitrary non-handshake payload",
    )?;
    match non_handshake {
        Err(ref msg) if msg == EXPECTED_KEYD_NON_HANDSHAKE_REFUSAL => {}
        Err(other) => {
            return Err(format!(
                "expected keyd non-handshake signing refusal '{EXPECTED_KEYD_NON_HANDSHAKE_REFUSAL}' for P-384, got: {other:?}"
            )
            .into());
        }
        Ok(_) => {
            return Err("keyd must reject a non-handshake signing request for P-384".into());
        }
    }

    proc.send_sigterm()?;
    let out = proc.wait_with_timeout(Duration::from_secs(10))?;
    assert_eq!(out.status.code(), Some(0));
    match fs::symlink_metadata(&sock) {
        Ok(_) => {
            return Err(format!(
                "socket '{}' remained on disk after clean shutdown",
                sock.display()
            )
            .into());
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed to inspect socket '{}' after shutdown: {err}",
                sock.display()
            )
            .into());
        }
    }
    if enforce {
        let stderr_text = String::from_utf8(out.stderr)?;
        assert_eq!(
            stderr_text,
            "INFO key_storage_enforced mode=\"enforce\" socket_policy=\"unix_same_uid_only\" worker_uid_comparison=\"not_known\" slots=1\n"
        );
    }

    // 2. Also verify a KDL config enabling TLS 1.2 compatibility with the same P-384 pair.
    let webroot = base.join("public");
    fs::create_dir_all(&webroot)?;
    let kdl_path = base.join("p384-compat.kdl");
    let kdl = format!(
        r#"server {{
    listen "127.0.0.1:8443" protocols="h2,h1"
    tls {{
        min-version "1.2"
        key-isolation "split-daemon"
        keyd-socket "{}"
        cert "{}"
        key "{}"
    }}
}}
site "p384.example.test" {{
    root "{}"
}}
"#,
        kdl_escape_path(&sock),
        kdl_escape_path(&cert),
        kdl_escape_path(&key),
        kdl_escape_path(&webroot),
    );
    fs::write(&kdl_path, kdl)?;

    let compat_res = run_keyd_daemon_case(
        &candidate_bin(),
        base,
        &sock,
        &[
            "keyd".into(),
            "--key-storage".into(),
            storage_mode.to_owned(),
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--config".into(),
            kdl_path.to_string_lossy().into_owned(),
        ],
        &[],
        &[],
        &[("server-default", true)],
    )?;
    assert_eq!(compat_res.exit_code, Some(0));
    assert_eq!(compat_res.descriptors.len(), 1);
    let compat_desc = compat_res
        .descriptors
        .first()
        .ok_or("expected server-default slot in KDL compat ListCerts")?;
    assert_eq!(compat_desc.key_id, "server-default");
    assert_eq!(
        compat_desc.algorithm_u8,
        u8::from(SignatureAlgorithm::ECDSA)
    );
    assert_eq!(
        compat_desc.supported_schemes_u16,
        vec![u16::from(SignatureScheme::ECDSA_NISTP384_SHA384)]
    );
    assert_eq!(compat_desc.cert_chain_der_b64.len(), 1);
    let compat_leaf_der = b64_decode(
        compat_desc
            .cert_chain_der_b64
            .first()
            .ok_or("missing KDL P-384 descriptor certificate")?,
    )?;
    assert_eq!(
        compat_leaf_der, expected_leaf_der,
        "KDL keyd descriptor leaf DER must match SITE_ECDSA_P384_CERT_DER_B64"
    );
    if enforce {
        let compat_stderr = String::from_utf8(compat_res.stderr_raw)?;
        assert_eq!(
            compat_stderr,
            "INFO key_storage_enforced mode=\"enforce\" socket_policy=\"unix_same_uid_only\" worker_uid_comparison=\"not_known\" slots=1\n"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn keyd_compat_live_daemon_p384_advertises_0503_and_rejects_non_handshake() -> TestResult {
    run_live_p384_keyd_daemon_test("compat")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg_attr(
    target_os = "linux",
    ignore = "requires non-root user and trusted local-FS root outside /tmp on Linux; run with: docker run --rm --tmpfs /work:rw,mode=0755,uid=1000 -v \"$PWD:/src:ro\" -v miraserve-linux-target:/target -e CARGO_TARGET_DIR=/target -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 -e TMPDIR=/work -w /src rust:1-bookworm bash -c 'BIN=$(cargo test -p miraserve-bin --test keyd_storage_tests --no-run --locked --message-format=json | sed -n \"s/.*\\\"executable\\\":\\\"\\([^\\\"]*keyd_storage_tests[^\\\"]*\\)\\\".*/\\1/p\" | tail -n1) && test -n \"$BIN\" && setpriv --reuid=1000 --regid=1000 --clear-groups -- \"$BIN\" --ignored --nocapture keyd_enforce_live_daemon_p384_advertises_0503_and_rejects_non_handshake'"
)]
#[test]
fn keyd_enforce_live_daemon_p384_advertises_0503_and_rejects_non_handshake() -> TestResult {
    run_live_p384_keyd_daemon_test("enforce")
}

#[cfg(target_os = "linux")]
#[test]
fn keyd_enforce_linux_without_openat2() -> TestResult {
    use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
    use std::collections::BTreeMap;

    const SYS_OPENAT2: i64 = 437;

    let temp_parent = std::env::temp_dir();
    if let Err(reason) = host_enforce_fixture_check(&temp_parent) {
        eprintln!("not run on this host: {reason}");
        return Ok(());
    }
    let tmp = match TempDir::new("openat2-filter") {
        Ok(t) => t,
        Err(err) => {
            if is_unwritable_dir_error(&err) {
                eprintln!(
                    "not run on this host: temp dir '{}' is not writable: {err}",
                    temp_parent.display()
                );
                return Ok(());
            }
            return Err(format!(
                "cannot create openat2-filter fixture in '{}': {err}",
                temp_parent.display()
            )
            .into());
        }
    };
    let base = tmp.path();

    let certs = base.join("certs");
    let keys = base.join("keys");
    fs::create_dir_all(&certs)?;
    fs::create_dir_all(&keys)?;
    set_mode(&certs, 0o755)?;
    set_mode(&keys, 0o700)?;
    let cert = certs.join("srv.crt");
    let key = keys.join("srv.key");
    write_pair(
        &cert,
        &key,
        SERVER_ECDSA_P256_CERT_DER_B64,
        SERVER_ECDSA_P256_KEY_DER_B64,
    )?;

    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    let overflow_uid: u32 = fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(65534);
    let euid = rustix::process::geteuid().as_raw();
    let expected_leaf = b64_decode(SERVER_ECDSA_P256_CERT_DER_B64)?;

    for errno_val in [38_u32 /* ENOSYS */, 1_u32 /* EPERM */] {
        let cert_c = cert.clone();
        let key_c = key.clone();
        let leaf_c = expected_leaf.clone();
        let handle = std::thread::spawn(move || -> Result<bool, String> {
            let mut rules = BTreeMap::new();
            rules.insert(SYS_OPENAT2, Vec::new());
            if arch == TargetArch::x86_64 {
                rules.insert(SYS_OPENAT2 | 0x4000_0000, Vec::new());
            }
            let filter: seccompiler::BpfProgram = SeccompFilter::new(
                rules,
                SeccompAction::Allow,
                SeccompAction::Errno(errno_val),
                arch,
            )
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|e: seccompiler::BackendError| e.to_string())?;
            if seccompiler::apply_filter(&filter).is_err() {
                return Ok(false);
            }

            // Check a complete file-backed load under the openat2 syscall filter.
            let ctx = miraserve_tls::KeyStorageProcessContext {
                report: miraserve_tls::ProcessIdentityReport::default(),
                keyd_euid: euid,
                overflow_uid,
            };
            let provider = miraserve_tls::build_crypto_provider(true);
            let loaded =
                miraserve_tls::load_certified_key_enforced(&cert_c, &key_c, &provider, &ctx)
                    .map_err(|f| {
                        format!("file-backed load failed under openat2 errno {errno_val}: {f:?}")
                    })?;
            if loaded.outcome.checks_completed.last() != Some(&"pem_key_match") {
                return Err(format!(
                    "expected completed checks through pem_key_match, got {:?}",
                    loaded.outcome.checks_completed
                ));
            }
            run_in_memory_tls_handshake(loaded.certified_key, leaf_c, &rustls::version::TLS13)?;
            Ok(true)
        });
        let applied = handle
            .join()
            .map_err(|_| "openat2 filter thread panicked")??;
        if !applied {
            eprintln!("not run on this host: seccomp filter unavailable");
            return Ok(());
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn assert_check_storage_cli_usage_and_help(cand: &Path, base: &Path) -> TestResult {
    // 1. CLI usage errors exit 2 with empty stdout and message on stderr.
    let bad_combo = run_oneshot_cmd(
        cand,
        base,
        &[
            "keyd".into(),
            "--check-storage".into(),
            "--key-storage".into(),
            "compat".into(),
        ],
        &[],
    )?;
    assert_eq!(bad_combo.status.code(), Some(2));
    assert_eq!(bad_combo.stdout.len(), 0);
    assert!(
        String::from_utf8_lossy(&bad_combo.stderr)
            .contains("--check-storage cannot be combined with --key-storage compat")
    );

    let bad_format_without_check = run_oneshot_cmd(
        cand,
        base,
        &["keyd".into(), "--format".into(), "json".into()],
        &[],
    )?;
    assert_eq!(bad_format_without_check.status.code(), Some(2));
    assert_eq!(bad_format_without_check.stdout.len(), 0);

    // 2. Help text documents --check-storage and --format.
    let help_out = run_oneshot_cmd(cand, base, &["keyd".into(), "--help".into()], &[])?;
    assert_eq!(help_out.status.code(), Some(0));
    let help_flat = String::from_utf8(help_out.stdout)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(help_flat.contains("--check-storage"));
    assert!(help_flat.contains("--format"));
    Ok(())
}

#[cfg(windows)]
#[test]
fn keyd_windows_check_storage_reports_platform_refusal() -> TestResult {
    let tmp = TempDir::new("preflight")?;
    let base = tmp.path();
    let cand = candidate_bin();
    assert_check_storage_cli_usage_and_help(&cand, base)?;

    // Check Windows JSON preflight refusal.
    let out_win = run_oneshot_cmd(
        &cand,
        base,
        &[
            "keyd".into(),
            "--check-storage".into(),
            "--format".into(),
            "json".into(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    assert_eq!(out_win.status.code(), Some(1));
    let jv: Value = serde_json::from_slice(&out_win.stdout)?;
    assert_eq!(jv.get("passed").and_then(Value::as_bool), Some(false));
    assert!(jv.pointer("/environment/euid").is_some_and(Value::is_null));
    assert_eq!(
        jv.pointer("/global_error/reason").and_then(Value::as_str),
        Some("platform_enforce_unavailable")
    );
    assert_eq!(
        jv.pointer("/global_error/action").and_then(Value::as_str),
        Some(
            "Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately."
        )
    );
    assert_eq!(
        jv.get("keys").and_then(Value::as_array).map(Vec::len),
        Some(0)
    );

    // Check Windows text preflight and runtime enforce refusal.
    let out_win_text = run_oneshot_cmd(
        &cand,
        base,
        &["keyd".into(), "--check-storage".into(), "--dev-tls".into()],
        &[],
    )?;
    assert_eq!(out_win_text.status.code(), Some(1));
    assert!(String::from_utf8(out_win_text.stdout)?.contains(
        "global_error: reason=platform_enforce_unavailable action=\"Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately.\""
    ));

    let out_win_enforce = run_oneshot_cmd(
        &cand,
        base,
        &[
            "keyd".into(),
            "--key-storage".into(),
            "enforce".into(),
            "--log-format".into(),
            "json".into(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    assert_eq!(out_win_enforce.status.code(), Some(1));
    let ev: Value = serde_json::from_str(String::from_utf8(out_win_enforce.stderr)?.trim())?;
    assert_eq!(
        ev.get("reason").and_then(Value::as_str),
        Some("platform_enforce_unavailable")
    );
    assert_eq!(
        ev.get("action").and_then(Value::as_str),
        Some(
            "Use compat mode on this platform. Verify key permissions, ACLs, owner SIDs, and account separation separately."
        )
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn keyd_check_storage_reports_slot_results_and_preserves_socket_identity() -> TestResult {
    let tmp = TempDir::new("preflight")?;
    let base = tmp.path();
    let cand = candidate_bin();
    assert_check_storage_cli_usage_and_help(&cand, base)?;

    {
        use std::os::unix::ffi::OsStringExt as _;

        let euid = rustix::process::geteuid().as_raw();
        let certs = base.join("certs");
        let keys = base.join("keys");
        let bad_keys = base.join("bad_keys");
        let sock_dir = base.join("sock");
        let web_dir = base.join("www");
        for d in [&certs, &keys, &bad_keys, &sock_dir, &web_dir] {
            fs::create_dir_all(d)?;
            set_mode(d, 0o755)?;
        }
        set_mode(&keys, 0o700)?;
        set_mode(&bad_keys, 0o700)?;
        fs::write(web_dir.join("index.html"), "ok")?;

        let srv_cert = certs.join("srv.crt");
        let srv_key = keys.join("srv.key");
        write_pair(
            &srv_cert,
            &srv_key,
            SERVER_ECDSA_P256_CERT_DER_B64,
            SERVER_ECDSA_P256_KEY_DER_B64,
        )?;
        let site_cert = certs.join("site.crt");
        let site_key = bad_keys.join("site.key");
        write_pair(
            &site_cert,
            &site_key,
            SITE_ED25519_CERT_DER_B64,
            SITE_ED25519_KEY_DER_B64,
        )?;
        set_mode(&site_key, 0o644)?;

        let absent_sock = sock_dir.join("absent.sock");

        if euid == 0 {
            let out_root = run_oneshot_cmd(
                &cand,
                base,
                &[
                    "keyd".into(),
                    "--check-storage".into(),
                    "--format".into(),
                    "json".into(),
                    "--socket".into(),
                    absent_sock.to_string_lossy().into_owned(),
                    "--dev-tls".into(),
                ],
                &[],
            )?;
            assert_eq!(out_root.status.code(), Some(1));
            let jv: Value = serde_json::from_slice(&out_root.stdout)?;
            assert_eq!(jv.get("passed").and_then(Value::as_bool), Some(false));
            assert_eq!(
                jv.pointer("/global_error/reason").and_then(Value::as_str),
                Some("running_as_root")
            );
            assert_eq!(
                jv.get("keys").and_then(Value::as_array).map(Vec::len),
                Some(0)
            );
            assert_eq!(
                jv.pointer("/environment/note").and_then(Value::as_str),
                Some(
                    "Run the check with the deployed service's identity, supplementary groups, and mount view. Enforce-mode startup repeats the storage checks."
                )
            );
            assert!(!absent_sock.exists());
            eprintln!(
                "not run on this host: running as root (euid 0); non-root preflight cases skipped"
            );
            return Ok(());
        }

        // 3. Closed stdout makes a passing `--check-storage` exit 1 (both text and json).
        for fmt in ["text", "json"] {
            let (read_end, write_end) = std::io::pipe()?;
            drop(read_end);
            let mut cmd = Command::new(&cand);
            cmd.current_dir(base)
                .args([
                    "keyd",
                    "--check-storage",
                    "--format",
                    fmt,
                    "--socket",
                    &absent_sock.to_string_lossy(),
                    "--dev-tls",
                ])
                .env("NO_COLOR", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::from(write_end))
                .stderr(Stdio::piped());
            let mut guard = ChildGuard::new(cmd.spawn()?);
            let out_closed = wait_child_with_timeout(&mut guard, Duration::from_secs(10))?;
            assert_eq!(
                out_closed.status.code(),
                Some(1),
                "--check-storage --format {fmt} must exit 1 on closed stdout"
            );
            let err_text = String::from_utf8(out_closed.stderr)?;
            assert!(
                err_text.contains("failed to write --check-storage report"),
                "expected write error diagnostic on stderr for {fmt}: {err_text:?}"
            );
        }

        // 3b. Read-only stdout makes a passing `--check-storage` exit 1 (both text and json).
        for fmt in ["text", "json"] {
            let ro_path = base.join(format!("readonly-stdout-{fmt}.txt"));
            fs::write(&ro_path, "")?;
            let ro_file = fs::File::open(&ro_path)?;
            let mut cmd = Command::new(&cand);
            cmd.current_dir(base)
                .args([
                    "keyd",
                    "--check-storage",
                    "--format",
                    fmt,
                    "--socket",
                    &absent_sock.to_string_lossy(),
                    "--dev-tls",
                ])
                .env("NO_COLOR", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::from(ro_file))
                .stderr(Stdio::piped());
            let mut guard = ChildGuard::new(cmd.spawn()?);
            let out_ro = wait_child_with_timeout(&mut guard, Duration::from_secs(10))?;
            assert_eq!(
                out_ro.status.code(),
                Some(1),
                "--check-storage --format {fmt} must exit 1 on read-only stdout"
            );
            let err_text = String::from_utf8(out_ro.stderr)?;
            assert!(
                err_text.contains("failed to write --check-storage report"),
                "expected write error diagnostic on stderr for read-only stdout ({fmt}): {err_text:?}"
            );
        }

        // 3c. Dev-certificate generation failure reports dev_cert_generation_failed.
        let out_bad_dev = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
                "--dev-tls".into(),
                "--hosts".into(),
                "invalid\u{00e9}.test".into(),
            ],
            &[],
        )?;
        assert_eq!(out_bad_dev.status.code(), Some(1));
        let bdv: Value = serde_json::from_slice(&out_bad_dev.stdout)?;
        assert_eq!(bdv.get("passed").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bdv.pointer("/global_error/reason").and_then(Value::as_str),
            Some("dev_cert_generation_failed")
        );
        assert_eq!(
            bdv.get("keys").and_then(Value::as_array).map(Vec::len),
            Some(0)
        );

        // 4. Incremental identity report on global errors:
        //    (a) valid loopback TCP + missing secret -> auth_secret_required with socket_policy=loopback_tcp
        let out_tcp_nosec = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                "tcp://127.0.0.1:19444".into(),
                "--dev-tls".into(),
            ],
            &[],
        )?;
        assert_eq!(out_tcp_nosec.status.code(), Some(1));
        let tnv: Value = serde_json::from_slice(&out_tcp_nosec.stdout)?;
        assert_eq!(
            tnv.pointer("/global_error/reason").and_then(Value::as_str),
            Some("auth_secret_required")
        );
        assert_eq!(
            tnv.pointer("/environment/socket_policy")
                .and_then(Value::as_str),
            Some("loopback_tcp")
        );
        assert!(
            tnv.pointer("/environment/allow_peer_user_uid")
                .is_some_and(Value::is_null)
        );
        assert!(
            tnv.pointer("/environment/worker_uid_comparison")
                .is_some_and(Value::is_null)
        );

        //    (b) valid explicit peer + incomplete CLI cert/key pair -> cert_key_pair_incomplete
        //        with resolved allow_peer_user_uid & socket_policy preserved, later fields null.
        let other_uid: u32 = if euid == 2001 { 2002 } else { 2001 };
        let out_partial_cli = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
                "--allow-peer-user".into(),
                other_uid.to_string(),
                "--cert".into(),
                srv_cert.to_string_lossy().into_owned(),
            ],
            &[],
        )?;
        assert_eq!(out_partial_cli.status.code(), Some(1));
        let pcv: Value = serde_json::from_slice(&out_partial_cli.stdout)?;
        assert_eq!(
            pcv.pointer("/global_error/reason").and_then(Value::as_str),
            Some("cert_key_pair_incomplete")
        );
        assert_eq!(
            pcv.pointer("/environment/allow_peer_user_uid")
                .and_then(Value::as_u64),
            Some(u64::from(other_uid))
        );
        assert_eq!(
            pcv.pointer("/environment/socket_policy")
                .and_then(Value::as_str),
            Some("unix_same_uid_or_peer_uid")
        );
        assert!(
            pcv.pointer("/environment/sandbox_user_status")
                .is_some_and(Value::is_null)
        );
        assert!(
            pcv.pointer("/environment/worker_uid_comparison")
                .is_some_and(Value::is_null)
        );

        // 5. Global error: empty store -> exit 1, global_error=no_certificates_configured, keys=[]
        let out_empty = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
            ],
            &[],
        )?;
        assert_eq!(out_empty.status.code(), Some(1));
        let ev: Value = serde_json::from_slice(&out_empty.stdout)?;
        assert_eq!(ev.get("passed").and_then(Value::as_bool), Some(false));
        assert_eq!(
            ev.pointer("/global_error/reason").and_then(Value::as_str),
            Some("no_certificates_configured")
        );
        assert_eq!(
            ev.get("keys").and_then(Value::as_array).map(Vec::len),
            Some(0)
        );
        assert!(!absent_sock.exists());

        // 6. Ephemeral --dev-tls only -> exit 0, profile=null, checks_completed=[]
        let out_dev = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
                "--dev-tls".into(),
            ],
            &[],
        )?;
        assert_eq!(out_dev.status.code(), Some(0));
        let dv: Value = serde_json::from_slice(&out_dev.stdout)?;
        assert_eq!(dv.get("passed").and_then(Value::as_bool), Some(true));
        assert!(dv.get("global_error").is_some_and(Value::is_null));
        let dev_keys = dv
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("missing keys array")?;
        assert_eq!(dev_keys.len(), 1);
        let d0 = dev_keys.first().ok_or("missing dev-default")?;
        assert_eq!(d0.get("slot").and_then(Value::as_str), Some("dev-default"));
        assert_eq!(
            d0.get("origin").and_then(Value::as_str),
            Some("ephemeral_dev")
        );
        assert!(d0.get("profile").is_some_and(Value::is_null));
        assert_eq!(
            d0.get("checks_completed")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(d0.get("passed").and_then(Value::as_bool), Some(true));

        // 7. All-failed file set WITH --dev-tls also passed: failed file slots remain reported.
        let out_all_fail_dev = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
                "--cert".into(),
                site_cert.to_string_lossy().into_owned(),
                "--key".into(),
                site_key.to_string_lossy().into_owned(),
                "--dev-tls".into(),
            ],
            &[],
        )?;
        assert_eq!(out_all_fail_dev.status.code(), Some(1));
        let afv: Value = serde_json::from_slice(&out_all_fail_dev.stdout)?;
        assert_eq!(afv.get("passed").and_then(Value::as_bool), Some(false));
        assert!(afv.get("global_error").is_some_and(Value::is_null));
        let af_keys = afv
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("missing keys array")?;
        assert_eq!(af_keys.len(), 1);
        assert_eq!(
            af_keys
                .first()
                .and_then(|v| v.get("slot"))
                .and_then(Value::as_str),
            Some("cli-default")
        );
        assert_eq!(
            af_keys
                .first()
                .and_then(|v| v.get("passed"))
                .and_then(Value::as_bool),
            Some(false)
        );

        // 8. Real CLI selection with raw non-UTF-8 Unix paths (both key and cert roles) and
        //    raw-path validation across server.tls, site.tls, and CLI.
        let non_utf8_rel = OsString::from_vec(b"rel\xff/k.pem".to_vec());
        let out_nonutf8_rel = run_oneshot_os_cmd(
            &cand,
            base,
            &[
                OsString::from("keyd"),
                OsString::from("--check-storage"),
                OsString::from("--format"),
                OsString::from("json"),
                OsString::from("--socket"),
                absent_sock.as_os_str().to_os_string(),
                OsString::from("--cert"),
                srv_cert.as_os_str().to_os_string(),
                OsString::from("--key"),
                non_utf8_rel,
            ],
            &[],
        )?;
        assert_eq!(out_nonutf8_rel.status.code(), Some(1));
        let nrv: Value = serde_json::from_slice(&out_nonutf8_rel.stdout)?;
        assert_eq!(
            nrv.pointer("/keys/0/reason").and_then(Value::as_str),
            Some("path_not_absolute")
        );

        // Server and site raw-path roles via KDL config.
        let cfg_raw_roles = base.join("raw-roles.kdl");
        write_kdl(
            &cfg_raw_roles,
            &format!(
                r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "rel/server.crt"
        key "{}"
    }}
}}
site "site.example.test" {{
    root "{}"
    tls {{
        cert "{}"
        key "rel/site.key"
    }}
}}
"#,
                kdl_escape_path(&srv_key),
                kdl_escape_path(&web_dir),
                kdl_escape_path(&srv_cert),
            ),
        )?;
        let out_roles = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                absent_sock.to_string_lossy().into_owned(),
                "--config".into(),
                cfg_raw_roles.to_string_lossy().into_owned(),
            ],
            &[],
        )?;
        assert_eq!(out_roles.status.code(), Some(1));
        let rrv: Value = serde_json::from_slice(&out_roles.stdout)?;
        assert_eq!(
            rrv.pointer("/keys/0/reason").and_then(Value::as_str),
            Some("path_not_absolute")
        );
        assert_eq!(
            rrv.pointer("/keys/1/reason").and_then(Value::as_str),
            Some("path_not_absolute")
        );

        // CLI parent-traversal check for both key and cert roles.
        for (cert_arg, key_arg) in [
            (
                srv_cert.to_string_lossy().into_owned(),
                "/etc/../bad.key".to_owned(),
            ),
            (
                "/etc/../bad.crt".to_owned(),
                srv_key.to_string_lossy().into_owned(),
            ),
        ] {
            let out_trav = run_oneshot_cmd(
                &cand,
                base,
                &[
                    "keyd".into(),
                    "--check-storage".into(),
                    "--format".into(),
                    "json".into(),
                    "--socket".into(),
                    absent_sock.to_string_lossy().into_owned(),
                    "--cert".into(),
                    cert_arg,
                    "--key".into(),
                    key_arg,
                ],
                &[],
            )?;
            assert_eq!(out_trav.status.code(), Some(1));
            let tv: Value = serde_json::from_slice(&out_trav.stdout)?;
            assert_eq!(
                tv.pointer("/keys/0/reason").and_then(Value::as_str),
                Some("path_has_parent_traversal")
            );
        }

        // 9. Multiline CLI/config socket warning in preflight must sanitize newlines onto one line.
        let cfg_nl_warn = base.join("nl-warn.kdl");
        write_kdl(
            &cfg_nl_warn,
            &format!(
                r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        key-isolation "split-daemon"
        keyd-socket "/run/other\nconfig.sock"
    }}
}}
site "nl.example.test" {{
    root "{}"
}}
"#,
                kdl_escape_path(&web_dir),
            ),
        )?;
        let out_nl_warn = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                "/tmp/cli\nsocket.sock".into(),
                "--config".into(),
                cfg_nl_warn.to_string_lossy().into_owned(),
                "--dev-tls".into(),
            ],
            &[],
        )?;
        assert_eq!(out_nl_warn.status.code(), Some(0));
        let nl_warn_stderr = String::from_utf8(out_nl_warn.stderr)?;
        assert!(
            nl_warn_stderr.contains("\\nsocket.sock") && nl_warn_stderr.contains("\\nconfig.sock"),
            "preflight socket mismatch warning must escape interior newlines: {nl_warn_stderr:?}"
        );
        assert!(
            nl_warn_stderr
                .lines()
                .all(|l| !l.starts_with("socket.sock") && !l.starts_with("config.sock")),
            "preflight warning must not split onto extra physical lines: {nl_warn_stderr:?}"
        );

        // Inspect the mixed configuration and live listener.
        let live_sock = sock_dir.join("live-listener.sock");
        let listener = std::os::unix::net::UnixListener::bind(&live_sock)?;
        listener.set_nonblocking(true)?;
        let sock_meta_before = fs::symlink_metadata(&live_sock)?;

        let cfg_mixed = base.join("mixed.kdl");
        write_kdl(
            &cfg_mixed,
            &format!(
                r#"server {{
    listen "127.0.0.1:8443"
    tls {{
        key-isolation "split-daemon"
        keyd-socket "/run/different/keyd.sock"
        cert "{}"
        key "{}"
    }}
}}
site "modern.example.test" {{
    root "{}"
    tls {{
        cert "{}"
        key "{}"
    }}
}}
"#,
                kdl_escape_path(&srv_cert),
                kdl_escape_path(&srv_key),
                kdl_escape_path(&web_dir),
                kdl_escape_path(&site_cert),
                kdl_escape_path(&site_key),
            ),
        )?;

        let out_mixed = run_oneshot_cmd(
            &cand,
            base,
            &[
                "keyd".into(),
                "--check-storage".into(),
                "--format".into(),
                "json".into(),
                "--socket".into(),
                live_sock.to_string_lossy().into_owned(),
                "--config".into(),
                cfg_mixed.to_string_lossy().into_owned(),
                "--allow-group-peers".into(),
            ],
            &[],
        )?;
        assert_eq!(out_mixed.status.code(), Some(1));
        // Check the listener queue and socket identity.
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock),
            "preflight must not connect to the live socket"
        );
        let sock_meta_after = fs::symlink_metadata(&live_sock)?;
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(sock_meta_before.dev(), sock_meta_after.dev());
            assert_eq!(sock_meta_before.ino(), sock_meta_after.ino());
        }
        drop(listener);

        let mv: Value = serde_json::from_slice(&out_mixed.stdout)?;
        let stderr_anc = String::from_utf8(out_mixed.stderr)?;
        assert!(
            stderr_anc.contains("CLI --socket differs from config server.tls.keyd-socket"),
            "ancillary socket mismatch warning must go to stderr: {stderr_anc}"
        );
        assert!(
            stderr_anc.contains("--allow-group-peers is deprecated"),
            "ancillary deprecation warning must go to stderr: {stderr_anc}"
        );
        assert_eq!(mv.get("passed").and_then(Value::as_bool), Some(false));
        assert_eq!(
            mv.pointer("/environment/socket_policy")
                .and_then(Value::as_str),
            Some("unix_same_uid_or_group")
        );
        let m_keys = mv
            .get("keys")
            .and_then(Value::as_array)
            .ok_or("missing mixed keys")?;
        assert_eq!(
            m_keys.len(),
            2,
            "preflight must continue across independent pairs"
        );

        // Compare each preflight slot with startup enforce on both macOS and provisioned non-root Linux.
        match host_enforce_fixture_check(base) {
            Ok(()) => {
                assert_eq!(
                    m_keys
                        .first()
                        .and_then(|v| v.get("passed"))
                        .and_then(Value::as_bool),
                    Some(true)
                );
                let expected_profile_ok = m_keys
                    .first()
                    .and_then(|v| v.get("profile"))
                    .and_then(Value::as_str)
                    .ok_or("missing passing slot profile")?;
                #[cfg(target_os = "macos")]
                assert_eq!(expected_profile_ok, "macos_posix");
                #[cfg(target_os = "linux")]
                assert!(
                    matches!(expected_profile_ok, "linux_full" | "linux_overlay_ancestor"),
                    "unexpected Linux profile: {expected_profile_ok}"
                );
                assert_eq!(
                    m_keys
                        .get(1)
                        .and_then(|v| v.get("passed"))
                        .and_then(Value::as_bool),
                    Some(false)
                );
                assert_eq!(
                    m_keys
                        .get(1)
                        .and_then(|v| v.get("reason"))
                        .and_then(Value::as_str),
                    Some("key_file_mode_invalid")
                );
                assert!(
                    m_keys
                        .get(1)
                        .and_then(|v| v.get("profile"))
                        .is_some_and(Value::is_null)
                );

                // Slot 0 independently passes startup enforce and serves a verified TLS 1.3 handshake.
                let slot0_sock = sock_dir.join("slot0-enforce.sock");
                let slot0_live = run_keyd_daemon_case(
                    &cand,
                    base,
                    &slot0_sock,
                    &[
                        "keyd".into(),
                        "--key-storage".into(),
                        "enforce".into(),
                        "--socket".into(),
                        slot0_sock.to_string_lossy().into_owned(),
                        "--cert".into(),
                        srv_cert.to_string_lossy().into_owned(),
                        "--key".into(),
                        srv_key.to_string_lossy().into_owned(),
                    ],
                    &[],
                    &[],
                    &[("cli-default", false)],
                )?;
                assert_eq!(slot0_live.exit_code, Some(0));

                // Mixed config fails startup enforce at slot `site-0` with exact same reason.
                let startup_fail = run_oneshot_cmd(
                    &cand,
                    base,
                    &[
                        "keyd".into(),
                        "--key-storage".into(),
                        "enforce".into(),
                        "--socket".into(),
                        absent_sock.to_string_lossy().into_owned(),
                        "--config".into(),
                        cfg_mixed.to_string_lossy().into_owned(),
                    ],
                    &[],
                )?;
                assert_eq!(startup_fail.status.code(), Some(1));
                assert!(
                    String::from_utf8(startup_fail.stderr)?
                        .contains("slot 'site-0' (reason=key_file_mode_invalid)")
                );

                // Text format check
                let out_text = run_oneshot_cmd(
                    &cand,
                    base,
                    &[
                        "keyd".into(),
                        "--check-storage".into(),
                        "--socket".into(),
                        absent_sock.to_string_lossy().into_owned(),
                        "--config".into(),
                        cfg_mixed.to_string_lossy().into_owned(),
                    ],
                    &[],
                )?;
                assert_eq!(out_text.status.code(), Some(1));
                let text = String::from_utf8(out_text.stdout)?;
                assert!(text.contains("environment: "));
                assert!(text.contains(
                    "note: Run the check with the deployed service's identity, supplementary groups, and mount view. Enforce-mode startup repeats the storage checks.\n"
                ));
                assert!(text.contains(&format!(
                    "slot server-default: OK origin=config profile={expected_profile_ok} "
                )));
                assert!(text.contains("slot site-0: FAIL origin=config profile=none "));
                assert!(text.contains("reason=key_file_mode_invalid"));

                // Absolute non-UTF-8 CLI paths pass raw-path validation through real CLI selection.
                #[cfg(target_os = "linux")]
                {
                    let mut k_bytes = keys.as_os_str().as_encoded_bytes().to_vec();
                    k_bytes.extend_from_slice(b"/k\xfe.key");
                    let non_utf8_key = PathBuf::from(OsString::from_vec(k_bytes));
                    let mut c_bytes = certs.as_os_str().as_encoded_bytes().to_vec();
                    c_bytes.extend_from_slice(b"/c\xfd.crt");
                    let non_utf8_cert = PathBuf::from(OsString::from_vec(c_bytes));
                    write_pair(
                        &non_utf8_cert,
                        &non_utf8_key,
                        SERVER_ECDSA_P256_CERT_DER_B64,
                        SERVER_ECDSA_P256_KEY_DER_B64,
                    )?;
                    let out_nu = run_oneshot_os_cmd(
                        &cand,
                        base,
                        &[
                            OsString::from("keyd"),
                            OsString::from("--check-storage"),
                            OsString::from("--format"),
                            OsString::from("json"),
                            OsString::from("--socket"),
                            absent_sock.as_os_str().to_os_string(),
                            OsString::from("--cert"),
                            non_utf8_cert.as_os_str().to_os_string(),
                            OsString::from("--key"),
                            non_utf8_key.as_os_str().to_os_string(),
                        ],
                        &[],
                    )?;
                    assert_eq!(out_nu.status.code(), Some(0));
                    let nuv: Value = serde_json::from_slice(&out_nu.stdout)?;
                    assert_eq!(nuv.get("passed").and_then(Value::as_bool), Some(true));
                }
                #[cfg(target_os = "macos")]
                {
                    // APFS rejects non-UTF-8 names on disk; verify raw non-UTF-8 CLI paths clear
                    // raw-path validation and reach descriptor open for both key and cert roles.
                    let mut k_bytes = keys.as_os_str().as_encoded_bytes().to_vec();
                    k_bytes.extend_from_slice(b"/absent\xfe.key");
                    let out_nu_key = run_oneshot_os_cmd(
                        &cand,
                        base,
                        &[
                            OsString::from("keyd"),
                            OsString::from("--check-storage"),
                            OsString::from("--format"),
                            OsString::from("json"),
                            OsString::from("--socket"),
                            absent_sock.as_os_str().to_os_string(),
                            OsString::from("--cert"),
                            srv_cert.as_os_str().to_os_string(),
                            OsString::from("--key"),
                            OsString::from_vec(k_bytes),
                        ],
                        &[],
                    )?;
                    assert_eq!(out_nu_key.status.code(), Some(1));
                    let nkv: Value = serde_json::from_slice(&out_nu_key.stdout)?;
                    let kr = nkv
                        .pointer("/keys/0/reason")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    assert!(
                        matches!(kr, "key_file_not_found" | "key_file_open_failed"),
                        "expected open-stage reason for absolute non-UTF-8 key on macOS, got {kr}"
                    );

                    let mut c_bytes = certs.as_os_str().as_encoded_bytes().to_vec();
                    c_bytes.extend_from_slice(b"/absent\xfd.crt");
                    let out_nu_cert = run_oneshot_os_cmd(
                        &cand,
                        base,
                        &[
                            OsString::from("keyd"),
                            OsString::from("--check-storage"),
                            OsString::from("--format"),
                            OsString::from("json"),
                            OsString::from("--socket"),
                            absent_sock.as_os_str().to_os_string(),
                            OsString::from("--cert"),
                            OsString::from_vec(c_bytes),
                            OsString::from("--key"),
                            srv_key.as_os_str().to_os_string(),
                        ],
                        &[],
                    )?;
                    assert_eq!(out_nu_cert.status.code(), Some(1));
                    let ncv: Value = serde_json::from_slice(&out_nu_cert.stdout)?;
                    let cr = ncv
                        .pointer("/keys/0/reason")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    assert!(
                        matches!(cr, "cert_not_found" | "cert_open_failed"),
                        "expected open-stage reason for absolute non-UTF-8 cert on macOS, got {cr}"
                    );
                }
            }
            Err(reason) => {
                eprintln!("not run on this host: {reason}");
            }
        }
    }

    Ok(())
}

/// Provisioned Linux privileged container tests covering real root refusal, 2-UID ownership,
/// `0711` ancestor permission denied, sticky `/tmp`, `overlayfs` ancestor -> `tmpfs` mount
/// transition (`linux_overlay_ancestor`), `overlayfs` key parent refusal, same-FS and cross-device
/// single-file `mount --bind`, `mount -t ramfs` (`EOPNOTSUPP` on `fgetxattr`), live POSIX ACL
/// xattrs, non-identity user namespace (`unshare --user`) with nonzero EUID, and
/// `/proc/sys/kernel/overflowuid`.
///
/// Exact container command:
/// ```sh
/// docker run --rm --privileged --tmpfs /work:rw,mode=0755 \
///   -v "$PWD:/src:ro" \
///   -v miraserve-perf-target:/target \
///   -e CARGO_TARGET_DIR=/target/new -e CARGO_PROFILE_DEV_DEBUG=0 \
///   -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_INCREMENTAL=0 -w /src \
///   rust:1-bookworm bash -c \
///   'cargo test -p miraserve-bin --test keyd_storage_tests --locked -- --ignored --nocapture keyd_enforce_linux_privileged_owners_acls_mounts_and_userns'
/// ```
#[cfg(target_os = "linux")]
#[ignore = "requires privileged Linux container (--privileged --tmpfs /work:rw,mode=0755); see doc comment for exact docker command"]
#[test]
fn keyd_enforce_linux_privileged_owners_acls_mounts_and_userns() -> TestResult {
    use rustix::fs::{XattrFlags, removexattr, setxattr};
    use std::os::unix::fs::{DirBuilderExt as _, chown};

    struct OwnedDirCleanup(PathBuf);
    impl Drop for OwnedDirCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let create_dir_0700 = |path: &Path| -> std::io::Result<()> {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    };

    let overflow_uid: u32 = fs::read_to_string("/proc/sys/kernel/overflowuid")?
        .trim()
        .parse()?;
    if matches!(overflow_uid, 0 | 1000 | 1001) {
        eprintln!("not run on this host: overflow UID collides with fixture identities");
        return Ok(());
    }

    assert_eq!(
        rustix::process::geteuid().as_raw(),
        0,
        "this ignored privileged test requires euid == 0 inside a --privileged Linux container"
    );
    let work = Path::new("/work");
    assert!(
        work.is_dir(),
        "this ignored privileged test requires --tmpfs /work:rw,mode=0755"
    );

    let cand = candidate_bin();
    let root_base = loop {
        let p = work.join(format!(
            "ms-priv-{}-{}",
            std::process::id(),
            random_hex_16()?
        ));
        match create_dir_0700(&p) {
            Ok(()) => break p,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    };
    let _root_cleanup = OwnedDirCleanup(root_base.clone());
    chown(&root_base, Some(0), Some(1000))?;
    set_mode(&root_base, 0o750)?;

    let certs_dir = root_base.join("certs");
    let keys_dir = root_base.join("keys");
    let sock_dir = root_base.join("sock");
    let web_dir = root_base.join("www");
    create_dir_0700(&certs_dir)?;
    create_dir_0700(&keys_dir)?;
    create_dir_0700(&sock_dir)?;
    create_dir_0700(&web_dir)?;
    chown(&certs_dir, Some(0), Some(1000))?;
    set_mode(&certs_dir, 0o750)?;
    set_mode(&keys_dir, 0o700)?;
    set_mode(&sock_dir, 0o2750)?;
    chown(&web_dir, Some(0), Some(1000))?;
    set_mode(&web_dir, 0o750)?;
    let index_html = web_dir.join("index.html");
    fs::write(&index_html, "privileged-handshake-ok")?;
    chown(&index_html, Some(0), Some(1000))?;
    set_mode(&index_html, 0o640)?;

    let cert = certs_dir.join("srv.crt");
    let key = keys_dir.join("srv.key");
    write_pair(
        &cert,
        &key,
        SERVER_ECDSA_P256_CERT_DER_B64,
        SERVER_ECDSA_P256_KEY_DER_B64,
    )?;
    chown(&keys_dir, Some(1000), Some(1000))?;
    chown(&key, Some(1000), Some(1000))?;
    chown(&sock_dir, Some(1000), Some(1001))?;

    let run_as_uid = |uid: u32,
                      gid: u32,
                      extra_groups: Option<&str>,
                      args: &[String]|
     -> Result<Output, String> {
        let mut cmd = Command::new("/usr/bin/setpriv");
        cmd.arg(format!("--reuid={uid}"))
            .arg(format!("--regid={gid}"));
        if let Some(g) = extra_groups {
            cmd.arg(format!("--groups={g}"));
        } else {
            cmd.arg("--clear-groups");
        }
        cmd.arg("--").arg(&cand).args(args);
        cmd.env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut guard = ChildGuard::new(cmd.spawn().map_err(|e| e.to_string())?);
        wait_child_with_timeout(&mut guard, Duration::from_secs(30))
    };

    let check_json_as = |uid: u32,
                         gid: u32,
                         extra_groups: Option<&str>,
                         extra: &[String]|
     -> Result<(Option<i32>, Value), String> {
        let mut args = vec![
            "keyd".into(),
            "--check-storage".into(),
            "--format".into(),
            "json".into(),
        ];
        args.extend_from_slice(extra);
        let out = run_as_uid(uid, gid, extra_groups, &args)?;
        let val: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            format!(
                "bad json (exit {:?}): {e}\nstdout={}\nstderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        })?;
        Ok((out.status.code(), val))
    };

    // Check the overlay-ancestor preflight profile as UID 1000.
    let sock = sock_dir.join("keyd.sock");
    let (code_ok, v_ok) = check_json_as(
        1000,
        1000,
        Some("1001"),
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
            "--allow-peer-user".into(),
            "1001".into(),
        ],
    )?;
    assert_eq!(code_ok, Some(0), "positive control failed: {v_ok}");
    assert_eq!(v_ok.get("passed").and_then(Value::as_bool), Some(true));
    assert_eq!(
        v_ok.pointer("/keys/0/profile").and_then(Value::as_str),
        Some("linux_overlay_ancestor")
    );
    assert_eq!(
        v_ok.pointer("/environment/worker_uid_comparison")
            .and_then(Value::as_str),
        Some("configured_uid_differs_from_keyd")
    );

    // Start the enforce daemon as UID 1000.
    let worker_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let worker_port = worker_listener.local_addr()?.port();
    drop(worker_listener);
    let split_cfg = root_base.join("split-priv.kdl");
    write_kdl(
        &split_cfg,
        &format!(
            r#"server {{
    listen "127.0.0.1:{worker_port}"
    tls {{
        key-isolation "split-daemon"
        keyd-socket "{}"
        cert "{}"
        key "{}"
    }}
}}
site "default.example.test" {{
    root "{}"
}}
"#,
            kdl_escape_path(&sock),
            kdl_escape_path(&cert),
            kdl_escape_path(&key),
            kdl_escape_path(&web_dir),
        ),
    )?;
    chown(&split_cfg, Some(0), Some(1000))?;
    set_mode(&split_cfg, 0o640)?;

    let mut live_keyd_cmd = Command::new("/usr/bin/setpriv");
    live_keyd_cmd
        .args(["--reuid=1000", "--regid=1000", "--groups=1001", "--"])
        .arg(&cand)
        .args([
            "keyd",
            "--key-storage",
            "enforce",
            "--socket",
            &sock.to_string_lossy(),
            "--config",
            &split_cfg.to_string_lossy(),
            "--allow-peer-user",
            "1001",
        ])
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut live_keyd = KeydProcess::spawn(&mut live_keyd_cmd, "setpriv keyd")?;
    let ready_timeout = Duration::from_secs(10);
    live_keyd.wait_ready(&sock, Instant::now() + ready_timeout, ready_timeout)?;

    // Verify that a connected root peer sees peer closure over UID-restricted keyd.sock.
    probe_unix_keyd_peer_closure(&sock, br#"{"op":"list_certs"}"#, Duration::from_secs(5))?;

    // Start the worker as UID 1001 and verify TLS 1.3 and the HTTP response.
    let mut live_worker = ChildGuard::new(
        Command::new("/usr/bin/setpriv")
            .args(["--reuid=1001", "--regid=1001", "--groups=1000", "--"])
            .arg(&cand)
            .args(["run", "--no-sandbox", &split_cfg.to_string_lossy()])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let tcp_deadline = Instant::now() + Duration::from_secs(10);
    let tcp_stream = loop {
        if let Ok(Some(st)) = live_worker.as_mut()?.try_wait() {
            let wout = wait_child_with_timeout(&mut live_worker, Duration::from_secs(5))?;
            return Err(format!(
                "UID 1001 split worker exited early ({:?}): stdout={} stderr={}",
                st.code(),
                String::from_utf8_lossy(&wout.stdout),
                String::from_utf8_lossy(&wout.stderr)
            )
            .into());
        }
        match std::net::TcpStream::connect(("127.0.0.1", worker_port)) {
            Ok(s) => break s,
            Err(_) if Instant::now() < tcp_deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("could not connect to split worker: {e}").into()),
        }
    };
    tcp_stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp_stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let expected_leaf = b64_decode(SERVER_ECDSA_P256_CERT_DER_B64)?;
    let cli_cfg = ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .dangerous()
    .with_custom_certificate_verifier(std::sync::Arc::new(ExactLeafVerifier {
        expected_leaf_der: expected_leaf,
    }))
    .with_no_client_auth();
    let sni = ServerName::try_from("default.example.test".to_owned())?;
    let conn = ClientConnection::new(std::sync::Arc::new(cli_cfg), sni)?;
    let mut tls = rustls::StreamOwned::new(conn, tcp_stream);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: default.example.test\r\nConnection: close\r\n\r\n")?;
    tls.flush()?;
    let mut http_resp = Vec::new();
    let _ = tls.read_to_end(&mut http_resp);
    let resp_str = String::from_utf8_lossy(&http_resp);
    assert!(
        resp_str.contains("200 OK") && resp_str.contains("privileged-handshake-ok"),
        "expected verified TLS 1.3 HTTP 200 from UID 1001 split worker, got: {resp_str:?}"
    );
    drop(tls);

    send_sigterm(&live_worker)?;
    let worker_out = wait_child_with_timeout(&mut live_worker, Duration::from_secs(10))?;
    assert_eq!(worker_out.status.code(), Some(0));

    live_keyd.send_sigterm()?;
    let live_out = live_keyd.wait_with_timeout(Duration::from_secs(10))?;
    assert_eq!(live_out.status.code(), Some(0));
    match fs::symlink_metadata(&sock) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Ok(_) => {
            let _ = fs::remove_file(&sock);
            return Err(format!(
                "live keyd socket '{}' remained on disk after clean shutdown",
                sock.display()
            )
            .into());
        }
        Err(err) => {
            return Err(format!(
                "failed to inspect live keyd socket '{}' after shutdown: {err}",
                sock.display()
            )
            .into());
        }
    }
    let live_stdout = String::from_utf8(live_out.stdout)?;
    assert!(
        live_stdout.contains("keyd rejected Unix peer with unauthorized UID/GID"),
        "missing unauthorized Unix peer rejection record in live keyd stdout: {live_stdout:?}"
    );
    assert!(
        String::from_utf8(live_out.stderr)?.contains("INFO key_storage_enforced mode=\"enforce\""),
        "missing enforce summary in live keyd stderr"
    );
    let mut shutdown_lines = live_stdout
        .lines()
        .filter(|line| line.contains("shutting down miraserve-keyd"));
    let shutdown_line = shutdown_lines.next().ok_or_else(|| {
        format!("missing keyd shutdown record in live keyd stdout: {live_stdout:?}")
    })?;
    assert!(
        shutdown_lines.next().is_none(),
        "expected a single keyd shutdown record in live keyd stdout: {live_stdout:?}"
    );
    let mut signature_values = shutdown_line
        .split_whitespace()
        .filter_map(|token| token.strip_prefix("signatures_served="));
    assert_eq!(
        signature_values.next(),
        Some("1"),
        "expected keyd shutdown record to report signatures_served=1, got: {shutdown_line:?}"
    );
    assert_eq!(
        signature_values.next(),
        None,
        "expected a single signatures_served field in keyd shutdown record, got: {shutdown_line:?}"
    );

    // Check root refusal with --dev-tls and a malformed endpoint.
    let out_root = run_oneshot_cmd(
        &cand,
        work,
        &[
            "keyd".into(),
            "--check-storage".into(),
            "--format".into(),
            "json".into(),
            "--socket".into(),
            "tcp://192.0.2.1:9444".into(),
            "--dev-tls".into(),
        ],
        &[],
    )?;
    assert_eq!(out_root.status.code(), Some(1));
    let vr: Value = serde_json::from_slice(&out_root.stdout)?;
    assert_eq!(
        vr.pointer("/global_error/reason").and_then(Value::as_str),
        Some("running_as_root")
    );

    // 3. 0640 root:1001 with SupplementaryGroups=1001 -> key_file_owner_mismatch
    let root_key = keys_dir.join("root-owned.key");
    fs::copy(&key, &root_key)?;
    chown(&root_key, Some(0), Some(1001))?;
    set_mode(&root_key, 0o640)?;
    let (c_own, v_own) = check_json_as(
        1000,
        1000,
        Some("1001"),
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            root_key.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_own, Some(1));
    assert_eq!(
        v_own.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_file_owner_mismatch")
    );
    fs::remove_file(&root_key)?;

    // 4. Untrusted ancestor owner (uid 1001) -> ancestor_owner_untrusted
    let untrusted_anc = root_base.join("untrusted_anc");
    let untrusted_keys = untrusted_anc.join("keys");
    create_dir_0700(&untrusted_anc)?;
    create_dir_0700(&untrusted_keys)?;
    chown(&untrusted_anc, Some(1001), Some(1000))?;
    set_mode(&untrusted_anc, 0o750)?;
    chown(&untrusted_keys, Some(1000), Some(1000))?;
    set_mode(&untrusted_keys, 0o700)?;
    let uk = untrusted_keys.join("k.key");
    fs::copy(&key, &uk)?;
    chown(&uk, Some(1000), Some(1000))?;
    set_mode(&uk, 0o600)?;
    let (c_ua, v_ua) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            uk.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_ua, Some(1));
    assert_eq!(
        v_ua.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("ancestor_owner_untrusted")
    );

    // 5. 0711 root ancestor -> ancestor_permission_denied
    let xonly_anc = root_base.join("xonly_anc");
    let xonly_keys = xonly_anc.join("keys");
    create_dir_0700(&xonly_anc)?;
    create_dir_0700(&xonly_keys)?;
    set_mode(&xonly_anc, 0o711)?;
    set_mode(&xonly_keys, 0o700)?;
    chown(&xonly_keys, Some(1000), Some(1000))?;
    let xk = xonly_keys.join("k.key");
    fs::copy(&key, &xk)?;
    chown(&xk, Some(1000), Some(1000))?;
    set_mode(&xk, 0o600)?;
    let (c_xo, v_xo) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            xk.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_xo, Some(1));
    assert_eq!(
        v_xo.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("ancestor_permission_denied")
    );

    // 6. Sticky `/tmp` ancestor -> ancestor_writable using a nominal child path (no /tmp mutation).
    let (c_st, v_st) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            "/tmp/miraserve-nominal-keys/k.key".into(),
        ],
    )?;
    assert_eq!(c_st, Some(1));
    assert_eq!(
        v_st.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("ancestor_writable")
    );
    assert_eq!(
        v_st.pointer("/keys/0/checks_completed")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );

    // 7. Overlayfs key parent (exclusively created private dir under container `/` overlayfs)
    let ov_keys = loop {
        let p = PathBuf::from(format!(
            "/ms-ov-keys-{}-{}",
            std::process::id(),
            random_hex_16()?
        ));
        match create_dir_0700(&p) {
            Ok(()) => break p,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
    };
    let _ov_cleanup = OwnedDirCleanup(ov_keys.clone());
    chown(&ov_keys, Some(1000), Some(1000))?;
    let ov_k = ov_keys.join("k.key");
    fs::copy(&key, &ov_k)?;
    chown(&ov_k, Some(1000), Some(1000))?;
    set_mode(&ov_k, 0o600)?;
    let (c_ov, v_ov) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            ov_k.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_ov, Some(1));
    assert_eq!(
        v_ov.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_dir_fs_unsupported")
    );

    // 8. Same-FS single-file `mount --bind` onto key leaf -> key_file_mount_mismatch
    let bind_src = root_base.join("bind_src.key");
    let bind_dst = keys_dir.join("bound_same_fs.key");
    fs::copy(&key, &bind_src)?;
    fs::write(&bind_dst, "")?;
    chown(&bind_src, Some(1000), Some(1000))?;
    chown(&bind_dst, Some(1000), Some(1000))?;
    set_mode(&bind_src, 0o600)?;
    set_mode(&bind_dst, 0o600)?;
    assert!(
        Command::new("/usr/bin/mount")
            .args([
                "--bind",
                &bind_src.to_string_lossy(),
                &bind_dst.to_string_lossy()
            ])
            .status()?
            .success()
    );
    let (c_bm, v_bm) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            bind_dst.to_string_lossy().into_owned(),
        ],
    )?;
    let _ = Command::new("/usr/bin/umount").arg(&bind_dst).status();
    let _ = fs::remove_file(&bind_dst);
    let _ = fs::remove_file(&bind_src);
    assert_eq!(c_bm, Some(1));
    assert_eq!(
        v_bm.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_file_mount_mismatch")
    );

    // 9. Distinct-device single-file `mount --bind` from a second tmpfs -> key_file_device_mismatch
    let second_tmpfs = root_base.join("tmpfs2");
    create_dir_0700(&second_tmpfs)?;
    assert!(
        Command::new("/usr/bin/mount")
            .args([
                "-t",
                "tmpfs",
                "-o",
                "mode=0700",
                "tmpfs",
                &second_tmpfs.to_string_lossy(),
            ])
            .status()?
            .success()
    );
    chown(&second_tmpfs, Some(0), Some(0))?;
    let dev_src = second_tmpfs.join("other_dev.key");
    let dev_dst = keys_dir.join("bound_other_dev.key");
    fs::copy(&key, &dev_src)?;
    fs::write(&dev_dst, "")?;
    chown(&dev_src, Some(1000), Some(1000))?;
    chown(&dev_dst, Some(1000), Some(1000))?;
    set_mode(&dev_src, 0o600)?;
    set_mode(&dev_dst, 0o600)?;
    assert!(
        Command::new("/usr/bin/mount")
            .args([
                "--bind",
                &dev_src.to_string_lossy(),
                &dev_dst.to_string_lossy()
            ])
            .status()?
            .success()
    );
    let (c_dm, v_dm) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            dev_dst.to_string_lossy().into_owned(),
        ],
    )?;
    let _ = Command::new("/usr/bin/umount").arg(&dev_dst).status();
    let _ = Command::new("/usr/bin/umount").arg(&second_tmpfs).status();
    let _ = fs::remove_file(&dev_dst);
    assert_eq!(c_dm, Some(1));
    assert_eq!(
        v_dm.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_file_device_mismatch")
    );

    // 10. Real local POSIX mount where kernel fgetxattr returns EOPNOTSUPP (`mount -t ramfs`):
    //     tests BOTH `key_dir_acl_inspection_unavailable` AND last-ancestor
    //     `ancestor_acl_inspection_unavailable` (with exact completed ancestor predicates).
    let ramfs_mnt = root_base.join("ramfs_noacl");
    create_dir_0700(&ramfs_mnt)?;
    assert!(
        Command::new("/usr/bin/mount")
            .args([
                "-t",
                "ramfs",
                "-o",
                "mode=0700",
                "ramfs",
                &ramfs_mnt.to_string_lossy(),
            ])
            .status()?
            .success()
    );
    chown(&ramfs_mnt, Some(1000), Some(1000))?;
    let rk_direct = ramfs_mnt.join("k.key");
    fs::copy(&key, &rk_direct)?;
    chown(&rk_direct, Some(1000), Some(1000))?;
    set_mode(&rk_direct, 0o600)?;
    let (c_na_dir, v_na_dir) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            rk_direct.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_na_dir, Some(1));
    assert_eq!(
        v_na_dir.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_dir_acl_inspection_unavailable")
    );

    let ramfs_sub = ramfs_mnt.join("keys");
    create_dir_0700(&ramfs_sub)?;
    chown(&ramfs_sub, Some(1000), Some(1000))?;
    set_mode(&ramfs_sub, 0o700)?;
    let rk_sub = ramfs_sub.join("k.key");
    fs::copy(&key, &rk_sub)?;
    chown(&rk_sub, Some(1000), Some(1000))?;
    set_mode(&rk_sub, 0o600)?;
    let (c_na_anc, v_na_anc) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            rk_sub.to_string_lossy().into_owned(),
        ],
    )?;
    let _ = Command::new("/usr/bin/umount").arg(&ramfs_mnt).status();
    assert_eq!(c_na_anc, Some(1));
    assert_eq!(
        v_na_anc.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("ancestor_acl_inspection_unavailable")
    );
    assert_eq!(
        v_na_anc.pointer("/keys/0/checks_completed"),
        Some(&serde_json::json!([
            "ancestor_owner_mode",
            "ancestor_local_fs",
            "ancestor_overlay_mount_id"
        ]))
    );

    // 11. Live POSIX default & access ACL xattrs via CLI --check-storage
    let named_def_acl = [
        2_u32.to_le_bytes().as_slice(),
        &[1, 0, 7, 0, 0xff, 0xff, 0xff, 0xff],
        &[2, 0, 5, 0, 0xe9, 0x03, 0x00, 0x00],
        &[4, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        &[16, 0, 5, 0, 0xff, 0xff, 0xff, 0xff],
        &[32, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
    ]
    .concat();
    setxattr(
        &keys_dir,
        "system.posix_acl_default",
        &named_def_acl,
        XattrFlags::empty(),
    )?;
    let (c_def, v_def) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
        ],
    )?;
    let _ = removexattr(&keys_dir, "system.posix_acl_default");
    assert_eq!(c_def, Some(1));
    assert_eq!(
        v_def.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_dir_default_acl_disallowed")
    );

    let named_file_acl = [
        2_u32.to_le_bytes().as_slice(),
        &[1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff],
        &[2, 0, 4, 0, 0xe9, 0x03, 0x00, 0x00],
        &[4, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        &[16, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        &[32, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
    ]
    .concat();
    setxattr(
        &key,
        "system.posix_acl_access",
        &named_file_acl,
        XattrFlags::empty(),
    )?;
    let (c_facc, v_facc) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            key.to_string_lossy().into_owned(),
        ],
    )?;
    let _ = removexattr(&key, "system.posix_acl_access");
    set_mode(&key, 0o600)?;
    assert_eq!(c_facc, Some(1));
    assert_eq!(
        v_facc.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_file_acl_disallowed")
    );

    // 12. Non-identity user namespace with NONZERO effective UID (uid 1000) -> uid_map_not_identity
    let mut userns_guard = ChildGuard::new(
        Command::new("/usr/bin/unshare")
            .args(["--user", "--map-user=1000", "--map-group=1000", "--"])
            .arg(&cand)
            .args(["keyd", "--check-storage", "--format", "json", "--dev-tls"])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let out_userns = wait_child_with_timeout(&mut userns_guard, Duration::from_secs(30))?;
    assert_eq!(out_userns.status.code(), Some(1));
    let vu: Value = serde_json::from_slice(&out_userns.stdout)?;
    assert_eq!(
        vu.pointer("/global_error/reason").and_then(Value::as_str),
        Some("uid_map_not_identity")
    );

    // Check the configured overflow UID.
    let (c_ove, v_ove) = check_json_as(overflow_uid, overflow_uid, None, &["--dev-tls".into()])?;
    assert_eq!(c_ove, Some(1));
    assert_eq!(
        v_ove
            .pointer("/global_error/reason")
            .and_then(Value::as_str),
        Some("overflow_uid_matches_keyd")
    );

    let ov_file = keys_dir.join("overflow-owned.key");
    fs::copy(&key, &ov_file)?;
    chown(&ov_file, Some(overflow_uid), Some(overflow_uid))?;
    set_mode(&ov_file, 0o644)?;
    let (c_ovf, v_ovf) = check_json_as(
        1000,
        1000,
        None,
        &[
            "--socket".into(),
            sock.to_string_lossy().into_owned(),
            "--cert".into(),
            cert.to_string_lossy().into_owned(),
            "--key".into(),
            ov_file.to_string_lossy().into_owned(),
        ],
    )?;
    assert_eq!(c_ovf, Some(1));
    assert_eq!(
        v_ovf.pointer("/keys/0/reason").and_then(Value::as_str),
        Some("key_file_overflow_uid")
    );

    Ok(())
}

/// Runs an ephemeral preflight in a transient systemd unit.
#[cfg(target_os = "linux")]
#[ignore = "requires systemd, the keyd account and unit, and permission to start a transient unit"]
#[test]
fn keyd_systemd_transient_dev_preflight() -> TestResult {
    assert!(
        Path::new("/run/systemd/system").is_dir(),
        "requires a systemd-booted Linux host (/run/systemd/system missing)"
    );
    let st = Command::new("systemctl")
        .args(["is-system-running", "--wait"])
        .status()?;
    assert!(st.success(), "systemd is not running cleanly");
    let cat_keyd = Command::new("systemctl")
        .args(["cat", "miraserve-keyd.service"])
        .output()?;
    assert!(
        cat_keyd.status.success(),
        "miraserve-keyd.service must be installed on the systemd test host"
    );
    let cand = candidate_bin();
    let mut tr_guard = ChildGuard::new(
        Command::new("systemd-run")
            .args([
                "--wait",
                "--pipe",
                "--collect",
                "-p",
                "User=miraserve-keyd",
                "-p",
                "Group=miraserve-keyd",
                "-p",
                "ProtectSystem=strict",
                "-p",
                "ProtectHome=yes",
                "-p",
                "PrivateTmp=yes",
                "-p",
                "PrivateDevices=yes",
                "-p",
                "NoNewPrivileges=yes",
                "-p",
                "RestrictSUIDSGID=yes",
                "--",
            ])
            .arg(&cand)
            .args(["keyd", "--check-storage", "--format", "json", "--dev-tls"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let tr = wait_child_with_timeout(&mut tr_guard, Duration::from_secs(30))?;
    assert!(
        tr.status.success(),
        "transient systemd-run preflight failed: stdout={} stderr={}",
        String::from_utf8_lossy(&tr.stdout),
        String::from_utf8_lossy(&tr.stderr)
    );
    let v: Value = serde_json::from_slice(&tr.stdout)?;
    assert_eq!(v.get("passed").and_then(Value::as_bool), Some(true));
    assert_eq!(
        v.pointer("/environment/note").and_then(Value::as_str),
        Some(
            "Run the check with the deployed service's identity, supplementary groups, and mount view. Enforce-mode startup repeats the storage checks."
        )
    );
    Ok(())
}
