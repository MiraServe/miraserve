//! Separate-process `miraserve` binary startup tests verifying ACME P-384 cache loading
//! from a bundle-only cache (`.crt`/`.key` removed) and a legacy-pair-only cache
//! (`.bundle.pem` removed).

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use miraserve_config::{AcmeChallenge, AcmeConfig};
use miraserve_tls::{
    AcmeChallengeStore, AcmeManager, DynamicCertResolver, build_crypto_provider,
    generate_dev_cert_pem, load_certified_key_from_pem, sha256_hex,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
    SignatureScheme, StreamOwned,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const OID_ID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_EXT_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1D, 0x0E];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
const OID_EXT_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
const OID_EXT_AUTH_KEY_ID: &[u8] = &[0x55, 0x1D, 0x23];
const OID_EXT_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
const OID_KP_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

static SEQ: AtomicU64 = AtomicU64::new(0);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(unix)]
const READY_STATUS_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);
const REAP_TIMEOUT: Duration = Duration::from_secs(5);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
const MOCK_CA_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MOCK_CA_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);
const ACME_OP_TIMEOUT: Duration = Duration::from_secs(30);
const HTTPS_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

fn candidate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

fn kdl_escape_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn create_dir_with_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn write_file_with_mode(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "miraserve-p384-cache-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        create_dir_with_mode(&path, 0o755)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
    reap_failure_reported: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            reap_failure_reported: false,
        }
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(c) = self.child.as_mut() else {
            return Ok(None);
        };
        let status = c.try_wait()?;
        if status.is_some() {
            self.child = None;
            self.reap_failure_reported = false;
        }
        Ok(status)
    }

    #[cfg(not(unix))]
    fn send_stop(&mut self) -> std::io::Result<()> {
        let c = self.child.as_mut().ok_or_else(|| {
            std::io::Error::new(ErrorKind::InvalidInput, "child process handle is missing")
        })?;
        c.kill()
    }

    /// Terminates and reaps the child under a bounded deadline while keeping the child inside the
    /// guard until `try_wait()` confirms exit.
    fn kill_and_reap(&mut self, timeout: Duration) -> Result<(), String> {
        let Some(c) = self.child.as_mut() else {
            return Ok(());
        };
        if matches!(c.try_wait(), Ok(Some(_))) {
            self.child = None;
            self.reap_failure_reported = false;
            return Ok(());
        }
        let kill_err = c.kill().err();
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                self.reap_failure_reported = true;
                return Err(match kill_err {
                    Some(kerr) => format!(
                        "failed to kill child ({kerr}) and child did not exit within {timeout:?}"
                    ),
                    None => format!("child did not exit within {timeout:?} after kill"),
                });
            }
            match c.try_wait() {
                Ok(Some(_)) => {
                    self.child = None;
                    self.reap_failure_reported = false;
                    return Ok(());
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        self.reap_failure_reported = true;
                        return Err(match kill_err {
                            Some(kerr) => format!(
                                "failed to kill child ({kerr}) and child did not exit within {timeout:?}"
                            ),
                            None => format!("child did not exit within {timeout:?} after kill"),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(remaining.min(Duration::from_millis(20)));
                }
                Err(err) => {
                    self.reap_failure_reported = true;
                    return Err(match kill_err {
                        Some(kerr) => format!(
                            "failed to kill child ({kerr}) and try_wait failed while reaping: {err}"
                        ),
                        None => format!("try_wait failed while reaping child after kill: {err}"),
                    });
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.child.is_none() {
            return;
        }
        if self.reap_failure_reported {
            if let Some(c) = self.child.as_mut()
                && matches!(c.try_wait(), Ok(Some(_)))
            {
                self.child = None;
            }
            return;
        }
        let reap_res = self.kill_and_reap(REAP_TIMEOUT);
        if let Err(err) = &reap_res {
            eprintln!("ChildGuard drop failed to reap child: {err}");
        }
        if !thread::panicking() {
            assert!(
                reap_res.is_ok(),
                "ChildGuard drop failed to reap child: {}",
                reap_res.err().unwrap_or_default()
            );
        }
    }
}

struct PipeReader {
    thread: JoinHandle<()>,
    done_rx: mpsc::Receiver<(Instant, std::io::Result<Vec<u8>>)>,
    snapshot: Arc<Mutex<Vec<u8>>>,
    finished: Arc<AtomicBool>,
}

impl PipeReader {
    fn snapshot_lossy(&self) -> String {
        self.snapshot.try_lock().map_or_else(
            |_| "<output lock busy>".to_owned(),
            |guard| String::from_utf8_lossy(&guard).into_owned(),
        )
    }

    fn is_finished(&self) -> bool {
        self.finished.load(Ordering::SeqCst)
    }
}

enum ReadyEvent {
    Ready,
    Eof,
    ReadError(String),
}

fn spawn_pipe_reader<R>(mut pipe: R) -> PipeReader
where
    R: std::io::Read + Send + 'static,
{
    let (done_tx, done_rx) = mpsc::channel::<(Instant, std::io::Result<Vec<u8>>)>();
    let snapshot = Arc::new(Mutex::new(Vec::new()));
    let snap_writer = Arc::clone(&snapshot);
    let finished = Arc::new(AtomicBool::new(false));
    let finished_writer = Arc::clone(&finished);
    let thread = thread::spawn(move || {
        let mut all = Vec::new();
        let mut chunk = [0_u8; 4096];
        let res = loop {
            match pipe.read(&mut chunk) {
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
                Err(err) => break Err(err),
            }
        };
        drop(pipe);
        let completed_at = Instant::now();
        let _ = done_tx.send((completed_at, res));
        finished_writer.store(true, Ordering::SeqCst);
    });
    PipeReader {
        thread,
        done_rx,
        snapshot,
        finished,
    }
}

fn spawn_ready_line_reader<R, F>(
    pipe: R,
    is_ready_line: F,
) -> (PipeReader, mpsc::Receiver<ReadyEvent>)
where
    R: std::io::Read + Send + 'static,
    F: Fn(&[u8]) -> bool + Send + 'static,
{
    let (ready_tx, ready_rx) = mpsc::channel::<ReadyEvent>();
    let (done_tx, done_rx) = mpsc::channel::<(Instant, std::io::Result<Vec<u8>>)>();
    let snapshot = Arc::new(Mutex::new(Vec::new()));
    let snap_writer = Arc::clone(&snapshot);
    let finished = Arc::new(AtomicBool::new(false));
    let finished_writer = Arc::clone(&finished);
    let thread = thread::spawn(move || {
        let mut reader = BufReader::new(pipe);
        let mut all = Vec::new();
        let mut signaled = false;
        let res = loop {
            let mut line = Vec::new();
            let read_res = loop {
                match reader.read_until(b'\n', &mut line) {
                    Err(err) if err.kind() == ErrorKind::Interrupted => {}
                    other => break other,
                }
            };
            match read_res {
                Ok(0) => {
                    if !line.is_empty() {
                        all.extend_from_slice(&line);
                        if let Ok(mut guard) = snap_writer.lock() {
                            guard.extend_from_slice(&line);
                        }
                        if !signaled && is_ready_line(&line) {
                            signaled = true;
                            let _ = ready_tx.send(ReadyEvent::Ready);
                        }
                    }
                    break Ok(all);
                }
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
                    break Err(err);
                }
            }
        };
        drop(reader);
        let completed_at = Instant::now();
        if !signaled {
            let _ = ready_tx.send(ReadyEvent::Eof);
        }
        let _ = done_tx.send((completed_at, res));
        finished_writer.store(true, Ordering::SeqCst);
    });
    (
        PipeReader {
            thread,
            done_rx,
            snapshot,
            finished,
        },
        ready_rx,
    )
}

enum ReaderFinish {
    Done(Result<std::io::Result<Vec<u8>>, String>),
    TimedOut(String),
}

fn finish_reader_until(reader: PipeReader, deadline: Instant, label: &str) -> ReaderFinish {
    let PipeReader {
        thread,
        done_rx,
        snapshot,
        finished: _,
    } = reader;
    let snapshot_lossy = || {
        snapshot.try_lock().map_or_else(
            |_| "<output lock busy>".to_owned(),
            |guard| String::from_utf8_lossy(&guard).into_owned(),
        )
    };
    let finish = if Instant::now() >= deadline {
        ReaderFinish::TimedOut(snapshot_lossy())
    } else {
        match done_rx.try_recv() {
            Ok((completed_at, io_res)) => {
                if completed_at >= deadline || Instant::now() >= deadline {
                    ReaderFinish::TimedOut(snapshot_lossy())
                } else {
                    ReaderFinish::Done(Ok(io_res))
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => ReaderFinish::Done(Err(format!(
                "{label} worker disconnected before completion"
            ))),
            Err(mpsc::TryRecvError::Empty) => {
                let now = Instant::now();
                if now >= deadline {
                    ReaderFinish::TimedOut(snapshot_lossy())
                } else {
                    let remaining = deadline.saturating_duration_since(now);
                    match done_rx.recv_timeout(remaining) {
                        Ok((completed_at, io_res)) => {
                            if completed_at >= deadline || Instant::now() >= deadline {
                                ReaderFinish::TimedOut(snapshot_lossy())
                            } else {
                                ReaderFinish::Done(Ok(io_res))
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => ReaderFinish::Done(Err(
                            format!("{label} worker disconnected before completion"),
                        )),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            ReaderFinish::TimedOut(snapshot_lossy())
                        }
                    }
                }
            }
        }
    };
    drop(thread);
    finish
}

fn format_finished_stream(res: &Result<std::io::Result<Vec<u8>>, String>) -> String {
    match res {
        Ok(Ok(bytes)) => String::from_utf8_lossy(bytes).into_owned(),
        Ok(Err(err)) => format!("<read error: {err}>"),
        Err(msg) => format!("<{msg}>"),
    }
}

fn drain_or_drop_reader(reader: PipeReader, deadline: Instant, label: &str) -> String {
    match finish_reader_until(reader, deadline, label) {
        ReaderFinish::Done(res) => format_finished_stream(&res),
        ReaderFinish::TimedOut(snap) => snap,
    }
}

fn cleanup_child_and_readers(
    guard: &mut ChildGuard,
    out_reader: PipeReader,
    err_reader: PipeReader,
) -> (String, String, Result<(), String>) {
    let reap_res = guard.kill_and_reap(REAP_TIMEOUT);
    let drain_deadline = Instant::now() + PIPE_DRAIN_TIMEOUT;
    let out_snap = drain_or_drop_reader(out_reader, drain_deadline, "stdout reader");
    let err_snap = drain_or_drop_reader(err_reader, drain_deadline, "stderr reader");
    (out_snap, err_snap, reap_res)
}

fn format_reap_suffix(reap_res: &Result<(), String>) -> String {
    match reap_res {
        Ok(()) => String::new(),
        Err(err) => format!("; reap failed: {err}"),
    }
}

fn collect_readers_until(
    status: ExitStatus,
    out_reader: PipeReader,
    err_reader: PipeReader,
    deadline: Instant,
    label: &str,
) -> Result<Output, String> {
    let out_done = match finish_reader_until(out_reader, deadline, &format!("{label} stdout")) {
        ReaderFinish::Done(result) => result,
        ReaderFinish::TimedOut(out_snap) => {
            let err_snap = err_reader.snapshot_lossy();
            drop(err_reader);
            return Err(format!(
                "{label} stdout pipe did not reach EOF before deadline (exit {status})\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
            ));
        }
    };
    let err_done = match finish_reader_until(err_reader, deadline, &format!("{label} stderr")) {
        ReaderFinish::Done(result) => result,
        ReaderFinish::TimedOut(err_snap) => {
            let out_fmt = format_finished_stream(&out_done);
            return Err(format!(
                "{label} stderr pipe did not reach EOF before deadline (exit {status})\nstdout:\n{out_fmt}\nstderr:\n{err_snap}"
            ));
        }
    };
    match (out_done, err_done) {
        (Ok(Ok(stdout)), Ok(Ok(stderr))) => Ok(Output {
            status,
            stdout,
            stderr,
        }),
        (out_res, err_res) => Err(format!(
            "{label} output capture failed (exit {status})\nstdout:\n{}\nstderr:\n{}",
            format_finished_stream(&out_res),
            format_finished_stream(&err_res),
        )),
    }
}

fn wait_child_until(
    guard: &mut ChildGuard,
    out_reader: PipeReader,
    err_reader: PipeReader,
    deadline: Instant,
    label: &str,
) -> Result<Output, String> {
    let status = loop {
        if Instant::now() >= deadline {
            let (out_snap, err_snap, reap_res) =
                cleanup_child_and_readers(guard, out_reader, err_reader);
            let reap_suffix = format_reap_suffix(&reap_res);
            return Err(format!(
                "{label} did not exit before deadline{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
            ));
        }
        match guard.try_wait() {
            Ok(Some(st)) => {
                if Instant::now() >= deadline {
                    let (out_snap, err_snap, reap_res) =
                        cleanup_child_and_readers(guard, out_reader, err_reader);
                    let reap_suffix = format_reap_suffix(&reap_res);
                    return Err(format!(
                        "{label} did not exit before deadline (observed exit {st} after deadline){reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                    ));
                }
                break st;
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let (out_snap, err_snap, reap_res) =
                        cleanup_child_and_readers(guard, out_reader, err_reader);
                    let reap_suffix = format_reap_suffix(&reap_res);
                    return Err(format!(
                        "{label} did not exit before deadline{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(20)));
            }
            Err(err) => {
                let (out_snap, err_snap, reap_res) =
                    cleanup_child_and_readers(guard, out_reader, err_reader);
                let reap_suffix = format_reap_suffix(&reap_res);
                return Err(format!(
                    "{label} try_wait failed: {err}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                ));
            }
        }
    };
    collect_readers_until(status, out_reader, err_reader, deadline, label)
}

fn test_acme_cache_stem(domain: &str) -> String {
    let lower = domain.to_ascii_lowercase();
    let safe_prefix: String = lower
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let full = sha256_hex(lower.as_bytes());
    let short_hash = full.get(..16).unwrap_or("0000000000000000");
    format!("{safe_prefix}_{short_hash}")
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x82);
        out.push(u8::try_from((len >> 8) & 0xFF).unwrap_or(0));
        out.push(u8::try_from(len & 0xFF).unwrap_or(0));
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x31, &body)
}

fn der_integer_u64(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let slice = be.get(first_nz..).unwrap_or(&[0]);
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice.first().is_some_and(|&b| (b & 0x80) != 0) {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_oid(raw_oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, raw_oid)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[&der_oid(OID_COMMON_NAME), &der_tlv(0x0C, cn.as_bytes())]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_ecdsa_sha256_alg_id() -> Vec<u8> {
    der_seq(&[&der_oid(OID_ECDSA_WITH_SHA256)])
}

fn format_utc_time(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let yy = year.rem_euclid(100);
    format!("{yy:02}{m:02}{d:02}{hour:02}{min:02}{sec:02}Z")
}

fn der_validity(not_before_unix: i64, not_after_unix: i64) -> Vec<u8> {
    let nb = format_utc_time(not_before_unix);
    let na = format_utc_time(not_after_unix);
    der_seq(&[&der_tlv(0x17, nb.as_bytes()), &der_tlv(0x17, na.as_bytes())])
}

fn der_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid_tlv = der_oid(oid);
    let val_tlv = der_octet_string(value_der);
    if critical {
        let crit = der_tlv(0x01, &[0xFF]);
        der_seq(&[&oid_tlv, &crit, &val_tlv])
    } else {
        der_seq(&[&oid_tlv, &val_tlv])
    }
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    content: &'a [u8],
    rest: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, String> {
    let tag = *input.first().ok_or("truncated DER TLV tag")?;
    let len_byte = *input.get(1).ok_or("truncated DER TLV length")?;
    let (hdr_len, content_len) = if (len_byte & 0x80) == 0 {
        (2_usize, usize::from(len_byte))
    } else {
        let n_octets = usize::from(len_byte & 0x7F);
        if n_octets == 0 || n_octets > 4 {
            return Err(format!("unsupported DER length octet count {n_octets}"));
        }
        let len_bytes = input
            .get(2..2 + n_octets)
            .ok_or("truncated DER multi-byte length")?;
        let mut acc = 0_usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        (2 + n_octets, acc)
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or("DER TLV length overflow")?;
    let full = input.get(..end).ok_or("truncated DER TLV value")?;
    let content = input.get(hdr_len..end).ok_or("truncated DER TLV content")?;
    let rest = input.get(end..).unwrap_or(&[]);
    Ok(DerTlv {
        tag,
        full,
        content,
        rest,
    })
}

fn extract_spki_from_cert_der(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let outer = read_der_tlv(cert_der)?;
    if outer.tag != 0x30 || !outer.rest.is_empty() {
        return Err("certificate is not a single DER SEQUENCE".to_owned());
    }
    let tbs = read_der_tlv(outer.content)?;
    if tbs.tag != 0x30 {
        return Err("TBSCertificate is not a DER SEQUENCE".to_owned());
    }
    let mut cursor = tbs.content;
    if cursor.first() == Some(&0xA0) {
        cursor = read_der_tlv(cursor)?.rest;
    }
    for _ in 0..5 {
        cursor = read_der_tlv(cursor)?.rest;
    }
    let spki = read_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return Err("SubjectPublicKeyInfo is not a DER SEQUENCE".to_owned());
    }
    Ok(spki.full.to_vec())
}

fn extract_spki_from_csr_der(csr_der: &[u8]) -> Result<Vec<u8>, String> {
    let outer = read_der_tlv(csr_der)?;
    if outer.tag != 0x30 || !outer.rest.is_empty() {
        return Err("CSR is not a single DER SEQUENCE".to_owned());
    }
    let cri = read_der_tlv(outer.content)?;
    if cri.tag != 0x30 {
        return Err("CertificationRequestInfo is not a DER SEQUENCE".to_owned());
    }
    // Skip version and subject.
    let mut cursor = cri.content;
    for _ in 0..2 {
        cursor = read_der_tlv(cursor)?.rest;
    }
    let spki = read_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return Err("CSR SubjectPublicKeyInfo is not a DER SEQUENCE".to_owned());
    }
    Ok(spki.full.to_vec())
}

fn verify_p384_spki(spki_der: &[u8]) -> Result<(), String> {
    let spki = read_der_tlv(spki_der)?;
    if spki.tag != 0x30 || !spki.rest.is_empty() {
        return Err("SubjectPublicKeyInfo is not a single DER SEQUENCE".to_owned());
    }
    let alg_id = read_der_tlv(spki.content)?;
    if alg_id.tag != 0x30 {
        return Err("SPKI AlgorithmIdentifier is not a DER SEQUENCE".to_owned());
    }
    let key_type_oid = read_der_tlv(alg_id.content)?;
    if key_type_oid.tag != 0x06 || key_type_oid.content != OID_ID_EC_PUBLIC_KEY {
        return Err("SPKI AlgorithmIdentifier algorithm is not id-ecPublicKey".to_owned());
    }
    let curve_oid = read_der_tlv(key_type_oid.rest)?;
    if curve_oid.tag != 0x06 || curve_oid.content != OID_SECP384R1 || !curve_oid.rest.is_empty() {
        return Err("SPKI AlgorithmIdentifier named curve is not secp384r1".to_owned());
    }
    let pub_key = read_der_tlv(alg_id.rest)?;
    if pub_key.tag != 0x03 || !pub_key.rest.is_empty() {
        return Err("SPKI subjectPublicKey is not a single DER BIT STRING".to_owned());
    }
    // Uncompressed P-384 point: 0 unused bits + 0x04 + 48-byte X + 48-byte Y = 98 bytes.
    if pub_key.content.len() != 98
        || pub_key.content.first() != Some(&0x00)
        || pub_key.content.get(1) != Some(&0x04)
    {
        return Err(format!(
            "SPKI subjectPublicKey is not an uncompressed P-384 point (len={})",
            pub_key.content.len()
        ));
    }
    Ok(())
}

fn b64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = *chunk.first().unwrap_or(&0);
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let idx = |shift: u32| usize::try_from((n >> shift) & 0x3F).unwrap_or(0);
        out.push(char::from(*TABLE.get(idx(18)).unwrap_or(&b'A')));
        out.push(char::from(*TABLE.get(idx(12)).unwrap_or(&b'A')));
        if chunk.len() > 1 {
            out.push(char::from(*TABLE.get(idx(6)).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(*TABLE.get(idx(0)).unwrap_or(&b'A')));
        } else {
            out.push('=');
        }
    }
    out
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0_u32;
    let mut bits = 0_u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return Err(format!("invalid base64url byte {b}")),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xFF).unwrap_or(0));
        }
    }
    Ok(out)
}

fn wrap_pem(label: &str, der: &[u8]) -> String {
    let b64 = b64_encode_std(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn sha256_prefix_20(data: &[u8]) -> Vec<u8> {
    let hex = sha256_hex(data);
    let mut out = Vec::with_capacity(20);
    for pair in hex.as_bytes().as_chunks::<2>().0.iter().take(20) {
        if let Ok(s) = std::str::from_utf8(pair)
            && let Ok(byte) = u8::from_str_radix(s, 16)
        {
            out.push(byte);
        }
    }
    out
}

fn sign_x509_v3(tbs_der: &[u8], ca_key: &dyn rustls::sign::SigningKey) -> Result<Vec<u8>, String> {
    let signer = ca_key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| "CA signing key does not support ECDSA_NISTP256_SHA256".to_owned())?;
    let sig = signer
        .sign(tbs_der)
        .map_err(|err| format!("failed to sign X.509 certificate: {err}"))?;
    let sig_alg = der_ecdsa_sha256_alg_id();
    let sig_bits = der_bit_string(0, &sig);
    Ok(der_seq(&[tbs_der, &sig_alg, &sig_bits]))
}

struct LocalTestCa {
    ca_cert_pem: String,
    inter_cert_der: Vec<u8>,
    inter_cert_pem: String,
    inter_subject_dn: Vec<u8>,
    inter_ski: Vec<u8>,
    inter_key: Arc<dyn rustls::sign::SigningKey>,
    serial: AtomicU64,
}

impl LocalTestCa {
    #[allow(clippy::too_many_lines)]
    fn new(
        provider: &Arc<miraserve_tls::CryptoProvider>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let root_seed = generate_dev_cert_pem(&["ca-root-seed.test".to_owned()])?;
        let root_seed_cert = CertificateDer::from_pem_slice(root_seed.cert_pem.as_bytes())?;
        let root_spki = extract_spki_from_cert_der(root_seed_cert.as_ref())?;
        let root_priv_der = PrivateKeyDer::from_pem_slice(root_seed.key_pem.as_bytes())?;
        let root_key = provider.key_provider.load_private_key(root_priv_der)?;

        let root_issuer_dn = der_cn_name("MiraServe Fresh-Process Test ACME Root CA");
        let root_subject_key_id = sha256_prefix_20(&root_spki);
        let now_unix = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(0);

        let version = der_tlv(0xA0, &der_integer_u64(2));
        let root_serial = der_integer_u64(1);
        let sig_alg = der_ecdsa_sha256_alg_id();
        let root_validity = der_validity(now_unix - 86_400, now_unix + 86_400 * 365);

        let root_bc_val = der_seq(&[&der_tlv(0x01, &[0xFF])]);
        let root_ext_bc = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &root_bc_val);
        // KeyUsage: digitalSignature (bit 0 = 0x80), keyCertSign (bit 5 = 0x04), cRLSign (bit 6 = 0x02).
        let ku_val = der_bit_string(1, &[0x86]);
        let ext_ku = der_extension(OID_EXT_KEY_USAGE, true, &ku_val);
        let root_subject_key_ext = der_extension(
            OID_EXT_SUBJECT_KEY_ID,
            false,
            &der_octet_string(&root_subject_key_id),
        );
        let root_exts = der_tlv(
            0xA3,
            &der_seq(&[&root_ext_bc, &ext_ku, &root_subject_key_ext]),
        );

        let root_tbs = der_seq(&[
            &version,
            &root_serial,
            &sig_alg,
            &root_issuer_dn,
            &root_validity,
            &root_issuer_dn,
            &root_spki,
            &root_exts,
        ]);
        let ca_der = sign_x509_v3(&root_tbs, root_key.as_ref())?;
        let ca_cert_pem = wrap_pem("CERTIFICATE", &ca_der);

        // Issue an intermediate CA signed by the root CA so leaf chains require the intermediate
        // to validate against a root-only trust store.
        let inter_seed = generate_dev_cert_pem(&["ca-inter-seed.test".to_owned()])?;
        let inter_seed_cert = CertificateDer::from_pem_slice(inter_seed.cert_pem.as_bytes())?;
        let inter_spki = extract_spki_from_cert_der(inter_seed_cert.as_ref())?;
        let inter_priv_der = PrivateKeyDer::from_pem_slice(inter_seed.key_pem.as_bytes())?;
        let inter_key = provider.key_provider.load_private_key(inter_priv_der)?;

        let inter_subject_dn = der_cn_name("MiraServe Fresh-Process Test ACME Intermediate CA");
        let inter_subject_key_id = sha256_prefix_20(&inter_spki);
        let inter_serial = der_integer_u64(2);
        let inter_validity = der_validity(now_unix - 43_200, now_unix + 86_400 * 180);
        let inter_bc_val = der_seq(&[&der_tlv(0x01, &[0xFF]), &der_integer_u64(0)]);
        let inter_ext_bc = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &inter_bc_val);
        let inter_subject_key_ext = der_extension(
            OID_EXT_SUBJECT_KEY_ID,
            false,
            &der_octet_string(&inter_subject_key_id),
        );
        let inter_aki_val = der_seq(&[&der_tlv(0x80, &root_subject_key_id)]);
        let inter_auth_key_ext = der_extension(OID_EXT_AUTH_KEY_ID, false, &inter_aki_val);
        let inter_exts = der_tlv(
            0xA3,
            &der_seq(&[
                &inter_ext_bc,
                &ext_ku,
                &inter_subject_key_ext,
                &inter_auth_key_ext,
            ]),
        );
        let inter_tbs = der_seq(&[
            &version,
            &inter_serial,
            &sig_alg,
            &root_issuer_dn,
            &inter_validity,
            &inter_subject_dn,
            &inter_spki,
            &inter_exts,
        ]);
        let inter_cert_der = sign_x509_v3(&inter_tbs, root_key.as_ref())?;
        let inter_cert_pem = wrap_pem("CERTIFICATE", &inter_cert_der);

        Ok(Self {
            ca_cert_pem,
            inter_cert_der,
            inter_cert_pem,
            inter_subject_dn,
            inter_ski: inter_subject_key_id,
            inter_key,
            serial: AtomicU64::new(3),
        })
    }

    fn issue_leaf_der(
        &self,
        subject_spki: &[u8],
        dns_names: &[&str],
        ip_v4: Option<[u8; 4]>,
    ) -> Result<Vec<u8>, String> {
        let serial_num = self.serial.fetch_add(1, Ordering::SeqCst);
        let now_unix = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(0);

        let version = der_tlv(0xA0, &der_integer_u64(2));
        let serial = der_integer_u64(serial_num);
        let sig_alg = der_ecdsa_sha256_alg_id();
        let validity = der_validity(now_unix - 3_600, now_unix + 86_400 * 90);
        let subject_dn = der_seq(&[]);

        let mut san_items = Vec::new();
        for dns in dns_names {
            san_items.push(der_tlv(0x82, dns.as_bytes()));
        }
        if let Some(ip) = ip_v4 {
            san_items.push(der_tlv(0x87, &ip));
        }
        let san_refs: Vec<&[u8]> = san_items.iter().map(Vec::as_slice).collect();
        let san_seq = der_seq(&san_refs);

        let ext_bc = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq(&[]));
        let ext_ku = der_extension(OID_EXT_KEY_USAGE, true, &der_bit_string(7, &[0x80]));
        let ext_extended_usage = der_extension(
            OID_EXT_EXT_KEY_USAGE,
            false,
            &der_seq(&[&der_oid(OID_KP_SERVER_AUTH)]),
        );
        let ext_san = der_extension(OID_EXT_SUBJECT_ALT_NAME, false, &san_seq);
        let aki_val = der_seq(&[&der_tlv(0x80, &self.inter_ski)]);
        let ext_aki = der_extension(OID_EXT_AUTH_KEY_ID, false, &aki_val);
        let exts = der_tlv(
            0xA3,
            &der_seq(&[&ext_bc, &ext_ku, &ext_extended_usage, &ext_san, &ext_aki]),
        );

        let tbs = der_seq(&[
            &version,
            &serial,
            &sig_alg,
            &self.inter_subject_dn,
            &validity,
            &subject_dn,
            subject_spki,
            &exts,
        ]);
        sign_x509_v3(&tbs, self.inter_key.as_ref())
    }
}

#[derive(Debug)]
struct MockCaShutdownCancel;

impl std::fmt::Display for MockCaShutdownCancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("mock ACME CA shutting down")
    }
}

impl std::error::Error for MockCaShutdownCancel {}

/// `TcpStream` wrapper that checks a single absolute deadline before every raw read and write,
/// updating the socket timeout to the remaining duration and returning `ErrorKind::TimedOut` once
/// expired.
struct DeadlineStream {
    inner: TcpStream,
    deadline: Instant,
    max_step: Option<Duration>,
    shutdown: Option<Arc<AtomicBool>>,
}

impl DeadlineStream {
    fn new(inner: TcpStream, deadline: Instant) -> Self {
        Self {
            inner,
            deadline,
            max_step: None,
            shutdown: None,
        }
    }

    fn with_shutdown_step(
        inner: TcpStream,
        deadline: Instant,
        shutdown: Arc<AtomicBool>,
        max_step: Duration,
    ) -> Self {
        Self {
            inner,
            deadline,
            max_step: Some(max_step),
            shutdown: Some(shutdown),
        }
    }

    fn next_step_timeout(&self) -> std::io::Result<Duration> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "socket deadline expired",
            ));
        }
        if self
            .shutdown
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(std::io::Error::new(
                ErrorKind::ConnectionAborted,
                MockCaShutdownCancel,
            ));
        }
        Ok(self.max_step.map_or(rem, |cap| rem.min(cap)))
    }
}

impl std::io::Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let step = self.next_step_timeout()?;
            self.inner.set_read_timeout(Some(step))?;
            match self.inner.read(buf) {
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.max_step.is_none() {
                        return Err(std::io::Error::new(
                            ErrorKind::TimedOut,
                            format!("socket read timed out: {err}"),
                        ));
                    }
                }
                other => return other,
            }
        }
    }
}

impl std::io::Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            let step = self.next_step_timeout()?;
            self.inner.set_write_timeout(Some(step))?;
            match self.inner.write(buf) {
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if self.max_step.is_none() {
                        return Err(std::io::Error::new(
                            ErrorKind::TimedOut,
                            format!("socket write timed out: {err}"),
                        ));
                    }
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.next_step_timeout()?;
        self.inner.flush()
    }
}

fn is_shutdown_cancel(err: &std::io::Error) -> bool {
    err.kind() == ErrorKind::ConnectionAborted
        && err
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<MockCaShutdownCancel>)
}

fn parse_content_length(header_text: &str) -> Result<usize, String> {
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            return v
                .trim()
                .parse::<usize>()
                .map_err(|err| format!("invalid Content-Length header '{v}': {err}"));
        }
    }
    Ok(0)
}

fn write_all_and_flush_until<W: std::io::Write>(
    stream: &mut W,
    mut data: &[u8],
    deadline: Instant,
    label: &str,
) -> std::io::Result<()> {
    while !data.is_empty() {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                format!("timed out during {label}"),
            ));
        }
        match stream.write(data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    format!("{label}: write returned 0 bytes"),
                ));
            }
            Ok(n) => {
                data = data.get(n..).unwrap_or_default();
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    loop {
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                ErrorKind::TimedOut,
                format!("timed out flushing {label}"),
            ));
        }
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

struct MockOrder {
    domain: String,
    token: String,
    status: &'static str,
    authz_status: &'static str,
    cert_pem: Option<String>,
}

struct MockBinAcmeState {
    ca: Arc<LocalTestCa>,
    srv_cfg: Arc<ServerConfig>,
    base_url: String,
    shutdown: Arc<AtomicBool>,
    orders: Arc<Mutex<HashMap<usize, MockOrder>>>,
    issued_chains: Arc<Mutex<HashMap<usize, Vec<Vec<u8>>>>>,
    nonce_seq: Arc<AtomicUsize>,
    order_seq: Arc<AtomicUsize>,
    acct_seq: Arc<AtomicUsize>,
}

#[allow(clippy::too_many_lines)]
fn handle_mock_bin_acme_conn(tcp: TcpStream, state: &MockBinAcmeState) -> Result<(), String> {
    if state.shutdown.load(Ordering::SeqCst) {
        return Ok(());
    }
    tcp.set_nonblocking(false)
        .map_err(|err| format!("mock ACME CA set_nonblocking(false) failed: {err}"))?;
    let conn_deadline = Instant::now() + MOCK_CA_IO_TIMEOUT;
    let conn = ServerConnection::new(Arc::clone(&state.srv_cfg))
        .map_err(|err| format!("mock ACME CA ServerConnection::new failed: {err}"))?;
    let mut stream = StreamOwned::new(
        conn,
        DeadlineStream::with_shutdown_step(
            tcp,
            conn_deadline,
            Arc::clone(&state.shutdown),
            Duration::from_millis(250),
        ),
    );
    let mut req_buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        if Instant::now() >= conn_deadline {
            return Err(format!(
                "mock ACME CA header read timed out after {MOCK_CA_IO_TIMEOUT:?}"
            ));
        }
        if state.shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(if req_buf.is_empty() {
                    "mock ACME CA peer closed connection before sending request headers".to_owned()
                } else {
                    "mock ACME CA peer closed connection mid-headers".to_owned()
                });
            }
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    req_buf.extend_from_slice(slice);
                }
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let end = pos + 4;
                    if end > 64 * 1024 {
                        return Err("mock ACME CA request headers exceeded 64 KiB".to_owned());
                    }
                    break end;
                }
                if req_buf.len() > 64 * 1024 {
                    return Err("mock ACME CA request headers exceeded 64 KiB".to_owned());
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if is_shutdown_cancel(&err) => return Ok(()),
            Err(err) => {
                return Err(format!("mock ACME CA header read failed: {err}"));
            }
        }
    };
    let header_text =
        String::from_utf8_lossy(req_buf.get(..header_end).unwrap_or_default()).into_owned();
    let content_len = parse_content_length(&header_text)?;
    if header_end.saturating_add(content_len) > 256 * 1024 || req_buf.len() > 256 * 1024 {
        return Err("mock ACME CA request body exceeded 256 KiB".to_owned());
    }
    while req_buf.len().saturating_sub(header_end) < content_len {
        if Instant::now() >= conn_deadline {
            return Err(format!(
                "mock ACME CA body read timed out after {MOCK_CA_IO_TIMEOUT:?}"
            ));
        }
        if state.shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(format!(
                    "mock ACME CA peer closed connection after {}/{} body bytes",
                    req_buf.len().saturating_sub(header_end),
                    content_len
                ));
            }
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    req_buf.extend_from_slice(slice);
                }
                if req_buf.len() > 256 * 1024 {
                    return Err("mock ACME CA request body exceeded 256 KiB".to_owned());
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if is_shutdown_cancel(&err) => return Ok(()),
            Err(err) => {
                return Err(format!("mock ACME CA body read failed: {err}"));
            }
        }
    }
    let body_end = header_end.saturating_add(content_len).min(req_buf.len());
    let body_bytes = req_buf.get(header_end..body_end).unwrap_or_default();
    let first_line = header_text.lines().next().unwrap_or_default();
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let nonce = state.nonce_seq.fetch_add(1, Ordering::SeqCst);
    let base_url = &state.base_url;

    let decode_jws = |raw: &[u8]| -> Option<serde_json::Value> {
        let jws: serde_json::Value = serde_json::from_slice(raw).ok()?;
        let payload_b64 = jws.get("payload")?.as_str()?;
        if payload_b64.is_empty() {
            return Some(serde_json::Value::Null);
        }
        let decoded = b64url_decode(payload_b64).ok()?;
        serde_json::from_slice(&decoded).ok()
    };

    let resp = match (method, path) {
        ("GET", "/directory") => {
            let body = format!(
                r#"{{"newNonce":"{base_url}/new-nonce","newAccount":"{base_url}/new-account","newOrder":"{base_url}/new-order"}}"#
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        ("HEAD" | "GET", "/new-nonce") => {
            format!(
                "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        }
        ("POST", "/new-account") => {
            let aid = state.acct_seq.fetch_add(1, Ordering::SeqCst) + 1;
            let body = r#"{"status":"valid"}"#;
            format!(
                "HTTP/1.1 201 Created\r\nReplay-Nonce: n-{nonce}\r\nLocation: {base_url}/acct/{aid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        ("POST", "/new-order") => {
            let domain = decode_jws(body_bytes)
                .and_then(|v| {
                    v.get("identifiers")?
                        .as_array()?
                        .first()?
                        .get("value")?
                        .as_str()
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            let oid = state.order_seq.fetch_add(1, Ordering::SeqCst) + 1;
            {
                let mut map = state
                    .orders
                    .lock()
                    .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                map.insert(
                    oid,
                    MockOrder {
                        domain: domain.clone(),
                        token: format!("tok-{oid}"),
                        status: "pending",
                        authz_status: "pending",
                        cert_pem: None,
                    },
                );
            }
            let body = serde_json::json!({
                "status": "pending",
                "identifiers": [{"type": "dns", "value": domain}],
                "authorizations": [format!("{base_url}/authz/{oid}")],
                "finalize": format!("{base_url}/finalize/{oid}"),
            })
            .to_string();
            format!(
                "HTTP/1.1 201 Created\r\nReplay-Nonce: n-{nonce}\r\nLocation: {base_url}/order/{oid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        }
        ("POST", p) if p.starts_with("/authz/") => {
            let id = p.trim_start_matches("/authz/").parse::<usize>().ok();
            let body_opt = match id {
                Some(oid) => {
                    let map = state
                        .orders
                        .lock()
                        .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                    map.get(&oid).map(|rec| {
                        serde_json::json!({
                            "identifier": {"type": "dns", "value": rec.domain},
                            "status": rec.authz_status,
                            "challenges": [
                                {
                                    "type": "http-01",
                                    "url": format!("{base_url}/chall/{oid}/http"),
                                    "token": rec.token,
                                    "status": rec.authz_status,
                                },
                            ],
                        })
                        .to_string()
                    })
                }
                None => None,
            };
            match body_opt {
                Some(body) => format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
                None => format!(
                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: n-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            }
        }
        ("POST", p) if p.starts_with("/chall/") => {
            let oid = p
                .trim_start_matches("/chall/")
                .split('/')
                .next()
                .and_then(|s| s.parse::<usize>().ok());
            let body_opt = match oid {
                Some(id) => {
                    let mut map = state
                        .orders
                        .lock()
                        .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                    map.get_mut(&id).map(|rec| {
                        rec.authz_status = "valid";
                        rec.status = "ready";
                        serde_json::json!({
                            "type": "http-01",
                            "url": format!("{base_url}{p}"),
                            "token": rec.token,
                            "status": "valid",
                        })
                        .to_string()
                    })
                }
                None => None,
            };
            match body_opt {
                Some(body) => format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
                None => format!(
                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: n-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            }
        }
        ("POST", p) if p.starts_with("/order/") => {
            let oid = p.trim_start_matches("/order/").parse::<usize>().ok();
            let body_opt = match oid {
                Some(id) => {
                    let map = state
                        .orders
                        .lock()
                        .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                    map.get(&id).map(|rec| {
                        let mut obj = serde_json::json!({
                            "status": rec.status,
                            "identifiers": [{"type": "dns", "value": rec.domain}],
                            "authorizations": [format!("{base_url}/authz/{id}")],
                            "finalize": format!("{base_url}/finalize/{id}"),
                        });
                        if rec.cert_pem.is_some()
                            && let Some(m) = obj.as_object_mut()
                        {
                            m.insert(
                                "certificate".to_owned(),
                                serde_json::Value::String(format!("{base_url}/cert/{id}")),
                            );
                        }
                        obj.to_string()
                    })
                }
                None => None,
            };
            match body_opt {
                Some(body) => format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ),
                None => format!(
                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: n-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            }
        }
        ("POST", p) if p.starts_with("/finalize/") => {
            let oid = p.trim_start_matches("/finalize/").parse::<usize>().ok();
            let csr_der_opt =
                decode_jws(body_bytes).and_then(|v| b64url_decode(v.get("csr")?.as_str()?).ok());
            let domain_opt = match oid {
                Some(id) => {
                    let map = state
                        .orders
                        .lock()
                        .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                    map.get(&id).map(|r| r.domain.clone())
                }
                None => None,
            };
            match (oid, domain_opt, csr_der_opt) {
                (Some(id), Some(domain), Some(csr_der)) => {
                    let issued = extract_spki_from_csr_der(&csr_der).and_then(|spki| {
                        verify_p384_spki(&spki)?;
                        let leaf_der = state.ca.issue_leaf_der(&spki, &[&domain], None)?;
                        let chain_pem = format!(
                            "{}\n{}",
                            wrap_pem("CERTIFICATE", &leaf_der),
                            state.ca.inter_cert_pem
                        );
                        let chain_der = vec![leaf_der, state.ca.inter_cert_der.clone()];
                        Ok((chain_pem, chain_der))
                    });
                    match issued {
                        Ok((chain_pem, chain_der)) => {
                            {
                                let mut map = state
                                    .orders
                                    .lock()
                                    .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                                if let Some(rec) = map.get_mut(&id) {
                                    rec.status = "valid";
                                    rec.cert_pem = Some(chain_pem);
                                }
                            }
                            {
                                let mut chains = state.issued_chains.lock().map_err(|_| {
                                    "mock ACME CA issued_chains lock poisoned".to_owned()
                                })?;
                                chains.insert(id, chain_der);
                            }
                            let body = serde_json::json!({
                                "status": "valid",
                                "identifiers": [{"type": "dns", "value": domain}],
                                "authorizations": [format!("{base_url}/authz/{id}")],
                                "finalize": format!("{base_url}/finalize/{id}"),
                                "certificate": format!("{base_url}/cert/{id}"),
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        Err(detail) => {
                            let body = serde_json::json!({
                                "type": "urn:ietf:params:acme:error:badCSR",
                                "detail": detail,
                                "status": 400,
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                }
                _ => format!(
                    "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: n-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            }
        }
        ("POST", p) if p.starts_with("/cert/") => {
            let oid = p.trim_start_matches("/cert/").parse::<usize>().ok();
            let pem_opt = match oid {
                Some(id) => {
                    let map = state
                        .orders
                        .lock()
                        .map_err(|_| "mock ACME CA orders lock poisoned".to_owned())?;
                    map.get(&id).and_then(|rec| rec.cert_pem.clone())
                }
                None => None,
            };
            match pem_opt {
                Some(pem) => format!(
                    "HTTP/1.1 200 OK\r\nReplay-Nonce: n-{nonce}\r\nContent-Type: application/pem-certificate-chain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pem}",
                    pem.len()
                ),
                None => format!(
                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: n-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                ),
            }
        }
        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
    };
    if Instant::now() >= conn_deadline {
        return Err(format!(
            "mock ACME CA response write timed out after {MOCK_CA_IO_TIMEOUT:?}"
        ));
    }
    if state.shutdown.load(Ordering::SeqCst) {
        return Ok(());
    }
    match write_all_and_flush_until(
        &mut stream,
        resp.as_bytes(),
        conn_deadline,
        "mock ACME CA response write",
    ) {
        Ok(()) => Ok(()),
        Err(err) if is_shutdown_cancel(&err) => Ok(()),
        Err(err) => Err(format!("mock ACME CA response write failed: {err}")),
    }
}

struct MockBinAcmeServer {
    directory_url: String,
    ca_cert_pem: String,
    inter_cert_der: Vec<u8>,
    issued_chains: Arc<Mutex<HashMap<usize, Vec<Vec<u8>>>>>,
    shutdown: Arc<AtomicBool>,
    done_rx: mpsc::Receiver<Result<(), String>>,
    handle: Option<JoinHandle<()>>,
}

impl MockBinAcmeServer {
    fn start(
        provider: &Arc<miraserve_tls::CryptoProvider>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let ca = Arc::new(LocalTestCa::new(provider)?);

        // Generate a server certificate for 127.0.0.1 / localhost signed by the intermediate CA.
        let srv_seed = generate_dev_cert_pem(&["localhost".to_owned()])?;
        let srv_seed_cert = CertificateDer::from_pem_slice(srv_seed.cert_pem.as_bytes())?;
        let srv_spki = extract_spki_from_cert_der(srv_seed_cert.as_ref())?;
        let srv_der = ca.issue_leaf_der(&srv_spki, &["localhost"], Some([127, 0, 0, 1]))?;
        let srv_chain_pem = format!(
            "{}\n{}",
            wrap_pem("CERTIFICATE", &srv_der),
            ca.inter_cert_pem
        );
        let srv_ck = load_certified_key_from_pem(
            srv_chain_pem.as_bytes(),
            srv_seed.key_pem.as_bytes(),
            provider,
        )?;

        let resolver = Arc::new(DynamicCertResolver::new(
            Arc::new(AcmeChallengeStore::new()),
        ));
        resolver.set_default(srv_ck);
        let mut srv_cfg = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let base_url = format!("https://{addr}");
        let directory_url = format!("{base_url}/directory");
        let ca_cert_pem = ca.ca_cert_pem.clone();
        let inter_cert_der = ca.inter_cert_der.clone();
        let issued_chains = Arc::new(Mutex::new(HashMap::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = mpsc::channel::<Result<(), String>>();

        let state = MockBinAcmeState {
            ca,
            srv_cfg,
            base_url,
            shutdown: Arc::clone(&shutdown),
            orders: Arc::new(Mutex::new(HashMap::new())),
            issued_chains: Arc::clone(&issued_chains),
            nonce_seq: Arc::new(AtomicUsize::new(1)),
            order_seq: Arc::new(AtomicUsize::new(0)),
            acct_seq: Arc::new(AtomicUsize::new(0)),
        };

        let handle = thread::spawn(move || {
            let mut first_error: Option<String> = None;
            loop {
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let tcp = match listener.accept() {
                    Ok((tcp, _)) => tcp,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(format!("mock ACME CA accept failed: {err}"));
                        }
                        break;
                    }
                };
                if state.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                if let Err(err) = handle_mock_bin_acme_conn(tcp, &state)
                    && first_error.is_none()
                {
                    first_error = Some(err);
                }
            }
            drop(listener);
            let worker_res = first_error.map_or(Ok(()), Err);
            let _ = done_tx.send(worker_res);
        });

        Ok(Self {
            directory_url,
            ca_cert_pem,
            inter_cert_der,
            issued_chains,
            shutdown,
            done_rx,
            handle: Some(handle),
        })
    }

    fn issued_chain_der(&self, order_id: usize) -> Result<Vec<Vec<u8>>, String> {
        let guard = self
            .issued_chains
            .lock()
            .map_err(|_| "mock ACME CA issued_chains lock poisoned".to_owned())?;
        guard.get(&order_id).cloned().ok_or_else(|| {
            format!("mock ACME CA did not record an issued chain for order {order_id}")
        })
    }

    fn stop(&mut self) -> Result<(), String> {
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        let deadline = Instant::now() + MOCK_CA_SHUTDOWN_TIMEOUT;
        self.shutdown.store(true, Ordering::SeqCst);
        let outcome = if Instant::now() >= deadline {
            Err(format!(
                "mock ACME CA accept thread did not stop within {MOCK_CA_SHUTDOWN_TIMEOUT:?}"
            ))
        } else {
            match self.done_rx.try_recv() {
                Ok(worker_res) => {
                    if Instant::now() >= deadline {
                        Err(format!(
                            "mock ACME CA accept thread did not stop within {MOCK_CA_SHUTDOWN_TIMEOUT:?}"
                        ))
                    } else {
                        worker_res
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err("mock ACME CA accept worker disconnected before completion".to_owned())
                }
                Err(mpsc::TryRecvError::Empty) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        Err(format!(
                            "mock ACME CA accept thread did not stop within {MOCK_CA_SHUTDOWN_TIMEOUT:?}"
                        ))
                    } else {
                        match self.done_rx.recv_timeout(remaining) {
                            Ok(worker_res) => {
                                if Instant::now() >= deadline {
                                    Err(format!(
                                        "mock ACME CA accept thread did not stop within {MOCK_CA_SHUTDOWN_TIMEOUT:?}"
                                    ))
                                } else {
                                    worker_res
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                Err("mock ACME CA accept worker disconnected before completion"
                                    .to_owned())
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => Err(format!(
                                "mock ACME CA accept thread did not stop within {MOCK_CA_SHUTDOWN_TIMEOUT:?}"
                            )),
                        }
                    }
                }
            }
        };
        drop(handle);
        outcome
    }
}

impl Drop for MockBinAcmeServer {
    fn drop(&mut self) {
        if self.handle.is_some() {
            let res = self.stop();
            if let Err(err) = &res {
                eprintln!("MockBinAcmeServer drop failed to confirm shutdown: {err}");
            }
            if !thread::panicking() {
                assert!(
                    res.is_ok(),
                    "MockBinAcmeServer drop failed to confirm shutdown: {}",
                    res.err().unwrap_or_default()
                );
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CacheLayout {
    BundleOnly,
    LegacyPairOnly,
}

fn split_tracing_payload<'a>(line: &'a str, level: &str) -> Option<&'a str> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let ts = trimmed.split_ascii_whitespace().next()?;
    if ts.is_empty() {
        return None;
    }
    let after_ts = trimmed.strip_prefix(ts)?.trim_start_matches(' ');
    after_ts.strip_prefix(level)?.strip_prefix(' ')
}

fn is_listening_record(line: &[u8], expected_addr: &str) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let expected = format!("MiraServe listening kind=HttpsTcp addr={expected_addr}");
    split_tracing_payload(text, "INFO") == Some(expected.as_str())
}

fn is_cache_load_record(line: &str, domain: &str) -> bool {
    let expected = format!("loaded cached ACME certificate from disk domain=\"{domain}\"");
    split_tracing_payload(line, "INFO") == Some(expected.as_str())
}

fn assert_path_absent(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Err(format!(
            "expected path '{}' to be absent, found {:?}",
            path.display(),
            meta.file_type()
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect expected-absent path '{}': {err}",
            path.display()
        )),
    }
}

fn assert_regular_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("expected regular file '{}' to exist: {err}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "expected '{}' to be a regular file, found {:?}",
            path.display(),
            meta.file_type()
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn reload_status_path_for(pid_file: &Path) -> PathBuf {
    let mut os = pid_file.as_os_str().to_os_string();
    os.push(".reload");
    PathBuf::from(os)
}

#[cfg(unix)]
fn parse_terminated_status_lines(raw: &str) -> (Vec<&str>, bool) {
    let mut lines = Vec::new();
    let mut has_unterminated_tail = false;
    for segment in raw.split_inclusive('\n') {
        if let Some(without_lf) = segment.strip_suffix('\n') {
            lines.push(without_lf.strip_suffix('\r').unwrap_or(without_lf));
        } else {
            has_unterminated_tail = true;
        }
    }
    (lines, has_unterminated_tail)
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadyStatusRecordState {
    Incomplete,
    Ready,
    CompletedNonReady,
}

#[cfg(unix)]
fn read_ready_status_file(path: &Path) -> std::io::Result<String> {
    const MAX_STATUS_FILE_BYTES: u64 = 64 * 1024;
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let file = fs::File::from(fd);
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "reload status path '{}' is not a regular file ({:?})",
                path.display(),
                meta.file_type()
            ),
        ));
    }
    if meta.len() > MAX_STATUS_FILE_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "reload status file '{}' exceeded {MAX_STATUS_FILE_BYTES} bytes ({})",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_STATUS_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_STATUS_FILE_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "reload status file '{}' exceeded {MAX_STATUS_FILE_BYTES} bytes",
                path.display()
            ),
        ));
    }
    String::from_utf8(raw).map_err(|err| {
        std::io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "reload status file '{}' is not valid UTF-8: {err}",
                path.display()
            ),
        )
    })
}

#[cfg(unix)]
fn poll_ready_status_once(
    path: &Path,
    expected_pid: u32,
    deadline: Instant,
) -> Result<bool, String> {
    if Instant::now() >= deadline {
        return Err(format!(
            "timed out waiting for ready status at '{}' within {READY_STATUS_TIMEOUT:?}",
            path.display()
        ));
    }
    match read_ready_status_file(path) {
        Ok(raw) => {
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for ready status at '{}' within {READY_STATUS_TIMEOUT:?}\nstatus file:\n{raw}",
                    path.display()
                ));
            }
            match parse_ready_status_record(&raw, expected_pid) {
                ReadyStatusRecordState::Ready => Ok(true),
                ReadyStatusRecordState::Incomplete => Ok(false),
                ReadyStatusRecordState::CompletedNonReady => Err(format!(
                    "unexpected completed status record at '{}' for PID {expected_pid}:\n{raw}",
                    path.display()
                )),
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!(
            "failed to read ready status file '{}': {err}",
            path.display()
        )),
    }
}

#[cfg(unix)]
fn parse_ready_status_record(raw: &str, expected_pid: u32) -> ReadyStatusRecordState {
    let (lines, has_unterminated_tail) = parse_terminated_status_lines(raw);
    if !lines.contains(&"end=1") {
        return ReadyStatusRecordState::Incomplete;
    }
    if has_unterminated_tail {
        return ReadyStatusRecordState::CompletedNonReady;
    }
    let Some((&last, body)) = lines.split_last() else {
        return ReadyStatusRecordState::CompletedNonReady;
    };
    if last != "end=1" {
        return ReadyStatusRecordState::CompletedNonReady;
    }
    let mut format: Option<u32> = None;
    let mut pid: Option<u32> = None;
    let mut seq: Option<u64> = None;
    let mut status: Option<&str> = None;
    for &line in body {
        if let Some(v) = line.strip_prefix("format=") {
            if format.is_some() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
            format = v.parse::<u32>().ok();
            if format.is_none() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
        } else if let Some(v) = line.strip_prefix("pid=") {
            if pid.is_some() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
            pid = v.parse::<u32>().ok();
            if pid.is_none() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
        } else if let Some(v) = line.strip_prefix("seq=") {
            if seq.is_some() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
            seq = v.parse::<u64>().ok();
            if seq.is_none() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
        } else if let Some(v) = line.strip_prefix("status=") {
            if status.is_some() {
                return ReadyStatusRecordState::CompletedNonReady;
            }
            status = Some(v);
        } else {
            return ReadyStatusRecordState::CompletedNonReady;
        }
    }
    if format == Some(2) && pid == Some(expected_pid) && seq == Some(0) && status == Some("ready") {
        ReadyStatusRecordState::Ready
    } else {
        ReadyStatusRecordState::CompletedNonReady
    }
}

#[cfg(unix)]
fn is_ready_status_record(raw: &str, expected_pid: u32) -> bool {
    parse_ready_status_record(raw, expected_pid) == ReadyStatusRecordState::Ready
}

#[cfg(unix)]
fn send_sigterm(pid_u32: u32) -> Result<(), String> {
    let raw_pid = i32::try_from(pid_u32).map_err(|e| e.to_string())?;
    let pid = rustix::process::Pid::from_raw(raw_pid)
        .ok_or_else(|| format!("invalid child PID {pid_u32}"))?;
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).map_err(|e| e.to_string())
}

fn is_address_in_use_bind_failure(logs: &str, port: u16) -> bool {
    #[cfg(unix)]
    let expected_source =
        std::io::Error::from_raw_os_error(rustix::io::Errno::ADDRINUSE.raw_os_error()).to_string();
    #[cfg(windows)]
    let expected_source = std::io::Error::from_raw_os_error(10048).to_string();
    #[cfg(not(any(unix, windows)))]
    let expected_source = std::io::Error::from(ErrorKind::AddrInUse).to_string();

    let expected_payload = format!(
        "failed to start MiraServe error=failed to bind listener on '127.0.0.1:{port}': {expected_source}"
    );
    logs.lines()
        .any(|line| split_tracing_payload(line, "ERROR") == Some(expected_payload.as_str()))
}

struct RunningMiraserveChild {
    guard: ChildGuard,
    out_reader: Option<PipeReader>,
    err_reader: Option<PipeReader>,
    port: u16,
    pid: u32,
    #[cfg(unix)]
    reload_status_path: PathBuf,
}

impl RunningMiraserveChild {
    fn out_snapshot(&self) -> String {
        self.out_reader
            .as_ref()
            .map_or_else(String::new, PipeReader::snapshot_lossy)
    }

    fn err_snapshot(&self) -> String {
        self.err_reader
            .as_ref()
            .map_or_else(String::new, PipeReader::snapshot_lossy)
    }

    #[allow(clippy::too_many_lines)]
    fn spawn_and_wait_listening(
        base: &Path,
        www: &Path,
        acme_dir: &Path,
        domain: &str,
        directory_url: &str,
        tag: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let overall_deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut attempt = 0_usize;
        let mut last_addr_in_use: Option<String> = None;

        loop {
            if Instant::now() >= overall_deadline {
                return Err(format!(
                    "timed out starting miraserve ({tag}) after {attempt} attempt(s) within {STARTUP_TIMEOUT:?}\nlast output:\n{}",
                    last_addr_in_use.as_deref().unwrap_or_default()
                )
                .into());
            }
            attempt += 1;

            let probe = TcpListener::bind("127.0.0.1:0")?;
            let port = probe.local_addr()?.port();
            let cfg_path = base.join(format!("miraserve-{attempt}.kdl"));
            let pid_file = base.join(format!("miraserve-{attempt}.pid"));
            #[cfg(unix)]
            let reload_status_path = reload_status_path_for(&pid_file);

            let kdl = format!(
                r#"server {{
    listen "127.0.0.1:{port}" protocols="h2,h1"
    tls {{
        acme {{
            email "cache-test@example.test"
            challenge "http-01"
            directory "{directory_url}"
            ari #false
            short-lived #false
        }}
    }}
}}
site "{domain}" {{
    root "{}"
}}
"#,
                kdl_escape_path(www),
            );
            write_file_with_mode(&cfg_path, kdl.as_bytes(), 0o644)?;

            let mut cmd = Command::new(candidate_bin());
            cmd.args(["run", "--no-sandbox", "--log-max-bytes", "0"])
                .arg(&cfg_path)
                .args(["--acme-dir"])
                .arg(acme_dir)
                .args(["--pid-file"])
                .arg(&pid_file)
                .env("NO_COLOR", "1")
                .env("RUST_LOG", "info")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            drop(probe);
            let child = cmd.spawn()?;
            let pid = child.id();
            let mut guard = ChildGuard::new(child);

            let stdout_pipe = guard.take_stdout().ok_or("missing miraserve stdout pipe")?;
            let stderr_pipe = guard.take_stderr().ok_or("missing miraserve stderr pipe")?;
            let expected_addr = format!("127.0.0.1:{port}");
            let (out_reader, ready_rx) = spawn_ready_line_reader(stdout_pipe, move |line| {
                is_listening_record(line, &expected_addr)
            });
            let err_reader = spawn_pipe_reader(stderr_pipe);

            let now = Instant::now();
            if now >= overall_deadline {
                let (out_snap, err_snap, reap_res) =
                    cleanup_child_and_readers(&mut guard, out_reader, err_reader);
                let reap_suffix = format_reap_suffix(&reap_res);
                return Err(format!(
                    "timed out starting miraserve ({tag}) within {STARTUP_TIMEOUT:?}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                )
                .into());
            }
            let remaining = overall_deadline.saturating_duration_since(now);
            match ready_rx.recv_timeout(remaining) {
                Ok(ReadyEvent::Ready) => {
                    if Instant::now() >= overall_deadline {
                        let (out_snap, err_snap, reap_res) =
                            cleanup_child_and_readers(&mut guard, out_reader, err_reader);
                        let reap_suffix = format_reap_suffix(&reap_res);
                        return Err(format!(
                            "timed out starting miraserve ({tag}) within {STARTUP_TIMEOUT:?}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                        )
                        .into());
                    }
                    match guard.try_wait() {
                        Ok(None) => {
                            return Ok(Self {
                                guard,
                                out_reader: Some(out_reader),
                                err_reader: Some(err_reader),
                                port,
                                pid,
                                #[cfg(unix)]
                                reload_status_path,
                            });
                        }
                        Ok(Some(status)) => {
                            let out = collect_readers_until(
                                status,
                                out_reader,
                                err_reader,
                                overall_deadline,
                                &format!("miraserve ({tag}) PID {pid}"),
                            )?;
                            return Err(format!(
                                "miraserve ({tag}) PID {pid} exited with {} after listening\nstdout:\n{}\nstderr:\n{}",
                                out.status,
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr),
                            )
                            .into());
                        }
                        Err(err) => {
                            let (out_snap, err_snap, reap_res) =
                                cleanup_child_and_readers(&mut guard, out_reader, err_reader);
                            let reap_suffix = format_reap_suffix(&reap_res);
                            return Err(format!(
                                "try_wait failed after miraserve ({tag}) PID {pid} listening record: {err}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                            )
                            .into());
                        }
                    }
                }
                Ok(ReadyEvent::Eof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let out = wait_child_until(
                        &mut guard,
                        out_reader,
                        err_reader,
                        overall_deadline,
                        &format!("miraserve ({tag}) startup attempt {attempt}"),
                    )?;
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr),
                    );
                    if !out.status.success() && is_address_in_use_bind_failure(&combined, port) {
                        last_addr_in_use = Some(combined);
                        let now = Instant::now();
                        if now >= overall_deadline {
                            return Err(format!(
                                "timed out retrying miraserve ({tag}) after address-in-use on attempt {attempt} within {STARTUP_TIMEOUT:?}\nlast output:\n{}",
                                last_addr_in_use.as_deref().unwrap_or_default()
                            )
                            .into());
                        }
                        let retry_sleep = overall_deadline
                            .saturating_duration_since(now)
                            .min(Duration::from_millis(25));
                        thread::sleep(retry_sleep);
                        continue;
                    }
                    return Err(format!(
                        "miraserve ({tag}) PID {pid} exited with {} before listening\nstdout:\n{}\nstderr:\n{}",
                        out.status,
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr),
                    )
                    .into());
                }
                Ok(ReadyEvent::ReadError(read_err)) => {
                    let (out_snap, err_snap, reap_res) =
                        cleanup_child_and_readers(&mut guard, out_reader, err_reader);
                    let reap_suffix = format_reap_suffix(&reap_res);
                    return Err(format!(
                        "stdout read failed while waiting for miraserve ({tag}) PID {pid}: {read_err}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                    )
                    .into());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let (out_snap, err_snap, reap_res) =
                        cleanup_child_and_readers(&mut guard, out_reader, err_reader);
                    let reap_suffix = format_reap_suffix(&reap_res);
                    return Err(format!(
                        "timed out waiting for miraserve ({tag}) PID {pid} listening record on 127.0.0.1:{port} within {STARTUP_TIMEOUT:?}{reap_suffix}\nstdout:\n{out_snap}\nstderr:\n{err_snap}"
                    )
                    .into());
                }
            }
        }
    }

    #[cfg(unix)]
    fn wait_for_ready_status(&mut self, tag: &str) -> TestResult {
        let deadline = Instant::now() + READY_STATUS_TIMEOUT;
        loop {
            if let Some(status) = self.guard.try_wait()? {
                return Err(format!(
                    "miraserve ({tag}) PID {} exited with {status} before reporting ready status\nstdout:\n{}\nstderr:\n{}",
                    self.pid,
                    self.out_snapshot(),
                    self.err_snapshot(),
                )
                .into());
            }
            match poll_ready_status_once(&self.reload_status_path, self.pid, deadline) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(err) => {
                    return Err(format!(
                        "miraserve ({tag}) PID {} ready-status poll failed: {err}\nstdout:\n{}\nstderr:\n{}",
                        self.pid,
                        self.out_snapshot(),
                        self.err_snapshot(),
                    )
                    .into());
                }
            }
            let now = Instant::now();
            if now >= deadline {
                let status_raw = match read_ready_status_file(&self.reload_status_path) {
                    Ok(raw) => raw,
                    Err(err) => format!("<unreadable: {err}>"),
                };
                return Err(format!(
                    "timed out waiting for miraserve ({tag}) PID {} ready status at {} within {READY_STATUS_TIMEOUT:?}\nstatus file:\n{status_raw}\nstdout:\n{}\nstderr:\n{}",
                    self.pid,
                    self.reload_status_path.display(),
                    self.out_snapshot(),
                    self.err_snapshot(),
                )
                .into());
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }

    fn stop_and_collect(mut self, tag: &str) -> Result<Output, Box<dyn std::error::Error>> {
        #[cfg(unix)]
        self.wait_for_ready_status(tag)?;

        if let Some(status) = self.guard.try_wait()? {
            return Err(format!(
                "miraserve ({tag}) PID {} exited with {status} before stop signal was delivered\nstdout:\n{}\nstderr:\n{}",
                self.pid,
                self.out_snapshot(),
                self.err_snapshot(),
            )
            .into());
        }

        #[cfg(unix)]
        if let Err(err) = send_sigterm(self.pid) {
            return Err(format!(
                "failed to deliver SIGTERM to miraserve ({tag}) PID {}: {err}\nstdout:\n{}\nstderr:\n{}",
                self.pid,
                self.out_snapshot(),
                self.err_snapshot(),
            )
            .into());
        }
        #[cfg(not(unix))]
        if let Err(err) = self.guard.send_stop() {
            return Err(format!(
                "failed to stop miraserve ({tag}) PID {}: {err}\nstdout:\n{}\nstderr:\n{}",
                self.pid,
                self.out_snapshot(),
                self.err_snapshot(),
            )
            .into());
        }

        let out_reader = self
            .out_reader
            .take()
            .ok_or("missing stdout reader during teardown")?;
        let err_reader = self
            .err_reader
            .take()
            .ok_or("missing stderr reader during teardown")?;
        let exit_deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        let output = wait_child_until(
            &mut self.guard,
            out_reader,
            err_reader,
            exit_deadline,
            &format!("miraserve ({tag}) PID {}", self.pid),
        )?;
        Ok(output)
    }
}

impl Drop for RunningMiraserveChild {
    fn drop(&mut self) {
        let reap_res = if self.guard.child.is_some() && !self.guard.reap_failure_reported {
            self.guard.kill_and_reap(REAP_TIMEOUT)
        } else {
            Ok(())
        };
        let drain_deadline = Instant::now() + PIPE_DRAIN_TIMEOUT;
        if let Some(out_reader) = self.out_reader.take() {
            let _ = drain_or_drop_reader(out_reader, drain_deadline, "stdout reader");
        }
        if let Some(err_reader) = self.err_reader.take() {
            let _ = drain_or_drop_reader(err_reader, drain_deadline, "stderr reader");
        }
        if let Err(err) = &reap_res {
            eprintln!("RunningMiraserveChild drop failed to reap child: {err}");
        }
        if !thread::panicking() {
            assert!(
                reap_res.is_ok(),
                "RunningMiraserveChild drop failed to reap child: {}",
                reap_res.err().unwrap_or_default()
            );
        }
    }
}

fn is_http_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_http_response_framing(raw: &[u8]) -> Result<(String, Vec<u8>), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "missing HTTP header terminator".to_owned())?;
    let header_bytes = raw
        .get(..header_end)
        .ok_or_else(|| "truncated HTTP headers".to_owned())?;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|err| format!("HTTP response headers are not valid UTF-8: {err}"))?;
    let mut header_lines = header_text.split("\r\n");
    let status_line = header_lines
        .next()
        .ok_or_else(|| "missing HTTP status line".to_owned())?;
    if !status_line.starts_with("HTTP/1.1 ") || status_line.contains(['\r', '\n']) {
        return Err(format!("malformed HTTP status line '{status_line}'"));
    }

    let mut content_length: Option<usize> = None;
    for line in header_lines {
        if line.contains(['\r', '\n']) {
            return Err(format!("bare line break in HTTP header '{line}'"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(format!(
                "obs-fold continuation line in HTTP headers: '{line}'"
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header line '{line}'"))?;
        if name.is_empty()
            || name.chars().any(char::is_whitespace)
            || !name.bytes().all(is_http_tchar)
        {
            return Err(format!(
                "invalid HTTP header field name '{name}' in '{line}'"
            ));
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(format!(
                "unexpected Transfer-Encoding header in fixed-length response: '{line}'"
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("duplicate Content-Length header".to_owned());
            }
            let trimmed_val = value.trim_matches([' ', '\t']);
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid Content-Length header '{value}'"));
            }
            let parsed = trimmed_val
                .parse::<usize>()
                .map_err(|err| format!("invalid Content-Length header '{value}': {err}"))?;
            content_length = Some(parsed);
        }
    }

    let declared_len = content_length
        .ok_or_else(|| "missing Content-Length header in HTTP response".to_owned())?;
    let body = raw
        .get(header_end + 4..)
        .ok_or_else(|| "missing HTTP response body slice".to_owned())?;
    if body.len() != declared_len {
        return Err(format!(
            "HTTP response body length mismatch: declared Content-Length={declared_len}, received {} bytes",
            body.len()
        ));
    }
    Ok((status_line.to_owned(), body.to_vec()))
}

struct HttpsProbeResponse {
    version: ProtocolVersion,
    chain_der: Vec<Vec<u8>>,
    status_line: String,
    body: String,
}

#[allow(clippy::too_many_lines)]
fn fetch_sni_leaf_and_body(
    port: u16,
    ca_cert_pem: &str,
    sni: &str,
) -> Result<HttpsProbeResponse, Box<dyn std::error::Error>> {
    const MAX_HTTPS_PROBE_BYTES: usize = 1024 * 1024;

    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert_eq!(added, 1, "expected exactly one trusted test CA root");

    let client_cfg = ClientConfig::builder_with_provider(build_crypto_provider(false))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(client_cfg), ServerName::try_from(sni.to_owned())?)?;

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + HTTPS_PROBE_TIMEOUT;
    let tcp = TcpStream::connect_timeout(&addr, HTTPS_PROBE_TIMEOUT).map_err(|err| {
        format!(
            "HTTPS probe TCP connect to {addr} (SNI {sni}) failed within {HTTPS_PROBE_TIMEOUT:?}: {err}"
        )
    })?;
    if Instant::now() >= deadline {
        return Err(format!(
            "timed out before TLS handshake to {addr} (SNI {sni}) within {HTTPS_PROBE_TIMEOUT:?}"
        )
        .into());
    }
    let mut tls = StreamOwned::new(conn, DeadlineStream::new(tcp, deadline));

    let req = format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n");
    write_all_and_flush_until(
        &mut tls,
        req.as_bytes(),
        deadline,
        &format!("HTTPS probe write to {addr} (SNI {sni})"),
    )
    .map_err(|err| format!("HTTPS probe write to {addr} (SNI {sni}) failed: {err}"))?;

    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    let (status_line, body_bytes) = loop {
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out reading HTTPS probe response from {addr} (SNI {sni}) within {HTTPS_PROBE_TIMEOUT:?}"
            )
            .into());
        }
        match tls.read(&mut chunk) {
            Ok(0) => {
                break validate_http_response_framing(&raw).map_err(|framing_err| {
                    format!(
                        "HTTPS probe received incomplete or malformed HTTP response at EOF from {addr} (SNI {sni}): {framing_err}"
                    )
                })?;
            }
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    raw.extend_from_slice(slice);
                }
                if raw.len() > MAX_HTTPS_PROBE_BYTES {
                    return Err(format!(
                        "HTTPS probe response from {addr} (SNI {sni}) exceeded {MAX_HTTPS_PROBE_BYTES} bytes"
                    )
                    .into());
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
                break validate_http_response_framing(&raw).map_err(|framing_err| {
                    format!(
                        "HTTPS probe hit UnexpectedEof before a complete framed HTTP response from {addr} (SNI {sni}): {framing_err} ({err})"
                    )
                })?;
            }
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(format!(
                    "timed out reading HTTPS probe response from {addr} (SNI {sni}) within {HTTPS_PROBE_TIMEOUT:?}: {err}"
                )
                .into());
            }
            Err(err) => return Err(err.into()),
        }
    };

    let version = tls
        .conn
        .protocol_version()
        .ok_or("missing negotiated TLS protocol version")?;
    let peer_chain = tls
        .conn
        .peer_certificates()
        .ok_or("missing server certificate chain")?;
    if peer_chain.is_empty() {
        return Err("empty server certificate chain".into());
    }
    let chain_der: Vec<Vec<u8>> = peer_chain
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    let body = String::from_utf8(body_bytes).map_err(|err| {
        format!("HTTPS probe response body from {addr} (SNI {sni}) is not valid UTF-8: {err}")
    })?;
    Ok(HttpsProbeResponse {
        version,
        chain_der,
        status_line,
        body,
    })
}

#[allow(clippy::too_many_lines)]
async fn run_fresh_process_acme_cache_case(layout: CacheLayout) -> TestResult {
    let tag = match layout {
        CacheLayout::BundleOnly => "bundle-only",
        CacheLayout::LegacyPairOnly => "legacy-only",
    };
    let tmp = TempDir::new(tag)?;
    let base = tmp.path();
    let www = base.join("www");
    let acme_dir = base.join("acme");
    create_dir_with_mode(&www, 0o755)?;
    write_file_with_mode(&www.join("index.html"), b"p384-cache-ok", 0o644)?;

    let provider = build_crypto_provider(false);
    let mut mock_ca = MockBinAcmeServer::start(&provider)?;
    let ca_cert_path = base.join("ca.crt");
    write_file_with_mode(&ca_cert_path, mock_ca.ca_cert_pem.as_bytes(), 0o644)?;

    // 1. Issue a real P-384 leaf certificate through `AcmeManager::obtain_certificate` so the
    //    cache files are produced by the production persistence layout.
    let domain = "p384-cache.example.test";
    let challenges = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let acme_cfg = AcmeConfig {
        email: "cache-test@example.test".to_owned(),
        challenge: AcmeChallenge::Http01,
        directory: Some(mock_ca.directory_url.clone()),
        ari: false,
        short_lived: false,
    };
    let mgr = AcmeManager::new(
        acme_cfg,
        acme_dir.clone(),
        challenges,
        resolver,
        Arc::clone(&provider),
    )
    .with_ca_root_pem(&ca_cert_path);
    let account = tokio::time::timeout(ACME_OP_TIMEOUT, mgr.load_or_create_account())
        .await
        .map_err(|_| {
            format!(
                "timed out in AcmeManager::load_or_create_account ({tag}) within {ACME_OP_TIMEOUT:?}"
            )
        })??;
    let issued = tokio::time::timeout(ACME_OP_TIMEOUT, mgr.obtain_certificate(&account, domain))
        .await
        .map_err(|_| {
            format!(
                "timed out in AcmeManager::obtain_certificate ({tag}) for {domain} within {ACME_OP_TIMEOUT:?}"
            )
        })??;
    let expected_chain_der = mock_ca.issued_chain_der(1)?;
    assert_eq!(
        expected_chain_der.len(),
        2,
        "mock CA must independently record a 2-cert chain [leaf, intermediate]"
    );
    assert_eq!(
        expected_chain_der.get(1).map(Vec::as_slice),
        Some(mock_ca.inter_cert_der.as_slice()),
        "second certificate in recorded CA chain must be the intermediate CA"
    );
    assert_ne!(
        expected_chain_der.first(),
        expected_chain_der.get(1),
        "leaf and intermediate certificates must differ"
    );
    let issued_chain_der: Vec<Vec<u8>> = issued
        .cert
        .iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    assert_eq!(
        issued_chain_der, expected_chain_der,
        "issued CertifiedKey chain must match CA's independently recorded [leaf, intermediate] DER sequence"
    );
    let issued_leaf_der = expected_chain_der
        .first()
        .ok_or("recorded CA chain missing leaf certificate")?;
    let issued_spki = extract_spki_from_cert_der(issued_leaf_der)?;
    verify_p384_spki(&issued_spki)?;

    // Stop the mock CA completely before starting the candidate `miraserve` binary so startup
    // cannot issue a new certificate over the network and must load strictly from disk.
    let ca_cert_pem = mock_ca.ca_cert_pem.clone();
    let directory_url = mock_ca.directory_url.clone();
    mock_ca.stop()?;

    // 2. Verify BOTH persisted cache layouts (`.bundle.pem` and `.crt`/`.key`) contain the exact
    //    CA-recorded [leaf, intermediate] DER sequence, then reduce the on-disk cache strictly to
    //    either `.bundle.pem` only OR `.crt`/`.key` only.
    let certs_dir = mgr.certs_dir();
    let stem = test_acme_cache_stem(domain);
    let bundle_path = certs_dir.join(format!("{stem}.bundle.pem"));
    let crt_path = certs_dir.join(format!("{stem}.crt"));
    let key_path = certs_dir.join(format!("{stem}.key"));
    assert_regular_file(&bundle_path)?;
    assert_regular_file(&crt_path)?;
    assert_regular_file(&key_path)?;

    let bundle_raw = fs::read(&bundle_path)?;
    let crt_raw = fs::read(&crt_path)?;
    let key_raw = fs::read(&key_path)?;
    let bundle_certs_der: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&bundle_raw)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()?
        .into_iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    let crt_certs_der: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&crt_raw)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()?
        .into_iter()
        .map(|cert| cert.as_ref().to_vec())
        .collect();
    assert_eq!(
        bundle_certs_der, expected_chain_der,
        "persisted .bundle.pem certificate chain must match CA-recorded [leaf, intermediate] DER sequence"
    );
    assert_eq!(
        crt_certs_der, expected_chain_der,
        "persisted .crt certificate chain must match CA-recorded [leaf, intermediate] DER sequence"
    );
    let reloaded_bundle = load_certified_key_from_pem(&bundle_raw, &bundle_raw, &provider)?;
    let reloaded_pair = load_certified_key_from_pem(&crt_raw, &key_raw, &provider)?;
    assert_eq!(
        reloaded_bundle
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect::<Vec<_>>(),
        expected_chain_der,
        "reloaded .bundle.pem CertifiedKey chain must match CA-recorded [leaf, intermediate] DER sequence"
    );
    assert_eq!(
        reloaded_pair
            .cert
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect::<Vec<_>>(),
        expected_chain_der,
        "reloaded .crt/.key CertifiedKey chain must match CA-recorded [leaf, intermediate] DER sequence"
    );

    match layout {
        CacheLayout::BundleOnly => {
            fs::remove_file(&crt_path)?;
            fs::remove_file(&key_path)?;
            assert_regular_file(&bundle_path)?;
            assert_path_absent(&crt_path)?;
            assert_path_absent(&key_path)?;
        }
        CacheLayout::LegacyPairOnly => {
            fs::remove_file(&bundle_path)?;
            assert_path_absent(&bundle_path)?;
            assert_regular_file(&crt_path)?;
            assert_regular_file(&key_path)?;
        }
    }

    // 3. Start the candidate `miraserve` binary as a fresh separate process against that cache.
    let server = RunningMiraserveChild::spawn_and_wait_listening(
        base,
        &www,
        &acme_dir,
        domain,
        &directory_url,
        tag,
    )?;

    // 4. Verify via SNI TLS 1.3 handshake against a root-only trust store that the separate
    //    process presents the complete CA-recorded [leaf, intermediate] DER chain byte-for-byte.
    let probe = fetch_sni_leaf_and_body(server.port, &ca_cert_pem, domain)?;
    assert_eq!(probe.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        probe.chain_der, expected_chain_der,
        "fresh miraserve process ({tag}) must present the exact CA-recorded [leaf, intermediate] DER chain"
    );
    assert_eq!(
        probe.status_line, "HTTP/1.1 200 OK",
        "unexpected HTTPS status line from fresh miraserve process ({tag}): {}",
        probe.status_line
    );
    assert_eq!(
        probe.body, "p384-cache-ok",
        "unexpected HTTPS response body from fresh miraserve process ({tag}): {}",
        probe.body
    );

    // 5. Shut down the process cleanly under bounded waits and verify startup logged cache load.
    let output = server.stop_and_collect(tag)?;
    #[cfg(unix)]
    assert!(
        output.status.success(),
        "miraserve ({tag}) did not exit cleanly on SIGTERM: {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let combined_logs = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined_logs
            .lines()
            .any(|line| is_cache_load_record(line, domain)),
        "expected cached ACME load log for domain '{domain}' in miraserve output ({tag}), got:\n{combined_logs}"
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn address_in_use_classifier_matches_only_bind_addr_in_use() -> TestResult {
    let held = TcpListener::bind("127.0.0.1:0")?;
    let addr = held.local_addr()?;
    let Err(dup_err) = TcpListener::bind(addr) else {
        return Err("expected duplicate loopback TCP bind to fail".into());
    };
    assert_eq!(dup_err.kind(), ErrorKind::AddrInUse);

    let port = addr.port();
    let bind_line = format!(
        "2026-01-01T00:00:00Z ERROR failed to start MiraServe error=failed to bind listener on '{addr}': {dup_err}"
    );
    assert!(is_address_in_use_bind_failure(&bind_line, port));
    assert!(!is_address_in_use_bind_failure(
        &bind_line,
        port.wrapping_add(1)
    ));

    let perm_err = std::io::Error::from(ErrorKind::PermissionDenied);
    let perm_line = format!(
        "2026-01-01T00:00:00Z ERROR failed to start MiraServe error=failed to bind listener on '{addr}': {perm_err}"
    );
    assert!(!is_address_in_use_bind_failure(&perm_line, port));
    let perm_with_decoy = format!("{perm_line} detail=\"address already in use: {dup_err}\"");
    assert!(!is_address_in_use_bind_failure(&perm_with_decoy, port));
    let info_bind_line = format!(
        "2026-01-01T00:00:00Z  INFO failed to start MiraServe error=failed to bind listener on '{addr}': {dup_err}"
    );
    assert!(!is_address_in_use_bind_failure(&info_bind_line, port));

    let pid_lock_line =
        "2026-01-01T00:00:00Z ERROR failed to acquire PID file lock error=would block";
    assert!(!is_address_in_use_bind_failure(pid_lock_line, port));

    assert!(is_listening_record(
        b"2026-01-01T00:00:00Z  INFO MiraServe listening kind=HttpsTcp addr=127.0.0.1:4443\r\n",
        "127.0.0.1:4443",
    ));
    assert!(!is_listening_record(
        b"2026-01-01T00:00:00Z  INFO MiraServe listening failed kind=HttpsTcp addr=127.0.0.1:4443\n",
        "127.0.0.1:4443",
    ));
    assert!(!is_listening_record(
        b"2026-01-01T00:00:00Z  INFO MiraServe listening kind=HttpRedirect addr=127.0.0.1:4443\n",
        "127.0.0.1:4443",
    ));
    assert!(!is_listening_record(
        b"2026-01-01T00:00:00Z  INFO MiraServe listening kind=HttpsTcp addr=127.0.0.1:44430\n",
        "127.0.0.1:4443",
    ));
    assert!(!is_listening_record(
        b"2026-01-01T00:00:00Z  INFO MiraServe listening kind=HttpsTcp addr=127.0.0.1:4444\n",
        "127.0.0.1:4443",
    ));
    assert!(!is_listening_record(
        b"2026-01-01T00:00:00Z ERROR wrap INFO MiraServe listening kind=HttpsTcp addr=127.0.0.1:4443\n",
        "127.0.0.1:4443",
    ));

    #[cfg(unix)]
    {
        assert!(is_ready_status_record(
            "format=2\npid=1234\nseq=0\nstatus=ready\nend=1\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\nseq=0\nstatus=ready\nstatus=starting\nend=1\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\npid=5678\nseq=0\nstatus=ready\nend=1\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\nseq=1\nstatus=ready\nend=1\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\nseq=0\nstatus=ready\nend=1\nstatus=starting\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\nseq=0\nstatus=ready\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\npid=1234\nseq=0\nstatus=ready\nend=1",
            1234,
        ));
        assert!(is_ready_status_record(
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r\n",
            1234,
        ));
        assert!(!is_ready_status_record(
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r",
            1234,
        ));
    }

    assert!(is_cache_load_record(
        "2026-01-01T00:00:00Z  INFO loaded cached ACME certificate from disk domain=\"p384-cache.example.test\"",
        "p384-cache.example.test",
    ));
    assert!(!is_cache_load_record(
        "2026-01-01T00:00:00Z  INFO loaded cached ACME certificate from disk domain=\"sub.p384-cache.example.test\"",
        "p384-cache.example.test",
    ));
    assert!(!is_cache_load_record(
        "2026-01-01T00:00:00Z  INFO loaded cached ACME certificate from disk domain=\"p384-cache.example.test.other\"",
        "p384-cache.example.test",
    ));
    assert!(!is_cache_load_record(
        "2026-01-01T00:00:00Z ERROR prefix INFO loaded cached ACME certificate from disk domain=\"p384-cache.example.test\"",
        "p384-cache.example.test",
    ));

    // Verify HTTP response framing validation requires complete headers and exact Content-Length agreement.
    let (ok_status, ok_body) = validate_http_response_framing(
        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\np384-cache-ok",
    )?;
    assert_eq!(ok_status, "HTTP/1.1 200 OK");
    assert_eq!(ok_body, b"p384-cache-ok");
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(validate_http_response_framing(b"HTTP/1.1 200 OK\r\nContent-Length: 13").is_err());
    // Reject obs-fold continuation lines and whitespace in or around header field names.
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nX-Probe: ok\r\n Content-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nX-Probe: ok\r\n\tContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nX-Probe: ok\r\n folded\r\nContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nX-Probe: ok\r\n\tfolded\r\nContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nContent-Length : 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nContent-Length\t: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            b"HTTP/1.1 200 OK\r\nX-Bad Name: 1\r\nContent-Length: 13\r\n\r\np384-cache-ok",
        )
        .is_err()
    );
    assert!(
        validate_http_response_framing(
            "HTTP/1.1 200 OK\r\n\u{00a0}Content-Length: 13\r\n\r\np384-cache-ok".as_bytes(),
        )
        .is_err()
    );

    // Verify Unix ready-status polling retries only NotFound / in-progress writes, propagates
    // read errors and non-regular files (including a writerless FIFO) without blocking, and
    // enforces the deadline before accepting a ready record.
    #[cfg(unix)]
    {
        let status_tmp = TempDir::new("ready-poll")?;
        let missing_path = status_tmp.path().join("missing.reload");
        let future_deadline = Instant::now() + Duration::from_secs(10);
        assert!(!poll_ready_status_once(
            &missing_path,
            1234,
            future_deadline
        )?);

        let reg_path = status_tmp.path().join("status.reload");
        for in_progress in [
            "",
            "pid=1234\nseq=0\nstatus=starting\n",
            "format=2\npid=1234\nseq=0\nstatus=ready\n",
            "format=2\npid=1234\nseq=0\nstatus=ready\nend=1",
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r",
        ] {
            fs::write(&reg_path, in_progress)?;
            assert!(
                !poll_ready_status_once(&reg_path, 1234, future_deadline)?,
                "expected in-progress status record to retry: {in_progress:?}"
            );
        }

        fs::write(
            &reg_path,
            "format=2\npid=1234\nseq=0\nstatus=ready\nend=1\n",
        )?;
        assert!(poll_ready_status_once(&reg_path, 1234, future_deadline)?);
        fs::write(
            &reg_path,
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r\n",
        )?;
        assert!(poll_ready_status_once(&reg_path, 1234, future_deadline)?);
        // Expired deadline must fail even when a valid ready record is already on disk.
        assert!(poll_ready_status_once(&reg_path, 1234, Instant::now()).is_err());

        // Completed wrong-PID and malformed records must fail immediately and never be retried,
        // whether their line endings are LF or CRLF (even if a valid record would follow on a
        // subsequent poll).
        for completed_bad in [
            "format=2\npid=9999\nseq=0\nstatus=ready\nend=1\n",
            "format=2\r\npid=9999\r\nseq=0\r\nstatus=ready\r\nend=1\r\n",
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r\nstatus=starting\r\n",
            "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r\npartial",
        ] {
            fs::write(&reg_path, completed_bad)?;
            assert!(
                poll_ready_status_once(&reg_path, 1234, future_deadline).is_err(),
                "completed non-ready status record must fail on first poll without retry: {completed_bad:?}"
            );
        }
        // Negative control (audit item 4): mirror a two-poll loop where poll 1 observes a CRLF
        // completed wrong-PID record and poll 2 would observe a valid record; the loop must abort
        // on poll 1 and never consume poll 2.
        fs::write(
            &reg_path,
            "format=2\r\npid=9999\r\nseq=0\r\nstatus=ready\r\nend=1\r\n",
        )?;
        let mut two_poll_attempts = 0_usize;
        let two_poll_res: Result<bool, String> = loop {
            two_poll_attempts += 1;
            match poll_ready_status_once(&reg_path, 1234, future_deadline) {
                Ok(true) => break Ok(true),
                Ok(false) if two_poll_attempts == 1 => {
                    fs::write(
                        &reg_path,
                        "format=2\r\npid=1234\r\nseq=0\r\nstatus=ready\r\nend=1\r\n",
                    )?;
                }
                Ok(false) => break Ok(false),
                Err(err) => break Err(err),
            }
        };
        assert!(
            two_poll_res.is_err(),
            "CRLF completed wrong-PID record must fail on poll 1 instead of retrying onto poll 2"
        );
        assert_eq!(two_poll_attempts, 1);

        // Invalid UTF-8 (`InvalidData`) must propagate immediately.
        fs::write(&reg_path, [0xFF_u8, 0xFE_u8])?;
        assert!(poll_ready_status_once(&reg_path, 1234, future_deadline).is_err());

        // Symlink and directory must fail rather than be read as a regular status file.
        let link_path = status_tmp.path().join("link.reload");
        std::os::unix::fs::symlink(&reg_path, &link_path)?;
        assert!(poll_ready_status_once(&link_path, 1234, future_deadline).is_err());
        assert!(poll_ready_status_once(status_tmp.path(), 1234, future_deadline).is_err());

        // A writerless FIFO must return an error immediately without blocking.
        let fifo_path = status_tmp.path().join("fifo.reload");
        let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status()?;
        assert!(
            mkfifo_status.success(),
            "mkfifo failed for ready-status test"
        );
        assert!(poll_ready_status_once(&fifo_path, 1234, future_deadline).is_err());
    }

    // Verify pipe-completion and child-exit helpers enforce the deadline on immediately-ready paths.
    {
        let reader_ready = spawn_pipe_reader(std::io::Cursor::new(b"pipe-done".to_vec()));
        let wait_start = Instant::now();
        while !reader_ready.is_finished() && wait_start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(reader_ready.is_finished());
        assert!(matches!(
            finish_reader_until(reader_ready, Instant::now(), "expired-pipe"),
            ReaderFinish::TimedOut(_)
        ));

        let reader_ok = spawn_pipe_reader(std::io::Cursor::new(b"pipe-ok".to_vec()));
        assert!(matches!(
            finish_reader_until(
                reader_ok,
                Instant::now() + Duration::from_secs(5),
                "active-pipe"
            ),
            ReaderFinish::Done(Ok(Ok(bytes))) if bytes == b"pipe-ok"
        ));

        let exited_child = Command::new(candidate_bin())
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut exited_guard = ChildGuard::new(exited_child);
        let exited_out = spawn_pipe_reader(
            exited_guard
                .take_stdout()
                .ok_or("missing stdout for expired-child test")?,
        );
        let exited_err = spawn_pipe_reader(
            exited_guard
                .take_stderr()
                .ok_or("missing stderr for expired-child test")?,
        );
        let child_wait_start = Instant::now();
        while (!exited_out.is_finished() || !exited_err.is_finished())
            && child_wait_start.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(25));
        assert!(
            wait_child_until(
                &mut exited_guard,
                exited_out,
                exited_err,
                Instant::now(),
                "already-exited-child",
            )
            .is_err(),
            "wait_child_until must reject an already-exited child once the deadline has passed"
        );
    }

    // Verify `is_shutdown_cancel` accepts only the wrapper's marker error, never an OS error,
    // and an already-expired deadline takes precedence over shutdown.
    assert!(is_shutdown_cancel(&std::io::Error::new(
        ErrorKind::ConnectionAborted,
        MockCaShutdownCancel,
    )));
    assert!(!is_shutdown_cancel(&std::io::Error::from(
        ErrorKind::ConnectionAborted,
    )));
    let shutdown_flag = Arc::new(AtomicBool::new(true));
    let expired_tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    let expired_stream = DeadlineStream::with_shutdown_step(
        expired_tcp,
        Instant::now(),
        Arc::clone(&shutdown_flag),
        Duration::from_millis(250),
    );
    let Err(expired_err) = expired_stream.next_step_timeout() else {
        return Err("expected expired DeadlineStream to return TimedOut".into());
    };
    assert_eq!(expired_err.kind(), ErrorKind::TimedOut);
    assert!(!is_shutdown_cancel(&expired_err));

    let active_tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    let active_stream = DeadlineStream::with_shutdown_step(
        active_tcp,
        Instant::now() + Duration::from_secs(30),
        shutdown_flag,
        Duration::from_millis(250),
    );
    let Err(cancel_err) = active_stream.next_step_timeout() else {
        return Err("expected active DeadlineStream under shutdown to return cancel error".into());
    };
    assert!(is_shutdown_cancel(&cancel_err));

    // Verify `verify_p384_spki` parses AlgorithmIdentifier and rejects a P-256 SPKI even if
    // its BIT STRING happens to contain the secp384r1 OID bytes.
    let p256_alg = der_seq(&[
        &der_oid(OID_ID_EC_PUBLIC_KEY),
        &der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
    ]);
    let mut decoy_pub = vec![0x04_u8; 97];
    let p384_oid_tlv = der_oid(OID_SECP384R1);
    if let Some(dst) = decoy_pub.get_mut(1..1 + p384_oid_tlv.len()) {
        dst.copy_from_slice(&p384_oid_tlv);
    }
    let decoy_spki = der_seq(&[&p256_alg, &der_bit_string(0, &decoy_pub)]);
    assert!(verify_p384_spki(&decoy_spki).is_err());

    let valid_p384_alg = der_seq(&[&der_oid(OID_ID_EC_PUBLIC_KEY), &der_oid(OID_SECP384R1)]);
    let valid_p384_spki = der_seq(&[&valid_p384_alg, &der_bit_string(0, &decoy_pub)]);
    verify_p384_spki(&valid_p384_spki)?;
    Ok(())
}

#[tokio::test]
async fn fresh_process_serves_issued_p384_leaf_from_bundle_only_cache() -> TestResult {
    run_fresh_process_acme_cache_case(CacheLayout::BundleOnly).await
}

#[tokio::test]
async fn fresh_process_serves_issued_p384_leaf_from_legacy_pair_only_cache() -> TestResult {
    run_fresh_process_acme_cache_case(CacheLayout::LegacyPairOnly).await
}
