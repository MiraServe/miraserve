//! Enforced Linux reload integration tests for the standard CA package manifest.
//!
//! Run inside a disposable privileged Linux container with writable `/etc` and full
//! Landlock LSM enforcement (`landlock=Enforced`):
//! - Set `MIRASERVE_BASELINE_019_SRC` to a clean git checkout of
//!   `bac03e653389a6781daf4d24824692d6ac140f95`. The test verifies the checkout root,
//!   `HEAD`, and a clean working tree, builds
//!   `cargo build --manifest-path <root>/Cargo.toml -p miraserve-bin --locked` with a
//!   dedicated `CARGO_TARGET_DIR`, and compares against the binary that build produced.
//! - Optionally set `MIRASERVE_BASELINE_019_TARGET_DIR` to choose the parent directory
//!   beneath which a fresh baseline `CARGO_TARGET_DIR` (and Cargo build directory) is
//!   created exclusively for the run.

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type DevIno = (u64, u64);

const EXPECTED_BASELINE_COMMIT: &str = "bac03e653389a6781daf4d24824692d6ac140f95";
const CA_MANIFEST_PATH: &str = "/etc/ca-certificates.conf";

static SEQ: AtomicU64 = AtomicU64::new(0);
static ETC_LOCK: Mutex<()> = Mutex::new(());
static BASELINE_CACHE: Mutex<Option<BaselineBinary>> = Mutex::new(None);

fn candidate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

#[derive(Clone)]
struct BaselineBinary {
    path: PathBuf,
    src_dir: PathBuf,
    target_dir: PathBuf,
    commit: String,
    sha256: String,
}

fn sha256_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    Ok(miraserve_tls::sha256_hex(&fs::read(path)?))
}

fn git_in_dir(dir: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-c")
        .arg("safe.directory=*")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {} in {} failed ({}): {}",
            args.join(" "),
            dir.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

struct CandidateIdentity {
    path: PathBuf,
    canon_path: PathBuf,
    dev_ino: DevIno,
    sha256: String,
}

fn file_dev_ino(path: &Path) -> Result<DevIno, Box<dyn std::error::Error>> {
    let md = fs::metadata(path)?;
    Ok((md.dev(), md.ino()))
}

impl CandidateIdentity {
    fn capture() -> Result<Self, Box<dyn std::error::Error>> {
        let path = candidate_bin();
        let canon_path = fs::canonicalize(&path)?;
        let dev_ino = file_dev_ino(&path)?;
        let sha256 = sha256_file(&path)?;
        Ok(Self {
            path,
            canon_path,
            dev_ino,
            sha256,
        })
    }

    fn assert_unchanged(&self) -> TestResult {
        let after_canon = fs::canonicalize(&self.path).map_err(|err| {
            format!(
                "candidate executable {} unavailable after baseline build: {err}",
                self.path.display()
            )
        })?;
        let after_dev_ino = file_dev_ino(&self.path).map_err(|err| {
            format!(
                "candidate executable {} metadata unavailable after baseline build: {err}",
                self.path.display()
            )
        })?;
        let after_sha256 = sha256_file(&self.path).map_err(|err| {
            format!(
                "candidate executable {} unreadable after baseline build: {err}",
                self.path.display()
            )
        })?;
        assert_eq!(
            after_canon,
            self.canon_path,
            "candidate executable {} canonical path changed during baseline build",
            self.path.display()
        );
        assert_eq!(
            after_dev_ino,
            self.dev_ino,
            "candidate executable {} device/inode changed during baseline build",
            self.path.display()
        );
        assert_eq!(
            after_sha256,
            self.sha256,
            "candidate executable {} SHA-256 changed during baseline build",
            self.path.display()
        );
        Ok(())
    }
}

fn random_hex_16() -> Result<String, Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut hex, "{b:02x}")?;
    }
    Ok(hex)
}

fn create_baseline_target_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let base_dir = std::env::var_os("MIRASERVE_BASELINE_019_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    fs::create_dir_all(&base_dir)?;
    let canon_base = fs::canonicalize(&base_dir)?;
    if canon_base.to_string_lossy().contains(['{', '}']) {
        return Err(format!(
            "baseline target parent {} must not contain '{{' or '}}'",
            canon_base.display()
        )
        .into());
    }
    let target_dir = canon_base.join(format!(
        "miraserve-baseline-019-{}-{}",
        std::process::id(),
        random_hex_16()?
    ));
    fs::create_dir(&target_dir)?;
    Ok(target_dir)
}

fn parse_cargo_built_executable(stdout: &[u8]) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let text = String::from_utf8_lossy(stdout);
    let mut executable: Option<PathBuf> = None;
    for line in text.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let target_name = val
            .get("target")
            .and_then(|t| t.get("name"))
            .and_then(serde_json::Value::as_str);
        if target_name != Some("miraserve") {
            continue;
        }
        if let Some(exe) = val.get("executable").and_then(serde_json::Value::as_str) {
            executable = Some(PathBuf::from(exe));
        }
    }
    executable
        .ok_or_else(|| "cargo build did not report a miraserve binary executable artifact".into())
}

fn verify_clean_baseline_checkout(
    src_dir: &Path,
) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let canon_src = fs::canonicalize(src_dir)?;
    let toplevel_raw = git_in_dir(&canon_src, &["rev-parse", "--show-toplevel"])?;
    let toplevel = PathBuf::from(toplevel_raw.trim_end_matches(['\r', '\n']));
    if canon_src != toplevel {
        return Err(format!(
            "baseline checkout {} (canonical {}) does not match git toplevel {}",
            src_dir.display(),
            canon_src.display(),
            toplevel.display()
        )
        .into());
    }
    let commit = git_in_dir(&canon_src, &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    if commit != EXPECTED_BASELINE_COMMIT {
        return Err(format!(
            "baseline checkout {} is at {commit}, expected {EXPECTED_BASELINE_COMMIT}",
            canon_src.display()
        )
        .into());
    }
    let dirty = git_in_dir(
        &canon_src,
        &["status", "--porcelain", "--untracked-files=all"],
    )?;
    if !dirty.is_empty() {
        return Err(format!(
            "baseline checkout {} is not clean:\n{dirty}",
            canon_src.display()
        )
        .into());
    }
    Ok((canon_src, commit))
}

fn verify_built_baseline_bin(
    path: &Path,
    target_dir: &Path,
    candidate: &CandidateIdentity,
) -> Result<String, Box<dyn std::error::Error>> {
    let canon_target = fs::canonicalize(target_dir)?;
    let canon_bin = fs::canonicalize(path)?;
    if !canon_bin.starts_with(&canon_target) {
        return Err(format!(
            "baseline executable {} is outside dedicated target dir {}",
            canon_bin.display(),
            canon_target.display()
        )
        .into());
    }
    let bin_dev_ino = file_dev_ino(path)?;
    if canon_bin == candidate.canon_path || bin_dev_ino == candidate.dev_ino {
        return Err(format!(
            "baseline executable {} ({}:{}) matches candidate executable {} ({}:{})",
            canon_bin.display(),
            bin_dev_ino.0,
            bin_dev_ino.1,
            candidate.canon_path.display(),
            candidate.dev_ino.0,
            candidate.dev_ino.1
        )
        .into());
    }
    let ver_status = Command::new(path)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !ver_status.success() {
        return Err(format!(
            "baseline binary {} failed --version ({ver_status})",
            path.display()
        )
        .into());
    }

    let sha256 = sha256_file(path)?;
    if sha256 == candidate.sha256 {
        return Err(format!(
            "baseline binary {} has the same SHA-256 ({sha256}) as candidate {}",
            path.display(),
            candidate.path.display()
        )
        .into());
    }
    Ok(sha256)
}

fn build_baseline_bin() -> Result<BaselineBinary, Box<dyn std::error::Error>> {
    let mut guard = BASELINE_CACHE
        .lock()
        .map_err(|_| "baseline cache mutex poisoned")?;
    if let Some(cached) = guard.as_ref() {
        return Ok(cached.clone());
    }

    let src_raw = std::env::var_os("MIRASERVE_BASELINE_019_SRC").filter(|v| !v.is_empty());
    let Some(src_dir) = src_raw.map(PathBuf::from) else {
        return Err(
            "MIRASERVE_BASELINE_019_SRC is required and must point to a clean git checkout of bac03e653389a6781daf4d24824692d6ac140f95"
                .into(),
        );
    };
    let (verified_root, commit) = verify_clean_baseline_checkout(&src_dir)?;
    let manifest_path = verified_root.join("Cargo.toml");

    let candidate_before = CandidateIdentity::capture()?;
    let target_dir = create_baseline_target_dir()?;

    let out = Command::new("cargo")
        .arg("build")
        .arg("--manifest-path")
        .arg(&manifest_path)
        .args([
            "-p",
            "miraserve-bin",
            "--locked",
            "--message-format=json-render-diagnostics",
        ])
        .current_dir(&verified_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env("CARGO_BUILD_BUILD_DIR", &target_dir)
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_INCREMENTAL", "0")
        .output()?;
    candidate_before.assert_unchanged()?;
    if !out.status.success() {
        return Err(format!(
            "baseline cargo build failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }

    let path = parse_cargo_built_executable(&out.stdout)?;
    let sha256 = verify_built_baseline_bin(&path, &target_dir, &candidate_before)?;
    eprintln!(
        "BASELINE built in test: commit={commit} checkout={} target_dir={} bin={} sha256={sha256}",
        verified_root.display(),
        target_dir.display(),
        path.display()
    );
    eprintln!(
        "CANDIDATE: bin={} dev_ino=({},{}) sha256={}",
        candidate_before.path.display(),
        candidate_before.dev_ino.0,
        candidate_before.dev_ino.1,
        candidate_before.sha256
    );

    let built = BaselineBinary {
        path,
        src_dir: verified_root,
        target_dir,
        commit,
        sha256,
    };
    *guard = Some(built.clone());
    Ok(built)
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = PathBuf::from(format!(
            "/tmp/miraserve-cam-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct SymlinkTransitionGuard {
    link_path: PathBuf,
    target_path: PathBuf,
    restored: bool,
}

impl SymlinkTransitionGuard {
    fn move_to_symlink(
        link_path: impl AsRef<Path>,
        target_path: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let link_path = link_path.as_ref().to_path_buf();
        fs::rename(&link_path, &target_path)?;
        if let Err(err) = std::os::unix::fs::symlink(&target_path, &link_path) {
            let _ = fs::rename(&target_path, &link_path);
            return Err(err.into());
        }
        Ok(Self {
            link_path,
            target_path,
            restored: false,
        })
    }

    fn target_path(&self) -> &Path {
        &self.target_path
    }

    fn restore(mut self) -> TestResult {
        fs::rename(&self.target_path, &self.link_path)?;
        self.restored = true;
        Ok(())
    }
}

impl Drop for SymlinkTransitionGuard {
    fn drop(&mut self) {
        if !self.restored {
            let _ = fs::rename(&self.target_path, &self.link_path);
            let _ = fs::remove_file(&self.target_path);
        }
    }
}

struct FileBackupGuard {
    path: PathBuf,
    original: Vec<u8>,
}

impl FileBackupGuard {
    fn capture(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error>> {
        let path = path.as_ref().to_path_buf();
        let original = fs::read(&path)?;
        Ok(Self { path, original })
    }
}

impl Drop for FileBackupGuard {
    fn drop(&mut self) {
        let tmp = self.path.with_extension("miraserve-restore");
        if fs::write(&tmp, &self.original).is_ok() && fs::rename(&tmp, &self.path).is_ok() {
            return;
        }
        let _ = fs::write(&self.path, &self.original);
        let _ = fs::remove_file(&tmp);
    }
}

struct ServerHandle {
    child: Child,
    pid: u32,
    landlock_state: String,
    seccomp_state: String,
    port: u16,
    pid_file: PathBuf,
    log_file: PathBuf,
    cfg_path: PathBuf,
    client_cfg: Arc<ClientConfig>,
}

impl ServerHandle {
    fn reload_status_path(&self) -> PathBuf {
        let mut s = self.pid_file.as_os_str().to_os_string();
        s.push(".reload");
        PathBuf::from(s)
    }

    fn read_reload_status(&self) -> Result<String, Box<dyn std::error::Error>> {
        Ok(fs::read_to_string(self.reload_status_path())?)
    }

    fn read_generation(&self) -> Option<u64> {
        let text = fs::read_to_string(self.reload_status_path()).ok()?;
        text.lines()
            .find_map(|line| line.strip_prefix("generation=")?.trim().parse::<u64>().ok())
    }

    fn sandbox_status_line(&self) -> String {
        fs::read_to_string(&self.log_file)
            .ok()
            .and_then(|log| {
                log.lines()
                    .find(|l| l.contains("OS worker sandbox status"))
                    .map(str::to_owned)
            })
            .unwrap_or_default()
    }

    fn log_daemon_summary(&self, label: &str) {
        eprintln!(
            "DAEMON [{label}]: pid={} landlock={} seccomp={} | {}",
            self.pid,
            self.landlock_state,
            self.seccomp_state,
            self.sandbox_status_line()
        );
    }

    fn https_get(&self, host: &str, req_path: &str) -> Result<String, Box<dyn std::error::Error>> {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
        let conn = ClientConnection::new(Arc::clone(&self.client_cfg), server_name)?;
        let tcp = TcpStream::connect(("127.0.0.1", self.port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut tls = StreamOwned::new(conn, tcp);
        write!(
            tls,
            "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        tls.flush()?;
        let mut resp = String::new();
        let _ = tls.read_to_string(&mut resp);
        Ok(resp)
    }

    fn reload(&self, bin: &Path, json: bool) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(bin);
        cmd.args(["reload", "--pid-file"])
            .arg(&self.pid_file)
            .arg("--config")
            .arg(&self.cfg_path);
        if json {
            cmd.args(["--format", "json"]);
        }
        Ok(cmd.output()?)
    }

    fn stop(mut self) -> TestResult {
        let _ = Command::new("kill")
            .args(["-TERM", &self.pid.to_string()])
            .status();
        let status = self.child.wait()?;
        if !status.success() {
            return Err(format!("server PID {} exited with {status}", self.pid).into());
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TlsFixture {
    cert: PathBuf,
    key: PathBuf,
    client_cfg: Arc<ClientConfig>,
}

fn dev_ino(path: &Path) -> Result<DevIno, Box<dyn std::error::Error>> {
    let md = fs::symlink_metadata(path)?;
    Ok((md.dev(), md.ino()))
}

fn parse_daemon_enforcement(log: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let Some(status_line) = log.lines().find(|l| l.contains("OS worker sandbox status")) else {
        let msg = format!("not run on this host: daemon log omitted sandbox status:\n{log}");
        eprintln!("{msg}");
        return Err(msg.into());
    };
    let extract = |key: &str| {
        status_line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .map(str::to_owned)
    };
    let landlock = extract("landlock=").unwrap_or_else(|| "missing".to_owned());
    let seccomp = extract("seccomp=").unwrap_or_else(|| "missing".to_owned());
    if landlock != "Enforced" {
        let msg = format!(
            "not run on this host: daemon reported landlock={landlock} (full Enforced required): {status_line}"
        );
        eprintln!("{msg}");
        return Err(msg.into());
    }
    Ok((landlock, seccomp))
}

fn replace_atomically(
    path: &Path,
    content: &[u8],
) -> Result<(DevIno, DevIno), Box<dyn std::error::Error>> {
    let before = dev_ino(path)?;
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("miraserve-tmp-{}-{n}", std::process::id()));
    if let Err(err) = fs::write(&tmp, content) {
        let msg = format!(
            "not run on this host: cannot stage replacement for {}: {err}",
            path.display()
        );
        eprintln!("{msg}");
        return Err(msg.into());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        let msg = format!(
            "not run on this host: cannot rename {}: {err}",
            path.display()
        );
        eprintln!("{msg}");
        return Err(msg.into());
    }
    let after = dev_ino(path)?;
    assert_ne!(
        before,
        after,
        "rename replacement of {} did not change dev/ino",
        path.display()
    );
    Ok((before, after))
}

fn ensure_enforced_host() -> TestResult {
    let cfg =
        miraserve_config::parse_kdl("probe.kdl", "server {\n    listen \"127.0.0.1:8443\"\n}\n")?.0;
    let probe = miraserve_core::SandboxPolicy::from_config(&cfg, None);
    let enforcement = miraserve_core::probe_landlock_enforcement(&probe);
    match enforcement {
        miraserve_core::LandlockEnforcement::Enforced { abi } => {
            eprintln!("HOST probe: landlock=Enforced abi={abi}");
        }
        other => {
            let msg = format!(
                "not run on this host: Landlock is not fully enforced ({})",
                other.state_line()
            );
            eprintln!("{msg}");
            return Err(msg.into());
        }
    }
    let md = fs::symlink_metadata(CA_MANIFEST_PATH).map_err(|err| {
        let msg = format!("not run on this host: {CA_MANIFEST_PATH} unavailable: {err}");
        eprintln!("{msg}");
        msg
    })?;
    if !md.file_type().is_file() {
        let msg = format!("not run on this host: {CA_MANIFEST_PATH} is not a regular file");
        eprintln!("{msg}");
        return Err(msg.into());
    }
    if md.nlink() != 1 {
        let msg = format!(
            "not run on this host: {CA_MANIFEST_PATH} has nlink={}, expected 1",
            md.nlink()
        );
        eprintln!("{msg}");
        return Err(msg.into());
    }
    Ok(())
}

fn generate_cert(
    bin: &Path,
    dir: &Path,
    hosts: &[&str],
) -> Result<TlsFixture, Box<dyn std::error::Error>> {
    fs::create_dir_all(dir)?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let out = Command::new(bin)
        .args(["cert", "generate-dev", "--cert"])
        .arg(&cert)
        .arg("--key")
        .arg(&key)
        .arg("--hosts")
        .arg(hosts.join(","))
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "cert generate-dev failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let mut roots = RootCertStore::empty();
    let pem = fs::read(&cert)?;
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
        roots.add(c?)?;
    }
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(miraserve_tls::build_crypto_provider(false))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    Ok(TlsFixture {
        cert,
        key,
        client_cfg,
    })
}

fn pick_free_port() -> Result<u16, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn spawn_server(
    bin: &Path,
    base: &Path,
    kdl: &str,
    port: u16,
    client_cfg: Arc<ClientConfig>,
    extra_env: &[(&str, &str)],
) -> Result<ServerHandle, Box<dyn std::error::Error>> {
    let conf_dir = base.join("conf");
    let run_dir = base.join("run");
    fs::create_dir_all(&conf_dir)?;
    fs::create_dir_all(&run_dir)?;
    let cfg_path = conf_dir.join("miraserve.kdl");
    let pid_file = run_dir.join("miraserve.pid");
    let log_file = run_dir.join("miraserve.log");
    fs::write(&cfg_path, kdl)?;

    let mut cmd = Command::new(bin);
    cmd.args(["run"])
        .arg(&cfg_path)
        .args(["--pid-file"])
        .arg(&pid_file)
        .args(["--log-file"])
        .arg(&log_file)
        .env("RUST_LOG", "info")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn()?;
    let pid = child.id();

    let mut ready = false;
    for _ in 0..100 {
        if let Some(status) = child.try_wait()? {
            let log = fs::read_to_string(&log_file).unwrap_or_default();
            return Err(format!("server exited early ({status}); log:\n{log}").into());
        }
        let pid_ok = fs::read_to_string(&pid_file).is_ok_and(|s| s.trim() == pid.to_string());
        let log_ok = fs::read_to_string(&log_file).is_ok_and(|s| s.contains("MiraServe listening"));
        if pid_ok && log_ok {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let log = fs::read_to_string(&log_file).unwrap_or_default();
        return Err(format!("server did not become ready; log:\n{log}").into());
    }
    let log = fs::read_to_string(&log_file)?;
    let (landlock_state, seccomp_state) = parse_daemon_enforcement(&log)?;
    Ok(ServerHandle {
        child,
        pid,
        landlock_state,
        seccomp_state,
        port,
        pid_file,
        log_file,
        cfg_path,
        client_cfg,
    })
}

fn site_kdl(
    port: u16,
    tls: &TlsFixture,
    read_tree: &Path,
    root: &Path,
    extra_block: &str,
) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:{port}" protocols="h1"
    tls {{
        cert "{cert}"
        key "{key}"
    }}
    sandbox {{
        landlock #true
        seccomp "strict"
        read-tree "{read_tree}"
    }}
}}
site "app.example" {{
    root "{root}"
    {extra_block}
}}
"#,
        cert = tls.cert.display(),
        key = tls.key.display(),
        read_tree = read_tree.display(),
        root = root.display(),
    )
}

fn parse_json(out: &Output) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn expected_landlock_refusal_stderr(pid: u32, paths: &str) -> String {
    format!(
        "error: MiraServe PID {pid} reload failed: restart required: path(s) outside the startup Landlock policy: {paths}; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered\n"
    )
}

fn setup_versioned_roots(
    base: &Path,
    labels: &[&str],
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let tree = base.join("www");
    for label in labels {
        let d = tree.join(label);
        fs::create_dir_all(&d)?;
        fs::write(d.join("index.html"), format!("SERVED-{label}\n"))?;
    }
    Ok(tree)
}

fn reload_and_assert_committed(
    srv: &ServerHandle,
    bin: &Path,
    next_kdl: &str,
    expected_body: &str,
    prev_gen: Option<u64>,
) -> Result<u64, Box<dyn std::error::Error>> {
    fs::write(&srv.cfg_path, next_kdl)?;
    let out = srv.reload(bin, true)?;
    assert!(
        out.status.success(),
        "reload failed for {expected_body}: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let j = parse_json(&out)?;
    assert_eq!(
        j.get("outcome").and_then(serde_json::Value::as_str),
        Some("committed")
    );
    assert_eq!(
        j.get("reloaded").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        j.get("restart_required")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    assert_eq!(
        j.get("errors")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    let generation = srv
        .read_generation()
        .ok_or("missing generation after commit")?;
    if let Some(prev) = prev_gen {
        assert_eq!(
            generation,
            prev + 1,
            "generation did not advance by exactly 1: prev={prev} next={generation}"
        );
    }
    assert!(srv.https_get("app.example", "/")?.contains(expected_body));
    Ok(generation)
}

fn assert_refusal_record_has_no_generation(srv: &ServerHandle, label: &str) -> TestResult {
    let status = srv.read_reload_status()?;
    assert!(
        status.lines().any(|l| l == "status=err"),
        "{label}: expected status=err in refusal record, got:\n{status}"
    );
    assert!(
        status.lines().any(|l| l == "end=1"),
        "{label}: expected end=1 in refusal record, got:\n{status}"
    );
    assert!(
        !status.lines().any(|line| line.starts_with("generation=")),
        "{label}: refusal record unexpectedly carried a generation:\n{status}"
    );
    Ok(())
}

fn verify_baseline_refuses_manifest_replace(
    baseline: &BaselineBinary,
    tmp: &Path,
    tls: &TlsFixture,
    tree: &Path,
    manifest_bytes: &[u8],
) -> TestResult {
    let port = pick_free_port()?;
    let srv = spawn_server(
        &baseline.path,
        &tmp.join("base019-incident"),
        &site_kdl(port, tls, tree, &tree.join("v0"), ""),
        port,
        Arc::clone(&tls.client_cfg),
        &[],
    )?;
    srv.log_daemon_summary(&format!(
        "baseline commit={} target_dir={} sha256={}",
        baseline.commit,
        baseline.target_dir.display(),
        baseline.sha256
    ));
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v0"));

    let gen_before = reload_and_assert_committed(
        &srv,
        &baseline.path,
        &site_kdl(port, tls, tree, &tree.join("v-pre"), ""),
        "SERVED-v-pre",
        None,
    )?;

    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let orig_link = PathBuf::from(format!(
        "{CA_MANIFEST_PATH}.miraserve-orig-{}-{n}",
        std::process::id()
    ));
    fs::hard_link(CA_MANIFEST_PATH, &orig_link)?;
    let _orig_guard = TempFileGuard(orig_link.clone());

    let mut rep = manifest_bytes.to_vec();
    rep.extend_from_slice(b"# baseline-replace\n");
    let (before, after) = replace_atomically(Path::new(CA_MANIFEST_PATH), &rep)?;
    assert_eq!(dev_ino(&orig_link)?, before);
    eprintln!(
        "BASELINE {} (checkout={}, sha256={}) replace {CA_MANIFEST_PATH}: before=({},{}) after=({},{})",
        baseline.commit,
        baseline.src_dir.display(),
        baseline.sha256,
        before.0,
        before.1,
        after.0,
        after.1
    );

    fs::write(
        &srv.cfg_path,
        site_kdl(port, tls, tree, &tree.join("v1"), ""),
    )?;
    let r_text = srv.reload(&baseline.path, false)?;
    assert!(
        !r_text.status.success(),
        "0.1.9 baseline unexpectedly committed reload"
    );
    let expected_err = expected_landlock_refusal_stderr(srv.pid, CA_MANIFEST_PATH);
    assert_eq!(String::from_utf8_lossy(&r_text.stderr), expected_err);
    assert_refusal_record_has_no_generation(&srv, "baseline-text")?;

    let r_json = srv.reload(&baseline.path, true)?;
    assert!(!r_json.status.success());
    let j_base = parse_json(&r_json)?;
    assert_eq!(
        j_base.get("outcome").and_then(serde_json::Value::as_str),
        Some("refused")
    );
    assert_eq!(
        j_base.get("reloaded").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_refusal_record_has_no_generation(&srv, "baseline-json")?;
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v-pre"));
    eprintln!("BASELINE refusal exact text: {}", expected_err.trim());

    fs::rename(&orig_link, CA_MANIFEST_PATH)?;
    assert_eq!(dev_ino(Path::new(CA_MANIFEST_PATH))?, before);
    assert_eq!(fs::symlink_metadata(CA_MANIFEST_PATH)?.nlink(), 1);
    let gen_after = reload_and_assert_committed(
        &srv,
        &baseline.path,
        &site_kdl(port, tls, tree, &tree.join("v-after"), ""),
        "SERVED-v-after",
        Some(gen_before),
    )?;
    eprintln!(
        "BASELINE generation unchanged across refusal: before={gen_before} after_restore_commit={gen_after} (delta=1)"
    );
    srv.stop()
}

fn verify_candidate_commits_manifest_replace(
    tmp: &Path,
    tls: &TlsFixture,
    tree: &Path,
    manifest_bytes: &[u8],
) -> TestResult {
    assert_eq!(fs::symlink_metadata(CA_MANIFEST_PATH)?.nlink(), 1);
    let port = pick_free_port()?;
    let srv = spawn_server(
        &candidate_bin(),
        &tmp.join("cand-incident"),
        &site_kdl(port, tls, tree, &tree.join("v0"), ""),
        port,
        Arc::clone(&tls.client_cfg),
        &[],
    )?;
    srv.log_daemon_summary("candidate-incident");
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v0"));

    let gen_before = reload_and_assert_committed(
        &srv,
        &candidate_bin(),
        &site_kdl(port, tls, tree, &tree.join("v-pre"), ""),
        "SERVED-v-pre",
        None,
    )?;

    let mut rep = manifest_bytes.to_vec();
    rep.extend_from_slice(b"# candidate-replace\n");
    let (before, after) = replace_atomically(Path::new(CA_MANIFEST_PATH), &rep)?;
    assert_eq!(fs::symlink_metadata(CA_MANIFEST_PATH)?.nlink(), 1);

    let gen_after = reload_and_assert_committed(
        &srv,
        &candidate_bin(),
        &site_kdl(port, tls, tree, &tree.join("v1"), ""),
        "SERVED-v1",
        Some(gen_before),
    )?;
    eprintln!(
        "CANDIDATE replace {CA_MANIFEST_PATH}: before=({},{}) after=({},{}) generation: before={gen_before} after={gen_after} (delta=1) response=SERVED-v1",
        before.0, before.1, after.0, after.1
    );
    srv.stop()
}

struct RefusalControl<'a> {
    tag: &'a str,
    extra_block: &'a str,
    extra_env: &'a [(&'a str, &'a str)],
    replacement_bytes: &'a [u8],
}

fn assert_manifest_replace_refused(
    bin: &Path,
    tmp: &Path,
    tls: &TlsFixture,
    tree: &Path,
    ctrl: &RefusalControl<'_>,
) -> TestResult {
    let port = pick_free_port()?;
    let srv = spawn_server(
        bin,
        &tmp.join(ctrl.tag),
        &site_kdl(port, tls, tree, &tree.join("v0"), ctrl.extra_block),
        port,
        Arc::clone(&tls.client_cfg),
        ctrl.extra_env,
    )?;
    srv.log_daemon_summary(ctrl.tag);
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v0"));

    let (before, after) = replace_atomically(Path::new(CA_MANIFEST_PATH), ctrl.replacement_bytes)?;
    fs::write(
        &srv.cfg_path,
        site_kdl(port, tls, tree, &tree.join("v1"), ctrl.extra_block),
    )?;
    let out = srv.reload(bin, false)?;
    assert!(
        !out.status.success(),
        "{}: expected refusal, got success: {}",
        ctrl.tag,
        String::from_utf8_lossy(&out.stdout)
    );
    let expected_err = expected_landlock_refusal_stderr(srv.pid, CA_MANIFEST_PATH);
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        expected_err,
        "{}: refusal text mismatch",
        ctrl.tag
    );
    assert_refusal_record_has_no_generation(&srv, ctrl.tag)?;
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v0"));
    eprintln!(
        "CONTROL [{}] refused as expected after {CA_MANIFEST_PATH} replace ({},{}) -> ({},{})",
        ctrl.tag, before.0, before.1, after.0, after.1
    );
    srv.stop()
}

#[test]
#[ignore = "requires disposable privileged Linux container with writable /etc and full Landlock LSM enforcement"]
fn linux_ca_manifest_replacement_baseline_vs_candidate() -> TestResult {
    let _etc_guard = ETC_LOCK.lock().map_err(|_| "etc mutex poisoned")?;
    ensure_enforced_host()?;
    let baseline = build_baseline_bin()?;
    let _manifest_guard = FileBackupGuard::capture(CA_MANIFEST_PATH)?;
    let manifest_bytes = fs::read(CA_MANIFEST_PATH)?;

    let tmp = TempDirGuard::new("incident")?;
    let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1", "v-after"])?;
    let tls = generate_cert(&candidate_bin(), &tmp.path().join("tls"), &["app.example"])?;

    verify_baseline_refuses_manifest_replace(&baseline, tmp.path(), &tls, &tree, &manifest_bytes)?;
    verify_candidate_commits_manifest_replace(tmp.path(), &tls, &tree, &manifest_bytes)
}

#[test]
#[ignore = "requires disposable privileged Linux container with writable /etc and full Landlock LSM enforcement"]
fn linux_ca_manifest_replacement_controls() -> TestResult {
    let _etc_guard = ETC_LOCK.lock().map_err(|_| "etc mutex poisoned")?;
    ensure_enforced_host()?;
    let baseline = build_baseline_bin()?;
    let _manifest_guard = FileBackupGuard::capture(CA_MANIFEST_PATH)?;
    let manifest_bytes = fs::read(CA_MANIFEST_PATH)?;

    let tmp = TempDirGuard::new("controls")?;
    let tree = setup_versioned_roots(tmp.path(), &["v0", "v1"])?;
    let tls = generate_cert(&candidate_bin(), &tmp.path().join("tls"), &["app.example"])?;
    let cert_pem = fs::read(&tls.cert)?;

    // Control 1: with SSL_CERT_FILE set (non-empty or empty), candidate refuses like baseline.
    let ssl_env = [("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt")];
    assert_manifest_replace_refused(
        &baseline.path,
        tmp.path(),
        &tls,
        &tree,
        &RefusalControl {
            tag: "base019-ssl-cert-file-set",
            extra_block: "",
            extra_env: &ssl_env,
            replacement_bytes: &manifest_bytes,
        },
    )?;
    assert_manifest_replace_refused(
        &candidate_bin(),
        tmp.path(),
        &tls,
        &tree,
        &RefusalControl {
            tag: "cand-ssl-cert-file-set",
            extra_block: "",
            extra_env: &ssl_env,
            replacement_bytes: &manifest_bytes,
        },
    )?;
    assert_manifest_replace_refused(
        &candidate_bin(),
        tmp.path(),
        &tls,
        &tree,
        &RefusalControl {
            tag: "cand-ssl-cert-file-empty",
            extra_block: "",
            extra_env: &[("SSL_CERT_FILE", "")],
            replacement_bytes: &manifest_bytes,
        },
    )?;

    // Control 2: explicit upstream ca-cert naming /etc/ca-certificates.conf refuses on both.
    let explicit_block = format!(
        "route \"/api/*\" {{\n    reverse-proxy {{\n        upstream \"https://127.0.0.1:9443\"\n        upstream-tls {{\n            ca-cert \"{CA_MANIFEST_PATH}\"\n        }}\n    }}\n}}"
    );
    replace_atomically(Path::new(CA_MANIFEST_PATH), &cert_pem)?;
    assert_manifest_replace_refused(
        &baseline.path,
        tmp.path(),
        &tls,
        &tree,
        &RefusalControl {
            tag: "base019-explicit-upstream-ca-cert",
            extra_block: &explicit_block,
            extra_env: &[],
            replacement_bytes: &cert_pem,
        },
    )?;
    assert_manifest_replace_refused(
        &candidate_bin(),
        tmp.path(),
        &tls,
        &tree,
        &RefusalControl {
            tag: "cand-explicit-upstream-ca-cert",
            extra_block: &explicit_block,
            extra_env: &[],
            replacement_bytes: &cert_pem,
        },
    )?;
    replace_atomically(Path::new(CA_MANIFEST_PATH), &manifest_bytes)?;
    Ok(())
}

fn assert_reload_refused_exact(
    srv: &ServerHandle,
    bin: &Path,
    expected_paths: &str,
    expected_body: &str,
    label: &str,
) -> TestResult {
    let r_text = srv.reload(bin, false)?;
    assert!(!r_text.status.success());
    let expected_err = expected_landlock_refusal_stderr(srv.pid, expected_paths);
    assert_eq!(String::from_utf8_lossy(&r_text.stderr), expected_err);
    assert_refusal_record_has_no_generation(srv, &format!("{label}-text"))?;

    let r_json = srv.reload(bin, true)?;
    assert!(!r_json.status.success());
    let j = parse_json(&r_json)?;
    assert_eq!(
        j.get("outcome").and_then(serde_json::Value::as_str),
        Some("refused")
    );
    assert_eq!(
        j.get("reloaded").and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_refusal_record_has_no_generation(srv, &format!("{label}-json"))?;
    assert!(srv.https_get("app.example", "/")?.contains(expected_body));
    Ok(())
}

fn start_and_pre_reload(
    bin: &Path,
    tmp: &Path,
    tag: &str,
    tls: &TlsFixture,
    tree: &Path,
) -> Result<(ServerHandle, String, u64), Box<dyn std::error::Error>> {
    let port = pick_free_port()?;
    let srv = spawn_server(
        bin,
        &tmp.join(tag),
        &site_kdl(port, tls, tree, &tree.join("v0"), ""),
        port,
        Arc::clone(&tls.client_cfg),
        &[],
    )?;
    srv.log_daemon_summary(tag);
    assert!(srv.https_get("app.example", "/")?.contains("SERVED-v0"));
    let pre_kdl = site_kdl(port, tls, tree, &tree.join("v-pre"), "");
    let gen_before = reload_and_assert_committed(&srv, bin, &pre_kdl, "SERVED-v-pre", None)?;
    Ok((srv, pre_kdl, gen_before))
}

#[test]
#[ignore = "requires disposable privileged Linux container with writable /etc and full Landlock LSM enforcement"]
fn linux_ca_manifest_later_exact_request() -> TestResult {
    let _etc_guard = ETC_LOCK.lock().map_err(|_| "etc mutex poisoned")?;
    ensure_enforced_host()?;
    let baseline = build_baseline_bin()?;

    let tmp = TempDirGuard::new("later-exact")?;
    let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1", "v-after"])?;
    let tls = generate_cert(&candidate_bin(), &tmp.path().join("tls"), &["app.example"])?;
    let error_page_block =
        format!("error-pages {{\n        page 404 \"{CA_MANIFEST_PATH}\"\n    }}");

    let (base_srv, _, base_gen_before) = start_and_pre_reload(
        &baseline.path,
        tmp.path(),
        "base019-later-exact",
        &tls,
        &tree,
    )?;
    let _ = reload_and_assert_committed(
        &base_srv,
        &baseline.path,
        &site_kdl(
            base_srv.port,
            &tls,
            &tree,
            &tree.join("v1"),
            &error_page_block,
        ),
        "SERVED-v1",
        Some(base_gen_before),
    )?;
    base_srv.stop()?;

    let (cand_srv, _, cand_gen_before) = start_and_pre_reload(
        &candidate_bin(),
        tmp.path(),
        "cand-later-exact",
        &tls,
        &tree,
    )?;
    fs::write(
        &cand_srv.cfg_path,
        site_kdl(
            cand_srv.port,
            &tls,
            &tree,
            &tree.join("v1"),
            &error_page_block,
        ),
    )?;
    assert_reload_refused_exact(
        &cand_srv,
        &candidate_bin(),
        CA_MANIFEST_PATH,
        "SERVED-v-pre",
        "cand-later-exact",
    )?;
    let _ = reload_and_assert_committed(
        &cand_srv,
        &candidate_bin(),
        &site_kdl(cand_srv.port, &tls, &tree, &tree.join("v-after"), ""),
        "SERVED-v-after",
        Some(cand_gen_before),
    )?;
    cand_srv.stop()
}

fn transition_manifest_to_symlink() -> Result<SymlinkTransitionGuard, Box<dyn std::error::Error>> {
    let orig_id = dev_ino(Path::new(CA_MANIFEST_PATH))?;
    let target = PathBuf::from(format!(
        "{CA_MANIFEST_PATH}.miraserve-symlink-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let guard = SymlinkTransitionGuard::move_to_symlink(CA_MANIFEST_PATH, target)?;
    assert!(
        fs::symlink_metadata(CA_MANIFEST_PATH)?
            .file_type()
            .is_symlink()
    );
    let followed = fs::metadata(CA_MANIFEST_PATH)?;
    assert_eq!((followed.dev(), followed.ino()), orig_id);
    Ok(guard)
}

#[test]
#[ignore = "requires disposable privileged Linux container with writable /etc and full Landlock LSM enforcement"]
fn linux_ca_manifest_symlink_transition() -> TestResult {
    let _etc_guard = ETC_LOCK.lock().map_err(|_| "etc mutex poisoned")?;
    ensure_enforced_host()?;
    let baseline = build_baseline_bin()?;
    let _manifest_guard = FileBackupGuard::capture(CA_MANIFEST_PATH)?;

    let tmp = TempDirGuard::new("symlink-transition")?;
    let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v-after"])?;
    let tls = generate_cert(&candidate_bin(), &tmp.path().join("tls"), &["app.example"])?;

    let (base_srv, base_pre_kdl, base_gen_before) = start_and_pre_reload(
        &baseline.path,
        tmp.path(),
        "base019-symlink-transition",
        &tls,
        &tree,
    )?;
    let base_link_guard = transition_manifest_to_symlink()?;
    let _ = reload_and_assert_committed(
        &base_srv,
        &baseline.path,
        &base_pre_kdl,
        "SERVED-v-pre",
        Some(base_gen_before),
    )?;
    base_link_guard.restore()?;
    assert!(
        fs::symlink_metadata(CA_MANIFEST_PATH)?
            .file_type()
            .is_file()
    );
    assert_eq!(fs::symlink_metadata(CA_MANIFEST_PATH)?.nlink(), 1);
    base_srv.stop()?;

    let (cand_srv, _, cand_gen_before) = start_and_pre_reload(
        &candidate_bin(),
        tmp.path(),
        "cand-symlink-transition",
        &tls,
        &tree,
    )?;
    let cand_link_guard = transition_manifest_to_symlink()?;
    let expected_paths: String = BTreeSet::from([
        PathBuf::from(CA_MANIFEST_PATH),
        fs::canonicalize(cand_link_guard.target_path())?,
    ])
    .into_iter()
    .map(|p| p.display().to_string())
    .collect::<Vec<_>>()
    .join(", ");
    assert_reload_refused_exact(
        &cand_srv,
        &candidate_bin(),
        &expected_paths,
        "SERVED-v-pre",
        "cand-symlink-transition",
    )?;
    cand_link_guard.restore()?;
    assert!(
        fs::symlink_metadata(CA_MANIFEST_PATH)?
            .file_type()
            .is_file()
    );
    assert_eq!(fs::symlink_metadata(CA_MANIFEST_PATH)?.nlink(), 1);
    let _ = reload_and_assert_committed(
        &cand_srv,
        &candidate_bin(),
        &site_kdl(cand_srv.port, &tls, &tree, &tree.join("v-after"), ""),
        "SERVED-v-after",
        Some(cand_gen_before),
    )?;
    cand_srv.stop()
}
