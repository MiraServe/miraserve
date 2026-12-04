//! Linux reload integration tests for replaced system files.
//!
//! Exercises configuration reloads and reverse-proxy requests after atomic replacement of system
//! files under `/etc` and `/run` while MiraServe runs with Landlock and seccomp enforcement.
//!
//! # Private fixture isolation
//!
//! Every test in this file is marked `#[ignore]`. Each test enters [`run_in_private_fixture`],
//! which unconditionally re-executes that single test inside a fresh Linux mount namespace
//! (`unshare --mount --propagation private`, plus `--net` for proxy resolver tests). Inside the
//! new namespace, the setup script constructs `/etc` and `/run` directories on a fresh `tmpfs` and
//! populates only regular-file copies and fixture seeds, without copying directory symlinks from
//! the caller.
//!
//! The child branch is entered only when the kernel reports that the direct parent process is this
//! same test executable (`/proc/<ppid>/exe`). Before any probe or mutation, the child compares its
//! mount namespace (and network namespace when isolated) directly against `/proc/<ppid>/ns/*`,
//! verifies that its unlinked `0600` `stdin` descriptor is also held open by `<ppid>`, confirms
//! `/etc` and `/run` share a non-shared `tmpfs` mount with no shadowing child mounts, validates
//! and removes the setup stamp files on both `/etc` and `/run`, and checks that every mutation
//! parent resolves strictly through real directories on that `tmpfs`. Each test stages its working
//! file or symlink before daemon startup (preserving the initial fixture entry then), replaces it
//! via a direct sibling `rename` over the live entry, and restores on cleanup; when the child
//! exits, the kernel discards the private namespace and its `tmpfs`.
//!
//! # Running the suite
//!
//! Because every test is marked `#[ignore]`, setting `MIRASERVE_REQUIRE_SYSTEM_FILE_RELOAD=1`
//! alone does not execute them. A required run must select the ignored suite and confirm that all
//! 17 tests executed with 0 ignored:
//!
//! ```sh
//! MIRASERVE_REQUIRE_SYSTEM_FILE_RELOAD=1 cargo test \
//!     -p miraserve-bin --test system_file_reload_tests --locked -- --ignored
//! ```
//!
//! On a host that cannot create the private fixture or enforce Landlock, any explicitly selected
//! test returns an error rather than passing.

#![cfg(target_os = "linux")]

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink,
};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::pki_types::pem::PemObject as _;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type DevIno = (u64, u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum FixtureIsolation {
    MountOnly,
    MountAndNet,
}

const FIXTURE_STAMP_NAME: &str = ".miraserve-sysfile-fixture";
const FIXTURE_TOKEN_HEX_LEN: usize = 64;

const PRIVATE_NS_SETUP_SCRIPT: &str = r#"
stage="$1"
token_file="$2"
test_name="$3"
parent_pid="$4"
want_net="$5"
shift 5

token=$(cat "$token_file")
rm -f "$token_file"

if [ "$want_net" = "1" ]; then
    if command -v ip >/dev/null 2>&1; then
        ip link set dev lo up </dev/null
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import fcntl, socket, struct; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); f = struct.unpack("16sH14x", fcntl.ioctl(s.fileno(), 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]; fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sH14x", b"lo", f | 1))' </dev/null
    elif command -v perl >/dev/null 2>&1; then
        perl -e 'use Socket; socket(my $s, PF_INET, SOCK_DGRAM, 0) or die $!; my $r = pack("a16S x14", "lo", 0); ioctl($s, 0x8913, $r) or die $!; my (undef, $f) = unpack("a16S", $r); $r = pack("a16S x14", "lo", $f | 1); ioctl($s, 0x8914, $r) or die $!;' </dev/null
    else
        echo "no tool available to bring up loopback interface" >&2
        exit 1
    fi
fi

mount -t tmpfs -o mode=0755 tmpfs "$stage" </dev/null
mkdir -m 0755 "$stage/etc" "$stage/etc/ssl" "$stage/etc/ssl/certs" "$stage/etc/ca-certificates" "$stage/run"

copy_regular_bytes() {
    src="$1"
    dst="$2"
    mode="$3"
    if [ -f "$src" ] && [ -r "$src" ]; then
        cat "$src" > "$dst"
        chmod "$mode" "$dst"
    fi
}

copy_regular_bytes /etc/ld.so.cache "$stage/etc/ld.so.cache" 0644
copy_regular_bytes /etc/passwd "$stage/etc/passwd" 0644
copy_regular_bytes /etc/group "$stage/etc/group" 0644
copy_regular_bytes /etc/protocols "$stage/etc/protocols" 0644
copy_regular_bytes /etc/services "$stage/etc/services" 0644
copy_regular_bytes /etc/ssl/certs/ca-certificates.crt "$stage/etc/ssl/certs/ca-certificates.crt" 0644
copy_regular_bytes /etc/ssl/openssl.cnf "$stage/etc/ssl/openssl.cnf" 0644
copy_regular_bytes /etc/ca-certificates.conf "$stage/etc/ca-certificates.conf" 0644

printf '127.0.0.1 localhost\n::1 localhost\n' > "$stage/etc/hosts"
chmod 0644 "$stage/etc/hosts"
printf 'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nnetworks: files\nprotocols: files\nservices: files\n' > "$stage/etc/nsswitch.conf"
chmod 0644 "$stage/etc/nsswitch.conf"
printf '# gai.conf\n' > "$stage/etc/gai.conf"
chmod 0644 "$stage/etc/gai.conf"
printf 'nameserver 127.0.0.53\n' > "$stage/etc/resolv.conf"
chmod 0644 "$stage/etc/resolv.conf"

if [ ! -f "$stage/etc/ssl/certs/ca-certificates.crt" ]; then
    printf '# ca-certificates.crt\n' > "$stage/etc/ssl/certs/ca-certificates.crt"
    chmod 0644 "$stage/etc/ssl/certs/ca-certificates.crt"
fi
if [ ! -f "$stage/etc/ssl/openssl.cnf" ]; then
    printf 'openssl_conf = openssl_init\n' > "$stage/etc/ssl/openssl.cnf"
    chmod 0644 "$stage/etc/ssl/openssl.cnf"
fi
if [ ! -f "$stage/etc/ca-certificates.conf" ]; then
    printf '# ca-certificates.conf\n' > "$stage/etc/ca-certificates.conf"
    chmod 0644 "$stage/etc/ca-certificates.conf"
fi

mnt_ns=$(readlink /proc/self/ns/mnt)
net_ns=$(readlink /proc/self/ns/net)
printf 'token=%s\ntest=%s\nppid=%s\nmnt_ns=%s\nnet_ns=%s\n' "$token" "$test_name" "$parent_pid" "$mnt_ns" "$net_ns" > "$stage/etc/.miraserve-sysfile-fixture"
chmod 0600 "$stage/etc/.miraserve-sysfile-fixture"
printf 'token=%s\ntest=%s\nppid=%s\nmnt_ns=%s\nnet_ns=%s\n' "$token" "$test_name" "$parent_pid" "$mnt_ns" "$net_ns" > "$stage/run/.miraserve-sysfile-fixture"
chmod 0600 "$stage/run/.miraserve-sysfile-fixture"

mount --bind "$stage/etc" /etc </dev/null
mount --bind "$stage/run" /run </dev/null
umount -l "$stage" </dev/null
exec "$@"
"#;

const RESOLV_CONF: &str = "/etc/resolv.conf";
const SYSTEMD_RESOLVE_DIR: &str = "/run/systemd/resolve";
const SYSTEMD_RESOLVE_PARENT_DIR: &str = "/run/systemd";
const SYSTEMD_STUB_RESOLV: &str = "/run/systemd/resolve/stub-resolv.conf";
const SYSTEMD_UPSTREAM_RESOLV: &str = "/run/systemd/resolve/resolv.conf";
const SYSTEMD_RESOLVED_NOTE_TEXT: &str = r#"/etc/resolv.conf points into /run/systemd/resolve; add "/run/systemd/resolve" to read-tree in server.sandbox (see docs/DEPLOYMENT.md)"#;
const SYSTEMD_RESOLVED_NOTE_LINE: &str = r#"note: /etc/resolv.conf points into /run/systemd/resolve; add "/run/systemd/resolve" to read-tree in server.sandbox (see docs/DEPLOYMENT.md)"#;
const HOSTS_PATH: &str = "/etc/hosts";
const NSSWITCH_CONF: &str = "/etc/nsswitch.conf";
const GAI_CONF: &str = "/etc/gai.conf";
const CA_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";
const OPENSSL_CNF: &str = "/etc/ssl/openssl.cnf";
const SSL_CERT_PEM: &str = "/etc/ssl/cert.pem";
const PKI_TLS_DIR: &str = "/etc/pki/tls";
const PKI_TLS_CERTS_DIR: &str = "/etc/pki/tls/certs";
const PKI_TLS_CERT_PEM: &str = "/etc/pki/tls/cert.pem";
const PKI_CA_TRUST_PEM_DIR: &str = "/etc/pki/ca-trust/extracted/pem";
const PKI_CA_TRUST_BUNDLE: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
const CA_CERTIFICATES_DIR: &str = "/etc/ca-certificates";
const CA_CERTIFICATES_CONF: &str = "/etc/ca-certificates.conf";

const FALLBACK_DNS_ADDR: &str = "127.0.0.1:53";
const UPSTREAM_FIXTURE_HOST: &str = "upstream.fixture.test";
const EXPECTED_502_TEMPLATE: &str = "502 Bad Gateway\n\nMiraServe received your request, but the application behind this site could not be reached or sent back an invalid response. This is usually temporary.\nRequest ID: <REQUEST_ID>\n";

struct ResolverTargetSpec {
    nameserver_ip: &'static str,
    dns_addr: &'static str,
    upstream_ip: [u8; 4],
    body: &'static str,
}

const RESOLVER_TARGETS: [ResolverTargetSpec; 4] = [
    ResolverTargetSpec {
        nameserver_ip: "127.0.0.53",
        dns_addr: "127.0.0.53:53",
        upstream_ip: [127, 0, 0, 10],
        body: "UPSTREAM-NS0\n",
    },
    ResolverTargetSpec {
        nameserver_ip: "127.0.0.54",
        dns_addr: "127.0.0.54:53",
        upstream_ip: [127, 0, 0, 11],
        body: "UPSTREAM-NS1\n",
    },
    ResolverTargetSpec {
        nameserver_ip: "127.0.0.55",
        dns_addr: "127.0.0.55:53",
        upstream_ip: [127, 0, 0, 12],
        body: "UPSTREAM-NS2\n",
    },
    ResolverTargetSpec {
        nameserver_ip: "127.0.0.56",
        dns_addr: "127.0.0.56:53",
        upstream_ip: [127, 0, 0, 13],
        body: "UPSTREAM-NS3\n",
    },
];

fn resolv_conf_bytes(nameserver_ip: &str) -> Vec<u8> {
    format!("nameserver {nameserver_ip}\noptions edns0 trust-ad\n").into_bytes()
}

static SEQ: AtomicU64 = AtomicU64::new(0);
static SYSTEM_FILE_LOCK: Mutex<()> = Mutex::new(());

fn candidate_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_miraserve"))
}

fn combine_results(primary: TestResult, cleanup: TestResult) -> TestResult {
    match (primary, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(err), Ok(())) => Err(err),
        (Ok(()), Err(cleanup_err)) => Err(format!("cleanup failed: {cleanup_err}").into()),
        (Err(err), Err(cleanup_err)) => {
            Err(format!("{err}; additionally cleanup failed: {cleanup_err}").into())
        }
    }
}

fn random_hex(num_bytes: usize) -> Result<String, Box<dyn std::error::Error>> {
    let mut bytes = vec![0u8; num_bytes];
    let mut urandom = fs::File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(num_bytes * 2);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

struct MountInfoEntry {
    mount_id: u64,
    parent_id: u64,
    major: u64,
    minor: u64,
    mount_point: String,
    optional_fields: Vec<String>,
    fs_type: String,
}

fn parse_mountinfo(content: &str) -> Result<Vec<MountInfoEntry>, Box<dyn std::error::Error>> {
    let mut entries = Vec::new();
    for line in content.lines() {
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split(' ').collect();
        let Some(sep_idx) = tokens.iter().position(|tok| *tok == "-") else {
            return Err(format!("malformed /proc/self/mountinfo line: {line}").into());
        };
        let mount_id: u64 = tokens
            .first()
            .ok_or("missing mount_id in mountinfo")?
            .parse()?;
        let parent_id: u64 = tokens
            .get(1)
            .ok_or("missing parent_id in mountinfo")?
            .parse()?;
        let maj_min = *tokens.get(2).ok_or("missing major:minor in mountinfo")?;
        let (maj_s, min_s) = maj_min
            .split_once(':')
            .ok_or("malformed major:minor in mountinfo")?;
        let major: u64 = maj_s.parse()?;
        let minor: u64 = min_s.parse()?;
        let mount_point = (*tokens.get(4).ok_or("missing mount_point in mountinfo")?).to_owned();
        let optional_fields = tokens
            .get(6..sep_idx)
            .unwrap_or_default()
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| (*s).to_owned())
            .collect();
        let fs_type = (*tokens
            .get(sep_idx + 1)
            .ok_or("missing fs_type in mountinfo")?)
        .to_owned();
        entries.push(MountInfoEntry {
            mount_id,
            parent_id,
            major,
            minor,
            mount_point,
            optional_fields,
            fs_type,
        });
    }
    Ok(entries)
}

struct PrivateFixture {
    tmpfs_dev: u64,
}

impl PrivateFixture {
    fn check_real_dir_component(&self, dir: &Path) -> TestResult {
        let md = fs::symlink_metadata(dir)?;
        if md.file_type().is_symlink() || !md.file_type().is_dir() {
            return Err(format!(
                "{} must be a real directory (not a symlink) in the fixture",
                dir.display()
            )
            .into());
        }
        if md.dev() != self.tmpfs_dev {
            return Err(format!("{} is not on the fixture tmpfs device", dir.display()).into());
        }
        Ok(())
    }

    fn verify_dir_on_fixture_tmpfs(&self, dir: &Path) -> TestResult {
        let mut components = dir.components();
        let Some(Component::RootDir) = components.next() else {
            return Err(format!("{} is not an absolute path", dir.display()).into());
        };
        let Some(Component::Normal(first)) = components.next() else {
            return Err(format!("{} is not under /etc or /run", dir.display()).into());
        };
        if first != "etc" && first != "run" {
            return Err(format!(
                "{} is outside the private /etc and /run fixture roots",
                dir.display()
            )
            .into());
        }
        let mut cur = PathBuf::from("/");
        cur.push(first);
        self.check_real_dir_component(&cur)?;
        for comp in components {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    self.check_real_dir_component(&cur)?;
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(
                        format!("{} contains disallowed path component", dir.display()).into(),
                    );
                }
            }
        }
        let canon = fs::canonicalize(dir)?;
        if !canon.starts_with("/etc") && !canon.starts_with("/run") {
            return Err(format!(
                "{} canonicalized outside /etc or /run: {}",
                dir.display(),
                canon.display()
            )
            .into());
        }
        if fs::metadata(&canon)?.dev() != self.tmpfs_dev {
            return Err(format!(
                "{} resolved outside the fixture tmpfs device",
                dir.display()
            )
            .into());
        }
        Ok(())
    }

    fn verify_target_replaceable(&self, path: &Path) -> TestResult {
        let parent = path
            .parent()
            .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
        self.verify_dir_on_fixture_tmpfs(parent)?;
        probe_dir_writable(parent).map_err(|err| {
            format!(
                "parent directory {} is not writable: {err}",
                parent.display()
            )
        })?;
        Ok(())
    }
}

fn is_valid_fixture_token(token: &str) -> bool {
    token.len() == FIXTURE_TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_spawned_fixture_child() -> Result<Option<u32>, Box<dyn std::error::Error>> {
    let Some(ppid) = rustix::process::getppid() else {
        return Ok(None);
    };
    let ppid_raw = u32::try_from(ppid.as_raw_nonzero().get())?;
    let self_exe = fs::metadata("/proc/self/exe")?;
    let parent_exe_path = format!("/proc/{ppid_raw}/exe");
    match fs::metadata(&parent_exe_path) {
        Ok(parent_exe)
            if (parent_exe.dev(), parent_exe.ino()) == (self_exe.dev(), self_exe.ino()) =>
        {
            Ok(Some(ppid_raw))
        }
        Ok(_) => Ok(None),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::PermissionDenied | ErrorKind::NotFound
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err.into()),
    }
}

fn parent_holds_unlinked_fd(ppid: u32, target: DevIno) -> Result<bool, Box<dyn std::error::Error>> {
    let fd_dir = format!("/proc/{ppid}/fd");
    for entry in fs::read_dir(&fd_dir)? {
        let Ok(entry) = entry else { continue };
        let Ok(md) = fs::metadata(entry.path()) else {
            continue;
        };
        if md.file_type().is_file() && md.nlink() == 0 && (md.dev(), md.ino()) == target {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_stdin_fixture_token(ppid: u32) -> Result<String, Box<dyn std::error::Error>> {
    let stdin_md = fs::metadata("/proc/self/fd/0").map_err(|err| {
        format!("unable to inspect fixture attestation descriptor on stdin: {err}")
    })?;
    if !stdin_md.file_type().is_file() {
        return Err("fixture attestation on stdin must be a regular file".into());
    }
    if stdin_md.nlink() != 0 {
        return Err("fixture attestation file on stdin must be unlinked".into());
    }
    if stdin_md.uid() != rustix::process::geteuid().as_raw() {
        return Err("fixture attestation file on stdin has unexpected owner".into());
    }
    if stdin_md.mode() & 0o077 != 0 {
        return Err("fixture attestation file on stdin has overly permissive mode".into());
    }
    if stdin_md.len() != u64::try_from(FIXTURE_TOKEN_HEX_LEN)? {
        return Err(format!(
            "fixture attestation on stdin has unexpected length {}",
            stdin_md.len()
        )
        .into());
    }
    if !parent_holds_unlinked_fd(ppid, (stdin_md.dev(), stdin_md.ino()))? {
        return Err(
            "fixture attestation descriptor on stdin is not held open by parent test process"
                .into(),
        );
    }
    let mut buf = [0u8; FIXTURE_TOKEN_HEX_LEN];
    let mut stdin = std::io::stdin().lock();
    stdin.read_exact(&mut buf)?;
    let mut extra = [0u8; 1];
    if stdin.read(&mut extra)? != 0 {
        return Err("fixture attestation on stdin had trailing bytes".into());
    }
    let token = String::from_utf8(buf.to_vec())?;
    if !is_valid_fixture_token(&token) {
        return Err("fixture attestation token is malformed".into());
    }
    Ok(token)
}

fn verify_fixture_tmpfs_mounts() -> Result<u64, Box<dyn std::error::Error>> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let entries = parse_mountinfo(&mountinfo)?;
    let mut shared_dev: Option<u64> = None;
    for target in ["/etc", "/run"] {
        let lmd = fs::symlink_metadata(target)?;
        if lmd.file_type().is_symlink() || !lmd.file_type().is_dir() {
            return Err(format!("{target} must be a real directory in the fixture").into());
        }
        let dev = lmd.dev();
        let want_maj = u64::from(rustix::fs::major(dev));
        let want_min = u64::from(rustix::fs::minor(dev));
        let Some(entry) = entries.iter().rev().find(|e| e.mount_point == target) else {
            return Err(format!("{target} is not a dedicated mount point in the fixture").into());
        };
        if (entry.major, entry.minor) != (want_maj, want_min) {
            return Err(format!(
                "{target} active device ({want_maj}:{want_min}) does not match mountinfo ({}:{})",
                entry.major, entry.minor
            )
            .into());
        }
        if entry.fs_type != "tmpfs" {
            return Err(format!(
                "{target} must be backed by private tmpfs in the fixture, found {}",
                entry.fs_type
            )
            .into());
        }
        if entry
            .optional_fields
            .iter()
            .any(|f| f.starts_with("shared:"))
        {
            return Err(format!("{target} mount is shared; refusing to mutate").into());
        }
        if entries
            .iter()
            .any(|other| other.parent_id == entry.mount_id)
        {
            return Err(
                format!("{target} has active child mounts shadowing the private tmpfs").into(),
            );
        }
        if let Some(prev_dev) = shared_dev {
            if prev_dev != dev {
                return Err(format!(
                    "/etc and /run do not share the fixture tmpfs superblock ({prev_dev} vs {dev})"
                )
                .into());
            }
        } else {
            shared_dev = Some(dev);
        }
    }
    shared_dev.ok_or_else(|| "missing fixture tmpfs device".into())
}

fn verify_and_consume_fixture_stamps(tmpfs_dev: u64, expected_stamp: &str) -> TestResult {
    let mut stamp_paths = Vec::with_capacity(2);
    for base in ["/etc", "/run"] {
        let stamp_path = Path::new(base).join(FIXTURE_STAMP_NAME);
        let md = fs::symlink_metadata(&stamp_path).map_err(|err| {
            format!(
                "missing fixture stamp {} (mounts were not created by fixture setup): {err}",
                stamp_path.display()
            )
        })?;
        if md.file_type().is_symlink() || !md.file_type().is_file() {
            return Err(format!(
                "fixture stamp {} must be a regular file",
                stamp_path.display()
            )
            .into());
        }
        if md.nlink() != 1 {
            return Err(format!(
                "fixture stamp {} has unexpected link count {}",
                stamp_path.display(),
                md.nlink()
            )
            .into());
        }
        if md.mode() & 0o077 != 0 {
            return Err(format!(
                "fixture stamp {} has overly permissive mode",
                stamp_path.display()
            )
            .into());
        }
        if md.dev() != tmpfs_dev {
            return Err(format!(
                "fixture stamp {} is not on the fixture tmpfs device",
                stamp_path.display()
            )
            .into());
        }
        let content = fs::read_to_string(&stamp_path)?;
        if content != expected_stamp {
            return Err(format!(
                "fixture stamp {} attestation mismatch",
                stamp_path.display()
            )
            .into());
        }
        stamp_paths.push(stamp_path);
    }
    for stamp_path in stamp_paths {
        fs::remove_file(&stamp_path)?;
    }
    Ok(())
}

fn verify_private_mount_fixture(
    ppid: u32,
    expected_test_name: &str,
    isolation: FixtureIsolation,
) -> Result<PrivateFixture, Box<dyn std::error::Error>> {
    let token = read_stdin_fixture_token(ppid)?;

    let parent_mnt_ns = fs::read_link(format!("/proc/{ppid}/ns/mnt"))?
        .to_string_lossy()
        .into_owned();
    let current_mnt_ns = fs::read_link("/proc/self/ns/mnt")?
        .to_string_lossy()
        .into_owned();
    if current_mnt_ns == parent_mnt_ns {
        return Err("refusing to mutate system paths in the parent mount namespace".into());
    }

    let current_net_ns = fs::read_link("/proc/self/ns/net")?
        .to_string_lossy()
        .into_owned();
    if isolation == FixtureIsolation::MountAndNet {
        let parent_net_ns = fs::read_link(format!("/proc/{ppid}/ns/net"))?
            .to_string_lossy()
            .into_owned();
        if current_net_ns == parent_net_ns {
            return Err("refusing to run proxy fixture in the parent network namespace".into());
        }
    }

    let tmpfs_dev = verify_fixture_tmpfs_mounts()?;
    let expected_stamp = format!(
        "token={token}\ntest={expected_test_name}\nppid={ppid}\nmnt_ns={current_mnt_ns}\nnet_ns={current_net_ns}\n"
    );
    verify_and_consume_fixture_stamps(tmpfs_dev, &expected_stamp)?;
    Ok(PrivateFixture { tmpfs_dev })
}

fn probe_dir_writable(dir: &Path) -> Result<(), std::io::Error> {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(
        ".miraserve-sysfile-probe-{}-{n}",
        std::process::id()
    ));
    fs::write(&probe, b"probe\n")?;
    fs::remove_file(&probe)?;
    Ok(())
}

fn verify_fixture_prerequisites(
    ppid: u32,
    expected_test_name: &str,
    isolation: FixtureIsolation,
) -> Result<PrivateFixture, Box<dyn std::error::Error>> {
    let fixture = verify_private_mount_fixture(ppid, expected_test_name, isolation)?;
    let cfg =
        miraserve_config::parse_kdl("probe.kdl", "server {\n    listen \"127.0.0.1:8443\"\n}\n")?.0;
    let probe = miraserve_core::SandboxPolicy::from_config(&cfg, None);
    let enforcement = miraserve_core::probe_landlock_enforcement(&probe);
    match enforcement {
        miraserve_core::LandlockEnforcement::Enforced { .. } => {}
        other => {
            return Err(format!("Landlock is not enforced ({})", other.state_line()).into());
        }
    }
    for dir in [Path::new("/etc"), Path::new("/run")] {
        fixture.verify_dir_on_fixture_tmpfs(dir)?;
        probe_dir_writable(dir)
            .map_err(|err| format!("{} is not writable in fixture: {err}", dir.display()))?;
    }
    Ok(fixture)
}

fn create_private_file_exclusive(
    path: &Path,
    bytes: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.flush()?;
    Ok(())
}

fn run_in_private_fixture(
    test_name: &str,
    isolation: FixtureIsolation,
    body: impl FnOnce(&PrivateFixture) -> TestResult,
) -> TestResult {
    let _lock = SYSTEM_FILE_LOCK
        .lock()
        .map_err(|_| "system file mutex poisoned")?;

    if let Some(ppid) = is_spawned_fixture_child()? {
        let fixture = verify_fixture_prerequisites(ppid, test_name, isolation)?;
        return body(&fixture);
    }

    let exe = std::env::current_exe()?;
    let token = random_hex(FIXTURE_TOKEN_HEX_LEN / 2)?;
    let parent_pid = std::process::id().to_string();

    let stage_root = TempDirGuard::new(&format!("ns-{test_name}"))?;
    let mount_dir = stage_root.path().join("mnt");
    DirBuilder::new()
        .mode(0o700)
        .recursive(false)
        .create(&mount_dir)?;

    let script_token_path = stage_root.path().join("script-token");
    create_private_file_exclusive(&script_token_path, token.as_bytes())?;

    let stdin_token_path = stage_root.path().join("stdin-token");
    create_private_file_exclusive(&stdin_token_path, token.as_bytes())?;
    let stdin_file_parent = fs::File::open(&stdin_token_path)?;
    fs::remove_file(&stdin_token_path)?;
    let stdin_file_child = stdin_file_parent.try_clone()?;

    let want_net = if isolation == FixtureIsolation::MountAndNet {
        "1"
    } else {
        "0"
    };
    let unshare_bin = ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap_or("unshare");
    let mut cmd = Command::new(unshare_bin);
    cmd.arg("--mount");
    if isolation == FixtureIsolation::MountAndNet {
        cmd.arg("--net");
    }
    let out = cmd
        .args([
            "--propagation",
            "private",
            "--",
            "/bin/sh",
            "-eu",
            "-c",
            PRIVATE_NS_SETUP_SCRIPT,
            "--",
        ])
        .arg(&mount_dir)
        .arg(&script_token_path)
        .arg(test_name)
        .arg(&parent_pid)
        .arg(want_net)
        .arg(&exe)
        .args([
            "--exact",
            test_name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::from(stdin_file_child))
        .output()
        .map_err(|err| format!("failed to launch private fixture via unshare: {err}"))?;

    drop(stdin_file_parent);
    let stage_cleanup = stage_root.cleanup();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let primary = if !out.status.success() {
        Err(format!(
            "private fixture run of {test_name} failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status
        )
        .into())
    } else if !stdout.contains("1 passed; 0 failed; 0 ignored") {
        Err(format!(
            "private fixture run of {test_name} did not execute exactly 1 test:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
        .into())
    } else {
        Ok(())
    };
    combine_results(primary, stage_cleanup)
}

struct TempDirGuard {
    path: PathBuf,
    cleaned: bool,
}

impl TempDirGuard {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let euid = rustix::process::geteuid().as_raw();
        for _ in 0..16 {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let rand = random_hex(12)?;
            let dir = PathBuf::from(format!(
                "/tmp/miraserve-sysfile-{tag}-{}-{n}-{rand}",
                std::process::id()
            ));
            match DirBuilder::new().mode(0o700).recursive(false).create(&dir) {
                Ok(()) => {
                    let md = fs::symlink_metadata(&dir)?;
                    if md.file_type().is_symlink() || !md.file_type().is_dir() {
                        return Err(format!(
                            "newly created temporary directory {} is not a real directory",
                            dir.display()
                        )
                        .into());
                    }
                    if md.uid() != euid || (md.mode() & 0o077) != 0 {
                        let _ = fs::remove_dir(&dir);
                        return Err(format!(
                            "temporary directory {} has unexpected owner or permissions",
                            dir.display()
                        )
                        .into());
                    }
                    return Ok(Self {
                        path: dir,
                        cleaned: false,
                    });
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        Err(format!("failed to create exclusive temporary directory for {tag}").into())
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(mut self) -> TestResult {
        match fs::remove_dir_all(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        self.cleaned = true;
        Ok(())
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(err) = fs::remove_dir_all(&self.path)
            && err.kind() != ErrorKind::NotFound
        {
            eprintln!(
                "failed to remove temporary directory {} during drop: {err}",
                self.path.display()
            );
        }
    }
}

struct CreatedDirsGuard {
    created: Vec<PathBuf>,
    cleaned: bool,
}

impl CreatedDirsGuard {
    const fn new() -> Self {
        Self {
            created: Vec::new(),
            cleaned: false,
        }
    }

    fn ensure_dir(&mut self, fixture: &PrivateFixture, dir: &Path) -> TestResult {
        let mut components = dir.components();
        let Some(Component::RootDir) = components.next() else {
            return Err(format!("{} is not an absolute path", dir.display()).into());
        };
        let Some(Component::Normal(first)) = components.next() else {
            return Err(format!("{} is not under /etc or /run", dir.display()).into());
        };
        if first != "etc" && first != "run" {
            return Err(format!(
                "{} is outside the private /etc and /run fixture roots",
                dir.display()
            )
            .into());
        }
        let mut cur = PathBuf::from("/");
        cur.push(first);
        fixture.check_real_dir_component(&cur)?;

        for comp in components {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    match fs::symlink_metadata(&cur) {
                        Ok(_) => fixture.check_real_dir_component(&cur)?,
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            fs::create_dir(&cur)?;
                            self.created.push(cur.clone());
                            fixture.check_real_dir_component(&cur)?;
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(
                        format!("{} contains disallowed path component", dir.display()).into(),
                    );
                }
            }
        }
        fixture.verify_dir_on_fixture_tmpfs(dir)
    }

    fn cleanup_inner(&mut self) -> TestResult {
        let mut first_err: Option<String> = None;
        for dir in self.created.iter().rev() {
            match fs::remove_dir(dir) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    let msg = format!("failed to remove directory {}: {err}", dir.display());
                    if first_err.is_none() {
                        first_err = Some(msg);
                    }
                }
            }
        }
        self.cleaned = true;
        match first_err {
            Some(msg) => Err(msg.into()),
            None => Ok(()),
        }
    }

    fn cleanup(mut self) -> TestResult {
        self.cleanup_inner()
    }
}

impl Drop for CreatedDirsGuard {
    fn drop(&mut self) {
        if !self.cleaned
            && let Err(err) = self.cleanup_inner()
        {
            eprintln!("failed to clean up created directories during drop: {err}");
        }
    }
}

enum OriginalEntry {
    Absent,
    Existing {
        dev_ino: DevIno,
        is_symlink: bool,
        mode: u32,
    },
}

struct PathStateGuard {
    path: PathBuf,
    original: OriginalEntry,
    backup_path: Option<PathBuf>,
    mutated: bool,
    restored: bool,
}

fn sibling_temp_path(path: &Path, label: &str) -> std::io::Result<PathBuf> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("{} has no parent directory", path.display()),
        )
    })?;
    let name = path
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("{} has no file name", path.display()),
            )
        })?
        .to_string_lossy();
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(
        ".{name}.miraserve-{label}-{}-{n}",
        std::process::id()
    )))
}

fn write_regular_file_atomically(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> std::io::Result<()> {
    let tmp = sibling_temp_path(path, "tmp")?;
    fs::write(&tmp, bytes)?;
    if let Some(m) = mode
        && let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(m & 0o7777))
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn replace_symlink_atomically(link_path: &Path, target: &Path) -> std::io::Result<()> {
    let tmp = sibling_temp_path(link_path, "link")?;
    symlink(target, &tmp)?;
    if let Err(err) = fs::rename(&tmp, link_path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

impl PathStateGuard {
    fn capture(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error>> {
        let path = path.as_ref().to_path_buf();
        let original = match fs::symlink_metadata(&path) {
            Ok(md) if md.file_type().is_symlink() => OriginalEntry::Existing {
                dev_ino: (md.dev(), md.ino()),
                is_symlink: true,
                mode: md.mode(),
            },
            Ok(md) if md.file_type().is_file() => OriginalEntry::Existing {
                dev_ino: (md.dev(), md.ino()),
                is_symlink: false,
                mode: md.mode(),
            },
            Ok(_) => {
                return Err(
                    format!("{} is neither a regular file nor a symlink", path.display()).into(),
                );
            }
            Err(err) if err.kind() == ErrorKind::NotFound => OriginalEntry::Absent,
            Err(err) => return Err(err.into()),
        };
        Ok(Self {
            path,
            original,
            backup_path: None,
            mutated: false,
            restored: false,
        })
    }

    const fn is_staged(&self) -> bool {
        match self.original {
            OriginalEntry::Absent => self.mutated,
            OriginalEntry::Existing { .. } => self.mutated && self.backup_path.is_some(),
        }
    }

    const fn original_regular_mode(&self) -> Option<u32> {
        match self.original {
            OriginalEntry::Existing {
                is_symlink: false,
                mode,
                ..
            } => Some(mode),
            OriginalEntry::Absent
            | OriginalEntry::Existing {
                is_symlink: true, ..
            } => None,
        }
    }

    fn read_initial_bytes_or(
        &self,
        fallback: &[u8],
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        match &self.original {
            OriginalEntry::Absent => Ok(fallback.to_vec()),
            OriginalEntry::Existing { is_symlink, .. } => {
                let source = self.backup_path.as_deref().unwrap_or(&self.path);
                match fs::read(source) {
                    Ok(bytes) => Ok(bytes),
                    Err(err) if *is_symlink && err.kind() == ErrorKind::NotFound => {
                        Ok(fallback.to_vec())
                    }
                    Err(err) => Err(err.into()),
                }
            }
        }
    }

    fn preserve_before_mutation(&mut self) -> std::io::Result<()> {
        if matches!(self.original, OriginalEntry::Existing { .. }) && self.backup_path.is_none() {
            let backup = sibling_temp_path(&self.path, "orig")?;
            fs::rename(&self.path, &backup)?;
            self.backup_path = Some(backup);
        }
        self.mutated = true;
        Ok(())
    }

    fn stage_regular_file(&mut self, bytes: &[u8], mode: Option<u32>) -> std::io::Result<()> {
        self.preserve_before_mutation()?;
        write_regular_file_atomically(&self.path, bytes, mode)
    }

    fn stage_symlink(&mut self, target: &Path) -> std::io::Result<()> {
        self.preserve_before_mutation()?;
        replace_symlink_atomically(&self.path, target)
    }

    fn apply_restore(&mut self) -> TestResult {
        if !self.mutated {
            self.restored = true;
            return Ok(());
        }
        match &self.original {
            OriginalEntry::Absent => {
                match fs::remove_file(&self.path) {
                    Ok(()) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
                match fs::symlink_metadata(&self.path) {
                    Err(err) if err.kind() == ErrorKind::NotFound => {}
                    Ok(_) => {
                        return Err(
                            format!("{} still exists after restore", self.path.display()).into(),
                        );
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            OriginalEntry::Existing {
                dev_ino,
                is_symlink,
                ..
            } => {
                let Some(backup) = self.backup_path.as_ref() else {
                    return Err(format!(
                        "{} was mutated without a preserved original entry",
                        self.path.display()
                    )
                    .into());
                };
                fs::rename(backup, &self.path)?;
                self.backup_path = None;
                let md = fs::symlink_metadata(&self.path)?;
                if md.file_type().is_symlink() != *is_symlink {
                    return Err(format!(
                        "{} entry type mismatch after restore",
                        self.path.display()
                    )
                    .into());
                }
                if (md.dev(), md.ino()) != *dev_ino {
                    return Err(format!(
                        "{} (dev, ino) mismatch after restore: expected {:?}, got {:?}",
                        self.path.display(),
                        dev_ino,
                        (md.dev(), md.ino())
                    )
                    .into());
                }
            }
        }
        self.restored = true;
        Ok(())
    }

    fn restore(mut self) -> TestResult {
        self.apply_restore()
    }
}

impl Drop for PathStateGuard {
    fn drop(&mut self) {
        if !self.restored
            && let Err(err) = self.apply_restore()
        {
            eprintln!(
                "failed to restore {} during drop: {err}",
                self.path.display()
            );
        }
    }
}

fn replace_staged_regular_file_new_inode(
    guard: &PathStateGuard,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(DevIno, DevIno), std::io::Error> {
    if !guard.is_staged() {
        return Err(std::io::Error::other(format!(
            "{} must be staged before daemon startup",
            guard.path.display()
        )));
    }
    let before_md = fs::symlink_metadata(&guard.path)?;
    if !before_md.file_type().is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file before replacement",
            guard.path.display()
        )));
    }
    let before = (before_md.dev(), before_md.ino());
    let tmp = sibling_temp_path(&guard.path, "tmp")?;
    fs::write(&tmp, bytes)?;
    if let Some(m) = mode
        && let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(m & 0o7777))
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, &guard.path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let after_md = fs::symlink_metadata(&guard.path)?;
    if !after_md.file_type().is_file() {
        return Err(std::io::Error::other(format!(
            "{} is not a regular file after replacement",
            guard.path.display()
        )));
    }
    let after = (after_md.dev(), after_md.ino());
    if before == after {
        return Err(std::io::Error::other(format!(
            "rename replacement of {} did not change (dev, ino)",
            guard.path.display()
        )));
    }
    Ok((before, after))
}

fn replace_staged_symlink_atomically(guard: &PathStateGuard, target: &Path) -> std::io::Result<()> {
    if !guard.is_staged() {
        return Err(std::io::Error::other(format!(
            "{} must be staged before daemon startup",
            guard.path.display()
        )));
    }
    if !fs::symlink_metadata(&guard.path)?.file_type().is_symlink() {
        return Err(std::io::Error::other(format!(
            "{} is not a symlink before replacement",
            guard.path.display()
        )));
    }
    replace_symlink_atomically(&guard.path, target)
}

const fn is_http_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

const fn is_http_field_value_byte(b: u8) -> bool {
    matches!(b, b'\t' | 0x20..=0x7E | 0x80..=0xFF)
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn parse_http_header_line(line: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let Some((name, val)) = line.split_once(':') else {
        return Err(format!("malformed HTTP header line: {line:?}").into());
    };
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(format!("invalid HTTP header name: {name:?}").into());
    }
    if !val.bytes().all(is_http_field_value_byte) {
        return Err(format!("invalid HTTP header value for {name:?}: {val:?}").into());
    }
    Ok((name.to_owned(), trim_http_ows(val).to_owned()))
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn single_header(&self, name: &str) -> Result<&str, Box<dyn std::error::Error>> {
        let mut matches = self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str());
        let Some(first) = matches.next() else {
            return Err(format!("missing required HTTP header '{name}'").into());
        };
        if let Some(second) = matches.next() {
            return Err(format!(
                "duplicate HTTP header '{name}': first={first:?}, second={second:?}"
            )
            .into());
        }
        Ok(first)
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rem = raw.get(pos..).ok_or("truncated chunked body")?;
        let line_end = rem
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("missing CRLF in chunk size line")?;
        let size_line = std::str::from_utf8(rem.get(..line_end).ok_or("bad chunk size slice")?)?;
        let size_hex = size_line.split(';').next().unwrap_or("");
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid chunk size '{size_hex}'").into());
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|err| format!("invalid chunk size '{size_hex}': {err}"))?;
        pos = pos
            .checked_add(line_end + 2)
            .ok_or("chunk position overflow")?;
        if chunk_len == 0 {
            loop {
                let trailer_rem = raw.get(pos..).ok_or("missing chunked terminator")?;
                let line_len = trailer_rem
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .ok_or("malformed chunked response terminator")?;
                pos = pos
                    .checked_add(line_len + 2)
                    .ok_or("chunk trailer position overflow")?;
                if line_len == 0 {
                    break;
                }
                let trailer_line =
                    std::str::from_utf8(trailer_rem.get(..line_len).ok_or("bad trailer slice")?)?;
                let _ = parse_http_header_line(trailer_line)?;
            }
            if pos != raw.len() {
                return Err(format!(
                    "unexpected trailing bytes after chunked terminator: {}",
                    raw.len() - pos
                )
                .into());
            }
            return Ok(out);
        }
        let data_end = pos.checked_add(chunk_len).ok_or("chunk length overflow")?;
        let chunk = raw.get(pos..data_end).ok_or("truncated chunk data")?;
        out.extend_from_slice(chunk);
        if raw.get(data_end..data_end + 2) != Some(b"\r\n") {
            return Err("missing CRLF after chunk data".into());
        }
        pos = data_end + 2;
    }
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, Box<dyn std::error::Error>> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response: missing header/body separator")?;
    let header_bytes = raw.get(..sep).ok_or("missing HTTP headers")?;
    let body_bytes = raw.get(sep + 4..).ok_or("missing HTTP body")?;
    let header_text = std::str::from_utf8(header_bytes)?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or("missing HTTP status line")?;
    if !status_line.bytes().all(is_http_field_value_byte) {
        return Err(format!("invalid control byte in HTTP status line: {status_line:?}").into());
    }
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| format!("unexpected HTTP status line: {status_line}"))?;
    let code_str = rest.split(' ').next().unwrap_or("");
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid HTTP status code in line: {status_line}").into());
    }
    let status: u16 = code_str.parse()?;
    let mut headers = Vec::new();
    for line in lines {
        headers.push(parse_http_header_line(line)?);
    }

    let te_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, v)| v.as_str())
        .collect();
    let cl_values: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();

    if !te_values.is_empty() && !cl_values.is_empty() {
        return Err("HTTP response has both Transfer-Encoding and Content-Length".into());
    }

    let decoded = if !te_values.is_empty() {
        let mut codings = Vec::new();
        for val in te_values {
            for tok in val.split(',') {
                let coding = trim_http_ows(tok).to_ascii_lowercase();
                if coding.is_empty() {
                    return Err(format!("empty Transfer-Encoding token in {val:?}").into());
                }
                codings.push(coding);
            }
        }
        if codings != ["chunked"] {
            return Err(format!("unsupported Transfer-Encoding codings: {codings:?}").into());
        }
        decode_chunked_body(body_bytes)?
    } else if !cl_values.is_empty() {
        if cl_values.len() != 1 {
            return Err(format!("multiple Content-Length headers: {cl_values:?}").into());
        }
        let len_str = *cl_values.first().ok_or("missing Content-Length")?;
        if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid Content-Length value: {len_str:?}").into());
        }
        let expected_len: usize = len_str.parse()?;
        if body_bytes.len() != expected_len {
            return Err(format!(
                "HTTP body length {} does not match Content-Length {expected_len}",
                body_bytes.len()
            )
            .into());
        }
        body_bytes.to_vec()
    } else if matches!(status, 204 | 304) && body_bytes.is_empty() {
        Vec::new()
    } else {
        return Err(
            format!("HTTP {status} response missing Content-Length and Transfer-Encoding").into(),
        );
    };

    let body = String::from_utf8(decoded)?;
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

#[derive(Debug)]
struct ReloadStatusRecord {
    pid: u32,
    seq: u64,
    status: String,
    generation: Option<u64>,
    config_sha256: Option<String>,
    ack: Option<String>,
    offline_count: Option<usize>,
    error: Option<String>,
    restart_required: Vec<String>,
    offline: Vec<String>,
    offline_code: Vec<String>,
}

fn set_unique_field<T>(
    slot: &mut Option<T>,
    key: &str,
    value: T,
) -> Result<(), Box<dyn std::error::Error>> {
    if slot.is_some() {
        return Err(format!("duplicate '{key}' field in reload status record").into());
    }
    *slot = Some(value);
    Ok(())
}

fn parse_reload_status_record(
    text: &str,
) -> Result<ReloadStatusRecord, Box<dyn std::error::Error>> {
    let Some(trimmed) = text.strip_suffix('\n') else {
        return Err(format!("reload status missing trailing newline: {text:?}").into());
    };
    let lines: Vec<&str> = trimmed.split('\n').collect();
    if lines.first() != Some(&"format=2") {
        return Err(format!("reload status must start with format=2, got:\n{text}").into());
    }
    if lines.last() != Some(&"end=1") {
        return Err(format!("reload status must terminate with end=1, got:\n{text}").into());
    }
    let last_idx = lines.len().saturating_sub(1);
    let mut pid: Option<u32> = None;
    let mut seq: Option<u64> = None;
    let mut status: Option<String> = None;
    let mut generation: Option<u64> = None;
    let mut config_sha256: Option<String> = None;
    let mut ack: Option<String> = None;
    let mut offline_count: Option<usize> = None;
    let mut error: Option<String> = None;
    let mut restart_required = Vec::new();
    let mut offline = Vec::new();
    let mut offline_code = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let Some((key, val)) = line.split_once('=') else {
            return Err(format!("malformed reload status line: {line:?}").into());
        };
        match key {
            "format" => {
                if idx != 0 || val != "2" {
                    return Err(format!("unexpected format line at index {idx}: {line:?}").into());
                }
            }
            "end" => {
                if idx != last_idx || val != "1" {
                    return Err(format!("unexpected end line at index {idx}: {line:?}").into());
                }
            }
            "pid" => set_unique_field(&mut pid, key, val.parse::<u32>()?)?,
            "seq" => set_unique_field(&mut seq, key, val.parse::<u64>()?)?,
            "status" => set_unique_field(&mut status, key, val.to_owned())?,
            "generation" => set_unique_field(&mut generation, key, val.parse::<u64>()?)?,
            "config_sha256" => set_unique_field(&mut config_sha256, key, val.to_owned())?,
            "ack" => set_unique_field(&mut ack, key, val.to_owned())?,
            "offline_count" => set_unique_field(&mut offline_count, key, val.parse::<usize>()?)?,
            "error" => set_unique_field(&mut error, key, val.to_owned())?,
            "restart_required" => restart_required.push(val.to_owned()),
            "offline" => offline.push(val.to_owned()),
            "offline_code" => offline_code.push(val.to_owned()),
            other => {
                return Err(format!("unexpected key '{other}' in reload status:\n{text}").into());
            }
        }
    }

    Ok(ReloadStatusRecord {
        pid: pid.ok_or("reload status missing pid")?,
        seq: seq.ok_or("reload status missing seq")?,
        status: status.ok_or("reload status missing status")?,
        generation,
        config_sha256,
        ack,
        offline_count,
        error,
        restart_required,
        offline,
        offline_code,
    })
}

const fn is_crockford_base32_upper(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z'
    )
}

fn is_valid_ulid(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 26
        && bytes.first().is_some_and(|b| (b'0'..=b'7').contains(b))
        && bytes.iter().copied().all(is_crockford_base32_upper)
}

struct TlsFixture {
    cert: PathBuf,
    key: PathBuf,
    client_cfg: Arc<ClientConfig>,
}

struct ServerHandle {
    child: Child,
    pid: u32,
    port: u16,
    pid_file: PathBuf,
    cfg_path: PathBuf,
    client_cfg: Arc<ClientConfig>,
    last_seq: AtomicU64,
    last_generation: AtomicU64,
    stopped: bool,
}

impl ServerHandle {
    fn reload_status_path(&self) -> PathBuf {
        let mut s = self.pid_file.as_os_str().to_os_string();
        s.push(".reload");
        PathBuf::from(s)
    }

    fn read_reload_status_record(&self) -> Result<ReloadStatusRecord, Box<dyn std::error::Error>> {
        let text = fs::read_to_string(self.reload_status_path())?;
        parse_reload_status_record(&text)
    }

    fn https_get(
        &self,
        host: &str,
        req_path: &str,
    ) -> Result<HttpResponse, Box<dyn std::error::Error>> {
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
        let conn = ClientConnection::new(Arc::clone(&self.client_cfg), server_name)?;
        let tcp = TcpStream::connect(("127.0.0.1", self.port))?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
        let mut tls = StreamOwned::new(conn, tcp);
        write!(
            tls,
            "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        tls.flush()?;
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw)?;
        parse_http_response(&raw)
    }

    fn assert_https_200_body(
        &self,
        host: &str,
        req_path: &str,
        expected_body: &str,
    ) -> Result<HttpResponse, Box<dyn std::error::Error>> {
        let resp = self.https_get(host, req_path)?;
        if resp.status != 200 {
            return Err(format!(
                "expected HTTP 200 for https://{host}{req_path}, got {} (body={:?})",
                resp.status, resp.body
            )
            .into());
        }
        if resp.body != expected_body {
            return Err(format!(
                "expected body {expected_body:?} for https://{host}{req_path}, got {:?}",
                resp.body
            )
            .into());
        }
        Ok(resp)
    }

    fn assert_https_502_body(
        &self,
        host: &str,
        req_path: &str,
    ) -> Result<HttpResponse, Box<dyn std::error::Error>> {
        let resp = self.https_get(host, req_path)?;
        if resp.status != 502 {
            return Err(format!(
                "expected HTTP 502 for https://{host}{req_path}, got {} (body={:?})",
                resp.status, resp.body
            )
            .into());
        }
        let req_id = resp.single_header("x-request-id")?;
        if !is_valid_ulid(req_id) {
            return Err(format!("invalid ULID x-request-id header: {req_id:?}").into());
        }
        let expected = EXPECTED_502_TEMPLATE.replace("<REQUEST_ID>", req_id);
        if resp.body != expected {
            return Err(format!(
                "502 body mismatch:\nexpected: {expected:?}\ngot:      {:?}",
                resp.body
            )
            .into());
        }
        Ok(resp)
    }

    fn assert_proxy_gen_route(&self, expected_gen: &str) -> TestResult {
        let resp = self.https_get("app.example", "/_gen")?;
        if resp.status != 307 {
            return Err(format!(
                "expected HTTP 307 for local generation route, got {} (body={:?})",
                resp.status, resp.body
            )
            .into());
        }
        let location = resp.single_header("location")?;
        let expected_location = format!("/_gen/{expected_gen}");
        if location != expected_location {
            return Err(format!(
                "local generation route Location mismatch: expected {expected_location:?}, got {location:?}"
            )
            .into());
        }
        let gen_hdr = resp.single_header("x-fixture-gen")?;
        if gen_hdr != expected_gen {
            return Err(format!(
                "local generation route X-Fixture-Gen mismatch: expected {expected_gen:?}, got {gen_hdr:?}"
            )
            .into());
        }
        Ok(())
    }

    fn reload(&self, json: bool) -> Result<Output, Box<dyn std::error::Error>> {
        let mut cmd = Command::new(candidate_bin());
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
        if let Some(status) = self.child.try_wait()? {
            self.stopped = true;
            return Err(format!(
                "server PID {} exited before stop() was called ({status})",
                self.pid
            )
            .into());
        }
        let raw_pid = i32::try_from(self.pid)?;
        let pid = rustix::process::Pid::from_raw(raw_pid)
            .ok_or_else(|| format!("invalid server PID {}", self.pid))?;
        if let Err(err) = rustix::process::kill_process(pid, rustix::process::Signal::TERM) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.stopped = true;
            return Err(format!(
                "failed to deliver SIGTERM to server PID {}: {err}",
                self.pid
            )
            .into());
        }
        let status = self.child.wait()?;
        self.stopped = true;
        if !status.success() {
            return Err(format!("server PID {} exited with {status}", self.pid).into());
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn symlink_dev_ino(path: &Path) -> Result<DevIno, Box<dyn std::error::Error>> {
    let md = fs::symlink_metadata(path)?;
    Ok((md.dev(), md.ino()))
}

fn followed_dev_ino(path: &Path) -> Result<DevIno, Box<dyn std::error::Error>> {
    let md = fs::metadata(path)?;
    Ok((md.dev(), md.ino()))
}

fn verify_daemon_enforcement(pid: u32, log: &str) -> TestResult {
    let Some(status_line) = log.lines().find(|l| l.contains("OS worker sandbox status")) else {
        return Err(format!("daemon log omitted sandbox status:\n{log}").into());
    };
    let extract = |key: &str| {
        status_line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
    };
    let landlock = extract("landlock=").unwrap_or("missing");
    let seccomp = extract("seccomp=").unwrap_or("missing");
    if landlock != "Enforced" {
        return Err(format!(
            "daemon reported landlock={landlock} (Enforced required): {status_line}"
        )
        .into());
    }
    if seccomp != "Enforced" {
        return Err(format!(
            "daemon reported seccomp={seccomp} (Enforced required): {status_line}"
        )
        .into());
    }
    for forbidden in [
        "worker thread failed Landlock",
        "sandbox advisory",
        "OS worker sandboxing skipped",
    ] {
        if log.contains(forbidden) {
            return Err(format!("daemon log contained unexpected '{forbidden}':\n{log}").into());
        }
    }

    // Verify every active thread of the daemon reports NoNewPrivs=1 and Seccomp=2.
    let task_dir = format!("/proc/{pid}/task");
    let mut checked_threads = 0usize;
    for entry in fs::read_dir(&task_dir)? {
        let entry = entry?;
        let status_path = entry.path().join("status");
        let status_text = match fs::read_to_string(&status_path) {
            Ok(text) => text,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let nnp = status_text
            .lines()
            .find_map(|l| l.strip_prefix("NoNewPrivs:"))
            .map(str::trim);
        let sc = status_text
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp:"))
            .map(str::trim);
        if nnp != Some("1") || sc != Some("2") {
            return Err(format!(
                "thread {} reported NoNewPrivs={nnp:?} Seccomp={sc:?}",
                entry.file_name().to_string_lossy()
            )
            .into());
        }
        checked_threads += 1;
    }
    if checked_threads < 2 {
        return Err(format!(
            "expected at least 2 confined daemon threads (main + worker), found {checked_threads}"
        )
        .into());
    }
    Ok(())
}

fn generate_cert(dir: &Path, hosts: &[&str]) -> Result<TlsFixture, Box<dyn std::error::Error>> {
    fs::create_dir_all(dir)?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let out = Command::new(candidate_bin())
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

fn site_kdl(port: u16, tls: &TlsFixture, read_tree: &Path, root: &Path) -> String {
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
}}
"#,
        cert = tls.cert.display(),
        key = tls.key.display(),
        read_tree = read_tree.display(),
        root = root.display(),
    )
}

fn proxy_site_kdl(
    port: u16,
    tls: &TlsFixture,
    upstream_port: u16,
    read_tree: Option<&str>,
    gen_label: &str,
) -> String {
    let read_tree_line = read_tree.map_or_else(String::new, |tree| {
        format!("\n        read-tree \"{tree}\"")
    });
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
        seccomp "strict"{read_tree_line}
    }}
}}
site "app.example" {{
    route "/_gen" {{
        redirect "/_gen/{gen_label}" status=307
        headers {{
            set "X-Fixture-Gen" "{gen_label}"
        }}
    }}
    route "/*" {{
        reverse-proxy {{
            upstream "http://{UPSTREAM_FIXTURE_HOST}:{upstream_port}"
            upstream-connect-timeout "3s"
            upstream-response-timeout "5s"
        }}
        headers {{
            set "X-Fixture-Gen" "{gen_label}"
        }}
    }}
}}
"#,
        cert = tls.cert.display(),
        key = tls.key.display(),
    )
}

fn spawn_server(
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

    let mut cmd = Command::new(candidate_bin());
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
    let child = cmd.spawn()?;
    let pid = child.id();
    let mut srv = ServerHandle {
        child,
        pid,
        port,
        pid_file,
        cfg_path,
        client_cfg,
        last_seq: AtomicU64::new(0),
        last_generation: AtomicU64::new(1),
        stopped: false,
    };

    let mut ready = false;
    for _ in 0..100 {
        if let Some(status) = srv.child.try_wait()? {
            srv.stopped = true;
            let log = fs::read_to_string(&log_file).unwrap_or_default();
            return Err(format!("server exited early ({status}); log:\n{log}").into());
        }
        let pid_ok = fs::read_to_string(&srv.pid_file).is_ok_and(|s| s.trim() == pid.to_string());
        let log_ok = fs::read_to_string(&log_file).is_ok_and(|s| s.contains("MiraServe listening"));
        let status_ok = srv.read_reload_status_record().is_ok_and(|rec| {
            rec.pid == pid
                && rec.seq == 0
                && rec.status == "ready"
                && rec.generation.is_none()
                && rec.config_sha256.is_none()
                && rec.ack.is_none()
                && rec.offline_count.is_none()
                && rec.error.is_none()
                && rec.restart_required.is_empty()
                && rec.offline.is_empty()
                && rec.offline_code.is_empty()
        });
        if pid_ok && log_ok && status_ok {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if !ready {
        let log = fs::read_to_string(&log_file).unwrap_or_default();
        return Err(format!("server did not become ready; log:\n{log}").into());
    }
    let log = fs::read_to_string(&log_file)?;
    verify_daemon_enforcement(pid, &log)?;
    Ok(srv)
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReloadJsonReport {
    reloaded: bool,
    outcome: String,
    quarantined_source: String,
    dry_run: bool,
    warnings: Vec<serde_json::Value>,
    quarantined: Vec<serde_json::Value>,
    restart_required: Vec<String>,
    errors: Vec<String>,
}

fn parse_reload_json(out: &Output) -> Result<ReloadJsonReport, Box<dyn std::error::Error>> {
    let raw: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    if !raw.is_object() {
        return Err(format!(
            "reload JSON report must be a top-level object, got: {}",
            String::from_utf8_lossy(&out.stdout)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn expected_restart_required_core_error(paths: &str) -> String {
    format!(
        "restart required: path(s) outside the startup Landlock policy: {paths}; restart MiraServe, or list their parent under sandbox read-tree/socket-tree so later reloads are covered"
    )
}

fn expected_restart_required_message(pid: u32, paths: &str) -> String {
    format!(
        "MiraServe PID {pid} reload failed: {}",
        expected_restart_required_core_error(paths)
    )
}

fn reload_and_assert_committed_status(
    srv: &ServerHandle,
    next_kdl: &str,
    label: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    let expected_digest = miraserve_tls::sha256_hex(next_kdl.as_bytes());
    let expected_seq = srv.last_seq.load(Ordering::Acquire) + 1;
    let expected_gen = srv.last_generation.load(Ordering::Acquire) + 1;

    fs::write(&srv.cfg_path, next_kdl)?;
    let out = srv.reload(true)?;
    if !out.status.success() {
        return Err(format!(
            "reload failed for {label}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    if !out.stderr.is_empty() {
        return Err(format!(
            "{label}: unexpected stderr on JSON reload commit: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let j = parse_reload_json(&out)?;
    let _ = j.warnings.len();
    if j.outcome != "committed"
        || !j.reloaded
        || j.dry_run
        || j.quarantined_source != "server"
        || !j.quarantined.is_empty()
        || !j.restart_required.is_empty()
        || !j.errors.is_empty()
    {
        return Err(format!("{label}: unexpected committed JSON report: {j:?}").into());
    }

    let rec = srv.read_reload_status_record()?;
    if rec.pid != srv.pid
        || rec.seq != expected_seq
        || rec.status != "ok"
        || rec.generation != Some(expected_gen)
        || rec.config_sha256.as_deref() != Some(expected_digest.as_str())
        || rec.ack.as_deref() != Some("3")
        || rec.offline_count != Some(0)
        || rec.error.is_some()
        || !rec.restart_required.is_empty()
        || !rec.offline.is_empty()
        || !rec.offline_code.is_empty()
    {
        return Err(format!(
            "{label}: unexpected committed reload status record (want pid={}, seq={expected_seq}, gen={expected_gen}, digest={expected_digest}): {rec:?}",
            srv.pid
        )
        .into());
    }

    srv.last_seq.store(expected_seq, Ordering::Release);
    srv.last_generation.store(expected_gen, Ordering::Release);
    Ok(expected_gen)
}

fn reload_and_assert_committed(
    srv: &ServerHandle,
    next_kdl: &str,
    expected_body: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    let generation = reload_and_assert_committed_status(srv, next_kdl, expected_body)?;
    let _ = srv.assert_https_200_body("app.example", "/", expected_body)?;
    Ok(generation)
}

fn verify_refusal_status_record(
    srv: &ServerHandle,
    expected_seq: u64,
    expected_digest: &str,
    expected_core_err: &str,
    label: &str,
) -> TestResult {
    let rec = srv.read_reload_status_record()?;
    if rec.pid != srv.pid
        || rec.seq != expected_seq
        || rec.status != "err"
        || rec.generation.is_some()
        || rec.config_sha256.as_deref() != Some(expected_digest)
        || rec.error.as_deref() != Some(expected_core_err)
        || rec.ack.is_some()
        || rec.offline_count.is_some()
        || !rec.restart_required.is_empty()
        || !rec.offline.is_empty()
        || !rec.offline_code.is_empty()
    {
        return Err(format!(
            "{label}: unexpected refused reload status record (want pid={}, seq={expected_seq}, digest={expected_digest}, error={expected_core_err:?}): {rec:?}",
            srv.pid
        )
        .into());
    }
    Ok(())
}

fn assert_reload_restart_required(
    srv: &ServerHandle,
    next_kdl: &str,
    expected_paths: &str,
    label: &str,
    verify_serving: impl Fn() -> TestResult,
) -> TestResult {
    let expected_digest = miraserve_tls::sha256_hex(next_kdl.as_bytes());
    let expected_core_err = expected_restart_required_core_error(expected_paths);
    let expected_msg = expected_restart_required_message(srv.pid, expected_paths);
    fs::write(&srv.cfg_path, next_kdl)?;

    // Text invocation.
    let seq_text = srv.last_seq.load(Ordering::Acquire) + 1;
    let r_text = srv.reload(false)?;
    if r_text.status.success() {
        return Err(format!(
            "{label}: expected restart required refusal on text reload, got success: stdout={}",
            String::from_utf8_lossy(&r_text.stdout)
        )
        .into());
    }
    if !r_text.stdout.is_empty() {
        return Err(format!(
            "{label}: unexpected stdout on text refusal: {}",
            String::from_utf8_lossy(&r_text.stdout)
        )
        .into());
    }
    let expected_stderr = format!("error: {expected_msg}\n");
    let got_stderr = String::from_utf8_lossy(&r_text.stderr);
    if got_stderr != expected_stderr {
        return Err(format!(
            "{label}: text refusal stderr mismatch:\nexpected: {expected_stderr:?}\ngot:      {got_stderr:?}"
        )
        .into());
    }
    verify_refusal_status_record(srv, seq_text, &expected_digest, &expected_core_err, label)?;
    srv.last_seq.store(seq_text, Ordering::Release);
    verify_serving()?;

    // JSON invocation (must produce a second, fresh daemon acknowledgement).
    let seq_json = srv.last_seq.load(Ordering::Acquire) + 1;
    let r_json = srv.reload(true)?;
    if r_json.status.success() {
        return Err(format!("{label}: expected refusal on JSON reload, got success").into());
    }
    if !r_json.stderr.is_empty() {
        return Err(format!(
            "{label}: unexpected stderr on JSON refusal: {}",
            String::from_utf8_lossy(&r_json.stderr)
        )
        .into());
    }
    let j = parse_reload_json(&r_json)?;
    let _ = j.warnings.len();
    if j.outcome != "refused"
        || j.reloaded
        || j.dry_run
        || j.quarantined_source != "preflight"
        || !j.quarantined.is_empty()
        || !j.restart_required.is_empty()
    {
        return Err(format!("{label}: unexpected refused JSON report: {j:?}").into());
    }
    if j.errors.len() != 1 || j.errors.first().map(String::as_str) != Some(expected_msg.as_str()) {
        return Err(format!("{label}: unexpected JSON refusal errors: {:?}", j.errors).into());
    }
    verify_refusal_status_record(srv, seq_json, &expected_digest, &expected_core_err, label)?;
    srv.last_seq.store(seq_json, Ordering::Release);
    verify_serving()
}

#[derive(Clone, Copy)]
enum ExpectedReload<'a> {
    Committed,
    RestartRequired(&'a str),
}

fn run_regular_file_case(
    fixture: &PrivateFixture,
    tag: &str,
    path: &Path,
    seed_if_absent: Option<&[u8]>,
    extra_env: &[(&str, &str)],
    expected: ExpectedReload<'_>,
) -> TestResult {
    fixture.verify_target_replaceable(path)?;

    let mut guard = PathStateGuard::capture(path)?;
    let initial_bytes = guard.read_initial_bytes_or(seed_if_absent.unwrap_or(b"# initial\n"))?;
    let initial_mode = guard.original_regular_mode().or(Some(0o644));

    let mut server: Option<ServerHandle> = None;
    let body_result = (|| -> TestResult {
        guard.stage_regular_file(&initial_bytes, initial_mode)?;
        if !fs::symlink_metadata(path)?.file_type().is_file() {
            return Err(format!(
                "{} must be a regular file before daemon startup",
                path.display()
            )
            .into());
        }

        let tmp = TempDirGuard::new(tag)?;
        let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1"])?;
        let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
        let port = pick_free_port()?;

        let srv = server.insert(spawn_server(
            &tmp.path().join("srv"),
            &site_kdl(port, &tls, &tree, &tree.join("v0")),
            port,
            Arc::clone(&tls.client_cfg),
            extra_env,
        )?);
        let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v0\n")?;
        let _ = reload_and_assert_committed(
            srv,
            &site_kdl(port, &tls, &tree, &tree.join("v-pre")),
            "SERVED-v-pre\n",
        )?;

        let mut replaced_bytes = initial_bytes;
        replaced_bytes.extend_from_slice(b"\n# miraserve-system-file-reload-test\n");
        let _ = replace_staged_regular_file_new_inode(&guard, &replaced_bytes, initial_mode)?;

        let next_kdl = site_kdl(port, &tls, &tree, &tree.join("v1"));
        match expected {
            ExpectedReload::Committed => {
                let _ = reload_and_assert_committed(srv, &next_kdl, "SERVED-v1\n")?;
            }
            ExpectedReload::RestartRequired(listed) => {
                assert_reload_restart_required(srv, &next_kdl, listed, tag, || {
                    let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v-pre\n")?;
                    Ok(())
                })?;
            }
        }
        tmp.cleanup()
    })();

    let stop_result = match server.take() {
        Some(srv) => srv.stop(),
        None => Ok(()),
    };
    let restore_result = guard.restore();
    combine_results(combine_results(body_result, stop_result), restore_result)
}

#[derive(Clone, Copy)]
enum DnsResponderMode {
    ResolveIpv4([u8; 4]),
    NxDomainAll,
}

struct DnsReply {
    packet: Vec<u8>,
    host_matched: bool,
    a_query_matched: bool,
}

fn encode_dns_question(host: &str, qtype: u16) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut question = Vec::with_capacity(host.len() + 6);
    for label in host.split('.') {
        let len = u8::try_from(label.len())?;
        if len == 0 || len > 63 {
            return Err(format!("invalid DNS label length in {host:?}").into());
        }
        question.push(len);
        question.extend_from_slice(label.as_bytes());
    }
    question.push(0);
    question.extend_from_slice(&qtype.to_be_bytes());
    question.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(question)
}

fn build_dns_query(
    id: u16,
    host: &str,
    qtype: u16,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let question = encode_dns_question(host, qtype)?;
    let mut pkt = Vec::with_capacity(12 + question.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // QR=0, OPCODE=0, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    pkt.extend_from_slice(&question);
    Ok((pkt, question))
}

fn skip_dns_opt_rr(pkt: &[u8], start: usize) -> Option<usize> {
    const RR_TYPE_OPT: u16 = 41;

    // RFC 6891 §6.1.2: OPT NAME must be root (0x00), TYPE must be OPT (41), and RDATA is TLVs.
    if *pkt.get(start)? != 0 {
        return None;
    }
    let name_end = start.checked_add(1)?;
    let rr_type = u16::from_be_bytes([*pkt.get(name_end)?, *pkt.get(name_end.checked_add(1)?)?]);
    if rr_type != RR_TYPE_OPT {
        return None;
    }
    let rdlen_pos = name_end.checked_add(8)?;
    let rdlength = u16::from_be_bytes([*pkt.get(rdlen_pos)?, *pkt.get(rdlen_pos.checked_add(1)?)?]);
    let rdata_start = name_end.checked_add(10)?;
    let rr_end = rdata_start.checked_add(usize::from(rdlength))?;
    let rdata = pkt.get(rdata_start..rr_end)?;
    let mut opt_pos = 0usize;
    while opt_pos < rdata.len() {
        let opt_len_pos = opt_pos.checked_add(2)?;
        let opt_len = u16::from_be_bytes([
            *rdata.get(opt_len_pos)?,
            *rdata.get(opt_len_pos.checked_add(1)?)?,
        ]);
        opt_pos = opt_pos.checked_add(4)?.checked_add(usize::from(opt_len))?;
        if opt_pos > rdata.len() {
            return None;
        }
    }
    Some(rr_end)
}

fn build_dns_response(req: &[u8], expected_host: &str, mode: DnsResponderMode) -> Option<DnsReply> {
    const QTYPE_A: u16 = 1;
    const QCLASS_IN: u16 = 1;

    let id0 = *req.first()?;
    let id1 = *req.get(1)?;
    let flags = u16::from_be_bytes([*req.get(2)?, *req.get(3)?]);
    let qdcount = u16::from_be_bytes([*req.get(4)?, *req.get(5)?]);
    let ancount = u16::from_be_bytes([*req.get(6)?, *req.get(7)?]);
    let nscount = u16::from_be_bytes([*req.get(8)?, *req.get(9)?]);
    let additional_count = u16::from_be_bytes([*req.get(10)?, *req.get(11)?]);
    // Require an ordinary standard query (QR=0, OPCODE=0, AA=0, TC=0, RCODE=0, QDCOUNT=1,
    // ANCOUNT=0, NSCOUNT=0). At most one root-owned EDNS0 OPT additional record is accepted.
    if (flags & 0xFE0F) != 0 || qdcount != 1 || ancount != 0 || nscount != 0 || additional_count > 1
    {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        let len_byte = *req.get(pos)?;
        pos = pos.checked_add(1)?;
        if len_byte == 0 {
            break;
        }
        if len_byte > 63 {
            return None;
        }
        let len = usize::from(len_byte);
        let end = pos.checked_add(len)?;
        let label_bytes = req.get(pos..end)?;
        labels.push(std::str::from_utf8(label_bytes).ok()?.to_ascii_lowercase());
        pos = end;
    }

    let qtype = u16::from_be_bytes([*req.get(pos)?, *req.get(pos.checked_add(1)?)?]);
    let qclass = u16::from_be_bytes([
        *req.get(pos.checked_add(2)?)?,
        *req.get(pos.checked_add(3)?)?,
    ]);
    let question_end = pos.checked_add(4)?;
    let packet_end = match additional_count {
        0 => question_end,
        1 => skip_dns_opt_rr(req, question_end)?,
        _ => return None,
    };
    if packet_end != req.len() {
        return None;
    }
    let question_bytes = req.get(12..question_end)?;

    let qname = labels.join(".");
    let host_matched = qname == expected_host && qclass == QCLASS_IN;
    let a_query_matched = host_matched && qtype == QTYPE_A;
    let answer_ip = match mode {
        DnsResponderMode::ResolveIpv4(ip) if a_query_matched => Some(ip),
        DnsResponderMode::ResolveIpv4(_) | DnsResponderMode::NxDomainAll => None,
    };

    let rcode: u16 = match mode {
        DnsResponderMode::ResolveIpv4(_) if host_matched => 0,
        DnsResponderMode::ResolveIpv4(_) | DnsResponderMode::NxDomainAll => 3,
    };
    let resp_flags: u16 = 0x8000 | 0x0400 | (flags & 0x0100) | 0x0080 | rcode;
    let resp_ancount: u16 = u16::from(answer_ip.is_some());

    let mut packet = Vec::with_capacity(question_end + 16);
    packet.push(id0);
    packet.push(id1);
    packet.extend_from_slice(&resp_flags.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&resp_ancount.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    packet.extend_from_slice(question_bytes);
    if let Some(ip) = answer_ip {
        packet.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME at offset 12
        packet.extend_from_slice(&QTYPE_A.to_be_bytes());
        packet.extend_from_slice(&QCLASS_IN.to_be_bytes());
        packet.extend_from_slice(&0u32.to_be_bytes()); // TTL=0
        packet.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        packet.extend_from_slice(&ip);
    }
    Some(DnsReply {
        packet,
        host_matched,
        a_query_matched,
    })
}

fn verify_dns_reply(
    resp: &[u8],
    expected_id: u16,
    expected_question: &[u8],
    expected_rcode: u16,
    expected_addr: Option<[u8; 4]>,
) -> TestResult {
    if resp.len() < 12 {
        return Err(format!("short DNS response ({} bytes)", resp.len()).into());
    }
    let id = u16::from_be_bytes([
        *resp.first().ok_or("short DNS header")?,
        *resp.get(1).ok_or("short DNS header")?,
    ]);
    let flags = u16::from_be_bytes([
        *resp.get(2).ok_or("short DNS header")?,
        *resp.get(3).ok_or("short DNS header")?,
    ]);
    let qdcount = u16::from_be_bytes([
        *resp.get(4).ok_or("short DNS header")?,
        *resp.get(5).ok_or("short DNS header")?,
    ]);
    let ancount = u16::from_be_bytes([
        *resp.get(6).ok_or("short DNS header")?,
        *resp.get(7).ok_or("short DNS header")?,
    ]);
    let nscount = u16::from_be_bytes([
        *resp.get(8).ok_or("short DNS header")?,
        *resp.get(9).ok_or("short DNS header")?,
    ]);
    let additional_count = u16::from_be_bytes([
        *resp.get(10).ok_or("short DNS header")?,
        *resp.get(11).ok_or("short DNS header")?,
    ]);
    if id != expected_id {
        return Err(
            format!("DNS transaction ID mismatch: expected {expected_id:#x}, got {id:#x}").into(),
        );
    }
    if (flags & 0x8000) == 0 {
        return Err("DNS response missing QR=1 response bit".into());
    }
    if (flags & 0x7A00) != 0 {
        return Err(format!("unexpected DNS OPCODE/TC flags: {flags:#06x}").into());
    }
    if (flags & 0x000F) != expected_rcode {
        return Err(format!(
            "DNS RCODE mismatch: expected {expected_rcode}, got {}",
            flags & 0x000F
        )
        .into());
    }
    let want_ancount = u16::from(expected_addr.is_some());
    if qdcount != 1 || ancount != want_ancount || nscount != 0 || additional_count != 0 {
        return Err(format!(
            "DNS section counts mismatch: qd={qdcount} an={ancount} ns={nscount} ar={additional_count}"
        )
        .into());
    }
    let q_end = 12 + expected_question.len();
    if resp.get(12..q_end) != Some(expected_question) {
        return Err("DNS response question section does not match query".into());
    }
    if let Some(ip) = expected_addr {
        let mut expected_rr = Vec::with_capacity(16);
        expected_rr.extend_from_slice(&[0xC0, 0x0C]);
        expected_rr.extend_from_slice(&1u16.to_be_bytes()); // A
        expected_rr.extend_from_slice(&1u16.to_be_bytes()); // IN
        expected_rr.extend_from_slice(&0u32.to_be_bytes()); // TTL=0
        expected_rr.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        expected_rr.extend_from_slice(&ip);
        if resp.get(q_end..) != Some(expected_rr.as_slice()) {
            return Err("DNS A answer record structure mismatch".into());
        }
    } else if resp.len() != q_end {
        return Err(format!(
            "unexpected trailing bytes in empty-answer DNS response: {} vs {q_end}",
            resp.len()
        )
        .into());
    }
    Ok(())
}

struct DnsFixture {
    addr: &'static str,
    mode: DnsResponderMode,
    stop: Arc<AtomicBool>,
    host_replies_sent: Arc<AtomicU64>,
    a_replies_sent: Arc<AtomicU64>,
    handle: Option<JoinHandle<Result<(), String>>>,
}

impl DnsFixture {
    fn start(
        addr: &'static str,
        expected_host: &'static str,
        mode: DnsResponderMode,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let sock = UdpSocket::bind(addr)
            .map_err(|err| format!("failed to bind UDP DNS responder on {addr}: {err}"))?;
        sock.set_read_timeout(Some(Duration::from_millis(50)))?;
        let stop = Arc::new(AtomicBool::new(false));
        let host_replies_sent = Arc::new(AtomicU64::new(0));
        let a_replies_sent = Arc::new(AtomicU64::new(0));
        let stop_bg = Arc::clone(&stop);
        let host_bg = Arc::clone(&host_replies_sent);
        let a_bg = Arc::clone(&a_replies_sent);
        let handle = thread::spawn(move || -> Result<(), String> {
            let mut buf = [0u8; 1500];
            while !stop_bg.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if let Some(pkt) = buf.get(..n)
                            && let Some(reply) = build_dns_response(pkt, expected_host, mode)
                        {
                            let sent = sock.send_to(&reply.packet, peer).map_err(|err| {
                                format!("UDP DNS send_to failed on {addr}: {err}")
                            })?;
                            if sent != reply.packet.len() {
                                return Err(format!(
                                    "short UDP DNS send on {addr}: sent {sent} of {} bytes",
                                    reply.packet.len()
                                ));
                            }
                            if reply.host_matched {
                                host_bg.fetch_add(1, Ordering::Release);
                            }
                            if reply.a_query_matched {
                                a_bg.fetch_add(1, Ordering::Release);
                            }
                        }
                    }
                    Err(err)
                        if err.kind() == ErrorKind::WouldBlock
                            || err.kind() == ErrorKind::TimedOut => {}
                    Err(err) => {
                        return Err(format!("UDP DNS recv_from failed on {addr}: {err}"));
                    }
                }
            }
            Ok(())
        });
        Ok(Self {
            addr,
            mode,
            stop,
            host_replies_sent,
            a_replies_sent,
            handle: Some(handle),
        })
    }

    fn verify_self(&self, expected_host: &str) -> TestResult {
        let client = UdpSocket::bind("127.0.0.1:0")?;
        client.set_read_timeout(Some(Duration::from_secs(2)))?;
        let host_before = self.host_replies_sent();
        let a_before = self.a_replies_sent();

        let (q_ok, q_ok_question) = build_dns_query(0x1234, expected_host, 1)?;
        client.send_to(&q_ok, self.addr)?;
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf)?;
        let resp = buf.get(..n).ok_or("bad DNS response length")?;

        match self.mode {
            DnsResponderMode::ResolveIpv4(ip) => {
                verify_dns_reply(resp, 0x1234, &q_ok_question, 0, Some(ip))?;
                if !self.wait_for_a_reply_after(a_before)
                    || self.host_replies_sent() != host_before + 1
                    || self.a_replies_sent() != a_before + 1
                {
                    return Err("DNS self-check A reply counter mismatch".into());
                }

                // AAAA query for expected host returns NODATA (NOERROR, 0 answers).
                let (q_aaaa, q_aaaa_question) = build_dns_query(0x2345, expected_host, 28)?;
                client.send_to(&q_aaaa, self.addr)?;
                let (n_aaaa, _) = client.recv_from(&mut buf)?;
                let resp_aaaa = buf.get(..n_aaaa).ok_or("bad AAAA response length")?;
                verify_dns_reply(resp_aaaa, 0x2345, &q_aaaa_question, 0, None)?;
                if !self.wait_for_host_reply_after(host_before + 1)
                    || self.host_replies_sent() != host_before + 2
                    || self.a_replies_sent() != a_before + 1
                {
                    return Err("DNS self-check AAAA reply counter mismatch".into());
                }

                // Query for any other name returns NXDOMAIN.
                let (q_nx, q_nx_question) = build_dns_query(0x5678, "other.fixture.test", 1)?;
                client.send_to(&q_nx, self.addr)?;
                let (n2, _) = client.recv_from(&mut buf)?;
                let resp2 = buf.get(..n2).ok_or("bad NXDOMAIN response length")?;
                verify_dns_reply(resp2, 0x5678, &q_nx_question, 3, None)?;
                if self.host_replies_sent() != host_before + 2
                    || self.a_replies_sent() != a_before + 1
                {
                    return Err("DNS self-check NXDOMAIN reply counter mismatch".into());
                }
            }
            DnsResponderMode::NxDomainAll => {
                verify_dns_reply(resp, 0x1234, &q_ok_question, 3, None)?;
                if !self.wait_for_a_reply_after(a_before)
                    || self.host_replies_sent() != host_before + 1
                    || self.a_replies_sent() != a_before + 1
                {
                    return Err("fallback DNS self-check reply counter mismatch".into());
                }
            }
        }
        Ok(())
    }

    fn host_replies_sent(&self) -> u64 {
        self.host_replies_sent.load(Ordering::Acquire)
    }

    fn a_replies_sent(&self) -> u64 {
        self.a_replies_sent.load(Ordering::Acquire)
    }

    fn wait_for_host_reply_after(&self, before: u64) -> bool {
        for _ in 0..500 {
            if self.host_replies_sent.load(Ordering::Acquire) > before {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        self.host_replies_sent.load(Ordering::Acquire) > before
    }

    fn wait_for_a_reply_after(&self, before: u64) -> bool {
        for _ in 0..500 {
            if self.a_replies_sent.load(Ordering::Acquire) > before {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        self.a_replies_sent.load(Ordering::Acquire) > before
    }

    fn shutdown(&mut self) -> TestResult {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => {
                    return Err(format!("DNS responder thread on {} panicked", self.addr).into());
                }
            }
        }
        Ok(())
    }
}

impl Drop for DnsFixture {
    fn drop(&mut self) {
        if let Err(err) = self.shutdown() {
            eprintln!("DNS responder shutdown error: {err}");
        }
    }
}

fn validate_upstream_request(raw: &[u8], expected_host: &str) -> Result<(), String> {
    let Some(sep) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("upstream received incomplete HTTP request headers".to_owned());
    };
    let body = raw.get(sep + 4..).unwrap_or_default();
    if !body.is_empty() {
        return Err(format!(
            "upstream received unexpected request body ({} bytes)",
            body.len()
        ));
    }
    let head = std::str::from_utf8(raw.get(..sep).unwrap_or_default())
        .map_err(|err| format!("upstream request headers not valid UTF-8: {err}"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| "upstream request missing request line".to_owned())?;
    if req_line != "GET / HTTP/1.1" {
        return Err(format!("unexpected upstream request line: {req_line:?}"));
    }
    let mut host_values = Vec::new();
    let mut content_lengths = Vec::new();
    for line in lines {
        let (name, val) = parse_http_header_line(line)
            .map_err(|err| format!("malformed upstream request header: {err}"))?;
        if name.eq_ignore_ascii_case("host") {
            host_values.push(val);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unexpected Transfer-Encoding on upstream GET request".to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_lengths.push(val);
        }
    }
    if host_values.len() != 1 || host_values.first().map(String::as_str) != Some(expected_host) {
        return Err(format!(
            "upstream Host header mismatch: expected [{expected_host:?}], got {host_values:?}"
        ));
    }
    if content_lengths.iter().any(|v| v != "0") {
        return Err(format!(
            "unexpected non-zero Content-Length on upstream GET: {content_lengths:?}"
        ));
    }
    Ok(())
}

fn handle_upstream_connection(
    mut stream: TcpStream,
    local_addr: SocketAddrV4,
    expected_host: &str,
    body: &str,
    served: &AtomicU64,
) -> Result<(), String> {
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(Duration::from_secs(5))))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(5))))
        .map_err(|err| format!("upstream {local_addr} socket setup failed: {err}"))?;
    let mut req_buf = Vec::new();
    let mut tmp = [0u8; 512];
    let mut read_err: Option<String> = None;
    while req_buf.len() < 16_384 {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = tmp.get(..n) {
                    req_buf.extend_from_slice(slice);
                }
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(err) => {
                read_err = Some(format!("upstream {local_addr} read failed: {err}"));
                break;
            }
        }
    }
    let result = if let Some(err) = read_err {
        let _ = stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        Err(err)
    } else if let Err(err) = validate_upstream_request(&req_buf, expected_host) {
        let _ = stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        Err(format!("upstream {local_addr}: {err}"))
    } else {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        if let Err(err) = stream
            .write_all(response.as_bytes())
            .and_then(|()| stream.flush())
        {
            Err(format!("upstream {local_addr} write failed: {err}"))
        } else {
            served.fetch_add(1, Ordering::Release);
            Ok(())
        }
    };
    let _ = stream.shutdown(Shutdown::Both);
    result
}

struct UpstreamHttpFixture {
    addr: SocketAddrV4,
    stop: Arc<AtomicBool>,
    valid_requests_served: Arc<AtomicU64>,
    handle: Option<JoinHandle<Result<(), String>>>,
}

impl UpstreamHttpFixture {
    fn start(
        bind_ip: [u8; 4],
        port: u16,
        body: &'static str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let bind_addr = SocketAddrV4::new(Ipv4Addr::from(bind_ip), port);
        let listener = TcpListener::bind(bind_addr)
            .map_err(|err| format!("failed to bind upstream HTTP fixture on {bind_addr}: {err}"))?;
        let local_addr = match listener.local_addr()? {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(v6) => {
                return Err(format!("unexpected IPv6 upstream listener {v6}").into());
            }
        };
        let expected_host = format!("{UPSTREAM_FIXTURE_HOST}:{}", local_addr.port());
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let valid_requests_served = Arc::new(AtomicU64::new(0));
        let stop_bg = Arc::clone(&stop);
        let served_bg = Arc::clone(&valid_requests_served);
        let handle = thread::spawn(move || -> Result<(), String> {
            let mut first_err: Option<String> = None;
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(err) = handle_upstream_connection(
                            stream,
                            local_addr,
                            &expected_host,
                            body,
                            &served_bg,
                        ) && first_err.is_none()
                        {
                            first_err = Some(err);
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(format!("upstream {local_addr} accept failed: {err}"));
                        }
                        break;
                    }
                }
            }
            match first_err {
                Some(err) => Err(err),
                None => Ok(()),
            }
        });
        Ok(Self {
            addr: local_addr,
            stop,
            valid_requests_served,
            handle: Some(handle),
        })
    }

    const fn port(&self) -> u16 {
        self.addr.port()
    }

    fn valid_requests_served(&self) -> u64 {
        self.valid_requests_served.load(Ordering::Acquire)
    }

    fn wait_for_valid_request_after(&self, before: u64) -> bool {
        for _ in 0..500 {
            if self.valid_requests_served.load(Ordering::Acquire) > before {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        self.valid_requests_served.load(Ordering::Acquire) > before
    }

    fn shutdown(&mut self) -> TestResult {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => {
                    return Err(
                        format!("upstream HTTP fixture thread on {} panicked", self.addr).into(),
                    );
                }
            }
        }
        Ok(())
    }
}

impl Drop for UpstreamHttpFixture {
    fn drop(&mut self) {
        if let Err(err) = self.shutdown() {
            eprintln!("upstream HTTP fixture shutdown error: {err}");
        }
    }
}

fn run_symlink_cert_bundle_case(
    fixture: &PrivateFixture,
    tag: &str,
    link_path: &Path,
    bundle_path: &Path,
    fallback_bytes: &[u8],
    marker_comment: &[u8],
) -> TestResult {
    fixture.verify_target_replaceable(link_path)?;
    fixture.verify_target_replaceable(bundle_path)?;

    let mut link_guard = PathStateGuard::capture(link_path)?;
    let mut bundle_guard = PathStateGuard::capture(bundle_path)?;
    let bundle_bytes = bundle_guard.read_initial_bytes_or(fallback_bytes)?;
    let bundle_mode = bundle_guard.original_regular_mode().or(Some(0o644));

    let mut server: Option<ServerHandle> = None;
    let body_result = (|| -> TestResult {
        bundle_guard.stage_regular_file(&bundle_bytes, bundle_mode)?;
        if !fs::symlink_metadata(bundle_path)?.file_type().is_file() {
            return Err(format!(
                "{} must be a regular file before daemon startup",
                bundle_path.display()
            )
            .into());
        }
        link_guard.stage_symlink(bundle_path)?;
        if !fs::symlink_metadata(link_path)?.file_type().is_symlink()
            || fs::read_link(link_path)? != bundle_path
        {
            return Err(format!("{} symlink staging mismatch", link_path.display()).into());
        }

        let tmp = TempDirGuard::new(tag)?;
        let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1"])?;
        let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
        let port = pick_free_port()?;

        let srv = server.insert(spawn_server(
            &tmp.path().join("srv"),
            &site_kdl(port, &tls, &tree, &tree.join("v0")),
            port,
            Arc::clone(&tls.client_cfg),
            &[],
        )?);
        let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v0\n")?;
        let _ = reload_and_assert_committed(
            srv,
            &site_kdl(port, &tls, &tree, &tree.join("v-pre")),
            "SERVED-v-pre\n",
        )?;

        let link_id_before = symlink_dev_ino(link_path)?;
        let bundle_id_before = symlink_dev_ino(bundle_path)?;
        if followed_dev_ino(link_path)? != bundle_id_before {
            return Err("symlink followed inode mismatch before replacement".into());
        }

        let mut updated = bundle_bytes;
        updated.extend_from_slice(marker_comment);
        let (before, bundle_after) =
            replace_staged_regular_file_new_inode(&bundle_guard, &updated, bundle_mode)?;
        if before != bundle_id_before
            || symlink_dev_ino(link_path)? != link_id_before
            || fs::read_link(link_path)? != bundle_path
            || !fs::symlink_metadata(bundle_path)?.file_type().is_file()
            || followed_dev_ino(link_path)? != bundle_after
        {
            return Err("symlink or bundle identity mismatch after replacement".into());
        }

        let _ = reload_and_assert_committed(
            srv,
            &site_kdl(port, &tls, &tree, &tree.join("v1")),
            "SERVED-v1\n",
        )?;
        tmp.cleanup()
    })();

    let stop_result = match server.take() {
        Some(srv) => srv.stop(),
        None => Ok(()),
    };
    let restore_link = link_guard.restore();
    let restore_bundle = bundle_guard.restore();
    combine_results(
        combine_results(combine_results(body_result, stop_result), restore_link),
        restore_bundle,
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_resolv_conf_regular_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_resolv_conf_regular_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "resolv-regular",
                Path::new(RESOLV_CONF),
                Some(b"nameserver 127.0.0.53\n"),
                &[],
                ExpectedReload::RestartRequired(RESOLV_CONF),
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_resolv_conf_symlink_target_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_resolv_conf_symlink_target_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;

            let mut dirs = CreatedDirsGuard::new();
            dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
            fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
            let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
            let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;

            let mut server: Option<ServerHandle> = None;
            let body_result = (|| -> TestResult {
                let seed = resolv_guard.read_initial_bytes_or(b"nameserver 127.0.0.53\n")?;
                stub_guard.stage_regular_file(&seed, Some(0o644))?;
                resolv_guard.stage_symlink(Path::new(SYSTEMD_STUB_RESOLV))?;
                if !fs::symlink_metadata(RESOLV_CONF)?.file_type().is_symlink() {
                    return Err("/etc/resolv.conf must be a symlink".into());
                }

                let tmp = TempDirGuard::new("resolv-symlink-target")?;
                let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1"])?;
                let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
                let port = pick_free_port()?;

                let srv = server.insert(spawn_server(
                    &tmp.path().join("srv"),
                    &site_kdl(port, &tls, &tree, &tree.join("v0")),
                    port,
                    Arc::clone(&tls.client_cfg),
                    &[],
                )?);
                let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v0\n")?;
                let _ = reload_and_assert_committed(
                    srv,
                    &site_kdl(port, &tls, &tree, &tree.join("v-pre")),
                    "SERVED-v-pre\n",
                )?;

                let link_id_before = symlink_dev_ino(Path::new(RESOLV_CONF))?;
                let mut updated = seed;
                updated.extend_from_slice(b"\n# miraserve-symlink-target-replace\n");
                let (_, target_after) =
                    replace_staged_regular_file_new_inode(&stub_guard, &updated, Some(0o644))?;
                if symlink_dev_ino(Path::new(RESOLV_CONF))? != link_id_before
                    || fs::read_link(RESOLV_CONF)? != Path::new(SYSTEMD_STUB_RESOLV)
                    || followed_dev_ino(Path::new(RESOLV_CONF))? != target_after
                {
                    return Err(
                        "resolv.conf symlink identity mismatch after target replacement".into(),
                    );
                }

                let expected_paths = format!("{RESOLV_CONF}, {SYSTEMD_STUB_RESOLV}");
                assert_reload_restart_required(
                    srv,
                    &site_kdl(port, &tls, &tree, &tree.join("v1")),
                    &expected_paths,
                    "resolv-symlink-target",
                    || {
                        let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v-pre\n")?;
                        Ok(())
                    },
                )?;
                tmp.cleanup()
            })();

            let stop_result = match server.take() {
                Some(srv) => srv.stop(),
                None => Ok(()),
            };
            let r1 = resolv_guard.restore();
            let r2 = stub_guard.restore();
            let r3 = dirs.cleanup();
            combine_results(
                combine_results(
                    combine_results(combine_results(body_result, stop_result), r1),
                    r2,
                ),
                r3,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_resolv_conf_symlink_retarget_reload() -> TestResult {
    run_in_private_fixture(
        "linux_resolv_conf_symlink_retarget_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;

            let mut dirs = CreatedDirsGuard::new();
            dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
            fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
            let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
            let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;
            let mut upstream_guard = PathStateGuard::capture(SYSTEMD_UPSTREAM_RESOLV)?;

            let mut server: Option<ServerHandle> = None;
            let body_result = (|| -> TestResult {
                let seed = resolv_guard.read_initial_bytes_or(b"nameserver 127.0.0.53\n")?;
                let mut upstream_seed = seed.clone();
                upstream_seed.extend_from_slice(b"\n# upstream-resolv\n");
                stub_guard.stage_regular_file(&seed, Some(0o644))?;
                upstream_guard.stage_regular_file(&upstream_seed, Some(0o644))?;
                resolv_guard.stage_symlink(Path::new(SYSTEMD_STUB_RESOLV))?;

                let tmp = TempDirGuard::new("resolv-symlink-retarget")?;
                let tree = setup_versioned_roots(tmp.path(), &["v0", "v-pre", "v1"])?;
                let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
                let port = pick_free_port()?;

                let srv = server.insert(spawn_server(
                    &tmp.path().join("srv"),
                    &site_kdl(port, &tls, &tree, &tree.join("v0")),
                    port,
                    Arc::clone(&tls.client_cfg),
                    &[],
                )?);
                let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v0\n")?;
                let _ = reload_and_assert_committed(
                    srv,
                    &site_kdl(port, &tls, &tree, &tree.join("v-pre")),
                    "SERVED-v-pre\n",
                )?;

                let before_followed = followed_dev_ino(Path::new(RESOLV_CONF))?;
                let stub_id_before = symlink_dev_ino(Path::new(SYSTEMD_STUB_RESOLV))?;
                replace_staged_symlink_atomically(
                    &resolv_guard,
                    Path::new(SYSTEMD_UPSTREAM_RESOLV),
                )?;
                let after_followed = followed_dev_ino(Path::new(RESOLV_CONF))?;
                if fs::read_link(RESOLV_CONF)? != Path::new(SYSTEMD_UPSTREAM_RESOLV)
                    || symlink_dev_ino(Path::new(SYSTEMD_STUB_RESOLV))? != stub_id_before
                    || before_followed == after_followed
                {
                    return Err("resolv.conf symlink retarget identity mismatch".into());
                }

                let expected_paths = format!("{RESOLV_CONF}, {SYSTEMD_UPSTREAM_RESOLV}");
                assert_reload_restart_required(
                    srv,
                    &site_kdl(port, &tls, &tree, &tree.join("v1")),
                    &expected_paths,
                    "resolv-symlink-retarget",
                    || {
                        let _ = srv.assert_https_200_body("app.example", "/", "SERVED-v-pre\n")?;
                        Ok(())
                    },
                )?;
                tmp.cleanup()
            })();

            let stop_result = match server.take() {
                Some(srv) => srv.stop(),
                None => Ok(()),
            };
            let r1 = resolv_guard.restore();
            let r2 = upstream_guard.restore();
            let r3 = stub_guard.restore();
            let r4 = dirs.cleanup();
            combine_results(
                combine_results(
                    combine_results(
                        combine_results(combine_results(body_result, stop_result), r1),
                        r2,
                    ),
                    r3,
                ),
                r4,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_hosts_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_hosts_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "hosts",
                Path::new(HOSTS_PATH),
                Some(b"127.0.0.1 localhost\n"),
                &[],
                ExpectedReload::RestartRequired(HOSTS_PATH),
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_nsswitch_conf_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_nsswitch_conf_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "nsswitch",
                Path::new(NSSWITCH_CONF),
                Some(b"hosts: files dns\n"),
                &[],
                ExpectedReload::Committed,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_gai_conf_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_gai_conf_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "gai",
                Path::new(GAI_CONF),
                Some(b"# gai.conf\n"),
                &[],
                ExpectedReload::Committed,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_ca_bundle_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_ca_bundle_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "ca-bundle",
                Path::new(CA_BUNDLE_PATH),
                None,
                &[],
                ExpectedReload::Committed,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_openssl_cnf_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_openssl_cnf_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "openssl-cnf",
                Path::new(OPENSSL_CNF),
                Some(b"openssl_conf = openssl_init\n"),
                &[],
                ExpectedReload::RestartRequired(OPENSSL_CNF),
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_ssl_cert_pem_regular_and_symlink_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_ssl_cert_pem_regular_and_symlink_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            let ca_bytes = fs::read(CA_BUNDLE_PATH)?;
            run_regular_file_case(
                fixture,
                "ssl-cert-pem-regular",
                Path::new(SSL_CERT_PEM),
                Some(&ca_bytes),
                &[],
                ExpectedReload::RestartRequired(SSL_CERT_PEM),
            )?;

            run_symlink_cert_bundle_case(
                fixture,
                "ssl-cert-pem-symlink",
                Path::new(SSL_CERT_PEM),
                Path::new(CA_BUNDLE_PATH),
                b"# ca bundle\n",
                b"\n# miraserve-ssl-cert-pem-symlink-test\n",
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_pki_tls_cert_pem_regular_and_symlink_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_pki_tls_cert_pem_regular_and_symlink_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            let mut dirs_a = CreatedDirsGuard::new();
            dirs_a.ensure_dir(fixture, Path::new(PKI_TLS_DIR))?;
            let res_a = run_regular_file_case(
                fixture,
                "pki-tls-cert-pem-regular",
                Path::new(PKI_TLS_CERT_PEM),
                Some(b"# pki cert bundle\n"),
                &[],
                ExpectedReload::RestartRequired(PKI_TLS_CERT_PEM),
            );
            combine_results(res_a, dirs_a.cleanup())?;

            let mut dirs_b = CreatedDirsGuard::new();
            dirs_b.ensure_dir(fixture, Path::new(PKI_TLS_DIR))?;
            dirs_b.ensure_dir(fixture, Path::new(PKI_CA_TRUST_PEM_DIR))?;
            let res_b = run_symlink_cert_bundle_case(
                fixture,
                "pki-tls-cert-pem-symlink",
                Path::new(PKI_TLS_CERT_PEM),
                Path::new(PKI_CA_TRUST_BUNDLE),
                b"# pki ca-trust bundle\n",
                b"\n# miraserve-pki-symlink-test\n",
            );
            combine_results(res_b, dirs_b.cleanup())
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_ca_certificates_conf_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_ca_certificates_conf_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_regular_file_case(
                fixture,
                "ca-certificates-conf-default",
                Path::new(CA_CERTIFICATES_CONF),
                Some(b"# ca-certificates.conf\n"),
                &[],
                ExpectedReload::Committed,
            )?;

            run_regular_file_case(
                fixture,
                "ca-certificates-conf-ssl-env",
                Path::new(CA_CERTIFICATES_CONF),
                Some(b"# ca-certificates.conf\n"),
                &[("SSL_CERT_FILE", CA_BUNDLE_PATH)],
                ExpectedReload::RestartRequired(CA_CERTIFICATES_CONF),
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_etc_ca_directory_entries_replacement_reload() -> TestResult {
    run_in_private_fixture(
        "linux_etc_ca_directory_entries_replacement_reload",
        FixtureIsolation::MountOnly,
        |fixture| {
            let mut dirs_ca = CreatedDirsGuard::new();
            dirs_ca.ensure_dir(fixture, Path::new(CA_CERTIFICATES_DIR))?;
            let ca_entry = Path::new(CA_CERTIFICATES_DIR).join("miraserve-probe.conf");
            let res_ca = run_regular_file_case(
                fixture,
                "etc-ca-certificates-dir-entry",
                &ca_entry,
                Some(b"# probe\n"),
                &[],
                ExpectedReload::Committed,
            );
            combine_results(res_ca, dirs_ca.cleanup())?;

            let mut dirs_pki = CreatedDirsGuard::new();
            dirs_pki.ensure_dir(fixture, Path::new(PKI_TLS_CERTS_DIR))?;
            let pki_bundle = Path::new(PKI_TLS_CERTS_DIR).join("ca-bundle.crt");
            let res_pki = run_regular_file_case(
                fixture,
                "etc-pki-tls-certs-dir-entry",
                &pki_bundle,
                Some(b"# probe bundle\n"),
                &[],
                ExpectedReload::Committed,
            );
            combine_results(res_pki, dirs_pki.cleanup())
        },
    )
}

struct ResolverPair {
    spec: &'static ResolverTargetSpec,
    dns: DnsFixture,
    upstream: UpstreamHttpFixture,
}

impl ResolverPair {
    fn shutdown(&mut self) -> TestResult {
        let up_res = self.upstream.shutdown();
        let dns_res = self.dns.shutdown();
        combine_results(up_res, dns_res)
    }
}

fn verify_hosts_absent_upstream() -> TestResult {
    let hosts = fs::read_to_string(HOSTS_PATH)
        .map_err(|err| format!("failed to read {HOSTS_PATH}: {err}"))?;
    if hosts.contains(UPSTREAM_FIXTURE_HOST) {
        return Err(format!("{HOSTS_PATH} unexpectedly contains {UPSTREAM_FIXTURE_HOST}").into());
    }
    Ok(())
}

fn assert_proxy_request_via_pair(
    srv: &ServerHandle,
    pair: &ResolverPair,
    expected_gen: &str,
    context: &str,
) -> TestResult {
    let a_before = pair.dns.a_replies_sent();
    let served_before = pair.upstream.valid_requests_served();
    let resp = srv.assert_https_200_body("app.example", "/", pair.spec.body)?;
    let got_gen = resp.single_header("x-fixture-gen")?;
    if got_gen != expected_gen {
        return Err(format!(
            "{context}: X-Fixture-Gen mismatch: expected {expected_gen:?}, got {got_gen:?}"
        )
        .into());
    }
    if !pair.dns.wait_for_a_reply_after(a_before) {
        return Err(format!(
            "{context}: responder {} did not send an A reply for {UPSTREAM_FIXTURE_HOST}",
            pair.spec.dns_addr
        )
        .into());
    }
    if !pair.upstream.wait_for_valid_request_after(served_before) {
        return Err(format!(
            "{context}: upstream for {} did not serve a valid request",
            pair.spec.nameserver_ip
        )
        .into());
    }
    Ok(())
}

fn assert_proxy_502_via_fallback(srv: &ServerHandle, fallback_dns: &DnsFixture) -> TestResult {
    let fallback_a_before = fallback_dns.a_replies_sent();
    let _ = srv.assert_https_502_body("app.example", "/")?;
    if !fallback_dns.wait_for_a_reply_after(fallback_a_before) {
        return Err("fallback responder did not send an A NXDOMAIN reply".into());
    }
    Ok(())
}

fn start_resolver_pairs(
    specs: &'static [ResolverTargetSpec],
) -> Result<(u16, Vec<ResolverPair>), Box<dyn std::error::Error>> {
    let mut pairs = Vec::with_capacity(specs.len());
    let mut shared_port: u16 = 0;
    for spec in specs {
        let upstream = UpstreamHttpFixture::start(spec.upstream_ip, shared_port, spec.body)?;
        if shared_port == 0 {
            shared_port = upstream.port();
        }
        let dns = DnsFixture::start(
            spec.dns_addr,
            UPSTREAM_FIXTURE_HOST,
            DnsResponderMode::ResolveIpv4(spec.upstream_ip),
        )?;
        dns.verify_self(UPSTREAM_FIXTURE_HOST)?;
        pairs.push(ResolverPair {
            spec,
            dns,
            upstream,
        });
    }
    Ok((shared_port, pairs))
}

fn shutdown_resolver_pairs(pairs: &mut [ResolverPair]) -> TestResult {
    let mut acc: TestResult = Ok(());
    for pair in pairs.iter_mut().rev() {
        acc = combine_results(acc, pair.shutdown());
    }
    acc
}

fn replace_stub_and_verify_link(
    stub_guard: &PathStateGuard,
    link_id_before: DevIno,
    nameserver_ip: &str,
) -> TestResult {
    let content = resolv_conf_bytes(nameserver_ip);
    let (_, stub_after) = replace_staged_regular_file_new_inode(stub_guard, &content, Some(0o644))?;
    if symlink_dev_ino(Path::new(RESOLV_CONF))? != link_id_before
        || fs::read_link(RESOLV_CONF)? != Path::new(SYSTEMD_STUB_RESOLV)
        || followed_dev_ino(Path::new(RESOLV_CONF))? != stub_after
    {
        return Err("resolv.conf symlink or target identity mismatch after replacement".into());
    }
    Ok(())
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_proxy_resolv_symlink_target_replacement_without_read_tree() -> TestResult {
    run_in_private_fixture(
        "linux_proxy_resolv_symlink_target_replacement_without_read_tree",
        FixtureIsolation::MountAndNet,
        |fixture| {
            fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;
            verify_hosts_absent_upstream()?;

            let mut dirs = CreatedDirsGuard::new();
            dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
            fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
            let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
            let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;

            let primary_specs = RESOLVER_TARGETS
                .get(..1)
                .ok_or("missing primary resolver spec")?;
            let (upstream_port, mut pairs) = start_resolver_pairs(primary_specs)?;
            let mut fallback_dns = DnsFixture::start(
                FALLBACK_DNS_ADDR,
                UPSTREAM_FIXTURE_HOST,
                DnsResponderMode::NxDomainAll,
            )?;
            let mut server: Option<ServerHandle> = None;

            let body_result = (|| -> TestResult {
                fallback_dns.verify_self(UPSTREAM_FIXTURE_HOST)?;
                let primary_pair = pairs.first().ok_or("missing primary resolver pair")?;
                let initial_resolv = resolv_conf_bytes(primary_pair.spec.nameserver_ip);
                stub_guard.stage_regular_file(&initial_resolv, Some(0o644))?;
                resolv_guard.stage_symlink(Path::new(SYSTEMD_STUB_RESOLV))?;
                let link_id_before = symlink_dev_ino(Path::new(RESOLV_CONF))?;

                let tmp = TempDirGuard::new("proxy-resolv-no-read-tree")?;
                let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
                let port = pick_free_port()?;

                let srv = server.insert(spawn_server(
                    &tmp.path().join("srv"),
                    &proxy_site_kdl(port, &tls, upstream_port, None, "v0"),
                    port,
                    Arc::clone(&tls.client_cfg),
                    &[],
                )?);

                // Initial baseline and control reload before replacement.
                srv.assert_proxy_gen_route("v0")?;
                assert_proxy_request_via_pair(srv, primary_pair, "v0", "initial baseline")?;

                let _ = reload_and_assert_committed_status(
                    srv,
                    &proxy_site_kdl(port, &tls, upstream_port, None, "v-pre"),
                    "proxy-resolv-no-read-tree-pre",
                )?;
                srv.assert_proxy_gen_route("v-pre")?;
                assert_proxy_request_via_pair(srv, primary_pair, "v-pre", "control reload")?;

                // Replace symlink target and verify post-replacement lookup and reload refusal.
                replace_stub_and_verify_link(
                    &stub_guard,
                    link_id_before,
                    primary_pair.spec.nameserver_ip,
                )?;

                assert_proxy_502_via_fallback(srv, &fallback_dns)?;
                srv.assert_proxy_gen_route("v-pre")?;

                let expected_paths = format!("{RESOLV_CONF}, {SYSTEMD_STUB_RESOLV}");
                assert_reload_restart_required(
                    srv,
                    &proxy_site_kdl(port, &tls, upstream_port, None, "v1"),
                    &expected_paths,
                    "proxy-resolv-no-read-tree",
                    || srv.assert_proxy_gen_route("v-pre"),
                )?;
                tmp.cleanup()
            })();

            let stop_result = match server.take() {
                Some(srv) => srv.stop(),
                None => Ok(()),
            };
            let fb_res = fallback_dns.shutdown();
            let pairs_res = shutdown_resolver_pairs(&mut pairs);
            let r1 = resolv_guard.restore();
            let r2 = stub_guard.restore();
            let r3 = dirs.cleanup();
            combine_results(
                combine_results(
                    combine_results(
                        combine_results(
                            combine_results(combine_results(body_result, stop_result), fb_res),
                            pairs_res,
                        ),
                        r1,
                    ),
                    r2,
                ),
                r3,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_proxy_resolv_symlink_target_replacement_with_read_tree() -> TestResult {
    run_in_private_fixture(
        "linux_proxy_resolv_symlink_target_replacement_with_read_tree",
        FixtureIsolation::MountAndNet,
        |fixture| {
            fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;
            verify_hosts_absent_upstream()?;

            let mut dirs = CreatedDirsGuard::new();
            dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
            fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
            let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
            let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;

            let (upstream_port, mut pairs) = start_resolver_pairs(&RESOLVER_TARGETS)?;
            let mut server: Option<ServerHandle> = None;

            let body_result = (|| -> TestResult {
                let first_pair = pairs.first().ok_or("missing initial resolver pair")?;
                let initial_resolv = resolv_conf_bytes(first_pair.spec.nameserver_ip);
                stub_guard.stage_regular_file(&initial_resolv, Some(0o644))?;
                resolv_guard.stage_symlink(Path::new(SYSTEMD_STUB_RESOLV))?;
                let link_id_before = symlink_dev_ino(Path::new(RESOLV_CONF))?;

                let tmp = TempDirGuard::new("proxy-resolv-with-read-tree")?;
                let tls = generate_cert(&tmp.path().join("tls"), &["app.example"])?;
                let port = pick_free_port()?;

                let srv = server.insert(spawn_server(
                    &tmp.path().join("srv"),
                    &proxy_site_kdl(port, &tls, upstream_port, Some(SYSTEMD_RESOLVE_DIR), "v0"),
                    port,
                    Arc::clone(&tls.client_cfg),
                    &[],
                )?);

                srv.assert_proxy_gen_route("v0")?;
                assert_proxy_request_via_pair(srv, first_pair, "v0", "initial baseline")?;

                // Round 1 keeps the same nameserver content as startup; rounds 2-4 each switch to
                // a distinct nameserver and upstream answer before reloading.
                let rounds: [(usize, &str, &str); 4] = [
                    (0, "v0", "v1"),
                    (1, "v1", "v2"),
                    (2, "v2", "v3"),
                    (3, "v3", "v4"),
                ];
                for (round_idx, (pair_idx, prev_label, next_label)) in
                    rounds.into_iter().enumerate()
                {
                    let round = round_idx + 1;
                    let pair = pairs
                        .get(pair_idx)
                        .ok_or_else(|| format!("missing resolver pair {pair_idx}"))?;
                    replace_stub_and_verify_link(
                        &stub_guard,
                        link_id_before,
                        pair.spec.nameserver_ip,
                    )?;

                    assert_proxy_request_via_pair(
                        srv,
                        pair,
                        prev_label,
                        &format!("round {round} pre-reload"),
                    )?;

                    let _ = reload_and_assert_committed_status(
                        srv,
                        &proxy_site_kdl(
                            port,
                            &tls,
                            upstream_port,
                            Some(SYSTEMD_RESOLVE_DIR),
                            next_label,
                        ),
                        &format!("round {round} {next_label}"),
                    )?;
                    srv.assert_proxy_gen_route(next_label)?;
                    assert_proxy_request_via_pair(
                        srv,
                        pair,
                        next_label,
                        &format!("round {round} post-reload"),
                    )?;
                }
                tmp.cleanup()
            })();

            let stop_result = match server.take() {
                Some(srv) => srv.stop(),
                None => Ok(()),
            };
            let pairs_res = shutdown_resolver_pairs(&mut pairs);
            let r1 = resolv_guard.restore();
            let r2 = stub_guard.restore();
            let r3 = dirs.cleanup();
            combine_results(
                combine_results(
                    combine_results(combine_results(body_result, stop_result), pairs_res),
                    r1,
                ),
                combine_results(r2, r3),
            )
        },
    )
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckJsonReport {
    valid: bool,
    strict: bool,
    source: String,
    summary: Option<serde_json::Value>,
    errors: Vec<serde_json::Value>,
    warnings: Vec<serde_json::Value>,
    #[serde(default)]
    notes: Vec<String>,
    #[serde(default)]
    io_error: Option<String>,
    #[serde(default)]
    config: Option<serde_json::Value>,
}

fn parse_check_json(out: &Output) -> Result<CheckJsonReport, Box<dyn std::error::Error>> {
    let raw: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    if !raw.is_object() {
        return Err(format!(
            "check JSON report must be a top-level object, got: {}",
            String::from_utf8_lossy(&out.stdout)
        )
        .into());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn check_fs_site_kdl(
    tls: &TlsFixture,
    root: &Path,
    read_trees: &[&str],
    compat_tls_1_2: bool,
) -> String {
    let mut read_tree_lines = String::new();
    for tree in read_trees {
        let _ = write!(&mut read_tree_lines, "\n        read-tree \"{tree}\"");
    }
    let site_tls_block = if compat_tls_1_2 {
        "\n    tls {\n        compat-tls-1-2 #true\n    }"
    } else {
        ""
    };
    format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "{cert}"
        key "{key}"
    }}
    sandbox {{
        landlock #true
        seccomp "strict"{read_tree_lines}
    }}
}}
site "app.example" {{
    security-headers "strict"{site_tls_block}
    root "{root}"
}}
"#,
        cert = tls.cert.display(),
        key = tls.key.display(),
        root = root.display(),
    )
}

fn prepare_check_fs_site_fixture(
    tmp: &TempDirGuard,
) -> Result<(TlsFixture, PathBuf), Box<dyn std::error::Error>> {
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o750))?;
    let tls_dir = tmp.path().join("tls");
    let tls = generate_cert(&tls_dir, &["app.example"])?;
    fs::set_permissions(&tls_dir, fs::Permissions::from_mode(0o750))?;
    fs::set_permissions(&tls.cert, fs::Permissions::from_mode(0o640))?;
    fs::set_permissions(&tls.key, fs::Permissions::from_mode(0o600))?;
    let www = tmp.path().join("www");
    fs::create_dir_all(&www)?;
    fs::set_permissions(&www, fs::Permissions::from_mode(0o750))?;
    fs::write(www.join("index.html"), b"<h1>ok</h1>\n")?;
    Ok((tls, www))
}

fn run_check_fs(
    cfg_path: &Path,
    extra_args: &[&str],
) -> Result<Output, Box<dyn std::error::Error>> {
    let mut cmd = Command::new(candidate_bin());
    cmd.arg("check").arg("--fs").args(extra_args).arg(cfg_path);
    Ok(cmd.output()?)
}

fn assert_check_fs_valid_text_output(
    out: &Output,
    expected_note_count: usize,
    context: &str,
) -> TestResult {
    let stdout = String::from_utf8(out.stdout.clone())?;
    let stderr = String::from_utf8(out.stderr.clone())?;
    if out.status.code() != Some(0) {
        return Err(format!(
            "{context}: expected exit 0, got {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            out.status.code()
        )
        .into());
    }
    if !stdout.contains("is valid") {
        return Err(format!("{context}: expected valid summary in stdout:\n{stdout}").into());
    }
    let matched_lines = stdout
        .lines()
        .filter(|line| *line == SYSTEMD_RESOLVED_NOTE_LINE)
        .count();
    let total_note_lines = stdout
        .lines()
        .filter(|line| line.starts_with("note: "))
        .count();
    if matched_lines != expected_note_count || total_note_lines != expected_note_count {
        return Err(format!(
            "{context}: expected {expected_note_count} resolver note line(s) in stdout, got matched={matched_lines} total_notes={total_note_lines}\nstdout:\n{stdout}"
        )
        .into());
    }
    if expected_note_count == 0 && stdout.contains(SYSTEMD_RESOLVED_NOTE_TEXT) {
        return Err(
            format!("{context}: unexpected resolver note text in stdout:\n{stdout}").into(),
        );
    }
    if !stderr.is_empty() {
        return Err(format!("{context}: expected empty stderr, got:\n{stderr}").into());
    }
    Ok(())
}

fn assert_check_fs_valid_json_output(
    out: &Output,
    cfg_path: &Path,
    expected_notes: &[&str],
    context: &str,
) -> TestResult {
    let stderr = String::from_utf8(out.stderr.clone())?;
    if out.status.code() != Some(0) {
        return Err(format!(
            "{context}: expected exit 0, got {:?}\nstdout:\n{}\nstderr:\n{stderr}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        )
        .into());
    }
    if !stderr.is_empty() {
        return Err(format!("{context}: expected empty stderr, got:\n{stderr}").into());
    }
    let report = parse_check_json(out)?;
    let expected_vec: Vec<String> = expected_notes.iter().map(|s| (*s).to_owned()).collect();
    if !report.valid
        || report.strict
        || report.source != cfg_path.display().to_string()
        || report.summary.is_none()
        || !report.errors.is_empty()
        || !report.warnings.is_empty()
        || report.notes != expected_vec
        || report.io_error.is_some()
        || report.config.is_some()
    {
        return Err(format!(
            "{context}: unexpected JSON check report: {report:?} (expected notes={expected_vec:?})"
        )
        .into());
    }
    Ok(())
}

fn stage_systemd_resolv_symlink(
    stub_guard: &mut PathStateGuard,
    resolv_guard: &mut PathStateGuard,
) -> TestResult {
    stub_guard.stage_regular_file(&resolv_conf_bytes("127.0.0.53"), Some(0o644))?;
    resolv_guard.stage_symlink(Path::new(SYSTEMD_STUB_RESOLV))?;
    if fs::read_link(RESOLV_CONF)? != Path::new(SYSTEMD_STUB_RESOLV)
        || fs::canonicalize(RESOLV_CONF)? != Path::new(SYSTEMD_STUB_RESOLV)
    {
        return Err(
            "failed to stage /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf".into(),
        );
    }
    Ok(())
}

fn run_check_fs_symlink_suppressed_case(
    fixture: &PrivateFixture,
    label: &str,
    covering_read_tree: &str,
) -> TestResult {
    fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;
    let mut dirs = CreatedDirsGuard::new();
    dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
    fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
    let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
    let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;

    let body_result = (|| -> TestResult {
        stage_systemd_resolv_symlink(&mut stub_guard, &mut resolv_guard)?;
        let tmp = TempDirGuard::new(label)?;
        let (tls, www) = prepare_check_fs_site_fixture(&tmp)?;
        let cfg_path = tmp.path().join("covered.kdl");
        fs::write(
            &cfg_path,
            check_fs_site_kdl(&tls, &www, &[covering_read_tree], false),
        )?;

        let text_out = run_check_fs(&cfg_path, &[])?;
        assert_check_fs_valid_text_output(&text_out, 0, &format!("{label} text"))?;

        let json_out = run_check_fs(&cfg_path, &["--format", "json"])?;
        assert_check_fs_valid_json_output(&json_out, &cfg_path, &[], &format!("{label} json"))?;

        tmp.cleanup()
    })();

    let r1 = resolv_guard.restore();
    let r2 = stub_guard.restore();
    let r3 = dirs.cleanup();
    combine_results(combine_results(combine_results(body_result, r1), r2), r3)
}

fn assert_check_fs_strict_warn_output(
    cfg_path: &Path,
    expected_json_notes: &[&str],
    baseline_codes: Option<(Option<i32>, Option<i32>)>,
    context: &str,
) -> Result<(Option<i32>, Option<i32>), Box<dyn std::error::Error>> {
    let text_out = run_check_fs(cfg_path, &["--strict"])?;
    let json_out = run_check_fs(cfg_path, &["--strict", "--format", "json"])?;
    let text_code = text_out.status.code();
    let json_code = json_out.status.code();
    if text_code != Some(1) || json_code != Some(1) {
        return Err(format!(
            "{context}: expected exit 1 for strict-warn text/json, got text={text_code:?}, json={json_code:?}"
        )
        .into());
    }
    if let Some((base_text_code, base_json_code)) = baseline_codes
        && (text_code != base_text_code || json_code != base_json_code)
    {
        return Err(format!(
            "{context}: exit status changed with symlink: text baseline={base_text_code:?} vs {text_code:?}; json baseline={base_json_code:?} vs {json_code:?}"
        )
        .into());
    }
    let text_stdout = String::from_utf8(text_out.stdout)?;
    let text_stderr = String::from_utf8(text_out.stderr)?;
    if !text_stdout.is_empty() || text_stderr.contains(SYSTEMD_RESOLVED_NOTE_TEXT) {
        return Err(format!(
            "{context}: strict-warn text unexpectedly emitted resolver note:\nstdout:\n{text_stdout}\nstderr:\n{text_stderr}"
        )
        .into());
    }
    let json_stderr = String::from_utf8(json_out.stderr.clone())?;
    if !json_stderr.is_empty() {
        return Err(format!(
            "{context}: expected empty stderr for JSON check, got:\n{json_stderr}"
        )
        .into());
    }
    let report = parse_check_json(&json_out)?;
    let expected_vec: Vec<String> = expected_json_notes
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if report.valid
        || !report.strict
        || report.source != cfg_path.display().to_string()
        || report.summary.is_none()
        || !report.errors.is_empty()
        || report.warnings.is_empty()
        || report.notes != expected_vec
        || report.io_error.is_some()
        || report.config.is_some()
    {
        return Err(format!(
            "{context}: unexpected strict-warn JSON report: {report:?} (expected notes={expected_vec:?})"
        )
        .into());
    }
    Ok((text_code, json_code))
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_check_fs_systemd_resolved_note_without_covering_read_tree() -> TestResult {
    run_in_private_fixture(
        "linux_check_fs_systemd_resolved_note_without_covering_read_tree",
        FixtureIsolation::MountOnly,
        |fixture| {
            fixture.verify_target_replaceable(Path::new(RESOLV_CONF))?;
            let mut dirs = CreatedDirsGuard::new();
            dirs.ensure_dir(fixture, Path::new(SYSTEMD_RESOLVE_DIR))?;
            fixture.verify_target_replaceable(Path::new(SYSTEMD_STUB_RESOLV))?;
            let mut resolv_guard = PathStateGuard::capture(RESOLV_CONF)?;
            let mut stub_guard = PathStateGuard::capture(SYSTEMD_STUB_RESOLV)?;

            let body_result = (|| -> TestResult {
                if !fs::symlink_metadata(RESOLV_CONF)?.file_type().is_file() {
                    return Err(
                        "expected baseline /etc/resolv.conf in fixture to be a regular file".into(),
                    );
                }
                let tmp = TempDirGuard::new("check-fs-resolv-no-read-tree")?;
                let (tls, www) = prepare_check_fs_site_fixture(&tmp)?;
                let valid_cfg = tmp.path().join("valid.kdl");
                fs::write(&valid_cfg, check_fs_site_kdl(&tls, &www, &[], false))?;
                let strict_warn_cfg = tmp.path().join("strict-warn.kdl");
                fs::write(&strict_warn_cfg, check_fs_site_kdl(&tls, &www, &[], true))?;

                // Baseline without the /etc/resolv.conf symlink.
                let base_text = run_check_fs(&valid_cfg, &[])?;
                assert_check_fs_valid_text_output(&base_text, 0, "baseline valid text")?;
                let base_json = run_check_fs(&valid_cfg, &["--format", "json"])?;
                assert_check_fs_valid_json_output(
                    &base_json,
                    &valid_cfg,
                    &[],
                    "baseline valid json",
                )?;
                let base_strict_codes = assert_check_fs_strict_warn_output(
                    &strict_warn_cfg,
                    &[],
                    None,
                    "baseline strict-warn",
                )?;

                // Stage /etc/resolv.conf -> /run/systemd/resolve/stub-resolv.conf inside the fixture.
                stage_systemd_resolv_symlink(&mut stub_guard, &mut resolv_guard)?;

                let sym_text = run_check_fs(&valid_cfg, &[])?;
                if sym_text.status.code() != base_text.status.code() {
                    return Err(format!(
                        "valid text exit status changed with symlink: baseline={:?}, symlink={:?}",
                        base_text.status.code(),
                        sym_text.status.code()
                    )
                    .into());
                }
                assert_check_fs_valid_text_output(&sym_text, 1, "symlink valid text")?;

                let sym_json = run_check_fs(&valid_cfg, &["--format", "json"])?;
                if sym_json.status.code() != base_json.status.code() {
                    return Err(format!(
                        "valid json exit status changed with symlink: baseline={:?}, symlink={:?}",
                        base_json.status.code(),
                        sym_json.status.code()
                    )
                    .into());
                }
                assert_check_fs_valid_json_output(
                    &sym_json,
                    &valid_cfg,
                    &[SYSTEMD_RESOLVED_NOTE_TEXT],
                    "symlink valid json",
                )?;

                // Failing --strict run: exit status unchanged, no resolver note on text stderr,
                // and exactly one resolver note in JSON `notes`.
                let _ = assert_check_fs_strict_warn_output(
                    &strict_warn_cfg,
                    &[SYSTEMD_RESOLVED_NOTE_TEXT],
                    Some(base_strict_codes),
                    "symlink strict-warn",
                )?;

                tmp.cleanup()
            })();

            let r1 = resolv_guard.restore();
            let r2 = stub_guard.restore();
            let r3 = dirs.cleanup();
            combine_results(combine_results(combine_results(body_result, r1), r2), r3)
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_check_fs_systemd_resolved_note_suppressed_by_exact_read_tree() -> TestResult {
    run_in_private_fixture(
        "linux_check_fs_systemd_resolved_note_suppressed_by_exact_read_tree",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_check_fs_symlink_suppressed_case(
                fixture,
                "check-fs-resolv-exact-read-tree",
                SYSTEMD_RESOLVE_DIR,
            )
        },
    )
}

#[test]
#[ignore = "runs inside a private Linux namespace fixture with Landlock enforcement"]
fn linux_check_fs_systemd_resolved_note_suppressed_by_ancestor_read_tree() -> TestResult {
    run_in_private_fixture(
        "linux_check_fs_systemd_resolved_note_suppressed_by_ancestor_read_tree",
        FixtureIsolation::MountOnly,
        |fixture| {
            run_check_fs_symlink_suppressed_case(
                fixture,
                "check-fs-resolv-ancestor-read-tree",
                SYSTEMD_RESOLVE_PARENT_DIR,
            )
        },
    )
}
