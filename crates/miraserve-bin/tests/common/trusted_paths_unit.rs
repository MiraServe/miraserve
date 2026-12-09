//! White-box Linux unit tests for `trusted_paths`: filesystem magic guard, UID-map parser,
//! observer resolution, synthetic identity-mapping failures, leaf/ACME/sticky-symlink decisions,
//! verified-prefix absence, symlink-suffix attribution, and `openat2` kill-filter proof.

use miraserve_config::TrustedSocketProducer;
use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_ctx(
    service_uid: Option<u32>,
    uid_map_ok: bool,
    overflow_uid: Option<u32>,
    protected_symlinks: bool,
) -> Ctx {
    make_ctx_with_producers(
        service_uid,
        uid_map_ok,
        overflow_uid,
        protected_symlinks,
        Vec::new(),
        |_| None,
    )
}

fn make_ctx_with_producers(
    service_uid: Option<u32>,
    uid_map_ok: bool,
    overflow_uid: Option<u32>,
    protected_symlinks: bool,
    producers: Vec<TrustedSocketProducer>,
    resolver: fn(&str) -> Option<u32>,
) -> Ctx {
    Ctx {
        service_uid,
        uid_map_ok,
        overflow_uid,
        protected_symlinks,
        producers: ProducerRegistry::new(producers, resolver),
        accepted_producer: Cell::new(false),
    }
}

/// Creates a temporary root on `tmpfs` (`/dev/shm`, magic `0x01021994`), falling back to `/tmp`
/// if `/dev/shm` is unavailable, so white-box walker tests exercise real kernel syscalls even
/// inside containers whose `/` is `overlayfs`.
fn make_tmpfs_root(tag: &str) -> Result<PathBuf, std::io::Error> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let parent = if Path::new("/dev/shm").is_dir() {
        "/dev/shm"
    } else {
        "/tmp"
    };
    let dir = PathBuf::from(format!(
        "{parent}/ms-tp-unit-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
    Ok(dir)
}

#[derive(Clone)]
struct ProducerWalkInput {
    walk_root: PathBuf,
    logical_dir: PathBuf,
    logical_dir_str: String,
    existing_sock_name: Option<String>,
    service_uid: u32,
    account: String,
}

struct RealProducerFixture {
    input: ProducerWalkInput,
    listener: Option<UnixListener>,
    cleanup_dir: Option<PathBuf>,
}

impl Drop for RealProducerFixture {
    fn drop(&mut self) {
        self.listener = None;
        if let Some(dir) = self.cleanup_dir.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn unique_passwd_accounts(overflow_uid: u32) -> Result<Vec<(String, u32)>, std::io::Error> {
    let content = fs::read_to_string("/etc/passwd")?;
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for line in content.lines() {
        if let Some(name) = line.split(':').next() {
            *counts.entry(name).or_insert(0) += 1;
        }
    }
    let mut out = Vec::new();
    for line in content.lines() {
        let mut fields = line.split(':');
        let (
            Some(name),
            Some(_pw),
            Some(uid_s),
            Some(_gid),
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
        if counts.get(name).copied().unwrap_or(0) != 1
            || name.is_empty()
            || name.len() > 64
            || name.starts_with('-')
            || name.eq_ignore_ascii_case("root")
            || name.bytes().all(|b| b.is_ascii_digit())
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || uid_s.is_empty()
            || uid_s.starts_with('0')
            || !uid_s.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        let Ok(uid) = uid_s.parse::<u32>() else {
            continue;
        };
        if uid != 0 && uid != u32::MAX && uid != overflow_uid {
            out.push((name.to_owned(), uid));
        }
    }
    Ok(out)
}

fn find_host_nonroot_producer_dir(
    accounts: &[(String, u32)],
    euid: u32,
    overflow_uid: u32,
) -> Option<RealProducerFixture> {
    for parent_str in ["/run/user", "/home", "/run", "/var/lib"] {
        let parent = Path::new(parent_str);
        let Ok(parent_handle) = op(CWD, parent, OFlags::DIRECTORY | OFlags::NOFOLLOW) else {
            continue;
        };
        let (Ok(parent_stat), Ok(parent_statfs)) = (fstat(&parent_handle), fstatfs(&parent_handle))
        else {
            continue;
        };
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        let parent_local = is_local_posix_fs(parent_statfs.f_type as u32);
        if parent_stat.st_uid != 0
            || parent_stat.st_uid == overflow_uid
            || (parent_stat.st_mode & 0o1022) != 0
            || !parent_local
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(parent) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Ok(entry_handle) = op(&parent_handle, &name, OFlags::NOFOLLOW) else {
                continue;
            };
            let (Ok(entry_stat), Ok(entry_statfs)) = (fstat(&entry_handle), fstatfs(&entry_handle))
            else {
                continue;
            };
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
            let entry_local = is_local_posix_fs(entry_statfs.f_type as u32);
            let searchable = if entry_stat.st_uid == euid {
                (entry_stat.st_mode & 0o100) != 0
            } else {
                (entry_stat.st_mode & 0o005) == 0o005
            };
            if FileType::from_raw_mode(entry_stat.st_mode) != FileType::Directory
                || entry_stat.st_uid == 0
                || entry_stat.st_uid == overflow_uid
                || (entry_stat.st_mode & 0o022) != 0
                || !entry_local
                || !searchable
            {
                continue;
            }
            if parent
                .join(&name)
                .join("ms-nonexistent-probe.sock")
                .exists()
            {
                continue;
            }
            if let Some((account, uid)) = accounts.iter().find(|(_, uid)| *uid == entry_stat.st_uid)
            {
                let service_uid = if *uid == 998 { 997 } else { 998 };
                let logical = format!("/{name_str}");
                return Some(RealProducerFixture {
                    input: ProducerWalkInput {
                        walk_root: parent.to_path_buf(),
                        logical_dir: PathBuf::from(&logical),
                        logical_dir_str: logical,
                        existing_sock_name: None,
                        service_uid,
                        account: account.clone(),
                    },
                    listener: None,
                    cleanup_dir: None,
                });
            }
        }
    }
    None
}

fn prepare_real_producer_filter_fixture(
    tag: &str,
    euid: u32,
    overflow_uid: u32,
) -> Result<Option<RealProducerFixture>, Box<dyn std::error::Error>> {
    let accounts = unique_passwd_accounts(overflow_uid)?;
    if euid == 0 {
        let (account, prod_uid) = accounts
            .first()
            .cloned()
            .ok_or("no unique non-root /etc/passwd account found")?;
        let tmpfs_root = make_tmpfs_root(tag)?;
        let prod_dir = tmpfs_root.join("prod");
        fs::create_dir_all(&prod_dir)?;
        fs::set_permissions(&prod_dir, fs::Permissions::from_mode(0o750))?;
        rustix::fs::chown(
            &prod_dir,
            Some(rustix::fs::Uid::from_raw(prod_uid)),
            Some(rustix::fs::Gid::from_raw(prod_uid)),
        )
        .map_err(std::io::Error::from)?;
        let sock_path = prod_dir.join("fpm.sock");
        let listener = UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660))?;
        rustix::fs::chown(
            &sock_path,
            Some(rustix::fs::Uid::from_raw(prod_uid)),
            Some(rustix::fs::Gid::from_raw(prod_uid)),
        )
        .map_err(std::io::Error::from)?;
        let service_uid = if prod_uid == 998 { 997 } else { 998 };
        return Ok(Some(RealProducerFixture {
            input: ProducerWalkInput {
                walk_root: tmpfs_root.clone(),
                logical_dir: PathBuf::from("/prod"),
                logical_dir_str: "/prod".to_owned(),
                existing_sock_name: Some("fpm.sock".to_owned()),
                service_uid,
                account,
            },
            listener: Some(listener),
            cleanup_dir: Some(tmpfs_root),
        }));
    }

    if std::env::var("MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS").as_deref() == Ok("1") {
        return Err(
            "MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 requires root (euid 0) so chown and \
             both existing-socket and absent-socket producer walks execute"
                .into(),
        );
    }

    if let Some(found) = find_host_nonroot_producer_dir(&accounts, euid, overflow_uid) {
        return Ok(Some(found));
    }

    Ok(None)
}

fn build_openat2_kill_filter() -> Result<seccompiler::BpfProgram, Box<dyn std::error::Error>> {
    use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
    use std::collections::BTreeMap;

    const SYS_OPENAT2: i64 = 437;
    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    let mut rules = BTreeMap::new();
    rules.insert(SYS_OPENAT2, Vec::new());
    if arch == TargetArch::x86_64 {
        rules.insert(SYS_OPENAT2 | 0x4000_0000, Vec::new());
    }
    Ok(
        SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::KillThread, arch)?
            .try_into()?,
    )
}

fn build_filesystem_mutation_kill_filter()
-> Result<seccompiler::BpfProgram, Box<dyn std::error::Error>> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };
    use std::collections::BTreeMap;

    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let (openat_nr, mutating_nrs): (i64, &[i64]) = match arch {
        TargetArch::aarch64 | TargetArch::riscv64 => (56, &[34, 35, 38, 45, 46, 52, 53, 276, 437]),
        TargetArch::x86_64 => (
            257,
            &[
                2, 76, 77, 82, 83, 85, 87, 90, 91, 258, 263, 264, 268, 316, 437,
            ],
        ),
    };
    for &nr in mutating_nrs {
        rules.insert(nr, Vec::new());
        if arch == TargetArch::x86_64 {
            rules.insert(nr | 0x4000_0000, Vec::new());
        }
    }
    // Also kill on `openat` with O_WRONLY (1), O_RDWR (2), O_CREAT (0o100), or O_TRUNC (0o1000).
    let openat_write_rules = vec![
        SeccompRule::new(vec![SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(0o3),
            1,
        )?])?,
        SeccompRule::new(vec![SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(0o3),
            2,
        )?])?,
        SeccompRule::new(vec![SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(0o100),
            0o100,
        )?])?,
        SeccompRule::new(vec![SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(0o1000),
            0o1000,
        )?])?,
    ];
    rules.insert(openat_nr, openat_write_rules.clone());
    if arch == TargetArch::x86_64 {
        rules.insert(openat_nr | 0x4000_0000, openat_write_rules);
    }
    Ok(
        SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::KillThread, arch)?
            .try_into()?,
    )
}

fn run_real_producer_walk_under_filter(
    input: &ProducerWalkInput,
    resolver: fn(&str) -> Option<u32>,
    calls: &AtomicUsize,
) -> Result<(), String> {
    let producers = vec![TrustedSocketProducer {
        dir: input.logical_dir_str.clone(),
        user: input.account.clone(),
    }];

    // Exercise cold producer acceptance on the role-0 (`socket-tree`) leaf branch of `walk_at`.
    calls.store(0, Ordering::SeqCst);
    let tree_ctx = make_ctx_with_producers(
        Some(input.service_uid),
        true,
        Some(65_534),
        true,
        producers.clone(),
        resolver,
    );
    let tree_res = walk_at(&tree_ctx, &input.walk_root, &input.logical_dir, 0)
        .map_err(|f| format!("producer role 0 failed: {}", f.2))?;
    if tree_res.is_some() {
        return Err(format!(
            "expected Ok(None) for producer role 0, got Ok({tree_res:?})"
        ));
    }
    let tree_calls = calls.load(Ordering::SeqCst);
    if tree_calls != 1 {
        return Err(format!(
            "expected 1 resolver call on cold producer role 0, got {tree_calls}"
        ));
    }
    if !tree_ctx.accepted_producer.get() {
        return Err("expected accepted_producer=true after producer role 0".to_owned());
    }

    // Exercise cold producer acceptance on the role-1 immediate-parent branch of `walk_at`.
    calls.store(0, Ordering::SeqCst);
    let sock_ctx = make_ctx_with_producers(
        Some(input.service_uid),
        true,
        Some(65_534),
        true,
        producers,
        resolver,
    );
    if let Some(sock_name) = input.existing_sock_name.as_deref() {
        let existing_sock = input.logical_dir.join(sock_name);
        let existing_res = walk_at(&sock_ctx, &input.walk_root, &existing_sock, 1)
            .map_err(|f| format!("producer role 1 existing socket failed: {}", f.2))?;
        if existing_res.is_some() {
            return Err("expected Ok(None) for existing socket in producer dir".to_owned());
        }
        let existing_calls = calls.load(Ordering::SeqCst);
        if existing_calls != 1 {
            return Err(format!(
                "expected 1 resolver call on cold producer role 1 existing socket, got {existing_calls}"
            ));
        }
        if !sock_ctx.accepted_producer.get() {
            return Err(
                "expected accepted_producer=true after producer role 1 existing socket".to_owned(),
            );
        }
    }
    let abs_sock = input.logical_dir.join("ms-nonexistent-probe.sock");
    let pref = walk_at(&sock_ctx, &input.walk_root, &abs_sock, 1)
        .map_err(|f| format!("producer role 1 absent socket failed: {}", f.2))?;
    let expected_prefix_dir = input.walk_root.join(
        input
            .logical_dir
            .strip_prefix("/")
            .unwrap_or(&input.logical_dir),
    );
    let expected_pref = Some((
        expected_prefix_dir,
        OsString::from("ms-nonexistent-probe.sock"),
    ));
    if pref != expected_pref {
        return Err(format!(
            "unexpected verified prefix for absent socket in producer dir: got {pref:?}, expected {expected_pref:?}"
        ));
    }
    let sock_calls = calls.load(Ordering::SeqCst);
    if sock_calls != 1 {
        return Err(format!(
            "expected resolver count 1 after producer role 1, got {sock_calls}"
        ));
    }
    if !sock_ctx.accepted_producer.get() {
        return Err("expected accepted_producer=true after producer role 1".to_owned());
    }
    Ok(())
}

#[test]
fn fs_magic_guard_accepts_local_posix_and_rejects_network_userspace_and_pseudo() {
    for ok in [
        0x0000_EF53, // ext2/3/4
        0x5846_5342, // xfs
        0x9123_683E, // btrfs
        0x0102_1994, // tmpfs
        0x2FC1_2FC1, // zfs
        0xF2F5_2010, // f2fs
        0xCA45_1A4E, // bcachefs
        0x8584_58F6, // ramfs
        0x7371_7368, // squashfs
        0xE0F5_E1E2, // erofs
        0x3153_464A, // jfs
        0x5265_4973, // reiserfs
        0x0001_1954, // ufs
    ] {
        assert!(
            is_local_posix_fs(ok),
            "expected local POSIX FS 0x{ok:x} to be accepted"
        );
    }
    for bad in [
        0x794C_7630, // overlayfs (stacked/union)
        0x0000_6969, // NFS
        0xFF53_4D42, // CIFS
        0xFE53_4D42, // SMB2
        0x0000_517B, // SMB
        0x6573_5546, // FUSE / virtiofs
        0x6573_5543, // fusectl
        0x0102_1997, // 9P
        0x00C3_6400, // CephFS
        0x5346_414F, // AFS
        0x0BD0_0BD0, // Lustre
        0x0000_4D44, // vfat
        0x5346_544E, // ntfs
        0x0000_9FA0, // procfs
        0x6265_6572, // sysfs
        0x0000_0000, // unknown
    ] {
        assert!(
            !is_local_posix_fs(bad),
            "expected FS 0x{bad:x} to be rejected"
        );
    }
}

#[test]
fn fs_magic_guard_rejects_overlay_and_other_stacked_filesystems() {
    for stacked in [
        0x794C_7630, // overlayfs
        0x0000_F15F, // ecryptfs
        0x6175_6673, // aufs
        0x6A65_6A62, // shiftfs
    ] {
        assert!(
            !is_local_posix_fs(stacked),
            "expected stacked/union FS 0x{stacked:x} to be rejected"
        );
    }
}

#[test]
fn uid_map_parser_requires_exact_full_identity_mapping() {
    assert!(is_identity_uid_map("         0          0 4294967295\n"));
    assert!(is_identity_uid_map("0 0 4294967295"));
    assert!(!is_identity_uid_map(""));
    assert!(!is_identity_uid_map("         0       1000          1\n"));
    assert!(!is_identity_uid_map("         0     100000      65536\n"));
    assert!(!is_identity_uid_map("         0          0      65536\n"));
    assert!(!is_identity_uid_map("0 0 4294967295\n1 1 1\n"));
    assert!(!is_identity_uid_map("0 0 4294967295 extra\n"));
}

#[test]
fn observer_resolution_covers_root_and_nonroot_cases() {
    fn resolve_fixture(name: &str) -> Option<u32> {
        match name.trim() {
            "miraserve" => Some(998),
            "www-data" => Some(33),
            "app" | "1000" => Some(1000),
            _ => None,
        }
    }

    assert_eq!(
        obs(0, None, resolve_fixture),
        (
            None,
            "trusted-paths: running as root; service uid is unknown, so only uid 0 is trusted (server.sandbox.user is unset)".to_owned(),
        )
    );
    assert_eq!(
        obs(0, Some("miraserve"), resolve_fixture),
        (
            Some(998),
            "trusted-paths: running as root; trusting uid 0 and service uid 998 (from server.sandbox.user 'miraserve')".to_owned(),
        )
    );
    assert_eq!(
        obs(0, Some(" 1000 "), resolve_fixture),
        (
            Some(1000),
            "trusted-paths: running as root; trusting uid 0 and service uid 1000 (from server.sandbox.user '1000')".to_owned(),
        )
    );
    assert_eq!(
        obs(0, Some("ghost"), resolve_fixture),
        (
            None,
            "trusted-paths: running as root; server.sandbox.user 'ghost' could not be resolved; service uid is unknown, so only uid 0 is trusted".to_owned(),
        )
    );
    assert_eq!(
        obs(1000, None, resolve_fixture),
        (
            Some(1000),
            "trusted-paths: trusting uid 0 and service uid 1000 (effective uid of this check)"
                .to_owned(),
        )
    );
    assert_eq!(
        obs(1000, Some("app"), resolve_fixture),
        (
            Some(1000),
            "trusted-paths: trusting uid 0 and service uid 1000 (effective uid of this check)"
                .to_owned(),
        )
    );
    assert_eq!(
        obs(1000, Some("www-data"), resolve_fixture),
        (
            Some(33),
            "trusted-paths: checked as uid 1000, but server.sandbox.user 'www-data' resolves to uid 33; trusting uid 0 and service uid 33".to_owned(),
        )
    );
    assert_eq!(
        obs(1001, Some("1000"), resolve_fixture),
        (
            Some(1000),
            "trusted-paths: checked as uid 1001, but server.sandbox.user '1000' resolves to uid 1000; trusting uid 0 and service uid 1000".to_owned(),
        )
    );
    assert_eq!(
        obs(1000, Some("ghost"), resolve_fixture),
        (
            Some(1000),
            "trusted-paths: trusting uid 0 and service uid 1000 (effective uid of this check; server.sandbox.user 'ghost' could not be resolved)".to_owned(),
        )
    );
    // Real resolver trims whitespace on numeric UIDs.
    assert_eq!(
        obs(0, Some(" 1000 "), |u| resolve_unix_user_uid(u).ok()),
        (
            Some(1000),
            "trusted-paths: running as root; trusting uid 0 and service uid 1000 (from server.sandbox.user '1000')".to_owned(),
        )
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn walk_at_enforces_fs_guard_leaves_acme_sticky_symlink_and_prefix_rules() -> TestResult {
    use std::os::unix::fs::symlink;

    let root = make_tmpfs_root("guard")?;
    let euid = rustix::process::geteuid().as_raw();
    let sub = root.join("tree");
    let gw_tree = root.join("gw_tree");
    let good = root.join("good");
    let later = good.join("later");
    let sticky = root.join("sticky");
    for d in [&sub, &gw_tree, &good, &later, &sticky] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o750))?;
    }
    fs::set_permissions(&gw_tree, fs::Permissions::from_mode(0o775))?;
    fs::set_permissions(&later, fs::Permissions::from_mode(0o777))?;
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777))?;

    let reg = root.join("reg");
    fs::write(&reg, b"x")?;
    fs::set_permissions(&reg, fs::Permissions::from_mode(0o644))?;

    let sock = good.join("pool.sock");
    let _l = UnixListener::bind(&sock)?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o660))?;

    let link_good = root.join("link_good");
    symlink("/good", &link_good)?;
    let sticky_sym = sticky.join("sym");
    symlink("/good/pool.sock", &sticky_sym)?;

    // 1. Unestablished identity mapping -> never a pass!
    let bad_map = make_ctx(Some(euid), false, Some(65_534), true);
    let err = walk_at(&bad_map, &root, Path::new("/tree"), 3)
        .err()
        .ok_or("unestablished uid_map must fail")?;
    assert_eq!(err.0, root);
    assert_eq!(
        err.2,
        "inspect ownership and mode on the service filesystem (identity mapping could not be established)"
    );

    // 2. Overflow UID matching component owner -> never a pass!
    let ov_ctx = make_ctx(Some(euid), true, Some(euid), true);
    let err = walk_at(&ov_ctx, &root, Path::new("/tree"), 3)
        .err()
        .ok_or("overflow uid match must fail")?;
    assert_eq!(
        err.2,
        "inspect ownership and mode on the service filesystem (unmapped overflow uid)"
    );

    // 3. Relative path & ACME `..` & ACME `/` rejected before walking!
    let ctx = make_ctx(Some(euid), true, Some(65_534), true);
    let rel_err = walk_at(&ctx, &root, Path::new("rel/pool.sock"), 1)
        .err()
        .ok_or("relative path must fail")?;
    assert_eq!(rel_err.2, "use an absolute path");
    let dd_err = walk_at(&ctx, &root, Path::new("/good/../tree"), 2)
        .err()
        .ok_or("ACME .. must fail")?;
    assert_eq!(dd_err.2, "private state path must not contain '..'");
    let rt_err = walk_at(&ctx, &root, Path::new("/"), 2)
        .err()
        .ok_or("ACME / must fail")?;
    assert_eq!(rt_err.2, "refusing filesystem root as private state path");

    // 4. Wrong leaf types & 0660 socket accepted.
    assert!(walk_at(&ctx, &root, Path::new("/good/pool.sock"), 1).is_ok());
    for role in [0_u8, 2, 3] {
        let e = walk_at(&ctx, &root, Path::new("/reg"), role)
            .err()
            .ok_or("reg file must fail dir role")?;
        assert_eq!(e.2, "exists but is not a directory");
    }
    let e_reg_sock = walk_at(&ctx, &root, Path::new("/reg"), 1)
        .err()
        .ok_or("reg file must fail socket role")?;
    assert_eq!(e_reg_sock.2, "exists but is not a socket");
    let e_dir_sock = walk_at(&ctx, &root, Path::new("/tree"), 1)
        .err()
        .ok_or("dir must fail socket role")?;
    assert_eq!(e_dir_sock.2, "exists but is not a socket");

    // 5. ACME owner rules (different service uid & unknown service uid).
    let sub_fd = op(CWD, &sub, OFlags::NOFOLLOW)?;
    let sub_st = fstat(&sub_fd)?;
    let other_su = if euid == 1000 { 1001 } else { 1000 };
    let diff_ctx = make_ctx(Some(other_su), true, Some(65_534), true);
    let acme_own = check_node(&diff_ctx, Some(2), &sub, &sub_st, None)
        .err()
        .ok_or("ACME wrong owner must fail")?;
    assert_eq!(
        acme_own.2,
        format!("ACME directory must be owned by service uid {other_su} (owned by uid {euid})")
    );
    let root_only = make_ctx(None, true, Some(65_534), true);
    let acme_unk = check_node(&root_only, Some(2), &sub, &sub_st, None)
        .err()
        .ok_or("ACME unknown service uid must fail")?;
    assert_eq!(
        acme_unk.2,
        "service uid is unknown. Run as the configured service account"
    );

    // 6. Sticky world-writable symlink with unknown service uid fails!
    if euid == 0 {
        let unk_sym = walk_at(&root_only, &root, Path::new("/sticky/sym"), 1)
            .err()
            .ok_or("unknown service uid sticky symlink must fail")?;
        assert_eq!(
            unk_sym.2,
            "symbolic link whose own parent or target chain is untrusted \
             (service uid is unknown for this sticky directory)"
        );
    }

    // 7. Absent final exact socket under existing trusted parent returns verified prefix;
    //    missing intermediate directory or trailing slash on exact socket fails with W034 reason.
    let miss_dir_reason = "not found; check the owner and mode after creation";
    let abs_ok = walk_at(&ctx, &root, Path::new("/good/absent.sock"), 1).map_err(|f| f.2)?;
    assert_eq!(abs_ok, Some((good.clone(), OsString::from("absent.sock"))));
    let abs_mid = walk_at(&ctx, &root, Path::new("/good/future/pool.sock"), 1)
        .err()
        .ok_or("missing intermediate dir for exact socket must fail")?;
    assert_eq!(abs_mid.0, good.join("future"));
    assert_eq!(abs_mid.1, None);
    assert_eq!(abs_mid.2, miss_dir_reason);
    let abs_slash = walk_at(&ctx, &root, Path::new("/good/absent.sock/"), 1)
        .err()
        .ok_or("trailing slash on absent exact socket must fail")?;
    assert_eq!(abs_slash.0, good.join("absent.sock"));
    assert_eq!(abs_slash.1, None);
    assert_eq!(abs_slash.2, miss_dir_reason);

    // 8. Socket-tree producer reason unmasked by group-write.
    let gw_fd = op(CWD, &gw_tree, OFlags::NOFOLLOW)?;
    let gw_st = fstat(&gw_fd)?;
    if euid != 0 {
        let prod_only = check_node(&root_only, Some(0), &sub, &sub_st, None)
            .err()
            .ok_or("producer socket-tree must fail")?;
        assert_eq!(
            prod_only.2,
            format!("directory is controlled by uid {euid} (the socket producer)")
        );
        assert_eq!(prod_only.3, 2);

        let prod_gw = check_node(&root_only, Some(0), &gw_tree, &gw_st, None)
            .err()
            .ok_or("gw producer socket-tree must fail")?;
        assert_eq!(
            prod_gw.2,
            format!(
                "group or other writable; directory is controlled by uid {euid} (the socket \
                 producer)"
            )
        );
    }

    // 9. ENOTDIR preserves known stat metadata; suffix after trusted symlink does not blame link;
    //    sticky missing intermediate names the missing component.
    let notdir = walk_at(&ctx, &root, Path::new("/reg/child.sock"), 1)
        .err()
        .ok_or("reg/child.sock must fail")?;
    assert_eq!(notdir.1, Some((euid, 0o644)));
    assert!(notdir.2.contains("Not a directory"), "got: {}", notdir.2);

    let suffix_err = walk_at(&ctx, &root, Path::new("/link_good/later/pool.sock"), 1)
        .err()
        .ok_or("writable suffix after trusted link must fail")?;
    assert_eq!(suffix_err.0, later);
    assert_eq!(suffix_err.2, "group or other writable");

    let stky_miss = walk_at(&ctx, &root, Path::new("/sticky/missing_mid/leaf"), 3)
        .err()
        .ok_or("missing under sticky must fail")?;
    assert_eq!(
        stky_miss.2,
        "missing component 'missing_mid' under a writable parent, and check the owner and mode \
         after creation"
    );

    // 10. Every missing directory component across all directory roles (0 socket-tree,
    //     2 ACME, 3 rotating log) fails with W034 reason; fmt_os is injective.
    for role in [0_u8, 2, 3] {
        let m_mid = walk_at(&ctx, &root, Path::new("/good/new/sub"), role)
            .err()
            .ok_or("missing intermediate dir must fail")?;
        assert_eq!(m_mid.0, good.join("new"));
        assert_eq!(m_mid.1, None);
        assert_eq!(m_mid.2, miss_dir_reason);
        let m_leaf = walk_at(&ctx, &root, Path::new("/good/absent_leaf"), role)
            .err()
            .ok_or("missing leaf dir must fail")?;
        assert_eq!(m_leaf.0, good.join("absent_leaf"));
        assert_eq!(m_leaf.1, None);
        assert_eq!(m_leaf.2, miss_dir_reason);
    }

    assert_eq!(
        fmt_os(OsStr::from_bytes(b"/tmp/bad_\xff")),
        "/tmp/bad_\\xff"
    );
    assert_eq!(
        fmt_os(OsStr::from_bytes(b"/tmp/bad_\xfe")),
        "/tmp/bad_\\xfe"
    );
    assert_eq!(fmt_os(OsStr::new("/tmp/bad_\u{FFFD}")), "/tmp/bad_\u{FFFD}");
    assert_eq!(fmt_os(OsStr::new("/tmp/bad_\\xff")), "/tmp/bad_\\\\xff");
    assert_eq!(fmt_os(OsStr::new("/tmp/nl\ndir")), "/tmp/nl\\ndir");
    assert_eq!(fmt_os(OsStr::new("/tmp/nl\\ndir")), "/tmp/nl\\\\ndir");

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn walk_at_makes_zero_openat2_calls_under_seccomp_kill_thread() -> TestResult {
    let root = make_tmpfs_root("no-openat2")?;
    let real_dir = root.join("real");
    let link_dir = root.join("link");
    fs::create_dir_all(&real_dir)?;
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o750))?;
    std::os::unix::fs::symlink("real", &link_dir)?;

    let euid = rustix::process::geteuid().as_raw();
    let bpf = build_openat2_kill_filter()?;
    let root_c = root.clone();
    let handle = std::thread::spawn(move || -> Result<(), String> {
        seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
        let ctx = make_ctx(Some(euid), true, Some(65_534), true);
        walk_at(&ctx, &root_c, Path::new("/real"), 3).map_err(|f| f.2)?;
        walk_at(&ctx, &root_c, Path::new("/link"), 3).map_err(|f| f.2)?;
        walk_at(&ctx, &root_c, Path::new("/real/absent.sock"), 1).map_err(|f| f.2)?;
        if walk_at(&ctx, &root_c, Path::new("/real/absent"), 3).is_ok() {
            return Err("expected missing created log dir to return Err".to_owned());
        }
        walk_at(&ctx, &root_c, Path::new("/real/../real"), 3).map_err(|f| f.2)?;
        walk_at(&ctx, &root_c, Path::new("/real"), 0).map_err(|f| f.2)?;
        walk_at(&ctx, &root_c, Path::new("/real"), 2).map_err(|f| f.2)?;
        Ok(())
    });
    handle
        .join()
        .map_err(|_| "seccomp worker thread panicked or was killed by SIGSYS")?
        .map_err(|e| format!("walk_at failed under openat2 KillThread filter: {e}"))?;

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn walk_at_producer_acceptance_makes_zero_openat2_calls_under_seccomp_kill_thread() -> TestResult {
    static OPENAT2_PROD_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn openat2_counting_resolver(user: &str) -> Option<u32> {
        OPENAT2_PROD_CALLS.fetch_add(1, Ordering::SeqCst);
        resolve_producer_uid(user)
    }

    let euid = rustix::process::geteuid().as_raw();
    let Some(fixture) = prepare_real_producer_filter_fixture("prod-no-openat2", euid, 65_534)?
    else {
        eprintln!(
            "skipping walk_at_producer_acceptance_makes_zero_openat2_calls_under_seccomp_kill_thread: \
             requires root (euid 0) for chown or a local-POSIX producer-owned directory; \
             set MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 to fail instead"
        );
        return Ok(());
    };

    let bpf = build_openat2_kill_filter()?;
    let input = fixture.input.clone();
    let handle = std::thread::spawn(move || -> Result<(), String> {
        seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
        run_real_producer_walk_under_filter(&input, openat2_counting_resolver, &OPENAT2_PROD_CALLS)
    });
    handle
        .join()
        .map_err(|_| "seccomp producer openat2 worker thread panicked or was killed by SIGSYS")?
        .map_err(|e| format!("producer walk_at failed under openat2 KillThread filter: {e}"))?;
    drop(fixture);
    Ok(())
}

#[test]
fn walk_at_producer_acceptance_under_filesystem_mutation_filter() -> TestResult {
    static FS_MUTATION_PROD_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn fs_mutation_counting_resolver(user: &str) -> Option<u32> {
        FS_MUTATION_PROD_CALLS.fetch_add(1, Ordering::SeqCst);
        resolve_producer_uid(user)
    }

    let euid = rustix::process::geteuid().as_raw();
    let Some(fixture) = prepare_real_producer_filter_fixture("prod-fs-mut", euid, 65_534)? else {
        eprintln!(
            "skipping walk_at_producer_acceptance_under_filesystem_mutation_filter: \
             requires root (euid 0) for chown or a local-POSIX producer-owned directory; \
             set MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 to fail instead"
        );
        return Ok(());
    };

    let bpf = build_filesystem_mutation_kill_filter()?;
    let input = fixture.input.clone();
    let handle = std::thread::spawn(move || -> Result<(), String> {
        seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
        run_real_producer_walk_under_filter(
            &input,
            fs_mutation_counting_resolver,
            &FS_MUTATION_PROD_CALLS,
        )
    });
    handle
        .join()
        .map_err(|_| {
            "seccomp producer filesystem-mutation worker thread panicked or was killed by SIGSYS"
        })?
        .map_err(|e| {
            format!("producer walk_at failed under filesystem-mutation KillThread filter: {e}")
        })?;
    drop(fixture);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn ai_publish_storage_check_is_metadata_only_and_makes_no_writes() -> TestResult {
    let tmpfs_root = make_tmpfs_root("storage-meta-tmpfs")?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let root = PathBuf::from(format!(
        "/tmp/ms-tp-unit-storage-meta-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o750))?;

    let tmp_ro = tmpfs_root.join("ro_store");
    let tmp_wr = tmpfs_root.join("wr_store");
    let tmp_ro_parent = tmpfs_root.join("ro_parent");
    for d in [&tmp_ro, &tmp_wr, &tmp_ro_parent] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o750))?;
    }
    fs::set_permissions(&tmp_ro, fs::Permissions::from_mode(0o550))?;
    fs::set_permissions(&tmp_ro_parent, fs::Permissions::from_mode(0o550))?;
    fs::set_permissions(&tmp_wr, fs::Permissions::from_mode(0o775))?;

    let ro_store = root.join("ro_store");
    let wr_store = root.join("wr_store");
    let ro_parent = root.join("ro_parent");
    let pub_key = root.join("deploy.pub");
    for d in [&ro_store, &wr_store, &ro_parent] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o750))?;
    }
    fs::write(&pub_key, b"0123456789abcdef0123456789abcdef\n")?;
    fs::set_permissions(&pub_key, fs::Permissions::from_mode(0o640))?;
    // Make `ro_store` and `ro_parent` read+search only (0550) and `wr_store` writable (0775).
    fs::set_permissions(&ro_store, fs::Permissions::from_mode(0o550))?;
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o550))?;
    fs::set_permissions(&wr_store, fs::Permissions::from_mode(0o775))?;

    let absent_leaf = ro_parent.join("absent_leaf");
    let absent_mid = ro_parent.join("absent_mid").join("store");
    let cfg_path = root.join("meta.kdl");
    fs::write(
        &cfg_path,
        format!(
            "server {{ listen \":443\" }}\n\
             site \"s0.example\" {{\n\
                 ai-publish {{ storage \"{}\"; require-signature \"ed25519:{}\" }}\n\
             }}\n\
             site \"s1.example\" {{\n\
                 ai-publish {{ storage \"{}\"; require-signature \"ed25519:{}\" }}\n\
             }}\n\
             site \"s2.example\" {{\n\
                 ai-publish {{ storage \"{}\"; require-signature \"ed25519:{}\" }}\n\
             }}\n\
             site \"s3.example\" {{\n\
                 ai-publish {{ storage \"{}\"; require-signature \"ed25519:{}\" }}\n\
             }}\n",
            ro_store.display(),
            pub_key.display(),
            wr_store.display(),
            pub_key.display(),
            absent_leaf.display(),
            pub_key.display(),
            absent_mid.display(),
            pub_key.display(),
        ),
    )?;
    let mut loaded = miraserve_config::load_file_detailed(&cfg_path)?;
    // Also append a synthetic 5th site duplicating site[1]'s exact `wr_store` path (skipping
    // load-time overlap rejection) to verify `trusted_paths::check` emits per-field
    // without deduplicating repeated stores.
    if let Some(dup_site) = loaded.config.sites.get(1).cloned() {
        loaded.config.sites.push(dup_site);
    }

    let stat_snap = |p: &Path| -> Result<_, std::io::Error> {
        let fd = op(CWD, p, OFlags::DIRECTORY | OFlags::NOFOLLOW).map_err(std::io::Error::from)?;
        let st = fstat(&fd).map_err(std::io::Error::from)?;
        Ok((
            st.st_mtime,
            st.st_mtime_nsec,
            st.st_ctime,
            st.st_ctime_nsec,
            st.st_nlink,
        ))
    };
    let ro_store_before = stat_snap(&ro_store)?;
    let ro_parent_before = stat_snap(&ro_parent)?;

    let fs_magic = |p: &str| -> Result<u32, std::io::Error> {
        let fd = op(CWD, p, OFlags::DIRECTORY).map_err(std::io::Error::from)?;
        let sf = fstatfs(&fd).map_err(std::io::Error::from)?;
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        Ok(sf.f_type as u32)
    };
    let root_magic = fs_magic("/")?;
    let tmp_magic = fs_magic("/tmp")?;
    let unsupported_magic = if !is_local_posix_fs(root_magic) {
        Some(root_magic)
    } else if !is_local_posix_fs(tmp_magic) {
        Some(tmp_magic)
    } else {
        None
    };

    let bpf = build_filesystem_mutation_kill_filter()?;

    let euid = rustix::process::geteuid().as_raw();
    let tmpfs_c = tmpfs_root.clone();
    let cfg_c = cfg_path.clone();
    let handle = std::thread::spawn(move || -> Result<(Vec<ConfigIssue>, Vec<String>), String> {
        seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
        // 1. Direct `walk_at` on tmpfs root (works even when host `/` is overlayfs).
        let ctx = make_ctx(Some(euid), true, Some(65_534), true);
        walk_at(&ctx, &tmpfs_c, Path::new("/ro_store"), 3).map_err(|f| f.2)?;
        if walk_at(&ctx, &tmpfs_c, Path::new("/wr_store"), 3)
            .err()
            .is_none_or(|f| f.2 != "group or other writable")
        {
            return Err("expected group or other writable on /wr_store".to_owned());
        }
        if walk_at(&ctx, &tmpfs_c, Path::new("/ro_parent/absent_leaf"), 3)
            .err()
            .is_none_or(|f| !f.2.starts_with("not found; "))
        {
            return Err("expected not found on /ro_parent/absent_leaf".to_owned());
        }
        // 2. Direct `trusted_paths::check` (bypassing `check_writable_dir` probe!).
        let args = CheckArgs {
            config: cfg_c,
            strict: false,
            allow_warning: Vec::new(),
            format: crate::check::OutputFormat::Text,
            dump_normalized: false,
            quiet: false,
            dev_tls: false,
            fs: true,
            trusted_paths: true,
            acme_dir: None,
            keyd_auth_secret_file: None,
            log_file: None,
            access_log: None,
            security_log: None,
            log_max_bytes: 0,
            log_keep: 5,
            no_sandbox: false,
            writable_set: false,
        };
        let mut issues = Vec::new();
        let notes = check(&mut issues, &loaded, &args);
        Ok((issues, notes))
    });
    let (issues, notes) = handle
        .join()
        .map_err(|_| "seccomp worker thread panicked or was killed by SIGSYS")?
        .map_err(|e| format!("metadata-only storage check failed under seccomp: {e}"))?;

    // Directory contents and timestamps/nlink must be completely untouched.
    assert_eq!(fs::read_dir(&ro_store)?.count(), 0);
    assert_eq!(fs::read_dir(&ro_parent)?.count(), 0);
    assert_eq!(stat_snap(&ro_store)?, ro_store_before);
    assert_eq!(stat_snap(&ro_parent)?, ro_parent_before);
    assert_eq!(
        notes.len(),
        2,
        "expected observer + narrowed notes only: {notes:?}"
    );

    // Assert the single exact deterministic result for the actual `/` and `/tmp` filesystems.
    if let Some(bad_magic) = unsupported_magic {
        let paths: Vec<Option<&str>> = issues.iter().map(|i| i.path.as_deref()).collect();
        assert_eq!(
            paths,
            vec![
                Some("site[0].ai-publish.storage"),
                Some("site[1].ai-publish.storage"),
                Some("site[2].ai-publish.storage"),
                Some("site[3].ai-publish.storage"),
                Some("site[4].ai-publish.storage"),
            ],
            "expected W034 for all 5 sites on unsupported fs 0x{bad_magic:x}: {issues:#?}"
        );
        let expected_fs_frag = format!("(filesystem 0x{bad_magic:x})");
        for issue in &issues {
            assert!(
                issue.message.contains(&expected_fs_frag),
                "expected {expected_fs_frag} in {}",
                issue.message
            );
        }
    } else {
        let paths: Vec<Option<&str>> = issues.iter().map(|i| i.path.as_deref()).collect();
        assert_eq!(
            paths,
            vec![
                Some("site[1].ai-publish.storage"),
                Some("site[2].ai-publish.storage"),
                Some("site[3].ai-publish.storage"),
                Some("site[4].ai-publish.storage"),
            ],
            "expected W034 on wr_store + absent_leaf + absent_mid + dup wr_store (and 0 on 0550 ro_store): {issues:#?}"
        );
    }

    // Restore writable mode before cleanup.
    let _ = fs::set_permissions(&ro_store, fs::Permissions::from_mode(0o750));
    let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o750));
    let _ = fs::set_permissions(&tmp_ro, fs::Permissions::from_mode(0o750));
    let _ = fs::set_permissions(&tmp_ro_parent, fs::Permissions::from_mode(0o750));
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&tmpfs_root);
    Ok(())
}

#[test]
fn check_node_producer_predicate_covers_roles_modes_acl_mask_and_accepted_flag() -> TestResult {
    let root = make_tmpfs_root("prod-node")?;
    let dir = root.join("php");
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    let fd = op(CWD, &dir, OFlags::NOFOLLOW)?;
    let base_st = fstat(&fd)?;

    let mut prod_st = base_st;
    prod_st.st_uid = 33;
    prod_st.st_mode = (base_st.st_mode & !0o7777) | 0o755;

    let ctx = make_ctx(Some(998), true, Some(65_534), true);

    // Role 0 (socket-tree) leaf and role 1 immediate parent (leaf = None): accepted via producer.
    for ok_mode in [0o755, 0o750, 0o2750] {
        let mut st = prod_st;
        st.st_mode = (base_st.st_mode & !0o7777) | ok_mode;
        for leaf in [Some(0), None] {
            ctx.accepted_producer.set(false);
            assert_eq!(
                check_node(&ctx, leaf, &dir, &st, Some(33)).ok(),
                Some(false)
            );
            assert!(ctx.accepted_producer.get());
        }
    }

    // Base owners (root or service_uid) pass without setting accepted_producer.
    for base_uid in [0_u32, 998] {
        ctx.accepted_producer.set(false);
        let mut st = prod_st;
        st.st_uid = base_uid;
        assert_eq!(
            check_node(&ctx, Some(0), &dir, &st, Some(base_uid)).ok(),
            Some(false)
        );
        assert!(!ctx.accepted_producer.get());
    }

    // Third UID Q != P fails with default ownership reasons and leaves accepted_producer false.
    ctx.accepted_producer.set(false);
    let mut third_st = prod_st;
    third_st.st_uid = 1001;
    let err0 = check_node(&ctx, Some(0), &dir, &third_st, Some(33))
        .err()
        .ok_or("third uid socket-tree must fail")?;
    assert_eq!(
        err0.2,
        "directory is controlled by uid 1001 (the socket producer)"
    );
    assert_eq!(err0.3, 2);
    let err1 = check_node(&ctx, None, &dir, &third_st, Some(33))
        .err()
        .ok_or("third uid parent must fail")?;
    assert_eq!(err1.2, "owner not trusted");
    assert!(!ctx.accepted_producer.get());

    // Writable modes (including isolated other-write 0757, sticky 1777, and POSIX ACL write
    // mask 0o020 on 0750) fail.
    for wr_mode in [0o757, 0o770, 0o775, 0o777, 0o1777, 0o2770, 0o750 | 0o020] {
        ctx.accepted_producer.set(false);
        let mut st = prod_st;
        st.st_mode = (base_st.st_mode & !0o7777) | wr_mode;
        // When walk_at gates on (mode & 0o022) == 0, producer_uid is None and default reasons hold.
        let r0 = check_node(&ctx, Some(0), &dir, &st, None)
            .err()
            .ok_or("writable socket-tree must fail")?;
        assert_eq!(
            r0.2,
            "group or other writable; directory is controlled by uid 33 (the socket producer)"
        );
        let r1 = check_node(&ctx, None, &dir, &st, None)
            .err()
            .ok_or("writable parent must fail")?;
        assert_eq!(r1.2, "owner not trusted");
        // Even with producer_uid directly supplied, writable modes still fail closed.
        let rw0 = check_node(&ctx, Some(0), &dir, &st, Some(33))
            .err()
            .ok_or("writable socket-tree with producer_uid must fail")?;
        assert_eq!(rw0.2, "group or other writable");
        let rw1 = check_node(&ctx, None, &dir, &st, Some(33))
            .err()
            .ok_or("writable parent with producer_uid must fail")?;
        assert_eq!(rw1.2, "group or other writable");
        assert!(!ctx.accepted_producer.get());
    }

    // Roles 2 (ACME) and 3 (dir) never accept producer_uid.
    ctx.accepted_producer.set(false);
    let r2 = check_node(&ctx, Some(2), &dir, &prod_st, Some(33))
        .err()
        .ok_or("role 2 must reject producer_uid")?;
    assert_eq!(
        r2.2,
        "ACME directory must be owned by service uid 998 (owned by uid 33)"
    );
    let r3 = check_node(&ctx, Some(3), &dir, &prod_st, Some(33))
        .err()
        .ok_or("role 3 must reject producer_uid")?;
    assert_eq!(r3.2, "owner not trusted");
    assert!(!ctx.accepted_producer.get());

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
fn walk_at_base_trusted_and_unused_producer_perform_zero_resolver_calls() -> TestResult {
    use std::os::unix::fs::symlink;

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn counting(user: &str) -> Option<u32> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        (user == "www-data").then_some(33)
    }
    CALLS.store(0, Ordering::SeqCst);

    let root = make_tmpfs_root("prod-base")?;
    let euid = rustix::process::geteuid().as_raw();
    let run_dir = root.join("run");
    let php_dir = run_dir.join("php");
    let real_sock_dir = root.join("real");
    for d in [&run_dir, &php_dir, &real_sock_dir] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o750))?;
    }
    let real_sock = real_sock_dir.join("fpm.sock");
    let _l = UnixListener::bind(&real_sock)?;
    fs::set_permissions(&real_sock, fs::Permissions::from_mode(0o660))?;
    let sym_sock = php_dir.join("fpm.sock");
    symlink("/real/fpm.sock", &sym_sock)?;

    let ctx = make_ctx_with_producers(
        Some(euid),
        true,
        Some(65_534),
        true,
        vec![
            TrustedSocketProducer {
                dir: "/run/php".to_owned(),
                user: "www-data".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/nonexistent/unused".to_owned(),
                user: "ghost".to_owned(),
            },
        ],
        counting,
    );

    // Owned by service_uid (euid): symlink socket inside /run/php still follows and passes,
    // resolver is never called, and accepted_producer stays false.
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php/fpm.sock"), 1).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php"), 0).ok(),
        Some(None)
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!ctx.accepted_producer.get());

    // Under base-trusted /run/php, missing intermediate `future` stops at `/run/php/future`.
    let miss = walk_at(&ctx, &root, Path::new("/run/php/future/pool.sock"), 1)
        .err()
        .ok_or("missing intermediate dir must fail")?;
    assert_eq!(miss.0, php_dir.join("future"));
    assert_eq!(miss.2, "not found; check the owner and mode after creation");
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn walk_at_multi_uid_producer_positions_symlink_refusal_and_aliases() -> TestResult {
    use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStringExt as _;
    use std::os::unix::fs::symlink;

    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn fixture_resolver(user: &str) -> Option<u32> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        match user {
            "www-data" => Some(33),
            "pool-b" => Some(34),
            "nobody" => Some(65_534),
            _ => None,
        }
    }

    let euid = rustix::process::geteuid().as_raw();
    if euid != 0 {
        if std::env::var("MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS").as_deref() == Ok("1") {
            return Err("MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 requires root".into());
        }
        eprintln!(
            "skipping walk_at_multi_uid_producer_positions_symlink_refusal_and_aliases: \
             requires root (euid 0) for multi-UID chown; set MIRASERVE_REQUIRE_PRIVILEGED_TRUSTED_PATHS=1 to fail instead"
        );
        return Ok(());
    }

    let root = make_tmpfs_root("prod-multiuid")?;
    let run_dir = root.join("run");
    let var_dir = root.join("var");
    let php_dir = run_dir.join("php");
    let php_sub = php_dir.join("sub");
    let php_alt = run_dir.join("php-alt");
    let wr_php = run_dir.join("php-wr");
    let ow_dir = run_dir.join("php-other-wr");
    let third_php = run_dir.join("php-third");
    let nested_root = run_dir.join("nested");
    let nested_pool = nested_root.join("pool");
    let sticky_dir = root.join("sticky");
    let sticky_php = sticky_dir.join("php");
    let non_utf8_dir = run_dir.join(OsString::from_vec(b"bad_\xff".to_vec()));
    let good_target = root.join("good");
    for d in [
        &run_dir,
        &var_dir,
        &php_dir,
        &php_sub,
        &php_alt,
        &wr_php,
        &ow_dir,
        &third_php,
        &nested_root,
        &nested_pool,
        &sticky_dir,
        &sticky_php,
        &non_utf8_dir,
        &good_target,
    ] {
        fs::create_dir_all(d)?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
    }
    fs::set_permissions(&wr_php, fs::Permissions::from_mode(0o775))?;
    fs::set_permissions(&ow_dir, fs::Permissions::from_mode(0o757))?;
    fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1777))?;

    let chown_u = |p: &Path, uid: u32| -> Result<(), std::io::Error> {
        rustix::fs::chown(
            p,
            Some(rustix::fs::Uid::from_raw(uid)),
            Some(rustix::fs::Gid::from_raw(uid)),
        )
        .map_err(std::io::Error::from)
    };
    for p in [
        &php_dir,
        &php_alt,
        &wr_php,
        &ow_dir,
        &sticky_php,
        &non_utf8_dir,
    ] {
        chown_u(p, 33)?;
    }
    chown_u(&php_sub, 33)?;
    chown_u(&third_php, 1001)?;
    chown_u(&nested_pool, 34)?;

    let sock_php = php_dir.join("fpm.sock");
    let _l1 = UnixListener::bind(&sock_php)?;
    fs::set_permissions(&sock_php, fs::Permissions::from_mode(0o660))?;
    let sock_alt = php_alt.join("alt.sock");
    let _l2 = UnixListener::bind(&sock_alt)?;
    fs::set_permissions(&sock_alt, fs::Permissions::from_mode(0o660))?;
    let sock_sub = php_sub.join("sub.sock");
    let _l3 = UnixListener::bind(&sock_sub)?;
    let sock_nested = nested_pool.join("app.sock");
    let _l4 = UnixListener::bind(&sock_nested)?;
    let sock_good = good_target.join("real.sock");
    let _l5 = UnixListener::bind(&sock_good)?;

    let reg_in_php = php_dir.join("not_a_sock");
    fs::write(&reg_in_php, b"x")?;
    let sym_in_php = php_dir.join("link.sock");
    symlink("/good/real.sock", &sym_in_php)?;
    let var_run = var_dir.join("run");
    symlink("/run", &var_run)?;
    let sym_dir = run_dir.join("php-link");
    symlink("/run/php", &sym_dir)?;
    let sym_non_utf8 = run_dir.join("link_bad");
    symlink(OsStr::from_bytes(b"/run/bad_\xff"), &sym_non_utf8)?;

    let producers = vec![
        TrustedSocketProducer {
            dir: "/run/php".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/php-alt".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/php-wr".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/php-other-wr".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/php-third".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/sticky/php".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/php-link".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/nested".to_owned(),
            user: "www-data".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/nested/pool".to_owned(),
            user: "pool-b".to_owned(),
        },
        TrustedSocketProducer {
            dir: "/run/bad_\u{FFFD}".to_owned(),
            user: "www-data".to_owned(),
        },
    ];

    CALLS.store(0, Ordering::SeqCst);
    let ctx = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        producers.clone(),
        fixture_resolver,
    );

    // 1. Role 0 leaf, role 1 immediate parent (including /./ and /var/run -> /run alias),
    //    and two directories sharing "www-data" resolve with ONE cached lookup.
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php"), 0).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php/"), 0).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php/fpm.sock"), 1).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php/./fpm.sock"), 1).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/var/run/php/fpm.sock"), 1).ok(),
        Some(None)
    );
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/php-alt/alt.sock"), 1).ok(),
        Some(None)
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 1);
    assert!(ctx.accepted_producer.get());

    // 2. Absent exact socket leaf inside producer-delegated dir returns verified prefix.
    let abs = walk_at(&ctx, &root, Path::new("/run/php/absent.sock"), 1).map_err(|f| f.2)?;
    assert_eq!(abs, Some((php_dir.clone(), OsString::from("absent.sock"))));

    // 3. Wrong-type leaf inside producer-delegated dir fails with socket type error.
    let wrong = walk_at(&ctx, &root, Path::new("/run/php/not_a_sock"), 1)
        .err()
        .ok_or("regular file must fail socket role")?;
    assert_eq!(wrong.0, reg_in_php);
    assert_eq!(wrong.2, "exists but is not a socket");

    // 4. Nested paths, D/future/pool.sock, D/sub/sub.sock, trailing slash, and `..` stop at D
    //    with 0 resolver calls starting from a cold producer cache.
    let cold_nested_ctx = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        producers.clone(),
        fixture_resolver,
    );
    CALLS.store(0, Ordering::SeqCst);
    for bad_path in [
        "/run/php/future/pool.sock",
        "/run/php/sub/sub.sock",
        "/run/php/fpm.sock/",
        "/run/php/sub/../fpm.sock",
        "/run/php/../php/fpm.sock",
        "/run/php/..",
    ] {
        let err = walk_at(&cold_nested_ctx, &root, Path::new(bad_path), 1)
            .err()
            .ok_or_else(|| format!("{bad_path} must fail"))?;
        assert_eq!(err.0, php_dir, "wrong component for {bad_path}");
        assert_eq!(err.2, "owner not trusted", "wrong reason for {bad_path}");
    }
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!cold_nested_ctx.accepted_producer.get());

    // 5. Writable dirs (0775 and isolated other-write 0757) and sticky parent (1777) fail with
    //    default reasons and 0 calls from a cold producer cache.
    let wr_ctx = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        producers.clone(),
        fixture_resolver,
    );
    CALLS.store(0, Ordering::SeqCst);
    let wr0 = walk_at(&wr_ctx, &root, Path::new("/run/php-wr"), 0)
        .err()
        .ok_or("0775 socket-tree must fail")?;
    assert_eq!(wr0.0, wr_php);
    assert_eq!(wr0.1, Some((33, 0o775)));
    assert_eq!(
        wr0.2,
        "group or other writable; directory is controlled by uid 33 (the socket producer)"
    );
    let wr1 = walk_at(&wr_ctx, &root, Path::new("/run/php-wr/fpm.sock"), 1)
        .err()
        .ok_or("0775 parent must fail")?;
    assert_eq!(wr1.0, wr_php);
    assert_eq!(wr1.1, Some((33, 0o775)));
    assert_eq!(wr1.2, "owner not trusted");
    let ow_tree = walk_at(&wr_ctx, &root, Path::new("/run/php-other-wr"), 0)
        .err()
        .ok_or("0757 socket-tree must fail")?;
    assert_eq!(ow_tree.0, ow_dir);
    assert_eq!(ow_tree.1, Some((33, 0o757)));
    assert_eq!(
        ow_tree.2,
        "group or other writable; directory is controlled by uid 33 (the socket producer)"
    );
    let ow_sock = walk_at(&wr_ctx, &root, Path::new("/run/php-other-wr/fpm.sock"), 1)
        .err()
        .ok_or("0757 parent must fail")?;
    assert_eq!(ow_sock.0, ow_dir);
    assert_eq!(ow_sock.1, Some((33, 0o757)));
    assert_eq!(ow_sock.2, "owner not trusted");
    let stky = walk_at(&wr_ctx, &root, Path::new("/sticky/php/fpm.sock"), 1)
        .err()
        .ok_or("sticky parent child must fail")?;
    assert_eq!(stky.0, sticky_php);
    assert_eq!(stky.2, "owner not trusted");
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!wr_ctx.accepted_producer.get());

    // 6. Roles 2 (ACME) and 3 (dir) fail with 0 resolver calls on the still-cold cache.
    let role2_err = walk_at(&wr_ctx, &root, Path::new("/run/php"), 2)
        .err()
        .ok_or("role 2 must fail on producer-owned dir")?;
    assert_eq!(role2_err.0, php_dir);
    assert_eq!(
        role2_err.2,
        "ACME directory must be owned by service uid 998 (owned by uid 33)"
    );
    let role3_err = walk_at(&wr_ctx, &root, Path::new("/run/php"), 3)
        .err()
        .ok_or("role 3 must fail on producer-owned dir")?;
    assert_eq!(role3_err.0, php_dir);
    assert_eq!(role3_err.2, "owner not trusted");
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!wr_ctx.accepted_producer.get());

    // 7. Third UID, symlink at D itself (when only alias declared), and non-UTF-8 vs U+FFFD fail.
    let third_err = walk_at(&ctx, &root, Path::new("/run/php-third/fpm.sock"), 1)
        .err()
        .ok_or("third uid parent must fail")?;
    assert_eq!(third_err.0, third_php);
    assert_eq!(third_err.2, "owner not trusted");
    CALLS.store(0, Ordering::SeqCst);
    let alias_only = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        vec![TrustedSocketProducer {
            dir: "/var/run/php".to_owned(),
            user: "www-data".to_owned(),
        }],
        fixture_resolver,
    );
    let alias_err = walk_at(&alias_only, &root, Path::new("/var/run/php/fpm.sock"), 1)
        .err()
        .ok_or("symlink alias dir must not match")?;
    assert_eq!(alias_err.0, php_dir);
    assert_eq!(alias_err.2, "owner not trusted");
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!alias_only.accepted_producer.get());
    let sym_dir_only = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        vec![TrustedSocketProducer {
            dir: "/run/php-link".to_owned(),
            user: "www-data".to_owned(),
        }],
        fixture_resolver,
    );
    let sym_dir_err = walk_at(&sym_dir_only, &root, Path::new("/run/php-link"), 0)
        .err()
        .ok_or("symlinked socket-tree dir must not match")?;
    assert_eq!(sym_dir_err.0, php_dir);
    assert_eq!(
        sym_dir_err.2,
        format!(
            "symbolic link whose own parent or target chain is untrusted (via '{}': directory is \
             controlled by uid 33 (the socket producer))",
            sym_dir.display()
        )
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!sym_dir_only.accepted_producer.get());
    for pair in [
        vec![
            TrustedSocketProducer {
                dir: "/run/php".to_owned(),
                user: "www-data".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/var/run/php".to_owned(),
                user: "pool-b".to_owned(),
            },
        ],
        vec![
            TrustedSocketProducer {
                dir: "/var/run/php".to_owned(),
                user: "pool-b".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/php".to_owned(),
                user: "www-data".to_owned(),
            },
        ],
    ] {
        let ord_ctx =
            make_ctx_with_producers(Some(998), true, Some(65_534), true, pair, fixture_resolver);
        assert_eq!(
            walk_at(&ord_ctx, &root, Path::new("/var/run/php/fpm.sock"), 1).ok(),
            Some(None)
        );
        assert!(ord_ctx.accepted_producer.get());
    }
    let cold_non_utf8_ctx = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        producers.clone(),
        fixture_resolver,
    );
    CALLS.store(0, Ordering::SeqCst);
    let non_utf8_err = walk_at(
        &cold_non_utf8_ctx,
        &root,
        Path::new("/run/link_bad/p.sock"),
        1,
    )
    .err()
    .ok_or("non-UTF-8 dir must not match U+FFFD")?;
    assert_eq!(non_utf8_err.0, non_utf8_dir);
    assert_eq!(
        non_utf8_err.2,
        format!(
            "symbolic link whose own parent or target chain is untrusted (via '{}': owner not \
             trusted)",
            sym_non_utf8.display()
        )
    );
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!cold_non_utf8_ctx.accepted_producer.get());

    // 8. Nested declarations: passes when outer `/run/nested` is root-owned and inner `/run/nested/pool`
    //    is owned by pool-b, fails at `/run/nested` with 0 resolver calls on a cold cache if
    //    `/run/nested` is chowned to www-data.
    assert_eq!(
        walk_at(&ctx, &root, Path::new("/run/nested/pool/app.sock"), 1).ok(),
        Some(None)
    );
    chown_u(&nested_root, 33)?;
    let cold_outer_ctx = make_ctx_with_producers(
        Some(998),
        true,
        Some(65_534),
        true,
        producers.clone(),
        fixture_resolver,
    );
    CALLS.store(0, Ordering::SeqCst);
    let nested_fail = walk_at(
        &cold_outer_ctx,
        &root,
        Path::new("/run/nested/pool/app.sock"),
        1,
    )
    .err()
    .ok_or("producer-owned outer nested dir must fail")?;
    assert_eq!(nested_fail.0, nested_root);
    assert_eq!(nested_fail.2, "owner not trusted");
    assert_eq!(CALLS.load(Ordering::SeqCst), 0);
    assert!(!cold_outer_ctx.accepted_producer.get());

    // 9. Symlink leaf inside producer-delegated dir is refused BEFORE `readlinkat`,
    //    proven under a seccomp KillThread filter blocking SYS_readlinkat.
    let arch = TargetArch::try_from(std::env::consts::ARCH)?;
    let sys_readlinkat: i64 = match arch {
        TargetArch::x86_64 => 267,
        TargetArch::aarch64 | TargetArch::riscv64 => 78,
    };
    let mut rules = BTreeMap::new();
    rules.insert(sys_readlinkat, Vec::new());
    if arch == TargetArch::x86_64 {
        rules.insert(sys_readlinkat | 0x4000_0000, Vec::new());
    }
    let bpf: seccompiler::BpfProgram =
        SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::KillThread, arch)?
            .try_into()?;
    let root_c = root.clone();
    let producers_c = producers;
    let handle = std::thread::spawn(move || -> Result<(PathBuf, String), String> {
        seccompiler::apply_filter(&bpf).map_err(|e| e.to_string())?;
        let ctx_t = make_ctx_with_producers(
            Some(998),
            true,
            Some(65_534),
            true,
            producers_c,
            fixture_resolver,
        );
        match walk_at(&ctx_t, &root_c, Path::new("/run/php/link.sock"), 1) {
            Err(f) => Ok((f.0, f.2)),
            Ok(_) => Err("expected symlink leaf inside producer dir to fail".to_owned()),
        }
    });
    let (sym_comp, sym_reason) = handle
        .join()
        .map_err(|_| "readlinkat seccomp thread panicked or was killed by SIGSYS")?
        .map_err(|e| format!("symlink refusal check failed: {e}"))?;
    assert_eq!(sym_comp, sym_in_php);
    assert_eq!(
        sym_reason,
        "symbolic link whose own parent or target chain is untrusted \
         (symbolic links are not allowed inside a trusted socket-producer directory)"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
