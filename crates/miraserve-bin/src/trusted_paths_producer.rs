//! Private socket-producer lookup and predicate helpers for Linux
//! `miraserve check --fs --trusted-paths` (`W034`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;

use miraserve_config::TrustedSocketProducer;

#[cfg(unix)]
use std::borrow::Cow;
#[cfg(unix)]
use std::ffi::OsStr;

fn parse_strict_producer_uid(raw: &str) -> Option<u32> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let uid = raw.parse::<u32>().ok()?;
    if uid == 0 || uid == u32::MAX {
        return None;
    }
    Some(uid)
}

fn is_valid_producer_account_input(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && !user.eq_ignore_ascii_case("root")
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Resolves a declared `trust-socket-producer` account from `passwd_path` without
/// invoking external programs or NSS.
///
/// Direct numeric UIDs (`1..=u32::MAX - 1`, without leading `'0'`) resolve directly.
/// Named accounts read the full `passwd_path` file and succeed only when exactly one
/// complete 7-field record matches `user` and its UID parses to a valid non-zero,
/// non-all-ones (`u32::MAX`) UID. Any open/read error, zero or multiple matches, or
/// malformed/unparsable UID returns `None`.
pub(crate) fn resolve_producer_uid_from(user: &str, passwd_path: &Path) -> Option<u32> {
    if !is_valid_producer_account_input(user) {
        return None;
    }
    if user.bytes().all(|b| b.is_ascii_digit()) {
        return parse_strict_producer_uid(user);
    }
    let content = std::fs::read_to_string(passwd_path).ok()?;
    let mut matched_uid: Option<u32> = None;
    for line in content.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != user {
            continue;
        }
        let (Some(_pw), Some(uid_str), Some(_gid), Some(_gecos), Some(_home), Some(_shell), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return None;
        };
        let uid = parse_strict_producer_uid(uid_str)?;
        if matched_uid.is_some() {
            return None;
        }
        matched_uid = Some(uid);
    }
    matched_uid
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_producer_uid(user: &str) -> Option<u32> {
    resolve_producer_uid_from(user, Path::new("/etc/passwd"))
}

/// Per-invocation cache of declared `trust-socket-producer` entries, memoized by
/// declared account name.
pub(crate) struct ProducerRegistry {
    entries: Vec<TrustedSocketProducer>,
    by_user: RefCell<HashMap<String, Option<u32>>>,
    resolver: fn(&str) -> Option<u32>,
}

impl ProducerRegistry {
    pub(crate) fn new(
        entries: Vec<TrustedSocketProducer>,
        resolver: fn(&str) -> Option<u32>,
    ) -> Self {
        Self {
            entries,
            by_user: RefCell::new(HashMap::new()),
            resolver,
        }
    }

    /// Looks up the declared producer UID for exact canonical directory bytes
    /// `logical_dir_bytes`, rejecting `0`, `u32::MAX`, `overflow_uid`, and any
    /// duplicate in-memory directory entries.
    pub(crate) fn lookup(
        &self,
        logical_dir_bytes: &[u8],
        overflow_uid: Option<u32>,
    ) -> Option<u32> {
        if self.entries.is_empty() {
            return None;
        }
        let mut matched: Option<&str> = None;
        for entry in &self.entries {
            if entry.dir.as_bytes() == logical_dir_bytes {
                if matched.is_some() {
                    return None;
                }
                matched = Some(entry.user.as_str());
            }
        }
        let user = matched?;
        let cached = self.by_user.borrow().get(user).copied();
        let resolved = cached.unwrap_or_else(|| {
            let val = (self.resolver)(user).filter(|&uid| uid != 0 && uid != u32::MAX);
            self.by_user.borrow_mut().insert(user.to_owned(), val);
            val
        });
        resolved.filter(|&uid| overflow_uid != Some(uid))
    }
}

/// Returns `true` when `pending` (reversed path segments as produced by `split_segs`)
/// names a single non-`.`/non-`..` final segment (optionally preceded by `.` segments)
/// with no trailing slash.
pub(crate) fn is_immediate_socket_parent(pending: &[OsString]) -> bool {
    match pending.split_first() {
        Some((last, rest)) => last != "." && last != ".." && rest.iter().all(|s| s == "."),
        None => false,
    }
}

/// Computes the canonical absolute OS path bytes relative to `root` without lossy UTF-8
/// conversion.
#[cfg(unix)]
pub(crate) fn logical_path<'a>(root: &Path, cp: &'a Path) -> Option<Cow<'a, OsStr>> {
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

    if root == Path::new("/") {
        return Some(Cow::Borrowed(cp.as_os_str()));
    }
    let rel = cp.strip_prefix(root).ok()?;
    let rel_bytes = rel.as_os_str().as_bytes();
    let mut out = Vec::with_capacity(1 + rel_bytes.len());
    out.push(b'/');
    out.extend_from_slice(rel_bytes);
    Some(Cow::Owned(OsString::from_vec(out)))
}

/// Returns `true` when a directory component may consult `trust-socket-producer`:
/// role `0` (`socket-tree`) leaf or role `1` (exact Unix socket) immediate parent,
/// only when ownership is the last remaining failing condition.
pub(crate) fn producer_lookup_eligible(
    role: u8,
    is_leaf: bool,
    is_dir: bool,
    pending: &[OsString],
    uid: u32,
    service_uid: Option<u32>,
    mode: u32,
) -> bool {
    if !is_dir || uid == 0 || service_uid == Some(uid) || (mode & 0o022) != 0 {
        return false;
    }
    match (role, is_leaf) {
        (0, true) => true,
        (1, false) => is_immediate_socket_parent(pending),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Result<Self, std::io::Error> {
            static SEQ: AtomicUsize = AtomicUsize::new(1);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "miraserve-tp-prod-{tag}-{}-{}-{nanos}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn passwd_lookup_handles_zero_one_two_matches_and_large_file() -> TestResult {
        let tmp = TempDir::new("counts")?;
        let passwd = tmp.path.join("passwd");
        fs::write(
            &passwd,
            concat!(
                "root:x:0:0:root:/root:/bin/bash\n",
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                "miraserve-keyd:x:997:997::/nonexistent:/usr/sbin/nologin\n",
                "dup-same:x:1001:1001::/nonexistent:/usr/sbin/nologin\n",
                "dup-same:x:1001:1001::/nonexistent:/usr/sbin/nologin\n",
                "dup-diff:x:1002:1002::/nonexistent:/usr/sbin/nologin\n",
                "dup-diff:x:1003:1003::/nonexistent:/usr/sbin/nologin\n",
                "dup-mixed:x:1004:1004::/nonexistent:/usr/sbin/nologin\n",
                "dup-mixed:x:bad:1004::/nonexistent:/usr/sbin/nologin\n",
                "max-valid:x:4294967294:4294967294::/nonexistent:/usr/sbin/nologin\n",
            ),
        )?;

        // Zero matches.
        assert_eq!(resolve_producer_uid_from("ghost", &passwd), None);

        // One match.
        assert_eq!(resolve_producer_uid_from("www-data", &passwd), Some(33));
        assert_eq!(
            resolve_producer_uid_from("miraserve-keyd", &passwd),
            Some(997)
        );
        assert_eq!(
            resolve_producer_uid_from("max-valid", &passwd),
            Some(u32::MAX - 1)
        );

        // Two matches (identical UID, distinct UIDs, or valid + invalid).
        assert_eq!(resolve_producer_uid_from("dup-same", &passwd), None);
        assert_eq!(resolve_producer_uid_from("dup-diff", &passwd), None);
        assert_eq!(resolve_producer_uid_from("dup-mixed", &passwd), None);

        // Large file (> 4 MiB) with match at the end is read completely without truncation.
        let large_passwd = tmp.path.join("passwd-large");
        let mut large = String::with_capacity(5 * 1024 * 1024);
        for i in 0..85_000_u32 {
            use std::fmt::Write as _;
            let _ = writeln!(
                large,
                "filler{i:06}:x:{}:1000:filler user entry:/nonexistent:/usr/sbin/nologin",
                20_000 + i
            );
        }
        assert!(large.len() > 4 * 1024 * 1024);
        large.push_str("late-producer:x:4321:4321::/nonexistent:/usr/sbin/nologin\n");
        fs::write(&large_passwd, &large)?;
        assert_eq!(
            resolve_producer_uid_from("late-producer", &large_passwd),
            Some(4321)
        );
        Ok(())
    }

    #[test]
    fn passwd_lookup_rejects_unparsable_all_ones_zero_truncated_and_unreadable() -> TestResult {
        let tmp = TempDir::new("reject")?;
        let passwd = tmp.path.join("passwd");
        let overlong_user = "a".repeat(65);
        fs::write(
            &passwd,
            format!(
                concat!(
                    "unparsable:x:abc:33::/nonexistent:/usr/sbin/nologin\n",
                    "empty-uid:x::33::/nonexistent:/usr/sbin/nologin\n",
                    "plus-uid:x:+33:33::/nonexistent:/usr/sbin/nologin\n",
                    "leading-zero:x:033:33::/nonexistent:/usr/sbin/nologin\n",
                    "overflow-uid:x:4294967296:33::/nonexistent:/usr/sbin/nologin\n",
                    "zero-uid:x:0:0::/root:/usr/sbin/nologin\n",
                    "all-ones:x:4294967295:4294967295::/nonexistent:/usr/sbin/nologin\n",
                    "truncated-3:x:3\n",
                    "truncated-6:x:33:33::/nonexistent\n",
                    "extra-8:x:33:33::/nonexistent:/usr/sbin/nologin:extra\n",
                    // Representable invalid account inputs paired with valid UID 33 so
                    // removing account-input validation would wrongly resolve them.
                    "root:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "ROOT:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    ":x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "-flag:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    " www-data :x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "a$b:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "033:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "+33:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    " 33 :x:33:33::/nonexistent:/usr/sbin/nologin\n",
                    "{overlong}:x:33:33::/nonexistent:/usr/sbin/nologin\n",
                ),
                overlong = overlong_user,
            ),
        )?;

        for bad in [
            "unparsable",
            "empty-uid",
            "plus-uid",
            "leading-zero",
            "overflow-uid",
            "zero-uid",
            "all-ones",
            "truncated-3",
            "truncated-6",
            "extra-8",
            "root",
            "ROOT",
            "",
            "-flag",
            " www-data ",
            "a:b",
            "a$b",
            overlong_user.as_str(),
        ] {
            assert_eq!(
                resolve_producer_uid_from(bad, &passwd),
                None,
                "expected None for {bad:?}"
            );
        }

        // Direct numeric UID parsing (strict), verified both with passwd present and with a
        // missing passwd file so numeric resolution never depends on reading /etc/passwd.
        let missing = tmp.path.join("no-such-passwd");
        for path in [&passwd, &missing] {
            assert_eq!(resolve_producer_uid_from("1", path), Some(1));
            assert_eq!(resolve_producer_uid_from("33", path), Some(33));
            assert_eq!(
                resolve_producer_uid_from("4294967294", path),
                Some(u32::MAX - 1)
            );
            for bad_num in ["0", "00", "033", "+33", " 33 ", "4294967295", "4294967296"] {
                assert_eq!(
                    resolve_producer_uid_from(bad_num, path),
                    None,
                    "expected None for numeric {bad_num:?} at {}",
                    path.display()
                );
            }
        }

        // Non-UTF-8 passwd file returns None.
        let non_utf8 = tmp.path.join("passwd-non-utf8");
        fs::write(
            &non_utf8,
            b"www-data:x:33:33:\xff:/var/www:/usr/sbin/nologin\n",
        )?;
        assert_eq!(resolve_producer_uid_from("www-data", &non_utf8), None);

        // Missing file and directory path (unreadable) return None for named accounts.
        assert_eq!(resolve_producer_uid_from("www-data", &missing), None);
        assert_eq!(resolve_producer_uid_from("www-data", &tmp.path), None);

        // Unreadable file via mode 0000 when running non-root.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let unreadable = tmp.path.join("passwd-000");
            fs::write(
                &unreadable,
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
            )?;
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000))?;
            if fs::read_to_string(&unreadable).is_err() {
                assert_eq!(resolve_producer_uid_from("www-data", &unreadable), None);
            }
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600));
        }

        Ok(())
    }

    #[test]
    fn registry_caches_by_account_compares_exact_bytes_and_filters_special_uids() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static FLAKY_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn counting_resolver(user: &str) -> Option<u32> {
            CALLS.fetch_add(1, Ordering::SeqCst);
            match user {
                "www-data" => Some(33),
                "miraserve-keyd" => Some(997),
                "nobody" => Some(65_534),
                "zero" => Some(0),
                "allones" => Some(u32::MAX),
                "flaky" => {
                    let prev = FLAKY_CALLS.fetch_add(1, Ordering::SeqCst);
                    if prev == 0 { None } else { Some(77) }
                }
                _ => None,
            }
        }
        CALLS.store(0, Ordering::SeqCst);
        FLAKY_CALLS.store(0, Ordering::SeqCst);

        let entry = |dir: &str, user: &str| TrustedSocketProducer {
            dir: dir.to_owned(),
            user: user.to_owned(),
        };
        let reg = ProducerRegistry::new(
            vec![
                entry("/run/php", "www-data"),
                entry("/run/php-alt", "www-data"),
                entry("/run/flaky-a", "flaky"),
                entry("/run/flaky-b", "flaky"),
                entry("/run/bad_\u{FFFD}", "www-data"),
                entry("/run/overflow", "nobody"),
                entry("/run/zero", "zero"),
                entry("/run/allones", "allones"),
            ],
            counting_resolver,
        );

        // Two distinct directories sharing "www-data" resolve with a single cached lookup.
        assert_eq!(reg.lookup(b"/run/php", Some(65_534)), Some(33));
        assert_eq!(reg.lookup(b"/run/php-alt", Some(65_534)), Some(33));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);

        // Two distinct directories sharing a failing account ("flaky", whose stub returns
        // None first and Some(77) thereafter) both fail with exactly one resolver call.
        assert_eq!(reg.lookup(b"/run/flaky-a", Some(65_534)), None);
        assert_eq!(reg.lookup(b"/run/flaky-b", Some(65_534)), None);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
        assert_eq!(FLAKY_CALLS.load(Ordering::SeqCst), 1);

        // Symlink alias and non-UTF-8 bytes do not match.
        assert_eq!(reg.lookup(b"/var/run/php", Some(65_534)), None);
        assert_eq!(reg.lookup(b"/run/bad_\xff", Some(65_534)), None);
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);

        // Overflow UID, 0, and u32::MAX are filtered out.
        assert_eq!(reg.lookup(b"/run/overflow", Some(65_534)), None);
        assert_eq!(reg.lookup(b"/run/overflow", Some(99_999)), Some(65_534));
        assert_eq!(reg.lookup(b"/run/zero", Some(65_534)), None);
        assert_eq!(reg.lookup(b"/run/allones", Some(65_534)), None);

        // Confirm both accounts used in the duplicate test resolve when declared alone.
        let keyd_only =
            ProducerRegistry::new(vec![entry("/run/php", "miraserve-keyd")], counting_resolver);
        assert_eq!(keyd_only.lookup(b"/run/php", Some(65_534)), Some(997));

        // Duplicate in-memory directory entries with two resolvable accounts fail closed in
        // either order with zero resolver calls.
        for pair in [
            vec![
                entry("/run/php", "www-data"),
                entry("/run/php", "miraserve-keyd"),
            ],
            vec![
                entry("/run/php", "miraserve-keyd"),
                entry("/run/php", "www-data"),
            ],
        ] {
            CALLS.store(0, Ordering::SeqCst);
            let dup = ProducerRegistry::new(pair, counting_resolver);
            assert_eq!(dup.lookup(b"/run/php", Some(65_534)), None);
            assert_eq!(CALLS.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn immediate_parent_and_producer_eligibility_matrix() {
        let segs = |parts: &[&str]| -> Vec<OsString> { parts.iter().map(OsString::from).collect() };

        assert!(is_immediate_socket_parent(&segs(&["fpm.sock"])));
        assert!(is_immediate_socket_parent(&segs(&["fpm.sock", "."])));
        assert!(is_immediate_socket_parent(&segs(&["fpm.sock", ".", "."])));
        assert!(!is_immediate_socket_parent(&segs(&["pool.sock", "future"])));
        assert!(!is_immediate_socket_parent(&segs(&["fpm.sock", "sub"])));
        assert!(!is_immediate_socket_parent(&segs(&[".", "fpm.sock"])));
        assert!(!is_immediate_socket_parent(&segs(&[
            "fpm.sock", "..", "sub"
        ])));
        assert!(!is_immediate_socket_parent(&segs(&[".."])));
        assert!(!is_immediate_socket_parent(&segs(&["."])));
        assert!(!is_immediate_socket_parent(&[]));

        let one = segs(&["fpm.sock"]);
        let nested = segs(&["pool.sock", "future"]);
        let trailing = segs(&[".", "fpm.sock"]);

        // Eligible: role 0 leaf and role 1 immediate parent with non-writable mode and non-base owner.
        for mode in [0o755, 0o750, 0o2750, 0o550] {
            assert!(producer_lookup_eligible(
                0,
                true,
                true,
                &[],
                33,
                Some(998),
                mode
            ));
            assert!(producer_lookup_eligible(
                1,
                false,
                true,
                &one,
                33,
                Some(998),
                mode
            ));
        }

        // Ineligible: writable modes (including isolated other-write 0757 and ACL write mask
        // 0o020), base owners, non-dir, wrong positions/roles.
        for wr_mode in [0o757, 0o770, 0o775, 0o777, 0o1777, 0o2770, 0o750 | 0o020] {
            assert!(!producer_lookup_eligible(
                0,
                true,
                true,
                &[],
                33,
                Some(998),
                wr_mode
            ));
            assert!(!producer_lookup_eligible(
                1,
                false,
                true,
                &one,
                33,
                Some(998),
                wr_mode
            ));
        }
        assert!(!producer_lookup_eligible(
            0,
            true,
            true,
            &[],
            0,
            Some(998),
            0o755
        ));
        assert!(!producer_lookup_eligible(
            0,
            true,
            true,
            &[],
            998,
            Some(998),
            0o755
        ));
        assert!(!producer_lookup_eligible(
            0,
            true,
            false,
            &[],
            33,
            Some(998),
            0o644
        ));
        assert!(!producer_lookup_eligible(
            0,
            false,
            true,
            &one,
            33,
            Some(998),
            0o755
        ));
        assert!(!producer_lookup_eligible(
            1,
            true,
            true,
            &[],
            33,
            Some(998),
            0o755
        ));
        assert!(!producer_lookup_eligible(
            1,
            false,
            true,
            &nested,
            33,
            Some(998),
            0o755
        ));
        assert!(!producer_lookup_eligible(
            1,
            false,
            true,
            &trailing,
            33,
            Some(998),
            0o755
        ));
        for role in [2_u8, 3] {
            for is_leaf in [false, true] {
                assert!(!producer_lookup_eligible(
                    role,
                    is_leaf,
                    true,
                    &one,
                    33,
                    Some(998),
                    0o755
                ));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn logical_path_preserves_exact_os_bytes() {
        use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

        assert_eq!(
            logical_path(Path::new("/"), Path::new("/run/php"))
                .as_deref()
                .map(OsStr::as_bytes),
            Some(b"/run/php".as_slice())
        );
        assert_eq!(
            logical_path(
                Path::new("/dev/shm/root"),
                Path::new("/dev/shm/root/run/php")
            )
            .as_deref()
            .map(OsStr::as_bytes),
            Some(b"/run/php".as_slice())
        );
        let non_utf8_cp = PathBuf::from(OsString::from_vec(b"/dev/shm/root/run/bad_\xff".to_vec()));
        assert_eq!(
            logical_path(Path::new("/dev/shm/root"), &non_utf8_cp)
                .as_deref()
                .map(OsStr::as_bytes),
            Some(b"/run/bad_\xff".as_slice())
        );
    }
}
