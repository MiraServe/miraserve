//! Tests for deny-list file format (§2), range merging & lookup (§3.3), read discipline &
//! budgets (A1), Unix trust checks (A5/A14), precedence (A8), and reload error formatting (A14).

mod common;

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::kdl_path;
#[cfg(unix)]
use miraserve_config::DenyListConfig;
use miraserve_config::{Config, parse_kdl};
use miraserve_http::{
    CompiledDenyList, DenyListParseError, MAX_DENY_LIST_EXEMPT_ENTRIES, ShortPrefixSummary,
    load_deny_lists, load_deny_lists_with_limits,
};
#[cfg(unix)]
use miraserve_http::{DenyListScope, load_deny_lists_with_grant_check};
use miraserve_static::{TrustedFileOpenError, open_trusted_regular_file_no_follow};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TrustedTempDir {
    path: PathBuf,
}

impl TrustedTempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ms-dl-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        set_mode(&dir, 0o750)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TrustedTempDir {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = set_mode(&self.path, 0o750);
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn write_trusted_file(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    fs::write(path, contents)?;
    #[cfg(unix)]
    set_mode(path, 0o640)?;
    Ok(())
}

fn config_with_lists(
    exempt: Option<&Path>,
    server: &[(&str, &Path)],
    sites: &[(&str, &[(&str, &Path)])],
) -> Result<Config, Box<dyn std::error::Error>> {
    let mut kdl = String::from("server {\n    listen \"127.0.0.1:8443\"\n");
    if let Some(ex) = exempt {
        let _ = writeln!(kdl, "    deny-list-exempt \"{}\"", kdl_path(ex));
    }
    for (label, path) in server {
        let _ = writeln!(
            kdl,
            "    deny-list \"{}\" label=\"{label}\"",
            kdl_path(path)
        );
    }
    kdl.push_str("}\n");
    for (host, lists) in sites {
        let _ = writeln!(kdl, "site \"{host}\" {{\n    route \"/\" {{ respond 404 }}");
        for (label, path) in *lists {
            let _ = writeln!(
                kdl,
                "    deny-list \"{}\" label=\"{label}\"",
                kdl_path(path)
            );
        }
        kdl.push_str("}\n");
    }
    let (cfg, _) = parse_kdl("test.kdl", &kdl)?;
    Ok(cfg)
}

#[test]
fn file_format_edge_cases_and_canonical_matching() -> TestResult {
    // Empty and comment-only files are valid with 0 entries.
    let (empty, short) = CompiledDenyList::parse_bytes(b"", false, 0, 1000)
        .map_err(|e| format!("empty failed: {e:?}"))?;
    assert!(empty.is_empty());
    assert_eq!(empty.raw_entries(), 0);
    assert_eq!(short, None);

    let (comments, short) = CompiledDenyList::parse_bytes(
        b"   \t \r\n# full comment\n  \t # indented comment\r\n",
        false,
        0,
        1000,
    )
    .map_err(|e| format!("comments failed: {e:?}"))?;
    assert!(comments.is_empty());
    assert_eq!(comments.raw_entries(), 0);
    assert_eq!(short, None);

    // Rich valid entries: CRLF, spaces/tabs, inline comments, duplicates, overlaps,
    // v4-mapped IPv6 prefixes 96..=128, bare IPv6 and /128, max endpoints, Unicode space + slash spaces (A11).
    let content = concat!(
        "  192.0.2.10  # inline space comment\r\n",
        "\t192.0.2.11\t# inline tab comment # extra #\n",
        "192.0.2.10\n",
        "::ffff:198.51.100.0/120 # mapped v4 /24\n",
        "::ffff:203.0.113.5\n",
        "2001:db8::1\n",
        "2001:db8::2/128\n",
        "255.255.255.254/32\n",
        "255.255.255.255/32\n",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128\n",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128\n",
        "\u{00A0}10.1.0.0 / 24\n",
    );
    let (list, short) = CompiledDenyList::parse_bytes(content.as_bytes(), false, 0, 1000)
        .map_err(|e| format!("valid list failed: {e:?}"))?;
    assert_eq!(list.raw_entries(), 12);
    assert_eq!(short, None);

    // Adjacent 192.0.2.10 + 192.0.2.11 merge; 255.255.255.254 + .255 merge without overflow!
    assert_eq!(list.v4_range_count(), 5);
    // 2001:db8::1 + ::2 merge; max IPv6 endpoints merge without overflow!
    assert_eq!(list.v6_range_count(), 2);

    assert!(list.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))));
    assert!(!list.contains(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12))));
    // Canonical lookup: v4-mapped client IP matches IPv4 range!
    assert!(list.contains(IpAddr::V6("::ffff:192.0.2.10".parse()?)));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    assert!(list.contains(IpAddr::V6("::ffff:198.51.100.255".parse()?)));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 99))));
    assert!(list.contains(IpAddr::V6("2001:db8::1".parse()?)));
    assert!(list.contains(IpAddr::V6("2001:db8::2".parse()?)));
    assert!(!list.contains(IpAddr::V6("2001:db8::3".parse()?)));
    assert!(list.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
    assert!(list.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX - 1))));
    assert!(!list.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX - 2))));
    Ok(())
}

#[test]
fn slash_zero_and_short_prefixes_canonicalize_and_merge_safely() -> TestResult {
    // 0.0.0.0/0, ::/0, and ::ffff:0.0.0.0/96 (canonical IPv4 /0!)
    let (list, short) = CompiledDenyList::parse_bytes(
        b"# header\n10.0.0.0/8\n0.0.0.0/0\n::ffff:0.0.0.0/96\n::/0\n2000::/15\n",
        false,
        0,
        1000,
    )
    .map_err(|e| format!("slash zero failed: {e:?}"))?;
    assert_eq!(list.raw_entries(), 5);
    assert_eq!(list.v4_range_count(), 1);
    assert_eq!(list.v6_range_count(), 1);
    assert!(list.contains(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(list.contains(IpAddr::V4(Ipv4Addr::BROADCAST)));
    assert!(list.contains(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(list.contains(IpAddr::V6(Ipv6Addr::from(u128::MAX))));
    // First short prefix is line 3 (`0.0.0.0/0`), total 4 short entries (lines 3, 4, 5, 6).
    assert_eq!(
        short,
        Some(ShortPrefixSummary {
            first_line: 3,
            count: 4
        })
    );

    // Adjacent halves cover full address space without overflow.
    let (halves, _) =
        CompiledDenyList::parse_bytes(b"0.0.0.0/1\n128.0.0.0/1\n::/1\n8000::/1\n", false, 0, 1000)
            .map_err(|e| format!("halves failed: {e:?}"))?;
    assert_eq!(halves.v4_range_count(), 1);
    assert_eq!(halves.v6_range_count(), 1);
    assert!(halves.contains(IpAddr::V4(Ipv4Addr::new(127, 255, 255, 255))));
    assert!(halves.contains(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0))));
    Ok(())
}

#[test]
fn syntax_errors_bom_utf8_and_host_bits_report_exact_line() -> TestResult {
    // CR-only lines without LF reach IpCidr::parse and give E318 on that line (finding #19).
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"\r", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"192.0.2.1\n\r", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 2, .. })
    ));
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"\r\r\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));

    // Leading UTF-8 BOM on line 1 -> E318 line 1
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"\xEF\xBB\xBF1.2.3.4\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));

    // Invalid UTF-8 in comment on line 3 -> E318 line 3
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"1.2.3.4\n# ok\n# bad \xFF byte\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 3, .. })
    ));

    // Non-whitespace `#` is not an inline comment -> E318
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"1.2.3.4#attached\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));

    // Non-zero host bits -> E318
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"192.0.2.1/24\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"::ffff:192.0.2.1/120\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));
    assert!(matches!(
        CompiledDenyList::parse_bytes(b"::ffff:192.0.2.0/95\n", false, 0, 100),
        Err(DenyListParseError::Syntax { line: 1, .. })
    ));

    // Syntax error BEFORE entry cap wins (A8: lines processed in order).
    let mut bad_before_cap = String::new();
    for i in 0..5 {
        let _ = writeln!(bad_before_cap, "10.0.0.{i}");
    }
    bad_before_cap.push_str("not-an-ip-secret-token-xyz\n");
    for i in 10..20 {
        let _ = writeln!(bad_before_cap, "10.0.0.{i}");
    }
    match CompiledDenyList::parse_bytes(bad_before_cap.as_bytes(), false, 0, 8) {
        Err(DenyListParseError::Syntax { line: 6, reason }) => {
            assert!(
                !reason.contains("secret-token"),
                "error reason must never quote file content: {reason}"
            );
        }
        other => return Err(format!("expected syntax error at line 6, got: {other:?}").into()),
    }

    // Exempt entry cap: 4096 passes, 4097th gives EntryBudget at exact line.
    let mut exempt_buf = String::from("# header\n");
    for i in 0..MAX_DENY_LIST_EXEMPT_ENTRIES {
        let a = (i / 256) % 256;
        let b = i % 256;
        let _ = writeln!(exempt_buf, "10.0.{a}.{b}");
    }
    let (ok_exempt, _) = CompiledDenyList::parse_bytes(exempt_buf.as_bytes(), true, 0, 10_000)
        .map_err(|e| format!("4096 exempt entries should pass: {e:?}"))?;
    assert_eq!(ok_exempt.raw_entries(), MAX_DENY_LIST_EXEMPT_ENTRIES);

    exempt_buf.push_str("10.1.0.1\n");
    assert!(matches!(
        CompiledDenyList::parse_bytes(exempt_buf.as_bytes(), true, 0, 10_000),
        Err(DenyListParseError::EntryBudget { line: 4098, .. })
    ));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn loader_budgets_sharing_and_changed_while_read() -> TestResult {
    let tmp = TrustedTempDir::new("budgets")?;
    let f1 = tmp.path().join("a.txt");
    let f2 = tmp.path().join("b.txt");
    let f3 = tmp.path().join("c.txt");
    write_trusted_file(&f1, b"192.0.2.1\n192.0.2.2\n")?;
    write_trusted_file(&f2, b"198.51.100.1\n")?;
    write_trusted_file(&f3, b"203.0.113.1\n")?;

    // Shared path key across server & site: read once, count on both, W036 once on first ref.
    let shared_broad = tmp.path().join("broad.txt");
    write_trusted_file(&shared_broad, b"0.0.0.0/0\n192.0.2.1\n")?;
    let cfg_shared = config_with_lists(
        None,
        &[("srv", &shared_broad)],
        &[("a.test", &[("site-a", &shared_broad)])],
    )?;
    let out = load_deny_lists(&cfg_shared);
    assert!(out.result.is_ok());
    assert_eq!(out.report.len(), 2);
    assert_eq!(out.report.first().and_then(|r| r.entries), Some(2));
    assert_eq!(out.report.get(1).and_then(|r| r.entries), Some(2));
    assert_eq!(out.short_prefix_warnings.len(), 1);
    assert_eq!(
        out.short_prefix_warnings
            .first()
            .map(|w| w.ref_name.as_str()),
        Some("server.deny_lists[0]")
    );

    // Distinct path keys counted BEFORE any open -> E319 even when 3rd file does not exist!
    let missing = tmp.path().join("does-not-exist.txt");
    let cfg_cap = config_with_lists(None, &[("l1", &f1), ("l2", &f2), ("l3", &missing)], &[])?;
    let out_cap = load_deny_lists_with_limits(&cfg_cap, None, 2, 1024, 1024, 100);
    let err = out_cap.result.err().ok_or("expected E319 file count cap")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.ref_name, "server.deny_lists[2]");
    assert_eq!(err.line, None);
    // Nothing was opened, so all references have entries = None.
    assert!(out_cap.report.iter().all(|r| r.entries.is_none()));

    // Aggregate byte cap -> E319 on second file; first file keeps its count, second/third null.
    let cfg_bytes = config_with_lists(None, &[("l1", &f1), ("l2", &f2), ("l3", &f3)], &[])?;
    let out_bytes = load_deny_lists_with_limits(&cfg_bytes, None, 10, 1024, 24, 100);
    let err = out_bytes
        .result
        .err()
        .ok_or("expected E319 aggregate bytes")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.ref_name, "server.deny_lists[1]");
    assert_eq!(err.line, None);
    assert_eq!(out_bytes.report.first().and_then(|r| r.entries), Some(2));
    assert_eq!(out_bytes.report.get(1).and_then(|r| r.entries), None);
    assert_eq!(out_bytes.report.get(2).and_then(|r| r.entries), None);

    // Per-file size cap -> E319
    let out_file_sz = load_deny_lists_with_limits(&cfg_bytes, None, 10, 10, 1024, 100);
    let err = out_file_sz.result.err().ok_or("expected E319 file size")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.ref_name, "server.deny_lists[0]");
    assert_eq!(err.line, None);

    // Aggregate entry cap -> E319 naming exact line!
    let out_entries = load_deny_lists_with_limits(&cfg_bytes, None, 10, 1024, 1024, 2);
    let err = out_entries.result.err().ok_or("expected E319 entry cap")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.ref_name, "server.deny_lists[1]");
    assert_eq!(err.line, Some(1));
    assert!(
        err.format_reload_status().starts_with(&format!(
            "E319 server.deny_lists[1] line 1: {}:",
            f2.display()
        )),
        "unexpected reload status format: {}",
        err.format_reload_status()
    );

    // Finding #23: on a failed load, every reference to a path key that completed before the error
    // gets its entry count populated (`[2, null, 2]`).
    let bad_b = tmp.path().join("bad_b.txt");
    write_trusted_file(&bad_b, b"not-a-valid-ip\n")?;
    let cfg_partial = config_with_lists(
        None,
        &[("srv-a", &f1), ("srv-b", &bad_b)],
        &[("site.test", &[("site-a", &f1)])],
    )?;
    let out_partial = load_deny_lists(&cfg_partial);
    let err_partial = out_partial
        .result
        .err()
        .ok_or("expected E318 on malformed B")?;
    assert_eq!(err_partial.code, "E318");
    let partial_counts: Vec<Option<usize>> = out_partial.report.iter().map(|r| r.entries).collect();
    assert_eq!(
        partial_counts,
        vec![Some(2), None, Some(2)],
        "later reference to completed path key A must keep its entry count"
    );

    // Changed-while-being-read detection (A1, P2-5):
    // - On Unix, a concurrent in-place write mutates the file and fails with E317
    //   "changed while being read".
    // - On Windows, the trusted reader excludes `FILE_SHARE_WRITE`, so the concurrent write
    //   inside the hook fails with `ERROR_SHARING_VIOLATION` (32) and the read returns the
    //   original bytes.
    let opened =
        open_trusted_regular_file_no_follow(&f1).map_err(|e| format!("open failed: {e:?}"))?;
    #[cfg(unix)]
    {
        let mut hook_write = Ok(());
        let changed = opened.read_bounded_with_hook(1024, 1024, || {
            hook_write = fs::write(&f1, b"192.0.2.1\n192.0.2.2\n192.0.2.99\n");
        });
        hook_write?;
        assert_eq!(
            changed,
            Err(TrustedFileOpenError::Io(
                "changed while being read".to_owned()
            ))
        );
    }
    #[cfg(windows)]
    {
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let mut hook_ran = false;
        let read_bytes = opened.read_bounded_with_hook(1024, 1024, || {
            hook_ran = true;
            let write_res = fs::write(&f1, b"192.0.2.1\n192.0.2.2\n192.0.2.99\n");
            assert_eq!(
                write_res
                    .as_ref()
                    .err()
                    .and_then(std::io::Error::raw_os_error),
                Some(ERROR_SHARING_VIOLATION),
                "expected concurrent fs::write to fail with ERROR_SHARING_VIOLATION (32) on Windows, got {write_res:?}"
            );
        });
        assert!(hook_ran, "changed-while-read hook must execute");
        assert_eq!(read_bytes, Ok(b"192.0.2.1\n192.0.2.2\n".to_vec()));
    }

    // Hard-link sharing within one activation (A1): same Arc, charged once for entries/bytes.
    #[cfg(unix)]
    {
        let hlink = tmp.path().join("hardlink.txt");
        fs::hard_link(&f2, &hlink)?;
        let cfg_hl = config_with_lists(None, &[("orig", &f2), ("alias", &hlink)], &[])?;
        let out_hl = load_deny_lists_with_limits(&cfg_hl, None, 10, 1024, 20, 1);
        let compiled = out_hl
            .result
            .map_err(|e| format!("hard-link sharing should not double-charge budgets: {e}"))?;
        let first = compiled.server.first().ok_or("missing first")?;
        let second = compiled.server.get(1).ok_or("missing second")?;
        assert!(
            Arc::ptr_eq(&first.set, &second.set),
            "hard-linked files in one activation must share one compiled Arc"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn unix_trust_symlink_nonregular_and_precedence_rules() -> TestResult {
    let tmp = TrustedTempDir::new("trust")?;

    // 1. Group-writable leaf -> E321
    let group_w_file = tmp.path().join("gw.txt");
    write_trusted_file(&group_w_file, b"192.0.2.1\n")?;
    set_mode(&group_w_file, 0o660)?;
    let cfg_group_w = config_with_lists(None, &[("gw", &group_w_file)], &[])?;
    let err = load_deny_lists(&cfg_group_w)
        .result
        .err()
        .ok_or("expected E321 on group-writable file")?;
    assert_eq!(err.code, "E321");
    assert_eq!(err.line, None);
    assert_eq!(err.ref_name, "server.deny_lists[0]");

    // 2. World-writable leaf -> E321
    let world_w_file = tmp.path().join("ww.txt");
    write_trusted_file(&world_w_file, b"192.0.2.1\n")?;
    set_mode(&world_w_file, 0o646)?;
    let cfg_world_w = config_with_lists(None, &[("ww", &world_w_file)], &[])?;
    let err = load_deny_lists(&cfg_world_w)
        .result
        .err()
        .ok_or("expected E321 on world-writable file")?;
    assert_eq!(err.code, "E321");

    // 3. Group-writable ancestor directory -> E321 even if leaf is missing (precedence E321 > E317)!
    let bad_dir = tmp.path().join("bad_dir");
    fs::create_dir(&bad_dir)?;
    set_mode(&bad_dir, 0o770)?;
    let inside_bad = bad_dir.join("missing.txt");
    let cfg_bad_dir = config_with_lists(None, &[("bd", &inside_bad)], &[])?;
    let err = load_deny_lists(&cfg_bad_dir)
        .result
        .err()
        .ok_or("expected E321 on group-writable ancestor")?;
    assert_eq!(err.code, "E321");
    set_mode(&bad_dir, 0o750)?;

    // 4. Symlink leaf -> E317
    let target = tmp.path().join("real.txt");
    write_trusted_file(&target, b"192.0.2.1\n")?;
    let sym = tmp.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &sym)?;
    let cfg_sym = config_with_lists(None, &[("sym", &sym)], &[])?;
    let err = load_deny_lists(&cfg_sym)
        .result
        .err()
        .ok_or("expected E317 on symlink leaf")?;
    assert_eq!(err.code, "E317");

    // 5. Non-regular file (directory) -> E317
    let sub = tmp.path().join("adir");
    fs::create_dir(&sub)?;
    set_mode(&sub, 0o750)?;
    let cfg_dir = config_with_lists(None, &[("dir", &sub)], &[])?;
    let err = load_deny_lists(&cfg_dir)
        .result
        .err()
        .ok_or("expected E317 on directory leaf")?;
    assert_eq!(err.code, "E317");

    // 6. Precedence: E320 grant failure wins over E321 trust and E317 missing!
    let grant_fail = |_p: &Path| Err("unsafe parent directory".to_owned());
    let out_e320 = load_deny_lists_with_grant_check(&cfg_group_w, Some(&grant_fail));
    let err = out_e320.result.err().ok_or("expected E320 over E321")?;
    assert_eq!(err.code, "E320");
    assert_eq!(err.line, None);
    assert!(
        err.format_reload_status().starts_with(&format!(
            "E320 server.deny_lists[0] {}:",
            group_w_file.display()
        )),
        "unexpected E320 status: {}",
        err.format_reload_status()
    );

    // 7. Precedence: E319 file size wins over E318 syntax error!
    let big_bad = tmp.path().join("big_bad.txt");
    write_trusted_file(&big_bad, b"garbage-content-longer-than-10-bytes\n")?;
    let cfg_big_bad = config_with_lists(None, &[("bb", &big_bad)], &[])?;
    let err = load_deny_lists_with_limits(&cfg_big_bad, None, 10, 10, 1024, 100)
        .result
        .err()
        .ok_or("expected E319 over E318")?;
    assert_eq!(err.code, "E319");
    assert_eq!(err.line, None);

    // 8. Check report scope / site_index / site / label / ref fields on a site list.
    let site_file = tmp.path().join("site.txt");
    write_trusted_file(&site_file, b"198.51.100.7\n")?;
    let exempt_file = tmp.path().join("exempt.txt");
    write_trusted_file(&exempt_file, b"127.0.0.1\n")?;
    let mut cfg_full = config_with_lists(
        Some(&exempt_file),
        &[("srv", &target)],
        &[("tenant.test", &[("site-list", &site_file)])],
    )?;
    // Quarantined site lists are still loaded (activation-wide prerequisite §6.1).
    if let Some(s) = cfg_full.sites.first_mut() {
        s.quarantine = Some("unsafe root".to_owned());
        s.deny_lists = vec![DenyListConfig {
            path: site_file.display().to_string(),
            label: "site-list".to_owned(),
        }];
    }
    let out_full = load_deny_lists(&cfg_full);
    assert!(out_full.result.is_ok());
    assert_eq!(out_full.report.len(), 3);
    assert_eq!(
        out_full.report.first().map(|r| r.scope),
        Some(DenyListScope::Exempt)
    );
    assert_eq!(
        out_full.report.first().map(|r| r.ref_name.as_str()),
        Some("server.deny_list_exempt")
    );
    assert_eq!(
        out_full.report.get(2).map(|r| (
            r.ref_name.as_str(),
            r.scope,
            r.site_index,
            r.site.as_deref(),
            r.label.as_deref(),
            r.entries
        )),
        Some((
            "sites[0].deny_lists[0]",
            DenyListScope::Site,
            Some(0),
            Some("tenant.test"),
            Some("site-list"),
            Some(1),
        ))
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_reparse_point_symlink_and_junction_are_refused_with_e317() -> TestResult {
    let tmp = TrustedTempDir::new("win-reparse")?;
    let real_dir = tmp.path().join("real_dir");
    fs::create_dir_all(&real_dir)?;
    let real_file = real_dir.join("real.txt");
    write_trusted_file(&real_file, b"192.0.2.1\n")?;

    // 1. Directory junction ancestor (reparse point, creatable without elevation on NTFS).
    //    Junction setup MUST succeed so this test never passes with zero assertions (P2-9).
    let junction = tmp.path().join("dir_junction");
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&real_dir)
        .output()
        .map_err(|err| format!("failed to run `cmd /C mklink /J`: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "`cmd /C mklink /J` failed with status {}: stdout={} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        )
        .into());
    }
    let through_junction = junction.join("real.txt");
    let cfg_j = config_with_lists(None, &[("junc", &through_junction)], &[])?;
    let err = load_deny_lists(&cfg_j)
        .result
        .err()
        .ok_or("expected E317 on Windows directory junction ancestor")?;
    assert_eq!(err.code, "E317");

    // 2. File symlink leaf (skip ONLY on Windows ERROR_PRIVILEGE_NOT_HELD = 1314).
    let link_file = tmp.path().join("link.txt");
    match std::os::windows::fs::symlink_file(&real_file, &link_file) {
        Ok(()) => {
            let cfg_s = config_with_lists(None, &[("sym", &link_file)], &[])?;
            let err = load_deny_lists(&cfg_s)
                .result
                .err()
                .ok_or("expected E317 on Windows symlink leaf")?;
            assert_eq!(err.code, "E317");
        }
        Err(err) if err.raw_os_error() == Some(1314) => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_share_mode_rejects_concurrent_writer_with_e317_and_allows_rename() -> TestResult {
    const ERROR_SHARING_VIOLATION: i32 = 32;

    let tmp = TrustedTempDir::new("win-share")?;
    let list_file = tmp.path().join("feed.txt");
    write_trusted_file(&list_file, b"192.0.2.10\n")?;
    let cfg = config_with_lists(None, &[("feed", &list_file)], &[])?;

    // 1. A file held open with a conflicting sharing mode gives E317 ("conflicting file sharing mode").
    {
        let _writer = fs::OpenOptions::new().write(true).open(&list_file)?;
        let err = load_deny_lists(&cfg)
            .result
            .err()
            .ok_or("expected E317 when list file has conflicting file sharing mode")?;
        assert_eq!(err.code, "E317");
        assert!(
            err.reason.contains("conflicting file sharing mode"),
            "expected 'conflicting file sharing mode' in E317 reason, got: {}",
            err.reason
        );
    }

    // 2. While MiraServe holds the trusted read handle open (FILE_SHARE_READ | FILE_SHARE_DELETE,
    //    no FILE_SHARE_WRITE), a concurrent writer open is rejected with sharing violation, while
    //    atomic replacement by rename still succeeds.
    {
        let opened = miraserve_static::open_trusted_regular_file_no_follow(&list_file)
            .map_err(|err| format!("expected clean trusted open: {err:?}"))?;
        let write_err = fs::OpenOptions::new()
            .write(true)
            .open(&list_file)
            .err()
            .ok_or("expected writer open to fail while trusted read handle is active")?;
        assert_eq!(
            write_err.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION),
            "expected ERROR_SHARING_VIOLATION (32), got {write_err}"
        );

        let staged = tmp.path().join("feed.txt.new");
        write_trusted_file(&staged, b"198.51.100.77\n")?;
        fs::rename(&staged, &list_file)?;
        let _ = opened;
    }

    let loaded = load_deny_lists(&cfg)
        .result
        .map_err(|e| format!("unexpected reload failure after rename: {e:?}"))?;
    let set = loaded
        .server
        .first()
        .ok_or("missing compiled server list")?;
    assert!(set.set.contains("198.51.100.77".parse()?));
    assert!(!set.set.contains("192.0.2.10".parse()?));
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_opener_rejects_multi_component_verbatim_segments() -> TestResult {
    // P2-2: A verbatim (`\\?\`) component containing `/` or a drive prefix (`C:feed.txt`) would
    // be re-parsed by the relative opener (`Dir::open_with`) into multiple components or a
    // different path. The Windows opener must reject such components before opening, even when
    // the re-parsed ordinary path exists on disk.
    let tmp = TrustedTempDir::new("win-verbatim")?;
    let group = tmp.path().join("group");
    let nested = group.join("sub");
    fs::create_dir_all(&nested)?;
    let leaf_file = group.join("feed.txt");
    let nested_file = nested.join("feed.txt");
    write_trusted_file(&leaf_file, b"192.0.2.10\n")?;
    write_trusted_file(&nested_file, b"192.0.2.11\n")?;

    let canonical_tmp = fs::canonicalize(tmp.path())?;
    let canonical_str = canonical_tmp
        .to_str()
        .ok_or("non-utf8 canonical temp dir")?;
    let verbatim_base = if canonical_str.starts_with(r"\\?\") {
        canonical_str.trim_end_matches('\\').to_owned()
    } else {
        format!(r"\\?\{}", canonical_str.trim_end_matches('\\'))
    };

    // 1. Verbatim leaf `group/feed.txt` must be rejected even though `group\feed.txt` exists.
    let bad_leaf = PathBuf::from(format!(r"{verbatim_base}\group/feed.txt"));
    assert!(
        matches!(
            open_trusted_regular_file_no_follow(&bad_leaf),
            Err(TrustedFileOpenError::Io(_))
        ),
        "verbatim leaf with '/' must be rejected instead of opening group\\feed.txt: {}",
        bad_leaf.display()
    );

    // 2. Verbatim ancestor `group/sub` must be rejected even though `group\sub\feed.txt` exists.
    let bad_parent = PathBuf::from(format!(r"{verbatim_base}\group/sub\feed.txt"));
    assert!(
        matches!(
            open_trusted_regular_file_no_follow(&bad_parent),
            Err(TrustedFileOpenError::Io(_))
        ),
        "verbatim ancestor with '/' must be rejected: {}",
        bad_parent.display()
    );

    // 3. Verbatim component `C:feed.txt` (parses as [Prefix, Normal] standalone) must be rejected
    //    by MiraServe's single-relative-component guard before reaching `Dir::open_with`.
    let bad_drive_comp = PathBuf::from(format!(r"{verbatim_base}\C:feed.txt"));
    match open_trusted_regular_file_no_follow(&bad_drive_comp) {
        Err(TrustedFileOpenError::Io(reason)) => {
            assert!(
                reason.contains("does not parse as a single relative component"),
                "expected guard reason for verbatim drive-prefix component {}, got: {reason}",
                bad_drive_comp.display()
            );
        }
        other => {
            return Err(format!(
                "expected TrustedFileOpenError::Io for verbatim drive-prefix component {}, got: {other:?}",
                bad_drive_comp.display()
            )
            .into());
        }
    }

    // 4. Control: valid verbatim path using only `\` opens and reads cleanly.
    let good_verbatim = PathBuf::from(format!(r"{verbatim_base}\group\feed.txt"));
    let opened = open_trusted_regular_file_no_follow(&good_verbatim)
        .map_err(|err| format!("valid verbatim path failed: {err:?}"))?;
    let bytes = opened
        .read_bounded(1024, 1024)
        .map_err(|err| format!("valid verbatim read failed: {err:?}"))?;
    assert_eq!(bytes, b"192.0.2.10\n");

    // 5. Control: non-verbatim path with mixed separators opens and reads cleanly.
    if let Some(plain) = verbatim_base
        .strip_prefix(r"\\?\")
        .filter(|p| !p.starts_with("UNC\\"))
    {
        let mixed = PathBuf::from(format!("{}/group\\feed.txt", plain.replace('\\', "/")));
        let opened_mixed = open_trusted_regular_file_no_follow(&mixed)
            .map_err(|err| format!("valid non-verbatim mixed-separator path failed: {err:?}"))?;
        let mixed_bytes = opened_mixed
            .read_bounded(1024, 1024)
            .map_err(|err| format!("valid mixed-separator read failed: {err:?}"))?;
        assert_eq!(mixed_bytes, b"192.0.2.10\n");
    }

    Ok(())
}
