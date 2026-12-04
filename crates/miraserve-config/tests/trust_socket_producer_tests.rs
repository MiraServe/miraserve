//! Parser, validator, stable indexing, normalized JSON, and runtime confinement
//! equality tests for `server.sandbox.trust-socket-producer`.

use miraserve_config::{
    ConfigError, ConfigIssue, MAX_TRUSTED_SOCKET_PRODUCERS, SandboxConfig, SeccompMode,
    TrustedSocketProducer, parse_kdl, parse_kdl_detailed,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn assert_exact_span(
    src: &str,
    issue: &ConfigIssue,
    expected_text: &str,
    use_rfind: bool,
    label: &str,
) -> TestResult {
    let loc = issue
        .location
        .ok_or_else(|| format!("{label}: missing source location"))?;
    let expected_offset = if use_rfind {
        src.rfind(expected_text)
    } else {
        src.find(expected_text)
    }
    .ok_or_else(|| format!("{label}: missing expected span text {expected_text:?}"))?;
    assert_eq!(
        loc.offset,
        expected_offset,
        "{label}: span offset mismatch: actual slice={:?}, expected={expected_text:?}",
        src.get(loc.offset..loc.offset.saturating_add(loc.length))
    );
    assert_eq!(
        loc.length,
        expected_text.len(),
        "{label}: span length mismatch: actual slice={:?}, expected={expected_text:?}",
        src.get(loc.offset..loc.offset.saturating_add(loc.length))
    );
    Ok(())
}

fn sandbox_kdl(sandbox_body: &str) -> String {
    format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }}
    sandbox {{
        user "miraserve"
        landlock #true
        seccomp "strict"
{sandbox_body}
    }}
}}
site "app.example" {{
    route "/" {{ respond 404 }}
}}
"#
    )
}

#[test]
fn parses_kdl_v2_v1_numeric_uid_keyd_dir_and_unknown_account_name() -> TestResult {
    let kdl_v2 = sandbox_kdl(
        r#"        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/php-num" user="33"
        trust-socket-producer dir="/run/php-max" user="4294967294"
        trust-socket-producer dir="/run/miraserve-keyd" user="miraserve-keyd"
        trust-socket-producer dir="/run/custom" user="nonexistent-daemon-xyz""#,
    );
    let (cfg, report) = parse_kdl("v2.kdl", &kdl_v2)?;
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(
        cfg.server.sandbox.trusted_socket_producers,
        vec![
            TrustedSocketProducer {
                dir: "/run/php".to_owned(),
                user: "www-data".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/php-num".to_owned(),
                user: "33".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/php-max".to_owned(),
                user: "4294967294".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/miraserve-keyd".to_owned(),
                user: "miraserve-keyd".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/custom".to_owned(),
                user: "nonexistent-daemon-xyz".to_owned(),
            },
        ]
    );

    // KDL v1 document (`true` instead of `#true`).
    let kdl_v1 = r#"
server {
    listen ":443"
    tls {
        key-isolation "split-daemon"
        keyd-socket "/run/miraserve-keyd/keyd.sock"
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/keys/server.key"
    }
    sandbox {
        user "miraserve"
        landlock true
        seccomp "strict"
        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/miraserve-keyd" user="miraserve-keyd"
    }
}
site "v1.example" {
    route "/" {
        respond 404
    }
}
"#;
    let (cfg_v1, report_v1) = parse_kdl("v1.kdl", kdl_v1)?;
    assert!(
        report_v1.warnings.is_empty(),
        "unexpected v1 warnings: {:?}",
        report_v1.warnings
    );
    assert_eq!(
        cfg_v1.server.sandbox.trusted_socket_producers,
        vec![
            TrustedSocketProducer {
                dir: "/run/php".to_owned(),
                user: "www-data".to_owned(),
            },
            TrustedSocketProducer {
                dir: "/run/miraserve-keyd".to_owned(),
                user: "miraserve-keyd".to_owned(),
            },
        ]
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn syntax_error_shapes_and_unchanged_sandbox_e002_help() -> TestResult {
    // Unknown sandbox directives (including `strict-paths`) keep exact prior E002 help,
    // and repeating an unknown directive emits E002 then E005 with `path: None`.
    let unknown_kdl = sandbox_kdl("        strict-paths #true\n        strict-paths #true");
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("unk.kdl", &unknown_kdl)
    else {
        return Err("expected validation failure for strict-paths".into());
    };
    assert_eq!(errors.len(), 2, "expected E002 + E005, got: {errors:?}");
    let first = errors.first().ok_or("missing first error")?;
    let second = errors.get(1).ok_or("missing second error")?;
    assert_eq!(first.code, "E002");
    assert_eq!(first.path, None);
    let first_loc = first.location.ok_or("missing E002 location")?;
    let first_expected = "strict-paths #true";
    let first_offset = unknown_kdl
        .find(first_expected)
        .ok_or("missing first strict-paths in fixture")?;
    assert_eq!(first_loc.offset, first_offset);
    assert_eq!(first_loc.length, first_expected.len());
    assert_eq!(
        first.help.as_deref(),
        Some(
            "allowed directives in 'sandbox' are: user, group, landlock, seccomp, read-tree, socket-tree"
        )
    );
    assert_eq!(second.code, "E005");
    assert_eq!(second.path, None);
    let second_loc = second.location.ok_or("missing E005 location")?;
    let second_offset = unknown_kdl
        .rfind(first_expected)
        .ok_or("missing second strict-paths in fixture")?;
    assert_eq!(second_loc.offset, second_offset);
    assert_eq!(second_loc.length, first_expected.len());

    let syntax_cases: &[(&str, &str, &str, &str)] = &[
        (
            "unknown property",
            r#"        trust-socket-producer dir="/run/php" user="www-data" extra="x""#,
            "E003",
            r#"extra="x""#,
        ),
        (
            "positional argument",
            r#"        trust-socket-producer "/run/php" user="www-data""#,
            "E004",
            r#"trust-socket-producer "/run/php" user="www-data""#,
        ),
        (
            "non-string dir",
            r#"        trust-socket-producer dir=123 user="www-data""#,
            "E004",
            "dir=123",
        ),
        (
            "non-string user",
            r#"        trust-socket-producer dir="/run/php" user=33"#,
            "E004",
            "user=33",
        ),
        (
            "child block",
            r#"        trust-socket-producer dir="/run/php" user="www-data" { }"#,
            "E004",
            r#"trust-socket-producer dir="/run/php" user="www-data" { }"#,
        ),
        (
            "duplicate dir property",
            r#"        trust-socket-producer dir="/run/php" dir="/run/alt" user="www-data""#,
            "E005",
            r#"dir="/run/alt""#,
        ),
        (
            "duplicate user property",
            r#"        trust-socket-producer dir="/run/php" user="www-data" user="other""#,
            "E005",
            r#"user="other""#,
        ),
        (
            "missing dir",
            r#"        trust-socket-producer user="www-data""#,
            "E006",
            r#"trust-socket-producer user="www-data""#,
        ),
        (
            "missing user",
            r#"        trust-socket-producer dir="/run/php""#,
            "E006",
            r#"trust-socket-producer dir="/run/php""#,
        ),
    ];

    for (label, line, expected_code, expected_span_text) in syntax_cases {
        let kdl = sandbox_kdl(line);
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("syntax.kdl", &kdl)
        else {
            return Err(format!("expected {expected_code} for {label}").into());
        };
        assert_eq!(
            errors.len(),
            1,
            "expected exactly 1 {expected_code} error for {label}, got: {errors:?}"
        );
        let issue = errors
            .first()
            .ok_or_else(|| format!("missing {expected_code} for {label}: {errors:?}"))?;
        assert_eq!(
            issue.code, *expected_code,
            "unexpected error code for {label}: {errors:?}"
        );
        assert_eq!(
            issue.path, None,
            "syntax error {label} must omit JSON path: {issue:?}"
        );
        let loc = issue
            .location
            .ok_or_else(|| format!("syntax error {label} must carry source location"))?;
        let expected_offset = kdl
            .find(expected_span_text)
            .ok_or_else(|| format!("missing expected span text {expected_span_text:?}"))?;
        assert_eq!(
            loc.offset,
            expected_offset,
            "syntax error {label} span offset mismatch: actual slice={:?}, expected={expected_span_text:?}",
            kdl.get(loc.offset..loc.offset.saturating_add(loc.length))
        );
        assert_eq!(
            loc.length,
            expected_span_text.len(),
            "syntax error {label} span length mismatch: actual slice={:?}, expected={expected_span_text:?}",
            kdl.get(loc.offset..loc.offset.saturating_add(loc.length))
        );
        if *expected_code == "E003" {
            assert_eq!(
                issue.help.as_deref(),
                Some("allowed properties on 'trust-socket-producer' are: dir, user")
            );
        }
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn stable_declaration_indices_single_whitespace_owner_and_cap_boundary() -> TestResult {
    // 1. Malformed occurrence 0 (skipped) + semantic error at occurrence 1 keeps index 1
    //    and occurrence 1's exact byte offset and length.
    let skipped_first = sandbox_kdl(
        r#"        trust-socket-producer dir="/run/php"
        trust-socket-producer dir="/run/alt" user="root""#,
    );
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("idx.kdl", &skipped_first)
    else {
        return Err("expected validation errors for skipped-first case".into());
    };
    assert_eq!(
        errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
        vec!["E006", "E201"],
        "expected exact [E006, E201] for skipped-first case: {errors:?}"
    );
    let e006 = errors.first().ok_or("missing E006")?;
    let e201 = errors.get(1).ok_or("missing E201")?;
    assert_eq!(e006.path, None);
    assert_exact_span(
        &skipped_first,
        e006,
        r#"trust-socket-producer dir="/run/php""#,
        false,
        "skipped-first E006",
    )?;
    assert_eq!(
        e201.path.as_deref(),
        Some("server.sandbox.trust-socket-producer[1]")
    );
    assert_exact_span(
        &skipped_first,
        e201,
        r#"trust-socket-producer dir="/run/alt" user="root""#,
        false,
        "skipped-first indexed E201",
    )?;
    let line0 = e006.location.as_ref().ok_or("missing E006 loc")?.line;
    let line1 = e201.location.as_ref().ok_or("missing E201 loc")?.line;
    assert_eq!(line1, line0 + 1, "occurrence 1 must keep its own span line");

    // 2. Malformed middle + conflict at occurrence 2 cites `(index 0)` at index 2 with exact span.
    let conflict_mid = sandbox_kdl(
        r#"        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/broken"
        trust-socket-producer dir="/run/php" user="other""#,
    );
    let Err(ConfigError::Validation { errors, .. }) =
        parse_kdl_detailed("conflict.kdl", &conflict_mid)
    else {
        return Err("expected validation errors for conflict-middle case".into());
    };
    assert_eq!(
        errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
        vec!["E006", "E005"],
        "expected exact [E006, E005] for conflict-middle case: {errors:?}"
    );
    let mid_e006 = errors.first().ok_or("missing E006")?;
    assert_eq!(mid_e006.path, None);
    assert_exact_span(
        &conflict_mid,
        mid_e006,
        r#"trust-socket-producer dir="/run/broken""#,
        false,
        "conflict-mid E006",
    )?;
    let e005 = errors.get(1).ok_or("missing E005")?;
    assert_eq!(
        e005.path.as_deref(),
        Some("server.sandbox.trust-socket-producer[2]")
    );
    assert!(
        e005.message.contains("(index 0)"),
        "expected '(index 0)' in message: {}",
        e005.message
    );
    assert_exact_span(
        &conflict_mid,
        e005,
        r#"trust-socket-producer dir="/run/php" user="other""#,
        false,
        "conflict-mid indexed E005",
    )?;

    // 3. Edge whitespace on `dir` emits EXACTLY ONE E202 highlighting only the `dir` entry span.
    for (label, raw, expected_span) in [
        (
            "ascii spaces",
            r#"        trust-socket-producer dir=" /run/php " user="www-data""#,
            r#"dir=" /run/php ""#,
        ),
        (
            "unicode nbsp",
            "        trust-socket-producer dir=\"\u{00A0}/run/php\" user=\"www-data\"",
            "dir=\"\u{00A0}/run/php\"",
        ),
    ] {
        let kdl = sandbox_kdl(raw);
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("ws.kdl", &kdl) else {
            return Err(format!("expected E202 for {label}").into());
        };
        assert_eq!(
            errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["E202"],
            "expected exactly 1 E202 and no other errors for {label}, got: {errors:?}"
        );
        let issue = errors.first().ok_or("missing E202")?;
        assert_eq!(
            issue.path.as_deref(),
            Some("server.sandbox.trust-socket-producer[0]")
        );
        assert_exact_span(&kdl, issue, expected_span, false, label)?;
        assert!(
            issue
                .help
                .as_deref()
                .is_some_and(|h| h.contains("remove leading or trailing whitespace")),
            "expected path whitespace help: {:?}",
            issue.help
        );
    }

    // 4. Cap boundary: 64 passes; 65 emits exactly one E007 at [64] with occurrence 65's exact
    //    span; a missing-property declaration among the first 64 still counts toward the source
    //    occurrence cap (emitting its E006 plus the single E007 at occurrence 65); and a malformed
    //    occurrence 66 is skipped while a following sibling `seccomp "off"` still emits W003.
    assert_eq!(MAX_TRUSTED_SOCKET_PRODUCERS, 64);
    let make_lines = |count: usize, missing_user_at: Option<usize>, malformed_66: bool| -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        for i in 0..count {
            if missing_user_at == Some(i) {
                let _ = writeln!(s, "        trust-socket-producer dir=\"/run/pool-{i}\"");
            } else if malformed_66 && i == MAX_TRUSTED_SOCKET_PRODUCERS + 1 {
                let _ = writeln!(s, "        trust-socket-producer extra=\"bad\"");
            } else {
                let _ = writeln!(
                    s,
                    "        trust-socket-producer dir=\"/run/pool-{i}\" user=\"www-data\""
                );
            }
        }
        s
    };
    let (cfg64, rep64) = parse_kdl("cap64.kdl", &sandbox_kdl(&make_lines(64, None, false)))?;
    assert_eq!(cfg64.server.sandbox.trusted_socket_producers.len(), 64);
    assert_eq!(
        rep64.warnings.len(),
        0,
        "unexpected warnings: {:?}",
        rep64.warnings
    );

    let expected_occ65_node = r#"trust-socket-producer dir="/run/pool-64" user="www-data""#;

    let kdl65 = sandbox_kdl(&make_lines(65, None, false));
    let Err(ConfigError::Validation { errors: err65, .. }) =
        parse_kdl_detailed("cap65.kdl", &kdl65)
    else {
        return Err("expected E007 for 65 declarations".into());
    };
    assert_eq!(
        err65.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
        vec!["E007"],
        "expected exactly 1 E007 for 65: {err65:?}"
    );
    let e007_65 = err65.first().ok_or("missing E007 for 65")?;
    assert_eq!(
        e007_65.path.as_deref(),
        Some("server.sandbox.trust-socket-producer[64]")
    );
    assert_exact_span(&kdl65, e007_65, expected_occ65_node, false, "cap65 E007")?;

    // Occurrence 10 (among the first 64) misses `user`, leaving only 63 stored entries before
    // occurrence 65; occurrence 65 must still trigger E007 because the cap counts source
    // occurrences, not stored entries.
    let expected_missing_occ10 = r#"trust-socket-producer dir="/run/pool-10""#;
    let kdl65_mixed = sandbox_kdl(&make_lines(65, Some(10), false));
    let Err(ConfigError::Validation {
        errors: err65_mixed,
        ..
    }) = parse_kdl_detailed("cap65_mixed.kdl", &kdl65_mixed)
    else {
        return Err(
            "expected E006 + E007 for 65 declarations with malformed entry in first 64".into(),
        );
    };
    assert_eq!(
        err65_mixed
            .iter()
            .map(|e| e.code.as_str())
            .collect::<Vec<_>>(),
        vec!["E006", "E007"],
        "expected exact [E006, E007] for cap65_mixed: {err65_mixed:?}"
    );
    let e006_65_mixed = err65_mixed.first().ok_or("missing E006 in cap65_mixed")?;
    assert_eq!(e006_65_mixed.path, None);
    assert_exact_span(
        &kdl65_mixed,
        e006_65_mixed,
        expected_missing_occ10,
        false,
        "cap65_mixed E006",
    )?;
    let e007_65_mixed = err65_mixed.get(1).ok_or("missing E007 in cap65_mixed")?;
    assert_eq!(
        e007_65_mixed.path.as_deref(),
        Some("server.sandbox.trust-socket-producer[64]")
    );
    assert_exact_span(
        &kdl65_mixed,
        e007_65_mixed,
        expected_occ65_node,
        false,
        "cap65_mixed E007",
    )?;

    // 66 declarations with a missing-property declaration at occurrence 10, a valid occurrence 65,
    // a malformed occurrence 66 (`extra="bad"`, missing both `dir` and `user`), and a following
    // sibling `seccomp "off"` (omitting earlier `seccomp "strict"`): occurrence 66 must be skipped
    // with zero extra errors while `seccomp "off"` still produces W003.
    let kdl66 = format!(
        "server {{\n    listen \":443\"\n    tls {{ cert \"/etc/miraserve/cert.pem\"; key \"/etc/miraserve/key.pem\" }}\n    sandbox {{\n        user \"miraserve\"\n        landlock #true\n{}        seccomp \"off\"\n    }}\n}}\nsite \"cap66.example\" {{ route \"/\" {{ respond 404 }} }}\n",
        make_lines(66, Some(10), true)
    );
    let Err(ConfigError::Validation {
        errors: err66,
        warnings: warn66,
        ..
    }) = parse_kdl_detailed("cap66.kdl", &kdl66)
    else {
        return Err("expected E006 + E007 for 66 declarations".into());
    };
    assert_eq!(
        err66.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
        vec!["E006", "E007"],
        "expected exact [E006, E007] (occurrence 66 skipped) for 66: {err66:?}"
    );
    let e006_66 = err66.first().ok_or("missing E006 for 66")?;
    assert_eq!(e006_66.path, None);
    assert_exact_span(&kdl66, e006_66, expected_missing_occ10, false, "cap66 E006")?;
    let e007_66 = err66.get(1).ok_or("missing E007 for 66")?;
    assert_eq!(
        e007_66.path.as_deref(),
        Some("server.sandbox.trust-socket-producer[64]")
    );
    assert_exact_span(&kdl66, e007_66, expected_occ65_node, false, "cap66 E007")?;
    assert_eq!(
        warn66.iter().map(|w| w.code.as_str()).collect::<Vec<_>>(),
        vec!["W003"],
        "expected sibling seccomp \"off\" after 66th entry to emit exact [W003]: {warn66:?}"
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn semantic_rejections_for_user_dir_duplicates_and_conflicts() -> TestResult {
    let overlong_user = "a".repeat(65);
    let bad_users = [
        "",
        " www-data",
        "www-data ",
        " 33 ",
        "root",
        "ROOT",
        "Root",
        "0",
        "00",
        "033",
        "-u",
        "+33",
        "www$data",
        "a:b",
        "4294967295",
        "4294967296",
        overlong_user.as_str(),
    ];
    for u in bad_users {
        let node_text = format!(r#"trust-socket-producer dir="/run/php" user="{u}""#);
        let kdl = sandbox_kdl(&format!("        {node_text}"));
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("u.kdl", &kdl) else {
            return Err(format!("expected E201 for user {u:?}").into());
        };
        assert_eq!(
            errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["E201"],
            "expected exactly 1 E201 for user {u:?}: {errors:?}"
        );
        let issue = errors.first().ok_or("missing E201")?;
        assert_eq!(
            issue.path.as_deref(),
            Some("server.sandbox.trust-socket-producer[0]")
        );
        assert_exact_span(&kdl, issue, &node_text, false, &format!("bad user {u:?}"))?;
    }

    let bad_dirs = [
        r#""""#,
        r#""run/php""#,
        r#""/""#,
        r#""/run/php/""#,
        r#""/run//php""#,
        r#""/run/./php""#,
        r#""/run/../php""#,
        r#""/run\\php""#,
        r#""/run/p\u{0000}hp""#,
        r#""/run/p\nhp""#,
        r#""/run/p\u{007f}hp""#,
        r#""/run/p\u{0085}hp""#,
    ];
    for d in bad_dirs {
        let node_text = format!(r#"trust-socket-producer dir={d} user="www-data""#);
        let kdl = sandbox_kdl(&format!("        {node_text}"));
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("d.kdl", &kdl) else {
            return Err(format!("expected E202 for dir {d}").into());
        };
        assert_eq!(
            errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["E202"],
            "expected exactly 1 E202 for dir {d}: {errors:?}"
        );
        let issue = errors.first().ok_or("missing E202")?;
        assert_eq!(
            issue.path.as_deref(),
            Some("server.sandbox.trust-socket-producer[0]")
        );
        assert_exact_span(&kdl, issue, &node_text, false, &format!("bad dir {d}"))?;
    }

    // Duplicate identical and conflicting (including username vs numeric UID for same dir).
    for (label, body, expected_frag, expected_span, use_rfind) in [
        (
            "duplicate identical",
            r#"        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/php" user="www-data""#,
            "duplicate 'trust-socket-producer'",
            r#"trust-socket-producer dir="/run/php" user="www-data""#,
            true,
        ),
        (
            "conflicting usernames",
            r#"        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/php" user="other""#,
            "conflicting 'trust-socket-producer'",
            r#"trust-socket-producer dir="/run/php" user="other""#,
            false,
        ),
        (
            "conflicting name vs numeric",
            r#"        trust-socket-producer dir="/run/php" user="www-data"
        trust-socket-producer dir="/run/php" user="33""#,
            "conflicting 'trust-socket-producer'",
            r#"trust-socket-producer dir="/run/php" user="33""#,
            false,
        ),
    ] {
        let kdl = sandbox_kdl(body);
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl_detailed("dup.kdl", &kdl)
        else {
            return Err(format!("expected E005 for {label}").into());
        };
        assert_eq!(
            errors.iter().map(|e| e.code.as_str()).collect::<Vec<_>>(),
            vec!["E005"],
            "expected exactly 1 E005 for {label}: {errors:?}"
        );
        let issue = errors.first().ok_or("missing E005")?;
        assert_eq!(
            issue.path.as_deref(),
            Some("server.sandbox.trust-socket-producer[1]")
        );
        assert!(
            issue.message.contains(expected_frag),
            "expected '{expected_frag}' in '{}'",
            issue.message
        );
        assert_exact_span(&kdl, issue, expected_span, use_rfind, label)?;
    }

    // Invalid dirs do not enter the duplicate map.
    let dup_invalid = sandbox_kdl(
        r#"        trust-socket-producer dir="rel/php" user="www-data"
        trust-socket-producer dir="rel/php" user="www-data""#,
    );
    let Err(ConfigError::Validation { errors, .. }) =
        parse_kdl_detailed("dupinv.kdl", &dup_invalid)
    else {
        return Err("expected E202 for invalid dirs".into());
    };
    assert_eq!(
        errors
            .iter()
            .map(|e| (e.code.as_str(), e.path.as_deref()))
            .collect::<Vec<_>>(),
        vec![
            ("E202", Some("server.sandbox.trust-socket-producer[0]")),
            ("E202", Some("server.sandbox.trust-socket-producer[1]")),
        ],
        "invalid dirs must emit exactly 2 E202s and zero E005s: {errors:?}"
    );
    Ok(())
}

#[test]
fn runtime_confinement_eq_tracks_all_six_confinement_fields_and_ignores_producers() {
    let base = SandboxConfig {
        user: Some("miraserve".to_owned()),
        group: Some("miraserve".to_owned()),
        landlock: true,
        seccomp: SeccompMode::Strict,
        read_trees: vec!["/var/www".to_owned()],
        socket_trees: vec!["/run/php".to_owned()],
        trusted_socket_producers: Vec::new(),
    };

    let mut with_prod = base.clone();
    with_prod
        .trusted_socket_producers
        .push(TrustedSocketProducer {
            dir: "/run/php".to_owned(),
            user: "www-data".to_owned(),
        });
    assert!(base.runtime_confinement_eq(&with_prod));
    assert!(with_prod.runtime_confinement_eq(&base));
    assert_ne!(base, with_prod);

    let mut edited_prod = with_prod.clone();
    edited_prod.trusted_socket_producers.clear();
    edited_prod
        .trusted_socket_producers
        .push(TrustedSocketProducer {
            dir: "/run/miraserve-keyd".to_owned(),
            user: "miraserve-keyd".to_owned(),
        });
    assert!(with_prod.runtime_confinement_eq(&edited_prod));

    for mut_fn in [
        (|s: &mut SandboxConfig| s.user = Some("other".to_owned())) as fn(&mut SandboxConfig),
        |s| s.group = Some("other".to_owned()),
        |s| s.landlock = false,
        |s| s.seccomp = SeccompMode::Standard,
        |s| s.read_trees.push("/home".to_owned()),
        |s| s.socket_trees.push("/run/alt".to_owned()),
    ] {
        let mut alone = base.clone();
        mut_fn(&mut alone);
        assert!(!base.runtime_confinement_eq(&alone));

        let mut with_p = with_prod.clone();
        mut_fn(&mut with_p);
        assert!(!base.runtime_confinement_eq(&with_p));
        assert!(!with_prod.runtime_confinement_eq(&with_p));
    }
}
