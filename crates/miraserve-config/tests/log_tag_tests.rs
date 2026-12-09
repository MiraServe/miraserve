//! Parser, validator, and JSON normalization tests for per-site `log-tag`.

mod common;

use common::kdl_escape_str;
use miraserve_config::{ConfigError, MAX_LOG_TAG_BYTES, is_valid_log_tag, parse_kdl};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn site_kdl(host: &str, extra_site_lines: &str) -> String {
    format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }}
}}
site "{host}" {{
    {extra_site_lines}
    route "/" {{ respond 404 }}
}}
"#
    )
}

fn assert_e007_at_site0(kdl: &str, label: &str) -> TestResult {
    let Err(err) = parse_kdl("log-tag.kdl", kdl) else {
        return Err(format!("expected E007 for {label}, but config parsed").into());
    };
    let ConfigError::Validation { errors, .. } = &err else {
        return Err(format!("expected Validation error for {label}, got {err:?}").into());
    };
    let issue = errors
        .iter()
        .find(|e| e.code == "E007")
        .ok_or_else(|| format!("expected E007 for {label}, got {errors:?}"))?;
    assert_eq!(
        issue.path.as_deref(),
        Some("site[0].log-tag"),
        "wrong diagnostic path for {label}"
    );
    assert!(
        issue.location.is_some(),
        "expected source location on E007 for {label}"
    );
    Ok(())
}

#[test]
fn log_tag_length_and_case_boundaries() -> TestResult {
    assert_eq!(MAX_LOG_TAG_BYTES, 64);

    let max_tag = "A".repeat(MAX_LOG_TAG_BYTES);
    let over_max = "A".repeat(MAX_LOG_TAG_BYTES + 1);
    let uuid_lower = "550e8400-e29b-41d4-a716-446655440000";
    let uuid_upper = "550E8400-E29B-41D4-A716-446655440000";

    for valid in [
        "a",
        "!",
        "~",
        "O'Brien",
        uuid_lower,
        uuid_upper,
        max_tag.as_str(),
    ] {
        assert!(is_valid_log_tag(valid), "expected valid tag: {valid:?}");
        let kdl = site_kdl("valid.example", &format!(r#"log-tag "{valid}""#));
        let (cfg, report) = parse_kdl("valid.kdl", &kdl)?;
        assert!(
            report.warnings.is_empty(),
            "unexpected warnings: {:?}",
            report.warnings
        );
        let site = cfg.sites.first().ok_or("missing site")?;
        assert_eq!(site.log_tag.as_deref(), Some(valid));
    }

    assert!(!is_valid_log_tag(""));
    assert_e007_at_site0(&site_kdl("empty.example", r#"log-tag """#), "empty")?;

    assert!(!is_valid_log_tag(&over_max));
    assert_e007_at_site0(
        &site_kdl("overmax.example", &format!(r#"log-tag "{over_max}""#)),
        "65-byte tag",
    )?;

    for padded in [" abc", "abc ", "a b"] {
        assert!(!is_valid_log_tag(padded));
        assert_e007_at_site0(
            &site_kdl("space.example", &format!(r#"log-tag "{padded}""#)),
            padded,
        )?;
    }

    Ok(())
}

#[test]
fn log_tag_exhaustive_ascii_bytes_and_kdl_escapes() -> TestResult {
    for byte in 0_u8..=0x7F {
        let ch = char::from(byte);
        let raw = format!("p{ch}s");
        let escaped = kdl_escape_str(&raw);
        let kdl = site_kdl("bytes.example", &format!(r#"log-tag "{escaped}""#));
        let expected_valid = (0x21..=0x7E).contains(&byte) && !matches!(byte, b'"' | b'\\');
        assert_eq!(
            is_valid_log_tag(&raw),
            expected_valid,
            "predicate mismatch for byte 0x{byte:02x}"
        );
        if expected_valid {
            let (cfg, report) = parse_kdl("bytes.kdl", &kdl)?;
            assert_eq!(report.warnings.len(), 0);
            let site = cfg.sites.first().ok_or("missing site")?;
            assert_eq!(site.log_tag.as_deref(), Some(raw.as_str()));
        } else {
            assert_e007_at_site0(&kdl, &format!("ascii byte 0x{byte:02x}"))?;
        }
    }

    for (label, kdl_literal) in [
        ("tab escape", r#""a\tb""#),
        ("lf escape", r#""a\nb""#),
        ("cr escape", r#""a\rb""#),
        ("dquote escape", r#""a\"b""#),
        ("backslash escape", r#""a\\b""#),
        ("nul unicode escape", r#""a\u{0000}b""#),
        ("esc unicode escape", r#""a\u{001b}b""#),
        ("del unicode escape", r#""a\u{007f}b""#),
        ("nbsp unicode escape", r#""a\u{00a0}b""#),
        ("nel unicode escape", r#""a\u{0085}b""#),
        ("ideographic space", r#""a\u{3000}b""#),
        ("bidi override", r#""a\u{202e}b""#),
        ("non-ascii utf8", r#""caf\u{00e9}""#),
    ] {
        let kdl = site_kdl("esc.example", &format!("log-tag {kdl_literal}"));
        assert_e007_at_site0(&kdl, label)?;
    }

    Ok(())
}

#[test]
fn log_tag_error_message_does_not_echo_raw_tag_or_hostname() -> TestResult {
    let host = "distinct-host-sentinel.example";
    let overlong = format!("tag-sentinel-{}", "z".repeat(60));
    let cases = [
        (r#""tag-sentinel-bad value""#, "tag-sentinel"),
        (r#""tag-sentinel-\nbad""#, "tag-sentinel"),
        (r#""tag-sentinel-\"bad""#, "tag-sentinel"),
    ];
    for (lit, needle) in cases {
        let kdl = site_kdl(host, &format!("log-tag {lit}"));
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("echo.kdl", &kdl) else {
            return Err("expected validation error".into());
        };
        let issue = errors
            .iter()
            .find(|e| e.code == "E007")
            .ok_or("missing E007")?;
        assert!(!issue.message.contains(needle), "echoed tag: {issue:?}");
        assert!(!issue.message.contains(host), "echoed host: {issue:?}");
        if let Some(help) = &issue.help {
            assert!(!help.contains(needle));
            assert!(!help.contains(host));
        }
    }

    let kdl_long = site_kdl(host, &format!(r#"log-tag "{overlong}""#));
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("echo-long.kdl", &kdl_long) else {
        return Err("expected validation error for overlong tag".into());
    };
    let issue = errors
        .iter()
        .find(|e| e.code == "E007")
        .ok_or("missing E007")?;
    assert!(!issue.message.contains("tag-sentinel"));
    assert!(!issue.message.contains(host));
    Ok(())
}

fn assert_validation_codes(cases: &[(&str, &str, &str)]) -> TestResult {
    for (label, kdl, expected_code) in cases {
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("shape.kdl", kdl) else {
            return Err(format!("expected {expected_code} for {label}").into());
        };
        assert!(
            errors.iter().any(|e| e.code == *expected_code),
            "expected {expected_code} for {label}, got {errors:?}"
        );
    }
    Ok(())
}

#[test]
fn log_tag_placement_errors() -> TestResult {
    assert_validation_codes(&[
        (
            "top-level",
            "log-tag \"top-level-tag\"\nserver { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { route \"/\" { respond 404 } }\n",
            "E002",
        ),
        (
            "inside server",
            "server { listen \"127.0.0.1:8443\"; log-tag \"server-tag\" }\nsite \"a.example\" { route \"/\" { respond 404 } }\n",
            "E002",
        ),
        (
            "inside route",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { route \"/\" { log-tag \"route-tag\"; respond 404 } }\n",
            "E002",
        ),
        (
            "duplicate in same site",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag \"first\"; log-tag \"second\"; route \"/\" { respond 404 } }\n",
            "E005",
        ),
        (
            "unexpected property",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag \"abc\" scope=\"site\"; route \"/\" { respond 404 } }\n",
            "E003",
        ),
    ])
}

#[test]
fn log_tag_structural_argument_errors() -> TestResult {
    assert_validation_codes(&[
        (
            "missing argument",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag; route \"/\" { respond 404 } }\n",
            "E004",
        ),
        (
            "two arguments",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag \"a\" \"b\"; route \"/\" { respond 404 } }\n",
            "E004",
        ),
        (
            "integer argument",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag 123; route \"/\" { respond 404 } }\n",
            "E004",
        ),
        (
            "bool argument",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag #true; route \"/\" { respond 404 } }\n",
            "E004",
        ),
        (
            "null argument",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag #null; route \"/\" { respond 404 } }\n",
            "E004",
        ),
        (
            "child block",
            "server { listen \"127.0.0.1:8443\" }\nsite \"a.example\" { log-tag \"abc\" { }; route \"/\" { respond 404 } }\n",
            "E004",
        ),
    ])
}

#[test]
fn log_tag_duplicates_across_sites_and_owner_dir_site() -> TestResult {
    let dup_kdl = r#"
server {
    listen ":443"
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "example.com" {
    log-tag "acct-shared-01"
    route "/" { respond 404 }
}
site "www.example.com" {
    log-tag "acct-shared-01"
    route "/" { respond 404 }
}
"#;
    let (cfg, report) = parse_kdl("dup.kdl", dup_kdl)?;
    assert_eq!(report.warnings.len(), 0);
    assert_eq!(cfg.sites.len(), 2);
    assert_eq!(
        cfg.sites.first().and_then(|s| s.log_tag.as_deref()),
        Some("acct-shared-01")
    );
    assert_eq!(
        cfg.sites.get(1).and_then(|s| s.log_tag.as_deref()),
        Some("acct-shared-01")
    );

    let owner_dir_invalid = r#"
server { listen "127.0.0.1:8443" }
site "tenant.example" {
    owner-dir "/home/tenant_a"
    root "/home/tenant_a/public_html"
    log-tag "bad tenant tag"
}
"#;
    assert_e007_at_site0(owner_dir_invalid, "invalid tag on owner-dir site")?;
    Ok(())
}

#[test]
fn log_tag_untagged_is_none_and_generic_site_e002_help_unchanged() -> TestResult {
    let untagged = site_kdl("untagged.example", "");
    let (cfg_untagged, _) = parse_kdl("untagged.kdl", &untagged)?;
    assert_eq!(
        cfg_untagged
            .sites
            .first()
            .and_then(|s| s.log_tag.as_deref()),
        None
    );

    let tagged = site_kdl("tagged.example", r#"log-tag "acct_42:site.1/prod""#);
    let (cfg_tagged, _) = parse_kdl("tagged.kdl", &tagged)?;
    assert_eq!(
        cfg_tagged.sites.first().and_then(|s| s.log_tag.as_deref()),
        Some("acct_42:site.1/prod")
    );

    let typo_kdl = site_kdl("typo.example", "gzip #true");
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("typo.kdl", &typo_kdl) else {
        return Err("expected E002 for unknown site directive".into());
    };
    let e002 = errors
        .iter()
        .find(|e| e.code == "E002")
        .ok_or("missing E002")?;
    assert_eq!(
        e002.help.as_deref(),
        Some(
            "allowed directives in 'site' are: preset, security-headers, security-mode, http, rate-limit, tls, root, owner-dir, index, precompressed, file-cache, bot-auth, ai-publish, error-pages, access, basic-auth, headers, rewrite, deny-list, allow-list, route"
        )
    );
    Ok(())
}
