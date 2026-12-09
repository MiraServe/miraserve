//! Parser, validator, and JSON normalization tests for `server.log-redirects`.

use miraserve_config::{ConfigError, parse_kdl, parse_kdl_detailed};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_kdl(extra_server_lines: &str, with_redirect_listener: bool) -> String {
    let redir = if with_redirect_listener {
        r#"    listen ":80" redirect-https=#true"#
    } else {
        ""
    };
    format!(
        r#"
server {{
    listen ":443"
{redir}
    tls {{
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }}
    {extra_server_lines}
}}
site "example.test" {{
    route "/" {{ respond 404 }}
}}
"#
    )
}

#[test]
fn log_redirects_defaults_false_and_records_span() -> TestResult {
    let omitted_kdl = base_kdl("", true);
    let false_kdl = base_kdl("log-redirects #false", true);
    let true_kdl = base_kdl("log-redirects #true", true);

    let (omitted_cfg, omitted_report) = parse_kdl("redir.kdl", &omitted_kdl)?;
    let (false_cfg, false_report) = parse_kdl("redir.kdl", &false_kdl)?;
    let loaded_true = parse_kdl_detailed("redir.kdl", &true_kdl)?;

    assert!(!omitted_cfg.server.log_redirects);
    assert!(!false_cfg.server.log_redirects);
    assert!(loaded_true.config.server.log_redirects);
    assert_eq!(omitted_report.warnings.len(), 0);
    assert_eq!(false_report.warnings.len(), 0);
    assert_eq!(loaded_true.report.warnings.len(), 0);
    assert_eq!(omitted_cfg, false_cfg);
    assert!(
        loaded_true.location_for("server.log-redirects").is_some(),
        "expected recorded span for server.log-redirects"
    );
    Ok(())
}

#[test]
fn log_redirects_true_without_redirect_listener_adds_no_warning() -> TestResult {
    let kdl = base_kdl("log-redirects #true", false);
    let (cfg, report) = parse_kdl("no-redir-listener.kdl", &kdl)?;
    assert!(cfg.server.log_redirects);
    assert!(
        report.warnings.is_empty(),
        "log-redirects #true without a redirect listener must add no warning: {:?}",
        report.warnings
    );
    Ok(())
}

#[test]
fn log_redirects_parser_diagnostics_cover_e002_e003_e004_e005() -> TestResult {
    // E002: misplaced outside `server` (top-level, `site`, `server.telemetry`).
    let top_level = format!("{}\nlog-redirects #true\n", base_kdl("", true));
    let in_site = r#"
server {
    listen ":443"
    tls { cert "/etc/miraserve/cert.pem"; key "/etc/miraserve/key.pem" }
}
site "example.test" {
    log-redirects #true
    route "/" { respond 404 }
}
"#;
    let in_telemetry = base_kdl("telemetry { log-redirects #true }", true);
    for (label, kdl) in [
        ("top-level", top_level.as_str()),
        ("inside site", in_site),
        ("inside server.telemetry", in_telemetry.as_str()),
    ] {
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", kdl) else {
            return Err(format!("expected E002 for {label}").into());
        };
        assert!(
            errors.iter().any(|e| e.code == "E002"),
            "expected E002 for {label}, got {errors:?}"
        );
    }

    // E002 hint for unknown directive inside `server` equals the exact v0.1.11 legacy hint plus `, log-redirects`.
    let unknown_in_server = base_kdl("unknown-directive #true", true);
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", &unknown_in_server)
    else {
        return Err("expected E002 for unknown directive inside server".into());
    };
    let e002 = errors
        .iter()
        .find(|e| e.code == "E002")
        .ok_or("missing E002")?;
    assert_eq!(
        e002.help.as_deref(),
        Some(
            "allowed directives in 'server' are: listen, tls, sandbox, timeouts, limits, telemetry, allow-docroot, acme-webroot, workers, deny-list, deny-list-exempt, log-redirects, rate-limit, rate-limit-exempt, rate-limit-mode"
        ),
        "server E002 help must list the supported server directives"
    );

    // E003: unexpected property on `log-redirects`, and `log-redirects` property on `listen`.
    for (label, kdl) in [
        (
            "property on log-redirects",
            base_kdl("log-redirects #true extra=#true", true),
        ),
        (
            "log-redirects property on listen",
            base_kdl(
                r#"listen ":8080" redirect-https=#true log-redirects=#true"#,
                false,
            ),
        ),
    ] {
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", &kdl) else {
            return Err(format!("expected E003 for {label}").into());
        };
        assert!(
            errors.iter().any(|e| e.code == "E003"),
            "expected E003 for {label}, got {errors:?}"
        );
    }

    // E004: missing arg, too many args, wrong types, child block.
    for (label, line) in [
        ("missing arg", "log-redirects"),
        ("extra arg", "log-redirects #true #false"),
        ("string arg", r#"log-redirects "true""#),
        ("integer arg", "log-redirects 1"),
        ("null arg", "log-redirects #null"),
        ("child block", "log-redirects #true { }"),
    ] {
        let kdl = base_kdl(line, true);
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", &kdl) else {
            return Err(format!("expected E004 for {label}").into());
        };
        assert!(
            errors.iter().any(|e| e.code == "E004"),
            "expected E004 for {label}, got {errors:?}"
        );
    }

    // E005: repeated singleton directive inside `server`.
    let dup = base_kdl("log-redirects #true\n    log-redirects #false", true);
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", &dup) else {
        return Err("expected E005 for duplicate log-redirects".into());
    };
    assert!(
        errors.iter().any(|e| e.code == "E005"),
        "expected E005 for duplicate log-redirects, got {errors:?}"
    );

    // Combined E005 + E003: repeated unexpected property on `log-redirects`.
    let dup_prop = base_kdl("log-redirects #true extra=#true extra=#false", true);
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("bad.kdl", &dup_prop) else {
        return Err("expected E005+E003 for repeated unexpected property".into());
    };
    assert!(
        errors.iter().any(|e| e.code == "E005") && errors.iter().any(|e| e.code == "E003"),
        "expected both E005 and E003 for repeated unexpected property, got {errors:?}"
    );

    Ok(())
}
