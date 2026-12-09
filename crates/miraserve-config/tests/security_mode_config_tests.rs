//! Parser, validator, warning, and normalized-output tests for `site.security-mode`.

use miraserve_config::{ConfigError, SiteSecurityMode, parse_kdl};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_kdl(site_body: &str) -> String {
    format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }}
}}
site "example.com" {{
    {site_body}
    route "/" {{ respond 404 }}
}}
"#
    )
}

#[test]
fn security_mode_valid_values_and_defaults() -> TestResult {
    let (omitted_cfg, omitted_report) = parse_kdl("omitted.kdl", &base_kdl(""))?;
    assert_eq!(omitted_report.warnings, Vec::new());
    let omitted_site = omitted_cfg.sites.first().ok_or("missing site")?;
    assert_eq!(omitted_site.security_mode, None);
    assert_eq!(omitted_site.effective_security_mode(), SiteSecurityMode::On);

    let (explicit_on_cfg, on_report) = parse_kdl("on.kdl", &base_kdl(r#"security-mode "on""#))?;
    assert_eq!(on_report.warnings, Vec::new());
    let on_site = explicit_on_cfg.sites.first().ok_or("missing site")?;
    assert_eq!(on_site.security_mode, Some(SiteSecurityMode::On));
    assert_eq!(on_site.effective_security_mode(), SiteSecurityMode::On);

    let (detect_cfg, detect_report) =
        parse_kdl("detect.kdl", &base_kdl(r#"security-mode "detect""#))?;
    assert_eq!(detect_report.warnings, Vec::new());
    let detect_site = detect_cfg.sites.first().ok_or("missing site")?;
    assert_eq!(detect_site.security_mode, Some(SiteSecurityMode::Detect));
    assert_eq!(
        detect_site.effective_security_mode(),
        SiteSecurityMode::Detect
    );

    let (off_cfg, off_report) = parse_kdl("off.kdl", &base_kdl(r#"security-mode "off""#))?;
    let off_site = off_cfg.sites.first().ok_or("missing site")?;
    assert_eq!(off_site.security_mode, Some(SiteSecurityMode::Off));
    assert_eq!(off_site.effective_security_mode(), SiteSecurityMode::Off);
    let w037 = off_report
        .warnings
        .iter()
        .find(|w| w.code == "W037")
        .ok_or("expected W037 warning for security-mode off")?;
    assert_eq!(w037.message, "site 0 security-mode off");
    assert_eq!(w037.path.as_deref(), Some("site[0].security-mode"));
    assert!(w037.location.is_some());
    Ok(())
}

#[test]
fn security_mode_off_warning_uses_site_index() -> TestResult {
    let kdl = r#"
server {
    listen ":443"
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "first.example" {
    security-mode "detect"
    route "/" { respond 404 }
}
site "second.example" {
    security-mode "off"
    route "/" { respond 404 }
}
"#;
    let (_, report) = parse_kdl("multi.kdl", kdl)?;
    let w037s: Vec<_> = report
        .warnings
        .iter()
        .filter(|w| w.code == "W037")
        .collect();
    assert_eq!(w037s.len(), 1);
    let w = w037s.first().ok_or("missing W037")?;
    assert_eq!(w.message, "site 1 security-mode off");
    assert_eq!(w.path.as_deref(), Some("site[1].security-mode"));
    Ok(())
}

#[test]
fn security_mode_parse_error_codes() -> TestResult {
    let e004_cases = [
        ("unknown string", r#"security-mode "unknown""#),
        ("uppercase value", r#"security-mode "ON""#),
        ("empty string", r#"security-mode """#),
        ("missing argument", "security-mode"),
        ("extra argument", r#"security-mode "on" "off""#),
        ("integer argument", "security-mode 1"),
        ("boolean argument", "security-mode #true"),
        ("child block", r#"security-mode "on" { foo "bar" }"#),
    ];
    for (label, line) in e004_cases {
        let Err(ConfigError::Validation { errors, .. }) = parse_kdl("e004.kdl", &base_kdl(line))
        else {
            return Err(format!("expected validation error for {label}").into());
        };
        assert!(
            errors.iter().any(|e| e.code == "E004"),
            "expected E004 for {label}, got {errors:?}"
        );
    }

    // Unexpected property -> E003.
    let Err(ConfigError::Validation { errors, .. }) =
        parse_kdl("e003.kdl", &base_kdl(r#"security-mode "on" extra="x""#))
    else {
        return Err("expected validation error for property".into());
    };
    assert!(errors.iter().any(|e| e.code == "E003"));

    // Duplicate directive -> E005.
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl(
        "e005.kdl",
        &base_kdl("security-mode \"on\"\n    security-mode \"detect\""),
    ) else {
        return Err("expected validation error for duplicate".into());
    };
    assert!(errors.iter().any(|e| e.code == "E005"));

    // Placement outside site -> E002.
    let in_server = r#"
server {
    listen ":443"
    security-mode "detect"
    tls {
        cert "/etc/miraserve/cert.pem"
        key "/etc/miraserve/key.pem"
    }
}
site "example.com" {
    route "/" { respond 404 }
}
"#;
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("server.kdl", in_server) else {
        return Err("expected validation error in server".into());
    };
    assert!(errors.iter().any(|e| e.code == "E002"));

    let in_route = base_kdl(r#"route "/api" { security-mode "detect"; respond 404 }"#);
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl("route.kdl", &in_route) else {
        return Err("expected validation error in route".into());
    };
    assert!(errors.iter().any(|e| e.code == "E002"));
    Ok(())
}
