//! Config parser and validation tests for `site.allow-list`, `server.rate-limit`,
//! `server.rate-limit-exempt`, `server.rate-limit-mode`, and shared list budgets.

use std::fmt::Write as _;

use miraserve_config::{
    ConfigError, MAX_SITE_ALLOW_LISTS, RateLimitKey, ServerRateLimitMode,
    first_deny_list_distinct_file_overflow_with_limit, parse_kdl,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_kdl(server_extra: &str, site_extra: &str) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "/etc/miraserve/certs/a.crt"
        key "/etc/miraserve/certs/a.key"
    }}
{server_extra}
}}
site "example.test" {{
    root "/var/www/example"
{site_extra}
}}
"#
    )
}

fn native_list_path(name: &str) -> String {
    #[cfg(windows)]
    {
        format!(r"C:\\miraserve\\lists\\{name}")
    }
    #[cfg(not(windows))]
    {
        format!("/etc/miraserve/lists/{name}")
    }
}

fn expect_error_code(kdl: &str, expected: &str, context: &str) -> Result<String, String> {
    match parse_kdl("test.kdl", kdl) {
        Ok(_) => Err(format!(
            "{context}: expected error {expected}, but parsing succeeded"
        )),
        Err(ConfigError::Validation { errors, .. }) => {
            if let Some(found) = errors.iter().find(|e| e.code == expected) {
                Ok(found.message.clone())
            } else {
                Err(format!(
                    "{context}: expected {expected}, got {:?}",
                    errors
                        .iter()
                        .map(|e| (&e.code, &e.message))
                        .collect::<Vec<_>>()
                ))
            }
        }
        Err(other) => Err(format!("{context}: unexpected error {other}")),
    }
}

#[test]
fn valid_allow_list_and_server_rate_limit_parse_and_normalize() -> TestResult {
    let cf = native_list_path("cloudflare.txt");
    let office = native_list_path("office.txt");
    let rl_exempt = native_list_path("rl-exempt.txt");

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "/etc/miraserve/certs/a.crt"
        key "/etc/miraserve/certs/a.key"
    }}
    rate-limit requests=1200 per="1m" burst=300 key="client-ip"
    rate-limit-exempt "{rl_exempt}"
    rate-limit-mode "detect"
}}
site "alpha.test" {{
    root "/var/www/alpha"
    allow-list "{cf}" label="cloudflare"
    allow-list "{office}" label="office_net"
}}
site "beta.test" {{
    root "/var/www/beta"
    allow-list "{cf}" label="cloudflare"
}}
"#
    );

    let (cfg, report) = parse_kdl("valid.kdl", &kdl)?;
    assert!(report.warnings.is_empty(), "warnings={:?}", report.warnings);
    let rl = cfg
        .server
        .rate_limit
        .as_ref()
        .ok_or("expected server.rate_limit")?;
    assert_eq!(rl.requests, 1200);
    assert_eq!(rl.per.as_secs(), 60);
    assert_eq!(rl.burst, 300);
    assert_eq!(rl.key, RateLimitKey::ClientIp);
    assert!(cfg.server.rate_limit_exempt.is_some());
    assert_eq!(cfg.server.rate_limit_mode, ServerRateLimitMode::Detect);

    let s0 = cfg.sites.first().ok_or("missing site 0")?;
    let s1 = cfg.sites.get(1).ok_or("missing site 1")?;
    assert_eq!(s0.allow_lists.len(), 2);
    assert_eq!(
        s0.allow_lists.first().map(|a| a.label.as_str()),
        Some("cloudflare")
    );
    assert_eq!(
        s0.allow_lists.get(1).map(|a| a.label.as_str()),
        Some("office_net")
    );
    assert_eq!(s1.allow_lists.len(), 1);
    assert_eq!(
        s1.allow_lists.first().map(|a| a.label.as_str()),
        Some("cloudflare")
    );

    Ok(())
}

#[test]
fn omitted_and_explicit_on_rate_limit_mode_produce_equal_config() -> TestResult {
    let plain_kdl = base_kdl("", "");
    let explicit_on_kdl = base_kdl(r#"    rate-limit-mode "on""#, "");

    let (plain_cfg, _) = parse_kdl("plain.kdl", &plain_kdl)?;
    let (on_cfg, _) = parse_kdl("on.kdl", &explicit_on_kdl)?;

    assert_eq!(plain_cfg, on_cfg);
    assert_eq!(plain_cfg.server.rate_limit, None);
    assert_eq!(plain_cfg.server.rate_limit_exempt, None);
    assert_eq!(plain_cfg.server.rate_limit_mode, ServerRateLimitMode::On);
    assert!(
        plain_cfg
            .sites
            .first()
            .is_some_and(|s| s.allow_lists.is_empty())
    );

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn allow_list_cap_labels_paths_and_scope_validation() -> TestResult {
    // 5th allow-list inside a site gives E312.
    let mut five_lists = String::new();
    for i in 0..=MAX_SITE_ALLOW_LISTS {
        let p = native_list_path(&format!("allow-{i}.txt"));
        let _ = writeln!(five_lists, "    allow-list \"{p}\" label=\"a{i}\"");
    }
    expect_error_code(&base_kdl("", &five_lists), "E312", "5th site allow-list")?;

    // No server-level allow-list in 0.1.14 -> E002.
    let p0 = native_list_path("srv-allow.txt");
    expect_error_code(
        &base_kdl(&format!("    allow-list \"{p0}\" label=\"srv\""), ""),
        "E002",
        "server allow-list",
    )?;

    // Parse errors on allow-list: E003, E004, E005, E006, E202.
    expect_error_code(
        &base_kdl(
            "",
            &format!("    allow-list \"{p0}\" label=\"ok\" extra=\"x\""),
        ),
        "E003",
        "unknown prop on allow-list",
    )?;
    expect_error_code(
        &base_kdl("", "    allow-list 42 label=\"ok\""),
        "E004",
        "non-string path on allow-list",
    )?;
    expect_error_code(
        &base_kdl("", &format!("    allow-list \"{p0}\" label=\"ok\" {{}}")),
        "E004",
        "child block on allow-list",
    )?;
    expect_error_code(
        &base_kdl(
            "",
            &format!("    allow-list \"{p0}\" label=\"a\" label=\"b\""),
        ),
        "E005",
        "duplicate label prop on allow-list",
    )?;
    expect_error_code(
        &base_kdl("", &format!("    allow-list \"{p0}\"")),
        "E006",
        "missing label on allow-list",
    )?;
    expect_error_code(
        &base_kdl("", &format!("    allow-list \" {p0}\" label=\"ok\"")),
        "E202",
        "leading whitespace on allow-list path",
    )?;

    // Invalid label, duplicate allow-list label, and duplicate across deny + allow labels -> E313.
    let p1 = native_list_path("a1.txt");
    let p2 = native_list_path("a2.txt");
    expect_error_code(
        &base_kdl("", &format!("    allow-list \"{p1}\" label=\"BadLabel\"")),
        "E313",
        "uppercase allow-list label",
    )?;
    expect_error_code(
        &base_kdl(
            "",
            &format!(
                "    allow-list \"{p1}\" label=\"same\"\n    allow-list \"{p2}\" label=\"same\""
            ),
        ),
        "E313",
        "duplicate allow-list label",
    )?;
    expect_error_code(
        &base_kdl(
            "",
            &format!(
                "    deny-list \"{p1}\" label=\"shared\"\n    allow-list \"{p2}\" label=\"shared\""
            ),
        ),
        "E313",
        "allow-list label matches site deny-list label",
    )?;
    expect_error_code(
        &base_kdl(
            "",
            &format!(
                "    allow-list \"{p1}\" label=\"shared\"\n    deny-list \"{p2}\" label=\"shared\""
            ),
        ),
        "E313",
        "allow-list before deny-list with matching label",
    )?;

    // Path equal to duplicate allow-list, deny-list-exempt, rate-limit-exempt, server deny-list,
    // same-site deny-list, or another site's deny-list -> E313.
    expect_error_code(
        &base_kdl(
            "",
            &format!("    allow-list \"{p1}\" label=\"l1\"\n    allow-list \"{p1}\" label=\"l2\""),
        ),
        "E313",
        "duplicate allow-list path within site",
    )?;
    expect_error_code(
        &base_kdl(
            &format!("    deny-list-exempt \"{p1}\""),
            &format!("    allow-list \"{p1}\" label=\"l1\""),
        ),
        "E313",
        "allow-list path equals deny-list-exempt",
    )?;
    expect_error_code(
        &base_kdl(
            &format!("    rate-limit-exempt \"{p1}\""),
            &format!("    allow-list \"{p1}\" label=\"l1\""),
        ),
        "E313",
        "allow-list path equals rate-limit-exempt",
    )?;
    expect_error_code(
        &base_kdl(
            &format!("    deny-list \"{p1}\" label=\"srv\""),
            &format!("    allow-list \"{p1}\" label=\"l1\""),
        ),
        "E313",
        "allow-list path equals server deny-list",
    )?;
    expect_error_code(
        &base_kdl(
            "",
            &format!("    deny-list \"{p1}\" label=\"d1\"\n    allow-list \"{p1}\" label=\"a1\""),
        ),
        "E313",
        "allow-list path equals same-site deny-list",
    )?;
    let cross_site_kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "/etc/miraserve/certs/a.crt"
        key "/etc/miraserve/certs/a.key"
    }}
}}
site "one.test" {{
    root "/var/www/one"
    allow-list "{p1}" label="a1"
}}
site "two.test" {{
    root "/var/www/two"
    deny-list "{p1}" label="d1"
}}
"#
    );
    expect_error_code(
        &cross_site_kdl,
        "E313",
        "allow-list path equals another site's deny-list",
    )?;

    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn server_rate_limit_exempt_and_mode_diagnostics() -> TestResult {
    // Unsupported key strings on server.rate-limit -> E204.
    for key in ["agent-id", "header:x-api-key", "custom"] {
        expect_error_code(
            &base_kdl(
                &format!(r#"    rate-limit requests=100 per="1m" burst=20 key="{key}""#),
                "",
            ),
            "E204",
            &format!("unsupported server rate-limit key {key}"),
        )?;
    }

    // Zero requests / burst / per -> E204.
    expect_error_code(
        &base_kdl(r#"    rate-limit requests=0 per="1m" burst=10"#, ""),
        "E204",
        "zero requests",
    )?;
    expect_error_code(
        &base_kdl(r#"    rate-limit requests=10 per="1m" burst=0"#, ""),
        "E204",
        "zero burst",
    )?;

    // Wrong argument types -> E004.
    expect_error_code(
        &base_kdl(r#"    rate-limit requests=100 per="1m" key=123"#, ""),
        "E004",
        "integer key on server rate-limit",
    )?;
    expect_error_code(
        &base_kdl(r#"    rate-limit requests="100" per="1m""#, ""),
        "E004",
        "string requests on server rate-limit",
    )?;
    expect_error_code(
        &base_kdl(r#"    rate-limit "positional""#, ""),
        "E004",
        "positional arg on server rate-limit",
    )?;
    expect_error_code(
        &base_kdl(r#"    rate-limit-mode "off""#, ""),
        "E004",
        "invalid rate-limit-mode off",
    )?;
    expect_error_code(
        &base_kdl("    rate-limit-mode #true", ""),
        "E004",
        "boolean rate-limit-mode",
    )?;
    expect_error_code(
        &base_kdl("    rate-limit-exempt 42", ""),
        "E004",
        "integer rate-limit-exempt",
    )?;

    // Header-only properties on server.rate-limit -> E003.
    expect_error_code(
        &base_kdl(
            r#"    rate-limit requests=100 per="1m" ip-ceiling-multiplier=5"#,
            "",
        ),
        "E003",
        "ip-ceiling-multiplier on server rate-limit",
    )?;
    expect_error_code(
        &base_kdl(
            r#"    rate-limit requests=100 per="1m" max-keys-per-ip=10"#,
            "",
        ),
        "E003",
        "max-keys-per-ip on server rate-limit",
    )?;

    // Duplicate singletons -> E005.
    expect_error_code(
        &base_kdl(
            "    rate-limit requests=10 per=\"1m\"\n    rate-limit requests=20 per=\"1m\"",
            "",
        ),
        "E005",
        "duplicate server rate-limit",
    )?;
    let ex1 = native_list_path("ex1.txt");
    let ex2 = native_list_path("ex2.txt");
    expect_error_code(
        &base_kdl(
            &format!("    rate-limit-exempt \"{ex1}\"\n    rate-limit-exempt \"{ex2}\""),
            "",
        ),
        "E005",
        "duplicate server rate-limit-exempt",
    )?;
    expect_error_code(
        &base_kdl(
            "    rate-limit-mode \"on\"\n    rate-limit-mode \"detect\"",
            "",
        ),
        "E005",
        "duplicate server rate-limit-mode",
    )?;

    // Invalid path on rate-limit-exempt -> E313 / E202.
    expect_error_code(
        &base_kdl(r#"    rate-limit-exempt "relative/exempt.txt""#, ""),
        "E313",
        "relative rate-limit-exempt path",
    )?;
    expect_error_code(
        &base_kdl(&format!("    rate-limit-exempt \"{ex1} \""), ""),
        "E202",
        "trailing whitespace on rate-limit-exempt",
    )?;

    // rate-limit-exempt and rate-limit-mode inside site -> E002.
    expect_error_code(
        &base_kdl("", &format!("    rate-limit-exempt \"{ex1}\"")),
        "E002",
        "rate-limit-exempt inside site",
    )?;
    expect_error_code(
        &base_kdl("", r#"    rate-limit-mode "detect""#),
        "E002",
        "rate-limit-mode inside site",
    )?;

    Ok(())
}

#[test]
fn shared_distinct_file_budget_counts_all_list_roles_together() -> TestResult {
    let dl_ex = native_list_path("dl-ex.txt");
    let rl_ex = native_list_path("rl-ex.txt");
    let srv_dl = native_list_path("srv-dl.txt");
    let site_deny_path = native_list_path("site-dl.txt");
    let site_allow_path = native_list_path("site-al.txt");

    let kdl = base_kdl(
        &format!(
            "    deny-list-exempt \"{dl_ex}\"\n    rate-limit-exempt \"{rl_ex}\"\n    deny-list \"{srv_dl}\" label=\"sd\""
        ),
        &format!(
            "    deny-list \"{site_deny_path}\" label=\"td\"\n    allow-list \"{site_allow_path}\" label=\"ta\""
        ),
    );
    let (cfg, _) = parse_kdl("shared-budget.kdl", &kdl)?;

    // 5 distinct files total: limit 5 passes, limit 4 overflows on sites[0].allow_lists[0].
    assert_eq!(
        first_deny_list_distinct_file_overflow_with_limit(&cfg, 5),
        None
    );
    let overflow = first_deny_list_distinct_file_overflow_with_limit(&cfg, 4)
        .ok_or("expected overflow at limit 4")?;
    assert_eq!(overflow.0, "sites[0].allow_lists[0]");

    Ok(())
}
