//! Configuration parser, validator, and normalized output tests for MiraServe 0.1.11 deny lists
//! and rewrite rule labels (§1, A1, A8, A9, A11).

use std::fmt::Write as _;

use miraserve_config::{
    ConfigError, DenyListConfig, MAX_SERVER_DENY_LISTS, MAX_SITE_DENY_LISTS, deny_list_path_key,
    is_valid_deny_list_label, parse_kdl,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn base_config(server_extra: &str, site_extra: &str) -> String {
    format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "/etc/miraserve/certs/server.crt"
        key "/etc/miraserve/certs/server.key"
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

fn expect_error_code(kdl: &str, expected_code: &str, context: &str) -> Result<String, String> {
    match parse_kdl("test.kdl", kdl) {
        Ok(_) => Err(format!(
            "{context}: expected {expected_code}, but config parsed cleanly"
        )),
        Err(ConfigError::Validation { errors, .. }) => {
            if let Some(issue) = errors.iter().find(|e| e.code == expected_code) {
                Ok(issue.message.clone())
            } else {
                let codes: Vec<&str> = errors.iter().map(|e| e.code.as_str()).collect();
                Err(format!(
                    "{context}: expected {expected_code}, got codes {codes:?}: {errors:?}"
                ))
            }
        }
        Err(other) => Err(format!(
            "{context}: unexpected non-validation error: {other}"
        )),
    }
}

fn native_list_path(name: &str) -> String {
    #[cfg(windows)]
    {
        format!("C:/miraserve/lists/{name}")
    }
    #[cfg(not(windows))]
    {
        format!("/etc/miraserve/lists/{name}")
    }
}

fn native_list_path_dup_sep(name: &str) -> String {
    #[cfg(windows)]
    {
        format!("C:/miraserve///lists//{name}")
    }
    #[cfg(not(windows))]
    {
        format!("/etc//miraserve///lists/{name}")
    }
}

#[test]
fn valid_server_site_exempt_and_rewrite_labels_parse_and_normalize() -> TestResult {
    let exempt = native_list_path("exempt.txt");
    let feed_a = native_list_path("feed-a.txt");
    let bots_1 = native_list_path("bots_1.txt");
    let alpha_list = native_list_path("alpha.txt");
    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{
        cert "/etc/miraserve/certs/server.crt"
        key "/etc/miraserve/certs/server.key"
    }}
    deny-list-exempt "{exempt}"
    deny-list "{feed_a}" label="feed-a"
    deny-list "{bots_1}" label="0_bots-1"
}}
site "alpha.test" {{
    root "/var/www/alpha"
    deny-list "{feed_a}" label="site_feed"
    deny-list "{alpha_list}" label="a"
    rewrite {{
        rule "^/wp-login\\.php$" deny=403 label="block-login"
        rule "^/xmlrpc\\.php$" deny=404
    }}
}}
site "beta.test" {{
    root "/var/www/beta"
    deny-list "{alpha_list}" label="site_feed"
    rewrite {{
        rule "^/admin" deny=410 label="block-login"
    }}
}}
"#
    );
    let (cfg, report) = parse_kdl("valid.kdl", &kdl)?;
    assert!(
        report.warnings.is_empty(),
        "unexpected warnings: {:?}",
        report.warnings
    );
    assert_eq!(
        cfg.server.deny_list_exempt.as_deref(),
        Some(exempt.as_str())
    );
    assert_eq!(
        cfg.server.deny_lists,
        vec![
            DenyListConfig {
                path: feed_a,
                label: "feed-a".to_owned(),
            },
            DenyListConfig {
                path: bots_1,
                label: "0_bots-1".to_owned(),
            },
        ]
    );
    let alpha = cfg.sites.first().ok_or("missing alpha site")?;
    assert_eq!(alpha.deny_lists.len(), 2);
    assert_eq!(
        alpha.rewrites.first().and_then(|r| r.label.as_deref()),
        Some("block-login")
    );
    assert_eq!(alpha.rewrites.get(1).and_then(|r| r.label.as_deref()), None);
    let beta = cfg.sites.get(1).ok_or("missing beta site")?;
    assert_eq!(beta.deny_lists.len(), 1);
    assert_eq!(
        beta.deny_lists.first().map(|d| d.label.as_str()),
        Some("site_feed")
    );
    assert_eq!(
        beta.rewrites.first().and_then(|r| r.label.as_deref()),
        Some("block-login")
    );
    Ok(())
}

#[test]
fn unused_deny_lists_and_rewrite_label_default_to_empty_and_none() -> TestResult {
    let kdl = base_config("", r#"rewrite { rule "^/old$" deny=403 }"#);
    let (cfg, report) = parse_kdl("plain.kdl", &kdl)?;
    assert_eq!(report.warnings.len(), 0);
    assert!(cfg.server.deny_list_exempt.is_none());
    assert_eq!(cfg.server.deny_lists.len(), 0);
    assert!(cfg.sites.first().is_some_and(|s| s.deny_lists.is_empty()));
    assert!(
        cfg.sites
            .first()
            .and_then(|s| s.rewrites.first())
            .is_some_and(|r| r.label.is_none())
    );
    Ok(())
}

#[test]
fn server_and_site_list_caps_enforce_e312_with_occurrence() -> TestResult {
    let mut server_16 = String::new();
    for i in 0..MAX_SERVER_DENY_LISTS {
        let p = native_list_path(&format!("s{i}.txt"));
        let _ = writeln!(server_16, "deny-list \"{p}\" label=\"s{i}\"");
    }
    let (cfg16, report16) = parse_kdl("s16.kdl", &base_config(&server_16, ""))?;
    assert_eq!(cfg16.server.deny_lists.len(), MAX_SERVER_DENY_LISTS);
    assert_eq!(report16.warnings.len(), 0);

    let mut server_17 = server_16;
    let p16 = native_list_path("s16.txt");
    let _ = writeln!(server_17, "deny-list \"{p16}\" label=\"s16\"");
    let msg = expect_error_code(
        &base_config(&server_17, ""),
        "E312",
        "17th server deny-list",
    )?;
    assert!(
        msg.contains("17"),
        "expected E312 to name 17th occurrence, got: {msg}"
    );

    let mut site_4 = String::new();
    for i in 0..MAX_SITE_DENY_LISTS {
        let p = native_list_path(&format!("p{i}.txt"));
        let _ = writeln!(site_4, "deny-list \"{p}\" label=\"p{i}\"");
    }
    let (cfg4, report4) = parse_kdl("p4.kdl", &base_config("", &site_4))?;
    assert_eq!(
        cfg4.sites.first().map(|s| s.deny_lists.len()),
        Some(MAX_SITE_DENY_LISTS)
    );
    assert_eq!(report4.warnings.len(), 0);

    let mut site_5 = site_4;
    let p4 = native_list_path("p4.txt");
    let _ = writeln!(site_5, "deny-list \"{p4}\" label=\"p4\"");
    let msg = expect_error_code(&base_config("", &site_5), "E312", "5th site deny-list")?;
    assert!(
        msg.contains('5'),
        "expected E312 to name 5th occurrence, got: {msg}"
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn parse_error_codes_match_a8_table() -> TestResult {
    let a = native_list_path("a.txt");
    let b = native_list_path("b.txt");
    let ex = native_list_path("ex.txt");
    let e1 = native_list_path("e1.txt");
    let e2 = native_list_path("e2.txt");

    // Unknown property -> E003
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}" label="a" extra="1""#), ""),
        "E003",
        "deny-list unknown property",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list-exempt "{ex}" label="ex""#), ""),
        "E003",
        "deny-list-exempt unknown property",
    )?;

    // Missing positional, extra positional, non-string value, child block -> E004
    expect_error_code(
        &base_config(r#"deny-list label="a""#, ""),
        "E004",
        "deny-list missing path",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}" "{b}" label="a""#), ""),
        "E004",
        "deny-list extra positional",
    )?;
    expect_error_code(
        &base_config(r#"deny-list 123 label="a""#, ""),
        "E004",
        "deny-list non-string path",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}" label=123"#), ""),
        "E004",
        "deny-list non-string label",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}" label="a" {{ child "x" }}"#), ""),
        "E004",
        "deny-list child block",
    )?;
    expect_error_code(
        &base_config("deny-list-exempt", ""),
        "E004",
        "deny-list-exempt missing path",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list-exempt "{a}" "{b}""#), ""),
        "E004",
        "deny-list-exempt extra positional",
    )?;
    expect_error_code(
        &base_config("deny-list-exempt 42", ""),
        "E004",
        "deny-list-exempt non-string",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list-exempt "{a}" {{ child "x" }}"#), ""),
        "E004",
        "deny-list-exempt child block",
    )?;

    // Duplicate property / second deny-list-exempt -> E005
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}" label="a" label="b""#), ""),
        "E005",
        "deny-list duplicate label property",
    )?;
    expect_error_code(
        &base_config(
            &format!("deny-list-exempt \"{e1}\"\ndeny-list-exempt \"{e2}\""),
            "",
        ),
        "E005",
        "second deny-list-exempt",
    )?;
    // deny-list-exempt inside site -> E002 (and site help includes `deny-list`, finding #35)
    let Err(ConfigError::Validation { errors, .. }) = parse_kdl(
        "site-exempt.kdl",
        &base_config("", &format!(r#"deny-list-exempt "{ex}""#)),
    ) else {
        return Err("expected E002 for deny-list-exempt inside site".into());
    };
    let e002 = errors
        .iter()
        .find(|e| e.code == "E002")
        .ok_or("missing E002 for deny-list-exempt inside site")?;
    assert!(
        e002.help
            .as_deref()
            .is_some_and(|h| h.contains("deny-list")),
        "site E002 help must list deny-list: {:?}",
        e002.help
    );

    // Missing label -> E006
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a}""#), ""),
        "E006",
        "deny-list missing label",
    )?;

    // Path edge whitespace -> E202
    expect_error_code(
        &base_config(&format!(r#"deny-list " {a}" label="a""#), ""),
        "E202",
        "deny-list leading whitespace",
    )?;
    expect_error_code(
        &base_config(&format!(r#"deny-list "{a} " label="a""#), ""),
        "E202",
        "deny-list trailing whitespace",
    )?;
    expect_error_code(
        &base_config(&format!("deny-list-exempt \"{ex}\t\""), ""),
        "E202",
        "deny-list-exempt trailing tab",
    )?;
    expect_error_code(
        &base_config("", &format!(r#"deny-list " {a}" label="a""#)),
        "E202",
        "site deny-list leading whitespace",
    )?;

    // Rewrite rule label parse errors
    expect_error_code(
        &base_config("", r#"rewrite { rule "^/a$" deny=403 label=99 }"#),
        "E004",
        "rewrite rule non-string label",
    )?;
    expect_error_code(
        &base_config(
            "",
            r#"rewrite { rule "^/a$" deny=403 label="a" label="b" }"#,
        ),
        "E005",
        "rewrite rule duplicate label property",
    )?;
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn lexical_path_label_and_duplicate_rules_give_e313() -> TestResult {
    let a = native_list_path("a.txt");
    let a_dup = native_list_path_dup_sep("a.txt");
    let b = native_list_path("b.txt");
    let ex = native_list_path("ex.txt");
    let ex_dup = native_list_path_dup_sep("ex.txt");

    // Label grammar boundaries
    assert!(is_valid_deny_list_label("a"));
    assert!(is_valid_deny_list_label("0"));
    assert!(is_valid_deny_list_label(&"a".repeat(32)));
    assert!(is_valid_deny_list_label("a0-_z9"));
    assert!(!is_valid_deny_list_label(""));
    assert!(!is_valid_deny_list_label(&"a".repeat(33)));
    assert!(!is_valid_deny_list_label("A"));
    assert!(!is_valid_deny_list_label("-abc"));
    assert!(!is_valid_deny_list_label("_abc"));
    assert!(!is_valid_deny_list_label("bad.label"));
    assert!(!is_valid_deny_list_label("bad:label"));

    // Path lexical errors -> E313 (native absolute semantics, finding #14)
    let mut bad_paths: Vec<(&str, String)> = vec![
        ("relative path", "lists/a.txt".to_owned()),
        ("empty path", String::new()),
        ("root only", "/".to_owned()),
        ("trailing slash", format!("{}/", native_list_path("dir"))),
        (
            "dot component",
            format!("{}/./a.txt", native_list_path("dir")),
        ),
        ("trailing dot", format!("{}/.", native_list_path("dir"))),
        (
            "dotdot component",
            format!("{}/../a.txt", native_list_path("dir")),
        ),
        ("trailing dotdot", format!("{}/..", native_list_path("dir"))),
        (
            "NUL control char",
            format!("{}\\u{{0000}}.txt", native_list_path("a")),
        ),
        (
            "control char",
            format!("{}\\u{{0007}}.txt", native_list_path("a")),
        ),
    ];
    #[cfg(not(windows))]
    {
        bad_paths.push(("windows drive path on unix", "C:/lists/feed.txt".to_owned()));
        bad_paths.push((
            "windows backslash UNC path on unix",
            r"\\\\server\\share\\lists\\feed.txt".to_owned(),
        ));
    }
    #[cfg(windows)]
    {
        bad_paths.push((
            "unix root path without drive on windows",
            "/lists/feed.txt".to_owned(),
        ));
        bad_paths.push((
            "drive-relative path on windows",
            "C:lists/feed.txt".to_owned(),
        ));
        bad_paths.push(("bare drive root on windows", "C:/".to_owned()));
        bad_paths.push(("bare UNC root on windows", "//server/share".to_owned()));
        bad_paths.push((
            "bare verbatim drive root on windows",
            r"\\\\?\\C:".to_owned(),
        ));
        bad_paths.push((
            "verbatim drive dotdot tail on windows",
            r"\\\\?\\C:\\lists\\..\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim drive dot tail on windows",
            r"\\\\?\\C:\\lists\\.\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "bare verbatim UNC root on windows",
            r"\\\\?\\UNC\\srv\\share".to_owned(),
        ));
        bad_paths.push((
            "verbatim UNC dotdot tail on windows",
            r"\\\\?\\UNC\\srv\\share\\..\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim drive path with forward slash in tail on windows",
            r"\\\\?\\C:\\lists\\group/feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim drive path with forward slash after drive on windows",
            r"\\\\?\\C:/lists/feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim UNC path with forward slash in tail on windows",
            r"\\\\?\\UNC\\srv\\share\\group/feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim UNC path with forward slash in share on windows",
            r"\\\\?\\UNC\\srv\\share/sub\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim UNC path with forward slash in server on windows",
            r"\\\\?\\UNC\\srv/sub\\share\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "device namespace UNC path on windows",
            r"\\\\.\\UNC\\srv\\share\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "verbatim volume GUID path on windows",
            r"\\\\?\\Volume{b75e2c83-0000-0000-0000-602f00000000}\\feed.txt".to_owned(),
        ));
        bad_paths.push((
            "device namespace raw disk on windows",
            r"\\\\.\\PhysicalDrive0".to_owned(),
        ));
        bad_paths.push((
            "device namespace named pipe on windows",
            r"\\\\.\\pipe\\deny-list".to_owned(),
        ));
    }
    for (desc, path) in bad_paths {
        expect_error_code(
            &base_config(&format!(r#"deny-list "{path}" label="ok""#), ""),
            "E313",
            desc,
        )?;
        expect_error_code(
            &base_config(&format!(r#"deny-list-exempt "{path}""#), ""),
            "E313",
            &format!("exempt {desc}"),
        )?;
    }

    #[cfg(windows)]
    {
        // Verbatim paths containing '/' (including in UNC server/share or after drive) must
        // report the verbatim-slash reason directly rather than failing prefix parsing first.
        for (desc, path) in [
            (
                "verbatim drive path with forward slash in tail",
                r"\\\\?\\C:\\lists\\group/feed.txt",
            ),
            (
                "verbatim drive path with forward slash after drive",
                r"\\\\?\\C:/lists/feed.txt",
            ),
            (
                "verbatim UNC path with forward slash in tail",
                r"\\\\?\\UNC\\srv\\share\\group/feed.txt",
            ),
            (
                "verbatim UNC path with forward slash in share",
                r"\\\\?\\UNC\\srv\\share/sub\\feed.txt",
            ),
            (
                "verbatim UNC path with forward slash in server",
                r"\\\\?\\UNC\\srv/sub\\share\\feed.txt",
            ),
        ] {
            let list_msg = expect_error_code(
                &base_config(&format!(r#"deny-list "{path}" label="ok""#), ""),
                "E313",
                desc,
            )?;
            assert!(
                list_msg.contains("verbatim path must not contain '/'"),
                "{desc}: expected verbatim-slash reason, got: {list_msg}"
            );
            let exempt_msg = expect_error_code(
                &base_config(&format!(r#"deny-list-exempt "{path}""#), ""),
                "E313",
                &format!("exempt {desc}"),
            )?;
            assert!(
                exempt_msg.contains("verbatim path must not contain '/'"),
                "exempt {desc}: expected verbatim-slash reason, got: {exempt_msg}"
            );
        }

        // Valid Windows drive, UNC (including mixed server/share separators), verbatim disk/UNC,
        // and file-path DeviceNS roots pass config load.
        for valid in [
            r"C:\\miraserve\\lists\\feed.txt",
            "C:/miraserve/lists/feed.txt",
            r"\\\\fileserver\\share\\lists\\feed.txt",
            "//fileserver/share/lists/feed.txt",
            r"\\\\fileserver/share\\lists\\feed.txt",
            r"//fileserver\\share/lists/feed.txt",
            r"\\\\fileserver\\share/lists/group\\feed.txt",
            r"//fileserver/share\\lists/feed.txt",
            r"\\\\?\\C:\\lists\\feed.txt",
            r"\\\\?\\UNC\\srv\\share\\feed.txt",
            r"\\\\.\\C:\\lists\\feed.txt",
        ] {
            parse_kdl(
                "win-valid.kdl",
                &base_config(&format!(r#"deny-list "{valid}" label="ok""#), ""),
            )?;
        }
    }

    // Bad labels -> E313
    for bad in ["", "Upper", "-dash", "_under", "a.b", &"x".repeat(33)] {
        expect_error_code(
            &base_config(&format!(r#"deny-list "{a}" label="{bad}""#), ""),
            "E313",
            &format!("bad server label '{bad}'"),
        )?;
        expect_error_code(
            &base_config(
                "",
                &format!(r#"rewrite {{ rule "^/a$" deny=403 label="{bad}" }}"#),
            ),
            "E313",
            &format!("bad rewrite label '{bad}'"),
        )?;
    }

    // Duplicate labels -> E313
    expect_error_code(
        &base_config(
            &format!("deny-list \"{a}\" label=\"dup\"\ndeny-list \"{b}\" label=\"dup\""),
            "",
        ),
        "E313",
        "duplicate server label",
    )?;
    expect_error_code(
        &base_config(
            "",
            &format!("deny-list \"{a}\" label=\"dup\"\ndeny-list \"{b}\" label=\"dup\""),
        ),
        "E313",
        "duplicate site label",
    )?;
    expect_error_code(
        &base_config(
            &format!(r#"deny-list "{a}" label="shared""#),
            &format!(r#"deny-list "{b}" label="shared""#),
        ),
        "E313",
        "site label colliding with server label",
    )?;
    expect_error_code(
        &base_config(
            "",
            "rewrite {\n  rule \"^/a$\" deny=403 label=\"dup\"\n  rule \"^/b$\" deny=404 label=\"dup\"\n}",
        ),
        "E313",
        "duplicate rewrite label within site",
    )?;

    // Duplicate path keys (with repeated separator collapse) -> E313
    expect_error_code(
        &base_config(
            &format!("deny-list \"{a}\" label=\"l1\"\ndeny-list \"{a_dup}\" label=\"l2\""),
            "",
        ),
        "E313",
        "duplicate server path key via repeated slashes",
    )?;
    expect_error_code(
        &base_config(
            "",
            &format!("deny-list \"{a}\" label=\"l1\"\ndeny-list \"{a_dup}\" label=\"l2\""),
        ),
        "E313",
        "duplicate site path key via repeated slashes",
    )?;

    // Exempt sharing path key with server or site list (including via repeated `/`) -> E313
    expect_error_code(
        &base_config(
            &format!("deny-list-exempt \"{ex}\"\ndeny-list \"{ex_dup}\" label=\"l1\""),
            "",
        ),
        "E313",
        "server list sharing key with exempt",
    )?;
    expect_error_code(
        &base_config(
            &format!(r#"deny-list-exempt "{ex}""#),
            &format!(r#"deny-list "{ex_dup}" label="l1""#),
        ),
        "E313",
        "site list sharing key with exempt",
    )?;

    // Platform-native path key semantics (P1-1, P2-3, A11)
    #[cfg(not(windows))]
    {
        assert_eq!(
            deny_list_path_key("/etc//miraserve///lists/a.txt"),
            "/etc/miraserve/lists/a.txt"
        );
        // Leading `//` is NOT a UNC root on Unix; it collapses like any repeated `/`.
        assert_eq!(
            deny_list_path_key("/srv/lists/feed"),
            deny_list_path_key("//srv/lists/feed")
        );
        assert_eq!(deny_list_path_key("//srv/lists/feed"), "/srv/lists/feed");
        expect_error_code(
            &base_config(
                "deny-list-exempt \"/srv/lists/feed\"\ndeny-list \"//srv/lists/feed\" label=\"dup\"",
                "",
            ),
            "E313",
            "Unix leading // collapses to same key as / for exempt/list E313",
        )?;
        expect_error_code(
            &base_config(
                "deny-list-exempt \"/srv/lists/feed\"",
                "deny-list \"//srv/lists/feed\" label=\"dup\"",
            ),
            "E313",
            "Unix leading // collapses to same key as / across server exempt and site list",
        )?;

        // Backslash is an ordinary filename byte on Unix: 1 vs 2 backslashes remain distinct keys
        // even beneath a leading `//` path.
        assert_ne!(
            deny_list_path_key(r"//srv/lists/a\b.txt"),
            deny_list_path_key(r"//srv/lists/a\\b.txt")
        );
        assert_eq!(
            deny_list_path_key(r"//srv/lists/a\b.txt"),
            r"/srv/lists/a\b.txt"
        );
        assert_eq!(
            deny_list_path_key(r"//srv/lists/a\\b.txt"),
            r"/srv/lists/a\\b.txt"
        );
        parse_kdl(
            "unix-backslash-distinct.kdl",
            &base_config(
                r#"deny-list "//srv/lists/a\\b.txt" label="one"
deny-list "//srv/lists/a\\\\b.txt" label="two""#,
                "",
            ),
        )?;
    }
    #[cfg(windows)]
    {
        assert_eq!(
            deny_list_path_key(r"C:\miraserve\lists\a.txt"),
            r"C:\miraserve\lists\a.txt"
        );
        assert_eq!(
            deny_list_path_key(r"C:\miraserve\\lists\\\a.txt"),
            r"C:\miraserve\lists\a.txt"
        );
        assert_eq!(
            deny_list_path_key("C:/miraserve//lists///a.txt"),
            "C:/miraserve/lists/a.txt"
        );
        assert_ne!(
            deny_list_path_key(r"C:\miraserve\lists\a.txt"),
            deny_list_path_key("C:/miraserve/lists/a.txt"),
            "separators must not be normalized"
        );
        assert_eq!(
            deny_list_path_key(r"\\fileserver\share\lists\\a.txt"),
            r"\\fileserver\share\lists\a.txt"
        );
        assert_eq!(
            deny_list_path_key("//fileserver/share//lists///a.txt"),
            "//fileserver/share/lists/a.txt"
        );
        assert_ne!(
            deny_list_path_key(r"\\fileserver\share\lists\a.txt"),
            deny_list_path_key("//fileserver/share/lists/a.txt"),
            "UNC separator direction must not be normalized"
        );
        // Mixed-separator UNC, VerbatimDisk, VerbatimUNC, and file-path DeviceNS keep raw spelling.
        assert_eq!(
            deny_list_path_key(r"\\srv/share\lists\\feed.txt"),
            r"\\srv/share\lists\feed.txt"
        );
        assert_eq!(
            deny_list_path_key(r"//srv\share//lists/feed.txt"),
            r"//srv\share/lists/feed.txt"
        );
        assert_ne!(
            deny_list_path_key(r"\\srv/share\lists\feed.txt"),
            deny_list_path_key(r"\\srv\share\lists\feed.txt")
        );
        assert_eq!(
            deny_list_path_key(r"\\?\C:\lists\feed.txt"),
            r"\\?\C:\lists\feed.txt"
        );
        assert_ne!(
            deny_list_path_key(r"\\?\C:\lists\feed.txt"),
            deny_list_path_key(r"C:\lists\feed.txt")
        );
        assert_eq!(
            deny_list_path_key(r"\\?\UNC\srv\share\feed.txt"),
            r"\\?\UNC\srv\share\feed.txt"
        );
        assert_eq!(
            deny_list_path_key(r"\\.\C:\lists\feed.txt"),
            r"\\.\C:\lists\feed.txt"
        );
    }
    Ok(())
}

#[test]
fn second_rewrite_block_on_site_remains_e005() -> TestResult {
    expect_error_code(
        r#"
server {
    listen "127.0.0.1:8443"
}
site "example.test" {
    root "/var/www"
    rewrite {
        rule "^/a$" deny=403 label="first"
    }
    rewrite {
        rule "^/b$" deny=403 label="second"
    }
}
"#,
        "E005",
        "second rewrite block on a site",
    )?;
    Ok(())
}
