//! Tests for the shared KDL path rendering helper used by HTTP integration tests.

mod common;

use std::path::Path;

#[cfg(unix)]
#[test]
fn kdl_path_escapes_special_chars_on_unix() -> Result<(), Box<dyn std::error::Error>> {
    for (input, expected_rendered) in [
        ("/tmp/plain/site", "/tmp/plain/site"),
        (r#"/tmp/qa"dir/a\b/site"#, r#"/tmp/qa\"dir/a\\b/site"#),
    ] {
        let rendered = common::kdl_path(Path::new(input));
        assert_eq!(rendered, expected_rendered, "input={input}");
        let kdl = format!(
            "server {{\n    listen \"127.0.0.1:8443\"\n}}\nsite \"helper.example.test\" {{\n    root \"{rendered}\"\n}}\n"
        );
        let (cfg, _) = miraserve_config::parse_kdl("helper.kdl", &kdl)?;
        assert_eq!(
            cfg.sites.first().and_then(|s| s.root.as_deref()),
            Some(input),
            "input={input}"
        );
    }
    assert_eq!(
        common::kdl_path(Path::new("/tmp/a\tb/c\nd")),
        r"/tmp/a\tb/c\nd"
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn kdl_path_renders_windows_unc_and_drive_paths() -> Result<(), Box<dyn std::error::Error>> {
    for (input, expected_rendered, expected_decoded) in [
        (
            r"\\?\UNC\server\share\tmp\site",
            "//server/share/tmp/site",
            "//server/share/tmp/site",
        ),
        (
            r"\\server\share\tmp\site",
            "//server/share/tmp/site",
            "//server/share/tmp/site",
        ),
        (r"\\?\C:\tmp\site", r"C:\\tmp\\site", r"C:\tmp\site"),
        (r"C:\tmp\site", r"C:\\tmp\\site", r"C:\tmp\site"),
    ] {
        let rendered = common::kdl_path(Path::new(input));
        assert_eq!(rendered, expected_rendered, "input={input}");
        let kdl = format!(
            "server {{\n    listen \"127.0.0.1:8443\"\n}}\nsite \"helper.example.test\" {{\n    root \"{rendered}\"\n}}\n"
        );
        let (cfg, _) = miraserve_config::parse_kdl("helper.kdl", &kdl)?;
        assert_eq!(
            cfg.sites.first().and_then(|s| s.root.as_deref()),
            Some(expected_decoded),
            "input={input}"
        );
    }
    Ok(())
}
