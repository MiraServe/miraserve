//! Tests for the shared KDL path rendering helper used by HTTP integration tests.

mod common;

use std::path::Path;

#[cfg(unix)]
#[test]
fn kdl_path_preserves_display_on_unix() {
    let raw = "/tmp/qa\"dir/a\\b/site";
    let path = Path::new(raw);
    assert_eq!(common::kdl_path(path), path.display().to_string());
    assert_eq!(common::kdl_path(path), raw);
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
