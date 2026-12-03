use std::fmt::Write as _;
use std::path::Path;

fn escape_kdl_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control()
                || matches!(
                    c,
                    '\u{0085}'
                        | '\u{2028}'
                        | '\u{2029}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                ) =>
            {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            other => out.push(other),
        }
    }
    out
}

/// Formats a filesystem path for a double-quoted KDL string literal.
#[cfg(unix)]
pub(crate) fn kdl_path(path: &Path) -> String {
    escape_kdl_str(&path.to_string_lossy())
}

/// Formats a filesystem path for a double-quoted KDL string literal.
#[cfg(windows)]
pub(crate) fn kdl_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            format!("//{}", rest.get(4..).unwrap_or("").replace('\\', "/"))
        } else {
            rest.to_owned()
        }
    } else if let Some(unc) = raw.strip_prefix(r"\\").filter(|s| !s.starts_with(r".\")) {
        format!("//{}", unc.replace('\\', "/"))
    } else {
        raw.into_owned()
    };
    escape_kdl_str(&stripped)
}
