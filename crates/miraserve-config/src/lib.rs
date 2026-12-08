#![forbid(unsafe_code)]
//! MiraServe KDL configuration parser, strict security validator, and lock-free hot-reload store.
//!
//! # Security Invariants
//! - `#![forbid(unsafe_code)]` with zero `unwrap`/`expect`/`panic` on untrusted KDL inputs.
//! - Fail-closed schema parsing: unknown directives, unknown properties, and wrong types
//!   always produce typed [`ConfigError::Validation`] diagnostics with exact source spans.
//! - Enforces [`MAX_CONFIG_FILE_BYTES`] before loading files from disk.
//! - Supports both KDL v2 (`#true`) and KDL v1 (`true`) syntax transparently.

pub mod error;
pub mod schema;
pub mod store;
pub mod units;

mod parser;
mod validate;

use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use miette::SourceSpan;

pub use error::{
    ConfigError, ConfigIssue, IssueDiagnostic, MAX_CONFIG_FILE_BYTES, Severity, SourceLocation,
    ValidationReport, compute_location,
};
pub use schema::*;
pub use store::ConfigStore;
pub use units::{BindAddr, ByteSize, IpCidr, Protocol, UnitParseError, parse_duration};
pub use validate::{
    DirPathVerdict, classify_dir_path, is_forbidden_dir_path, normalize_site_host,
    sandbox_tree_rejection, split_daemon_signing_keys,
};

/// Result of parsing and validating a configuration document, including the raw source text
/// so callers (such as `miraserve check`) can render source-annotated diagnostics for warnings
/// and attach exact source locations to `--fs` checks.
#[derive(Debug)]
pub struct LoadedConfig {
    /// Display name or file path of the configuration source.
    pub source_name: String,
    /// Raw KDL source text.
    pub source_text: String,
    /// Validated, normalized configuration model.
    pub config: Config,
    /// Non-fatal security warnings and advisories.
    pub report: ValidationReport,
    spans: HashMap<String, SourceSpan>,
    /// Byte offsets where each line starts, built on first use: one pass over the source for
    /// any number of location lookups.
    line_starts: std::sync::OnceLock<Vec<usize>>,
}

impl LoadedConfig {
    /// Converts all non-fatal security warnings into source-annotated `miette` diagnostics.
    #[must_use]
    pub fn warning_diagnostics(&self) -> Vec<IssueDiagnostic> {
        self.report
            .warnings
            .iter()
            .map(|w| w.to_diagnostic(&self.source_name, &self.source_text))
            .collect()
    }

    /// Resolves the 1-based line/column [`SourceLocation`] for a dotted configuration key path
    /// (e.g. `"server.tls.cert"`, `"site[0].root"`, `"site[0].error-pages.page.404"`), falling
    /// back to enclosing parent blocks when an exact leaf key has no recorded span.
    #[must_use]
    pub fn location_for(&self, key: &str) -> Option<SourceLocation> {
        if let Some(&span) = self.spans.get(key) {
            return Some(self.indexed_location(span));
        }
        let mut cur = key;
        while let Some((parent, _)) = cur.rsplit_once('.') {
            if let Some(&span) = self.spans.get(parent) {
                return Some(self.indexed_location(span));
            }
            cur = parent;
        }
        None
    }

    /// [`compute_location`] through the line index: a binary search for the line, then the
    /// characters of that line only.
    fn indexed_location(&self, span: SourceSpan) -> SourceLocation {
        let source = &self.source_text;
        let starts = self.line_starts.get_or_init(|| {
            std::iter::once(0)
                .chain(
                    source
                        .bytes()
                        .enumerate()
                        .filter(|&(_, b)| b == b'\n')
                        .map(|(i, _)| i + 1),
                )
                .collect()
        });
        let mut offset = span.offset().min(source.len());
        while offset > 0 && !source.is_char_boundary(offset) {
            offset = offset.saturating_sub(1);
        }
        let line_index = starts
            .partition_point(|&start| start <= offset)
            .saturating_sub(1);
        let line_start = starts.get(line_index).copied().unwrap_or(0);
        let column = source
            .get(line_start..offset)
            .map_or(0, |text| text.chars().count())
            + 1;
        SourceLocation {
            line: line_index + 1,
            column,
            offset,
            length: span.len().min(source.len().saturating_sub(offset)),
        }
    }
}

/// Parses and validates a MiraServe KDL configuration string.
///
/// # Errors
/// Returns [`ConfigError::Validation`] if syntax, schema, or security validation fails.
pub fn parse_kdl(
    source_name: impl Into<String>,
    kdl: &str,
) -> Result<(Config, ValidationReport), ConfigError> {
    let loaded = parse_kdl_detailed(source_name, kdl)?;
    Ok((loaded.config, loaded.report))
}

/// Parses and validates a MiraServe KDL string, retaining source metadata for diagnostic output.
///
/// Relative `root` and `ai-publish.storage` paths are rejected here because no configuration
/// file directory is known. Use [`load_file_detailed`] or
/// [`parse_kdl_detailed_with_base_dir`] when loading from a file on disk.
///
/// # Errors
/// Returns [`ConfigError::Validation`] if syntax, schema, or security validation fails.
pub fn parse_kdl_detailed(
    source_name: impl Into<String>,
    kdl: &str,
) -> Result<LoadedConfig, ConfigError> {
    parse_kdl_detailed_with_base_dir(source_name, kdl, None)
}

/// Parses and validates a MiraServe KDL string, optionally resolving relative `root` and
/// `ai-publish.storage` directory paths against `base_dir` (the absolute directory containing
/// the config file; if the config file is a symlink, `load_file_detailed` resolves against the
/// canonical target's parent directory) before validation.
///
/// Paths containing `..` or `\0` are never resolved and fail validation with `E202`. Every
/// resolved absolute path is still validated against restricted system roots AND against
/// containing the configuration directory itself (blocking `root "."` from serving
/// the `.kdl` config file).
///
/// # Errors
/// Returns [`ConfigError::Validation`] if syntax, schema, or security validation fails.
pub fn parse_kdl_detailed_with_base_dir(
    source_name: impl Into<String>,
    kdl: &str,
    base_dir: Option<&Path>,
) -> Result<LoadedConfig, ConfigError> {
    let source_name = source_name.into();
    let mut parsed = parser::parse_document(kdl);
    if let Some(dir) = base_dir {
        resolve_relative_dir_paths(&mut parsed, kdl, dir);
    }
    let outcome = validate::validate_config(
        &parsed.config,
        kdl,
        &parsed.spans,
        parsed.errors,
        base_dir,
        &parsed.trusted_socket_producer_indices,
        parsed.trusted_socket_producer_overflow,
        &parsed.deny_list_meta,
    );

    if !outcome.errors.is_empty() {
        return Err(ConfigError::Validation {
            source_name,
            source_text: kdl.to_owned(),
            errors: outcome.errors,
            warnings: outcome.warnings,
        });
    }

    Ok(LoadedConfig {
        source_name,
        source_text: kdl.to_owned(),
        config: parsed.config,
        report: ValidationReport {
            warnings: outcome.warnings,
        },
        spans: parsed.spans,
        line_starts: std::sync::OnceLock::new(),
    })
}

const RESOLVED_DIR_EDGE_WHITESPACE_HELP: &str = "verify which directory or file currently holds live data before editing the path; remove trailing whitespace from the final directory component before any trailing slash or '.'";

#[derive(Debug, PartialEq, Eq)]
enum ResolvedBaseDir {
    /// Forward-slash Windows UNC base (`//server/share` or `//server/share/...`).
    WindowsUnc(String),
    /// Unix or Windows drive-letter base path.
    Native(PathBuf),
}

/// Selects the base directory representation used to resolve relative directory values.
///
/// Valid Unicode Windows UNC bases (`\\?\UNC\server\share[\...]` or `\\server\share[\...]`)
/// whose components are preserved faithfully in forward-slash UNC spelling use
/// [`ResolvedBaseDir::WindowsUnc`]; all other absolute bases use [`ResolvedBaseDir::Native`].
fn resolve_base_dir(base_dir: &Path) -> Option<ResolvedBaseDir> {
    if let Some(raw) = base_dir.to_str()
        && let Some(unc) = normalize_windows_unc_base(raw)
    {
        return Some(ResolvedBaseDir::WindowsUnc(unc));
    }
    let base_str = strip_windows_verbatim_prefix(base_dir);
    if !validate::is_absolute_config_path(&base_str) {
        return None;
    }
    Some(ResolvedBaseDir::Native(PathBuf::from(&base_str)))
}

/// Resolves relative directory paths (`site.root`, `route.root`, `ai-publish.storage`) against
/// the config file's absolute parent directory while leaving traversal (`..`), empty, null-byte,
/// or already-absolute paths untouched so validator diagnostics stay exact, and
/// rejects any native-base relative value whose resolved directory name ends in Unicode whitespace.
fn resolve_relative_dir_paths(parsed: &mut parser::ParsedDocument, source: &str, base_dir: &Path) {
    let Some(base) = resolve_base_dir(base_dir) else {
        return;
    };
    let mut check_dir = |raw: &mut String, key: String, label: &str, scope: &str| {
        let had_source_ws = raw.as_str() != raw.trim();
        resolve_single_relative_dir(raw, &base);
        if matches!(base, ResolvedBaseDir::Native(_))
            && !had_source_ws
            && let Some(reason) = parser::edge_whitespace_reason(raw)
        {
            let msg = format!("{label} resolved directory name{scope} {reason}");
            let span = parsed.spans.get(&key).copied();
            parsed.errors.push(
                ConfigIssue::error("E202", msg, source, span)
                    .with_path(key)
                    .with_help(RESOLVED_DIR_EDGE_WHITESPACE_HELP),
            );
        }
    };

    for (site_idx, site) in parsed.config.sites.iter_mut().enumerate() {
        let primary_host = site.hosts.first().map_or("<unnamed>", String::as_str);
        let site_scope = format!(" on site '{primary_host}'");
        if let Some(root) = &mut site.root {
            check_dir(
                root,
                format!("site[{site_idx}].root"),
                "site 'root'",
                &site_scope,
            );
        }
        if let Some(publish) = &mut site.ai_publish {
            check_dir(
                &mut publish.storage,
                format!("site[{site_idx}].ai-publish.storage"),
                "ai-publish 'storage'",
                &site_scope,
            );
        }
        for (route_idx, route) in site.routes.iter_mut().enumerate() {
            if let Some(root) = &mut route.root {
                let route_scope = format!(" on route '{}' of site '{primary_host}'", route.pattern);
                check_dir(
                    root,
                    format!("site[{site_idx}].route[{route_idx}].root"),
                    "route 'root'",
                    &route_scope,
                );
            }
        }
    }
}

/// Returns `true` when `raw` is a plain forward-slash relative directory value with no
/// leading/trailing whitespace, no `\`, `:`, NUL, or leading `/`, and where every `/`
/// segment is non-empty, not `.` or `..`, untrimmed-equal, and does not end with `.`.
fn is_plain_relative_unc_dir(raw: &str) -> bool {
    if raw != raw.trim() || raw.starts_with('/') || raw.contains(['\\', ':', '\0']) {
        return false;
    }
    raw.split('/').all(|seg| {
        !seg.is_empty() && seg != "." && seg != ".." && seg == seg.trim() && !seg.ends_with('.')
    })
}

fn resolve_single_relative_dir(raw: &mut String, base_dir: &ResolvedBaseDir) {
    match base_dir {
        ResolvedBaseDir::WindowsUnc(unc_base) => {
            if !is_plain_relative_unc_dir(raw) {
                return;
            }
            let mut joined = String::with_capacity(unc_base.len() + 1 + raw.len());
            joined.push_str(unc_base);
            joined.push('/');
            joined.push_str(raw);
            *raw = joined;
        }
        ResolvedBaseDir::Native(native_base) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.contains('\0')
                || validate::has_parent_traversal(trimmed)
                || validate::is_absolute_config_path(trimmed)
            {
                return;
            }

            let mut joined = native_base.clone();
            for seg in trimmed.split(['/', '\\']) {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                joined.push(seg);
            }
            *raw = normalize_abs_path_string(&joined);
        }
    }
}

/// Returns `true` when a Windows UNC server, share, or directory component is represented
/// faithfully by non-verbatim forward-slash UNC path resolution.
fn is_valid_unc_base_component(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.ends_with('.')
        && !seg.ends_with(' ')
        && !seg
            .chars()
            .any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || c.is_control())
}

/// Normalizes a Windows UNC directory path (`\\?\UNC\server\share[\...]` or
/// `\\server\share[\...]`) into the forward-slash UNC spelling `//server/share[/...]`.
///
/// Returns `None` for non-UNC paths, verbatim paths containing `/`, incomplete prefixes,
/// empty interior segments, or any server, share, or directory component that ends with `.`
/// or a space or contains `< > : " | ? *` or a control character.
fn normalize_windows_unc_base(raw: &str) -> Option<String> {
    let (tail, verbatim) = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        if rest
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"UNC\"))
        {
            (rest.get(4..)?, true)
        } else {
            return None;
        }
    } else {
        (raw.strip_prefix(r"\\")?, false)
    };

    if verbatim && tail.contains('/') {
        return None;
    }

    let tail = if verbatim {
        tail.strip_suffix('\\').unwrap_or(tail)
    } else {
        tail.strip_suffix(['\\', '/']).unwrap_or(tail)
    };

    let mut parts = tail.split(|c: char| c == '\\' || (!verbatim && c == '/'));
    let server = parts.next()?;
    let share = parts.next()?;
    if !is_valid_unc_base_component(server) || !is_valid_unc_base_component(share) {
        return None;
    }

    let mut out = String::with_capacity(2 + tail.len());
    out.push_str("//");
    out.push_str(server);
    out.push('/');
    out.push_str(share);
    for seg in parts {
        if !is_valid_unc_base_component(seg) {
            return None;
        }
        out.push('/');
        out.push_str(seg);
    }
    Some(out)
}

fn normalize_abs_path_string(path: &Path) -> String {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    strip_windows_verbatim_prefix(&normalized)
}

fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.into_owned()
    }
}

fn config_file_base_dir(path: &Path) -> Option<PathBuf> {
    if let Ok(canon_file) = fs::canonicalize(path) {
        return canon_file.parent().map(Path::to_path_buf);
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let parent = abs.parent()?;
    Some(fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()))
}

/// Reads a KDL configuration file from disk (bounded by [`MAX_CONFIG_FILE_BYTES`]),
/// parses it, and validates all semantic and security invariants.
///
/// # Errors
/// Returns [`ConfigError::Io`], [`ConfigError::FileTooLarge`], or [`ConfigError::Validation`].
pub fn load_file(path: impl AsRef<Path>) -> Result<(Config, ValidationReport), ConfigError> {
    let loaded = load_file_detailed(path)?;
    Ok((loaded.config, loaded.report))
}

/// Reads, parses, and validates a KDL file from disk, retaining source text for rich diagnostics.
///
/// # Errors
/// Returns [`ConfigError::Io`], [`ConfigError::FileTooLarge`], or [`ConfigError::Validation`].
pub fn load_file_detailed(path: impl AsRef<Path>) -> Result<LoadedConfig, ConfigError> {
    let path_ref = path.as_ref();
    let file = fs::File::open(path_ref).map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;

    let metadata = file.metadata().map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;

    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: path_ref.to_path_buf(),
            actual_bytes: metadata.len(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    // Bound the read itself to one byte beyond the configuration limit.
    let mut limited = file.take(MAX_CONFIG_FILE_BYTES.saturating_add(1));
    let mut raw = Vec::new();
    limited
        .read_to_end(&mut raw)
        .map_err(|source| ConfigError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;

    if (raw.len() as u64) > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigError::FileTooLarge {
            path: path_ref.to_path_buf(),
            actual_bytes: raw.len() as u64,
            max_bytes: MAX_CONFIG_FILE_BYTES,
        });
    }

    let text = String::from_utf8(raw).map_err(|utf8_err| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, utf8_err),
    })?;

    let base_dir = config_file_base_dir(path_ref);
    parse_kdl_detailed_with_base_dir(path_ref.display().to_string(), &text, base_dir.as_deref())
}

#[cfg(test)]
mod unc_relative_dir_tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn sample_relative_kdl(root: &str, route_root: &str, storage: &str) -> String {
        format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    tls {{ cert "/etc/miraserve/certs/a.crt"; key "/etc/miraserve/certs/a.key" }}
}}
site "app.example.test" {{
    root "{root}"
    route "/assets/*" {{
        root "{route_root}"
        static {{}}
    }}
}}
site "pub.example.test" {{
    ai-publish {{
        storage "{storage}"
        require-signature "ed25519:/etc/miraserve/deploy.pub"
    }}
}}
"#
        )
    }

    fn resolve_value_for_base(base: &Path, input: &str) -> String {
        let mut val = input.to_owned();
        if let Some(resolved_base) = resolve_base_dir(base) {
            resolve_single_relative_dir(&mut val, &resolved_base);
        }
        val
    }

    #[test]
    fn resolves_plain_relative_dirs_on_verbatim_and_backslash_unc_bases() -> TestResult {
        for (base, expected_prefix) in [
            (r"\\?\UNC\srv\share\cfg", "//srv/share/cfg"),
            (r"\\?\unc\srv\share\cfg", "//srv/share/cfg"),
            (r"\\?\UNC\srv\share\cfg\", "//srv/share/cfg"),
            (r"\\?\UNC\srv\share", "//srv/share"),
            (r"\\?\UNC\srv\share\", "//srv/share"),
            (r"\\srv\share\cfg", "//srv/share/cfg"),
            (r"\\srv\share\cfg\", "//srv/share/cfg"),
            (r"\\srv\share", "//srv/share"),
            (r"\\srv\share\", "//srv/share"),
        ] {
            let resolved_base =
                resolve_base_dir(Path::new(base)).ok_or("expected UNC base to resolve")?;
            assert_eq!(
                resolved_base,
                ResolvedBaseDir::WindowsUnc(expected_prefix.to_owned()),
                "base={base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(base), "www"),
                format!("{expected_prefix}/www"),
                "base={base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(base), "sites/a"),
                format!("{expected_prefix}/sites/a"),
                "base={base}"
            );
        }

        // Verify all three directory fields (`site.root`, `route.root`, `ai-publish.storage`)
        // resolve without invoking the validator or touching the filesystem.
        let kdl = sample_relative_kdl("www", "sites/a", "releases");
        for base in [r"\\?\UNC\srv\share\cfg", r"\\srv\share\cfg"] {
            let mut parsed = parser::parse_document(&kdl);
            resolve_relative_dir_paths(&mut parsed, &kdl, Path::new(base));
            assert!(
                parsed.errors.is_empty(),
                "base={base} errors={:?}",
                parsed.errors
            );
            let [site0, site1] = parsed.config.sites.as_slice() else {
                return Err("expected 2 sites".into());
            };
            assert_eq!(site0.root.as_deref(), Some("//srv/share/cfg/www"));
            assert_eq!(
                site0.routes.first().and_then(|r| r.root.as_deref()),
                Some("//srv/share/cfg/sites/a")
            );
            assert_eq!(
                site1.ai_publish.as_ref().map(|p| p.storage.as_str()),
                Some("//srv/share/cfg/releases")
            );
        }

        Ok(())
    }

    #[test]
    fn leaves_non_plain_values_untouched_on_unc_bases() -> TestResult {
        let untouched_cases = [
            ".",
            "..",
            "./www",
            "../escape",
            r"..\escape",
            "www/.",
            "www/..",
            "www/",
            "a//b",
            "www ",
            " www",
            "www\u{00A0}",
            "pub /.",
            "pub /www",
            "pub/ www",
            "www.",
            "sites./a",
            r"\\other\assets\www",
            r"\assets\www",
            r"sites\a",
            "C:www",
            r"C:\www",
            "C:/www",
            "www:stream",
            "/var/www",
            "//other/share/www",
            "www\0x",
            "",
            "   ",
        ];

        for base in [r"\\?\UNC\srv\share\cfg", r"\\srv\share\cfg"] {
            let resolved_base =
                resolve_base_dir(Path::new(base)).ok_or("expected UNC base to resolve")?;
            for input in untouched_cases {
                let mut val = input.to_owned();
                resolve_single_relative_dir(&mut val, &resolved_base);
                assert_eq!(val, input, "base={base} input={input:?}");
            }
        }

        // Edge-whitespace inputs stay untouched on a UNC base and add no resolver errors.
        for raw_root in ["www ", "pub /."] {
            let kdl = format!(
                "server {{\n    listen \"127.0.0.1:8443\"\n    tls {{ cert \"/etc/miraserve/a.crt\"; key \"/etc/miraserve/a.key\" }}\n}}\nsite \"ws.example.test\" {{\n    root \"{raw_root}\"\n}}\n"
            );
            let parsed_only = parser::parse_document(&kdl);
            let mut resolved = parser::parse_document(&kdl);
            resolve_relative_dir_paths(&mut resolved, &kdl, Path::new(r"\\?\UNC\srv\share\cfg"));

            let [site] = resolved.config.sites.as_slice() else {
                return Err("expected 1 site".into());
            };
            assert_eq!(site.root.as_deref(), Some(raw_root));
            assert_eq!(
                resolved.errors.len(),
                parsed_only.errors.len(),
                "raw_root={raw_root:?} errors={:?}",
                resolved.errors
            );
            for (actual, expected) in resolved.errors.iter().zip(parsed_only.errors.iter()) {
                assert_eq!(actual.code, expected.code);
                assert_eq!(actual.message, expected.message);
                assert_eq!(actual.help, expected.help);
                assert_eq!(actual.path, expected.path);
            }
        }

        Ok(())
    }

    #[test]
    fn rejects_unfaithful_and_malformed_unc_bases() {
        for bad_base in [
            r"\\?\UNC\srv\share\cfg.",
            r"\\srv\share\cfg.",
            r"\\?\UNC\srv\share\cfg.\sub",
            r"\\?\UNC\srv.\share\cfg",
            r"\\?\UNC\srv\share.\cfg",
            r"\\?\UNC\srv\share\cfg\.",
            r"\\?\UNC\srv\share\cfg\..",
            r"\\srv\share\cfg\.",
            r"\\?\UNC\srv\share\cfg ",
            r"\\?\UNC\srv \share\cfg",
            r"\\?\UNC\srv\share \cfg",
            r"\\?\UNC\srv\share\a<b",
            r"\\?\UNC\srv\share\a>b",
            r#"\\?\UNC\srv\share\a"b"#,
            r"\\?\UNC\srv\share\a|b",
            r"\\?\UNC\srv\share\a?b",
            r"\\?\UNC\srv\share\a*b",
            r"\\?\UNC\s*v\share\cfg",
            r"\\?\UNC\srv\sh|re\cfg",
            r"\\srv\bad:share\cfg",
            r"\\?\UNC\srv\bad:share\cfg",
            r"\\srv\share\c:fg",
            r"\\?\UNC\srv\share\c:fg",
            r"\\s:rv\share\cfg",
            r"\\?\UNC\s:rv\share\cfg",
            "\\\\?\\UNC\\srv\\share\\cfg\0",
            "\\\\?\\UNC\\srv\\share\\cfg\t",
            "\\\\?\\UNC\\srv\\share\\cfg\x1f",
            "\\\\?\\UNC\\srv\\share\\cfg\x7f",
            r"\\.\pipe\miraserve",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\cfg",
            r"\\?\UNC\",
            r"\\?\UNC\srv",
            r"\\?\UNC\srv\",
            r"\\?\UNC\srv\share/cfg",
            r"\\?\UNC\srv\share\\cfg",
            r"\\srv",
            r"\\",
        ] {
            assert_eq!(
                resolve_base_dir(Path::new(bad_base)),
                None,
                "bad_base={bad_base:?}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(bad_base), "www"),
                "www",
                "bad_base={bad_base:?}"
            );
        }

        // Non-Unicode UNC base paths do not enter the UNC branch.
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt as _;

            let non_utf8 = Path::new(OsStr::from_bytes(b"\\\\?\\UNC\\srv\\share\\cfg\xFF"));
            assert_eq!(resolve_base_dir(non_utf8), None);
            assert_eq!(resolve_value_for_base(non_utf8, "www"), "www");
        }
        #[cfg(windows)]
        {
            use std::ffi::OsString;
            use std::os::windows::ffi::OsStringExt as _;

            let mut units: Vec<u16> = r"\\?\UNC\srv\share\cfg".encode_utf16().collect();
            units.push(0xD800);
            let non_unicode = PathBuf::from(OsString::from_wide(&units));
            assert_eq!(resolve_base_dir(&non_unicode), None);
            assert_eq!(resolve_value_for_base(&non_unicode, "www"), "www");
        }
    }

    #[test]
    fn colon_in_unc_base_leaves_relative_dirs_untouched() -> TestResult {
        let kdl = sample_relative_kdl("www", "sites/a", "releases");
        for bad_base in [
            r"\\srv\bad:share\cfg",
            r"\\?\UNC\srv\bad:share\cfg",
            r"\\srv\share\c:fg",
            r"\\?\UNC\srv\share\c:fg",
            r"\\s:rv\share\cfg",
            r"\\?\UNC\s:rv\share\cfg",
        ] {
            let mut parsed = parser::parse_document(&kdl);
            resolve_relative_dir_paths(&mut parsed, &kdl, Path::new(bad_base));
            assert!(
                parsed.errors.is_empty(),
                "bad_base={bad_base} errors={:?}",
                parsed.errors
            );
            let [site0, site1] = parsed.config.sites.as_slice() else {
                return Err("expected 2 sites".into());
            };
            assert_eq!(site0.root.as_deref(), Some("www"), "bad_base={bad_base}");
            assert_eq!(
                site0.routes.first().and_then(|r| r.root.as_deref()),
                Some("sites/a"),
                "bad_base={bad_base}"
            );
            assert_eq!(
                site1.ai_publish.as_ref().map(|p| p.storage.as_str()),
                Some("releases"),
                "bad_base={bad_base}"
            );
        }

        Ok(())
    }

    #[test]
    fn preserves_drive_letter_and_unix_base_resolution() -> TestResult {
        #[cfg(windows)]
        let (expected_www, expected_sites_a) = (r"C:\cfg\www", r"C:\cfg\sites\a");
        #[cfg(not(windows))]
        let (expected_www, expected_sites_a) = (r"C:\cfg/www", r"C:\cfg/sites/a");

        for drive_base in [r"C:\cfg", r"\\?\C:\cfg"] {
            let resolved_base =
                resolve_base_dir(Path::new(drive_base)).ok_or("expected drive base to resolve")?;
            assert_eq!(
                resolved_base,
                ResolvedBaseDir::Native(PathBuf::from(r"C:\cfg")),
                "drive_base={drive_base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(drive_base), "www"),
                expected_www,
                "drive_base={drive_base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(drive_base), "sites/a"),
                expected_sites_a,
                "drive_base={drive_base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(drive_base), "./www"),
                expected_www,
                "drive_base={drive_base}"
            );
            assert_eq!(
                resolve_value_for_base(Path::new(drive_base), "www/"),
                expected_www,
                "drive_base={drive_base}"
            );
        }

        #[cfg(unix)]
        {
            let resolved_base =
                resolve_base_dir(Path::new("/srv/cfg")).ok_or("expected Unix base to resolve")?;
            assert_eq!(
                resolved_base,
                ResolvedBaseDir::Native(PathBuf::from("/srv/cfg"))
            );
            assert_eq!(
                resolve_value_for_base(Path::new("/srv/cfg"), "www"),
                "/srv/cfg/www"
            );
            assert_eq!(
                resolve_value_for_base(Path::new("/srv/cfg"), "sites/a"),
                "/srv/cfg/sites/a"
            );
            assert_eq!(
                resolve_value_for_base(Path::new("/srv/cfg"), "./www"),
                "/srv/cfg/www"
            );
        }

        Ok(())
    }

    #[test]
    fn root_dot_stays_untouched_on_unc_bases_and_yields_e202() -> TestResult {
        let dot_kdl = r#"
server {
    listen "127.0.0.1:8443"
    tls { cert "/etc/miraserve/a.crt"; key "/etc/miraserve/a.key" }
}
site "dot.example.test" {
    root "."
}
"#;

        // Resolver leaves `root "."` untouched on verbatim and backslash UNC bases without
        // touching the filesystem or network.
        for unc_base in [r"\\?\UNC\srv\share\cfg", r"\\srv\share\cfg"] {
            let mut parsed = parser::parse_document(dot_kdl);
            resolve_relative_dir_paths(&mut parsed, dot_kdl, Path::new(unc_base));
            assert!(
                parsed.errors.is_empty(),
                "unc_base={unc_base} errors={:?}",
                parsed.errors
            );
            let [site] = parsed.config.sites.as_slice() else {
                return Err("expected 1 site".into());
            };
            assert_eq!(site.root.as_deref(), Some("."), "unc_base={unc_base}");
        }

        // Validating without a UNC `base_dir` avoids `docroot_contains_config_dir` calling
        // `Path::exists()` on a UNC path while verifying that an untouched `root "."` fails
        // with the absolute-path `E202`.
        let err = parse_kdl("miraserve.kdl", dot_kdl)
            .err()
            .ok_or("expected E202 for untouched root '.'")?;
        assert!(
            err.validation_errors().iter().any(|e| {
                e.code == "E202"
                    && e.message
                        .contains("site root path '.' must be an absolute path")
            }),
            "errors={:?}",
            err.validation_errors()
        );

        Ok(())
    }
}
