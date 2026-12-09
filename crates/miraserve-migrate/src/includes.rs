//! Strictly bounded local include resolver for Nginx and Apache file imports.
//!
//! Resolve includes against the import root, check the canonical path, and apply file-type,
//! depth, count, and byte limits.

use std::collections::HashSet;
use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use crate::MAX_IMPORT_FILE_BYTES;

/// Maximum recursive include nesting depth.
pub(crate) const MAX_INCLUDE_DEPTH: usize = 8;

/// Maximum number of included files read across a single `miraserve import` invocation.
pub(crate) const MAX_INCLUDE_FILES: usize = 64;

/// Bounded state shared across recursive include expansion for one import.
#[derive(Debug)]
pub(crate) struct IncludeContext {
    /// Canonical root directory confining all readable includes (e.g. `/etc/nginx` or `/etc/httpd`).
    root_dir: PathBuf,
    /// Optional secondary search base (e.g. `/etc/httpd/conf` when `root_dir` is `/etc/httpd`).
    search_dir: PathBuf,
    /// Optional operator-supplied `--source-root` directory used to remap absolute
    /// include paths (such as `/etc/nginx/conf.d/*.conf`) inside a copied/uploaded config tree.
    source_root: Option<PathBuf>,
    depth: usize,
    files_read: usize,
    total_bytes: u64,
    active_stack: HashSet<PathBuf>,
}

/// Open the canonical path and check that the opened handle refers to a regular file. On supported
/// Unix targets the open uses `O_NOFOLLOW` and `O_NONBLOCK`.
pub(crate) fn open_regular_file_safe(canon_path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        const FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        const FLAGS: i32 = 0x0800 | 0x8000; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        const FLAGS: i32 = 0x0800 | 0x20000; // O_NONBLOCK | O_NOFOLLOW
        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        )))]
        const FLAGS: i32 = 0;
        if FLAGS != 0 {
            opts.custom_flags(FLAGS);
        }
    }
    let file = opts.open(canon_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "migration source path must be a regular file",
        ));
    }
    Ok(file)
}

/// Outcome of attempting to expand an `include` / `Include` / `IncludeOptional` directive on disk.
#[derive(Debug)]
pub(crate) enum BoundedIncludeResult {
    /// Target resolved inside the config root and all matching regular files were read.
    /// The vector may be empty when `optional == true` and the glob matched no files in an
    /// existing directory under the config root.
    Expanded(Vec<(PathBuf, String)>),
    /// Target did not resolve inside the config root, exceeded configured limits,
    /// or caused an include cycle; caller must fall back to allow-list or fail closed.
    Unavailable,
}

/// Failure cause returned by [`IncludeContext::expand_checked`].
#[derive(Debug)]
pub(crate) enum BoundedIncludeError {
    /// Target path, glob parent directory, or glob match set did not exist.
    NotFound,
    /// Raw file bytes failed the caller's pre-UTF-8 check.
    PreCheckFailed(String),
    /// File bytes were not valid UTF-8.
    InvalidUtf8,
    /// Target could not be read within the confined root and configured limits.
    Unreadable,
}

impl IncludeContext {
    /// Creates a bounded include context for `source_path`.
    ///
    /// A canonicalized source root takes precedence. For an Apache main file directly under
    /// `conf/`, the path-derived include root is the directory above `conf/`.
    pub(crate) fn from_source_path(
        source_path: &Path,
        allow_parent_server_root: bool,
        source_root: Option<&Path>,
    ) -> Option<Self> {
        let canon_file = fs::canonicalize(source_path).ok()?;
        let parent = canon_file.parent()?.to_path_buf();
        let canon_source_root = source_root.and_then(|sr| fs::canonicalize(sr).ok());
        let root_dir = if let Some(ref sr) = canon_source_root {
            sr.clone()
        } else if allow_parent_server_root
            && parent
                .file_name()
                .is_some_and(|n| n.eq_ignore_ascii_case("conf"))
            && let Some(grandparent) = parent.parent()
        {
            grandparent.to_path_buf()
        } else {
            parent.clone()
        };

        let mut active_stack = HashSet::new();
        active_stack.insert(canon_file);

        Some(Self {
            root_dir,
            search_dir: parent,
            source_root: canon_source_root,
            depth: 0,
            files_read: 0,
            total_bytes: 0,
            active_stack,
        })
    }

    /// Pushes `canon_path` onto the active include stack while expanding it.
    pub(crate) fn enter(&mut self, canon_path: PathBuf) -> bool {
        if self.depth >= MAX_INCLUDE_DEPTH || self.active_stack.contains(&canon_path) {
            return false;
        }
        self.depth = self.depth.saturating_add(1);
        self.active_stack.insert(canon_path);
        true
    }

    /// Pops `canon_path` from the active include stack once finished.
    pub(crate) fn leave(&mut self, canon_path: &Path) {
        self.active_stack.remove(canon_path);
        self.depth = self.depth.saturating_sub(1);
    }

    /// Attempts to expand `raw_target` (single file or single-directory `*` glob) strictly
    /// within `self.root_dir`.
    pub(crate) fn expand(&mut self, raw_target: &str, optional: bool) -> BoundedIncludeResult {
        match self.expand_inner(raw_target, optional, false, &mut |_| Ok(())) {
            Ok(files) => BoundedIncludeResult::Expanded(files),
            Err(_) => BoundedIncludeResult::Unavailable,
        }
    }

    /// Attempts to expand `raw_target` strictly within `self.root_dir`, running `raw_check`
    /// on each file's raw bytes before UTF-8 decoding and distinguishing failure causes.
    pub(crate) fn expand_checked<F>(
        &mut self,
        raw_target: &str,
        optional: bool,
        raw_check: &mut F,
    ) -> Result<Vec<(PathBuf, String)>, BoundedIncludeError>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        self.expand_inner(raw_target, optional, true, raw_check)
    }

    #[allow(clippy::too_many_lines)]
    fn expand_inner<F>(
        &mut self,
        raw_target: &str,
        optional: bool,
        strict_dir_entries: bool,
        raw_check: &mut F,
    ) -> Result<Vec<(PathBuf, String)>, BoundedIncludeError>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        if self.depth >= MAX_INCLUDE_DEPTH {
            return Err(BoundedIncludeError::Unreadable);
        }
        let clean = raw_target.trim().trim_matches('"').trim_matches('\'');
        if clean.is_empty() || clean.contains('\0') || clean.contains('\\') {
            return Err(BoundedIncludeError::Unreadable);
        }
        // Reject any `..` segment up front before touching the filesystem.
        for comp in Path::new(clean).components() {
            if matches!(comp, Component::ParentDir) {
                return Err(BoundedIncludeError::Unreadable);
            }
        }

        // Resolve candidate paths relative to search_dir / root_dir (or absolute inside root_dir,
        // remapping absolute server paths inside `--source-root` when provided).
        // Recognize POSIX leading `/` as absolute on Windows too so `--source-root` remaps
        // Unix-style includes such as `/etc/nginx/conf.d/*.conf`.
        let candidate = if clean.starts_with('/') || Path::new(clean).is_absolute() {
            self.resolve_absolute_include_candidate(clean)
        } else {
            let in_search = join_relative_posix(&self.search_dir, clean);
            let in_root = join_relative_posix(&self.root_dir, clean);
            if candidate_parent_exists(&in_search) {
                in_search
            } else {
                in_root
            }
        };

        // Handle single-level wildcard glob in the filename segment (`dir/*.conf` or `dir/*`).
        // Check parent wildcards on the include target `clean` rather than `candidate`, because
        // Windows canonical verbatim paths (`\\?\C:\...`) always contain `?` in their prefix.
        let file_name = candidate.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let has_glob_in_name = file_name.contains('*') || file_name.contains('?');
        let parent_has_glob = Path::new(clean)
            .parent()
            .and_then(|p| p.to_str())
            .is_some_and(|s| s.contains('*') || s.contains('?'));
        if parent_has_glob {
            return Err(BoundedIncludeError::Unreadable);
        }

        if has_glob_in_name {
            let Some(dir) = candidate.parent() else {
                return Err(BoundedIncludeError::Unreadable);
            };
            let canon_dir = match fs::canonicalize(dir) {
                Ok(d) => d,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if fs::symlink_metadata(dir).is_ok() {
                        return Err(BoundedIncludeError::Unreadable);
                    }
                    return Err(BoundedIncludeError::NotFound);
                }
                Err(_) => return Err(BoundedIncludeError::Unreadable),
            };
            if !canon_dir.starts_with(&self.root_dir) || !canon_dir.is_dir() {
                return Err(BoundedIncludeError::Unreadable);
            }
            let Ok(entries) = fs::read_dir(&canon_dir) else {
                return Err(BoundedIncludeError::Unreadable);
            };
            let mut matched_paths: Vec<PathBuf> = Vec::new();
            for entry in entries {
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) if strict_dir_entries => return Err(BoundedIncludeError::Unreadable),
                    Err(_) => continue,
                };
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    if strict_dir_entries {
                        return Err(BoundedIncludeError::Unreadable);
                    }
                    continue;
                };
                if wildcard_match(file_name, name_str) {
                    matched_paths.push(entry.path());
                }
            }
            matched_paths.sort();

            let mut results = Vec::new();
            for path in matched_paths {
                let (canon, text) = self.read_confined_file_inner(&path, raw_check)?;
                results.push((canon, text));
            }
            if results.is_empty() && !optional {
                return Err(BoundedIncludeError::NotFound);
            }
            return Ok(results);
        }

        // Single file include (or directory include in Apache where a directory means all files inside).
        let canon = match fs::canonicalize(&candidate) {
            Ok(c) => c,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&candidate).is_ok() {
                    return Err(BoundedIncludeError::Unreadable);
                }
                return Err(BoundedIncludeError::NotFound);
            }
            Err(_) => return Err(BoundedIncludeError::Unreadable),
        };
        if !canon.starts_with(&self.root_dir) {
            return Err(BoundedIncludeError::Unreadable);
        }
        if canon.is_dir() {
            let Ok(entries) = fs::read_dir(&canon) else {
                return Err(BoundedIncludeError::Unreadable);
            };
            // Accept a directory include only when every entry is a visible regular file.
            let mut files: Vec<PathBuf> = Vec::new();
            for entry in entries {
                let Ok(entry) = entry else {
                    return Err(BoundedIncludeError::Unreadable);
                };
                let hidden = entry
                    .file_name()
                    .to_str()
                    .is_none_or(|name| name.starts_with('.'));
                let path = entry.path();
                let is_plain_file = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
                if hidden || !is_plain_file {
                    return Err(BoundedIncludeError::Unreadable);
                }
                files.push(path);
            }
            files.sort();
            let mut results = Vec::new();
            for path in files {
                let (c, text) = self.read_confined_file_inner(&path, raw_check)?;
                results.push((c, text));
            }
            if strict_dir_entries && results.is_empty() && !optional {
                return Err(BoundedIncludeError::Unreadable);
            }
            return Ok(results);
        }

        let (c, text) = self.read_confined_file_inner(&canon, raw_check)?;
        Ok(vec![(c, text)])
    }

    fn resolve_absolute_include_candidate(&self, clean: &str) -> PathBuf {
        const KNOWN_SERVER_PREFIXES: &[&str] = &[
            "/etc/nginx/",
            "/usr/local/etc/nginx/",
            "/etc/apache2/",
            "/private/etc/apache2/",
            "/etc/httpd/",
            "/usr/local/etc/httpd/",
            "/usr/local/lsws/conf/",
            "/usr/local/lsws/",
        ];
        if let Some(ref sr) = self.source_root {
            let rel_full = clean.trim_start_matches('/');
            let full_mapped = join_relative_posix(sr, rel_full);
            if candidate_parent_exists(&full_mapped) {
                return full_mapped;
            }
            for prefix in KNOWN_SERVER_PREFIXES {
                if let Some(rest) = clean.strip_prefix(prefix) {
                    let prefix_mapped = join_relative_posix(sr, rest);
                    if candidate_parent_exists(&prefix_mapped) {
                        return prefix_mapped;
                    }
                }
            }
            return full_mapped;
        }
        PathBuf::from(clean)
    }

    fn read_confined_file_inner<F>(
        &mut self,
        path: &Path,
        raw_check: &mut F,
    ) -> Result<(PathBuf, String), BoundedIncludeError>
    where
        F: FnMut(&[u8]) -> Result<(), String>,
    {
        let canon = fs::canonicalize(path).map_err(|_| BoundedIncludeError::Unreadable)?;
        if !canon.starts_with(&self.root_dir) {
            return Err(BoundedIncludeError::Unreadable);
        }
        if self.active_stack.contains(&canon) {
            return Err(BoundedIncludeError::Unreadable);
        }
        if self.files_read >= MAX_INCLUDE_FILES {
            return Err(BoundedIncludeError::Unreadable);
        }
        // Open the canonical path and check that the opened handle refers to a regular file. On
        // supported Unix targets the open uses `O_NOFOLLOW` and `O_NONBLOCK`.
        let file = open_regular_file_safe(&canon).map_err(|_| BoundedIncludeError::Unreadable)?;
        let meta = file
            .metadata()
            .map_err(|_| BoundedIncludeError::Unreadable)?;
        let remaining = MAX_IMPORT_FILE_BYTES.saturating_sub(self.total_bytes);
        if meta.len() > remaining {
            return Err(BoundedIncludeError::Unreadable);
        }
        let mut raw = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|_| BoundedIncludeError::Unreadable)?;
        let len_u64 = raw.len() as u64;
        if len_u64 > remaining {
            return Err(BoundedIncludeError::Unreadable);
        }
        if let Err(msg) = raw_check(&raw) {
            return Err(BoundedIncludeError::PreCheckFailed(msg));
        }
        let text = String::from_utf8(raw).map_err(|_| BoundedIncludeError::InvalidUtf8)?;
        let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_owned();
        self.files_read = self.files_read.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(len_u64);
        Ok((canon, stripped))
    }
}

/// Joins a POSIX-style relative include path (e.g. `conf.d/*.conf`) segment by segment onto
/// `base` so Windows verbatim paths (`\\?\C:\...`) receive native backslash separators rather
/// than forward slashes, which Win32 verbatim APIs do not normalize.
fn join_relative_posix(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() && seg != "." {
            out.push(seg);
        }
    }
    out
}

fn candidate_parent_exists(candidate: &Path) -> bool {
    if candidate.exists() {
        return true;
    }
    candidate.parent().is_some_and(Path::is_dir)
}

/// Simple `*` and `?` wildcard matcher on a single filename component (no regex dependency).
///
/// Follows POSIX `glob(3)`: `*` and `?` never match a leading `.` on hidden files
/// unless the pattern itself starts with `.`.
fn wildcard_match(pattern: &str, text: &str) -> bool {
    if text.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pat_idx, mut text_idx) = (0_usize, 0_usize);
    let mut star_pat: Option<usize> = None;
    let mut star_text: usize = 0;

    while let Some(&tc) = t.get(text_idx) {
        if p.get(pat_idx).is_some_and(|&pc| pc == '?' || pc == tc) {
            pat_idx = pat_idx.saturating_add(1);
            text_idx = text_idx.saturating_add(1);
        } else if p.get(pat_idx) == Some(&'*') {
            star_pat = Some(pat_idx);
            star_text = text_idx;
            pat_idx = pat_idx.saturating_add(1);
        } else if let Some(sp) = star_pat {
            pat_idx = sp.saturating_add(1);
            star_text = star_text.saturating_add(1);
            text_idx = star_text;
        } else {
            return false;
        }
    }
    while p.get(pat_idx) == Some(&'*') {
        pat_idx = pat_idx.saturating_add(1);
    }
    pat_idx == p.len()
}
