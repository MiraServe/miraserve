//! IP/CIDR deny-list file loader, range compiler, binary-search lookup, and reporting.
//!
//! Implements §2, §3.1–§3.3, §6.3, and Amendments A1, A5, A7, A8, A10, A11, A14:
//! - Bounded no-follow open with Unix mode-bit and ownership trust checks (`E321`) and
//!   before/after `fstat` read discipline (`E317`).
//! - Single-pass UTF-8 and line parser delegating entry validation exclusively to
//!   [`miraserve_config::IpCidr::parse`].
//! - Per-file sorted, merged, non-overlapping inclusive range vectors (`Vec<(u32, u32)>` and
//!   `Vec<(u128, u128)>`) with overflow-safe merging and binary-search lookup.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use miraserve_config::{Config, IpCidr, UnitParseError, deny_list_path_key};
use miraserve_static::{TrustedFileOpenError, open_trusted_regular_file_no_follow};
use serde::Serialize;

/// Maximum bytes permitted in a single deny-list or exempt file (64 MiB).
pub const MAX_DENY_LIST_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum aggregate bytes read across distinct files per activation (512 MiB).
pub const MAX_DENY_LIST_AGGREGATE_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum distinct deny-list path keys permitted per activation.
pub const MAX_DENY_LIST_DISTINCT_FILES: usize = miraserve_config::MAX_DENY_LIST_DISTINCT_FILES;

/// Maximum raw valid entries across distinct files per activation (provisional per A12).
pub const MAX_DENY_LIST_TOTAL_ENTRIES: usize = 4_000_000;

/// Maximum raw valid entries permitted in `server.deny-list-exempt` and `server.rate-limit-exempt`.
pub const MAX_DENY_LIST_EXEMPT_ENTRIES: usize = 4_096;

/// Maximum raw valid entries permitted in a single `site.allow-list` file.
pub const MAX_ALLOW_LIST_ENTRIES: usize = 4_096;

/// Scope of a configured deny-list reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DenyListScope {
    /// Server-wide exemption list (`server.deny_list_exempt`).
    Exempt,
    /// Server-wide deny list (`server.deny_lists[i]`).
    Server,
    /// Per-site deny list (`sites[N].deny_lists[i]`).
    Site,
}

/// One deny-list reference reported in `miraserve check --format json` (`deny_lists[]`) and
/// `miraserve check --fs` text output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DenyListRefReport {
    /// Unique zero-based configuration reference (`server.deny_list_exempt`,
    /// `server.deny_lists[i]`, or `sites[N].deny_lists[i]`).
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Scope (`"exempt"`, `"server"`, or `"site"`).
    pub scope: DenyListScope,
    /// Zero-based site index (`null` for exempt and server lists).
    pub site_index: Option<usize>,
    /// Primary configured hostname of the site (`null` for exempt and server lists).
    pub site: Option<String>,
    /// Configured label (`null` for exempt).
    pub label: Option<String>,
    /// Configured path string as written.
    pub path: String,
    /// Raw valid entry count before range merging (`null` when unread or failed).
    pub entries: Option<usize>,
}

/// One allow-list reference reported in `miraserve check --format json` (`allow_lists[]`) and
/// `miraserve check --fs` text output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllowListRefReport {
    /// Unique zero-based configuration reference (`sites[N].allow_lists[i]`).
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Zero-based site index.
    pub site_index: usize,
    /// Primary configured hostname of the site.
    pub site: Option<String>,
    /// Configured label.
    pub label: String,
    /// Configured path string as written.
    pub path: String,
    /// Raw valid entry count before range merging (`null` when unread or failed).
    pub entries: Option<usize>,
}

/// Server-wide rate-limit exemption reference reported in `miraserve check --format json`
/// (`rate_limit_exempt`) and `miraserve check --fs` text output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RateLimitExemptRefReport {
    /// Unique configuration reference (`server.rate_limit_exempt`).
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Configured path string as written.
    pub path: String,
    /// Raw valid entry count before range merging (`null` when unread or failed).
    pub entries: Option<usize>,
}

fn format_directive_display(ref_name: &str, label: Option<&str>) -> String {
    if ref_name == "server.rate_limit_exempt" {
        "rate-limit-exempt".to_owned()
    } else if ref_name.contains(".allow_lists[") {
        let lbl = label.unwrap_or("");
        format!("allow-list \"{lbl}\"")
    } else if let Some(lbl) = label {
        format!("deny-list \"{lbl}\"")
    } else {
        "deny-list-exempt".to_owned()
    }
}

/// Short-prefix warning (`W036`) collected during `check --fs` for a file containing one or more
/// canonical prefixes shorter than `/8` (IPv4) or `/16` (IPv6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyListShortPrefixWarning {
    /// Unique reference of the first reference to this file in report order.
    pub ref_name: String,
    /// Configured label (`None` for exempt).
    pub label: Option<String>,
    /// Configured path of the first reference.
    pub path: String,
    /// 1-based line number of the first short-prefix entry in the file.
    pub first_line: usize,
    /// Total number of short-prefix entries in the file.
    pub count: usize,
}

impl DenyListShortPrefixWarning {
    /// Formats the neutral `W036` warning message naming directive and label, path, first line,
    /// and total count.
    #[must_use]
    pub fn format_message(&self) -> String {
        let what = format_directive_display(&self.ref_name, self.label.as_deref());
        format!(
            "{what} ({}) contains {} broad CIDR entry/entries (shorter than /8 for IPv4 or /16 for IPv6; first on line {})",
            self.path, self.count, self.first_line
        )
    }
}

/// Typed failure emitted while validating, opening, reading, or parsing list files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyListLoadError {
    /// Error code (`"E317"`, `"E318"`, `"E319"`, `"E320"`, `"E321"`, or `"E322"`).
    pub code: &'static str,
    /// Unique zero-based configuration reference (`server.deny_list_exempt`,
    /// `server.rate_limit_exempt`, `server.deny_lists[i]`, `sites[N].deny_lists[i]`, or
    /// `sites[N].allow_lists[i]`).
    pub ref_name: String,
    /// Configured label (`None` for exempt).
    pub label: Option<String>,
    /// Configured path string.
    pub path: String,
    /// 1-based line number, present only for `E318` and the `E319` entry cap (A14 item 10).
    pub line: Option<usize>,
    /// Neutral diagnostic reason (never quotes file content).
    pub reason: String,
}

impl DenyListLoadError {
    /// Formats the daemon reload status / `CoreError` string per A14 item 10:
    /// `E3xx <ref> [line <n>:] <path>: <reason>`.
    #[must_use]
    pub fn format_reload_status(&self) -> String {
        match self.line {
            Some(line) => format!(
                "{} {} line {}: {}: {}",
                self.code, self.ref_name, line, self.path, self.reason
            ),
            None => format!(
                "{} {} {}: {}",
                self.code, self.ref_name, self.path, self.reason
            ),
        }
    }

    /// Formats the `check --fs` diagnostic message naming directive/label, path, optional
    /// line, and reason without quoting file content (§6.3).
    #[must_use]
    pub fn format_check_message(&self) -> String {
        let what = format_directive_display(&self.ref_name, self.label.as_deref());
        match self.line {
            Some(line) => format!("{what} ({}) line {line}: {}", self.path, self.reason),
            None => format!("{what} ({}): {}", self.path, self.reason),
        }
    }
}

impl std::fmt::Display for DenyListLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format_reload_status())
    }
}

impl std::error::Error for DenyListLoadError {}

/// Compiled, immutable IP/CIDR range set for one distinct deny-list or exempt file.
///
/// Stores sorted, merged, non-overlapping inclusive intervals for IPv4 (`(u32, u32)`) and IPv6
/// (`(u128, u128)`), evaluated via binary search after [`IpAddr::to_canonical`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompiledDenyList {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    raw_entries: usize,
    /// 1-based line number of entry `4,097` when this file holds more than `4,096` raw entries,
    /// retained so role-capped references reusing this compiled set by file identity report the
    /// exact overflowing line on `E319`.
    role_cap_overflow_line: Option<usize>,
}

/// Low-level parse failure returned by [`CompiledDenyList::parse_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyListParseError {
    /// Encoding, BOM, or entry syntax error (`E318`).
    Syntax {
        /// 1-based line number where the first error occurred.
        line: usize,
        /// Neutral reason (never quotes file content).
        reason: &'static str,
    },
    /// Entry-count budget exceeded (`E319`).
    EntryBudget {
        /// 1-based line number of the first entry exceeding the cap.
        line: usize,
        /// Neutral reason naming the cap.
        reason: String,
    },
}

/// Short-prefix summary returned by [`CompiledDenyList::parse_bytes`]: `(first_line, count)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortPrefixSummary {
    /// 1-based line number of the first canonical prefix `< /8` (IPv4) or `< /16` (IPv6).
    pub first_line: usize,
    /// Total count of such entries in the file.
    pub count: usize,
}

impl CompiledDenyList {
    /// Returns `true` when the list contains zero IPv4 and zero IPv6 entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of valid entry lines parsed from the source file before range merging.
    #[must_use]
    pub const fn raw_entries(&self) -> usize {
        self.raw_entries
    }

    /// Number of merged IPv4 ranges.
    #[must_use]
    pub const fn v4_range_count(&self) -> usize {
        self.v4.len()
    }

    /// Number of merged IPv6 ranges.
    #[must_use]
    pub const fn v6_range_count(&self) -> usize {
        self.v6.len()
    }

    /// Returns `true` if `ip` (after [`IpAddr::to_canonical`]) matches any range in this list.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => contains_u32(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains_u128(&self.v6, u128::from(v6)),
        }
    }

    /// Parses raw bytes according to §2 and A11, enforcing `is_exempt` (4,096-entry cap) and
    /// `total_entry_cap` given `prior_entries` already loaded in this activation.
    ///
    /// # Errors
    /// Returns [`DenyListParseError::Syntax`] (`E318`) or [`DenyListParseError::EntryBudget`]
    /// (`E319`) for the first violation in line order.
    pub fn parse_bytes(
        raw: &[u8],
        is_exempt: bool,
        prior_entries: usize,
        total_entry_cap: usize,
    ) -> Result<(Self, Option<ShortPrefixSummary>), DenyListParseError> {
        let role_cap = is_exempt.then_some(("exempt list", MAX_DENY_LIST_EXEMPT_ENTRIES));
        Self::parse_bytes_with_role_cap(raw, role_cap, prior_entries, total_entry_cap)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_bytes_with_role_cap(
        raw: &[u8],
        role_cap: Option<(&str, usize)>,
        prior_entries: usize,
        total_entry_cap: usize,
    ) -> Result<(Self, Option<ShortPrefixSummary>), DenyListParseError> {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        let mut file_entries: usize = 0;
        let mut total_entries: usize = prior_entries;
        let mut first_short_line: Option<usize> = None;
        let mut short_count: usize = 0;
        let mut role_cap_overflow_line: Option<usize> = None;

        for (idx, segment) in raw.split_inclusive(|&b| b == b'\n').enumerate() {
            let line_no = idx.saturating_add(1);
            let (raw_line, ended_with_lf) = match segment.strip_suffix(b"\n") {
                Some(line) => (line, true),
                None => (segment, false),
            };
            if line_no == 1 && raw_line.starts_with(b"\xEF\xBB\xBF") {
                return Err(DenyListParseError::Syntax {
                    line: 1,
                    reason: "leading UTF-8 BOM is not allowed",
                });
            }
            let Ok(text) = std::str::from_utf8(raw_line) else {
                return Err(DenyListParseError::Syntax {
                    line: line_no,
                    reason: "invalid UTF-8 byte sequence",
                });
            };
            // Strip a single `\r` only when it immediately precedes `\n` (§2/A11).
            let without_cr = if ended_with_lf {
                text.strip_suffix('\r').unwrap_or(text)
            } else {
                text
            };
            let trimmed = trim_spaces_and_tabs(without_cr);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let entry = strip_inline_comment(trimmed);
            let cidr = IpCidr::parse(entry).map_err(|err| {
                let reason = match err {
                    UnitParseError::InvalidIpCidr { reason, .. } => reason,
                    _ => "invalid IP or CIDR entry",
                };
                DenyListParseError::Syntax {
                    line: line_no,
                    reason,
                }
            })?;

            file_entries = file_entries.saturating_add(1);
            total_entries = total_entries.saturating_add(1);
            if file_entries == MAX_DENY_LIST_EXEMPT_ENTRIES.saturating_add(1) {
                role_cap_overflow_line = Some(line_no);
            }
            if let Some((role_label, max_entries)) = role_cap
                && file_entries > max_entries
            {
                return Err(DenyListParseError::EntryBudget {
                    line: line_no,
                    reason: format!("{role_label} exceeds maximum of {max_entries} entries"),
                });
            }
            if total_entries > total_entry_cap {
                return Err(DenyListParseError::EntryBudget {
                    line: line_no,
                    reason: format!(
                        "aggregate deny-list entries exceed maximum of {total_entry_cap}"
                    ),
                });
            }

            let prefix = cidr.prefix_len();
            match cidr.network() {
                IpAddr::V4(net) => {
                    if prefix < 8 {
                        if first_short_line.is_none() {
                            first_short_line = Some(line_no);
                        }
                        short_count = short_count.saturating_add(1);
                    }
                    let start = u32::from(net);
                    let end = if prefix == 0 {
                        u32::MAX
                    } else if prefix == 32 {
                        start
                    } else {
                        start | (u32::MAX >> prefix)
                    };
                    v4.push((start, end));
                }
                IpAddr::V6(net) => {
                    if prefix < 16 {
                        if first_short_line.is_none() {
                            first_short_line = Some(line_no);
                        }
                        short_count = short_count.saturating_add(1);
                    }
                    let start = u128::from(net);
                    let end = if prefix == 0 {
                        u128::MAX
                    } else if prefix == 128 {
                        start
                    } else {
                        start | (u128::MAX >> prefix)
                    };
                    v6.push((start, end));
                }
            }
        }

        merge_ranges_u32(&mut v4);
        merge_ranges_u128(&mut v6);

        let short_summary = first_short_line.map(|first_line| ShortPrefixSummary {
            first_line,
            count: short_count,
        });
        Ok((
            Self {
                v4,
                v6,
                raw_entries: file_entries,
                role_cap_overflow_line,
            },
            short_summary,
        ))
    }
}

fn trim_spaces_and_tabs(s: &str) -> &str {
    s.trim_matches([' ', '\t'])
}

fn strip_inline_comment(trimmed: &str) -> &str {
    let bytes = trimmed.as_bytes();
    for i in 1..bytes.len() {
        if bytes.get(i) == Some(&b'#') && matches!(bytes.get(i - 1), Some(b' ' | b'\t')) {
            return trimmed
                .get(..i)
                .unwrap_or(trimmed)
                .trim_end_matches([' ', '\t']);
        }
    }
    trimmed
}

fn merge_ranges_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        ranges.shrink_to_fit();
        return;
    }
    ranges.sort_unstable();
    let mut write = 0_usize;
    for read in 1..ranges.len() {
        let Some(&(_, cur_end)) = ranges.get(write) else {
            break;
        };
        let Some(&(next_start, next_end)) = ranges.get(read) else {
            break;
        };
        if next_start <= cur_end.saturating_add(1) {
            if next_end > cur_end
                && let Some(slot) = ranges.get_mut(write)
            {
                slot.1 = next_end;
            }
        } else {
            write = write.saturating_add(1);
            if let Some(slot) = ranges.get_mut(write) {
                *slot = (next_start, next_end);
            }
        }
    }
    ranges.truncate(write.saturating_add(1));
    ranges.shrink_to_fit();
}

fn merge_ranges_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        ranges.shrink_to_fit();
        return;
    }
    ranges.sort_unstable();
    let mut write = 0_usize;
    for read in 1..ranges.len() {
        let Some(&(_, cur_end)) = ranges.get(write) else {
            break;
        };
        let Some(&(next_start, next_end)) = ranges.get(read) else {
            break;
        };
        if next_start <= cur_end.saturating_add(1) {
            if next_end > cur_end
                && let Some(slot) = ranges.get_mut(write)
            {
                slot.1 = next_end;
            }
        } else {
            write = write.saturating_add(1);
            if let Some(slot) = ranges.get_mut(write) {
                *slot = (next_start, next_end);
            }
        }
    }
    ranges.truncate(write.saturating_add(1));
    ranges.shrink_to_fit();
}

fn contains_u32(ranges: &[(u32, u32)], addr: u32) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && ranges.get(idx - 1).is_some_and(|&(_, end)| addr <= end)
}

fn contains_u128(ranges: &[(u128, u128)], addr: u128) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && ranges.get(idx - 1).is_some_and(|&(_, end)| addr <= end)
}

/// One compiled, labeled deny list attached to the server or a site.
#[derive(Debug, Clone)]
pub struct CompiledNamedDenyList {
    /// Configured list label (`<label>`).
    pub label: Arc<str>,
    /// Preformatted access-log `deny` field value (`deny-list:<label>`).
    pub deny_value: Arc<str>,
    /// Shared compiled range set.
    pub set: Arc<CompiledDenyList>,
}

/// All compiled IP/CIDR list sets for one configuration activation.
#[derive(Debug, Default)]
pub struct CompiledDenyLists {
    /// Optional server-wide deny-list exempt set (`server.deny_list_exempt`).
    pub exempt: Option<Arc<CompiledDenyList>>,
    /// Optional server-wide rate-limit exempt set (`server.rate_limit_exempt`).
    pub rate_limit_exempt: Option<Arc<CompiledDenyList>>,
    /// Server-wide deny lists in configuration order.
    pub server: Vec<CompiledNamedDenyList>,
    /// Per-site deny lists indexed by site index (`sites[site_idx]`), in configuration order.
    pub sites: Vec<Vec<CompiledNamedDenyList>>,
    /// Per-site allow lists indexed by site index (`sites[site_idx]`), in configuration order.
    pub site_allow_lists: Vec<Vec<CompiledNamedDenyList>>,
}

/// Full outcome of loading all configured list and exempt files for an activation or `check --fs`.
#[derive(Debug)]
pub struct DenyListLoadOutcome {
    /// All configured deny-list and `deny-list-exempt` references in §6.3 order; unread or failed
    /// references have `entries: None`.
    pub report: Vec<DenyListRefReport>,
    /// All configured per-site `allow-list` references in site and declaration order; unread or
    /// failed references have `entries: None`.
    pub allow_list_report: Vec<AllowListRefReport>,
    /// Configured `server.rate-limit-exempt` reference, if any; `entries: None` when unread or
    /// failed.
    pub rate_limit_exempt_report: Option<RateLimitExemptRefReport>,
    /// `W036` short-prefix warnings for distinct files completely read before any failure.
    pub short_prefix_warnings: Vec<DenyListShortPrefixWarning>,
    /// `Ok(compiled)` when every configured file succeeded, or `Err(first_error)` on the first
    /// error encountered.
    pub result: Result<CompiledDenyLists, DenyListLoadError>,
}

impl DenyListLoadOutcome {
    /// Collects all configured deny-list, allow-list, and `rate-limit-exempt` references in a
    /// single pass with `entries: None` (used by `miraserve check --format json` without `--fs`).
    #[must_use]
    pub fn refs_without_fs(
        config: &Config,
    ) -> (
        Vec<DenyListRefReport>,
        Vec<AllowListRefReport>,
        Option<RateLimitExemptRefReport>,
    ) {
        let (_, deny_lists, allow_lists, rate_limit_exempt) = collect_refs(config);
        (deny_lists, allow_lists, rate_limit_exempt)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefRole {
    DenyListExempt,
    RateLimitExempt,
    ServerDeny,
    SiteDeny,
    SiteAllow,
}

impl RefRole {
    const fn role_entry_cap(self) -> Option<(&'static str, usize)> {
        match self {
            Self::DenyListExempt | Self::RateLimitExempt => {
                Some(("exempt list", MAX_DENY_LIST_EXEMPT_ENTRIES))
            }
            Self::SiteAllow => Some(("allow list", MAX_ALLOW_LIST_ENTRIES)),
            Self::ServerDeny | Self::SiteDeny => None,
        }
    }

    const fn requires_non_empty(self) -> bool {
        matches!(self, Self::SiteAllow)
    }
}

enum ReportSlot {
    DenyList(usize),
    AllowList(usize),
    RateLimitExempt,
}

struct RefItem {
    ref_name: String,
    role: RefRole,
    site_index: Option<usize>,
    label: Option<String>,
    path: String,
    report_slot: ReportSlot,
}

#[allow(clippy::too_many_lines)]
fn collect_refs(
    config: &Config,
) -> (
    Vec<RefItem>,
    Vec<DenyListRefReport>,
    Vec<AllowListRefReport>,
    Option<RateLimitExemptRefReport>,
) {
    let mut refs = Vec::new();
    let mut deny_report = Vec::new();
    let mut allow_report = Vec::new();
    let mut rate_limit_exempt_report = None;

    if let Some(exempt) = &config.server.deny_list_exempt {
        let slot = deny_report.len();
        deny_report.push(DenyListRefReport {
            ref_name: "server.deny_list_exempt".to_owned(),
            scope: DenyListScope::Exempt,
            site_index: None,
            site: None,
            label: None,
            path: exempt.clone(),
            entries: None,
        });
        refs.push(RefItem {
            ref_name: "server.deny_list_exempt".to_owned(),
            role: RefRole::DenyListExempt,
            site_index: None,
            label: None,
            path: exempt.clone(),
            report_slot: ReportSlot::DenyList(slot),
        });
    }
    if let Some(rl_exempt) = &config.server.rate_limit_exempt {
        rate_limit_exempt_report = Some(RateLimitExemptRefReport {
            ref_name: "server.rate_limit_exempt".to_owned(),
            path: rl_exempt.clone(),
            entries: None,
        });
        refs.push(RefItem {
            ref_name: "server.rate_limit_exempt".to_owned(),
            role: RefRole::RateLimitExempt,
            site_index: None,
            label: None,
            path: rl_exempt.clone(),
            report_slot: ReportSlot::RateLimitExempt,
        });
    }
    for (idx, dl) in config.server.deny_lists.iter().enumerate() {
        let ref_name = format!("server.deny_lists[{idx}]");
        let slot = deny_report.len();
        deny_report.push(DenyListRefReport {
            ref_name: ref_name.clone(),
            scope: DenyListScope::Server,
            site_index: None,
            site: None,
            label: Some(dl.label.clone()),
            path: dl.path.clone(),
            entries: None,
        });
        refs.push(RefItem {
            ref_name,
            role: RefRole::ServerDeny,
            site_index: None,
            label: Some(dl.label.clone()),
            path: dl.path.clone(),
            report_slot: ReportSlot::DenyList(slot),
        });
    }
    for (site_idx, site) in config.sites.iter().enumerate() {
        let primary_host = site.hosts.first().cloned();
        for (idx, dl) in site.deny_lists.iter().enumerate() {
            let ref_name = format!("sites[{site_idx}].deny_lists[{idx}]");
            let slot = deny_report.len();
            deny_report.push(DenyListRefReport {
                ref_name: ref_name.clone(),
                scope: DenyListScope::Site,
                site_index: Some(site_idx),
                site: primary_host.clone(),
                label: Some(dl.label.clone()),
                path: dl.path.clone(),
                entries: None,
            });
            refs.push(RefItem {
                ref_name,
                role: RefRole::SiteDeny,
                site_index: Some(site_idx),
                label: Some(dl.label.clone()),
                path: dl.path.clone(),
                report_slot: ReportSlot::DenyList(slot),
            });
        }
        for (idx, al) in site.allow_lists.iter().enumerate() {
            let ref_name = format!("sites[{site_idx}].allow_lists[{idx}]");
            let slot = allow_report.len();
            allow_report.push(AllowListRefReport {
                ref_name: ref_name.clone(),
                site_index: site_idx,
                site: primary_host.clone(),
                label: al.label.clone(),
                path: al.path.clone(),
                entries: None,
            });
            refs.push(RefItem {
                ref_name,
                role: RefRole::SiteAllow,
                site_index: Some(site_idx),
                label: Some(al.label.clone()),
                path: al.path.clone(),
                report_slot: ReportSlot::AllowList(slot),
            });
        }
    }
    (refs, deny_report, allow_report, rate_limit_exempt_report)
}

/// Lists every configured deny-list reference in §6.3 order with `entries: None` (used by
/// `miraserve check --format json` without `--fs`).
#[must_use]
pub fn deny_list_refs_without_fs(config: &Config) -> Vec<DenyListRefReport> {
    collect_refs(config).1
}

/// Lists every configured per-site allow-list reference in site/declaration order with
/// `entries: None` (used by `miraserve check --format json` without `--fs`).
#[must_use]
pub fn allow_list_refs_without_fs(config: &Config) -> Vec<AllowListRefReport> {
    collect_refs(config).2
}

/// Returns the configured `server.rate-limit-exempt` reference with `entries: None`, if set
/// (used by `miraserve check --format json` without `--fs`).
#[must_use]
pub fn rate_limit_exempt_ref_without_fs(config: &Config) -> Option<RateLimitExemptRefReport> {
    collect_refs(config).3
}

/// Loads and compiles all deny lists declared in `config` (including references on quarantined
/// sites) without an external Landlock parent-grant check.
#[must_use]
pub fn load_deny_lists(config: &Config) -> DenyListLoadOutcome {
    load_deny_lists_with_limits(
        config,
        None,
        MAX_DENY_LIST_DISTINCT_FILES,
        MAX_DENY_LIST_FILE_BYTES,
        MAX_DENY_LIST_AGGREGATE_BYTES,
        MAX_DENY_LIST_TOTAL_ENTRIES,
    )
}

/// Callback type used to validate a deny-list file's Landlock parent-directory grant (`E320`).
pub type ParentGrantCheck<'a> = &'a dyn Fn(&Path) -> Result<(), String>;

/// Loads and compiles all deny lists declared in `config`, running `check_parent_grant` first on
/// every distinct path key when supplied (Precedence 1: `E320` on Linux with Landlock enabled).
#[must_use]
pub fn load_deny_lists_with_grant_check(
    config: &Config,
    check_parent_grant: Option<ParentGrantCheck<'_>>,
) -> DenyListLoadOutcome {
    load_deny_lists_with_limits(
        config,
        check_parent_grant,
        MAX_DENY_LIST_DISTINCT_FILES,
        MAX_DENY_LIST_FILE_BYTES,
        MAX_DENY_LIST_AGGREGATE_BYTES,
        MAX_DENY_LIST_TOTAL_ENTRIES,
    )
}

/// Same as [`load_deny_lists_with_grant_check`] with explicit budget caps (used by tests to
/// verify file-count, file-size, aggregate-byte, and entry caps deterministically without writing
/// multi-hundred-megabyte fixtures).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn load_deny_lists_with_limits(
    config: &Config,
    check_parent_grant: Option<ParentGrantCheck<'_>>,
    max_distinct_files: usize,
    max_file_bytes: u64,
    max_aggregate_bytes: u64,
    max_total_entries: usize,
) -> DenyListLoadOutcome {
    let (refs, mut report, mut allow_list_report, mut rate_limit_exempt_report) =
        collect_refs(config);
    let ref_keys: Vec<String> = refs
        .iter()
        .map(|item| deny_list_path_key(&item.path))
        .collect();
    let mut short_prefix_warnings: Vec<DenyListShortPrefixWarning> = Vec::new();

    // A1: distinct path keys <= 4,096 across all list and exempt roles, counted BEFORE any open
    // (E319).
    {
        let mut distinct_keys: HashSet<&str> = HashSet::new();
        for (item, key) in refs.iter().zip(ref_keys.iter()) {
            if distinct_keys.insert(key.as_str()) && distinct_keys.len() > max_distinct_files {
                return DenyListLoadOutcome {
                    report,
                    allow_list_report,
                    rate_limit_exempt_report,
                    short_prefix_warnings,
                    result: Err(DenyListLoadError {
                        code: "E319",
                        ref_name: item.ref_name.clone(),
                        label: item.label.clone(),
                        path: item.path.clone(),
                        line: None,
                        reason: format!(
                            "distinct deny-list files exceed maximum of {max_distinct_files}"
                        ),
                    }),
                };
            }
        }
    }

    let mut compiled = CompiledDenyLists {
        exempt: None,
        rate_limit_exempt: None,
        server: Vec::with_capacity(config.server.deny_lists.len()),
        sites: vec![Vec::new(); config.sites.len()],
        site_allow_lists: vec![Vec::new(); config.sites.len()],
    };
    let mut remaining_aggregate_bytes = max_aggregate_bytes;
    let mut total_entries: usize = 0;
    let mut by_key: HashMap<String, Arc<CompiledDenyList>> = HashMap::new();
    let mut by_dev_ino: HashMap<(u64, u64), Arc<CompiledDenyList>> = HashMap::new();

    // Check per-role entry cap (4,096 for allow lists and exempt files -> E319) and non-empty
    // allow-list rule (zero raw entries -> E322) even when reusing a compiled set by path or file
    // identity.
    let check_role_limits = |item: &RefItem, set: &CompiledDenyList| -> Option<DenyListLoadError> {
        if let Some((role_label, max_entries)) = item.role.role_entry_cap()
            && set.raw_entries() > max_entries
        {
            return Some(DenyListLoadError {
                code: "E319",
                ref_name: item.ref_name.clone(),
                label: item.label.clone(),
                path: item.path.clone(),
                line: set.role_cap_overflow_line,
                reason: format!("{role_label} exceeds maximum of {max_entries} entries"),
            });
        }
        if item.role.requires_non_empty() && set.raw_entries() == 0 {
            return Some(DenyListLoadError {
                code: "E322",
                ref_name: item.ref_name.clone(),
                label: item.label.clone(),
                path: item.path.clone(),
                line: None,
                reason: "allow list contains no entries".to_owned(),
            });
        }
        None
    };

    // §6.3/A10: on a failed load, populate counts for every other reference whose path key
    // completed before the error (including later references to that same completed path key),
    // leaving the failing reference itself at `entries: None`.
    let finish_error = |mut report: Vec<DenyListRefReport>,
                        mut allow_list_report: Vec<AllowListRefReport>,
                        mut rate_limit_exempt_report: Option<RateLimitExemptRefReport>,
                        short_prefix_warnings: Vec<DenyListShortPrefixWarning>,
                        by_key: &HashMap<String, Arc<CompiledDenyList>>,
                        failed_ref_idx: usize,
                        err: DenyListLoadError|
     -> DenyListLoadOutcome {
        for (idx, (item, key)) in refs.iter().zip(ref_keys.iter()).enumerate() {
            if idx == failed_ref_idx {
                continue;
            }
            let Some(set) = by_key.get(key) else {
                continue;
            };
            match item.report_slot {
                ReportSlot::DenyList(slot) => {
                    if let Some(entry) = report.get_mut(slot)
                        && entry.entries.is_none()
                    {
                        entry.entries = Some(set.raw_entries());
                    }
                }
                ReportSlot::AllowList(slot) => {
                    if let Some(entry) = allow_list_report.get_mut(slot)
                        && entry.entries.is_none()
                    {
                        entry.entries = Some(set.raw_entries());
                    }
                }
                ReportSlot::RateLimitExempt => {
                    if let Some(entry) = rate_limit_exempt_report.as_mut()
                        && entry.entries.is_none()
                    {
                        entry.entries = Some(set.raw_entries());
                    }
                }
            }
        }
        DenyListLoadOutcome {
            report,
            allow_list_report,
            rate_limit_exempt_report,
            short_prefix_warnings,
            result: Err(err),
        }
    };

    for (ref_idx, item) in refs.iter().enumerate() {
        let key = ref_keys
            .get(ref_idx)
            .cloned()
            .unwrap_or_else(|| deny_list_path_key(&item.path));
        let set = if let Some(existing) = by_key.get(&key) {
            if let Some(err) = check_role_limits(item, existing) {
                return finish_error(
                    report,
                    allow_list_report,
                    rate_limit_exempt_report,
                    short_prefix_warnings,
                    &by_key,
                    ref_idx,
                    err,
                );
            }
            Arc::clone(existing)
        } else {
            let path = Path::new(&item.path);

            // Precedence 1: E320 parent grant (Linux with Landlock enabled only).
            if let Some(check_grant) = check_parent_grant
                && let Err(reason) = check_grant(path)
            {
                return finish_error(
                    report,
                    allow_list_report,
                    rate_limit_exempt_report,
                    short_prefix_warnings,
                    &by_key,
                    ref_idx,
                    DenyListLoadError {
                        code: "E320",
                        ref_name: item.ref_name.clone(),
                        label: item.label.clone(),
                        path: item.path.clone(),
                        line: None,
                        reason,
                    },
                );
            }

            // Precedence 2 (E321 trust) and 3 (E317 open/symlink/type).
            let opened = match open_trusted_regular_file_no_follow(path) {
                Ok(opened) => opened,
                Err(TrustedFileOpenError::Untrusted(reason)) => {
                    return finish_error(
                        report,
                        allow_list_report,
                        rate_limit_exempt_report,
                        short_prefix_warnings,
                        &by_key,
                        ref_idx,
                        DenyListLoadError {
                            code: "E321",
                            ref_name: item.ref_name.clone(),
                            label: item.label.clone(),
                            path: item.path.clone(),
                            line: None,
                            reason,
                        },
                    );
                }
                Err(TrustedFileOpenError::Io(reason)) => {
                    return finish_error(
                        report,
                        allow_list_report,
                        rate_limit_exempt_report,
                        short_prefix_warnings,
                        &by_key,
                        ref_idx,
                        DenyListLoadError {
                            code: "E317",
                            ref_name: item.ref_name.clone(),
                            label: item.label.clone(),
                            path: item.path.clone(),
                            line: None,
                            reason,
                        },
                    );
                }
                Err(
                    TrustedFileOpenError::FileTooLarge(reason)
                    | TrustedFileOpenError::AggregateBudgetExceeded(reason),
                ) => {
                    return finish_error(
                        report,
                        allow_list_report,
                        rate_limit_exempt_report,
                        short_prefix_warnings,
                        &by_key,
                        ref_idx,
                        DenyListLoadError {
                            code: "E319",
                            ref_name: item.ref_name.clone(),
                            label: item.label.clone(),
                            path: item.path.clone(),
                            line: None,
                            reason,
                        },
                    );
                }
            };

            // A1 sharing rule: keys whose opened handles have the same verified (dev, ino) in
            // this activation share one compiled set without reading a second time, while still
            // enforcing this reference's role limits (4,096 entry cap and allow-list E322).
            let dev_ino = opened.dev_ino();
            if let Some(id) = dev_ino
                && let Some(shared) = by_dev_ino.get(&id)
            {
                if let Some(err) = check_role_limits(item, shared) {
                    return finish_error(
                        report,
                        allow_list_report,
                        rate_limit_exempt_report,
                        short_prefix_warnings,
                        &by_key,
                        ref_idx,
                        err,
                    );
                }
                let shared = Arc::clone(shared);
                by_key.insert(key, Arc::clone(&shared));
                shared
            } else {
                // Precedence 3/4: bounded read + second fstat check.
                let raw = match opened.read_bounded(max_file_bytes, remaining_aggregate_bytes) {
                    Ok(buf) => buf,
                    Err(TrustedFileOpenError::Io(reason)) => {
                        return finish_error(
                            report,
                            allow_list_report,
                            rate_limit_exempt_report,
                            short_prefix_warnings,
                            &by_key,
                            ref_idx,
                            DenyListLoadError {
                                code: "E317",
                                ref_name: item.ref_name.clone(),
                                label: item.label.clone(),
                                path: item.path.clone(),
                                line: None,
                                reason,
                            },
                        );
                    }
                    Err(TrustedFileOpenError::Untrusted(reason)) => {
                        return finish_error(
                            report,
                            allow_list_report,
                            rate_limit_exempt_report,
                            short_prefix_warnings,
                            &by_key,
                            ref_idx,
                            DenyListLoadError {
                                code: "E321",
                                ref_name: item.ref_name.clone(),
                                label: item.label.clone(),
                                path: item.path.clone(),
                                line: None,
                                reason,
                            },
                        );
                    }
                    Err(
                        TrustedFileOpenError::FileTooLarge(reason)
                        | TrustedFileOpenError::AggregateBudgetExceeded(reason),
                    ) => {
                        return finish_error(
                            report,
                            allow_list_report,
                            rate_limit_exempt_report,
                            short_prefix_warnings,
                            &by_key,
                            ref_idx,
                            DenyListLoadError {
                                code: "E319",
                                ref_name: item.ref_name.clone(),
                                label: item.label.clone(),
                                path: item.path.clone(),
                                line: None,
                                reason,
                            },
                        );
                    }
                };
                remaining_aggregate_bytes =
                    remaining_aggregate_bytes.saturating_sub(raw.len() as u64);

                // Precedence 5 (E318 syntax/UTF-8) and 6 (E319 role/aggregate entry cap).
                let parsed = CompiledDenyList::parse_bytes_with_role_cap(
                    &raw,
                    item.role.role_entry_cap(),
                    total_entries,
                    max_total_entries,
                );
                drop(raw);
                let (list, short_summary) = match parsed {
                    Ok(ok) => ok,
                    Err(DenyListParseError::Syntax { line, reason }) => {
                        return finish_error(
                            report,
                            allow_list_report,
                            rate_limit_exempt_report,
                            short_prefix_warnings,
                            &by_key,
                            ref_idx,
                            DenyListLoadError {
                                code: "E318",
                                ref_name: item.ref_name.clone(),
                                label: item.label.clone(),
                                path: item.path.clone(),
                                line: Some(line),
                                reason: reason.to_owned(),
                            },
                        );
                    }
                    Err(DenyListParseError::EntryBudget { line, reason }) => {
                        return finish_error(
                            report,
                            allow_list_report,
                            rate_limit_exempt_report,
                            short_prefix_warnings,
                            &by_key,
                            ref_idx,
                            DenyListLoadError {
                                code: "E319",
                                ref_name: item.ref_name.clone(),
                                label: item.label.clone(),
                                path: item.path.clone(),
                                line: Some(line),
                                reason,
                            },
                        );
                    }
                };
                // Precedence 7: after ordinary validation, zero raw entries in an allow-list
                // reference gives E322.
                if let Some(err) = check_role_limits(item, &list) {
                    return finish_error(
                        report,
                        allow_list_report,
                        rate_limit_exempt_report,
                        short_prefix_warnings,
                        &by_key,
                        ref_idx,
                        err,
                    );
                }
                total_entries = total_entries.saturating_add(list.raw_entries());
                if let Some(summary) = short_summary {
                    short_prefix_warnings.push(DenyListShortPrefixWarning {
                        ref_name: item.ref_name.clone(),
                        label: item.label.clone(),
                        path: item.path.clone(),
                        first_line: summary.first_line,
                        count: summary.count,
                    });
                }
                let arc = Arc::new(list);
                by_key.insert(key, Arc::clone(&arc));
                if let Some(id) = dev_ino {
                    by_dev_ino.insert(id, Arc::clone(&arc));
                }
                arc
            }
        };

        match item.report_slot {
            ReportSlot::DenyList(slot) => {
                if let Some(entry) = report.get_mut(slot) {
                    entry.entries = Some(set.raw_entries());
                }
            }
            ReportSlot::AllowList(slot) => {
                if let Some(entry) = allow_list_report.get_mut(slot) {
                    entry.entries = Some(set.raw_entries());
                }
            }
            ReportSlot::RateLimitExempt => {
                if let Some(entry) = rate_limit_exempt_report.as_mut() {
                    entry.entries = Some(set.raw_entries());
                }
            }
        }
        match item.role {
            RefRole::DenyListExempt => compiled.exempt = Some(set),
            RefRole::RateLimitExempt => compiled.rate_limit_exempt = Some(set),
            RefRole::ServerDeny => {
                let label = item.label.as_deref().unwrap_or("");
                compiled.server.push(CompiledNamedDenyList {
                    label: Arc::from(label),
                    deny_value: Arc::from(format!("deny-list:{label}")),
                    set,
                });
            }
            RefRole::SiteDeny => {
                if let Some(site_idx) = item.site_index
                    && let Some(site_lists) = compiled.sites.get_mut(site_idx)
                {
                    let label = item.label.as_deref().unwrap_or("");
                    site_lists.push(CompiledNamedDenyList {
                        label: Arc::from(label),
                        deny_value: Arc::from(format!("deny-list:{label}")),
                        set,
                    });
                }
            }
            RefRole::SiteAllow => {
                if let Some(site_idx) = item.site_index
                    && let Some(site_lists) = compiled.site_allow_lists.get_mut(site_idx)
                {
                    let label = item.label.as_deref().unwrap_or("");
                    site_lists.push(CompiledNamedDenyList {
                        label: Arc::from(label),
                        deny_value: Arc::from(format!("allow-list:{label}")),
                        set,
                    });
                }
            }
        }
    }

    DenyListLoadOutcome {
        report,
        allow_list_report,
        rate_limit_exempt_report,
        short_prefix_warnings,
        result: Ok(compiled),
    }
}
