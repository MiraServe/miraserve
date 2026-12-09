//! Raw-byte single-virtual-host pre-check for OpenLiteSpeed imports.
//!
//! Runs over the raw bytes of the main input and every expanded `configFile`
//! file as each file is read, with no exemptions for heredocs, comments, or
//! quotes.

/// Cumulative raw-line pre-check state shared across all files read during one
/// OpenLiteSpeed import.
#[derive(Debug, Default)]
pub(crate) struct OlsRawPrecheck {
    virtualhosts: usize,
    vhdomains: usize,
    vhaliases: usize,
    docroots: usize,
    vhroots: usize,
}

/// ASCII horizontal whitespace and carriage return allowed in OpenLiteSpeed
/// lines (` `, `\t`, `\r`).
const fn is_ols_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r')
}

/// Returns true for any Unicode whitespace character other than ASCII space,
/// `\t`, `\r`, and `\n`.
fn is_disallowed_whitespace(ch: char) -> bool {
    ch.is_whitespace() && !matches!(ch, ' ' | '\t' | '\r' | '\n')
}

fn trim_end_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, init)) = bytes.split_last() {
        if is_ols_ws(last) {
            bytes = init;
        } else {
            break;
        }
    }
    bytes
}

fn trim_start_ws_and_braces(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, tail)) = bytes.split_first() {
        if is_ols_ws(first) || first == b'{' || first == b'}' {
            bytes = tail;
        } else {
            break;
        }
    }
    bytes
}

fn starts_with_ignore_ascii_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn contains_heredoc_marker(bytes: &[u8]) -> bool {
    bytes.windows(3).any(|window| window == b"<<<")
}

fn map_refusal_message() -> String {
    "OpenLiteSpeed import supports one virtual host without listener maps; use a self-contained vhconf.conf or a single-host configuration that supplies vhRoot and set host names with `vhDomain` / `vhAliases`, or add them after import (found: listener map directive)".to_owned()
}

fn refusal_message(reason: &str) -> String {
    format!(
        "OpenLiteSpeed import supports one virtual host without listener maps; use a self-contained vhconf.conf or a single-host configuration that supplies vhRoot (found: {reason})"
    )
}

/// Checks raw bytes for a NUL byte before UTF-8 decoding.
///
/// # Errors
/// Returns a refusal message if `raw` contains any NUL byte.
pub(crate) fn check_nul_bytes(raw: &[u8]) -> Result<(), String> {
    if raw.contains(&0) {
        return Err(refusal_message("NUL byte"));
    }
    Ok(())
}

/// Returns the refusal message used when a referenced `configFile` cannot be
/// read within the confined config tree.
pub(crate) fn unreadable_config_file_refusal() -> String {
    refusal_message("unreadable configFile")
}

/// Returns the refusal message used when a referenced `configFile` is not valid
/// UTF-8.
pub(crate) fn invalid_utf8_config_file_refusal() -> String {
    refusal_message("configFile is not valid UTF-8")
}

impl OlsRawPrecheck {
    /// Checks raw bytes for one OpenLiteSpeed config file, accumulating counts
    /// across all files read during the import.
    ///
    /// # Errors
    /// Returns a neutral refusal message naming the first rule that matched.
    pub(crate) fn check_bytes(&mut self, raw: &[u8]) -> Result<(), String> {
        check_nul_bytes(raw)?;

        let Ok(text) = std::str::from_utf8(raw) else {
            return Err(refusal_message("invalid UTF-8"));
        };

        for raw_line in text.split('\n') {
            if raw_line.chars().any(is_disallowed_whitespace) {
                return Err(refusal_message("unsupported Unicode whitespace"));
            }

            let trimmed_end = trim_end_ws(raw_line.as_bytes());
            if trimmed_end.last() == Some(&b'\\') {
                return Err(refusal_message("line continuation"));
            }

            let rest = trim_start_ws_and_braces(trimmed_end);
            if rest.is_empty() {
                continue;
            }

            if starts_with_ignore_ascii_case(rest, b"map") {
                return Err(map_refusal_message());
            }
            if starts_with_ignore_ascii_case(rest, b"vhtemplate") {
                return Err(refusal_message("vhTemplate directive"));
            }
            if starts_with_ignore_ascii_case(rest, b"member") {
                return Err(refusal_message("member directive"));
            }
            if starts_with_ignore_ascii_case(rest, b"include") {
                return Err(refusal_message("include directive"));
            }
            if contains_heredoc_marker(rest)
                && !starts_with_ignore_ascii_case(rest, b"rules")
                && !starts_with_ignore_ascii_case(rest, b"extraheaders")
            {
                return Err(refusal_message("multiline heredoc"));
            }
            if starts_with_ignore_ascii_case(rest, b"virtualhost") {
                self.virtualhosts = self.virtualhosts.saturating_add(1);
                if self.virtualhosts > 1 {
                    return Err(refusal_message("more than one virtualHost directive"));
                }
            } else if starts_with_ignore_ascii_case(rest, b"vhdomain") {
                self.vhdomains = self.vhdomains.saturating_add(1);
                if self.vhdomains > 1 {
                    return Err(refusal_message("more than one vhDomain directive"));
                }
            } else if starts_with_ignore_ascii_case(rest, b"vhaliases") {
                self.vhaliases = self.vhaliases.saturating_add(1);
                if self.vhaliases > 1 {
                    return Err(refusal_message("more than one vhAliases directive"));
                }
            } else if starts_with_ignore_ascii_case(rest, b"docroot") {
                self.docroots = self.docroots.saturating_add(1);
                if self.docroots > 1 {
                    return Err(refusal_message("more than one docRoot directive"));
                }
            } else if starts_with_ignore_ascii_case(rest, b"vhroot") {
                self.vhroots = self.vhroots.saturating_add(1);
                if self.vhroots > 1 {
                    return Err(refusal_message("more than one vhRoot directive"));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::OlsRawPrecheck;

    fn check_one(raw: &[u8]) -> Result<(), String> {
        let mut precheck = OlsRawPrecheck::default();
        precheck.check_bytes(raw)
    }

    #[test]
    fn refuses_map_variants_and_points_to_vhconf() {
        for sample in [
            b"map A a.example.com\n".as_slice(),
            b"\tmap A a.example.com\n".as_slice(),
            b"\tMAP A a.example.com\r\n".as_slice(),
            b"}}map A a.example.com\n".as_slice(),
            b"}} map A a.example.com\n".as_slice(),
            b"  { } }  Map{A}\n".as_slice(),
            b"mapA a.example.com\n".as_slice(),
            b"}}mapA a.example.com\n".as_slice(),
            b"  mapping foo bar\n".as_slice(),
            b"rewrite {\n  rules <<<END\n    map foo bar\n  END\n}\n".as_slice(),
        ] {
            let err = check_one(sample).err();
            assert!(
                err.as_deref().is_some_and(|m| m.contains("listener map")
                    && m.contains(
                        "use a self-contained vhconf.conf or a single-host configuration that supplies vhRoot"
                    )
                    && m.contains("vhDomain")
                    && m.contains("vhAliases")),
                "expected listener map refusal for {sample:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn refuses_repeated_virtualhost_and_host_root_directives_across_files() {
        let mut pc = OlsRawPrecheck::default();
        assert!(
            pc.check_bytes(b"virtualHost A {\n  vhRoot /var/www/a\n}\n")
                .is_ok()
        );
        assert!(
            pc.check_bytes(b"} virtualHost B {\n")
                .is_err_and(|m| m.contains("more than one virtualHost")
                    && m.contains(
                        "use a self-contained vhconf.conf or a single-host configuration that supplies vhRoot"
                    ))
        );

        for (first, second, expected) in [
            (
                b"vhDomain a.example\n".as_slice(),
                b"VHDOMAIN b.example\n".as_slice(),
                "more than one vhDomain",
            ),
            (
                b"vhAliases www.a.example\n".as_slice(),
                b"  vhaliases m.a.example\n".as_slice(),
                "more than one vhAliases",
            ),
            (
                b"docRoot /srv/a\n".as_slice(),
                b"docroot /srv/b\n".as_slice(),
                "more than one docRoot",
            ),
            (
                b"vhRoot /srv/a\n".as_slice(),
                b"\tVHROOT /srv/b\n".as_slice(),
                "more than one vhRoot",
            ),
            (
                b"virtualHost A {\n".as_slice(),
                b"virtualhostB {\n".as_slice(),
                "more than one virtualHost",
            ),
            (
                b"vhDomain a.example\n".as_slice(),
                b"vhdomainb.example\n".as_slice(),
                "more than one vhDomain",
            ),
            (
                b"vhAliases www.a.example\n".as_slice(),
                b"vhaliasesm.a.example\n".as_slice(),
                "more than one vhAliases",
            ),
            (
                b"docRoot /srv/a\n".as_slice(),
                b"docroot/srv/b\n".as_slice(),
                "more than one docRoot",
            ),
            (
                b"vhRoot /srv/a\n".as_slice(),
                b"vhroot/srv/b\n".as_slice(),
                "more than one vhRoot",
            ),
        ] {
            let mut per_dir = OlsRawPrecheck::default();
            assert!(per_dir.check_bytes(first).is_ok());
            assert!(
                per_dir
                    .check_bytes(second)
                    .is_err_and(|m| m.contains(expected)),
                "expected {expected}"
            );
        }
    }

    #[test]
    fn refuses_template_member_include_continuation_nul_and_unicode_ws() {
        assert!(
            check_one(b"vhTemplate centralConfigLog{\n").is_err_and(|m| m.contains("vhTemplate"))
        );
        assert!(check_one(b"vhTemplateA{\n").is_err_and(|m| m.contains("vhTemplate")));
        assert!(check_one(b"  member B {\n").is_err_and(|m| m.contains("member")));
        assert!(check_one(b"  memberA {\n").is_err_and(|m| m.contains("member")));
        assert!(check_one(b"  members {\n").is_err_and(|m| m.contains("member")));
        for sample in [
            b"include conf/boundary.conf\n".as_slice(),
            b"\tINCLUDE conf/boundary.conf\r\n".as_slice(),
            b"}}include conf/boundary.conf\n".as_slice(),
            b"  { } } include{foo}\n".as_slice(),
            b"includeconf/boundary.conf\n".as_slice(),
            b"\tINCLUDEconf/boundary.conf\r\n".as_slice(),
            b"}}includeconf/boundary.conf\n".as_slice(),
            b"includeboundary.conf\n".as_slice(),
            b"rewrite {\n  rules <<<END\n    include conf/x.conf\n  END\n}\n".as_slice(),
        ] {
            assert!(
                check_one(sample).is_err_and(|m| m.contains("include directive")),
                "expected include refusal for {sample:?}"
            );
        }
        for sample in [
            b"virtual<<<END\nHost B\n{\nEND\n".as_slice(),
            b"virtualHost A <<<END\n  body\nEND\n".as_slice(),
            b"doc<<<END\nRoot /srv/a\nEND\n".as_slice(),
            b"note <<<END\n  admin note\nEND\n".as_slice(),
            b"\tNOTE <<<END_note\r\n  admin note\r\nEND_note\r\n".as_slice(),
            b"}} note <<<END\n  admin note\nEND\n".as_slice(),
            b"<<<END\n  bare marker\nEND\n".as_slice(),
            b"# comment <<<END\n".as_slice(),
            b"rewrite {\n  rules <<<END\n    note <<<INNER\n  END\n}\n".as_slice(),
        ] {
            assert!(
                check_one(sample).is_err_and(|m| m.contains("multiline heredoc")),
                "expected multiline heredoc refusal for {sample:?}"
            );
        }
        assert!(
            check_one(b"docRoot /srv/a \\  \t\r\n").is_err_and(|m| m.contains("line continuation"))
        );
        assert!(
            check_one(b"vhDomain a.example\ndocRoot /srv/a\0\n")
                .is_err_and(|m| m.contains("NUL byte"))
        );
        // NUL byte check runs on raw bytes before UTF-8 decoding.
        assert!(check_one(&[0xFF, 0x00]).is_err_and(|m| m.contains("NUL byte")));
        assert!(check_one(&[0xFF, 0xFE]).is_err_and(|m| m.contains("UTF-8")));

        for sample in [
            "vhDomain\u{00A0}a.example\n",
            "\u{00A0}map A a.example\n",
            "docRoot\u{2003}/srv/a\n",
            "vhRoot\u{3000}/srv/a\n",
            "vhDomain a.example\u{0085}\n",
            "vhDomain a.example\x0b\n",
            "vhDomain a.example\x0c\n",
            "# comment\u{00A0}text\n",
        ] {
            assert!(
                check_one(sample.as_bytes()).is_err_and(|m| m.contains("Unicode whitespace")),
                "expected Unicode whitespace refusal for {sample:?}"
            );
        }
    }

    #[test]
    fn accepts_single_vhost_with_one_of_each_directive_and_heredoc() {
        let mut pc = OlsRawPrecheck::default();
        assert!(
            pc.check_bytes(
                "# map A a.example\n# include conf/other.conf\n# caf\u{00E9}\nvirtualHost A {\n  vhRoot /var/www/a\n}\n"
                    .as_bytes()
            )
            .is_ok()
        );
        assert!(
            pc.check_bytes(
                b"vhDomain a.example\nvhAliases www.a.example\ndocRoot $VH_ROOT/html\ncontext / {\n  extraHeaders <<<END_hdr\n    unset X-Powered-By\n  END_hdr\n}\nrewrite {\n  rules <<<END\n    RewriteRule . /index.php [L]\n  END\n}\n"
            )
            .is_ok()
        );
        assert!(
            check_one(
                b"vhDomain a.example\ndocRoot /srv/a\nEXTRAHEADERS <<<END_HDR\n  unset X-Powered-By\nEND_HDR\nRULES <<<END_RULES\n  RewriteEngine On\nEND_RULES\n"
            )
            .is_ok()
        );
        // Keywords inside accepted heredoc bodies remain counted.
        assert!(
            check_one(
                b"vhDomain a.example\ndocRoot /srv/a\nrewrite {\n  rules <<<END\n    docRoot /srv/b\n  END\n}\n"
            )
            .is_err_and(|m| m.contains("more than one docRoot"))
        );
        assert!(
            check_one(
                b"virtualHost A {\n  vhRoot /srv/a\n  extraHeaders <<<END\n    virtualHost B {\n  END\n}\n"
            )
            .is_err_and(|m| m.contains("more than one virtualHost"))
        );
    }
}
