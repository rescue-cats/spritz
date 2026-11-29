use std::net::IpAddr;
use std::str::FromStr;

use regex::{CaptureLocations, Regex, RegexSet};

use crate::source::MAX_LINE_BUF_BYTES;

/// Linear-time IPv4 or IPv6 capture token replacing `<HOST>` in jail patterns.
/// - IPv4 matches dotted quads without consuming trailing `:port`.
/// - IPv6 matches standard and IPv4-mapped IPv6 addresses (e.g. `::ffff:203.0.113.42`).
pub const HOST_PATTERN: &str = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}))";

#[derive(Debug, Clone)]
struct CompiledFailRegex {
    regex: Regex,
    ip_group: usize,
    end_anchored: bool,
}

/// Reusable per-jail capture buffer avoiding per-match heap allocations in `JailMatcher`.
#[derive(Debug, Clone)]
pub struct MatchScratch {
    locs: Vec<CaptureLocations>,
}

#[derive(Debug, Clone)]
pub struct JailMatcher {
    fail_set: Option<RegexSet>,
    fail_regexes: Vec<CompiledFailRegex>,
    all_end_anchored: bool,
    ignore_set: Option<RegexSet>,
    max_line_bytes: usize,
}

impl JailMatcher {
    pub fn compile(
        fail_patterns: &[String],
        ignore_patterns: &[String],
        max_line_bytes: usize,
    ) -> Result<Self, String> {
        let mut fail_regexes = Vec::with_capacity(fail_patterns.len());
        let mut expanded_fails = Vec::with_capacity(fail_patterns.len());
        for raw in fail_patterns {
            let expanded = expand_host_token(raw);
            let re =
                Regex::new(&expanded).map_err(|e| format!("invalid fail_regex '{raw}': {e}"))?;
            let ip_group = re
                .capture_names()
                .enumerate()
                .find_map(|(idx, name)| (name == Some("ip")).then_some(idx))
                .ok_or_else(|| {
                    format!(
                        "fail_regex '{raw}' must include '<HOST>' or a named '(?P<ip>...)' capture group"
                    )
                })?;
            fail_regexes.push(CompiledFailRegex {
                regex: re,
                ip_group,
                end_anchored: ends_with_unescaped_dollar(raw),
            });
            expanded_fails.push(expanded);
        }

        let all_end_anchored =
            !fail_regexes.is_empty() && fail_regexes.iter().all(|f| f.end_anchored);

        // Compile a single-pass RegexSet prefilter when a jail has multiple fail patterns
        // so non-matching noise lines are rejected in one DFA scan.
        let fail_set = if expanded_fails.len() > 1 {
            Some(
                RegexSet::new(&expanded_fails)
                    .map_err(|e| format!("failed to compile fail_regex set: {e}"))?,
            )
        } else {
            None
        };

        let ignore_set = if ignore_patterns.is_empty() {
            None
        } else {
            let expanded_ignores: Vec<String> = ignore_patterns
                .iter()
                .map(|raw| expand_host_token(raw))
                .collect();
            match RegexSet::new(&expanded_ignores) {
                Ok(set) => Some(set),
                Err(_) => {
                    for (raw, expanded) in ignore_patterns.iter().zip(&expanded_ignores) {
                        Regex::new(expanded)
                            .map_err(|e| format!("invalid ignore_regex '{raw}': {e}"))?;
                    }
                    return Err("failed to compile ignore_regex set".into());
                }
            }
        };

        Ok(Self {
            fail_set,
            fail_regexes,
            all_end_anchored,
            ignore_set,
            max_line_bytes,
        })
    }

    /// Allocate a reusable capture-locations scratch buffer for zero-allocation matching.
    pub fn new_scratch(&self) -> MatchScratch {
        MatchScratch {
            locs: self
                .fail_regexes
                .iter()
                .map(|f| f.regex.capture_locations())
                .collect(),
        }
    }

    #[inline]
    fn is_ignored(&self, capped: &str) -> bool {
        self.ignore_set
            .as_ref()
            .is_some_and(|set| set.is_match(capped))
    }

    #[inline]
    fn is_truncated(&self, line: &str) -> bool {
        line.len() > self.max_line_bytes || line.len() >= MAX_LINE_BUF_BYTES
    }

    /// Inspect a single log line using a caller-owned `MatchScratch` buffer (zero heap
    /// allocations on both matching and non-matching lines).
    pub fn match_line_with_scratch(
        &self,
        line: &str,
        scratch: &mut MatchScratch,
    ) -> Option<IpAddr> {
        let truncated = self.is_truncated(line);
        if truncated && self.all_end_anchored {
            return None;
        }
        let capped = truncate_utf8(line, self.max_line_bytes);

        if let Some(ref set) = self.fail_set {
            // Single-pass prefilter rejects 99%+ noise lines before touching ignore_regex or captures.
            if !set.is_match(capped) {
                return None;
            }
            if self.is_ignored(capped) {
                return None;
            }
            // Jump directly to matching regex index(es) rather than re-scanning every pattern.
            for idx in set.matches(capped) {
                let compiled = &self.fail_regexes[idx];
                if truncated && compiled.end_anchored {
                    continue;
                }
                let locs = &mut scratch.locs[idx];
                if compiled.regex.captures_read(locs, capped).is_some() {
                    if let Some((start, end)) = locs.get(compiled.ip_group) {
                        let raw = capped[start..end]
                            .trim_start_matches('[')
                            .trim_end_matches(']');
                        if let Ok(ip) = IpAddr::from_str(raw) {
                            return Some(ip);
                        }
                    }
                }
            }
            return None;
        }

        // Single fail_regex fast path: run captures_read directly and only check ignore_regex on hit.
        if let (Some(compiled), Some(locs)) = (self.fail_regexes.first(), scratch.locs.first_mut())
        {
            if truncated && compiled.end_anchored {
                return None;
            }
            if compiled.regex.captures_read(locs, capped).is_some() {
                if self.is_ignored(capped) {
                    return None;
                }
                if let Some((start, end)) = locs.get(compiled.ip_group) {
                    let raw = capped[start..end]
                        .trim_start_matches('[')
                        .trim_end_matches(']');
                    if let Ok(ip) = IpAddr::from_str(raw) {
                        return Some(ip);
                    }
                }
            }
        }
        None
    }

    /// Inspect a single log line and return the extracted `IpAddr` if a fail pattern matches
    /// (and no ignore pattern matches).
    pub fn match_line(&self, line: &str) -> Option<IpAddr> {
        let truncated = self.is_truncated(line);
        if truncated && self.all_end_anchored {
            return None;
        }
        let capped = truncate_utf8(line, self.max_line_bytes);

        if let Some(ref set) = self.fail_set {
            if !set.is_match(capped) {
                return None;
            }
            if self.is_ignored(capped) {
                return None;
            }
            for idx in set.matches(capped) {
                let compiled = &self.fail_regexes[idx];
                if truncated && compiled.end_anchored {
                    continue;
                }
                if let Some(caps) = compiled.regex.captures(capped) {
                    if let Some(m) = caps.get(compiled.ip_group) {
                        let raw = m.as_str().trim_start_matches('[').trim_end_matches(']');
                        if let Ok(ip) = IpAddr::from_str(raw) {
                            return Some(ip);
                        }
                    }
                }
            }
            return None;
        }

        if let Some(compiled) = self.fail_regexes.first() {
            if truncated && compiled.end_anchored {
                return None;
            }
            if let Some(caps) = compiled.regex.captures(capped) {
                if self.is_ignored(capped) {
                    return None;
                }
                if let Some(m) = caps.get(compiled.ip_group) {
                    let raw = m.as_str().trim_start_matches('[').trim_end_matches(']');
                    if let Ok(ip) = IpAddr::from_str(raw) {
                        return Some(ip);
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegexWarning {
    pub pattern: String,
    pub message: String,
}

fn ends_with_unescaped_dollar(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if !trimmed.ends_with('$') {
        return false;
    }
    let backslashes = trimmed[..trimmed.len() - 1]
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\')
        .count();
    backslashes % 2 == 0
}

/// Inspect a `fail_regex` pattern for common log-injection / spoofing footguns:
/// - Unanchored end (`$`) when `<HOST>` is not anchored at start-of-line (`^<HOST>`).
/// - Non-greedy wildcard (`.*?` or `.+?`) preceding `<HOST>` / `(?P<ip>...)`, which can let
///   attacker-controlled usernames or URIs inject a spoofed victim IP earlier on the line.
/// - Unanchored start (`^`) combined with a trailing wildcard (`.*` or `.+`) after `<HOST>`,
///   which defeats `$` end-anchoring and allows attacker-controlled log fields to spoof `<HOST>`.
pub fn lint_fail_regex(pattern: &str) -> Vec<RegexWarning> {
    let mut warnings = Vec::new();
    let trimmed = pattern.trim();

    let host_token = trimmed
        .find("<HOST>")
        .map(|pos| (pos, "<HOST>".len()))
        .or_else(|| trimmed.find("(?P<ip>").map(|pos| (pos, "(?P<ip>".len())));

    let anchored_at_start_host = trimmed.starts_with("^<HOST>")
        || trimmed.starts_with("^(?P<ip>")
        || trimmed.starts_with("^\\[?<HOST>");

    if !anchored_at_start_host && !ends_with_unescaped_dollar(trimmed) {
        warnings.push(RegexWarning {
            pattern: pattern.to_string(),
            message: "fail_regex does not end with '$' — consider anchoring to end-of-line to prevent trailing log-injection spoofing".to_string(),
        });
    }

    if let Some((pos, token_len)) = host_token {
        let prefix = &trimmed[..pos];
        if prefix.contains(".*?") || prefix.contains(".+?") {
            warnings.push(RegexWarning {
                pattern: pattern.to_string(),
                message: "non-greedy wildcard (.*? or .+?) before <HOST> may match a spoofed IP inside attacker-controlled text (use greedy .* or .+ with an end anchor instead)".to_string(),
            });
        }
        let suffix = &trimmed[pos + token_len..];
        if !trimmed.starts_with('^') && (suffix.contains(".*") || suffix.contains(".+")) {
            warnings.push(RegexWarning {
                pattern: pattern.to_string(),
                message: "fail_regex is not anchored at start-of-line ('^') and has a trailing wildcard (.* or .+) after <HOST> — attacker-controlled text can inject a spoofed IP while matching '$' (anchor with '^')".to_string(),
            });
        }
    }

    warnings
}

pub fn lint_fail_regexes(patterns: &[String]) -> Vec<RegexWarning> {
    let mut out = Vec::new();
    for p in patterns {
        out.extend(lint_fail_regex(p));
    }
    out
}

pub fn expand_host_token(pattern: &str) -> String {
    pattern.replace("<HOST>", HOST_PATTERN)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ipv4_ipv6_and_ignores_port() {
        let m = JailMatcher::compile(
            &[
                r"Failed password for (?:invalid user )?\S+ from <HOST> port \d+".into(),
                r#"client: \[?<HOST>\]?(?::\d+)?"#.into(),
            ],
            &[r"Failed password for admin from".into()],
            4096,
        )
        .unwrap();

        assert_eq!(
            m.match_line("Failed password for root from 203.0.113.55 port 44122 ssh2"),
            Some("203.0.113.55".parse().unwrap())
        );
        assert_eq!(
            m.match_line(
                "Failed password for invalid user bob from 2001:db8:abcd:1::9 port 51234 ssh2"
            ),
            Some("2001:db8:abcd:1::9".parse().unwrap())
        );
        // Dual-stack IPv4-mapped IPv6 addresses must match <HOST>
        assert_eq!(
            m.match_line("Failed password for root from ::ffff:203.0.113.42 port 44122 ssh2"),
            Some("::ffff:203.0.113.42".parse().unwrap())
        );
        assert_eq!(
            m.match_line("error client: [::ffff:198.51.100.7]:443 denied"),
            Some("::ffff:198.51.100.7".parse().unwrap())
        );
        assert_eq!(
            m.match_line("error client: 198.51.100.12:8080 denied"),
            Some("198.51.100.12".parse().unwrap())
        );
        assert_eq!(
            m.match_line("error client: [2001:db8:1:2::99]:443 denied"),
            Some("2001:db8:1:2::99".parse().unwrap())
        );
        // Ignored by ignore_regex
        assert_eq!(
            m.match_line("Failed password for admin from 203.0.113.55 port 44122 ssh2"),
            None
        );
    }

    #[test]
    fn rejects_regex_without_host_or_ip_capture() {
        let err = JailMatcher::compile(&[r"Failed password for root".into()], &[], 4096);
        assert!(err.is_err());
    }

    #[test]
    fn lints_unanchored_and_non_greedy_fail_regexes() {
        // Anchored greedy sshd pattern -> clean
        assert!(lint_fail_regex(r"Failed password for .+ from <HOST> port \d+ ssh2$").is_empty());
        // Start-anchored <HOST> pattern (nginx access log) -> clean
        assert!(lint_fail_regex(r#"^<HOST> \S+ \S+ "GET /\.env" 404 "#).is_empty());

        // Missing end anchor -> 1 warning
        let w_unanchored = lint_fail_regex(r"Failed password for .+ from <HOST> port \d+");
        assert_eq!(w_unanchored.len(), 1);
        assert!(w_unanchored[0].message.contains("end with '$'"));

        // Non-greedy wildcard before <HOST> -> warning even if anchored
        let w_nongreedy = lint_fail_regex(r"Failed password for .+? from <HOST> port \d+$");
        assert_eq!(w_nongreedy.len(), 1);
        assert!(w_nongreedy[0].message.contains("non-greedy"));

        // Unanchored start + trailing wildcard after <HOST> -> warning even with '$'
        let w_trailing_wild = lint_fail_regex(
            r"warning: [^\s\[]+\[<HOST>\]: SASL LOGIN authentication failed(?:[: ].*)?$",
        );
        assert_eq!(w_trailing_wild.len(), 1);
        assert!(w_trailing_wild[0].message.contains("start-of-line"));

        // Same pattern start-anchored -> clean
        assert!(lint_fail_regex(
            r"^warning: [^\s\[]+\[<HOST>\]: SASL LOGIN authentication failed(?:[: ].*)?$"
        )
        .is_empty());
    }

    #[test]
    fn skips_end_anchored_patterns_on_truncated_lines() {
        let m = JailMatcher::compile(
            &[r"Failed password for .+ from <HOST> port \d+ ssh2$".into()],
            &[],
            128,
        )
        .unwrap();
        let mut scratch = m.new_scratch();

        // Pad so a spoofed victim IP ends right at byte 128 while real attacker IP is past byte 128
        let prefix = "Failed password for ";
        let spoof = " from 203.0.113.1 port 22 ssh2";
        let pad_len = 128 - prefix.len() - spoof.len();
        let line = format!(
            "{prefix}{}{spoof} from 198.51.100.66 port 54321 ssh2",
            "a".repeat(pad_len)
        );
        assert!(line.len() > 128);
        assert_eq!(
            &line[..128],
            format!("{prefix}{}{spoof}", "a".repeat(pad_len))
        );
        assert_eq!(m.match_line(&line), None);
        assert_eq!(m.match_line_with_scratch(&line, &mut scratch), None);

        // Start-anchored non-$ pattern still matches on a >max_line_bytes line if match is in prefix
        let start_m = JailMatcher::compile(&[r"^<HOST> GET /\.env 404 ".into()], &[], 128).unwrap();
        let mut start_scratch = start_m.new_scratch();
        let long_req = format!("198.51.100.66 GET /.env 404 {}", "x".repeat(200));
        assert_eq!(
            start_m.match_line(&long_req),
            Some("198.51.100.66".parse().unwrap())
        );
        assert_eq!(
            start_m.match_line_with_scratch(&long_req, &mut start_scratch),
            Some("198.51.100.66".parse().unwrap())
        );
    }

    #[test]
    fn scratch_matching_matches_multi_pattern_priority_and_ignore_set() {
        let m = JailMatcher::compile(
            &[
                r"Failed password for (?:invalid user )?.+ from <HOST> port \d+ ssh2$".into(),
                r"Invalid user .+ from <HOST> port \d+$".into(),
                r"Disconnected from (?:authenticating|invalid) user .+ <HOST> port \d+$".into(),
            ],
            &[r"for trusted_admin from".into(), r"healthcheck".into()],
            4096,
        )
        .unwrap();
        let mut scratch = m.new_scratch();

        let cases = [
            (
                "Failed password for root from 203.0.113.10 port 44122 ssh2",
                Some("203.0.113.10".parse().unwrap()),
            ),
            (
                "Invalid user bob from 198.51.100.7 port 51234",
                Some("198.51.100.7".parse().unwrap()),
            ),
            (
                "Disconnected from invalid user eve 2001:db8:abcd:1::9 port 51234",
                Some("2001:db8:abcd:1::9".parse().unwrap()),
            ),
            (
                "Failed password for trusted_admin from 203.0.113.10 port 44122 ssh2",
                None,
            ),
            (
                "Accepted publickey for deploy from 203.0.113.10 port 44122 ssh2",
                None,
            ),
        ];

        for (line, expected) in cases {
            assert_eq!(m.match_line(line), expected, "match_line failed on: {line}");
            assert_eq!(
                m.match_line_with_scratch(line, &mut scratch),
                expected,
                "match_line_with_scratch failed on: {line}"
            );
        }
    }
}
