use std::net::IpAddr;
use std::str::FromStr;

use regex::{CaptureLocations, Regex, RegexSet};

use crate::source::MAX_LINE_BUF_BYTES;

/// Linear-time IPv4 or IPv6 capture token replacing `<HOST>` in jail patterns.
/// - IPv4 matches dotted quads without consuming trailing `:port`.
/// - IPv6 matches standard and IPv4-mapped IPv6 addresses (e.g. `::ffff:203.0.113.42`).
pub const HOST_PATTERN: &str = r"(?P<ip>(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9a-fA-F]{0,4}:){2,7}(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-fA-F]{0,4}))";

#[derive(Debug, Clone)]
struct CompiledFailRegex {
    regex: Regex,
    ip_group: usize,
    end_anchored: bool,
}

#[derive(Debug, Clone)]
struct CombinedFailRegex {
    regex: Regex,
    /// Capture group index of each branch's IP capture in `regex`.
    ip_groups: Vec<usize>,
}

/// Reusable per-jail capture buffer avoiding per-match heap allocations in `JailMatcher`.
#[derive(Debug, Clone)]
pub struct MatchScratch {
    combined_locs: Option<CaptureLocations>,
    locs: Vec<CaptureLocations>,
}

#[derive(Debug, Clone)]
pub struct JailMatcher {
    combined_fail: Option<CombinedFailRegex>,
    fail_set: Option<RegexSet>,
    fail_regexes: Vec<CompiledFailRegex>,
    all_end_anchored: bool,
    any_end_anchored: bool,
    ignore_set: Option<RegexSet>,
    max_line_bytes: usize,
}

fn rename_ip_capture(expanded: &str, idx: usize) -> Option<String> {
    let replacement = format!("(?P<__spritz_ip_{idx}>");
    if expanded.contains("(?P<ip>") {
        Some(expanded.replacen("(?P<ip>", &replacement, 1))
    } else if expanded.contains("(?<ip>") {
        Some(expanded.replacen("(?<ip>", &replacement, 1))
    } else {
        None
    }
}

/// Extract an identical leading `^(?:...)?` / `^(?:...)` prefix shared by every pattern in
/// `expanded_fails` so multi-pattern jails with a common syslog header compile onto one shared
/// DFA prefix instead of duplicating the header N times.
fn common_anchored_group_prefix(expanded_fails: &[String]) -> Option<&str> {
    let first = expanded_fails.first()?;
    if !first.starts_with("^(?:") {
        return None;
    }
    let bytes = first.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut class_start = 0usize;
    let mut escaped = false;
    let mut close_idx = None;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if b == b']' && i > class_start {
                in_class = false;
            }
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_start = i + 1;
                if bytes.get(i + 1) == Some(&b'^') {
                    class_start = i + 2;
                }
            }
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close_idx = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let mut end = close_idx? + 1;
    if bytes.get(end) == Some(&b'?') {
        end += 1;
    }
    let prefix = &first[..end];
    if prefix.contains("(?P<") || prefix.contains("(?<") {
        return None;
    }
    for pat in expanded_fails {
        let rest = pat.strip_prefix(prefix)?;
        if rest.is_empty()
            || rest.starts_with('*')
            || rest.starts_with('+')
            || rest.starts_with('?')
            || rest.starts_with('{')
            || rest.starts_with('|')
        {
            return None;
        }
    }
    Some(prefix)
}

fn compile_combined_fail(expanded_fails: &[String]) -> Option<CombinedFailRegex> {
    if expanded_fails.len() <= 1 {
        return None;
    }
    let shared_prefix = common_anchored_group_prefix(expanded_fails);
    let mut parts = Vec::with_capacity(expanded_fails.len());
    for (idx, expanded) in expanded_fails.iter().enumerate() {
        let body = match shared_prefix {
            Some(prefix) => expanded.strip_prefix(prefix)?,
            None => expanded.as_str(),
        };
        let renamed = rename_ip_capture(body, idx)?;
        parts.push(format!("(?:{renamed})"));
    }
    let combined_src = match shared_prefix {
        Some(prefix) => format!("{prefix}(?:{})", parts.join("|")),
        None => parts.join("|"),
    };
    // May fail if user patterns share duplicate custom capture names or exceed regex's size limit;
    // in that case we cleanly fall back to `RegexSet` + per-pattern `Regex`es.
    let regex = Regex::new(&combined_src).ok()?;
    let mut group_slots: Vec<Option<usize>> = vec![None; expanded_fails.len()];
    for (group_idx, name) in regex.capture_names().enumerate() {
        if let Some(suffix) = name.and_then(|n| n.strip_prefix("__spritz_ip_")) {
            if let Ok(branch_idx) = suffix.parse::<usize>() {
                if let Some(slot) = group_slots.get_mut(branch_idx) {
                    *slot = Some(group_idx);
                }
            }
        }
    }
    let ip_groups: Option<Vec<usize>> = group_slots.into_iter().collect();
    Some(CombinedFailRegex {
        regex,
        ip_groups: ip_groups?,
    })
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
            let re = Regex::new(&expanded)
                .map_err(|e| format!("invalid fail_regexes pattern '{raw}': {e}"))?;
            let ip_group = re
                .capture_names()
                .enumerate()
                .find_map(|(idx, name)| (name == Some("ip")).then_some(idx))
                .ok_or_else(|| {
                    format!(
                        "fail_regexes pattern '{raw}' must include '<HOST>' or a named '(?P<ip>...)' capture group"
                    )
                })?;
            fail_regexes.push(CompiledFailRegex {
                regex: re,
                ip_group,
                end_anchored: has_any_end_anchor(raw),
            });
            expanded_fails.push(expanded);
        }

        let all_end_anchored =
            !fail_regexes.is_empty() && fail_regexes.iter().all(|f| f.end_anchored);
        let any_end_anchored = fail_regexes.iter().any(|f| f.end_anchored);

        // Prefer a single combined alternation Regex for multi-pattern jails so both noise and
        // attack lines run in 1 scan with 0 heap allocations. Fall back to a RegexSet prefilter
        // only when combined compilation fails (e.g. size limit or duplicate custom group names).
        let combined_fail = compile_combined_fail(&expanded_fails);
        let fail_set = if expanded_fails.len() > 1 && combined_fail.is_none() {
            Some(
                RegexSet::new(&expanded_fails)
                    .map_err(|e| format!("failed to compile fail_regexes set: {e}"))?,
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
                            .map_err(|e| format!("invalid ignore_regexes pattern '{raw}': {e}"))?;
                    }
                    return Err("failed to compile ignore_regexes set".into());
                }
            }
        };

        Ok(Self {
            combined_fail,
            fail_set,
            fail_regexes,
            all_end_anchored,
            any_end_anchored,
            ignore_set,
            max_line_bytes,
        })
    }

    #[cfg(test)]
    pub(crate) fn uses_combined_fail(&self) -> bool {
        self.combined_fail.is_some()
    }

    /// Allocate a reusable capture-locations scratch buffer for zero-allocation matching.
    pub fn new_scratch(&self) -> MatchScratch {
        MatchScratch {
            combined_locs: self
                .combined_fail
                .as_ref()
                .map(|c| c.regex.capture_locations()),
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

    fn match_individual_with_scratch(
        &self,
        capped: &str,
        truncated: bool,
        locs: &mut [CaptureLocations],
    ) -> Option<IpAddr> {
        let mut checked_ignore = false;
        for (compiled, loc) in self.fail_regexes.iter().zip(locs.iter_mut()) {
            if truncated && compiled.end_anchored {
                continue;
            }
            if compiled.regex.captures_read(loc, capped).is_some() {
                if !checked_ignore {
                    checked_ignore = true;
                    if self.is_ignored(capped) {
                        return None;
                    }
                }
                if let Some((start, end)) = loc.get(compiled.ip_group) {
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

    fn match_individual(&self, capped: &str, truncated: bool) -> Option<IpAddr> {
        let mut checked_ignore = false;
        for compiled in &self.fail_regexes {
            if truncated && compiled.end_anchored {
                continue;
            }
            if let Some(caps) = compiled.regex.captures(capped) {
                if !checked_ignore {
                    checked_ignore = true;
                    if self.is_ignored(capped) {
                        return None;
                    }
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

        if let Some(ref combined) = self.combined_fail {
            if truncated && self.any_end_anchored {
                // Rare truncated line on a mixed end-anchored/unanchored jail: skip `$` branches.
                return self.match_individual_with_scratch(capped, truncated, &mut scratch.locs);
            }
            if let Some(ref mut combined_locs) = scratch.combined_locs {
                if combined
                    .regex
                    .captures_read(combined_locs, capped)
                    .is_some()
                {
                    if self.is_ignored(capped) {
                        return None;
                    }
                    for &group in &combined.ip_groups {
                        if let Some((start, end)) = combined_locs.get(group) {
                            let raw = capped[start..end]
                                .trim_start_matches('[')
                                .trim_end_matches(']');
                            if let Ok(ip) = IpAddr::from_str(raw) {
                                return Some(ip);
                            }
                        }
                    }
                    // Rare fallback: matched branch captured an unparseable IP (e.g. 999.x.x.x);
                    // check remaining branches in case another pattern captures a valid IP.
                    return self.match_individual_with_scratch(
                        capped,
                        truncated,
                        &mut scratch.locs,
                    );
                }
                return None;
            }
        }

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

        if let Some(ref combined) = self.combined_fail {
            if truncated && self.any_end_anchored {
                return self.match_individual(capped, truncated);
            }
            if let Some(caps) = combined.regex.captures(capped) {
                if self.is_ignored(capped) {
                    return None;
                }
                for &group in &combined.ip_groups {
                    if let Some(m) = caps.get(group) {
                        let raw = m.as_str().trim_start_matches('[').trim_end_matches(']');
                        if let Ok(ip) = IpAddr::from_str(raw) {
                            return Some(ip);
                        }
                    }
                }
                return self.match_individual(capped, truncated);
            }
            return None;
        }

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

fn starts_with_start_anchor(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    trimmed.starts_with('^') || trimmed.starts_with("\\A")
}

fn ends_with_end_anchor(pattern: &str) -> bool {
    let trimmed = pattern.trim();
    if let Some(prefix) = trimmed.strip_suffix('$') {
        let backslashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
        return backslashes % 2 == 0;
    }
    if let Some(prefix) = trimmed.strip_suffix('z') {
        let backslashes = prefix.bytes().rev().take_while(|&b| b == b'\\').count();
        return backslashes % 2 == 1;
    }
    false
}

/// Split a regex into top-level `|` alternation branches (outside `(...)` and `[...]`).
fn split_top_level_alternations(pattern: &str) -> Vec<&str> {
    let bytes = pattern.as_bytes();
    let mut branches = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0usize;
    let mut in_class = false;
    let mut class_start = 0usize;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if in_class {
            if b == b']' && i > class_start {
                in_class = false;
            }
            continue;
        }
        match b {
            b'[' => {
                in_class = true;
                class_start = i + 1;
                if bytes.get(i + 1) == Some(&b'^') {
                    class_start = i + 2;
                }
            }
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'|' if paren_depth == 0 => {
                branches.push(&pattern[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    branches.push(&pattern[start..]);
    branches
}

fn has_any_end_anchor(pattern: &str) -> bool {
    split_top_level_alternations(pattern.trim())
        .into_iter()
        .any(ends_with_end_anchor)
}

fn find_host_token(s: &str) -> Option<(usize, usize)> {
    s.find("<HOST>")
        .map(|pos| (pos, "<HOST>".len()))
        .or_else(|| s.find("(?P<ip>").map(|pos| (pos, "(?P<ip>".len())))
        .or_else(|| s.find("(?<ip>").map(|pos| (pos, "(?<ip>".len())))
}

fn has_unbounded_dot_wildcard(s: &str) -> bool {
    s.contains(".*") || s.contains(".+")
}

fn has_trailing_wildcard(suffix: &str) -> bool {
    if has_unbounded_dot_wildcard(suffix) || suffix.contains(r"\S+") || suffix.contains(r"\S*") {
        return true;
    }
    let bytes = suffix.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' && bytes.get(i + 1) == Some(&b'^') {
            // Find closing `]` of negated character class
            let mut j = i + 2;
            let mut esc = false;
            while j < bytes.len() {
                if esc {
                    esc = false;
                } else if bytes[j] == b'\\' {
                    esc = true;
                } else if bytes[j] == b']' && j > i + 2 {
                    if matches!(bytes.get(j + 1), Some(b'+') | Some(b'*')) {
                        return true;
                    }
                    i = j;
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
    false
}

/// Inspect a `fail_regexes` pattern for common log-injection / spoofing footguns:
/// - Missing start-of-line anchor (`^` or `\A`), including inside top-level `|` alternations,
///   which lets attacker-controlled text in other log messages from the same daemon spoof `<HOST>`.
/// - Missing end-of-line anchor (`$` or `\z`) when an unbounded wildcard (`.*` or `.+`) precedes
///   `<HOST>` / `(?P<ip>...)` / `(?<ip>...)`.
/// - Non-greedy wildcard (`.*?` or `.+?`) preceding `<HOST>`, which can let attacker-controlled
///   usernames or URIs inject a spoofed victim IP earlier on the line.
/// - Unanchored start combined with a trailing wildcard after `<HOST>`.
pub fn lint_fail_regex(pattern: &str) -> Vec<RegexWarning> {
    let mut warnings = Vec::new();
    let trimmed = pattern.trim();

    let branches = split_top_level_alternations(trimmed);
    let mut warned_start = false;
    let mut warned_end = false;
    let mut warned_nongreedy = false;
    let mut warned_trailing = false;

    for raw_branch in branches {
        let b = raw_branch.trim();
        let start_anchored = starts_with_start_anchor(b);
        let end_anchored = ends_with_end_anchor(b);

        if !start_anchored && !warned_start {
            warned_start = true;
            warnings.push(RegexWarning {
                pattern: pattern.to_string(),
                message: "fail_regexes pattern is not anchored at start-of-line ('^') — attacker-controlled text in other log messages from the same service can spoof <HOST> (anchor with '^' and an optional syslog prefix)".to_string(),
            });
        }

        if let Some((pos, token_len)) = find_host_token(b) {
            let prefix = &b[..pos];
            let suffix = &b[pos + token_len..];

            if !end_anchored
                && (!start_anchored || has_unbounded_dot_wildcard(prefix))
                && !warned_end
            {
                warned_end = true;
                warnings.push(RegexWarning {
                    pattern: pattern.to_string(),
                    message: "fail_regexes pattern does not end with '$' — consider anchoring to end-of-line to prevent trailing log-injection spoofing".to_string(),
                });
            }

            if (prefix.contains(".*?") || prefix.contains(".+?")) && !warned_nongreedy {
                warned_nongreedy = true;
                warnings.push(RegexWarning {
                    pattern: pattern.to_string(),
                    message: "non-greedy wildcard (.*? or .+?) before <HOST> may match a spoofed IP inside attacker-controlled text (use greedy .* or .+ with an end anchor instead)".to_string(),
                });
            }

            if !start_anchored && has_trailing_wildcard(suffix) && !warned_trailing {
                warned_trailing = true;
                warnings.push(RegexWarning {
                    pattern: pattern.to_string(),
                    message: "fail_regexes pattern is not anchored at start-of-line ('^') and has a trailing wildcard after <HOST> — attacker-controlled text can inject a spoofed IP while matching '$' (anchor with '^')".to_string(),
                });
            }
        } else if !end_anchored && !start_anchored && !warned_end {
            warned_end = true;
            warnings.push(RegexWarning {
                pattern: pattern.to_string(),
                message: "fail_regexes pattern does not end with '$' — consider anchoring to end-of-line to prevent trailing log-injection spoofing".to_string(),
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
        // Start- and end-anchored greedy sshd pattern -> clean
        assert!(lint_fail_regex(r"^Failed password for .+ from <HOST> port \d+ ssh2$").is_empty());
        // Start-anchored <HOST> pattern (nginx access log) -> clean without `$`
        assert!(lint_fail_regex(r#"^<HOST> \S+ \S+ "GET /\.env" 404 "#).is_empty());
        // Start-anchored structured prefix without wildcard before <HOST> -> clean without `$`
        assert!(lint_fail_regex(
            r#"^\{[^{}]*"request":\{"remote_ip":"<HOST>",[^{}]*"uri":"/\.env".*"status":404"#
        )
        .is_empty());

        // Missing start anchor (even with `$`) -> warns about start-of-line
        let w_no_start = lint_fail_regex(r"Failed password for .+ from <HOST> port \d+ ssh2$");
        assert_eq!(w_no_start.len(), 1);
        assert!(w_no_start[0].message.contains("start-of-line"));

        // Missing both start and end anchor -> 2 warnings
        let w_unanchored = lint_fail_regex(r"Failed password for .+ from <HOST> port \d+");
        assert_eq!(w_unanchored.len(), 2);
        assert!(w_unanchored
            .iter()
            .any(|w| w.message.contains("start-of-line")));
        assert!(w_unanchored
            .iter()
            .any(|w| w.message.contains("end with '$'")));

        // Start-anchored with greedy wildcard before <HOST> but missing `$` -> warns about `$`
        let w_no_end = lint_fail_regex(r"^Failed password for .+ from <HOST> port \d+");
        assert_eq!(w_no_end.len(), 1);
        assert!(w_no_end[0].message.contains("end with '$'"));

        // Non-greedy wildcard before <HOST> or `(?<ip>...)` -> warns even if anchored
        let w_nongreedy = lint_fail_regex(r"^Failed password for .+? from <HOST> port \d+$");
        assert_eq!(w_nongreedy.len(), 1);
        assert!(w_nongreedy[0].message.contains("non-greedy"));

        let w_short_cap = lint_fail_regex(r"^Failed password for .+? from (?<ip>\S+) port \d+$");
        assert_eq!(w_short_cap.len(), 1);
        assert!(w_short_cap[0].message.contains("non-greedy"));

        // Unanchored start + trailing wildcard (including negated class `[^...]+`) -> warns
        let w_trailing_wild = lint_fail_regex(
            r"warning: [^\s\[]+\[<HOST>\]: SASL LOGIN authentication failed(?:[: ].*)?$",
        );
        assert!(w_trailing_wild
            .iter()
            .any(|w| w.message.contains("start-of-line")));
        assert!(w_trailing_wild
            .iter()
            .any(|w| w.message.contains("trailing wildcard")));

        let w_neg_class =
            lint_fail_regex(r"Unable to negotiate with <HOST> port \d+: [^\[\]]+ \[preauth\]$");
        assert!(w_neg_class
            .iter()
            .any(|w| w.message.contains("trailing wildcard")));

        // Top-level unanchored alternation bypass -> warns
        let w_alt = lint_fail_regex(r"unanchored <HOST>|^anchored from <HOST>$");
        assert!(w_alt.iter().any(|w| w.message.contains("start-of-line")));
        assert!(w_alt.iter().any(|w| w.message.contains("end with '$'")));

        // Same pattern start-anchored -> clean
        assert!(lint_fail_regex(
            r"^warning: [^\s\[]+\[<HOST>\]: SASL LOGIN authentication failed(?:[: ].*)?$"
        )
        .is_empty());

        // `\z` end anchor is recognized as end-anchored
        assert!(lint_fail_regex(r"^Failed password for .+ from <HOST> port \d+\z").is_empty());
        assert!(has_any_end_anchor(r"^from <HOST>\z"));
        assert!(!has_any_end_anchor(r"^from <HOST>\\z"));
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

        // `\z` end anchor must also be treated as end-anchored on truncated lines
        let z_m = JailMatcher::compile(
            &[r"^Failed password for .+ from <HOST> port \d+ ssh2\z".into()],
            &[],
            128,
        )
        .unwrap();
        let mut z_scratch = z_m.new_scratch();
        assert_eq!(z_m.match_line(&line), None);
        assert_eq!(z_m.match_line_with_scratch(&line, &mut z_scratch), None);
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
        assert!(
            m.uses_combined_fail(),
            "expected multi-pattern jail to compile onto combined single-pass Regex"
        );
    }

    #[test]
    fn combined_multi_pattern_fallbacks_mixed_truncation_and_scoped_flags() {
        // 1. Duplicate custom capture group name triggers clean fallback to RegexSet.
        let dup_group = JailMatcher::compile(
            &[
                r"Failed for (?P<user>\S+) from <HOST>$".into(),
                r"Invalid (?P<user>\S+) from <HOST>$".into(),
            ],
            &[],
            4096,
        )
        .unwrap();
        assert!(
            !dup_group.uses_combined_fail(),
            "duplicate custom capture name should fall back to RegexSet"
        );
        let mut dup_scratch = dup_group.new_scratch();
        assert_eq!(
            dup_group.match_line_with_scratch("Failed for root from 203.0.113.5", &mut dup_scratch),
            Some("203.0.113.5".parse().unwrap())
        );
        assert_eq!(
            dup_group.match_line("Invalid bob from 198.51.100.8"),
            Some("198.51.100.8".parse().unwrap())
        );

        // 2. Invalid IP octet in first matching branch falls back to check second branch.
        let invalid_ip_fb =
            JailMatcher::compile(&[r"fake=<HOST>".into(), r"real=<HOST>$".into()], &[], 4096)
                .unwrap();
        assert!(invalid_ip_fb.uses_combined_fail());
        let mut fb_scratch = invalid_ip_fb.new_scratch();
        let line = "fake=999.999.999.999 real=203.0.113.42";
        assert_eq!(
            invalid_ip_fb.match_line(line),
            Some("203.0.113.42".parse().unwrap())
        );
        assert_eq!(
            invalid_ip_fb.match_line_with_scratch(line, &mut fb_scratch),
            Some("203.0.113.42".parse().unwrap())
        );

        // 3. Mixed end-anchored (`$`) and start-anchored non-`$` patterns on a truncated line:
        //    `$`-anchored branch must be skipped to prevent synthetic-`$` spoofing, while the
        //    start-anchored non-`$` branch still catches valid oversized lines.
        let mixed = JailMatcher::compile(
            &[
                r"Failed password for .+ from <HOST> port \d+ ssh2$".into(),
                r"^<HOST> GET /\.env 404 ".into(),
            ],
            &[],
            128,
        )
        .unwrap();
        assert!(mixed.uses_combined_fail());
        let mut mixed_scratch = mixed.new_scratch();

        let prefix = "Failed password for ";
        let spoof = " from 203.0.113.1 port 22 ssh2";
        let pad_len = 128 - prefix.len() - spoof.len();
        let spoof_line = format!(
            "{prefix}{}{spoof} from 198.51.100.66 port 54321 ssh2",
            "a".repeat(pad_len)
        );
        assert_eq!(mixed.match_line(&spoof_line), None);
        assert_eq!(
            mixed.match_line_with_scratch(&spoof_line, &mut mixed_scratch),
            None
        );

        let oversized_scan = format!("198.51.100.77 GET /.env 404 {}", "x".repeat(200));
        assert_eq!(
            mixed.match_line(&oversized_scan),
            Some("198.51.100.77".parse().unwrap())
        );
        assert_eq!(
            mixed.match_line_with_scratch(&oversized_scan, &mut mixed_scratch),
            Some("198.51.100.77".parse().unwrap())
        );

        // 4. Inline flags in branch 0 remain scoped to branch 0.
        let scoped = JailMatcher::compile(
            &[
                r"(?i)denied from <HOST>$".into(),
                r"EXACT from <HOST>$".into(),
            ],
            &[],
            4096,
        )
        .unwrap();
        assert!(scoped.uses_combined_fail());
        assert_eq!(
            scoped.match_line("DENIED from 203.0.113.20"),
            Some("203.0.113.20".parse().unwrap())
        );
        assert_eq!(scoped.match_line("exact from 203.0.113.20"), None);
        assert_eq!(
            scoped.match_line("EXACT from 203.0.113.20"),
            Some("203.0.113.20".parse().unwrap())
        );
    }
}
