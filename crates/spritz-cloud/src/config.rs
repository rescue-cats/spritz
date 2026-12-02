use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use spritz_proto::feed::{
    parse_ed25519_public_key, validate_feed_id, FeedPolicy, DEFAULT_MAX_FEED_BYTES,
    DEFAULT_MAX_FEED_ENTRIES, DEFAULT_MIN_V4_PREFIX, DEFAULT_MIN_V6_PREFIX, HARD_MIN_V4_PREFIX,
    HARD_MIN_V6_PREFIX,
};

pub const DEFAULT_CLOUD_CONFIG_PATH: &str = "/etc/spritz/cloud.toml";
pub const DEFAULT_FEEDS_DIR: &str = "/var/lib/spritz/feeds";
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCloudConfig {
    #[serde(default)]
    global: RawGlobal,
    #[serde(default)]
    feeds: BTreeMap<String, RawFeedSource>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGlobal {
    output_dir: Option<PathBuf>,
    request_timeout: Option<String>,
    default_interval: Option<String>,
    ca_cert: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFeedSource {
    #[serde(default = "default_true")]
    enabled: bool,
    url: String,
    signature_url: Option<String>,
    public_key: Option<String>,
    feed_id: Option<String>,
    interval: Option<String>,
    filename: Option<String>,
    min_v4_prefix: Option<u8>,
    min_v6_prefix: Option<u8>,
    max_entries: Option<usize>,
    max_file_bytes: Option<usize>,
    bearer_token: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct FeedSourceConfig {
    pub name: String,
    pub url: String,
    pub signature_url: Option<String>,
    pub interval: Duration,
    pub output_path: PathBuf,
    pub policy: FeedPolicy,
    pub bearer_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CloudConfig {
    pub output_dir: PathBuf,
    pub request_timeout: Duration,
    pub ca_cert: Option<PathBuf>,
    pub feeds: Vec<FeedSourceConfig>,
}

impl CloudConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read cloud config '{}': {e}", path.display()))?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        Self::parse_toml_inner(&raw, base_dir)
    }

    #[cfg(test)]
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        Self::parse_toml_inner(input, None)
    }

    fn parse_toml_inner(input: &str, base_dir: Option<&Path>) -> Result<Self, String> {
        let parsed: RawCloudConfig =
            toml::from_str(input).map_err(|e| format!("failed to parse cloud TOML config: {e}"))?;

        let output_dir = parsed
            .global
            .output_dir
            .unwrap_or_else(|| PathBuf::from(DEFAULT_FEEDS_DIR));
        if output_dir.as_os_str().is_empty() {
            return Err("global.output_dir cannot be empty".into());
        }

        let ca_cert = match parsed.global.ca_cert {
            Some(p) => {
                if p.as_os_str().is_empty() {
                    return Err("global.ca_cert cannot be empty".into());
                }
                let resolved = if p.is_relative() {
                    match base_dir {
                        Some(base) => base.join(p),
                        None => p,
                    }
                } else {
                    p
                };
                Some(resolved)
            }
            None => None,
        };

        let request_timeout = match parsed.global.request_timeout.as_deref() {
            Some(s) => parse_duration_nonzero(s, "global.request_timeout")?,
            None => Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        };
        let default_interval = match parsed.global.default_interval.as_deref() {
            Some(s) => parse_duration_nonzero(s, "global.default_interval")?,
            None => Duration::from_secs(DEFAULT_SYNC_INTERVAL_SECS),
        };

        let mut feeds = Vec::new();
        for (name, raw) in parsed.feeds {
            if !raw.enabled {
                continue;
            }
            validate_safe_name(&name, "feed name")?;
            validate_https_url(&raw.url, &format!("feeds.{name}.url"))?;
            if let Some(ref sig_url) = raw.signature_url {
                validate_https_url(sig_url, &format!("feeds.{name}.signature_url"))?;
            }
            if raw.public_key.is_some() && raw.signature_url.is_none() {
                return Err(format!(
                    "feeds.{name}: 'public_key' requires 'signature_url'"
                ));
            }
            let public_key_hex = match raw.public_key {
                Some(pk) => {
                    let trimmed = pk.trim().to_string();
                    parse_ed25519_public_key(&trimmed)
                        .map_err(|e| format!("feeds.{name}.public_key: {e}"))?;
                    Some(trimmed)
                }
                None => None,
            };
            let feed_id = raw.feed_id.unwrap_or_else(|| name.clone());
            validate_feed_id(&feed_id).map_err(|e| format!("feeds.{name}.feed_id: {e}"))?;

            let interval = match raw.interval.as_deref() {
                Some(s) => parse_duration_nonzero(s, &format!("feeds.{name}.interval"))?,
                None => default_interval,
            };

            let filename = match raw.filename {
                Some(f) => {
                    validate_filename(&f, &format!("feeds.{name}.filename"))?;
                    f
                }
                None => format!("{name}.list"),
            };

            let min_v4_prefix = raw.min_v4_prefix.unwrap_or(DEFAULT_MIN_V4_PREFIX);
            if !(HARD_MIN_V4_PREFIX..=32).contains(&min_v4_prefix) {
                return Err(format!(
                    "feeds.{name}.min_v4_prefix must be in {HARD_MIN_V4_PREFIX}..=32"
                ));
            }
            let min_v6_prefix = raw.min_v6_prefix.unwrap_or(DEFAULT_MIN_V6_PREFIX);
            if !(HARD_MIN_V6_PREFIX..=128).contains(&min_v6_prefix) {
                return Err(format!(
                    "feeds.{name}.min_v6_prefix must be in {HARD_MIN_V6_PREFIX}..=128"
                ));
            }
            let max_entries = raw.max_entries.unwrap_or(DEFAULT_MAX_FEED_ENTRIES);
            if max_entries == 0 {
                return Err(format!("feeds.{name}.max_entries must be >= 1"));
            }
            let max_file_bytes = raw.max_file_bytes.unwrap_or(DEFAULT_MAX_FEED_BYTES);
            if max_file_bytes < 1024 {
                return Err(format!("feeds.{name}.max_file_bytes must be >= 1024"));
            }

            feeds.push(FeedSourceConfig {
                name,
                url: raw.url,
                signature_url: raw.signature_url,
                interval,
                output_path: output_dir.join(filename),
                policy: FeedPolicy {
                    feed_id: Some(feed_id),
                    min_v4_prefix,
                    min_v6_prefix,
                    max_entries,
                    max_file_bytes,
                    max_age: None,
                    public_key_hex,
                },
                bearer_token: raw.bearer_token,
            });
        }

        Ok(CloudConfig {
            output_dir,
            request_timeout,
            ca_cert,
            feeds,
        })
    }
}

fn validate_safe_name(s: &str, field: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || s.starts_with('.')
        || s.contains("..")
    {
        return Err(format!("invalid {field} '{s}'"));
    }
    Ok(())
}

fn validate_filename(s: &str, field: &str) -> Result<(), String> {
    if s.is_empty()
        || s.len() > 128
        || s.contains('/')
        || s.contains('\\')
        || s.contains("..")
        || s.starts_with('.')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {field} '{s}'"));
    }
    Ok(())
}

fn validate_https_url(url: &str, field: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://")
        && trimmed.len() > "https://".len()
        && !trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Ok(());
    }
    Err(format!(
        "{field} must be a valid https:// URL (plain http:// is never allowed)"
    ))
}

pub fn parse_duration_nonzero(raw: &str, field: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("{field}: duration cannot be empty"));
    }
    let mut total: u64 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return Err(format!("{field}: invalid duration '{raw}'"));
        }
        let num: u64 = s[start..i]
            .parse()
            .map_err(|_| format!("{field}: duration overflow in '{raw}'"))?;
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult: u64 = match &s[unit_start..i] {
            "" | "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            other => {
                return Err(format!(
                    "{field}: unsupported duration unit '{other}' in '{raw}'"
                ))
            }
        };
        total = total
            .checked_add(
                num.checked_mul(mult)
                    .ok_or_else(|| format!("{field}: duration overflow in '{raw}'"))?,
            )
            .ok_or_else(|| format!("{field}: duration overflow in '{raw}'"))?;
    }
    if total == 0 {
        return Err(format!("{field}: duration must be > 0"));
    }
    Ok(Duration::from_secs(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloud_config_and_enforces_https_and_filename_safety() {
        let cfg = CloudConfig::from_toml_str(
            r#"
[global]
output_dir = "/tmp/feeds"
request_timeout = "15s"
default_interval = "2h"

[feeds.spamhaus]
url = "https://example.invalid/drop.txt"
interval = "6h"
"#,
        )
        .unwrap();
        assert_eq!(cfg.feeds.len(), 1);
        assert_eq!(
            cfg.feeds[0].output_path,
            PathBuf::from("/tmp/feeds/spamhaus.list")
        );
        assert_eq!(cfg.feeds[0].interval, Duration::from_secs(6 * 3600));

        // Always reject plain HTTP (and reject removed allow_insecure_http key)
        assert!(CloudConfig::from_toml_str(
            r#"
[feeds.bad]
url = "http://example.invalid/drop.txt"
"#
        )
        .is_err());
        assert!(CloudConfig::from_toml_str(
            r#"
[feeds.bad]
url = "http://example.invalid/drop.txt"
allow_insecure_http = true
"#
        )
        .is_err());

        // Reject path traversal in filename
        assert!(CloudConfig::from_toml_str(
            r#"
[feeds.traversal]
url = "https://example.invalid/drop.txt"
filename = "../evil.list"
"#
        )
        .is_err());
    }
}
