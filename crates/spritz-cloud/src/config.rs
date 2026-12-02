use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::ValueEnum;
use serde::Deserialize;
use spritz_proto::feed::{
    parse_ed25519_public_keys, validate_feed_id, FeedPolicy, DEFAULT_MAX_FEED_BYTES,
    DEFAULT_MAX_FEED_ENTRIES, DEFAULT_MIN_V4_PREFIX, DEFAULT_MIN_V6_PREFIX, HARD_MIN_V4_PREFIX,
    HARD_MIN_V6_PREFIX,
};
use spritz_proto::ipc::{validate_node_id, MAX_SIGNAL_BATCH_EVENTS};
use spritz_proto::util::{parse_duration_nonzero, read_regular_utf8_file_bounded};

pub const DEFAULT_CLOUD_CONFIG_PATH: &str = "/etc/spritz/cloud.toml";
pub const DEFAULT_FEEDS_DIR: &str = "/var/lib/spritz/feeds";
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_WEBHOOK_MAX_PER_MINUTE: u32 = 30;
pub const DEFAULT_UPSTREAM_FLUSH_SECS: u64 = 30;
pub const DEFAULT_UPSTREAM_MAX_BATCH: usize = 50;
const MAX_WEBHOOK_PER_MINUTE: u32 = 600;
const MAX_CLOUD_CONFIG_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookFormat {
    #[default]
    Json,
    Slack,
    Discord,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookEventKind {
    Ban,
    Status,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCloudConfig {
    #[serde(default)]
    global: RawGlobal,
    #[serde(default)]
    feeds: BTreeMap<String, RawFeedSource>,
    #[serde(default)]
    webhooks: BTreeMap<String, RawWebhook>,
    upstream: Option<RawUpstream>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    #[serde(default = "default_true")]
    enabled: bool,
    url: String,
    node_id: Option<String>,
    bearer_token: Option<String>,
    #[serde(default)]
    events: Vec<WebhookEventKind>,
    #[serde(default)]
    jails: Vec<String>,
    min_strike: Option<u32>,
    flush_interval: Option<String>,
    max_batch_size: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebhook {
    #[serde(default = "default_true")]
    enabled: bool,
    url: String,
    #[serde(default)]
    format: WebhookFormat,
    #[serde(default)]
    events: Vec<WebhookEventKind>,
    #[serde(default)]
    jails: Vec<String>,
    min_strike: Option<u32>,
    max_per_minute: Option<u32>,
    bearer_token: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGlobal {
    output_dir: Option<PathBuf>,
    request_timeout: Option<String>,
    default_interval: Option<String>,
    ca_cert: Option<PathBuf>,
    log_format: Option<LogFormat>,
    signal_socket: Option<PathBuf>,
    state_path: Option<PathBuf>,
    metrics_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFeedSource {
    #[serde(default = "default_true")]
    enabled: bool,
    url: String,
    signature_url: Option<String>,
    public_key: Option<String>,
    #[serde(default)]
    public_keys: Vec<String>,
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
pub struct WebhookConfig {
    pub name: String,
    pub url: String,
    pub format: WebhookFormat,
    pub events: Vec<WebhookEventKind>,
    pub jails: Vec<String>,
    pub min_strike: u32,
    pub max_per_minute: u32,
    pub bearer_token: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub url: String,
    pub node_id: Option<String>,
    pub bearer_token: Option<String>,
    pub events: Vec<WebhookEventKind>,
    pub jails: Vec<String>,
    pub min_strike: u32,
    pub flush_interval: Duration,
    pub max_batch_size: usize,
}

#[derive(Debug, Clone)]
pub struct CloudConfig {
    pub output_dir: PathBuf,
    pub request_timeout: Duration,
    pub ca_cert: Option<PathBuf>,
    pub log_format: LogFormat,
    pub signal_socket: Option<PathBuf>,
    pub state_path: Option<PathBuf>,
    pub metrics_path: Option<PathBuf>,
    pub feeds: Vec<FeedSourceConfig>,
    pub webhooks: Vec<WebhookConfig>,
    pub upstream: Option<UpstreamConfig>,
}

impl CloudConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = read_regular_utf8_file_bounded(path, MAX_CLOUD_CONFIG_BYTES, "cloud config")?;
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
        let log_format = parsed.global.log_format.unwrap_or_default();
        let signal_socket = match parsed.global.signal_socket {
            Some(p) => {
                if p.as_os_str().is_empty() {
                    return Err("global.signal_socket cannot be empty".into());
                }
                Some(p)
            }
            None => None,
        };
        let state_path = match parsed.global.state_path {
            Some(p) => {
                if p.as_os_str().is_empty() {
                    return Err("global.state_path cannot be empty".into());
                }
                Some(p)
            }
            None => None,
        };
        let metrics_path = match parsed.global.metrics_path {
            Some(p) => {
                if p.as_os_str().is_empty() {
                    return Err("global.metrics_path cannot be empty".into());
                }
                Some(p)
            }
            None => None,
        };

        let mut feeds = Vec::new();
        for (name, raw) in parsed.feeds {
            if !raw.enabled {
                continue;
            }
            validate_feed_id(&name).map_err(|e| format!("invalid feed name '{name}': {e}"))?;
            validate_https_url(&raw.url, &format!("feeds.{name}.url"))?;
            if let Some(ref sig_url) = raw.signature_url {
                validate_https_url(sig_url, &format!("feeds.{name}.signature_url"))?;
            }
            if raw.public_key.is_some() && !raw.public_keys.is_empty() {
                return Err(format!(
                    "feeds.{name}: specify either 'public_key' or 'public_keys', not both"
                ));
            }
            let raw_keys: Vec<String> = if let Some(pk) = raw.public_key {
                vec![pk.trim().to_ascii_lowercase()]
            } else {
                raw.public_keys
                    .into_iter()
                    .map(|k| k.trim().to_ascii_lowercase())
                    .collect()
            };
            if !raw_keys.is_empty() && raw.signature_url.is_none() {
                return Err(format!(
                    "feeds.{name}: 'public_key'/'public_keys' requires 'signature_url'"
                ));
            }
            if !raw_keys.is_empty() {
                parse_ed25519_public_keys(&raw_keys)
                    .map_err(|e| format!("feeds.{name}.public_keys: {e}"))?;
            }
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
                    public_keys_hex: raw_keys,
                },
                bearer_token: raw.bearer_token,
            });
        }

        let mut webhooks = Vec::new();
        for (name, raw) in parsed.webhooks {
            if !raw.enabled {
                continue;
            }
            validate_feed_id(&name).map_err(|e| format!("invalid webhook name '{name}': {e}"))?;
            validate_https_url(&raw.url, &format!("webhooks.{name}.url"))?;
            if let Some(ref token) = raw.bearer_token {
                if token.is_empty() || token.bytes().any(|b| b.is_ascii_control()) {
                    return Err(format!(
                        "webhooks.{name}.bearer_token must be non-empty without control characters"
                    ));
                }
            }
            let events = if raw.events.is_empty() {
                vec![WebhookEventKind::Ban]
            } else {
                raw.events
            };
            let min_strike = raw.min_strike.unwrap_or(1);
            if min_strike == 0 {
                return Err(format!("webhooks.{name}.min_strike must be >= 1"));
            }
            let max_per_minute = raw.max_per_minute.unwrap_or(DEFAULT_WEBHOOK_MAX_PER_MINUTE);
            if !(1..=MAX_WEBHOOK_PER_MINUTE).contains(&max_per_minute) {
                return Err(format!(
                    "webhooks.{name}.max_per_minute must be in 1..={MAX_WEBHOOK_PER_MINUTE}"
                ));
            }
            webhooks.push(WebhookConfig {
                name,
                url: raw.url,
                format: raw.format,
                events,
                jails: raw.jails,
                min_strike,
                max_per_minute,
                bearer_token: raw.bearer_token,
            });
        }

        if !webhooks.is_empty() && signal_socket.is_none() {
            return Err(
                "enabled [webhooks.*] require global.signal_socket to receive IPC events from spritz"
                    .into(),
            );
        }

        let upstream = match parsed.upstream {
            Some(raw) if raw.enabled => {
                validate_https_url(&raw.url, "upstream.url")?;
                if let Some(ref node_id) = raw.node_id {
                    validate_node_id(node_id).map_err(|e| format!("upstream.node_id: {e}"))?;
                }
                if let Some(ref token) = raw.bearer_token {
                    if token.is_empty() || token.bytes().any(|b| b.is_ascii_control()) {
                        return Err(
                            "upstream.bearer_token must be non-empty without control characters"
                                .into(),
                        );
                    }
                }
                let events = if raw.events.is_empty() {
                    vec![WebhookEventKind::Ban]
                } else {
                    raw.events
                };
                let min_strike = raw.min_strike.unwrap_or(1);
                if min_strike == 0 {
                    return Err("upstream.min_strike must be >= 1".into());
                }
                let flush_interval = match raw.flush_interval.as_deref() {
                    Some(s) => parse_duration_nonzero(s, "upstream.flush_interval")?,
                    None => Duration::from_secs(DEFAULT_UPSTREAM_FLUSH_SECS),
                };
                let max_batch_size = raw.max_batch_size.unwrap_or(DEFAULT_UPSTREAM_MAX_BATCH);
                if !(1..=MAX_SIGNAL_BATCH_EVENTS).contains(&max_batch_size) {
                    return Err(format!(
                        "upstream.max_batch_size must be in 1..={MAX_SIGNAL_BATCH_EVENTS}"
                    ));
                }
                if signal_socket.is_none() {
                    return Err(
                        "enabled [upstream] requires global.signal_socket to receive IPC events from spritz"
                            .into(),
                    );
                }
                Some(UpstreamConfig {
                    url: raw.url,
                    node_id: raw.node_id,
                    bearer_token: raw.bearer_token,
                    events,
                    jails: raw.jails,
                    min_strike,
                    flush_interval,
                    max_batch_size,
                })
            }
            _ => None,
        };

        Ok(CloudConfig {
            output_dir,
            request_timeout,
            ca_cert,
            log_format,
            signal_socket,
            state_path,
            metrics_path,
            feeds,
            webhooks,
            upstream,
        })
    }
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

    #[test]
    fn parses_upstream_and_observability_paths_and_enforces_validation() {
        let cfg = CloudConfig::from_toml_str(
            r#"
[global]
output_dir = "/tmp/feeds"
signal_socket = "/run/spritz/signals.sock"
state_path = "/run/spritz/cloud-status.json"
metrics_path = "/var/lib/node_exporter/textfile_collector/spritz-cloud.prom"

[upstream]
enabled = true
url = "https://hub.example.invalid/v1/signals"
node_id = "edge-01.prod"
bearer_token = "tok_live_123"
events = ["ban", "status"]
jails = ["sshd"]
min_strike = 2
flush_interval = "15s"
max_batch_size = 100
"#,
        )
        .unwrap();
        assert_eq!(
            cfg.state_path,
            Some(PathBuf::from("/run/spritz/cloud-status.json"))
        );
        assert_eq!(
            cfg.metrics_path,
            Some(PathBuf::from(
                "/var/lib/node_exporter/textfile_collector/spritz-cloud.prom"
            ))
        );
        let up = cfg.upstream.unwrap();
        assert_eq!(up.url, "https://hub.example.invalid/v1/signals");
        assert_eq!(up.node_id.as_deref(), Some("edge-01.prod"));
        assert_eq!(up.flush_interval, Duration::from_secs(15));
        assert_eq!(up.max_batch_size, 100);
        assert_eq!(up.min_strike, 2);

        // Upstream requires signal_socket when enabled
        assert!(CloudConfig::from_toml_str(
            r#"
[upstream]
enabled = true
url = "https://hub.example.invalid/v1/signals"
"#
        )
        .is_err());

        // Upstream rejects plain HTTP, bad node_id, and over-limit batch size
        assert!(CloudConfig::from_toml_str(
            r#"
[global]
signal_socket = "/run/spritz/signals.sock"
[upstream]
enabled = true
url = "http://hub.example.invalid/v1/signals"
"#
        )
        .is_err());
        assert!(CloudConfig::from_toml_str(
            r#"
[global]
signal_socket = "/run/spritz/signals.sock"
[upstream]
enabled = true
url = "https://hub.example.invalid/v1/signals"
node_id = "../evil"
"#
        )
        .is_err());
        assert!(CloudConfig::from_toml_str(
            r#"
[global]
signal_socket = "/run/spritz/signals.sock"
[upstream]
enabled = true
url = "https://hub.example.invalid/v1/signals"
max_batch_size = 5000
"#
        )
        .is_err());
    }
}
