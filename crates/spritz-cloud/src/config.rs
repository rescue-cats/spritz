use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::ValueEnum;
use serde::Deserialize;
use spritz_proto::feed::{
    parse_ed25519_public_keys, validate_feed_id, FeedPolicy, DEFAULT_MAX_FEED_BYTES,
    DEFAULT_MAX_FEED_ENTRIES, DEFAULT_MIN_V4_PREFIX, DEFAULT_MIN_V6_PREFIX, HARD_MIN_V4_PREFIX,
    HARD_MIN_V6_PREFIX,
};
use spritz_proto::ipc::{validate_node_id, IpcEvent, MAX_SIGNAL_BATCH_EVENTS};
use spritz_proto::util::{parse_duration_nonzero, read_regular_utf8_file_bounded_with_mode};

pub const DEFAULT_CLOUD_CONFIG_PATH: &str = "/etc/spritz/cloud.toml";
pub const DEFAULT_FEEDS_DIR: &str = "/var/lib/spritz/feeds";
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_WEBHOOK_MAX_PER_MINUTE: u32 = 30;
pub const DEFAULT_UPSTREAM_FLUSH_SECS: u64 = 30;
pub const DEFAULT_UPSTREAM_MAX_BATCH: usize = 50;
const MAX_WEBHOOK_PER_MINUTE: u32 = 600;
const MAX_CLOUD_CONFIG_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOKEN_FILE_BYTES: usize = 4096;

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
    Ntfy,
}

impl WebhookFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            WebhookFormat::Json => "json",
            WebhookFormat::Slack => "slack",
            WebhookFormat::Discord => "discord",
            WebhookFormat::Ntfy => "ntfy",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamCompression {
    #[default]
    None,
    Gzip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookEventKind {
    Ban,
    Status,
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    #[serde(default = "default_true")]
    enabled: bool,
    url: String,
    node_id: Option<String>,
    bearer_token: Option<String>,
    bearer_token_file: Option<PathBuf>,
    #[serde(default)]
    compress: UpstreamCompression,
    #[serde(default)]
    events: Vec<WebhookEventKind>,
    #[serde(default)]
    jails: Vec<String>,
    min_strike: Option<u32>,
    flush_interval: Option<String>,
    max_batch_size: Option<usize>,
}

#[derive(Deserialize)]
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
    bearer_token_file: Option<PathBuf>,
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

#[derive(Deserialize)]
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
    bearer_token_file: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone)]
pub struct FeedSourceConfig {
    pub name: String,
    pub url: String,
    pub signature_url: Option<String>,
    pub interval: Duration,
    pub output_path: PathBuf,
    pub policy: FeedPolicy,
    pub bearer_token: Option<String>,
}

impl fmt::Debug for FeedSourceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedSourceConfig")
            .field("name", &self.name)
            .field("url", &crate::sync::redact_url_for_log(&self.url))
            .field(
                "signature_url",
                &self
                    .signature_url
                    .as_deref()
                    .map(crate::sync::redact_url_for_log),
            )
            .field("interval", &self.interval)
            .field("output_path", &self.output_path)
            .field("policy", &self.policy)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone)]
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

impl fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("name", &self.name)
            .field("url", &crate::sync::redact_url_for_log(&self.url))
            .field("format", &self.format)
            .field("events", &self.events)
            .field("jails", &self.jails)
            .field("min_strike", &self.min_strike)
            .field("max_per_minute", &self.max_per_minute)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct UpstreamConfig {
    pub url: String,
    pub node_id: Option<String>,
    pub bearer_token: Option<String>,
    pub compress: UpstreamCompression,
    pub events: Vec<WebhookEventKind>,
    pub jails: Vec<String>,
    pub min_strike: u32,
    pub flush_interval: Duration,
    pub max_batch_size: usize,
}

impl fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("url", &crate::sync::redact_url_for_log(&self.url))
            .field("node_id", &self.node_id)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("compress", &self.compress)
            .field("events", &self.events)
            .field("jails", &self.jails)
            .field("min_strike", &self.min_strike)
            .field("flush_interval", &self.flush_interval)
            .field("max_batch_size", &self.max_batch_size)
            .finish()
    }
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
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct WebhookTestContext {
    pub request_timeout: Duration,
    pub ca_cert: Option<PathBuf>,
    pub webhook: WebhookConfig,
    pub warnings: Vec<String>,
}

impl CloudConfig {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let (raw, mode) =
            read_regular_utf8_file_bounded_with_mode(path, MAX_CLOUD_CONFIG_BYTES, "cloud config")?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        Self::parse_toml_inner(&raw, base_dir, Some((path, mode)))
    }

    /// Load a single `[webhooks.<name>]` definition for `spritz-cloud test-webhook`, allowing
    /// operators to test a configured webhook even while `enabled = false` or before wiring
    /// `global.signal_socket`.
    pub fn load_for_webhook_test(
        path: &Path,
        webhook_name: &str,
    ) -> Result<WebhookTestContext, String> {
        let (raw, mode) =
            read_regular_utf8_file_bounded_with_mode(path, MAX_CLOUD_CONFIG_BYTES, "cloud config")?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        Self::parse_webhook_for_test_inner(&raw, base_dir, webhook_name, Some((path, mode)))
    }

    #[cfg(test)]
    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        Self::parse_toml_inner(input, None, None)
    }

    fn parse_webhook_for_test_inner(
        input: &str,
        base_dir: Option<&Path>,
        webhook_name: &str,
        file_meta: Option<(&Path, Option<u32>)>,
    ) -> Result<WebhookTestContext, String> {
        let mut parsed: RawCloudConfig =
            toml::from_str(input).map_err(|e| format!("failed to parse cloud TOML config: {e}"))?;
        let ca_cert = resolve_optional_path(parsed.global.ca_cert, base_dir, "global.ca_cert")?;
        let request_timeout = match parsed.global.request_timeout.as_deref() {
            Some(s) => parse_duration_nonzero(s, "global.request_timeout")?,
            None => Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        };
        let Some(raw) = parsed.webhooks.remove(webhook_name) else {
            return Err(format!(
                "webhook '{webhook_name}' not found in [webhooks.*]"
            ));
        };
        let mut warnings = Vec::new();
        let has_inline_token = raw.bearer_token.is_some();
        let webhook = parse_webhook_entry(webhook_name.to_string(), raw, base_dir, &mut warnings)?;
        if has_inline_token {
            warn_world_readable_config(file_meta, &mut warnings);
        }
        Ok(WebhookTestContext {
            request_timeout,
            ca_cert,
            webhook,
            warnings,
        })
    }

    fn parse_toml_inner(
        input: &str,
        base_dir: Option<&Path>,
        file_meta: Option<(&Path, Option<u32>)>,
    ) -> Result<Self, String> {
        let parsed: RawCloudConfig =
            toml::from_str(input).map_err(|e| format!("failed to parse cloud TOML config: {e}"))?;

        let output_dir = parsed
            .global
            .output_dir
            .unwrap_or_else(|| PathBuf::from(DEFAULT_FEEDS_DIR));
        if output_dir.as_os_str().is_empty() {
            return Err("global.output_dir cannot be empty".into());
        }

        let ca_cert = resolve_optional_path(parsed.global.ca_cert, base_dir, "global.ca_cert")?;

        let request_timeout = match parsed.global.request_timeout.as_deref() {
            Some(s) => parse_duration_nonzero(s, "global.request_timeout")?,
            None => Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        };
        let default_interval = match parsed.global.default_interval.as_deref() {
            Some(s) => parse_duration_nonzero(s, "global.default_interval")?,
            None => Duration::from_secs(DEFAULT_SYNC_INTERVAL_SECS),
        };
        let log_format = parsed.global.log_format.unwrap_or_default();
        let signal_socket =
            validate_optional_nonempty_path(parsed.global.signal_socket, "global.signal_socket")?;
        let state_path =
            validate_optional_nonempty_path(parsed.global.state_path, "global.state_path")?;
        let metrics_path =
            validate_optional_nonempty_path(parsed.global.metrics_path, "global.metrics_path")?;

        let mut warnings = Vec::new();
        let mut has_inline_token = false;
        let mut feeds = Vec::new();
        let mut claimed_paths: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::new();
        for (name, raw) in parsed.feeds {
            if !raw.enabled {
                continue;
            }
            validate_feed_id(&name).map_err(|e| format!("invalid feed name '{name}': {e}"))?;
            let url = validate_https_url(&raw.url, &format!("feeds.{name}.url"))?;
            let signature_url = match raw.signature_url {
                Some(ref sig_url) => Some(validate_https_url(
                    sig_url,
                    &format!("feeds.{name}.signature_url"),
                )?),
                None => None,
            };
            if raw.bearer_token.is_some() {
                has_inline_token = true;
            }
            let bearer_token = resolve_bearer_token(
                raw.bearer_token,
                raw.bearer_token_file,
                base_dir,
                &format!("feeds.{name}"),
                &mut warnings,
            )?;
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
            if !raw_keys.is_empty() && signature_url.is_none() {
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

            let output_path = output_dir.join(&filename);
            if !claimed_paths.insert(output_path.clone()) {
                return Err(format!(
                    "feeds.{name}: output path '{}' collides with another configured feed or signature file",
                    output_path.display()
                ));
            }
            if signature_url.is_some() {
                let sig_path = spritz_proto::feed::signature_path_for(&output_path);
                if !claimed_paths.insert(sig_path.clone()) {
                    return Err(format!(
                        "feeds.{name}: signature path '{}' collides with another configured feed file",
                        sig_path.display()
                    ));
                }
            }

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
            const HARD_MAX_FEED_ENTRIES: usize = 2_000_000;
            const HARD_MAX_FEED_BYTES: usize = 64 * 1024 * 1024;
            let max_entries = raw.max_entries.unwrap_or(DEFAULT_MAX_FEED_ENTRIES);
            if !(1..=HARD_MAX_FEED_ENTRIES).contains(&max_entries) {
                return Err(format!(
                    "feeds.{name}.max_entries must be in 1..={HARD_MAX_FEED_ENTRIES}"
                ));
            }
            let max_file_bytes = raw.max_file_bytes.unwrap_or(DEFAULT_MAX_FEED_BYTES);
            if !(1024..=HARD_MAX_FEED_BYTES).contains(&max_file_bytes) {
                return Err(format!(
                    "feeds.{name}.max_file_bytes must be in 1024..={HARD_MAX_FEED_BYTES}"
                ));
            }

            feeds.push(FeedSourceConfig {
                name,
                url,
                signature_url,
                interval,
                output_path,
                policy: FeedPolicy {
                    feed_id: Some(feed_id),
                    min_v4_prefix,
                    min_v6_prefix,
                    max_entries,
                    max_file_bytes,
                    max_age: None,
                    public_keys_hex: raw_keys,
                },
                bearer_token,
            });
        }

        let mut webhooks = Vec::new();
        for (name, raw) in parsed.webhooks {
            if !raw.enabled {
                continue;
            }
            if raw.bearer_token.is_some() {
                has_inline_token = true;
            }
            webhooks.push(parse_webhook_entry(name, raw, base_dir, &mut warnings)?);
        }

        if !webhooks.is_empty() && signal_socket.is_none() {
            return Err(
                "enabled [webhooks.*] require global.signal_socket to receive IPC events from spritz"
                    .into(),
            );
        }

        let upstream = match parsed.upstream {
            Some(raw) if raw.enabled => {
                let url = validate_https_url(&raw.url, "upstream.url")?;
                if let Some(ref node_id) = raw.node_id {
                    validate_node_id(node_id).map_err(|e| format!("upstream.node_id: {e}"))?;
                }
                if raw.bearer_token.is_some() {
                    has_inline_token = true;
                }
                let bearer_token = resolve_bearer_token(
                    raw.bearer_token,
                    raw.bearer_token_file,
                    base_dir,
                    "upstream",
                    &mut warnings,
                )?;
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
                    url,
                    node_id: raw.node_id,
                    bearer_token,
                    compress: raw.compress,
                    events,
                    jails: raw.jails,
                    min_strike,
                    flush_interval,
                    max_batch_size,
                })
            }
            _ => None,
        };

        if has_inline_token {
            warn_world_readable_config(file_meta, &mut warnings);
        }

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
            warnings,
        })
    }
}

fn resolve_optional_path(
    path: Option<PathBuf>,
    base_dir: Option<&Path>,
    field: &str,
) -> Result<Option<PathBuf>, String> {
    match path {
        Some(p) => {
            if p.as_os_str().is_empty() {
                return Err(format!("{field} cannot be empty"));
            }
            let resolved = if p.is_relative() {
                match base_dir {
                    Some(base) => base.join(p),
                    None => p,
                }
            } else {
                p
            };
            Ok(Some(resolved))
        }
        None => Ok(None),
    }
}

pub fn matches_event_filter(
    event: &IpcEvent,
    events: &[WebhookEventKind],
    jails: &[String],
    min_strike: u32,
) -> bool {
    match event {
        IpcEvent::Ban { jail, strike, .. } => {
            if !events.contains(&WebhookEventKind::Ban) {
                return false;
            }
            if *strike < min_strike {
                return false;
            }
            if !jails.is_empty() && !jails.iter().any(|j| j == jail) {
                return false;
            }
            true
        }
        IpcEvent::StatusSnapshot { .. } => events.contains(&WebhookEventKind::Status),
    }
}

fn validate_optional_nonempty_path(
    path: Option<PathBuf>,
    field: &str,
) -> Result<Option<PathBuf>, String> {
    match path {
        Some(p) if p.as_os_str().is_empty() => Err(format!("{field} cannot be empty")),
        other => Ok(other),
    }
}

fn warn_world_readable_config(file_meta: Option<(&Path, Option<u32>)>, warnings: &mut Vec<String>) {
    if let Some((path, Some(mode))) = file_meta {
        if mode & 0o004 != 0 {
            warnings.push(format!(
                "cloud config '{}' contains inline bearer_token and is world-readable (mode {:04o}); restrict permissions with chmod 0600 or 0640",
                path.display(),
                mode
            ));
        }
    }
}

fn validate_bearer_token_value(token: &str, field: &str) -> Result<(), String> {
    if token.is_empty()
        || token.len() > MAX_TOKEN_FILE_BYTES
        || !token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(format!(
            "{field} must be 1..={MAX_TOKEN_FILE_BYTES} bytes of printable ASCII without whitespace or control characters"
        ));
    }
    Ok(())
}

fn resolve_bearer_token(
    inline: Option<String>,
    file: Option<PathBuf>,
    base_dir: Option<&Path>,
    section: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<String>, String> {
    if inline.is_some() && file.is_some() {
        return Err(format!(
            "{section}: specify either 'bearer_token' or 'bearer_token_file', not both"
        ));
    }
    if let Some(token) = inline {
        validate_bearer_token_value(&token, &format!("{section}.bearer_token"))?;
        return Ok(Some(token));
    }
    if let Some(resolved) =
        resolve_optional_path(file, base_dir, &format!("{section}.bearer_token_file"))?
    {
        let label = format!("{section}.bearer_token_file");
        let (raw, mode) =
            read_regular_utf8_file_bounded_with_mode(&resolved, MAX_TOKEN_FILE_BYTES, &label)?;
        let token = raw.trim_end_matches(['\r', '\n']);
        validate_bearer_token_value(token, &label)?;
        if let Some(mode) = mode {
            if mode & 0o004 != 0 {
                warnings.push(format!(
                    "{label} '{}' is world-readable (mode {:04o}); restrict permissions with chmod 0600 or 0640",
                    resolved.display(),
                    mode
                ));
            }
        }
        return Ok(Some(token.to_string()));
    }
    Ok(None)
}

fn parse_webhook_entry(
    name: String,
    raw: RawWebhook,
    base_dir: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<WebhookConfig, String> {
    validate_feed_id(&name).map_err(|e| format!("invalid webhook name '{name}': {e}"))?;
    let url = validate_https_url(&raw.url, &format!("webhooks.{name}.url"))?;
    let bearer_token = resolve_bearer_token(
        raw.bearer_token,
        raw.bearer_token_file,
        base_dir,
        &format!("webhooks.{name}"),
        warnings,
    )?;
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
    Ok(WebhookConfig {
        name,
        url,
        format: raw.format,
        events,
        jails: raw.jails,
        min_strike,
        max_per_minute,
        bearer_token,
    })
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

fn validate_https_url(url: &str, field: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(format!(
            "{field} must be a valid https:// URL (plain http:// is never allowed)"
        ));
    }
    let parsed: ureq::http::Uri = trimmed.parse().map_err(|_| {
        format!("{field} must be a valid https:// URL (plain http:// is never allowed)")
    })?;
    if parsed.scheme_str() == Some("https") && parsed.host().is_some_and(|h| !h.is_empty()) {
        return Ok(trimmed.to_string());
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

    #[test]
    fn resolves_bearer_token_files_warns_world_readable_and_rejects_bad_secrets() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let feed_tok = dir.path().join("feed.tok");
        let wh_tok = dir.path().join("wh.tok");
        let up_tok = dir.path().join("up.tok");
        std::fs::write(&feed_tok, "feed-secret-123\n").unwrap();
        std::fs::write(&wh_tok, "wh-secret-456\r\n").unwrap();
        std::fs::write(&up_tok, "up-secret-789\n").unwrap();
        std::fs::set_permissions(&feed_tok, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&wh_tok, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&up_tok, std::fs::Permissions::from_mode(0o600)).unwrap();

        let cfg_path = dir.path().join("cloud.toml");
        std::fs::write(
            &cfg_path,
            r#"
[global]
output_dir = "/tmp/feeds"
signal_socket = "/run/spritz/signals.sock"

[feeds.private-hub]
url = "https://hub.example.invalid/feeds/private.list"
bearer_token_file = "feed.tok"

[webhooks.ops-ntfy]
url = "https://ntfy.example.invalid/spritz-alerts"
format = "ntfy"
bearer_token_file = "wh.tok"

[webhooks.disabled-test]
enabled = false
url = "https://ntfy.example.invalid/disabled-topic"
format = "ntfy"
bearer_token_file = "feed.tok"

[upstream]
enabled = true
url = "https://hub.example.invalid/v1/signals"
node_id = "edge-01"
compress = "gzip"
bearer_token_file = "up.tok"
"#,
        )
        .unwrap();

        let cfg = CloudConfig::from_file(&cfg_path).unwrap();
        assert_eq!(
            cfg.feeds[0].bearer_token.as_deref(),
            Some("feed-secret-123")
        );
        assert_eq!(cfg.webhooks.len(), 1);
        assert_eq!(cfg.webhooks[0].format, WebhookFormat::Ntfy);
        assert_eq!(
            cfg.webhooks[0].bearer_token.as_deref(),
            Some("wh-secret-456")
        );
        let up = cfg.upstream.as_ref().unwrap();
        assert_eq!(up.bearer_token.as_deref(), Some("up-secret-789"));
        assert_eq!(up.compress, UpstreamCompression::Gzip);
        assert_eq!(cfg.warnings.len(), 1);
        assert!(cfg.warnings[0].contains("world-readable"));

        // Debug output MUST redact bearer tokens and URL paths/queries
        let dbg_out = format!("{cfg:?}");
        assert!(dbg_out.contains("<redacted>"), "{dbg_out}");
        for secret in [
            "feed-secret-123",
            "wh-secret-456",
            "up-secret-789",
            "spritz-alerts",
            "/v1/signals",
        ] {
            assert!(
                !dbg_out.contains(secret),
                "Debug leaked '{secret}': {dbg_out}"
            );
        }

        // load_for_webhook_test loads even disabled webhooks without requiring signal_socket
        let test_ctx = CloudConfig::load_for_webhook_test(&cfg_path, "disabled-test").unwrap();
        assert_eq!(test_ctx.webhook.name, "disabled-test");
        assert_eq!(test_ctx.webhook.format, WebhookFormat::Ntfy);
        assert_eq!(
            test_ctx.webhook.bearer_token.as_deref(),
            Some("feed-secret-123")
        );
        assert!(CloudConfig::load_for_webhook_test(&cfg_path, "missing").is_err());

        // Reject mutual exclusivity (inline bearer_token + bearer_token_file)
        let both_path = dir.path().join("both.toml");
        std::fs::write(
            &both_path,
            r#"
[feeds.bad]
url = "https://hub.example.invalid/feed.list"
bearer_token = "inline"
bearer_token_file = "feed.tok"
"#,
        )
        .unwrap();
        assert!(CloudConfig::from_file(&both_path).is_err());

        // Reject CRLF header-injection token file
        let crlf_tok = dir.path().join("crlf.tok");
        std::fs::write(&crlf_tok, "good\r\nX-Injected: evil\n").unwrap();
        let crlf_cfg = dir.path().join("crlf.toml");
        std::fs::write(
            &crlf_cfg,
            r#"
[feeds.bad]
url = "https://hub.example.invalid/feed.list"
bearer_token_file = "crlf.tok"
"#,
        )
        .unwrap();
        assert!(CloudConfig::from_file(&crlf_cfg).is_err());

        // Reject empty token file
        let empty_tok = dir.path().join("empty.tok");
        std::fs::write(&empty_tok, "\n").unwrap();
        let empty_cfg = dir.path().join("empty.toml");
        std::fs::write(
            &empty_cfg,
            r#"
[feeds.bad]
url = "https://hub.example.invalid/feed.list"
bearer_token_file = "empty.tok"
"#,
        )
        .unwrap();
        assert!(CloudConfig::from_file(&empty_cfg).is_err());

        // Reject whitespace and non-ASCII (e.g. UTF-8 BOM) in bearer tokens
        for bad_val in ["tok with space", "\u{feff}tok-bom", "tok\u{00e9}"] {
            assert!(
                validate_bearer_token_value(bad_val, "test.bearer_token").is_err(),
                "expected rejection for token {bad_val:?}"
            );
        }
    }
}
