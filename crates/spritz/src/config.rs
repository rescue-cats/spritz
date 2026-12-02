use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use clap::ValueEnum;
use serde::Deserialize;
use spritz_proto::feed::{
    parse_ed25519_public_key, validate_feed_id, FeedPolicy, DEFAULT_MAX_FEED_BYTES,
    DEFAULT_MAX_FEED_ENTRIES, DEFAULT_MIN_V4_PREFIX, DEFAULT_MIN_V6_PREFIX, HARD_MIN_V4_PREFIX,
    HARD_MIN_V6_PREFIX,
};

use crate::ip::IgnoreList;
use crate::source::MAX_LINE_BUF_BYTES;

/// Safety cap for individual TOML configuration and `jails_dir` drop-in files (4 MiB).
const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Upper bound for configured durations (~136 years, matching `u32::MAX` seconds) so values
/// accepted by `spritz check` never overflow `nftables` millisecond timeout parsing.
pub const MAX_DURATION_SECS: u64 = u32::MAX as u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

pub const DEFAULT_NFT_BIN: &str = "/usr/sbin/nft";
pub const DEFAULT_JOURNALCTL_BIN: &str = "/usr/bin/journalctl";
pub const DEFAULT_NFT_TABLE: &str = "spritz";
pub const DEFAULT_FIND_TIME_SECS: u64 = 600;
pub const DEFAULT_BAN_TIME_SECS: u64 = 3600;
pub const DEFAULT_BAN_TIME_MAX_SECS: u64 = 86_400;
pub const DEFAULT_BAN_TIME_DECAY_SECS: u64 = 86_400;
pub const DEFAULT_MAX_RETRIES: usize = 5;
pub const DEFAULT_MAX_TRACKED_IPS: usize = 65_536;
pub const DEFAULT_MAX_LINE_BYTES: usize = 16_384;
pub const DEFAULT_COALESCE_V6_48_THRESHOLD: usize = 16;
pub const DEFAULT_COALESCE_V4_24_THRESHOLD: usize = 0;
pub const DEFAULT_BAN_PRESSURE_WATERMARK: usize = 8_192;
pub const DEFAULT_BAN_PRESSURE_MIN_TIME_SECS: u64 = 300;
pub const DEFAULT_MAX_ACTIVE_BANS: usize = 65_536;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    global: RawGlobal,
    #[serde(default)]
    jails: BTreeMap<String, RawJail>,
    #[serde(default)]
    feeds: BTreeMap<String, RawFeed>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFeed {
    #[serde(default = "default_true")]
    enabled: bool,
    path: PathBuf,
    feed_id: Option<String>,
    min_v4_prefix: Option<u8>,
    min_v6_prefix: Option<u8>,
    max_entries: Option<usize>,
    max_file_bytes: Option<usize>,
    max_age: Option<String>,
    public_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJailsDropIn {
    #[serde(default)]
    jails: BTreeMap<String, RawJail>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGlobal {
    nft_bin: Option<PathBuf>,
    journalctl_bin: Option<PathBuf>,
    nft_table: Option<String>,
    jails_dir: Option<PathBuf>,
    find_time: Option<String>,
    ban_time: Option<String>,
    ban_time_multiplier: Option<f64>,
    ban_time_max: Option<String>,
    ban_time_decay: Option<String>,
    max_retries: Option<usize>,
    max_tracked_ips: Option<usize>,
    max_line_bytes: Option<usize>,
    coalesce_v6_48_threshold: Option<usize>,
    coalesce_v4_24_threshold: Option<usize>,
    ban_pressure_watermark: Option<usize>,
    ban_pressure_min_time: Option<String>,
    max_active_bans: Option<usize>,
    ignore_defaults: Option<bool>,
    ignore_self: Option<bool>,
    ignore_self_refresh: Option<String>,
    log_format: Option<LogFormat>,
    #[serde(default)]
    ignore_ips: Vec<String>,
    #[serde(default)]
    ignore_interfaces: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawJail {
    #[serde(default = "default_true")]
    enabled: bool,
    log_path: Option<PathBuf>,
    systemd_units: Option<StringOrVec>,
    syslog_identifier: Option<String>,
    find_time: Option<String>,
    ban_time: Option<String>,
    ban_time_multiplier: Option<f64>,
    ban_time_max: Option<String>,
    ban_time_decay: Option<String>,
    max_retries: Option<usize>,
    max_tracked_ips: Option<usize>,
    #[serde(default)]
    fail_regexes: Vec<String>,
    #[serde(default)]
    ignore_regexes: Vec<String>,
    #[serde(default)]
    ignore_ips: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LogSourceKind {
    File(PathBuf),
    Journald {
        units: Vec<String>,
        syslog_identifier: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BanEscalation {
    pub multiplier: f64,
    pub max_ban_time: Duration,
    pub decay: Duration,
}

#[derive(Debug, Clone)]
pub struct JailConfig {
    pub name: String,
    pub source: LogSourceKind,
    pub find_time: Duration,
    pub ban_time: Duration,
    pub escalation: Option<BanEscalation>,
    pub max_retries: usize,
    pub max_tracked_ips: usize,
    pub fail_regexes: Vec<String>,
    pub ignore_regexes: Vec<String>,
    pub raw_ignore_ips: Vec<String>,
    pub ignore_ips: IgnoreList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanSetPolicy {
    /// Promote an IPv6 `/48` prefix when this many distinct `/64` bans are active inside it (`0` = disabled).
    pub coalesce_v6_48_threshold: usize,
    /// Promote an IPv4 `/24` prefix when this many distinct `/32` bans are active inside it (`0` = disabled).
    pub coalesce_v4_24_threshold: usize,
    /// Active ban watermark above which comments are shed and first-strike TTLs scale down (`0` = disabled).
    pub ban_pressure_watermark: usize,
    /// Minimum first-strike ban duration under peak flood pressure.
    pub ban_pressure_min_time: Duration,
    /// Soft/hard active-ban ceiling above which soonest-to-expire bans are atomically evicted (`0` = disabled).
    pub max_active_bans: usize,
}

impl Default for BanSetPolicy {
    fn default() -> Self {
        Self {
            coalesce_v6_48_threshold: DEFAULT_COALESCE_V6_48_THRESHOLD,
            coalesce_v4_24_threshold: DEFAULT_COALESCE_V4_24_THRESHOLD,
            ban_pressure_watermark: DEFAULT_BAN_PRESSURE_WATERMARK,
            ban_pressure_min_time: Duration::from_secs(DEFAULT_BAN_PRESSURE_MIN_TIME_SECS),
            max_active_bans: DEFAULT_MAX_ACTIVE_BANS,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FeedConfig {
    pub name: String,
    pub path: PathBuf,
    pub policy: FeedPolicy,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub nft_bin: PathBuf,
    pub journalctl_bin: PathBuf,
    pub nft_table: String,
    pub jails_dir: Option<PathBuf>,
    pub max_line_bytes: usize,
    pub ban_set_policy: BanSetPolicy,
    pub ignore_defaults: bool,
    pub ignore_self: bool,
    pub ignore_self_refresh: Option<Duration>,
    pub log_format: LogFormat,
    pub raw_global_ignore_ips: Vec<String>,
    pub ignore_interfaces: Vec<String>,
    pub global_ignores: IgnoreList,
    pub jails: Vec<JailConfig>,
    pub feeds: Vec<FeedConfig>,
}

impl Config {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        Self::from_file_with_options(path, false)
    }

    pub fn from_file_with_options(path: &Path, include_disabled: bool) -> Result<Self, String> {
        let raw = read_regular_toml_file(path, "config")?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        let source_label = path.display().to_string();
        Self::parse_toml_inner(&raw, base_dir, &source_label, include_disabled)
    }

    pub fn from_toml_str(input: &str) -> Result<Self, String> {
        Self::from_toml_str_with_options(input, false)
    }

    pub fn from_toml_str_with_options(input: &str, include_disabled: bool) -> Result<Self, String> {
        Self::parse_toml_inner(input, None, "main config", include_disabled)
    }

    fn parse_toml_inner(
        input: &str,
        base_dir: Option<&Path>,
        main_source: &str,
        include_disabled: bool,
    ) -> Result<Self, String> {
        let parsed: RawConfig =
            toml::from_str(input).map_err(|e| format!("failed to parse TOML config: {e}"))?;

        let global = parse_global(parsed.global, base_dir)?;

        let mut all_jails: BTreeMap<String, RawJail> = BTreeMap::new();
        let mut jail_sources: BTreeMap<String, String> = BTreeMap::new();
        for (name, raw_jail) in parsed.jails {
            jail_sources.insert(name.clone(), main_source.to_string());
            all_jails.insert(name, raw_jail);
        }
        if let Some(ref dir) = global.jails_dir {
            load_jails_dir(dir, &mut all_jails, &mut jail_sources)?;
        }

        let mut jails = Vec::new();
        for (name, raw_jail) in all_jails {
            if !include_disabled && !raw_jail.enabled {
                continue;
            }
            jails.push(parse_jail(name, raw_jail, &global)?);
        }

        let mut feeds = Vec::new();
        for (name, raw_feed) in parsed.feeds {
            if !include_disabled && !raw_feed.enabled {
                continue;
            }
            feeds.push(parse_feed(name, raw_feed, base_dir)?);
        }

        Ok(Config {
            nft_bin: global.nft_bin,
            journalctl_bin: global.journalctl_bin,
            nft_table: global.nft_table,
            jails_dir: global.jails_dir,
            max_line_bytes: global.max_line_bytes,
            ban_set_policy: global.ban_set_policy,
            ignore_defaults: global.ignore_defaults,
            ignore_self: global.ignore_self,
            ignore_self_refresh: global.ignore_self_refresh,
            log_format: global.log_format,
            raw_global_ignore_ips: global.raw_global_ignore_ips,
            ignore_interfaces: global.ignore_interfaces,
            global_ignores: global.global_ignores,
            jails,
            feeds,
        })
    }
}

fn parse_feed(name: String, raw: RawFeed, base_dir: Option<&Path>) -> Result<FeedConfig, String> {
    validate_comment_safe(&name, "feed name")?;
    if raw.path.as_os_str().is_empty() {
        return Err(format!("feeds.{name}.path cannot be empty"));
    }
    let path = if raw.path.is_relative() {
        match base_dir {
            Some(base) => base.join(raw.path),
            None => raw.path,
        }
    } else {
        raw.path
    };

    let min_v4_prefix = raw.min_v4_prefix.unwrap_or(DEFAULT_MIN_V4_PREFIX);
    if !(HARD_MIN_V4_PREFIX..=32).contains(&min_v4_prefix) {
        return Err(format!(
            "feeds.{name}.min_v4_prefix must be between {HARD_MIN_V4_PREFIX} and 32 (got {min_v4_prefix})"
        ));
    }
    let min_v6_prefix = raw.min_v6_prefix.unwrap_or(DEFAULT_MIN_V6_PREFIX);
    if !(HARD_MIN_V6_PREFIX..=128).contains(&min_v6_prefix) {
        return Err(format!(
            "feeds.{name}.min_v6_prefix must be between {HARD_MIN_V6_PREFIX} and 128 (got {min_v6_prefix})"
        ));
    }
    let max_entries = raw.max_entries.unwrap_or(DEFAULT_MAX_FEED_ENTRIES);
    if max_entries == 0 {
        return Err(format!("feeds.{name}.max_entries must be >= 1"));
    }
    let max_file_bytes = raw.max_file_bytes.unwrap_or(DEFAULT_MAX_FEED_BYTES);
    if max_file_bytes < 1024 {
        return Err(format!(
            "feeds.{name}.max_file_bytes must be >= 1024 (got {max_file_bytes})"
        ));
    }
    let max_age = match raw.max_age.as_deref() {
        Some(s) => Some(parse_duration_nonzero(s, &format!("feeds.{name}.max_age"))?),
        None => None,
    };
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

    Ok(FeedConfig {
        name,
        path,
        policy: FeedPolicy {
            feed_id: Some(feed_id),
            min_v4_prefix,
            min_v6_prefix,
            max_entries,
            max_file_bytes,
            max_age,
            public_key_hex,
        },
    })
}

struct ParsedGlobal {
    nft_bin: PathBuf,
    journalctl_bin: PathBuf,
    nft_table: String,
    jails_dir: Option<PathBuf>,
    default_find_time: Duration,
    default_ban_time: Duration,
    default_ban_multiplier: Option<f64>,
    default_ban_max: Option<Duration>,
    default_ban_decay: Option<Duration>,
    default_max_retries: usize,
    default_max_tracked: usize,
    max_line_bytes: usize,
    ban_set_policy: BanSetPolicy,
    ignore_defaults: bool,
    ignore_self: bool,
    ignore_self_refresh: Option<Duration>,
    log_format: LogFormat,
    raw_global_ignore_ips: Vec<String>,
    ignore_interfaces: Vec<String>,
    global_ignores: IgnoreList,
}

fn parse_global(raw: RawGlobal, base_dir: Option<&Path>) -> Result<ParsedGlobal, String> {
    let nft_bin = raw
        .nft_bin
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NFT_BIN));
    let journalctl_bin = raw
        .journalctl_bin
        .unwrap_or_else(|| PathBuf::from(DEFAULT_JOURNALCTL_BIN));
    let nft_table = raw
        .nft_table
        .unwrap_or_else(|| DEFAULT_NFT_TABLE.to_string());
    validate_nft_ident(&nft_table, "global.nft_table")?;

    let jails_dir = match raw.jails_dir {
        Some(dir) => {
            if dir.as_os_str().is_empty() {
                return Err("global.jails_dir cannot be empty".into());
            }
            let resolved = if dir.is_relative() {
                match base_dir {
                    Some(base) => base.join(dir),
                    None => dir,
                }
            } else {
                dir
            };
            Some(resolved)
        }
        None => None,
    };

    let default_find_time = parse_opt_duration(
        raw.find_time.as_deref(),
        Duration::from_secs(DEFAULT_FIND_TIME_SECS),
        "global.find_time",
    )?;
    let default_ban_time = parse_opt_duration(
        raw.ban_time.as_deref(),
        Duration::from_secs(DEFAULT_BAN_TIME_SECS),
        "global.ban_time",
    )?;
    let default_ban_multiplier =
        validate_opt_multiplier(raw.ban_time_multiplier, "global.ban_time_multiplier")?;
    let default_ban_max = match raw.ban_time_max.as_deref() {
        Some(s) => Some(parse_duration_nonzero(s, "global.ban_time_max")?),
        None => None,
    };
    let default_ban_decay = match raw.ban_time_decay.as_deref() {
        Some(s) => Some(parse_duration_nonzero(s, "global.ban_time_decay")?),
        None => None,
    };
    let default_max_retries = raw.max_retries.unwrap_or(DEFAULT_MAX_RETRIES);
    if default_max_retries == 0 {
        return Err("global.max_retries must be >= 1".into());
    }
    let default_max_tracked = raw.max_tracked_ips.unwrap_or(DEFAULT_MAX_TRACKED_IPS);
    if default_max_tracked == 0 {
        return Err("global.max_tracked_ips must be >= 1".into());
    }
    let max_line_bytes = raw.max_line_bytes.unwrap_or(DEFAULT_MAX_LINE_BYTES);
    if !(64..MAX_LINE_BUF_BYTES).contains(&max_line_bytes) {
        return Err(format!(
            "global.max_line_bytes must be between 64 and {} (got {max_line_bytes})",
            MAX_LINE_BUF_BYTES - 1
        ));
    }

    let coalesce_v6_48_threshold = raw
        .coalesce_v6_48_threshold
        .unwrap_or(DEFAULT_COALESCE_V6_48_THRESHOLD);
    if coalesce_v6_48_threshold == 1 {
        return Err("global.coalesce_v6_48_threshold must be 0 (disabled) or >= 2".into());
    }
    let coalesce_v4_24_threshold = raw
        .coalesce_v4_24_threshold
        .unwrap_or(DEFAULT_COALESCE_V4_24_THRESHOLD);
    if coalesce_v4_24_threshold == 1 || coalesce_v4_24_threshold > 256 {
        return Err("global.coalesce_v4_24_threshold must be 0 (disabled) or in 2..=256".into());
    }
    let ban_pressure_watermark = raw
        .ban_pressure_watermark
        .unwrap_or(DEFAULT_BAN_PRESSURE_WATERMARK);
    let ban_pressure_min_time = parse_opt_duration(
        raw.ban_pressure_min_time.as_deref(),
        Duration::from_secs(DEFAULT_BAN_PRESSURE_MIN_TIME_SECS),
        "global.ban_pressure_min_time",
    )?;
    let max_active_bans = raw.max_active_bans.unwrap_or(DEFAULT_MAX_ACTIVE_BANS);
    if ban_pressure_watermark > 0 && max_active_bans > 0 && max_active_bans < ban_pressure_watermark
    {
        return Err(format!(
            "global.max_active_bans ({max_active_bans}) must be >= global.ban_pressure_watermark ({ban_pressure_watermark})"
        ));
    }
    let ban_set_policy = BanSetPolicy {
        coalesce_v6_48_threshold,
        coalesce_v4_24_threshold,
        ban_pressure_watermark,
        ban_pressure_min_time,
        max_active_bans,
    };

    let ignore_defaults = raw.ignore_defaults.unwrap_or(true);
    let ignore_self = raw.ignore_self.unwrap_or(true);
    let ignore_self_refresh = match raw.ignore_self_refresh.as_deref() {
        Some(s) => Some(parse_duration_nonzero(s, "global.ignore_self_refresh")?),
        None => None,
    };
    let log_format = raw.log_format.unwrap_or_default();
    let mut ignore_interfaces = raw.ignore_interfaces;
    for iface in &ignore_interfaces {
        validate_interface_name(iface, "global.ignore_interfaces")?;
    }
    ignore_interfaces.sort();
    ignore_interfaces.dedup();

    let raw_global_ignore_ips = raw.ignore_ips;
    let global_ignores =
        IgnoreList::from_options(&raw_global_ignore_ips, ignore_defaults, ignore_self)?;

    Ok(ParsedGlobal {
        nft_bin,
        journalctl_bin,
        nft_table,
        jails_dir,
        default_find_time,
        default_ban_time,
        default_ban_multiplier,
        default_ban_max,
        default_ban_decay,
        default_max_retries,
        default_max_tracked,
        max_line_bytes,
        ban_set_policy,
        ignore_defaults,
        ignore_self,
        ignore_self_refresh,
        log_format,
        raw_global_ignore_ips,
        ignore_interfaces,
        global_ignores,
    })
}

fn parse_jail(
    name: String,
    raw_jail: RawJail,
    global: &ParsedGlobal,
) -> Result<JailConfig, String> {
    validate_comment_safe(&name, "jail name")?;

    let mut units = raw_jail
        .systemd_units
        .map(StringOrVec::into_vec)
        .unwrap_or_default();
    let has_journald = !units.is_empty() || raw_jail.syslog_identifier.is_some();

    let source = match (raw_jail.log_path, has_journald) {
        (Some(path), false) => LogSourceKind::File(path),
        (None, true) => {
            for u in &units {
                validate_unit_name(u, &name)?;
            }
            units.sort();
            units.dedup();
            if let Some(ref ident) = raw_jail.syslog_identifier {
                validate_syslog_identifier(ident, &name)?;
            }
            LogSourceKind::Journald {
                units,
                syslog_identifier: raw_jail.syslog_identifier,
            }
        }
        (Some(_), true) => {
            return Err(format!(
                "jail '{name}': specify either 'log_path' or journald selectors ('systemd_units'/'syslog_identifier'), not both"
            ));
        }
        (None, false) => {
            return Err(format!(
                "jail '{name}': must specify 'log_path' or a journald selector ('systemd_units' or 'syslog_identifier')"
            ));
        }
    };

    if raw_jail.fail_regexes.is_empty() {
        return Err(format!(
            "jail '{name}': must specify at least one pattern in 'fail_regexes'"
        ));
    }

    let find_time = parse_opt_duration(
        raw_jail.find_time.as_deref(),
        global.default_find_time,
        &format!("jails.{name}.find_time"),
    )?;
    let ban_time = parse_opt_duration(
        raw_jail.ban_time.as_deref(),
        global.default_ban_time,
        &format!("jails.{name}.ban_time"),
    )?;
    let jail_multiplier = match raw_jail.ban_time_multiplier {
        Some(m) => Some(validate_multiplier(
            m,
            &format!("jails.{name}.ban_time_multiplier"),
        )?),
        None => global.default_ban_multiplier,
    };
    let jail_ban_max = match raw_jail.ban_time_max.as_deref() {
        Some(s) => Some(parse_duration_nonzero(
            s,
            &format!("jails.{name}.ban_time_max"),
        )?),
        None => global.default_ban_max,
    };
    let jail_ban_decay = match raw_jail.ban_time_decay.as_deref() {
        Some(s) => Some(parse_duration_nonzero(
            s,
            &format!("jails.{name}.ban_time_decay"),
        )?),
        None => global.default_ban_decay,
    };
    let escalation = match jail_multiplier {
        Some(mult) if mult > 1.0 => {
            let max_ban_time = jail_ban_max
                .unwrap_or_else(|| Duration::from_secs(DEFAULT_BAN_TIME_MAX_SECS).max(ban_time));
            if max_ban_time < ban_time {
                return Err(format!(
                    "jails.{name}.ban_time_max ({}s) must be >= ban_time ({}s)",
                    max_ban_time.as_secs(),
                    ban_time.as_secs()
                ));
            }
            let decay =
                jail_ban_decay.unwrap_or_else(|| Duration::from_secs(DEFAULT_BAN_TIME_DECAY_SECS));
            Some(BanEscalation {
                multiplier: mult,
                max_ban_time,
                decay,
            })
        }
        _ => None,
    };
    let max_retries = raw_jail.max_retries.unwrap_or(global.default_max_retries);
    if max_retries == 0 {
        return Err(format!("jails.{name}.max_retries must be >= 1"));
    }
    let max_tracked_ips = raw_jail
        .max_tracked_ips
        .unwrap_or(global.default_max_tracked);
    if max_tracked_ips == 0 {
        return Err(format!("jails.{name}.max_tracked_ips must be >= 1"));
    }

    let mut jail_ignores = global.global_ignores.clone();
    if !raw_jail.ignore_ips.is_empty() {
        let extra = IgnoreList::from_strings(&raw_jail.ignore_ips, false)?;
        jail_ignores.extend_from(&extra);
    }

    Ok(JailConfig {
        name,
        source,
        find_time,
        ban_time,
        escalation,
        max_retries,
        max_tracked_ips,
        fail_regexes: raw_jail.fail_regexes,
        ignore_regexes: raw_jail.ignore_regexes,
        raw_ignore_ips: raw_jail.ignore_ips,
        ignore_ips: jail_ignores,
    })
}

fn read_regular_toml_file(path: &Path, kind: &str) -> Result<String, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);

    let file = opts
        .open(path)
        .map_err(|e| format!("failed to read {kind} '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {kind} '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "refusing to read non-regular {kind} '{}'",
            path.display()
        ));
    }

    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read {kind} '{}': {e}", path.display()))?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(format!(
            "{kind} '{}' exceeds maximum size of {} bytes",
            path.display(),
            MAX_CONFIG_FILE_BYTES
        ));
    }

    String::from_utf8(bytes)
        .map_err(|e| format!("{kind} '{}' is not valid UTF-8: {e}", path.display()))
}

fn load_jails_dir(
    dir: &Path,
    all_jails: &mut BTreeMap<String, RawJail>,
    jail_sources: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let dir_meta = fs::metadata(dir)
        .map_err(|e| format!("failed to read global.jails_dir '{}': {e}", dir.display()))?;
    if !dir_meta.is_dir() {
        return Err(format!(
            "global.jails_dir '{}' is not a directory",
            dir.display()
        ));
    }

    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read global.jails_dir '{}': {e}", dir.display()))?;

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("failed to read entry in '{}': {e}", dir.display()))?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || !name_str.ends_with(".toml") {
            continue;
        }
        files.push((name_str.to_string(), entry.path()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, path) in files {
        let raw = read_regular_toml_file(&path, "jail drop-in")?;
        let drop_in: RawJailsDropIn = toml::from_str(&raw)
            .map_err(|e| format!("failed to parse jail drop-in '{}': {e}", path.display()))?;
        let source_label = path.display().to_string();
        for (jail_name, raw_jail) in drop_in.jails {
            if let Some(prev_source) = jail_sources.get(&jail_name) {
                return Err(format!(
                    "duplicate jail '{jail_name}' defined in both '{prev_source}' and '{source_label}'"
                ));
            }
            jail_sources.insert(jail_name.clone(), source_label.clone());
            all_jails.insert(jail_name, raw_jail);
        }
    }

    Ok(())
}

pub fn parse_duration_nonzero(s: &str, field: &str) -> Result<Duration, String> {
    let d = parse_human_duration(s.trim())
        .map_err(|e| format!("invalid duration for {field} ('{s}'): {e}"))?;
    if d.as_secs() == 0 {
        return Err(format!("{field} must be at least 1s (got '{s}')"));
    }
    if d.as_secs() > MAX_DURATION_SECS {
        return Err(format!(
            "{field} exceeds maximum supported duration of {MAX_DURATION_SECS}s (got '{s}')"
        ));
    }
    Ok(d)
}

/// Zero-dependency human duration parser compatible with `humantime` syntax
/// (e.g. `"30s"`, `"10m"`, `"1h30m"`, `"24h"`, `"7d"`, `"1w 2d"`, `"1y"`).
fn parse_human_duration(input: &str) -> Result<Duration, String> {
    if input.is_empty() {
        return Err("empty duration string".into());
    }

    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut total_secs: u64 = 0;
    let mut total_nanos: u32 = 0;
    let mut parsed_any = false;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let num_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == num_start {
            return Err(format!("expected number at '{}'", &input[pos..]));
        }
        let value: u64 = input[num_start..pos]
            .parse()
            .map_err(|_| format!("duration value overflow at '{}'", &input[num_start..pos]))?;

        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() && !bytes[pos].is_ascii_whitespace()
        {
            pos += 1;
        }
        if pos == unit_start {
            return Err(format!(
                "missing duration unit after '{}'",
                input[num_start..unit_start].trim()
            ));
        }
        let unit = &input[unit_start..pos];

        let (add_secs, add_nanos): (u64, u32) = match unit {
            "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => {
                (value / 1_000_000_000, (value % 1_000_000_000) as u32)
            }
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsecond" | "microseconds" => {
                (value / 1_000_000, ((value % 1_000_000) * 1_000) as u32)
            }
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => {
                (value / 1_000, ((value % 1_000) * 1_000_000) as u32)
            }
            "s" | "sec" | "secs" | "second" | "seconds" => (value, 0),
            "m" | "min" | "mins" | "minute" | "minutes" => {
                (value.checked_mul(60).ok_or("duration overflow")?, 0)
            }
            "h" | "hr" | "hrs" | "hour" | "hours" => {
                (value.checked_mul(3_600).ok_or("duration overflow")?, 0)
            }
            "d" | "day" | "days" => (value.checked_mul(86_400).ok_or("duration overflow")?, 0),
            "w" | "week" | "weeks" => (value.checked_mul(604_800).ok_or("duration overflow")?, 0),
            "M" | "month" | "months" => {
                (value.checked_mul(2_630_016).ok_or("duration overflow")?, 0)
            }
            "y" | "yr" | "yrs" | "year" | "years" => {
                (value.checked_mul(31_557_600).ok_or("duration overflow")?, 0)
            }
            _ => return Err(format!("unknown duration unit '{unit}'")),
        };

        let carry_secs = u64::from((total_nanos + add_nanos) / 1_000_000_000);
        total_nanos = (total_nanos + add_nanos) % 1_000_000_000;
        total_secs = total_secs
            .checked_add(add_secs)
            .and_then(|s| s.checked_add(carry_secs))
            .ok_or("duration overflow")?;
        parsed_any = true;
    }

    if !parsed_any {
        return Err("empty duration string".into());
    }

    Ok(Duration::new(total_secs, total_nanos))
}

fn parse_opt_duration(
    raw: Option<&str>,
    default: Duration,
    field: &str,
) -> Result<Duration, String> {
    match raw {
        Some(s) => parse_duration_nonzero(s, field),
        None => Ok(default),
    }
}

fn validate_multiplier(val: f64, field: &str) -> Result<f64, String> {
    if !val.is_finite() || val < 1.0 {
        return Err(format!(
            "{field} must be a finite number >= 1.0 (use 1.0 or omit to disable; got {val})"
        ));
    }
    Ok(val)
}

fn validate_opt_multiplier(val: Option<f64>, field: &str) -> Result<Option<f64>, String> {
    match val {
        Some(v) => Ok(Some(validate_multiplier(v, field)?)),
        None => Ok(None),
    }
}

pub fn validate_nft_ident(name: &str, field: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!("{field} must be 1..=64 characters"));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphabetic() {
        return Err(format!("{field} must start with an ASCII letter: '{name}'"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(format!(
            "{field} contains invalid characters (allowed: [A-Za-z0-9_-]): '{name}'"
        ));
    }
    const RESERVED: &[&str] = &[
        "add",
        "create",
        "delete",
        "destroy",
        "flush",
        "list",
        "reset",
        "table",
        "chain",
        "set",
        "map",
        "element",
        "rule",
        "inet",
        "ip",
        "ip6",
        "arp",
        "bridge",
        "netdev",
        "drop",
        "accept",
        "return",
        "reject",
        "raw",
        "filter",
        "prerouting",
        "input",
        "forward",
    ];
    if RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
        return Err(format!(
            "{field} cannot be a reserved nftables keyword: '{name}'"
        ));
    }
    Ok(())
}

pub fn validate_comment_safe(value: &str, field: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 64 {
        return Err(format!("{field} must be 1..=64 characters"));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | ' '))
    {
        return Err(format!(
            "{field} contains disallowed characters (allowed: [A-Za-z0-9_.:/ -]): '{value}'"
        ));
    }
    Ok(())
}

pub fn validate_interface_name(name: &str, field: &str) -> Result<(), String> {
    // Linux IFNAMSIZ is 16 bytes including NUL terminator => max 15 characters.
    // Disallow wildcards, quotes, whitespace, and leading '-' to prevent nft syntax injection.
    if name.is_empty() || name.len() > 15 || name.starts_with('-') {
        return Err(format!(
            "{field}: invalid interface name '{name}' (must be 1..=15 chars, not starting with '-')"
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    {
        return Err(format!(
            "{field}: interface name '{name}' contains disallowed characters (allowed: [A-Za-z0-9_.:-])"
        ));
    }
    Ok(())
}

fn validate_unit_name(unit: &str, jail: &str) -> Result<(), String> {
    if unit.is_empty() || unit.len() > 128 || unit.starts_with('-') {
        return Err(format!(
            "jail '{jail}': invalid systemd_units entry '{unit}'"
        ));
    }
    if !unit
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        return Err(format!(
            "jail '{jail}': invalid characters in systemd_units entry '{unit}'"
        ));
    }
    Ok(())
}

fn validate_syslog_identifier(ident: &str, jail: &str) -> Result<(), String> {
    if ident.is_empty() || ident.len() > 128 || ident.starts_with('-') {
        return Err(format!(
            "jail '{jail}': invalid syslog_identifier '{ident}'"
        ));
    }
    if !ident
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '/' | ':'))
    {
        return Err(format!(
            "jail '{jail}': invalid characters in syslog_identifier '{ident}'"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_config_with_defaults() {
        let toml = r#"
[global]
ban_time = "30m"
ignore_ips = ["10.0.0.0/8"]

[jails.sshd]
systemd_units = "ssh.service"
fail_regexes = ['Failed password for .* from <HOST>']

[jails.disabled_jail]
enabled = false
log_path = "/var/log/nope.log"
fail_regexes = ['bad <HOST>']
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.nft_table, "spritz");
        assert!(cfg.ignore_defaults);
        assert_eq!(cfg.jails.len(), 1);
        assert_eq!(cfg.jails[0].name, "sshd");
        assert_eq!(
            cfg.jails[0].source,
            LogSourceKind::Journald {
                units: vec!["ssh.service".into()],
                syslog_identifier: None,
            }
        );
        assert_eq!(cfg.jails[0].ban_time, Duration::from_secs(1800));
        assert_eq!(cfg.jails[0].find_time, Duration::from_secs(600));
        assert_eq!(cfg.jails[0].max_retries, 5);
    }

    #[test]
    fn rejects_both_file_and_unit() {
        let toml = r#"
[jails.bad]
log_path = "/var/log/a.log"
systemd_units = "ssh.service"
fail_regexes = ['from <HOST>']
"#;
        assert!(Config::from_toml_str(toml).is_err());
    }

    #[test]
    fn parses_multi_unit_and_syslog_identifier_and_include_disabled() {
        let toml = r#"
[jails.sshd]
systemd_units = ["sshd.service", "ssh.service", "ssh.service"]
syslog_identifier = "sshd"
fail_regexes = ['Failed password for .+ from <HOST> port \d+ ssh2$']

[jails.ident_only]
enabled = false
syslog_identifier = "dropbear"
fail_regexes = ['Bad password attempt for .+ from <HOST>:\d+$']
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.jails.len(), 1);
        assert_eq!(
            cfg.jails[0].source,
            LogSourceKind::Journald {
                units: vec!["ssh.service".into(), "sshd.service".into()],
                syslog_identifier: Some("sshd".into()),
            }
        );

        let all = Config::from_toml_str_with_options(toml, true).unwrap();
        assert_eq!(all.jails.len(), 2);
        assert_eq!(
            all.jails[0].source,
            LogSourceKind::Journald {
                units: vec![],
                syslog_identifier: Some("dropbear".into()),
            }
        );
    }

    #[test]
    fn rejects_conflicting_or_malicious_journald_selectors() {
        let empty_unit = r#"
[jails.bad]
systemd_units = ""
fail_regexes = ['from <HOST>$']
"#;
        assert!(Config::from_toml_str(empty_unit).is_err());

        let legacy_key = r#"
[jails.bad]
systemd_unit = "ssh.service"
fail_regexes = ['from <HOST>$']
"#;
        assert!(Config::from_toml_str(legacy_key).is_err());

        let file_and_ident = r#"
[jails.bad]
log_path = "/var/log/auth.log"
syslog_identifier = "sshd"
fail_regexes = ['from <HOST>$']
"#;
        assert!(Config::from_toml_str(file_and_ident).is_err());

        for bad_ident in ["--unit=foo", "sshd; id", "sshd $(whoami)", ""] {
            let toml = format!(
                "[jails.bad]\nsyslog_identifier = \"{bad_ident}\"\nfail_regexes = ['from <HOST>$']\n"
            );
            assert!(
                Config::from_toml_str(&toml).is_err(),
                "should reject bad syslog_identifier: {bad_ident:?}"
            );
        }
    }

    #[test]
    fn parses_ban_escalation_inheritance_and_overrides() {
        let toml = r#"
[global]
ban_time = "10m"
ban_time_multiplier = 2.0
ban_time_max = "2h"
ban_time_decay = "12h"

[jails.inherits]
log_path = "/tmp/a.log"
fail_regexes = ['from <HOST>$']

[jails.disabled_escalation]
log_path = "/tmp/b.log"
ban_time_multiplier = 1.0
fail_regexes = ['from <HOST>$']

[jails.custom]
log_path = "/tmp/c.log"
ban_time = "5m"
ban_time_multiplier = 3.0
ban_time_max = "1h"
fail_regexes = ['from <HOST>$']
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        let by_name = |n: &str| cfg.jails.iter().find(|j| j.name == n).unwrap();

        let inh = by_name("inherits").escalation.unwrap();
        assert_eq!(inh.multiplier, 2.0);
        assert_eq!(inh.max_ban_time, Duration::from_secs(7200));
        assert_eq!(inh.decay, Duration::from_secs(43200));

        assert!(by_name("disabled_escalation").escalation.is_none());

        let cust = by_name("custom").escalation.unwrap();
        assert_eq!(cust.multiplier, 3.0);
        assert_eq!(cust.max_ban_time, Duration::from_secs(3600));
        assert_eq!(cust.decay, Duration::from_secs(43200));

        // Rejects multiplier < 1.0 or ban_time_max < ban_time
        assert!(Config::from_toml_str(
            "[global]\nban_time_multiplier = 0.5\n[jails.a]\nlog_path = \"/tmp/a\"\nfail_regexes = ['from <HOST>$']\n"
        )
        .is_err());
        assert!(Config::from_toml_str(
            "[jails.a]\nlog_path = \"/tmp/a\"\nban_time = \"1h\"\nban_time_multiplier = 2.0\nban_time_max = \"10m\"\nfail_regexes = ['from <HOST>$']\n"
        )
        .is_err());
    }

    #[test]
    fn parses_all_global_and_jail_options_and_false_toggles() {
        let toml = r#"
[global]
nft_bin = "/opt/sbin/nft"
journalctl_bin = "/opt/bin/journalctl"
nft_table = "custom_spritz"
find_time = "5m"
ban_time = "15m"
ban_time_multiplier = 2.5
ban_time_max = "4h"
ban_time_decay = "6h"
max_retries = 4
max_tracked_ips = 2048
max_line_bytes = 8192
ignore_defaults = false
ignore_self = false
ignore_self_refresh = "45s"
log_format = "json"
ignore_ips = ["198.51.100.10/32"]
ignore_interfaces = ["wg0", "lo", "wg0"]

[jails.alpha]
enabled = true
log_path = "/var/log/alpha.log"
find_time = "2m"
ban_time = "20m"
ban_time_multiplier = 3.0
ban_time_max = "8h"
ban_time_decay = "10h"
max_retries = 2
max_tracked_ips = 512
fail_regexes = ['^<HOST> FAIL$']
ignore_regexes = ['healthcheck']
ignore_ips = ["203.0.113.50/32"]

[jails.beta]
enabled = true
systemd_units = "sshd.service"
syslog_identifier = "sshd"
fail_regexes = ['from <HOST>$']

[jails.gamma]
enabled = false
log_path = "/var/log/gamma.log"
fail_regexes = ['^<HOST> err$']
"#;
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(cfg.nft_bin, PathBuf::from("/opt/sbin/nft"));
        assert_eq!(cfg.journalctl_bin, PathBuf::from("/opt/bin/journalctl"));
        assert_eq!(cfg.nft_table, "custom_spritz");
        assert_eq!(cfg.max_line_bytes, 8192);
        assert!(!cfg.ignore_defaults);
        assert!(!cfg.ignore_self);
        assert_eq!(cfg.ignore_self_refresh, Some(Duration::from_secs(45)));
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.ignore_interfaces, vec!["lo", "wg0"]);

        // With ignore_defaults = false and ignore_self = false, ONLY explicit ignore_ips are present
        assert!(cfg
            .global_ignores
            .contains_ip("198.51.100.10".parse().unwrap()));
        assert!(!cfg.global_ignores.contains_ip("127.0.0.1".parse().unwrap()));
        assert!(!cfg.global_ignores.contains_ip("::1".parse().unwrap()));
        assert!(!cfg
            .global_ignores
            .contains_ip("203.0.113.50".parse().unwrap()));

        // Disabled jail gamma is omitted by default
        assert_eq!(cfg.jails.len(), 2);

        let alpha = cfg.jails.iter().find(|j| j.name == "alpha").unwrap();
        assert_eq!(
            alpha.source,
            LogSourceKind::File("/var/log/alpha.log".into())
        );
        assert_eq!(alpha.find_time, Duration::from_secs(120));
        assert_eq!(alpha.ban_time, Duration::from_secs(1200));
        assert_eq!(alpha.max_retries, 2);
        assert_eq!(alpha.max_tracked_ips, 512);
        assert_eq!(alpha.fail_regexes, vec!["^<HOST> FAIL$"]);
        assert_eq!(alpha.ignore_regexes, vec!["healthcheck"]);
        let alpha_esc = alpha.escalation.unwrap();
        assert_eq!(alpha_esc.multiplier, 3.0);
        assert_eq!(alpha_esc.max_ban_time, Duration::from_secs(28_800));
        assert_eq!(alpha_esc.decay, Duration::from_secs(36_000));
        // Per-jail ignore_ips merged with global without polluting other jails
        assert!(alpha
            .ignore_ips
            .contains_ip("198.51.100.10".parse().unwrap()));
        assert!(alpha
            .ignore_ips
            .contains_ip("203.0.113.50".parse().unwrap()));

        let beta = cfg.jails.iter().find(|j| j.name == "beta").unwrap();
        assert_eq!(
            beta.source,
            LogSourceKind::Journald {
                units: vec!["sshd.service".into()],
                syslog_identifier: Some("sshd".into()),
            }
        );
        assert_eq!(beta.find_time, Duration::from_secs(300));
        assert_eq!(beta.ban_time, Duration::from_secs(900));
        assert_eq!(beta.max_retries, 4);
        assert_eq!(beta.max_tracked_ips, 2048);
        assert!(!beta.ignore_ips.contains_ip("203.0.113.50".parse().unwrap()));
        let beta_esc = beta.escalation.unwrap();
        assert_eq!(beta_esc.multiplier, 2.5);
        assert_eq!(beta_esc.max_ban_time, Duration::from_secs(14_400));
        assert_eq!(beta_esc.decay, Duration::from_secs(21_600));

        // include_disabled = true surfaces gamma as well
        let all = Config::from_toml_str_with_options(toml, true).unwrap();
        assert_eq!(all.jails.len(), 3);
    }

    #[test]
    fn rejects_invalid_boundaries_and_unknown_fields() {
        let base_jail = "[jails.a]\nlog_path = \"/tmp/a\"\nfail_regexes = ['^<HOST>$']\n";
        let cases: &[(&str, String)] = &[
            ("unknown top-level key", format!("mystery = 1\n{base_jail}")),
            (
                "unknown global key",
                format!("[global]\ntable_name = \"spritz\"\n{base_jail}"),
            ),
            (
                "unknown jail key",
                "[jails.a]\nlog_path = \"/tmp/a\"\nfail_regex = ['^<HOST>$']\n".to_string(),
            ),
            (
                "invalid log_format",
                format!("[global]\nlog_format = \"yaml\"\n{base_jail}"),
            ),
            (
                "global max_retries = 0",
                format!("[global]\nmax_retries = 0\n{base_jail}"),
            ),
            (
                "jail max_retries = 0",
                "[jails.a]\nlog_path = \"/tmp/a\"\nmax_retries = 0\nfail_regexes = ['^<HOST>$']\n"
                    .to_string(),
            ),
            (
                "global max_tracked_ips = 0",
                format!("[global]\nmax_tracked_ips = 0\n{base_jail}"),
            ),
            (
                "jail max_tracked_ips = 0",
                "[jails.a]\nlog_path = \"/tmp/a\"\nmax_tracked_ips = 0\nfail_regexes = ['^<HOST>$']\n"
                    .to_string(),
            ),
            (
                "max_line_bytes < 64",
                format!("[global]\nmax_line_bytes = 63\n{base_jail}"),
            ),
            (
                "max_line_bytes >= MAX_LINE_BUF_BYTES",
                format!("[global]\nmax_line_bytes = 65536\n{base_jail}"),
            ),
            (
                "ban_time > MAX_DURATION_SECS",
                format!("[global]\nban_time = \"5000000000s\"\n{base_jail}"),
            ),
            (
                "zero find_time",
                format!("[global]\nfind_time = \"0s\"\n{base_jail}"),
            ),
            (
                "sub-second ban_time",
                format!("[global]\nban_time = \"500ms\"\n{base_jail}"),
            ),
            (
                "zero ban_time_max",
                format!("[global]\nban_time_max = \"0s\"\n{base_jail}"),
            ),
            (
                "zero ban_time_decay",
                format!("[global]\nban_time_decay = \"0s\"\n{base_jail}"),
            ),
            (
                "zero ignore_self_refresh",
                format!("[global]\nignore_self_refresh = \"0s\"\n{base_jail}"),
            ),
            (
                "infinite ban_time_multiplier",
                format!("[global]\nban_time_multiplier = inf\n{base_jail}"),
            ),
            (
                "NaN ban_time_multiplier",
                format!("[global]\nban_time_multiplier = nan\n{base_jail}"),
            ),
            (
                "empty fail_regexes",
                "[jails.a]\nlog_path = \"/tmp/a\"\nfail_regexes = []\n".to_string(),
            ),
            (
                "missing log source",
                "[jails.a]\nfail_regexes = ['^<HOST>$']\n".to_string(),
            ),
            (
                "reserved nft_table",
                format!("[global]\nnft_table = \"table\"\n{base_jail}"),
            ),
            (
                "digit-leading nft_table",
                format!("[global]\nnft_table = \"9spritz\"\n{base_jail}"),
            ),
            (
                "invalid ignore_ips entry",
                format!("[global]\nignore_ips = [\"not-a-cidr\"]\n{base_jail}"),
            ),
            (
                "wildcard ignore_interfaces",
                format!("[global]\nignore_interfaces = [\"eth*\"]\n{base_jail}"),
            ),
            (
                "too-long ignore_interfaces",
                format!("[global]\nignore_interfaces = [\"abcdefghijklmnop\"]\n{base_jail}"),
            ),
            (
                "unsafe jail name",
                "[jails.\"bad;jail\"]\nlog_path = \"/tmp/a\"\nfail_regexes = ['^<HOST>$']\n"
                    .to_string(),
            ),
            (
                "coalesce_v6_48_threshold == 1",
                format!("[global]\ncoalesce_v6_48_threshold = 1\n{base_jail}"),
            ),
            (
                "coalesce_v4_24_threshold == 1",
                format!("[global]\ncoalesce_v4_24_threshold = 1\n{base_jail}"),
            ),
            (
                "coalesce_v4_24_threshold > 256",
                format!("[global]\ncoalesce_v4_24_threshold = 257\n{base_jail}"),
            ),
            (
                "max_active_bans < ban_pressure_watermark",
                format!(
                    "[global]\nban_pressure_watermark = 200\nmax_active_bans = 100\n{base_jail}"
                ),
            ),
            (
                "ban_pressure_min_time == 0s",
                format!("[global]\nban_pressure_min_time = \"0s\"\n{base_jail}"),
            ),
        ];

        for (label, toml) in cases {
            assert!(
                Config::from_toml_str(toml).is_err(),
                "expected config rejection for case: {label}"
            );
        }

        // Valid custom BanSetPolicy combinations (including disabling via 0)
        let custom = Config::from_toml_str(&format!(
            "[global]\n\
             coalesce_v6_48_threshold = 8\n\
             coalesce_v4_24_threshold = 32\n\
             ban_pressure_watermark = 1000\n\
             ban_pressure_min_time = \"2m\"\n\
             max_active_bans = 5000\n\
             {base_jail}"
        ))
        .unwrap();
        assert_eq!(custom.ban_set_policy.coalesce_v6_48_threshold, 8);
        assert_eq!(custom.ban_set_policy.coalesce_v4_24_threshold, 32);
        assert_eq!(custom.ban_set_policy.ban_pressure_watermark, 1000);
        assert_eq!(
            custom.ban_set_policy.ban_pressure_min_time,
            Duration::from_secs(120)
        );
        assert_eq!(custom.ban_set_policy.max_active_bans, 5000);

        let disabled = Config::from_toml_str(&format!(
            "[global]\n\
             coalesce_v6_48_threshold = 0\n\
             coalesce_v4_24_threshold = 0\n\
             ban_pressure_watermark = 0\n\
             max_active_bans = 0\n\
             {base_jail}"
        ))
        .unwrap();
        assert_eq!(disabled.ban_set_policy.coalesce_v6_48_threshold, 0);
        assert_eq!(disabled.ban_set_policy.ban_pressure_watermark, 0);
        assert_eq!(disabled.ban_set_policy.max_active_bans, 0);
    }

    #[test]
    fn loads_jails_dir_drop_ins_and_enforces_strict_rules() {
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let jails_d = dir.path().join("jails.d");
        fs::create_dir(&jails_d).unwrap();

        // Main config uses a relative `jails_dir = "jails.d"` resolved against spritz.toml's parent
        let main_cfg = dir.path().join("spritz.toml");
        fs::write(
            &main_cfg,
            r#"
[global]
ban_time = "20m"
max_retries = 4
jails_dir = "jails.d"

[jails.inline-ssh]
systemd_units = "ssh.service"
fail_regexes = ['from <HOST>$']
"#,
        )
        .unwrap();

        // Drop-in with two jails (one enabled, one disabled)
        fs::write(
            jails_d.join("10-nginx.toml"),
            r#"
[jails.nginx-auth]
log_path = "/var/log/nginx/error.log"
fail_regexes = ['client: <HOST>$']

[jails.nginx-disabled]
enabled = false
log_path = "/var/log/nginx/disabled.log"
fail_regexes = ['^<HOST> bad$']
"#,
        )
        .unwrap();

        // Comment-only empty drop-in is allowed
        fs::write(jails_d.join("20-empty.toml"), "# intentionally empty\n").unwrap();

        // Non-.toml files and dotfiles must be ignored (even if invalid TOML)
        fs::write(jails_d.join("README.md"), "not toml {{{{").unwrap();
        fs::write(jails_d.join("99-disabled.toml.bak"), "not toml {{{{").unwrap();
        fs::write(jails_d.join(".hidden.toml"), "not toml {{{{").unwrap();

        // Symlink to a regular .toml file must work (NixOS / Stow / Ansible style)
        #[cfg(unix)]
        {
            let external = dir.path().join("caddy-external.toml");
            fs::write(
                &external,
                "[jails.caddy]\nlog_path = \"/var/log/caddy.log\"\nmax_retries = 2\nfail_regexes = ['^<HOST>$']\n",
            )
            .unwrap();
            std::os::unix::fs::symlink(&external, jails_d.join("30-caddy.toml")).unwrap();
        }

        let cfg = Config::from_file(&main_cfg).unwrap();
        assert_eq!(cfg.jails_dir.as_deref(), Some(jails_d.as_path()));
        let names: Vec<&str> = cfg.jails.iter().map(|j| j.name.as_str()).collect();
        #[cfg(unix)]
        assert_eq!(names, vec!["caddy", "inline-ssh", "nginx-auth"]);
        #[cfg(not(unix))]
        assert_eq!(names, vec!["inline-ssh", "nginx-auth"]);

        // Inherited [global] defaults apply to drop-in jails
        let nginx = cfg.jails.iter().find(|j| j.name == "nginx-auth").unwrap();
        assert_eq!(nginx.ban_time, Duration::from_secs(1200));
        assert_eq!(nginx.max_retries, 4);

        // include_disabled surfaces disabled drop-in jails too
        let all = Config::from_file_with_options(&main_cfg, true).unwrap();
        assert!(all.jails.iter().any(|j| j.name == "nginx-disabled"));

        // Reject [global] section inside a drop-in file
        let bad_global = jails_d.join("90-global.toml");
        fs::write(&bad_global, "[global]\nignore_self = false\n").unwrap();
        assert!(
            Config::from_file(&main_cfg).is_err(),
            "drop-in defining [global] must be rejected"
        );
        fs::remove_file(&bad_global).unwrap();

        // Reject duplicate jail name across main config and drop-in (even if disabled)
        let dup_main = jails_d.join("91-dup.toml");
        fs::write(
            &dup_main,
            "[jails.inline-ssh]\nenabled = false\nlog_path = \"/tmp/x\"\nfail_regexes = ['^<HOST>$']\n",
        )
        .unwrap();
        let err = Config::from_file(&main_cfg).unwrap_err();
        assert!(
            err.contains("duplicate jail 'inline-ssh'"),
            "unexpected duplicate error: {err}"
        );
        fs::remove_file(&dup_main).unwrap();

        // Reject duplicate jail name across two drop-ins (even if disabled)
        let dup_dropin = jails_d.join("92-dup-nginx.toml");
        fs::write(
            &dup_dropin,
            "[jails.nginx-disabled]\nlog_path = \"/tmp/y\"\nfail_regexes = ['^<HOST>$']\n",
        )
        .unwrap();
        let err2 = Config::from_file(&main_cfg).unwrap_err();
        assert!(
            err2.contains("duplicate jail 'nginx-disabled'"),
            "unexpected drop-in duplicate error: {err2}"
        );
        fs::remove_file(&dup_dropin).unwrap();

        // Reject missing jails_dir and empty jails_dir
        assert!(Config::from_toml_str("[global]\njails_dir = \"\"\n").is_err());
        assert!(Config::from_toml_str(
            "[global]\njails_dir = \"/nonexistent/spritz/jails.d\"\n[jails.a]\nlog_path = \"/tmp/a\"\nfail_regexes = ['^<HOST>$']\n"
        )
        .is_err());
    }

    #[test]
    fn parses_human_durations_and_rejects_invalid() {
        let cases = [
            ("1s", Duration::from_secs(1)),
            ("30sec", Duration::from_secs(30)),
            ("10m", Duration::from_secs(600)),
            ("1h", Duration::from_secs(3600)),
            ("1h30m", Duration::from_secs(5400)),
            ("1h 30m 15s", Duration::from_secs(5415)),
            ("24h", Duration::from_secs(86_400)),
            ("7d", Duration::from_secs(7 * 86_400)),
            ("1w 2days", Duration::from_secs(9 * 86_400)),
            ("1M", Duration::from_secs(2_630_016)),
            ("1y", Duration::from_secs(31_557_600)),
            ("1500ms", Duration::new(1, 500_000_000)),
            ("1s 500µs", Duration::new(1, 500_000)),
            ("  2 hours 5 mins  ", Duration::from_secs(7500)),
        ];
        for (input, expected) in cases {
            assert_eq!(
                parse_duration_nonzero(input, "test").unwrap(),
                expected,
                "failed to parse '{input}'"
            );
        }

        for bad in [
            "",
            "   ",
            "0s",
            "500ms",
            "999999us",
            "-10s",
            "60",
            "s",
            "10x",
            "1h 20",
            "1h foo",
            "🔥",
            "10🔥",
            "99999999999999999999s",
            "999999999999999999y",
        ] {
            assert!(
                parse_duration_nonzero(bad, "test").is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }
}
